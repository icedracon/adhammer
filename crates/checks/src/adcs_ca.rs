//! CA-side AD CS checks (NLnet milestone 3): weak CA signature, CA certificate
//! expiry, foreign certificates in the NTAuth store, and the ESC8 web-enrollment
//! relay surface.
//!
//! All passive and read-only: parsed out of the `pKIEnrollmentService` and
//! `certificationAuthority` objects the collector already stores. Certificate
//! bytes are decoded with the battle-tested `picky-asn1-x509` so a malformed or
//! hostile `cACertificate` can never panic the audit — a cert that fails to
//! decode is simply skipped.

use super::Check;
use crate::adcs::push;
use adhammer_core::finding::{Evidence, Severity};
use adhammer_core::snapshot::Snapshot;
use adhammer_core::{AdObject, Finding};
use adhammer_graph::ControlGraph;
use picky_asn1_x509::validity::Time;
use picky_asn1_x509::{oids, AlgorithmIdentifier, Certificate};
use std::collections::HashSet;

/// 1601-01-01 → 1970-01-01 in FILETIME (100 ns) ticks. Matches `Snapshot`.
const UNIX_EPOCH_TICKS: i64 = 116_444_736_000_000_000;
const TICKS_PER_SEC: i64 = 10_000_000;
/// Warn when a CA certificate is this close to (or past) expiry.
const EXPIRY_WARN_DAYS: i64 = 90;

fn parse_cert(der: &[u8]) -> Option<Certificate> {
    picky_asn1_der::from_bytes::<Certificate>(der).ok()
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Convert a certificate `Time` to a FILETIME tick count comparable to
/// `Snapshot::days_since`.
fn time_to_filetime(t: &Time) -> i64 {
    let (y, mo, d, h, mi, s) = match t {
        Time::Utc(u) => (
            u.0.year() as i64,
            u.0.month() as i64,
            u.0.day() as i64,
            u.0.hour() as i64,
            u.0.minute() as i64,
            u.0.second() as i64,
        ),
        Time::Generalized(g) => (
            g.0.year() as i64,
            g.0.month() as i64,
            g.0.day() as i64,
            g.0.hour() as i64,
            g.0.minute() as i64,
            g.0.second() as i64,
        ),
    };
    let secs = days_from_civil(y, mo, d) * 86_400 + h * 3_600 + mi * 60 + s;
    UNIX_EPOCH_TICKS + secs * TICKS_PER_SEC
}

/// Human name for a weak signature algorithm, or `None` if it is acceptable.
fn weak_sig(a: &AlgorithmIdentifier) -> Option<&'static str> {
    if a.is_a(oids::md5_with_rsa_encryption()) {
        Some("MD5withRSA")
    } else if a.is_a(oids::sha1_with_rsa_encryption()) {
        Some("SHA1withRSA")
    } else if a.is_a(oids::dsa_with_sha1()) {
        Some("DSAwithSHA1")
    } else {
        None
    }
}

/// The NTAuthCertificates store object, if present.
fn ntauth_object(snap: &Snapshot) -> Option<&AdObject> {
    snap.iter_class("certificationAuthority").find(|o| {
        o.dn.to_ascii_lowercase()
            .starts_with("cn=ntauthcertificates")
    })
}

pub struct CaSideHygiene;

impl Check for CaSideHygiene {
    fn id(&self) -> &'static str {
        "A-AdcsCa"
    }

    fn run(&self, snap: &Snapshot, _g: &ControlGraph) -> Vec<Finding> {
        let mut out = Vec::new();
        let mut weak: Vec<(String, Evidence)> = Vec::new();
        let mut expiring: Vec<(String, Evidence)> = Vec::new();
        let mut esc8: Vec<(String, Evidence)> = Vec::new();

        // Enterprise CA certificates, by exact DER bytes — the trust baseline for
        // the NTAuth "foreign" comparison.
        let mut enterprise_der: HashSet<Vec<u8>> = HashSet::new();

        for ca in snap.iter_class("pKIEnrollmentService") {
            let name = ca
                .one("cn")
                .or_else(|| ca.one("name"))
                .unwrap_or(&ca.dn)
                .to_string();

            // ESC8 surface: an enterprise CA exists; if it also exposes web
            // enrollment (certsrv / CES), NTLM relay to it mints a client-auth
            // cert. Web-enrollment reachability and EPA state are not in LDAP, so
            // this is a Validation-owed surface finding — confirm with the active
            // probe (`adhammer enum esc8-epa`).
            esc8.push((
                name.clone(),
                Evidence::new(
                    format!("LDAP {}", ca.dn),
                    "pKIEnrollmentService present; web-enrollment relay surface (ESC8)".to_string(),
                ),
            ));

            for der in ca.bin_all("cACertificate") {
                enterprise_der.insert(der.clone());
                if let Some(cert) = parse_cert(der) {
                    if let Some(algo) = weak_sig(&cert.signature_algorithm) {
                        weak.push((
                            name.clone(),
                            Evidence::new(
                                format!("LDAP {}:cACertificate", ca.dn),
                                format!("CA certificate signed with {algo}"),
                            ),
                        ));
                    }
                    let ft = time_to_filetime(&cert.tbs_certificate.validity.not_after);
                    let overdue = snap.days_since(ft);
                    if overdue >= -EXPIRY_WARN_DAYS {
                        let how = if overdue > 0 {
                            format!("expired {overdue} days ago")
                        } else {
                            format!("expires in {} days", -overdue)
                        };
                        expiring.push((
                            name.clone(),
                            Evidence::new(
                                format!("LDAP {}:cACertificate", ca.dn),
                                format!("CA certificate {how}"),
                            ),
                        ));
                    }
                }
            }
        }

        // Foreign certificates in the NTAuth store: anything published into
        // NTAuthCertificates that is not one of this forest's enterprise CA certs
        // can mint logon-capable certificates for the whole forest.
        let mut foreign: Vec<(String, Evidence)> = Vec::new();
        if let Some(nt) = ntauth_object(snap) {
            for (i, der) in nt.bin_all("cACertificate").iter().enumerate() {
                if enterprise_der.contains(der) {
                    continue;
                }
                let label = parse_cert(der)
                    .map(|_| format!("NTAuth entry #{}", i + 1))
                    .unwrap_or_else(|| format!("NTAuth entry #{} (unparsable)", i + 1));
                foreign.push((
                    label,
                    Evidence::new(
                        format!("LDAP {}:cACertificate[{i}]", nt.dn),
                        "certificate in NTAuthCertificates is not an enterprise CA of this forest"
                            .to_string(),
                    ),
                ));
            }
        }

        push(
            &mut out,
            "A-CaWeakSig",
            "CA certificate uses a weak signature algorithm (SHA-1/MD5)",
            Severity::High,
            weak,
            "An enterprise CA certificate is signed with a broken or deprecated algorithm. A collision or downgrade undermines every certificate the CA issues, including authentication certificates.",
            Some("Forged or collided CA-signed certificates authenticate as any principal."),
            "Reissue the CA with a SHA-256 (or stronger) signature and retire the weak CA certificate from NTAuth and the trust stores.",
        );
        push(
            &mut out,
            "A-CaExpiry",
            "CA certificate is expired or expiring soon",
            Severity::High,
            expiring,
            "An enterprise CA certificate is past, or within 90 days of, its notAfter date. An expired CA breaks enrollment and validation forest-wide and often triggers an emergency, change-controls-bypassing reissue.",
            Some("Expired CA chain breaks authentication and invites a rushed, unreviewed reissue."),
            "Plan the CA renewal ahead of expiry under change control; keep the key where possible and re-publish the new CA certificate to NTAuth and AIA/CDP.",
        );
        push(
            &mut out,
            "A-NtAuthForeign",
            "Foreign certificate in the NTAuth store",
            Severity::High,
            foreign,
            "The NTAuthCertificates object holds a certificate that is not one of this forest's enterprise CAs. Any CA trusted for NTAuth can issue certificates that authenticate as any user in the forest.",
            Some("A foreign NTAuth CA can mint logon certificates for any forest principal."),
            "Confirm every NTAuth entry is an intended enterprise CA; remove unknown or stale CA certificates with certutil -dspublish / PKView.",
        );
        push(
            &mut out,
            "A-Esc8",
            "ESC8: CA web-enrollment relay surface",
            Severity::Medium,
            esc8,
            "An enterprise CA is present. If it also exposes HTTP(S) web enrollment (certsrv) or the Certificate Enrollment Service without Extended Protection for Authentication, a coerced machine's NTLM can be relayed to it to enroll a client-authentication certificate. Web-enrollment reachability and EPA cannot be read over LDAP — this is a Validation-owed surface; confirm with the active EPA probe.",
            Some("NTLM relay to unprotected web enrollment yields a domain-auth certificate."),
            "Disable web enrollment if unused; otherwise enforce HTTPS with Extended Protection for Authentication (channel binding) and require authenticated enrollment.",
        );

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use picky_asn1_x509::AlgorithmIdentifier;

    #[test]
    fn days_from_civil_anchors() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 1, 1), 10_957);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        // One leap day after 2000-02-28.
        assert_eq!(
            days_from_civil(2000, 2, 29) + 1,
            days_from_civil(2000, 3, 1)
        );
    }

    #[test]
    fn filetime_matches_snapshot_epoch() {
        // 1970-01-01T00:00:00Z must be exactly the FILETIME unix-epoch constant.
        let secs = days_from_civil(1970, 1, 1) * 86_400;
        assert_eq!(UNIX_EPOCH_TICKS + secs * TICKS_PER_SEC, UNIX_EPOCH_TICKS);
    }

    #[test]
    fn weak_sig_flags_sha1_and_md5_but_not_sha256() {
        assert_eq!(
            weak_sig(&AlgorithmIdentifier::new_sha1_with_rsa_encryption()),
            Some("SHA1withRSA")
        );
        assert_eq!(
            weak_sig(&AlgorithmIdentifier::new_md5_with_rsa_encryption()),
            Some("MD5withRSA")
        );
        assert_eq!(
            weak_sig(&AlgorithmIdentifier::new_sha256_with_rsa_encryption()),
            None
        );
    }
}
