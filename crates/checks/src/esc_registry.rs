//! Registry-only AD CS ESC decision rules — the "what does this raw registry value mean?"
//! layer, decoupled from the transport that reads it. Callers hand in registry values
//! (over MS-RRP, offline hive parse, or a mocked fixture); this module returns
//! [`EscHit`]s and turns them into [`adhammer_core::Finding`]s.
//!
//! Covers the ESC classes LDAP can't see:
//!
//! - **ESC6**  — CA `EditFlags` has `EDITF_ATTRIBUTESUBJECTALTNAME2` → requester-supplied SAN on
//!   *any* template.
//! - **ESC7**  — CA `Security` descriptor grants ManageCA / ManageCertificates to a non-Tier-0
//!   principal.
//! - **ESC10** — DC `Kdc\StrongCertificateBindingEnforcement` < 2 → weak Kerberos cert mapping.
//! - **ESC11** — CA `InterfaceFlags` lacks `IF_ENFORCEENCRYPTICERTREQUEST` → ICPR accepts
//!   unencrypted requests (relayable).
//! - **ESC12** — CA `CSP\Provider` is a YubiHSM2 key-storage provider → the signing key is
//!   HSM-held and a shell on the CA host can abuse it to forge certs (surface finding).
//! - **ESC16** — CA `DisableExtensionList` contains the szOID_NTDS_CA_SECURITY_EXT → the SID
//!   security extension is globally disabled.
//!
//! The wire probe that actually reads these values over MS-RRP lives in the `adhammer` binary
//! (`cli/src/esc_registry.rs`). It calls the functions here.

/// CA `EditFlags` bit: the CA honors a requester-supplied subjectAltName on any template.
pub const EDITF_ATTRIBUTESUBJECTALTNAME2: u32 = 0x0004_0000;
/// CA `InterfaceFlags` bit: the ICertRequest RPC interface requires packet privacy (encryption).
pub const IF_ENFORCEENCRYPTICERTREQUEST: u32 = 0x0000_0200;
/// The SID security-extension OID that ESC16 disables.
pub const SZOID_NTDS_CA_SECURITY_EXT: &str = "1.3.6.1.4.1.311.25.2";

/// One registry-derived ESC finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscHit {
    pub id: &'static str,
    pub title: &'static str,
    pub detail: String,
}

/// ESC6: `EditFlags & EDITF_ATTRIBUTESUBJECTALTNAME2`.
pub fn esc6(edit_flags: u32) -> Option<EscHit> {
    (edit_flags & EDITF_ATTRIBUTESUBJECTALTNAME2 != 0).then(|| EscHit {
        id: "A-Esc6",
        title: "ESC6: CA honors requester-supplied SAN (EDITF_ATTRIBUTESUBJECTALTNAME2)",
        detail: format!(
            "CA EditFlags = 0x{edit_flags:08x} has EDITF_ATTRIBUTESUBJECTALTNAME2 set — any \
             enrollable template can be requested with an arbitrary SAN, so a low-priv user can \
             obtain a cert as a Domain Admin. Remediation: clear the flag \
             (`certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2`) and restart the CA."
        ),
    })
}

/// ESC11: `InterfaceFlags` *lacks* `IF_ENFORCEENCRYPTICERTREQUEST`.
pub fn esc11(interface_flags: u32) -> Option<EscHit> {
    (interface_flags & IF_ENFORCEENCRYPTICERTREQUEST == 0).then(|| EscHit {
        id: "A-Esc11",
        title: "ESC11: CA ICertRequest does not enforce RPC encryption",
        detail: format!(
            "CA InterfaceFlags = 0x{interface_flags:08x} lacks IF_ENFORCEENCRYPTICERTREQUEST — the \
             ICPR endpoint accepts unencrypted requests, so a coerced machine's NTLM can be relayed \
             to it for a cert. Remediation: set IF_ENFORCEENCRYPTICERTREQUEST and restart the CA."
        ),
    })
}

/// ESC16: `DisableExtensionList` (REG_MULTI_SZ, one OID per line) contains the security-ext OID.
pub fn esc16(disable_extension_list: &str) -> Option<EscHit> {
    disable_extension_list
        .lines()
        .any(|l| l.trim() == SZOID_NTDS_CA_SECURITY_EXT)
        .then(|| EscHit {
            id: "A-Esc16",
            title: "ESC16: CA globally disables the SID security extension",
            detail: format!(
                "CA DisableExtensionList contains {SZOID_NTDS_CA_SECURITY_EXT} — every issued cert \
                 omits the SID binding, enabling weak certificate mapping / impersonation. \
                 Remediation: remove the OID from DisableExtensionList and enforce strong mapping."
            ),
        })
}

/// ESC12: the CA's signing key is held in a YubiHSM2 via its key-storage provider. This is a
/// *shell-on-CA* escalation surface, not a remotely-exploitable template flaw: an operator with
/// even a low-privileged shell on the CA host can recover the YubiHSM authentication key (stored
/// so the CA can use the HSM unattended) and have the HSM sign a certificate for any principal.
/// `ksp_provider` is the CA `CSP\Provider` REG_SZ (e.g. "YubiHSM Key Storage Provider").
pub fn esc12(ksp_provider: &str) -> Option<EscHit> {
    let p = ksp_provider.to_ascii_lowercase();
    (p.contains("yubihsm") || p.contains("yubico")).then(|| EscHit {
        id: "A-Esc12",
        title: "ESC12: CA signing key is YubiHSM2-backed (shell-on-CA escalation surface)",
        detail: format!(
            "CA CSP\\Provider = \"{ksp_provider}\" — the CA private key lives in a YubiHSM2. An \
             operator who lands any shell on the CA host can read the YubiHSM authentication key \
             (kept available for unattended CA operation) and make the HSM sign a cert for an \
             arbitrary principal (→ forge a Domain Admin cert → full domain compromise). This is a \
             host-compromise precondition, not a directory-enrollment flaw, so it cannot be \
             exploited remotely from AD. Remediation: tightly restrict and monitor interactive/admin \
             logon on the CA; keep the YubiHSM auth key out of reach of low-privileged processes; \
             keep YubiHSM2 firmware and client software patched."
        ),
    })
}

/// ESC10: DC `StrongCertificateBindingEnforcement`. 2 = Full (enforced), 1 = Compatibility,
/// 0 = Disabled. Anything below 2 is exploitable.
pub fn esc10(strong_binding: u32) -> Option<EscHit> {
    (strong_binding < 2).then(|| EscHit {
        id: "A-Esc10",
        title: "ESC10: DC Kerberos certificate mapping not strongly enforced",
        detail: format!(
            "Kdc\\StrongCertificateBindingEnforcement = {strong_binding} ({}). A UPN/SAN cert can be \
             mapped to a privileged account. Remediation: set it to 2 (Full) — KB5014754.",
            match strong_binding {
                0 => "Disabled",
                1 => "Compatibility",
                _ => "?",
            }
        ),
    })
}

/// ESC10 when the value is *absent*. The default is version-dependent: Compatibility (weak) on
/// Server 2016–2022 until the Feb-2025 enforcement, Full (safe) on Server 2025 / enforced builds.
/// Flag it honestly rather than silently assuming "safe".
pub fn esc10_absent() -> EscHit {
    EscHit {
        id: "A-Esc10",
        title: "ESC10: DC StrongCertificateBindingEnforcement is not set (default is version-dependent)",
        detail:
            "Kdc\\StrongCertificateBindingEnforcement is absent. Its default is Compatibility \
             (exploitable) on Server 2016–2022 prior to the Feb-2025 enforcement, and Full (safe) \
             on Server 2025 / enforced builds. Verify the DC's patch level; set it explicitly to 2 \
             (Full) — KB5014754."
                .into(),
    }
}

/// On a CA `Security` descriptor the low ACCESS_MASK bits are CA-specific rights (certsrv.h):
/// bit 0 = ManageCA (CA administrator), bit 1 = ManageCertificates (certificate manager/officer).
/// These are the two rights ESC7 abuses (an officer can issue/approve a request → ESC7 → ESC1-style
/// escalation; a CA admin can flip EDITF_ATTRIBUTESUBJECTALTNAME2 → ESC6).
pub const CA_MANAGE_CA: u32 = 0x0000_0001;
pub const CA_MANAGE_CERTIFICATES: u32 = 0x0000_0002;

/// SIDs that legitimately hold CA control (Tier-0). ManageCA/ManageCertificates held by these is the
/// default and benign, so it must not raise ESC7.
fn is_tier0(sid: &windows_sddl::Sid) -> bool {
    let s = sid.to_string();
    // BUILTIN\Administrators, LocalSystem, Enterprise DCs.
    if s == "S-1-5-32-544" || s == "S-1-5-18" || s == "S-1-5-9" {
        return true;
    }
    // Domain groups by RID: Domain/Enterprise/Schema Admins, Domain Controllers, Administrator.
    matches!(sid.rid(), Some(500 | 512 | 516 | 518 | 519))
        && sid.identifier_authority == 5
        && sid.sub_authorities.first() == Some(&21)
}

/// ESC7 decision over a parsed CA security descriptor: any non-Tier-0 principal granted ManageCA
/// or ManageCertificates. One hit per offending trustee.
fn esc7_from_sd(sd: &windows_sddl::SecurityDescriptor) -> Vec<EscHit> {
    let Some(dacl) = &sd.dacl else {
        return Vec::new();
    };
    let mut hits = Vec::new();
    for ace in &dacl.aces {
        if !ace.is_allow() || is_tier0(&ace.trustee) {
            continue;
        }
        let m = ace.mask.bits();
        let ca = m & CA_MANAGE_CA != 0;
        let certs = m & CA_MANAGE_CERTIFICATES != 0;
        if !ca && !certs {
            continue;
        }
        let right = match (ca, certs) {
            (true, true) => "ManageCA + ManageCertificates",
            (true, false) => "ManageCA",
            _ => "ManageCertificates",
        };
        hits.push(EscHit {
            id: "A-Esc7",
            title: "ESC7: non-admin principal holds CA management rights",
            detail: format!(
                "{} is granted {right} on the CA. ManageCertificates lets it approve a pending \
                 request (issue a cert on any template → ESC1-style impersonation); ManageCA lets \
                 it set EDITF_ATTRIBUTESUBJECTALTNAME2 (→ ESC6) or add itself as an officer. \
                 Remediation: remove the ACE — restrict CA Administrators/Certificate Managers to Tier-0.",
                ace.trustee
            ),
        });
    }
    hits
}

/// ESC7 from the raw `Security` REG_BINARY under the CA config key.
pub fn esc7(sd_bytes: &[u8]) -> Vec<EscHit> {
    match windows_sddl::parse(sd_bytes) {
        Ok(sd) if sd.dacl_kind != windows_sddl::DaclKind::Present => {
            let kind = match sd.dacl_kind {
                windows_sddl::DaclKind::Null => "NULL",
                windows_sddl::DaclKind::NotPresent => "not-present",
                windows_sddl::DaclKind::Present => unreachable!(),
            };
            vec![EscHit {
                id: "A-Esc7",
                title: "ESC7: CA security descriptor grants unrestricted access",
                detail: format!(
                    "CA Security has a {kind} DACL, which grants unrestricted access rather than denying access. Any principal can exercise CA management rights. Remediation: install an explicit non-NULL DACL restricted to Tier-0 administrators."
                ),
            }]
        }
        Ok(sd) => esc7_from_sd(&sd),
        Err(_) => Vec::new(),
    }
}

impl EscHit {
    pub fn into_finding(self) -> adhammer_core::Finding {
        // Ground-truth evidence: the raw CA config value read over MS-RRP that triggered this ESC.
        let ev = vec![adhammer_core::Evidence::new(
            format!("MS-RRP CA config registry [{}]", self.id),
            self.detail.clone(),
        )];
        adhammer_core::Finding {
            id: self.id.to_string(),
            title: self.title.to_string(),
            category: adhammer_core::finding::Category::Anomalies,
            severity: match self.id {
                "A-Esc6" | "A-Esc7" => adhammer_core::finding::Severity::Critical,
                "A-Esc10" | "A-Esc11" | "A-Esc16" => adhammer_core::finding::Severity::High,
                // ESC12 is a precondition (needs host shell), not a remote exploit → Medium.
                "A-Esc12" => adhammer_core::finding::Severity::Medium,
                _ => adhammer_core::finding::Severity::High,
            },
            mitre: vec![adhammer_core::finding::mitre::CERT_ABUSE],
            affected: vec![],
            detail: self.detail,
            evidence: ev,
            // WS-PROOF-70: matched impact per ESC id — no finding without a "what happens if unfixed" line.
            impact: Some(match self.id {
                "A-Esc6" => "The CA globally accepts caller-supplied SAN (EDITF_ATTRIBUTESUBJECTALTNAME2). Every enrollable template becomes ESC1-shaped: request a cert with SAN=Administrator@corp.local and PKINIT for a Domain Admin TGT.".into(),
                "A-Esc7" => "A broad principal holds CA management rights (Manage CA / Manage Certificates) on the CA object. They can issue arbitrary certificates, approve pending requests, or reconfigure the PKI — full CA takeover.".into(),
                "A-Esc10" => "DC certificate mapping is weak (StrongCertificateBindingEnforcement != 2). A certificate with weak SAN mapping (paired with ESC9 / ESC14) impersonates the mapped account via PKINIT.".into(),
                "A-Esc11" => "ICPR (the certificate-enrollment RPC) is exposed without RPC_C_AUTHN_LEVEL_PKT_PRIVACY. An attacker who relays the RPC can inject or modify requests and receive certificates as arbitrary principals.".into(),
                "A-Esc16" => "The certificate Security Extension (szOID_NTDS_CA_SECURITY_EXT) is globally disabled. Every issued certificate lacks the SID binding — weak-mapping impersonation (ESC9 / ESC14) works domain-wide.".into(),
                "A-Esc12" => "The CA signing key is YubiHSM2-backed. Any shell on the CA host recovers the stored HSM auth key and signs a certificate for an arbitrary principal — forge a Domain Admin cert without the CA key ever leaving the HSM. Escalation surface, gated on host access.".into(),
                _ => "CA-side ESC registry misconfiguration — issued certificates or the enrollment RPC lack the hardening the ESC class covers, enabling downstream impersonation or CA takeover.".into(),
            }),
            remediation: String::new(),
            weight_bonus: 20,
            exchange: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sddl::{AccessMask, Ace, AceType, Acl, SecurityDescriptor, Sid};

    fn sd_with(trustee: &str, mask: u32) -> SecurityDescriptor {
        SecurityDescriptor {
            owner: None,
            group: None,
            dacl: Some(Acl {
                aces: vec![Ace {
                    ace_type: AceType::AccessAllowed,
                    flags: 0,
                    mask: AccessMask::from_bits_truncate(mask),
                    trustee: Sid::parse(trustee).unwrap(),
                    object_type: None,
                    inherited_object_type: None,
                }],
            }),
            ..SecurityDescriptor::default()
        }
    }

    #[test]
    fn esc7_fires_for_nonadmin_manageca() {
        let sd = sd_with("S-1-5-21-1-2-3-1105", CA_MANAGE_CA);
        let h = esc7_from_sd(&sd);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].id, "A-Esc7");
        assert!(h[0].detail.contains("ManageCA"));
    }

    #[test]
    fn esc7_ignores_tier0_and_enroll_only() {
        assert!(esc7_from_sd(&sd_with(
            "S-1-5-21-1-2-3-512",
            CA_MANAGE_CA | CA_MANAGE_CERTIFICATES
        ))
        .is_empty());
        assert!(esc7_from_sd(&sd_with("S-1-5-32-544", CA_MANAGE_CA)).is_empty());
        assert!(esc7_from_sd(&sd_with("S-1-5-11", 0x200)).is_empty());
    }

    #[test]
    fn esc7_flags_null_dacl_as_unrestricted() {
        let mut sd = vec![1, 0];
        sd.extend_from_slice(&0x8004u16.to_le_bytes());
        sd.extend_from_slice(&[0u8; 16]);
        let hits = esc7(&sd);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].detail.contains("NULL"));
    }

    #[test]
    fn esc6_fires_only_on_the_bit() {
        assert!(esc6(0x0004_0000).is_some());
        assert!(esc6(0x0014_0014).is_some());
        assert!(esc6(0x0000_0000).is_none());
        assert!(esc6(0x0002_0000).is_none());
    }

    #[test]
    fn esc11_fires_when_encryption_not_enforced() {
        assert!(esc11(0x0000_0000).is_some());
        assert!(esc11(0x0000_0040).is_some());
        assert!(esc11(0x0000_0200).is_none());
        assert!(esc11(0x0000_0240).is_none());
    }

    #[test]
    fn esc16_matches_the_security_ext_oid() {
        assert!(esc16("1.3.6.1.4.1.311.25.2").is_some());
        assert!(esc16("1.2.3.4\n1.3.6.1.4.1.311.25.2\n5.6.7").is_some());
        assert!(esc16("1.2.3.4\n5.6.7").is_none());
        assert!(esc16("").is_none());
    }

    #[test]
    fn esc10_below_full_is_weak() {
        assert!(esc10(0).is_some());
        assert!(esc10(1).is_some());
        assert!(esc10(2).is_none());
    }

    #[test]
    fn esc12_flags_yubihsm_provider_only() {
        assert!(esc12("YubiHSM Key Storage Provider").is_some());
        assert!(esc12("yubihsm key storage provider").is_some());
        assert!(esc12("Yubico PIV Provider").is_some());
        assert!(esc12("Microsoft Software Key Storage Provider").is_none());
        assert!(esc12("Microsoft Platform Crypto Provider").is_none());
        assert!(esc12("").is_none());
        // Medium severity + the YubiHSM wording survive into the Finding.
        let f = esc12("YubiHSM Key Storage Provider")
            .unwrap()
            .into_finding();
        assert_eq!(f.id, "A-Esc12");
        assert_eq!(f.severity, adhammer_core::finding::Severity::Medium);
        assert!(f.detail.contains("YubiHSM2"));
    }
}
