//! A generic collected directory object: DN + multi-valued string attributes,
//! plus the raw binary blobs we need to parse ourselves (objectSid, nTSecurityDescriptor).

use std::collections::HashMap;

const TICKS_PER_SECOND: i64 = 10_000_000;
/// Day count of 1601-01-01 (the FILETIME epoch) in the proleptic Gregorian calendar.
const DAYS_TO_1601: i64 = 584_694;

/// userAccountControl bit flags (subset we act on).
pub mod uac {
    pub const ACCOUNTDISABLE: u32 = 0x0002;
    pub const HOMEDIR_REQUIRED: u32 = 0x0008;
    pub const PASSWD_NOTREQD: u32 = 0x0020;
    pub const NORMAL_ACCOUNT: u32 = 0x0200;
    pub const DONT_EXPIRE_PASSWORD: u32 = 0x0001_0000;
    pub const TRUSTED_FOR_DELEGATION: u32 = 0x0008_0000; // unconstrained delegation
    pub const NOT_DELEGATED: u32 = 0x0010_0000; // "sensitive, cannot be delegated"
    pub const USE_DES_KEY_ONLY: u32 = 0x0020_0000;
    pub const DONT_REQ_PREAUTH: u32 = 0x0040_0000; // AS-REP roastable
    pub const TRUSTED_TO_AUTH_FOR_DELEGATION: u32 = 0x0100_0000; // constrained w/ protocol transition
    pub const USE_AES: u32 = 0; // placeholder; AES lives in msDS-SupportedEncryptionTypes
}

#[derive(Clone, Debug, Default)]
pub struct AdObject {
    pub dn: String,
    pub attrs: HashMap<String, Vec<String>>,
    /// Raw binary attributes (objectSid, nTSecurityDescriptor, objectGUID, ...).
    pub bin: HashMap<String, Vec<Vec<u8>>>,
}

impl AdObject {
    pub fn one(&self, attr: &str) -> Option<&str> {
        self.attrs
            .get(attr)
            .and_then(|v| v.first())
            .map(String::as_str)
    }

    pub fn all(&self, attr: &str) -> &[String] {
        self.attrs.get(attr).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn int(&self, attr: &str) -> Option<i64> {
        self.one(attr).and_then(|s| s.parse().ok())
    }

    /// Like [`Self::int`] but distinguishes an absent attribute from one present-but-unparseable
    /// and lets the caller pick a per-domain worst-case for the latter.
    ///
    /// - Absent (schema-legitimate default)                → `absent`.
    /// - Present, parses cleanly                           → the parsed value.
    /// - Present, does not parse (corrupt LDAP / hostile   → `unparseable`.
    ///   snapshot / future schema mismatch)
    ///
    /// Security-relevant callers (audit finding C1) MUST NOT collapse both non-Ok cases with a
    /// single `.int().unwrap_or(0)` — that biases toward "not vulnerable" on unreadable input
    /// and silently suppresses findings. Pick `unparseable` as the worst-case that keeps the
    /// gate active (e.g. all bits set for a bit-flag attribute).
    pub fn int_or_worst(&self, attr: &str, absent: i64, unparseable: i64) -> i64 {
        match self.one(attr) {
            None => absent,
            Some(s) => s.parse::<i64>().unwrap_or(unparseable),
        }
    }

    pub fn bin1(&self, attr: &str) -> Option<&[u8]> {
        self.bin
            .get(attr)
            .and_then(|v| v.first())
            .map(Vec::as_slice)
    }

    /// All values of a multi-valued binary attribute (e.g. sIDHistory).
    pub fn bin_all(&self, attr: &str) -> &[Vec<u8>] {
        self.bin.get(attr).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn uac(&self) -> u32 {
        self.int("userAccountControl").unwrap_or(0) as u32
    }

    pub fn has_class(&self, class: &str) -> bool {
        self.all("objectClass")
            .iter()
            .any(|c| c.eq_ignore_ascii_case(class))
    }

    /// FILETIME attribute (pwdLastSet, lastLogonTimestamp) as raw 100ns ticks since 1601.
    pub fn filetime(&self, attr: &str) -> Option<i64> {
        self.int(attr)
    }

    /// GeneralizedTime attribute (whenCreated, whenChanged; `YYYYMMDDHHMMSS.0Z`, always UTC
    /// from a DC) converted to the same ticks as [`Self::filetime`].
    pub fn generalized_time(&self, attr: &str) -> Option<i64> {
        let digits = self.one(attr)?.strip_suffix('Z')?.split('.').next()?;
        if digits.len() != 14 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let field = |from: usize, to: usize| digits[from..to].parse::<i64>().ok();
        let (year, month, day) = (field(0, 4)?, field(4, 6)?, field(6, 8)?);
        let (hour, minute, second) = (field(8, 10)?, field(10, 12)?, field(12, 14)?);
        if year < 1601
            || !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour > 23
            || minute > 59
            || second > 60
        {
            return None;
        }
        // Years start in March here, so a leap day falls at the end of its year.
        let y = if month <= 2 { year - 1 } else { year };
        let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
        let days = 365 * y + y / 4 - y / 100 + y / 400 + day_of_year - DAYS_TO_1601;
        Some((((days * 24 + hour) * 60 + minute) * 60 + second) * TICKS_PER_SECOND)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn created(value: &str) -> Option<i64> {
        AdObject {
            dn: "CN=x".into(),
            attrs: HashMap::from([("whenCreated".to_string(), vec![value.to_string()])]),
            bin: HashMap::new(),
        }
        .generalized_time("whenCreated")
    }

    #[test]
    fn generalized_time_matches_filetime() {
        assert_eq!(created("16010101000000.0Z"), Some(0));
        assert_eq!(created("19700101000000.0Z"), Some(116_444_736_000_000_000));
        assert_eq!(created("20240324000000.0Z"), Some(133_557_120_000_000_000));
        assert_eq!(created("20000229235959Z"), Some(125_963_423_990_000_000));
    }

    #[test]
    fn generalized_time_rejects_malformed_values() {
        for value in [
            "",
            "Z",
            "0",
            "20241301000000.0Z",
            "2024032400000é.0Z",
            "20240324000000+0400",
        ] {
            assert_eq!(created(value), None, "{value:?}");
        }
    }
}
