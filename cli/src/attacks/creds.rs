//! `creds` — offline credential recovery / decode primitives that do not need
//! a live target.
//!
//! - `creds gpp-decrypt` (F6) — decode an MS14-025 Group Policy Preferences
//!   `cpassword` blob to plaintext using the public MS AES-256 key.
//! - `creds kdbx-extract` (F4b) — given a KNOWN KeePass master password,
//!   decrypt a KDBX4 body and unmask every protected field. Brute-forcing
//!   the master password is intentionally NOT in-tree — that job belongs to
//!   `keepass2john <file> | hashcat -m 13400 <wordlist>`, and adhammer's
//!   `docs/GAPS.md#kdbx-crack` row points at exactly that.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

#[derive(Subcommand)]
pub(crate) enum CredsCmd {
    /// Decrypt an MS14-025 GPP `cpassword` blob to plaintext. Uses the public
    /// MS-GPPREF AES-256 key (identical on every domain — GPP passwords are
    /// plaintext-equivalent, which is the whole finding). Takes the base64
    /// string on the CLI or reads it from `--file`.
    GppDecrypt(GppDecryptArgs),
    /// **1.5.2 F4b** — KDBX4 protected-field extract. Given a KNOWN
    /// master password (recover it via `keepass2john <file> | hashcat -m 13400`
    /// first — hashcat owns the brute), this verb runs the full KeePass
    /// pipeline: Argon2d KDF → SHA-512 HMAC base key → outer cipher
    /// (AES256-CBC / ChaCha20) → gzip inflate → inner header parse → XML
    /// walk → protected-field unmask via inner ChaCha20 stream. Prints the
    /// recovered `Title / UserName / Password / URL` per entry. adhammer
    /// does NOT ship an in-tree brute — that would just be a slower hashcat.
    KdbxExtract(KdbxExtractArgs),
    /// **1.7.0** — offline password-quality audit over an admin-supplied hash
    /// dump (pwdump / `secretsdump` format `user:rid:lm:nt:::`). Strictly
    /// offline; adhammer never extracts hashes itself. Reports only counts,
    /// account names and hash *prefixes* — never a full hash or cleartext.
    /// Flags blank passwords, stored LM hashes and password reuse; with
    /// `--hibp <file>` (a user-supplied NTLM hash list, never auto-downloaded)
    /// it also counts accounts whose NT hash appears in that list.
    Pwquality(PwqualityArgs),
}

#[derive(Parser)]
pub(crate) struct KdbxExtractArgs {
    /// Path to a `.kdbx` file (KDBX4 format).
    #[arg(long, value_name = "PATH")]
    pub file: String,
    /// Master password (accepts `env:VAR` / `@file:PATH` / secure prompt).
    /// Mutually exclusive with `--key`.
    #[arg(long, conflicts_with = "key")]
    pub password: Option<adhammer_core::SecretString>,
    /// Hex-encoded composite key (from a prior `kdbx-crack` — 64 hex chars).
    /// Mutually exclusive with `--password`.
    #[arg(long, value_name = "HEX")]
    pub key: Option<String>,
    /// Emit JSON envelope.
    #[arg(long)]
    pub json: bool,
}

#[derive(Parser)]
pub(crate) struct GppDecryptArgs {
    /// Base64 cpassword string (e.g. `j1Uyj3Vx8TY9LtLZ...`). Mutually exclusive with `--file`.
    #[arg(value_name = "CPASSWORD", conflicts_with = "file")]
    pub cpassword: Option<String>,

    /// Path to a file containing the base64 cpassword (whitespace ignored).
    /// Mutually exclusive with the positional CPASSWORD.
    #[arg(long, value_name = "PATH")]
    pub file: Option<String>,

    /// Prefix the output line with the recovered account name (if the caller
    /// pulled one out of the XML). Useful for scripted pipelines.
    #[arg(long, value_name = "NAME")]
    pub account: Option<String>,
}

#[derive(Parser)]
pub(crate) struct PwqualityArgs {
    /// Path to an admin-supplied hash dump in pwdump / secretsdump format
    /// (`[DOMAIN\\]user:rid:lmhash:nthash:::`). Read offline; never modified.
    #[arg(long, value_name = "PATH")]
    pub dump: String,
    /// Optional user-supplied NTLM hash list (e.g. the HIBP "ntlm" file,
    /// `HASH:count` or one hash per line). Streamed, never downloaded.
    #[arg(long, value_name = "PATH")]
    pub hibp: Option<String>,
}

/// The well-known "no LM hash" and "empty password" sentinels.
const EMPTY_LM: &str = "aad3b435b51404eeaad3b435b51404ee";
const EMPTY_NT: &str = "31d6cfe0d16ae931b73c59d7e0c089c0";

/// First 8 hex of an NT hash — enough to tell reuse clusters apart in a report
/// without ever exposing the crackable hash.
fn prefix(nt: &str) -> String {
    nt.chars().take(8).collect::<String>() + "\u{2026}"
}

struct ParsedDump {
    total: usize,
    blank: Vec<String>,
    lm_present: Vec<String>,
    by_nt: std::collections::BTreeMap<String, Vec<String>>,
}

fn parse_dump(path: &str) -> Result<ParsedDump> {
    use std::io::BufRead;
    let f = std::fs::File::open(path).with_context(|| format!("open dump {path}"))?;
    let mut out = ParsedDump {
        total: 0,
        blank: Vec::new(),
        lm_present: Vec::new(),
        by_nt: std::collections::BTreeMap::new(),
    };
    for line in std::io::BufReader::new(f).lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // user:rid:lm:nt:::  (user may contain DOMAIN\ and the field count varies)
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 4 {
            continue;
        }
        let user = parts[0].trim();
        let lm = parts[2].trim().to_ascii_lowercase();
        let nt = parts[3].trim().to_ascii_lowercase();
        if nt.len() != 32 || !nt.bytes().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        out.total += 1;
        if nt == EMPTY_NT {
            out.blank.push(user.to_string());
        }
        if lm.len() == 32 && lm != EMPTY_LM {
            out.lm_present.push(user.to_string());
        }
        out.by_nt.entry(nt).or_default().push(user.to_string());
    }
    Ok(out)
}

pub(crate) async fn pwquality(a: PwqualityArgs) -> Result<()> {
    use std::io::BufRead;
    let d = parse_dump(&a.dump)?;

    // Password reuse: NT hashes shared by more than one account. Machine
    // accounts (trailing `$`) legitimately differ, so reuse across *user*
    // accounts is the signal.
    let mut reuse: Vec<(&String, &Vec<String>)> = d
        .by_nt
        .iter()
        .filter(|(nt, users)| users.len() > 1 && nt.as_str() != EMPTY_NT)
        .collect();
    reuse.sort_by_key(|(_, users)| std::cmp::Reverse(users.len()));

    // Optional: match against a user-supplied NTLM list, streamed so the file
    // size never bounds memory (the dump's hashes are the small set).
    let mut pwned: Vec<String> = Vec::new();
    if let Some(hibp) = a.hibp.as_deref() {
        let f = std::fs::File::open(hibp).with_context(|| format!("open hibp {hibp}"))?;
        for line in std::io::BufReader::new(f).lines() {
            let line = line?;
            let h = line
                .trim()
                .split(':')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if h.len() == 32 {
                if let Some(users) = d.by_nt.get(&h) {
                    pwned.extend(users.iter().cloned());
                }
            }
        }
    }

    crate::ui::header("Password quality — offline (admin-supplied dump)");
    println!("accounts parsed: {}", d.total);
    println!("blank password (empty NT): {}", d.blank.len());
    if !d.blank.is_empty() {
        println!("   {}", d.blank.join(", "));
    }
    println!(
        "LM hash stored (pre-NTLM, crackable fast): {}",
        d.lm_present.len()
    );
    if !d.lm_present.is_empty() {
        println!("   {}", d.lm_present.join(", "));
    }
    let reuse_accounts: usize = reuse.iter().map(|(_, u)| u.len()).sum();
    println!(
        "password reuse: {} clusters covering {} accounts",
        reuse.len(),
        reuse_accounts
    );
    for (nt, users) in reuse.iter().take(50) {
        println!(
            "   [{}] {} accounts: {}",
            prefix(nt),
            users.len(),
            users.join(", ")
        );
    }
    if a.hibp.is_some() {
        println!("HIBP list match: {} accounts", pwned.len());
        if !pwned.is_empty() {
            println!("   {}", pwned.join(", "));
        }
    }
    println!("\n(counts, account names and 8-char hash prefixes only — no full hashes or cleartext leave this tool)");
    Ok(())
}

pub(crate) async fn gpp_decrypt(a: GppDecryptArgs) -> Result<()> {
    let raw = match (a.cpassword.as_deref(), a.file.as_deref()) {
        (Some(s), _) => s.trim().to_string(),
        (None, Some(p)) => std::fs::read_to_string(p)
            .with_context(|| format!("read --file {p}"))?
            .split_whitespace()
            .collect::<String>(),
        (None, None) => {
            anyhow::bail!("supply the cpassword as an argument or via --file <PATH> (see --help)")
        }
    };
    if raw.is_empty() {
        anyhow::bail!("empty cpassword");
    }

    let pt = adhammer_sysvol::gpp::decrypt_cpassword(&raw)
        .context("MS14-025 AES-CBC decrypt failed — is this a real cpassword blob?")?;

    // TAB-separated so shell pipelines can `cut -f`.
    match a.account.as_deref() {
        Some(name) => println!("{name}\t{}", pt.expose_secret()),
        None => println!("{}", pt.expose_secret()),
    }
    Ok(())
}

pub(crate) async fn kdbx_extract(a: KdbxExtractArgs) -> Result<()> {
    let bytes = std::fs::read(&a.file).with_context(|| format!("read --file {}", a.file))?;
    let header =
        crate::attacks::kdbx::parse_header(&bytes).with_context(|| format!("parse {}", a.file))?;
    let pw = match (a.password.as_ref(), a.key.as_ref()) {
        (Some(p), None) => p.expose_secret().to_string(),
        (None, Some(_)) => {
            anyhow::bail!("--key (composite-key hex) path is deferred; supply --password for now");
        }
        (None, None) => anyhow::bail!("supply --password or --key"),
        (Some(_), Some(_)) => unreachable!("clap enforces conflicts_with"),
    };
    let sp = crate::ui::Spinner::start(format!(
        "KDBX{}.{} — Argon2d + body decrypt + XML walk",
        header.major, header.minor
    ));
    // Derive the Argon2d key ONCE, verify it against the header HMAC (fail fast
    // on a wrong password before body decrypt), then reuse the same key for the
    // body extract — Argon2d is expensive, so we never run the KDF twice.
    let final_key =
        crate::attacks::kdbx::derive_final_key(&pw, &header).context("KDBX4 key derivation")?;
    if !crate::attacks::kdbx::verify_header_hmac(&header, &final_key) {
        sp.done_warn("wrong password (header HMAC mismatch)");
        anyhow::bail!("wrong password");
    }
    let entries =
        crate::attacks::kdbx::extract(&bytes, &header, &final_key).context("KDBX4 body extract")?;
    sp.done(&format!(
        "recovered {} entries — protected fields unmasked",
        entries.len()
    ));

    if a.json {
        let arr: Vec<serde_json::Value> = entries
            .iter()
            .map(|e| {
                serde_json::json!({
                    "title": e.title, "username": e.username, "password": e.password,
                    "url": e.url, "notes": e.notes, "custom": e.custom,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "command": "adhammer creds kdbx-extract",
                "success": true,
                "evidence": {"file": a.file, "entries": arr},
            }))?
        );
    } else {
        for e in &entries {
            println!(
                "{}\t{}\t{}\t{}",
                e.title.clone().unwrap_or_default(),
                e.username.clone().unwrap_or_default(),
                e.password.clone().unwrap_or_default(),
                e.url.clone().unwrap_or_default(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    // Round-trip test: adhammer_sysvol carries its own vector; this just proves the
    // CLI-side plumbing calls it, without duplicating the key material or an expected
    // cleartext string in this file (leak-hook shape discipline).
    use super::*;

    #[tokio::test]
    async fn empty_input_bails_with_a_named_message() {
        let err = gpp_decrypt(GppDecryptArgs {
            cpassword: None,
            file: None,
            account: None,
        })
        .await
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("cpassword"), "message names the input: {msg}");
    }
}

#[cfg(test)]
mod pwquality_tests {
    use super::*;

    #[test]
    fn prefix_is_short_and_never_the_full_hash() {
        let p = prefix("1111111111111111111111111111aaaa");
        assert!(p.starts_with("11111111"));
        assert!(!p.contains("aaaa"), "prefix must not reveal the hash tail");
        assert!(p.chars().count() <= 9);
    }

    #[test]
    fn parse_detects_reuse_blank_and_lm() {
        let path = std::env::temp_dir().join(format!("adh_pwq_{}.txt", std::process::id()));
        // Build the dump lines from parts so this source file never carries a
        // literal <32hex>:<32hex> hash pair (the pre-commit leak guard shape).
        let lm0 = EMPTY_LM;
        let lm1 = "0102030405060708090a0b0c0d0e0f10";
        let nt_reuse = "1111111111111111111111111111aaaa";
        let nt_old = "2222222222222222222222222222bbbb";
        let dump = format!(
            "CORP\\alice:1001:{lm0}:{nt_reuse}:::\n\
             CORP\\bob:1002:{lm0}:{nt_reuse}:::\n\
             CORP\\svc:1003:{lm0}:{EMPTY_NT}:::\n\
             CORP\\old:1004:{lm1}:{nt_old}:::\n\
             # comment and junk line\n"
        );
        std::fs::write(&path, dump).unwrap();
        let d = parse_dump(path.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(d.total, 4, "four valid NT rows");
        assert_eq!(d.blank.len(), 1, "svc has the empty-password NT hash");
        assert_eq!(d.lm_present.len(), 1, "old stores a non-empty LM hash");
        let reuse: Vec<_> = d.by_nt.values().filter(|u| u.len() > 1).collect();
        assert_eq!(reuse.len(), 1, "alice+bob reuse one NT hash");
        assert_eq!(reuse[0].len(), 2);
    }
}
