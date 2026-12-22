//! ESC8 — AD CS web-enrollment EPA probe (NLnet milestone 3, opt-in active).
//!
//! ESC8 relays a coerced machine's NTLM to the CA's HTTP(S) web enrollment and
//! enrolls a client-auth certificate. Extended Protection for Authentication
//! (channel binding) defeats the relay, but EPA enforcement is a server-side
//! decision that is NOT visible over LDAP — so this is an *active* check, kept
//! out of the passive audit and run only when the operator asks.
//!
//! Detection without relaying: authenticate once over HTTPS with the operator's
//! own credentials and WITHOUT a channel-binding token. If the CA accepts it,
//! EPA is not enforced and the endpoint is relay-vulnerable; if it rejects a
//! request that valid credentials should satisfy, EPA is doing its job.

use crate::attacks::adcs_relay::{parse_ntlm_challenge, HttpsClient};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ntlmssp::Ntlm;

#[derive(clap::Args, Debug)]
pub(crate) struct Esc8Args {
    /// CA web-enrollment host (e.g. `ca.corp.local`).
    #[arg(long)]
    pub host: String,
    /// HTTPS port of the web-enrollment endpoint.
    #[arg(long, default_value_t = 443)]
    pub port: u16,
    /// Request path to probe.
    #[arg(long, default_value = "/certsrv/")]
    pub path: String,
    /// Accept any TLS certificate — AD CS web endpoints are frequently self-signed.
    #[arg(long, default_value_t = true)]
    pub insecure: bool,
    /// Domain for the optional authenticated EPA test.
    #[arg(long)]
    pub domain: Option<String>,
    /// Username for the optional authenticated EPA test.
    #[arg(long)]
    pub user: Option<String>,
    /// Password (`env:VAR` / `@file:PATH` supported) for the EPA test.
    #[arg(long)]
    pub password: Option<String>,
}

pub(crate) async fn probe(a: Esc8Args) -> Result<()> {
    crate::ui::header("AD CS ESC8 — web-enrollment EPA probe");
    println!(
        "target: https://{}:{}{}  (read-only, authenticates only as the supplied account)",
        a.host, a.port, a.path
    );

    // 1. Unauthenticated GET — is web enrollment here, and does it offer NTLM?
    let mut c = HttpsClient::connect(&a.host, a.port, a.insecure)
        .await
        .with_context(|| format!("connect https://{}:{}", a.host, a.port))?;
    let r = c.send("GET", &a.path, &[], &[]).await?;
    let www = r.header("WWW-Authenticate").unwrap_or("").to_string();
    let lower = www.to_ascii_lowercase();
    let offers_ntlm = lower.contains("ntlm") || lower.contains("negotiate");
    println!(
        "  HTTP {} ; WWW-Authenticate: {}",
        r.status,
        if www.is_empty() { "(none)" } else { &www }
    );
    if !offers_ntlm {
        println!("  no NTLM/Negotiate challenge — ESC8 web-enrollment relay does not apply on this path.");
        return Ok(());
    }
    println!("  web enrollment present and offers NTLM/Negotiate — a relay target.");

    // 2. Need credentials to test EPA (channel binding) without relaying.
    let (Some(domain), Some(user), Some(pw_arg)) =
        (a.domain.as_ref(), a.user.as_ref(), a.password.as_ref())
    else {
        println!("  EPA (channel-binding) enforcement is server-side and cannot be read remotely.");
        println!("  verdict: ESC8 SURFACE present over HTTPS (Validation-owed).");
        println!("  re-run with --domain --user --password to test whether EPA is enforced.");
        return Ok(());
    };
    let pw = crate::resolve_secret(pw_arg, "ADHAMMER_PASSWORD")?;

    // Fresh connection: an NTLM exchange is bound to one keep-alive connection.
    let mut c = HttpsClient::connect(&a.host, a.port, a.insecure).await?;
    let ntlm = Ntlm::new_sealed();
    let auth1 = format!("NTLM {}", STANDARD.encode(ntlm.negotiate()));
    let r1 = c
        .send("GET", &a.path, &[("Authorization", &auth1)], &[])
        .await?;
    if r1.status != 401 {
        bail!(
            "expected 401 with an NTLM type-2 challenge, got HTTP {}",
            r1.status
        );
    }
    let challenge = parse_ntlm_challenge(r1.header("WWW-Authenticate").unwrap_or(""))
        .context("401 carried no NTLM type-2 challenge")?;
    let (type3, _key) = ntlm
        .authenticate(&challenge, domain, user, pw.expose_secret(), "adhammer")
        .map_err(|e| anyhow!("NTLM authenticate: {e}"))?;
    let auth3 = format!("NTLM {}", STANDARD.encode(&type3));
    let r3 = c
        .send("GET", &a.path, &[("Authorization", &auth3)], &[])
        .await?;

    // 3. Verdict. No channel-binding token was sent; the CA's response tells us
    //    whether it requires one.
    println!();
    match r3.status {
        200..=299 => {
            println!(
                "  NTLM auth WITHOUT channel binding was ACCEPTED (HTTP {}).",
                r3.status
            );
            println!("  verdict: EPA is NOT enforced — ESC8 relay-vulnerable (HIGH).");
            println!("  fix: enforce Extended Protection for Authentication (channel binding) on the certsrv/CES site, require HTTPS, or disable web enrollment.");
        }
        401 | 403 => {
            println!(
                "  NTLM auth without channel binding was REJECTED (HTTP {}).",
                r3.status
            );
            println!("  verdict: EPA appears enforced — not relay-vulnerable (confirm the credentials are valid, since wrong creds also fail here).");
        }
        s => println!(
            "  unexpected HTTP {s} after the type-3 — inconclusive; check the endpoint manually."
        ),
    }
    Ok(())
}
