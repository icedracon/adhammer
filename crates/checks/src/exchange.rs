//! On-prem Exchange privilege audit (1.7.0, NLnet-independent).
//!
//! Passive, read-only. Identifies the well-known high-privilege Exchange
//! security groups, reports their membership, and flags "PrivExchange": an
//! Exchange group that holds WriteDACL / WriteOwner / GenericAll / GenericWrite
//! on the domain head, from which any member can grant itself DS-Replication
//! rights and run DCSync.
//!
//! There is no Exchange lab to live-fire against, so these are evidence-backed
//! passive findings (status `observed`), never live-validated.

use super::Check;
use adhammer_core::finding::{mitre, Category, Evidence, Severity};
use adhammer_core::sid::Sid;
use adhammer_core::snapshot::Snapshot;
use adhammer_core::{AdObject, Finding};
use adhammer_graph::ControlGraph;
use windows_sddl::AccessMask;

/// Well-known on-prem Exchange security groups, lowercased for comparison.
const EXCHANGE_GROUPS: &[&str] = &[
    "organization management",
    "exchange windows permissions",
    "exchange trusted subsystem",
    "exchange servers",
    "exchange enterprise servers",
];

fn exchange_name(o: &AdObject) -> Option<String> {
    let cn = o.one("cn").or_else(|| o.one("sAMAccountName"))?;
    EXCHANGE_GROUPS
        .contains(&cn.to_ascii_lowercase().as_str())
        .then(|| cn.to_string())
}

fn dangerous(m: AccessMask) -> bool {
    m.contains(AccessMask::GENERIC_ALL)
        || m.contains(AccessMask::WRITE_DAC)
        || m.contains(AccessMask::WRITE_OWNER)
        || m.contains(AccessMask::GENERIC_WRITE)
}

pub struct ExchangePrivilege;

impl Check for ExchangePrivilege {
    fn id(&self) -> &'static str {
        "P-Exchange"
    }

    fn run(&self, snap: &Snapshot, _g: &ControlGraph) -> Vec<Finding> {
        let mut out = Vec::new();

        let mut exch: Vec<(String, &AdObject, Option<Sid>)> = Vec::new();
        for g in snap.iter_class("group") {
            if let Some(name) = exchange_name(g) {
                let sid = g.bin1("objectSid").and_then(Sid::from_bytes);
                exch.push((name, g, sid));
            }
        }
        if exch.is_empty() {
            return out; // no on-prem Exchange schema in this snapshot
        }

        // 1. Membership of the high-privilege Exchange groups.
        let mut mem: Vec<String> = Vec::new();
        let mut mem_ev: Vec<Evidence> = Vec::new();
        for (name, g, _) in &exch {
            let members = g.all("member");
            if members.is_empty() {
                continue;
            }
            mem.push(format!("{name} ({} members)", members.len()));
            mem_ev.push(Evidence::new(
                format!("LDAP {}:member", g.dn),
                format!("{} direct members", members.len()),
            ));
        }
        if !mem.is_empty() {
            out.push(Finding {
                id: "P-ExchangePrivGroup".into(),
                title: "On-prem Exchange high-privilege groups are populated".into(),
                category: Category::PrivilegedAccounts,
                severity: Severity::Medium,
                mitre: vec![mitre::VALID_ACCOUNTS],
                affected: mem,
                detail: "Organization Management, Exchange Windows Permissions and Exchange Trusted Subsystem are Tier-0-adjacent: through Exchange's historical AD permissions a member can often reach domain compromise. These groups are frequently unmonitored.".into(),
                evidence: mem_ev,
                impact: Some("A member of these groups is within reach of Domain Admin via the Exchange permission model (for example PrivExchange / WriteDACL-to-DCSync).".into()),
                remediation: "Treat these as Tier-0: minimise membership, apply Microsoft's Exchange split-permissions model, and monitor changes.".into(),
                weight_bonus: 0,
                exchange: Vec::new(),
            });
        }

        // 2. PrivExchange: an Exchange group holds a dangerous ACE on the domain head.
        let exch_sids: Vec<(&String, &Sid)> = exch
            .iter()
            .filter_map(|(n, _, s)| s.as_ref().map(|s| (n, s)))
            .collect();
        if let Some(dom) = snap.by_dn(&snap.domain.domain_dn) {
            if let Some(raw) = dom.bin1("nTSecurityDescriptor") {
                if let Ok(sd) = windows_sddl::parse(raw) {
                    let mut hits: Vec<String> = Vec::new();
                    let mut ev: Vec<Evidence> = Vec::new();
                    for ace in sd
                        .dacl
                        .iter()
                        .flat_map(|d| &d.aces)
                        .filter(|a| a.is_allow())
                    {
                        if !dangerous(ace.mask) {
                            continue;
                        }
                        if let Some((name, _)) = exch_sids.iter().find(|(_, s)| **s == ace.trustee)
                        {
                            hits.push((*name).clone());
                            ev.push(Evidence::new(
                                format!("LDAP {}:nTSecurityDescriptor", snap.domain.domain_dn),
                                format!("{name} holds Write/WriteDacl/WriteOwner/GenericAll on the domain head"),
                            ));
                        }
                    }
                    if !hits.is_empty() {
                        hits.sort();
                        hits.dedup();
                        out.push(Finding {
                            id: "P-ExchangeDomainWrite".into(),
                            title: "PrivExchange: an Exchange group can write the domain head (DCSync)".into(),
                            category: Category::PrivilegedAccounts,
                            severity: Severity::High,
                            mitre: vec![mitre::DCSYNC],
                            affected: hits,
                            detail: "An Exchange security group holds WriteDACL/WriteOwner/GenericAll/GenericWrite on the domain object. A member can rewrite the domain DACL to grant itself the DS-Replication rights and run DCSync — the classic PrivExchange escalation.".into(),
                            evidence: ev,
                            impact: Some("A member of the Exchange group grants itself DCSync and dumps every credential in the domain, including krbtgt.".into()),
                            remediation: "Remove the Exchange group's write access to the domain head; apply Microsoft's Exchange split/shared-permissions hardening and reset the domain DACL to the AdminSDHolder template.".into(),
                            weight_bonus: 0,
                            exchange: Vec::new(),
                        });
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adhammer_core::snapshot::DomainInfo;
    use std::collections::HashMap;

    // S-1-5-21-1-2-3-1101 in on-wire bytes (rev, count, 6-byte BE authority, LE subauths).
    fn group_sid_bytes() -> Vec<u8> {
        let mut b = vec![1u8, 5, 0, 0, 0, 0, 0, 5];
        for sub in [21u32, 1, 2, 3, 1101] {
            b.extend_from_slice(&sub.to_le_bytes());
        }
        b
    }

    // A self-relative SD whose DACL grants WRITE_DAC (0x00040000) to `sid`.
    fn domain_sd_writedac(sid: &[u8]) -> Vec<u8> {
        let mut ace = vec![0x00u8, 0x00]; // ACCESS_ALLOWED_ACE, no flags
        let ace_size = (4 + 4 + sid.len()) as u16;
        ace.extend_from_slice(&ace_size.to_le_bytes());
        ace.extend_from_slice(&0x0004_0000u32.to_le_bytes()); // WRITE_DAC
        ace.extend_from_slice(sid);

        let mut dacl = vec![0x02u8, 0x00]; // ACL_REVISION
        let dacl_size = (8 + ace.len()) as u16;
        dacl.extend_from_slice(&dacl_size.to_le_bytes());
        dacl.extend_from_slice(&1u16.to_le_bytes()); // AceCount
        dacl.extend_from_slice(&0u16.to_le_bytes()); // Sbz2
        dacl.extend_from_slice(&ace);

        let mut sd = vec![1u8, 0];
        sd.extend_from_slice(&0x8004u16.to_le_bytes()); // SELF_RELATIVE | DACL_PRESENT
        sd.extend_from_slice(&0u32.to_le_bytes());
        sd.extend_from_slice(&0u32.to_le_bytes());
        sd.extend_from_slice(&0u32.to_le_bytes());
        sd.extend_from_slice(&20u32.to_le_bytes()); // dacl offset
        sd.extend_from_slice(&dacl);
        sd
    }

    fn group(cn: &str, sid: Vec<u8>, members: &[&str]) -> AdObject {
        let mut attrs: HashMap<String, Vec<String>> = HashMap::new();
        attrs.insert("objectClass".into(), vec!["group".into()]);
        attrs.insert("cn".into(), vec![cn.into()]);
        attrs.insert(
            "member".into(),
            members.iter().map(|m| m.to_string()).collect(),
        );
        let mut bin: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
        bin.insert("objectSid".into(), vec![sid]);
        AdObject {
            dn: format!("CN={cn},OU=Microsoft Exchange Security Groups,DC=corp,DC=local"),
            attrs,
            bin,
        }
    }

    fn domain_head(sd: Vec<u8>) -> AdObject {
        let mut attrs: HashMap<String, Vec<String>> = HashMap::new();
        attrs.insert("objectClass".into(), vec!["domainDNS".into()]);
        let mut bin: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
        bin.insert("nTSecurityDescriptor".into(), vec![sd]);
        AdObject {
            dn: "DC=corp,DC=local".into(),
            attrs,
            bin,
        }
    }

    #[test]
    fn membership_and_privexchange_fire() {
        let sid = group_sid_bytes();
        let snap = Snapshot::new(
            DomainInfo {
                domain_dn: "DC=corp,DC=local".into(),
                ..Default::default()
            },
            vec![
                group(
                    "Exchange Windows Permissions",
                    sid.clone(),
                    &["CN=svc,DC=corp,DC=local"],
                ),
                group(
                    "Organization Management",
                    group_sid_bytes(),
                    &["CN=adm,DC=corp,DC=local"],
                ),
                domain_head(domain_sd_writedac(&sid)),
            ],
        );
        let g = ControlGraph::build(&snap);
        let f = ExchangePrivilege.run(&snap, &g);
        assert!(
            f.iter().any(|x| x.id == "P-ExchangePrivGroup"),
            "membership finding"
        );
        assert!(
            f.iter().any(|x| x.id == "P-ExchangeDomainWrite"),
            "PrivExchange WriteDACL-on-domain finding, got {:?}",
            f.iter().map(|x| &x.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn no_exchange_no_findings() {
        let snap = Snapshot::new(DomainInfo::default(), vec![]);
        let g = ControlGraph::build(&snap);
        assert!(ExchangePrivilege.run(&snap, &g).is_empty());
    }
}
