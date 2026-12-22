//! SCCM / MECM AD privilege audit (1.7.0, NLnet-independent).
//!
//! Passive, read-only. If Configuration Manager is deployed (the
//! `CN=System Management,CN=System,<domain>` container is present), its site
//! servers are effectively Tier-0 — compromise of SCCM means software push to
//! every managed host. This flags two things:
//!   1. SCCM is deployed (context: site servers must be treated as Tier-0).
//!   2. A broad / low-privileged principal holds Write/WriteDacl/WriteOwner/
//!      GenericAll on the System Management container — it can publish rogue
//!      Management Point / site data and take over SCCM clients.
//!
//! The `enum sccm` command already enumerates the footprint; this adds the
//! scored finding. No SCCM lab to live-fire against, so findings are passive
//! (status `observed`).

use super::Check;
use crate::util::is_broad;
use adhammer_core::finding::{mitre, Category, Evidence, Severity};
use adhammer_core::sid::Sid;
use adhammer_core::snapshot::Snapshot;
use adhammer_core::{AdObject, Finding};
use adhammer_graph::ControlGraph;
use windows_sddl::AccessMask;

fn is_system_management(o: &AdObject) -> bool {
    o.dn.to_ascii_lowercase()
        .starts_with("cn=system management,cn=system,")
}

fn dangerous(m: AccessMask) -> bool {
    m.contains(AccessMask::GENERIC_ALL)
        || m.contains(AccessMask::WRITE_DAC)
        || m.contains(AccessMask::WRITE_OWNER)
        || m.contains(AccessMask::GENERIC_WRITE)
}

/// Broad/low-priv principals that must not be able to write the container.
fn broad_writers(o: &AdObject, dsid: Option<&Sid>) -> bool {
    let Some(raw) = o.bin1("nTSecurityDescriptor") else {
        return false;
    };
    let Ok(sd) = windows_sddl::parse(raw) else {
        return false;
    };
    if sd.owner.as_ref().is_some_and(|ow| is_broad(ow, dsid)) {
        return true;
    }
    sd.dacl
        .iter()
        .flat_map(|d| &d.aces)
        .filter(|a| a.is_allow())
        .any(|ace| dangerous(ace.mask) && is_broad(&ace.trustee, dsid))
}

pub struct SccmPrivilege;

impl Check for SccmPrivilege {
    fn id(&self) -> &'static str {
        "P-Sccm"
    }

    fn run(&self, snap: &Snapshot, _g: &ControlGraph) -> Vec<Finding> {
        let mut out = Vec::new();
        let Some(container) = snap
            .iter_class("container")
            .find(|o| is_system_management(o))
        else {
            return out; // SCCM not deployed (no System Management container)
        };

        let mps = snap.iter_class("mSSMSManagementPoint").count();
        let dsid = snap.domain.domain_sid.as_ref();

        // 1. Broad write on the System Management container -> SCCM takeover.
        if broad_writers(container, dsid) {
            out.push(Finding {
                id: "P-SccmContainerWritable".into(),
                title: "SCCM System Management container writable by a broad principal".into(),
                category: Category::PrivilegedAccounts,
                severity: Severity::High,
                mitre: vec![mitre::VALID_ACCOUNTS],
                affected: vec![container.dn.clone()],
                detail: "A broad or low-privileged principal holds Write/WriteDacl/WriteOwner/GenericAll (or ownership) on CN=System Management. It can publish rogue Management Point / site-assignment data that SCCM clients trust, leading to client takeover and, through the site hierarchy, to the SCCM site servers.".into(),
                evidence: vec![Evidence::new(
                    format!("LDAP {}:nTSecurityDescriptor", container.dn),
                    "broad principal holds a dangerous ACE on the System Management container".to_string(),
                )],
                impact: Some("Rogue Management Point / site data pushed to clients leads to SCCM client takeover and site-server compromise (Tier-0).".into()),
                remediation: "Restrict Write/WriteDacl/WriteOwner on CN=System Management to the SCCM site-server machine accounts and Tier-0; remove broad principals.".into(),
                weight_bonus: 0,
                exchange: Vec::new(),
            });
        }

        // 2. Context: SCCM is deployed -> site servers are Tier-0.
        out.push(Finding {
            id: "P-SccmDeployed".into(),
            title: "SCCM / MECM is deployed — site servers are Tier-0".into(),
            category: Category::PrivilegedAccounts,
            severity: Severity::Medium,
            mitre: vec![mitre::VALID_ACCOUNTS],
            affected: vec![format!("{} ({mps} management points)", container.dn)],
            detail: "Configuration Manager publishes a System Management container, so SCCM is in use. SCCM site servers can deploy software to every managed host, so a site-server (or Network Access Account) compromise is a domain-wide event. Treat site servers as Tier-0 and audit the NAA and site-server rights.".into(),
            evidence: vec![Evidence::new(
                format!("LDAP {}", container.dn),
                format!("System Management container present; {mps} mSSMSManagementPoint object(s)"),
            )],
            impact: Some("An attacker who reaches an SCCM site server, or recovers the Network Access Account, can push code to every managed host.".into()),
            remediation: "Tier-0 the site servers; use an enhanced-HTTP / PKI client-auth site (not the legacy NAA); monitor the System Management container ACL.".into(),
            weight_bonus: 0,
            exchange: Vec::new(),
        });

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adhammer_core::snapshot::DomainInfo;
    use std::collections::HashMap;

    fn authuser_writedac_sd() -> Vec<u8> {
        // Trustee S-1-5-11 (Authenticated Users): rev=1, count=1, authority=5, subauth[0]=11.
        let sid: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0];
        let mut ace = vec![0x00u8, 0x00]; // ACCESS_ALLOWED_ACE
        let ace_size = (4 + 4 + sid.len()) as u16;
        ace.extend_from_slice(&ace_size.to_le_bytes());
        ace.extend_from_slice(&0x0004_0000u32.to_le_bytes()); // WRITE_DAC
        ace.extend_from_slice(&sid);
        let mut dacl = vec![0x02u8, 0x00];
        let dacl_size = (8 + ace.len()) as u16;
        dacl.extend_from_slice(&dacl_size.to_le_bytes());
        dacl.extend_from_slice(&1u16.to_le_bytes());
        dacl.extend_from_slice(&0u16.to_le_bytes());
        dacl.extend_from_slice(&ace);
        let mut sd = vec![1u8, 0];
        sd.extend_from_slice(&0x8004u16.to_le_bytes());
        sd.extend_from_slice(&0u32.to_le_bytes());
        sd.extend_from_slice(&0u32.to_le_bytes());
        sd.extend_from_slice(&0u32.to_le_bytes());
        sd.extend_from_slice(&20u32.to_le_bytes());
        sd.extend_from_slice(&dacl);
        sd
    }

    fn container(sd: Option<Vec<u8>>) -> AdObject {
        let mut attrs: HashMap<String, Vec<String>> = HashMap::new();
        attrs.insert("objectClass".into(), vec!["container".into()]);
        let mut bin: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
        if let Some(sd) = sd {
            bin.insert("nTSecurityDescriptor".into(), vec![sd]);
        }
        AdObject {
            dn: "CN=System Management,CN=System,DC=corp,DC=local".into(),
            attrs,
            bin,
        }
    }

    #[test]
    fn deployed_and_writable_both_fire() {
        let snap = Snapshot::new(
            DomainInfo {
                domain_dn: "DC=corp,DC=local".into(),
                ..Default::default()
            },
            vec![container(Some(authuser_writedac_sd()))],
        );
        let g = ControlGraph::build(&snap);
        let f = SccmPrivilege.run(&snap, &g);
        assert!(
            f.iter().any(|x| x.id == "P-SccmDeployed"),
            "deployed context"
        );
        assert!(
            f.iter().any(|x| x.id == "P-SccmContainerWritable"),
            "writable container, got {:?}",
            f.iter().map(|x| &x.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn not_deployed_is_silent() {
        let snap = Snapshot::new(DomainInfo::default(), vec![]);
        let g = ControlGraph::build(&snap);
        assert!(SccmPrivilege.run(&snap, &g).is_empty());
    }
}
