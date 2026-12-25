//! Rights held on the domain object itself. That is where DCSync is granted, so a principal
//! holding them is a route to every secret in the domain without touching a Tier-0 group.

use adhammer_core::sid::Sid;
use adhammer_core::snapshot::{DomainInfo, Snapshot};
use adhammer_core::AdObject;
use adhammer_graph::{AttackPath, ControlGraph};
use std::collections::HashMap;
use windows_sddl::sid::Guid;

const DOMAIN: &str = "S-1-5-21-1000000000-2000000000-3000000000";
const DOMAIN_DN: &str = "DC=corp,DC=local";
const FOREST_ROOT: &str = "S-1-5-21-7-8-9";

const GENERIC_ALL: u32 = 0x1000_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const CONTROL_ACCESS: u32 = 0x0000_0100;
const WRITE_PROP: u32 = 0x0000_0020;

const GET_CHANGES: &str = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
const GET_CHANGES_ALL: &str = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";
const FORCE_CHANGE_PASSWORD: &str = "00299570-246d-11d0-a768-00aa006e0529";
/// Public schema GUID of `msDS-KeyCredentialLink`, the same in every directory.
const KCL_ATTRIBUTE: &str = "5b47d60f-6090-40b2-9f37-2a4de88f3063";

const CONTAINER_INHERIT: u8 = 0x02;
const INHERIT_ONLY: u8 = 0x08;

struct AceSpec {
    trustee: String,
    mask: u32,
    right: Option<&'static str>,
    flags: u8,
}

fn ace(trustee: &str, mask: u32, right: Option<&'static str>) -> AceSpec {
    AceSpec {
        trustee: trustee.into(),
        mask,
        right,
        flags: 0,
    }
}

fn sid(s: &str) -> Sid {
    Sid::parse(s).expect("test SID parses")
}

fn user(rid: u32) -> String {
    format!("{DOMAIN}-{rid}")
}

/// A self-relative security descriptor with the given owner and allow ACEs.
fn descriptor(owner: &str, aces: &[AceSpec]) -> Vec<u8> {
    let mut body = Vec::new();
    for a in aces {
        let trustee = sid(&a.trustee).to_bytes();
        let object_size = if a.right.is_some() { 4 + 16 } else { 0 };
        let size = (4 + 4 + object_size + trustee.len()) as u16;
        body.push(if a.right.is_some() { 0x05 } else { 0x00 });
        body.push(a.flags);
        body.extend_from_slice(&size.to_le_bytes());
        body.extend_from_slice(&a.mask.to_le_bytes());
        if let Some(right) = a.right {
            body.extend_from_slice(&1u32.to_le_bytes()); // ACE_OBJECT_TYPE_PRESENT
            body.extend_from_slice(&Guid::parse(right).expect("test GUID parses").0);
        }
        body.extend_from_slice(&trustee);
    }

    let owner = sid(owner).to_bytes();
    let group_off = 20 + owner.len() as u32;
    let dacl_off = group_off + owner.len() as u32;
    let mut sd = vec![1u8, 0];
    sd.extend_from_slice(&0x8004u16.to_le_bytes()); // SE_SELF_RELATIVE | SE_DACL_PRESENT
    sd.extend_from_slice(&20u32.to_le_bytes());
    sd.extend_from_slice(&group_off.to_le_bytes());
    sd.extend_from_slice(&0u32.to_le_bytes());
    sd.extend_from_slice(&dacl_off.to_le_bytes());
    sd.extend_from_slice(&owner);
    sd.extend_from_slice(&owner);
    sd.extend_from_slice(&[0x04, 0x00]); // ACL_REVISION_DS
    sd.extend_from_slice(&((8 + body.len()) as u16).to_le_bytes());
    sd.extend_from_slice(&(aces.len() as u16).to_le_bytes());
    sd.extend_from_slice(&0u16.to_le_bytes());
    sd.extend_from_slice(&body);
    sd
}

fn obj(dn: &str, sid_str: &str, class: &str, attrs: &[(&str, &str)]) -> AdObject {
    let mut a: HashMap<String, Vec<String>> = HashMap::new();
    a.insert("objectClass".into(), vec![class.into()]);
    for (k, v) in attrs {
        a.entry((*k).into()).or_default().push((*v).into());
    }
    let mut bin = HashMap::new();
    bin.insert("objectSid".to_string(), vec![sid(sid_str).to_bytes()]);
    AdObject {
        dn: dn.into(),
        attrs: a,
        bin,
    }
}

fn paths_with(owner: &str, aces: &[AceSpec], extra: Vec<AdObject>) -> Vec<AttackPath> {
    let mut head = obj(DOMAIN_DN, DOMAIN, "domainDNS", &[]);
    head.bin
        .insert("nTSecurityDescriptor".into(), vec![descriptor(owner, aces)]);
    let bob = obj(
        "CN=bob,DC=corp,DC=local",
        &user(1105),
        "user",
        &[("sAMAccountName", "bob")],
    );
    let mut objects = vec![head, bob];
    objects.extend(extra);
    let info = DomainInfo {
        domain_dn: DOMAIN_DN.into(),
        domain_sid: Some(sid(DOMAIN)),
        ..Default::default()
    };
    ControlGraph::build(&Snapshot::new(info, objects)).paths_to_tier0()
}

fn paths(aces: &[AceSpec]) -> Vec<AttackPath> {
    paths_with("S-1-5-32-544", aces, vec![])
}

#[test]
fn every_right_that_leads_to_dcsync_is_a_direct_path() {
    for (name, mask, right) in [
        ("GenericAll", GENERIC_ALL, None),
        ("WriteDacl", WRITE_DAC, None),
        ("WriteOwner", WRITE_OWNER, None),
        ("AllExtendedRights", CONTROL_ACCESS, None),
        ("DcsyncGetChangesAll", CONTROL_ACCESS, Some(GET_CHANGES_ALL)),
    ] {
        let found = paths(&[ace(&user(1105), mask, right)]);
        assert_eq!(found.len(), 1, "{name}: {found:?}");
        let p = &found[0];
        assert_eq!(p.principal, "bob", "{name}");
        assert_eq!(p.target, DOMAIN_DN, "{name}");
        assert_eq!(p.steps[0].edge, name);
        assert!(p.cost <= 1, "{name} cost {}", p.cost);
    }
}

#[test]
fn an_ordinary_owner_of_the_domain_object_is_a_direct_path() {
    let found = paths_with(&user(1105), &[], vec![]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].steps[0].edge, "Owns");
}

#[test]
fn members_of_a_nested_group_that_can_dcsync_are_listed_too() {
    let group = |name: &str, rid, parent: Option<&str>| {
        let mut attrs = vec![("sAMAccountName", name)];
        attrs.extend(parent.map(|p| ("memberOf", p)));
        obj(
            &format!("CN={name},DC=corp,DC=local"),
            &user(rid),
            "group",
            &attrs,
        )
    };
    let eve = obj(
        "CN=eve,DC=corp,DC=local",
        &user(1106),
        "user",
        &[
            ("sAMAccountName", "eve"),
            ("memberOf", "CN=inner,DC=corp,DC=local"),
        ],
    );
    let found = paths_with(
        "S-1-5-32-544",
        &[ace(&user(1200), CONTROL_ACCESS, Some(GET_CHANGES_ALL))],
        vec![
            group("sync", 1200, None),
            group("inner", 1201, Some("CN=sync,DC=corp,DC=local")),
            eve,
        ],
    );
    let eve = found.iter().find(|p| p.principal == "eve").expect("eve");
    let hops: Vec<&str> = eve.steps.iter().map(|s| s.edge).collect();
    assert_eq!(hops, ["MemberOf", "MemberOf", "DcsyncGetChangesAll"]);
    assert!(eve.cost <= 1, "P-DcsyncPath reports cost 0 and 1 only");
}

/// Broad principals are dropped elsewhere as noise, but on the domain object they are the
/// worst case: every account can replicate every secret.
#[test]
fn everyone_and_builtin_users_are_reported() {
    for trustee in ["S-1-1-0", "S-1-5-11", "S-1-5-32-545"] {
        let found = paths(&[ace(trustee, CONTROL_ACCESS, Some(GET_CHANGES_ALL))]);
        assert_eq!(found.len(), 1, "{trustee}: {found:?}");
    }
}

/// These rights are normal on a healthy domain object or do not lead to DCSync. Get-Changes
/// alone carries no secrets, and a default domain grants Key Admins the key-credential write.
#[test]
fn rights_that_do_not_lead_to_dcsync_are_not_paths() {
    for (name, mask, right) in [
        ("Get-Changes only", CONTROL_ACCESS, Some(GET_CHANGES)),
        (
            "password reset",
            CONTROL_ACCESS,
            Some(FORCE_CHANGE_PASSWORD),
        ),
        ("key credential", WRITE_PROP, Some(KCL_ATTRIBUTE)),
    ] {
        let found = paths(&[ace(&user(1105), mask, right)]);
        assert!(found.is_empty(), "{name}: {found:?}");
    }
}

/// An inherit-only ACE applies to child objects, never to the object that carries it.
#[test]
fn inherit_only_aces_do_not_count_for_the_domain_object() {
    let mut a = ace(&user(1105), GENERIC_ALL, None);
    a.flags = CONTAINER_INHERIT | INHERIT_ONLY;
    assert!(paths(&[a]).is_empty());

    let mut a = ace(&user(1105), GENERIC_ALL, None);
    a.flags = CONTAINER_INHERIT;
    assert_eq!(paths(&[a]).len(), 1);
}

/// The holders a clean domain has. Reporting them would tell an admin to break the domain.
#[test]
fn default_holders_are_not_reported() {
    let group = |name: &str, rid| {
        obj(
            &format!("CN={name},DC=corp,DC=local"),
            &user(rid),
            "group",
            &[("sAMAccountName", name)],
        )
    };
    let found = paths_with(
        "S-1-5-32-544",
        &[
            ace("S-1-5-18", GENERIC_ALL, None),
            ace("S-1-5-32-544", GENERIC_ALL, None),
            ace(&user(512), GENERIC_ALL, None),
            ace(&user(519), GENERIC_ALL, None),
            ace(&user(516), CONTROL_ACCESS, Some(GET_CHANGES_ALL)),
            ace("S-1-5-9", CONTROL_ACCESS, Some(GET_CHANGES)),
        ],
        vec![
            group("Domain Admins", 512),
            group("Domain Controllers", 516),
            group("Enterprise Admins", 519),
        ],
    );
    assert!(found.is_empty(), "{found:?}");
}

/// In a child domain, Enterprise Admins carry the forest root's SID and are not in the snapshot.
/// In the forest root, a foreign RID 519 belongs to another forest and must be reported.
#[test]
fn enterprise_admins_of_the_forest_root_are_expected_only_in_a_child_domain() {
    let foreign_ea = format!("{FOREST_ROOT}-519");
    let grant = || [ace(&foreign_ea, GENERIC_ALL, None)];
    assert!(paths(&grant()).is_empty());

    let own_ea = obj(
        "CN=Enterprise Admins,DC=corp,DC=local",
        &user(519),
        "group",
        &[],
    );
    assert_eq!(paths_with("S-1-5-32-544", &grant(), vec![own_ea]).len(), 1);
}

/// The generic command for GenericAll writes RBCD on the target, which means nothing on a
/// domain object. Rights that need a DACL change first have no command yet.
#[test]
fn commands_fit_the_domain_object() {
    for (mask, right, dcsync) in [
        (GENERIC_ALL, None, true),
        (CONTROL_ACCESS, None, true),
        (CONTROL_ACCESS, Some(GET_CHANGES_ALL), true),
        (WRITE_DAC, None, false),
        (WRITE_OWNER, None, false),
    ] {
        let found = paths(&[ace(&user(1105), mask, right)]);
        let command = found[0].steps[0].command.as_deref();
        match command {
            Some(c) => assert!(dcsync && c.contains("attack dcsync"), "{mask:#x}: {c}"),
            None => assert!(!dcsync, "{mask:#x} has no command"),
        }
    }
}

/// SYSTEM and the forest root's Enterprise Admins hold full control on every protected object.
/// Listing them as attack paths would invite an admin to remove an ACE the domain needs.
#[test]
fn default_holders_are_not_reported_on_tier0_groups() {
    let mut da = obj(
        "CN=Domain Admins,DC=corp,DC=local",
        &user(512),
        "group",
        &[("sAMAccountName", "Domain Admins")],
    );
    da.bin.insert(
        "nTSecurityDescriptor".into(),
        vec![descriptor(
            "S-1-5-32-544",
            &[
                ace("S-1-5-18", GENERIC_ALL, None),
                ace(&format!("{FOREST_ROOT}-519"), GENERIC_ALL, None),
                ace(&user(1105), GENERIC_ALL, None),
            ],
        )],
    );
    let found = paths_with("S-1-5-32-544", &[], vec![da]);
    let who: Vec<&str> = found.iter().map(|p| p.principal.as_str()).collect();
    assert_eq!(who, ["bob"]);
}
