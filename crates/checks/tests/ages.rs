//! Age-based checks must measure from the real clock, not from a date baked into the source.

use adhammer_checks::registry;
use adhammer_core::object::AdObject;
use adhammer_core::sid::Sid;
use adhammer_core::snapshot::{DomainInfo, Snapshot};
use adhammer_core::Finding;
use adhammer_graph::ControlGraph;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

const TICKS_PER_DAY: i64 = 864_000_000_000;
const UNIX_EPOCH_TICKS: i64 = 116_444_736_000_000_000;

fn days_ago(days: i64) -> String {
    let unix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = UNIX_EPOCH_TICKS + i64::try_from(unix.as_nanos() / 100).unwrap();
    // One hour past the day mark, so the test cannot straddle a day boundary.
    (now - days * TICKS_PER_DAY - TICKS_PER_DAY / 24).to_string()
}

fn object(class: &str, attrs: &[(&str, String)]) -> AdObject {
    let mut a: HashMap<String, Vec<String>> = HashMap::new();
    a.insert("objectClass".into(), vec![class.into()]);
    a.insert("userAccountControl".into(), vec!["512".into()]);
    for (k, v) in attrs {
        a.insert((*k).into(), vec![v.clone()]);
    }
    AdObject {
        dn: "CN=subject,DC=corp,DC=local".into(),
        attrs: a,
        bin: HashMap::new(),
    }
}

const DOMAIN: [u32; 4] = [21, 1, 2, 3];

fn sid(parts: &[u32]) -> Vec<u8> {
    let mut bytes = vec![1, u8::try_from(parts.len()).unwrap(), 0, 0, 0, 0, 0, 5];
    for part in parts {
        bytes.extend(part.to_le_bytes());
    }
    bytes
}

fn with_rid(mut o: AdObject, rid: u32) -> AdObject {
    let full: Vec<u32> = DOMAIN.into_iter().chain([rid]).collect();
    o.bin.insert("objectSid".into(), vec![sid(&full)]);
    o
}

fn run(id: &str, o: AdObject) -> Vec<Finding> {
    let domain = DomainInfo {
        domain_sid: Sid::from_bytes(&sid(&DOMAIN)),
        ..Default::default()
    };
    let snap = Snapshot::new(domain, vec![o]);
    let graph = ControlGraph::build(&snap);
    let check = registry().into_iter().find(|c| c.id() == id).unwrap();
    check.run(&snap, &graph)
}

/// The finding must exist and its evidence must state the true age.
fn assert_age(id: &str, o: AdObject, days: i64) {
    let found = run(id, o);
    assert_eq!(found.len(), 1, "{id} missed an object aged {days} days");
    let evidence = format!("{:?}", found[0].evidence);
    assert!(evidence.contains(&days.to_string()), "{id}: {evidence}");
}

fn assert_quiet(id: &str, o: AdObject) {
    assert!(run(id, o).is_empty(), "{id} fired inside its threshold");
}

#[test]
fn inactive_users() {
    let user = |d| object("user", &[("lastLogonTimestamp", days_ago(d))]);
    assert_age("S-Inactive", user(181), 181);
    assert_quiet("S-Inactive", user(180));
}

#[test]
fn old_passwords() {
    let user = |d| object("user", &[("pwdLastSet", days_ago(d))]);
    assert_age("S-OldPassword", user(731), 731);
    assert_quiet("S-OldPassword", user(730));
}

#[test]
fn stale_computers() {
    let host = |d| object("computer", &[("lastLogonTimestamp", days_ago(d))]);
    assert_age("S-StaleComputers", host(181), 181);
    assert_quiet("S-StaleComputers", host(180));
}

#[test]
fn machine_passwords() {
    let host = |d| object("computer", &[("pwdLastSet", days_ago(d))]);
    assert_age("S-MachinePwAge", host(181), 181);
    assert_quiet("S-MachinePwAge", host(180));
}

#[test]
fn expired_laps() {
    let host = |d| {
        object(
            "computer",
            &[("msLAPS-PasswordExpirationTime", days_ago(d))],
        )
    };
    assert_age("S-LapsExpired", host(5), 5);
    assert_quiet("S-LapsExpired", host(-20));
}

#[test]
fn dormant_privileged() {
    let admin = |d| {
        object(
            "user",
            &[
                ("lastLogonTimestamp", days_ago(d)),
                ("adminCount", "1".into()),
            ],
        )
    };
    assert_age("P-DormantPrivileged", admin(91), 91);
    assert_quiet("P-DormantPrivileged", admin(90));
}

#[test]
fn built_in_administrator_in_use() {
    let admin = |d| with_rid(object("user", &[("lastLogonTimestamp", days_ago(d))]), 500);
    assert_age("P-DefaultAdminActive", admin(10), 10);
    assert_quiet("P-DefaultAdminActive", admin(31));
}

#[test]
fn krbtgt_password() {
    let krbtgt = |d| with_rid(object("user", &[("pwdLastSet", days_ago(d))]), 502);
    assert_age("A-KrbtgtAge", krbtgt(200), 200);
    assert_quiet("A-KrbtgtAge", krbtgt(179));
}

/// `whenCreated` is GeneralizedTime on the wire, unlike the FILETIME attributes above.
#[test]
fn never_logged_on() {
    let user = |created: &str| object("user", &[("whenCreated", created.into())]);
    assert_eq!(run("S-NeverLoggedOn", user("20240324120000.0Z")).len(), 1);
    assert_quiet("S-NeverLoggedOn", user("29991231235959.0Z"));
}
