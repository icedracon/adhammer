pub(super) fn title(id: &str) -> Option<&'static str> {
    let id = id.strip_suffix("-ms-crtd").unwrap_or(id);
    TITLES
        .iter()
        .find(|(key, _)| *key == id)
        .map(|(_, value)| *value)
}

const TITLES: &[(&str, &str)] = &[
    (
        "A-AdcsCa",
        "Renew CA certificates and secure web enrollment",
    ),
    ("A-AdcsEsc", "Limit who can use certificate templates"),
    (
        "A-AdminSdExclusion",
        "Restore SDProp protection for operator groups",
    ),
    ("A-AnonLdap", "Require apps to authenticate to LDAP"),
    (
        "A-BadSuccessor",
        "Patch Server 2025 DCs and narrow dMSA rights",
    ),
    ("A-CaExpiry", "Renew and publish the CA certificate"),
    ("A-CaWeakSig", "Sign issuing CA certificates with SHA-256"),
    (
        "A-CleartextSecret",
        "Rotate passwords exposed in LDAP attributes",
    ),
    ("A-DesOnly", "Replace DES with AES for Kerberos"),
    (
        "A-DomainReversiblePwd",
        "End reversible storage in domain password policy",
    ),
    (
        "A-DsHeuristics",
        "Reset only the flagged dSHeuristics character",
    ),
    ("A-Esc1", "Limit who can supply certificate subjects"),
    ("A-Esc10", "Require strong certificate mappings on DCs"),
    (
        "A-Esc11",
        "Require encrypted RPC for certificate enrollment",
    ),
    ("A-Esc12", "Restrict YubiHSM key access to the CA service"),
    ("A-Esc13", "Limit enrollment for policies linked to groups"),
    ("A-Esc14", "Replace weak certificate mappings"),
    ("A-Esc15", "Patch CAs and replace the version 1 template"),
    ("A-Esc16", "Restore the SID extension at the CA"),
    ("A-Esc17", "Limit who can supply TLS certificate names"),
    ("A-Esc2", "Restrict certificate uses and enrollment"),
    ("A-Esc3", "Limit who can enroll on behalf of others"),
    ("A-Esc4", "Limit certificate template edits to Tier-0"),
    ("A-Esc5", "Restrict changes to CA objects in AD"),
    ("A-Esc6", "Stop accepting SANs as request attributes"),
    ("A-Esc7", "Limit CA management to Tier-0 groups"),
    ("A-Esc8", "Secure web enrollment or retire it if unused"),
    ("A-Esc9", "Restore the SID extension on the template"),
    (
        "A-FunctionalLevel",
        "Raise domain and forest functional levels",
    ),
    ("A-GppPassword", "Rotate passwords exposed in Group Policy"),
    ("A-GuestEnabled", "Turn off the built-in Guest account"),
    ("A-KrbtgtAge", "Reset the krbtgt password in two stages"),
    (
        "A-LdapSigning",
        "Require LDAP signing on domain controllers",
    ),
    (
        "A-LmHashStored",
        "Stop storing LM hashes and rotate passwords",
    ),
    (
        "A-MachineAccountQuota",
        "Stop ordinary users from joining computers",
    ),
    (
        "A-NetlogonSeal",
        "Update DCs and clients for Netlogon sealing",
    ),
    (
        "A-NtAuthForeign",
        "Keep only needed CA certificates in NTAuth",
    ),
    ("A-NtlmV1", "Block LM and NTLMv1 logons"),
    ("A-NtlmWeak", "Require NTLMv2 for NTLM logons"),
    (
        "A-PasswordInDescription",
        "Rotate passwords found in descriptions or notes",
    ),
    (
        "A-PasswordPolicy",
        "Strengthen domain password and lockout rules",
    ),
    ("A-PreWin2000", "Limit Pre-Windows 2000 Compatible Access"),
    (
        "A-PrivPwdNeverExpires",
        "Restore password expiry for privileged accounts",
    ),
    ("A-ProtectedUsers", "Add human admins to Protected Users"),
    ("A-Rc4Kerberos", "Move service accounts from RC4 to AES"),
    (
        "A-ReversibleEncryption",
        "End reversible password storage on this account",
    ),
    ("A-SmbSigning", "Require SMB signing on servers"),
    (
        "A-WeakCertKeySize",
        "Require certificate keys of at least 2048 bits",
    ),
    ("A-WeakFgpp", "Strengthen the fine-grained password policy"),
    ("F-OpenPorts", "Limit open ports to networks that need them"),
    ("F-RootDSE", "Block anonymous LDAP reads beyond RootDSE"),
    ("F-SmbSigning", "Require servers to sign SMB traffic"),
    ("P-AdminDelegatable", "Block delegation of admin accounts"),
    (
        "P-AdminNotProtected",
        "Add human Tier-0 accounts to Protected Users",
    ),
    ("P-AsrepRoast", "Require Kerberos pre-authentication"),
    (
        "P-BroadInTier0",
        "End blanket access through the Tier-0 group",
    ),
    (
        "P-ComputerInPriv",
        "Replace Tier-0 membership with delegated rights",
    ),
    (
        "P-ConstrainedDelegation",
        "Narrow delegation to required services",
    ),
    ("P-ConstrainedToDc", "Stop delegation to services on DCs"),
    (
        "P-DcsyncPath",
        "Limit who can control Tier-0 or replicate AD",
    ),
    (
        "P-DefaultAdminActive",
        "Reserve the built-in Administrator for recovery",
    ),
    (
        "P-DormantPrivileged",
        "Retire privileged accounts no longer needed",
    ),
    (
        "P-Exchange",
        "Narrow Exchange group access and domain rights",
    ),
    (
        "P-ExchangeDomainWrite",
        "Limit Exchange write access to the domain",
    ),
    (
        "P-ExchangePrivGroup",
        "Narrow privileged Exchange group membership",
    ),
    (
        "P-ForeignInPriv",
        "Replace foreign members with named accounts",
    ),
    ("P-GmsaRead", "Limit gMSA password access to service hosts"),
    (
        "P-GpoCreatorOwners",
        "Restrict GPO creation to a small group",
    ),
    (
        "P-KerberoastAdmin",
        "Move the service off the admin account",
    ),
    (
        "P-KerberoastableUser",
        "Use gMSAs or long random service passwords",
    ),
    (
        "P-KeyAdmins",
        "Limit Key Admins to those needed for enrollment",
    ),
    (
        "P-KeyCredentialOnAdmin",
        "Keep only verified admin sign-in keys",
    ),
    (
        "P-LapsCoverage",
        "Extend LAPS to computers without coverage",
    ),
    ("P-PasswdNotReqd", "Require a password for the account"),
    (
        "P-PrimaryGroupPriv",
        "Move users out of privileged primary groups",
    ),
    ("P-Rbcd", "Limit RBCD to the front end that needs it"),
    ("P-Sccm", "Treat SCCM site servers as Tier-0"),
    (
        "P-SccmContainerWritable",
        "Limit writes to the System Management container",
    ),
    (
        "P-SccmDeployed",
        "Move SCCM clients to enhanced HTTP or HTTPS",
    ),
    (
        "P-SensitiveGroups",
        "Cut sensitive groups down to who needs them",
    ),
    ("P-ShadowCred", "Limit who can edit Tier-0 sign-in keys"),
    ("P-SidHistory", "Move access from old SIDs to new accounts"),
    (
        "P-SidHistoryAny",
        "Retire SID history after migrating access",
    ),
    (
        "P-SidHistoryPriv",
        "Treat unexplained privileged SIDs as incidents",
    ),
    (
        "P-UnconstrainedDelegation",
        "Replace unconstrained delegation",
    ),
    (
        "S-DisabledInPrivGroup",
        "Retire stale admin rights on disabled accounts",
    ),
    (
        "S-DuplicateSpn",
        "Keep each SPN only on its service account",
    ),
    ("S-Inactive", "Retire inactive accounts no longer needed"),
    ("S-LapsExpired", "Rotate overdue LAPS passwords"),
    (
        "S-MachinePwAge",
        "Check why a machine account password is old",
    ),
    (
        "S-NeverLoggedOn",
        "Retire unclaimed accounts with no logons",
    ),
    (
        "S-OldPassword",
        "Rotate old service and admin passwords in stages",
    ),
    (
        "S-StaleComputers",
        "Retire computer accounts no longer in use",
    ),
    (
        "S-UnsupportedOs",
        "Replace systems without security updates",
    ),
    ("T-Rc4Trust", "Move both sides of the trust from RC4 to AES"),
    (
        "T-SelectiveAuth",
        "Require selective authentication on the trust",
    ),
    ("T-SidFiltering", "Enable SID filtering on the trust"),
    (
        "T-TgtDelegation",
        "Block TGT forwarding across the forest trust",
    ),
    (
        "T-TransitiveExternal",
        "Match the trust's scope to the access needed",
    ),
    ("X-Esc8", "Require HTTPS and EPA for web enrollment"),
    (
        "X-LapsRead",
        "Limit LAPS readers and rotate exposed passwords",
    ),
    ("X-Posture", "Require LDAP signing and channel binding"),
];

pub(super) const NOTES: &[&str] = &[
    "That delegated access ends with this change, because the members stop inheriting OU permissions at the next SDProp run, so agree on another way first.",
    "`adhammer enum esc8-epa` shows whether the endpoint is reachable and protected.",
    "The policy 'Accounts: Guest account status' keeps the local Guest disabled on computers.",
    "Two fast resets make valid tickets fail across the domain.",
    "Channel binding is a separate setting.",
    "In the other order, a password older than the maximum age expires at once and can stop a service.",
    "Never add service or computer accounts, and keep one tested break-glass account outside.",
    "Needs DFL ≥ 2012 R2 for the DC-side protection.",
    "Protected Users also blocks delegation, but it changes more than that: pilot it first.",
    "Do not delegate to services on a DC.",
    "Do not disable it before another recovery account has been tested.",
    "Leave the Exchange server accounts and the nested Exchange groups in place, because Exchange depends on them.",
    "Split permissions go further, but change who can create accounts and mailboxes, so plan them.",
    "SID filtering does not block a direct membership like this one.",
    "GPO creation is delegated for the whole domain in GPMC; only linking is delegated per OU.",
    "Windows LAPS is built into Windows 10, Windows 11 and Windows Server 2019 or later with the April 2023 or later updates; older servers need legacy LAPS.",
    "Leave krbtgt alone here: it is always disabled and carries adminCount=1, so it can appear, and the domain cannot work without it (its password rotation is a separate procedure, see A-KrbtgtAge).",
    "Leave the built-in Administrator (RID 500) too: it is protected in its own right.",
    "Computer and disabled accounts are counted here too: handle computers as described for S-StaleComputers.",
    "Never delete built-in accounts such as krbtgt or Guest.",
    "Cluster and non-Windows accounts can follow their own schedule.",
    "Do not reset computer accounts by hand; see S-MachinePwAge.",
    "For people, a long unique password with MFA matters more than frequent changes.",
    "`dsquery computer -inactive 26` lists candidates (the number is in weeks).",
    "The check goes by OS name (2000, XP, 2003, Vista, 2008, 7, 2012): systems that receive extended updates also appear, and Windows 8 and 8.1 do not.",
    "In the other order, new logons across the trust fail until the right is granted.",
    "Do not use /Quarantine:Yes on a forest trust: it accepts only SIDs from the directly trusted domain, so users from other domains of that forest lose access.",
    "For this option the trusted side, whose users are protected, comes first.",
    "An empty log without these settings proves nothing.",
    "Events 5838 and 5839 name the devices and trusts that sign the channel but do not seal it, and 5840 and 5841 name clients that still use RC4.",
    "Events 5827 to 5831 name devices and trusts that do not use secure RPC at all.",
    "An anonymous read of RootDSE is part of LDAP and is no fault in itself.",
];

pub(super) struct Link {
    pub label: &'static str,
    pub verb: &'static str,
    pub start: &'static str,
    pub fix: &'static str,
}

pub(super) fn link(edge: &str) -> Option<Link> {
    Some(match edge {
        "MemberOf" => Link {
            label: "Member of",
            verb: "is a member of",
            start: "Start with {from} in {to}.",
            fix: "Check why {from} belongs to {to}. Remove {from} from the group if the access is no longer needed.",
        },
        "AllowedToDelegate" => Link {
            label: "Can delegate to",
            verb: "can delegate logons to",
            start: "Start with delegated logons from {from} to {to}.",
            fix: "Check which services on {to} need delegated logons from {from}. Remove unused SPNs from msDS-AllowedToDelegateTo and block delegation of Tier-0 users.",
        },
        "UnconstrainedDelegation" => Link {
            label: "Can receive TGTs from",
            verb: "can receive forwarded tickets from",
            start: "Start with tickets {to} may forward to {from}.",
            fix: "Check whether {from} is a DC and why it needs tickets from {to}. For non-DC accounts, test constrained delegation, then clear TRUSTED_FOR_DELEGATION and block unused RPC calls.",
        },
        "SidHistory" => Link {
            label: "Carries the SID of",
            verb: "carries the security identifier of",
            start: "Start with access {from} gets through the SID of {to}.",
            fix: "Check which resources still use the SID of {to} after migration. Test access for {from} with the new SID, then remove the old entry from sIDHistory and enable SID filtering on the trust.",
        },
        "HasSession" => Link {
            label: "Hosts a session for",
            verb: "hosts a logon session for",
            start: "Start with the session for {to} on {from}.",
            fix: "Check whether {to} still needs the session on {from}. Arrange a safe sign-out, keep Tier-0 logons off member hosts and test Credential Guard.",
        },
        "Coercible" => Link {
            label: "Can force a logon from",
            verb: "can trigger a network logon from",
            start: "Start with remote calls from {from} to {to}.",
            fix: "Check which RPC calls from {from} can force {to} to authenticate. Block unused calls and limit the rest to clients that need them.",
        },
        "AdminTo" => Link {
            label: "Local admin on",
            verb: "is a local administrator on",
            start: "Start with local admin rights for {from} on {to}.",
            fix: "Check how {from} gets local admin rights on {to} and why. Test narrower permissions, then remove the unneeded grant at its source.",
        },
        "Owns" => Link {
            label: "Owns",
            verb: "owns",
            start: "Start with why {from} owns {to}.",
            fix: "Check whether {from} should own {to}. Transfer unintended ownership to Domain Admins or the designated OU owner and audit changes.",
        },
        "WriteDacl" => Link {
            label: "Can edit permissions",
            verb: "can change permissions on",
            start: "Start with permission changes {from} can make on {to}.",
            fix: "Check why {from} can change permissions on {to}. Revoke unneeded WRITE_DAC grants and limit this right on Tier-0 objects to Domain Admins.",
        },
        "WriteOwner" => Link {
            label: "Can take ownership",
            verb: "can take ownership of",
            start: "Start with the ownership rights of {from} on {to}.",
            fix: "Check who owns {to} and why {from} can take ownership. Revoke unneeded WRITE_OWNER rights, restore the intended owner if needed and audit changes.",
        },
        "GenericAll" => Link {
            label: "Has full control",
            verb: "has full control over",
            start: "Start with full control for {from} on {to}.",
            fix: "Check what {from} needs to do on {to}. Test narrower permissions, then remove Full Control if those permissions suffice.",
        },
        "GenericWrite" => Link {
            label: "Can edit any attribute",
            verb: "has broad write access to",
            start: "Start with the properties {from} can edit on {to}.",
            fix: "Check which properties {from} needs to edit on {to}. Test grants for those properties, then remove the broader write permission.",
        },
        "AllExtendedRights" => Link {
            label: "All extended rights",
            verb: "has all extended rights on",
            start: "Start with extended rights for {from} on {to}.",
            fix: "Check which extended rights {from} needs on {to}. Grant and test only those rights before removing the blanket grant.",
        },
        "ForceChangePassword" => Link {
            label: "Can reset password",
            verb: "can reset the password for",
            start: "Start with password reset rights for {from} on {to}.",
            fix: "Check which users {from} supports and whether {to} is a Tier-0 account. Limit help desk reset rights to the supported OU and exclude Tier-0 accounts.",
        },
        "AddMember" => Link {
            label: "Can add members",
            verb: "can add members to",
            start: "Start with membership rights for {from} in {to}.",
            fix: "Check why {from} manages membership in {to}. Test access through a managed group, then revoke direct writes to the member list.",
        },
        "AddSelfToGroup" => Link {
            label: "Can add itself",
            verb: "can add itself to",
            start: "Start with how {from} can join {to}.",
            fix: "Check whether {from} needs to join {to}. Route approved access through a managed group and remove the self-membership grant.",
        },
        "AddKeyCredential" => Link {
            label: "Can add sign-in keys",
            verb: "can add sign-in keys to",
            start: "Start with how {from} can register keys for {to}.",
            fix: "Check whether enrollment or sync needs {from} to add keys to {to}. Revoke unneeded write access to msDS-KeyCredentialLink and monitor event 5136.",
        },
        "WriteRbcd" => Link {
            label: "Can set RBCD",
            verb: "can set who may delegate logons to",
            start: "Start with delegation settings {from} can change on {to}.",
            fix: "Check which front ends need delegation to {to} and why {from} can edit the list. Remove unused entries and revoke unneeded write access to msDS-AllowedToActOnBehalfOfOtherIdentity.",
        },
        "WriteSpn" => Link {
            label: "Can edit SPNs",
            verb: "can change service principal names on",
            start: "Start with the SPNs {from} can change on {to}.",
            fix: "Check which services need {from} to register SPNs on {to}. Revoke unneeded servicePrincipalName write access and use a gMSA where supported.",
        },
        "WriteAltSecurityIdentities" => Link {
            label: "Can map certificates",
            verb: "can change certificate mappings for",
            start: "Start with certificate mappings {from} can edit on {to}.",
            fix: "Check which certificates {to} uses and why {from} maps them. Test and enforce strong mappings and revoke unneeded write access to altSecurityIdentities.",
        },
        "WriteAllowedToDelegateTo" => Link {
            label: "Can set allowed SPNs",
            verb: "can change delegation targets for",
            start: "Start with the delegation targets {from} can set for {to}.",
            fix: "Check why {from} can edit delegation targets for {to}. Revoke unneeded write access to msDS-AllowedToDelegateTo, remove unused targets and block delegation of Tier-0 users.",
        },
        "WriteGpLink" => Link {
            label: "Can link GPOs",
            verb: "can link group policy objects to",
            start: "Start with policy links {from} can change on {to}.",
            fix: "Check which GPOs are linked to {to} and who manages those links. Revoke gPLink write access for {from} if the role does not require it.",
        },
        "ReadGmsaPassword" => Link {
            label: "Can read gMSA password",
            verb: "can read the managed password of",
            start: "Start with gMSA password access for {from} on {to}.",
            fix: "Check which hosts run services as {to} and save the current reader list. Limit msDS-GroupMSAMembership to those hosts, test each one and roll back if any fail.",
        },
        "ReadLapsPassword" => Link {
            label: "Can read LAPS password",
            verb: "can read local admin password data on",
            start: "Start with LAPS access for {from} on {to}.",
            fix: "Check whether {from} manages local passwords on {to}. Limit read access to the machine's admins and enable Windows LAPS encryption where supported.",
        },
        "DcsyncGetChanges" => Link {
            label: "Can replicate changes",
            verb: "can replicate directory changes from",
            start: "Start with replication access for {from} on {to}.",
            fix: "Check whether {from} is a DC or needs to sync changes from {to}. Remove the 'Replicating Directory Changes' grant at the domain root if unused.",
        },
        "DcsyncGetChangesAll" => Link {
            label: "Secret sync right",
            verb: "holds the secret replication right on",
            start: "Start with secret replication rights for {from} on {to}.",
            fix: "Check both replication rights on {to} and whether {from} is a DC or needs password hash sync. Remove the 'Replicating Directory Changes All' grant at the domain root if unused.",
        },
        "DcsyncGetChangesFiltered" => Link {
            label: "Filtered set sync",
            verb: "has filtered set replication rights on",
            start: "Start with filtered replication rights for {from} on {to}.",
            fix: "Check whether {from} needs filtered attributes from {to} for replication or sync. Remove the 'Replicating Directory Changes In Filtered Set' grant at the domain root if unused.",
        },
        "ReanimateTombstones" => Link {
            label: "Can restore objects",
            verb: "can restore deleted objects in",
            start: "Start with restore rights for {from} in {to}.",
            fix: "Check whether {from} performs directory restores in {to}. Remove the Reanimate Tombstones right if unused and audit object restores.",
        },
        "Enroll" => Link {
            label: "Can request a cert",
            verb: "can request a certificate using",
            start: "Start with enrollment by {from} using {to}.",
            fix: "Check who uses {to} and test SAN restrictions and manager approval on a copy. Revoke enrollment for {from} only if no users or services need it.",
        },
        "CreateDmsa" => Link {
            label: "Can create dMSAs",
            verb: "can create delegated service accounts in",
            start: "Start with dMSA creation rights for {from} in {to}.",
            fix: "Check whether {from} provisions dMSAs in {to}. Remove dMSA creation rights from ordinary users and restrict who controls the OU.",
        },
        "CreateChild" => Link {
            label: "Can create objects",
            verb: "can create objects in",
            start: "Start with the objects {from} can create in {to}.",
            fix: "Check which object types {from} needs to create in {to}. Test grants for those types and remove any broader Create Child grant.",
        },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{check_meta, html::sentences};
    use std::collections::BTreeSet;

    #[test]
    fn all_registered_and_remediated_ids_have_unique_short_titles() {
        // Core exposes a lookup, not an iterator. Probe all literals, including aliases
        // in multi-pattern arms and the describe() fallback, through the actual lookup.
        let source = include_str!("../../core/src/check_meta.rs");
        let ids: BTreeSet<_> = source
            .split('"')
            .filter(|id| !check_meta::remediation(id).is_empty())
            .chain(adhammer_checks::registry_ids())
            .collect();
        let mut seen = BTreeSet::new();
        let mut present = BTreeSet::new();
        for id in &ids {
            let t = title(id).unwrap_or_else(|| panic!("missing title for {id}"));
            assert!(!t.is_empty() && t.chars().count() <= 48, "{id}: {t}");
            assert_eq!(title(&format!("{id}-ms-crtd")), Some(t));
            let text = check_meta::remediation(id);
            let parts: Vec<_> = sentences(text).collect();
            assert_eq!(parts.join(" "), text, "{id}");
            present.extend(parts);
        }
        for &(id, t) in TITLES {
            assert!(ids.contains(id), "unrecognized {id}");
            assert!(seen.insert(t), "duplicate title {t}");
        }
        assert_eq!(TITLES.len(), ids.len());
        for note in NOTES {
            assert!(present.contains(note), "stale note: {note}");
        }
    }

    #[test]
    fn splits_only_at_sentence_ends() {
        let parts = [
            "Choose a period (for example 30 days), then test.",
            "Check 'Domain: option' (KB5014754).",
            "Keep 2008 R2 and 1.3.6.1.",
            "\"Done.\"",
            "Next.",
        ];
        assert_eq!(sentences(&parts.join(" ")).collect::<Vec<_>>(), parts);
        for (id, count) in [("A-NetlogonSeal", 2), ("F-RootDSE", 1)] {
            assert_eq!(
                sentences(check_meta::remediation(id))
                    .filter(|s| NOTES.contains(s))
                    .count(),
                count
            );
        }
    }

    #[test]
    fn every_edge_has_words() {
        use adhammer_graph::{ControlPrimitive, EdgeKind};
        fn check(edge: EdgeKind) {
            let name = edge.name();
            let w = link(name).unwrap_or_else(|| panic!("missing link words for {name}"));
            assert!(
                [w.label, w.verb, w.start, w.fix]
                    .iter()
                    .all(|s| !s.is_empty()),
                "{name}"
            );
        }
        // Keep the enumeration exhaustive when either dependency grows a variant.
        macro_rules! cover {
            ($kind:ident, $wrap:expr, $tuple:ident($arg:expr), $($variant:ident),+ $(,)?) => {{
                let _exhaustive = |v: $kind| match v {
                    $kind::$tuple(_) => (),
                    $($kind::$variant => (),)+
                };
                check($wrap($kind::$tuple($arg)));
                $(check($wrap($kind::$variant));)+
            }};
        }
        cover!(
            EdgeKind,
            std::convert::identity,
            Acl(ControlPrimitive::CreateChild(None)),
            MemberOf,
            AllowedToDelegate,
            UnconstrainedDelegation,
            SidHistory,
            HasSession,
            Coercible,
            AdminTo
        );
        cover!(
            ControlPrimitive,
            EdgeKind::Acl,
            CreateChild(None),
            Owns,
            WriteDacl,
            WriteOwner,
            GenericAll,
            GenericWrite,
            AllExtendedRights,
            ForceChangePassword,
            AddMember,
            AddSelfToGroup,
            AddKeyCredential,
            WriteRbcd,
            WriteSpn,
            WriteAltSecurityIdentities,
            WriteAllowedToDelegateTo,
            WriteGpLink,
            ReadGmsaPassword,
            ReadLapsPassword,
            DcsyncGetChanges,
            DcsyncGetChangesAll,
            DcsyncGetChangesFiltered,
            ReanimateTombstones,
            Enroll,
            CreateDmsa
        );
    }
}
