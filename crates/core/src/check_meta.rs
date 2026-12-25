//! **1.4.6 WS-COVERAGE-META**: hypothetical-impact fallback for the coverage matrix.
//!
//! Every `adhammer_checks::registry()` check gets a short static description here — title,
//! hypothetical impact ("if this had tripped, X would happen"), remediation, and MITRE
//! ATT&CK mapping. Populated into `CheckCoverage` rows that are **clean** so an operator
//! can verify what the check was looking for and rule out check-code bugs before trusting
//! "no findings" as "not vulnerable".
//!
//! **1.4.7 WS-CTRLMAP**: every check also carries in-house AD-pentest taxonomy tags —
//! `control_areas` (one or more `ADP-NN` codes; see `docs/CONTROL_AREAS.md`) and
//! `kill_chain_phase` (one of `enumeration | initial-access | privilege-escalation |
//! lateral-movement | persistence | domain-dominance`). The coverage matrix + report
//! panels group by these so an operator can answer "which pentest control areas did
//! this assessment exercise, and what was the result per area?" without any third-party
//! methodology labels. A CI gate rejects any check that ships without at least one
//! control area and a non-empty phase (empty tags -> `cargo test` fails).
//!
//! Tripped findings emit their own richer `Finding.title` / `Finding.impact`, but take their
//! fix steps from [`remediation`] here. One reviewed text per check: advice that was corrected
//! for the clean row can no longer stay wrong in the finding.

pub struct CheckMeta {
    pub title: &'static str,
    pub hypothetical_impact: &'static str,
    pub remediation: &'static str,
    pub mitre: &'static [&'static str],
    /// One or more `ADP-NN` in-house AD-pentest control-area codes; see
    /// `docs/CONTROL_AREAS.md` for the numbering. Every populated check must list
    /// at least one (CI-gated).
    pub control_areas: &'static [&'static str],
    /// One of `enumeration | initial-access | privilege-escalation | lateral-movement |
    /// persistence | domain-dominance`. Generic kill-chain phase — no cert-body naming.
    pub kill_chain_phase: &'static str,
}

const UNKNOWN: CheckMeta = CheckMeta {
    title: "",
    hypothetical_impact: "",
    remediation: "",
    mitre: &[],
    control_areas: &[],
    kill_chain_phase: "",
};

/// Fix steps for a finding id. Covers every registry check, plus the findings that carry their
/// own id: one per ESC class, the CA, Exchange, SCCM and sIDHistory variants, and the policy and
/// probe findings. Empty for an unknown id.
pub fn remediation(id: &str) -> &'static str {
    match id.strip_suffix("-ms-crtd").unwrap_or(id) {
        // --- AD CS templates and mappings ---
        "A-Esc1" => "Find out who enrols with this template and why the requester supplies the subject. Where AD can build the subject, set 'Build from this Active Directory information' on a copy of the template, test it, move the users to the copy and stop publishing the original. Where AD cannot, limit enrolment to the group that needs it and plan for manager approval: it stops unattended enrolment and renewal. Review the certificates already issued and revoke those that nobody can explain: fixing a template does not revoke them.",
        "A-Esc2" => "Find out what the certificates are used for. On a copy of the template, list only the EKUs that this use needs, limit enrolment to the group that needs it, and test. Then stop publishing the original, and review the certificates already issued: they keep their old EKUs.",
        "A-Esc3" => "Find out who works as an enrolment agent; often it is a smart-card desk. Give a dedicated group of those people the Enroll right and test it, then remove Enroll from the broad group. On the CA, restrict which templates and which users each agent may enrol for. Review the agent certificates already issued.",
        "A-Esc4" => "Find out which team or product edits the template, and save a copy of its ACL. Give the people who must keep the right a named Tier-0 group. Then remove the write, ownership and permission rights of the broad principals, but keep the Read and Enroll rights that users need. Check that nobody has already changed the template settings.",
        "A-Esc5" => "Save a copy of the ACL, and confirm that the CA computer account and the PKI administrators hold their rights in their own name. Then remove the write, ownership and permission rights of the broad principals from the Enrollment Services and CA objects, but keep read access. Check which templates were published recently.",
        "A-Esc6" => "Find out which applications send a subject alternative name as a request attribute, and move them to a template that carries the name properly. Then clear the flag on the CA with `certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2`, and restart the CA service in a maintenance window. Review the certificates issued while the flag was set.",
        "A-Esc7" => "Find out what each listed principal does on the CA, and save a copy of the CA's security settings. Make sure that the CA administrators and certificate managers hold their rights through named Tier-0 groups, so that nobody is locked out. If the CA has no permission list at all, write one with those groups and the Request Certificates right that users need. Then remove Manage CA and Issue and Manage Certificates from everyone else in the CA properties. Review the certificates that these principals approved.",
        "A-Esc8" => "Find out whether anyone uses web enrollment, and remove the role if nobody does. Otherwise test the clients with HTTPS and Extended Protection for Authentication (EPA), then require both. `adhammer enum esc8-epa` shows whether the endpoint is reachable and protected.",
        "A-Esc9" => "Find out why the template leaves the SID extension out. Clear CT_FLAG_NO_SECURITY_EXTENSION on a copy, test it, publish it and re-enrol the holders: certificates already issued stay without the extension. Then check Event IDs 39, 40 and 41 on the DCs and fix the accounts that they name, before strong mapping is enforced (KB5014754).",
        "A-Esc10" => "Check Event IDs 39, 40 and 41 on the DCs first (they need the May 2022 or later updates). Give each account that they name a strong mapping, or a new certificate that carries the SID extension, because its certificate logon stops once strong mapping is enforced. Then install the current security updates on every DC: since September 2025 they always enforce it. On a DC that cannot be updated yet, set StrongCertificateBindingEnforcement to 2 after the same check (KB5014754).",
        "A-Esc11" => "Find out whether very old clients still enrol over unencrypted RPC, and update them. Then set the flag on the CA with `certutil -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST`, restart the CA service in a maintenance window and test an enrolment.",
        "A-Esc12" => "Allow only Tier-0 administrators to log on to the CA server, and alert on every logon. Check who can read the place where the YubiHSM authentication key is stored, and leave access only to the account that runs the CA service. Keep the YubiHSM2 firmware and client software up to date.",
        "A-Esc13" => "Check whether the policy OID is linked to a group (msDS-OIDToGroupLink on the OID object); without a link it gives no group rights. If it is linked, find out who relies on that membership and limit enrolment to them. Remove the link only when nobody needs it.",
        "A-Esc14" => "Find the certificate that the account really uses. Add a strong mapping for it first (issuer and serial number, SKI, or SHA1 public key) and test the logon, then remove the weak mapping. Check Event IDs 39, 40 and 41 on the DCs before strong mapping is enforced (KB5014754): accounts without a strong mapping cannot log on by certificate after that.",
        "A-Esc15" => "Install the November 2024 or later security updates on every CA server (CVE-2024-49019). Then find out who uses the template. The settings of a version 1 template cannot be edited, so duplicate it, set the EKUs and a narrow enrolment group on the copy, test it, and stop publishing the original.",
        "A-Esc16" => "Find out why the extension was turned off. Remove the OID 1.3.6.1.4.1.311.25.2 from DisableExtensionList on the CA and leave the other entries as they are, then restart the CA service in a maintenance window. Re-enrol the holders: certificates already issued stay without the extension. Check Event IDs 39, 40 and 41 on the DCs before strong mapping is enforced (KB5014754).",
        "A-Esc17" => "Find out which servers enrol with this template: web servers often need names that AD cannot build, such as aliases. Where AD can build the subject, test that on a copy of the template and move those servers to it. For the others, limit enrolment to a named group and plan for manager approval: it stops unattended renewal. Review the certificates already issued for names that do not belong to the requester.",
        // --- AD CS certification authority ---
        "A-CaWeakSig" => "Check first whether this is the CA's own self-signed root: clients do not rely on that signature, so it is less urgent. For an issuing CA, move the parent CA to SHA-256 and renew this CA's certificate under change control. Distribute the new chain to all clients before you use it. Keep the old certificate in the stores until everything it issued has expired or been replaced, and only then retire it.",
        "A-CaExpiry" => "Renew the CA certificate under change control before the date; if it has already expired, treat this as an outage. Publish the new certificate to the trusted stores and the AIA locations, to NTAuth if this CA issues logon certificates, and to devices outside the domain. Confirm that clients trust it, then issue from it. After a renewal with a new key, check that a CRL for that key is published at the CDP locations too.",
        "A-NtAuthForeign" => "Find the owner of each certificate: it can also be an earlier certificate of your own CA. Confirm that no smart-card, VPN or Wi-Fi logon uses it, because removing one that is in use stops those logons. Export a copy, then remove only the entries that nobody needs, for example in PKIView. Treat an entry that nobody can explain as an incident.",
        // --- Variants of one registry check ---
        "P-SidHistoryPriv" | "P-SidHistoryAny" => describe("P-SidHistory").remediation,
        "P-ExchangePrivGroup" | "P-ExchangeDomainWrite" => describe("P-Exchange").remediation,
        "P-SccmContainerWritable" | "P-SccmDeployed" => describe("P-Sccm").remediation,
        // --- Default domain policy and SYSVOL ---
        "A-NtlmV1" | "A-NtlmWeak" => "Find out what still uses LM or NTLMv1: in Security event 4624 the package name is 'NTLM V1' or 'LM'. Update or replace those devices. Then raise LmCompatibilityLevel to 5 in steps, clients and member servers first and DCs last: at 5 a DC refuses LM and NTLMv1.",
        "A-LdapSigning" => "Turn on '16 LDAP Interface Events' (level 2) on the DCs and collect Event ID 2889: it names the clients that bind without signing. Fix those clients, then set 'Domain controller: LDAP server signing requirements' to Require signing. Channel binding is a separate setting.",
        "A-SmbSigning" => "Look for devices that cannot sign SMB, such as old scanners, storage boxes and Linux systems, and update or replace them. Then require SMB signing on a pilot group of servers, and extend it in steps to the rest.",
        "A-LmHashStored" => "Check that no very old system still needs LM authentication. Turn on 'Network security: Do not store LAN Manager hash value on next password change' (NoLMHash=1). Then have passwords changed in stages, Tier-0 first, and update the services that use them: each LM hash stays until the next change.",
        "A-NetlogonSeal" => "Check the System log of the DCs for Netlogon events 5838 to 5841 first; they need the November 2022 or later updates. Events 5838 and 5839 name the devices and trusts that sign the channel but do not seal it, and 5840 and 5841 name clients that still use RC4. Events 5827 to 5831 name devices and trusts that do not use secure RPC at all. Update or replace all of them, because a DC with the July 2023 or later updates refuses a channel without sealing (KB5021130). Then install the current security updates on every DC, and set 'Domain member: Digitally encrypt or sign secure channel data (always)' to Enabled.",
        "A-GppPassword" => "Change the exposed passwords first, together with whatever uses them: every domain user could already read them. Then remove the preference items in Group Policy Management; the update KB2962486 blocks new ones but does not remove the old. For local administrator passwords, use LAPS instead.",
        // --- Findings of the active probes ---
        "X-LapsRead" => "Find out which right made the password readable, and who relies on it; often it is a help desk. Give those people a named group with the read right only on the OUs that they support, and test it. Then remove the broader right, and rotate every password that was readable.",
        "X-Esc8" => remediation("A-Esc8"),
        "X-Posture" => "On the DCs, set the diagnostic level of '16 LDAP Interface Events' to 2 and LDAP channel binding to 'When supported', starting with one DC. An empty log without these settings proves nothing. Collect Event IDs 2889, 3039, 3074 and 3075 in the Directory Service log and fix the clients that they name. Then require LDAP signing and LDAP channel binding. Check that the DCs share no printers and that nobody relies on printer pruning, then disable the Print Spooler service on them.",
        "F-OpenPorts" => "Compare the list with the role of the host. Domain members need the directory ports of a DC (DNS, Kerberos, LDAP, SMB, RPC and the global catalog), so keep those open to the networks where members are, and close them to the internet and to networks without members. Limit remote administration (RDP and WinRM) to the management network, after you have tested that access.",
        "F-RootDSE" => "An anonymous read of RootDSE is part of LDAP and is no fault in itself. If the scan also read directory objects without a logon, find the applications that still use anonymous LDAP and move them to authenticated binds. Then replace character 7 of dSHeuristics with '0' and keep every other character and the length.",
        "F-SmbSigning" => remediation("A-SmbSigning"),
        other => describe(other).remediation,
    }
}

/// Look up a check's title/hypothetical impact/remediation/MITRE + taxonomy tags by its
/// `Check::id()`. Returns `CheckMeta::UNKNOWN` (all-empty) if the id is not in this table
/// — safe default that renders as "no description available" rather than crashing.
pub fn describe(id: &str) -> CheckMeta {
    match id {
        // --- Privileged (P-*) ---
        "P-AsrepRoast" => CheckMeta {
            title: "Accounts do not require Kerberos pre-authentication",
            hypothetical_impact: "Anyone who knows the account name can request an AS-REP for it without a password and crack the encrypted part offline. No domain credentials are needed.",
            remediation: "Check whether an application needs this setting (usually an old non-Windows Kerberos client). Where none does, clear 'Do not require Kerberos preauthentication' (DONT_REQ_PREAUTH). If an account must keep it, give it a long random password and few rights, and alert on Event ID 4768 with pre-authentication type 0.",
            mitre: &["T1558.004"],
            control_areas: &["ADP-05"],
            kill_chain_phase: "initial-access",
        },
        "P-KerberoastAdmin" => CheckMeta {
            title: "Privileged accounts are Kerberoastable (SPN + adminCount=1)",
            hypothetical_impact: "Any authenticated user can request a service ticket for the admin's SPN and crack the account password offline. Often a direct path to DA.",
            remediation: "Prepare a gMSA or a dedicated low-privilege account. In one maintenance window, switch the service to it and move the SPN there from the privileged account, then test Kerberos logons. Until then, set a random password of at least 25 characters and update the service at the same time.",
            mitre: &["T1558.003"],
            control_areas: &["ADP-05", "ADP-22"],
            kill_chain_phase: "privilege-escalation",
        },
        "P-UnconstrainedDelegation" => CheckMeta {
            title: "Unconstrained delegation on non-DC principals",
            hypothetical_impact: "A principal trusted for unconstrained delegation can receive the TGT of a user who connects to it over Kerberos. An attacker who controls it can coerce a DC or an admin to connect (Printer Bug / PetitPotam), take that TGT and act as that account → DA.",
            remediation: "Find out which services on each host rely on delegation, and to which back ends. Set up constrained delegation or RBCD for exactly those services and test it, then clear TRUSTED_FOR_DELEGATION. Mark Tier-0 user accounts 'sensitive and cannot be delegated'.",
            mitre: &["T1550.002", "T1187"],
            control_areas: &["ADP-04", "ADP-15"],
            kill_chain_phase: "domain-dominance",
        },
        "P-DcsyncPath" => CheckMeta {
            title: "Direct control path to Tier-0 detected",
            hypothetical_impact: "A principal is at most one dangerous right (for example WriteDACL or GenericAll) away from a Tier-0 account or group and can take it over, or holds a right on the domain object that gives it every password hash in the domain (DCSync).",
            remediation: "Follow the finding evidence and find out why each right was granted: directory-sync and Exchange accounts can hold rights on the domain object on purpose, and removing them stops the sync or the mail system. DCSync needs 'Replicating Directory Changes' as well as 'Replicating Directory Changes All', so check both. Save a copy of the current ACL, then remove only the ACEs that nobody needs. Treat every account that must keep the right as Tier-0.",
            mitre: &["T1003.006"],
            control_areas: &["ADP-17", "ADP-03"],
            kill_chain_phase: "domain-dominance",
        },
        "P-ShadowCred" => CheckMeta {
            title: "Shadow Credentials path to Tier-0 detected",
            hypothetical_impact: "Principal can write msDS-KeyCredentialLink on a Tier-0 target → PKINIT with attacker's key pair → NTLM hash of Tier-0 identity.",
            remediation: "Find out which product was given write access to msDS-KeyCredentialLink (Windows Hello for Business and directory sync use it), then remove the ACE from every principal that does not need it. Audit changes to the attribute, and review the keys already present on Tier-0 accounts.",
            mitre: &["T1556.007"],
            control_areas: &["ADP-18", "ADP-22"],
            kill_chain_phase: "privilege-escalation",
        },
        "P-SensitiveGroups" => CheckMeta {
            title: "Populated sensitive / Tier-0-equivalent groups",
            hypothetical_impact: "Account, Backup, Server and Print Operators and DnsAdmins hold rights that can be turned into control of a DC, and Schema Admins can change the schema of the whole forest. A member can be a path to DA even when not in Domain Admins.",
            remediation: "For each member, find out what uses the membership: backup jobs, print servers and DNS administration often depend on it. Give those uses a narrower delegated right and test them, then remove the member. Keep Schema Admins empty between planned schema changes.",
            mitre: &["T1098.007"],
            control_areas: &["ADP-23"],
            kill_chain_phase: "privilege-escalation",
        },
        "P-GmsaRead" => CheckMeta {
            title: "gMSA readable by broad principals",
            hypothetical_impact: "Accounts covered by the listed principal may read the gMSA's managed password (msDS-ManagedPassword) over LDAP, derive its keys and act as the service.",
            remediation: "Write down the current value of PrincipalsAllowedToRetrieveManagedPassword. List the hosts that run services under the gMSA, put their computer accounts in one dedicated group, and restart the hosts so that they pick up the membership. Set-ADServiceAccount replaces the whole list, so first set it to the current principals plus the new group. In a maintenance window, set it again without the broad principal and run Test-ADServiceAccount on each host (earlier, the broad grant alone makes the test pass). If a host fails, put the old value back.",
            mitre: &["T1552.001"],
            control_areas: &["ADP-06"],
            kill_chain_phase: "privilege-escalation",
        },
        "P-SidHistory" | "P-SidHistoryAny" | "P-SidHistoryPriv" => CheckMeta {
            title: "SIDHistory populated on account",
            hypothetical_impact: "sIDHistory adds extra SIDs to the account's token, so the account can hold rights that its group membership does not show. If the entry is a privileged SID, the account can have that privilege.",
            remediation: "Treat a privileged SID that nobody can explain as an incident. Otherwise find the resources whose ACLs still use the old SIDs, give access to the new accounts and test it, then clear sIDHistory.",
            mitre: &["T1134.005"],
            control_areas: &["ADP-25", "ADP-22"],
            kill_chain_phase: "privilege-escalation",
        },
        "P-Rbcd" => CheckMeta {
            title: "Resource-based constrained delegation open to a broad principal",
            hypothetical_impact: "msDS-AllowedToActOnBehalfOfOtherIdentity on the object allows a broad principal (for example Domain Computers). An account it covers may be able to use S4U2Self + S4U2Proxy to reach the object's services as another user.",
            remediation: "Identify the front-end service that needs this delegation. Allow only that service account in msDS-AllowedToActOnBehalfOfOtherIdentity, or clear the attribute if nothing needs it. Then review who can write the attribute.",
            mitre: &["T1550.003"],
            control_areas: &["ADP-04"],
            kill_chain_phase: "privilege-escalation",
        },
        "P-ConstrainedDelegation" => CheckMeta {
            title: "Constrained delegation to service",
            hypothetical_impact: "The account can act on behalf of other users to the listed services via S4U2Proxy. An attacker who compromises it reaches those services as any user who is not protected from delegation.",
            remediation: "Check which SPNs in msDS-AllowedToDelegateTo are still used, and remove the unused ones. Prefer 'Use Kerberos only'; allow protocol transition (TRUSTED_TO_AUTH_FOR_DELEGATION) only where the front end cannot receive Kerberos. Mark Tier-0 user accounts 'sensitive and cannot be delegated'.",
            mitre: &["T1550.003"],
            control_areas: &["ADP-04"],
            kill_chain_phase: "privilege-escalation",
        },
        "P-ConstrainedToDc" => CheckMeta {
            title: "Constrained delegation to DC service",
            hypothetical_impact: "Constrained delegation to cifs/host or ldap/dc lets the delegating account impersonate users who are not protected from delegation against the DC — often equivalent to DA.",
            remediation: "Find out what the delegating service does on the DC. Move that function to a member server or replace it, and test, then remove the DC SPNs from msDS-AllowedToDelegateTo. Do not delegate to services on a DC.",
            mitre: &["T1550.003"],
            control_areas: &["ADP-04", "ADP-22"],
            kill_chain_phase: "domain-dominance",
        },
        "P-KerberoastableUser" => CheckMeta {
            title: "Kerberoastable service accounts (user + SPN)",
            hypothetical_impact: "Any authenticated user can request a service ticket for these SPNs and crack the account password offline. A weak service password becomes a foothold.",
            remediation: "Move services to gMSAs where they support it. Otherwise set a random password of at least 25 characters and update the service in the same change window. Limit the account to AES only after that reset, and only if the service supports AES. Remove SPNs that no service uses.",
            mitre: &["T1558.003"],
            control_areas: &["ADP-05"],
            kill_chain_phase: "privilege-escalation",
        },
        "P-AdminDelegatable" => CheckMeta {
            title: "Privileged accounts are delegatable (missing 'sensitive, cannot be delegated')",
            hypothetical_impact: "If the account authenticates to a host with unconstrained delegation, its TGT can be taken there and reused to act as that admin.",
            remediation: "Check that no service relies on delegating these accounts, then set 'Account is sensitive and cannot be delegated' (NOT_DELEGATED, 0x100000) on Tier-0 user accounts. Protected Users also blocks delegation, but it changes more than that: pilot it first.",
            mitre: &["T1550.002"],
            control_areas: &["ADP-04", "ADP-22"],
            kill_chain_phase: "privilege-escalation",
        },
        "P-KeyCredentialOnAdmin" => CheckMeta {
            title: "msDS-KeyCredentialLink set on Tier-0 account",
            hypothetical_impact: "Whoever holds the matching private key can authenticate via PKINIT as the Tier-0 identity, with no password. The key can be a normal Windows Hello for Business enrolment or a planted Shadow Credentials backdoor.",
            remediation: "Compare each key with the devices that the account owner has enrolled, and keep the ones that match: removing a valid key stops that sign-in method. Record any key that nobody can explain, remove it, and investigate who wrote it.",
            mitre: &["T1556.007"],
            control_areas: &["ADP-18", "ADP-22"],
            kill_chain_phase: "persistence",
        },
        "P-BroadInTier0" => CheckMeta {
            title: "Broad principal in a Tier-0 group",
            hypothetical_impact: "A principal that covers ordinary accounts (Everyone, Authenticated Users, Domain Users, Domain Computers) is a direct member of Domain Admins, Enterprise Admins, Schema Admins or Administrators → every account it covers has those rights.",
            remediation: "Confirm that the named administrators are members in their own right, so that nobody is locked out. Then remove the broad principal at once, and find out who added it and when: the rights may already have been used.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-22"],
            kill_chain_phase: "domain-dominance",
        },
        "P-KeyAdmins" => CheckMeta {
            title: "Populated Key Admins / Enterprise Key Admins",
            hypothetical_impact: "Members can write msDS-KeyCredentialLink on directory accounts → Shadow Credentials → sign in as those accounts without their passwords.",
            remediation: "Find out whether Windows Hello for Business or directory sync relies on any member. Remove the members that no enrolment process needs, and treat the rest as Tier-0.",
            mitre: &["T1556.007"],
            control_areas: &["ADP-18", "ADP-23"],
            kill_chain_phase: "privilege-escalation",
        },
        "P-AdminNotProtected" => CheckMeta {
            title: "Privileged accounts missing from Protected Users",
            hypothetical_impact: "Outside Protected Users, an admin's NTLM hash and long-term Kerberos keys can be cached at logon, stolen and reused (pass-the-hash → DA).",
            remediation: "Pilot with one or two admin accounts: members cannot use NTLM, DES, RC4, delegation or cached logon, and their TGT lasts 4 hours. Reset old passwords first, so that AES keys exist. Then add the other human Tier-0 accounts. Never add service or computer accounts, and keep one tested break-glass account outside. Needs DFL ≥ 2012 R2 for the DC-side protection.",
            mitre: &["T1550.002"],
            control_areas: &["ADP-24", "ADP-22"],
            kill_chain_phase: "privilege-escalation",
        },
        "P-ForeignInPriv" => CheckMeta {
            title: "Foreign security principal in a privileged group",
            hypothetical_impact: "A foreign security principal is a direct member of a Tier-0 or operator group. Whoever controls that account, or its home forest, holds those rights here.",
            remediation: "Ask the owner what each foreign member does. Where access is still needed, give a named account in this domain the narrowest right that works and test it, then remove the foreign member. SID filtering does not block a direct membership like this one.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-22", "ADP-25"],
            kill_chain_phase: "domain-dominance",
        },
        "P-ComputerInPriv" => CheckMeta {
            title: "Computer or managed service account in a Tier-0 group",
            hypothetical_impact: "An account whose name ends in $ holds Tier-0 rights → anyone who gets SYSTEM on that computer, or on a host that runs that service account, holds them too.",
            remediation: "Find out which service uses the membership. Give it a delegated right with only what it needs and test it, then remove the account from the Tier-0 group.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-22"],
            kill_chain_phase: "privilege-escalation",
        },
        "P-GpoCreatorOwners" => CheckMeta {
            title: "Non-default members of Group Policy Creator Owners",
            hypothetical_impact: "Members can create GPOs and edit the ones they own. Where such a GPO is linked, by them or by someone with link rights, it runs code on the computers in scope (startup scripts, scheduled tasks).",
            remediation: "Check who still writes GPOs, and move that work to a small controlled group. GPO creation is delegated for the whole domain in GPMC; only linking is delegated per OU. Then remove the other members, and review the GPOs they own: ownership stays after they leave the group.",
            mitre: &["T1484.001"],
            control_areas: &["ADP-30"],
            kill_chain_phase: "lateral-movement",
        },
        "P-LapsCoverage" => CheckMeta {
            title: "Computers without LAPS coverage",
            hypothetical_impact: "Local admin passwords that LAPS does not manage are often static or shared between machines → one compromised local admin = lateral movement to every machine with the same password.",
            remediation: "First rule out computers that back up their password to Microsoft Entra ID: this check sees only the LAPS attributes in AD. Windows LAPS is built into Windows 10, Windows 11 and Windows Server 2019 or later with the April 2023 or later updates; older servers need legacy LAPS. Extend the schema, give computers the right to update their own password, apply the policy to a pilot OU, and confirm that the expiration attribute fills in before you extend it.",
            mitre: &["T1078.003"],
            control_areas: &["ADP-06"],
            kill_chain_phase: "lateral-movement",
        },
        "P-PasswdNotReqd" => CheckMeta {
            title: "Accounts with PASSWD_NOTREQD set",
            hypothetical_impact: "The account is allowed to have an empty password. If it has one, anyone who knows the account name can log on.",
            remediation: "For a user account, set a strong password first and update whatever uses it, then clear PASSWD_NOTREQD. For a computer account, only clear the flag: a manual password reset breaks its link to the domain. Check the tool that creates accounts: some provisioning tools set this flag.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-07", "ADP-06"],
            kill_chain_phase: "initial-access",
        },
        "P-PrimaryGroupPriv" => CheckMeta {
            title: "Account privileged via primaryGroupID (hidden membership)",
            hypothetical_impact: "The account belongs to a privileged group through primaryGroupID (for example 512, Domain Admins) without appearing in the group's member list, so a review of that list misses it.",
            remediation: "Treat a value that nobody can explain as an incident. Make sure that the account is a member of Domain Users, then set primaryGroupID to 513 (515 for a computer account). Then check the member list of the old group: the change can leave the account there as an ordinary member, so remove it there as well.",
            mitre: &["T1078.002", "T1055"],
            control_areas: &["ADP-22", "ADP-03"],
            kill_chain_phase: "persistence",
        },
        "P-DefaultAdminActive" => CheckMeta {
            title: "Built-in Administrator (RID 500) used in the last 30 days",
            hypothetical_impact: "RID 500 is a well-known target with full rights. Routine use exposes its credentials on every host it logs on to, and its actions cannot be tied to one person.",
            remediation: "Move daily work to named admin accounts and test them. Keep RID 500 as a sealed break-glass account: long unique password, 'sensitive and cannot be delegated', and an alert on every logon. Do not disable it before another recovery account has been tested.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-22", "ADP-24"],
            kill_chain_phase: "initial-access",
        },
        "P-DormantPrivileged" => CheckMeta {
            title: "Privileged accounts have not logged on in >90 days",
            hypothetical_impact: "Dormant admin accounts are prime harvesting targets — nobody monitors their activity, so credential theft goes unnoticed longer.",
            remediation: "Ask the owner whether the account is a break-glass account or runs a rare job; lastLogonTimestamp can also be up to 14 days behind. If nobody needs it, remove it from the privileged groups, reset its password and disable it. Delete it only after a waiting period.",
            mitre: &["T1078.003"],
            control_areas: &["ADP-22", "ADP-26"],
            kill_chain_phase: "persistence",
        },

        // --- Anomalies (A-*) ---
        "A-MachineAccountQuota" => CheckMeta {
            title: "ms-DS-MachineAccountQuota != 0 (any user can join computers)",
            hypothetical_impact: "Every domain user can create up to N computer accounts. Attackers use such an account as a stepping stone for delegation attacks such as RBCD.",
            remediation: "Give a specific group the right to create computer objects and test a domain join with it. Then set ms-DS-MachineAccountQuota to 0.",
            mitre: &["T1136.002"],
            control_areas: &["ADP-14", "ADP-04"],
            kill_chain_phase: "privilege-escalation",
        },
        "A-KrbtgtAge" => CheckMeta {
            title: "krbtgt password has not been rotated in 180 days or more",
            hypothetical_impact: "Old krbtgt hashes may have been previously exfiltrated by a former DA. Golden tickets forged with those hashes remain valid until krbtgt is rotated twice.",
            remediation: "Check that replication is healthy on every DC. Reset the krbtgt password once, wait until the change has replicated and at least 10 hours have passed (longer if the maximum ticket lifetime is longer), then reset it a second time. Two fast resets make valid tickets fail across the domain. Repeat on a schedule, for example every 180 days.",
            mitre: &["T1558.001"],
            control_areas: &["ADP-28", "ADP-20"],
            kill_chain_phase: "persistence",
        },
        "A-ReversibleEncryption" => CheckMeta {
            title: "Accounts store passwords with reversible encryption",
            hypothetical_impact: "The password can be recovered as cleartext from the directory database by anyone who gets SYSTEM on a DC or can replicate secrets (DCSync).",
            remediation: "Check whether CHAP or Digest authentication still depends on this, and replace it first. Then clear 'Store password using reversible encryption' (ENCRYPTED_TEXT_PWD_ALLOWED) and have the password changed: the recoverable copy stays until the next change.",
            mitre: &["T1552.001"],
            control_areas: &["ADP-08"],
            kill_chain_phase: "domain-dominance",
        },
        "A-Rc4Kerberos" => CheckMeta {
            title: "Service accounts not set to use AES for Kerberos",
            hypothetical_impact: "The encryption types of the account are not set, or list RC4 without AES, so its tickets may use RC4. RC4 service tickets are much cheaper to crack offline than AES ones, so a weak service password is found much sooner.",
            remediation: "Check that the service supports AES. In one maintenance window, reset the account password so that AES keys exist, and update the service and any keytab with it. Then set msDS-SupportedEncryptionTypes to 0x18 (AES128 + AES256), and watch Event ID 4769 for RC4 tickets and failures.",
            mitre: &["T1558.003"],
            control_areas: &["ADP-09", "ADP-05"],
            kill_chain_phase: "privilege-escalation",
        },
        "A-BadSuccessor" => CheckMeta {
            title: "Delegated Managed Service Accounts present (badSuccessor exposure)",
            hypothetical_impact: "On a Windows Server 2025 DC without the August 2025 or later security updates, whoever can write certain dMSA attributes can link the dMSA to any account, including Tier-0, and gain its rights (CVE-2025-53779). This check only finds dMSA objects that already exist; it does not test who can create one.",
            remediation: "Install the current security updates on every Windows Server 2025 DC. Then review who can create objects in each OU (CreateChild) and who can write msDS-ManagedAccountPrecededByLink and msDS-GroupMSAMembership, and remove the rights that no administrator needs.",
            mitre: &["T1098.007"],
            control_areas: &["ADP-29"],
            kill_chain_phase: "privilege-escalation",
        },
        "A-PasswordPolicy" => CheckMeta {
            title: "Weak domain password policy",
            hypothetical_impact: "Short or simple passwords fall to password spraying and to offline cracking (for example after Kerberoasting). Without a lockout threshold, online guessing can go on without limit.",
            remediation: "Warn users and list the service accounts first. Set minimum length 14, complexity on and history 24, with a lockout threshold that typing mistakes do not reach (for example 10). If passwords have never expired so far, change the old service-account passwords before you set a maximum age: passwords older than the limit can expire at once.",
            mitre: &["T1110.003"],
            control_areas: &["ADP-07"],
            kill_chain_phase: "initial-access",
        },
        "A-DsHeuristics" => CheckMeta {
            title: "dSHeuristics allows anonymous LDAP or weakens AdminSDHolder",
            hypothetical_impact: "Character 7 set to '2' lets anyone read the directory without credentials, as far as its ACLs allow. Character 16 other than '0' leaves operator groups out of AdminSDHolder protection.",
            remediation: "Write down the current value. Find the applications that still use anonymous LDAP and move them to authenticated binds. If character 16 is set, first agree how the delegated operators keep their access. Then replace only the wrong character with '0', and keep every other character and the length: each position has its own meaning, so deleting one shifts the rest.",
            mitre: &["T1087.002"],
            control_areas: &["ADP-01", "ADP-10"],
            kill_chain_phase: "enumeration",
        },
        "A-PreWin2000" => CheckMeta {
            title: "Pre-Windows 2000 Compatible Access has a broad member",
            hypothetical_impact: "Everyone or Authenticated Users in this built-in group can read the attributes of users and groups → any account they cover can map the whole domain.",
            remediation: "Also look for Anonymous Logon (S-1-5-7) by hand: this check does not report it. Remove Anonymous Logon and Everyone after confirming that no old system needs them. Authenticated Users may be there by default: test its removal in a pilot, because some applications read group membership through it.",
            mitre: &["T1087.002"],
            control_areas: &["ADP-01", "ADP-02"],
            kill_chain_phase: "enumeration",
        },
        "A-ProtectedUsers" => CheckMeta {
            title: "Protected Users group is empty",
            hypothetical_impact: "Protected Users blocks NTLM, DES, RC4 and delegation for its members and limits their TGT to 4 hours. With no members, no admin has that protection.",
            remediation: "Pilot with one or two admin accounts, and reset old passwords first so that AES keys exist. Then add the other human Tier-0 accounts. Never add service or computer accounts, and keep one tested break-glass account outside. Needs DFL ≥ 2012 R2 for the DC-side protection.",
            mitre: &["T1550.002"],
            control_areas: &["ADP-24"],
            kill_chain_phase: "privilege-escalation",
        },
        "A-GuestEnabled" => CheckMeta {
            title: "Built-in Guest account is enabled",
            hypothetical_impact: "Guest can let people without an account of their own connect. They can reach whatever is open to Guests or Everyone, and their actions cannot be tied to a person.",
            remediation: "Check whether a share or printer still relies on Guest, and give its users real accounts. Then disable the account. The policy 'Accounts: Guest account status' keeps the local Guest disabled on computers.",
            mitre: &["T1078.001"],
            control_areas: &["ADP-02", "ADP-01"],
            kill_chain_phase: "initial-access",
        },
        "A-PasswordInDescription" => CheckMeta {
            title: "User description or info contains an apparent password",
            hypothetical_impact: "Any authenticated user can normally read the description and info attributes. The check looks for text that resembles a password. If it is one, no cracking is needed.",
            remediation: "Confirm that the text is a real password and find out where it is used. Change it first and update whatever uses it: the old value is already known. Then remove it from the flagged attributes only, keep the useful descriptions, and store the new password in a secrets manager.",
            mitre: &["T1552.001"],
            control_areas: &["ADP-06"],
            kill_chain_phase: "initial-access",
        },
        "A-WeakFgpp" => CheckMeta {
            title: "Fine-grained password policy with weak settings",
            hypothetical_impact: "A fine-grained policy overrides the domain policy for its members. One with a minimum length below 8 or no lockout makes those accounts easier to guess or crack.",
            remediation: "Check who the policy applies to (msDS-PSOAppliesTo; msDS-ResultantPSO shows the one in effect for a user) and warn them. Move the service accounts in scope to gMSAs or plan for them first, because a lockout can stop a service. Then set minimum length 14, complexity on and a lockout threshold.",
            mitre: &["T1110.003"],
            control_areas: &["ADP-07"],
            kill_chain_phase: "privilege-escalation",
        },
        "A-CleartextSecret" => CheckMeta {
            title: "Password stored in userPassword or unixUserPassword",
            hypothetical_impact: "Some sync and provisioning tools write a password into these attributes. Anyone who can read them gets the credential, or a hash of it. This check does not read SYSVOL or Group Policy Preferences files.",
            remediation: "Find out at once which account and which applications use the value. Change the password together with them, and move those applications to a secrets manager. Then clear the attribute, and fix the tool that writes it so that the value does not come back.",
            mitre: &["T1552"],
            control_areas: &["ADP-06"],
            kill_chain_phase: "initial-access",
        },
        "A-DomainReversiblePwd" => CheckMeta {
            title: "Domain policy stores new passwords with reversible encryption",
            hypothetical_impact: "New passwords in the domain are stored so that they can be recovered as cleartext. Anyone with DCSync rights, or with a full offline copy of a DC, can read them.",
            remediation: "Check whether CHAP or Digest authentication depends on this, and replace it first. Then turn off 'Store passwords using reversible encryption' in the GPO that sets the domain password policy; a direct edit of pwdProperties is overwritten by that GPO. Have passwords changed in stages, Tier-0 first: the recoverable copies stay until each change.",
            mitre: &["T1552.001"],
            control_areas: &["ADP-08", "ADP-07"],
            kill_chain_phase: "domain-dominance",
        },
        "A-FunctionalLevel" => CheckMeta {
            title: "Domain functional level below Windows Server 2016",
            hypothetical_impact: "Older levels lack protections: below 2008 no AES for Kerberos, below 2012 R2 no DC-side Protected Users protection or authentication policies. An old level can also mean that old DCs are still in use.",
            remediation: "Replace the DCs that run versions older than Windows Server 2016. Check that replication is healthy and that applications support the new level, and take a backup. Then raise the level of every domain, and after that the forest level. Plan it as a one-way change.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-24", "ADP-09"],
            kill_chain_phase: "privilege-escalation",
        },

        // --- AD CS ESC (A-Esc*, A-AdcsEsc) ---
        "A-AdcsEsc" => CheckMeta {
            title: "AD CS template and CA object misconfigurations (ESC1-5, 9, 13-15, 17)",
            hypothetical_impact: "A low-privileged account may be able to obtain a certificate that lets it log on as another account, up to DA, or (ESC17) impersonate a TLS server. ESC types outside this list are not covered by this check.",
            remediation: "Stop publishing templates that nobody uses. For the others, check which systems enrol, then limit enrolment to those groups. Turn off 'Supply in the request' where AD can build the subject, after a test on a copy of the template. Where AD cannot, plan for manager approval: it stops unattended enrolment and renewal, so pilot that on a copy too. Review the certificates already issued: fixing a template does not revoke them.",
            mitre: &["T1649"],
            control_areas: &["ADP-12", "ADP-13"],
            kill_chain_phase: "privilege-escalation",
        },
        "P-Sccm" => CheckMeta {
            title: "SCCM / MECM deployment and System Management container ACL",
            hypothetical_impact: "SCCM site servers can push software to every managed host; a broad principal writable on the System Management container can take over SCCM clients and reach the site servers (Tier-0).",
            remediation: "Treat SCCM site servers as Tier-0. Give the site-server computer accounts explicit rights on the System Management container and confirm that publishing works, then remove the write, ownership and permission rights of broad principals, but keep read access: clients find the site through it. Move clients to enhanced HTTP or HTTPS before you retire the Network Access Account.",
            mitre: &["T1072"],
            control_areas: &["ADP-04", "ADP-15"],
            kill_chain_phase: "lateral-movement",
        },
        "P-Exchange" => CheckMeta {
            title: "On-prem Exchange privilege (groups + PrivExchange domain write)",
            hypothetical_impact: "A member of a high-privilege Exchange group, or an Exchange group with WriteDACL on the domain head, can grant itself DS-Replication rights and run DCSync.",
            remediation: "Review the people in the Exchange groups and remove those who do not need it. Leave the Exchange server accounts and the nested Exchange groups in place, because Exchange depends on them. To reduce Exchange rights on the domain, install a supported cumulative update and run Setup /PrepareAD; do not edit those ACEs by hand. Split permissions go further, but change who can create accounts and mailboxes, so plan them.",
            mitre: &["T1003.006"],
            control_areas: &["ADP-04", "ADP-15"],
            kill_chain_phase: "domain-dominance",
        },
        "A-AdcsCa" => CheckMeta {
            title: "CA-side AD CS hygiene (weak signature, expiry, NTAuth, ESC8 surface)",
            hypothetical_impact: "A weak CA signature, a foreign CA in NTAuth or an unprotected web-enrollment endpoint can let an attacker forge a certificate, or relay a logon to get one, and act as another account. If a CA certificate that is still in use expires, certificate logon and renewal stop. LDAP does not show whether web enrollment is on or protected; `adhammer enum esc8-epa` tests that.",
            remediation: "Renew CA certificates before they expire and move to SHA-256 or stronger, under change control, and distribute the new chain first. Before you remove a certificate from NTAuth, confirm that no smart-card, VPN or Wi-Fi logon uses that CA. For web enrollment, require HTTPS and EPA after testing clients, or remove the role if nobody uses it.",
            mitre: &["T1649"],
            control_areas: &["ADP-12", "ADP-13"],
            kill_chain_phase: "privilege-escalation",
        },

        "A-WeakCertKeySize" => CheckMeta {
            title: "Cert template with weak key size (< 2048)",
            hypothetical_impact: "512-bit RSA keys can be factored, and 1024-bit keys are deprecated as too weak. Whoever recovers the private key can use the certificate as its owner.",
            remediation: "Check that the enrolling devices support larger keys, then set the template's minimum key size to 2048 or more (msPKI-Minimal-Key-Size). Version 1 templates cannot be edited: duplicate them, set the size on the copy and publish that. Re-enrol the current holders afterwards: certificates already issued keep the old key.",
            mitre: &["T1552.004"],
            control_areas: &["ADP-12"],
            kill_chain_phase: "privilege-escalation",
        },

        // --- Anomaly extra (A-*) ---
        "A-AnonLdap" => CheckMeta {
            title: "Anonymous LDAP operations allowed (dSHeuristics)",
            hypothetical_impact: "Anyone on the network can read accounts and groups without credentials, as far as the ACLs allow → a ready target list for spraying and roasting.",
            remediation: "Find the applications that still use anonymous LDAP and move them to authenticated binds. Then replace character 7 of dSHeuristics with '0' and keep every other character and the length. LDAP signing and channel binding are separate settings: audit them first (Event IDs 2889, 3074 and 3075) and fix the clients before you enforce them.",
            mitre: &["T1087.002"],
            control_areas: &["ADP-01", "ADP-10"],
            kill_chain_phase: "enumeration",
        },
        "A-AdminSdExclusion" => CheckMeta {
            title: "AdminSDHolder excludes operator groups (dSHeuristics)",
            hypothetical_impact: "One or more of Account, Server, Print and Backup Operators is left out of SDProp, so a weakened ACL on its members is not repaired unless another protected group covers them. Whoever can change those accounts can gain operator rights.",
            remediation: "Find out why the exclusion was made; often a help desk manages those members. That delegated access ends with this change, because the members stop inheriting OU permissions at the next SDProp run, so agree on another way first. Write down the current value, then replace character 16 of dSHeuristics with '0' and keep every other character and the length.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-22", "ADP-03"],
            kill_chain_phase: "persistence",
        },
        "A-PrivPwdNeverExpires" => CheckMeta {
            title: "Privileged accounts with non-expiring passwords",
            hypothetical_impact: "A privileged password that never changes stays valid for whoever learned it, however long ago.",
            remediation: "Find out whether a service or task uses the account, and move services to gMSAs. Change the password and update whatever uses it first, then clear DONT_EXPIRE_PASSWORD. In the other order, a password older than the maximum age expires at once and can stop a service.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-07", "ADP-22"],
            kill_chain_phase: "persistence",
        },
        "A-DesOnly" => CheckMeta {
            title: "Accounts restricted to DES Kerberos keys",
            hypothetical_impact: "DES uses a 56-bit key that can be found by brute force, so a captured ticket that is encrypted with the account's DES key gives up that key however strong the password is.",
            remediation: "Find the application that needed DES and confirm that it supports AES. In one maintenance window, clear USE_DES_KEY_ONLY, reset the password so that AES keys are created, and update the service and any keytab with it. Then set msDS-SupportedEncryptionTypes to 0x18 (AES128 + AES256).",
            mitre: &["T1558.003"],
            control_areas: &["ADP-09", "ADP-05"],
            kill_chain_phase: "privilege-escalation",
        },

        // --- Stale (S-*) ---
        "S-Inactive" => CheckMeta {
            title: "Inactive accounts (no recorded logon in >180 days)",
            hypothetical_impact: "Nobody notices when an unused account is taken over, and its old password may be known already.",
            remediation: "Computer and disabled accounts are counted here too: handle computers as described for S-StaleComputers. For people and services, ask the owner or manager first: some work rarely or are on long leave, and lastLogonTimestamp can be up to 14 days behind. Disable the account, wait (for example 30 days), then delete it. Never delete built-in accounts such as krbtgt or Guest.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-26"],
            kill_chain_phase: "initial-access",
        },
        "S-UnsupportedOs" => CheckMeta {
            title: "Unsupported / end-of-life operating systems in the domain",
            hypothetical_impact: "Systems without security updates keep known holes open. An attacker who gets SYSTEM on one can take the credentials of whoever logs on there.",
            remediation: "List what each system does and plan its replacement. Until then, isolate it in its own network segment, use Extended Security Updates where they are offered, and never log on to it with privileged accounts. The check goes by OS name (2000, XP, 2003, Vista, 2008, 7, 2012): systems that receive extended updates also appear, and Windows 8 and 8.1 do not.",
            mitre: &["T1078.001"],
            control_areas: &["ADP-26"],
            kill_chain_phase: "lateral-movement",
        },
        "S-OldPassword" => CheckMeta {
            title: "Account passwords not changed in >2 years",
            hypothetical_impact: "An old password is more likely to have been reused, leaked or cracked, and it still works.",
            remediation: "Change the passwords of service and privileged accounts first, in small groups, and update whatever uses them (or move them to gMSAs). Only then turn on or shorten expiry: otherwise every older password expires at once. Do not reset computer accounts by hand; see S-MachinePwAge. For people, a long unique password with MFA matters more than frequent changes.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-07", "ADP-26"],
            kill_chain_phase: "initial-access",
        },
        "S-StaleComputers" => CheckMeta {
            title: "Stale computers (no logon in >180 days)",
            hypothetical_impact: "An unused computer account is still a valid domain identity. Whoever has the old machine, its disk or a backup can use the stored machine password.",
            remediation: "`dsquery computer -inactive 26` lists candidates (the number is in weeks). Rule out cluster names, spare machines and devices that are rarely online. Disable first and wait. Before you delete, save any BitLocker recovery keys and LAPS passwords stored with the computer object.",
            mitre: &["T1078.001"],
            control_areas: &["ADP-26"],
            kill_chain_phase: "persistence",
        },
        "S-MachinePwAge" => CheckMeta {
            title: "Machine account password not rotated in >180 days",
            hypothetical_impact: "Windows computers normally change this password every 30 days. If it is old, a hash captured long ago still works and allows silver tickets for that host, or the computer no longer exists.",
            remediation: "Check whether the host still exists; if not, handle it as a stale computer. If it does, check the policies 'Domain member: Maximum machine account password age' (default 30 days) and 'Domain member: Disable machine account password changes' (should be Disabled), and run Test-ComputerSecureChannel on it (on a DC, use dcdiag instead). Cluster and non-Windows accounts can follow their own schedule.",
            mitre: &["T1550.002"],
            control_areas: &["ADP-27", "ADP-20"],
            kill_chain_phase: "persistence",
        },
        "S-LapsExpired" => CheckMeta {
            title: "LAPS password expired but not rotated",
            hypothetical_impact: "The expiration time in AD has passed without a new one, so the password was probably not changed. Whoever learned it earlier can still use it.",
            remediation: "Check first whether the computer is simply offline: rotation runs on the computer itself. If it is online, check its LAPS policy, its event log and its right to update its own password. To force a change with Windows LAPS, run Reset-LapsPassword on the computer, or mark the password as expired now with Set-LapsADPasswordExpirationTime. With legacy LAPS, use Reset-AdmPwdPassword. The two remote commands take effect only when the computer next processes its policy, so confirm that the expiration time moves forward.",
            mitre: &["T1078.003"],
            control_areas: &["ADP-06", "ADP-27"],
            kill_chain_phase: "lateral-movement",
        },
        "S-DuplicateSpn" => CheckMeta {
            title: "Duplicate SPN on two or more accounts",
            hypothetical_impact: "With one SPN on more than one account, Kerberos cannot tell which key to use, so logons to the service fail or fall back to NTLM. An unexpected duplicate can also be a sign of tampering.",
            remediation: "List duplicates with `setspn -X`. Find out which account the service really runs as, remove the SPN from every other account with `setspn -D <SPN> <account>`, then test the service.",
            mitre: &["T1558.003"],
            control_areas: &["ADP-05"],
            kill_chain_phase: "lateral-movement",
        },
        "S-NeverLoggedOn" => CheckMeta {
            title: "Enabled accounts created >90 days ago with no recorded logon",
            hypothetical_impact: "Such an account often still has its first, weak or shared password, and nobody notices when someone else uses it.",
            remediation: "Check lastLogon on each DC, because the replicated value can be missing. Ask who requested the account and whether it is still planned to be used. If nobody claims it, disable it, wait, then delete it.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-26"],
            kill_chain_phase: "initial-access",
        },
        "S-DisabledInPrivGroup" => CheckMeta {
            title: "Disabled accounts still stamped privileged (adminCount=1)",
            hypothetical_impact: "adminCount=1 marks an account that is, or once was, in a protected group. If a disabled account still is in one, enabling it gives its privileges back at once.",
            remediation: "Leave krbtgt alone here: it is always disabled and carries adminCount=1, so it can appear, and the domain cannot work without it (its password rotation is a separate procedure, see A-KrbtgtAge). Leave the built-in Administrator (RID 500) too: it is protected in its own right. For the other accounts, check nested membership too and remove them from protected groups. Then clear adminCount and turn ACL inheritance back on by hand: SDProp does not do either. Delete an account only after a waiting period.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-22", "ADP-26"],
            kill_chain_phase: "persistence",
        },

        // --- Trusts (T-*) ---
        "T-Rc4Trust" => CheckMeta {
            title: "Trust uses RC4 encryption",
            hypothetical_impact: "RC4 is weaker than AES. Whoever recovers the trust key can forge tickets that cross the trust. This flag is used on trusts with non-Windows (MIT) Kerberos realms.",
            remediation: "Confirm that both sides support AES. Add AES on both sides (on the Windows side of a realm trust: `ksetup /addenctypeattr <realm> AES256-CTS-HMAC-SHA1-96`), reset the trust password on both sides, and log on across the trust. Check with klist that the new cross-realm tickets use AES in every direction you need, because a logon alone can still succeed with RC4. Only then remove RC4.",
            mitre: &["T1558.001"],
            control_areas: &["ADP-25", "ADP-09"],
            kill_chain_phase: "privilege-escalation",
        },
        "T-SelectiveAuth" => CheckMeta {
            title: "Trust does not enforce selective authentication",
            hypothetical_impact: "Users from the trusted side can authenticate to every computer that the trust reaches — no allow-list.",
            remediation: "List which users of the other side use which servers here. Give those groups 'Allowed to authenticate' on those computer objects first, then turn on selective authentication and test. In the other order, new logons across the trust fail until the right is granted.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-25"],
            kill_chain_phase: "lateral-movement",
        },
        "T-SidFiltering" => CheckMeta {
            title: "Trust does not enforce SID filtering",
            hypothetical_impact: "An attacker who controls the trusted side can add SIDs of this domain to a ticket (sIDHistory) and act with those rights, up to DA. Forest trusts filter SIDs by default even without the quarantine flag that this check reads, so confirm the real state of a forest trust first.",
            remediation: "Check first whether migrated users still reach resources through sIDHistory, and give their new accounts access. External trust: `netdom trust <TrustingDomain> /domain:<TrustedDomain> /Quarantine:Yes`. Forest trust: the same command with /EnableSIDHistory:No. Do not use /Quarantine:Yes on a forest trust: it accepts only SIDs from the directly trusted domain, so users from other domains of that forest lose access.",
            mitre: &["T1134.005"],
            control_areas: &["ADP-25", "ADP-22"],
            kill_chain_phase: "domain-dominance",
        },
        "T-TgtDelegation" => CheckMeta {
            title: "TGT delegation across forest trust enabled",
            hypothetical_impact: "TGTs of this forest's users can be forwarded to servers in the other forest that are trusted for unconstrained delegation. Whoever controls such a server can reuse them.",
            remediation: "Confirm the current state first: DCs with the July 2019 or later updates already block this unless someone turned it back on. Check whether a service in the other forest still needs unconstrained delegation, and move it to constrained or resource-based delegation. Then block forwarding with `netdom trust <ThisForest> /domain:<OtherForest> /EnableTgtDelegation:No`. For this option the trusted side, whose users are protected, comes first.",
            mitre: &["T1550.002"],
            control_areas: &["ADP-25", "ADP-04"],
            kill_chain_phase: "domain-dominance",
        },
        "T-TransitiveExternal" => CheckMeta {
            title: "Transitive trust that is not a forest trust",
            hypothetical_impact: "A transitive trust that is not a forest trust can extend trust to domains behind the direct partner, so a compromise there can reach this domain indirectly.",
            remediation: "Check the trust type first: a transitive Kerberos realm trust also appears here, and for that type `netdom trust <TrustingDomain> /domain:<Realm> /Transitive:No` limits it, once you know that nobody uses the realms behind the partner. For a trust with another AD domain, find out what it is for and who uses it. If only the direct partner is needed, plan a new non-transitive external trust; if the whole forest is needed, plan a forest trust with SID filtering. Test access before you remove the old trust.",
            mitre: &["T1078.002"],
            control_areas: &["ADP-25"],
            kill_chain_phase: "lateral-movement",
        },

        // --- Hygiene (H-*, but mostly under P-* / A-* now) ---
        // Fallback: any check id not listed above.
        _ => UNKNOWN,
    }
}

// ---- 1.4.7 WS-CTRLMAP: taxonomy roll-up + CI gate ----

/// Every populated `control_areas[]` tag must be one of these — keeps the taxonomy from
/// growing sideways without a matching entry in `docs/CONTROL_AREAS.md`. New codes go
/// here first, then get their `## ADP-NN` section in the doc, then get referenced from
/// individual checks.
pub const CONTROL_AREAS: &[&str] = &[
    "ADP-01", // Passive Enumeration (RootDSE / anonymous LDAP / DNS zones)
    "ADP-02", // User & Computer Enumeration (SAMR / LSAT)
    "ADP-03", // Group & ACL Enumeration
    "ADP-04", // Delegation Configuration (Unconstrained / Constrained / RBCD)
    "ADP-05", // Kerberos Pre-Auth & Roasting (AS-REP / Kerberoast)
    "ADP-06", // Credential Exposure (LAPS / gMSA / GPP cpassword / description)
    "ADP-07", // Password Policy (weak default / FGPP / never-expires)
    "ADP-08", // Reversible Encryption (per-account + domain-wide)
    "ADP-09", // Weak Kerberos Ciphers (RC4 / DES-only)
    "ADP-10", // LDAP Signing / Channel Binding
    "ADP-11", // SMB Signing / Message Integrity
    "ADP-12", // Certificate Services Templates (ESC1-15)
    "ADP-13", // Certificate Template Configuration (enrollment ACLs)
    "ADP-14", // Machine Account Quota
    "ADP-15", // Coercion Primitives (Spooler / PetitPotam / MS-EFSR)
    "ADP-16", // NTLM Relay
    "ADP-17", // DCSync Rights (GetChanges / GetChangesAll)
    "ADP-18", // Shadow Credentials (msDS-KeyCredentialLink)
    "ADP-19", // DCShadow
    "ADP-20", // Golden / Silver / Diamond / Sapphire Ticket forge
    "ADP-21", // Pass-the-Ticket / Pass-the-Hash / Overpass
    "ADP-22", // Tier-0 Group Population (Domain Admins / Enterprise Admins)
    "ADP-23", // Sensitive Group Hygiene (Backup / Server / Print Operators / Cert Publishers)
    "ADP-24", // Protected Users Adoption
    "ADP-25", // Trust Configuration (SID filter / selective auth / RC4 trust / TGT delegation)
    "ADP-26", // Dormant / Stale Accounts
    "ADP-27", // Machine Password Rotation
    "ADP-28", // krbtgt Password Rotation
    "ADP-29", // dMSA / BadSuccessor
    "ADP-30", // GPO Ownership / Creation Rights
];

/// The complete set of accepted kill-chain phases. Generic offensive terminology —
/// intentionally not tied to any cert body or vendor curriculum. `UNKNOWN` returns
/// `""` for `kill_chain_phase`; the CI gate rejects an empty non-unknown check.
pub const KILL_CHAIN_PHASES: &[&str] = &[
    "enumeration",
    "initial-access",
    "privilege-escalation",
    "lateral-movement",
    "persistence",
    "domain-dominance",
];

#[cfg(test)]
mod tests {
    use super::*;

    /// UNKNOWN default must remain intentionally empty — that's how unknown check IDs
    /// route to the "no description available" render path.
    #[test]
    fn unknown_default_stays_empty() {
        let u = describe("Z-DoesNotExistAnywhere");
        assert!(u.title.is_empty());
        assert!(u.control_areas.is_empty());
        assert!(u.kill_chain_phase.is_empty());
    }

    /// The shipped half of this file. Scanning the source instead of walking `registry_ids()`
    /// also covers entries that are not registry ids (`A-AnonLdap`, `A-AdminSdExclusion`, …).
    fn shipped_source() -> &'static str {
        include_str!("check_meta.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("split always yields a first part")
    }

    /// Every `CVE-` token that is not `CVE-<4 digits>-<4+ digits>`, in any letter case.
    fn malformed_cves(text: &str) -> Vec<String> {
        let upper = text.to_ascii_uppercase();
        upper
            .match_indices("CVE-")
            .filter_map(|(at, _)| {
                let token: String = upper[at..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                let parts: Vec<&str> = token.split('-').collect();
                let digits = |s: &str| s.chars().all(|c| c.is_ascii_digit());
                let valid = parts.len() == 3
                    && parts[1].len() == 4
                    && digits(parts[1])
                    && parts[2].len() >= 4
                    && digits(parts[2]);
                (!valid).then_some(token)
            })
            .collect()
    }

    #[test]
    fn malformed_cve_detector_accepts_only_real_shapes() {
        for good in [
            "(CVE-2025-53779).",
            "CVE-2014-1812,",
            "cve-2021-42278",
            "no id",
        ] {
            assert!(malformed_cves(good).is_empty(), "rejected `{good}`");
        }
        for bad in [
            "CVE-2024-BadSuccessor",
            "CVE-2024-123",
            "CVE-24-12345",
            "CVE-2024",
            "CVE-2024-1234x",
            "cve-xxxx-1234",
        ] {
            assert_eq!(malformed_cves(bad).len(), 1, "accepted `{bad}`");
        }
    }

    /// These texts ship in every HTML/JSON report, so a made-up CVE number is a false claim.
    #[test]
    fn texts_have_no_malformed_cve() {
        let bad = malformed_cves(shipped_source());
        assert!(bad.is_empty(), "malformed CVE ids in check texts: {bad:?}");
    }

    /// Lab account names must never reach a report. The name is assembled at compile time so
    /// this test does not put it back into the source.
    #[test]
    fn texts_have_no_lab_account() {
        let lab_account = concat!("lab", "user");
        assert!(
            !shipped_source().to_ascii_lowercase().contains(lab_account),
            "a lab account name is in the check texts"
        );
    }
}
