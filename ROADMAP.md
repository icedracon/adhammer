# Roadmap

ADhammer is a defensive, one-shot Active Directory audit CLI.

## Planned milestones

1. **Core library and findings format.** Stabilize and document the `adhammer-core` library API and build its documentation on docs.rs.
   Publish findings JSON Schema v1 with an evidence field and three statuses (Observed, Validated, Validation-owed).
2. **Export, control mapping, and testing.** Add SARIF export and map each finding to applicable ATT&CK techniques, D3FEND countermeasures, CIS recommendations, and ANSSI guidance.
   Build a test AD lab generator with reusable fixtures and fuzz parsers in CI, including EVTX ingestion.
3. **CA-side AD CS checks.** Score ESC8 using an Extended Protection for Authentication (EPA) check and add checks for ESC12 and ESC17.
   Flag foreign certificates in NTAuth, weak CA certificate signatures, and approaching or past CA certificate expiry.
4. **RC4 retirement.** Inspect account encryption types, accounts without AES keys, the `krbtgt` account, and trusts.
   Parse Kerberos events 4768 and 4769 from offline EVTX files to list what could break when RC4 is disabled.
5. **NTLM retirement.** Check `LmCompatibilityLevel` and identify NTLMv1 use. Parse NTLM audit logs offline to map dependencies before disabling NTLM.
6. **GPO and SYSVOL analysis from Linux.** Check rights on Group Policy Containers (GPCs) and the `gPLink` attribute, inspect `gPCFileSysPath`, and flag added client-side extensions (CSEs).
   Review SYSVOL ACLs and identify writable logon scripts.
7. **AD-integrated DNS (ADIDNS).** Review zone and node ACLs, ownership, record-creation rights, and DnsAdmins membership.
   Flag wildcard and dangling records and check the Global Query Block List (GQBL).
8. **Effective rights on secrets.** Expand nested group membership to identify who can read LAPS v2 and DSRM passwords or access gMSA and dMSA credentials.
9. **Persistence checks.** Detect AdminSDHolder ACL drift, orphaned `adminCount` flags, duplicate KeyCredential entries, KeyCredential keys affected by ROCA, and DCShadow traces.
10. **Prioritizing access fixes.** Score dangerous access control entries (ACEs) as findings, group related attack paths, and identify chokepoints shared by multiple paths.
11. **Trusts and relay exposure.** Assess trusts and build a relay and coercion matrix that names the GPO setting that addresses each exposure.
    Add offline import of ADExplorer snapshots and BloodHound CE JSON, and support custom tiers defined in YAML.
12. **Reporting and release.** Add CIS and ANSSI domain scoring, ATT&CK Navigator export, rollback instructions and GPO references in fix scripts, and a WCAG 2.1 AA HTML report.
    Publish a signed, reproducible release, Debian and Nix packages, and an audit guide for small organizations.
