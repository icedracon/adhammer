# adhammer 2.0 backlog

Changes that are breaking under SemVer and therefore batched for a future major
release, so the 1.x line stays additive-only (see the SemVer minimum-bump rule).

## Author-declared finding evidence status

Today the findings JSON Schema v1 exposes a per-finding `status`
(`observed` / `validated` / `validation-owed`), but it is **derived at the
output layer** from the evidence a finding carries (see
`crates/report/src/lib.rs::evidence_status` and
`schema/findings-v1.schema.json`). A check cannot yet declare, for example, that
a passive finding is a known surface that is genuinely `validation-owed` even
though it carries snapshot evidence.

For 2.0, make `adhammer_core::Finding` `#[non_exhaustive]` and add an
author-declared `status: EvidenceStatus` field (moving `EvidenceStatus` into
`adhammer-core`). Both are breaking changes to the published `adhammer-core`
API, so they must land together with any other 2.0 breaking changes, never in a
1.x minor.
