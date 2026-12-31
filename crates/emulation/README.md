# adhammer-emulation

**Experimental. Off by default.** No shipping ADhammer crate depends on this; it
is built and tested in CI but wired into nothing yet. It is the safety and
evidence layer for authorized, **lab-only** Active Directory attack emulation.

## What it is — and is not

This crate decides, fail-closed, whether a single emulation run may proceed, and
records every decision in a tamper-evident log. It **does not execute any
attack** and pulls in **no network stack** — the techniques (Kerberoasting,
DCSync, AD CS, delegation) live elsewhere. Keeping the guardrails in their own
`forbid(unsafe_code)` crate with no transport dependency means the component a
client's security review reads first is small, auditable, and cannot reach the
network on its own.

## The six safety controls → code

| Engagement control | Where |
|---|---|
| Schedule / agreed windows | `TimeWindow`; a run outside every window is denied (empty window list = nothing allowed) |
| Rate limiting | `RateLimit`; a sliding window caps admitted runs |
| Confirm before run | `Harness::submit` returns a token; `Harness::confirm` must echo it, and re-checks the time-sensitive gates |
| Forbidden-objects list | `HarnessPolicy::forbidden_principals` |
| Stop button | `StopSwitch`; once tripped, nothing further is admitted, confirmed, or started |
| Immutable journal | `journal` — append-only SHA-256 hash chain, optional HMAC seal, `verify()` re-walks it |

Cross-cutting rules from the contract:

- **Lab only** — `LabAssertion`; an unasserted harness denies every run.
- **Read-only by default** — a technique needing elevation is denied unless the
  request carries `Elevation::ElevatedForRun`; the journal brackets the
  elevation window (`Started` … `Finished`).
- **Decoy-only targets** — a technique in `HarnessPolicy::decoy_only` (e.g.
  DCSync) may act only on a registered decoy principal.

## What it deliberately cannot do

The harness does not own the executor's network connection, so it cannot abort
an **in-flight** operation. `StopSwitch` refuses to admit/confirm/start anything
once tripped, and the executor is expected to poll it; the stop is journaled.
This limit is documented, not hidden.

## Feeding the blue team

Each finished run yields a `DetectionEvent` — technique, MITRE ATT&CK id, the
embeddable `CorrelationId`, and start/finish timestamps. That is the input a
detection-coverage score consumes to answer "did the SOC alert fire for *this*
run, and in time?". Embed the correlation id in the emulation itself (an odd SPN
suffix, the decoy SID, a controllable field of the replication request) so the
match is exact rather than guessed.

## Feature flags

- `hmac-seal` (off by default) — adds `HmacSigner`, a keyed HMAC-SHA256 seal over
  each entry's chain hash, for tamper-*resistance* on top of the chain's
  tamper-*evidence*.

## Status

Scaffolding with full unit + integration coverage of the gating state machine
and the journal. It is **not** live-validated and makes no public capability
claim; it must not be presented as a shipped feature until it earns a row in
`docs/VALIDATION.md`.
