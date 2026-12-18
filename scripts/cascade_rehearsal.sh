#!/usr/bin/env bash
# WS-CASCADE-REHEARSAL — bottom-up `cargo publish --dry-run` rehearsal for
# the 12 publishable adhammer crates. Reveals whether a real crates.io
# cascade would succeed against the current tree WITHOUT publishing anything.
#
# Discipline it enforces:
# - Publish order is derived from `cargo metadata` (never a remembered list),
#   ensuring leaves ship before dependents.
# - Any crate that fails dry-run reveals a real blocker (missing
#   readme/license/repository, unresolvable version, `[patch.crates-io]`
#   pointing at an unpublished sibling, feature-flag mismatch).
# - Runs in --allow-dirty --no-verify --dry-run: never publishes, never
#   requires a clean worktree, never rebuilds a full graph.
#
# Expected states:
# - Clean tree (no [patch.crates-io]): every crate dry-run passes ⇒ cascade
#   is ready.
# - Current dev tree (patches for smb2-client + dcerpc): the first crate
#   whose transitive graph reaches a patched dep fails with "no matching
#   package found". THAT IS THE INTENDED FAIL-CLOSED SIGNAL that the
#   cascade cannot proceed until patches are stripped and their siblings
#   published.
#
# CI expectation: this rehearsal is INFORMATIONAL until the release moment;
# the CI job runs it continue-on-error so it never blocks routine merges.
# Before a real cascade run, verify manually that this reports green.

set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# Bottom-up publish DAG (leaves first). Derived from `cargo metadata` —
# regenerate with `scripts/cascade_rehearsal.sh --print-dag` when the
# internal dependency graph changes.
CRATES=(
  adhammer-ldap
  adhammer-secrets
  adhammer-core
  adhammer-sysvol
  adhammer-graph
  adhammer-checks
  adhammer-report
  adhammer-collector
  adhammer-kerberos
  adhammer-bloodhound
  adhammer
  adhammer-sdk
)

if [[ "${1:-}" == "--print-dag" ]]; then
  cargo metadata --format-version=1 --no-deps 2>/dev/null | \
    python3 -c "
import json, sys
m = json.load(sys.stdin)
pkgs = {p['name']: {d['name'] for d in p['dependencies']
                    if d['name'].startswith('adhammer')}
        for p in m['packages']}
internal = set(pkgs)
order, seen = [], set()
def visit(n):
    if n in seen: return
    seen.add(n)
    for d in pkgs[n]:
        if d in internal: visit(d)
    order.append(n)
for p in sorted(internal):
    visit(p)
for c in order:
    print(c)
"
  exit 0
fi

echo "[cascade-rehearsal] running \`cargo publish --workspace --dry-run\` (DAG order resolved by Cargo)..."
echo "[cascade-rehearsal] $(date -u +%FT%TZ) — HEAD $(git rev-parse --short HEAD 2>/dev/null || echo unknown)"

# Detect fail-close state up front for a clearer report.
PATCHED=0
if grep -qE '^\[patch\.crates-io\]' Cargo.toml; then
  PATCHED=1
  echo "[cascade-rehearsal] NOTE: [patch.crates-io] is present in Cargo.toml"
  echo "[cascade-rehearsal] NOTE: the first crate reaching a patched dep will FAIL — that is the intended fail-closed signal"
fi

# Rehearse the whole cascade in ONE command. `cargo publish --workspace`
# (stable since Cargo 1.90) packages every publishable member in DAG order
# and resolves same-version internal deps against a temporary local overlay
# registry. A per-crate `cargo publish -p X --dry-run` cannot do that: after
# a version bump, `adhammer-core 1.6.2` is not on crates.io yet, so every
# dependent failed with "failed to select a version for adhammer-core ^1.6.2"
# even though the real bottom-up cascade would succeed.
LOG=/tmp/cascade_workspace.log
# --color never: CI sets CARGO_TERM_COLOR=always, and ANSI codes would
# break the "Uploading <crate> v" match below.
if cargo publish --workspace --dry-run --allow-dirty --no-verify --color never >"$LOG" 2>&1; then
  rc=0
else
  rc=1
fi

passed=0
for c in "${CRATES[@]}"; do
  printf "  %-22s ... " "$c"
  if grep -qE "Uploading $c v" "$LOG"; then
    echo "OK"
    passed=$((passed+1))
  else
    echo "not reached"
  fi
done
failed=$(( ${#CRATES[@]} - passed ))

echo
echo "[cascade-rehearsal] summary: $passed OK / $failed not reached out of ${#CRATES[@]}"
if [[ $rc -ne 0 || $failed -gt 0 ]]; then
  echo "[cascade-rehearsal] tail of $LOG:"
  tail -15 "$LOG" | sed 's/^/    /'
  if [[ $PATCHED -eq 1 ]]; then
    echo "[cascade-rehearsal] EXPECTED FAIL-CLOSED: [patch.crates-io] present."
    echo "[cascade-rehearsal] To rehearse a clean cascade: strip [patch.crates-io],"
    echo "[cascade-rehearsal] regenerate Cargo.lock with --locked, and re-run this script."
    exit 2  # distinguish "known fail-closed" from "unknown failure"
  fi
  exit 1
fi

echo "[cascade-rehearsal] green — every crate dry-runs successfully; cascade is ready-shape."
exit 0
