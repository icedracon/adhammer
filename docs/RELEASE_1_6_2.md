# ADhammer 1.6.2 — Release post draft (for GitHub Releases + launch channels)

> Human-readable release story — distinct from CHANGELOG.md, which is technical
> and complete. Paste this to the GitHub Release page on publish day. One-shot
> asset; remove after 1.6.2 ships.

---

**Title**: ADhammer 1.6.2 — the wizard does what you type

**Tag**: v1.6.2

**Pre-release**: No (patch release)

**Release body (paste to GitHub)**:

---

A bug-fix patch that sharpens the first thing a new operator touches — the
interactive setup wizard — and the error path they hit when a bind is refused.

**Fixed**
- **Wizard prompts no longer append to the default.** `dialoguer`'s pre-filled
  buffer meant a fresh operator who typed `Administrator` at the user prompt got
  `administratorAdministrator` (default + typed), and `corp.local` + `lab.example`
  → `corp.locallab.example` on the domain prompt. All 37 prompts now show the
  default in `[parens]` and let typing replace it, as operators expect.
- **The plaintext-LDAP refusal names the CLI flag, not the API field.** The
  "Caused by:" line now reads `--allow-plaintext-ldap`, matching the outer fix
  hint, instead of surfacing the internal `allow_plaintext_bind` struct field as
  operator-facing noise.

**Hardening**
- Expanded offline unit-test coverage across the registry-hive / SAM parser, the
  control-graph path finder, the LDAP DER codec, the SYSVOL Group-Policy
  (GPP cpassword / GptTmpl) parsers, and the graph-export JSON writer —
  exercising malformed-input, boundary, and known-answer paths that previously
  had none. No behavior change; parser robustness only.

**Upgrade**
```sh
cargo install --locked adhammer --force
```

**What's next**
Continued collection-surface and report-format work on the 1.6.x line.

Full technical detail: [CHANGELOG.md](CHANGELOG.md).
