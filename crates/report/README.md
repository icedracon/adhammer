<p align="center">
  <img src="https://raw.githubusercontent.com/icedracon/adhammer/main/docs/logo.svg" alt="ADhammer" width="200"/>
</p>

<h1 align="center">adhammer-report</h1>

<p align="center"><em>Aggregation + risk scoring → JSON / HTML / Markdown / text reports.</em></p>

<p align="center">
  <a href="https://crates.io/crates/adhammer-report"><img src="https://img.shields.io/crates/v/adhammer-report?color=2ea8ff&style=flat-square" alt="crates.io"/></a>
  <a href="https://docs.rs/adhammer-report"><img src="https://img.shields.io/docsrs/adhammer-report?color=2ea8ff&style=flat-square" alt="docs.rs"/></a>
  <img src="https://img.shields.io/badge/MSRV-1.89-2ea8ff?style=flat-square" alt="MSRV 1.89"/>
  <a href="../../LICENSE"><img src="https://img.shields.io/badge/license-MIT-2ea8ff?style=flat-square" alt="License: MIT"/></a>
</p>

---

## What it is

Aggregates a `Vec<Finding>` + attack paths into a scored `Report` and
renders it into six formats. Each one shows the evidence status of every
finding (observed, validated, validation owed):

- **JSON** — machine-readable; consumed by CI / SIEM / downstream
  scoring pipelines.
- **HTML** — one self-contained page in a light and a dark theme: the
  listed access paths with the link to cut first, the fixes as a list to
  search, tick off and print, and every check as an open or closed gate.
  `to_html_with(&snapshot)` adds account, group and computer icons. The page embeds
  subsets of Inter and Big Shoulders (SIL Open Font License 1.1, texts in
  `assets/`).
- **Markdown** — PDF-friendly. Every attack chain rendered as a
  `principal → [Edge] → target` line.
- **Plain text** — the `to_text_summary(n)` compact form for terminal
  echo or the operator's notes.
- **XLSX** — a workbook with Summary, Findings and AttackPaths sheets.
- **NDJSON** — one JSON event per line for log pipelines.

Scoring is configurable via `RiskConfig` — per-`Category` multipliers
default to security-sensible values (Privileged 1.5, Trusts 1.2,
Anomalies 1.0, Stale 0.5).

## 1.4.10 boundary (BF-8)

`Report::build` runs every user-facing string field of `Finding` and
`AttackPath` through `adhammer_core::sanitize_terminal_output` before
storage. A hostile LDAP attribute value that embeds ANSI CSI or an OSC
title spoof cannot re-materialize in any renderer.

## Install

```toml
[dependencies]
adhammer-report = "1.5"
```

## Related

- [`adhammer`](https://crates.io/crates/adhammer) — the CLI.
- [`adhammer-checks`](https://crates.io/crates/adhammer-checks) —
  produces the findings this crate scores + renders.
- [`adhammer-graph`](https://crates.io/crates/adhammer-graph) —
  produces the `AttackPath` set embedded in the report.

## License

MIT — see [LICENSE](https://github.com/icedracon/adhammer/blob/main/LICENSE).
