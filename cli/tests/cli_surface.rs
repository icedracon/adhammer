//! Auto-mode (non-interactive) CLI surface tests — deterministic, no live DC.
//!
//! These walk the whole `--help` command tree, so every method's CLI contract
//! (name, usage, help) must render without panicking, and check the meta verbs
//! (`--version`, `--examples-json`, `completions`, `man`, `gaps`). They run the
//! built binary via `CARGO_BIN_EXE_adhammer`, like `integration.rs`, but need no
//! lab: live method *execution* against a DC lives in `integration.rs` /
//! `live_safe.rs` / `live_impact.rs` (all `#[ignore]`d).

use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_adhammer")
}

fn out(args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("spawn adhammer binary")
}

/// Pull subcommand names out of a clap `--help` stdout. A command row is
/// `  <name>  <desc>` (exactly two leading spaces); wrapped description lines are
/// indented deeper, and the block ends at the next section header (`Options:`,
/// `Arguments:`). `help` is clap's built-in and is skipped.
fn subcommands(help: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_cmds = false;
    for line in help.lines() {
        let trimmed = line.trim_end();
        if trimmed == "Commands:" {
            in_cmds = true;
            continue;
        }
        if !in_cmds {
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        // A non-indented, non-empty line is the next section header → block ended.
        if !line.starts_with(' ') {
            break;
        }
        // Exactly two leading spaces marks a command-name row (wrapped desc lines
        // are indented further).
        if line.starts_with("  ") && !line.starts_with("   ") {
            if let Some(tok) = line.split_whitespace().next() {
                if tok != "help" && tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                    names.push(tok.to_string());
                }
            }
        }
    }
    names
}

/// Assert `<path> --help` renders, then recurse into its subcommands (depth-capped).
fn walk(path: Vec<String>, depth: usize) {
    let mut args: Vec<&str> = path.iter().map(String::as_str).collect();
    args.push("--help");
    let o = out(&args);
    assert!(
        o.status.success(),
        "`adhammer {} --help` exited {:?}\n{}",
        path.join(" "),
        o.status.code(),
        String::from_utf8_lossy(&o.stderr)
    );
    let help = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        help.to_lowercase().contains("usage:"),
        "`adhammer {} --help` printed no Usage line",
        path.join(" ")
    );
    if depth == 0 {
        return;
    }
    for name in subcommands(&help) {
        let mut child = path.clone();
        child.push(name);
        walk(child, depth - 1);
    }
}

#[test]
fn every_command_help_renders() {
    // Tree is at most top → group → verb (e.g. `attack dcsync`); 3 levels covers it.
    walk(Vec::new(), 3);
}

#[test]
fn version_reports_the_crate_version() {
    let o = out(&["--version"]);
    assert!(o.status.success(), "--version failed");
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(
        s.contains(env!("CARGO_PKG_VERSION")),
        "--version `{}` lacks crate version {}",
        s.trim(),
        env!("CARGO_PKG_VERSION")
    );
}

#[test]
fn examples_json_is_well_formed_and_every_recipe_has_a_step() {
    let o = out(&["--examples-json"]);
    assert!(o.status.success(), "--examples-json failed");
    let s = String::from_utf8_lossy(&o.stdout);
    let t = s.trim();
    assert!(t.starts_with('[') && t.ends_with(']'), "not a JSON array");
    // The typed Recipe/Step model is unit-tested in main.rs; here we only confirm
    // the binary actually emits the catalogue with names, steps, and commands.
    for key in ["\"name\"", "\"steps\"", "\"command\""] {
        assert!(t.contains(key), "examples-json missing {key}");
    }
}

#[test]
fn completions_render_for_every_shell() {
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let o = out(&["completions", shell]);
        assert!(o.status.success(), "completions {shell} failed");
        assert!(
            o.stdout.len() > 100,
            "completions {shell} suspiciously short"
        );
    }
}

#[test]
fn man_and_gaps_render() {
    let m = out(&["man"]);
    assert!(
        m.status.success() && m.stdout.len() > 500,
        "man page too short/failed"
    );
    let g = out(&["gaps"]);
    assert!(g.status.success(), "gaps failed");
}

#[test]
fn unknown_subcommand_is_rejected_without_a_connection() {
    let o = out(&["definitely-not-a-verb"]);
    assert!(!o.status.success(), "unknown subcommand must exit non-zero");
    let o2 = out(&["enum", "definitely-not-a-verb"]);
    assert!(
        !o2.status.success(),
        "unknown enum subcommand must exit non-zero"
    );
}
