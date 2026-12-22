#!/usr/bin/env python3
"""Pre-publish leak scan — fail the release if a packaged crate carries a
non-synthetic internal AD identifier (domain, private IP, NetBIOS host, or
NT:LM hash pair).

Synthetic placeholders are sanctioned in .githooks/release-allowlist.txt, so a
NEW real identifier — the way an employer's AD domain once reached crates.io —
fails the scan before `cargo publish`.

Usage: prepublish_leak_scan.py [PKGDIR]   (default: target/package)
Package first, e.g.:  cargo package --workspace --no-verify
"""
import glob
import os
import re
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ALLOW = os.path.join(HERE, "..", ".githooks", "release-allowlist.txt")

DOMAIN_RE = re.compile(rb"\b(?:[a-z0-9-]+\.)+(?:local|lan|internal|intra|priv)\b", re.I)
IP_RE = re.compile(
    rb"\b(?:10\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}|192\.168\.\d{1,3})\.\d{1,3}\b"
)
HOST_RE = re.compile(rb"\bWIN-[A-Z0-9]{6,}\b")
HASH_RE = re.compile(rb"\b[0-9a-f]{32}:[0-9a-f]{32}\b")
BINARY_EXT = (".gif", ".png", ".jpg", ".jpeg", ".ico", ".woff", ".woff2", ".webp", ".mp4")


def load_allow(path):
    roots, tlds, ippfx = set(), set(), set()
    with open(path, encoding="utf8") as f:
        for ln in f:
            ln = ln.split("#", 1)[0].strip()
            if not ln:
                continue
            kind, _, val = ln.partition(" ")
            val = val.strip().lower()
            if kind == "domain-root":
                roots.add(val)
            elif kind == "domain-tld":
                tlds.add(val)
            elif kind == "ip-prefix":
                ippfx.add(val)
    return roots, tlds, ippfx


def domain_ok(dom, roots, tlds):
    labels = dom.lower().rstrip(".").split(".")
    return labels[-1] in tlds or ".".join(labels[-2:]) in roots


def ip_ok(ip, ippfx):
    return ip.rsplit(".", 1)[0] in ippfx


def scan_blob(data, roots, tlds, ippfx):
    out = []
    for m in DOMAIN_RE.finditer(data):
        v = m.group(0).decode("latin1")
        if not domain_ok(v, roots, tlds):
            out.append(("domain", v))
    for m in IP_RE.finditer(data):
        v = m.group(0).decode("latin1")
        if not ip_ok(v, ippfx):
            out.append(("private-ip", v))
    for m in HOST_RE.finditer(data):
        out.append(("netbios-host", m.group(0).decode("latin1")))
    for m in HASH_RE.finditer(data):
        out.append(("nt:lm-hash", m.group(0).decode("latin1")))
    return out


def scan_crate(path, roots, tlds, ippfx):
    bad = []
    with tarfile.open(path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile() or member.name.lower().endswith(BINARY_EXT):
                continue
            fh = tf.extractfile(member)
            if fh is None:
                continue
            for kind, val in scan_blob(fh.read(), roots, tlds, ippfx):
                bad.append((member.name, kind, val))
    return bad


def main():
    pkgdir = sys.argv[1] if len(sys.argv) > 1 else "target/package"
    roots, tlds, ippfx = load_allow(ALLOW)
    crates = sorted(glob.glob(os.path.join(pkgdir, "*.crate")))
    if not crates:
        print(f"pre-publish leak scan: no .crate files in {pkgdir} — package first", file=sys.stderr)
        return 2
    findings = []
    for crate in crates:
        for name, kind, val in scan_crate(crate, roots, tlds, ippfx):
            findings.append((os.path.basename(crate), name, kind, val))
    if findings:
        print("PRE-PUBLISH LEAK SCAN: FAIL — non-synthetic identifier(s) in packaged crates:\n")
        seen = set()
        for crate, name, kind, val in findings:
            key = (crate, kind, val)
            if key in seen:
                continue
            seen.add(key)
            print(f"  [{kind}] {val}   in {crate} :: {name}")
        print(
            "\nIf a value is a legitimate synthetic placeholder, add it to"
            "\n.githooks/release-allowlist.txt. Otherwise scrub it before publishing."
        )
        return 1
    print(f"pre-publish leak scan: OK — {len(crates)} crates carry no non-synthetic identifier.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
