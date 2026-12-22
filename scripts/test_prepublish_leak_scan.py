#!/usr/bin/env python3
"""Self-test for prepublish_leak_scan.py — proves it FAILS on a planted real
identifier and PASSES on a synthetic-only crate. Fail-closed: any surprise is a
non-zero exit so CI catches a broken scanner."""
import io
import os
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCAN = os.path.join(HERE, "prepublish_leak_scan.py")


def make_crate(path, name, body: bytes):
    with tarfile.open(path, "w:gz") as tf:
        info = tarfile.TarInfo(name)
        info.size = len(body)
        tf.addfile(info, io.BytesIO(body))


def run(pkgdir):
    return subprocess.run(
        [sys.executable, "-I", SCAN, pkgdir], capture_output=True, text=True
    ).returncode


def main():
    with tempfile.TemporaryDirectory() as d:
        # clean crate: only synthetic placeholders.
        make_crate(
            os.path.join(d, "clean-1.0.0.crate"),
            "clean-1.0.0/src/lib.rs",
            b"// scan dc.corp.local at 10.0.0.5, also ca.corp and evil.example\n",
        )
        rc = run(d)
        if rc != 0:
            print(f"FAIL: clean crate flagged (exit {rc}, expected 0)")
            return 1

        # planted real identifiers: must fail.
        make_crate(
            os.path.join(d, "dirty-1.0.0.crate"),
            "dirty-1.0.0/src/diag.rs",
            b"// live-fire against acmebank.local, dc at 172.20.5.5, host "
            + b"WIN-" + b"AB12CD34\n",
        )
        rc = run(d)
        if rc != 1:
            print(f"FAIL: planted leak not caught (exit {rc}, expected 1)")
            return 1

    print("prepublish leak-scan self-test: passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
