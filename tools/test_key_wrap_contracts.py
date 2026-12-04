#!/usr/bin/env python3
"""Run the keystore wrap (GKS2) contracts of ADR 0099 on a host JVM.

The production KeystoreWrap is compiled unchanged apart from its package and
imports; no Android types are involved (javax.crypto only), so no boundary
stand-ins are needed. A TPM is not involved either: the wrap/unwrap of the
master key is WindowsKeyWrap's job (keywrap_windows_test.cc covers it), and
this harness tests the GKS2 format, the wrap-file codec and the tamper
behavior with keys made here.
Use --source-ref to run the contracts against another revision of the sources.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    "// PRODUCTION_WRAP": ("app/java/com/gesher/app/KeystoreWrap.java",
                           "final class KeystoreWrap", "final class KeystoreWrap"),
}


def read(relative: str, ref: str | None) -> str:
    if ref:
        return subprocess.check_output(["git", "show", ref + ":" + relative], cwd=ROOT, text=True)
    return (ROOT / relative).read_text()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-ref")
    parser.add_argument("--java-home", default=os.environ.get("JAVA_HOME"))
    args = parser.parse_args()
    harness = (ROOT / "tests/biometrics/KeyWrapContracts.java.in").read_text()
    for marker, (relative, public, private) in SOURCES.items():
        source = read(relative, args.source_ref)
        print(Path(relative).name, "SHA256", hashlib.sha256(source.encode()).hexdigest(), flush=True)
        # The harness declares java.io, java.security and javax.crypto once.
        source = re.sub(r"^package .*;\n|^import .*;\n", "", source, flags=re.MULTILINE)
        if public not in source:
            raise SystemExit(f"{relative}: expected '{public}'")
        harness = harness.replace(marker, source.replace(public, private, 1))
    executable = lambda name: str(Path(args.java_home) / "bin" / name) if args.java_home else name
    with tempfile.TemporaryDirectory(prefix="gesher-keywrap-") as temporary:
        work = Path(temporary)
        java = work / "KeyWrapContracts.java"
        java.write_text(harness)
        subprocess.run([executable("javac"), "-Xlint:all", "-Werror", "-d", str(work), str(java)],
                       check=True, timeout=60)
        subprocess.run([executable("java"), "-cp", str(work), "KeyWrapContracts"],
                       check=True, timeout=30)


if __name__ == "__main__":
    main()
