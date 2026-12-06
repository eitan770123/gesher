#!/usr/bin/env python3
"""Run the keystore auth-token contracts of ADR 0099 phase 2 on a host JVM.

The production AndroidKeyStore, AuthGate and KeystoreWrap are compiled unchanged
apart from their package, imports and public class visibility; the Android types
they touch are stand-ins in KeystoreAuthContracts.java.in (a fake auth service,
a temp data directory, a KeyGenParameterSpec/KeyProtection builder). There is no
TPM on the host: WindowsKeyWrap's stand-in reports no natives, so the store
stays GKS1 and the TPM-wrapped side of the gate is simulated with AuthGate's
test override (the GKS2 bytes the auth table lives in are covered by
KeyWrapContracts). Tests cover the spec's requirement being recorded,
getKey/getEntry releasing an auth-required key without a token (AOSP parity,
release-time correction 2026-12-06), AuthGate's own logic tested directly
(the two gates — TPM-wrapped store, fresh token — the validity window and
per-use consumption), KeyProtection imports, key pairs, and the auth table's
persistence, legacy files and corrupt tables.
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
    "// PRODUCTION_STORE": ("app/java/com/gesher/app/AndroidKeyStore.java",
                            "public final class AndroidKeyStore", "final class AndroidKeyStore"),
    "// PRODUCTION_GATE": ("app/java/com/gesher/app/AuthGate.java",
                           "final class AuthGate", "final class AuthGate"),
    "// PRODUCTION_WRAP": ("app/java/com/gesher/app/KeystoreWrap.java",
                           "final class KeystoreWrap", "final class KeystoreWrap"),
}
# Fully qualified Android names the production sources use, longest first: the
# harness declares them as top-level stand-ins.
REPLACEMENTS = [
    ("android.hardware.biometrics.BiometricManager.Authenticators", "Authenticators"),
    ("android.hardware.biometrics.IAuthService", "IAuthService"),
    ("android.security.keystore.UserAuthenticationParameters",
     "UserAuthenticationParameters"),
    ("android.security.keystore.KeyGenParameterSpec", "KeyGenParameterSpec"),
    ("android.security.keystore.KeyProtection", "KeyProtection"),
    ("android.security.KeyPairGeneratorSpec", "KeyPairGeneratorSpec"),
    ("com.gesher.server.WindowsKeyWrap", "WindowsKeyWrap"),
    ("android.app.ActivityThread", "ActivityThread"),
    ("android.app.Application", "Application"),
    ("android.os.ServiceManager", "ServiceManager"),
    ("android.os.SystemClock", "SystemClock"),
    ("android.os.UserHandle", "UserHandle"),
    ("android.os.RemoteException", "RemoteException"),
    ("android.os.IBinder", "IBinder"),
    ("android.content.Context", "Context"),
]


def read(relative: str, ref: str | None) -> str:
    if ref:
        return subprocess.check_output(["git", "show", ref + ":" + relative], cwd=ROOT, text=True)
    return (ROOT / relative).read_text()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-ref")
    parser.add_argument("--java-home", default=os.environ.get("JAVA_HOME"))
    args = parser.parse_args()
    harness = (ROOT / "tests/biometrics/KeystoreAuthContracts.java.in").read_text()
    for marker, (relative, public, private) in SOURCES.items():
        source = read(relative, args.source_ref)
        print(Path(relative).name, "SHA256", hashlib.sha256(source.encode()).hexdigest(), flush=True)
        # The harness declares java.* once; Android types are its stand-ins.
        source = re.sub(r"^package .*;\n|^import .*;\n", "", source, flags=re.MULTILINE)
        for qualified, plain in REPLACEMENTS:
            source = source.replace(qualified, plain)
        if public not in source:
            raise SystemExit(f"{relative}: expected '{public}'")
        harness = harness.replace(marker, source.replace(public, private, 1))
    executable = lambda name: str(Path(args.java_home) / "bin" / name) if args.java_home else name
    with tempfile.TemporaryDirectory(prefix="gesher-keystore-auth-") as temporary:
        work = Path(temporary)
        java = work / "KeystoreAuthContracts.java"
        java.write_text(harness)
        subprocess.run([executable("javac"), "-Xlint:all", "-Werror", "-d", str(work), str(java)],
                       check=True, timeout=60)
        subprocess.run([executable("java"), "-cp", str(work), "KeystoreAuthContracts"],
                       check=True, timeout=30)


if __name__ == "__main__":
    main()
