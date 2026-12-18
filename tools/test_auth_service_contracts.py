#!/usr/bin/env python3
"""Run the production auth (IAuthService) contracts of ADR 0091 on a host JVM.

The Android and system-server boundaries are stand-ins with android-16.0.0_r4's
constant values; AuthService, FingerprintService and the backend interfaces are compiled unchanged apart
from their package, imports, boundary type qualification and public class visibility;
StandIn, the dispatch the service's Binder uses, is compiled the same way. Tests cover the
sensor-less AOSP answers with no backend, and, with isolated backend doubles,
ordinary confirmation outcomes, refusal of unsupported key binding and Strong claims,
cancellation, replacement, client death and callback ordering. No Windows/WinBio or
hardware-backed authentication is exercised.
WindowsFingerprint's Java ownership is also exercised with only its JNI methods replaced
by declared blocking boundary doubles; its Session implementation is unchanged.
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
    "// PRODUCTION_WINDOWS_FINGERPRINT": ("app/java/com/gesher/server/WindowsFingerprint.java",
                                        "final class WindowsFingerprint", "final class WindowsFingerprint"),
    "// PRODUCTION_LEGACY_FINGERPRINT": ("app/java/com/gesher/server/FingerprintService.java",
                                       "public final class FingerprintService", "final class FingerprintService"),
    "// PRODUCTION_FINGERPRINT": ("app/java/com/gesher/server/WindowsFingerprintBackend.java",
                                  "public interface WindowsFingerprintBackend",
                                  "interface WindowsFingerprintBackend"),
    "// PRODUCTION_WINDOWS_HELLO": ("app/java/com/gesher/server/WindowsHello.java",
                                    "final class WindowsHello", "final class WindowsHello"),
    "// PRODUCTION_BACKEND": ("app/java/com/gesher/server/WindowsHelloBackend.java",
                              "public interface WindowsHelloBackend", "interface WindowsHelloBackend"),
    "// PRODUCTION_SERVICE": ("app/java/com/gesher/server/AuthService.java",
                              "public final class AuthService", "final class AuthService"),
    "// PRODUCTION_CREDENTIAL": ("app/java/com/gesher/server/DeviceCredential.java",
                                 "final class DeviceCredential", "final class DeviceCredential"),
    "// PRODUCTION_WATCH": ("app/java/com/gesher/server/OwnerWatch.java",
                            "final class OwnerWatch", "final class OwnerWatch"),
    "// PRODUCTION_CONFIRM": ("app/java/com/gesher/server/ConfirmCredential.java",
                              "final class ConfirmCredential", "final class ConfirmCredential"),
    # The Binder-facing dispatch: every IAuthService call an app makes goes through it.
    "// PRODUCTION_STANDIN": ("app/java/com/gesher/server/StandIn.java",
                              "public final class StandIn", "final class StandIn"),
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
    harness = (ROOT / "tests/biometrics/AuthServiceContracts.java.in").read_text()
    for marker, (relative, public, private) in SOURCES.items():
        source = read(relative, args.source_ref)
        print(Path(relative).name, "SHA256", hashlib.sha256(source.encode()).hexdigest(), flush=True)
        # The harness declares java.util.* once; Android types are its stand-ins.
        source = re.sub(r"^package .*;\n|^import .*;\n", "", source, flags=re.MULTILINE)
        # StandIn's extension signatures use fully qualified Android boundary types.
        source = source.replace("android.os.Parcel", "Parcel").replace(
            "android.os.RemoteException", "RemoteException")
        if marker == "// PRODUCTION_WINDOWS_FINGERPRINT":
            # Replace JNI declarations only; verify, Session.run and cancel stay production code.
            declarations = {
                "boolean nativeBindDesktop()": "return FingerprintNative.desktopBound;",
                "int nativeAvailability(int[] hr)": "return FingerprintNative.availability(hr);",
                "long nativeStart(int pid, String title, String subtitle,\n"
                "            String description, String negativeText, boolean credentialAllowed, int[] out)":
                    "return FingerprintNative.start();",
                "int nativeNext(long handle)": "return FingerprintNative.next(handle);",
                "void nativeCancel(long handle)": "FingerprintNative.cancel(handle);",
                "void nativeRelease(long handle)": "FingerprintNative.release(handle);",
            }
            for declaration, body in declarations.items():
                old = "private static native " + declaration + ";"
                if source.count(old) != 1:
                    raise SystemExit(f"{relative}: expected one JNI declaration {declaration}")
                source = source.replace(old, "private static " + declaration + " { " + body + " }")
        if public not in source:
            raise SystemExit(f"{relative}: expected '{public}'")
        harness = harness.replace(marker, source.replace(public, private, 1))
    executable = lambda name: str(Path(args.java_home) / "bin" / name) if args.java_home else name
    with tempfile.TemporaryDirectory(prefix="gesher-auth-") as temporary:
        work = Path(temporary)
        java = work / "AuthServiceContracts.java"
        java.write_text(harness)
        subprocess.run([executable("javac"), "-Xlint:all", "-Werror", "-d", str(work), str(java)],
                       check=True, timeout=60)
        subprocess.run([executable("java"), "-cp", str(work), "AuthServiceContracts"],
                       check=True, timeout=30)


if __name__ == "__main__":
    main()
