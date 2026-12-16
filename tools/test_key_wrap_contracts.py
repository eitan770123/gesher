#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile the production GKSE envelope codec alongside its JVM contracts."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--java-home", default=os.environ.get("JAVA_HOME"))
    args = parser.parse_args()
    java = Path(args.java_home) / "bin" if args.java_home else Path()
    with tempfile.TemporaryDirectory(prefix="gesher-wrap-") as directory:
        harness = Path(directory) / "KeyWrapContracts.java"
        shutil.copyfile(ROOT / "tests/biometrics/KeyWrapContracts.java.in", harness)
        source = ROOT / "app/java/com/gesher/app/KeystoreWrap.java"
        subprocess.run([str(java / "javac"), "-encoding", "UTF-8", "-Xlint:all", "-Werror",
                        "-d", directory, str(source), str(harness)], check=True, timeout=60)
        subprocess.run([str(java / "java"), "-cp", directory, "com.gesher.app.KeyWrapContracts"],
                       check=True, timeout=30)


if __name__ == "__main__":
    main()
