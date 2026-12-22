#!/usr/bin/env python3
"""打包成双击就能用的软件（PyInstaller）。"""
import subprocess
import sys


def main() -> int:
    cmd = [sys.executable, "-m", "PyInstaller", "--onefile",
           "--name", "puppy-transfer", "--collect-all", "transfercore",
           "puppy_transfer.py"]
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print("Running:", " ".join(cmd))
    return subprocess.call(cmd)


if __name__ == "__main__":
    raise SystemExit(main())
