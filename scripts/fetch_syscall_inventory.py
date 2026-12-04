#!/usr/bin/env python3
"""Download and validate pinned j00ru/windows-syscalls inventory files.

The files are external validation inputs, not vendored implementation source.
Output defaults to analysis/evidence/syscalls/ and may be regenerated at will.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import urllib.request

COMMIT = "8a6806ac9148633e8afbbdb42e6002930b002741"
BASE = f"https://raw.githubusercontent.com/j00ru/windows-syscalls/{COMMIT}/x64/json"
FILES = {
    "nt-per-system.json": "a1998f5973cdff5fd2a28474e413a5074d66f65ab4555efc4b1911bf9f00e6ff",
    "win32k-per-system.json": "be333b3fc581f95463750f5a2b354c99ad4165198bcf7f0811e08cca33959043",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=pathlib.Path, default=pathlib.Path("analysis/evidence/syscalls"))
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    failures = []
    for name, expected in FILES.items():
        url = f"{BASE}/{name}"
        dest = args.out / name
        if args.check_only and dest.exists():
            data = dest.read_bytes()
        else:
            with urllib.request.urlopen(url, timeout=30) as response:
                data = response.read()
            dest.write_bytes(data)
        actual = sha256(data)
        if actual != expected:
            failures.append(f"{name}: sha256 {actual}, expected {expected}")
            continue
        parsed = json.loads(data)
        versions = parsed["Windows 11 and Server"]
        server_count = len(versions.get("Server 2025", {}))
        win11_count = len(versions.get("11 25H2", {}))
        print(
            f"{name}: sha256 ok; Server 2025 entries={server_count}; "
            f"Windows 11 25H2 entries={win11_count}; commit={COMMIT}"
        )

    if failures:
        for failure in failures:
            print(failure, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
