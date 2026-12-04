#!/usr/bin/env python3
"""Small repository policy validator used before CI exists."""

from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
REQUIRED = [
    "README.md",
    "AGENTS.md",
    "ROADMAP.md",
    "docs/research.md",
    "docs/architecture.md",
    "docs/compatibility.md",
    "docs/performance.md",
    "docs/reverse-engineering.md",
    "docs/testing.md",
    "analysis/compatibility-matrix.toml",
]
FORBIDDEN_SUFFIXES = {".pdb", ".sys", ".efi", ".exe", ".dll", ".vhd", ".vhdx", ".dmp"}
FORBIDDEN_PARTS = {"corpus", "local"}


def main() -> int:
    errors = []
    for rel in REQUIRED:
        if not (ROOT / rel).exists():
            errors.append(f"missing required file: {rel}")
    for path in ROOT.rglob("*"):
        if not path.is_file() or ".git" in path.parts:
            continue
        rel = path.relative_to(ROOT)
        if path.suffix.lower() in FORBIDDEN_SUFFIXES:
            errors.append(f"forbidden binary artifact tracked in worktree: {rel}")
        if "analysis" in rel.parts:
            analysis_parts = rel.parts[1:]
            is_corpus_readme = analysis_parts == ("corpus", "README.md")
            is_evidence_readme = analysis_parts == ("evidence", "README.md")
            local_path = any(part in FORBIDDEN_PARTS for part in analysis_parts[:-1])
            if local_path and not (is_corpus_readme or is_evidence_readme):
                errors.append(f"local analysis artifact inside tracked-looking path: {rel}")
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print("repository policy validation passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
