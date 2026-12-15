"""Clean-room `fast-decomp` inventory & draft-spec bridge.

Enforces AGENTS.md Section 4 and docs/reverse-engineering.md:
  - Raw `fast-decomp` output is restricted to gitignored `target/north-analysis/`.
  - Only non-expressive structural facts (binary SHA-256, tool version, function
    inventory, export names, cross-build diff) are extracted.
  - Pseudocode is NEVER copied into specs or Rust files.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import pathlib
import shutil
import subprocess
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[2]
LOCAL_CACHE_DIR = ROOT / "target" / "north-analysis"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def find_fast_decomp() -> str | None:
    return shutil.which("fast-decomp")


def get_fast_decomp_version(exe: str) -> str:
    proc = subprocess.run([exe, "--version"], capture_output=True, text=True, check=False)
    return (proc.stdout or proc.stderr).strip() or "unknown"


def extract_inventory_facts(
    binary_path: pathlib.Path,
    name_filter: str | None = None,
    jobs: int = 4,
    out_dir: pathlib.Path | None = None,
) -> dict[str, Any]:
    """Run `fast-decomp functions --json` and keep only clean-room metadata."""
    exe = find_fast_decomp()
    if not exe:
        raise FileNotFoundError("fast-decomp not found on PATH")
    if not binary_path.exists():
        raise FileNotFoundError(f"target binary does not exist: {binary_path}")

    digest = sha256_file(binary_path)
    version = get_fast_decomp_version(exe)

    cmd = [exe, "functions", str(binary_path), "--json", "--jobs", str(jobs)]
    if name_filter:
        cmd.extend(["--name", name_filter])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"fast-decomp functions failed (exit {proc.returncode}): {proc.stderr.strip()}"
        )

    raw_json = json.loads(proc.stdout)
    raw_funcs = raw_json if isinstance(raw_json, list) else raw_json.get("functions", [])

    # Keep ONLY non-expressive interface/inventory facts (name, address, size)
    sanitized_funcs: list[dict[str, Any]] = []
    for item in raw_funcs:
        if not isinstance(item, dict):
            continue
        sanitized_funcs.append(
            {
                "name": item.get("name") or item.get("symbol") or "",
                "address": item.get("address") or item.get("va") or item.get("rva"),
                "size": item.get("size"),
            }
        )

    facts = {
        "schema_version": 1,
        "evidence_class": "decompiler-derived",
        "clean_room_note": "Structural inventory facts only; no decompiled pseudocode stored.",
        "tool": {"name": "fast-decomp", "version": version},
        "binary": {
            "filename": binary_path.name,
            "sha256": digest,
            "size_bytes": binary_path.stat().st_size,
        },
        "filter": name_filter,
        "captured_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "function_count": len(sanitized_funcs),
        "functions": sanitized_funcs,
    }

    dest_dir = out_dir or LOCAL_CACHE_DIR
    dest_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{binary_path.stem}-{digest[:12]}"
    if name_filter:
        safe_filter = "".join(ch if ch.isalnum() else "_" for ch in name_filter)
        stem += f"-{safe_filter}"
    out_file = dest_dir / f"{stem}-inventory.json"
    out_file.write_text(json.dumps(facts, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    facts["saved_to"] = str(out_file)
    return facts


def diff_inventories(old_path: pathlib.Path, new_path: pathlib.Path) -> dict[str, Any]:
    """Compare two clean-room function inventories across Windows builds."""
    old = json.loads(old_path.read_text(encoding="utf-8"))
    new = json.loads(new_path.read_text(encoding="utf-8"))
    old_names = {f["name"] for f in old.get("functions", []) if f.get("name")}
    new_names = {f["name"] for f in new.get("functions", []) if f.get("name")}
    return {
        "old_binary": old.get("binary", {}),
        "new_binary": new.get("binary", {}),
        "added_count": len(new_names - old_names),
        "removed_count": len(old_names - new_names),
        "unchanged_count": len(old_names & new_names),
        "added": sorted(new_names - old_names),
        "removed": sorted(old_names - new_names),
    }


def emit_draft_spec_stub(
    spec_id: str,
    title: str,
    owner: str,
    symbol_names: list[str],
    binary_sha256: str,
    tool_version: str,
) -> str:
    """Emit a `state = "draft"` behavioral spec template for analyst review."""

    def q(text: str) -> str:
        return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'

    sym_preview = ", ".join(symbol_names[:10])
    if len(symbol_names) > 10:
        sym_preview += f" (+{len(symbol_names) - 10} more)"

    lines = [
        f"id = {q(spec_id)}",
        f"title = {q(title)}",
        'state = "draft"',
        f"owner = {q(owner)}",
        'target_versions = ["windows-11-24h2-x64", "windows-server-2025-x64"]',
        'evidence_class = "decompiler-derived"',
        'confidence = "low"',
        'implementation = ""',
        "tests = []",
        "",
        "[behavior]",
        f"summary = {q(f'Draft behavioral specification stub for symbols: {sym_preview}. Replace with externally observable behavior before implementation.')}",
        'preconditions = ["needs analyst review and black-box confirmation"]',
        "requirements = [",
        '    "TODO: record externally observable inputs, outputs, validation order, and error NTSTATUS values",',
        "]",
        "uncertainty = [",
        '    "needs-clean-room-review: generated from structural inventory only; no behavior verified yet",',
        "]",
        "",
        "[provenance]",
        f"binary_sha256 = {q(binary_sha256)}",
        f"tool = {q(f'fast-decomp {tool_version}')}",
        'notes = "Structural inventory stub only; no pseudocode copied (AGENTS.md Section 4)."',
        "",
    ]
    return "\n".join(lines)
