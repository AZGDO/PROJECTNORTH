#!/usr/bin/env python3
"""Report mechanical PROJECTNORTH status metrics.

The report is derived from the compatibility matrix, behavioral specs, and
syscall number inventory in the working tree. It is a coordination aid, not
compatibility evidence: only the linked specs and artifacts establish what any
individual behavior proves.
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import re
import sys
import tomllib
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
SYSCALL_RE = re.compile(r"Nt[A-Za-z0-9]+")
INVENTORY_NAME_RE = re.compile(r'name: "(Nt[A-Za-z0-9]+)"')
TEST_RE = re.compile(r"#\s*\[\s*test\s*\]")


def load_toml(path: pathlib.Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def load_specs() -> list[dict[str, Any]]:
    specs = []
    for path in sorted((ROOT / "analysis/specs").glob("NT-*.toml")):
        data = load_toml(path)
        behavior = data.get("behavior", {})
        title = str(data.get("title", ""))
        summary = str(behavior.get("summary", ""))
        uncertainty = " ".join(str(item) for item in behavior.get("uncertainty", []))
        tests = " ".join(str(item) for item in data.get("tests", []))
        scope_text = f"{title} {summary}".lower()
        area = path.stem.split("-")[1] if "-" in path.stem else "UNKNOWN"
        specs.append(
            {
                "id": path.stem,
                "area": area,
                "state": data.get("state"),
                "evidence_class": data.get("evidence_class"),
                "confidence": data.get("confidence"),
                "owner": data.get("owner"),
                "syscalls": sorted(set(SYSCALL_RE.findall(f"{title} {summary}"))),
                "narrow_scope": "narrow" in scope_text,
                "foundation_scope": "foundation" in scope_text,
                "non_target_probe_build": "20348" in uncertainty or "20348" in tests,
                "test_reference_count": len(data.get("tests", [])),
            }
        )
    return specs


def load_inventory_names() -> list[str]:
    path = ROOT / "crates/north-abi/src/syscall_inventory.rs"
    return INVENTORY_NAME_RE.findall(path.read_text(encoding="utf-8"))


def rust_stats() -> dict[str, int]:
    lines = 0
    tests = 0
    files = 0
    for path in sorted(ROOT.glob("crates/*/src/*.rs")):
        text = path.read_text(encoding="utf-8", errors="ignore")
        files += 1
        lines += len(text.splitlines())
        tests += len(TEST_RE.findall(text))
    return {"files": files, "lines": lines, "test_attributes": tests}


def collect() -> dict[str, Any]:
    matrix = load_toml(ROOT / "analysis/compatibility-matrix.toml")
    specs = load_specs()
    inventory_names = load_inventory_names()
    covered_syscalls = sorted({name for spec in specs for name in spec["syscalls"]})
    component_states = collections.Counter(component.get("state") for component in matrix.get("component", []))
    spec_states = collections.Counter(spec["state"] for spec in specs)
    evidence_classes = collections.Counter(spec["evidence_class"] for spec in specs)
    confidence = collections.Counter(spec["confidence"] for spec in specs)
    areas: dict[str, dict[str, Any]] = {}
    for spec in specs:
        area = areas.setdefault(spec["area"], {"specs": 0, "syscall_names": set(), "test_references": 0})
        area["specs"] += 1
        area["syscall_names"].update(spec["syscalls"])
        area["test_references"] += spec["test_reference_count"]

    return {
        "metadata": matrix.get("metadata", {}),
        "components": {
            "total": len(matrix.get("component", [])),
            "states": dict(sorted(component_states.items())),
            "by_component": [
                {
                    "id": component.get("id"),
                    "name": component.get("name"),
                    "owner": component.get("owner"),
                    "state": component.get("state"),
                    "spec_count": len(component.get("specs", [])),
                }
                for component in matrix.get("component", [])
            ],
        },
        "specs": {
            "total": len(specs),
            "states": dict(sorted(spec_states.items())),
            "evidence_classes": dict(sorted(evidence_classes.items())),
            "confidence": dict(sorted(confidence.items())),
            "narrow_scope": sum(spec["narrow_scope"] for spec in specs),
            "foundation_scope": sum(spec["foundation_scope"] for spec in specs),
            "non_target_probe_build": sum(spec["non_target_probe_build"] for spec in specs),
            "areas": {
                area: {
                    "specs": values["specs"],
                    "syscall_names": len(values["syscall_names"]),
                    "test_references": values["test_references"],
                }
                for area, values in sorted(areas.items())
            },
        },
        "syscalls": {
            "inventory_count": len(inventory_names),
            "spec_named_count": len(covered_syscalls),
            "spec_named_percent": round(len(covered_syscalls) * 100 / len(inventory_names), 1)
            if inventory_names
            else 0.0,
            "spec_named": covered_syscalls,
        },
        "rust": rust_stats(),
    }


def markdown(report: dict[str, Any]) -> str:
    lines = [
        "# PROJECTNORTH mechanical status report",
        "",
        "This is generated repository metadata, not a compatibility or performance claim.",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Matrix components | {report['components']['total']} |",
        f"| Behavioral specs | {report['specs']['total']} |",
        f"| NT syscall inventory entries | {report['syscalls']['inventory_count']} |",
        f"| Syscalls named in specs | {report['syscalls']['spec_named_count']} ({report['syscalls']['spec_named_percent']}%) |",
        f"| Narrow-scope specs (mechanical title/summary scan) | {report['specs']['narrow_scope']} |",
        f"| Foundation-scope specs (mechanical title/summary scan) | {report['specs']['foundation_scope']} |",
        f"| Specs citing non-target build 20348 evidence | {report['specs']['non_target_probe_build']} |",
        f"| Rust source lines / test attributes | {report['rust']['lines']} / {report['rust']['test_attributes']} |",
        "",
        "## Component states",
        "",
        "| State | Components |",
        "|---|---:|",
    ]
    for state, count in report["components"]["states"].items():
        lines.append(f"| `{state}` | {count} |")
    lines.extend([
        "",
        "| Component | Owner | State | Linked specs |",
        "|---|---|---|---:|",
    ])
    for component in report["components"]["by_component"]:
        lines.append(
            f"| `{component['id']}` | {component['owner']} | `{component['state']}` | {component['spec_count']} |"
        )
    lines.extend([
        "",
        "## Spec evidence and confidence",
        "",
        "| Bucket | Count |",
        "|---|---:|",
    ])
    for label, values in (
        ("evidence", report["specs"]["evidence_classes"]),
        ("confidence", report["specs"]["confidence"]),
        ("state", report["specs"]["states"]),
    ):
        for value, count in values.items():
            lines.append(f"| {label}: `{value}` | {count} |")
    lines.extend([
        "",
        "## Areas",
        "",
        "| Area | Specs | Syscall names | Test references |",
        "|---|---:|---:|---:|",
    ])
    for area, values in report["specs"]["areas"].items():
        lines.append(
            f"| `{area}` | {values['specs']} | {values['syscall_names']} | {values['test_references']} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args()
    report = collect()
    if args.format == "json":
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
