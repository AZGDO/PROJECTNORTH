#!/usr/bin/env python3
"""Repository policy, specification, and compatibility-matrix validator."""

from __future__ import annotations

import pathlib
import sys
import tomllib
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
REQUIRED = [
    "README.md",
    "AGENTS.md",
    "ROADMAP.md",
    "docs/research.md",
    "docs/architecture.md",
    "docs/compatibility.md",
    "docs/performance.md",
    "docs/benchmarks.md",
    "docs/reverse-engineering.md",
    "docs/testing.md",
    "analysis/compatibility-matrix.toml",
]
FORBIDDEN_SUFFIXES = {".pdb", ".sys", ".efi", ".exe", ".dll", ".vhd", ".vhdx", ".dmp"}
FORBIDDEN_PARTS = {"corpus", "local"}
EVIDENCE_CLASSES = {
    "official",
    "target-binary-fact",
    "black-box",
    "decompiler-derived",
    "independent-reference",
    "inference",
}
SPEC_STATES = {"draft", "specified", "superseded", "rejected"}
COMPONENT_STATES = {
    "missing",
    "specified",
    "partial",
    "implemented",
    "black-box-pass",
    "driver-pass",
    "parity-claimed",
    "versioned-out",
    "not-applicable",
}
SPEC_REQUIRED = {
    "id",
    "title",
    "state",
    "owner",
    "target_versions",
    "evidence_class",
    "confidence",
    "implementation",
    "tests",
    "behavior",
    "provenance",
}


def load_toml(path: pathlib.Path, errors: list[str]) -> dict[str, Any]:
    try:
        with path.open("rb") as handle:
            value = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        errors.append(f"invalid TOML {path.relative_to(ROOT)}: {exc}")
        return {}
    if not isinstance(value, dict):
        errors.append(f"TOML root is not a table: {path.relative_to(ROOT)}")
        return {}
    return value


def validate_specs(errors: list[str]) -> set[str]:
    spec_ids: set[str] = set()
    for path in sorted((ROOT / "analysis/specs").glob("NT-*.toml")):
        rel = path.relative_to(ROOT)
        data = load_toml(path, errors)
        if not data:
            continue
        missing = sorted(SPEC_REQUIRED - data.keys())
        if missing:
            errors.append(f"{rel}: missing required fields: {', '.join(missing)}")
        spec_id = data.get("id")
        if spec_id != path.stem:
            errors.append(f"{rel}: id {spec_id!r} does not match filename")
        elif spec_id in spec_ids:
            errors.append(f"{rel}: duplicate spec id {spec_id}")
        else:
            spec_ids.add(spec_id)
        if data.get("state") not in SPEC_STATES:
            errors.append(f"{rel}: invalid spec state {data.get('state')!r}")
        if data.get("evidence_class") not in EVIDENCE_CLASSES:
            errors.append(f"{rel}: invalid evidence class {data.get('evidence_class')!r}")
        if data.get("confidence") not in {"low", "medium", "high"}:
            errors.append(f"{rel}: invalid confidence {data.get('confidence')!r}")
        if not isinstance(data.get("target_versions"), list) or not data["target_versions"]:
            errors.append(f"{rel}: target_versions must be a non-empty list")
        behavior = data.get("behavior")
        if not isinstance(behavior, dict) or not behavior.get("summary"):
            errors.append(f"{rel}: behavior.summary is required")
        for key in ("preconditions", "requirements", "uncertainty"):
            if isinstance(behavior, dict) and key in behavior and not isinstance(behavior[key], list):
                errors.append(f"{rel}: behavior.{key} must be a list")
        implementation = data.get("implementation")
        if not isinstance(implementation, str):
            errors.append(f"{rel}: implementation must be a string")
        elif implementation and not (ROOT / implementation).exists():
            errors.append(f"{rel}: implementation path does not exist: {implementation}")
        if not isinstance(data.get("tests"), list):
            errors.append(f"{rel}: tests must be a list")
        if data.get("state") == "specified" and not implementation:
            errors.append(f"{rel}: specified spec has no implementation link")
    return spec_ids


def validate_matrix(errors: list[str], spec_ids: set[str]) -> None:
    path = ROOT / "analysis/compatibility-matrix.toml"
    data = load_toml(path, errors)
    components = data.get("component")
    if not isinstance(components, list):
        errors.append("analysis/compatibility-matrix.toml: component must be a list")
        return
    seen: set[str] = set()
    for index, component in enumerate(components):
        if not isinstance(component, dict):
            errors.append(f"compatibility matrix component {index}: not a table")
            continue
        label = component.get("id", f"index-{index}")
        component_id = component.get("id")
        if not component_id:
            errors.append(f"compatibility matrix component {index}: missing id")
        elif component_id in seen:
            errors.append(f"compatibility matrix component {component_id}: duplicate id")
        else:
            seen.add(component_id)
        if component.get("state") not in COMPONENT_STATES:
            errors.append(f"compatibility matrix component {label}: invalid state {component.get('state')!r}")
        specs = component.get("specs")
        if not isinstance(specs, list):
            errors.append(f"compatibility matrix component {label}: specs must be a list")
            continue
        for spec in specs:
            if spec not in spec_ids:
                errors.append(f"compatibility matrix component {label}: unknown spec {spec!r}")
        if component.get("state") in {"partial", "implemented", "black-box-pass", "driver-pass", "parity-claimed"} and not specs:
            errors.append(f"compatibility matrix component {label}: non-missing state requires specs")


def main() -> int:
    errors = []
    for rel in REQUIRED:
        if not (ROOT / rel).exists():
            errors.append(f"missing required file: {rel}")
    for path in ROOT.rglob("*"):
        if not path.is_file() or ".git" in path.parts:
            continue
        rel = path.relative_to(ROOT)
        if rel.parts and rel.parts[0] in {"target", ".sccache"}:
            continue
        if path.suffix.lower() in FORBIDDEN_SUFFIXES:
            errors.append(f"forbidden binary artifact tracked in worktree: {rel}")
        if "analysis" in rel.parts:
            analysis_parts = rel.parts[1:]
            is_corpus_readme = analysis_parts == ("corpus", "README.md")
            is_evidence_readme = analysis_parts == ("evidence", "README.md")
            local_path = any(part in FORBIDDEN_PARTS for part in analysis_parts[:-1])
            if local_path and not (is_corpus_readme or is_evidence_readme):
                errors.append(f"local analysis artifact inside tracked-looking path: {rel}")
    spec_ids = validate_specs(errors)
    validate_matrix(errors, spec_ids)
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print("repository policy, spec, and compatibility-matrix validation passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
