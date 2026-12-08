#!/usr/bin/env python3
"""Seed the swarm work queue from the repository inventory.

Deterministic and idempotent: existing WI files are never modified. Each run
adds items only for inventory entries that do not yet have one.

Item kinds generated:
  verify  - one per spec: check the spec's implementation path and tests exist
            and pass, and that the matrix state matches the spec claim.
  bench   - one per crate: add or extend a host microbenchmark for its hot
            primitives with explicit no-claim labeling.

Usage: python scripts/swarm_seed.py [--limit N]
"""

from __future__ import annotations

import argparse
import pathlib
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
QUEUE = ROOT / "swarm" / "queue"
SPECS = ROOT / "analysis" / "specs"

AREA_BY_PREFIX = {
    "NT-OB": "ob",
    "NT-MM": "mm",
    "NT-PS": "ps",
    "NT-IO": "io",
    "NT-CM": "cm",
    "NT-KE": "ke",
    "NT-EX": "ex",
    "NT-SE": "se",
    "NT-LPC": "alpc",
    "NT-HAL": "hal",
    "NT-BOOT": "boot",
    "NT-CORE": "performance",
    "NT-PERF": "performance",
    "NT-DBG": "dbgk-kd",
    "NT-TM": "ktm-clfs",
}

CRATES = [
    "north-core",
    "north-abi",
    "north-hal-x64",
    "north-mm",
    "north-io",
    "north-cm",
    "north-ps",
    "north-kernel",
    "north-boot",
]


def existing_ids() -> list[str]:
    return sorted(path.stem for path in QUEUE.glob("WI-*.toml"))


def next_id(start: int) -> str:
    return f"WI-{start:04d}"


def area_for(spec_id: str) -> str:
    for prefix, area in AREA_BY_PREFIX.items():
        if spec_id.startswith(prefix + "-"):
            return area
    return "ke"


def toml_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_item(item_id: str, fields: dict) -> pathlib.Path:
    lines: list[str] = []
    for key, value in fields.items():
        if isinstance(value, list):
            lines.append(f"{key} = [")
            lines += [f"  {toml_string(entry)}," for entry in value]
            lines.append("]")
        elif isinstance(value, int):
            lines.append(f"{key} = {value}")
        elif isinstance(value, str) and "\n" in value:
            lines.append(f'{key} = """')
            lines.append(value.strip())
            lines.append('"""')
        else:
            lines.append(f"{key} = {toml_string(value)}")
        lines.append("")
    path = QUEUE / f"{item_id}.toml"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=0, help="max items to add this run")
    args = parser.parse_args()

    ids = existing_ids()
    counter = max((int(item.split("-")[1]) for item in ids), default=0) + 1
    added = 0
    cap = args.limit or 10**9

    covered: set[str] = set()
    for path in QUEUE.glob("WI-*.toml"):
        try:
            with path.open("rb") as handle:
                data = tomllib.load(handle)
            covered.update(data.get("matrix_ids", []))
        except (OSError, tomllib.TOMLDecodeError):
            continue

    spec_ids = sorted(path.stem for path in SPECS.glob("NT-*.toml"))
    for spec_id in spec_ids:
        if added >= cap:
            break
        if spec_id in covered:
            continue
        with (SPECS / f"{spec_id}.toml").open("rb") as handle:
            spec = tomllib.load(handle)
        title = spec.get("title", spec_id)
        implementation = spec.get("implementation", "")
        tests = spec.get("tests", [])
        item_id = next_id(counter)
        counter += 1
        write_item(
            item_id,
            {
                "id": item_id,
                "title": f"Verify spec {spec_id}: {title}",
                "role": "verify",
                "area": area_for(spec_id),
                "matrix_ids": [spec_id],
                "priority": 5,
                "depends_on": [],
                "status": "todo",
                "goal": (
                    f"Independently verify the claims of {spec_id} ({title}). "
                    f"Read analysis/specs/{spec_id}.toml, check that implementation "
                    f"({implementation or 'none linked'}) exists and actually "
                    "implements the stated behavior, run the listed tests plus "
                    "targeted adversarial cases of your own, and compare the "
                    "compatibility-matrix entry for the owning component. "
                    "If everything holds, write a short verification note under "
                    "analysis/evidence/ named after the spec. If it does not, "
                    "record the exact deviation (expected vs observed status or "
                    "ordering) and do not change the implementation."
                ),
                "acceptance": [
                    "cargo test --workspace",
                    "python scripts/validate_repo.py",
                    f"analysis/evidence/{spec_id}-verification.md records pass or exact deviations",
                ],
                "scope": ["analysis/evidence/"],
                "evidence": [
                    f"analysis/specs/{spec_id}.toml",
                    "analysis/compatibility-matrix.toml",
                    *[f"test: {entry}" for entry in tests[:3]],
                ],
            },
        )
        added += 1

    for module in sorted(ROOT.glob("crates/*/src/**/*.rs")):
        if added >= cap:
            break
        rel = module.relative_to(ROOT).as_posix()
        if module.name in {"lib.rs", "main.rs"} and module.stat().st_size < 2000:
            continue
        item_id = next_id(counter)
        counter += 1
        crate = rel.split("/")[1]
        write_item(
            item_id,
            {
                "id": item_id,
                "title": f"Harden {rel}: adversarial and boundary tests",
                "role": "implement",
                "area": "ke",
                "matrix_ids": ["NT-PERF-0002"],
                "priority": 20,
                "depends_on": [],
                "status": "todo",
                "goal": (
                    f"Review {rel} and add adversarial and boundary tests for every "
                    "public function that lacks them: zero/one/max lengths, empty input, "
                    "capacity exhaustion, invalid handle or index values, rollback "
                    "after partial failure, and repeated operations on the same item. "
                    "Assert exact error values, never just is_err(). If a test exposes "
                    "a real bug, fix it minimally with a regression test and explain."
                ),
                "acceptance": [
                    f"cargo test -p {crate}",
                    f"cargo clippy -p {crate} --all-targets -- -D warnings",
                    "cargo fmt --all -- --check",
                    "python scripts/validate_repo.py",
                ],
                "scope": [rel],
                "evidence": ["AGENTS.md section 7", "docs/testing.md"],
            },
        )
        added += 1

    for crate in CRATES:
        if added >= cap:
            break
        bench_spec = f"NT-PERF-{1000 + CRATES.index(crate):04d}"
        item_id = next_id(counter)
        counter += 1
        write_item(
            item_id,
            {
                "id": item_id,
                "title": f"Host microbenchmark for {crate} hot primitives",
                "role": "bench",
                "area": "performance",
                "matrix_ids": ["NT-PERF-0001"],
                "priority": 8,
                "depends_on": [],
                "status": "todo",
                "goal": (
                    f"Add a host microbenchmark for {crate} (criterion-free: a small "
                    "std binary or #[bench]-style harness behind a `bench` feature) "
                    "measuring its 3-5 hottest primitives. Label every output "
                    "no-claim per docs/performance.md: no Windows baseline exists yet, "
                    "so report absolute timings and distributions only."
                ),
                "acceptance": [
                    f"cargo bench -p {crate} (or documented equivalent runs)",
                    "cargo test --workspace",
                    "python scripts/validate_repo.py",
                ],
                "scope": [f"crates/{crate}/", "Cargo.toml"],
                "evidence": ["docs/performance.md", "docs/benchmarks.md"],
            },
        )
        added += 1

    print(f"added {added} items; queue size {len(existing_ids())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
