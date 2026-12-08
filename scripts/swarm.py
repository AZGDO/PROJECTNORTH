#!/usr/bin/env python3
"""Validate the swarm work queue and generate agent prompts for ready items.

The queue lives in swarm/queue/*.toml (see swarm/schema.md). This tool is the
orchestrator's bookkeeping layer: it never calls a model. A Droid session runs
it, launches agents for ready items, and records their status back.

Commands:
    status                  summary counts per status
    validate                schema + dependency + matrix checks
    ready                   list items whose dependencies are all done
    prompt ID               print a self-contained agent prompt for one item
    set ID STATUS [NOTE]    update an item's status (and append a note)
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
QUEUE = ROOT / "swarm" / "queue"
MATRIX = ROOT / "analysis" / "compatibility-matrix.toml"

ROLES = {"spec", "implement", "verify", "bench", "review"}
STATUSES = {"todo", "ready", "in-progress", "review", "done", "blocked", "failed"}
REQUIRED = {"id", "title", "role", "area", "matrix_ids", "priority", "status", "goal", "acceptance", "scope"}
ID_PATTERN = re.compile(r"^WI-\d{4}$")


def load_matrix_ids() -> set[str]:
    """Spec IDs that are known: listed by a matrix component or specced on disk.

    Specs may be written before their owning component lists them, so a queue
    item may reference either. It must not reference an invented ID.
    """
    with MATRIX.open("rb") as handle:
        data = tomllib.load(handle)
    ids: set[str] = set()
    for component in data.get("component", []):
        ids.update(component.get("specs", []))
    ids.update(path.stem for path in (ROOT / "analysis" / "specs").glob("NT-*.toml"))
    return ids


def load_items() -> tuple[dict[str, dict], list[str]]:
    items: dict[str, dict] = {}
    errors: list[str] = []
    for path in sorted(QUEUE.glob("*.toml")):
        rel = path.relative_to(ROOT)
        try:
            with path.open("rb") as handle:
                item = tomllib.load(handle)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"{rel}: {exc}")
            continue
        missing = REQUIRED - item.keys()
        if missing:
            errors.append(f"{rel}: missing fields: {', '.join(sorted(missing))}")
        item_id = item.get("id")
        if not isinstance(item_id, str) or not ID_PATTERN.match(item_id):
            errors.append(f"{rel}: id must match WI-NNNN")
            continue
        if item_id != path.stem:
            errors.append(f"{rel}: id {item_id!r} does not match filename")
        if item_id in items:
            errors.append(f"{rel}: duplicate id {item_id}")
        items[item_id] = item
    return items, errors


def validate(items: dict[str, dict], errors: list[str]) -> list[str]:
    matrix_ids = load_matrix_ids()
    for item_id, item in items.items():
        if item.get("role") not in ROLES:
            errors.append(f"{item_id}: invalid role {item.get('role')!r}")
        if item.get("status") not in STATUSES:
            errors.append(f"{item_id}: invalid status {item.get('status')!r}")
        for dep in item.get("depends_on", []):
            if dep not in items:
                errors.append(f"{item_id}: unknown dependency {dep}")
            if dep == item_id:
                errors.append(f"{item_id}: depends on itself")
        for mid in item.get("matrix_ids", []):
            if mid not in matrix_ids:
                errors.append(f"{item_id}: matrix id {mid} not in compatibility matrix")
        if not isinstance(item.get("acceptance"), list) or not item.get("acceptance"):
            errors.append(f"{item_id}: acceptance must be a non-empty list")
        if not isinstance(item.get("scope"), list) or not item.get("scope"):
            errors.append(f"{item_id}: scope must be a non-empty list")
    # Cycle detection over depends_on.
    visiting: set[str] = set()
    done: set[str] = set()

    def visit(node: str, stack: list[str]) -> None:
        if node in done:
            return
        if node in visiting:
            errors.append("dependency cycle: " + " -> ".join(stack + [node]))
            return
        visiting.add(node)
        for dep in items.get(node, {}).get("depends_on", []):
            if dep in items:
                visit(dep, stack + [node])
        visiting.discard(node)
        done.add(node)

    for item_id in items:
        visit(item_id, [])
    return errors


def is_ready(item: dict, items: dict[str, dict]) -> bool:
    if item.get("status") not in {"todo", "ready"}:
        return False
    return all(items[dep].get("status") == "done" for dep in item.get("depends_on", []))


def prompt_for(item: dict) -> str:
    lines = [
        f"You are a PROJECTNORTH swarm agent working on {item['id']}: {item['title']}.",
        "",
        f"Role: {item['role']}. Area: {item['area']}.",
        f"Matrix IDs: {', '.join(item['matrix_ids'])}.",
        "",
        "Read AGENTS.md first and follow it exactly. Work only inside your scope.",
        "",
        "Goal:",
        item["goal"].strip(),
        "",
        "Acceptance (run every command that applies; report skipped ones as skipped):",
    ]
    lines += [f"- {entry}" for entry in item["acceptance"]]
    lines += ["", "Scope (edit nothing outside this):"]
    lines += [f"- {entry}" for entry in item["scope"]]
    if item.get("evidence"):
        lines += ["", "Evidence you may consult:"]
        lines += [f"- {entry}" for entry in item["evidence"]]
    if item.get("depends_on"):
        lines += ["", "Completed prerequisites: " + ", ".join(item["depends_on"])]
    lines += [
        "",
        "When finished, report: files changed, commands run and their results, "
        "matrix state justified, and anything left uncertain.",
    ]
    return "\n".join(lines)


def set_status(item_id: str, status: str, note: str, items: dict[str, dict]) -> int:
    if item_id not in items:
        print(f"unknown item {item_id}", file=sys.stderr)
        return 1
    path = QUEUE / f"{item_id}.toml"
    text = path.read_text(encoding="utf-8")
    text = re.sub(r'^status = ".*"$', f'status = "{status}"', text, count=1, flags=re.MULTILINE)
    if note:
        existing = re.search(r'^notes = "(.*)"$', text, flags=re.MULTILINE)
        stamp = f"[{status}] {note}"
        if existing:
            merged = (existing.group(1) + " | " + stamp).replace('"', "'")
            text = re.sub(r'^notes = ".*"$', f'notes = "{merged}"', text, count=1, flags=re.MULTILINE)
        else:
            text += f'\nnotes = "{stamp}"\n'
    path.write_text(text, encoding="utf-8")
    print(f"{item_id}: status -> {status}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status")
    sub.add_parser("validate")
    sub.add_parser("ready")
    prompt = sub.add_parser("prompt")
    prompt.add_argument("id")
    update = sub.add_parser("set")
    update.add_argument("id")
    update.add_argument("status")
    update.add_argument("note", nargs="?", default="")
    args = parser.parse_args()

    items, errors = load_items()
    errors = validate(items, errors)

    if args.command == "status":
        counts: dict[str, int] = {}
        for item in items.values():
            counts[item.get("status", "?")] = counts.get(item.get("status", "?"), 0) + 1
        for status in sorted(counts):
            print(f"{status:12} {counts[status]}")
        print(f"{'total':12} {len(items)}")
    elif args.command == "validate":
        for error in errors:
            print(error, file=sys.stderr)
        if errors:
            return 1
        print(f"swarm queue valid: {len(items)} items")
    elif args.command == "ready":
        ready = sorted(
            (item for item in items.values() if is_ready(item, items)),
            key=lambda item: (item.get("priority", 0), item["id"]),
        )
        for item in ready:
            print(f"{item['id']}  p{item['priority']:<3} {item['role']:10} {item['title']}")
        if not ready:
            print("no ready items")
    elif args.command == "prompt":
        if args.id not in items:
            print(f"unknown item {args.id}", file=sys.stderr)
            return 1
        print(prompt_for(items[args.id]))
    elif args.command == "set":
        return set_status(args.id, args.status, args.note, items)
    if errors and args.command != "validate":
        print(f"warning: {len(errors)} queue validation error(s); run 'validate'", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
