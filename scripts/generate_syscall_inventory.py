#!/usr/bin/env python3
"""Generate PROJECTNORTH's independent-reference x64 NT syscall inventory."""
import hashlib
import html
import re
import urllib.request
from pathlib import Path

URL = "https://j00ru.vexillium.org/syscalls/nt/64/"
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "crates/north-abi/src/syscall_inventory.rs"
EVIDENCE = ROOT / "analysis/evidence/NT-KE-0008-j00ru-inventory.txt"

source = urllib.request.urlopen(URL, timeout=30).read()
digest = hashlib.sha256(source).hexdigest()
text = source.decode("utf-8", "ignore")
rows = re.findall(r'<tr>\s*<td class="sym_name[12]">([^<]+)</td>(.*?)</tr>', text, re.S)
facts = []
for raw_name, body in rows:
    values = {}
    for column, _suffix, number in re.findall(
        r'<td id="(\d+)_([0-9a-f]+)"[^>]*text="&nbsp;(0x[0-9a-f]+)&nbsp;"',
        body,
        re.I,
    ):
        values[int(column)] = int(number, 16)
    if 32 in values and 33 in values:
        facts.append((html.unescape(raw_name), values[32], values[33]))
if len(facts) != 489:
    raise SystemExit(f"expected 489 target inventory rows, got {len(facts)}")
if len({fact[1] for fact in facts}) != 489 or len({fact[2] for fact in facts}) != 489:
    raise SystemExit("target service numbers are not unique")

lines = [
    "// SPDX-License-Identifier: MIT OR Apache-2.0",
    "//! Generated independent-reference x64 NT system-service number inventory.",
    "//!",
    "//! These are externally published inventory facts only. They do not imply",
    "//! implementation, parameter signatures, validation order, or semantics.",
    "",
    "/// One versioned externally published system-service number fact.",
    "#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]",
    "pub struct ServiceNumberFact {",
    "    pub name: &'static str,",
    "    pub windows11_24h2: u16,",
    "    pub windows_server2025: u16,",
    "}",
    "",
    "pub const SERVICE_NUMBER_FACT_COUNT: usize = 489;",
    "",
    "pub const SERVICE_NUMBER_FACTS: [ServiceNumberFact; SERVICE_NUMBER_FACT_COUNT] = [",
]
for name, win11, server2025 in facts:
    lines.append(
        f'    ServiceNumberFact {{ name: "{name}", windows11_24h2: 0x{win11:04x}, windows_server2025: 0x{server2025:04x} }},'
    )
lines.extend([
    "];",
    "",
    "#[cfg(test)]",
    "mod tests {",
    "    use super::*;",
    "",
    "    #[test]",
    "    fn inventory_has_expected_count_uniqueness_and_anchor_facts() {",
    "        assert_eq!(SERVICE_NUMBER_FACTS.len(), 489);",
    "        assert!(SERVICE_NUMBER_FACTS.windows(2).all(|pair| pair[0].name < pair[1].name));",
    "        let mut numbers = SERVICE_NUMBER_FACTS.map(|fact| fact.windows11_24h2);",
    "        numbers.sort_unstable();",
    "        assert!(numbers.windows(2).all(|pair| pair[0] != pair[1]));",
    "        let close = SERVICE_NUMBER_FACTS.iter().find(|fact| fact.name == \"NtClose\").unwrap();",
    "        assert_eq!(close.windows11_24h2, 0x000f);",
    "        let create_event = SERVICE_NUMBER_FACTS.iter().find(|fact| fact.name == \"NtCreateEvent\").unwrap();",
    "        assert_eq!(create_event.windows11_24h2, 0x0048);",
    "    }",
    "}",
    "",
])
OUT.write_text("\n".join(lines), encoding="utf-8", newline="\n")
EVIDENCE.write_text(
    "PROJECTNORTH independent-reference syscall inventory evidence\n"
    f"source_url: {URL}\n"
    "source_class: independent-reference\n"
    "retrieved_utc: 2026-12-04\n"
    f"sha256: {digest}\n"
    "columns: Windows 11 24H2 (column 32), Windows Server 2025 (column 33)\n"
    f"rows: {len(facts)}\n"
    "note: number inventory only; no semantics, signatures, or implementation behavior copied\n",
    encoding="utf-8",
    newline="\n",
)
print(f"generated {OUT} with {len(facts)} facts sha256 {digest}")
