#!/usr/bin/env python3
"""Fast Win11 KVM binary-patch bisect & crash-symbolization helper.

Supports:
  - `sym`: symbolize hex RVAs (e.g. `ovf_rets` from a `0x7f(8)` double-fault dump)
           against a local `payload.map`.
  - `revert`: upload nothing — patch a remote `vellum-ubuntu` ntoskrnl image in place
              using the exact original 5-byte prologues from `--base-ntoskrnl`, assert
              `len == 5` + `old[0] == 0xe9` + size invariance, recompute PE checksum,
              and run `boot_win11_kvm_once(..., f8_disable_sig=True)`.
  - `bisect`: binary-search a list of patched RVAs (or RVAs parsed from `batch*.blood`)
              to isolate the single offending hook for a target bugcheck code (e.g. `0x7d`).
"""

from __future__ import annotations

import argparse
import bisect
import json
import pathlib
import re
import shlex
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor


DEFAULT_BASE_NTOSKRNL = pathlib.Path("/tmp/flex-corpus/ntoskrnl.exe")
DEFAULT_HOST = "vellum-ubuntu"
DEFAULT_BASE_DISK = "/home/azgd0/win11-kvm/win11-base.qcow2"


def _parse_pe_sections(data: bytes) -> list[tuple[int, int, int, int]]:
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    optsz = struct.unpack_from("<H", data, pe + 20)[0]
    sh = pe + 24 + optsz
    secs: list[tuple[int, int, int, int]] = []
    for i in range(nsec):
        vsz, va, rsz, raw = struct.unpack_from("<IIII", data, sh + i * 40 + 8)
        secs.append((va, max(vsz, rsz), raw, rsz))
    return secs


def rva_to_fo(data: bytes, rva: int) -> int:
    for va, span, raw, rsz in _parse_pe_sections(data):
        if va <= rva < va + span and (rva - va) < rsz:
            return raw + (rva - va)
    raise ValueError(f"RVA {hex(rva)} not found in PE raw sections")


def pe_checksum(data: bytes) -> int:
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    cs_off = pe + 24 + 64
    buf = bytearray(data)
    buf[cs_off : cs_off + 4] = b"\x00\x00\x00\x00"
    if len(buf) & 1:
        buf.append(0)
    total = 0
    for (word,) in struct.iter_unpack("<H", buf):
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + len(data)) & 0xFFFFFFFF


def orig_prologues(base_ntoskrnl: pathlib.Path, rvas: list[int], nbytes: int = 5) -> list[tuple[int, str]]:
    data = base_ntoskrnl.read_bytes()
    out: list[tuple[int, str]] = []
    for rva in rvas:
        fo = rva_to_fo(data, rva)
        raw = data[fo : fo + nbytes]
        if len(raw) != nbytes:
            raise ValueError(f"Short read at {hex(rva)}")
        out.append((rva, raw.hex()))
    return out


def parse_rvas_from_batch_files(paths: list[pathlib.Path]) -> list[int]:
    rvas: list[int] = []
    seen: set[int] = set()
    for p in paths:
        txt = p.read_text(encoding="utf-8", errors="ignore")
        for m in re.finditer(r"pub fn nb_fast_sub_140([0-9a-fA-F]{6})\b", txt):
            rva = int(m.group(1), 16)
            if rva not in seen:
                seen.add(rva)
                rvas.append(rva)
    return rvas


def load_payload_map(map_path: pathlib.Path) -> tuple[list[int], list[str]]:
    rows: list[tuple[int, str]] = []
    pat = re.compile(r"^\s+0001:([0-9a-f]{8})\s+(\S+)\s+([0-9a-f]{16})")
    for line in map_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = pat.match(line)
        if m:
            rows.append((int(m.group(3), 16), m.group(2)))
    rows.sort()
    return [r[0] for r in rows], [r[1] for r in rows]


def symbolize_rvas(map_path: pathlib.Path, rvas: list[int]) -> list[tuple[int, str]]:
    addrs, names = load_payload_map(map_path)
    out: list[tuple[int, str]] = []
    if not addrs:
        return [(r, "NO_MAP_ENTRIES") for r in rvas]
    for r in rvas:
        if r < addrs[0] or r > addrs[-1] + 0x20000:
            out.append((r, "OUTSIDE_PAYLOAD"))
        else:
            idx = bisect.bisect_right(addrs, r) - 1
            out.append((r, f"{names[idx]} (+{r - addrs[idx]:#x})"))
    return out


def _extract_bugcheck_code(stop_bugcheck: str) -> str:
    m = re.search(r":\s*0x0*([0-9a-fA-F]+)\s+0x", stop_bugcheck or "")
    return f"0x{m.group(1).lower()}" if m else ""


def remote_patch_and_boot(
    *,
    host: str,
    remote_src: str,
    remote_out: str,
    work_dir: str,
    run_label: str,
    patches: list[tuple[int, str]],
    base_disk: str = DEFAULT_BASE_DISK,
    smp: int = 4,
    timeout_s: int = 90,
    keep_overlay: bool = False,
) -> dict:
    patch_json = json.dumps(patches)
    py = f"""
import json, pathlib, struct, sys
patches = json.loads({patch_json!r})
def pe_checksum(data: bytes) -> int:
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    cs_off = pe + 24 + 64
    buf = bytearray(data)
    buf[cs_off:cs_off+4] = b"\\x00\\x00\\x00\\x00"
    if len(buf) & 1:
        buf.append(0)
    s = 0
    for (w,) in struct.iter_unpack("<H", buf):
        s += w
        s = (s & 0xffff) + (s >> 16)
    s = (s & 0xffff) + (s >> 16)
    return (s + len(data)) & 0xffffffff

def rva2fo(data: bytes, rva: int) -> int:
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    optsz = struct.unpack_from("<H", data, pe + 20)[0]
    sh = pe + 24 + optsz
    for i in range(nsec):
        vsz, va, rsz, raw = struct.unpack_from("<IIII", data, sh + i * 40 + 8)
        if va <= rva < va + max(vsz, rsz) and (rva - va) < rsz:
            return raw + (rva - va)
    raise RuntimeError(hex(rva))

src = pathlib.Path({remote_src!r})
orig_len = src.stat().st_size
buf = bytearray(src.read_bytes())
reverted = []
for rva, hx in patches:
    orig = bytes.fromhex(hx)
    assert len(orig) == 5, (hex(rva), hx)
    fo = rva2fo(buf, rva)
    old = bytes(buf[fo:fo+5])
    if old[0] == 0xe9:
        buf[fo:fo+5] = orig
        reverted.append(hex(rva))
assert len(buf) == orig_len, (len(buf), orig_len)
pe = struct.unpack_from("<I", buf, 0x3c)[0]
struct.pack_into("<I", buf, pe + 24 + 64, pe_checksum(buf))
pathlib.Path({remote_out!r}).write_bytes(buf)

sys.path.insert(0, "/tmp")
import kvm_dump_0a7 as k
r = k.boot_win11_kvm_once(
    base_disk=pathlib.Path({base_disk!r}),
    ntoskrnl_blood=pathlib.Path({remote_out!r}),
    work_dir=pathlib.Path({work_dir!r}),
    run_label={run_label!r},
    smp={smp},
    timeout_s={timeout_s},
    f8_disable_sig=True,
    no_reboot=True,
    keep_overlay={keep_overlay!r},
)
out = {{
    "label": {run_label!r},
    "reverted": reverted,
    "passed": r.get("passed"),
    "reason": r.get("reason"),
    "com1_bytes": r.get("com1_bytes"),
    "com2_bytes": r.get("com2_bytes"),
    "stop_bugcheck": r.get("stop_bugcheck", ""),
    "ovf_rets": r.get("ovf_rets", []),
}}
print("KVM_BISECT_JSON:" + json.dumps(out))
"""
    cmd = ["ssh", host, f"python3 -c {shlex.quote(py)}"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    for line in proc.stdout.splitlines():
        if line.startswith("KVM_BISECT_JSON:"):
            return json.loads(line[len("KVM_BISECT_JSON:") :])
    raise RuntimeError(
        f"remote_patch_and_boot failed (rc={proc.returncode}):\n"
        f"STDOUT:\n{proc.stdout[-1500:]}\nSTDERR:\n{proc.stderr[-1500:]}"
    )


def cmd_sym(args: argparse.Namespace) -> int:
    rvas = [int(x, 16) if x.startswith(("0x", "0X")) else int(x, 16) for x in args.rvas]
    for rva, sym in symbolize_rvas(args.map, rvas):
        print(f"  {rva:#x} -> {sym}")
    return 0


def cmd_revert(args: argparse.Namespace) -> int:
    rvas: list[int] = [int(x, 16) for x in args.rvas.split(",") if x.strip()]
    if args.batches:
        rvas.extend(parse_rvas_from_batch_files([pathlib.Path(p) for p in args.batches]))
    rvas = list(dict.fromkeys(rvas))
    patches = orig_prologues(args.base_ntoskrnl, rvas)
    res = remote_patch_and_boot(
        host=args.host,
        remote_src=args.remote_src,
        remote_out=args.remote_out or f"/tmp/{args.label}.exe",
        work_dir=f"/tmp/pn_{args.label}",
        run_label=args.label,
        patches=patches,
        base_disk=args.base_disk,
        smp=args.smp,
        timeout_s=args.timeout,
    )
    print(json.dumps(res, indent=2))
    if args.map and res.get("ovf_rets"):
        print("symbolized ovf_rets:")
        ret_addrs = [int(x[1], 16) for x in res["ovf_rets"] if isinstance(x, list) and len(x) == 2]
        for rva, sym in symbolize_rvas(args.map, ret_addrs):
            print(f"  {rva:#x} -> {sym}")
    return 0


def cmd_bisect(args: argparse.Namespace) -> int:
    rvas: list[int] = [int(x, 16) for x in args.rvas.split(",") if x.strip()]
    if args.batches:
        rvas.extend(parse_rvas_from_batch_files([pathlib.Path(p) for p in args.batches]))
    rvas = list(dict.fromkeys(rvas))
    if not rvas:
        raise SystemExit("No RVAs provided for bisect")
    all_patches = orig_prologues(args.base_ntoskrnl, rvas)
    target_bc = args.bugcheck.lower()
    if not target_bc.startswith("0x"):
        target_bc = "0x" + target_bc

    def _run_subset(subset: list[tuple[int, str]], tag: str) -> dict:
        return remote_patch_and_boot(
            host=args.host,
            remote_src=args.remote_src,
            remote_out=f"/tmp/{tag}.exe",
            work_dir=f"/tmp/pn_{tag}",
            run_label=tag,
            patches=subset,
            base_disk=args.base_disk,
            smp=args.smp,
            timeout_s=args.timeout,
        )

    step = 0
    cand = list(all_patches)
    while len(cand) > 1:
        mid = len(cand) // 2
        left, right = cand[:mid], cand[mid:]
        step += 1
        tag_l = f"{args.label}_s{step}l"
        tag_r = f"{args.label}_s{step}r"
        print(f"[bisect step {step}] testing left={len(left)} {[hex(r) for r,_ in left]} vs right={len(right)} {[hex(r) for r,_ in right]}")
        if args.parallel >= 2:
            with ThreadPoolExecutor(max_workers=2) as pool:
                fl = pool.submit(_run_subset, left, tag_l)
                fr = pool.submit(_run_subset, right, tag_r)
                rl, rr = fl.result(), fr.result()
            bcl = _extract_bugcheck_code(rl.get("stop_bugcheck", ""))
            bcr = _extract_bugcheck_code(rr.get("stop_bugcheck", ""))
            print(f"  left bc={bcl or 'PASS'} (com1={rl.get('com1_bytes')}) | right bc={bcr or 'PASS'} (com1={rr.get('com1_bytes')})")
            if bcl != target_bc and bcr == target_bc:
                cand = left
            elif bcr != target_bc and bcl == target_bc:
                cand = right
            else:
                print(f"  ambiguous split (both cleared or both hit {target_bc}); stopping.")
                return 2
        else:
            rl = _run_subset(left, tag_l)
            bcl = _extract_bugcheck_code(rl.get("stop_bugcheck", ""))
            print(f"  left bc={bcl or 'PASS'} (com1={rl.get('com1_bytes')})")
            if bcl != target_bc:
                cand = left
            else:
                cand = right

    culprit = cand[0][0]
    print(f"CULPRIT: {culprit:#x} (reverting {culprit:#x} clears {target_bc})")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Fast Win11 KVM 0xe9-revert bisect & symbolizer")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_sym = sub.add_parser("sym", help="Symbolize payload.dll RVAs via payload.map")
    p_sym.add_argument("--map", type=pathlib.Path, required=True)
    p_sym.add_argument("rvas", nargs="+")
    p_sym.set_defaults(func=cmd_sym)

    for name, fn in (("revert", cmd_revert), ("bisect", cmd_bisect)):
        p = sub.add_parser(name)
        p.add_argument("--host", default=DEFAULT_HOST)
        p.add_argument("--base-disk", default=DEFAULT_BASE_DISK)
        p.add_argument("--base-ntoskrnl", type=pathlib.Path, default=DEFAULT_BASE_NTOSKRNL)
        p.add_argument("--remote-src", required=True)
        p.add_argument("--label", required=True)
        p.add_argument("--rvas", default="", help="Comma-separated hex RVAs")
        p.add_argument("--batches", nargs="*", default=[], help="batch*.blood files to extract RVAs from")
        p.add_argument("--smp", type=int, default=4)
        p.add_argument("--timeout", type=int, default=90)
        if name == "revert":
            p.add_argument("--remote-out", default="")
            p.add_argument("--map", type=pathlib.Path, default=None)
        else:
            p.add_argument("--bugcheck", required=True, help="Target bugcheck code to eliminate, e.g. 0x7d")
            p.add_argument("--parallel", type=int, default=1, help="Run both halves concurrently (2 on 16-core host)")
        p.set_defaults(func=fn)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
