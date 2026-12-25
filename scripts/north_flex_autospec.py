#!/usr/bin/env python3
"""Clean-Room Pending ntoskrnl.exe Export Auto-Spec Analyzer.

Reads PE32+ export table + `.pdata` RUNTIME_FUNCTION bounds from local
`C:\\Windows\\System32\\ntoskrnl.exe` and extracts STRICTLY abstract
`target-binary-fact` behavioral specs (NO pseudocode, NO copied machine code!)
for every export not yet implemented in `blood/north_exports/*.blood` or
`blood/rt/*.c`.

Output (gitignored): `analysis/evidence/local/pending_export_specs.json`.
"""

import glob
import hashlib
import json
import os
import re
import struct
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NTOS_PATH = r"C:\Windows\System32\ntoskrnl.exe"
EXP_DIR = os.path.join(REPO, "blood", "north_exports")
RT_DIR = os.path.join(REPO, "blood", "rt")
OUT_JSON = os.path.join(REPO, "analysis", "evidence", "local", "pending_export_specs.json")

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000

POOL_HINTS = ("ExAllocatePool", "ExFreePool")
SYNC_HINTS = ("SpinLock", "Mutex", "Resource", "Event", "Semaphore", "PushLock", "Rundown")


def load_implemented():
    impl = set()
    # Blood declared callable bodies + gen_zw_bridge + gen_flex_aliases
    for p in glob.glob(os.path.join(EXP_DIR, "*.blood")):
        bn = os.path.basename(p)
        if bn in ("catalog.blood", "tests.blood", "types.blood", "package.blood"):
            continue
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
        for m in re.finditer(r"(?:pub|priv)?\s*fn\s+(?:has_callable_body|has_flex_alias_body|flex_alias_target|flex_tiny_thunk_value|zw_name_to_syscall_id)[A-Za-z0-9_]*\b[\s\S]*?\n\}", text):
            impl.update(re.findall(r'"([A-Za-z_][A-Za-z0-9_]*)"', m.group(0)))
        if bn.startswith("gen_zw_bridge"):
            impl.update(re.findall(r'"(Zw[A-Za-z0-9_]+)"', text))
    # C thunks / shims
    for p in glob.glob(os.path.join(RT_DIR, "*.c")):
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
        impl.update(re.findall(r'ascii_eq_ci\s*\(\s*name\s*,\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)', text))
        impl.update(re.findall(r'\{\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*,', text))
    return impl


def parse_getter_setter(buf):
    """Detect pure 1-load/1-store struct field accessors on rcx (arg0), rdx (arg1)."""
    n = len(buf)
    if n < 3:
        return None
    # --- Pure getters: mov reg, [rcx (+ disp8/disp32)]; ret ---
    # 48 8B 01 C3          -> mov rax, [rcx] ; ret
    if n >= 4 and buf[:4] == b"\x48\x8B\x01\xC3":
        return ("getter_offset", {"base_arg": 0, "offset": 0, "width": 8}, 1)
    # 48 8B 41 disp8 C3    -> mov rax, [rcx+disp8] ; ret
    if n >= 5 and buf[:3] == b"\x48\x8B\x41" and buf[4] == 0xC3:
        disp = struct.unpack_from("<b", buf, 3)[0]
        return ("getter_offset", {"base_arg": 0, "offset": disp, "width": 8}, 1)
    # 48 8B 81 disp32 C3   -> mov rax, [rcx+disp32] ; ret
    if n >= 8 and buf[:3] == b"\x48\x8B\x81" and buf[7] == 0xC3:
        disp = struct.unpack_from("<i", buf, 3)[0]
        return ("getter_offset", {"base_arg": 0, "offset": disp, "width": 8}, 1)
    # 8B 01 C3             -> mov eax, [rcx] ; ret
    if n >= 3 and buf[:3] == b"\x8B\x01\xC3":
        return ("getter_offset", {"base_arg": 0, "offset": 0, "width": 4}, 1)
    # 8B 41 disp8 C3       -> mov eax, [rcx+disp8] ; ret
    if n >= 4 and buf[:2] == b"\x8B\x41" and buf[3] == 0xC3:
        disp = struct.unpack_from("<b", buf, 2)[0]
        return ("getter_offset", {"base_arg": 0, "offset": disp, "width": 4}, 1)
    # 8B 81 disp32 C3      -> mov eax, [rcx+disp32] ; ret
    if n >= 7 and buf[:2] == b"\x8B\x81" and buf[6] == 0xC3:
        disp = struct.unpack_from("<i", buf, 2)[0]
        return ("getter_offset", {"base_arg": 0, "offset": disp, "width": 4}, 1)
    # 0F B7 01 C3          -> movzx eax, word [rcx] ; ret
    if n >= 4 and buf[:4] == b"\x0F\xB7\x01\xC3":
        return ("getter_offset", {"base_arg": 0, "offset": 0, "width": 2}, 1)
    # 0F B7 41 disp8 C3    -> movzx eax, word [rcx+disp8] ; ret
    if n >= 5 and buf[:3] == b"\x0F\xB7\x41" and buf[4] == 0xC3:
        disp = struct.unpack_from("<b", buf, 3)[0]
        return ("getter_offset", {"base_arg": 0, "offset": disp, "width": 2}, 1)
    # 0F B6 01 C3          -> movzx eax, byte [rcx] ; ret
    if n >= 4 and buf[:4] == b"\x0F\xB6\x01\xC3":
        return ("getter_offset", {"base_arg": 0, "offset": 0, "width": 1}, 1)
    # 0F B6 41 disp8 C3    -> movzx eax, byte [rcx+disp8] ; ret
    if n >= 5 and buf[:3] == b"\x0F\xB6\x41" and buf[4] == 0xC3:
        disp = struct.unpack_from("<b", buf, 3)[0]
        return ("getter_offset", {"base_arg": 0, "offset": disp, "width": 1}, 1)
    # 8A 01 C3 / 8A 41 disp8 C3 -> mov al, [rcx(+disp8)] ; ret
    if n >= 3 and buf[:3] == b"\x8A\x01\xC3":
        return ("getter_offset", {"base_arg": 0, "offset": 0, "width": 1}, 1)
    if n >= 4 and buf[:2] == b"\x8A\x41" and buf[3] == 0xC3:
        disp = struct.unpack_from("<b", buf, 2)[0]
        return ("getter_offset", {"base_arg": 0, "offset": disp, "width": 1}, 1)
    # 66 8B 41 disp8 C3 -> mov ax, [rcx+disp8] ; ret
    if n >= 5 and buf[:3] == b"\x66\x8B\x41" and buf[4] == 0xC3:
        disp = struct.unpack_from("<b", buf, 3)[0]
        return ("getter_offset", {"base_arg": 0, "offset": disp, "width": 2}, 1)
    # 48 8D 41 disp8 C3 -> lea rax, [rcx+disp8] ; ret (address-of-field getter!)
    if n >= 5 and buf[:3] == b"\x48\x8D\x41" and buf[4] == 0xC3:
        disp = struct.unpack_from("<b", buf, 3)[0]
        return ("getter_offset", {"base_arg": 0, "offset": disp, "width": 0, "lea": True}, 1)
    # 48 8D 81 disp32 C3 -> lea rax, [rcx+disp32] ; ret
    if n >= 8 and buf[:3] == b"\x48\x8D\x81" and buf[7] == 0xC3:
        disp = struct.unpack_from("<i", buf, 3)[0]
        return ("getter_offset", {"base_arg": 0, "offset": disp, "width": 0, "lea": True}, 1)
    # 48 8B 01 48 8B 40 disp8 C3 -> double-deref getter (not single, skip)

    # --- Pure setters: mov [rcx (+ disp8/disp32)], rdx/edx/ax/dl ; ret ---
    # 48 89 11 C3          -> mov [rcx], rdx ; ret
    if n >= 4 and buf[:4] == b"\x48\x89\x11\xC3":
        return ("setter_offset", {"base_arg": 0, "offset": 0, "width": 8}, 2)
    # 48 89 51 disp8 C3    -> mov [rcx+disp8], rdx ; ret
    if n >= 5 and buf[:3] == b"\x48\x89\x51" and buf[4] == 0xC3:
        disp = struct.unpack_from("<b", buf, 3)[0]
        return ("setter_offset", {"base_arg": 0, "offset": disp, "width": 8}, 2)
    # 48 89 91 disp32 C3   -> mov [rcx+disp32], rdx ; ret
    if n >= 8 and buf[:3] == b"\x48\x89\x91" and buf[7] == 0xC3:
        disp = struct.unpack_from("<i", buf, 3)[0]
        return ("setter_offset", {"base_arg": 0, "offset": disp, "width": 8}, 2)
    # 89 11 C3 / 89 51 disp8 C3 -> mov [rcx(+disp8)], edx ; ret
    if n >= 3 and buf[:3] == b"\x89\x11\xC3":
        return ("setter_offset", {"base_arg": 0, "offset": 0, "width": 4}, 2)
    if n >= 4 and buf[:2] == b"\x89\x51" and buf[3] == 0xC3:
        disp = struct.unpack_from("<b", buf, 2)[0]
        return ("setter_offset", {"base_arg": 0, "offset": disp, "width": 4}, 2)
    # 88 11 C3 / 88 51 disp8 C3 -> mov [rcx(+disp8)], dl ; ret
    if n >= 3 and buf[:3] == b"\x88\x11\xC3":
        return ("setter_offset", {"base_arg": 0, "offset": 0, "width": 1}, 2)
    if n >= 4 and buf[:2] == b"\x88\x51" and buf[3] == 0xC3:
        disp = struct.unpack_from("<b", buf, 2)[0]
        return ("setter_offset", {"base_arg": 0, "offset": disp, "width": 1}, 2)
    # 66 89 51 disp8 C3 -> mov [rcx+disp8], dx ; ret
    if n >= 5 and buf[:3] == b"\x66\x89\x51" and buf[4] == 0xC3:
        disp = struct.unpack_from("<b", buf, 3)[0]
        return ("setter_offset", {"base_arg": 0, "offset": disp, "width": 2}, 2)
    # Also test-bit / flag getter: `8B 41 disp8 C1 E8 imm8 24 01 C3` / `F6 41 disp8 imm8 0F 95 C0 C3`
    if n >= 8 and buf[:2] == b"\xF6\x41" and buf[4:7] == b"\x0F\x95\xC0" and buf[7] == 0xC3:
        disp = struct.unpack_from("<b", buf, 2)[0]
        mask = buf[3]
        return ("getter_offset", {"base_arg": 0, "offset": disp, "width": 1, "bitmask": mask}, 1)
    if n >= 8 and buf[:2] == b"\xF6\x41" and buf[4:7] == b"\x0F\x94\xC0" and buf[7] == 0xC3:
        disp = struct.unpack_from("<b", buf, 2)[0]
        mask = buf[3]
        return ("getter_offset", {"base_arg": 0, "offset": disp, "width": 1, "bitmask": mask, "invert": True}, 1)
    # `cmp dword [rcx+disp8], 0; setne/sete al; ret`
    if n >= 8 and buf[:2] == b"\x83\x79" and buf[3] == 0 and buf[4:6] in (b"\x0F\x95", b"\x0F\x94") and buf[6] == 0xC0 and buf[7] == 0xC3:
        disp = struct.unpack_from("<b", buf, 2)[0]
        return ("getter_offset", {"base_arg": 0, "offset": disp, "width": 4, "cmp_zero": True, "invert": buf[5] == 0x94}, 1)
    # `mov eax, [rcx+disp8]; not/neg...` skipped — stay strict & exact!
    return None


def estimate_arity_and_scan(buf, func_rva, rva_to_name, impl_all):
    """Fast heuristic scan over raw function bytes (zero disassembly copy)."""
    n = len(buf)
    # Arity estimate from Win64 register usage in first ~48 bytes (conservative!)
    head = buf[: min(n, 48)]
    arity = 0
    # Check references to rcx/ecx, rdx/edx, r8/r8d, r9/r9d, stack args [rsp+0x28+]
    # Note: Rex.W/ModRM heuristics for common Win64 prologues & body reads
    if re.search(rb"(?:\x48\x8b|\x48\x89|\x48\x85|\x48\x83|\x48\x8d|\x8b|\x85|\x3b|\x39|\x0f\xb6|\x0f\xb7)[\x01\x41\x81\x49\x4c\xc1\xc8\xd9\xd1\xe9\xf9\xf1]", head):
        arity = max(arity, 1)
    if re.search(rb"\x48\x89[\x4c\x54]\x24\x08", head):  # mov [rsp+8], rcx
        arity = max(arity, 1)
    if re.search(rb"\x48\x89[\x54]\x24\x10", head) or re.search(rb"(?:\x48\x8b|\x48\x85|\x48\x8d|\x85|\x8b)[\x12\x52\x92\xc2\xd2\xca\xd8\xe2]", head):
        arity = max(arity, 2)
    if re.search(rb"\x4c\x89\x44\x24\x18", head) or re.search(rb"\x49[\x8b\x85\x8d][\xc0\xd0\xe0\xf0\x40\x00]", head) or re.search(rb"\x4d[\x8b\x85]", head):
        arity = max(arity, 3)
    if re.search(rb"\x4c\x89\x4c\x24\x20", head) or re.search(rb"\x49[\x8b\x85\x8d][\xc1\xd1\xe1\xf1\x41\x01]", head):
        arity = max(arity, 4)
    if b"\x24\x28" in head:
        arity = max(arity, 5)
    if b"\x24\x30" in head:
        arity = max(arity, 6)

    # Scan E8 rel32 (CALL) and E9 rel32 (JMP) targets that resolve to known exports
    calls_all = []
    calls_seen = set()
    for i in range(0, max(0, n - 5)):
        op = buf[i]
        if op == 0xE8 or op == 0xE9:
            rel = struct.unpack_from("<i", buf, i + 1)[0]
            tgt = func_rva + i + 5 + rel
            nm = rva_to_name.get(tgt)
            if nm and nm not in calls_seen:
                calls_seen.add(nm)
                calls_all.append(nm)

    calls_impl = [nm for nm in calls_all if nm in impl_all]

    # Collect NTSTATUS constants moved into eax (`B8 imm32` where imm32 in 0xC000xxxx / 0x8000xxxx)
    statuses = set()
    for i in range(0, max(0, n - 5)):
        if buf[i] == 0xB8:
            val = struct.unpack_from("<I", buf, i + 1)[0]
            if (val & 0xFFFF0000) in (0xC0000000, 0x80000000):
                statuses.add(f"0x{val:08x}")
    # Also check `xor eax, eax; ... ret` -> STATUS_SUCCESS likely present
    if b"\x33\xC0\xC3" in buf or b"\x31\xC0\xC3" in buf or b"\x33\xC0\x48\x83\xC4" in buf:
        statuses.add("0x00000000")

    return arity, calls_all, calls_impl, sorted(statuses)[:12]


def main():
    t0 = time.perf_counter()
    with open(NTOS_PATH, "rb") as f:
        data = f.read()
    sha256 = hashlib.sha256(data).hexdigest().upper()
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    _m, nsec, _ts, _ps, _ns, opt_sz, _ch = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt_off = e_lfanew + 24
    num_dd = struct.unpack_from("<I", data, opt_off + 108)[0]
    exp_rva, _exp_sz = struct.unpack_from("<II", data, opt_off + 112)
    pdata_rva, pdata_sz = struct.unpack_from("<II", data, opt_off + 112 + 3 * 8) if num_dd > 3 else (0, 0)

    sec_off = opt_off + opt_sz
    secs = []
    for i in range(nsec):
        s_nm, vs, va, rs, rp, _pr, _pl, _nr, _nl, ch = struct.unpack_from("<8sIIIIIIHHI", data, sec_off + i * 40)
        secs.append(
            {
                "name": s_nm.rstrip(b"\x00").decode("ascii", errors="replace"),
                "va": va, "vs": vs, "rs": rs, "rp": rp, "chars": ch,
                "is_exec": bool((ch & IMAGE_SCN_CNT_CODE) or (ch & IMAGE_SCN_MEM_EXECUTE)),
                "is_writable": bool(ch & IMAGE_SCN_MEM_WRITE),
            }
        )

    def find_sec(rva):
        for s in secs:
            if s["va"] <= rva < s["va"] + max(s["vs"], s["rs"]):
                return s
        return None

    def rva_to_off(rva):
        s = find_sec(rva)
        if not s:
            return None
        off = s["rp"] + (rva - s["va"])
        return off if s["rp"] <= off < s["rp"] + s["rs"] and off < len(data) else None

    def cstr(off):
        return data[off : data.index(b"\x00", off)].decode("ascii", errors="replace")

    # Parse `.pdata` RUNTIME_FUNCTION table (begin_rva, end_rva, unwind_rva)
    pdata_bounds = {}
    if pdata_rva and pdata_sz:
        po = rva_to_off(pdata_rva)
        if po is not None:
            for j in range(pdata_sz // 12):
                br, er, _ur = struct.unpack_from("<III", data, po + j * 12)
                if br and er > br:
                    pdata_bounds[br] = er

    # Parse all named exports
    eo = rva_to_off(exp_rva)
    _ef, _ts2, _maj, _min, _nr, _base, _nf, n_names, af, an, ao = struct.unpack_from("<IIHHIIIIIII", data, eo)
    af_off, an_off, ao_off = rva_to_off(af), rva_to_off(an), rva_to_off(ao)

    exports = {}
    rva_to_name = {}
    all_rvas_sorted = set()
    for i in range(n_names):
        nrva = struct.unpack_from("<I", data, an_off + i * 4)[0]
        oidx = struct.unpack_from("<H", data, ao_off + i * 2)[0]
        frva = struct.unpack_from("<I", data, af_off + oidx * 4)[0]
        nm = cstr(rva_to_off(nrva))
        exports[nm] = frva
        rva_to_name.setdefault(frva, nm)
        all_rvas_sorted.add(frva)
    sorted_rvas = sorted(all_rvas_sorted)
    rva_next = {sorted_rvas[k]: sorted_rvas[k + 1] for k in range(len(sorted_rvas) - 1)}

    impl = load_implemented()
    pending = sorted(nm for nm in exports if nm not in impl)

    pattern_counts = {}
    arity_counts = {}
    specs = {}
    getters = []
    setters = []
    forward_wrappers = []
    data_globals = []
    ret_consts = []
    void_nops = []

    for nm in pending:
        rva = exports[nm]
        sec = find_sec(rva)
        if sec is None or not sec["is_exec"]:
            sec_end = (sec["va"] + sec["vs"]) if sec else rva
            nxt = rva_next.get(rva, sec_end)
            inferred_sz = min(max(0, nxt - rva), max(0, sec_end - rva))
            if inferred_sz > 4096:
                inferred_sz = 0  # unknown (far from next export)
            spec = {
                "kind": "data_global",
                "pattern": "data_global",
                "section": sec["name"] if sec else None,
                "writable": bool(sec and sec["is_writable"]),
                "inferred_size_bytes": inferred_sz,
                "rva": f"0x{rva:x}",
            }
            specs[nm] = spec
            data_globals.append(nm)
            pattern_counts["data_global"] = pattern_counts.get("data_global", 0) + 1
            continue

        off = rva_to_off(rva)
        end_rva = pdata_bounds.get(rva)
        if end_rva is not None:
            size = min(end_rva - rva, 4096)
        else:
            # Leaf function (no .pdata entry): scan up to 64 bytes or first ret/next export
            nxt = rva_next.get(rva, rva + 64)
            size = min(max(16, nxt - rva), 64)
        buf = data[off : off + size] if off is not None else b""

        # Check exact simple patterns first
        pat = None
        detail = None
        arity_override = None
        if buf and buf[0] == 0xC3 or buf[:2] == b"\xF3\xC3":
            pat = "void_nop"
            arity_override = 0
            void_nops.append(nm)
        elif len(buf) >= 3 and buf[0] in (0x31, 0x33, 0x30, 0x32) and buf[1] == 0xC0 and buf[2] == 0xC3:
            pat = "ret_const"
            detail = {"value": 0}
            arity_override = 0
            ret_consts.append(nm)
        elif len(buf) >= 3 and buf[0] == 0xB0 and buf[2] == 0xC3:
            pat = "ret_const"
            detail = {"value": buf[1]}
            arity_override = 0
            ret_consts.append(nm)
        elif len(buf) >= 6 and buf[0] == 0xB8 and buf[5] == 0xC3:
            v = struct.unpack_from("<I", buf, 1)[0]
            pat = "ret_const"
            detail = {"value_hex": f"0x{v:08x}"}
            arity_override = 0
            ret_consts.append(nm)
        elif len(buf) >= 4 and buf[:4] == b"\x83\xC8\xFF\xC3":
            pat = "ret_const"
            detail = {"value_hex": "0xffffffff"}
            arity_override = 0
            ret_consts.append(nm)
        elif len(buf) >= 4 and buf[:4] in (b"\x48\x8B\xC1\xC3", b"\x48\x89\xC8\xC3"):
            pat = "ret_const"
            detail = {"value": "arg0"}
            arity_override = 1
            ret_consts.append(nm)
        else:
            gs = parse_getter_setter(buf)
            if gs is not None:
                pat, detail, arity_override = gs
                if pat == "getter_offset":
                    getters.append({"name": nm, **detail})
                else:
                    setters.append({"name": nm, **detail})

        arity, calls_all, calls_impl, statuses = estimate_arity_and_scan(buf, rva, rva_to_name, impl)
        if arity_override is not None:
            arity = arity_override

        if pat is None:
            if size <= 48 and len(calls_all) == 1:
                pat = "forward_wrapper"
                detail = {"target": calls_all[0], "target_implemented": calls_all[0] in impl}
                forward_wrappers.append(nm)
            elif any(any(h in c for h in POOL_HINTS) for c in calls_all):
                pat = "pool_helper"
            elif any(any(h in c for h in SYNC_HINTS) for c in calls_all):
                pat = "sync_helper"
            else:
                pat = "complex"

        spec = {
            "kind": "code",
            "pattern": pat,
            "section": sec["name"],
            "size_bytes": end_rva - rva if end_rva is not None else len(buf),
            "has_pdata": end_rva is not None,
            "arity_est": arity,
            "calls_exported": calls_impl[:10],
            "calls_exported_total": len(calls_all),
            "returns_ntstatus_set": statuses,
            "rva": f"0x{rva:x}",
        }
        if detail is not None:
            spec["detail"] = detail
        specs[nm] = spec
        pattern_counts[pat] = pattern_counts.get(pat, 0) + 1
        arity_counts[str(arity)] = arity_counts.get(str(arity), 0) + 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    auto_bulk_total = (
        pattern_counts.get("data_global", 0)
        + pattern_counts.get("void_nop", 0)
        + pattern_counts.get("ret_const", 0)
        + pattern_counts.get("getter_offset", 0)
        + pattern_counts.get("setter_offset", 0)
        + pattern_counts.get("forward_wrapper", 0)
    )

    report = {
        "evidence_class": "target-binary-fact",
        "clean_room_note": "Strictly abstract behavioral facts (kind, arity, direct call targets, NTSTATUS constants, structural pattern). Zero pseudocode, zero copied machine code.",
        "ntoskrnl_sha256": sha256,
        "elapsed_ms": elapsed_ms,
        "counts": {
            "total_named_exports": len(exports),
            "already_implemented": len(impl & set(exports)),
            "pending_analyzed": len(pending),
            "pdata_entries": len(pdata_bounds),
            "auto_bulk_actionable": auto_bulk_total,
            "forward_wrappers_to_implemented": sum(
                1 for nm in forward_wrappers if specs[nm].get("detail", {}).get("target_implemented")
            ),
        },
        "pattern_counts": dict(sorted(pattern_counts.items(), key=lambda kv: -kv[1])),
        "arity_counts": dict(sorted(arity_counts.items(), key=lambda kv: int(kv[0]))),
        "sample_getters": getters[:20],
        "sample_setters": setters[:20],
        "sample_forward_wrappers_impl": [
            {"name": nm, "target": specs[nm]["detail"]["target"]}
            for nm in forward_wrappers
            if specs[nm]["detail"]["target_implemented"]
        ][:20],
        "specs": specs,
    }

    os.makedirs(os.path.dirname(OUT_JSON), exist_ok=True)
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"ELAPSED_MS={elapsed_ms} TOTAL={len(exports)} IMPL={len(impl & set(exports))} PENDING={len(pending)} PDATA={len(pdata_bounds)}")
    print("PATTERNS:", report["pattern_counts"])
    print("AUTO_BULK_ACTIONABLE:", auto_bulk_total, f"({round(100*auto_bulk_total/max(1,len(pending)),1)}% of pending!)")
    print("FWD_TO_IMPL:", report["counts"]["forward_wrappers_to_implemented"])
    print("ARITY:", report["arity_counts"])
    print("SAMPLE_GETTERS:", report["sample_getters"][:8])
    print("SAMPLE_SETTERS:", report["sample_setters"][:8])
    print("SAMPLE_FWD_IMPL:", report["sample_forward_wrappers_impl"][:10])
    print("WROTE:", OUT_JSON)


if __name__ == "__main__":
    main()
