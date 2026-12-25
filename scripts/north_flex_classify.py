#!/usr/bin/env python3
"""50x Clean-Room ntoskrnl.exe Export Fact Classifier.

Extracts ONLY abstract `target-binary-fact` metadata from local
`C:\\Windows\\System32\\ntoskrnl.exe` (zero pseudocode, zero machine-code dumps,
zero binary copies) into gitignored `analysis/evidence/local/ntoskrnl_export_facts.json`:
  1. Exact RVA-alias clusters across all 3,361 named exports.
  2. Data vs code classification by PE section characteristics.
  3. Abstract behavioral tags for 1-instruction / tiny thunks:
     - `void_nop` (`ret`)
     - `ret_const_0` (`xor eax,eax; ret` / `mov eax,0; ret`)
     - `ret_const_1` (`mov eax,1; ret` / `mov al,1; ret`)
     - `ret_const_u32(0x...)` / `ret_ntstatus(0x...)`
     - `ret_arg0` (`mov rax,rcx; ret`)
     - `ret_arg1` (`mov rax,rdx; ret`)
     - `jmp_to_export(<target>)` (direct rel32 `E9` or short `EB` jump to another export RVA)
  4. Instant counts of pending exports that are exact aliases or direct tail-jumps
     to already-implemented Blood/C exports.
"""

import glob
import hashlib
import json
import os
import re
import struct
import subprocess

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NTOS_PATH = r"C:\Windows\System32\ntoskrnl.exe"
EXP_DIR = os.path.join(REPO_ROOT, "blood", "north_exports")
THUNKS_DIR = os.path.join(REPO_ROOT, "blood", "rt")
OUT_JSON = os.path.join(REPO_ROOT, "analysis", "evidence", "local", "ntoskrnl_export_facts.json")
FLEX_EXE = r"C:\Users\Admin\AppData\Local\Programs\flex\bin\flex.exe"

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000


def load_implemented_exports():
    names = set()
    # Declared callable Blood bodies across all rt_core*.blood / rtl / wdm_rt
    rt_files = sorted(
        set(
            [
                os.path.join(EXP_DIR, "rtl.blood"),
                os.path.join(EXP_DIR, "wdm_rt.blood"),
                os.path.join(EXP_DIR, "rt_core.blood"),
            ]
            + glob.glob(os.path.join(EXP_DIR, "rt_core*.blood"))
        )
    )
    for p in rt_files:
        if not os.path.exists(p):
            continue
        with open(p, "r", encoding="utf-8") as f:
            text = f.read()
        for m in re.finditer(r"(?:pub|priv)?\s*fn\s+has_callable_body[A-Za-z0-9_]*\b[\s\S]*?\n\}", text):
            names.update(re.findall(r'"([A-Za-z0-9_]+)"', m.group(0)))

    # Also check compiled C thunks in blood/rt/*.c
    c_thunks = set()
    for p in glob.glob(os.path.join(THUNKS_DIR, "*.c")):
        with open(p, "r", encoding="utf-8") as f:
            text = f.read()
        c_thunks.update(re.findall(r'ascii_eq_ci\s*\(\s*name\s*,\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)', text))
    # Also check gen_zw_bridge.blood if present (syscall bridges!)
    zw_bridge = set()
    zw_path = os.path.join(EXP_DIR, "gen_zw_bridge.blood")
    if os.path.exists(zw_path):
        with open(zw_path, "r", encoding="utf-8") as f:
            zw_bridge.update(re.findall(r'"(Zw[A-Za-z0-9_]+)"', f.read()))
    return names, c_thunks, zw_bridge


def classify_tiny_thunk(buf, rva, rva_to_names):
    """Return an abstract behavioral tag (never raw bytes/pseudocode) or None."""
    if not buf:
        return None
    b0 = buf[0]
    # 1-byte `ret` (C3) -> void_nop (wait: could also be a no-op stub returning unspecified eax)
    if b0 == 0xC3:
        return ("void_nop", None)
    # `xor eax, eax; ret` (31 C0 C3 / 33 C0 C3)
    if len(buf) >= 3 and buf[0] in (0x31, 0x33) and buf[1] == 0xC0 and buf[2] == 0xC3:
        return ("ret_const_0", None)
    # `xor al, al; ret` (30 C0 C3 / 32 C0 C3)
    if len(buf) >= 3 and buf[0] in (0x30, 0x32) and buf[1] == 0xC0 and buf[2] == 0xC3:
        return ("ret_const_0", None)
    # `mov al, imm8; ret` (B0 imm8 C3)
    if len(buf) >= 3 and buf[0] == 0xB0 and buf[2] == 0xC3:
        v = buf[1]
        return ("ret_const_0" if v == 0 else ("ret_const_1" if v == 1 else f"ret_const_u8(0x{v:02x})"), None)
    # `mov eax, imm32; ret` (B8 imm32 C3)
    if len(buf) >= 6 and buf[0] == 0xB8 and buf[5] == 0xC3:
        v = struct.unpack_from("<I", buf, 1)[0]
        if v == 0:
            return ("ret_const_0", None)
        if v == 1:
            return ("ret_const_1", None)
        if v >= 0x80000000:
            return (f"ret_ntstatus(0x{v:08x})", None)
        return (f"ret_const_u32(0x{v:x})", None)
    # `or eax, -1; ret` (83 C8 FF C3)
    if len(buf) >= 4 and buf[:4] == b"\x83\xC8\xFF\xC3":
        return ("ret_const_neg1", None)
    # `mov rax, rcx; ret` (48 8B C1 C3 / 48 89 C8 C3)
    if len(buf) >= 4 and buf[:4] in (b"\x48\x8B\xC1\xC3", b"\x48\x89\xC8\xC3"):
        return ("ret_arg0", None)
    # `mov rax, rdx; ret` (48 8B C2 C3 / 48 89 D0 C3)
    if len(buf) >= 4 and buf[:4] in (b"\x48\x8B\xC2\xC3", b"\x48\x89\xD0\xC3"):
        return ("ret_arg1", None)
    # `mov eax, ecx; ret` (8B C1 C3 / 89 C8 C3)
    if len(buf) >= 3 and buf[:3] in (b"\x8B\xC1\xC3", b"\x89\xC8\xC3"):
        return ("ret_arg0", None)
    # `mov eax, edx; ret` (8B C2 C3 / 89 D0 C3)
    if len(buf) >= 3 and buf[:3] in (b"\x8B\xC2\xC3", b"\x89\xD0\xC3"):
        return ("ret_arg1", None)
    # Direct rel32 jump `E9 rel32` to another named export
    if len(buf) >= 5 and buf[0] == 0xE9:
        rel = struct.unpack_from("<i", buf, 1)[0]
        tgt_rva = rva + 5 + rel
        tgts = rva_to_names.get(tgt_rva)
        if tgts:
            return (f"jmp_to_export({tgts[0]})", tgts[0])
    # Short rel8 jump `EB rel8` to another named export
    if len(buf) >= 2 and buf[0] == 0xEB:
        rel = struct.unpack_from("<b", buf, 1)[0]
        tgt_rva = rva + 2 + rel
        tgts = rva_to_names.get(tgt_rva)
        if tgts:
            return (f"jmp_to_export({tgts[0]})", tgts[0])
    # `mov rax, imm64; ret` omitted; `rep ret` (F3 C3)
    if len(buf) >= 2 and buf[:2] == b"\xF3\xC3":
        return ("void_nop", None)
    return None


def main():
    with open(NTOS_PATH, "rb") as f:
        data = f.read()
    sha256 = hashlib.sha256(data).hexdigest().upper()
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    _m, nsec, _ts, _ps, _ns, opt_sz, _ch = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt_off = e_lfanew + 24
    exp_rva, exp_sz = struct.unpack_from("<II", data, opt_off + 112)
    sec_off = opt_off + opt_sz
    secs = []
    for i in range(nsec):
        s_nm, vs, va, rs, rp, _pr, _pl, _nr, _nl, ch = struct.unpack_from("<8sIIIIIIHHI", data, sec_off + i * 40)
        secs.append(
            {
                "name": s_nm.rstrip(b"\x00").decode("ascii", errors="replace"),
                "va": va,
                "vs": vs,
                "rs": rs,
                "rp": rp,
                "chars": ch,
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

    eo = rva_to_off(exp_rva)
    _ef, _ts2, _maj, _min, _nr, _base, _nf, n_names, af, an, ao = struct.unpack_from("<IIHHIIIIIII", data, eo)
    af_off, an_off, ao_off = rva_to_off(af), rva_to_off(an), rva_to_off(ao)

    exports = {}  # name -> rva
    rva_to_names = {}
    for i in range(n_names):
        nrva = struct.unpack_from("<I", data, an_off + i * 4)[0]
        oidx = struct.unpack_from("<H", data, ao_off + i * 2)[0]
        frva = struct.unpack_from("<I", data, af_off + oidx * 4)[0]
        nm = cstr(rva_to_off(nrva))
        exports[nm] = frva
        rva_to_names.setdefault(frva, []).append(nm)
    for k in rva_to_names:
        rva_to_names[k].sort()

    impl_blood, impl_c, impl_zw = load_implemented_exports()
    impl_all = impl_blood | impl_c | impl_zw

    # 1. Exact RVA alias clusters
    alias_clusters = {f"0x{r:x}": ns for r, ns in rva_to_names.items() if len(ns) > 1}
    alias_to_impl = []
    for r, ns in sorted(rva_to_names.items()):
        if len(ns) <= 1:
            continue
        done = [n for n in ns if n in impl_all]
        pend = [n for n in ns if n not in impl_all]
        if done and pend:
            for p in pend:
                alias_to_impl.append({"pending": p, "alias_of": done[0], "rva": f"0x{r:x}"})

    # 2. Data vs code & 3. Tiny-thunk behavior tags
    data_exports = []
    data_pending = []
    code_count = 0
    tag_counts = {}
    pending_classified = {}
    jmp_to_impl = []

    for nm, rva in sorted(exports.items()):
        sec = find_sec(rva)
        if sec is None or not sec["is_exec"]:
            kind = "data_rw" if (sec and sec["is_writable"]) else "data_ro"
            entry = {"name": nm, "rva": f"0x{rva:x}", "section": sec["name"] if sec else None, "kind": kind}
            data_exports.append(entry)
            if nm not in impl_all:
                data_pending.append(entry)
            continue
        code_count += 1
        off = rva_to_off(rva)
        if off is None:
            continue
        res = classify_tiny_thunk(data[off : off + 16], rva, rva_to_names)
        if res is not None:
            tag, jmp_tgt = res
            base_tag = tag.split("(", 1)[0]
            tag_counts[base_tag] = tag_counts.get(base_tag, 0) + 1
            if nm not in impl_all:
                pending_classified[nm] = {"tag": tag, "rva": f"0x{rva:x}", "section": sec["name"]}
                if jmp_tgt is not None and jmp_tgt in impl_all:
                    jmp_to_impl.append({"pending": nm, "jmp_target": jmp_tgt, "rva": f"0x{rva:x}"})

    # Union of pending exports instantly classified (alias_to_impl OR tiny_thunk OR data_pending)
    pending_all = sorted(nm for nm in exports if nm not in impl_all)
    instant_alias_set = {x["pending"] for x in alias_to_impl}
    instant_jmp_impl_set = {x["pending"] for x in jmp_to_impl}
    instant_code_set = set(pending_classified.keys())
    instant_data_set = {x["name"] for x in data_pending}
    instant_union = instant_alias_set | instant_code_set | instant_data_set

    # Verify flex.exe 46e462a metadata on ntoskrnl.exe
    flex_meta = {
        "exists": os.path.exists(FLEX_EXE),
        "size": os.path.getsize(FLEX_EXE) if os.path.exists(FLEX_EXE) else 0,
        "sha256": hashlib.sha256(open(FLEX_EXE, "rb").read()).hexdigest().upper() if os.path.exists(FLEX_EXE) else None,
    }
    fi = subprocess.run([FLEX_EXE, "info", NTOS_PATH], capture_output=True, text=True, timeout=60)
    flex_meta["ntoskrnl_info_exit"] = fi.returncode
    flex_meta["ntoskrnl_info_summary"] = " | ".join(ln.strip() for ln in fi.stdout.splitlines() if ln.strip())

    # Pending tiny-thunk breakdown
    pend_tag_counts = {}
    for nm, info in pending_classified.items():
        bt = info["tag"].split("(", 1)[0]
        pend_tag_counts[bt] = pend_tag_counts.get(bt, 0) + 1

    report = {
        "evidence_class": "target-binary-fact",
        "clean_room_note": "Abstract behavioral tags, exact RVA-alias relations, and section classifications only. Zero pseudocode, zero machine-code bytes, zero copied Microsoft binaries.",
        "ntoskrnl_sha256": sha256,
        "flex_exe": flex_meta,
        "counts": {
            "total_named_exports": len(exports),
            "implemented_blood_callable": len(impl_blood),
            "implemented_c_thunks": len(impl_c),
            "implemented_zw_bridge": len(impl_zw),
            "implemented_union_in_ntoskrnl": len(impl_all & set(exports)),
            "pending_total": len(pending_all),
            "code_exports": code_count,
            "data_exports": len(data_exports),
            "data_pending": len(data_pending),
            "alias_clusters": len(alias_clusters),
            "alias_to_implemented": len(alias_to_impl),
            "jmp_to_implemented": len(jmp_to_impl),
            "pending_tiny_thunks": len(pending_classified),
            "pending_instantly_classified_union": len(instant_union),
        },
        "all_tiny_thunk_tag_counts": dict(sorted(tag_counts.items(), key=lambda kv: -kv[1])),
        "pending_tiny_thunk_tag_counts": dict(sorted(pend_tag_counts.items(), key=lambda kv: -kv[1])),
        "alias_to_implemented": alias_to_impl,
        "jmp_to_implemented": jmp_to_impl,
        "data_exports": data_exports,
        "pending_tiny_thunks": pending_classified,
        "alias_clusters_sample": dict(list(alias_clusters.items())[:50]),
    }

    os.makedirs(os.path.dirname(OUT_JSON), exist_ok=True)
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("FLEX:", json.dumps(flex_meta))
    print("COUNTS:", json.dumps(report["counts"], indent=2))
    print("ALL_TINY_THUNKS:", report["all_tiny_thunk_tag_counts"])
    print("PENDING_TINY_THUNKS:", report["pending_tiny_thunk_tag_counts"])
    print("SAMPLE_ALIAS_TO_IMPL:", alias_to_impl[:15])
    print("SAMPLE_JMP_TO_IMPL:", jmp_to_impl[:15])
    print("SAMPLE_DATA_EXPORTS:", [d["name"] for d in data_exports[:20]])
    print("WROTE:", OUT_JSON)


if __name__ == "__main__":
    main()
