#!/usr/bin/env python3
"""10x Windows Driver Fleet Parity Scanner (clean-room, read-only).

Scans EVERY PE32+ `.sys` driver in `C:\\Windows\\System32\\drivers\\` and scores
each driver's `ntoskrnl.exe` + `hal.dll` imports across three honest tiers:
  1. Cataloged (`blood/north_exports/catalog.blood`)
  2. True callable Blood bodies (`blood/north_exports/{rtl,wdm_rt,rt_core*.blood}`)
  3. Compiled MS x64 C thunks (`blood/rt/wdm_thunks.c`)

Outputs ONLY metadata/import names/counts to gitignored
`analysis/evidence/local/all_drivers_parity.json` (zero pseudocode, zero binaries copied).
"""

import glob
import hashlib
import json
import os
import random
import re
import struct
import subprocess
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRIVERS_DIR = r"C:\Windows\System32\drivers"
EXP_DIR = os.path.join(REPO_ROOT, "blood", "north_exports")
CATALOG_PATH = os.path.join(EXP_DIR, "catalog.blood")
THUNKS_PATH = os.path.join(REPO_ROOT, "blood", "rt", "wdm_thunks.c")
OUT_JSON = os.path.join(REPO_ROOT, "analysis", "evidence", "local", "all_drivers_parity.json")
FLEX_EXE = r"C:\Users\Admin\AppData\Local\Programs\flex\bin\flex.exe"

ALIASES = {
    "SeExports": ["se_exports_init"],
    "ExAllocatePool2": ["ex_allocate_pool2"],
    "ExAllocatePoolWithTag": ["ex_allocate_pool_with_tag"],
    "ExFreePoolWithTag": ["ex_free_pool_with_tag"],
    "KeAcquireSpinLockRaiseToDpc": ["ke_acquire_spin_lock_raise_to_dpc", "ke_acquire_spin_lock"],
    "RtlCopyMemory": ["rtl_copy_memory", "rtl_move_memory"],
    "memmove": ["rtl_move_memory"],
    "memcpy": ["rtl_copy_memory", "rtl_move_memory"],
    "memset": ["rtl_fill_memory", "rtl_zero_memory"],
    "ObfReferenceObject": ["ob_reference_object", "obf_reference_object"],
    "ObfDereferenceObject": ["ob_dereference_object", "obf_dereference_object"],
    "IofCallDriver": ["io_call_driver", "iof_call_driver"],
    "ExReInitializeRundownProtectionCacheAware": ["ex_reinitialize_rundown_protection_cache_aware"],
    "RtlxAnsiStringToUnicodeSize": ["rtl_ansi_string_to_unicode_size"],
    "isspace": ["crt_isspace"],
    "wcscpy_s": ["crt_wcscpy_s"],
    "wcsncmp": ["crt_wcsncmp"],
    "IoIs32bitProcess": ["io_is_32bit_process"],
    "_purecall": ["crt_purecall"],
    "_vsnwprintf": ["crt_vsnwprintf"],
    "sprintf_s": ["crt_sprintf_s"],
    "_vsnprintf": ["crt_vsnprintf"],
    "strncmp": ["crt_strncmp"],
    "__C_specific_handler": ["c_specific_handler"],
    "_itow_s": ["crt_itow_s"],
    "_wcsupr": ["crt_wcsupr"],
    "_stricmp": ["crt_stricmp"],
    "_wcsicmp": ["crt_wcsicmp"],
    "wcsncpy_s": ["crt_wcsncpy_s"],
    "RtlGenerate8dot3Name": ["rtl_generate_8dot3_name"],
    "InitializeSListHead": ["initialize_slist_head"],
    "ExQueryDepthSList": ["ex_query_depth_slist"],
    "ExpInterlockedFlushSList": ["exp_interlocked_flush_slist"],
    "ExpInterlockedPopEntrySList": ["exp_interlocked_pop_entry_slist"],
    "ExpInterlockedPushEntrySList": ["exp_interlocked_push_entry_slist"],
    "ExAllocateFromNPagedLookasideList": ["ex_allocate_from_npaged_lookaside_list"],
    "ExDeleteNPagedLookasideList": ["ex_delete_npaged_lookaside_list"],
    "ExFreeToNPagedLookasideList": ["ex_free_to_npaged_lookaside_list"],
    "ExInitializeNPagedLookasideList": ["ex_initialize_npaged_lookaside_list"],
    "RtlSecondsSince1970ToTime": ["rtl_seconds_since_1970_to_time"],
    "_strnicmp": ["crt_strnicmp"],
    "NtClose": ["nt_close_rt7"],
    "_local_unwind": ["crt_local_unwind"],
    "_snwprintf_s": ["crt_snwprintf_s"],
    "wcsrchr": ["crt_wcsrchr"],
}


def camel_to_snake(name):
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    return s.lower()


def load_catalog():
    with open(CATALOG_PATH, "r", encoding="utf-8") as f:
        text = f.read()
    return set(re.findall(r'register\([^"\n]*"([A-Za-z0-9_@$.]+)"', text))


def load_callable_bodies():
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
    pub_fns = set()
    declared = set()
    per_file = {}
    for p in rt_files:
        if not os.path.exists(p):
            continue
        with open(p, "r", encoding="utf-8") as f:
            text = f.read()
        found = re.findall(r"^\s*pub\s+fn\s+([A-Za-z0-9_.]+)\s*\(", text, flags=re.MULTILINE)
        per_file[os.path.basename(p)] = len(found)
        for fn in found:
            pub_fns.add(fn)
            if "." in fn:
                pub_fns.add(fn.split(".", 1)[1])
        for m in re.finditer(r"(?:pub|priv)?\s*fn\s+has_callable_body[A-Za-z0-9_]*\b[\s\S]*?\n\}", text):
            declared.update(re.findall(r'"([A-Za-z0-9_]+)"', m.group(0)))
    return per_file, pub_fns, declared


def load_c_thunks():
    if not os.path.exists(THUNKS_PATH):
        return set()
    with open(THUNKS_PATH, "r", encoding="utf-8") as f:
        text = f.read()
    thunks = set(re.findall(r'ascii_eq_ci\s*\(\s*name\s*,\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)', text))
    if not thunks:
        thunks = set(re.findall(r"\bnt_thunk_([A-Za-z0-9_]+)\s*\(", text))
    return thunks


def is_callable(sym, pub_fns, declared):
    if sym in declared:
        return True
    sn = camel_to_snake(sym)
    if sn in pub_fns or sym.lower() in pub_fns:
        return True
    if sn.startswith("_") and sn[1:] in pub_fns:
        return True
    for alt in ALIASES.get(sym, []):
        if alt in pub_fns:
            return True
    return False


def parse_pe_imports(path):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None
    _m, nsec, _ts, _ps, _ns, opt_sz, _ch = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt_off = e_lfanew + 24
    if opt_off + opt_sz > len(data) or struct.unpack_from("<H", data, opt_off)[0] != 0x20B:
        return None
    num_dd = struct.unpack_from("<I", data, opt_off + 108)[0]
    if num_dd <= 1:
        return {"file_size": len(data), "core": set(), "other_mods": {}, "total_imports": 0}
    imp_rva, imp_sz = struct.unpack_from("<II", data, opt_off + 112 + 8)
    sec_off = opt_off + opt_sz
    secs = []
    for i in range(nsec):
        if sec_off + (i + 1) * 40 > len(data):
            break
        _nm, vs, va, rs, rp = struct.unpack_from("<8sIIII", data, sec_off + i * 40)
        secs.append((va, max(vs, rs), rp, rs))

    def rva_to_off(rva):
        for va, span, rp, rs in secs:
            if va <= rva < va + span:
                off = rp + (rva - va)
                if rp <= off < rp + rs and off < len(data):
                    return off
        return None

    def cstr(off):
        if off is None:
            return None
        end = data.find(b"\x00", off)
        if end < 0:
            return None
        return data[off:end].decode("ascii", errors="replace")

    core = set()
    other_mods = {}
    total = 0
    if imp_rva and imp_sz:
        io = rva_to_off(imp_rva)
        while io is not None and io + 20 <= len(data):
            oft, _t2, _fw, nr, ft = struct.unpack_from("<IIIII", data, io)
            if oft == 0 and nr == 0 and ft == 0:
                break
            mod = cstr(rva_to_off(nr))
            if not mod:
                break
            is_core = mod.lower() in ("ntoskrnl.exe", "hal.dll")
            to = rva_to_off(oft if oft else ft)
            mod_cnt = 0
            while to is not None and to + 8 <= len(data):
                val = struct.unpack_from("<Q", data, to)[0]
                if val == 0:
                    break
                if val & (1 << 63):
                    sym = f"#ord_{val & 0xFFFF}"
                else:
                    ho = rva_to_off(val & 0x7FFFFFFF)
                    sym = cstr(ho + 2) if ho is not None else None
                if sym:
                    mod_cnt += 1
                    total += 1
                    if is_core:
                        core.add(sym)
                to += 8
            if not is_core and mod_cnt > 0:
                other_mods[mod] = mod_cnt
            io += 20
    return {"file_size": len(data), "core": core, "other_mods": other_mods, "total_imports": total}


def flex_info_rebased(path):
    try:
        r = subprocess.run(
            [FLEX_EXE, "info", path, "--base", "0xFFFFF80000000000"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        fields = {}
        for ln in r.stdout.splitlines():
            parts = ln.split(None, 1)
            if len(parts) == 2:
                fields[parts[0]] = parts[1].strip()
        return {"exit_code": r.returncode, "fields": fields}
    except Exception as e:
        return {"exit_code": -1, "error": str(e)}


def main():
    t0 = time.perf_counter()
    catalog = load_catalog()
    per_file, pub_fns, declared = load_callable_bodies()
    c_thunks = load_c_thunks()

    # Pre-compute callable lookup cache
    callable_cache = {}
    def check_call(sym):
        res = callable_cache.get(sym)
        if res is None:
            res = is_callable(sym, pub_fns, declared)
            callable_cache[sym] = res
        return res

    sys_files = sorted(fn for fn in os.listdir(DRIVERS_DIR) if fn.lower().endswith(".sys"))
    drivers = []
    skipped = 0
    missing_callable_freq = {}
    missing_catalog_freq = {}
    unlock_by_1 = []

    for fn in sys_files:
        full = os.path.join(DRIVERS_DIR, fn)
        pe = parse_pe_imports(full)
        if pe is None:
            skipped += 1
            continue
        core = pe["core"]
        n_core = len(core)
        cat_hit = sum(1 for s in core if s in catalog)
        call_hit = sum(1 for s in core if check_call(s))
        thunk_hit = sum(1 for s in core if s in c_thunks)
        miss_call = sorted(s for s in core if not check_call(s))
        miss_cat = sorted(s for s in core if s not in catalog)
        for s in miss_call:
            missing_callable_freq[s] = missing_callable_freq.get(s, 0) + 1
        for s in miss_cat:
            missing_catalog_freq[s] = missing_catalog_freq.get(s, 0) + 1
        if len(miss_call) == 1:
            unlock_by_1.append((miss_call[0], fn))
        cat_100 = n_core > 0 and cat_hit == n_core
        call_100 = n_core > 0 and call_hit == n_core
        standalone = len(pe["other_mods"]) == 0
        drivers.append(
            {
                "name": fn,
                "file_size": pe["file_size"],
                "total_imports": pe["total_imports"],
                "core_unique": n_core,
                "other_modules_count": len(pe["other_mods"]),
                "catalog_hit": cat_hit,
                "catalog_pct": round(100.0 * cat_hit / n_core, 1) if n_core else 100.0,
                "catalog_100": cat_100,
                "callable_hit": call_hit,
                "callable_pct": round(100.0 * call_hit / n_core, 1) if n_core else 100.0,
                "callable_100": call_100,
                "standalone_callable_100": call_100 and standalone,
                "c_thunk_hit": thunk_hit,
                "missing_callable_count": len(miss_call),
                "missing_callable_sample": miss_call[:10],
            }
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    cat_100_list = [d["name"] for d in drivers if d["catalog_100"]]
    call_100_list = [d["name"] for d in drivers if d["callable_100"]]
    standalone_call_100_list = [d["name"] for d in drivers if d["standalone_callable_100"]]
    zero_core = [d["name"] for d in drivers if d["core_unique"] == 0]

    # Count how many drivers are 1 export away per missing symbol
    one_away_counts = {}
    for sym, _drv in unlock_by_1:
        one_away_counts[sym] = one_away_counts.get(sym, 0) + 1

    top25_missing_callable = [
        {
            "name": sym,
            "missing_in_drivers": cnt,
            "unlocks_immediately": one_away_counts.get(sym, 0),
            "in_catalog": sym in catalog,
        }
        for sym, cnt in sorted(missing_callable_freq.items(), key=lambda kv: (-kv[1], kv[0]))[:25]
    ]
    top10_missing_catalog = [
        {"name": sym, "missing_in_drivers": cnt}
        for sym, cnt in sorted(missing_catalog_freq.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    ]

    # Verify 5 random newly-unlocked (outside original 18) callable-100% drivers with flex.exe info --base
    orig_18 = {
        "beep.sys", "null.sys", "partmgr.sys", "fs_rec.sys", "mountmgr.sys",
        "disk.sys", "volmgr.sys", "hidusb.sys", "kbdclass.sys", "mouclass.sys",
        "i8042prt.sys", "msfs.sys", "npfs.sys", "cdfs.sys",
        "usbxhci.sys", "classpnp.sys", "fltmgr.sys", "fastfat.sys",
    }
    newly_unlocked = sorted(nm for nm in call_100_list if nm.lower() not in orig_18)
    rng = random.Random(26100)
    sample_5 = rng.sample(newly_unlocked, min(5, len(newly_unlocked)))
    flex_checks = []
    for nm in sample_5:
        fi = flex_info_rebased(os.path.join(DRIVERS_DIR, nm))
        flex_checks.append(
            {
                "name": nm,
                "exit_code": fi["exit_code"],
                "image_base": fi.get("fields", {}).get("image"),
                "functions": fi.get("fields", {}).get("functions"),
            }
        )

    drivers.sort(key=lambda d: (-d["callable_pct"], d["missing_callable_count"], d["name"]))

    report = {
        "evidence_class": "target-binary-fact",
        "clean_room_note": "PE32+ import names and counts only; zero pseudocode or copied binaries.",
        "scan_elapsed_ms": elapsed_ms,
        "catalog_count": len(catalog),
        "rt_files": per_file,
        "declared_callable_count": len(declared),
        "compiled_c_thunks_count": len(c_thunks),
        "compiled_c_thunks": sorted(c_thunks),
        "summary": {
            "total_sys_files_seen": len(sys_files),
            "total_drivers": len(drivers),
            "skipped_non_pe64": skipped,
            "zero_core_import_drivers": len(zero_core),
            "catalog_100_count": len(cat_100_list),
            "callable_100_count": len(call_100_list),
            "standalone_callable_100_count": len(standalone_call_100_list),
            "newly_unlocked_beyond_orig_18": len(newly_unlocked),
            "unique_missing_callable_imports": len(missing_callable_freq),
            "unique_missing_catalog_imports": len(missing_catalog_freq),
        },
        "standalone_callable_100_drivers": sorted(standalone_call_100_list),
        "callable_100_drivers": sorted(call_100_list),
        "top_25_missing_callable_roi": top25_missing_callable,
        "top_10_missing_catalog": top10_missing_catalog,
        "flex_rebase_spot_checks": flex_checks,
        "drivers": drivers,
    }

    os.makedirs(os.path.dirname(OUT_JSON), exist_ok=True)
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"SCAN_MS={elapsed_ms} TOTAL={len(drivers)} SKIPPED={skipped} ZERO_CORE={len(zero_core)}")
    print(f"CATALOG={len(catalog)} DECLARED_CALLABLE={len(declared)} C_THUNKS={len(c_thunks)} RT_FILES={per_file}")
    print(
        f"CATALOG_100={len(cat_100_list)}/{len(drivers)} ({round(100*len(cat_100_list)/max(1,len(drivers)),1)}%) | "
        f"CALLABLE_100={len(call_100_list)}/{len(drivers)} ({round(100*len(call_100_list)/max(1,len(drivers)),1)}%) | "
        f"STANDALONE_CALLABLE_100={len(standalone_call_100_list)} | "
        f"NEWLY_UNLOCKED={len(newly_unlocked)}"
    )
    print("STANDALONE_CALLABLE_100:", sorted(standalone_call_100_list)[:25], f"(total={len(standalone_call_100_list)})")
    print("TOP_15_ROI_MISSING_CALLABLE:")
    for item in top25_missing_callable[:15]:
        print(
            f"  {item['missing_in_drivers']:>3} drivers (1-away={item['unlocks_immediately']:>2}) | "
            f"{item['name']} (cat={item['in_catalog']})"
        )
    print("TOP_5_MISSING_CATALOG:", top10_missing_catalog[:5])
    print("FLEX_REBASE_5:")
    for fc in flex_checks:
        print(f"  {fc['name']:<26} exit={fc['exit_code']} fn={fc['functions']}")
    print(f"WROTE {OUT_JSON}")


if __name__ == "__main__":
    main()
