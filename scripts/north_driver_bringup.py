#!/usr/bin/env python3
"""Greedy set-cover driver bring-up wave planner (clean-room, read-only).

Scans every PE32+ `.sys` driver in `C:\\Windows\\System32\\drivers\\` and
cross-checks its `ntoskrnl.exe` + `hal.dll` imports against two honest sets:
  1. True live C-callable set: `blood/rt/wdm_thunks.c` + ALL sibling
     `blood/rt/*.c` shim modules (`gen_wdm_shims.c` optional via `--no-gen-shims`,
     plus `wdm_core_drivers.c`, `wdm_wave*.c`, `wdm_flex_tiny.c`, etc.).
  2. Blood callable-body set: `blood/north_exports/{rtl,wdm_rt,rt_core*.blood}`.

Runs greedy set-cover waves (default: 20 exports/wave, 10 waves) independently
for both sets, maximizing marginal complete `.sys` driver unlocks (weighted by
unlock completion closeness and import-site frequency), and reports exact
remaining blockers for the 20 core inbox drivers.

Strictly read-only on `blood/`, `crates/`, and Windows driver binaries.
Outputs ONLY metadata/import names/counts to gitignored
`analysis/evidence/local/driver_bringup_waves.json` (zero pseudocode, zero
copied binaries).
"""

import argparse
import glob
import json
import os
import re
import struct
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DRIVERS_DIR = r"C:\Windows\System32\drivers"
EXP_DIR = os.path.join(REPO_ROOT, "blood", "north_exports")
RT_DIR = os.path.join(REPO_ROOT, "blood", "rt")
THUNKS_PATH = os.path.join(RT_DIR, "wdm_thunks.c")
GEN_SHIMS_PATH = os.path.join(RT_DIR, "gen_wdm_shims.c")
DEFAULT_OUT_JSON = os.path.join(
    REPO_ROOT, "analysis", "evidence", "local", "driver_bringup_waves.json"
)

CORE_20_DRIVERS = [
    "beep",
    "null",
    "fs_rec",
    "ksecdd",
    "disk",
    "partmgr",
    "mountmgr",
    "volmgr",
    "mouclass",
    "kbdclass",
    "i8042prt",
    "msfs",
    "npfs",
    "cdfs",
    "fastfat",
    "fltMgr",
    "Classpnp",
    "storport",
    "pci",
    "Wdf01000",
]

# Kept aligned with scripts/north_driver_factory.py so Wave 0 matches
# all_drivers_parity.json exactly.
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


def load_wdm_thunks(path=THUNKS_PATH):
    """Extract compiled MS x64 ntoskrnl/hal thunk names from wdm_thunks.c."""
    if not os.path.exists(path):
        return set()
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    thunks = set(
        re.findall(r'ascii_eq_ci\s*\(\s*name\s*,\s*"([A-Za-z_][A-Za-z0-9_@$.]*)"\s*\)', text)
    )
    if not thunks:
        thunks = set(re.findall(r"\bnt_thunk_([A-Za-z0-9_]+)\s*\(", text))
    return thunks


def load_gen_shims(path=GEN_SHIMS_PATH):
    """Extract generated C-callable shim names from blood/rt/gen_wdm_shims.c if present."""
    if not os.path.exists(path):
        return False, set(), {}
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    names = set()
    by_kind = {}
    # Primary: parse g_north_gen_shims[] initializer table.
    m = re.search(r"g_north_gen_shims\s*\[\s*\]\s*=\s*\{([\s\S]*?)\};", text)
    if m:
        block = m.group(1)
        for entry in re.finditer(r"\{([^{}]+)\}", block):
            body = entry.group(1)
            nm = re.search(r'(?:\.name\s*=\s*)?"([A-Za-z_][A-Za-z0-9_@$.]*)"', body)
            if not nm:
                continue
            sym = nm.group(1)
            names.add(sym)
            km = re.search(r'(?:\.kind\s*=\s*)"([A-Za-z0-9_\- ]+)"', body)
            if km:
                by_kind[km.group(1)] = by_kind.get(km.group(1), 0) + 1
    if not names:
        names.update(
            re.findall(
                r'ascii_eq_ci\s*\(\s*name\s*,\s*"([A-Za-z_][A-Za-z0-9_@$.]*)"\s*\)', text
            )
        )
    if not names:
        names.update(re.findall(r"\bnorth_shim_([A-Za-z0-9_]+)\s*\(", text))
    return True, names, by_kind


def load_extra_c_shims(rt_dir=RT_DIR):
    """Auto-discover all blood/rt/*.c shim tables beyond wdm_thunks.c & gen_wdm_shims.c."""
    skip = {"wdm_thunks.c", "gen_wdm_shims.c", "hal_x64.c", "rt_efi.c"}
    per_file = {}
    all_names = set()
    if not os.path.isdir(rt_dir):
        return per_file, all_names
    for fn in sorted(os.listdir(rt_dir)):
        if not fn.endswith(".c") or fn in skip:
            continue
        p = os.path.join(rt_dir, fn)
        with open(p, "r", encoding="utf-8") as f:
            text = f.read()
        m = re.search(
            r"g_north_[A-Za-z0-9_]*(?:shims|bulk)\s*\[\s*\]\s*=\s*\{([\s\S]*?)\};", text
        )
        if not m:
            continue
        names = set(re.findall(r'\{\s*"([A-Za-z_][A-Za-z0-9_@$.]*)"\s*,', m.group(1)))
        if names:
            per_file[fn] = len(names)
            all_names.update(names)
    return per_file, all_names


def load_blood_callable_set(exp_dir=EXP_DIR):
    """Load Blood callable-body pub fn names and declared has_callable_body* names."""
    rt_files = sorted(
        set(
            [
                os.path.join(exp_dir, "rtl.blood"),
                os.path.join(exp_dir, "wdm_rt.blood"),
                os.path.join(exp_dir, "rt_core.blood"),
                os.path.join(exp_dir, "gen_flex_aliases.blood"),
                os.path.join(exp_dir, "gen_autospec_bulk.blood"),
            ]
            + glob.glob(os.path.join(exp_dir, "rt_core*.blood"))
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
        for m in re.finditer(
            r"(?:pub|priv)?\s*fn\s+(?:has_callable_body|has_flex_alias_body|has_autospec_body)[A-Za-z0-9_]*\b[\s\S]*?\n\}",
            text,
        ):
            declared.update(re.findall(r'"([A-Za-z0-9_@$.]+)"', m.group(0)))
        if os.path.basename(p) in ("gen_flex_aliases.blood", "gen_autospec_bulk.blood"):
            declared.update(
                re.findall(r'(?:fa_eq_ascii|ab_eq|eq_ascii)\s*\([^"\n]*"([A-Za-z_][A-Za-z0-9_@$.]*)"', text)
            )
    return per_file, pub_fns, declared


def is_blood_callable(sym, pub_fns, declared):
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


def parse_pe64_imports(path):
    """Pure-Python PE32+ import directory parser (ntoskrnl.exe + hal.dll + others)."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        return None, f"io_error:{e.errno}"
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None, "not_mz"
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None, "not_pe"
    _m, nsec, _ts, _ps, _ns, opt_sz, _ch = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt_off = e_lfanew + 24
    if opt_off + 112 > len(data) or opt_off + opt_sz > len(data):
        return None, "truncated_opt"
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        return None, f"not_pe32plus:0x{magic:x}"
    num_dd = struct.unpack_from("<I", data, opt_off + 108)[0]
    if num_dd <= 1:
        return {
            "file_size": len(data),
            "core_set": set(),
            "core_sites": {},
            "ntos_count": 0,
            "hal_count": 0,
            "other_mods": {},
            "total_sites": 0,
        }, None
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

    core_sites = {}
    ntos_count = 0
    hal_count = 0
    other_mods = {}
    total_sites = 0
    if imp_rva and imp_sz:
        io = rva_to_off(imp_rva)
        while io is not None and io + 20 <= len(data):
            oft, _t2, _fw, nr, ft = struct.unpack_from("<IIIII", data, io)
            if oft == 0 and nr == 0 and ft == 0:
                break
            mod = cstr(rva_to_off(nr))
            if not mod:
                break
            mod_l = mod.lower()
            is_ntos = mod_l == "ntoskrnl.exe"
            is_hal = mod_l == "hal.dll"
            is_core = is_ntos or is_hal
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
                    total_sites += 1
                    if is_core:
                        core_sites[sym] = core_sites.get(sym, 0) + 1
                        if is_ntos:
                            ntos_count += 1
                        else:
                            hal_count += 1
                to += 8
            if not is_core and mod_cnt > 0:
                other_mods[mod] = other_mods.get(mod, 0) + mod_cnt
            io += 20

    return {
        "file_size": len(data),
        "core_set": set(core_sites.keys()),
        "core_sites": core_sites,
        "ntos_count": ntos_count,
        "hal_count": hal_count,
        "other_mods": other_mods,
        "total_sites": total_sites,
    }, None


def run_greedy_waves(drivers, is_known_fn, wave_size=20, num_waves=10, strategy="unlock-first"):
    """Run greedy set-cover across non-zero-core PE32+ drivers.

    At each step, pick one missing export maximizing:
      - `unlock-first`: (newly_unlocked, completion_weight, freq_blocked, total_sites, name)
        where `completion_weight = sum(1.0 / len(missing[d])^2)` so near-complete
        2-away / 3-away drivers finish quickly once no 1-away unlock exists.
      - `balanced`: (newly_unlocked, sum(1.0 / len(missing[d])), freq_blocked, total_sites, name)
    """
    active = [d for d in drivers if len(d["core_set"]) > 0]
    total_active = len(active)
    total_standalone = sum(1 for d in active if len(d["other_mods"]) == 0)

    # Global import-site frequency across the whole fleet (tie-break & metadata).
    total_site_freq = {}
    for d in active:
        for sym, cnt in d["core_sites"].items():
            total_site_freq[sym] = total_site_freq.get(sym, 0) + cnt

    missing_by_drv = []
    drivers_by_sym = {}
    unlocked_indices = set()
    standalone_flags = []

    for idx, d in enumerate(active):
        miss = {s for s in d["core_set"] if not is_known_fn(s)}
        standalone_flags.append(len(d["other_mods"]) == 0)
        missing_by_drv.append(miss)
        if not miss:
            unlocked_indices.add(idx)
        else:
            for s in miss:
                drivers_by_sym.setdefault(s, set()).add(idx)

    unlocked_count = len(unlocked_indices)
    unlocked_standalone = sum(1 for i in unlocked_indices if standalone_flags[i])
    total_edge_count = sum(len(d["core_set"]) for d in active)
    satisfied_edges = total_edge_count - sum(len(m) for m in missing_by_drv)

    def count_k_away(k):
        return sum(1 for m in missing_by_drv if len(m) == k)

    wave0 = {
        "wave": 0,
        "exports_added": 0,
        "cumulative_exports_added": 0,
        "unlocked_drivers": unlocked_count,
        "unlocked_pct": round(100.0 * unlocked_count / total_active, 2) if total_active else 0.0,
        "unlocked_standalone": unlocked_standalone,
        "one_away_drivers": count_k_away(1),
        "two_away_drivers": count_k_away(2),
        "three_to_five_away_drivers": sum(1 for m in missing_by_drv if 3 <= len(m) <= 5),
        "remaining_blocked_drivers": total_active - unlocked_count,
        "remaining_missing_exports": len(drivers_by_sym),
        "edge_coverage_pct": round(100.0 * satisfied_edges / total_edge_count, 2)
        if total_edge_count
        else 100.0,
        "unlocked_driver_names_sample": sorted(active[i]["name"] for i in unlocked_indices)[:25],
    }

    waves = [wave0]
    picked_all = []
    max_picks = wave_size * num_waves
    step = 0

    for wave_num in range(1, num_waves + 1):
        if not drivers_by_sym or step >= max_picks:
            break
        wave_exports = []
        wave_unlocked_names = []
        for _ in range(wave_size):
            if not drivers_by_sym or step >= max_picks:
                break
            best_key = None
            best_sym = None
            best_stats = None

            for sym, drvs in drivers_by_sym.items():
                newly = 0
                comp_w = 0.0
                for di in drvs:
                    rem = len(missing_by_drv[di])
                    if rem == 1:
                        newly += 1
                        comp_w += 1.0
                    else:
                        comp_w += 1.0 / (rem * rem) if strategy == "unlock-first" else 1.0 / rem
                freq_b = len(drvs)
                sites = total_site_freq.get(sym, freq_b)
                key = (-newly, -round(comp_w, 12), -freq_b, -sites, sym)
                if best_key is None or key < best_key:
                    best_key = key
                    best_sym = sym
                    best_stats = (newly, comp_w, freq_b, sites)

            if best_sym is None:
                break

            newly, comp_w, freq_b, sites = best_stats
            affected = sorted(drivers_by_sym.pop(best_sym))
            newly_unlocked_here = []
            newly_standalone_here = 0
            for di in affected:
                m = missing_by_drv[di]
                m.remove(best_sym)
                satisfied_edges += 1
                if not m:
                    unlocked_indices.add(di)
                    unlocked_count += 1
                    newly_unlocked_here.append(active[di]["name"])
                    if standalone_flags[di]:
                        unlocked_standalone += 1
                        newly_standalone_here += 1

            step += 1
            entry = {
                "step": step,
                "name": best_sym,
                "newly_unlocked": newly,
                "newly_unlocked_standalone": newly_standalone_here,
                "completion_score": round(comp_w, 4),
                "freq_in_blocked_drivers": freq_b,
                "total_import_sites": sites,
                "cumulative_unlocked": unlocked_count,
                "cumulative_unlocked_standalone": unlocked_standalone,
                "unlocked_drivers": newly_unlocked_here,
            }
            wave_exports.append(entry)
            wave_unlocked_names.extend(newly_unlocked_here)
            picked_all.append(best_sym)

        waves.append(
            {
                "wave": wave_num,
                "exports_added": len(wave_exports),
                "cumulative_exports_added": step,
                "unlocked_drivers": unlocked_count,
                "unlocked_pct": round(100.0 * unlocked_count / total_active, 2)
                if total_active
                else 0.0,
                "marginal_unlocked": len(wave_unlocked_names),
                "unlocked_standalone": unlocked_standalone,
                "one_away_drivers": count_k_away(1),
                "two_away_drivers": count_k_away(2),
                "three_to_five_away_drivers": sum(1 for m in missing_by_drv if 3 <= len(m) <= 5),
                "remaining_blocked_drivers": total_active - unlocked_count,
                "remaining_missing_exports": len(drivers_by_sym),
                "edge_coverage_pct": round(100.0 * satisfied_edges / total_edge_count, 2)
                if total_edge_count
                else 100.0,
                "newly_unlocked_drivers": sorted(wave_unlocked_names),
                "exports": wave_exports,
            }
        )

    return {
        "strategy": strategy,
        "total_active_drivers": total_active,
        "total_standalone_drivers": total_standalone,
        "total_import_edges": total_edge_count,
        "wave_size": wave_size,
        "num_waves_executed": len(waves) - 1,
        "total_exports_planned": step,
        "waves": waves,
        "planned_export_names": picked_all,
    }


def build_core20_blockers(drivers, c_known, is_blood_fn):
    by_stem = {}
    for d in drivers:
        stem = os.path.splitext(d["name"])[0].lower()
        by_stem[stem] = d

    rows = []
    for target in CORE_20_DRIVERS:
        d = by_stem.get(target.lower())
        if d is None:
            rows.append({"target": target, "found": False})
            continue
        core_sorted = sorted(d["core_set"])
        n_core = len(core_sorted)
        c_miss = [s for s in core_sorted if s not in c_known]
        b_miss = [s for s in core_sorted if not is_blood_fn(s)]
        rows.append(
            {
                "target": target,
                "file_name": d["name"],
                "found": True,
                "file_size": d["file_size"],
                "core_unique": n_core,
                "ntos_count": d["ntos_count"],
                "hal_count": d["hal_count"],
                "other_modules": d["other_mods"],
                "c_callable_hit": n_core - len(c_miss),
                "c_callable_pct": round(100.0 * (n_core - len(c_miss)) / n_core, 1)
                if n_core
                else 100.0,
                "c_callable_missing_count": len(c_miss),
                "c_callable_blockers": c_miss,
                "blood_callable_hit": n_core - len(b_miss),
                "blood_callable_pct": round(100.0 * (n_core - len(b_miss)) / n_core, 1)
                if n_core
                else 100.0,
                "blood_callable_missing_count": len(b_miss),
                "blood_callable_blockers": b_miss,
            }
        )
    return rows


def print_wave_table(label, plan):
    print(
        f"\n=== {label} (active={plan['total_active_drivers']}, "
        f"standalone={plan['total_standalone_drivers']}, strategy={plan['strategy']}) ==="
    )
    print(
        f"{'Wave':>4} {'+Exp':>4} {'TotExp':>6} {'Unlocked':>9} {'Pct':>6} "
        f"{'Stand':>5} {'1-away':>6} {'2-away':>6} {'Edges%':>7} {'RemExp':>6}"
    )
    for w in plan["waves"]:
        print(
            f"{w['wave']:>4} {w['exports_added']:>4} {w['cumulative_exports_added']:>6} "
            f"{w['unlocked_drivers']:>9} {w['unlocked_pct']:>5.1f}% "
            f"{w['unlocked_standalone']:>5} {w['one_away_drivers']:>6} "
            f"{w['two_away_drivers']:>6} {w['edge_coverage_pct']:>6.1f}% "
            f"{w['remaining_missing_exports']:>6}"
        )


def main():
    ap = argparse.ArgumentParser(description="Greedy set-cover Windows driver bring-up planner.")
    ap.add_argument("--drivers-dir", default=DEFAULT_DRIVERS_DIR)
    ap.add_argument("--wave-size", type=int, default=20)
    ap.add_argument("--waves", type=int, default=10)
    ap.add_argument("--strategy", choices=["unlock-first", "balanced"], default="unlock-first")
    ap.add_argument("--no-gen-shims", action="store_true")
    ap.add_argument("--out", default=DEFAULT_OUT_JSON)
    args = ap.parse_args()

    t0 = time.perf_counter()

    # Load live C-callable export set across ALL blood/rt/*.c shim modules
    wdm_thunks = load_wdm_thunks()
    gen_present = False
    gen_shims = set()
    gen_by_kind = {}
    if not args.no_gen_shims:
        gen_present, gen_shims, gen_by_kind = load_gen_shims()
    extra_c_files, extra_c_shims = load_extra_c_shims()
    c_callable = set(wdm_thunks) | set(gen_shims) | set(extra_c_shims)

    # Load Blood callable-body export set
    rt_files, pub_fns, declared = load_blood_callable_set()
    blood_cache = {}

    def is_blood(sym):
        res = blood_cache.get(sym)
        if res is None:
            res = is_blood_callable(sym, pub_fns, declared)
            blood_cache[sym] = res
        return res

    # Scan fleet
    sys_files = sorted(
        fn for fn in os.listdir(args.drivers_dir) if fn.lower().endswith(".sys")
    )
    drivers = []
    skipped = {}
    zero_core = []
    for fn in sys_files:
        full = os.path.join(args.drivers_dir, fn)
        pe, err = parse_pe64_imports(full)
        if err is not None:
            skipped[err] = skipped.get(err, 0) + 1
            continue
        pe["name"] = fn
        drivers.append(pe)
        if len(pe["core_set"]) == 0:
            zero_core.append(fn)

    # Run greedy set-cover for both sets
    c_plan = run_greedy_waves(
        drivers,
        lambda s: s in c_callable,
        wave_size=args.wave_size,
        num_waves=args.waves,
        strategy=args.strategy,
    )
    b_plan = run_greedy_waves(
        drivers,
        is_blood,
        wave_size=args.wave_size,
        num_waves=args.waves,
        strategy=args.strategy,
    )

    core20 = build_core20_blockers(drivers, c_callable, is_blood)

    # Fleet unique core imports and Wave 0 exact counts
    all_core_syms = set()
    for d in drivers:
        all_core_syms.update(d["core_set"])
    c_hit_syms = sorted(s for s in all_core_syms if s in c_callable)
    b_hit_syms = sorted(s for s in all_core_syms if is_blood(s))

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    report = {
        "evidence_class": "target-binary-fact",
        "clean_room_note": (
            "PE32+ import names and counts only; zero pseudocode or copied binaries."
        ),
        "scan_elapsed_ms": elapsed_ms,
        "drivers_dir": args.drivers_dir,
        "fleet": {
            "total_sys_files_seen": len(sys_files),
            "parsed_pe64_drivers": len(drivers),
            "skipped_count": sum(skipped.values()),
            "skipped_reasons": skipped,
            "zero_core_import_drivers_count": len(zero_core),
            "zero_core_import_drivers": sorted(zero_core),
            "active_drivers_with_core_imports": len(drivers) - len(zero_core),
            "unique_core_imports_across_fleet": len(all_core_syms),
        },
        "sources": {
            "wdm_thunks_c_count": len(wdm_thunks),
            "wdm_thunks_c_names": sorted(wdm_thunks),
            "gen_wdm_shims_c_included": gen_present,
            "gen_wdm_shims_c_count": len(gen_shims),
            "gen_wdm_shims_by_kind": gen_by_kind,
            "extra_c_shim_files": extra_c_files,
            "extra_c_shim_count": len(extra_c_shims),
            "c_callable_total_count": len(c_callable),
            "c_callable_matching_fleet_imports": len(c_hit_syms),
            "blood_rt_files": rt_files,
            "blood_pub_fns_count": len(pub_fns),
            "blood_declared_callable_count": len(declared),
            "blood_callable_matching_fleet_imports": len(b_hit_syms),
        },
        "c_callable_plan": c_plan,
        "blood_callable_plan": b_plan,
        "core_20_drivers": core20,
    }

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(
        f"SCAN_MS={elapsed_ms} SYS_SEEN={len(sys_files)} PARSED={len(drivers)} "
        f"SKIPPED={sum(skipped.values())} ZERO_CORE={len(zero_core)} "
        f"FLEET_UNIQUE_CORE_SYMS={len(all_core_syms)}"
    )
    print(
        f"C_CALLABLE={len(c_callable)} (wdm_thunks={len(wdm_thunks)}, "
        f"gen_wdm_shims_present={gen_present}, gen_shims={len(gen_shims)}, "
        f"extra_c_shims={len(extra_c_shims)}, extra_files={extra_c_files}, "
        f"fleet_hits={len(c_hit_syms)})"
    )
    print(
        f"BLOOD_CALLABLE declared={len(declared)} pub_fns={len(pub_fns)} "
        f"fleet_hits={len(b_hit_syms)} rt_files={rt_files}"
    )

    print_wave_table("C-CALLABLE LIVE SET (wdm_thunks.c + optional gen_wdm_shims.c)", c_plan)
    print_wave_table("BLOOD CALLABLE-BODY SET (rtl/wdm_rt/rt_core*.blood)", b_plan)

    print("\n=== CORE 20 INBOX DRIVERS (remaining blockers) ===")
    for row in core20:
        if not row["found"]:
            print(f"  {row['target']:<10} NOT FOUND")
            continue
        other_cnt = sum(row["other_modules"].values())
        print(
            f"  {row['file_name']:<14} core={row['core_unique']:>3} "
            f"(other={other_cnt:>3}) | "
            f"C={row['c_callable_hit']:>3}/{row['core_unique']:<3} ({row['c_callable_pct']:>5.1f}%) "
            f"miss={row['c_callable_missing_count']:>3} | "
            f"Blood={row['blood_callable_hit']:>3}/{row['core_unique']:<3} ({row['blood_callable_pct']:>5.1f}%) "
            f"miss={row['blood_callable_missing_count']:>3}"
        )
        if row["blood_callable_blockers"]:
            b_preview = ", ".join(row["blood_callable_blockers"][:10])
            more = (
                f" (+{len(row['blood_callable_blockers']) - 10} more)"
                if len(row["blood_callable_blockers"]) > 10
                else ""
            )
            print(f"      Blood blockers: {b_preview}{more}")
        if row["c_callable_missing_count"] <= 15 and row["c_callable_blockers"]:
            print(f"      C blockers:     {', '.join(row['c_callable_blockers'])}")
        elif row["c_callable_blockers"]:
            print(
                f"      C blockers:     {', '.join(row['c_callable_blockers'][:10])} "
                f"(+{len(row['c_callable_blockers']) - 10} more)"
            )

    print(f"\nWROTE {args.out}")


if __name__ == "__main__":
    main()
