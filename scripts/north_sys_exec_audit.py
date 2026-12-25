#!/usr/bin/env python3
"""Clean-Room Real Windows 11 `.sys` DriverEntry Execution Readiness Audit.

Inspects PE32+ headers, `.pdata`, import tables, and abstract instruction
patterns of the DriverEntry function (NO pseudocode, NO copied binaries) for
14 unmodified Windows 11 inbox `.sys` drivers.

Saves `evidence_class: target-binary-fact` strictly to gitignored:
  analysis/evidence/local/sys_driver_entry_audit.json
"""

import hashlib
import json
import os
import struct
import subprocess

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRIVERS_DIR = r"C:\Windows\System32\drivers"
OUT_JSON = os.path.join(REPO, "analysis", "evidence", "local", "sys_driver_entry_audit.json")
FLEX_EXE = r"C:\Users\Admin\AppData\Local\Programs\flex\bin\flex.exe"

TARGETS = [
    "beep.sys", "fs_rec.sys", "3ware.sys", "amdsata.sys", "nvstor.sys",
    "storahci.sys", "hidusb.sys", "volume.sys", "kbdclass.sys", "mouclass.sys",
    "disk.sys", "partmgr.sys", "mountmgr.sys", "volmgr.sys",
]


def find_driver_file(name):
    low = name.lower()
    for fn in os.listdir(DRIVERS_DIR):
        if fn.lower() == low:
            return os.path.join(DRIVERS_DIR, fn), fn
    return None, name


def parse_driver_audit(path, fn):
    with open(path, "rb") as f:
        data = f.read()
    sha256 = hashlib.sha256(data).hexdigest().upper()
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    _m, nsec, _ts, _ps, _ns, opt_sz, _ch = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt_off = e_lfanew + 24
    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
    dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]
    num_dd = struct.unpack_from("<I", data, opt_off + 108)[0]
    dd_off = opt_off + 112
    imp_rva, imp_sz = struct.unpack_from("<II", data, dd_off + 1 * 8) if num_dd > 1 else (0, 0)
    pdata_rva, pdata_sz = struct.unpack_from("<II", data, dd_off + 3 * 8) if num_dd > 3 else (0, 0)
    cfg_rva, cfg_sz = struct.unpack_from("<II", data, dd_off + 10 * 8) if num_dd > 10 else (0, 0)

    sec_off = opt_off + opt_sz
    secs = []
    for i in range(nsec):
        s_nm, vs, va, rs, rp, _pr, _pl, _nr, _nl, ch = struct.unpack_from("<8sIIIIIIHHI", data, sec_off + i * 40)
        secs.append((s_nm.rstrip(b"\x00").decode("ascii", errors="replace"), va, vs, rp, rs, ch))

    def rva_to_off(rva):
        for _nm, va, vs, rp, rs, _ch in secs:
            if va <= rva < va + max(vs, rs):
                off = rp + (rva - va)
                if rp <= off < rp + rs and off < len(data):
                    return off
        return None

    def cstr(off):
        if off is None:
            return ""
        end = data.find(b"\x00", off)
        return data[off:end].decode("ascii", errors="replace") if end >= 0 else ""

    # Parse IAT RVA -> (module, symbol)
    iat_map = {}
    all_imports = 0
    non_core_mods = {}
    if imp_rva and imp_sz:
        io = rva_to_off(imp_rva)
        while io is not None and io + 20 <= len(data):
            oft, _t2, _fw, nr, ft = struct.unpack_from("<IIIII", data, io)
            if oft == 0 and nr == 0 and ft == 0:
                break
            mod = cstr(rva_to_off(nr))
            to = rva_to_off(oft if oft else ft)
            idx = 0
            while to is not None and to + 8 <= len(data):
                val = struct.unpack_from("<Q", data, to)[0]
                if val == 0:
                    break
                if val & (1 << 63):
                    sym = f"#ord_{val & 0xFFFF}"
                else:
                    ho = rva_to_off(val & 0x7FFFFFFF)
                    sym = cstr(ho + 2) if ho is not None else f"#bad_{hex(val)}"
                iat_map[ft + idx * 8] = (mod, sym)
                all_imports += 1
                if mod.lower() not in ("ntoskrnl.exe", "hal.dll"):
                    non_core_mods[mod] = non_core_mods.get(mod, 0) + 1
                to += 8
                idx += 1
            io += 20

    # Parse `.pdata`
    pdata_bounds = {}
    if pdata_rva and pdata_sz:
        po = rva_to_off(pdata_rva)
        if po is not None:
            for j in range(pdata_sz // 12):
                br, er, ur = struct.unpack_from("<III", data, po + j * 12)
                if br and er > br:
                    pdata_bounds[br] = (er, ur)

    # Check LoadConfig SecurityCookie presence (GS cookie init!)
    has_security_cookie = False
    if cfg_rva and cfg_sz >= 0x60:
        co = rva_to_off(cfg_rva)
        if co is not None and co + 0x60 <= len(data):
            sec_cookie_va = struct.unpack_from("<Q", data, co + 0x58)[0]
            has_security_cookie = sec_cookie_va != 0

    def scan_fn(start_rva, max_bytes=2048):
        if start_rva in pdata_bounds:
            er, ur = pdata_bounds[start_rva]
            sz = min(er - start_rva, max_bytes)
            has_u = ur != 0
        else:
            sz = min(128, max_bytes)
            has_u = False
        off = rva_to_off(start_rva)
        buf = data[off : off + sz] if off is not None else b""
        # Detect direct RIP-relative IAT calls/jmps (`FF 15 disp32` / `FF 25 disp32`)
        # and direct `E8 rel32` / `E9 rel32` callees (for 1-hop real DriverEntry after GsDriverEntry!).
        direct_iat = []
        direct_callees = []
        gs_offsets = set()
        for i in range(len(buf)):
            # `65 ...` GS-segment prefix memory reference
            if buf[i] == 0x65 and i + 8 <= len(buf):
                # Common `65 48 8B 04 25 disp32` or `65 8B 04 25 disp32` or `65 48 8B 0C 25 disp32`
                if buf[i + 1 : i + 4] in (b"\x48\x8B\x04", b"\x48\x8B\x0C", b"\x48\x8B\x14") and buf[i + 4] == 0x25 and i + 9 <= len(buf):
                    gs_off = struct.unpack_from("<I", buf, i + 5)[0]
                    gs_offsets.add(f"gs:[0x{gs_off:x}]")
                elif buf[i + 1 : i + 3] in (b"\x8B\x04", b"\x8B\x0C") and buf[i + 3] == 0x25 and i + 8 <= len(buf):
                    gs_off = struct.unpack_from("<I", buf, i + 4)[0]
                    gs_offsets.add(f"gs:[0x{gs_off:x}]")
            if i + 6 <= len(buf) and buf[i] == 0xFF and buf[i + 1] in (0x15, 0x25):
                disp = struct.unpack_from("<i", buf, i + 2)[0]
                tgt = start_rva + i + 6 + disp
                if tgt in iat_map:
                    m, s = iat_map[tgt]
                    entry = f"{m}!{s}"
                    if entry not in direct_iat:
                        direct_iat.append(entry)
            if i + 5 <= len(buf) and buf[i] in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", buf, i + 1)[0]
                tgt = start_rva + i + 5 + rel
                if tgt in pdata_bounds and tgt != start_rva and tgt not in direct_callees:
                    direct_callees.append(tgt)
        # Heuristic DRIVER_OBJECT field offsets when rcx (or rbx/rdi saved from rcx) is written/read
        # Specifically scan standard `[reg+disp8/disp32]` targeting known DRIVER_OBJECT slots
        drv_offsets_known = {
            0x08: "DeviceObject",
            0x18: "DriverStart",
            0x20: "DriverSize",
            0x28: "DriverSection",
            0x30: "DriverExtension",
            0x38: "DriverName",
            0x40: "HardwareDatabase",
            0x48: "FastIoDispatch",
            0x50: "DriverInit",
            0x58: "DriverStartIo",
            0x68: "DriverUnload",
        }
        for mj in range(28):
            drv_offsets_known[0x70 + mj * 8] = f"MajorFunction[{mj}]"
        touched = set()
        # Look for `mov [rcx+disp8/32], ...` (48 89 41/49/51/59/61/69/71/79 disp8, 48 89 81/89/91/... disp32)
        for i in range(len(buf) - 4):
            if buf[i] == 0x48 and buf[i + 1] in (0x89, 0x8B, 0x8D) and (buf[i + 2] & 0xC7) == 0x41:
                disp = struct.unpack_from("<b", buf, i + 3)[0]
                if disp in drv_offsets_known:
                    touched.add(f"0x{disp:02x}")
            if i + 7 <= len(buf) and buf[i] == 0x48 and buf[i + 1] in (0x89, 0x8B, 0x8D) and (buf[i + 2] & 0xC7) == 0x81:
                disp = struct.unpack_from("<i", buf, i + 3)[0]
                if disp in drv_offsets_known:
                    touched.add(f"0x{disp:02x}")
            # Also `mov [rbx+disp8/32], rax/rcx` common after `mov rbx, rcx`
            if buf[i] == 0x48 and buf[i + 1] in (0x89, 0x8B) and (buf[i + 2] & 0xC7) == 0x43:
                disp = struct.unpack_from("<b", buf, i + 3)[0]
                if disp in drv_offsets_known:
                    touched.add(f"0x{disp:02x}")
            if i + 7 <= len(buf) and buf[i] == 0x48 and buf[i + 1] in (0x89, 0x8B) and (buf[i + 2] & 0xC7) == 0x83:
                disp = struct.unpack_from("<i", buf, i + 3)[0]
                if disp in drv_offsets_known:
                    touched.add(f"0x{disp:02x}")
        return {
            "size": pdata_bounds[start_rva][0] - start_rva if start_rva in pdata_bounds else sz,
            "has_unwind": has_u,
            "direct_iat": direct_iat,
            "direct_callees": direct_callees,
            "gs_offsets": sorted(gs_offsets),
            "drv_offsets": sorted(touched),
            "is_gs_stub": (len(direct_callees) >= 1 and len(direct_iat) == 0 and (pdata_bounds[start_rva][0] - start_rva <= 64 if start_rva in pdata_bounds else False)),
        }

    e1 = scan_fn(entry_rva)
    # If entry_rva is MSVC GsDriverEntry stub (`call __security_init_cookie; jmp DriverEntry`), inspect 1-hop real DriverEntry too!
    gs_stub = e1["is_gs_stub"] or (has_security_cookie and len(e1["direct_callees"]) == 2 and e1["size"] <= 48)
    real_entry_rva = None
    real_entry = None
    if gs_stub and e1["direct_callees"]:
        # Prefer last callee (tail-jmp target is DriverEntry in GsDriverEntry)
        real_entry_rva = e1["direct_callees"][-1]
        real_entry = scan_fn(real_entry_rva)

    combined_iat = list(dict.fromkeys(e1["direct_iat"] + (real_entry["direct_iat"] if real_entry else [])))
    combined_gs = sorted(set(e1["gs_offsets"]) | (set(real_entry["gs_offsets"]) if real_entry else set()))
    combined_drv = sorted(set(e1["drv_offsets"]) | (set(real_entry["drv_offsets"]) if real_entry else set()))
    real_sz = real_entry["size"] if real_entry else e1["size"]

    # Check if Flex info runs cleanly on this driver
    fi = subprocess.run([FLEX_EXE, "info", path], capture_output=True, text=True, timeout=30)
    flex_ok = fi.returncode == 0

    # Readiness score (lower = cleaner/easier to run live DriverEntry!)
    score = (
        len(non_core_mods) * 500
        + len(combined_iat) * 15
        + len(combined_gs) * 40
        + all_imports * 2
        + (real_sz // 8)
    )

    return {
        "name": fn,
        "file_size": len(data),
        "sha256": sha256,
        "image_base": f"0x{image_base:x}",
        "entry_rva": f"0x{entry_rva:x}",
        "entry_size": e1["size"],
        "is_gs_driver_entry_stub": gs_stub,
        "real_driver_entry_rva": f"0x{real_entry_rva:x}" if real_entry_rva else None,
        "real_driver_entry_size": real_sz,
        "total_imports": all_imports,
        "non_core_mods": non_core_mods,
        "direct_imports_from_entry_count": len(combined_iat),
        "direct_imports_from_entry": combined_iat,
        "reads_gs_kpcr": len(combined_gs) > 0,
        "gs_offsets": combined_gs,
        "driver_obj_offsets_touched": combined_drv,
        "init_security_cookie": has_security_cookie,
        "has_unwind": e1["has_unwind"],
        "flex_info_ok": flex_ok,
        "readiness_score": score,
    }


def main():
    rows = []
    missing = []
    for t in TARGETS:
        p, fn = find_driver_file(t)
        if p is None:
            missing.append(t)
            continue
        rows.append(parse_driver_audit(p, fn))

    rows.sort(key=lambda r: (r["readiness_score"], r["name"]))
    for rank, r in enumerate(rows, 1):
        r["readiness_rank"] = rank

    # Also check clean-room recommended #1 (zero non-core mods, smallest direct entry surface!)
    standalone = [r for r in rows if not r["non_core_mods"]]
    top_pick = standalone[0] if standalone else rows[0]

    report = {
        "evidence_class": "target-binary-fact",
        "clean_room_note": "PE32+ headers, .pdata bounds, import names, and abstract instruction-pattern flags only. Zero pseudocode or copied binaries.",
        "targets_found": len(rows),
        "targets_missing": missing,
        "recommended_first_live_driver": top_pick["name"],
        "recommended_reason": (
            f"Rank #{top_pick['readiness_rank']} — zero non-core .sys deps, "
            f"{top_pick['total_imports']} total imports, "
            f"{top_pick['direct_imports_from_entry_count']} direct IAT calls from DriverEntry, "
            f"entry_size={top_pick['entry_size']}B (real={top_pick['real_driver_entry_size']}B), "
            f"gs_kpcr={top_pick['reads_gs_kpcr']}."
        ),
        "drivers": rows,
    }

    os.makedirs(os.path.dirname(OUT_JSON), exist_ok=True)
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"FOUND={len(rows)} MISSING={missing} RECOMMENDED={top_pick['name']}")
    for r in rows:
        print(
            f"#{r['readiness_rank']:>2} {r['name']:<14} sz={r['file_size']:>6}B "
            f"entry={r['entry_rva']}({r['entry_size']:>3}B,gs_stub={int(r['is_gs_driver_entry_stub'])},real={r['real_driver_entry_size']:>3}B) "
            f"tot_imp={r['total_imports']:>3} entry_iat={r['direct_imports_from_entry_count']:>2} "
            f"noncore={len(r['non_core_mods'])} gs={int(r['reads_gs_kpcr'])}{r['gs_offsets']} "
            f"cookie={int(r['init_security_cookie'])} unwind={int(r['has_unwind'])} "
            f"drv_off={r['driver_obj_offsets_touched']}"
        )
    print("\nTOP_3_ENTRY_IAT:")
    for r in rows[:3]:
        print(f"  {r['name']}: {r['direct_imports_from_entry']}")
    print(f"WROTE {OUT_JSON}")


if __name__ == "__main__":
    main()
