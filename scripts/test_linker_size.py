#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Focused unit & PE32+ roundtrip tests for flex_pe_link, build_flex_kernel,
build_blood_efi, and win11_parallel_probe."""

from __future__ import annotations

import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_blood_efi as bbe
import build_flex_kernel as bfk
import flex_pe_link as fpl
import north_blood_gen as nbg
import north_toolchain as nt
import win11_parallel_probe as wpp

REAL_NTOSKRNL = pathlib.Path("/tmp/flex-corpus/ntoskrnl.exe")


def _build_synthetic_pe(
    *,
    image_base: int,
    sections: list[tuple[str, int, int, bytes, int]],
    sec_align: int = 0x1000,
    file_align: int = 0x1000,
    exports: dict[str, int] | None = None,
    relocs: list[tuple[int, int]] | None = None,
    pdata: list[tuple[int, int, int]] | None = None,
    include_load_config: bool = False,
    append_sig: bytes = b"",
) -> bytes:
    """Build a minimal valid PE32+ image for linker unit tests."""
    e_lfanew = 0x80
    opt_size = 0xF0
    size_hdrs = 0x1000
    sec_tbl = e_lfanew + 24 + opt_size
    buf = bytearray(size_hdrs)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, 0x8664, len(sections), 0, 0, 0, opt_size, 0x22)
    opt = e_lfanew + 24
    struct.pack_into("<H", buf, opt, 0x20B)
    struct.pack_into("<Q", buf, opt + 24, image_base)
    struct.pack_into("<II", buf, opt + 32, sec_align, file_align)
    struct.pack_into("<H", buf, opt + 68, 1)  # IMAGE_SUBSYSTEM_NATIVE
    struct.pack_into("<I", buf, opt + 108, 16)
    struct.pack_into("<I", buf, opt + 60, size_hdrs)

    max_end_va = size_hdrs
    for idx, (name, va, vsize, data, chars) in enumerate(sections):
        rptr = fpl.align_up(len(buf), file_align) if data else 0
        if data:
            if len(buf) < rptr:
                buf.extend(b"\x00" * (rptr - len(buf)))
            padded = data + b"\x00" * (fpl.align_up(len(data), file_align) - len(data))
            rsize = len(padded)
            buf.extend(padded)
        else:
            rsize = 0
        eff_vsz = max(vsize, len(data))
        max_end_va = max(max_end_va, fpl.align_up(va + eff_vsz, sec_align))
        struct.pack_into(
            "<8sIIIIIIHHI",
            buf,
            sec_tbl + idx * 40,
            name.encode("ascii")[:8].ljust(8, b"\x00"),
            eff_vsz, va, rsize, rptr, 0, 0, 0, 0, chars,
        )

    def _va_to_off(target_va: int) -> int:
        for name, va, vsize, data, _ in sections:
            if va <= target_va < va + max(vsize, len(data)):
                # Find written header
                for i in range(len(sections)):
                    so = sec_tbl + i * 40
                    if buf[so : so + 8].rstrip(b"\x00").decode("ascii") == name:
                        rp = struct.unpack_from("<I", buf, so + 20)[0]
                        return rp + (target_va - va)
        raise AssertionError(f"unmapped VA 0x{target_va:x}")

    if exports:
        exp_va = sections[-1][1]
        exp_off = _va_to_off(exp_va)
        names = sorted(exports)
        n = len(names)
        funcs_va = exp_va + 40
        names_va = funcs_va + n * 4
        ords_va = names_va + n * 4
        str_va = ords_va + n * 2
        struct.pack_into("<IIIII", buf, exp_off + 20, n, n, funcs_va, names_va, ords_va)
        cur_str_va = str_va
        for i, nm in enumerate(names):
            struct.pack_into("<I", buf, _va_to_off(funcs_va) + i * 4, exports[nm])
            struct.pack_into("<I", buf, _va_to_off(names_va) + i * 4, cur_str_va)
            struct.pack_into("<H", buf, _va_to_off(ords_va) + i * 2, i)
            raw_nm = nm.encode("ascii") + b"\x00"
            so = _va_to_off(cur_str_va)
            buf[so : so + len(raw_nm)] = raw_nm
            cur_str_va += len(raw_nm)
        struct.pack_into("<II", buf, opt + 112 + 0 * 8, exp_va, cur_str_va - exp_va)

    if relocs:
        rel_bytes = fpl.encode_pe_relocs(relocs)
        rel_sec_va = next(va for nm, va, _, _, _ in sections if nm == ".reloc")
        ro = _va_to_off(rel_sec_va)
        buf[ro : ro + len(rel_bytes)] = rel_bytes
        struct.pack_into("<II", buf, opt + 112 + 5 * 8, rel_sec_va, len(rel_bytes))

    if pdata:
        pd_sec_va = next(va for nm, va, _, _, _ in sections if nm == ".pdata")
        po = _va_to_off(pd_sec_va)
        for i, (b, e, u) in enumerate(pdata):
            struct.pack_into("<III", buf, po + i * 12, b, e, u)
        struct.pack_into("<II", buf, opt + 112 + 3 * 8, pd_sec_va, len(pdata) * 12)

    if include_load_config:
        rd_va = next(va for nm, va, _, _, _ in sections if nm == ".rdata")
        lc_off = _va_to_off(rd_va)
        struct.pack_into("<I", buf, lc_off, 0x100)
        struct.pack_into("<QQ", buf, lc_off + 0x80, image_base + 0x2000, 1)
        struct.pack_into("<I", buf, lc_off + 0x90, 0x0000C500)
        struct.pack_into("<I", buf, lc_off + 0xE0, 0x40)
        struct.pack_into("<H", buf, lc_off + 0xE4, 2)
        struct.pack_into("<II", buf, opt + 112 + 10 * 8, rd_va, 0x100)

    if append_sig:
        sig_off = len(buf)
        buf.extend(append_sig)
        struct.pack_into("<II", buf, opt + 112 + 4 * 8, sig_off, len(append_sig))

    struct.pack_into("<I", buf, opt + 56, max_end_va)
    struct.pack_into("<I", buf, opt + 64, fpl.pe_checksum(buf, opt + 64))
    return bytes(buf)


def _assert_mi_init_nucleus_ok(raw: bytes) -> dict:
    pe = fpl.parse_pe(raw)
    assert fpl.pe_checksum(raw, pe["opt"] + 64) == pe["checksum"], "CheckSum mismatch"
    assert pe["dds"][4] == (0, 0), "SECURITY directory not zeroed"
    expected_va = pe["secs"][0].va
    prev_rwx = pe["secs"][0].chars & fpl.RWX_MASK
    saw_disc = False
    prev_rptr = 0
    for s in pe["secs"]:
        assert s.va == expected_va, f"VA gap/overlap at {s.name}: 0x{s.va:x} != 0x{expected_va:x}"
        span = max(s.vsize, s.rsize)
        assert span > 0, f"zero-span section {s.name}"
        rwx = s.chars & fpl.RWX_MASK
        if rwx != prev_rwx:
            assert (s.va & 0x1FFFFF) == 0, f"RWX change at non-2MiB boundary: {s.name} @ 0x{s.va:x}"
            prev_rwx = rwx
            saw_disc = False
        elif (s.va & 0x1FFFFF) == 0:
            saw_disc = False
        if s.chars & fpl.IMAGE_SCN_MEM_DISCARDABLE:
            saw_disc = True
        else:
            assert not saw_disc, f"non-discardable after discardable: {s.name} @ 0x{s.va:x}"
        if s.rsize > 0:
            assert s.rptr >= prev_rptr, f"non-monotonic file offset at {s.name}: {s.rptr} < {prev_rptr}"
            prev_rptr = s.rptr + s.rsize
        expected_va = fpl.align_up(s.va + span, pe["sec_align"])
    pdata = fpl.parse_pe_pdata(raw, pe)
    for i in range(1, len(pdata)):
        assert pdata[i][0] >= pdata[i - 1][1], f"unsorted/overlapping pdata at {i}"
    return pe


class TestLinkerSize(unittest.TestCase):
    def test_reloc_roundtrip_dedup_and_sort(self) -> None:
        raw_relocs = [(0x5010, 10), (0x1004, 10), (0x1004, 10), (0x1020, 3), (0x2000, 0), (0x1000, 10)]
        encoded = fpl.encode_pe_relocs(raw_relocs)
        # Verify block header size alignment (multiple of 4 bytes).
        self.assertEqual(len(encoded) % 4, 0)
        pe_bytes = _build_synthetic_pe(
            image_base=0x140000000,
            sections=[(".reloc", 0x1000, 0x1000, bytearray(0x1000), fpl.IMAGE_SCN_MEM_READ)],
            relocs=raw_relocs,
        )
        pe = fpl.parse_pe(pe_bytes)
        parsed = fpl.parse_pe_relocs(pe_bytes, pe)
        self.assertEqual(parsed, [(0x1000, 10), (0x1004, 10), (0x1020, 3), (0x5010, 10)])

    def test_synthetic_merge_icf_packing_and_compact_bthnk(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            nt_base = 0x140000000
            pay_base = 0x140000000

            nt_text = bytearray(0x1000)
            nt_text[0:16] = b"\xC3" * 16
            nt_text[0x100:0x110] = b"\x90" * 16
            nt_text[0x200:0x210] = b"\x90" * 16
            nt_text[0x300:0x310] = b"\x90" * 16
            nt_bytes = _build_synthetic_pe(
                image_base=nt_base,
                sections=[
                    (".text", 0x1000, 0x1000, bytes(nt_text), fpl.IMAGE_SCN_CNT_CODE | fpl.IMAGE_SCN_MEM_EXECUTE | fpl.IMAGE_SCN_MEM_READ),
                    ("Pad0", 0x2000, 0x1FE000, b"", fpl.IMAGE_SCN_CNT_UNINITIALIZED_DATA | fpl.IMAGE_SCN_MEM_EXECUTE | fpl.IMAGE_SCN_MEM_READ),
                    (".rdata", 0x200000, 0x1000, b"\x00" * 0x1000, fpl.IMAGE_SCN_CNT_INITIALIZED_DATA | fpl.IMAGE_SCN_MEM_READ),
                    (".pdata", 0x201000, 0x1000, b"\x00" * 0x1000, fpl.IMAGE_SCN_CNT_INITIALIZED_DATA | fpl.IMAGE_SCN_MEM_READ),
                    (".reloc", 0x202000, 0x1000, b"\x00" * 0x1000, fpl.IMAGE_SCN_CNT_INITIALIZED_DATA | fpl.IMAGE_SCN_MEM_READ | fpl.IMAGE_SCN_MEM_DISCARDABLE),
                ],
                relocs=[(0x200080, 10)],
                pdata=[(0x1000, 0x1010, 0x200100)],
                include_load_config=True,
                append_sig=b"FAKESIG!",
            )
            nt_path = td_p / "ntos.exe"
            nt_path.write_bytes(nt_bytes)

            pay_data = bytearray(0x1000)
            struct.pack_into("<Q", pay_data, 0x0, pay_base)  # g_flex_image_base
            struct.pack_into("<Q", pay_data, 0x10, pay_base + 0x200000)  # pointer into .text
            pay_bytes = _build_synthetic_pe(
                image_base=pay_base,
                sections=[
                    (".text", 0x200000, 0x1000, b"\xC3" * 0x1000, fpl.IMAGE_SCN_CNT_CODE | fpl.IMAGE_SCN_MEM_EXECUTE | fpl.IMAGE_SCN_MEM_READ),
                    (".rdata", 0x400000, 0x1000, b"\x00" * 0x1000, fpl.IMAGE_SCN_CNT_INITIALIZED_DATA | fpl.IMAGE_SCN_MEM_READ),
                    (".data", 0x600000, 0x1000, bytes(pay_data), fpl.IMAGE_SCN_CNT_INITIALIZED_DATA | fpl.IMAGE_SCN_MEM_READ | fpl.IMAGE_SCN_MEM_WRITE),
                    (".pdata", 0x800000, 0x1000, b"\x00" * 0x1000, fpl.IMAGE_SCN_CNT_INITIALIZED_DATA | fpl.IMAGE_SCN_MEM_READ),
                    (".reloc", 0x801000, 0x1000, b"\x00" * 0x1000, fpl.IMAGE_SCN_CNT_INITIALIZED_DATA | fpl.IMAGE_SCN_MEM_READ),
                    (".edata", 0x802000, 0x1000, b"\x00" * 0x1000, fpl.IMAGE_SCN_CNT_INITIALIZED_DATA | fpl.IMAGE_SCN_MEM_READ),
                ],
                exports={
                    "g_flex_image_base": 0x600000,
                    "g_flex_native_trap_count": 0x600020,
                    "g_flex_native_last_trap_kind": 0x600028,
                    "g_flex_native_p0_hooks": 0x600030,
                    "flex_nb_a": 0x200000,
                    "flex_nb_b": 0x200040,
                },
                relocs=[(0x600000, 10), (0x600010, 10)],
                pdata=[(0x200000, 0x200020, 0x400000), (0x200040, 0x200060, 0x400010)],
            )
            pay_path = td_p / "payload.dll"
            pay_path.write_bytes(pay_bytes)

            # Entries 0x1100 and 0x1200 share target flex_nb_a (preserve_rax=False) -> ICF folds 1 stub!
            entries = [
                fpl.ManifestEntry(0x1100, 16, "fn_a1", "flex_nb_a", "flex_nb_a", 1, ""),
                fpl.ManifestEntry(0x1200, 16, "fn_a2", "flex_nb_a", "flex_nb_a", 1, ""),
                fpl.ManifestEntry(0x1300, 16, "fn_b", "flex_nb_b", "flex_nb_b", 1, "", preserve_rax=1),
            ]

            results = {}
            for label, mode, pack in [
                ("inline_unpacked", "inline", False),
                ("inline_packed", "inline", True),
                ("compact_packed", "compact", True),
            ]:
                out_p = td_p / f"{label}.exe"
                info = fpl.merge_pe_dropin(
                    base_ntoskrnl=nt_path,
                    payload_dll=pay_path,
                    selected_entries=entries,
                    out_path=out_p,
                    ltcg_preserve_regs=True,
                    bthnk_mode=mode,
                    icf_thunks=True,
                    pack_bthnk=pack,
                )
                raw = out_p.read_bytes()
                pe = _assert_mi_init_nucleus_ok(raw)
                self.assertEqual(info["bthnk_unique_stubs"], 2)
                self.assertEqual(info["bthnk_folded_stubs"], 1)
                relocs = fpl.parse_pe_relocs(raw, pe)
                self.assertIn((info["g_flex_image_base_rva"], 10), set(relocs))
                self.assertFalse(any(r == 0x200080 for r, _ in relocs))
                # Verify both ICF-folded E9 sites point to the exact same .bthnk stub RVA.
                t1 = 0x1100 + 5 + struct.unpack_from("<i", raw, fpl.rva_to_off(pe["secs"], 0x1101, len(raw)))[0]
                t2 = 0x1200 + 5 + struct.unpack_from("<i", raw, fpl.rva_to_off(pe["secs"], 0x1201, len(raw)))[0]
                self.assertEqual(t1, t2)
                # Verify symbolizer resolves both .bthnk and .btext cleanly.
                sym = wpp._build_symbolizer(nt_path, pay_path, out_p, entries, ltcg_preserve_regs=True)
                self.assertIn("flex_nb_a", sym(t1) or "")
                self.assertIn("flex_nb_a", sym(info["btext_rva"]) or "")
                results[label] = (info, out_p, pe)

            # Packing eliminates 2 x 2 MiB RWX regions (4 MiB virtual VA here!).
            self.assertLess(
                results["inline_packed"][0]["size_of_image"],
                results["inline_unpacked"][0]["size_of_image"],
            )
            self.assertTrue(results["inline_packed"][0]["bthnk_packed_in_btext_gap"])
            self.assertTrue(results["compact_packed"][0]["bthnk_packed_in_btext_gap"])

            # Verify compact stub encoding math and UNWIND_INFO v1 sizes.
            c_info, c_path, c_pe = results["compact_packed"]
            c_raw = c_path.read_bytes()
            bmeta_sec = next(s for s in c_pe["secs"] if s.name == ".bmeta")
            self.assertEqual(bmeta_sec.vsize, fpl.BMETA_COMPACT_SIZE)
            bthnk_sec = next(s for s in c_pe["secs"] if s.name == ".bthnk")
            self.assertEqual(bthnk_sec.vsize, 103 + 108 + 120 + 2 * 10)
            # First compact stub must decode to flex_nb_a RVA.
            stub0_off = bthnk_sec.rptr + 103 + 108 + 120
            self.assertEqual(c_raw[stub0_off], 0x68)
            delta32 = struct.unpack_from("<i", c_raw, stub0_off + 1)[0]
            self.assertEqual(bthnk_sec.va + delta32, c_info["btext_rva"])

    def test_nrdt_safe_trailing_zero_trim(self) -> None:
        if not REAL_NTOSKRNL.is_file():
            self.skipTest(f"{REAL_NTOSKRNL} not present")
        with tempfile.TemporaryDirectory() as td:
            raw_p = pathlib.Path(td) / "raw.bin"
            trim_p = pathlib.Path(td) / "trim.bin"
            n1, s1 = bfk.emit_nrdt_bundle(
                REAL_NTOSKRNL, raw_p, bfk.DEFAULT_BASE,
                sections=bfk.FULL_BOOT_RDATA_SECTIONS, include_pe_header=True,
                trim_trailing_zeros=False,
            )
            n2, s2 = bfk.emit_nrdt_bundle(
                REAL_NTOSKRNL, trim_p, bfk.DEFAULT_BASE,
                sections=bfk.FULL_BOOT_RDATA_SECTIONS, include_pe_header=True,
                trim_trailing_zeros=True,
            )
            self.assertEqual(n1, n2)
            self.assertLessEqual(s2, s1)
            blob = trim_p.read_bytes()
            magic, count = struct.unpack_from("<II", blob, 0)
            self.assertEqual(magic, 0x5444524E)
            self.assertEqual(count, n2)

    def test_ir_blob_hardlink_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache = pathlib.Path(td) / "cache"
            d1 = cache / "k1"
            d2 = cache / "k2"
            d1.mkdir(parents=True)
            d2.mkdir(parents=True)
            payload = b"define void @f() { ret void }\n"
            import hashlib
            h = hashlib.sha256(payload).hexdigest()
            f1 = d1 / "a.ll"
            f2 = d2 / "b.ll"
            f1.write_bytes(payload)
            f2.write_bytes(payload)
            bbe._dedup_cache_file(f1, h, cache)
            bbe._dedup_cache_file(f2, h, cache)
            self.assertEqual(f1.stat().st_ino, f2.stat().st_ino)
            man_p = d1 / "manifest.json"
            import json
            man_p.write_text(json.dumps({
                "version": "v_test",
                "kept_files": [{"name": "a.ll", "size": len(payload), "sha256": h}],
            }))
            loaded = bbe._load_ir_cache_manifest(man_p, d1, "v_test")
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded[0], [f1])

    def test_real_ntoskrnl_clang_lld_roundtrip(self) -> None:
        if not REAL_NTOSKRNL.is_file():
            self.skipTest(f"{REAL_NTOSKRNL} not present")
        if not (nt.find_clang() and nt.find_lld_link() and nt.find_llvm_readobj()):
            self.skipTest("clang/lld-link/llvm-readobj unavailable")
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            manifest = td_p / "fear_native_manifest.tsv"
            nt_raw = REAL_NTOSKRNL.read_bytes()
            nt_pe = fpl.parse_pe(nt_raw)
            nt_exports = fpl.parse_pe_exports(nt_raw, nt_pe)
            # Pick a clean leaf export whose first 5 bytes have no reloc or DVRT overlap.
            rel_bytes: set[int] = set()
            for rva, rt in fpl.parse_pe_relocs(nt_raw, nt_pe):
                rel_bytes.update(range(rva, rva + (8 if rt == 10 else 4)))
            dvrt_bytes = fpl.parse_pe_dvrt_bytes(nt_raw, nt_pe)
            picked_rva = None
            picked_name = None
            for nm in ("RtlCopyMemory", "KeGetCurrentIrql", "RtlComputeCrc32", "RtlUpperChar"):
                rva = nt_exports.get(nm)
                if rva and not any(b in rel_bytes or b in dvrt_bytes for b in range(rva, rva + 5)):
                    picked_rva, picked_name = rva, nm
                    break
            self.assertIsNotNone(picked_rva)
            assert picked_rva is not None and picked_name is not None
            extra_c = td_p / "stub_fn.c"
            extra_c.write_text(f"unsigned long long flex_nb_test(void) {{ return 0ULL; }}\n")
            manifest.write_text(
                "rva\tsize\tname\texport_sym\tnative_sym\tsafe\treason\n"
                f"0x{picked_rva:x}\t16\t{picked_name}\tflex_nb_test\tflex_nb_test\t1\t\n"
            )
            pay_dll, _, _ = fpl.build_payload_dll(
                flex_native_dir=None,
                rt_dir=fpl.DEFAULT_RT_DIR,
                extra_c_sources=[extra_c],
                export_syms=["flex_nb_test"],
                build_dir=td_p / "build",
                cache_dir=td_p / "cache",
                opt="s",
                flex_opt="z",
                workers=2,
            )
            entries = fpl.parse_native_manifest(manifest)
            out_unpacked = td_p / "unpacked.exe"
            out_compact = td_p / "compact.exe"
            info_u = fpl.merge_pe_dropin(
                base_ntoskrnl=REAL_NTOSKRNL,
                payload_dll=pay_dll,
                selected_entries=entries,
                out_path=out_unpacked,
                bpdata_option2=True,
                ltcg_preserve_regs=True,
                bthnk_mode="inline",
                pack_bthnk=False,
            )
            info_c = fpl.merge_pe_dropin(
                base_ntoskrnl=REAL_NTOSKRNL,
                payload_dll=pay_dll,
                selected_entries=entries,
                out_path=out_compact,
                bpdata_option2=True,
                ltcg_preserve_regs=True,
                bthnk_mode="compact",
                pack_bthnk=True,
            )
            fpl.validate_dropin_pe(out_unpacked, info_u, base_ntoskrnl=REAL_NTOSKRNL)
            fpl.validate_dropin_pe(out_compact, info_c, base_ntoskrnl=REAL_NTOSKRNL)
            self.assertTrue(info_c["bthnk_packed_in_btext_gap"])
            self.assertLess(info_c["size_of_image"], info_u["size_of_image"])

    def test_north_blood_gen_chd_matches_346ad0c_and_roundtrips(self) -> None:
        ref = subprocess.run(
            ["git", "show", "346ad0c:blood/rt/gen_export_index.h"],
            cwd=SCRIPTS_DIR.parent,
            capture_output=True,
            text=True,
        )
        if ref.returncode != 0:
            self.skipTest("reference commit 346ad0c unavailable")
        import re
        pool_m = re.search(r"static const char g_north_export_names\[\d+\] =\n(.*?);", ref.stdout, re.S)
        idx_m = re.search(r"static const NorthExportEntry g_north_export_index\[\d+\] = \{(.*?)\};", ref.stdout, re.S)
        self.assertIsNotNone(pool_m)
        self.assertIsNotNone(idx_m)
        assert pool_m is not None and idx_m is not None
        pool_bytes = "".join(re.findall(r'"([^"]*)"', pool_m.group(1))).replace("\\0", "\0").encode("ascii")
        sub_by_name = dict(nbg.SUBSYSTEMS)
        records: list[tuple[str, int, str, int, int]] = []
        for off_s, sid_s, sub_s, th_s in re.findall(
            r"\{\s*(\d+)u,\s*(NORTH_SYSCALL_NONE|0x[0-9a-fA-F]+u),\s*NORTH_SUBSYS_([A-Z]+),\s*(\d+)u\s*\}",
            idx_m.group(1),
        ):
            off = int(off_s)
            end = pool_bytes.index(b"\0", off)
            nm = pool_bytes[off:end].decode("ascii")
            sid = 0xFFFF if sid_s == "NORTH_SYSCALL_NONE" else int(sid_s[:-1], 16)
            th = int(th_s)
            self.assertIn(sub_s, sub_by_name)
            records.append((nm, sid, sub_s, th & 0x7F, (th >> 7) & 1))
        self.assertEqual(len(records), 3361)

        counts = {
            "total": len(records),
            "hal_forwarded": sum(r[4] for r in records),
            "dupes": 0,
            "compiled_c_thunk": sum(1 for r in records if r[3] == 3),
            "blood_hand_written": sum(1 for r in records if r[3] == 2),
            "zw_syscall_bridge": sum(1 for r in records if r[3] == 1),
            "pending_body": sum(1 for r in records if r[3] == 0),
            "any_implemented": sum(1 for r in records if r[3] != 0),
            "coverage_pct": 100.0 * sum(1 for r in records if r[3] != 0) / len(records),
        }
        hdr1 = nbg.generate_c_header(records, counts)
        hdr2 = nbg.generate_c_header(records, counts)
        self.assertEqual(hdr1, hdr2)
        self.assertIn("_Static_assert(sizeof(NorthExportEntry) == 8u", hdr1)
        self.assertIn("g_north_export_names[78158]", hdr1)
        self.assertIn("g_north_export_disp[1024]", hdr1)
        self.assertIn("g_north_export_hash[4096]", hdr1)

        # Verify bit-exact parity of generated tables against 346ad0c snapshot!
        def _extract_array_nums(txt: str, name: str) -> list[int]:
            m = re.search(rf"static const \w+ {name}\[\d+\] = \{{(.*?)\}};", txt, re.S)
            assert m is not None
            return [int(t[:-1], 0) for t in re.findall(r"(?:0x[0-9a-fA-F]+|\d+)u", m.group(1))]

        self.assertEqual(_extract_array_nums(hdr1, "g_north_export_disp"), _extract_array_nums(ref.stdout, "g_north_export_disp"))
        self.assertEqual(_extract_array_nums(hdr1, "g_north_export_hash"), _extract_array_nums(ref.stdout, "g_north_export_hash"))

        # Compile & execute with host clang to prove 3,361/3,361 hits + edge misses + 0 warnings.
        clang = nt.find_clang()
        if clang:
            with tempfile.TemporaryDirectory() as td:
                td_p = pathlib.Path(td)
                hdr_p = td_p / "gen_export_index.h"
                hdr_p.write_text(hdr1, encoding="utf-8")
                c_p = td_p / "chk.c"
                c_p.write_text(
                    '#include <stdio.h>\n#include "gen_export_index.h"\n'
                    'int main(void) {\n'
                    '  if (north_find_export(NULL) != -1) return 1;\n'
                    '  if (north_find_export("") != -1) return 2;\n'
                    '  if (north_find_export("NoSuchNtExportXYZ") != -1) return 3;\n'
                    '  if (north_find_export("alpcCreateSecurityContext") != -1) return 4;\n'
                    '  for (int i = 0; i < (int)NORTH_EXPORT_COUNT; i++) {\n'
                    '    const char *nm = north_export_name(i);\n'
                    '    if (north_find_export(nm) != i) { fprintf(stderr, "FAIL %d %s\\n", i, nm); return 5; }\n'
                    '  }\n'
                    '  return 0;\n}\n',
                    encoding="utf-8",
                )
                exe_p = td_p / "chk"
                subprocess.run([str(clang), "-O2", "-Wall", "-Wextra", "-Werror", f"-I{td_p}", str(c_p), "-o", str(exe_p)], check=True)
                subprocess.run([str(exe_p)], check=True)

    def test_inline_native_hal_ops_and_strip_fn_names(self) -> None:
        ir_src = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            "declare i64 @flex_native_image_base() nounwind\n"
            "declare i64 @flex_native_frame_top(ptr, i64) nounwind\n"
            "declare i64 @flex_native_load_u64(i64) nounwind\n"
            "declare void @flex_native_store_u32(i64, i32) nounwind\n"
            "declare void @hal_flex_mfence() nounwind\n"
            "define i64 @f(ptr %p, i64 %n) {\n"
            "  %b = call i64 @flex_native_image_base()\n"
            "  %s = call i64 @flex_native_frame_top(ptr %p, i64 %n)\n"
            "  %v = call i64 @flex_native_load_u64(i64 %s)\n"
            "  call void @flex_native_store_u32(i64 %s, i32 7)\n"
            "  call void @hal_flex_mfence()\n"
            "  %r = add i64 %b, %v\n"
            "  ret i64 %r\n"
            "}\n"
        )
        inlined, n_rep = fpl._inline_native_hal_ops(ir_src)
        self.assertEqual(n_rep, 5)
        self.assertIn("@g_flex_image_base = external global i64", inlined)
        self.assertIn("define available_externally i64 @flex_native_load_u64(i64 %addr) alwaysinline nounwind", inlined)
        self.assertIn("load volatile i64, ptr %p, align 1", inlined)
        self.assertIn("store volatile i32 %val, ptr %p, align 1", inlined)
        self.assertIn("fence seq_cst", inlined)
        clang = nt.find_clang()
        if clang:
            with tempfile.TemporaryDirectory() as td:
                ll_p = pathlib.Path(td) / "inl.ll"
                obj_p = pathlib.Path(td) / "inl.obj"
                ll_p.write_text(inlined, encoding="utf-8")
                subprocess.run(
                    [str(clang), f"--target={fpl.TARGET_TRIPLE}", "-O2", "-mno-sse", "-mno-avx", "-c", str(ll_p), "-o", str(obj_p)],
                    check=True,
                )
                objdump = nt.find_llvm_objdump()
                if objdump:
                    dis = subprocess.check_output([str(objdump), "-d", "--no-show-raw-insn", str(obj_p)], text=True)
                    self.assertNotIn("callq", dis)
                    self.assertTrue("mfence" in dis or "lock\n" in dis or "lock " in dis, dis)

        entry_ir = (
            'source_filename = "entry"\n'
            '@.fn_abc = private unnamed_addr constant [12 x i8] c"ExampleName\\00", align 1\n'
            'define i32 @main() { ret i32 0 }\n'
        )
        folded, n_c = bbe.extract_entry_consts_text(entry_ir, fpl.TARGET_TRIPLE, strip_fn_names=True)
        self.assertEqual(n_c, 1)
        self.assertIn("@.fn_abc = hidden alias i8, ptr @.fn_empty", folded)
        self.assertNotIn("ExampleName", folded)

    def test_cli_help_compatibility(self) -> None:
        checks = {
            "flex_pe_link.py": [
                "--base-ntoskrnl", "--flex-native-dir", "--bpdata-option2", "--ltcg-preserve-regs",
                "--link-all-safe", "--blood-range", "--bthnk-mode", "--no-icf-thunks",
                "--no-pack-bthnk", "--size-opt", "--no-force-boot-export",
            ],
            "build_flex_kernel.py": [
                "--profile", "--rdata-tier", "--skip-flex-export", "--size-opt", "--strip-nrdt-zeros",
            ],
            "build_blood_efi.py": [
                "--flex-kernel-dir", "--fast", "--size-opt", "--opt", "--flex-opt", "--full-disasm",
            ],
        }
        for script, flags in checks.items():
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / script), "--help"],
                capture_output=True, text=True, check=True,
            )
            for flag in flags:
                self.assertIn(flag, proc.stdout, f"{script} missing CLI flag {flag}")

    def test_mitigate_sm_phi_explosion(self) -> None:
        allocas = "\n".join(f"  %s{i} = alloca i64, align 8" for i in range(42))
        cases = "\n".join(f"    i64 {i}, label %b{i}" for i in range(18))
        ir = (
            "define internal i64 @sm(ptr %mem) {\n"
            "entry:\n"
            f"{allocas}\n"
            "  store i64 0, ptr %s0, align 8\n"
            "  store i64 1, ptr %s1, align 8\n"
            "  call void @escape(ptr %s1)\n"
            "  %v = load i64, ptr %s0, align 8\n"
            "  %w = load i64, ptr %s1, align 8\n"
            "  switch i64 %v, label %def [\n"
            f"{cases}\n"
            "  ]\n"
            "def:\n"
            "  ret i64 %w\n"
            "}\n"
            "define internal i64 @normal(i64 %x) {\n"
            "  %a = alloca i64, align 8\n"
            "  store i64 %x, ptr %a, align 8\n"
            "  %r = load i64, ptr %a, align 8\n"
            "  ret i64 %r\n"
            "}\n"
        )
        out, n = fpl._mitigate_sm_phi_explosion(ir)
        self.assertEqual(n, 1)
        self.assertIn("store volatile i64 0, ptr %s0, align 8", out)
        self.assertIn("%v = load volatile i64, ptr %s0, align 8", out)
        # Escaped slot %s1 and @normal must stay non-volatile.
        self.assertIn("store i64 1, ptr %s1, align 8", out)
        self.assertIn("%w = load i64, ptr %s1, align 8", out)
        self.assertIn("store i64 %x, ptr %a, align 8", out)
        self.assertIn("%r = load i64, ptr %a, align 8", out)

    def test_inline_mem_kernel_init(self) -> None:
        ir_def = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            "define internal fastcc void @blood$fear_out_fear_out.Mem.kernel_init$deadbeef("
            "ptr noalias nonnull sret(%S) align 8 dereferenceable(280) %__sret, "
            "i64 noundef %arg_0, i64 noundef %arg_1, i64 noundef %arg_2) inlinehint #0 {\n"
            "  %slot_0 = alloca i64, align 8\n"
            "  %slot_1 = alloca i64, align 8\n"
            "  %slot_2 = alloca i64, align 8\n"
            "  %areg_22 = getelementptr inbounds i8, ptr %__sret, i64 0\n"
            "  store i64 %arg_0, ptr %slot_0, align 8\n"
            "  store i64 %arg_1, ptr %slot_1, align 8\n"
            "  store i64 %arg_2, ptr %slot_2, align 8\n"
            "  %r_19 = load i64, ptr %slot_0, align 8\n"
            "  %r_20 = load i64, ptr %slot_2, align 8\n"
            "  %r_21 = load i64, ptr %slot_1, align 8\n"
            "  %msf_2 = getelementptr inbounds i8, ptr %areg_22, i64 136\n"
            "  store i64 %r_19, ptr %msf_2, align 8\n"
            "  %msf_6 = getelementptr inbounds i8, ptr %areg_22, i64 152\n"
            "  store i64 %r_20, ptr %msf_6, align 8\n"
            "  %msf_7 = getelementptr inbounds i8, ptr %areg_22, i64 160\n"
            "  store i64 %r_21, ptr %msf_7, align 8\n"
            "  %msf_16 = getelementptr inbounds i8, ptr %areg_22, i64 232\n"
            "  store i64 8064, ptr %msf_16, align 8\n"
            "  ret void\n"
            "}\n"
        )
        spec = fpl._extract_mem_kernel_init_spec(ir_def)
        self.assertIsNotNone(spec)
        assert spec is not None
        self.assertEqual(spec[1], 280)
        out_def, n_def = fpl._inline_mem_kernel_init(ir_def, spec)
        self.assertEqual(n_def, 1)
        self.assertIn("alwaysinline nounwind", out_def)
        self.assertIn("llvm.memset.p0.i64(ptr align 8 %__sret, i8 0, i64 280, i1 false)", out_def)
        self.assertIn("store i64 8064, ptr %p3, align 8", out_def)

        ir_decl = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            "declare hidden fastcc void @blood$fear_out_fear_out.Mem.kernel_init$deadbeef("
            "ptr noalias nonnull sret(%S) align 8 dereferenceable(280), i64, i64, i64) #0\n"
        )
        out_decl, n_decl = fpl._inline_mem_kernel_init(ir_decl, spec)
        self.assertEqual(n_decl, 1)
        self.assertIn("define available_externally fastcc void", out_decl)
        self.assertIn("alwaysinline nounwind", out_decl)

    def test_neutralize_dead_cs_save_and_cr8(self) -> None:
        ir = (
            "  call void @__blood_export_enter(ptr %xframe, ptr inttoptr (i64 2 to ptr), i64 0)\n"
            "  store volatile i64 0, ptr %cs_save, align 8\n"
            "  store volatile i64 %css_cur, ptr %cs_save, align 8\n"
            "  %csr_sv_n = load volatile i64, ptr %cs_save, align 8\n"
            "declare i64 @hal_flex_read_cr8() nounwind\n"
        )
        out = fpl._neutralize_native_blood_tls(ir)
        self.assertNotIn("__blood_export_enter", out)
        self.assertNotIn("store volatile", out)
        self.assertNotIn("load volatile", out)
        self.assertIn("store i64 0, ptr %cs_save, align 8", out)
        self.assertIn("store i64 %css_cur, ptr %cs_save, align 8", out)
        self.assertIn("%csr_sv_n = load i64, ptr %cs_save, align 8", out)
        out_inl, cnt = fpl._inline_native_hal_ops(out)
        self.assertEqual(cnt, 1)
        self.assertIn("mov %cr8, $0", out_inl)

    def test_inline_fear_alu_ops_compile(self) -> None:
        ir = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_ne$dead01(i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_select$dead02(i64 noundef, i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_sext$dead03(i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_shl_w$dead04(i64 noundef, i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_mulhi_u$dead05(i64 noundef, i64 noundef) nofree nosync memory(argmem: read) willreturn mustprogress #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_add_carry$dead06(i64 noundef, i64 noundef, i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_sub_borrow$dead07(i64 noundef, i64 noundef, i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_ctz$dead08(i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_clz$dead09(i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_mulhi_s$dead10(i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_mulhi_u_w$dead11(i64 noundef, i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_mulhi_s_w$dead12(i64 noundef, i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_sar_w$dead13(i64 noundef, i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_rol$dead14(i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_ror$dead15(i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_rol_w$dead16(i64 noundef, i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_ror_w$dead17(i64 noundef, i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_add_overflow$dead18(i64 noundef, i64 noundef, i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_sub_overflow$dead19(i64 noundef, i64 noundef, i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_div_u$dead20(i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_rem_u$dead21(i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_div_s$dead22(i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_rem_s$dead23(i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_bswap$dead24(i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_popcnt$dead25(i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_parity$dead26(i64 noundef) #0\n"
            "define i64 @t(i64 %a, i64 %b) {\n"
            "  %1 = call fastcc i64 @blood$fear_out_fear_out.fear_ne$dead01(i64 %a, i64 %b)\n"
            "  %2 = call fastcc i64 @blood$fear_out_fear_out.fear_select$dead02(i64 %1, i64 %a, i64 %b)\n"
            "  %3 = call fastcc i64 @blood$fear_out_fear_out.fear_sext$dead03(i64 %2, i64 32)\n"
            "  %4 = call fastcc i64 @blood$fear_out_fear_out.fear_shl_w$dead04(i64 %3, i64 3, i64 32)\n"
            "  %5 = call fastcc i64 @blood$fear_out_fear_out.fear_mulhi_u$dead05(i64 %4, i64 %b)\n"
            "  %6 = call fastcc i64 @blood$fear_out_fear_out.fear_add_carry$dead06(i64 %5, i64 %b, i64 1, i64 64)\n"
            "  %7 = call fastcc i64 @blood$fear_out_fear_out.fear_sub_borrow$dead07(i64 %5, i64 %b, i64 %6, i64 64)\n"
            "  %8 = call fastcc i64 @blood$fear_out_fear_out.fear_ctz$dead08(i64 %7, i64 64)\n"
            "  %9 = call fastcc i64 @blood$fear_out_fear_out.fear_clz$dead09(i64 %8, i64 64)\n"
            "  %10 = call fastcc i64 @blood$fear_out_fear_out.fear_mulhi_s$dead10(i64 %9, i64 %b)\n"
            "  %11 = call fastcc i64 @blood$fear_out_fear_out.fear_mulhi_u_w$dead11(i64 %10, i64 %b, i64 32)\n"
            "  %12 = call fastcc i64 @blood$fear_out_fear_out.fear_mulhi_s_w$dead12(i64 %11, i64 %b, i64 16)\n"
            "  %13 = call fastcc i64 @blood$fear_out_fear_out.fear_sar_w$dead13(i64 %12, i64 5, i64 32)\n"
            "  %14 = call fastcc i64 @blood$fear_out_fear_out.fear_rol$dead14(i64 %13, i64 7)\n"
            "  %15 = call fastcc i64 @blood$fear_out_fear_out.fear_ror$dead15(i64 %14, i64 11)\n"
            "  %16 = call fastcc i64 @blood$fear_out_fear_out.fear_rol_w$dead16(i64 %15, i64 3, i64 16)\n"
            "  %17 = call fastcc i64 @blood$fear_out_fear_out.fear_ror_w$dead17(i64 %16, i64 5, i64 32)\n"
            "  %18 = call fastcc i64 @blood$fear_out_fear_out.fear_add_overflow$dead18(i64 %17, i64 %b, i64 1, i64 32)\n"
            "  %19 = call fastcc i64 @blood$fear_out_fear_out.fear_sub_overflow$dead19(i64 %17, i64 %b, i64 %18, i64 64)\n"
            "  %20 = call fastcc i64 @blood$fear_out_fear_out.fear_div_u$dead20(i64 %19, i64 %b)\n"
            "  %21 = call fastcc i64 @blood$fear_out_fear_out.fear_rem_u$dead21(i64 %20, i64 %b)\n"
            "  %22 = call fastcc i64 @blood$fear_out_fear_out.fear_div_s$dead22(i64 %21, i64 %b)\n"
            "  %23 = call fastcc i64 @blood$fear_out_fear_out.fear_rem_s$dead23(i64 %22, i64 %b)\n"
            "  %24 = call fastcc i64 @blood$fear_out_fear_out.fear_bswap$dead24(i64 %23, i64 32)\n"
            "  %25 = call fastcc i64 @blood$fear_out_fear_out.fear_popcnt$dead25(i64 %24)\n"
            "  %26 = call fastcc i64 @blood$fear_out_fear_out.fear_parity$dead26(i64 %25)\n"
            "  ret i64 %26\n"
            "}\n"
        )
        out, cnt = fpl._inline_native_hal_ops(ir)
        self.assertEqual(cnt, 26)
        self.assertIn("mul i128", out)
        self.assertIn("declare i64 @llvm.cttz.i64(", out)
        self.assertIn("declare i64 @llvm.ctlz.i64(", out)
        self.assertIn("declare i64 @llvm.ctpop.i64(", out)
        self.assertIn("declare i64 @llvm.bswap.i64(", out)
        self.assertIn("declare i64 @llvm.fshl.i64(", out)
        self.assertIn("declare i64 @llvm.fshr.i64(", out)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "t.ll"
            obj_p = pathlib.Path(td) / "t.obj"
            ll_p.write_text(out, encoding="utf-8")
            clang = nt.require_tool("clang", nt.find_clang(), "install clang")
            subprocess.check_call([
                str(clang), f"--target={fpl.TARGET_TRIPLE}", "-ffreestanding",
                "-march=x86-64", "-mno-avx", "-mno-sse", "-mno-sse2", "-O2", "-c", str(ll_p), "-o", str(obj_p),
            ])
            self.assertTrue(obj_p.stat().st_size > 0)

    def test_inline_xmm_hi_and_rewrite_gs_and_icall_compile(self) -> None:
        ir = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_xmm_hi$aa01(ptr, i64) #0\n"
            "declare hidden fastcc i8 @blood$fear_out_fear_out.fear_set_xmm_hi$aa02(ptr, i64, i64) #0\n"
            "declare fastcc i64 @blood$fear_out_fear_out.fear_add$aa03(i64, i64)\n"
            "declare fastcc i64 @blood$fear_out_fear_out.fear_load_u64$aa04(ptr, i64)\n"
            "declare fastcc i64 @blood$fear_out_fear_out.fear_load_u8$aa05(ptr, i64)\n"
            "declare fastcc i8 @blood$fear_out_fear_out.fear_store_u8$aa06(ptr, i64, i64)\n"
            "declare fastcc i8 @blood$fear_out_fear_out.fear_store_u64$aa07(ptr, i64, i64)\n"
            "define hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_indirect_call$aa08("
            "ptr noalias nonnull align 8 dereferenceable(280) %arg_0, i64 noundef %arg_1, "
            "i64 noundef %arg_2, i64 noundef %arg_3, i64 noundef %arg_4, i64 noundef %arg_5, "
            "i64 noundef %arg_6, i64 noundef %arg_7) #0 {\n"
            "  %sp_p = getelementptr inbounds i8, ptr %arg_0, i64 136\n"
            "  %sp_v = load i64, ptr %sp_p, align 8\n"
            "  %z = icmp eq i64 %sp_v, 0\n"
            "  %lu_p = getelementptr inbounds i8, ptr %arg_0, i64 144\n"
            "  store i64 0, ptr %lu_p, align 8\n"
            "  ret i64 0\n"
            "}\n"
            "define hidden fastcc i64 @test_gs_rw(ptr %arg_0) {\n"
            "  %slot_gs = alloca i64, align 8\n"
            "  %gep_f_0 = getelementptr inbounds i8, ptr %arg_0, i64 160\n"
            "  %r_0 = load i64, ptr %gep_f_0, align 8\n"
            "  store i64 %r_0, ptr %slot_gs, align 8\n"
            "  %r_gs1 = load i64, ptr %slot_gs, align 8\n"
            "  %r_a1 = call fastcc i64 @blood$fear_out_fear_out.fear_add$aa03(i64 %r_gs1, i64 392)\n"
            "  %r_v1 = call fastcc i64 @blood$fear_out_fear_out.fear_load_u64$aa04(ptr %arg_0, i64 %r_a1)\n"
            "  %r_a2 = call fastcc i64 @blood$fear_out_fear_out.fear_add$aa03(i64 2142, i64 %r_gs1)\n"
            "  %r_v2 = call fastcc i64 @blood$fear_out_fear_out.fear_load_u8$aa05(ptr %arg_0, i64 %r_a2)\n"
            "  %r_s1 = call fastcc i8 @blood$fear_out_fear_out.fear_store_u8$aa06(ptr %arg_0, i64 %r_a2, i64 %r_v2)\n"
            "  %r_v3 = call fastcc i64 @blood$fear_out_fear_out.fear_load_u64$aa04(ptr %arg_0, i64 %r_gs1)\n"
            "  %r_s2 = call fastcc i8 @blood$fear_out_fear_out.fear_store_u64$aa07(ptr %arg_0, i64 %r_gs1, i64 %r_v3)\n"
            "  %xh = call fastcc i64 @blood$fear_out_fear_out.fear_xmm_hi$aa01(ptr %arg_0, i64 0)\n"
            "  %xs = call fastcc i8 @blood$fear_out_fear_out.fear_set_xmm_hi$aa02(ptr %arg_0, i64 1, i64 %xh)\n"
            "  %sum = add i64 %r_v1, %xh\n"
            "  ret i64 %sum\n"
            "}\n"
            "define hidden fastcc i64 @test_gs_bare_only(ptr %arg_0) {\n"
            "  %slot_gs = alloca i64, align 8\n"
            "  %gep_f_0 = getelementptr inbounds i8, ptr %arg_0, i64 160\n"
            "  %r_0 = load i64, ptr %gep_f_0, align 8\n"
            "  store i64 %r_0, ptr %slot_gs, align 8\n"
            "  %r_gs1 = load i64, ptr %slot_gs, align 8\n"
            "  %r_v0 = call fastcc i64 @blood$fear_out_fear_out.fear_load_u64$aa04(ptr %arg_0, i64 %r_gs1)\n"
            "  ret i64 %r_v0\n"
            "}\n"
        )
        out, n_inl = fpl._inline_native_hal_ops(ir)
        self.assertEqual(n_inl, 2)
        out, n_gs = fpl._rewrite_gs_loads(out, gs_off=160)
        self.assertEqual(n_gs, 6)
        self.assertIn('movq %gs:($1), $0', out)
        self.assertIn('movb %gs:($1), $0', out)
        self.assertIn('movb $1, %gs:($0)', out)
        self.assertIn('movq $1, %gs:($0)', out)
        out, n_ic = fpl._rewrite_fear_indirect_call(out)
        self.assertEqual(n_ic, 1)
        self.assertIn("@flex_native_call_x64_sp(", out)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "v13.ll"
            obj_p = pathlib.Path(td) / "v13.obj"
            ll_p.write_text(out, encoding="utf-8")
            clang = nt.require_tool("clang", nt.find_clang(), "install clang")
            subprocess.check_call([
                str(clang), f"--target={fpl.TARGET_TRIPLE}", "-ffreestanding",
                "-march=x86-64", "-mno-avx", "-mno-sse", "-mno-sse2", "-O2", "-c", str(ll_p), "-o", str(obj_p),
            ])
            self.assertTrue(obj_p.stat().st_size > 0)

    def test_v14_size_and_dispatch_passes(self) -> None:
        ir = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            "declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg)\n"
            "declare i64 @flex_native_frame_top(ptr, i64)\n"
            "define available_externally fastcc i8 @blood$fear_out_fear_out.fear_record_halt$bb01(ptr %m, i64 %va, ptr %msg) inlinehint #0 {\n"
            "  ret i8 1\n"
            "}\n"
            "define hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_dispatch$bb02("
            "ptr noalias nonnull align 8 dereferenceable(280) %arg_0, i64 noundef %arg_1, "
            "i64 noundef %arg_2, i64 noundef %arg_3, i64 noundef %arg_4, i64 noundef %arg_5, "
            "i64 noundef %arg_6, i64 noundef %arg_7) align 64 #0 {\n"
            "  ret i64 0\n"
            "}\n"
            "define hidden fastcc noundef i64 @blood$fear_out_fear_out.flex_nb_dead$bb03(i64 %a0) align 64 #0 {\n"
            "entry_alloca:\n"
            "  %slot_8 = alloca [32 x i64], align 8\n"
            "  %areg_2 = alloca [32 x i64], align 8\n"
            "  br label %arr_pre_0\n"
            "arr_pre_0:\n"
            "  br label %arr_hdr_0\n"
            "arr_hdr_0:\n"
            "  %ari_0 = phi i64 [ 0, %arr_pre_0 ], [ %arn_0, %arr_latch_0 ]\n"
            "  %arc_0 = icmp ult i64 %ari_0, 32\n"
            "  br i1 %arc_0, label %arr_body_0, label %arr_done_0\n"
            "arr_body_0:\n"
            "  %arp_0 = getelementptr inbounds [32 x i64], ptr %areg_2, i64 0, i64 %ari_0\n"
            "  store i64 0, ptr %arp_0, align 8\n"
            "  br label %arr_latch_0\n"
            "arr_latch_0:\n"
            "  %arn_0 = add nuw i64 %ari_0, 1\n"
            "  br label %arr_hdr_0\n"
            "arr_done_0:\n"
            "  call void @llvm.memcpy.p0.p0.i64(ptr nonnull align 8 %slot_8, ptr nonnull align 8 %areg_2, i64 256, i1 false)\n"
            "  %sp = call i64 @flex_native_frame_top(ptr %slot_8, i64 32)\n"
            "  ret i64 %sp\n"
            "}\n"
        )
        out, n_halt = fpl._inline_fear_record_halt(ir)
        self.assertEqual(n_halt, 1)
        out, n_disp = fpl._rewrite_fear_dispatch(out, sp_off=136)
        self.assertEqual(n_disp, 1)
        out, n_kf = fpl._elide_kframe_zero_init(out)
        self.assertEqual(n_kf, 1)
        self.assertNotIn("arr_done_0:)", out)
        self.assertIn("br label %arr_done_0", out)
        self.assertNotIn("llvm.memcpy.p0.p0.i64(ptr nonnull align 8 %slot_8", out)
        out, n_al = fpl._drop_align64(out + '\nattributes #0 = { nounwind uwtable "frame-pointer"="non-leaf" }\n')
        self.assertGreaterEqual(n_al, 2)
        self.assertIn("align 1 #0", out)
        self.assertIn("minsize optsize nounwind", out)
        self.assertIn('"frame-pointer"="none"', out)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "v14.ll"
            obj_p = pathlib.Path(td) / "v14.obj"
            ll_p.write_text(out, encoding="utf-8")
            clang = nt.require_tool("clang", nt.find_clang(), "install clang")
            subprocess.check_call([
                str(clang), f"--target={fpl.TARGET_TRIPLE}", "-ffreestanding",
                "-march=x86-64", "-mno-avx", "-mno-sse", "-mno-sse2", "-Oz", "-c", str(ll_p), "-o", str(obj_p),
            ])
            self.assertTrue(obj_p.stat().st_size > 0)

    def test_v15_mem64_gs_xmm_icall_passes(self) -> None:
        ir = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            "declare i64 @flex_native_gs_load_u64(i64)\n"
            "declare void @flex_native_gs_store_u8(i64, i8)\n"
            "declare i64 @flex_native_buf_ptr(ptr, i64)\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_gs_load_u64$cc01(i64 noundef) #0\n"
            "declare hidden fastcc i8 @blood$fear_out_fear_out.fear_gs_store_u8$cc02(i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_xmm_get$cc03(ptr noalias nonnull readonly align 8 dereferenceable(64), i64 noundef) #0\n"
            "declare hidden fastcc i8 @blood$fear_out_fear_out.fear_xmm_set$cc04(ptr noalias nonnull align 8 dereferenceable(64), i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_xmm_hi$cc05(ptr noalias nonnull readonly align 8 dereferenceable(64), i64 noundef) #0\n"
            "declare hidden fastcc i8 @blood$fear_out_fear_out.fear_set_xmm_hi$cc06(ptr noalias nonnull align 8 dereferenceable(64), i64 noundef, i64 noundef) #0\n"
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_indirect_call$cc07(ptr noalias nonnull align 8 dereferenceable(64), i64 noundef, i64 noundef, i64 noundef, i64 noundef, i64 noundef, i64 noundef, i64 noundef) #0\n"
            "define available_externally fastcc void @blood$fear_out_fear_out.Mem.kernel_init$cc08(ptr noalias nonnull sret(%S_mem) align 8 dereferenceable(64) %__sret, i64 noundef %arg_0, i64 noundef %arg_1, i64 noundef %arg_2) inlinehint #0 {\n"
            "entry_alloca:\n"
            "  %areg_8 = getelementptr inbounds i8, ptr %__sret, i64 0\n"
            "  store i64 %arg_0, ptr %areg_8, align 8\n"
            "  %msf_1 = getelementptr inbounds i8, ptr %areg_8, i64 8\n"
            "  store i64 %arg_1, ptr %msf_1, align 8\n"
            "  %msf_7 = getelementptr inbounds i8, ptr %areg_8, i64 56\n"
            "  store i64 %arg_2, ptr %msf_7, align 8\n"
            "  ret void\n"
            "}\n"
            "define available_externally fastcc noundef i64 @blood$fear_out_fear_out.fear_dispatch$cc09(ptr noalias nonnull align 8 dereferenceable(64) %arg_0, i64 noundef %arg_1, i64 noundef %arg_2, i64 noundef %arg_3, i64 noundef %arg_4, i64 noundef %arg_5, i64 noundef %arg_6, i64 noundef %arg_7) inlinehint #0 {\n"
            "  ret i64 0\n"
            "}\n"
        )
        spec = fpl._extract_mem_kernel_init_spec(ir)
        self.assertEqual(spec, ("blood$fear_out_fear_out.Mem.kernel_init$cc08", 64, [(0, "%arg_0"), (8, "%arg_1"), (56, "%arg_2")]))
        out, n_inl = fpl._inline_native_hal_ops(ir, legacy_xmm_hi=False, xmm0_off=48, xmm_ptr_off=56)
        self.assertEqual(n_inl, 9)
        self.assertIn("movq %gs:($1), $0", out)
        self.assertIn("movb $1, %gs:($0)", out)
        self.assertIn("getelementptr inbounds i8, ptr %mem, i64 56", out)
        self.assertNotIn("getelementptr inbounds [16 x i64]", out)
        out, n_ic = fpl._rewrite_fear_indirect_call(out, mem_sz=64, sp_off=0, has_last_unknown=False, inline_decls=True)
        self.assertEqual(n_ic, 1)
        out, n_dp = fpl._rewrite_fear_dispatch(out, sp_off=0, lu_off=None, mem_sz=64)
        self.assertEqual(n_dp, 1)
        self.assertIn("dereferenceable(64)", out)
        out, n_mi = fpl._inline_mem_kernel_init(out, spec)
        self.assertEqual(n_mi, 1)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "v15.ll"
            obj_p = pathlib.Path(td) / "v15.obj"
            ll_p.write_text(out, encoding="utf-8")
            clang = nt.require_tool("clang", nt.find_clang(), "install clang")
            subprocess.check_call([
                str(clang), f"--target={fpl.TARGET_TRIPLE}", "-ffreestanding",
                "-march=x86-64", "-mno-avx", "-mno-sse", "-mno-sse2", "-Oz", "-c", str(ll_p), "-o", str(obj_p),
            ])
            self.assertTrue(obj_p.stat().st_size > 0)

    def test_v16_devirtualize_pc_switch(self) -> None:
        ir = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            "define hidden fastcc i64 @test_sm(i64 %x) {\n"
            "entry_alloca:\n"
            "  %slot_pc = alloca i64, align 8\n"
            "  %slot_scr = alloca i64, align 8\n"
            "  store i64 0, ptr %slot_pc, align 8\n"
            "  br label %bb_0\n"
            "bb_0:\n"
            "  br i1 true, label %bb_1, label %bb_9\n"
            "bb_1:\n"
            "  %r_1 = load i64, ptr %slot_pc, align 8\n"
            "  store i64 %r_1, ptr %slot_scr, align 8\n"
            "  %r_2 = load i64, ptr %slot_scr, align 8\n"
            "  switch i64 %r_2, label %bb_7 [\n"
            "    i64 0, label %bb_2\n"
            "    i64 1, label %bb_3\n"
            "    i64 2, label %bb_4\n"
            "    i64 3, label %bb_5\n"
            "  ]\n"
            "bb_2:\n"
            "  %t0 = icmp eq i64 %x, 0\n"
            "  br i1 %t0, label %bb_20, label %bb_21\n"
            "bb_20:\n"
            "  store i64 1, ptr %slot_pc, align 8\n"
            "  %u0 = select i1 true, i8 0, i8 0\n"
            "  br label %bb_8\n"
            "bb_21:\n"
            "  store i64 2, ptr %slot_pc, align 8\n"
            "  br label %bb_8\n"
            "bb_3:\n"
            "  store i64 3, ptr %slot_pc, align 8\n"
            "  br label %bb_8\n"
            "bb_4:\n"
            "  ret i64 42\n"
            "bb_5:\n"
            "  ret i64 7\n"
            "bb_7:\n"
            "  ret i64 0\n"
            "bb_8:\n"
            "  %u1 = select i1 true, i8 0, i8 0\n"
            "  br label %bb_0\n"
            "bb_9:\n"
            "  ret i64 0\n"
            "}\n"
        )
        out, nf, ne = fpl._devirtualize_pc_switch(ir)
        self.assertEqual(nf, 1)
        self.assertEqual(ne, 4)
        self.assertNotIn("switch i64", out)
        self.assertIn("br label %bb_3", out)
        self.assertIn("br label %bb_4", out)
        self.assertIn("br label %bb_5", out)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "v16.ll"
            obj_p = pathlib.Path(td) / "v16.obj"
            ll_p.write_text(out, encoding="utf-8")
            clang = nt.require_tool("clang", nt.find_clang(), "install clang")
            subprocess.check_call([
                str(clang), f"--target={fpl.TARGET_TRIPLE}", "-ffreestanding",
                "-march=x86-64", "-mno-avx", "-mno-sse", "-mno-sse2", "-Oz", "-c", str(ll_p), "-o", str(obj_p),
            ])
            self.assertTrue(obj_p.stat().st_size > 0)

    def test_46char_truncation_lkf_and_direct_enter(self) -> None:
        long_nm = "f_SeQuerySecurityAttributesTokenAccessInformation"  # 49 chars
        trunc_nm = long_nm[:46]
        self.assertEqual(len(trunc_nm), 46)
        col_a = "f_SeMarkLogonSessionForTerminationNotification"  # 46 chars
        col_b = "f_SeMarkLogonSessionForTerminationNotificationEx"  # 48 chars
        ir = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            f"define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.{trunc_nm}$deadbeef(ptr %arg_0, i64 %a1, i64 %a2, i64 %a3, i64 %a4) {{\n"
            "entry_alloca:\n"
            "  %slot = alloca i64, align 8\n"
            "  ret i64 0\n"
            "}\n"
            f"define hidden fastcc noundef i64 @blood$fear_out_fear_out.{trunc_nm}$cafebabe(ptr %arg_0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6) {{\n"
            "  ret i64 1\n"
            "}\n"
            f"define hidden fastcc noundef i64 @blood$fear_out_fear_out.{col_a}$11111111(ptr %arg_0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6) {{\n"
            "  ret i64 2\n"
            "}\n"
        )
        out_lkf, n_lkf = fpl._inject_local_kframe(ir, {long_nm: 2080})
        self.assertEqual(n_lkf, 1)
        self.assertIn("call flex_lkf_enter", out_lkf)
        out_lkf_nosargs, n_lkf_ns = fpl._inject_local_kframe(ir, {long_nm: 2080}, sargs_keys=set())
        self.assertEqual(n_lkf_ns, 1)
        self.assertNotIn("flex_lkf_enter", out_lkf_nosargs)
        self.assertIn("alloca [2128 x i8]", out_lkf_nosargs)
        out_de, aliases = fpl._inject_direct_enter_aliases(
            ir,
            {
                long_nm: [(0x39FE00, 1)],
                col_a: [(0xAAAA00, 1)],
                col_b: [(0xBBBB00, 1)],
            },
            no_xmm_rvas={0x39FE00},
        )
        self.assertEqual(aliases, ["flex_nx_1_39fe00"])
        self.assertIn("@flex_nx_1_39fe00 = dso_local alias", out_de)
        self.assertNotIn("flex_ne_1_aaaa00", out_de)
        self.assertNotIn("flex_ne_1_bbbb00", out_de)

    def test_seh_safe_body_outliner_and_no_xmm_direct_enter(self) -> None:
        self.assertEqual(fpl._de_frame_size(0, False), 0x40)
        self.assertEqual(fpl._de_frame_size(128, False), 0xD0)
        self.assertEqual(fpl._de_frame_size(0, True), 0x90)
        self.assertEqual(fpl._de_frame_size(0, False, 1), 0x48)
        for rax_m in (0, 1, 2):
            for bkt in (0, 3, 9):
                for has_xmm in (True, False):
                    dm = fpl._encode_de_mode(rax_m, bkt, has_xmm)
                    self.assertEqual(fpl._decode_de_mode(dm), (rax_m, bkt, has_xmm))
        t_nx0 = fpl._emit_direct_enter_trampoline(0x2000, 0x1000, 0, 0, has_xmm=False)
        t_xmm0 = fpl._emit_direct_enter_trampoline(0x2000, 0x1000, 0, 0, has_xmm=True)
        self.assertLess(len(t_nx0), len(t_xmm0))
        sample_s = "\n".join([
            "\t.seh_proc f_a",
            "\tpushq\t%rbx",
            "\t.seh_pushreg %rbx",
            "\t.seh_endprologue",
            "\tmovq\t0x100(%rbx), %rax",
            "\tmovq\t0x108(%rbx), %rcx",
            "\tmovq\t0x110(%rbx), %rdx",
            "\tmovq\t0x118(%rbx), %r8",
            "\t.seh_startepilogue",
            "\tpopq\t%rbx",
            "\t.seh_endepilogue",
            "\tretq",
            "\t.seh_endproc",
            "\t.seh_proc f_b",
            "\tpushq\t%rbx",
            "\t.seh_pushreg %rbx",
            "\t.seh_endprologue",
            "\tmovq\t0x100(%rbx), %rax",
            "\tmovq\t0x108(%rbx), %rcx",
            "\tmovq\t0x110(%rbx), %rdx",
            "\tmovq\t0x118(%rbx), %r8",
            "\t.seh_startepilogue",
            "\tpopq\t%rbx",
            "\t.seh_endepilogue",
            "\tretq",
            "\t.seh_endproc",
        ]) + "\n"
        out_s, n_h, saved = fpl._outline_seh_safe_asm(sample_s)
        self.assertEqual(n_h, 1)
        self.assertGreater(saved, 0)
        self.assertEqual(out_s.count("callq\t__pn_ol_0"), 2)
        self.assertIn("__pn_ol_0:", out_s)
        self.assertIn(".seh_endprologue", out_s)
        self.assertIn(".seh_startepilogue", out_s)

        # Verify pure non-negative disp(%rsp) rewriting (+8 for leaf helper retaddr)
        # and rejection of unsafe %rsp forms.
        self.assertEqual(fpl._rewrite_ol_rsp_ins("leaq 0x128(%rsp), %rax"), "leaq\t0x130(%rsp), %rax")
        self.assertEqual(fpl._rewrite_ol_rsp_ins("movq (%rsp), %rax"), "movq\t8(%rsp), %rax")
        self.assertIsNone(fpl._rewrite_ol_rsp_ins("movq -8(%rsp), %rax"))
        self.assertIsNone(fpl._rewrite_ol_rsp_ins("movq %rax, %rsp"))
        self.assertIsNone(fpl._rewrite_ol_rsp_ins("movq (%rsp), %rsp"))
        self.assertIsNone(fpl._rewrite_ol_rsp_ins("leaq (%rsp,%rax,8), %rcx"))
        self.assertIsNone(fpl._rewrite_ol_rsp_ins("movl 0x10(%esp), %eax"))
        rsp_s = "\n".join([
            "\t.seh_proc f_r1",
            "\t.seh_endprologue",
            "\tleaq\t0x128(%rsp), %rax",
            "\tmovq\t%rax, (%rbx)",
            "\tmovq\t0x100(%rbx), %rcx",
            "\tmovq\t0x108(%rbx), %rdx",
            "\t.seh_endproc",
            "\t.seh_proc f_r2",
            "\t.seh_endprologue",
            "\tleaq\t0x128(%rsp), %rax",
            "\tmovq\t%rax, (%rbx)",
            "\tmovq\t0x100(%rbx), %rcx",
            "\tmovq\t0x108(%rbx), %rdx",
            "\t.seh_endproc",
            "\t.seh_proc f_r3",
            "\t.seh_endprologue",
            "\tleaq\t0x128(%rsp), %rax",
            "\tmovq\t%rax, (%rbx)",
            "\tmovq\t0x100(%rbx), %rcx",
            "\tmovq\t0x108(%rbx), %rdx",
            "\t.seh_endproc",
        ]) + "\n"
        out_r, nh_r, sv_r = fpl._outline_seh_safe_asm(rsp_s)
        self.assertGreaterEqual(nh_r, 1)
        self.assertGreater(sv_r, 0)
        self.assertIn("leaq\t0x130(%rsp), %rax", out_r)
        self.assertNotIn("0x128(%rsp)", out_r.split("__pn_ol_0:")[1])
        self.assertNotIn("__pn_ol2_", out_r)

        # Pass 2 MUST never tail-chain a `__pn_ol_*` helper that accesses `%rsp`.
        p2_guard_s = "\n".join([
            "\t.seh_proc f_p1",
            "\t.seh_endprologue",
            "\tleaq\t0x128(%rsp), %rax",
            "\tmovq\t%rax, 0x10(%rsp)",
            "\tmovq\t0x100(%rbx), %rcx",
            "\tmovq\t0x108(%rbx), %rdx",
            "\tmovq\t0x110(%rbx), %r8",
            "\tmovq\t0x118(%rbx), %r9",
            "\t.seh_endproc",
        ] * 4).replace("f_p1", "f_pX")
        for i in range(4):
            p2_guard_s = p2_guard_s.replace("f_pX", f"f_p{i}", 1)
        out_p2, _, _ = fpl._outline_seh_safe_asm(p2_guard_s + "\n")
        # Even if Pass 1 created separate %rsp helpers, no __pn_ol2_ may reference a %rsp helper.
        if "__pn_ol2_" in out_p2:
            defs = out_p2.split("\t.text\n", 1)[1]
            cur = ""
            rsp_defs: set[str] = set()
            p2_tgts_used: list[str] = []
            for ln in defs.splitlines():
                if ln.endswith(":"):
                    cur = ln[:-1]
                elif cur.startswith("__pn_ol_") and "%rsp" in ln:
                    rsp_defs.add(cur)
                elif cur.startswith("__pn_ol2_") and ("__pn_ol_" in ln):
                    p2_tgts_used.append(ln.split("\t")[-1])
            self.assertFalse(set(p2_tgts_used) & rsp_defs)

    def test_inline_native_hal_ops_replaces_fear_defs(self) -> None:
        sample = "\n".join([
            'target triple = "x86_64-pc-windows-msvc"',
            "declare hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_sar$9531a0a8cf8959ad03d5dd898903a910(i64 noundef, i64 noundef) #0",
            "define available_externally fastcc noundef i64 @blood$fear_out_fear_out.fear_sext$5522ec45276af927cda2597b72f56b2c(i64 noundef %a, i64 noundef %b) inlinehint #0 {",
            "  ret i64 999",
            "}",
            "define hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_load_u64$6034501b6671c03f9ef24577662d179a(ptr noalias nonnull readonly align 8 dereferenceable(64) %m, i64 noundef %addr) inlinehint #0 {",
            "  ret i64 888",
            "}",
            "define hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_add$67c29b1d84f47d90e3ce88b6910306a9(i64 noundef %a, i64 noundef %b) inlinehint #0 {",
            "  ret i64 777",
            "}",
            "define hidden fastcc noundef i1 @blood$fear_out_fear_out.fear_signed_lt$865d31510cc409ec0c278c4512062ab7(i64 noundef %a, i64 noundef %b) inlinehint #0 {",
            "  ret i1 false",
            "}",
            "define available_externally fastcc noundef i64 @blood$fear_out_fear_out.fear_undef$6ad1596609478b9e4626ae45ab7af4e6(i64 noundef %a) inlinehint #0 {",
            "  ret i64 666",
            "}",
        ]) + "\n"
        out, n = fpl._inline_native_hal_ops(sample, legacy_xmm_hi=False)
        self.assertEqual(n, 6)
        self.assertNotIn("ret i64 999", out)
        self.assertNotIn("ret i64 888", out)
        self.assertNotIn("ret i64 777", out)
        self.assertNotIn("ret i1 false", out)
        self.assertNotIn("ret i64 666", out)
        self.assertIn("define available_externally fastcc i64 @blood$fear_out_fear_out.fear_sar$", out)
        self.assertIn("define available_externally fastcc i64 @blood$fear_out_fear_out.fear_sext$", out)
        self.assertIn("define linkonce_odr fastcc i64 @blood$fear_out_fear_out.fear_load_u64$", out)
        self.assertIn("load volatile i64, ptr %p, align 1", out)
        self.assertIn("define linkonce_odr fastcc i64 @blood$fear_out_fear_out.fear_add$", out)
        self.assertIn("define linkonce_odr fastcc i1 @blood$fear_out_fear_out.fear_signed_lt$", out)
        self.assertIn("icmp slt i64 %a, %b", out)
        self.assertIn("define available_externally fastcc i64 @blood$fear_out_fear_out.fear_undef$", out)
        self.assertEqual(out.count("alwaysinline nounwind"), 6)

    def test_copied_code_template_prefix_and_leaf_sp8(self) -> None:
        self.assertIn(b"\x2e\x48\x31\x11", fpl._COPIED_CODE_TEMPLATE_PREFIXES)
        if REAL_NTOSKRNL.is_file():
            man_p = pathlib.Path("/tmp/flex_native_ntoskrnl_v23/fear_native_manifest.tsv")
            if man_p.is_file():
                man = fpl.parse_native_manifest(man_p)
                leaf = fpl._scan_leaf_sp8_rvas(REAL_NTOSKRNL, man, [0x4389D0, 0x4FDB50])
                self.assertIn(0x4389D0, leaf)
                self.assertNotIn(0x4FDB50, leaf)  # import_thunk must stay on sp28

    def test_inline_hal_p0_bt_rmw_compiles(self) -> None:
        sample = "\n".join([
            'target triple = "x86_64-pc-windows-msvc"',
            "declare i64 @hal_read_cr8() nounwind",
            "declare void @hal_write_cr8(i64) nounwind",
            "declare void @hal_cli() nounwind",
            "declare void @hal_sti() nounwind",
            "declare i64 @hal_rdmsr(i32) nounwind",
            "declare void @hal_wrmsr(i32, i64) nounwind",
            "declare i64 @hal_rdtsc() nounwind",
            "declare void @hal_flex_invlpg(i64) nounwind",
            "declare i64 @hal_flex_lock_rmw_u64(i32, i64, i64) nounwind",
            "define i64 @probe(i64 %a, i64 %b) nounwind {",
            "  call void @hal_cli()",
            "  %irql = call i64 @hal_read_cr8()",
            "  call void @hal_write_cr8(i64 %irql)",
            "  %t = call i64 @hal_rdtsc()",
            "  %m = call i64 @hal_rdmsr(i32 27)",
            "  call void @hal_wrmsr(i32 27, i64 %m)",
            "  call void @hal_flex_invlpg(i64 %a)",
            "  %r1 = call i64 @hal_flex_lock_rmw_u64(i32 0, i64 %a, i64 %b)",
            "  call void @hal_sti()",
            "  %s1 = add i64 %t, %m",
            "  %s2 = add i64 %s1, %r1",
            "  ret i64 %s2",
            "}",
        ]) + "\n"
        out, n = fpl._inline_native_hal_ops(sample)
        self.assertEqual(n, 9)
        self.assertIn("mov %cr8, $0", out)
        self.assertIn("mov $0, %cr8", out)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "probe.ll"
            s_p = pathlib.Path(td) / "probe.s"
            ll_p.write_text(out, encoding="utf-8")
            clang = nt.find_clang()
            if clang:
                r = subprocess.run([str(clang), "--target=x86_64-pc-windows-msvc", "-O2", "-Wno-override-module", "-S", str(ll_p), "-o", str(s_p)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
                asm = s_p.read_text(encoding="utf-8")
                norm = " ".join(asm.lower().split())
                self.assertIn("movq %cr8", norm)
                self.assertIn("lock xaddq", norm)
                self.assertIn("rdmsr", norm)
                self.assertIn("wrmsr", norm)
                self.assertIn("rdtsc", norm)
                self.assertIn("invlpg", norm)
                self.assertNotIn("callq hal_", norm)
                # Verify flex_native_rt.S assembles cleanly with lock bts/btr/btc leaves
                rt_obj = pathlib.Path(td) / "rt.obj"
                r2 = subprocess.run([str(clang), "--target=x86_64-pc-windows-msvc", "-c", str(fpl.DEFAULT_RT_DIR / "flex_native_rt.S"), "-o", str(rt_obj)], capture_output=True, text=True)
                self.assertEqual(r2.returncode, 0, r2.stderr)

    def test_rewrite_bridges_to_sysv(self) -> None:
        sample = "\n".join([
            "declare i64 @flex_native_call_x64_sp(i64, i64, i64, i64, i64, i64) nounwind",
            "declare i64 @flex_native_call_x64_sp8(i64, i64, i64, i64, i64, i64) nounwind",
            "declare i64 @flex_native_call_x64_sp0_mem(i64, i64, i64, i64, i64, ptr) nounwind",
            "declare i64 @flex_native_call_x64_sp_mem28(i64, i64, i64, i64, i64, ptr) nounwind",
            "declare i64 @flex_native_cmpxchg16b_out(i64, i64, i64, i64, i64, ptr, i64) nounwind",
            "define x86_64_sysvcc i64 @t(i64 %f, i64 %a, ptr %m) {",
            "  %r0 = call i64 @flex_native_call_x64_sp(i64 %f, i64 %a, i64 1, i64 2, i64 3, i64 0)",
            "  %r1 = call i64 (i64, i64, i64, i64, i64, i64) @flex_native_call_x64_sp8(i64 %f, i64 %r0, i64 1, i64 2, i64 3, i64 0)",
            "  %r2 = call i64 @flex_native_call_x64_sp0_mem(i64 %f, i64 %r1, i64 1, i64 2, i64 3, ptr %m)",
            "  %r3 = call i64 @flex_native_call_x64_sp_mem28(i64 %f, i64 %r2, i64 1, i64 2, i64 3, ptr %m)",
            "  %r4 = call i64 (i64, i64, i64, i64, i64, ptr, i64) @flex_native_cmpxchg16b_out(i64 %a, i64 0, i64 0, i64 1, i64 2, ptr %m, i64 2)",
            "  ret i64 %r4",
            "}",
        ]) + "\n"
        out, n = fpl._rewrite_bridges_to_sysv(sample)
        self.assertEqual(n, 5)
        self.assertNotIn("@flex_native_call_x64_sp", out)
        self.assertNotIn("@flex_native_cmpxchg16b_out", out)
        self.assertIn("declare x86_64_sysvcc i64 @flex_sysv_call_x64_sp(", out)
        self.assertIn("call x86_64_sysvcc i64 (i64, i64, i64, i64, i64, i64) @flex_sysv_call_x64_sp8(", out)
        self.assertIn("call x86_64_sysvcc i64 @flex_sysv_call_x64_sp0_mem(", out)
        self.assertIn("call x86_64_sysvcc i64 @flex_sysv_call_x64_sp_mem28(", out)
        self.assertIn("declare x86_64_sysvcc i64 @flex_sysv_cmpxchg16b_out(", out)
        self.assertIn("call x86_64_sysvcc i64 (i64, i64, i64, i64, i64, ptr, i64) @flex_sysv_cmpxchg16b_out(", out)

    def test_dvrt_invariant_loads_and_memset_6c3a40(self) -> None:
        if REAL_NTOSKRNL.is_file():
            raw = REAL_NTOSKRNL.read_bytes()
            dvrt = fpl.parse_pe_dvrt_imm_rvas(raw, fpl.parse_pe(raw))
            self.assertEqual(len(dvrt), 3207)
            self.assertIn(0x2008A1, dvrt)
        sample = "\n".join([
            f'target triple = "{fpl.TARGET_TRIPLE}"',
            "define hidden fastcc noundef i64 @blood$fear_out_fear_out.f_sub_140200740$abcd(ptr %arg_0, i64 %arg_1) {",
            "entry_alloca:",
            "  %r_1 = call fastcc i64 @blood$fear_out_fear_out.fear_img_va$b52794c71305dc1b31748d6ba74eefcb(i64 2099361)",
            "  %r_2 = call fastcc i64 @blood$fear_out_fear_out.fear_load_u64$6034501b6671c03f9ef24577662d179a(ptr %arg_0, i64 %r_1)",
            "  %r_3 = call fastcc i64 @blood$fear_out_fear_out.fear_img_va$b52794c71305dc1b31748d6ba74eefcb(i64 123456)",
            "  %r_4 = call fastcc i64 @blood$fear_out_fear_out.fear_load_u64$6034501b6671c03f9ef24577662d179a(ptr %arg_0, i64 %r_3)",
            "  %r_5 = add i64 %r_2, %r_4",
            "  ret i64 %r_5",
            "}",
            "define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_sub_1406c3a40$dda3(ptr noalias nonnull align 8 dereferenceable(64) %arg_0, i64 noundef %arg_1, i64 noundef %arg_2, i64 noundef %arg_3, i64 noundef %arg_4) align 1 #0 {",
            "entry_alloca:",
            "  ret i64 0",
            "}",
        ]) + "\n"
        out, nd = fpl._rewrite_dvrt_invariant_loads(sample, frozenset({0x2008A1}))
        self.assertEqual(nd, 1)
        self.assertIn("load i64, ptr %__dvrt_p_0, align 1, !invariant.load !{}", out)
        self.assertIn("%r_4 = call fastcc i64 @blood$fear_out_fear_out.fear_load_u64$", out)
        out2, nm = fpl._rewrite_memset_6c3a40(out)
        self.assertEqual(nm, 1)
        self.assertIn("declare x86_64_sysvcc i64 @flex_memset_6c3a40(ptr, i64, i64, i64) nounwind", out2)
        self.assertIn("tail call x86_64_sysvcc i64 @flex_memset_6c3a40(ptr %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3)", out2)

    def test_home_slack_scanner(self) -> None:
        fn16 = (
            "pub fn f_a(mut mem: Mem) -> u64 {\n"
            "  let r_rsp: u64 = mem.sp // rsp\n"
            "  let v1: u64 = fear_sub(fear_sub(r_rsp, 8u64), 224u64)\n"
            "  fear_store_u64(mut mem, fear_add(v1, 208u64), 0u64)\n"
            "  return 0u64\n}\n"
        )
        self.assertEqual(fpl._compute_fn_home_slack(fn16), 16)
        fn32 = (
            "pub fn f_b(mut mem: Mem, r_rbx: u64) -> u64 {\n"
            "  let r_rsp: u64 = mem.sp // rsp\n"
            "  fear_store_u64(mut mem, fear_add(r_rsp, 8u64), r_rbx)\n"
            "  return 0u64\n}\n"
        )
        self.assertEqual(fpl._compute_fn_home_slack(fn32), 32)
        fn48 = (
            "pub fn f_c(mut mem: Mem, r_rdi: u64) -> u64 {\n"
            "  let r_rsp: u64 = mem.sp // rsp\n"
            "  let v4: u64 = fear_add(r_rsp, 32u64)\n"
            "  fear_store_u64(mut mem, v4, r_rdi)\n"
            "  return 0u64\n}\n"
        )
        self.assertEqual(fpl._compute_fn_home_slack(fn48), 48)
        fn_esc = (
            "pub fn f_d(mut mem: Mem) -> u64 {\n"
            "  let r_rsp: u64 = mem.sp // rsp\n"
            "  f_sub_1(mut mem, fear_add(r_rsp, 8u64))\n"
            "  return 0u64\n}\n"
        )
        self.assertEqual(fpl._compute_fn_home_slack(fn_esc), 48)
        fn_dyn = (
            "pub fn f_e(mut mem: Mem, x: u64) -> u64 {\n"
            "  let r_rsp: u64 = mem.sp // rsp\n"
            "  let p: u64 = fear_add(r_rsp, x)\n"
            "  fear_load_u32(mem, p)\n}\n"
        )
        self.assertEqual(fpl._compute_fn_home_slack(fn_dyn), 48)
        fn_stval = (
            "pub fn f_f(mut mem: Mem) -> u64 {\n"
            "  let r_rsp: u64 = mem.sp // rsp\n"
            "  fear_store_u64(mut mem, fear_add(r_rsp, 0xffffffffffffffd8u64), fear_add(r_rsp, 24u64))\n"
            "  return 0u64\n}\n"
        )
        self.assertEqual(fpl._compute_fn_home_slack(fn_stval), 48)
        fn_disp = (
            "pub fn f_g(mut mem: Mem) -> u64 {\n"
            "  let r_rsp: u64 = mem.sp // rsp\n"
            "  fear_dispatch(mut mem, 0x1000u64, fear_add(r_rsp, 8u64), 0u64, 0u64, 0u64, 0u64, 0u64)\n"
            "  return 0u64\n}\n"
        )
        self.assertEqual(fpl._compute_fn_home_slack(fn_disp), 48)

    def test_outline_tail_call_setup(self) -> None:
        blk = (
            "\t.seh_proc f_{i}\n"
            "f_{i}:\n"
            "\tsubq\t$40, %rsp\n"
            "\t.seh_stackalloc 40\n"
            "\t.seh_endprologue\n"
            "\tmovq\t%r12, %rdi\n"
            "\tmovq\t16(%rsp), %rsi\n"
            "\tcallq\tflex_sysv_call_x64_sp8\n"
            "\taddq\t$40, %rsp\n"
            "\tretq\n"
            "\t.seh_endproc\n"
        )
        asm = "\n".join(blk.format(i=i) for i in range(4))
        out, nh, saved = fpl._outline_seh_safe_asm(asm)
        self.assertGreaterEqual(nh, 1)
        self.assertGreater(saved, 0)
        self.assertIn("callq\t__pn_ol_t_", out)
        self.assertIn("movq\t24(%rsp), %rsi", out)
        self.assertIn("jmp\tflex_sysv_call_x64_sp8", out)
        clang = nt.find_clang()
        if clang:
            with tempfile.TemporaryDirectory() as td:
                sp = pathlib.Path(td) / "ol.s"
                op = pathlib.Path(td) / "ol.obj"
                sp.write_text(out, encoding="utf-8")
                r = subprocess.run(
                    [str(clang), "--target=x86_64-pc-windows-msvc", "-c", str(sp), "-o", str(op)],
                    capture_output=True, text=True,
                )
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_suffix_fold_helpers(self) -> None:
        helpers = [
            ("__pn_ol_0", ("movq\t%r12, %rdi", "movq\t0x10(%r12), %rsi", "movl\t$1, %edx", "retq")),
            ("__pn_ol_1", ("movq\t0x10(%r12), %rsi", "movl\t$1, %edx", "retq")),
            ("__pn_ol_2", ("xorl\t%eax, %eax", "movq\t0x10(%r12), %rsi", "movl\t$1, %edx", "retq")),
        ]
        out, n_ff, n_pf = fpl._suffix_fold_helpers(helpers, min_jmp_save=1)
        self.assertEqual(n_ff, 1)
        self.assertEqual(n_pf, 1)
        joined = "\n".join(out)
        self.assertIn("__pn_ol_1:", joined)
        self.assertIn("__pn_sf_0:\n__pn_ol_1:", joined)
        self.assertIn("jmp\t__pn_sf_0", joined)
        clang = nt.find_clang()
        if clang:
            with tempfile.TemporaryDirectory() as td:
                sp = pathlib.Path(td) / "sf.s"
                op = pathlib.Path(td) / "sf.obj"
                sp.write_text(".text\n" + joined + "\n", encoding="utf-8")
                r = subprocess.run(
                    [str(clang), "--target=x86_64-pc-windows-msvc", "-c", str(sp), "-o", str(op)],
                    capture_output=True, text=True,
                )
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_annotate_disjoint_tbaa(self) -> None:
        ll = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            'define hidden x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_a$1"(ptr %arg_0, i64 %arg_1) {\n'
            'entry:\n'
            '  %slot = alloca i64, align 8\n'
            '  %sp = load i64, ptr %arg_0, align 8\n'
            '  %g = getelementptr inbounds i8, ptr %arg_0, i64 24\n'
            '  store i64 %arg_1, ptr %g, align 8\n'
            '  %p = inttoptr i64 %arg_1 to ptr\n'
            '  %v = load volatile i32, ptr %p, align 1\n'
            '  store volatile i32 %v, ptr %p, align 1\n'
            '  store i64 %sp, ptr %slot, align 8\n'
            '  %r = load i64, ptr %slot, align 8\n'
            '  ret i64 %r\n'
            '}\n'
            '!0 = !{}\n'
        )
        out, n_mem, n_guest = fpl._annotate_disjoint_tbaa(ll)
        self.assertEqual(n_mem, 2)
        self.assertEqual(n_guest, 2)
        self.assertIn('!1 = !{!"pn_tbaa_root"}', out)
        self.assertIn("!tbaa !4", out)
        self.assertIn("!tbaa !5", out)
        self.assertNotIn("ptr %slot, align 8, !tbaa", out)
        opt = shutil.which("opt") or "/opt/homebrew/opt/llvm/bin/opt"
        if pathlib.Path(opt).is_file():
            with tempfile.TemporaryDirectory() as td:
                ip = pathlib.Path(td) / "t.ll"
                op = pathlib.Path(td) / "t.bc"
                ip.write_text(out, encoding="utf-8")
                r = subprocess.run([opt, "-passes=verify", str(ip), "-o", str(op)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_eliminate_dead_mem_and_args(self) -> None:
        ll = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            'declare x86_64_sysvcc i64 @flex_sysv_call_x64_sp_mem(i64, i64, i64, i64, i64, ptr)\n'
            'define hidden x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_leaf$1"(ptr noalias align 8 dereferenceable(64) %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4) {\n'
            'entry:\n'
            '  %g24 = getelementptr inbounds i8, ptr %arg_0, i64 24\n'
            '  store i64 %arg_1, ptr %g24, align 8\n'
            '  %g40 = getelementptr inbounds i8, ptr %arg_0, i64 40\n'
            '  store i64 7, ptr %g40, align 8\n'
            '  ret i64 %arg_1\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_pass$2"(ptr noalias align 8 dereferenceable(64) %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4) {\n'
            'entry:\n'
            '  %g24 = getelementptr inbounds i8, ptr %arg_0, i64 24\n'
            '  %x = load i64, ptr %g24, align 8\n'
            '  %r = call x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_leaf$1"(ptr %arg_0, i64 %arg_1, i64 %x, i64 0, i64 0)\n'
            '  store i64 %x, ptr %g24, align 8\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_bridge_caller$3"(ptr noalias align 8 dereferenceable(64) %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4) {\n'
            'entry:\n'
            '  %g48 = getelementptr inbounds i8, ptr %arg_0, i64 48\n'
            '  store i64 %arg_1, ptr %g48, align 8\n'
            '  %r = call x86_64_sysvcc i64 @flex_sysv_call_x64_sp_mem(i64 4096, i64 0, i64 0, i64 0, i64 0, ptr %arg_0)\n'
            '  ret i64 %r\n'
            '}\n'
        )
        out, n_da, n_ds = fpl._eliminate_dead_mem_and_args(ll)
        self.assertEqual(n_da, 1)  # %x passed to unused %arg_2 of f_leaf -> 0
        self.assertEqual(n_ds, 3)  # dead rdx in f_leaf, dead r11 in f_leaf, dead rdx passthrough in f_pass
        self.assertIn("i64 %arg_1, i64 0, i64 0, i64 0)", out)
        self.assertIn("store i64 %arg_1, ptr %g48, align 8", out)  # live into sp_mem!
        self.assertNotIn("store i64 7, ptr %g40", out)
        self.assertNotIn("store i64 %x, ptr %g24", out)
        opt = shutil.which("opt") or "/opt/homebrew/opt/llvm/bin/opt"
        if pathlib.Path(opt).is_file():
            with tempfile.TemporaryDirectory() as td:
                ip = pathlib.Path(td) / "dm.ll"
                op = pathlib.Path(td) / "dm.bc"
                ip.write_text(out, encoding="utf-8")
                r = subprocess.run([opt, "-passes=verify", str(ip), "-o", str(op)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_measure_x64_insn_bytes(self) -> None:
        clang = nt.find_clang()
        if not clang:
            return
        szs = fpl._measure_x64_insn_bytes(
            {"testl\t$32, 500(%r12)", "movl\t$4294967295, %r9d", "retq", "jmp\tfoo"},
            pathlib.Path(clang),
        )
        self.assertEqual(szs["testl\t$32, 500(%r12)"], 12)
        self.assertEqual(szs["movl\t$4294967295, %r9d"], 6)
        self.assertEqual(szs["retq"], 1)
        self.assertEqual(szs["jmp\tfoo"], 5)

    def test_build_exact_own_lkf_set_fpreg_and_mid_target(self) -> None:
        ntos = pathlib.Path("/tmp/flex-corpus/ntoskrnl.exe")
        man_p = pathlib.Path("/tmp/flex_native_ntoskrnl_v24b/fear_native_manifest.tsv")
        if not ntos.is_file() or not man_p.is_file():
            return
        man = fpl.parse_native_manifest(man_p)
        lkf = fpl._build_exact_own_lkf(ntos, man, {})
        # safe=1 with UWOP_SET_FPREG (op=3)
        self.assertIn("f_sub_140bed000", lkf)
        self.assertGreaterEqual(lkf["f_sub_140bed000"], 80)
        # mid_target callees that write below entry mem.sp
        self.assertIn("f_sub_140a7d37c", lkf)
        self.assertGreaterEqual(lkf["f_sub_140a7d37c"], 352)
        self.assertIn("f_sub_140205060", lkf)
        self.assertIn("f_sub_140ba7ae4", lkf)
        self.assertIn("f_sub_140c45124", lkf)

    def test_inject_local_kframe_reads_retaddr(self) -> None:
        ir = (
            "define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_IofCallDriver$1111"
            "(ptr %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4) {\n"
            "entry_alloca:\n"
            "  ret i64 0\n"
            "}\n"
            "define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_ra_sargs$2222"
            "(ptr %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4) {\n"
            "entry_alloca:\n"
            "  ret i64 0\n"
            "}\n"
        )
        out, cnt = fpl._inject_local_kframe(
            ir,
            {"f_IofCallDriver": 64, "f_ra_sargs": 64},
            sargs_keys={"f_ra_sargs"},
            home_slack={"f_IofCallDriver": 16},
            reads_retaddr_keys={"f_IofCallDriver", "f_ra_sargs"},
        )
        self.assertEqual(cnt, 2)
        self.assertIn('call flex_lkf_enter_ra_nosargs', out)
        self.assertIn('alloca [80 x i8], align 16', out)  # 64 + 16
        self.assertIn('call flex_lkf_enter_ra"', out)
        self.assertIn('alloca [144 x i8], align 16', out)  # 64 + 80

    def test_inject_local_kframe_sargs16(self) -> None:
        ir = (
            "define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_s16$3333"
            "(ptr %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4) {\n"
            "entry_alloca:\n"
            "  ret i64 0\n"
            "}\n"
            "define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_ra_s16$4444"
            "(ptr %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4) {\n"
            "entry_alloca:\n"
            "  ret i64 0\n"
            "}\n"
        )
        out, cnt = fpl._inject_local_kframe(
            ir,
            {"f_s16": 64, "f_ra_s16": 64},
            sargs_keys=set(),
            reads_retaddr_keys={"f_ra_s16"},
            sargs16_keys={"f_s16", "f_ra_s16"},
        )
        self.assertEqual(cnt, 2)
        self.assertIn('call flex_lkf_enter_s16"', out)
        self.assertIn('call flex_lkf_enter_ra_s16"', out)
        self.assertEqual(out.count('alloca [208 x i8], align 16'), 2)  # 64 + 144

    def test_zw_thunks_scan_and_emit(self) -> None:
        manifest_path = pathlib.Path("/tmp/flex_native_ntoskrnl_v29b/fear_native_manifest.tsv")
        if not REAL_NTOSKRNL.is_file() or not manifest_path.is_file():
            self.skipTest("corpus or v29b manifest missing")
        entries = fpl.parse_native_manifest(manifest_path)
        thunks, link_rva, svc_rva = fpl._scan_zw_thunks(REAL_NTOSKRNL, entries)
        self.assertEqual(len(thunks), 489)
        self.assertEqual(link_rva, 0x6B0180)
        self.assertEqual(svc_rva, 0x6C17C0)
        asm = fpl._emit_zw_thunks_asm(thunks[:2], link_rva, svc_rva)
        self.assertIn("g_flex_image_base(%rip)", asm)
        self.assertIn(f"leaq    0x{link_rva:x}(%r10), %r11", asm)
        self.assertIn(f"addq    $0x{svc_rva:x}, %r10", asm)
        self.assertNotIn("gs:0x58", asm)
        self.assertIn(f".global flex_zw_{thunks[0][0]:x}", asm)
        # Verify E9 bypasses .bthnk for flex_zw_* symbols under ltcg_preserve_regs=True.
        nt_raw = bytearray(REAL_NTOSKRNL.read_bytes())
        nt_pe = fpl.parse_pe(nt_raw)
        rva0, _ssn0, nm0 = thunks[0]
        sym0 = f"flex_zw_{rva0:x}"
        ent0 = fpl.ManifestEntry(rva=rva0, size=30, name=nm0, export_sym=sym0, native_sym=sym0, safe=1, reason="zw_thunk", preserve_rax=0)
        patched, short_c, _, _, ltcg_patches = fpl._patch_manifest_trampolines(
            nt_raw, nt_pe, [ent0], {sym0: 0x1000}, 0x1000000, set(), set(),
            export_redirect_short=False, ltcg_preserve_regs=True,
        )
        self.assertEqual(patched, 1)
        self.assertEqual(short_c, 0)
        self.assertEqual(ltcg_patches, [])
        foff0 = fpl.rva_to_off(nt_pe["secs"], rva0, len(nt_raw))
        self.assertIsNotNone(foff0)
        assert foff0 is not None
        self.assertEqual(nt_raw[foff0], 0xE9)

    def test_short_export_redirects_all_aliases(self) -> None:
        if not REAL_NTOSKRNL.is_file():
            self.skipTest("corpus missing")
        nt_raw = bytearray(REAL_NTOSKRNL.read_bytes())
        nt_pe = fpl.parse_pe(nt_raw)
        # 0x437410 is shared by CsanRead8NoCheck and ExAccessByte (both 4 bytes).
        ent = fpl.ManifestEntry(
            rva=0x437410, size=4, name="CsanRead8NoCheck",
            export_sym="nb_fast_CsanRead8NoCheck", native_sym="nb_fast_CsanRead8NoCheck",
            safe=1, reason="fast", preserve_rax=0,
        )
        patched, short_c, _, _, _ = fpl._patch_manifest_trampolines(
            nt_raw, nt_pe, [ent], {"nb_fast_CsanRead8NoCheck": 0x1234}, 0x1000000, set(), set(),
            export_redirect_short=True, ltcg_preserve_regs=True,
        )
        self.assertEqual(patched, 0)
        self.assertGreaterEqual(short_c, 2)
        slots = fpl._build_short_export_slots(nt_raw, nt_pe)
        for nm in ("CsanRead8NoCheck", "ExAccessByte"):
            slot_off, _ = slots[nm]
            self.assertEqual(struct.unpack_from("<I", nt_raw, slot_off)[0], 0x1001234)

    def test_seh_helpers_and_scope_table_reloc(self) -> None:
        if REAL_NTOSKRNL.is_file():
            cspec = fpl._find_pe_export_rva(REAL_NTOSKRNL, "__C_specific_handler")
            self.assertEqual(cspec, 0x4FCEE0)
        else:
            cspec = 0x4FCEE0
        asm = fpl._emit_seh_helpers_asm(cspec)
        self.assertIn("flex_c_specific_handler_tramp", asm)
        self.assertIn("flex_seh_save_code_filter", asm)
        self.assertIn("flex_seh_try_call", asm)
        self.assertNotIn("gs:0x58", asm)
        # Verify SCOPE_TABLE relocation shifts RVAs while preserving 0/1 sentinels.
        buf = bytearray(64)
        # UNWIND_INFO: ver=1, flags=EHANDLER(1) -> byte0 = 0x09, prolog=0, code_cnt=0, frame=0
        struct.pack_into("<BBBB", buf, 0, 0x09, 0, 0, 0)
        struct.pack_into("<II", buf, 4, 0x1000, 2)  # handler=0x1000, count=2
        # Record 0: pure __except(1) (hf=1 preserved, jt shifted)
        struct.pack_into("<IIII", buf, 12, 0x1100, 0x1108, 1, 0x1110)
        # Record 1: filter + __finally (hf shifted, jt=0 preserved)
        struct.pack_into("<IIII", buf, 28, 0x1200, 0x1210, 0x1300, 0)
        sec = fpl.SectionInfo(name=".rdata", va=0x2000, vsize=64, rptr=0, rsize=64, chars=0x40000040)
        fpl._adjust_unwind_info_rvas([(sec, buf)], 0x2000, 0x1000000, set(), frozenset({0x1000}))
        self.assertEqual(struct.unpack_from("<II", buf, 4), (0x1001000, 2))
        self.assertEqual(struct.unpack_from("<IIII", buf, 12), (0x1001100, 0x1001108, 1, 0x1001110))
        self.assertEqual(struct.unpack_from("<IIII", buf, 28), (0x1001200, 0x1001210, 0x1001300, 0))
        # Also verify real clang + lld-link assembly of _emit_seh_helpers_asm.
        with tempfile.TemporaryDirectory() as td:
            s_p = pathlib.Path(td) / "seh.S"
            o_p = pathlib.Path(td) / "seh.obj"
            s_p.write_text(asm, encoding="utf-8")
            clang = nt.require_tool("clang", nt.find_clang(), "install clang")
            subprocess.check_call([
                str(clang), f"--target={fpl.TARGET_TRIPLE}", "-ffreestanding",
                "-c", str(s_p), "-o", str(o_p),
            ])
            self.assertGreater(o_p.stat().st_size, 0)

    def test_rip_rel_nt_base_rewrite_and_link(self) -> None:
        ir = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            "define hidden fastcc i64 @test_fn() nounwind minsize optsize {\n"
            "  %a = call fastcc noundef i64 @blood$fear_out_fear_out.fear_img_va$1234abcd(i64 noundef 16535560)\n"
            "  %p = inttoptr i64 %a to ptr\n"
            "  %v = load volatile i64, ptr %p, align 1\n"
            "  ret i64 %v\n"
            "}\n"
        )
        rw, cnt = fpl._rewrite_img_va_to_rip_rel(ir, 0x1450000)
        self.assertEqual(cnt, 1)
        self.assertIn("@__nt_rva_0 = external dso_local global i8", rw)
        self.assertIn("getelementptr i8, ptr @__nt_rva_0, i64 16535560", rw)
        self.assertNotIn("fear_img_va$", rw)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "rr.ll"
            o_p = pathlib.Path(td) / "rr.obj"
            abs_p = pathlib.Path(td) / "abs.obj"
            dll_p = pathlib.Path(td) / "rr.dll"
            ll_p.write_text(rw, encoding="utf-8")
            fpl._emit_coff_abs_syms_obj(abs_p, [("__nt_rva_0", 0)])
            clang = nt.require_tool("clang", nt.find_clang(), "install clang")
            lld = nt.require_tool("lld-link", nt.find_lld_link(), "install lld-link")
            objdump = nt.require_tool("llvm-objdump", nt.find_llvm_objdump(), "install llvm-objdump")
            readobj = nt.require_tool("llvm-readobj", nt.find_llvm_readobj(), "install llvm-readobj")
            subprocess.check_call([
                str(clang), f"--target={fpl.TARGET_TRIPLE}", "-ffreestanding",
                "-march=x86-64", "-mno-avx", "-mno-sse", "-mno-sse2", "-Oz",
                "-Wno-override-module", "-c", str(ll_p), "-o", str(o_p),
            ])
            subprocess.check_call([
                str(lld), "/dll", "/noentry", "/base:0x1400000", "/export:test_fn",
                f"/out:{dll_p}", str(o_p), str(abs_p),
            ])
            dis = subprocess.check_output([str(objdump), "-d", str(dll_p)], text=True)
            self.assertIn("(%rip)", dis)
            self.assertIn("# 0xfc5008", dis)
            rel = subprocess.check_output([str(readobj), "--coff-basereloc", str(dll_p)], text=True)
            self.assertNotIn("Entry {", rel)
        # Verify Zw and SEH rip-rel emitters also avoid g_flex_image_base.
        zw_asm = fpl._emit_zw_thunks_asm([(0x6a9e90, 4, "ZwWaitForSingleObject")], 0x6b0180, 0x6c17c0, rip_rel_nt_base=True)
        self.assertNotIn("g_flex_image_base", zw_asm)
        self.assertIn("jmp     __nt_rva_6c17c0", zw_asm)
        seh_asm = fpl._emit_seh_helpers_asm(0x4fcee0, rip_rel_nt_base=True)
        self.assertNotIn("g_flex_image_base", seh_asm)
        self.assertIn("jmp     __nt_rva_4fcee0", seh_asm)
        # Verify _eliminate_dead_mem_and_args handles nested-paren ptrtoint/gep args cleanly.
        self.assertEqual(
            fpl._split_llvm_call_args("ptr %a, i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 4) to i64), i64 0"),
            ["ptr %a", " i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 4) to i64)", " i64 0"],
        )
        dm_ir = (
            'define hidden x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_cal"(ptr %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4) {\n'
            "  ret i64 0\n"
            "}\n"
            'define hidden x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_top"(ptr %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4) {\n'
            '  %r = call x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_cal"(ptr %arg_0, i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 4) to i64), i64 ptrtoint (ptr @__nt_rva_0 to i64), i64 0, i64 0)\n'
            "  ret i64 %r\n"
            "}\n"
        )
        dm_out, n_da, _ = fpl._eliminate_dead_mem_and_args(dm_ir)
        self.assertEqual(n_da, 2)
        self.assertNotIn("ptrtoint", dm_out)
        self.assertIn("(ptr %arg_0, i64 0, i64 0, i64 0, i64 0)", dm_out)

    def test_uwop_epilog_sharing(self) -> None:
        fn_tpl = """.globl fn_{i}
fn_{i}:
.seh_proc fn_{i}
\tpushq\t%rbp
\t.seh_pushreg %rbp
\tpushq\t%r15
\t.seh_pushreg %r15
\tpushq\t%r14
\t.seh_pushreg %r14
\tpushq\t%r13
\t.seh_pushreg %r13
\tpushq\t%r12
\t.seh_pushreg %r12
\tpushq\t%rbx
\t.seh_pushreg %rbx
\tsubq\t$136, %rsp
\t.seh_stackalloc 136
\t.seh_endprologue
\txorl\t%eax, %eax
\t.seh_startepilogue
\taddq\t$136, %rsp
\tpopq\t%rbx
\tpopq\t%r12
\tpopq\t%r13
\tpopq\t%r14
\tpopq\t%r15
\tpopq\t%rbp
\t.seh_endepilogue
\tretq
.seh_endproc
"""
        asm = "\t.text\n" + "\n".join(fn_tpl.format(i=i) for i in range(6))
        ol_asm, n_hlp, saved = fpl._outline_seh_safe_asm(asm)
        self.assertGreaterEqual(n_hlp, 1)
        self.assertGreater(saved, 40)
        self.assertIn("__pn_epi_0:", ol_asm)
        self.assertEqual(ol_asm.count("\tjmp\t__pn_epi_0"), 6)
        with tempfile.TemporaryDirectory() as td:
            s_p = pathlib.Path(td) / "epi.S"
            o_p = pathlib.Path(td) / "epi.obj"
            d_p = pathlib.Path(td) / "epi.dll"
            s_p.write_text(ol_asm, encoding="utf-8")
            clang = nt.require_tool("clang", nt.find_clang(), "install clang")
            lld = nt.require_tool("lld-link", nt.find_lld_link(), "install lld-link")
            readobj = nt.require_tool("llvm-readobj", nt.find_llvm_readobj(), "install llvm-readobj")
            subprocess.check_call([
                str(clang), f"--target={fpl.TARGET_TRIPLE}", "-ffreestanding",
                "-c", str(s_p), "-o", str(o_p),
            ])
            subprocess.check_call([
                str(lld), "/dll", "/noentry", "/merge:.xdata=.rdata",
                "/export:fn_0", f"/out:{d_p}", str(o_p),
            ])
            uw = subprocess.check_output([str(readobj), "--unwind", str(d_p)], text=True)
            self.assertIn("Version: 2", uw)
            self.assertIn("UnwindCodeCount: 10", uw)
            self.assertIn("PUSH_NONVOL reg=RBP", uw)
            self.assertIn("PUSH_NONVOL reg=RBX", uw)
            d_raw = d_p.read_bytes()
            expected_xd = bytes.fromhex("02000a001216000600011100003000c000d000e000f00050")
            self.assertIn(expected_xd, d_raw)

    def test_lower_small_arr_zero_loops(self) -> None:
        ll = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            "define hidden void @small_fn() {\n"
            "  %slot_0 = alloca [16 x i64], align 8\n"
            "  br label %arr_pre_1\n"
            "arr_pre_1:\n"
            "  br label %arr_hdr_1\n"
            "arr_hdr_1:\n"
            "  %ari_1 = phi i64 [ 0, %arr_pre_1 ], [ %arn_1, %arr_latch_1 ]\n"
            "  %arc_1 = icmp ult i64 %ari_1, 16\n"
            "  br i1 %arc_1, label %arr_body_1, label %arr_done_1\n"
            "arr_body_1:\n"
            "  %arp_1 = getelementptr inbounds [16 x i64], ptr %slot_0, i64 0, i64 %ari_1\n"
            "  store i64 0, ptr %arp_1, align 8\n"
            "  br label %arr_latch_1\n"
            "arr_latch_1:\n"
            "  %arn_1 = add nuw i64 %ari_1, 1\n"
            "  br label %arr_hdr_1\n"
            "arr_done_1:\n"
            "  ret void\n"
            "}\n"
            "define hidden void @large_fn() {\n"
            "  %slot_0 = alloca [64 x i64], align 8\n"
            "  br label %arr_pre_2\n"
            "arr_pre_2:\n"
            "  br label %arr_hdr_2\n"
            "arr_hdr_2:\n"
            "  %ari_2 = phi i64 [ 0, %arr_pre_2 ], [ %arn_2, %arr_latch_2 ]\n"
            "  %arc_2 = icmp ult i64 %ari_2, 64\n"
            "  br i1 %arc_2, label %arr_body_2, label %arr_done_2\n"
            "arr_body_2:\n"
            "  %arp_2 = getelementptr inbounds [64 x i64], ptr %slot_0, i64 0, i64 %ari_2\n"
            "  store i64 0, ptr %arp_2, align 8\n"
            "  br label %arr_latch_2\n"
            "arr_latch_2:\n"
            "  %arn_2 = add nuw i64 %ari_2, 1\n"
            "  br label %arr_hdr_2\n"
            "arr_done_2:\n"
            "  ret void\n"
            "}\n"
        )
        out, n = fpl._lower_small_arr_zero_loops(ll, max_elems=32)
        self.assertEqual(n, 1)
        self.assertIn("call void @llvm.memset.p0.i64(ptr align 8 %slot_0, i8 0, i64 128, i1 false)", out)
        self.assertIn("declare void @llvm.memset.p0.i64(", out)
        self.assertNotIn("arr_hdr_1:", out)
        self.assertIn("arr_hdr_2:", out)

    def test_eliminate_dead_lkf_sp_pairs(self) -> None:
        ll = (
            'define hidden x86_64_sysvcc i64 @blood$fear_out_fear_out.f_callee$111(ptr %arg_0, i64 %arg_1) {\n'
            "entry_alloca:\n"
            "  %__lkf_0 = alloca [128 x i8], align 16\n"
            "  %__lkf_orig_0 = load i64, ptr %arg_0, align 8\n"
            "  %__lkf_base_0 = ptrtoint ptr %__lkf_0 to i64\n"
            "  %__lkf_nsp_0 = add i64 %__lkf_base_0, 136\n"
            "  store i64 %__lkf_nsp_0, ptr %arg_0, align 8\n"
            "  store i64 %__lkf_orig_0, ptr %arg_0, align 8\n"
            "  ret i64 %arg_1\n"
            "}\n"
            'define hidden x86_64_sysvcc i64 @blood$fear_out_fear_out.f_caller$222(ptr %arg_0, i64 %arg_1) {\n'
            "entry_alloca:\n"
            "  %slot_1 = alloca i64, align 8\n"
            "  %r_old = load i64, ptr %arg_0, align 8\n"
            "  store i64 %r_old, ptr %slot_1, align 8\n"
            "  %r_new = add i64 %r_old, -48\n"
            "  store i64 %r_new, ptr %arg_0, align 8\n"
            "  %r_c = call x86_64_sysvcc i64 @blood$fear_out_fear_out.f_callee$111(ptr %arg_0, i64 %arg_1)\n"
            "  %r_rest = load i64, ptr %slot_1, align 8\n"
            "  store i64 %r_rest, ptr %arg_0, align 8\n"
            "  ret i64 %r_c\n"
            "}\n"
        )
        good, bad = fpl._find_lkf_preserves_arg0(ll)
        self.assertEqual(good, {"blood$fear_out_fear_out.f_callee$111"})
        self.assertIn("blood$fear_out_fear_out.f_caller$222", bad)
        out, n = fpl._eliminate_dead_lkf_sp_pairs(ll, good - bad)
        self.assertEqual(n, 2)
        self.assertNotIn("store i64 %r_new, ptr %arg_0", out)
        self.assertNotIn("store i64 %r_rest, ptr %arg_0", out)
        self.assertIn("store i64 %__lkf_nsp_0, ptr %arg_0", out)
        self.assertIn("store i64 %__lkf_orig_0, ptr %arg_0", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
