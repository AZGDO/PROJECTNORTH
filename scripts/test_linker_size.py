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
            common_sz = (
                fpl.BTHNK_COMPACT_COMMON_NO_RAX_SIZE
                + fpl.BTHNK_COMPACT_COMMON_PRAX_SIZE
                + fpl.BTHNK_COMPACT_COMMON_PASS_RAX_SIZE
            )
            self.assertEqual(bthnk_sec.vsize, common_sz + 2 * fpl.BTHNK_COMPACT_STUB_SIZE)
            # First compact stub must decode to flex_nb_a RVA.
            stub0_off = bthnk_sec.rptr + common_sz
            self.assertEqual(c_raw[stub0_off], 0x68)
            delta32 = struct.unpack_from("<i", c_raw, stub0_off + 1)[0]
            self.assertEqual(bthnk_sec.va + delta32, c_info["btext_rva"])
            # Compact no_rax/prax and inline thunks must forward 9th arg a8 -> [rsp+0x40].
            c0 = fpl._emit_compact_common_trampoline(0x1000, 0x1000, preserve_rax=0)
            c1 = fpl._emit_compact_common_trampoline(0x1000, 0x1000, preserve_rax=1)
            self.assertIn(b"\x4C\x8B\x9C\x24\xD0\x00\x00\x00\x4C\x89\x5C\x24\x40", c0)
            self.assertIn(b"\x4C\x8B\x9C\x24\xE0\x00\x00\x00\x4C\x89\x5C\x24\x40", c1)
            self.assertIn(b"\x4C\x8B\x9C\x24\xD0\x00\x00\x00\x4C\x89\x5C\x24\x40", fpl._emit_ltcg_thunk(0x1000, 0x2000, preserve_rax=False))
            self.assertIn(b"\x4C\x8B\x9C\x24\xD0\x00\x00\x00\x4C\x89\x5C\x24\x40", fpl._emit_ltcg_thunk(0x1000, 0x2000, preserve_rax=True))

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
        self.assertEqual(n_da, 3)  # %x, 0, 0 passed to unused %arg_2..4 of f_leaf -> undef
        self.assertEqual(n_ds, 3)  # dead rdx in f_leaf, dead r11 in f_leaf, dead rdx passthrough in f_pass
        self.assertIn("i64 %arg_1, i64 undef, i64 undef, i64 undef)", out)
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
        manifest_path = next(
            (
                p for p in (
                    pathlib.Path("/tmp/flex_native_ntoskrnl_v32/fear_native_manifest.tsv"),
                    pathlib.Path("/tmp/flex_native_ntoskrnl_v31d/fear_native_manifest.tsv"),
                    pathlib.Path("/tmp/flex_native_ntoskrnl_v29b/fear_native_manifest.tsv"),
                )
                if p.is_file()
            ),
            None,
        )
        if not REAL_NTOSKRNL.is_file() or manifest_path is None:
            self.skipTest("corpus or native manifest missing")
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
        self.assertEqual(n_da, 4)
        self.assertNotIn("ptrtoint", dm_out)
        self.assertIn("(ptr %arg_0, i64 undef, i64 undef, i64 undef, i64 undef)", dm_out)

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

    def test_lower_seh_except1_ir(self) -> None:
        ll = (
            'define hidden fastcc noundef i64 @blood$fear_out_fear_out.f_seh_demo$111(ptr %arg_0, i64 %arg_1) align 64 #0 {\n'
            "entry_alloca:\n"
            "  %slot_1 = alloca i64, align 8\n"
            "  store i64 %arg_1, ptr %slot_1, align 8\n"
            "  br label %bb_0\n"
            "bb_0:\n"
            "  %r_e = call fastcc i8 @blood$fear_out_fear_out.fear_seh_enter$b1b8a5(i64 1)\n"
            "  %r_v = call fastcc i64 @blood$fear_out_fear_out.fear_load_u64$603450(ptr %arg_0, i64 %arg_1)\n"
            "  %r_s = call fastcc i8 @blood$fear_out_fear_out.fear_store_u32$fac91a(ptr %arg_0, i64 %arg_1, i64 42)\n"
            "  %r_c = call fastcc i64 @blood$fear_out_fear_out.f_sub_140123456$222(ptr %arg_0, i64 %r_v)\n"
            "  %r_l = call fastcc i8 @blood$fear_out_fear_out.fear_seh_leave$196514(i64 1)\n"
            "  %r_h = call fastcc i64 @blood$fear_out_fear_out.fear_seh_hit$954095(i64 1)\n"
            "  %r_ec = call fastcc i64 @blood$fear_out_fear_out.fear_seh_code$540ec8()\n"
            "  br label %bb_1\n"
            "bb_1:\n"
            "  %ph = phi i64 [ %r_ec, %bb_0 ]\n"
            "  %sum = add i64 %ph, %r_c\n"
            "  ret i64 %sum\n"
            "}\n"
            'define hidden x86_64_sysvcc i64 @blood$fear_out_fear_out.f_sub_140123456$222(ptr %arg_0, i64 %arg_1) #0 {\n'
            "  ret i64 %arg_1\n"
            "}\n"
            'attributes #0 = { nounwind uwtable "target-cpu"="x86-64" }\n'
        )
        p1, n1 = fpl._protect_seh_mem_ops_ir(ll)
        self.assertEqual(n1, 2)
        self.assertIn("call x86_64_sysvcc i64 @flex_seh_ld64(i64 %arg_1)", p1)
        self.assertIn("call x86_64_sysvcc void @flex_seh_st32(i64 %arg_1, i64 42)", p1)
        p2, n2 = fpl._lower_seh_except1_ir(p1)
        self.assertEqual(n2, 1)
        self.assertIn("personality ptr @__C_specific_handler", p2)
        self.assertIn("invoke x86_64_sysvcc i64 @flex_seh_ld64(", p2)
        self.assertIn("invoke x86_64_sysvcc void @flex_seh_st32(", p2)
        self.assertIn("invoke fastcc i64 @blood$fear_out_fear_out.f_sub_140123456$222(", p2)
        self.assertIn("catchswitch within none [label %seh_catch_0] unwind to caller", p2)
        self.assertIn("call i32 @llvm.eh.exceptioncode(token %__seh_cp_0)", p2)
        self.assertIn("phi i64 [ %r_ec, %seh_leave_0 ]", p2)
        self.assertIn("%__seh_v_2 = alloca i64", p2)
        self.assertNotIn("fear_seh_enter$", p2)
        self.assertNotIn("fear_seh_hit$", p2)
        self.assertNotIn("fear_seh_code$", p2)
        invs = fpl._find_seh_invoked_syms(p2)
        self.assertEqual(invs, {"blood$fear_out_fear_out.f_sub_140123456$222"})
        p3, nw = fpl._mark_seh_invoked_weak(p2, invs)
        self.assertEqual(nw, 1)
        self.assertIn("define weak x86_64_sysvcc i64 @blood$fear_out_fear_out.f_sub_140123456$222(", p3)
        self.assertIn(
            ".seh_handler flex_c_specific_handler_tramp,",
            fpl._rewrite_seh_handler_asm(".seh_handler __C_specific_handler, @except\n.addrsig_sym __C_specific_handler\n"),
        )
        # Verify `_outline_seh_safe_asm` skips faulting memory/`idiv`/epilogues inside
        # `.seh_handler` procs while allowing pure reg-to-reg Pass 2 outlining.
        asm_fault = (
            ".seh_proc foo\n.seh_handler flex_c_specific_handler_tramp, @except\n.seh_endprologue\n"
            "\tmovq\t(%rdi), %rbx\n\tidivq\t%rcx\n\tmovq\t%rax, (%rsi)\n"
            "\taddq\t$40, %rsp\n\tpopq\t%rbx\n\tretq\n.seh_endproc\n"
        ) * 5
        ol_out, ol_h, _ = fpl._outline_seh_safe_asm(asm_fault)
        self.assertEqual(ol_h, 0)
        self.assertEqual(ol_out, asm_fault)
        asm_pure = (
            ".seh_proc foo\n.seh_handler flex_c_specific_handler_tramp, @except\n.seh_endprologue\n"
            "\tmovq\t%rax, %rbx\n\tmovq\t%rcx, %rdx\n\tmovq\t%r8, %r9\n"
            "\taddq\t$40, %rsp\n\tpopq\t%rbx\n\tretq\n.seh_endproc\n"
        ) * 5
        ol_pure_out, ol_pure_h, _ = fpl._outline_seh_safe_asm(asm_pure)
        self.assertEqual(ol_pure_h, 1)
        self.assertIn("callq\t__pn_ol_", ol_pure_out)
        self.assertIn("addq\t$40, %rsp\n\tpopq\t%rbx\n\tretq", ol_pure_out)

    def test_scan_safe_sp_tiers_r11_rbp_alias(self) -> None:
        manifest_path = next(
            (
                p for p in (
                    pathlib.Path("/tmp/flex_native_ntoskrnl_v32/fear_native_manifest.tsv"),
                    pathlib.Path("/tmp/flex_native_ntoskrnl_v31d/fear_native_manifest.tsv"),
                )
                if p.is_file()
            ),
            None,
        )
        if not REAL_NTOSKRNL.is_file() or manifest_path is None:
            self.skipTest("corpus or native manifest missing")
        mx = fpl._scan_safe_sp_tiers(REAL_NTOSKRNL, fpl.parse_native_manifest(manifest_path))
        self.assertGreaterEqual(mx.get(0x85d690, 999), 48)
        self.assertGreaterEqual(mx.get(0x87f780, 999), 64)
        self.assertGreaterEqual(mx.get(0x919c80, 999), 72)
        self.assertGreaterEqual(mx.get(0x21d710, 999), 32)
        self.assertNotIn(0x876db0, mx)
        mf = fpl.parse_native_manifest(manifest_path)
        tiers = fpl._classify_sp_tiers(mf, mx)
        self.assertNotIn(0x84296c, tiers["sp8_rvas"])
        self.assertIn(0x84296c, tiers["sp14_rvas"])
        self.assertIn(0x84296c, tiers["sp28_rvas"])
        # Even an unknown future `safe=0` reason must not silently fall into `sp8` without a proof.
        fake = [fpl.ManifestEntry(rva=0x123400, size=64, name="f_fake", export_sym="-", native_sym="-", safe=0, reason="future_reason", preserve_rax=0)]
        ft = fpl._classify_sp_tiers(fake, {})
        self.assertIn(0x123400, ft["sp28_rvas"])
        self.assertNotIn(0x123400, ft["sp8_rvas"])
        self.assertNotIn(0x123400, ft["sp8_mem_rvas"])
        # Out-of-image driver callbacks (e.g. CI.dll up to [sp+0x80]) dispatch to sp18/sp18_mem
        # (14 stack args up to [sp+0x90], 2 slots of headroom, -112 B stack vs sp28/sp_mem28).
        rt_s = (pathlib.Path(__file__).resolve().parents[1] / "blood" / "rt" / "flex_native_rt.S").read_text(encoding="utf-8")
        for target_lbl in ("flex_native_call_x64_sp18", "flex_native_call_x64_sp18_mem", "flex_sysv_call_x64_sp18", "flex_sysv_call_x64_sp18_mem"):
            self.assertIn(f"jae     {target_lbl}", rt_s)
        self.assertNotIn("jae     flex_native_call_x64_sp14", rt_s)
        self.assertNotIn("jae     flex_sysv_call_x64_sp14", rt_s)
        self.assertNotIn("jae     flex_native_call_x64_sp28", rt_s)
        self.assertNotIn("jae     flex_sysv_call_x64_sp28", rt_s)

    def test_direct_enter_trampoline_copies_retaddr(self) -> None:
        import struct as _st
        for has_xmm in (False, True):
            for rax_mode in (0, 1, 2):
                code = fpl._emit_direct_enter_trampoline(0x1000, 0x0, 128, rax_mode, has_xmm=has_xmm)
                push_bytes = 0x48 if rax_mode != 0 else 0x40
                frame = fpl._de_frame_size(128, has_xmm, rax_mode)
                orig_sp_off = frame + push_bytes + 0x08
                want_ra = b"\x4C\x8B\x9C\x24" + _st.pack("<I", orig_sp_off) + b"\x4D\x89\x5A\x00"
                self.assertIn(want_ra, code, f"missing retaddr copy for has_xmm={has_xmm} rax_mode={rax_mode}")

    def test_caller_sp_bridges_and_thunks(self) -> None:
        sym_sp = "blood$fear_out_fear_out.f_sub_1402b2318$84af89cbfc59cee8ed3563a53a082acd"
        sym_m = "blood$fear_out_fear_out.f_sub_14029f1e0$e00f118e066723f46885eba33a4d2de2"
        bridge_map = {sym_sp: (0x2b2318, False), sym_m: (0x29f1e0, True)}
        ir = f'''target triple = "{fpl.TARGET_TRIPLE}"
define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_small$1111(ptr %arg_0) {{
entry_alloca:
  %__lkf_0 = alloca [64 x i8], align 16
  %r = call x86_64_sysvcc noundef i64 @{sym_sp}(ptr %arg_0, i64 1, i64 2, i64 3, i64 4)
  %r2 = tail call x86_64_sysvcc i64 @{sym_m}(ptr %arg_0, i64 1, i64 2, i64 3, i64 4)
  ret i64 %r
}}
define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_ra_nosargs$2222(ptr %arg_0) {{
entry_alloca:
  %__lkf_1 = alloca [112 x i8], align 16
  %__lkf_r_1 = call {{ i64, ptr }} asm sideeffect "call flex_lkf_enter_ra_nosargs", "=r"(ptr %arg_0)
  %r = call x86_64_sysvcc i64 @{sym_sp}(ptr %arg_0, i64 1, i64 2, i64 3, i64 4)
  ret i64 %r
}}
define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_big_ci$3333(ptr %arg_0) {{
entry_alloca:
  %__lkf_2 = alloca [672 x i8], align 16
  %r = call x86_64_sysvcc i64 @{sym_sp}(ptr %arg_0, i64 1, i64 2, i64 3, i64 4)
  ret i64 %r
}}
define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_sargs$4444(ptr %arg_0) {{
entry_alloca:
  %__lkf_3 = alloca [64 x i8], align 16
  %__lkf_r_3 = call {{ i64, ptr }} asm sideeffect "call flex_lkf_enter", "=r"(ptr %arg_0)
  %r = call x86_64_sysvcc i64 @{sym_sp}(ptr %arg_0, i64 1, i64 2, i64 3, i64 4)
  ret i64 %r
}}
define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_s16$5555(ptr %arg_0) {{
entry_alloca:
  %__lkf_4 = alloca [64 x i8], align 16
  %__lkf_r_4 = call {{ i64, ptr }} asm sideeffect "call flex_lkf_enter_s16", "=r"(ptr %arg_0)
  %r = call x86_64_sysvcc i64 @{sym_sp}(ptr %arg_0, i64 1, i64 2, i64 3, i64 4)
  ret i64 %r
}}
'''
        out, used = fpl._rewrite_caller_sp_bridges(ir, bridge_map)
        self.assertEqual(used, ["flex_sp14_b_2b2318", "flex_sp8_b_2b2318", "flex_sp8m_b_29f1e0"])
        self.assertIn("call x86_64_sysvcc noundef i64 @flex_sp8_b_2b2318(", out)
        self.assertIn("call x86_64_sysvcc i64 @flex_sp8m_b_29f1e0(", out)
        self.assertIn("call x86_64_sysvcc i64 @flex_sp14_b_2b2318(", out)
        # No `nounwind` on thunk decls so SEH `invoke` stays live.
        self.assertIn("declare x86_64_sysvcc i64 @flex_sp8_b_2b2318(ptr, i64, i64, i64, i64)\n", out)
        self.assertNotIn("flex_sp8_b_2b2318(ptr, i64, i64, i64, i64) nounwind", out)
        # `big_ci`, `sargs`, and `s16` must still call the original sp28 bridge symbol.
        self.assertEqual(out.count(f"@{sym_sp}("), 3)
        asm = fpl._emit_caller_sp_thunks_asm(used)
        self.assertIn("pushq $0x2b2318\n    jmp flex_sp8_rva_common", asm)
        self.assertIn("pushq $0x29f1e0\n    jmp flex_sp8m_rva_common", asm)
        self.assertIn("pushq $0x2b2318\n    jmp flex_sp14_rva_common", asm)
        # Also verify dispatch_rax_stub (`_guard_dispatch_icall`) and direct `fear_indirect_call` lowering.
        disp_sym = "blood$fear_out_fear_out.f_sub_1406b77f0$85dbc26f731657d1aefc15d7ad94449b"
        ir2 = f'''target triple = "{fpl.TARGET_TRIPLE}"
define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_iof$7777(ptr %arg_0, i64 %a0, i64 %a1, i64 %a2, i64 %a3) {{
entry_alloca:
  %__lkf_0 = alloca [80 x i8], align 16
  %r = call x86_64_sysvcc i64 @{disp_sym}(ptr %arg_0, i64 %a0, i64 %a1, i64 %a2, i64 %a3)
  %r2 = call fastcc i64 @blood$fear_out_fear_out.fear_indirect_call$abcd(ptr %arg_0, i64 %a0, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 0, i64 0)
  ret i64 %r
}}
define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_big$8888(ptr %arg_0, i64 %a0, i64 %a1, i64 %a2, i64 %a3) {{
entry_alloca:
  %__lkf_1 = alloca [256 x i8], align 16
  %r = call x86_64_sysvcc i64 @{disp_sym}(ptr %arg_0, i64 %a0, i64 %a1, i64 %a2, i64 %a3)
  ret i64 %r
}}
'''
        out2, used2 = fpl._rewrite_caller_sp_bridges(ir2, {}, frozenset({disp_sym}))
        self.assertEqual(used2, [])
        self.assertIn("call x86_64_sysvcc i64 @flex_icall_rax_sp14(", out2)
        self.assertIn("call x86_64_sysvcc i64 @flex_sysv_call_x64_sp14(", out2)
        self.assertIn("declare x86_64_sysvcc i64 @flex_icall_rax_sp14(ptr, i64, i64, i64, i64)\n", out2)
        self.assertIn("call x86_64_sysvcc i64 @flex_icall_rax_sp(", out2)  # `f_big` uses zero-hop sp dispatcher
        self.assertIn("declare x86_64_sysvcc i64 @flex_icall_rax_sp(ptr, i64, i64, i64, i64)\n", out2)
        self.assertNotIn(f"@{disp_sym}(", out2)

    def test_big_caller_sp_tiers_s2_and_seh_coalesce(self) -> None:
        # 1. `sargs_mode=True` gives 64 B slack for <=a5 and 80 B for a6/a7 or escapes.
        b_s2 = (
            "pub fn f_s2(mut mem: Mem, a0: u64) -> u64 {\n"
            "  let r_rsp: u64 = mem.sp\n"
            "  let v1 = fear_load_u64(mem, fear_add(r_rsp, 48u64))\n"
            "  return v1\n"
            "}\n"
        )
        b_s4 = (
            "pub fn f_s4(mut mem: Mem, a0: u64) -> u64 {\n"
            "  let r_rsp: u64 = mem.sp\n"
            "  let v1 = fear_load_u64(mem, fear_add(r_rsp, 56u64))\n"
            "  return v1\n"
            "}\n"
        )
        # Blood array-slot alias `__v[1u64]` (regression test for `f_sub_14092e050` BugCheck 0x50).
        b_s4_arr = (
            "pub fn f_s4_arr(mut mem: Mem, a0: u64) -> u64 {\n"
            "  let r_rsp: u64 = mem.sp\n"
            "  __v[1u64] = fear_sub(r_rsp, 200u64)\n"
            "  __v[2u64] = fear_load_u64(mem, fear_add(__v[1u64], 256u64))\n"
            "  return __v[2u64]\n"
            "}\n"
        )
        self.assertEqual(fpl._compute_fn_home_slack(b_s2, sargs_mode=True), 64)
        self.assertEqual(fpl._compute_fn_home_slack(b_s4, sargs_mode=True), 80)
        self.assertEqual(fpl._compute_fn_home_slack(b_s4_arr, sargs_mode=True), 80)
        ir_s2 = (
            "define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_s2$1111(ptr %arg_0) {\n"
            "entry_alloca:\n  ret i64 0\n}\n"
            "define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_ras2$2222(ptr %arg_0) {\n"
            "entry_alloca:\n  ret i64 0\n}\n"
        )
        out_s2, c_s2 = fpl._inject_local_kframe(
            ir_s2, {"f_s2": 64, "f_ras2": 64},
            sargs_keys={"f_s2", "f_ras2"},
            home_slack={"f_s2": 64, "f_ras2": 64},
            reads_retaddr_keys={"f_ras2"},
        )
        self.assertEqual(c_s2, 2)
        self.assertIn('call flex_lkf_enter_s2"', out_s2)
        self.assertIn('call flex_lkf_enter_ra_s2"', out_s2)
        self.assertEqual(out_s2.count("alloca [128 x i8], align 16"), 2)  # 64 + 64

        # 2. Big `nosargs` caller-sp proof: proves sp0/sp8, rejects s2 and tainted/argwin escapes.
        sym_sp = "blood$fear_out_fear_out.f_sub_1402b2318$84af89cbfc59cee8ed3563a53a082acd"
        ir_big = f'''target triple = "{fpl.TARGET_TRIPLE}"
define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_big0$1111(ptr %arg_0) {{
entry_alloca:
  %__lkf_0 = alloca [256 x i8], align 16
  %__lkf_nsp_0 = add i64 0, 200
  store i64 %__lkf_nsp_0, ptr %arg_0, align 8
  %e = load i64, ptr %arg_0, align 8
  %s1 = call fastcc i64 @blood$fear_out_fear_out.fear_sub$1111(i64 %e, i64 80)
  %l0 = call fastcc i64 @blood$fear_out_fear_out.fear_add$1111(i64 %s1, i64 16)
  %st = call fastcc i8 @blood$fear_out_fear_out.fear_store_u64$1111(ptr %arg_0, i64 %l0, i64 7)
  store i64 %s1, ptr %arg_0, align 8
  %r = call x86_64_sysvcc i64 @{sym_sp}(ptr %arg_0, i64 1, i64 2, i64 3, i64 4)
  ret i64 %r
}}
define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_big8$2222(ptr %arg_0) {{
entry_alloca:
  %__lkf_1 = alloca [256 x i8], align 16
  %__lkf_nsp_1 = add i64 0, 200
  store i64 %__lkf_nsp_1, ptr %arg_0, align 8
  %e = load i64, ptr %arg_0, align 8
  %s1 = call fastcc i64 @blood$fear_out_fear_out.fear_sub$1111(i64 %e, i64 80)
  %a4 = call fastcc i64 @blood$fear_out_fear_out.fear_add$1111(i64 %s1, i64 40)
  %st = call fastcc i8 @blood$fear_out_fear_out.fear_store_u64$1111(ptr %arg_0, i64 %a4, i64 9)
  store i64 %s1, ptr %arg_0, align 8
  %r = call x86_64_sysvcc i64 @{sym_sp}(ptr %arg_0, i64 1, i64 2, i64 3, i64 4)
  ret i64 %r
}}
define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_esc$3333(ptr %arg_0) {{
entry_alloca:
  %__lkf_2 = alloca [256 x i8], align 16
  %__lkf_nsp_2 = add i64 0, 200
  store i64 %__lkf_nsp_2, ptr %arg_0, align 8
  %e = load i64, ptr %arg_0, align 8
  %s1 = call fastcc i64 @blood$fear_out_fear_out.fear_sub$1111(i64 %e, i64 80)
  %p = call fastcc i64 @blood$fear_out_fear_out.fear_add$1111(i64 %s1, i64 48)
  %u = call x86_64_sysvcc i64 @blood$fear_out_fear_out.f_other$9999(ptr %arg_0, i64 %p)
  store i64 %s1, ptr %arg_0, align 8
  %r = call x86_64_sysvcc i64 @{sym_sp}(ptr %arg_0, i64 1, i64 2, i64 3, i64 4)
  ret i64 %r
}}
define hidden x86_64_sysvcc noundef i64 @blood$fear_out_fear_out.f_s2_skip$4444(ptr %arg_0) {{
entry_alloca:
  %__lkf_3 = alloca [256 x i8], align 16
  %__lkf_r_3 = call {{ i64, ptr }} asm sideeffect "call flex_lkf_enter_s2", "=r"(ptr %arg_0)
  %e = load i64, ptr %arg_0, align 8
  %s1 = call fastcc i64 @blood$fear_out_fear_out.fear_sub$1111(i64 %e, i64 80)
  store i64 %s1, ptr %arg_0, align 8
  %r = call x86_64_sysvcc i64 @{sym_sp}(ptr %arg_0, i64 1, i64 2, i64 3, i64 4)
  ret i64 %r
}}
'''
        out_big, used_big = fpl._rewrite_caller_sp_bridges(ir_big, {sym_sp: (0x2b2318, False)})
        self.assertEqual(used_big, ["flex_sp0_b_2b2318", "flex_sp8_b_2b2318"])
        self.assertIn("@flex_sp0_b_2b2318(", out_big)
        self.assertIn("@flex_sp8_b_2b2318(", out_big)
        # `f_esc` and `f_s2_skip` remain on original sp28 bridge symbol.
        self.assertEqual(out_big.count(f"@{sym_sp}("), 2)

        # 3. SEH lowering keeps per-scope funclets (coalescing disabled due to WinEHPrepare cloning).
        ir_seh = (
            "define hidden x86_64_sysvcc i64 @f_two_seh(ptr %arg_0) nounwind {\n"
            "entry_alloca:\n"
            "  %s0 = alloca i64, align 8\n"
            "bb_0:\n"
            "  %e0 = call fastcc i8 @blood$fear_out_fear_out.fear_seh_enter$1111(ptr %arg_0)\n"
            "  %a = call fastcc i64 @blood$fear_out_fear_out.fear_load_u64$1111(ptr %arg_0, i64 4096)\n"
            "  %l0 = call fastcc i8 @blood$fear_out_fear_out.fear_seh_leave$1111(ptr %arg_0)\n"
            "  %e1 = call fastcc i8 @blood$fear_out_fear_out.fear_seh_enter$1111(ptr %arg_0)\n"
            "  %b = call fastcc i64 @blood$fear_out_fear_out.fear_load_u64$1111(ptr %arg_0, i64 8192)\n"
            "  %l1 = call fastcc i8 @blood$fear_out_fear_out.fear_seh_leave$1111(ptr %arg_0)\n"
            "  %r = add i64 %a, %b\n"
            "  ret i64 %r\n"
            "}\n"
        )
        out_seh, n_sc = fpl._lower_seh_except1_ir(ir_seh)
        self.assertEqual(n_sc, 2)
        self.assertIn("seh_catch_0:", out_seh)
        self.assertIn("seh_catch_1:", out_seh)
        self.assertNotIn("seh_catch_shared:", out_seh)
        self.assertIn("unwind label %seh_disp_0", out_seh)
        self.assertIn("unwind label %seh_disp_1", out_seh)

        # 4. `returns_stack_ptr` guard in `_scan_safe_sp_tiers` source check + live check if corpus present.
        src = pathlib.Path(fpl.__file__).read_text(encoding="utf-8")
        self.assertIn('"returns_stack_ptr" not in reason_by_rva.get(r, "")', src)
        man_p = pathlib.Path("/tmp/flex_native_ntoskrnl_v34/fear_native_manifest.tsv")
        if REAL_NTOSKRNL.is_file() and man_p.is_file():
            eff = fpl.parse_native_manifest(man_p)
            tiers = fpl._scan_safe_sp_tiers(REAL_NTOSKRNL, eff)
            for rsp_rva in (0x2f0cbc, 0x312838, 0x36c1d0):
                self.assertNotIn(rsp_rva, tiers)

    def test_shrink_lkf_dead_shadow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            (d / "mod_0001.blood").write_text(
                "pub fn f_nosargs_leaf(mut mem: Mem, a0: u64) -> u64 {\n"
                "  let r_rsp: u64 = mem.sp\n"
                "  let _ = a0\n"
                "  return 0u64\n"
                "}\n"
                "pub fn f_sargs_callee(mut mem: Mem, a0: u64) -> u64 {\n"
                "  let r_rsp: u64 = mem.sp\n"
                "  return fear_load_u64(mem, fear_add(r_rsp, 40u64))\n"
                "}\n"
                "pub fn f_ra_callee(mut mem: Mem, a0: u64) -> u64 {\n"
                "  let r_rsp: u64 = mem.sp\n"
                "  return fear_load_u64(mem, r_rsp)\n"
                "}\n"
                "pub fn f_nonlkf_sp(mut mem: Mem, a0: u64) -> u64 {\n"
                "  let r_rsp: u64 = mem.sp\n"
                "  return fear_load_u64(mem, fear_add(r_rsp, 8u64))\n"
                "}\n"
                "pub fn f_cold_nosargs(mut mem: Mem, a0: u64) -> u64 {\n"
                "  let r_rsp: u64 = mem.sp\n"
                "  let __sp: u64 = mem.sp\n"
                "  mem.sp = fear_sub(r_rsp, 640u64)\n"
                "  let r = f_nosargs_leaf(mut mem, a0)\n"
                "  mem.sp = __sp\n"
                "  return r\n"
                "}\n"
                "pub fn f_call_sargs(mut mem: Mem, a0: u64) -> u64 {\n"
                "  let r_rsp: u64 = mem.sp\n"
                "  let v1 = fear_sub(r_rsp, 144u64)\n"
                "  fear_store_u64(mut mem, fear_add(v1, 40u64), a0)\n"
                "  let __sp: u64 = mem.sp\n"
                "  mem.sp = v1\n"
                "  let r = f_sargs_callee(mut mem, a0)\n"
                "  mem.sp = __sp\n"
                "  return r\n"
                "}\n"
                "pub fn f_skip_ra(mut mem: Mem, a0: u64) -> u64 {\n"
                "  let r_rsp: u64 = mem.sp\n"
                "  mem.sp = fear_sub(r_rsp, 144u64)\n"
                "  return f_ra_callee(mut mem, a0)\n"
                "}\n"
                "pub fn f_skip_nonlkf(mut mem: Mem, a0: u64) -> u64 {\n"
                "  let r_rsp: u64 = mem.sp\n"
                "  mem.sp = fear_sub(r_rsp, 144u64)\n"
                "  return f_nonlkf_sp(mut mem, a0)\n"
                "}\n"
                "pub fn f_skip_memsp_expr(mut mem: Mem, a0: u64) -> u64 {\n"
                "  let r_rsp: u64 = mem.sp\n"
                "  mem.sp = fear_sub(r_rsp, 144u64)\n"
                "  fear_store_u64(mut mem, fear_add(mem.sp, 40u64), a0)\n"
                "  return 0u64\n"
                "}\n",
                encoding="utf-8",
            )
            lkf = {
                "f_nosargs_leaf": 16,
                "f_sargs_callee": 16,
                "f_ra_callee": 16,
                "f_cold_nosargs": 640,
                "f_call_sargs": 144,
                "f_skip_ra": 144,
                "f_skip_nonlkf": 144,
                "f_skip_memsp_expr": 144,
            }
            out, n_sh, b_sv = fpl._shrink_lkf_dead_shadow(
                d, lkf, {"f_ra_callee"}, {"f_sargs_callee"}, set()
            )
            self.assertEqual(n_sh, 2)
            self.assertEqual(out["f_cold_nosargs"], 16)       # 640 -> 16 (all nosargs lkf callees)
            self.assertEqual(out["f_call_sargs"], 112)        # 144 -> 112 (-104 aligned up)
            self.assertEqual(out["f_skip_ra"], 144)           # untouched
            self.assertEqual(out["f_skip_nonlkf"], 144)       # untouched
            self.assertEqual(out["f_skip_memsp_expr"], 144)   # untouched
            self.assertEqual(b_sv, (640 - 16) + (144 - 112))

    def test_convert_internal_fastcc_to_sysv(self) -> None:
        ir = (
            'declare void @__blood_trap_integer_overflow(ptr)\n'
            'declare i64 @hal_read_gs_base()\n'
            'define hidden fastcc i64 @"blood$fear_out_fear_out.fear_sys_rdcr$1"(ptr %a, i64 %b) {\n'
            '  ret i64 %b\n'
            '}\n'
            'define internal void @outlined_ir_func_0(ptr %p, i64 %x) {\n'
            '  ret void\n'
            '}\n'
            'define hidden fastcc i64 @"blood$fear_out_fear_out.flex_nb_1234$2"(i64 %x) {\n'
            '  %g = call i64 @hal_read_gs_base()\n'
            '  %r = call fastcc i64 @"blood$fear_out_fear_out.fear_sys_rdcr$1"(ptr null, i64 %g)\n'
            '  call void @outlined_ir_func_0(ptr null, i64 %r)\n'
            '  call void @__blood_trap_integer_overflow(ptr null)\n'
            '  ret i64 %r\n'
            '}\n'
        )
        out, n = fpl._convert_internal_fastcc_to_sysv(ir, include_outlined=True)
        self.assertGreaterEqual(n, 6)
        self.assertIn('define hidden x86_64_sysvcc i64 @"blood$fear_out_fear_out.fear_sys_rdcr$1"', out)
        self.assertIn('define internal x86_64_sysvcc void @outlined_ir_func_0(', out)
        self.assertIn('call x86_64_sysvcc i64 @flex_sysv_read_gs_base()', out)
        self.assertIn('call x86_64_sysvcc void @flex_sysv_trap_integer_overflow(ptr null)', out)
        self.assertIn('call x86_64_sysvcc void @outlined_ir_func_0(', out)
        self.assertIn('define hidden fastcc i64 @"blood$fear_out_fear_out.flex_nb_1234$2"', out)

    def test_promote_lkf_slots_ir(self) -> None:
        ir = (
            'define hidden x86_64_sysvcc noundef i64 @"blood$fear_out_fear_out.f_ok$1"(ptr %arg_0, i64 %v) {\n'
            'entry_alloca:\n'
            '  %__lkf_0 = alloca [144 x i8], align 16\n'
            '  %__lkf_orig_0 = load i64, ptr %arg_0, align 8, !tbaa !0\n'
            '  %__lkf_base_0 = ptrtoint ptr %__lkf_0 to i64\n'
            '  %__lkf_nsp_0 = add i64 %__lkf_base_0, 104\n'
            '  store i64 %__lkf_nsp_0, ptr %arg_0, align 8, !tbaa !0\n'
            '  %a0 = add i64 %__lkf_base_0, 16\n'
            '  %p0 = inttoptr i64 %a0 to ptr\n'
            '  store volatile i64 %v, ptr %p0, align 16, !tbaa !3\n'
            '  %x = load volatile i32, ptr %p0, align 16, !tbaa !3\n'
            '  %c = call x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_lkf_safe$2"(ptr %arg_0, i64 %v)\n'
            '  store i64 %__lkf_orig_0, ptr %arg_0, align 8, !tbaa !0\n'
            '  ret i64 %c\n'
            '}\n'
            'define hidden x86_64_sysvcc noundef i64 @"blood$fear_out_fear_out.f_esc_xor$3"(ptr %arg_0) {\n'
            'entry_alloca:\n'
            '  %__lkf_0 = alloca [64 x i8], align 16\n'
            '  %__lkf_base_0 = ptrtoint ptr %__lkf_0 to i64\n'
            '  %a0 = add i64 %__lkf_base_0, 16\n'
            '  %p0 = inttoptr i64 %a0 to ptr\n'
            '  store volatile i64 1, ptr %p0, align 8, !tbaa !3\n'
            '  %q = xor i64 %a0, 5\n'
            '  ret i64 %q\n'
            '}\n'
            'define hidden x86_64_sysvcc noundef i64 @"blood$fear_out_fear_out.f_esc_call$4"(ptr %arg_0) {\n'
            'entry_alloca:\n'
            '  %__lkf_0 = alloca [64 x i8], align 16\n'
            '  %__lkf_base_0 = ptrtoint ptr %__lkf_0 to i64\n'
            '  %a0 = add i64 %__lkf_base_0, 16\n'
            '  %p0 = inttoptr i64 %a0 to ptr\n'
            '  store volatile i64 1, ptr %p0, align 8, !tbaa !3\n'
            '  %c = call x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_unknown$5"(ptr %arg_0)\n'
            '  ret i64 %c\n'
            '}\n'
        )
        out, nf, nops = fpl._promote_lkf_slots_ir(ir, {"blood$fear_out_fear_out.f_lkf_safe$2"})
        self.assertEqual(nf, 1)
        self.assertEqual(nops, 3)
        self.assertIn("%p0 = getelementptr inbounds i8, ptr %__lkf_0, i64 16", out)
        self.assertIn("store i64 %v, ptr %p0, align 16\n", out)
        self.assertIn("%x = load i32, ptr %p0, align 16\n", out)
        self.assertEqual(out.count("store volatile i64 1, ptr %p0"), 2)

    def test_ensure_sargs16_in_local_kf_and_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            (d / "fear_native_wrappers_g0.blood").write_text(
                "// SARGS16 f_big_args\n"
                "pub fn flex_nb_1234(a0: u64) -> u64 {\n"
                "    let kframe: [u64; 18] = [0u64; 18]\n"
                "    f_big_args(mut mem, a0)\n"
                "}\n",
                encoding="utf-8",
            )
            s16 = fpl._scan_sargs16_keys(d)
            self.assertEqual(s16, {"f_big_args"})
            with self.assertRaises(ValueError):
                fpl._scan_direct_enter_targets(d, {}, s16)
            lkf: dict[str, int] = {}
            added = fpl._ensure_sargs16_in_local_kf(d, lkf, s16)
            self.assertEqual(added, 1)
            self.assertEqual(lkf["f_big_args"], 144)
            dt = fpl._scan_direct_enter_targets(d, lkf, s16)
            self.assertEqual(dt["f_big_args"], [(0x1234, 0)])

    def test_hoist_sargs_from_lkf_ir(self) -> None:
        ir = (
            'define hidden x86_64_sysvcc noundef i64 @"blood$fear_out_fear_out.f_hoist_ok$1"(ptr %arg_0) {\n'
            'entry_alloca:\n'
            '  %__lkf_0 = alloca [192 x i8], align 16\n'
            '  %__lkf_r_0 = call { i64, ptr } asm sideeffect "call flex_lkf_enter_s16", '
            '"={rax},={r10},{rdi},1,{r11},~{r9},~{memory}"(ptr %arg_0, ptr %__lkf_0, i64 56)\n'
            '  %__lkf_orig_0 = extractvalue { i64, ptr } %__lkf_r_0, 0\n'
            '  %sp = load i64, ptr %arg_0, align 8, !tbaa !0\n'
            '  %a_loc = add i64 %sp, -16\n'
            '  %p_loc = inttoptr i64 %a_loc to ptr\n'
            '  store volatile i64 7, ptr %p_loc, align 1\n'
            '  %a_40 = add i64 %sp, 40\n'
            '  %p_40 = inttoptr i64 %a_40 to ptr\n'
            '  %v_40 = load volatile i64, ptr %p_40, align 1, !tbaa !3\n'
            '  %a_80 = add i64 %sp, 80\n'
            '  %p_80 = inttoptr i64 %a_80 to ptr\n'
            '  %v_80 = load volatile i32, ptr %p_80, align 1\n'
            '  %z_80 = zext i32 %v_80 to i64\n'
            '  %sum = add i64 %v_40, %z_80\n'
            '  store i64 %__lkf_orig_0, ptr %arg_0, align 8\n'
            '  ret i64 %sum\n'
            '}\n'
            'define hidden x86_64_sysvcc noundef i64 @"blood$fear_out_fear_out.f_hoist_st_skip$2"(ptr %arg_0) {\n'
            'entry_alloca:\n'
            '  %__lkf_1 = alloca [128 x i8], align 16\n'
            '  %__lkf_r_1 = call { i64, ptr } asm sideeffect "call flex_lkf_enter_s2", '
            '"={rax},={r10},{rdi},1,{r11},~{r9},~{memory}"(ptr %arg_0, ptr %__lkf_1, i64 72)\n'
            '  %__lkf_orig_1 = extractvalue { i64, ptr } %__lkf_r_1, 0\n'
            '  %sp = load i64, ptr %arg_0, align 8\n'
            '  %a_40 = add i64 %sp, 40\n'
            '  %p_40 = inttoptr i64 %a_40 to ptr\n'
            '  store volatile i64 9, ptr %p_40, align 1\n'
            '  store i64 %__lkf_orig_1, ptr %arg_0, align 8\n'
            '  ret i64 0\n'
            '}\n'
        )
        out, n_fn, n_ops, b_saved = fpl._hoist_sargs_from_lkf_ir(ir)
        self.assertEqual(n_fn, 1)
        self.assertEqual(n_ops, 2)
        self.assertEqual(b_saved, 128)
        self.assertIn("%__lkf_0 = alloca [64 x i8], align 16", out)
        self.assertIn("call x86_64_sysvcc i64 @flex_sarg_ld64(i64 %__lkf_orig_0, i64 40)", out)
        self.assertIn("call x86_64_sysvcc i32 @flex_sarg_ld32(i64 %__lkf_orig_0, i64 80)", out)
        self.assertIn("declare x86_64_sysvcc i32 @flex_sarg_ld32(i64, i64) nounwind willreturn memory(read)", out)
        self.assertIn("declare x86_64_sysvcc i64 @flex_sarg_ld64(i64, i64) nounwind willreturn memory(read)", out)
        self.assertIn("call flex_lkf_enter_s2", out)  # mutated off=40 stays skipped

    def test_hoist_sargs_chained_neg_plus_pos_and_escape(self) -> None:
        ir = (
            'define hidden x86_64_sysvcc noundef i64 @"blood$fear_out_fear_out.f_chain_ok$1"(ptr %arg_0) {\n'
            'entry_alloca:\n'
            '  %__lkf_0 = alloca [208 x i8], align 16\n'
            '  %__lkf_r_0 = call { i64, ptr } asm sideeffect "call flex_lkf_enter", '
            '"={rax},={r10},{rdi},1,{r11},~{r9},~{memory}"(ptr nonnull %arg_0, ptr nonnull %__lkf_0, i64 136)\n'
            '  %sp = load i64, ptr %arg_0, align 8\n'
            '  %base = add i64 %sp, -100\n'
            '  %a48 = add i64 %base, 148\n'
            '  %p48 = inttoptr i64 %a48 to ptr\n'
            '  %v48 = load volatile i64, ptr %p48, align 1\n'
            '  %__lkf_orig_0 = extractvalue { i64, ptr } %__lkf_r_0, 0\n'
            '  store i64 %__lkf_orig_0, ptr %arg_0, align 8\n'
            '  ret i64 %v48\n'
            '}\n'
            'define hidden x86_64_sysvcc noundef i64 @"blood$fear_out_fear_out.f_chain_esc$2"(ptr %arg_0) {\n'
            'entry_alloca:\n'
            '  %__lkf_1 = alloca [208 x i8], align 16\n'
            '  %__lkf_r_1 = call { i64, ptr } asm sideeffect "call flex_lkf_enter", '
            '"={rax},={r10},{rdi},1,{r11},~{r9},~{memory}"(ptr nonnull %arg_0, ptr nonnull %__lkf_1, i64 136)\n'
            '  %sp = load i64, ptr %arg_0, align 8\n'
            '  %base = add i64 %sp, -100\n'
            '  %slot = alloca i64, align 8\n'
            '  store i64 %base, ptr %slot, align 8\n'
            '  %__lkf_orig_1 = extractvalue { i64, ptr } %__lkf_r_1, 0\n'
            '  store i64 %__lkf_orig_1, ptr %arg_0, align 8\n'
            '  ret i64 0\n'
            '}\n'
        )
        out, n_fn, n_ops, b_saved = fpl._hoist_sargs_from_lkf_ir(ir)
        self.assertEqual(n_fn, 1)
        self.assertEqual(n_ops, 1)
        self.assertEqual(b_saved, 64)
        self.assertIn("call x86_64_sysvcc i64 @flex_sarg_ld64(i64 %__lkf_orig_0, i64 48)", out)
        self.assertIn("call flex_lkf_enter", out)  # f_chain_esc stays skipped

    def test_hoist_sargs_neg_call_arg_allowed_and_indirect_rejected(self) -> None:
        ir = (
            'define hidden x86_64_sysvcc noundef i64 @"blood$fear_out_fear_out.f_neg_call$1"(ptr %arg_0) {\n'
            'entry_alloca:\n'
            '  %__lkf_0 = alloca [208 x i8], align 16\n'
            '  %__lkf_r_0 = call { i64, ptr } asm sideeffect "call flex_lkf_enter", '
            '"={rax},={r10},{rdi},1,{r11},~{r9},~{memory}"(ptr nonnull %arg_0, ptr nonnull %__lkf_0, i64 136)\n'
            '  %sp = load i64, ptr %arg_0, align 8\n'
            '  %loc = add i64 %sp, -120\n'
            '  %a48 = add i64 %sp, 48\n'
            '  %p48 = inttoptr i64 %a48 to ptr\n'
            '  %v48 = load volatile i64, ptr %p48, align 1\n'
            '  %r = call x86_64_sysvcc i64 @child(ptr %arg_0, i64 %loc, i64 %v48)\n'
            '  %__lkf_orig_0 = extractvalue { i64, ptr } %__lkf_r_0, 0\n'
            '  store i64 %__lkf_orig_0, ptr %arg_0, align 8\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc noundef i64 @"blood$fear_out_fear_out.f_neg_ind$2"(ptr %arg_0) {\n'
            'entry_alloca:\n'
            '  %__lkf_1 = alloca [208 x i8], align 16\n'
            '  %__lkf_r_1 = call { i64, ptr } asm sideeffect "call flex_lkf_enter", '
            '"={rax},={r10},{rdi},1,{r11},~{r9},~{memory}"(ptr nonnull %arg_0, ptr nonnull %__lkf_1, i64 136)\n'
            '  %sp = load i64, ptr %arg_0, align 8\n'
            '  %loc = add i64 %sp, -120\n'
            '  %r = call i64 %loc(i64 0)\n'
            '  %__lkf_orig_1 = extractvalue { i64, ptr } %__lkf_r_1, 0\n'
            '  store i64 %__lkf_orig_1, ptr %arg_0, align 8\n'
            '  ret i64 %r\n'
            '}\n'
        )
        out, n_fn, n_ops, b_saved = fpl._hoist_sargs_from_lkf_ir(ir)
        self.assertEqual(n_fn, 1)
        self.assertEqual(n_ops, 1)
        self.assertEqual(b_saved, 64)
        self.assertIn("call x86_64_sysvcc i64 @flex_sarg_ld64(i64 %__lkf_orig_0, i64 48)", out)
        self.assertIn("call flex_lkf_enter", out)  # f_neg_ind stays skipped

    def test_downgrade_de_mem_modes_and_trampolines(self) -> None:
        ir = (
            '@flex_nx_0_1111 = dso_local alias i64 (ptr, i64, i64, i64, i64, i64, i64), ptr @fn_nm\n'
            '@flex_nx_0_1111a = dso_local unnamed_addr alias i64 (ptr, i64, i64, i64, i64, i64, i64), ptr @"blood$q"\n'
            '@flex_nx_0_2222 = dso_local alias i64 (ptr, i64, i64, i64, i64, i64, i64), ptr @fn_ns\n'
            '@flex_nx_0_3333 = dso_local alias i64 (ptr, i64, i64, i64, i64, i64, i64), ptr @fn_full\n'
            'define dso_local x86_64_sysvcc i64 @flex_nx_0_4444(ptr noalias nocapture nonnull readnone align 8 dereferenceable(64) %arg_0, i64 %1) #0 {\n'
            '  ret i64 %1\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_nm(ptr noalias dereferenceable(64) %0, i64 %1) #0 {\n'
            '  %r = add i64 %1, 1\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @"blood$q"(ptr noalias noundef nonnull align 8 dereferenceable(64) %arg_0, i64 %1) #0 {\n'
            '  ret i64 %1\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_ns(ptr %0, i64 %1) {\n'
            '  %sp = load i64, ptr %0, align 8\n'
            '  %n = add i64 %sp, -16\n'
            '  store i64 %n, ptr %0, align 8\n'
            '  ret i64 %1\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_full(ptr %0, i64 %1) {\n'
            '  %g = getelementptr inbounds i8, ptr %0, i64 16\n'
            '  %v = load i64, ptr %g, align 8\n'
            '  ret i64 %v\n'
            '}\n'
        )
        out, renames, n_nm, n_ns, n_nr = fpl._downgrade_de_mem_modes_ir(ir)
        self.assertEqual((n_nm, n_ns, n_nr), (3, 1, 1))
        self.assertEqual(
            renames,
            {
                "flex_nx_0_1111": "flex_nm_0_1111",
                "flex_nx_0_1111a": "flex_nm_0_1111a",
                "flex_nx_0_2222": "flex_ns_0_2222",
                "flex_nx_0_3333": "flex_nr_0_3333",
                "flex_nx_0_4444": "flex_nm_0_4444",
            },
        )
        self.assertIn("@flex_nm_0_1111 = dso_local alias", out)
        self.assertIn("@flex_nm_0_1111a = dso_local unnamed_addr alias", out)
        self.assertIn("@flex_ns_0_2222 = dso_local alias", out)
        self.assertIn("@flex_nr_0_3333 = dso_local alias", out)
        self.assertIn("define dso_local x86_64_sysvcc i64 @flex_nm_0_4444(", out)

        for rax_m in (0, 1):
            for mk, exp_frame in (
                (1, 0x10 + (8 if rax_m else 0)),
                (2, 8 if rax_m else 0),
                (3, 0x20 + (8 if rax_m else 0)),
            ):
                dm = fpl._encode_de_mode(rax_m, 0, False, mk)
                self.assertEqual(fpl._decode_de_mode_ex(dm), (rax_m, 0, False, mk))
                self.assertEqual(fpl._de_frame_size(0, False, rax_m, mk), exp_frame)
                code = fpl._emit_direct_enter_trampoline(0x1000, 0, 0, rax_m, has_xmm=False, mem_kind=mk)
                uw = fpl._direct_enter_unwind_info(0, has_xmm=False, rax_mode=rax_m, mem_kind=mk)
                self.assertEqual(len(uw), fpl.DE_UNWIND_INFO_SIZE)
                if mk == 2 and rax_m == 0:
                    self.assertNotIn(b"\x48\x81\xEC", code)
                    self.assertIn(b"\x31\xFF", code)
                if mk == 3 and rax_m == 0:
                    self.assertIn(b"\x48\x81\xEC\x20\x00\x00\x00", code)
                    self.assertIn(b"\x48\x89\x44\x24\x18", code)
                    self.assertNotIn(b"\x75\xF4", code)

    def test_downgrade_de_mem_modes_interprocedural_sp_only(self) -> None:
        ir = (
            '@flex_nx_0_1001 = dso_local alias i64 (ptr, i64), ptr @fn_chain\n'
            '@flex_nx_0_1002 = dso_local alias i64 (ptr, i64), ptr @fn_lkf\n'
            '@flex_nx_0_1003 = dso_local alias i64 (ptr, i64), ptr @fn_bad_chain\n'
            '@flex_nx_0_1004 = dso_local alias i64 (ptr, i64), ptr @fn_ind\n'
            '@flex_nx_0_1005 = dso_local alias i64 (ptr, i64), ptr @fn_arg1\n'
            '@flex_nx_0_1006 = dso_local alias i64 (ptr, i64), ptr @fn_rec_a\n'
            '@flex_nx_0_1007 = dso_local alias i64 (ptr, i64), ptr @fn_ext\n'
            '@flex_nx_0_1008 = dso_local alias i64 (ptr, i64), ptr @fn_memset\n'
            '@flex_nx_0_1009 = dso_local alias i64 (ptr, i64), ptr @fn_byval\n'
            '@flex_nx_0_1010 = dso_local alias i64 (ptr, i64), ptr @fn_icall\n'
            '@flex_nx_0_1011 = dso_local alias i64 (ptr, i64), ptr @fn_spmem\n'
            '@flex_nx_0_1012 = dso_local alias i64 (ptr, i64), ptr @fn_gep_esc\n'
            '@flex_nx_0_1013 = dso_local alias i64 (ptr, i64), ptr @fn_hyphen\n'
            '@fn_alias_leaf = hidden alias i64 (ptr, i64), ptr @fn_leaf_sp\n'
            'declare i64 @ext_fn(ptr, i64)\n'
            'declare x86_64_sysvcc i64 @flex_icall_rax_sp8(ptr, i64, i64, i64, i64)\n'
            'declare x86_64_sysvcc i64 @flex_sysv_call_x64_sp_mem(i64, i64, i64, i64, i64, ptr)\n'
            'declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)\n'
            'define hidden x86_64_sysvcc i64 @fn_leaf_sp(ptr noundef %0, i64 %1) {\n'
            '  %sp = load i64, ptr %0, align 8\n'
            '  store i64 %sp, ptr %0, align 8\n'
            '  ret i64 %1\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_chain(ptr %0, i64 %1) {\n'
            '  %r = tail call x86_64_sysvcc i64 @fn_alias_leaf(ptr nonnull align 8 dereferenceable(64) %0, i64 %1) #0\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_lkf(ptr %0, i64 %1) {\n'
            '  %buf = alloca [128 x i8], align 16\n'
            '  %r = call { i64, ptr } asm sideeffect "call flex_lkf_enter_s2", "={rax},={r10},{rdi},1,{r11},~{r9},~{dirflag},~{fpsr},~{flags},~{memory}"(ptr nonnull %0, ptr %buf, i64 48)\n'
            '  %o = extractvalue { i64, ptr } %r, 0\n'
            '  %v = call x86_64_sysvcc i64 @fn_leaf_sp(ptr %0, i64 %o)\n'
            '  ret i64 %v\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_full_callee(ptr %0, i64 %1) {\n'
            '  %g = getelementptr inbounds i8, ptr %0, i64 48\n'
            '  %v = load i64, ptr %g, align 8\n'
            '  ret i64 %v\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_bad_chain(ptr %0, i64 %1) {\n'
            '  %r = call x86_64_sysvcc i64 @fn_full_callee(ptr %0, i64 %1)\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_ind(ptr %0, i64 %1) {\n'
            '  %fp = inttoptr i64 %1 to ptr\n'
            '  %r = call x86_64_sysvcc i64 %fp(ptr %0, i64 0)\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_arg1(ptr %0, i64 %1) {\n'
            '  %r = call x86_64_sysvcc i64 @fn_leaf_sp(ptr %0, ptr %0)\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_rec_a(ptr %0, i64 %1) {\n'
            '  %r = call x86_64_sysvcc i64 @fn_rec_b(ptr %0, i64 %1)\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_rec_b(ptr %0, i64 %1) {\n'
            '  %sp = load i64, ptr %0, align 8\n'
            '  %r = call x86_64_sysvcc i64 @fn_rec_a(ptr %0, i64 %sp)\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_ext(ptr %0, i64 %1) {\n'
            '  %r = call i64 @ext_fn(ptr %0, i64 %1)\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_memset(ptr %0, i64 %1) {\n'
            '  call void @llvm.memset.p0.i64(ptr %0, i8 0, i64 64, i1 false)\n'
            '  ret i64 %1\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_byval(ptr %0, i64 %1) {\n'
            '  %r = call x86_64_sysvcc i64 @fn_leaf_sp(ptr byval(i64) %0, i64 %1)\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_icall(ptr %0, i64 %1) {\n'
            '  %r = call x86_64_sysvcc i64 @flex_icall_rax_sp8(ptr nonnull %0, i64 %1, i64 0, i64 0, i64 0)\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_spmem(ptr %0, i64 %1) {\n'
            '  %r = call x86_64_sysvcc i64 @flex_sysv_call_x64_sp_mem(i64 %1, i64 0, i64 0, i64 0, i64 0, ptr nonnull %0)\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_gep_esc(ptr %0, i64 %1) {\n'
            '  %g = getelementptr inbounds i8, ptr %0, i64 16\n'
            '  %r = call i64 @ext_fn(ptr %g, i64 %1)\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @fn_hyphen(ptr %0, i64 %1) {\n'
            '  %r.i1.pre-phi = load i64, ptr %0, align 8\n'
            '  store i64 %r.i1.pre-phi, ptr %0, align 8, !tbaa !0\n'
            '  ret i64 %r.i1.pre-phi\n'
            '}\n'
        )
        out, renames, n_nm, n_ns, n_nr = fpl._downgrade_de_mem_modes_ir(ir)
        self.assertEqual((n_nm, n_ns, n_nr), (0, 4, 1))
        self.assertEqual(
            renames,
            {
                "flex_nx_0_1001": "flex_ns_0_1001",
                "flex_nx_0_1002": "flex_ns_0_1002",
                "flex_nx_0_1006": "flex_ns_0_1006",
                "flex_nx_0_1010": "flex_nr_0_1010",
                "flex_nx_0_1013": "flex_ns_0_1013",
            },
        )
        self.assertIn("@flex_ns_0_1001 = dso_local alias", out)
        self.assertIn("@flex_ns_0_1002 = dso_local alias", out)
        self.assertIn("@flex_ns_0_1006 = dso_local alias", out)
        self.assertIn("@flex_nr_0_1010 = dso_local alias", out)
        self.assertIn("@flex_ns_0_1013 = dso_local alias", out)
        for stayed in ("1003", "1004", "1005", "1007", "1008", "1009", "1011", "1012"):
            self.assertIn(f"@flex_nx_0_{stayed} = dso_local alias", out)

    def test_downgrade_de_mem_modes_internally_called_and_bkt1_kept(self) -> None:
        ir = (
            '@g = private constant [15 x i8] c"flex_nx_0_9999\\00"\n'
            'define dso_local x86_64_sysvcc i64 @flex_nx_0_2001(ptr %0, i64 %1) {\n'
            '  ret i64 %1\n'
            '}\n'
            'define dso_local x86_64_sysvcc i64 @flex_nx_0_2002(ptr %0, i64 %1) {\n'
            '  %r = call x86_64_sysvcc i64 @flex_nx_0_2001(ptr %0, i64 %1)\n'
            '  ret i64 %r\n'
            '}\n'
            'define dso_local x86_64_sysvcc i64 @flex_nx_1_2003(ptr %0, i64 %1) {\n'
            '  ret i64 %1\n'
            '}\n'
            'define dso_local x86_64_sysvcc i64 @flex_nx_0_9999(ptr %0, i64 %1) {\n'
            '  ret i64 %1\n'
            '}\n'
        )
        out, renames, n_nm, n_ns, n_nr = fpl._downgrade_de_mem_modes_ir(ir)
        self.assertEqual((n_nm, n_ns, n_nr), (2, 0, 0))
        self.assertEqual(renames, {"flex_nx_0_2001": "flex_nm_0_2001", "flex_nx_0_2002": "flex_nm_0_2002"})
        self.assertIn("define dso_local x86_64_sysvcc i64 @flex_nm_0_2001(", out)
        self.assertIn("call x86_64_sysvcc i64 @flex_nm_0_2001(", out)
        self.assertIn("define dso_local x86_64_sysvcc i64 @flex_nm_0_2002(", out)
        self.assertIn("define dso_local x86_64_sysvcc i64 @flex_nx_1_2003(", out)
        self.assertIn("define dso_local x86_64_sysvcc i64 @flex_nx_0_9999(", out)

    def test_lkf_home_slack_and_dead_shadow_conservative_on_array_banks(self) -> None:
        chunked_fn = (
            "pub fn f_chunked(mut mem: Mem, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u64 {\n"
            "    let r_rsp: u64 = mem.sp\n"
            "    let __v: [u64; 32] = [0u64; 32]\n"
            "    let __r: [u64; 2] = [a0, r_rsp]\n"
            "    0u64\n"
            "}\n"
            "fn f_chunked__c0(mut mem: Mem, mut __st: [u64], mut __v: [u64], __r: [u64]) {\n"
            "    fear_store_u32(mut mem, fear_add(__r[1u64], 24u64), 1u64)\n"
            "}\n"
        )
        self.assertEqual(fpl._compute_fn_home_slack(chunked_fn, sargs_mode=False), 48)
        self.assertEqual(fpl._compute_fn_home_slack(chunked_fn, sargs_mode=True), 80)
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            (d / "mod_0001.blood").write_text(chunked_fn, encoding="utf-8")
            shrunk, n_sh, b_saved = fpl._shrink_lkf_dead_shadow(
                d, {"f_chunked": 216}, set(), set(), set()
            )
            self.assertEqual((n_sh, b_saved), (0, 0))
            self.assertEqual(shrunk["f_chunked"], 216)

    def test_specialize_fear_vec_ir_swar_parity(self) -> None:
        ir = (
            "%S_v = type { i64, i64, i64, i64 }\n"
            "define i64 @test_vec() {\n"
            "  %d = alloca %S_v, align 8\n"
            "  %a = alloca %S_v, align 8\n"
            "  %b = alloca %S_v, align 8\n"
            "  call fastcc void @blood$fear_out_fear_out.fear_v_bin$20dfd5dd8e54ddc77b1897e34ea69df3(ptr sret(%S_v) align 8 %d, i64 24, i64 3, i64 128, ptr %a, ptr %b)\n"
            "  call fastcc void @blood$fear_out_fear_out.fear_v_bin$20dfd5dd8e54ddc77b1897e34ea69df3(ptr sret(%S_v) align 8 %d, i64 61, i64 1, i64 128, ptr %a, ptr %b)\n"
            "  call fastcc void @blood$fear_out_fear_out.fear_v_un_imm$9f0bc49cb2e98fc6c636e24e9c45e7ee(ptr sret(%S_v) align 8 %d, i64 52, i64 0, i64 128, ptr %a, i64 5)\n"
            "  call fastcc void @blood$fear_out_fear_out.fear_v_bin_imm$d78b789d8309e27525814e4d568f3823(ptr sret(%S_v) align 8 %d, i64 71, i64 0, i64 256, ptr %a, ptr %b, i64 49)\n"
            "  call fastcc void @blood$fear_out_fear_out.fear_v_bin_imm$d78b789d8309e27525814e4d568f3823(ptr sret(%S_v) align 8 %d, i64 93, i64 4, i64 128, ptr %a, ptr %b, i64 16)\n"
            "  ret i64 0\n"
            "}\n"
        )
        out, n_rw, n_hlp = fpl._specialize_fear_vec_ir(ir)
        self.assertEqual((n_rw, n_hlp), (4, 4))
        self.assertIn("@__pn_vec_bin_24_3_128(", out)
        self.assertIn("@__pn_vec_bin_61_1_128(", out)
        self.assertIn("@__pn_vec_un_imm_52_0_128_5(", out)
        self.assertIn("@__pn_vec_bin_imm_71_0_256_49(", out)
        self.assertIn("@blood$fear_out_fear_out.fear_v_bin_imm$d78b789d8309e27525814e4d568f3823(", out)
        self.assertIn("entry:", out)
        self.assertIn("phi i64 [ 0, %entry ]", out)
        self.assertNotIn("br label %loop\n  %ab =", out)

        # Verify bit-exact execution of every generated SWAR helper via host clang if available.
        clang_exe = shutil.which("clang")
        if clang_exe is not None:
            cases = [
                ("bin", 16, 0, 128, None), ("bin", 17, 0, 128, None), ("bin", 18, 0, 128, None), ("bin", 19, 0, 128, None),
                ("bin", 24, 1, 128, None), ("bin", 24, 3, 128, None), ("bin", 24, 3, 256, None), ("bin", 24, 4, 128, None),
                ("bin", 25, 3, 128, None),
                ("bin", 42, 1, 128, None), ("bin", 42, 2, 128, None), ("bin", 42, 3, 128, None),
                ("bin", 48, 3, 128, None), ("bin", 48, 3, 256, None), ("bin", 48, 4, 128, None),
                ("bin", 49, 3, 128, None), ("bin", 49, 3, 256, None), ("bin", 49, 4, 128, None),
                ("bin", 61, 1, 128, None), ("bin", 61, 1, 256, None),
                ("bin", 62, 1, 128, None), ("bin", 62, 2, 128, None), ("bin", 62, 3, 128, None), ("bin", 62, 3, 256, None),
                ("bin", 62, 4, 128, None), ("bin", 62, 4, 256, None),
                ("bin", 63, 3, 128, None), ("bin", 63, 3, 256, None), ("bin", 63, 4, 128, None), ("bin", 63, 4, 256, None),
                ("bin", 67, 4, 128, None), ("bin", 68, 4, 128, None),
                ("un", 64, 3, 256, None), ("un", 78, 3, 128, None), ("un", 81, 4, 128, None), ("un", 100, 4, 128, None),
                ("un_imm", 51, 0, 128, 0), ("un_imm", 51, 0, 128, 5), ("un_imm", 51, 0, 128, 8), ("un_imm", 51, 0, 128, 12), ("un_imm", 51, 0, 128, 16),
                ("un_imm", 52, 0, 128, 0), ("un_imm", 52, 0, 128, 5), ("un_imm", 52, 0, 128, 8), ("un_imm", 52, 0, 128, 12), ("un_imm", 52, 0, 128, 16),
                ("un_imm", 58, 3, 128, 0x93), ("un_imm", 59, 2, 128, 0x4E), ("un_imm", 60, 2, 128, 0xB1),
                ("bin_imm", 71, 0, 256, 0x31), ("bin_imm", 71, 0, 256, 0x82),
                ("bin_imm", 92, 1, 128, 0), ("bin_imm", 92, 1, 128, 7), ("bin_imm", 92, 1, 128, 16), ("bin_imm", 92, 1, 128, 25),
                ("bin_imm", 86, 1, 128, 5), ("bin_imm", 86, 2, 128, 7),
            ]
            # Validate IR syntax + semantics against pure-Python model using clang + execution!
            ir_lines = [
                "%S_v = type { i64, i64, i64, i64 }",
                "declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg) nounwind",
            ]
            wrappers = []
            for idx, (kind, intr, sub, bits, imm) in enumerate(cases):
                sym = f"h_{idx}"
                res = fpl._emit_fear_vec_swar_helper(sym, "%S_v", kind, intr, sub, bits, imm)
                self.assertIsNotNone(res, (kind, intr, sub, bits, imm))
                d = res[0].replace("available_externally ", "")
                ir_lines.append(d)
                if kind in ("bin", "bin_imm"):
                    wrappers.append(f"define void @w_{idx}(ptr %d, ptr %a, ptr %b) {{ call fastcc void @{sym}(ptr sret(%S_v) align 8 %d, ptr %a, ptr %b) ret void }}")
                else:
                    wrappers.append(f"define void @w_{idx}(ptr %d, ptr %a) {{ call fastcc void @{sym}(ptr sret(%S_v) align 8 %d, ptr %a) ret void }}")
            ir_lines.extend(wrappers)

            def _py_ref(kind: str, intr: int, sub: int, bits: int, imm: int | None, a: bytes, b: bytes) -> bytes:
                ec = 3 if sub == 0 else sub
                eb = {1: 8, 2: 16, 3: 32, 4: 64}[ec]
                esz = eb // 8
                mask = (1 << eb) - 1
                nw = 4 if bits >= 256 else 2
                n128 = 2 if bits >= 256 else 1
                out = bytearray(32)
                def gq(buf: bytes, i: int) -> int: return int.from_bytes(buf[i*8:(i+1)*8], "little")
                def sq(i: int, v: int) -> None: out[i*8:(i+1)*8] = (v & ((1<<64)-1)).to_bytes(8, "little")
                def ge(buf: bytes, i: int, ebs: int = esz) -> int: return int.from_bytes(buf[i*ebs:(i+1)*ebs], "little")
                def se(i: int, v: int, ebs: int = esz) -> None: out[i*ebs:(i+1)*ebs] = (v & ((1<<(ebs*8))-1)).to_bytes(ebs, "little")
                if kind == "bin":
                    if intr in (16, 17, 18, 19):
                        for i in range(nw):
                            av, bv = gq(a, i), gq(b, i)
                            sq(i, {16: av & bv, 17: av | bv, 18: av ^ bv, 19: (~av) & bv}[intr])
                    elif intr in (24, 25):
                        for i in range(bits // eb):
                            av, bv = ge(a, i), ge(b, i)
                            se(i, (av + bv) if intr == 24 else (av - bv))
                    elif intr == 42:
                        for i in range(bits // eb):
                            se(i, mask if ge(a, i) == ge(b, i) else 0)
                    elif intr in (48, 49):
                        cnt = gq(b, 0)
                        for i in range(bits // eb):
                            av = ge(a, i)
                            se(i, 0 if cnt >= eb else ((av << cnt) if intr == 48 else (av >> cnt)))
                    elif intr == 61:
                        for l in range(n128):
                            base = l * 16
                            for k in range(16):
                                ctrl = b[base + k]
                                out[base + k] = 0 if (ctrl & 0x80) else a[base + (ctrl & 15)]
                    elif intr in (62, 63):
                        per = 128 // eb; half = per // 2; off = half if intr == 63 else 0
                        for l in range(n128):
                            base = l * per
                            for k in range(half):
                                se(base + 2*k, ge(a, base + off + k))
                                se(base + 2*k + 1, ge(b, base + off + k))
                    elif intr == 67:
                        sq(0, gq(a, 0)); sq(1, gq(b, 0)); sq(2, gq(a, 2)); sq(3, gq(b, 2))
                    elif intr == 68:
                        sq(0, gq(b, 1)); sq(1, gq(a, 1)); sq(2, gq(b, 3)); sq(3, gq(a, 3))
                elif kind == "un":
                    if intr == 64:
                        v0 = ge(a, 0)
                        for i in range(bits // eb): se(i, v0)
                    elif intr == 78:
                        nd = 8 if bits >= 256 else 4
                        for i in range(nd):
                            sv = struct.unpack_from("<i", a, i * 4)[0]
                            struct.pack_into("<f", out, i * 4, float(sv))
                    elif intr == 81:
                        nq = 4 if bits >= 256 else 2
                        for i in range(nq):
                            sv = struct.unpack_from("<i", a, i * 4)[0]
                            struct.pack_into("<d", out, i * 8, float(sv))
                    elif intr == 100:
                        nq = 4 if bits >= 256 else 2
                        for i in range(nq):
                            fv = struct.unpack_from("<f", a, i * 4)[0]
                            struct.pack_into("<d", out, i * 8, float(fv))
                elif kind == "un_imm" and imm is not None:
                    if intr in (51, 52):
                        sh = imm & 0xFF
                        if sh < 16:
                            for l in range(n128):
                                base = l * 16
                                for k in range(16):
                                    if intr == 51 and k >= sh: out[base + k] = a[base + k - sh]
                                    elif intr == 52 and k + sh < 16: out[base + k] = a[base + k + sh]
                    elif intr == 58:
                        for l in range(n128):
                            for k in range(4):
                                se(l*4 + k, ge(a, l*4 + ((imm >> (k*2)) & 3), 4), 4)
                    elif intr in (59, 60):
                        for l in range(n128):
                            for k in range(8):
                                if intr == 59 and k < 4: sel = (imm >> (k*2)) & 3
                                elif intr == 60 and k >= 4: sel = 4 + ((imm >> ((k-4)*2)) & 3)
                                else: sel = k
                                se(l*8 + k, ge(a, l*8 + sel, 2), 2)
                elif kind == "bin_imm" and imm is not None:
                    if intr == 71:
                        def pick(sel: int) -> tuple[int, int]:
                            if sel & 8: return (0, 0)
                            return [(gq(a,0), gq(a,1)), (gq(a,2), gq(a,3)), (gq(b,0), gq(b,1)), (gq(b,2), gq(b,3))][sel & 3]
                        l0, l1 = pick(imm & 0xF); h0, h1 = pick((imm >> 4) & 0xF)
                        sq(0, l0); sq(1, l1); sq(2, h0); sq(3, h1)
                    elif intr == 92:
                        sh = imm & 0xFF
                        for l in range(n128):
                            base = l * 16
                            for k in range(16):
                                si = k + sh
                                out[base + k] = b[base + si] if si < 16 else (a[base + si - 16] if si < 32 else 0)
                    elif intr == 86:
                        out[0:16] = a[0:16]
                        se(imm & ((128 // eb) - 1), ge(b, 0))
                return bytes(out)

            a_bytes = bytes((i * 37 + 13) & 0xFF for i in range(32))
            b_bytes = bytes((i * 53 + 7) & 0xFF for i in range(32))
            b_sh = (3).to_bytes(8, "little") + b_bytes[8:]
            b_sh_oob = (64).to_bytes(8, "little") + b_bytes[8:]
            c_src = [
                "#include <stdint.h>",
                "#include <stdio.h>",
                "#include <string.h>",
            ]
            for idx, (kind, _, _, _, _) in enumerate(cases):
                if kind in ("bin", "bin_imm"):
                    c_src.append(f"extern void w_{idx}(uint8_t*, const uint8_t*, const uint8_t*);")
                else:
                    c_src.append(f"extern void w_{idx}(uint8_t*, const uint8_t*);")
            c_src.append("int main(void) {")
            def _carr(nm: str, bs: bytes) -> str:
                return f"const uint8_t {nm}[32] = {{" + ",".join(str(x) for x in bs) + "};"
            c_src.append(_carr("A", a_bytes))
            c_src.append(_carr("B0", b_bytes))
            c_src.append(_carr("BSH", b_sh))
            c_src.append(_carr("BOOB", b_sh_oob))
            c_src.append("uint8_t d[32], alias[32];")
            for idx, (kind, intr, sub, bits, imm) in enumerate(cases):
                b_opts = [("BSH", b_sh), ("BOOB", b_sh_oob)] if intr in (48, 49) else [("B0", b_bytes)]
                for bnm, bb in b_opts:
                    exp = _py_ref(kind, intr, sub, bits, imm, a_bytes, bb)
                    c_src.append(_carr(f"E_{idx}_{bnm}", exp))
                    if kind in ("bin", "bin_imm"):
                        c_src.append(f"memset(d, 0xAA, 32); w_{idx}(d, A, {bnm}); if (memcmp(d, E_{idx}_{bnm}, 32) != 0) {{ printf(\"FAIL {idx} {bnm}\\n\"); return 1; }}")
                        c_src.append(f"memcpy(alias, A, 32); w_{idx}(alias, alias, {bnm}); if (memcmp(alias, E_{idx}_{bnm}, 32) != 0) {{ printf(\"FAIL ALIAS {idx} {bnm}\\n\"); return 2; }}")
                    else:
                        c_src.append(f"memset(d, 0xAA, 32); w_{idx}(d, A); if (memcmp(d, E_{idx}_{bnm}, 32) != 0) {{ printf(\"FAIL {idx}\\n\"); return 1; }}")
                        c_src.append(f"memcpy(alias, A, 32); w_{idx}(alias, alias); if (memcmp(alias, E_{idx}_{bnm}, 32) != 0) {{ printf(\"FAIL ALIAS {idx}\\n\"); return 2; }}")
            c_src.append("return 0; }")
            with tempfile.TemporaryDirectory() as td:
                tdp = pathlib.Path(td)
                llp = tdp / "swar.ll"
                cp = tdp / "chk.c"
                exep = tdp / "chk"
                llp.write_text("\n".join(ir_lines) + "\n", encoding="utf-8")
                cp.write_text("\n".join(c_src) + "\n", encoding="utf-8")
                subprocess.run([clang_exe, "-O1", str(llp), str(cp), "-o", str(exep)], check=True)
                subprocess.run([str(exep)], check=True)

    def test_inline_fear_atomic_bt_and_hal_lock_bt(self) -> None:
        self.assertIn("hal_flex_lock_bt_u16", fpl._NATIVE_INLINE_DEFS)
        self.assertIn("hal_flex_lock_bt_u32", fpl._NATIVE_INLINE_DEFS)
        self.assertIn("hal_flex_lock_bt_u64", fpl._NATIVE_INLINE_DEFS)
        bt_def = fpl._fear_inline_body("fear_atomic_bt", "i64", "blood$fear_out_fear_out.fear_atomic_bt$deadbeef")
        self.assertIsNotNone(bt_def)
        clang_exe = shutil.which("clang")
        if clang_exe is not None:
            ir = (
                fpl._NATIVE_INLINE_DEFS["hal_flex_lock_bt_u16"].replace("available_externally ", "dso_local ").replace("alwaysinline ", "")
                + "\n"
                + fpl._NATIVE_INLINE_DEFS["hal_flex_lock_bt_u32"].replace("available_externally ", "dso_local ").replace("alwaysinline ", "")
                + "\n"
                + fpl._NATIVE_INLINE_DEFS["hal_flex_lock_bt_u64"].replace("available_externally ", "dso_local ").replace("alwaysinline ", "")
                + "\n"
                + bt_def.replace("available_externally ", "").replace("alwaysinline ", "")
                + "\ndefine dso_local i64 @test_bt(ptr %m, i64 %a, i64 %b) {\n"
                + "  %r = call fastcc i64 @blood$fear_out_fear_out.fear_atomic_bt$deadbeef(ptr %m, i64 0, i64 8, i64 %a, i64 %b)\n"
                + "  ret i64 %r\n}\n"
            )
            with tempfile.TemporaryDirectory() as td:
                tdp = pathlib.Path(td)
                llp = tdp / "bt.ll"
                sp = tdp / "bt.s"
                llp.write_text(ir, encoding="utf-8")
                subprocess.run(
                    [clang_exe, "--target=x86_64-pc-windows-msvc", "-O2", "-mno-sse", "-S", str(llp), "-o", str(sp)],
                    check=True,
                )
                asm = sp.read_text(encoding="utf-8")
                self.assertIn("lock", asm)
                self.assertIn("btsq", asm)
                self.assertIn("btsl", asm)
                self.assertIn("btsw", asm)
                self.assertIn("setb", asm)
                self.assertNotIn("callq", asm[asm.find("test_bt:"):])
            opt_exe = shutil.which("opt")
            if opt_exe is not None:
                # Regression test: LLVM 19 gvn-sink must not fold sibling bts/btr/btc asm calls into select(asm).
                gv_ir = (
                    bt_def.replace("available_externally ", "internal ")
                    + "\ndefine dso_local i64 @test_bt_gvnsink(i1 %c, ptr %m, i64 %a, i64 %b) {\n"
                    + "  br i1 %c, label %t, label %e\nt:\n"
                    + "  %r0 = call fastcc i64 @blood$fear_out_fear_out.fear_atomic_bt$deadbeef(ptr %m, i64 0, i64 4, i64 %a, i64 %b)\n"
                    + "  br label %merge\ne:\n"
                    + "  %r1 = call fastcc i64 @blood$fear_out_fear_out.fear_atomic_bt$deadbeef(ptr %m, i64 1, i64 4, i64 %a, i64 %b)\n"
                    + "  br label %merge\nmerge:\n"
                    + "  %r = phi i64 [ %r0, %t ], [ %r1, %e ]\n"
                    + "  ret i64 %r\n}\n"
                )
                with tempfile.TemporaryDirectory() as td:
                    tdp = pathlib.Path(td)
                    llp = tdp / "gv.ll"
                    llp.write_text(gv_ir, encoding="utf-8")
                    subprocess.run(
                        [opt_exe, "-passes=default<Oz>,function(gvn-hoist,gvn-sink,dse,instcombine<no-verify-fixpoint>,simplifycfg)", str(llp), "-o", str(tdp / "gv.bc")],
                        check=True,
                    )

    def test_inline_fear_sys_cr_msr_tsc(self) -> None:
        rdcr = fpl._fear_inline_body("fear_sys_rdcr", "i64", "blood$fear_out_fear_out.fear_sys_rdcr$aa")
        wrcr = fpl._fear_inline_body("fear_sys_wrcr", "i8", "blood$fear_out_fear_out.fear_sys_wrcr$bb")
        rdtsc = fpl._fear_inline_body("fear_sys_rdtsc", "i64", "blood$fear_out_fear_out.fear_sys_rdtsc$cc")
        rdmsr = fpl._fear_inline_body("fear_sys_rdmsr", "i64", "blood$fear_out_fear_out.fear_sys_rdmsr$dd")
        wrmsr = fpl._fear_inline_body("fear_sys_wrmsr", "i8", "blood$fear_out_fear_out.fear_sys_wrmsr$ee")
        for d in (rdcr, wrcr, rdtsc, rdmsr, wrmsr):
            self.assertIsNotNone(d)
        opt_exe = shutil.which("opt")
        clang_exe = shutil.which("clang")
        if opt_exe is not None and clang_exe is not None:
            ir = "\n".join(x.replace("available_externally ", "internal ") for x in (rdcr, wrcr, rdtsc, rdmsr, wrmsr)) + (
                "\ndefine dso_local i64 @t_cr(i1 %c, ptr %m, i64 %v) {\n"
                "  br i1 %c, label %a, label %b\na:\n"
                "  %x0 = call fastcc i64 @blood$fear_out_fear_out.fear_sys_rdcr$aa(ptr %m, i64 8)\n"
                "  %y0 = call fastcc i8 @blood$fear_out_fear_out.fear_sys_wrcr$bb(ptr %m, i64 8, i64 %v)\n"
                "  br label %done\nb:\n"
                "  %x1 = call fastcc i64 @blood$fear_out_fear_out.fear_sys_rdcr$aa(ptr %m, i64 3)\n"
                "  %y1 = call fastcc i8 @blood$fear_out_fear_out.fear_sys_wrcr$bb(ptr %m, i64 3, i64 %v)\n"
                "  br label %done\ndone:\n"
                "  %x = phi i64 [ %x0, %a ], [ %x1, %b ]\n"
                "  %t = call fastcc i64 @blood$fear_out_fear_out.fear_sys_rdtsc$cc(ptr %m)\n"
                "  %ms = call fastcc i64 @blood$fear_out_fear_out.fear_sys_rdmsr$dd(ptr %m, i64 16)\n"
                "  %w = call fastcc i8 @blood$fear_out_fear_out.fear_sys_wrmsr$ee(ptr %m, i64 16, i64 %ms)\n"
                "  %s = add i64 %x, %t\n"
                "  ret i64 %s\n}\n"
            )
            with tempfile.TemporaryDirectory() as td:
                tdp = pathlib.Path(td)
                llp = tdp / "sys.ll"
                bcp = tdp / "sys.bc"
                sp = tdp / "sys.s"
                llp.write_text(ir, encoding="utf-8")
                subprocess.run(
                    [opt_exe, "-passes=default<Oz>,function(gvn-hoist,gvn-sink,dse,instcombine<no-verify-fixpoint>,simplifycfg)", str(llp), "-o", str(bcp)],
                    check=True,
                )
                subprocess.run(
                    [clang_exe, "--target=x86_64-pc-windows-msvc", "-O2", "-mno-sse", "-S", str(bcp), "-o", str(sp)],
                    check=True,
                )
                asm = sp.read_text(encoding="utf-8")
                self.assertIn("%cr8", asm)
                self.assertIn("%cr3", asm)
                self.assertIn("rdtsc", asm)
                self.assertIn("rdmsr", asm)
                self.assertIn("wrmsr", asm)
                self.assertNotIn("callq", asm[asm.find("t_cr:"):])

    def test_inline_fear_sys_io_cpuid_cx16(self) -> None:
        cx16 = fpl._NATIVE_INLINE_DEFS["hal_flex_cmpxchg16b"]
        cpuid = fpl._fear_inline_body("fear_sys_cpuid", "i64", "blood$fear_out_fear_out.fear_sys_cpuid$a1")
        cpuid_r = fpl._fear_inline_body("fear_sys_cpuid_reg", "i64", "blood$fear_out_fear_out.fear_sys_cpuid_reg$a2")
        pin = fpl._fear_inline_body("fear_sys_port_in", "i64", "blood$fear_out_fear_out.fear_sys_port_in$a3")
        pout = fpl._fear_inline_body("fear_sys_port_out", "i8", "blood$fear_out_fear_out.fear_sys_port_out$a4")
        ldmx = fpl._fear_inline_body("fear_sys_ldmxcsr", "i8", "blood$fear_out_fear_out.fear_sys_ldmxcsr$a5")
        stmx = fpl._fear_inline_body("fear_sys_stmxcsr", "i64", "blood$fear_out_fear_out.fear_sys_stmxcsr$a6")
        cet = fpl._fear_inline_body("fear_sys_cet", "i64", "blood$fear_out_fear_out.fear_sys_cet$a7")
        swg = fpl._fear_inline_body("fear_sys_swapgs", "i8", "blood$fear_out_fear_out.fear_sys_swapgs$a8")
        pau = fpl._fear_inline_body("fear_sys_pause", "i8", "blood$fear_out_fear_out.fear_sys_pause$a9")
        inv = fpl._fear_inline_body("fear_sys_invlpg", "i8", "blood$fear_out_fear_out.fear_sys_invlpg$b0")
        for d in (cpuid, cpuid_r, pin, pout, ldmx, stmx, cet, swg, pau, inv):
            self.assertIsNotNone(d)
        # Ensure _FEAR_INLINE_NAMES covers all new helpers plus rflags_rd/wr_if.
        for nm in (
            "fear_sys_rflags_rd", "fear_sys_rflags_wr_if", "fear_sys_pause", "fear_sys_invlpg",
            "fear_sys_swapgs", "fear_sys_ldmxcsr", "fear_sys_stmxcsr", "fear_sys_cet",
            "fear_sys_cpuid", "fear_sys_cpuid_reg", "fear_sys_port_in", "fear_sys_port_out",
        ):
            self.assertRegex(
                f"declare hidden fastcc i64 @blood$fear_out_fear_out.{nm}$deadbeef(ptr)",
                fpl._FEAR_INLINE_DECL_RE,
            )
        opt_exe = shutil.which("opt")
        clang_exe = shutil.which("clang")
        if opt_exe is not None and clang_exe is not None:
            defs = [cx16, cpuid, cpuid_r, pin, pout, ldmx, stmx, cet, swg, pau, inv]
            ir = "\n".join(x.replace("available_externally ", "internal ") for x in defs) + (
                "\ndefine dso_local i64 @t_sys2(i1 %c, ptr %m, i64 %p, i64 %v) {\n"
                "  br i1 %c, label %a, label %b\na:\n"
                "  %i1 = call fastcc i64 @blood$fear_out_fear_out.fear_sys_port_in$a3(ptr %m, i64 %p, i64 1)\n"
                "  %o1 = call fastcc i8 @blood$fear_out_fear_out.fear_sys_port_out$a4(ptr %m, i64 %p, i64 %v, i64 1)\n"
                "  br label %done\nb:\n"
                "  %i2 = call fastcc i64 @blood$fear_out_fear_out.fear_sys_port_in$a3(ptr %m, i64 %p, i64 4)\n"
                "  %o2 = call fastcc i8 @blood$fear_out_fear_out.fear_sys_port_out$a4(ptr %m, i64 %p, i64 %v, i64 4)\n"
                "  br label %done\ndone:\n"
                "  %iv = phi i64 [ %i1, %a ], [ %i2, %b ]\n"
                "  %c0 = call fastcc i64 @blood$fear_out_fear_out.fear_sys_cpuid$a1(i64 1, i64 0)\n"
                "  %c2 = call fastcc i64 @blood$fear_out_fear_out.fear_sys_cpuid_reg$a2(i64 7, i64 0, i64 2)\n"
                "  %mx0 = call fastcc i8 @blood$fear_out_fear_out.fear_sys_ldmxcsr$a5(ptr %m, i64 %v)\n"
                "  %mx1 = call fastcc i64 @blood$fear_out_fear_out.fear_sys_stmxcsr$a6(ptr %m)\n"
                "  %ct = call fastcc i64 @blood$fear_out_fear_out.fear_sys_cet$a7(ptr %m, i64 0, i64 %iv)\n"
                "  %sw = call fastcc i8 @blood$fear_out_fear_out.fear_sys_swapgs$a8(ptr %m)\n"
                "  %pa = call fastcc i8 @blood$fear_out_fear_out.fear_sys_pause$a9(ptr %m)\n"
                "  %il = call fastcc i8 @blood$fear_out_fear_out.fear_sys_invlpg$b0(ptr %m, i64 %p)\n"
                "  %ok = call i8 @hal_flex_cmpxchg16b(i64 %p, i64 %c0, i64 %c2, i64 %ct, i64 %mx1)\n"
                "  %oz = zext i8 %ok to i64\n"
                "  ret i64 %oz\n}\n"
            )
            with tempfile.TemporaryDirectory() as td:
                tdp = pathlib.Path(td)
                llp = tdp / "s2.ll"
                bcp = tdp / "s2.bc"
                sp = tdp / "s2.s"
                llp.write_text(ir, encoding="utf-8")
                subprocess.run(
                    [opt_exe, "-passes=default<Oz>,function(gvn-hoist,gvn-sink,dse,instcombine<no-verify-fixpoint>,simplifycfg)", str(llp), "-o", str(bcp)],
                    check=True,
                )
                subprocess.run(
                    [clang_exe, "--target=x86_64-pc-windows-msvc", "-O2", "-mno-sse", "-march=x86-64", "-S", str(bcp), "-o", str(sp)],
                    check=True,
                )
                asm = sp.read_text(encoding="utf-8")
                for needle in ("cpuid", "inb", "inl", "outb", "outl", "swapgs", "pause", "invlpg", "cmpxchg16b"):
                    self.assertIn(needle, asm)
                self.assertNotIn("callq", asm[asm.find("t_sys2:"):])

    def test_regcall_internal_ir_and_bthnk(self) -> None:
        ir = (
            'declare x86_64_sysvcc i64 @flex_memset_6c3a40(ptr, i64, i64, i64)\n'
            '@flex_nx_0_1234 = alias i64 (ptr, i64, i64, i64, i64), ptr @"blood$f_a"\n'
            'define internal x86_64_sysvcc i64 @"blood$f_a"(ptr %m, i64 %a0, i64 %a1, i64 %a2, i64 %a3) {\n'
            '  %x = call x86_64_sysvcc i64 @flex_memset_6c3a40(ptr %m, i64 %a0, i64 %a1, i64 %a2)\n'
            '  %y = call x86_64_sysvcc i64 @"blood$f_b"(ptr %m, i64 %x, i64 %a3, i64 0, i64 0)\n'
            '  ret i64 %y\n'
            '}\n'
            'define internal x86_64_sysvcc i64 @"blood$f_b"(ptr %m, i64 %a0, i64 %a1, i64 %a2, i64 %a3) {\n'
            '  %z = add i64 %a0, %a1\n'
            '  ret i64 %z\n'
            '}\n'
        )
        out, nd, nc = fpl._convert_internal_sysv_to_regcall_ir(ir)
        self.assertEqual(nd, 2)
        self.assertEqual(nc, 1)
        self.assertIn('define internal x86_regcallcc i64 @"blood$f_a"', out)
        self.assertIn('define internal x86_regcallcc i64 @"blood$f_b"', out)
        self.assertIn('call x86_regcallcc i64 @"blood$f_b"', out)
        self.assertIn('call x86_64_sysvcc i64 @flex_memset_6c3a40(', out)
        # Verify regcall trampoline uses mov %r8,%rdi; mov %r9,%rsi and lea (%rsp),%rax / xor %eax,%eax.
        t_nm = fpl._emit_direct_enter_trampoline(0x2000000, 0x2000000, 0, 0, has_xmm=False, mem_kind=2, regcall=True)
        self.assertIn(b"\x4c\x89\xc7\x4c\x89\xce\x31\xc0", t_nm)
        t_sp = fpl._emit_direct_enter_trampoline(0x2000000, 0x2000000, 0, 0, has_xmm=False, mem_kind=1, regcall=True)
        self.assertIn(b"\x48\x8d\x04\x24", t_sp)
        t_sysv = fpl._emit_direct_enter_trampoline(0x2000000, 0x2000000, 0, 0, has_xmm=False, mem_kind=2, regcall=False)
        self.assertEqual(len(t_sysv) - len(t_nm), 3)

    def test_bthnk_a4_compact_mode3_mode4(self) -> None:
        c3 = fpl._emit_compact_common_trampoline(0x2000100, 0x2000000, preserve_rax=3)
        c4 = fpl._emit_compact_common_trampoline(0x2000200, 0x2000000, preserve_rax=4)
        self.assertEqual(len(c3), fpl.BTHNK_COMPACT_COMMON_A4_NO_RAX_SIZE)
        self.assertEqual(len(c4), fpl.BTHNK_COMPACT_COMMON_A4_PRAX_SIZE)
        # sub rsp, 0x20 / 0x28 and movsxd [rsp + 0x50 / 0x60]
        self.assertIn(b"\x48\x83\xEC\x20", c3)
        self.assertIn(b"\x4C\x63\x5C\x24\x50", c3)
        self.assertIn(b"\x48\x83\xEC\x28", c4)
        self.assertIn(b"\x4C\x63\x5C\x24\x60", c4)
        self.assertNotIn(b"\xA0\x00\x00\x00", c3)
        bmeta = fpl._build_bmeta_payload(
            patched_total=1,
            pay_exports={
                "g_flex_image_base": 0x1000,
                "g_flex_native_trap_count": 0x1008,
                "g_flex_native_last_trap_kind": 0x1010,
                "g_flex_native_p0_hooks": 0x1018,
            },
            delta_rva=0x100000,
            rva_btext=0x200000,
            btext_size=0x10000,
            rva_first_blood_fn=0x200000,
            rva_ki_init_boot_structs=0,
            bthnk_mode="compact",
            direct_enter_modes=[3, 4],
        )
        self.assertEqual(len(bmeta), fpl.BMETA_COMPACT_SIZE + 2 * fpl.DE_UNWIND_INFO_SIZE)
        raw, srvas, pdata = fpl._emit_bthnk_bytes(
            0x2000000, [(0x1200000, 3), (0x1200100, 4)], bthnk_mode="compact", bmeta_rva=0x2100000
        )
        self.assertEqual(len(srvas), 2)
        self.assertGreater(len(raw), 300)
        self.assertGreaterEqual(len(pdata), 7)

    def test_specialize_fear_vec_sse2_ir(self) -> None:
        ir = (
            '%S_v = type { i64, i64, i64, i64 }\n'
            'declare i32 @__C_specific_handler(...)\n'
            'declare hidden fastcc void @blood$fear_out_fear_out.fear_v_bin$20dfd5dd8e54ddc77b1897e34ea69df3(ptr sret(%S_v) align 8, i64, i64, i64, ptr, ptr)\n'
            'declare hidden fastcc void @blood$fear_out_fear_out.fear_v_un_imm$9f0bc49cb2e98fc6c636e24e9c45e7ee(ptr sret(%S_v) align 8, i64, i64, i64, ptr, i64)\n'
            '@flex_nx_0_521d04 = dso_local alias i64 (ptr, i64, i64, i64, i64), ptr @"blood$fear_out_fear_out.f_sub_140521d04$abcd"\n'
            'define hidden x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_sub_140521d04$abcd"(ptr %m, i64 %a0, i64 %a1, i64 %a2, i64 %a3) nounwind align 1 personality ptr @__C_specific_handler {\n'
            '  %d = alloca %S_v, align 8\n'
            '  %p = inttoptr i64 %a0 to ptr\n'
            '  %q = inttoptr i64 %a1 to ptr\n'
            '  call x86_64_sysvcc void @blood$fear_out_fear_out.fear_v_bin$20dfd5dd8e54ddc77b1897e34ea69df3(ptr sret(%S_v) align 8 %d, i64 24, i64 3, i64 128, ptr %p, ptr %q)\n'
            '  call fastcc void @blood$fear_out_fear_out.fear_v_un_imm$9f0bc49cb2e98fc6c636e24e9c45e7ee(ptr sret(%S_v) align 8 %d, i64 52, i64 0, i64 128, ptr %d, i64 4)\n'
            '  call fastcc void @blood$fear_out_fear_out.fear_v_bin$20dfd5dd8e54ddc77b1897e34ea69df3(ptr sret(%S_v) align 8 %d, i64 61, i64 1, i64 128, ptr %d, ptr %q)\n'
            '  %r = load i64, ptr %d, align 8\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @caller(ptr %m, i64 %a0, i64 %a1) nounwind {\n'
            '  %r = call x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_sub_140521d04$abcd"(ptr %m, i64 %a0, i64 %a1, i64 0, i64 0)\n'
            '  ret i64 %r\n'
            '}\n'
        )
        out, nrw, nhlp, nw64 = fpl._specialize_fear_vec_sse2_ir(ir)
        self.assertEqual(nrw, 3)
        self.assertEqual(nhlp, 3)
        self.assertEqual(nw64, 1)
        self.assertIn('define hidden win64cc i64 @"blood$fear_out_fear_out.f_sub_140521d04$abcd"', out)
        self.assertIn('"target-features"="+sse2"', out)
        self.assertIn('define dso_local x86_64_sysvcc i64 @flex_nx_0_521d04(', out)
        self.assertIn('call win64cc i64 @"blood$fear_out_fear_out.f_sub_140521d04$abcd"', out)
        opt_exe = shutil.which("opt")
        clang_exe = shutil.which("clang")
        if opt_exe is not None and clang_exe is not None:
            with tempfile.TemporaryDirectory() as td:
                tdp = pathlib.Path(td)
                llp = tdp / "vsse.ll"
                sp = tdp / "vsse.s"
                llp.write_text('target triple = "x86_64-pc-windows-msvc"\n' + out, encoding="utf-8")
                subprocess.run([opt_exe, "-passes=default<Oz>", str(llp), "-o", str(tdp / "vsse.bc")], check=True)
                subprocess.run(
                    [clang_exe, "--target=x86_64-pc-windows-msvc", "-Oz", "-mno-sse", "-mno-avx", "-S", str(tdp / "vsse.bc"), "-o", str(sp)],
                    check=True,
                )
                asm = sp.read_text(encoding="utf-8")
                self.assertIn("paddd", asm)
                self.assertIn("psrldq", asm)

    def test_outline_lkf_and_pop_suffix(self) -> None:
        lines = []
        for i in range(8):
            lines += [
                f"fn_{i}:",
                f"\t.seh_proc fn_{i}",
                "\t.seh_endprologue",
                "\tleaq\t64(%rsp), %r10",
                "\tmovl\t$104, %r11d",
                "\t#APP",
                "\tcallq\tflex_lkf_enter_s2",
                "\t#NO_APP",
                "\tmovq\t%rbx, %rdi",
                "\tcallq\tflex_nm_0_1234",
                "\tmovq\t%r12, %rsi",
                "\tmovq\t%r13, %rdx",
                "\tmovq\t%r14, %rcx",
                f"\taddq\t${1000 + i * 16}, %rsp",
                "\tpopq\t%rbx",
                "\tpopq\t%r12",
                "\tpopq\t%r13",
                "\tpopq\t%r14",
                "\tpopq\t%r15",
                "\tpopq\t%rbp",
                "\tretq",
                "\t.seh_endproc",
            ]
        out, n_hlp, est = fpl._outline_seh_safe_asm("\n".join(lines) + "\n")
        self.assertGreater(n_hlp, 0)
        self.assertGreater(est, 0)
        self.assertIn("\tcallq\t__pn_lkf_0", out)
        self.assertIn("leaq\t72(%rsp), %r10", out)
        self.assertIn("jmp\tflex_lkf_enter_s2", out)
        self.assertIn("\tjmp\t__pn_epi_0", out)
        # `__pn_ol_t_0` tail-jumps to `flex_nm_0_1234`, so Pass 2 must NOT place it in a
        # non-final `callq` slot (extra 8 B return address leaves `%rsp % 16 == 0`).
        self.assertNotIn("\tcallq\t__pn_ol2_0", out)

    def test_strip_private_frame_volatile_and_batch18_inlines(self) -> None:
        ir = (
            'define internal i64 @f(ptr %arg_0, i64 %ext) {\n'
            '  %sp = load i64, ptr %arg_0, align 8\n'
            '  %neg = add i64 %sp, -16\n'
            '  %pos = add i64 %sp, 16\n'
            '  %pneg = inttoptr i64 %neg to ptr\n'
            '  %ppos = inttoptr i64 %pos to ptr\n'
            '  %pext = inttoptr i64 %ext to ptr\n'
            '  store volatile i64 0, ptr %pneg, align 1\n'
            '  %v0 = load volatile i64, ptr %pneg, align 1\n'
            '  store volatile i64 %v0, ptr %ppos, align 1\n'
            '  %v1 = load volatile i64, ptr %pext, align 1\n'
            '  ret i64 %v1\n'
            '}\n'
        )
        out, n_fn, n_ld, n_st = fpl._strip_private_frame_volatile_ir(ir)
        self.assertEqual((n_fn, n_ld, n_st), (1, 1, 1))
        self.assertIn("store i64 0, ptr %pneg, align 1", out)
        self.assertIn("%v0 = load i64, ptr %pneg, align 1", out)
        self.assertIn("store volatile i64 %v0, ptr %ppos, align 1", out)
        self.assertIn("%v1 = load volatile i64, ptr %pext, align 1", out)
        for nm in ("hal_flex_lock_btr_u32", "hal_flex_call_va2", "hal_flex_call_va3"):
            self.assertIn(nm, fpl._NATIVE_INLINE_DEFS)

    def test_rewrite_seh_handler_inlines_leaf_ld_st_and_skips_p2(self) -> None:
        asm = (
            "fn_seh:\n"
            "\t.seh_proc fn_seh\n"
            "\t.seh_handler __C_specific_handler, @except\n"
            "\t.seh_endprologue\n"
            ".Ltmp0:\n"
            "\tcallq\tflex_seh_ld8\n"
            "\tcallq\tflex_seh_ld16\n"
            "\tcallq\tflex_seh_ld32\n"
            "\tcallq\tflex_seh_ld64\n"
            "\tcallq\tflex_seh_st8\n"
            "\tcallq\tflex_seh_st16\n"
            "\tcallq\tflex_seh_st32\n"
            "\tcallq\tflex_seh_st64\n"
            ".Ltmp1:\n"
            "\t.seh_endproc\n"
            "\t.addrsig_sym __C_specific_handler\n"
        )
        rw = fpl._rewrite_seh_handler_asm(asm)
        self.assertIn(".seh_handler flex_c_specific_handler_tramp, @except", rw)
        self.assertNotIn(".addrsig_sym __C_specific_handler", rw)
        self.assertNotIn("flex_seh_ld", rw)
        self.assertNotIn("flex_seh_st", rw)
        for ins in (
            "movzbq\t(%rdi), %rax",
            "movzwq\t(%rdi), %rax",
            "movl\t(%rdi), %eax",
            "movq\t(%rdi), %rax",
            "movb\t%sil, (%rdi)",
            "movw\t%si, (%rdi)",
            "movl\t%esi, (%rdi)",
            "movq\t%rsi, (%rdi)",
        ):
            self.assertIn(f"\t{ins}", rw)
        self.assertIn(".Ltmp0:", rw)
        self.assertIn(".Ltmp1:", rw)
        # Ensure Pass 2 call-chain outliner never extracts call sequences inside `.seh_handler` procs.
        p2_lines = []
        for i in range(4):
            p2_lines += [
                f"sh_{i}:",
                f"\t.seh_proc sh_{i}",
                "\t.seh_handler flex_c_specific_handler_tramp, @except",
                "\t.seh_endprologue",
                "\tcallq\tflex_nm_0_1111",
                "\tcallq\tflex_nm_0_2222",
                "\tcallq\tflex_nm_0_3333",
                "\t.seh_endproc",
            ]
        p2_out, _, _ = fpl._outline_seh_safe_asm("\n".join(p2_lines) + "\n")
        self.assertNotIn("__pn_ol2_", p2_out)

    def test_lower_seh_except1_eh_asynch_and_gs_ro(self) -> None:
        ir = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            'declare i8 @"blood$fear_out_fear_out.fear_seh_enter$1111"(ptr)\n'
            'declare i8 @"blood$fear_out_fear_out.fear_seh_leave$1111"(ptr)\n'
            'declare i64 @"blood$fear_out_fear_out.fear_seh_hit$1111"(ptr)\n'
            'declare i64 @"blood$fear_out_fear_out.fear_seh_code$1111"(ptr)\n'
            'declare x86_64_sysvcc i64 @flex_sysv_read_gs_base() local_unnamed_addr\n'
            'define hidden fastcc i64 @test_ea(ptr %arg_0, i64 %p) nounwind {\n'
            'entry:\n'
            '  %gs = call x86_64_sysvcc i64 @flex_sysv_read_gs_base()\n'
            '  %e = call i8 @"blood$fear_out_fear_out.fear_seh_enter$1111"(ptr %arg_0)\n'
            '  %pt = inttoptr i64 %p to ptr\n'
            '  %v = load volatile i64, ptr %pt, align 1\n'
            '  %lv = call i8 @"blood$fear_out_fear_out.fear_seh_leave$1111"(ptr %arg_0)\n'
            '  %h = call i64 @"blood$fear_out_fear_out.fear_seh_hit$1111"(ptr %arg_0)\n'
            '  %c = call i64 @"blood$fear_out_fear_out.fear_seh_code$1111"(ptr %arg_0)\n'
            '  %hz = icmp ne i64 %h, 0\n'
            '  %r0 = select i1 %hz, i64 %c, i64 %v\n'
            '  %r = add i64 %r0, %gs\n'
            '  ret i64 %r\n'
            '}\n'
        )
        out, n_sc = fpl._lower_seh_except1_ir(ir, eh_asynch=True)
        out, n_gs = fpl._mark_gs_base_readonly_ir(out)
        self.assertEqual((n_sc, n_gs), (1, 1))
        self.assertIn("@llvm.seh.try.begin()", out)
        self.assertIn("@llvm.seh.try.end()", out)
        self.assertIn('"eh-asynch", i32 1', out)
        self.assertIn("memory(read)", out)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "ea.ll"
            bc_p = pathlib.Path(td) / "ea.bc"
            s_p = pathlib.Path(td) / "ea.s"
            ll_p.write_text(out, encoding="utf-8")
            opt_exe = shutil.which("opt") or "/opt/homebrew/opt/llvm/bin/opt"
            clang = nt.require_tool("clang", nt.find_clang(), "install clang")
            subprocess.check_call([opt_exe, "-passes=default<O2>", str(ll_p), "-o", str(bc_p)])
            subprocess.check_call([
                str(clang), f"--target={fpl.TARGET_TRIPLE}", "-ffreestanding",
                "-fno-stack-protector", "-mno-red-zone", "-march=x86-64",
                "-mno-avx", "-mno-sse", "-mno-sse2", "-funwind-tables",
                "-O2", "-Wno-override-module", "-S", str(bc_p), "-o", str(s_p),
            ])
            s_txt = s_p.read_text(encoding="utf-8")
            self.assertIn(".seh_handlerdata", s_txt)
            self.assertIn("movq\t(%rbx), %rax", s_txt)
            self.assertNotIn("flex_seh_ld", s_txt)

    def test_ssse3_vec_and_nb_fast_internal_redirect(self) -> None:
        # 1. Verify intr 27 (psubusb), 36 (pmaddubsw), 61 (pshufb), 90 (psadbw) lower cleanly.
        ir = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            '%S_v = type { i64, i64, i64, i64 }\n'
            'declare void @"blood$fear_out_fear_out.fear_v_bin$aaaa"(ptr sret(%S_v) align 8, i64, i64, i64, ptr, ptr)\n'
            'define hidden x86_64_sysvcc i64 @vf(ptr %arg_0, ptr %a, ptr %b, ptr %d) nounwind {\n'
            'entry:\n'
            '  call x86_64_sysvcc void @"blood$fear_out_fear_out.fear_v_bin$aaaa"(ptr sret(%S_v) align 8 %d, i64 27, i64 1, i64 128, ptr %a, ptr %b)\n'
            '  call x86_64_sysvcc void @"blood$fear_out_fear_out.fear_v_bin$aaaa"(ptr sret(%S_v) align 8 %d, i64 36, i64 1, i64 128, ptr %a, ptr %b)\n'
            '  call x86_64_sysvcc void @"blood$fear_out_fear_out.fear_v_bin$aaaa"(ptr sret(%S_v) align 8 %d, i64 61, i64 1, i64 256, ptr %a, ptr %b)\n'
            '  call x86_64_sysvcc void @"blood$fear_out_fear_out.fear_v_bin$aaaa"(ptr sret(%S_v) align 8 %d, i64 90, i64 1, i64 128, ptr %a, ptr %b)\n'
            '  ret i64 0\n'
            '}\n'
        )
        out, n_rw, n_hlp, n_w64 = fpl._specialize_fear_vec_sse2_ir(ir)
        self.assertEqual((n_rw, n_hlp, n_w64), (4, 4, 1))
        self.assertIn('"+sse2,+ssse3"', out)
        self.assertIn("llvm.x86.ssse3.pshuf.b.128", out)
        self.assertIn("llvm.x86.ssse3.pmadd.ub.sw.128", out)
        self.assertIn("llvm.x86.sse2.psad.bw", out)
        self.assertIn("llvm.usub.sat.v16i8", out)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "v.ll"
            bc_p = pathlib.Path(td) / "v.bc"
            o_p = pathlib.Path(td) / "v.obj"
            ll_p.write_text(out, encoding="utf-8")
            opt_exe = shutil.which("opt") or "/opt/homebrew/opt/llvm/bin/opt"
            clang = nt.require_tool("clang", nt.find_clang(), "install clang")
            subprocess.check_call([opt_exe, "-passes=default<O2>", str(ll_p), "-o", str(bc_p)])
            subprocess.check_call([
                str(clang), f"--target={fpl.TARGET_TRIPLE}", "-ffreestanding",
                "-fno-stack-protector", "-mno-red-zone", "-march=x86-64",
                "-mno-avx", "-mno-sse", "-mno-sse2", "-O2", "-Wno-override-module",
                "-c", str(bc_p), "-o", str(o_p),
            ])
            self.assertGreater(o_p.stat().st_size, 0)

        # 2. Verify _redirect_internal_nb_fast_ir rewrites matching fear_out bodies cleanly.
        ir2 = (
            'define weak hidden x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_memcmp$abcd"(ptr noalias nonnull align 8 dereferenceable(64) %arg_0, i64 noundef %arg_1, i64 noundef %arg_2, i64 noundef %arg_3) {\n'
            'entry:\n'
            '  ret i64 99\n'
            '}\n'
            'define internal x86_64_sysvcc noundef range(i64 0, 4294967296) i64 @"blood$fear_out_fear_out.f_sub_1403cb2f0$1234"(ptr noalias nonnull align 8 dereferenceable(64) %arg_0, i64 noundef %arg_1) {\n'
            'entry:\n'
            '  ret i64 88\n'
            '}\n'
            'define internal x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_sub_1403cb2f0$5678"(ptr %arg_0) {\n'
            'entry:\n'
            '  ret i64 77\n'
            '}\n'
        )
        rmap = {
            "memcmp": ("nb_fast_memcmp", "i32", ["i64", "i64", "i64"], True),
            "sub_1403cb2f0": ("nb_fast_ExfReleaseRundownProtection", "void", ["i64"], False),
        }
        out2, n2 = fpl._redirect_internal_nb_fast_ir(ir2, rmap)
        self.assertEqual(n2, 2)
        self.assertIn("call win64cc i32 @nb_fast_memcmp(i64 %arg_1, i64 %arg_2, i64 %arg_3)", out2)
        self.assertIn("sext i32 %r to i64", out2)
        self.assertIn("call win64cc void @nb_fast_ExfReleaseRundownProtection(i64 %arg_1)", out2)
        self.assertIn("define hidden x86_64_sysvcc", out2)
        self.assertIn("alwaysinline", out2)
        self.assertIn("ret i64 77", out2)  # missing %arg_1 left untouched

    def test_eh_asynch_gating_and_self_handler_strip(self) -> None:
        clean_ir = (
            'define i64 @clean_fn(ptr %p) #0 {\n'
            'entry:\n'
            '  %e = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter$1"(i64 1)\n'
            '  %v = load volatile i64, ptr %p, align 8\n'
            '  %l = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$2"(i64 1)\n'
            '  ret i64 %v\n'
            '}\n'
        )
        esc_ir = (
            'define i64 @esc_fn(i1 %c, ptr %p) #0 {\n'
            'entry:\n'
            '  br i1 %c, label %bb_a, label %bb_b\n'
            'bb_a:\n'
            '  %e = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter$1"(i64 1)\n'
            '  %v = load volatile i64, ptr %p, align 8\n'
            '  br label %bb_c\n'
            'bb_b:\n'
            '  br label %bb_out\n'
            'bb_c:\n'
            '  %l = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$2"(i64 1)\n'
            '  ret i64 %v\n'
            'bb_out:\n'
            '  ret i64 0\n'
            '}\n'
        )
        atom_ir = (
            'define i64 @atom_fn(ptr %p) #0 {\n'
            'entry:\n'
            '  %e = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter$1"(i64 1)\n'
            '  %v = atomicrmw add ptr %p, i64 1 seq_cst, align 8\n'
            '  %l = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$2"(i64 1)\n'
            '  ret i64 %v\n'
            '}\n'
        )
        many_body = "\n".join(
            f'  %e{i} = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter$1"(i64 1)\n'
            f'  %v{i} = load volatile i64, ptr %p, align 8\n'
            f'  %l{i} = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$2"(i64 1)'
            for i in range(5)
        )
        many_ir = f'define i64 @many_fn(ptr %p) #0 {{\nentry:\n{many_body}\n  ret i64 %v0\n}}\n'
        safe = fpl._find_eh_asynch_safe_fns(clean_ir + esc_ir + atom_ir + many_ir)
        self.assertEqual(safe, frozenset({"clean_fn", "many_fn"}))
        self.assertFalse(fpl._is_eh_asynch_safe_fn(many_ir, max_spans=4))

        asm = (
            ".seh_proc t_fn\n"
            "\t.seh_handler __C_specific_handler, @unwind, @except\n"
            ".Ltmp2:\n"
            "\tmovq\t(%rcx), %rax\n"
            ".Ltmp3:\n"
            ".LBB0_3:\n"
            ".Ltmp4:\n"
            "\tmovl\t%eax, %eax\n"
            ".Ltmp5:\n"
            "\tjmp\t.LBB0_4\n"
            "\t.seh_handlerdata\n"
            ".Llsda_begin0:\n"
            "\t.long\t.Ltmp2@IMGREL\n"
            "\t.long\t.Ltmp3@IMGREL+1\n"
            "\t.long\t1\n"
            "\t.long\t.LBB0_3@IMGREL\n"
            "\t.long\t.Ltmp4@IMGREL\n"
            "\t.long\t.Ltmp5@IMGREL+1\n"
            "\t.long\t1\n"
            "\t.long\t.LBB0_3@IMGREL\n"
            ".Llsda_end0:\n"
            "\t.text\n"
            "\t.seh_endproc\n"
        )
        out_asm = fpl._rewrite_seh_handler_asm(asm)
        self.assertIn(".Ltmp2@IMGREL", out_asm)
        self.assertNotIn(".Ltmp4@IMGREL", out_asm)
        self.assertEqual(out_asm.count(".LBB0_3@IMGREL"), 1)
        self.assertIn("flex_c_specific_handler_tramp", out_asm)

    def test_peephole_push_pop_imm8(self) -> None:
        asm = (
            ".seh_proc f1\n"
            "\tmovl\t$1, %eax\n"           # prologue -> skip
            "\t.seh_endprologue\n"
            "\tmovl\t$1, %eax\n"           # rewrite (5->3)
            "\tmovl\t$42, %r9d\n"          # rewrite (6->4)
            "\tmovl\t$128, %eax\n"         # out of imm8 -> skip
            "\tmovl\t$0, %eax\n"           # zero -> skip
            "\tmovq\t$-1, %rcx\n"          # rewrite (7->3)
            "\tmovq\t$-128, %r12\n"        # rewrite (7->4)
            "\tmovq\t$1, %rsp\n"           # rsp -> skip
            "#APP\n"
            "\tmovl\t$5, %ebx\n"           # inline asm -> skip
            "#NO_APP\n"
            "\t.seh_startepilogue\n"
            "\tmovl\t$7, %edx\n"           # epilogue -> skip
            "\t.seh_endepilogue\n"
            "\tretq\n"
            "\t.seh_endproc\n"
            ".seh_proc f_seh\n"
            "\t.seh_handler flex_c_specific_handler_tramp, @unwind, @except\n"
            "\t.seh_endprologue\n"
            "\tmovl\t$3, %esi\n"           # seh handler fn -> skip
            "\t.seh_endproc\n"
        )
        out, hits, saved = fpl._peephole_push_pop_imm8_asm(asm)
        self.assertEqual((hits, saved), (4, 11))
        self.assertIn("pushq\t$1\n\tpopq\t%rax", out)
        self.assertIn("pushq\t$42\n\tpopq\t%r9", out)
        self.assertIn("pushq\t$-1\n\tpopq\t%rcx", out)
        self.assertIn("pushq\t$-128\n\tpopq\t%r12", out)
        self.assertIn("\tmovl\t$128, %eax", out)
        self.assertIn("\tmovl\t$0, %eax", out)
        self.assertIn("\tmovq\t$1, %rsp", out)
        self.assertIn("\tmovl\t$5, %ebx", out)
        self.assertIn("\tmovl\t$7, %edx", out)
        self.assertIn("\tmovl\t$3, %esi", out)

    def test_strip_private_frame_volatile_lkf_inttoptr_guards(self) -> None:
        ir = (
            'define internal i64 @f_lkf(ptr %arg_0) {\n'
            'entry_alloca:\n'
            '  %__lkf_1 = alloca [64 x i8], align 16\n'
            '  %__lkf_base_1 = ptrtoint ptr %__lkf_1 to i64\n'
            '  %off8 = or disjoint i64 %__lkf_base_1, 8\n'
            '  %off60 = add i64 %__lkf_base_1, 60\n'
            '  %oob = add i64 %__lkf_base_1, 64\n'
            '  %p8 = inttoptr i64 %off8 to ptr\n'
            '  %p60 = inttoptr i64 %off60 to ptr\n'
            '  %poob = inttoptr i64 %oob to ptr\n'
            '  store volatile i64 1, ptr %p8, align 8\n'
            '  %v0 = load volatile i32, ptr %p60, align 4\n'
            '  store volatile i64 2, ptr %p60, align 1\n'
            '  store volatile i64 3, ptr %poob, align 1\n'
            '  br label %spin\n'
            'spin:\n'
            '  %spv = load volatile i64, ptr %p8, align 8\n'
            '  %sc = icmp eq i64 %spv, 0\n'
            '  br i1 %sc, label %spin, label %done\n'
            'done:\n'
            '  %r = zext i32 %v0 to i64\n'
            '  ret i64 %r\n'
            '}\n'
            'define internal i64 @f_seh(ptr %arg_0) personality ptr @__C_specific_handler {\n'
            'entry_alloca:\n'
            '  %__lkf_2 = alloca [32 x i8], align 16\n'
            '  %__lkf_base_2 = ptrtoint ptr %__lkf_2 to i64\n'
            '  %o = add i64 %__lkf_base_2, 8\n'
            '  %p = inttoptr i64 %o to ptr\n'
            '  store volatile i64 7, ptr %p, align 8\n'
            '  ret i64 0\n'
            '}\n'
        )
        out, n_fn, n_ld, n_st = fpl._strip_private_frame_volatile_ir(ir)
        self.assertEqual((n_fn, n_ld, n_st), (1, 1, 0))
        self.assertIn("%v0 = load i32, ptr %p60, align 4", out)
        # spin-loop pointer, out-of-bounds width (60+8>64), out-of-bounds base (64>=64), and SEH stay volatile
        self.assertIn("store volatile i64 1, ptr %p8, align 8", out)
        self.assertIn("%spv = load volatile i64, ptr %p8, align 8", out)
        self.assertIn("store volatile i64 2, ptr %p60, align 1", out)
        self.assertIn("store volatile i64 3, ptr %poob, align 1", out)
        self.assertIn("store volatile i64 7, ptr %p, align 8", out)

    def test_outline_pass2_bridges_deleted_lines(self) -> None:
        # Three copies of a 3-insn pure body run followed by a Pass-0 flex_lkf_enter sequence
        # (no #APP wrapper): Pass 0 leaves two deleted "" lines, and Pass 1 tail-call setup
        # bridges them cleanly into `__pn_ol_t_0` tail-jumping to `__pn_lkf_0`.
        # Also verify Pass 2 bridges deleted lines when a Pass-1 body helper sits before a call.
        lkf_block = (
            "\tmovq\t%rdi, %rbx\n"
            "\tmovq\t%rsi, %r12\n"
            "\tmovq\t%rax, %r13\n"
            "\tleaq\t8(%rsp), %r10\n"
            "\tmovl\t$40, %r11d\n"
            "\tcallq\tflex_lkf_enter\n"
        )
        asm = (
            "f_a:\n\t.seh_proc f_a\n\t.seh_endprologue\n"
            + lkf_block + "\tnop\n" + lkf_block + "\tnop\n" + lkf_block
            + "\tretq\n\t.seh_endproc\n"
        )
        out, n_hlp, _ = fpl._outline_seh_safe_asm(asm)
        self.assertGreaterEqual(n_hlp, 2)
        self.assertIn("__pn_ol_t_0:", out)
        # `_suffix_fold_helpers` drops the redundant fallthrough `jmp __pn_lkf_0` when `__pn_lkf_0:` immediately follows.
        self.assertNotIn("\tjmp\t__pn_lkf_0", out)
        self.assertIn("\tmovq\t%rax, %r13\n__pn_lkf_0:", out)
        self.assertEqual(out.count("\tcallq\t__pn_ol_t_0"), 3)
        # Verify deleted_lines bridging in Pass 2 directly:
        # Pass 0 deletes the two flex_lkf_enter setup lines between safe `callq __pn_gs_0` and
        # `callq __pn_lkf_0`, so Pass 2 must skip those deleted "" lines and emit `__pn_ol2_0`.
        pair_blk = (
            "\tmovl\t$0x188, %eax\n"
            "\t#APP\n"
            "\tmovq\t%gs:(%rax), %rax\n"
            "\t#NO_APP\n"
            "\tleaq\t8(%rsp), %r10\n"
            "\tmovl\t$40, %r11d\n"
            "\tcallq\tflex_lkf_enter\n"
        )
        asm2 = (
            "f_b:\n\t.seh_proc f_b\n\t.seh_endprologue\n"
            + (pair_blk + "\tnop\n") * 4
            + "\tretq\n\t.seh_endproc\n"
        )
        out2, n_hlp2, _ = fpl._outline_seh_safe_asm(asm2)
        self.assertGreaterEqual(n_hlp2, 2)
        self.assertIn("__pn_ol2_0:", out2)
        # `_suffix_fold_helpers` drops the redundant fallthrough `jmp __pn_lkf_0`.
        self.assertIn("\tcallq\t__pn_gs_0\n__pn_lkf_0:", out2)
        self.assertEqual(out2.count("\tcallq\t__pn_ol2_0"), 4)
        # Ensure `flex_nm_*` is never placed in a non-final Pass 2 `callq` slot.
        nm_blk = "\tcallq\tflex_nm_a\n\tleaq\t8(%rsp), %r10\n\tmovl\t$40, %r11d\n\tcallq\tflex_lkf_enter\n"
        asm3 = "f_c:\n\t.seh_proc f_c\n\t.seh_endprologue\n" + (nm_blk + "\tnop\n") * 3 + "\tretq\n\t.seh_endproc\n"
        out3, _, _ = fpl._outline_seh_safe_asm(asm3)
        self.assertNotIn("__pn_ol2_", out3)

    def test_outline_gs_mid_ok_and_no_unwound_cc_pair(self) -> None:
        # Pass 2 chains `__pn_gs_0; nb_fast_foo` (zero extra stack depth, 10 B helper)
        # while stripping #APP/#NO_APP wrappers immediately around the folded gs read.
        gs_blk = (
            "\tmovl\t$0x188, %eax\n"
            "\t#APP\n"
            "\tmovq\t%gs:(%rax), %rax\n"
            "\t#NO_APP\n"
            "\tcallq\tnb_fast_foo\n"
        )
        asm = (
            "f_gs:\n\t.seh_proc f_gs\n\t.seh_endprologue\n"
            + (gs_blk + "\tnop\n") * 4
            + "\tretq\n\t.seh_endproc\n"
        )
        out, _, _ = fpl._outline_seh_safe_asm(asm)
        self.assertIn("__pn_gs_0:", out)
        self.assertIn("__pn_ol2_0:", out)
        self.assertIn("\tcallq\t__pn_gs_0\n\tjmp\tnb_fast_foo", out)
        self.assertEqual(out.count("\tcallq\t__pn_ol2_0"), 4)
        self.assertNotIn("#APP", out)
        self.assertNotIn("#NO_APP", out)

        # Ensure win64cc `nb_fast_*` call pairs are never wrapped in shadowless `__pn_cc_*` stubs.
        cc_blk = "\tcallq\tnb_fast_le4\n\tcallq\tnb_fast_bar\n"
        asm2 = (
            "f_cc:\n\t.seh_proc f_cc\n\t.seh_endprologue\n"
            + (cc_blk + "\tnop\n") * 5
            + "\tretq\n\t.seh_endproc\n"
        )
        out2, _, _ = fpl._outline_seh_safe_asm(asm2)
        self.assertNotIn("__pn_cc_", out2)
        self.assertEqual(out2.count("\tcallq\tnb_fast_le4"), 5)

    def test_v60_size_passes_sehnop_cr8_rip1_epix_ppmem_dfs(self) -> None:
        # 1. Redundant SEH `.Ltmp + nop` stripped before non-epilogue insn, kept between `.Ltmp`s and before epilogue.
        seh_asm = (
            "f_s:\n\t.seh_proc f_s\n\t.seh_handler flex_c_specific_handler_tramp, @unwind, @except\n"
            "\t.seh_endprologue\n"
            ".Ltmp0:\n\tnop\n\tmovq\t(%rdi), %rax\n"
            ".Ltmp1:\n\tnop\n.Ltmp2:\n"
            ".Ltmp3:\n\tnop\n\taddq\t$40, %rsp\n\tretq\n\t.seh_endproc\n"
        )
        seh_out, n_sn = fpl._strip_seh_redundant_nops_asm(seh_asm)
        self.assertEqual(n_sn, 1)
        self.assertEqual(seh_out.count("\tnop\n"), 2)

        # 2. Pass 0c `__pn_cr8_*`, Pass 2 `n==1 (%rip)`, and Pass 3 `__pn_epi_*` (Pass 3b epix disabled).
        blk_cr8 = (
            "\tmovl\t$2, %eax\n\t#APP\n\tmovq\t%rax, %cr8\n\t#NO_APP\n"
            "\tcmpl\t$0, __nt_rva_0+16543072(%rip)\n"
        )
        blk_rip = "\ttestl\t$64, __nt_rva_0+16542456(%rip)\n"
        blk_epi = (
            "\tmovq\t%r14, (%rbx)\n\taddq\t$40, %rsp\n"
            "\tpopq\t%rbx\n\tpopq\t%r12\n\tpopq\t%r13\n\tpopq\t%r14\n\tpopq\t%r15\n\tretq\n"
        )
        asm = (
            "f_v60:\n\t.seh_proc f_v60\n\t.seh_endprologue\n"
            + (blk_cr8 + "\tnop\n") * 3
            + (blk_rip + "\tnop\n") * 6
            + (blk_epi + "\tnop\n") * 17
            + "\t.seh_endproc\n"
        )
        clang_p = shutil.which("clang")
        out, _, _ = fpl._outline_seh_safe_asm(
            asm,
            clang_exe=pathlib.Path(clang_p) if clang_p else None,
        )
        self.assertIn("__pn_cr8_0:", out)
        self.assertEqual(out.count("\tcallq\t__pn_cr8_0"), 3)
        self.assertIn("__pn_ol_0:", out)
        self.assertEqual(out.count("\tcallq\t__pn_ol_0"), 6)
        self.assertIn("__pn_epi_0:", out)
        self.assertIn(".Lpn_epi_xd_0:", out)
        self.assertNotIn("__pn_epix_0:", out)
        self.assertEqual(out.count("\tjmp\t__pn_epi_0"), 17)

        # 3. `movq $-128..127, disp(%rsp)` -> `pushq $imm8; popq (disp+8)(%rsp)` (SEH-safe: skips non-stack mem, 120..127(%rsp), %rip).
        pp_asm = (
            "f_pp:\n\t.seh_proc f_pp\n\t.seh_endprologue\n"
            "\tmovq\t$0, 24(%rdx)\n"
            "\tmovq\t$-1, 40(%rbp)\n"
            "\tmovq\t$5, 16(%rsp)\n"
            "\tmovq\t$0, 120(%rsp)\n"
            "\tmovq\t$5, __nt_rva_0+8(%rip)\n"
            "\tretq\n\t.seh_endproc\n"
        )
        pp_out, pp_hits, pp_saved = fpl._peephole_push_pop_imm8_asm(pp_asm)
        self.assertEqual(pp_hits, 1)
        self.assertEqual(pp_saved, 3)
        self.assertIn("\tmovq\t$0, 24(%rdx)", pp_out)
        self.assertIn("\tmovq\t$-1, 40(%rbp)", pp_out)
        self.assertIn("\tpushq\t$5\n\tpopq\t24(%rsp)", pp_out)
        self.assertIn("\tmovq\t$0, 120(%rsp)", pp_out)
        self.assertIn("\tmovq\t$5, __nt_rva_0+8(%rip)", pp_out)

        # 4. Parent-centered DFS ordering keeps suffix children adjacent to `__pn_sf_*`.
        hlps = [
            ("__pn_ol_a", ("movq\t%rax, %rcx", "movq\t%rdx, %r8", "movq\t%rsi, %rdi", "retq")),
            ("__pn_ol_b", ("movq\t%rbx, %rcx", "movq\t%rdx, %r8", "movq\t%rsi, %rdi", "retq")),
            ("__pn_ol_c", ("movq\t%rbp, %rcx", "movq\t%rdx, %r8", "movq\t%rsi, %rdi", "retq")),
        ]
        sf_lines, n_ff, n_pf = fpl._suffix_fold_helpers(hlps, min_jmp_save=1)
        self.assertEqual(n_ff, 0)
        self.assertEqual(n_pf, 2)
        sf_txt = "\n".join(sf_lines)
        self.assertIn("__pn_sf_0:", sf_txt)
        # In parent-centered DFS, `__pn_ol_a` sits between its two children `__pn_ol_b` and `__pn_ol_c`.
        i_a = sf_lines.index("__pn_ol_a:")
        i_b = sf_lines.index("__pn_ol_b:")
        i_c = sf_lines.index("__pn_ol_c:")
        self.assertTrue((i_b < i_a < i_c) or (i_c < i_a < i_b))

    def test_nb_fast_alwaysinline_attr_placement_and_internal_win64_sysv(self) -> None:
        ir = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            'define weak hidden x86_64_sysvcc noundef range(i64 0, 4294967296) i64 '
            '@"blood$fear_out_fear_out.f_RtlCharToInteger$0123456789abcdef0123456789abcdef"'
            '(ptr noalias nocapture nonnull readonly align 8 %arg_0, i64 noundef %arg_1, i64 noundef %arg_2, i64 noundef %arg_3, i64 %arg_4) '
            'local_unnamed_addr #0 align 1 personality ptr @__C_specific_handler {\n'
            'entry:\n'
            '  ret i64 0\n'
            '}\n'
            'define internal win64cc i64 '
            '@"blood$fear_out_fear_out.f_sub_14023c5f0$0123456789abcdef0123456789abcdef"'
            '(ptr %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4) {\n'
            'entry:\n'
            '  %a = add i64 %arg_1, %arg_2\n'
            '  ret i64 %a\n'
            '}\n'
            'define hidden x86_64_sysvcc i64 @caller(ptr %arg_0, i64 %x) {\n'
            'entry:\n'
            '  %r = call win64cc i64 @"blood$fear_out_fear_out.f_sub_14023c5f0$0123456789abcdef0123456789abcdef"(ptr %arg_0, i64 %x, i64 1, i64 0, i64 0)\n'
            '  ret i64 %r\n'
            '}\n'
            'declare i32 @__C_specific_handler(ptr, i64, ptr, ptr)\n'
            'attributes #0 = { minsize optsize uwtable }\n'
        )
        rmap = {"RtlCharToInteger": ("nb_fast_RtlCharToInteger", "i32", ["i64", "i32", "i64"], False)}
        rw, n_nbf = fpl._redirect_internal_nb_fast_ir(ir, rmap)
        self.assertEqual(n_nbf, 1)
        self.assertIn(") local_unnamed_addr alwaysinline #0 align 1 {", rw)
        self.assertNotIn("personality ptr @__C_specific_handler {", rw)
        rw2, n_sv = fpl._convert_internal_fastcc_to_sysv(rw)
        self.assertEqual(n_sv, 2)
        self.assertIn('define internal x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_sub_14023c5f0$', rw2)
        self.assertIn('call x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_sub_14023c5f0$', rw2)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "t.ll"
            bc_p = pathlib.Path(td) / "t.bc"
            ll_p.write_text(rw2, encoding="utf-8")
            clang = nt.require_tool("clang", nt.find_clang(), "install clang")
            opt_p = pathlib.Path(clang).with_name("opt")
            subprocess.check_call([str(opt_p), "-passes=verify", str(ll_p), "-o", str(bc_p)])
        # Verify allow_empty=True deletes post-opt dead %arg_0 store/restore pairs across
        # non-%arg_0 direct calls, while keeping indirect calls conservative.
        sp_ir = (
            'define dso_local x86_64_sysvcc i64 @flex_nx_0_host(ptr %arg_0, i64 %x) {\n'
            'entry:\n'
            '  %sv = load i64, ptr %arg_0, align 8, !tbaa !1\n'
            '  store i64 %x, ptr %arg_0, align 8, !tbaa !1\n'
            '  %r = call x86_64_sysvcc i64 @flex_nm_0_496c24(i64 %x)\n'
            '  store i64 %sv, ptr %arg_0, align 8, !tbaa !1\n'
            '  store i64 %x, ptr %arg_0, align 8, !tbaa !1\n'
            '  call x86_64_sysvcc void @"blood$fear_out_fear_out.f_sub_1406a9380$deadbeef"(ptr %arg_0, i64 %r)\n'
            '  store i64 %sv, ptr %arg_0, align 8, !tbaa !1\n'
            '  ret i64 %r\n'
            '}\n'
            'define dso_local x86_64_sysvcc i64 @flex_nx_0_ind(ptr %arg_0, ptr %fp) {\n'
            'entry:\n'
            '  %sv = load i64, ptr %arg_0, align 8, !tbaa !1\n'
            '  store i64 9, ptr %arg_0, align 8, !tbaa !1\n'
            '  %r = call x86_64_sysvcc i64 %fp()\n'
            '  store i64 %sv, ptr %arg_0, align 8, !tbaa !1\n'
            '  ret i64 %r\n'
            '}\n'
        )
        sp_out, n_sp = fpl._eliminate_dead_lkf_sp_pairs(
            sp_ir,
            frozenset({'"blood$fear_out_fear_out.f_sub_1406a9380$deadbeef"'}),
            allow_empty=True,
        )
        self.assertEqual(n_sp, 4)
        self.assertNotIn("store i64 %x, ptr %arg_0", sp_out)
        self.assertIn("store i64 9, ptr %arg_0", sp_out)

    def test_nb_fast_zeroext_sig_and_gs_leaf_outliner(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            (d / "pp_0.ll").write_text(
                "define ccc zeroext i8 @nb_fast_Foo(i8 zeroext %p0) #0 {\n  ret i8 %p0\n}\n",
                encoding="utf-8",
            )
            (d / "manifest.tsv").write_text(
                "rva\tsize\tname\texport_sym\tnative_sym\tsafe\treason\tpreserve_rax\n"
                "0x1234\t16\tFoo\tnb_fast_Foo\tnb_fast_Foo\t1\t\t0\n",
                encoding="utf-8",
            )
            rmap = fpl._load_nb_fast_redirect_map(d)
            self.assertIn("Foo", rmap)
            self.assertEqual(rmap["Foo"], ("nb_fast_Foo", "i8", ["i8"], False))
            ir = (
                'define weak hidden x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_Foo$0123456789abcdef0123456789abcdef"'
                '(ptr %arg_0, i64 %arg_1) {\nentry:\n  ret i64 0\n}\n'
            )
            rw, n_rw = fpl._redirect_internal_nb_fast_ir(ir, rmap)
            self.assertEqual(n_rw, 1)
            self.assertIn("call win64cc i8 @nb_fast_Foo(i8 zeroext %t0)", rw)
            self.assertIn("declare win64cc i8 @nb_fast_Foo(i8 zeroext)", rw)
        gs_blk = "\tmovl\t$392, %eax\n#APP\n\tmovq\t%gs:(%rax), %rax\n#NO_APP\n"
        asm = "f_g:\n\t.seh_proc f_g\n\t.seh_endprologue\n" + (gs_blk + "\tnop\n") * 4 + "\tretq\n\t.seh_endproc\n"
        out, n_hlp, saved = fpl._outline_seh_safe_asm(asm)
        self.assertGreaterEqual(n_hlp, 1)
        self.assertGreater(saved, 4)
        self.assertIn("__pn_gs_0:", out)
        self.assertEqual(out.count("\tcallq\t__pn_gs_0"), 4)
        self.assertIn("movl\t$392, %eax\n\tmovq\t%gs:(%rax), %rax\n\tretq", out)

    def test_nb_fast_gt4_stack_arg_redirect(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            (d / "pp_0.ll").write_text(
                "define ccc i64 @nb_fast_sub_140354108(i64 %p0, i64 %p1, i32 %p2, i32 %p3, i64 %p4) #0 {\n  ret i64 %p4\n}\n"
                "define ccc i64 @nb_fast_bsearch_s(i64 %p0, i64 %p1, i64 %p2, i64 %p3, i64 %p4, i64 %p5) #0 {\n  ret i64 %p5\n}\n"
                "define ccc zeroext i8 @nb_fast_HalFlushCommonBuffer(i64 %p0, i32 %p1, i64 %p2, i64 %p3, i8 zeroext %p4) #0 {\n  ret i8 1\n}\n",
                encoding="utf-8",
            )
            (d / "manifest.tsv").write_text(
                "rva\tsize\tname\texport_sym\tnative_sym\tsafe\treason\tpreserve_rax\n"
                "0x354108\t754\tsub_140354108\t-\tnb_fast_sub_140354108\t1\t\t0\n"
                "0x500010\t128\tbsearch_s\tnb_fast_bsearch_s\tnb_fast_bsearch_s\t1\t\t0\n"
                "0x543780\t16\tHalFlushCommonBuffer\tnb_fast_HalFlushCommonBuffer\tnb_fast_HalFlushCommonBuffer\t1\t\t0\n",
                encoding="utf-8",
            )
            rmap = fpl._load_nb_fast_redirect_map(d)
            self.assertIn("sub_140354108", rmap)
            self.assertIn("bsearch_s", rmap)
            self.assertNotIn("HalFlushCommonBuffer", rmap)
            ir = (
                'define internal x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_sub_140354108$19ba"(ptr noalias %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4) {\nentry:\n  ret i64 9\n}\n'
                'define internal x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_bsearch_s$c902"(ptr noalias %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4) {\nentry:\n  ret i64 8\n}\n'
                'define internal x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_sub_140354108$noptr"(i64 %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4) {\nentry:\n  ret i64 7\n}\n'
            )
            rw, n_rw = fpl._redirect_internal_nb_fast_ir(ir, rmap)
            self.assertEqual(n_rw, 2)
            self.assertIn("%nbf_sp = load i64, ptr %arg_0, align 8", rw)
            self.assertIn("%nbf_sa4 = add i64 %nbf_sp, 40", rw)
            self.assertIn("%nbf_sa5 = add i64 %nbf_sp, 48", rw)
            self.assertIn("tail call win64cc i64 @nb_fast_sub_140354108(i64 %arg_1, i64 %arg_2, i32 %t2, i32 %t3, i64 %t4)", rw)
            self.assertIn("tail call win64cc i64 @nb_fast_bsearch_s(i64 %arg_1, i64 %arg_2, i64 %arg_3, i64 %arg_4, i64 %t4, i64 %t5)", rw)
            self.assertIn("ret i64 7", rw)  # missing ptr %arg_0 left untouched

    def test_lkf_sp_subst_boundary_and_seh_prevmode_filter(self) -> None:
        # 1. Regression test for v65 full_opt.ll `%r_1258.pre` vs `%r_1258.pre1418` collision.
        ir_pre = (
            'define hidden x86_64_sysvcc i64 @flex_nx_0_deadpre(ptr %arg_0, i1 %c) {\n'
            'entry:\n'
            '  %__lkf_1 = alloca [64 x i8], align 16\n'
            '  %r.pre1418 = load i64, ptr %arg_0, align 8\n'
            '  store i64 %r.pre1418, ptr %arg_0, align 8\n'
            '  %r.pre = load i64, ptr %arg_0, align 8\n'
            '  br i1 %c, label %b1, label %b2\n'
            'b1:\n'
            '  br label %m\n'
            'b2:\n'
            '  br label %m\n'
            'm:\n'
            '  %rv = phi i64 [ %r.pre, %b1 ], [ %r.pre1418, %b2 ]\n'
            '  ret i64 %rv\n'
            '}\n'
        )
        out_pre, n_del = fpl._eliminate_dead_lkf_sp_pairs(ir_pre, frozenset(), allow_empty=True)
        self.assertGreaterEqual(n_del, 1)
        self.assertNotIn("pre14181418", out_pre)
        self.assertIn("%r.pre1418", out_pre)

        # 2. Verify `fear_seh_enter_pm$` emits `@__pn_seh_flt_prevmode` in catchpad.
        ir_pm = (
            'define hidden x86_64_sysvcc i64 @"blood$fear_out_fear_out.f_pm$abcd"(ptr %arg_0, ptr %p) nounwind {\n'
            'entry:\n'
            '  call fastcc void @"blood$fear_out_fear_out.fear_seh_enter_pm$1"(i64 1)\n'
            '  %v = call x86_64_sysvcc i64 @ext_pm_fn(ptr %p)\n'
            '  call fastcc void @"blood$fear_out_fear_out.fear_seh_leave$2"(i64 1)\n'
            '  ret i64 %v\n'
            '}\n'
        )
        out_pm, n_sc = fpl._lower_seh_except1_ir(ir_pm)
        self.assertEqual(n_sc, 1)
        self.assertIn("catchpad within %__seh_cs_0 [ptr @__pn_seh_flt_prevmode]", out_pm)
        self.assertIn("define linkonce_odr hidden win64cc i32 @__pn_seh_flt_prevmode(", out_pm)

    def test_v61_arg0_lkf_sp0_bthnk_elision(self) -> None:
        # 1. `_scrub_sp0_caller_sp_ir` + `_scrub_zero_p0_calls_ir`
        sp0_ir = (
            'define weak hidden x86_64_sysvcc i64 @flex_wr_sp0(ptr %arg_0, i64 %arg_1) {\n'
            'entry:\n'
            '  %sp = load i64, ptr %arg_0, align 8\n'
            '  %r = tail call x86_64_sysvcc i64 @flex_sysv_call_x64_sp0(i64 1, i64 %arg_1, i64 0, i64 0, i64 0, i64 %sp)\n'
            '  ret i64 %r\n'
            '}\n'
            'define dso_local x86_64_sysvcc i64 @flex_caller_sp0(ptr %arg_0, i64 %arg_1) {\n'
            'entry:\n'
            '  %r = call x86_64_sysvcc i64 @flex_wr_sp0(ptr %arg_0, i64 %arg_1)\n'
            '  ret i64 %r\n'
            '}\n'
        )
        t1, n_c, n_ld = fpl._scrub_sp0_caller_sp_ir(sp0_ir)
        self.assertEqual((n_c, n_ld), (1, 1))
        self.assertIn("i64 undef)", t1)
        t2, _, n_zp = fpl._scrub_zero_p0_calls_ir(t1)
        self.assertEqual(n_zp, 1)
        self.assertIn("@flex_wr_sp0(ptr undef,", t2)

        # 2. `_elide_lkf_enter_reload_ir`
        ent_ir = (
            'define dso_local x86_64_sysvcc i64 @flex_ent(ptr %arg_0) {\n'
            'entry:\n'
            '  %__lkf_1 = alloca [96 x i8], align 16\n'
            '  %__lkf_r_1 = call { i64, ptr } asm sideeffect "call flex_lkf_enter", "={rax},={r10},{rdi},1,{r11},~{r9},~{memory}"(ptr nonnull %arg_0, ptr nonnull %__lkf_1, i64 64)\n'
            '  %__lkf_orig_1 = extractvalue { i64, ptr } %__lkf_r_1, 0\n'
            '  %r_4 = load i64, ptr %arg_0, align 8, !tbaa !1\n'
            '  store i64 %__lkf_orig_1, ptr %arg_0, align 8, !tbaa !1\n'
            '  ret i64 %r_4\n'
            '}\n'
        )
        ent_out, n_er = fpl._elide_lkf_enter_reload_ir(ent_ir)
        self.assertEqual(n_er, 1)
        self.assertIn("%__lkf_sp_b_1 = ptrtoint ptr %__lkf_1 to i64", ent_out)
        self.assertIn("%r_4 = add i64 %__lkf_sp_b_1, 64", ent_out)
        self.assertNotIn("load i64, ptr %arg_0", ent_out)

        # 3. `_elide_unobserved_lkf_orig_ir` (GFP backward liveness: drops .bthnk-only & dead-after-call,
        #    keeps caller-read targets, keeps entry load when used by flex_sarg_ld64 while dropping exit store!)
        uorig_ir = (
            'define dso_local x86_64_sysvcc i64 @flex_bthnk_only(ptr %arg_0) {\n'
            'entry:\n'
            '  %__lkf_1 = alloca [80 x i8], align 16\n'
            '  %__lkf_orig_1 = load i64, ptr %arg_0, align 8, !tbaa !1\n'
            '  %__lkf_base_1 = ptrtoint ptr %__lkf_1 to i64\n'
            '  %__lkf_nsp_1 = add i64 %__lkf_base_1, 56\n'
            '  store i64 %__lkf_nsp_1, ptr %arg_0, align 8, !tbaa !1\n'
            '  store i64 %__lkf_orig_1, ptr %arg_0, align 8, !tbaa !1\n'
            '  ret i64 7\n'
            '}\n'
            'define dso_local x86_64_sysvcc i64 @flex_called(ptr %arg_0) {\n'
            'entry:\n'
            '  %__lkf_2 = alloca [80 x i8], align 16\n'
            '  %__lkf_orig_2 = load i64, ptr %arg_0, align 8, !tbaa !1\n'
            '  %__lkf_base_2 = ptrtoint ptr %__lkf_2 to i64\n'
            '  %__lkf_nsp_2 = add i64 %__lkf_base_2, 56\n'
            '  store i64 %__lkf_nsp_2, ptr %arg_0, align 8, !tbaa !1\n'
            '  store i64 %__lkf_orig_2, ptr %arg_0, align 8, !tbaa !1\n'
            '  ret i64 8\n'
            '}\n'
            'define dso_local x86_64_sysvcc i64 @flex_kept(ptr %arg_0) {\n'
            'entry:\n'
            '  %__lkf_3 = alloca [80 x i8], align 16\n'
            '  %__lkf_orig_3 = load i64, ptr %arg_0, align 8, !tbaa !1\n'
            '  %__lkf_base_3 = ptrtoint ptr %__lkf_3 to i64\n'
            '  %__lkf_nsp_3 = add i64 %__lkf_base_3, 56\n'
            '  store i64 %__lkf_nsp_3, ptr %arg_0, align 8, !tbaa !1\n'
            '  store i64 %__lkf_orig_3, ptr %arg_0, align 8, !tbaa !1\n'
            '  ret i64 9\n'
            '}\n'
            'define dso_local x86_64_sysvcc i64 @flex_sarg_dead_st(ptr %arg_0) {\n'
            'entry:\n'
            '  %__lkf_4 = alloca [80 x i8], align 16\n'
            '  %__lkf_orig_4 = load i64, ptr %arg_0, align 8, !tbaa !1\n'
            '  %a = call x86_64_sysvcc i64 @flex_sarg_ld64(i64 %__lkf_orig_4, i64 40)\n'
            '  %__lkf_base_4 = ptrtoint ptr %__lkf_4 to i64\n'
            '  %__lkf_nsp_4 = add i64 %__lkf_base_4, 56\n'
            '  store i64 %__lkf_nsp_4, ptr %arg_0, align 8, !tbaa !1\n'
            '  store i64 %__lkf_orig_4, ptr %arg_0, align 8, !tbaa !1\n'
            '  ret i64 %a\n'
            '}\n'
            'define dso_local x86_64_sysvcc i64 @flex_user(ptr %arg_0) {\n'
            'entry:\n'
            '  %r1 = call x86_64_sysvcc i64 @flex_called(ptr %arg_0)\n'
            '  ret i64 %r1\n'
            '}\n'
            'define dso_local x86_64_sysvcc i64 @flex_reader(ptr %arg_0) {\n'
            'entry:\n'
            '  %r2 = call x86_64_sysvcc i64 @flex_kept(ptr %arg_0)\n'
            '  %after = load i64, ptr %arg_0, align 8, !tbaa !1\n'
            '  %t = add i64 %r2, %after\n'
            '  ret i64 %t\n'
            '}\n'
        )
        uo_out, n_uf, n_uo = fpl._elide_unobserved_lkf_orig_ir(uorig_ir)
        self.assertEqual((n_uf, n_uo), (3, 5))
        self.assertNotIn("%__lkf_orig_1", uo_out)
        self.assertNotIn("%__lkf_orig_2", uo_out)
        self.assertIn("%__lkf_orig_3", uo_out)
        self.assertIn("store i64 %__lkf_orig_3, ptr %arg_0", uo_out)
        self.assertIn("%__lkf_orig_4 = load i64, ptr %arg_0", uo_out)
        self.assertNotIn("store i64 %__lkf_orig_4, ptr %arg_0", uo_out)
        self.assertIn("nb_fast_bsearch_s", fpl._NB_FAST_ARGC_GT4)

        # 4. Upgraded `_eliminate_dead_lkf_sp_pairs` (overwrite chain + gep+16 + dedup + red-load + fear_trap + renamed lkf_ir)
        ow_ir = (
            'define dso_local x86_64_sysvcc i64 @flex_ow(ptr %arg_0, i64 %n1, i64 %n2) {\n'
            'entry:\n'
            '  %orig = load i64, ptr %arg_0, align 8, !tbaa !1\n'
            '  store i64 %n1, ptr %arg_0, align 8, !tbaa !1\n'
            '  %gep16 = getelementptr inbounds i8, ptr %arg_0, i64 16\n'
            '  store i64 1, ptr %gep16, align 8, !tbaa !1\n'
            '  call x86_64_sysvcc void @flex_nm_leaf(ptr undef)\n'
            '  store i64 %n2, ptr %arg_0, align 8, !tbaa !1\n'
            '  store i64 %n2, ptr %arg_0, align 8, !tbaa !1\n'
            '  %dup = load i64, ptr %arg_0, align 8, !tbaa !1\n'
            '  %c = call x86_64_sysvcc i64 @flex_called(ptr %arg_0)\n'
            '  store i64 %orig, ptr %arg_0, align 8, !tbaa !1\n'
            '  %sum = add i64 %dup, %c\n'
            '  store i64 %n1, ptr %arg_0, align 8, !tbaa !1\n'
            '  call x86_64_sysvcc void @"blood$fear_out_fear_out.fear_trap$48e6edcae8b12072c8fe4af572930461"()\n'
            '  ret i64 %sum\n'
            '}\n'
        )
        lkf_any = fpl._find_lkf_preserves_arg0_any(uorig_ir)
        self.assertIn("flex_called", lkf_any)
        ow_out, n_ow = fpl._eliminate_dead_lkf_sp_pairs(ow_ir, lkf_any, allow_empty=True)
        self.assertEqual(n_ow, 6)
        self.assertNotIn("store i64 %n1, ptr %arg_0", ow_out)
        self.assertNotIn("store i64 %n2, ptr %arg_0", ow_out)
        self.assertNotIn("store i64 %orig, ptr %arg_0", ow_out)
        self.assertNotIn("%dup = load", ow_out)
        self.assertIn("add i64 %n2, %c", ow_out)
        self.assertIn("store i64 1, ptr %gep16", ow_out)


    def test_pass4_canonicalizes_sf_aliases_and_blocks_rsp_mid(self) -> None:
        # Pass 4 handles non-RSP helpers calling safe `nb_fast_*` (missed by Pass 2),
        # while blocking `%rsp`, `_NB_FAST_ARGC_GT4`, and `Hal.retaddr()` callers in mid slots.
        asm = "\n".join([
            "\t.text",
            "fn_a:",
            "\tmovl\t$10, %r8d",
            "\tmovq\t%r12, %rcx",
            "\tmovq\t%r13, %rdx",
            "\tcallq\tnb_fast_sub_14022b530",
            "\tcallq\texternal_sink",
            "\tmovl\t$10, %r8d",
            "\tmovq\t%r12, %rcx",
            "\tmovq\t%r13, %rdx",
            "\tcallq\tnb_fast_sub_14022b530",
            "\tcallq\texternal_sink",
            "\tmovl\t$10, %r8d",
            "\tmovq\t%r12, %rcx",
            "\tmovq\t%r13, %rdx",
            "\tcallq\tnb_fast_sub_14022b530",
            "\tcallq\texternal_sink",
            "\tmovq\t0x10(%rsp), %rcx",
            "\tmovq\t0x18(%rsp), %rdx",
            "\tcallq\tnb_fast_sub_14022b530",
            "\tcallq\texternal_sink2",
            "\tmovq\t0x10(%rsp), %rcx",
            "\tmovq\t0x18(%rsp), %rdx",
            "\tcallq\tnb_fast_sub_14022b530",
            "\tcallq\texternal_sink2",
            "\tmovq\t0x10(%rsp), %rcx",
            "\tmovq\t0x18(%rsp), %rdx",
            "\tcallq\tnb_fast_sub_14022b530",
            "\tcallq\texternal_sink2",
            "\tcallq\tnb_fast_sub_14029e2b0",
            "\tcallq\texternal_sink3",
            "\tcallq\tnb_fast_sub_14029e2b0",
            "\tcallq\texternal_sink3",
            "\tcallq\tnb_fast_sub_14029e2b0",
            "\tcallq\texternal_sink3",
            "\tretq",
        ]) + "\n"
        out, _n, _saved = fpl._outline_seh_safe_asm(asm)
        # Never place `nb_fast_*` (or `flex_nm_*`) in a non-final `__pn_cc_` / `__pn_ol2_` `callq`
        # slot: the extra 8 B return address leaves `%rsp % 16 == 0`, breaking Win64 `movaps`!
        self.assertNotIn("__pn_cc_", out)
        self.assertNotIn("jmp\texternal_sink", out)
        self.assertNotIn("jmp\texternal_sink2", out)
        self.assertNotIn("jmp\texternal_sink3", out)
        # Keep `_NB_FAST_UNSAFE_MID` synced with actual `blood/north_ntos_fast/*.blood`.
        blood_dir = pathlib.Path(__file__).resolve().parent.parent / "blood" / "north_ntos_fast"
        if blood_dir.is_dir():
            import re as _re
            found_bad: set[str] = set()
            for bp in sorted(blood_dir.glob("*.blood")):
                if not bp.is_file():
                    continue
                btxt = bp.read_text(encoding="utf-8")
                for bm in _re.finditer(r'@export\("(nb_fast_[^"]+)"\)\s*(?:@[^\n]+\n)*pub fn [A-Za-z0-9_]+\(([^)]*)\).*?\n\}', btxt, _re.S):
                    bnm, bargs = bm.group(1), bm.group(2)
                    argc = len([a for a in bargs.split(",") if a.strip()])
                    if argc > 4 or "retaddr" in bm.group(0):
                        found_bad.add(bnm)
            self.assertEqual(found_bad - fpl._NB_FAST_UNSAFE_MID, set())

    def test_mark_bugcheck_noreturn_ir(self):
        ir = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            'declare void @flex_sp14m_b_4fd130(i64)\n'
            'declare void @nb_fast_ExRaiseDatatypeMisalignment()\n'
            'declare void @hal_flex_trap(i64)\n'
            'declare void @"blood$fear_out_fear_out.fear_trap$1111"()\n'
            'declare i32 @__C_specific_handler(...)\n'
            'define i64 @"blood$fear_out_fear_out.f_KeBugCheckEx$0318"(i64 %a) {\n'
            'entry:\n'
            '  call void @flex_sp14m_b_4fd130(i64 %a)\n'
            '  ret i64 0\n'
            '}\n'
            'define i64 @"blood$fear_out_fear_out.f_ExRaiseStatus$4c43"(i64 %a) {\n'
            'entry:\n'
            '  %r = call i64 @flex_sysv_call_x64_sp_mem(i64 0, i64 %a)\n'
            '  ret i64 %r\n'
            '}\n'
            'declare i64 @flex_sysv_call_x64_sp_mem(i64, i64)\n'
            'define i64 @caller(i64 %x) {\n'
            'entry:\n'
            '  %c = icmp eq i64 %x, 0\n'
            '  br i1 %c, label %bad, label %ok\n'
            'bad:\n'
            '  %r = call i64 @"blood$fear_out_fear_out.f_KeBugCheckEx$0318"(i64 %x)\n'
            '  call void @"blood$fear_out_fear_out.fear_trap$1111"()\n'
            '  br label %ok\n'
            'ok:\n'
            '  %c2 = icmp eq i64 %x, 1\n'
            '  br i1 %c2, label %bad2, label %ok2\n'
            'bad2:\n'
            '  %r2 = call i64 @"blood$fear_out_fear_out.f_ExRaiseStatus$4c43"(i64 %x)\n'
            '  call void @"blood$fear_out_fear_out.fear_trap$1111"()\n'
            '  br label %ok2\n'
            'ok2:\n'
            '  ret i64 %x\n'
            '}\n'
            'define i64 @raise_in_try(i64 %x) uwtable personality ptr @__C_specific_handler {\n'
            'entry:\n'
            '  %c = icmp eq i64 %x, 0\n'
            '  br i1 %c, label %bad, label %ok\n'
            'bad:\n'
            '  invoke void @nb_fast_ExRaiseDatatypeMisalignment() to label %cont unwind label %lpad\n'
            'cont:\n'
            '  call void @"blood$fear_out_fear_out.fear_trap$1111"()\n'
            '  br label %ok\n'
            'lpad:\n'
            '  %cs = catchswitch within none [label %catch] unwind to caller\n'
            'catch:\n'
            '  %cp = catchpad within %cs [ptr null]\n'
            '  catchret from %cp to label %caught\n'
            'caught:\n'
            '  ret i64 -1\n'
            'ok:\n'
            '  ret i64 %x\n'
            '}\n'
        )
        out, n_nr = fpl._mark_bugcheck_noreturn_ir(ir)
        self.assertEqual(n_nr, 5)
        out2, n_nr2 = fpl._mark_bugcheck_noreturn_ir(out)
        self.assertEqual(n_nr2, 0)
        self.assertEqual(out2, out)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "bc_nr.ll"
            ll_p.write_text(out, encoding="utf-8")
            opt_exe = shutil.which("opt") or "/opt/homebrew/opt/llvm/bin/opt"
            opt_ir = subprocess.check_output([opt_exe, "-S", "-passes=default<O2>", str(ll_p)], text=True)
            self.assertNotIn("fear_trap", opt_ir)
            self.assertIn("unreachable", opt_ir)
            self.assertIn("unwind label %lpad", opt_ir)

    def test_raise_lkf_body_sp_depth(self):
        # 1. In-body sub rsp, 80 (sub_14036f6b4 shape): exact 176 -> raised to 256.
        fn_body_sub = (
            "pub fn f_sub_14036f6b4(mut mem: Mem) -> u64 {\n"
            "    let r_rsp: u64 = mem.sp // rsp\n"
            "    while true {\n"
            "        match __pc {\n"
            "            0u64 => {\n"
            "                v3 = fear_sub(r_rsp, 168u64)\n"
            "                __pc = 1u64\n"
            "            },\n"
            "            1u64 => {\n"
            "                v42 = fear_sub(v3, 80u64)\n"
            "                mem.sp = fear_sub(v42, 8u64)\n"
            "                mem.sp = __sp\n"
            "                __pc = 2u64\n"
            "            },\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertEqual(fpl._compute_fn_body_sp_need(fn_body_sub), 256)

        # 2. Multi-path divergent constants (-192 vs -320): must catch -328, not mask via TOP.
        fn_div = (
            "pub fn f_div(mut mem: Mem) -> u64 {\n"
            "    let r_rsp: u64 = mem.sp // rsp\n"
            "    while true {\n"
            "        match __pc {\n"
            "            0u64 => {\n"
            "                __pc = 1u64\n"
            "                __pc = 2u64\n"
            "            },\n"
            "            1u64 => {\n"
            "                v1 = fear_sub(r_rsp, 192u64)\n"
            "                __pc = 3u64\n"
            "            },\n"
            "            2u64 => {\n"
            "                v1 = fear_sub(r_rsp, 320u64)\n"
            "                __pc = 3u64\n"
            "            },\n"
            "            3u64 => {\n"
            "                mem.sp = fear_sub(v1, 8u64)\n"
            "                mem.sp = __sp\n"
            "            },\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertEqual(fpl._compute_fn_body_sp_need(fn_div), 328)

        # 3. Sequential same-arm self-sub (sub_140a466b0 shape): must NOT multiply across iterations.
        fn_seq = (
            "pub fn f_seq(mut mem: Mem) -> u64 {\n"
            "    let r_rsp: u64 = mem.sp // rsp\n"
            "    while true {\n"
            "        match __pc {\n"
            "            0u64 => {\n"
            "                v1 = fear_sub(r_rsp, 32u64)\n"
            "                v1 = fear_sub(v1, 24u64)\n"
            "                v1 = fear_sub(v1, 2688u64)\n"
            "                mem.sp = fear_sub(v1, 8u64)\n"
            "                mem.sp = __sp\n"
            "                __pc = 1u64\n"
            "            },\n"
            "            1u64 => {\n"
            "                mem.sp = fear_sub(v1, 8u64)\n"
            "                __pc = 1u64\n"
            "            },\n"
            "        }\n"
            "    }\n"
            "}\n"
        )
        self.assertEqual(fpl._compute_fn_body_sp_need(fn_seq), 2752)

        with tempfile.TemporaryDirectory() as td:
            mp = pathlib.Path(td) / "mod_0001.blood"
            mp.write_text(fn_body_sub + "\n" + fn_seq, encoding="utf-8")
            out, n, add_b, keys = fpl._raise_lkf_body_sp_depth(
                pathlib.Path(td),
                {"f_sub_14036f6b4": 176, "f_seq": 2752},
            )
            self.assertEqual(n, 1)
            self.assertEqual(add_b, 80)
            self.assertEqual(keys, frozenset({"f_sub_14036f6b4"}))
            self.assertEqual(out["f_sub_14036f6b4"], 256)
            self.assertEqual(out["f_seq"], 2752)

    def test_suffix_fold_drops_fallthrough_jmp(self):
        helpers = [
            ("__pn_ol_a", ("movl\t$1, %eax", "retq")),
            ("__pn_ol_b", ("xorl\t%ecx, %ecx", "movl\t$1, %eax", "retq")),
        ]
        out_lines, full_f, part_f = fpl._suffix_fold_helpers(helpers)
        self.assertGreaterEqual(full_f + part_f, 1)
        for i in range(len(out_lines) - 1):
            if out_lines[i].startswith("\tjmp\t"):
                tgt = out_lines[i][5:].strip()
                j = i + 1
                while j < len(out_lines) and out_lines[j].endswith(":"):
                    self.assertNotEqual(out_lines[j][:-1], tgt)
                    j += 1

    def test_shrink_lkf_dead_shadow_bridges(self):
        mod_txt = (
            "pub fn f_sp0_bridge(mut mem: Mem, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u64 {\n"
            "    let _ = a4; let _ = a5\n"
            "    Hal.native_call_x64_sp(fear_img_va(0x22b560u64), a0, a1, a2, a3, mem.sp)\n"
            "}\n"
            "pub fn f_sarg_bridge(mut mem: Mem, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u64 {\n"
            "    let _ = a4; let _ = a5\n"
            "    Hal.native_call_x64_sp(fear_img_va(0x333333u64), a0, a1, a2, a3, mem.sp)\n"
            "}\n"
            "pub fn f_real_sp_user(mut mem: Mem, a0: u64) -> u64 {\n"
            "    let r_rsp: u64 = mem.sp // rsp\n"
            "    fear_store_u64(mut mem, fear_add(r_rsp, 8u64), a0)\n"
            "    0u64\n"
            "}\n"
            "pub fn f_caller_sp0(mut mem: Mem) -> u64 {\n"
            "    let r_rsp: u64 = mem.sp // rsp\n"
            "    let v1: u64 = fear_sub(r_rsp, 80u64)\n"
            "    let __sp: u64 = mem.sp\n"
            "    mem.sp = fear_sub(v1, 8u64)\n"
            "    let _ = f_sp0_bridge(mut mem, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64)\n"
            "    mem.sp = __sp\n"
            "    fear_store_u64(mut mem, fear_add(v1, 48u64), 1u64)\n"
            "    0u64\n"
            "}\n"
            "pub fn f_caller_sarg(mut mem: Mem) -> u64 {\n"
            "    let r_rsp: u64 = mem.sp // rsp\n"
            "    let v1: u64 = fear_sub(r_rsp, 128u64)\n"
            "    let __sp: u64 = mem.sp\n"
            "    mem.sp = fear_sub(v1, 8u64)\n"
            "    let _ = f_sarg_bridge(mut mem, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64)\n"
            "    mem.sp = __sp\n"
            "    fear_store_u64(mut mem, fear_add(v1, 80u64), 1u64)\n"
            "    0u64\n"
            "}\n"
            "pub fn f_caller_unsafe(mut mem: Mem) -> u64 {\n"
            "    let r_rsp: u64 = mem.sp // rsp\n"
            "    let v1: u64 = fear_sub(r_rsp, 80u64)\n"
            "    let __sp: u64 = mem.sp\n"
            "    mem.sp = fear_sub(v1, 8u64)\n"
            "    let _ = f_real_sp_user(mut mem, 0u64)\n"
            "    mem.sp = __sp\n"
            "    0u64\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            (pathlib.Path(td) / "mod_0001.blood").write_text(mod_txt, encoding="utf-8")
            out, n, saved = fpl._shrink_lkf_dead_shadow(
                pathlib.Path(td),
                {"f_caller_sp0": 96, "f_caller_sarg": 144, "f_caller_unsafe": 96},
                set(),
                set(),
                set(),
                sp0_bridge_rvas=frozenset({0x22B560}),
            )
            self.assertEqual(n, 2)
            # f_caller_sp0: min_lo=-32 (v1+48 = -80+48), floor_sp=0 -> 32 B
            self.assertEqual(out["f_caller_sp0"], 32)
            # f_caller_sarg: min_sp=-136, floor_sp=max(0, 136-40)=96 -> 96 B
            self.assertEqual(out["f_caller_sarg"], 96)
            # f_caller_unsafe: blocked by f_real_sp_user -> unchanged 96 B
            self.assertEqual(out["f_caller_unsafe"], 96)
            self.assertEqual(saved, (96 - 32) + (144 - 96))

    def test_zero_store_coalesce_and_ol_lock_lea_fixes(self) -> None:
        # 1. Negative %rsp allowed ONLY for lea/leaq, never memory deref.
        self.assertEqual(fpl._rewrite_ol_rsp_ins("leaq -0x18(%rsp), %rax"), "leaq\t-0x10(%rsp), %rax")
        self.assertEqual(fpl._rewrite_ol_rsp_ins("leaq -0x8(%rsp), %rax"), "leaq\t(%rsp), %rax")
        self.assertIsNone(fpl._rewrite_ol_rsp_ins("movq -0x18(%rsp), %rax"))

        # 2. Single-line `lock\t\txaddq` must NOT swallow the next instruction in outlining.
        asm = (
            "\t.text\n"
            "fn_a:\n"
            "\tlock\t\txaddq\t%rax, (%rcx)\n"
            "\tandl\t$6, %eax\n"
            "\tcmpl\t$2, %eax\n"
            "\tjne\t.L1\n"
            ".L1:\n"
            "\tretq\n"
            "fn_b:\n"
            "\tlock\t\txaddq\t%rax, (%rdx)\n"
            "\tandl\t$6, %eax\n"
            "\tcmpl\t$2, %eax\n"
            "\tjne\t.L2\n"
            ".L2:\n"
            "\tretq\n"
        )
        # Ensure repeating 12x satisfies break-even for 6-byte pair.
        asm_rep = "\t.text\n" + "".join(
            f"fn_{i}:\n\tlock\t\txaddq\t%rax, (%rcx)\n\tandl\t$6, %eax\n\tcmpl\t$2, %eax\n\tjne\t.L{i}\n.L{i}:\n\tretq\n"
            for i in range(12)
        )
        out_asm, n_h, saved = fpl._outline_seh_safe_asm(asm_rep)
        self.assertGreater(n_h, 0)
        self.assertGreater(saved, 0)
        self.assertIn("__pn_ol_", out_asm)

        # 3. Zero-store coalescing merges contiguous non-volatile runs >= 24 B and skips volatile/gapped/SEH.
        ir = (
            "define void @f1(ptr %p) {\n"
            "  %p8 = getelementptr inbounds i8, ptr %p, i64 8\n"
            "  %p16 = getelementptr inbounds i8, ptr %p8, i64 8\n"
            "  %p24 = getelementptr inbounds i8, ptr %p, i64 24\n"
            "  store i64 0, ptr %p, align 8\n"
            "  store i64 0, ptr %p8, align 8\n"
            "  store i64 0, ptr %p16, align 8\n"
            "  store ptr null, ptr %p24, align 8\n"
            "  ret void\n"
            "}\n"
            "define void @f2(ptr %q) {\n"
            "  %q8 = getelementptr i8, ptr %q, i64 8\n"
            "  %q16 = getelementptr i8, ptr %q, i64 16\n"
            "  %q24 = getelementptr i8, ptr %q, i64 24\n"
            "  store i64 0, ptr %q24, align 8\n"
            "  store i64 0, ptr %q16, align 8\n"
            "  store i64 0, ptr %q8, align 8\n"
            "  store i64 0, ptr %q, align 8\n"
            "  ret void\n"
            "}\n"
            "define void @f_vol(ptr %p) {\n"
            "  %p8 = getelementptr i8, ptr %p, i64 8\n"
            "  %p16 = getelementptr i8, ptr %p, i64 16\n"
            "  %p24 = getelementptr i8, ptr %p, i64 24\n"
            "  store volatile i64 0, ptr %p, align 8\n"
            "  store volatile i64 0, ptr %p8, align 8\n"
            "  store volatile i64 0, ptr %p16, align 8\n"
            "  store volatile i64 0, ptr %p24, align 8\n"
            "  ret void\n"
            "}\n"
            "define void @f_gap(ptr %p) {\n"
            "  %p8 = getelementptr i8, ptr %p, i64 8\n"
            "  %p24 = getelementptr i8, ptr %p, i64 24\n"
            "  store i64 0, ptr %p, align 8\n"
            "  store i64 0, ptr %p8, align 8\n"
            "  store i64 0, ptr %p24, align 8\n"
            "  ret void\n"
            "}\n"
            "define void @f_seh(ptr %p) personality ptr @__C_specific_handler {\n"
            "  %p8 = getelementptr i8, ptr %p, i64 8\n"
            "  %p16 = getelementptr i8, ptr %p, i64 16\n"
            "  %p24 = getelementptr i8, ptr %p, i64 24\n"
            "  store i64 0, ptr %p, align 8\n"
            "  store i64 0, ptr %p8, align 8\n"
            "  store i64 0, ptr %p16, align 8\n"
            "  store i64 0, ptr %p24, align 8\n"
            "  ret void\n"
            "}\n"
        )
        out_ir, n_h, n_s, n_st = fpl._coalesce_zero_stores_ir(ir)
        self.assertEqual((n_h, n_s, n_st), (1, 2, 8))
        self.assertIn("define private x86_64_sysvcc void @__pn_zero_32(ptr %p)", out_ir)
        self.assertIn("call x86_64_sysvcc void @__pn_zero_32(ptr %p)", out_ir)
        self.assertIn("call x86_64_sysvcc void @__pn_zero_32(ptr %q)", out_ir)
        self.assertEqual(out_ir.count("store volatile i64 0"), 4)
        self.assertIn("define void @f_gap", out_ir)
        self.assertIn("define void @f_seh", out_ir)

    def test_seh_finally_cleanuppad_lowering(self) -> None:
        ir = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            "@__nt_rva_0 = external global i8\n"
            "declare void @risky(i64)\n"
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_fin$deadbeef"(i64, i64, i64)\n'
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64)\n'
            "define dso_local x86_64_sysvcc i64 @flex_nx_0_2c05f0(ptr %arg_0, i64 %a0, i64 %a1, i64 %a2, i64 %a3) nounwind {\n"
            "entry_alloca:\n"
            "  %est = sub i64 %a0, 72\n"
            "  br label %bb_1\n"
            "bb_1:\n"
            '  %e = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_fin$deadbeef"(i64 1, i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 7138832) to i64), i64 %est)\n'
            "  call void @risky(i64 %est)\n"
            '  %l = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64 1)\n'
            "  ret i64 0\n"
            "}\n"
        )
        out_ir, n = fpl._lower_seh_except1_ir(ir, eh_asynch=False)
        self.assertEqual(n, 1)
        self.assertIn("seh_disp_fin_shared:", out_ir)
        self.assertIn("cleanuppad within none []", out_ir)
        self.assertIn("cleanupret from %__seh_cp_fin unwind to caller", out_ir)
        self.assertIn("@flex_sysv_call_x64_sp0(i64 %__seh_fva_fin, i64 1, i64 %__seh_est_fin, i64 0, i64 0, i64 undef)", out_ir)
        self.assertIn("store i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 7138832) to i64), ptr %__seh_fva_s", out_ir)
        self.assertIn("store i64 %est, ptr %__seh_est_s", out_ir)
        self.assertIn("declare x86_64_sysvcc i64 @flex_sysv_call_x64_sp0(i64, i64, i64, i64, i64, i64)", out_ir)
        # Verify two disjoint __finally scopes coalesce into a single cleanuppad.
        ir2 = ir.replace(
            "  ret i64 0\n",
            '  %e2 = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_fin$deadbeef"(i64 2, i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 7138832) to i64), i64 %est)\n'
            "  call void @risky(i64 %est)\n"
            '  %l2 = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64 2)\n'
            "  ret i64 0\n",
        )
        out_ir2, n2 = fpl._lower_seh_except1_ir(ir2, eh_asynch=False)
        self.assertEqual(n2, 2)
        self.assertEqual(out_ir2.count("cleanuppad within none []"), 1)
        self.assertEqual(out_ir2.count("unwind label %seh_disp_fin_shared"), 2)
        # Verify SEH-bearing chunked state-machine helper (`__cN`) gets `noinline`.
        ir_c = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            "declare void @risky(i64)\n"
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter$deadbeef"(i64)\n'
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64)\n'
            'define internal fastcc void @"blood$fear_out_fear_out.f_NtSetInformationProcess__c3$abcd"(i64 %a0) nounwind {\n'
            "entry:\n"
            '  %e = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter$deadbeef"(i64 1)\n'
            "  call void @risky(i64 %a0)\n"
            '  %l = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64 1)\n'
            "  ret void\n"
            "}\n"
        )
        out_c, nc = fpl._lower_seh_except1_ir(ir_c, eh_asynch=False)
        self.assertEqual(nc, 1)
        self.assertIn(" noinline uwtable personality ptr @__C_specific_handler", out_c)

    def test_seh_fin_e1_nested_lowering(self) -> None:
        ir = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            "@__nt_rva_0 = external global i8\n"
            "declare void @risky(i64)\n"
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_fin_e1$deadbeef"(i64, i64, i64)\n'
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64)\n'
            'declare fastcc i64 @"blood$fear_out_fear_out.fear_seh_hit$deadbeef"(i64)\n'
            'declare fastcc i64 @"blood$fear_out_fear_out.fear_seh_code$deadbeef"()\n'
            "define dso_local x86_64_sysvcc i64 @flex_nx_0_8bac30(ptr %arg_0, i64 %a0) nounwind {\n"
            "entry:\n"
            "  %est = sub i64 %a0, 72\n"
            "  br label %bb_1\n"
            "bb_1:\n"
            '  %e = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_fin_e1$deadbeef"(i64 2, i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 11558416) to i64), i64 %est)\n'
            "  call void @risky(i64 %est)\n"
            '  %l = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64 2)\n'
            '  %h = call fastcc i64 @"blood$fear_out_fear_out.fear_seh_hit$deadbeef"(i64 2)\n'
            "  ret i64 %h\n"
            "}\n"
        )
        out_ir, n = fpl._lower_seh_except1_ir(ir, eh_asynch=False)
        self.assertEqual(n, 1)
        self.assertNotIn("seh_disp_fin_shared:", out_ir)
        self.assertIn("cleanuppad within none []", out_ir)
        self.assertIn("cleanupret from %__seh_cpf_0 unwind label %seh_disp_fe1c_0", out_ir)
        self.assertIn("seh_disp_fe1c_0:", out_ir)
        self.assertIn("catchswitch within none [label %seh_catch_0] unwind to caller", out_ir)
        self.assertIn("catchpad within %__seh_cs_0 [ptr null]", out_ir)
        self.assertIn("store i64 1, ptr %__seh_hit, align 8", out_ir)
        self.assertIn("declare x86_64_sysvcc i64 @flex_sysv_call_x64_sp0(i64, i64, i64, i64, i64, i64)", out_ir)

    def test_seh_pm_and_fsrtl_in_fin_lowering(self) -> None:
        for intr, flt_sym in (
            ("fear_seh_enter_pm_fin", "@__pn_seh_flt_prevmode"),
            ("fear_seh_enter_fsrtl_fin", "@__pn_seh_flt_fsrtl"),
        ):
            ir = (
                'target triple = "x86_64-pc-windows-msvc"\n'
                "@__nt_rva_0 = external global i8\n"
                "declare void @risky(i64)\n"
                f'declare fastcc i8 @"blood$fear_out_fear_out.{intr}$deadbeef"(i64, i64, i64)\n'
                'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64)\n'
                "define dso_local x86_64_sysvcc i64 @flex_nx_0_9361b0(ptr %arg_0, i64 %a0) nounwind {\n"
                "entry:\n"
                "  %est = sub i64 %a0, 72\n"
                "  br label %bb_1\n"
                "bb_1:\n"
                f'  %e = call fastcc i8 @"blood$fear_out_fear_out.{intr}$deadbeef"(i64 2, i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 11558416) to i64), i64 %est)\n'
                "  call void @risky(i64 %est)\n"
                '  %l = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64 2)\n'
                "  ret i64 0\n"
                "}\n"
            )
            out_ir, n = fpl._lower_seh_except1_ir(ir, eh_asynch=False)
            self.assertEqual(n, 1)
            self.assertIn("catchswitch within none [label %seh_catch_0] unwind label %seh_disp_fin_shared", out_ir)
            self.assertIn(f"catchpad within %__seh_cs_0 [ptr {flt_sym}]", out_ir)
            self.assertIn("seh_disp_fin_shared:", out_ir)
            self.assertIn("cleanupret from %__seh_cp_fin unwind to caller", out_ir)
            self.assertIn("@flex_sysv_call_x64_sp0(", out_ir)

    def test_seh_eq_imm_lowering(self) -> None:
        ir = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            "declare void @risky(i64)\n"
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_eq$deadbeef"(i64, i64)\n'
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64)\n'
            "define dso_local x86_64_sysvcc i64 @flex_nx_0_3aac60(ptr %arg_0, i64 %a0) nounwind {\n"
            "entry:\n"
            "  br label %bb_1\n"
            "bb_1:\n"
            '  %e = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_eq$deadbeef"(i64 1, i64 3221225873)\n'
            "  call void @risky(i64 %a0)\n"
            '  %l = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64 1)\n'
            "  ret i64 0\n"
            "}\n"
        )
        out_ir, n = fpl._lower_seh_except1_ir(ir, eh_asynch=False)
        self.assertEqual(n, 1)
        self.assertIn("catchpad within %__seh_cs_0 [ptr @__pn_seh_flt_eq_c0000191]", out_ir)
        self.assertIn("define linkonce_odr hidden win64cc i32 @__pn_seh_flt_eq_c0000191(", out_ir)
        self.assertIn("icmp eq i32 %ec, -1073741423", out_ir)
        ir_unq = ir.replace('@"blood$fear_out_fear_out.fear_seh_enter_eq$deadbeef"', "@blood$fear_out_fear_out.fear_seh_enter_eq$deadbeef")
        out_unq, n_unq = fpl._lower_seh_except1_ir(ir_unq, eh_asynch=False)
        self.assertEqual(n_unq, 1)
        self.assertIn("catchpad within %__seh_cs_0 [ptr @__pn_seh_flt_eq_c0000191]", out_unq)

    def test_seh_596_localescape_lowering(self) -> None:
        ir = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            "declare void @risky(i64)\n"
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_596$deadbeef"(i64)\n'
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64)\n'
            "define dso_local x86_64_sysvcc i64 @flex_nx_0_aaf500(ptr %arg_0, i64 %a0) nounwind {\n"
            "entry:\n"
            "  br label %bb_1\n"
            "bb_1:\n"
            '  %e = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_596$deadbeef"(i64 1)\n'
            "  call void @risky(i64 %a0)\n"
            '  %l = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64 1)\n'
            "  ret i64 0\n"
            "}\n"
        )
        out_ir, n = fpl._lower_seh_except1_ir(ir, eh_asynch=False)
        self.assertEqual(n, 1)
        self.assertIn("call void (...) @llvm.localescape(ptr %__seh_ec32)", out_ir)
        self.assertIn("catchpad within %__seh_cs_0 [ptr @__pn_seh_flt_596_flex_nx_0_aaf500]", out_ir)
        self.assertIn("llvm.localrecover(ptr @flex_nx_0_aaf500, ptr %frame, i32 0)", out_ir)
        self.assertIn("load i32, ptr %__seh_ec32, align 4", out_ir)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "t.ll"
            obj_p = pathlib.Path(td) / "t.obj"
            ll_p.write_text(out_ir)
            r = subprocess.run(
                ["clang", "-c", "-O2", "-target", "x86_64-pc-windows-msvc", str(ll_p), "-o", str(obj_p)],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_seh_4c0_fin_a40_and_hw_div_lowering(self) -> None:
        ir = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            "@__nt_rva_0 = external global i8\n"
            'declare fastcc i64 @"blood$fear_out_fear_out.fear_div_u$deadbeef"(i64, i64)\n'
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_4c0_fin$deadbeef"(i64, i64, i64)\n'
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_a40$deadbeef"(i64)\n'
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64)\n'
            "declare x86_64_sysvcc i64 @flex_sysv_call_x64_sp0(i64, i64, i64, i64, i64, i64)\n"
            "define dso_local x86_64_sysvcc i64 @flex_nx_0_testdiv(ptr %arg_0, i64 %a0, i64 %a1) nounwind {\n"
            "entry:\n"
            "  br label %bb_1\n"
            "bb_1:\n"
            '  %e1 = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_4c0_fin$deadbeef"(i64 1, i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 1234) to i64), i64 %a0)\n'
            '  %q = call fastcc i64 @"blood$fear_out_fear_out.fear_div_u$deadbeef"(i64 %a0, i64 %a1)\n'
            '  %l1 = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64 1)\n'
            '  %e2 = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_a40$deadbeef"(i64 2)\n'
            '  %q2 = call fastcc i64 @"blood$fear_out_fear_out.fear_div_u$deadbeef"(i64 %q, i64 %a1)\n'
            '  %l2 = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$deadbeef"(i64 2)\n'
            "  ret i64 %q2\n"
            "}\n"
        )
        out_ir, n = fpl._lower_seh_except1_ir(ir, eh_asynch=False)
        self.assertEqual(n, 2)
        self.assertIn("invoke x86_64_sysvcc i64 @flex_seh_div64_u(", out_ir)
        self.assertIn("@__pn_seh_flt_4c0_flex_nx_0_testdiv", out_ir)
        self.assertIn("@__pn_seh_flt_a40_flex_nx_0_testdiv", out_ir)
        self.assertIn("unwind label %seh_disp_fin_shared", out_ir)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "t.ll"
            obj_p = pathlib.Path(td) / "t.obj"
            ll_p.write_text(out_ir)
            r = subprocess.run(
                ["clang", "-c", "-O2", "-target", "x86_64-pc-windows-msvc", str(ll_p), "-o", str(obj_p)],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_strip_private_frame_volatile_lkf_sp_extractvalue(self) -> None:
        ir = (
            "define dso_local x86_64_sysvcc i64 @f_lkf_sp(ptr %arg_0, i64 %a0) {\n"
            "entry:\n"
            "  %__lkf_25 = alloca [240 x i8], align 16\n"
            '  %__lkf_r_25 = call { i64, ptr } asm sideeffect "call flex_lkf_enter", "={rax},={r10},{rdi},1,{r11},~{memory}"(ptr nonnull %arg_0, ptr nonnull %__lkf_25, i64 168)\n'
            "  %__lkf_sp_7 = extractvalue { i64, ptr } %__lkf_r_25, 1\n"
            "  %r_4 = ptrtoint ptr %__lkf_sp_7 to i64\n"
            "  %a_in = add i64 %r_4, 16\n"
            "  %p_in = inttoptr i64 %a_in to ptr\n"
            "  store volatile i64 %a0, ptr %p_in, align 1\n"
            "  %a_oob = add i64 %r_4, 72\n"
            "  %p_oob = inttoptr i64 %a_oob to ptr\n"
            "  %v_oob = load volatile i64, ptr %p_oob, align 1\n"
            "  ret i64 %v_oob\n"
            "}\n"
        )
        out_ir, n_fn, n_ld, n_st = fpl._strip_private_frame_volatile_ir(ir)
        self.assertEqual((n_fn, n_ld, n_st), (1, 0, 1))
        self.assertIn("store i64 %a0, ptr %p_in, align 1", out_ir)
        self.assertIn("load volatile i64, ptr %p_oob, align 1", out_ir)

    def test_dedup_chunk_slice_allocas_ir(self) -> None:
        lines = [
            "define dso_local x86_64_sysvcc void @flex_nx_0_a06df8(ptr %arg_0, i64 %c) {",
            "entry:",
            "  %b0 = alloca [3 x i64], align 8",
            "  %b1 = alloca [50 x i64], align 8",
        ]
        for k in range(3):
            lines.append(f"  %s0_{k} = alloca {{ ptr, i64 }}, align 8")
            lines.append(f"  %s1_{k} = alloca {{ ptr, i64 }}, align 8")
        for k in range(3):
            lines.extend([
                f"bb_{k}:",
                f"  store ptr %b0, ptr %s0_{k}, align 8",
                f"  %g0_{k} = getelementptr inbounds nuw i8, ptr %s0_{k}, i64 8",
                f"  store i64 3, ptr %g0_{k}, align 8",
                f"  store ptr %b1, ptr %s1_{k}, align 8",
                f"  %g1_{k} = getelementptr inbounds nuw i8, ptr %s1_{k}, i64 8",
                f"  store i64 50, ptr %g1_{k}, align 8",
                f"  call fastcc void @f_x__c{k}(ptr %arg_0, ptr %s0_{k}, ptr %s1_{k})",
                "  ret void",
            ])
        lines.append("}")
        out_ir, nf, nrm = fpl._dedup_chunk_slice_allocas_ir("\n".join(lines) + "\n")
        self.assertEqual((nf, nrm), (1, 4))
        self.assertEqual(out_ir.count(" = alloca { ptr, i64 }, align 8"), 2)
        self.assertIn("call fastcc void @f_x__c2(ptr %arg_0, ptr %s0_0, ptr %s1_0)", out_ir)

    def test_seh_rpc_5ef_5e5_lowering(self) -> None:
        ir = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            "declare void @fear_seh_enter_rpc$a(i64)\n"
            "declare void @fear_seh_enter_5ef$a(i64)\n"
            "declare void @fear_seh_enter_5e5$a(i64)\n"
            "declare void @fear_seh_enter_5ef_fin$a(i64, i64, i64)\n"
            "declare void @fear_seh_enter_bc34$a(i64)\n"
            "declare void @fear_seh_enter_bc5b$a(i64, i64)\n"
            "declare void @fear_seh_leave$a(i64)\n"
            "declare i64 @fear_seh_hit$a(i64)\n"
            "declare i64 @fear_seh_code$a()\n"
            "declare void @ext_fn()\n"
            "declare x86_64_sysvcc i64 @flex_sysv_call_x64_sp0(i64, i64, i64, i64, i64, i64)\n"
            "define dso_local x86_64_sysvcc i64 @f_rpc(ptr %arg_0) {\n"
            "entry:\n"
            "  call void @fear_seh_enter_rpc$a(i64 1)\n"
            "  call void @ext_fn()\n"
            "  call void @fear_seh_leave$a(i64 1)\n"
            "  %h = call i64 @fear_seh_hit$a(i64 1)\n"
            "  ret i64 %h\n"
            "}\n"
            "define dso_local x86_64_sysvcc i64 @f_5ef(ptr %arg_0) {\n"
            "entry:\n"
            "  call void @fear_seh_enter_5ef$a(i64 1)\n"
            "  call void @ext_fn()\n"
            "  call void @fear_seh_leave$a(i64 1)\n"
            "  %h = call i64 @fear_seh_hit$a(i64 1)\n"
            "  ret i64 %h\n"
            "}\n"
            "define dso_local x86_64_sysvcc i64 @f_5e5(ptr %arg_0) {\n"
            "entry:\n"
            "  call void @fear_seh_enter_5e5$a(i64 1)\n"
            "  call void @ext_fn()\n"
            "  call void @fear_seh_leave$a(i64 1)\n"
            "  %h = call i64 @fear_seh_hit$a(i64 1)\n"
            "  ret i64 %h\n"
            "}\n"
            "define dso_local x86_64_sysvcc i64 @f_5ef_fin(ptr %arg_0) {\n"
            "entry:\n"
            "  call void @fear_seh_enter_5ef_fin$a(i64 1, i64 11581246, i64 1234)\n"
            "  call void @ext_fn()\n"
            "  call void @fear_seh_leave$a(i64 1)\n"
            "  %h = call i64 @fear_seh_hit$a(i64 1)\n"
            "  ret i64 %h\n"
            "}\n"
            "define dso_local x86_64_sysvcc i64 @f_bc34(ptr %arg_0) {\n"
            "entry:\n"
            "  call void @fear_seh_enter_bc34$a(i64 1)\n"
            "  call void @ext_fn()\n"
            "  call void @fear_seh_leave$a(i64 1)\n"
            "  %h = call i64 @fear_seh_hit$a(i64 1)\n"
            "  ret i64 %h\n"
            "}\n"
            "define dso_local x86_64_sysvcc i64 @f_bc5b(ptr %arg_0) {\n"
            "entry:\n"
            "  call void @fear_seh_enter_bc5b$a(i64 1, i64 120)\n"
            "  call void @ext_fn()\n"
            "  call void @fear_seh_leave$a(i64 1)\n"
            "  %h = call i64 @fear_seh_hit$a(i64 1)\n"
            "  ret i64 %h\n"
            "}\n"
        )
        out_ir, n_sc = fpl._lower_seh_except1_ir(ir, eh_asynch=False)
        self.assertEqual(n_sc, 6)
        self.assertIn("[ptr @__pn_seh_flt_rpc]", out_ir)
        self.assertIn("[ptr @__pn_seh_flt_5ef]", out_ir)
        self.assertIn("[ptr @__pn_seh_flt_5e5]", out_ir)
        self.assertIn("[ptr @__pn_seh_flt_bc34]", out_ir)
        self.assertIn("[ptr @__pn_seh_flt_bc5b_00000078]", out_ir)
        self.assertIn("@__nt_rva_0 = external dso_local global i8", out_ir)
        self.assertIn("unwind label %seh_disp_fin_shared", out_ir)
        self.assertNotIn("[ptr null]", out_ir)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "t.ll"
            obj_p = pathlib.Path(td) / "t.obj"
            ll_p.write_text(out_ir)
            r = subprocess.run(
                ["clang", "-c", "-O2", "-target", "x86_64-pc-windows-msvc", str(ll_p), "-o", str(obj_p)],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)




    def test_seh_675_and_byte_nz_lowering(self) -> None:
        ir = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            "declare void @fear_seh_enter_675$a(i64, i64, i64)\n"
            "declare void @fear_seh_enter_byte_nz$a(i64, i64)\n"
            "declare void @fear_seh_leave$a(i64)\n"
            "declare i64 @fear_seh_hit$a(i64)\n"
            "declare i64 @fear_seh_code$a()\n"
            "declare void @ext_fn()\n"
            "define dso_local x86_64_sysvcc i64 @f_675(ptr %arg_0, i64 %d1, i64 %d2) {\n"
            "entry:\n"
            "  call void @fear_seh_enter_675$a(i64 1, i64 %d1, i64 %d2)\n"
            "  call void @ext_fn()\n"
            "  call void @fear_seh_leave$a(i64 1)\n"
            "  %h = call i64 @fear_seh_hit$a(i64 1)\n"
            "  ret i64 %h\n"
            "}\n"
            "define dso_local x86_64_sysvcc i64 @f_bnz(ptr %arg_0, i64 %bp) {\n"
            "entry:\n"
            "  call void @fear_seh_enter_byte_nz$a(i64 1, i64 %bp)\n"
            "  call void @ext_fn()\n"
            "  call void @fear_seh_leave$a(i64 1)\n"
            "  %h = call i64 @fear_seh_hit$a(i64 1)\n"
            "  ret i64 %h\n"
            "}\n"
        )
        out_ir, n_sc = fpl._lower_seh_except1_ir(ir, eh_asynch=False)
        self.assertEqual(n_sc, 2)
        self.assertIn("[ptr @__pn_seh_flt_675_f_675]", out_ir)
        self.assertIn("[ptr @__pn_seh_flt_bnz_f_bnz]", out_ir)
        self.assertIn("call void (...) @llvm.localescape(ptr %__seh_675_f, ptr %__seh_675_a)", out_ir)
        self.assertIn("call void (...) @llvm.localescape(ptr %__seh_bnz_p)", out_ir)
        self.assertNotIn("[ptr null]", out_ir)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "t.ll"
            obj_p = pathlib.Path(td) / "t.obj"
            ll_p.write_text(out_ir)
            r = subprocess.run(
                ["clang", "-c", "-O2", "-target", "x86_64-pc-windows-msvc", str(ll_p), "-o", str(obj_p)],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_seh_v78_filters_lowering(self) -> None:
        ir = (
            'target triple = "x86_64-pc-windows-msvc"\n'
            'declare void @"fear_seh_enter_ptr_byte_eq1$a"(i64, i64, i64)\n'
            'declare void @"fear_seh_enter_bc135$a"(i64, i64)\n'
            'declare void @"fear_seh_enter_status_norm$a"(i64, i64)\n'
            'declare void @"fear_seh_enter_43e3e0$a"(i64, i64)\n'
            'declare void @"fear_seh_enter_byte_eq1$a"(i64, i64)\n'
            'declare void @"fear_seh_enter_eq_80_46$a"(i64)\n'
            'declare void @"fear_seh_leave$a"(i64)\n'
            'declare void @ext_call()\n'
            'define dso_local x86_64_sysvcc void @f_v78(i64 %a, i64 %b) {\n'
            'entry:\n'
            '  call void @"fear_seh_enter_ptr_byte_eq1$a"(i64 0, i64 %a, i64 388)\n'
            '  call void @ext_call()\n'
            '  call void @"fear_seh_leave$a"(i64 0)\n'
            '  call void @"fear_seh_enter_bc135$a"(i64 1, i64 %a)\n'
            '  call void @ext_call()\n'
            '  call void @"fear_seh_leave$a"(i64 1)\n'
            '  call void @"fear_seh_enter_status_norm$a"(i64 2, i64 %a)\n'
            '  call void @ext_call()\n'
            '  call void @"fear_seh_leave$a"(i64 2)\n'
            '  call void @"fear_seh_enter_43e3e0$a"(i64 3, i64 %a)\n'
            '  call void @ext_call()\n'
            '  call void @"fear_seh_leave$a"(i64 3)\n'
            '  call void @"fear_seh_enter_byte_eq1$a"(i64 4, i64 %a)\n'
            '  call void @ext_call()\n'
            '  call void @"fear_seh_leave$a"(i64 4)\n'
            '  call void @"fear_seh_enter_eq_80_46$a"(i64 5)\n'
            '  call void @ext_call()\n'
            '  call void @"fear_seh_leave$a"(i64 5)\n'
            '  ret void\n'
            '}\n'
        )
        out_ir, n_sc = fpl._lower_seh_except1_ir(ir)
        self.assertEqual(n_sc, 6)
        self.assertEqual(out_ir.count("@__nt_rva_0 = external dso_local global i8"), 1)
        for nm in ("pbeq1_f_v78", "bc135_f_v78", "stnorm_f_v78", "43e3e0_f_v78", "beq1_f_v78", "eq8046"):
            self.assertIn(f"[ptr @__pn_seh_flt_{nm}]", out_ir)
        self.assertNotIn("[ptr null]", out_ir)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "t.ll"
            obj_p = pathlib.Path(td) / "t.obj"
            ll_p.write_text(out_ir)
            r = subprocess.run(
                ["clang", "-c", "-O2", "-target", "x86_64-pc-windows-msvc", str(ll_p), "-o", str(obj_p)],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_nb_fast_sysv_rewrite(self) -> None:
        ir = (
            "declare win64cc i64 @nb_fast_foo(i64)\n"
            "declare win64cc void @nb_fast_bar()\n"
            "define dso_local x86_64_sysvcc i64 @caller(i64 %a) {\n"
            "entry:\n"
            "  %r = call win64cc i64 @nb_fast_foo(i64 %a)\n"
            "  call win64cc void @nb_fast_bar()\n"
            "  ret i64 %r\n"
            "}\n"
        )
        out, n = fpl._rewrite_nb_fast_calls_to_sysv_ir(ir, {"nb_fast_foo"})
        self.assertEqual(n, 2)
        self.assertIn("declare x86_64_sysvcc i64 @nb_sysv_foo(i64)", out)
        self.assertIn("call x86_64_sysvcc i64 @nb_sysv_foo(i64 %a)", out)
        self.assertIn("call win64cc void @nb_fast_bar()", out)

    def test_outline_pass0cw_wcr8(self) -> None:
        blk_and = "\tandl\t$15, %r14d\n\t#APP\n\tmovq\t%r14, %cr8\n\t#NO_APP\n"
        blk_mov = "\tmovl\t$2, %eax\n\t#APP\n\tmovq\t%rax, %cr8\n\t#NO_APP\n"
        asm = (
            "f_wcr8:\n"
            "\t.seh_proc f_wcr8\n"
            "\t.seh_endprologue\n"
            + (blk_and + "\tnop\n") * 5
            + (blk_mov + "\tnop\n") * 5
            + "\tmovl\t$16, %eax\n\t#APP\n\tmovq\t%rax, %cr8\n\t#NO_APP\n"
            + "\tretq\n"
            "\t.seh_endproc\n"
        )
        out, n_hlp, est = fpl._outline_seh_safe_asm(asm)
        self.assertGreaterEqual(n_hlp, 2)
        self.assertGreater(est, 0)
        self.assertIn("__pn_wcr8_0:", out)
        self.assertIn("__pn_wcr8_1:", out)
        self.assertIn("\tandl\t$15, %r14d\n\tmovq\t%r14, %cr8\n\tretq", out)
        self.assertIn("\tmovl\t$2, %eax\n\tmovq\t%rax, %cr8\n\tretq", out)
        # Immediate 16 is out of CR8 0..15 range -> must NOT be outlined.
        self.assertIn("\tmovl\t$16, %eax", out)
        # Only the untouched imm=16 write keeps its #APP/#NO_APP pair.
        self.assertEqual(out.count("#APP"), 1)
        self.assertEqual(out.count("#NO_APP"), 1)

    def test_dedup_identical_seh_catchpads_ir(self) -> None:
        ir = """
declare i32 @__C_specific_handler(...)
declare void @llvm.seh.try.begin()
declare void @llvm.seh.try.end()
declare i32 @llvm.eh.exceptioncode(token)

define dso_local i64 @seh_dedup_test(ptr %p) personality ptr @__C_specific_handler {
entry:
  invoke void @llvm.seh.try.begin()
          to label %ok0 unwind label %disp0

ok0:
  %v0 = load volatile i64, ptr %p, align 8
  invoke void @llvm.seh.try.end()
          to label %mid unwind label %disp1

mid:
  invoke void @llvm.seh.try.begin()
          to label %ok1 unwind label %disp2

ok1:
  %v1 = load volatile i64, ptr %p, align 8
  invoke void @llvm.seh.try.end()
          to label %exit unwind label %disp3

sw:
  switch i64 %v0, label %exit [
    i64 1, label %sw_dst
    i64 2, label %sw_dst
  ]

sw_dst:
  %sw_phi = phi i64 [ 7, %sw ], [ 7, %sw ]
  ret i64 %sw_phi

disp0:
  %cs0 = catchswitch within none [label %catch0] unwind to caller

catch0:
  %cp0 = catchpad within %cs0 [ptr null]
  %ec0 = call i32 @llvm.eh.exceptioncode(token %cp0)
  catchret from %cp0 to label %handler

disp1:
  %cs1 = catchswitch within none [label %catch1] unwind to caller

catch1:
  %cp1 = catchpad within %cs1 [ptr null]
  %ec1 = call i32 @llvm.eh.exceptioncode(token %cp1)
  catchret from %cp1 to label %handler

disp2:
  %cs2 = catchswitch within none [label %catch2] unwind to caller

catch2:
  %cp2 = catchpad within %cs2 [ptr null]
  %ec2 = call i32 @llvm.eh.exceptioncode(token %cp2)
  catchret from %cp2 to label %handler

disp3:
  %cs3 = catchswitch within none [label %catch3] unwind to caller

catch3:
  %cp3 = catchpad within %cs3 [ptr null]
  %ec3 = call i32 @llvm.eh.exceptioncode(token %cp3)
  catchret from %cp3 to label %handler

handler:
  %ec = phi i32 [ %ec0, %catch0 ], [ %ec1, %catch1 ], [ %ec2, %catch2 ], [ %ec3, %catch3 ]
  %tag = phi i64 [ 0, %catch0 ], [ 0, %catch1 ], [ 1, %catch2 ], [ 0, %catch3 ]
  %ec64 = zext i32 %ec to i64
  %res = add i64 %ec64, %tag
  ret i64 %res

exit:
  %sum = add i64 %v0, %v1
  ret i64 %sum
}
"""
        out, n_fns, n_mg = fpl._dedup_identical_seh_catchpads_ir(ir)
        # disp0/disp1/disp3 share tag=0 -> 2 merged; disp2 has tag=1 -> preserved.
        self.assertEqual(n_fns, 1)
        self.assertEqual(n_mg, 2)
        self.assertEqual(out.count("catchpad within"), 2)
        self.assertIn("unwind label %disp0", out)
        self.assertIn("unwind label %disp2", out)
        self.assertNotIn("unwind label %disp1", out)
        self.assertNotIn("unwind label %disp3", out)
        self.assertIn("[ %ec0, %catch0 ], [ %ec2, %catch2 ]", out)
        self.assertIn("[ 0, %catch0 ], [ 1, %catch2 ]", out)
        # Unrelated switch duplicate-predecessor PHI must remain untouched.
        self.assertIn("[ 7, %sw ], [ 7, %sw ]", out)
        # Verify real LLVM IR parsing / codegen succeeds if clang is available.
        clang = shutil.which("clang")
        if clang is not None:
            with tempfile.TemporaryDirectory() as td:
                ll = pathlib.Path(td) / "t.ll"
                obj = pathlib.Path(td) / "t.obj"
                ll.write_text(
                    'target triple = "x86_64-pc-windows-msvc"\n'
                    + out
                    + '\n!llvm.module.flags = !{!0}\n!0 = !{i32 2, !"eh-asynch", i32 1}\n',
                    encoding="utf-8",
                )
                r = subprocess.run(
                    [clang, "-cc1", "-triple", "x86_64-pc-windows-msvc", "-emit-obj", "-Oz", "-o", str(obj), str(ll)],
                    capture_output=True, text=True,
                )
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_devirt_pc_switch_word_boundary(self) -> None:
        ir = (
            "define hidden fastcc i64 @sm_fn(i64 %x) {\n"
            "entry_alloca:\n"
            "  %slot_72 = alloca i64, align 8\n"
            "  %slot_720 = alloca {}, align 1\n"
            "  %slot_scr = alloca i64, align 8\n"
            "  store i64 0, ptr %slot_72, align 8\n"
            "  br label %bb_1\n"
            "bb_1:\n"
            "  %r_1 = load i64, ptr %slot_72, align 8\n"
            "  store i64 %r_1, ptr %slot_scr, align 8\n"
            "  %r_2 = load i64, ptr %slot_scr, align 8\n"
            "  switch i64 %r_2, label %bb_7 [\n"
            "    i64 0, label %bb_2\n"
            "    i64 1, label %bb_3\n"
            "    i64 2, label %bb_4\n"
            "    i64 3, label %bb_5\n"
            "  ]\n"
            "bb_2:\n"
            "  store i64 1, ptr %slot_72, align 8\n"
            "  br label %bb_1\n"
            "bb_3:\n"
            "  store i64 2, ptr %slot_72, align 8\n"
            "  br label %bb_1\n"
            "bb_4:\n"
            "  store i64 3, ptr %slot_72, align 8\n"
            "  br label %bb_1\n"
            "bb_5:\n"
            "  ret i64 %x\n"
            "bb_7:\n"
            "  ret i64 0\n"
            "}\n"
        )
        out, n_fns, n_edges = fpl._devirtualize_pc_switch(ir)
        # `%slot_720` must NOT trip escape detection for `%slot_72`.
        self.assertEqual(n_fns, 1)
        self.assertEqual(n_edges, 4)
        self.assertIn("br label %bb_3", out)
        self.assertIn("br label %bb_4", out)
        self.assertIn("br label %bb_5", out)

    def test_dedup_plain_xdata_pe_dll(self) -> None:
        # Plain UNWIND_INFO v1 (4 bytes each, flags=0, 0 codes) + 1 handler UNWIND_INFO (flags=1, 1 scope).
        uw_plain_a = bytes([0x01, 0x00, 0x00, 0x00])
        uw_plain_b = bytes([0x01, 0x04, 0x01, 0x00, 0x04, 0x42, 0x00, 0x00])
        uw_eh = struct.pack("<BBBBIIIIIIII", 0x09, 0x00, 0x00, 0x00, 0x1000, 1, 0x1000, 0x1010, 0x1020, 0x1030, 0, 0)[:28]
        # Build .rdata tail with 256 dup copies of uw_plain_a to cross a 512B file_align sector.
        rd_prefix = b"\xAA" * 16
        tail = uw_plain_a * 200 + uw_eh + uw_plain_b + uw_plain_a
        rdata = rd_prefix + tail
        rd_vrva = 0x2000
        min_uw = rd_vrva + len(rd_prefix)
        # Emit .pdata referencing first uw_plain_a, a dup, uw_eh, uw_plain_b, and trailing uw_plain_a.
        pd_entries = []
        for i in range(200):
            pd_entries.append((0x1000 + i * 4, 0x1004 + i * 4, min_uw + i * 4))
        eh_rva = min_uw + 200 * 4
        b_rva = eh_rva + len(uw_eh)
        last_a_rva = b_rva + len(uw_plain_b)
        pd_entries.append((0x1800, 0x1820, eh_rva))
        pd_entries.append((0x1820, 0x1840, b_rva))
        pd_entries.append((0x1840, 0x1850, last_a_rva))
        pdata = b"".join(struct.pack("<III", b, e, u) for b, e, u in pd_entries)
        pe_bytes = _build_synthetic_pe(
            image_base=0x140000000,
            sections=[
                (".text", 0x1000, 0x900, b"\x90" * 0x900, fpl.IMAGE_SCN_CNT_CODE | fpl.IMAGE_SCN_MEM_EXECUTE | fpl.IMAGE_SCN_MEM_READ),
                (".rdata", rd_vrva, len(rdata), rdata, fpl.IMAGE_SCN_CNT_INITIALIZED_DATA | fpl.IMAGE_SCN_MEM_READ),
                (".pdata", 0x3000, len(pdata), pdata, fpl.IMAGE_SCN_CNT_INITIALIZED_DATA | fpl.IMAGE_SCN_MEM_READ),
            ],
            file_align=0x200,
        )
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "pay.dll"
            p.write_bytes(pe_bytes)
            orig_len = len(pe_bytes)
            mg, vs, rs = fpl._dedup_plain_xdata_pe_dll(p)
            self.assertEqual(mg, 200)
            self.assertEqual(vs, 200 * 4)
            self.assertGreater(rs, 0)
            self.assertEqual(p.stat().st_size, orig_len - rs)
            # Re-verify .pdata unwind RVAs all point to identical blobs.
            new_b = p.read_bytes()
            pe = struct.unpack_from("<I", new_b, 0x3C)[0]
            opt = pe + 24
            sec_tbl = opt + struct.unpack_from("<H", new_b, pe + 20)[0]
            rd_s = struct.unpack_from("<IIII", new_b, sec_tbl + 40 + 8)
            pd_s = struct.unpack_from("<IIII", new_b, sec_tbl + 80 + 8)
            for idx in (0, 199, 202):
                u = struct.unpack_from("<I", new_b, pd_s[3] + idx * 12 + 8)[0]
                off = rd_s[3] + (u - rd_s[1])
                self.assertEqual(new_b[off : off + 4], uw_plain_a)
            eh_u = struct.unpack_from("<I", new_b, pd_s[3] + 200 * 12 + 8)[0]
            eh_off = rd_s[3] + (eh_u - rd_s[1])
            self.assertEqual(new_b[eh_off : eh_off + len(uw_eh)], uw_eh)

    def test_outline_seh_body_spans_ir(self) -> None:
        ir = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter$1111"(i64)\n'
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_pm$2222"(i64)\n'
            'declare fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$3333"(i64)\n'
            'declare fastcc i64 @"blood$fear_out_fear_out.fear_seh_hit$4444"(i64)\n'
            'declare fastcc i64 @"blood$fear_out_fear_out.fear_seh_code$5555"(i64)\n'
            'declare fastcc i64 @ext_work(ptr, i64)\n'
            'define hidden fastcc i64 @f_multi(ptr %arg_0, i64 %arg_1) nounwind {\n'
            'entry_alloca:\n'
            '  %slot_1 = alloca i64, align 8\n'
            '  %slot_2 = alloca i64, align 8\n'
            '  store i64 7, ptr %slot_1, align 8\n'
            '  %e1 = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter$1111"(i64 1)\n'
            '  %v0 = load i64, ptr %slot_1, align 8\n'
            '  %c0 = icmp eq i64 %v0, 0\n'
            '  br i1 %c0, label %bb_z, label %bb_nz\n'
            'bb_z:\n'
            '  store i64 11, ptr %slot_1, align 8\n'
            '  br label %bb_join\n'
            'bb_nz:\n'
            '  %r1 = call fastcc i64 @ext_work(ptr %arg_0, i64 %arg_1)\n'
            '  store i64 %r1, ptr %slot_1, align 8\n'
            '  br label %bb_join\n'
            'bb_join:\n'
            '  %l1 = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$3333"(i64 1)\n'
            '  %h1 = call fastcc i64 @"blood$fear_out_fear_out.fear_seh_hit$4444"(i64 1)\n'
            '  %ec1 = call fastcc i64 @"blood$fear_out_fear_out.fear_seh_code$5555"(i64 1)\n'
            '  %e2 = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_enter_pm$2222"(i64 1)\n'
            '  %v2 = load i64, ptr %slot_1, align 8\n'
            '  %r2 = call fastcc i64 @ext_work(ptr %arg_0, i64 %v2)\n'
            '  store i64 %r2, ptr %slot_2, align 8\n'
            '  %l2 = call fastcc i8 @"blood$fear_out_fear_out.fear_seh_leave$3333"(i64 1)\n'
            '  %h2 = call fastcc i64 @"blood$fear_out_fear_out.fear_seh_hit$4444"(i64 1)\n'
            '  %outv = load i64, ptr %slot_1, align 8\n'
            '  %out2 = load i64, ptr %slot_2, align 8\n'
            '  %s1 = add i64 %outv, %out2\n'
            '  %s2 = add i64 %s1, %ec1\n'
            '  %s3 = add i64 %s2, %h1\n'
            '  %s4 = add i64 %s3, %h2\n'
            '  ret i64 %s4\n'
            '}\n'
        )
        out, n = fpl._lower_seh_except1_ir(ir, eh_asynch=True)
        self.assertGreater(n, 0)
        self.assertNotIn("personality ptr @__C_specific_handler", out)
        self.assertIn("@flex_seh_try_call1(", out)
        self.assertIn("@flex_seh_try_pm_call1(", out)
        self.assertEqual(out.count("define internal x86_64_sysvcc void @__pn_sehb_"), 2)
        with tempfile.TemporaryDirectory() as td:
            ll_p = pathlib.Path(td) / "sehb.ll"
            s_p = pathlib.Path(td) / "sehb.s"
            ll_p.write_text(out, encoding="utf-8")
            opt_exe = shutil.which("opt") or "/opt/homebrew/opt/llvm/bin/opt"
            clang = nt.require_tool("clang", nt.find_clang(), "install clang")
            subprocess.check_call([opt_exe, "-passes=verify", "-disable-output", str(ll_p)])
            subprocess.check_call([
                str(clang), f"--target={fpl.TARGET_TRIPLE}", "-ffreestanding",
                "-fno-stack-protector", "-mno-red-zone", "-march=x86-64",
                "-mno-avx", "-mno-sse", "-mno-sse2", "-Oz", "-Wno-override-module",
                "-S", str(ll_p), "-o", str(s_p),
            ])
            s_txt = s_p.read_text(encoding="utf-8")
            self.assertIn(".seh_proc __pn_sehb_", s_txt)
            self.assertIn(".seh_stackalloc", s_txt)
            # Parent function has zero SEH handler metadata.
            self.assertNotIn(".seh_handler", s_txt)
            # Asm helpers assemble cleanly with both new trampolines + prevmode filter.
            ah_p = pathlib.Path(td) / "seh_h.s"
            ao_p = pathlib.Path(td) / "seh_h.obj"
            ah_p.write_text(fpl._emit_seh_helpers_asm(0x4FCEE0, rip_rel_nt_base=True), encoding="utf-8")
            subprocess.check_call([str(clang), f"--target={fpl.TARGET_TRIPLE}", "-c", str(ah_p), "-o", str(ao_p)])

    def test_pp_encoded_bytes_and_scrub_dead_retaddr_stores(self) -> None:
        # 1. Post-peephole sizing shrinks imm8 movs + safe disp(%rsp) stores accurately and leaves non-stack mem untouched.
        self.assertEqual(fpl._pp_encoded_bytes("movl\t$1, %eax", 5), 3)
        self.assertEqual(fpl._pp_encoded_bytes("movl\t$1, %r8d", 6), 4)
        self.assertEqual(fpl._pp_encoded_bytes("movq\t$-1, %rax", 7), 3)
        self.assertEqual(fpl._pp_encoded_bytes("movq\t$4, %r12", 7), 4)
        self.assertEqual(fpl._pp_encoded_bytes("movq\t$1, 0x10(%rbx)", 8), 8)
        self.assertEqual(fpl._pp_encoded_bytes("movq\t$1, 0x10(%rsp)", 8), 6)
        self.assertEqual(fpl._pp_encoded_bytes("movq\t$0, %rax", 7), 7)

        # 2. Dead fake stock return-address store scrubber:
        #    - deletes stores before `nb_fast_*` and non-RA `lkf` callee
        #    - deletes overwritten stores to the same `(lkf_base, off)` slot
        #    - preserves stores before `reads_retaddr_keys` callee and `flex_lkf_enter_ra*` callee
        #    - preserves stores before SEH procs / unknown reads / non-lkf pointers
        ir = """@__nt_rva_0 = external dso_local global i8
declare i64 @nb_fast_leaf(i64)
define internal x86_64_sysvcc i64 @callee_nora(ptr %arg_0, i64 %a) {
entry_alloca:
  %__lkf_1 = alloca [32 x i8], align 16
  %__lkf_orig_1 = load i64, ptr %arg_0, align 8
  %__lkf_base_1 = ptrtoint ptr %__lkf_1 to i64
  %__lkf_nsp_1 = add i64 %__lkf_base_1, 24
  store i64 %__lkf_nsp_1, ptr %arg_0, align 8
  store i64 %__lkf_orig_1, ptr %arg_0, align 8
  ret i64 %a
}
define internal x86_64_sysvcc i64 @callee_ra(ptr %arg_0, i64 %a) {
entry_alloca:
  %__lkf_2 = alloca [32 x i8], align 16
  %__lkf_r_2 = call { i64, ptr } asm sideeffect "call flex_lkf_enter_ra_nosargs", "={rax},={r10},{rdi},1,{r11},~{r9},~{dirflag},~{fpsr},~{flags},~{memory}"(ptr %arg_0, ptr %__lkf_2, i64 24)
  ret i64 %a
}
define internal x86_64_sysvcc i64 @caller(ptr %arg_0, ptr %ext_p, i64 %x) {
entry_alloca:
  %__lkf_0 = alloca [64 x i8], align 16
  %__lkf_base_0 = ptrtoint ptr %__lkf_0 to i64
  %sp1 = or disjoint i64 %__lkf_base_0, 8
  %p1 = inttoptr i64 %sp1 to ptr
  store i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 100) to i64), ptr %p1, align 8
  %r1 = call i64 @nb_fast_leaf(i64 %x)
  store i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 200) to i64), ptr %p1, align 8
  %r2 = call x86_64_sysvcc i64 @callee_nora(ptr %arg_0, i64 %r1)
  store i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 300) to i64), ptr %p1, align 8
  %r3 = call x86_64_sysvcc i64 @callee_ra(ptr %arg_0, i64 %r2)
  store i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 400) to i64), ptr %ext_p, align 8
  store i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 500) to i64), ptr %p1, align 8
  store i64 0, ptr %p1, align 8
  ret i64 %r3
}
"""
        out, nf, nd = fpl._scrub_dead_retaddr_stores_ir(ir)
        self.assertEqual(nf, 1)
        self.assertEqual(nd, 3)
        self.assertNotIn("i64 100", out)
        self.assertNotIn("i64 200", out)
        self.assertIn("i64 300", out)
        self.assertIn("i64 400", out)
        self.assertNotIn("i64 500", out)

    def test_strip_non_seh_volatile_for_isel_ir(self) -> None:
        ir = """define internal i64 @normal(ptr %p) {
entry:
  %v1 = load volatile i64, ptr %p, align 1
  store volatile i64 %v1, ptr %p, align 1
  %a1 = atomicrmw volatile add ptr %p, i64 1 seq_cst, align 8
  br label %spin
spin:
  %s = load volatile i64, ptr %p, align 8
  %c = icmp eq i64 %s, 0
  br i1 %c, label %spin, label %done
done:
  %v2 = load volatile i64, ptr %p, align 1
  ret i64 %v2
}
define internal i64 @seh_fn(ptr %p) personality ptr @__C_specific_handler {
entry:
  %v = load volatile i64, ptr %p, align 1
  store volatile i64 %v, ptr %p, align 1
  ret i64 %v
}
"""
        out, nf, nl, ns = fpl._strip_non_seh_volatile_for_isel_ir(ir)
        self.assertEqual((nf, nl, ns), (1, 2, 1))
        # Normal entry + done stripped; atomicrmw kept; bare spin-loop kept; SEH kept.
        self.assertIn("%v1 = load i64, ptr %p", out)
        self.assertIn("store i64 %v1, ptr %p", out)
        self.assertIn("atomicrmw volatile add", out)
        self.assertIn("%s = load volatile i64, ptr %p", out)
        self.assertIn("%v2 = load i64, ptr %p", out)
        self.assertIn("%v = load volatile i64, ptr %p", out)
        self.assertIn("store volatile i64 %v, ptr %p", out)

    def test_drop_dead_arg0_ir(self) -> None:
        ir = """define internal x86_64_sysvcc i64 @leaf_dead(ptr %arg_0, i64 %arg_1, i64 %arg_2) {
entry_alloca:
  %__lkf_1 = alloca [32 x i8], align 16
  %__lkf_orig_1 = load i64, ptr %arg_0, align 8
  %__lkf_base_1 = ptrtoint ptr %__lkf_1 to i64
  %__lkf_nsp_1 = add i64 %__lkf_base_1, 24
  store i64 %__lkf_nsp_1, ptr %arg_0, align 8
  %sum = add i64 %arg_1, %arg_2
  store i64 %__lkf_orig_1, ptr %arg_0, align 8
  ret i64 %sum
}
define internal x86_64_sysvcc i64 @mid_dead(ptr %arg_0, i64 %arg_1) {
entry:
  %r = call x86_64_sysvcc i64 @leaf_dead(ptr %arg_0, i64 %arg_1, i64 7)
  ret i64 %r
}
define dso_local x86_64_sysvcc i64 @exported_root(ptr %arg_0, i64 %arg_1) {
entry:
  %r = call x86_64_sysvcc i64 @mid_dead(ptr %arg_0, i64 %arg_1)
  ret i64 %r
}
define internal x86_64_sysvcc i64 @live_arg0(ptr %arg_0, i64 %arg_1) {
entry:
  %v = load i64, ptr %arg_0, align 8
  %r = add i64 %v, %arg_1
  ret i64 %r
}
"""
        out, nf, nc, nl = fpl._drop_dead_arg0_ir(ir, api_syms={"exported_root"})
        self.assertEqual((nf, nc, nl), (2, 2, 3))
        self.assertIn("define internal x86_64_sysvcc i64 @leaf_dead(i64 %arg_1, i64 %arg_2)", out)
        self.assertIn("define internal x86_64_sysvcc i64 @mid_dead(i64 %arg_1)", out)
        self.assertIn("define dso_local x86_64_sysvcc i64 @exported_root(ptr %arg_0, i64 %arg_1)", out)
        self.assertIn("define internal x86_64_sysvcc i64 @live_arg0(ptr %arg_0, i64 %arg_1)", out)
        self.assertIn("call x86_64_sysvcc i64 @leaf_dead(i64 %arg_1, i64 7)", out)
        self.assertIn("call x86_64_sysvcc i64 @mid_dead(i64 %arg_1)", out)
        self.assertNotIn("%__lkf_orig_1", out)

    def test_elide_var_bank_memcpy_ir(self) -> None:
        ir = (
            f'target triple = "{fpl.TARGET_TRIPLE}"\n'
            'define hidden fastcc i64 @"blood$fear_out_fear_out.f_big_chunk$1"(ptr %arg_0) {\n'
            'entry_alloca:\n'
            '  %slot_1 = alloca [32 x i64], align 8\n'
            '  %areg_0 = alloca [32 x i64], align 8\n'
            '  br label %arr_pre_0\n'
            'arr_pre_0:\n'
            '  br label %arr_hdr_0\n'
            'arr_hdr_0:\n'
            '  %ari_0 = phi i64 [ 0, %arr_pre_0 ], [ %arn_0, %arr_latch_0 ]\n'
            '  %arc_0 = icmp ult i64 %ari_0, 32\n'
            '  br i1 %arc_0, label %arr_body_0, label %arr_done_0\n'
            'arr_body_0:\n'
            '  %arp_0 = getelementptr inbounds [32 x i64], ptr %areg_0, i64 0, i64 %ari_0\n'
            '  store i64 0, ptr %arp_0, align 8\n'
            '  br label %arr_latch_0\n'
            'arr_latch_0:\n'
            '  %arn_0 = add nuw i64 %ari_0, 1\n'
            '  br label %arr_hdr_0\n'
            'arr_done_0:\n'
            '  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %slot_1, ptr align 8 %areg_0, i64 256, i1 false)\n'
            '  %p = getelementptr inbounds [32 x i64], ptr %slot_1, i64 0, i64 3\n'
            '  %v = load i64, ptr %p, align 8\n'
            '  ret i64 %v\n'
            '}\n'
        )
        out, n = fpl._elide_var_bank_memcpy_ir(ir)
        self.assertEqual(n, 1)
        self.assertNotIn("%slot_1", out)
        self.assertNotIn("llvm.memcpy.p0.p0.i64", out)
        self.assertIn("call void @llvm.memset.p0.i64(ptr nonnull align 8 %areg_0, i8 0, i64 256, i1 false)", out)
        self.assertIn("getelementptr inbounds [32 x i64], ptr %areg_0, i64 0, i64 3", out)

    def test_hoist_sargs_pack2_non_arg0_call_and_ra_nosargs(self) -> None:
        ir = (
            'define hidden x86_64_sysvcc noundef i64 @"blood$fear_out_fear_out.f_hoist_p2$1"(ptr %arg_0, i64 %arg_1) {\n'
            'entry_alloca:\n'
            '  %__lkf_0 = alloca [192 x i8], align 16\n'
            '  %__lkf_r_0 = call { i64, ptr } asm sideeffect "call flex_lkf_enter_s16", '
            '"={rax},={r10},{rdi},1,{r11},~{r9},~{memory}"(ptr %arg_0, ptr %__lkf_0, i64 56)\n'
            '  %__lkf_orig_0 = extractvalue { i64, ptr } %__lkf_r_0, 0\n'
            '  %h = call i64 @llvm.fshl.i64(i64 %arg_1, i64 %arg_1, i64 3)\n'
            '  %sp = load i64, ptr %arg_0, align 8\n'
            '  %a48 = or disjoint i64 %sp, 48\n'
            '  %p48 = inttoptr i64 %a48 to ptr\n'
            '  %p56 = getelementptr inbounds i8, ptr %p48, i64 8\n'
            '  %v56 = load i64, ptr %p56, align 1\n'
            '  %r = add i64 %h, %v56\n'
            '  store i64 %__lkf_orig_0, ptr %arg_0, align 8\n'
            '  ret i64 %r\n'
            '}\n'
            'define hidden x86_64_sysvcc noundef i64 @"blood$fear_out_fear_out.f_ra_nosargs$2"(ptr %arg_0) {\n'
            'entry_alloca:\n'
            '  %__lkf_1 = alloca [64 x i8], align 16\n'
            '  %__lkf_r_1 = call { i64, ptr } asm sideeffect "call flex_lkf_enter_ra_nosargs", '
            '"={rax},={r10},{rdi},1,{r11},~{r9},~{memory}"(ptr %arg_0, ptr %__lkf_1, i64 56)\n'
            '  %__lkf_orig_1 = extractvalue { i64, ptr } %__lkf_r_1, 0\n'
            '  %sp = load i64, ptr %arg_0, align 8\n'
            '  %p0 = inttoptr i64 %sp to ptr\n'
            '  %ra = load i64, ptr %p0, align 1\n'
            '  store i64 %__lkf_orig_1, ptr %arg_0, align 8\n'
            '  ret i64 %ra\n'
            '}\n'
        )
        out, n_fn, n_ops, b_saved = fpl._hoist_sargs_from_lkf_ir(ir)
        self.assertEqual(n_fn, 2)
        self.assertEqual(n_ops, 2)
        self.assertEqual(b_saved, 128)
        self.assertIn("@flex_sarg_ld64(i64 %__lkf_orig_0, i64 56)", out)
        self.assertIn("@flex_sarg_ld64(i64 %__lkf_orig_1, i64 0)", out)
        self.assertNotIn("flex_lkf_enter_ra_nosargs", out)

    def test_promote_lkf_slots_allows_nonescaping_asm_and_nonvol(self) -> None:
        ir = (
            'define internal x86_64_sysvcc i64 @f_asm_ok(ptr %arg_0) {\n'
            'entry_alloca:\n'
            '  %__lkf_0 = alloca [64 x i8], align 16\n'
            '  %__lkf_orig_0 = load i64, ptr %arg_0, align 8\n'
            '  %__lkf_base_0 = ptrtoint ptr %__lkf_0 to i64\n'
            '  %__lkf_nsp_0 = add i64 %__lkf_base_0, 56\n'
            '  store i64 %__lkf_nsp_0, ptr %arg_0, align 8\n'
            '  %tid = call i64 asm sideeffect "movq %gs:($1), $0", "=r,r"(i64 392)\n'
            '  %a0 = add i64 %__lkf_base_0, 16\n'
            '  %p0 = inttoptr i64 %a0 to ptr\n'
            '  store i64 %tid, ptr %p0, align 8\n'
            '  %p1 = getelementptr inbounds i8, ptr %p0, i64 8\n'
            '  %v1 = load volatile i64, ptr %p1, align 8\n'
            '  %c = call x86_64_sysvcc i64 @flex_sp0_b_1234(ptr %arg_0, i64 %v1, i64 0, i64 0, i64 0)\n'
            '  store i64 %__lkf_orig_0, ptr %arg_0, align 8\n'
            '  ret i64 %c\n'
            '}\n'
        )
        out, nf, nops = fpl._promote_lkf_slots_ir(ir)
        self.assertEqual(nf, 1)
        self.assertGreaterEqual(nops, 2)
        self.assertIn("%p0 = getelementptr inbounds i8, ptr %__lkf_0, i64 16", out)
        self.assertIn("%v1 = load i64, ptr %p1, align 8", out)

    def test_shrink_post_opt_lkf_sparse_compaction_and_align8(self) -> None:
        ir = (
            'define internal x86_64_sysvcc i64 @f_sparse(i64 %a) {\n'
            'entry:\n'
            '  %__lkf_0 = alloca [128 x i8], align 16\n'
            '  %p0 = getelementptr inbounds i8, ptr %__lkf_0, i64 16\n'
            '  store i64 %a, ptr %p0, align 8\n'
            '  %p1 = getelementptr inbounds i8, ptr %__lkf_0, i64 96\n'
            '  store i64 5, ptr %p1, align 8\n'
            '  %v0 = load i64, ptr %p0, align 8\n'
            '  %v1 = load i64, ptr %p1, align 8\n'
            '  %s = add i64 %v0, %v1\n'
            '  ret i64 %s\n'
            '}\n'
        )
        out, nf, saved = fpl._shrink_post_opt_lkf_allocas_ir(ir)
        self.assertEqual(nf, 1)
        self.assertEqual(saved, 112)
        self.assertIn("%__lkf_0 = alloca [16 x i8], align 8", out)
        self.assertIn("store i64 %a, ptr %__lkf_0, align 8", out)
        self.assertIn("getelementptr inbounds i8, ptr %__lkf_0, i64 8", out)

    def test_pass3t_and_pass3x_epilogue_outlining_and_xdata(self) -> None:
        fn_t = "\n".join(
            f".seh_proc fn_t_{i}\nfn_t_{i}:\n\tpushq\t%rbx\n\t.seh_pushreg %rbx\n\tsubq\t$32, %rsp\n\t.seh_stackalloc 32\n\t.seh_endprologue\n\taddq\t$32, %rsp\n\tpopq\t%rbx\n\tjmp\textern_tail_target\n.seh_endproc\n"
            for i in range(10)
        )
        fn_x = "\n".join(
            f".seh_proc fn_x_{i}\nfn_x_{i}:\n\tpushq\t%r12\n\t.seh_pushreg %r12\n\tpushq\t%rbx\n\t.seh_pushreg %rbx\n\tsubq\t$40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\txorl\t%eax, %eax\n\taddq\t$40, %rsp\n\tpopq\t%rbx\n\tpopq\t%r12\n\tretq\n.seh_endproc\n"
            for i in range(25)
        )
        asm = "\t.text\n" + fn_t + fn_x
        out, n_h, saved = fpl._outline_seh_safe_asm(asm)
        self.assertGreaterEqual(n_h, 2)
        self.assertGreater(saved, 0)
        self.assertIn("__pn_epit_0:", out)
        self.assertIn("__pn_epix_0:", out)
        self.assertIn("#PN_NO_PP_BEGIN", out)
        self.assertIn("#PN_NO_PP_END", out)
        self.assertIn(".byte (.Lpn_epix_e_0 - .Lpn_epix_real_0), 0x16", out)
        self.assertIn(".byte (.Lpn_epit_e_0 - .Lpn_epit_b_0), 0x16", out)
        # Ensure push/pop peephole never mutates instructions inside #PN_NO_PP_BEGIN..END.
        pp_in = out.replace("xorl\t%eax, %eax", "movl\t$1, %eax")
        pp_out, _, _ = fpl._peephole_push_pop_imm8_asm(pp_in)
        self.assertIn("movl\t$1, %eax", pp_out)

    def test_bpdata_option2_ctxe_host_guard(self) -> None:
        bad = fpl.ManifestEntry(
            rva=0xBEF6D0, size=0x275C9, name="sub_140bef6d0",
            export_sym="flex_nt_sub_140bef6d0", native_sym="flex_nb_bef6d0",
            safe=1, reason="ok", preserve_rax=0,
        )
        with self.assertRaises(SystemExit) as ctx:
            fpl.merge_pe_dropin(
                base_ntoskrnl=pathlib.Path("/nonexistent/base.exe"),
                payload_dll=pathlib.Path("/nonexistent/payload.dll"),
                selected_entries=[bad],
                out_path=pathlib.Path("/tmp/unused.exe"),
                bpdata_option2=True,
            )
        self.assertIn("CTXE host", str(ctx.exception))

    def test_peephole_bb_general_regbase_and_and0_zero_store(self) -> None:
        asm = (
            "\t.text\n"
            ".seh_proc f_rb\n"
            "f_rb:\n"
            "\tsubq\t$32, %rsp\n"
            "\t.seh_stackalloc 32\n"
            "\t.seh_endprologue\n"
            "\txorl\t%edx, %edx\n"
            "\tleaq\t-1376(%r14), %rsi\n"
            "\tmovq\t%rax, -1408(%r14)\n"
            "\tandq\t$0, -1376(%r14)\n"
            "\tandl\t$0, -1372(%r14)\n"
            "\tandw\t$0, -1368(%r14)\n"
            "\tcallq\text_fn\n"
            "\taddq\t$32, %rsp\n"
            "\tretq\n"
            ".seh_endproc\n"
        )
        out, hits, saved = fpl._peephole_bb_const_and_base_asm(asm)
        self.assertGreaterEqual(hits, 6)
        self.assertGreater(saved, 15)
        self.assertIn("movq\t%rax, -32(%rsi)", out)
        self.assertIn("movq\t%rdx, (%rsi)", out)
        self.assertIn("movl\t%edx, 4(%rsi)", out)
        self.assertIn("movw\t%dx, 8(%rsi)", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
