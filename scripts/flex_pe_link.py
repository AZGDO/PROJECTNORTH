#!/usr/bin/env python3
"""Drop-in `winload.efi`-bootable PE32+ `ntoskrnl_blood.exe` linker.

Pipeline (works identically on macOS and Linux x86-64):
  1. Compile a `flex --native-x64` Blood workspace + `blood/rt/flex_native_rt.{c,S}`
     into a cached relocatable PE32+ DLL (`payload.dll`) using `blood --emit ir`,
     parallel `clang --target=x86_64-pc-windows-msvc`, and `lld-link /dll /noentry
     /nodefaultlib /dynamicbase /opt:ref /opt:icf /merge:.xdata=.rdata`.
  2. Merge `payload.dll`'s code/data sections into stock Win11 `ntoskrnl.exe` at a
     uniform RVA shift so RIP-relative instructions stay valid, rebasing `DIR64` /
     `HIGHLOW` relocations while anchoring `g_flex_image_base` at `ImageBase`.
  3. Patch 5-byte `E9 rel32` trampolines at selected `safe=1` manifest RVAs (with
     `±2 GiB` range checks and zero overlap against `.reloc` or Win11 DVRT entries).
     Under `--ltcg-preserve-regs`, wrap targets in `.bthnk` stubs preserving volatile
     GPRs (`RCX..R11`, optionally `RAX`) with identical-target ICF folding, optional
     10-byte shared-trampoline stubs (`--bthnk-mode compact`), and tail-gap packing
     into `.btext`'s existing 2 MiB RX region (eliminating 2 RWX transitions and
     ~3.08 MiB of virtual VA waste on Win11 `ntoskrnl_blood.exe`).
  4. Merge and sort `.bpdata`, append `.bmeta` (`"NBLD"` header + shared `UNWIND_INFO`
     records) and `.breloc`, clear `SECURITY` / `GUARD_CF` per `winload.efi` rules,
     recompute PE CheckSum, and validate full `MiInitNucleus` invariants.
"""

from __future__ import annotations

import argparse
import array
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import json
import os
import pathlib
import re
import shutil
import struct
import sys
import threading
import time

import build_blood_efi as bbe
import north_toolchain

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS_DIR.parent
DEFAULT_NTOSKRNL = pathlib.Path("/tmp/flex-corpus/ntoskrnl.exe")
DEFAULT_RT_DIR = ROOT / "blood" / "rt"
DEFAULT_BUILD_DIR = ROOT / "blood" / "build" / "dropin_link"
DEFAULT_CACHE_DIR = ROOT / "blood" / "build" / "obj_cache"

NATIVE_IR_POSTPASS_VERSION = "native_v22_entry_rsp_mod16_eq8"
# Bump when payload.dll link flags change in ways not captured by object hashes.
PAYLOAD_CACHE_VERSION = "payload_dll_v4_align2m_merge_xdata"
TARGET_TRIPLE = "x86_64-pc-windows-msvc"

LARGE_PAGE_ALIGN = 0x200000
RWX_MASK = 0xE0000000
RWX_NOT_PAGED_MASK = 0xE8000000

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_MEM_DISCARDABLE = 0x02000000
IMAGE_SCN_MEM_NOT_PAGED = 0x08000000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

DATA_DIR_EXPORT = 0
DATA_DIR_EXCEPTION = 3
DATA_DIR_SECURITY = 4
DATA_DIR_BASERELOC = 5
DATA_DIR_LOAD_CONFIG = 10

IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY = 0x0080
IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000
# GuardFlags bits cleared in IMAGE_LOAD_CONFIG_DIRECTORY64 (+0x90):
# CF_INSTRUMENTED | CF_FUNCTION_TABLE_PRESENT |
# CF_EXPORT_SUPPRESSION_INFO_PRESENT | CF_ENABLE_EXPORT_SUPPRESSION.
GUARD_CF_CLEAR_MASK = 0x0000C500

NBLD_META_MAGIC = 0x444C424E  # "NBLD"
NBLD_META_VERSION = 1

BMETA_HEADER_SIZE = 64
BMETA_INLINE_NO_RAX_OFF = 64
BMETA_INLINE_PRAX_OFF = 84
BMETA_INLINE_SIZE = 104
BMETA_COMPACT_STUB_OFF = 104
BMETA_COMPACT_NO_RAX_OFF = 112
BMETA_COMPACT_PRAX_OFF = 132
BMETA_COMPACT_SIZE = 156

BTHNK_INLINE_NO_RAX_SIZE = 86
BTHNK_INLINE_PRAX_SIZE = 88
BTHNK_COMPACT_COMMON_NO_RAX_SIZE = 103
BTHNK_COMPACT_COMMON_PRAX_SIZE = 108
BTHNK_COMPACT_STUB_SIZE = 10
VALID_BTHNK_MODES = ("inline", "compact")

WIN11_26100_CTXE_JNE_RVA = 0xBF01C2
WIN11_26100_CTXE_JNE_BYTES = bytes.fromhex("0f858a5e0200")

# Shared MS-x64 shadow-space argument forwarding sequence (a4..a7 -> [rsp+0x20..0x38])
# when entry_rsp == rsp + 0x78 (inline, compact no_rax) or rsp + 0x88 (compact prax).
_COPY_STACK_ARGS_A4_A7 = (
    b"\x4C\x8B\x9C\x24\xA0\x00\x00\x00"  # mov r11, [rsp + 0xa0] (a4)
    b"\x4C\x89\x5C\x24\x20"              # mov [rsp + 0x20], r11
    b"\x4C\x8B\x9C\x24\xA8\x00\x00\x00"  # mov r11, [rsp + 0xa8] (a5)
    b"\x4C\x89\x5C\x24\x28"              # mov [rsp + 0x28], r11
    b"\x4C\x8B\x9C\x24\xB0\x00\x00\x00"  # mov r11, [rsp + 0xb0] (a6)
    b"\x4C\x89\x5C\x24\x30"              # mov [rsp + 0x30], r11
    b"\x4C\x8B\x9C\x24\xB8\x00\x00\x00"  # mov r11, [rsp + 0xb8] (a7)
    b"\x4C\x89\x5C\x24\x38"              # mov [rsp + 0x38], r11
)
_COPY_STACK_ARGS_A4_A7_PRAX88 = (
    b"\x4C\x8B\x9C\x24\xB0\x00\x00\x00"  # mov r11, [rsp + 0xb0] (a4)
    b"\x4C\x89\x5C\x24\x20"              # mov [rsp + 0x20], r11
    b"\x4C\x8B\x9C\x24\xB8\x00\x00\x00"  # mov r11, [rsp + 0xb8] (a5)
    b"\x4C\x89\x5C\x24\x28"              # mov [rsp + 0x28], r11
    b"\x4C\x8B\x9C\x24\xC0\x00\x00\x00"  # mov r11, [rsp + 0xc0] (a6)
    b"\x4C\x89\x5C\x24\x30"              # mov [rsp + 0x30], r11
    b"\x4C\x8B\x9C\x24\xC8\x00\x00\x00"  # mov r11, [rsp + 0xc8] (a7)
    b"\x4C\x89\x5C\x24\x38"              # mov [rsp + 0x38], r11
)
_PUSH_VOLATILE_BASE = b"\x51\x52\x41\x50\x41\x51\x41\x52\x41\x53"  # rcx,rdx,r8..r11
_POP_VOLATILE_BASE = b"\x41\x5B\x41\x5A\x41\x59\x41\x58\x5A\x59"   # r11..r8,rdx,rcx

REQUIRED_RT_EXPORTS = (
    "g_flex_image_base",
    "g_flex_native_trap_count",
    "g_flex_native_last_trap_kind",
    "g_flex_native_p0_hooks",
)

PAYLOAD_DROP_TRAILING_SECTIONS = frozenset({".edata", ".reloc", ".pdata"})

_BLOOD_TLS_LOAD_ZERO_RE = re.compile(
    r"^(\s*(?:%base_in|%base_out)\s*=\s*)load\s+ptr,\s*ptr\s+%base_ptr,\s*align\s+\d+\s*$",
    re.MULTILINE,
)
_BLOOD_TLS_I64_ZERO_RE = re.compile(
    r"^(\s*(?:%wm_in|%css_fl(?:_[0-9a-zA-Z]+)?|%csr_fl(?:_[0-9a-zA-Z]+)?)\s*=\s*)load\s+i64,\s*ptr\s+%[a-zA-Z0-9_]+,\s*align\s+\d+\s*$",
    re.MULTILINE,
)
_BLOOD_TLS_STORE_RE = re.compile(
    r"^\s*store\s+i64\s+(?:0|%csr_sv(?:_[0-9a-zA-Z]+)?),\s*ptr\s+%(?:css_p|csr_p)(?:_[0-9a-zA-Z]+)?,\s*align\s+\d+\s*$",
    re.MULTILINE,
)
_BLOOD_EXPORT_HOOK_RE = re.compile(
    r"^\s*call\s+void\s+@__blood_export_(?:enter|leave)\(.+\)\s*$",
    re.MULTILINE,
)
# Once `%css_fl` / `%csr_fl*` loads from `@__blood_rt_tls` are folded to 0 above,
# `%cs_save` is completely dead; dropping `volatile` lets LLVM eliminate the 9-byte
# `push %rax; movq $0, (%rsp); pop %rcx` slot on every `@export` entrypoint.
_BLOOD_DEAD_CS_SAVE_STORE_RE = re.compile(
    r"^(\s*)store\s+volatile\s+(i64\s+(?:0|%css_cur(?:_[0-9a-zA-Z]+)?),\s*ptr\s+%cs_save(?:_[0-9a-zA-Z]+)?,\s*align\s+\d+)\s*$",
    re.MULTILINE,
)
_BLOOD_DEAD_CS_SAVE_LOAD_RE = re.compile(
    r"^(\s*%csr_sv(?:_[0-9a-zA-Z]+)?\s*=\s*)load\s+volatile\s+(i64,\s*ptr\s+%cs_save(?:_[0-9a-zA-Z]+)?,\s*align\s+\d+)\s*$",
    re.MULTILINE,
)

# `available_externally alwaysinline` replacements turn every direct CR3 memory access,
# KASLR image-base read, stack-local frame-top calculation, and simple lock-RMW/fence
# into 1-2 hardware instructions instead of cross-shard external C calls.
# All loads/stores use `align 1` because x86-64 permits unaligned scalar accesses and
# NT structs/buffers are not guaranteed naturally aligned.
_NATIVE_INLINE_DEFS: dict[str, str] = {
    "flex_native_image_base": (
        "define available_externally i64 @flex_native_image_base() alwaysinline nounwind {\n"
        "  %v = load i64, ptr @g_flex_image_base, align 8\n"
        "  ret i64 %v\n"
        "}"
    ),
    "flex_native_frame_top": (
        "define available_externally i64 @flex_native_frame_top(ptr %buf, i64 %len) alwaysinline nounwind {\n"
        "  %base = ptrtoint ptr %buf to i64\n"
        "  %small = icmp ule i64 %len, 16\n"
        "  %bytes = shl i64 %len, 3\n"
        "  %end = add i64 %base, %bytes\n"
        "  %top = sub i64 %end, 128\n"
        "  %tm8 = sub i64 %top, 8\n"
        "  %sel = select i1 %small, i64 %base, i64 %tm8\n"
        "  %aligned = and i64 %sel, -16\n"
        "  %ret = add i64 %aligned, 8\n"
        "  ret i64 %ret\n"
        "}"
    ),
    "hal_flex_mfence": (
        "define available_externally void @hal_flex_mfence() alwaysinline nounwind {\n"
        "  fence seq_cst\n"
        "  ret void\n"
        "}"
    ),
}
for _bits in (8, 16, 32, 64):
    _ty = f"i{_bits}"
    for _pfx in ("flex_native", "hal_flex"):
        _NATIVE_INLINE_DEFS[f"{_pfx}_load_u{_bits}"] = (
            f"define available_externally {_ty} @{_pfx}_load_u{_bits}(i64 %addr) alwaysinline nounwind {{\n"
            f"  %p = inttoptr i64 %addr to ptr\n"
            f"  %v = load volatile {_ty}, ptr %p, align 1\n"
            f"  ret {_ty} %v\n"
            f"}}"
        )
        _NATIVE_INLINE_DEFS[f"{_pfx}_store_u{_bits}"] = (
            f"define available_externally void @{_pfx}_store_u{_bits}(i64 %addr, {_ty} %val) alwaysinline nounwind {{\n"
            f"  %p = inttoptr i64 %addr to ptr\n"
            f"  store volatile {_ty} %val, ptr %p, align 1\n"
            f"  ret void\n"
            f"}}"
        )
    _at_align = _bits // 8
    _NATIVE_INLINE_DEFS[f"hal_flex_xadd_u{_bits}"] = (
        f"define available_externally {_ty} @hal_flex_xadd_u{_bits}(i64 %addr, {_ty} %val) alwaysinline nounwind {{\n"
        f"  %p = inttoptr i64 %addr to ptr\n"
        f"  %old = atomicrmw volatile add ptr %p, {_ty} %val seq_cst, align {_at_align}\n"
        f"  ret {_ty} %old\n"
        f"}}"
    )
    _NATIVE_INLINE_DEFS[f"hal_flex_xchg_u{_bits}"] = (
        f"define available_externally {_ty} @hal_flex_xchg_u{_bits}(i64 %addr, {_ty} %val) alwaysinline nounwind {{\n"
        f"  %p = inttoptr i64 %addr to ptr\n"
        f"  %old = atomicrmw volatile xchg ptr %p, {_ty} %val seq_cst, align {_at_align}\n"
        f"  ret {_ty} %old\n"
        f"}}"
    )
    _NATIVE_INLINE_DEFS[f"hal_flex_cmpxchg_u{_bits}"] = (
        f"define available_externally {_ty} @hal_flex_cmpxchg_u{_bits}(i64 %addr, {_ty} %exp, {_ty} %des) alwaysinline nounwind {{\n"
        f"  %p = inttoptr i64 %addr to ptr\n"
        f"  %r = cmpxchg volatile ptr %p, {_ty} %exp, {_ty} %des seq_cst seq_cst, align {_at_align}\n"
        f"  %old = extractvalue {{ {_ty}, i1 }} %r, 0\n"
        f"  ret {_ty} %old\n"
        f"}}"
    )

_NATIVE_INLINE_DEFS["flex_native_buf_ptr"] = (
    "define available_externally i64 @flex_native_buf_ptr(ptr %buf, i64 %len) alwaysinline nounwind {\n"
    "  %v = ptrtoint ptr %buf to i64\n"
    "  ret i64 %v\n"
    "}"
)
for _gbits, _gty, _gsz, _gcons_ld, _gcons_st in (
    (8, "i8", "b", "=q,r,~{memory}", "r,q,~{memory}"),
    (16, "i16", "w", "=r,r,~{memory}", "r,r,~{memory}"),
    (32, "i32", "l", "=r,r,~{memory}", "r,r,~{memory}"),
    (64, "i64", "q", "=r,r,~{memory}", "r,r,~{memory}"),
):
    _NATIVE_INLINE_DEFS[f"flex_native_gs_load_u{_gbits}"] = (
        f"define available_externally {_gty} @flex_native_gs_load_u{_gbits}(i64 %off) alwaysinline nounwind {{\n"
        f'  %v = call {_gty} asm sideeffect "mov{_gsz} %gs:($1), $0", "{_gcons_ld}"(i64 %off)\n'
        f"  ret {_gty} %v\n"
        f"}}"
    )
    _NATIVE_INLINE_DEFS[f"flex_native_gs_store_u{_gbits}"] = (
        f"define available_externally void @flex_native_gs_store_u{_gbits}(i64 %off, {_gty} %val) alwaysinline nounwind {{\n"
        f'  call void asm sideeffect "mov{_gsz} $1, %gs:($0)", "{_gcons_st}"(i64 %off, {_gty} %val)\n'
        f"  ret void\n"
        f"}}"
    )

_NATIVE_INLINE_DEFS["hal_flex_read_cr8"] = (
    "define available_externally i64 @hal_flex_read_cr8() alwaysinline nounwind {\n"
    "  %v = call i64 asm sideeffect \"mov %cr8, $0\", \"=r\"()\n"
    "  ret i64 %v\n"
    "}"
)

_NATIVE_INLINE_DECL_RE = re.compile(
    r"^declare\s+(?:\w+\s+)*\S+\s+@(" + "|".join(re.escape(k) for k in sorted(_NATIVE_INLINE_DEFS)) + r")\([^)]*\)\s*(?:nounwind)?\s*$",
    re.MULTILINE,
)

# Also inline `fear_out`'s cross-shard `declare hidden fastcc` memory, fence, KASLR base,
# and pure scalar ALU/compare/shift/mask/bitop helpers (matched by name prefix + hash suffix
# so Blood compiler updates stay compatible).
_FEAR_INLINE_NAMES = (
    r"fear_(?:load_u(?:8|16|32|64)|store_u(?:8|16|32|64)"
    r"|gs_load_u(?:8|16|32|64)|gs_store_u(?:8|16|32|64)"
    r"|atomic_(?:mfence|cmpxchg|xadd|xchg|rmw)|sys_(?:cli|sti)|img_va"
    r"|eq|ne|ult|ule|ugt|uge|slt|sle|sgt|sge|select|mask|sext|trunc|zext"
    r"|sar|sar_w|shl_w|shr_w|rol|ror|rol_w|ror_w|add_carry|sub_borrow"
    r"|add_overflow|sub_overflow|mulhi_u|mulhi_s|mulhi_u_w|mulhi_s_w"
    r"|div_u|rem_u|div_s|rem_s|bswap|popcnt|parity|ctz|clz"
    r"|xmm_get|xmm_set|xmm_hi|set_xmm_hi)"
)
_FEAR_INLINE_DECL_RE = re.compile(
    r"^declare\s+hidden\s+fastcc\s+(?:noundef\s+)?(i8|i64|void)\s+"
    r"@(blood\$fear_out_fear_out\.(" + _FEAR_INLINE_NAMES + r")\$[0-9a-f]+)"
    r"\(([^)]*)\)[^\n]*$",
    re.MULTILINE,
)
_FEAR_ICMP_PREDS = {
    "fear_eq": "eq", "fear_ne": "ne",
    "fear_ult": "ult", "fear_ule": "ule", "fear_ugt": "ugt", "fear_uge": "uge",
    "fear_slt": "slt", "fear_sle": "sle", "fear_sgt": "sgt", "fear_sge": "sge",
}


def _fear_mask_ir(bits_var: str, pfx: str) -> str:
    return (
        f"  %{pfx}_lt = icmp ult i64 {bits_var}, 64\n"
        f"  %{pfx}_sh = select i1 %{pfx}_lt, i64 {bits_var}, i64 0\n"
        f"  %{pfx}_p = shl i64 1, %{pfx}_sh\n"
        f"  %{pfx}_m = sub i64 %{pfx}_p, 1\n"
        f"  %{pfx}_mask = select i1 %{pfx}_lt, i64 %{pfx}_m, i64 -1\n"
    )


def _fear_inline_body(
    kind: str,
    ret_ty: str,
    sym: str,
    *,
    legacy_xmm_hi: bool = True,
    xmm0_off: int = 48,
    xmm_ptr_off: int = 56,
) -> str | None:
    if kind in _FEAR_ICMP_PREDS and ret_ty == "i64":
        pred = _FEAR_ICMP_PREDS[kind]
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b) alwaysinline nounwind {{\n"
            f"  %c = icmp {pred} i64 %a, %b\n"
            f"  %r = zext i1 %c to i64\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_select" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %cond, i64 %t, i64 %f) alwaysinline nounwind {{\n"
            f"  %c = icmp ne i64 %cond, 0\n"
            f"  %r = select i1 %c, i64 %t, i64 %f\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_mask" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %bits) alwaysinline nounwind {{\n"
            f"{_fear_mask_ir('%bits', 'fm')}"
            f"  ret i64 %fm_mask\n"
            f"}}"
        )
    if kind in ("fear_trunc", "fear_zext") and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %val, i64 %bits) alwaysinline nounwind {{\n"
            f"{_fear_mask_ir('%bits', 'ft')}"
            f"  %r = and i64 %val, %ft_mask\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_sext" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %val, i64 %fb) alwaysinline nounwind {{\n"
            f"  %z = icmp eq i64 %fb, 0\n"
            f"  %ge = icmp uge i64 %fb, 64\n"
            f"  %ok = or i1 %z, %ge\n"
            f"  %raw = sub i64 64, %fb\n"
            f"  %sh = select i1 %ok, i64 0, i64 %raw\n"
            f"  %s1 = shl i64 %val, %sh\n"
            f"  %s2 = ashr i64 %s1, %sh\n"
            f"  %r = select i1 %z, i64 0, i64 %s2\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_sar" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b) alwaysinline nounwind {{\n"
            f"  %sh = and i64 %b, 63\n"
            f"  %r = ashr i64 %a, %sh\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind in ("fear_shl_w", "fear_shr_w") and ret_ty == "i64":
        op = "shl" if kind == "fear_shl_w" else "lshr"
        mask_res = "  %rm = and i64 %rs, %fw_mask\n" if kind == "fear_shl_w" else ""
        rv = "%rm" if kind == "fear_shl_w" else "%rs"
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b, i64 %bits) alwaysinline nounwind {{\n"
            f"{_fear_mask_ir('%bits', 'fw')}"
            f"  %le32 = icmp ule i64 %bits, 32\n"
            f"  %sm = select i1 %le32, i64 31, i64 63\n"
            f"  %sh = and i64 %b, %sm\n"
            f"  %oob = icmp uge i64 %sh, %bits\n"
            f"  %shs = select i1 %oob, i64 0, i64 %sh\n"
            f"  %am = and i64 %a, %fw_mask\n"
            f"  %rs = {op} i64 %am, %shs\n"
            f"{mask_res}"
            f"  %r = select i1 %oob, i64 0, i64 {rv}\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_mulhi_u" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b) alwaysinline nounwind {{\n"
            f"  %a128 = zext i64 %a to i128\n"
            f"  %b128 = zext i64 %b to i128\n"
            f"  %p = mul i128 %a128, %b128\n"
            f"  %h = lshr i128 %p, 64\n"
            f"  %r = trunc i128 %h to i64\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_mulhi_s" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b) alwaysinline nounwind {{\n"
            f"  %a128 = sext i64 %a to i128\n"
            f"  %b128 = sext i64 %b to i128\n"
            f"  %p = mul i128 %a128, %b128\n"
            f"  %h = lshr i128 %p, 64\n"
            f"  %r = trunc i128 %h to i64\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind in ("fear_mulhi_u_w", "fear_mulhi_s_w") and ret_ty == "i64":
        is_s = kind == "fear_mulhi_s_w"
        ext_op = "sext" if is_s else "zext"
        na = "%sa2" if is_s else "%za"
        nb = "%sb2" if is_s else "%zb"
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b, i64 %w) alwaysinline nounwind {{\n"
            f"  %w32 = icmp eq i64 %w, 32\n"
            f"  %w16 = icmp eq i64 %w, 16\n"
            f"  %w8 = icmp eq i64 %w, 8\n"
            f"  %n168 = or i1 %w16, %w8\n"
            f"  %narrow = or i1 %w32, %n168\n"
            f"{_fear_mask_ir('%w', 'mw')}"
            f"  %raw = sub i64 64, %w\n"
            f"  %ssh = select i1 %narrow, i64 %raw, i64 0\n"
            f"  %sa1 = shl i64 %a, %ssh\n"
            f"  %sa2 = ashr i64 %sa1, %ssh\n"
            f"  %sb1 = shl i64 %b, %ssh\n"
            f"  %sb2 = ashr i64 %sb1, %ssh\n"
            f"  %za = and i64 %a, %mw_mask\n"
            f"  %zb = and i64 %b, %mw_mask\n"
            f"  %np = mul i64 {na}, {nb}\n"
            f"  %nsh = select i1 %narrow, i64 %w, i64 0\n"
            f"  %nr0 = lshr i64 %np, %nsh\n"
            f"  %nr = and i64 %nr0, %mw_mask\n"
            f"  %a128 = {ext_op} i64 %a to i128\n"
            f"  %b128 = {ext_op} i64 %b to i128\n"
            f"  %p128 = mul i128 %a128, %b128\n"
            f"  %h128 = lshr i128 %p128, 64\n"
            f"  %wr = trunc i128 %h128 to i64\n"
            f"  %r = select i1 %narrow, i64 %nr, i64 %wr\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_sar_w" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b, i64 %bits) alwaysinline nounwind {{\n"
            f"  %z = icmp eq i64 %bits, 0\n"
            f"  %sb = select i1 %z, i64 1, i64 %bits\n"
            f"  %amt = urem i64 %b, %sb\n"
            f"  %ge = icmp uge i64 %bits, 64\n"
            f"  %ok = or i1 %z, %ge\n"
            f"  %raw = sub i64 64, %bits\n"
            f"  %ssh = select i1 %ok, i64 0, i64 %raw\n"
            f"  %s1 = shl i64 %a, %ssh\n"
            f"  %se = ashr i64 %s1, %ssh\n"
            f"  %ash = ashr i64 %se, %amt\n"
            f"{_fear_mask_ir('%bits', 'sw')}"
            f"  %mr = and i64 %ash, %sw_mask\n"
            f"  %r = select i1 %z, i64 0, i64 %mr\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind in ("fear_rol", "fear_ror") and ret_ty == "i64":
        intr = "llvm.fshl.i64" if kind == "fear_rol" else "llvm.fshr.i64"
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b) alwaysinline nounwind {{\n"
            f"  %sh = and i64 %b, 63\n"
            f"  %r = call i64 @{intr}(i64 %a, i64 %a, i64 %sh)\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind in ("fear_rol_w", "fear_ror_w") and ret_ty == "i64":
        op1, op2 = ("shl", "lshr") if kind == "fear_rol_w" else ("lshr", "shl")
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b, i64 %bits) alwaysinline nounwind {{\n"
            f"  %z = icmp eq i64 %bits, 0\n"
            f"  %sb = select i1 %z, i64 1, i64 %bits\n"
            f"{_fear_mask_ir('%bits', 'rw')}"
            f"  %x = and i64 %a, %rw_mask\n"
            f"  %rot = urem i64 %b, %sb\n"
            f"  %rz = icmp eq i64 %rot, 0\n"
            f"  %inv0 = sub i64 %bits, %rot\n"
            f"  %inv = and i64 %inv0, 63\n"
            f"  %p1 = {op1} i64 %x, %rot\n"
            f"  %p2 = {op2} i64 %x, %inv\n"
            f"  %comb = or i64 %p1, %p2\n"
            f"  %cm = and i64 %comb, %rw_mask\n"
            f"  %r1 = select i1 %rz, i64 %x, i64 %cm\n"
            f"  %r = select i1 %z, i64 0, i64 %r1\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind in ("fear_add_overflow", "fear_sub_overflow") and ret_ty == "i64":
        is_add = kind == "fear_add_overflow"
        op_step = (
            "  %s1 = add i64 %ua, %ub\n  %s2 = add i64 %s1, %c\n"
            if is_add
            else "  %s1 = sub i64 %ua, %ub\n  %s2 = sub i64 %s1, %c\n"
        )
        xor_lhs = "  %t0 = xor i64 %ua, %ub\n  %t1 = xor i64 %t0, %ov_mask\n" if is_add else "  %t1 = xor i64 %ua, %ub\n"
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b, i64 %cin, i64 %bits) alwaysinline nounwind {{\n"
            f"{_fear_mask_ir('%bits', 'ov')}"
            f"  %bm1 = sub i64 %bits, 1\n"
            f"  %sh = and i64 %bm1, 63\n"
            f"  %sbit = shl i64 1, %sh\n"
            f"  %ua = and i64 %a, %ov_mask\n"
            f"  %ub = and i64 %b, %ov_mask\n"
            f"  %c = and i64 %cin, 1\n"
            f"{op_step}"
            f"  %rval = and i64 %s2, %ov_mask\n"
            f"{xor_lhs}"
            f"  %t2 = xor i64 %ua, %rval\n"
            f"  %t3 = and i64 %t1, %t2\n"
            f"  %t4 = and i64 %t3, %sbit\n"
            f"  %nz = icmp ne i64 %t4, 0\n"
            f"  %r = zext i1 %nz to i64\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind in ("fear_div_u", "fear_rem_u") and ret_ty == "i64":
        divop = "udiv" if kind == "fear_div_u" else "urem"
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b) alwaysinline nounwind {{\n"
            f"  %z = icmp eq i64 %b, 0\n"
            f"  %sb = select i1 %z, i64 1, i64 %b\n"
            f"  %q = {divop} i64 %a, %sb\n"
            f"  %r = select i1 %z, i64 0, i64 %q\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind in ("fear_div_s", "fear_rem_s") and ret_ty == "i64":
        divop = "sdiv" if kind == "fear_div_s" else "srem"
        ov_val = "%a" if kind == "fear_div_s" else "0"
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b) alwaysinline nounwind {{\n"
            f"  %z = icmp eq i64 %b, 0\n"
            f"  %amin = icmp eq i64 %a, -9223372036854775808\n"
            f"  %bm1 = icmp eq i64 %b, -1\n"
            f"  %ov = and i1 %amin, %bm1\n"
            f"  %sa = select i1 %ov, i64 0, i64 %a\n"
            f"  %sb = select i1 %z, i64 1, i64 %b\n"
            f"  %q = {divop} i64 %sa, %sb\n"
            f"  %q1 = select i1 %ov, i64 {ov_val}, i64 %q\n"
            f"  %r = select i1 %z, i64 0, i64 %q1\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_bswap" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %val, i64 %bits) alwaysinline nounwind {{\n"
            f"  %b16 = icmp eq i64 %bits, 16\n"
            f"  %b32 = icmp eq i64 %bits, 32\n"
            f"  %b64 = icmp eq i64 %bits, 64\n"
            f"  %t16 = trunc i64 %val to i16\n"
            f"  %s16 = call i16 @llvm.bswap.i16(i16 %t16)\n"
            f"  %r16 = zext i16 %s16 to i64\n"
            f"  %t32 = trunc i64 %val to i32\n"
            f"  %s32 = call i32 @llvm.bswap.i32(i32 %t32)\n"
            f"  %r32 = zext i32 %s32 to i64\n"
            f"  %r64 = call i64 @llvm.bswap.i64(i64 %val)\n"
            f"{_fear_mask_ir('%bits', 'bs')}"
            f"  %ro = and i64 %val, %bs_mask\n"
            f"  %x1 = select i1 %b64, i64 %r64, i64 %ro\n"
            f"  %x2 = select i1 %b32, i64 %r32, i64 %x1\n"
            f"  %r = select i1 %b16, i64 %r16, i64 %x2\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_popcnt" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %val) alwaysinline nounwind {{\n"
            f"  %r = call i64 @llvm.ctpop.i64(i64 %val)\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_parity" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %val) alwaysinline nounwind {{\n"
            f"  %low = and i64 %val, 255\n"
            f"  %c = call i64 @llvm.ctpop.i64(i64 %low)\n"
            f"  %odd = and i64 %c, 1\n"
            f"  %ev = icmp eq i64 %odd, 0\n"
            f"  %r = zext i1 %ev to i64\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_xmm_get" and ret_ty == "i64":
        if legacy_xmm_hi:
            return None
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem, i64 %idx) alwaysinline nounwind {{\n"
            f"  %is0 = icmp eq i64 %idx, 0\n"
            f"  br i1 %is0, label %r0, label %chk\n"
            f"r0:\n"
            f"  %p0 = getelementptr inbounds i8, ptr %mem, i64 {xmm0_off}\n"
            f"  %v0 = load i64, ptr %p0, align 8\n"
            f"  ret i64 %v0\n"
            f"chk:\n"
            f"  %ok = icmp ule i64 %idx, 3\n"
            f"  %pp = getelementptr inbounds i8, ptr %mem, i64 {xmm_ptr_off}\n"
            f"  %xp = load i64, ptr %pp, align 8\n"
            f"  %nz = icmp ne i64 %xp, 0\n"
            f"  %go = and i1 %ok, %nz\n"
            f"  br i1 %go, label %rd, label %zero\n"
            f"rd:\n"
            f"  %im = sub i64 %idx, 1\n"
            f"  %bo = shl i64 %im, 3\n"
            f"  %addr = add i64 %xp, %bo\n"
            f"  %ap = inttoptr i64 %addr to ptr\n"
            f"  %v = load volatile i64, ptr %ap, align 1\n"
            f"  ret i64 %v\n"
            f"zero:\n"
            f"  ret i64 0\n"
            f"}}"
        )
    if kind == "fear_xmm_set" and ret_ty == "i8":
        if legacy_xmm_hi:
            return None
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %idx, i64 %val) alwaysinline nounwind {{\n"
            f"  %is0 = icmp eq i64 %idx, 0\n"
            f"  br i1 %is0, label %w0, label %chk\n"
            f"w0:\n"
            f"  %p0 = getelementptr inbounds i8, ptr %mem, i64 {xmm0_off}\n"
            f"  store i64 %val, ptr %p0, align 8\n"
            f"  ret i8 0\n"
            f"chk:\n"
            f"  %ok = icmp ule i64 %idx, 3\n"
            f"  %pp = getelementptr inbounds i8, ptr %mem, i64 {xmm_ptr_off}\n"
            f"  %xp = load i64, ptr %pp, align 8\n"
            f"  %nz = icmp ne i64 %xp, 0\n"
            f"  %go = and i1 %ok, %nz\n"
            f"  br i1 %go, label %wr, label %done\n"
            f"wr:\n"
            f"  %im = sub i64 %idx, 1\n"
            f"  %bo = shl i64 %im, 3\n"
            f"  %addr = add i64 %xp, %bo\n"
            f"  %ap = inttoptr i64 %addr to ptr\n"
            f"  store volatile i64 %val, ptr %ap, align 1\n"
            f"  br label %done\n"
            f"done:\n"
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_xmm_hi" and ret_ty == "i64":
        if not legacy_xmm_hi:
            return (
                f"define available_externally fastcc i64 @{sym}(ptr %mem, i64 %idx) alwaysinline nounwind {{\n"
                f"  %is0 = icmp eq i64 %idx, 0\n"
                f"  br i1 %is0, label %r0, label %chk\n"
                f"r0:\n"
                f"  %p0 = getelementptr inbounds i8, ptr %mem, i64 8\n"
                f"  %v0 = load i64, ptr %p0, align 8\n"
                f"  ret i64 %v0\n"
                f"chk:\n"
                f"  %ok = icmp ult i64 %idx, 6\n"
                f"  %pp = getelementptr inbounds i8, ptr %mem, i64 {xmm_ptr_off}\n"
                f"  %xp = load i64, ptr %pp, align 8\n"
                f"  %nz = icmp ne i64 %xp, 0\n"
                f"  %go = and i1 %ok, %nz\n"
                f"  br i1 %go, label %rd, label %zero\n"
                f"rd:\n"
                f"  %ia = add i64 %idx, 2\n"
                f"  %bo = shl i64 %ia, 3\n"
                f"  %addr = add i64 %xp, %bo\n"
                f"  %ap = inttoptr i64 %addr to ptr\n"
                f"  %v = load volatile i64, ptr %ap, align 1\n"
                f"  ret i64 %v\n"
                f"zero:\n"
                f"  ret i64 0\n"
                f"}}"
            )
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem, i64 %idx) alwaysinline nounwind {{\n"
            f"  %ok = icmp ult i64 %idx, 16\n"
            f"  %sidx = select i1 %ok, i64 %idx, i64 0\n"
            f"  %p = getelementptr inbounds [16 x i64], ptr %mem, i64 0, i64 %sidx\n"
            f"  %v = load i64, ptr %p, align 8\n"
            f"  %r = select i1 %ok, i64 %v, i64 0\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_set_xmm_hi" and ret_ty == "i8":
        if not legacy_xmm_hi:
            return (
                f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %idx, i64 %val) alwaysinline nounwind {{\n"
                f"  %is0 = icmp eq i64 %idx, 0\n"
                f"  br i1 %is0, label %w0, label %chk\n"
                f"w0:\n"
                f"  %p0 = getelementptr inbounds i8, ptr %mem, i64 8\n"
                f"  store i64 %val, ptr %p0, align 8\n"
                f"  ret i8 0\n"
                f"chk:\n"
                f"  %ok = icmp ult i64 %idx, 6\n"
                f"  %pp = getelementptr inbounds i8, ptr %mem, i64 {xmm_ptr_off}\n"
                f"  %xp = load i64, ptr %pp, align 8\n"
                f"  %nz = icmp ne i64 %xp, 0\n"
                f"  %go = and i1 %ok, %nz\n"
                f"  br i1 %go, label %wr, label %done\n"
                f"wr:\n"
                f"  %ia = add i64 %idx, 2\n"
                f"  %bo = shl i64 %ia, 3\n"
                f"  %addr = add i64 %xp, %bo\n"
                f"  %ap = inttoptr i64 %addr to ptr\n"
                f"  store volatile i64 %val, ptr %ap, align 1\n"
                f"  br label %done\n"
                f"done:\n"
                f"  ret i8 0\n"
                f"}}"
            )
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %idx, i64 %val) alwaysinline nounwind {{\n"
            f"  %ok = icmp ult i64 %idx, 16\n"
            f"  br i1 %ok, label %wr, label %done\n"
            f"wr:\n"
            f"  %p = getelementptr inbounds [16 x i64], ptr %mem, i64 0, i64 %idx\n"
            f"  store i64 %val, ptr %p, align 8\n"
            f"  br label %done\n"
            f"done:\n"
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_add_carry" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b, i64 %cin, i64 %bits) alwaysinline nounwind {{\n"
            f"{_fear_mask_ir('%bits', 'ac')}"
            f"  %x = and i64 %a, %ac_mask\n"
            f"  %y = and i64 %b, %ac_mask\n"
            f"  %cnz = icmp ne i64 %cin, 0\n"
            f"  %c = zext i1 %cnz to i64\n"
            f"  %s1 = add i64 %x, %y\n"
            f"  %s1m = and i64 %s1, %ac_mask\n"
            f"  %c1 = icmp ult i64 %s1m, %x\n"
            f"  %s2 = add i64 %s1m, %c\n"
            f"  %s2m = and i64 %s2, %ac_mask\n"
            f"  %c2 = icmp ult i64 %s2m, %s1m\n"
            f"  %co = or i1 %c1, %c2\n"
            f"  %r = zext i1 %co to i64\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_sub_borrow" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b, i64 %bin, i64 %bits) alwaysinline nounwind {{\n"
            f"{_fear_mask_ir('%bits', 'sb')}"
            f"  %x = and i64 %a, %sb_mask\n"
            f"  %y = and i64 %b, %sb_mask\n"
            f"  %bnz = icmp ne i64 %bin, 0\n"
            f"  %c = zext i1 %bnz to i64\n"
            f"  %d = sub i64 %x, %y\n"
            f"  %b1 = icmp ult i64 %x, %y\n"
            f"  %b2 = icmp ult i64 %d, %c\n"
            f"  %bo = or i1 %b1, %b2\n"
            f"  %r = zext i1 %bo to i64\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_ctz" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %val, i64 %bits) alwaysinline nounwind {{\n"
            f"{_fear_mask_ir('%bits', 'cz')}"
            f"  %v = and i64 %val, %cz_mask\n"
            f"  %c = call i64 @llvm.cttz.i64(i64 %v, i1 false)\n"
            f"  %z = icmp eq i64 %v, 0\n"
            f"  %r = select i1 %z, i64 %bits, i64 %c\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_clz" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %val, i64 %bits) alwaysinline nounwind {{\n"
            f"{_fear_mask_ir('%bits', 'cl')}"
            f"  %v = and i64 %val, %cl_mask\n"
            f"  %c = call i64 @llvm.ctlz.i64(i64 %v, i1 false)\n"
            f"  %le = icmp ule i64 %bits, 64\n"
            f"  %raw = sub i64 64, %bits\n"
            f"  %top = select i1 %le, i64 %raw, i64 0\n"
            f"  %adj = sub i64 %c, %top\n"
            f"  %z = icmp eq i64 %v, 0\n"
            f"  %r = select i1 %z, i64 %bits, i64 %adj\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_atomic_mfence":
        return (
            f"define available_externally fastcc {ret_ty} @{sym}(ptr %mem) alwaysinline nounwind {{\n"
            f"  fence seq_cst\n"
            f"  ret {ret_ty} 0\n"
            f"}}"
        )
    if kind == "fear_sys_cli" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem) alwaysinline nounwind {{\n"
            f'  call void asm sideeffect "cli", "~{{dirflag}},~{{fpsr}},~{{flags}},~{{memory}}"()\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_sti" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem) alwaysinline nounwind {{\n"
            f'  call void asm sideeffect "sti", "~{{dirflag}},~{{fpsr}},~{{flags}},~{{memory}}"()\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_atomic_cmpxchg" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem, i64 %bw, i64 %addr, i64 %exp, i64 %des) alwaysinline nounwind {{\n"
            f"  %p = inttoptr i64 %addr to ptr\n"
            f"  switch i64 %bw, label %w8 [ i64 1, label %w1 i64 2, label %w2 i64 4, label %w4 ]\n"
            f"w1:\n"
            f"  %e1 = trunc i64 %exp to i8\n  %d1 = trunc i64 %des to i8\n"
            f"  %r1 = cmpxchg volatile ptr %p, i8 %e1, i8 %d1 seq_cst seq_cst, align 1\n"
            f"  %o1 = extractvalue {{ i8, i1 }} %r1, 0\n  %z1 = zext i8 %o1 to i64\n  ret i64 %z1\n"
            f"w2:\n"
            f"  %e2 = trunc i64 %exp to i16\n  %d2 = trunc i64 %des to i16\n"
            f"  %r2 = cmpxchg volatile ptr %p, i16 %e2, i16 %d2 seq_cst seq_cst, align 2\n"
            f"  %o2 = extractvalue {{ i16, i1 }} %r2, 0\n  %z2 = zext i16 %o2 to i64\n  ret i64 %z2\n"
            f"w4:\n"
            f"  %e4 = trunc i64 %exp to i32\n  %d4 = trunc i64 %des to i32\n"
            f"  %r4 = cmpxchg volatile ptr %p, i32 %e4, i32 %d4 seq_cst seq_cst, align 4\n"
            f"  %o4 = extractvalue {{ i32, i1 }} %r4, 0\n  %z4 = zext i32 %o4 to i64\n  ret i64 %z4\n"
            f"w8:\n"
            f"  %r8 = cmpxchg volatile ptr %p, i64 %exp, i64 %des seq_cst seq_cst, align 8\n"
            f"  %o8 = extractvalue {{ i64, i1 }} %r8, 0\n  ret i64 %o8\n"
            f"}}"
        )
    if kind in ("fear_atomic_xadd", "fear_atomic_xchg") and ret_ty == "i64":
        aop = "add" if kind == "fear_atomic_xadd" else "xchg"
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem, i64 %bw, i64 %addr, i64 %val) alwaysinline nounwind {{\n"
            f"  %p = inttoptr i64 %addr to ptr\n"
            f"  switch i64 %bw, label %w8 [ i64 1, label %w1 i64 2, label %w2 i64 4, label %w4 ]\n"
            f"w1:\n"
            f"  %v1 = trunc i64 %val to i8\n"
            f"  %o1 = atomicrmw volatile {aop} ptr %p, i8 %v1 seq_cst, align 1\n"
            f"  %z1 = zext i8 %o1 to i64\n  ret i64 %z1\n"
            f"w2:\n"
            f"  %v2 = trunc i64 %val to i16\n"
            f"  %o2 = atomicrmw volatile {aop} ptr %p, i16 %v2 seq_cst, align 2\n"
            f"  %z2 = zext i16 %o2 to i64\n  ret i64 %z2\n"
            f"w4:\n"
            f"  %v4 = trunc i64 %val to i32\n"
            f"  %o4 = atomicrmw volatile {aop} ptr %p, i32 %v4 seq_cst, align 4\n"
            f"  %z4 = zext i32 %o4 to i64\n  ret i64 %z4\n"
            f"w8:\n"
            f"  %o8 = atomicrmw volatile {aop} ptr %p, i64 %val seq_cst, align 8\n"
            f"  ret i64 %o8\n"
            f"}}"
        )
    if kind == "fear_atomic_rmw" and ret_ty == "i64":
        def _rmw_bw(bw: int, al: int) -> str:
            ty = f"i{bw}"
            tr = f"  %v{bw} = trunc i64 %val to {ty}\n" if bw < 64 else ""
            vn = f"%v{bw}" if bw < 64 else "%val"
            zx = lambda o: f"  %z{bw}_{o} = zext {ty} %r{bw}_{o} to i64\n  ret i64 %z{bw}_{o}\n" if bw < 64 else f"  ret i64 %r{bw}_{o}\n"
            arms = "\n".join(
                f"w{bw}_{opn}:\n  %r{bw}_{opn} = atomicrmw volatile {opn} ptr %p, {ty} {vn} seq_cst, align {al}\n{zx(opn)}"
                for opn in ("add", "sub", "and", "or", "xor")
            )
            return (
                f"w{bw}:\n{tr}"
                f"  switch i64 %op, label %zero [ i64 0, label %w{bw}_add i64 1, label %w{bw}_sub i64 2, label %w{bw}_and i64 3, label %w{bw}_or i64 4, label %w{bw}_xor ]\n"
                f"{arms}"
            )
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem, i64 %op, i64 %bw, i64 %addr, i64 %val) alwaysinline nounwind {{\n"
            f"  %p = inttoptr i64 %addr to ptr\n"
            f"  switch i64 %bw, label %w64 [ i64 1, label %w8 i64 2, label %w16 i64 4, label %w32 ]\n"
            f"{_rmw_bw(8, 1)}{_rmw_bw(16, 2)}{_rmw_bw(32, 4)}{_rmw_bw(64, 8)}"
            f"zero:\n  ret i64 0\n"
            f"}}"
        )
    if kind == "fear_img_va":
        return (
            f"define available_externally fastcc {ret_ty} @{sym}(i64 %rva) alwaysinline nounwind {{\n"
            f"  %b = load i64, ptr @g_flex_image_base, align 8\n"
            f"  %v = add i64 %b, %rva\n"
            f"  ret {ret_ty} %v\n"
            f"}}"
        )
    if kind.startswith("fear_gs_load_u"):
        bits = kind[len("fear_gs_load_u"):]
        aty, asm_s, cons = _GS_LOAD_ASM[bits]
        if bits == "64":
            return (
                f"define available_externally fastcc {ret_ty} @{sym}(i64 %off) alwaysinline nounwind {{\n"
                f'  %v = call i64 asm sideeffect "{asm_s}", "{cons}"(i64 %off)\n'
                f"  ret {ret_ty} %v\n"
                f"}}"
            )
        return (
            f"define available_externally fastcc {ret_ty} @{sym}(i64 %off) alwaysinline nounwind {{\n"
            f'  %t = call {aty} asm sideeffect "{asm_s}", "{cons}"(i64 %off)\n'
            f"  %v = zext {aty} %t to i64\n"
            f"  ret {ret_ty} %v\n"
            f"}}"
        )
    if kind.startswith("fear_gs_store_u"):
        bits = kind[len("fear_gs_store_u"):]
        aty, asm_s, cons = _GS_STORE_ASM[bits]
        ret_inst = "  ret void\n" if ret_ty == "void" else f"  ret {ret_ty} 0\n"
        if bits == "64":
            return (
                f"define available_externally fastcc {ret_ty} @{sym}(i64 %off, i64 %val) alwaysinline nounwind {{\n"
                f'  call void asm sideeffect "{asm_s}", "{cons}"(i64 %off, i64 %val)\n'
                f"{ret_inst}"
                f"}}"
            )
        return (
            f"define available_externally fastcc {ret_ty} @{sym}(i64 %off, i64 %val) alwaysinline nounwind {{\n"
            f"  %t = trunc i64 %val to {aty}\n"
            f'  call void asm sideeffect "{asm_s}", "{cons}"(i64 %off, {aty} %t)\n'
            f"{ret_inst}"
            f"}}"
        )
    if kind.startswith("fear_load_u"):
        bits = int(kind[len("fear_load_u"):])
        ext = "" if bits == 64 else f"  %z = zext i{bits} %v to i64\n"
        rv = "%v" if bits == 64 else "%z"
        return (
            f"define available_externally fastcc {ret_ty} @{sym}(ptr %mem, i64 %addr) alwaysinline nounwind {{\n"
            f"  %p = inttoptr i64 %addr to ptr\n"
            f"  %v = load volatile i{bits}, ptr %p, align 1\n"
            f"{ext}"
            f"  ret {ret_ty} {rv}\n"
            f"}}"
        )
    if kind.startswith("fear_store_u"):
        bits = int(kind[len("fear_store_u"):])
        tr = "" if bits == 64 else f"  %t = trunc i64 %val to i{bits}\n"
        sv = "%val" if bits == 64 else "%t"
        return (
            f"define available_externally fastcc {ret_ty} @{sym}(ptr %mem, i64 %addr, i64 %val) alwaysinline nounwind {{\n"
            f"  %p = inttoptr i64 %addr to ptr\n"
            f"{tr}"
            f"  store volatile i{bits} {sv}, ptr %p, align 1\n"
            f"  ret {ret_ty} 0\n"
            f"}}"
        )
    return None


_MEM_INIT_DEF_RE = re.compile(
    r"^define\s+(?:available_externally|internal|hidden)\s+fastcc\s+void\s+"
    r"@(blood\$fear_out_fear_out\.Mem\.kernel_init\$[0-9a-f]+)"
    r"\(ptr\s+[^,]*dereferenceable\((\d+)\)\s+%(\w+),\s*i64\s+(?:noundef\s+)?%(\w+),\s*i64\s+(?:noundef\s+)?%(\w+)(?:,\s*i64\s+(?:noundef\s+)?%(\w+))?\)"
    r"[^\n]*\{.*?\n\}",
    re.MULTILINE | re.DOTALL,
)
_MEM_INIT_DECL_RE = re.compile(
    r"^declare\s+(?:hidden|internal)\s+fastcc\s+void\s+"
    r"@(blood\$fear_out_fear_out\.Mem\.kernel_init\$[0-9a-f]+)"
    r"\(([^)]*)\)[^\n]*$",
    re.MULTILINE,
)


def _extract_mem_kernel_init_spec(text: str) -> tuple[str, int, list[tuple[int, str]]] | None:
    """Parse exact `(sym, struct_size, [(byte_off, value_expr)])` from `Mem.kernel_init`'s IR body."""
    m = _MEM_INIT_DEF_RE.search(text)
    if not m:
        return None
    sym, sz_s, sret, a0, a1, a2 = m.groups()
    body = m.group(0)
    slot_to_arg: dict[str, str] = {}
    for sm in re.finditer(r"store\s+i64\s+(%\w+),\s*ptr\s+(%\w+)", body):
        src, dst = sm.group(1), sm.group(2)
        if src == f"%{a0}":
            slot_to_arg[dst] = "%arg_0"
        elif src == f"%{a1}":
            slot_to_arg[dst] = "%arg_1"
        elif a2 is not None and src == f"%{a2}":
            slot_to_arg[dst] = "%arg_2"
    val_to_arg: dict[str, str] = {f"%{a0}": "%arg_0", f"%{a1}": "%arg_1"}
    if a2 is not None:
        val_to_arg[f"%{a2}"] = "%arg_2"
    for lm in re.finditer(r"(%\w+)\s*=\s*load\s+i64,\s*ptr\s+(%\w+)", body):
        if lm.group(2) in slot_to_arg:
            val_to_arg[lm.group(1)] = slot_to_arg[lm.group(2)]
    ptr_to_off: dict[str, int] = {f"%{sret}": 0}
    for gm in re.finditer(r"(%\w+)\s*=\s*getelementptr\s+inbounds\s+i8,\s*ptr\s+(%\w+),\s*i64\s+(\d+)", body):
        if gm.group(2) in ptr_to_off:
            ptr_to_off[gm.group(1)] = ptr_to_off[gm.group(2)] + int(gm.group(3))
    stores: list[tuple[int, str]] = []
    for stm in re.finditer(r"store\s+i64\s+(%\w+|-?\d+),\s*ptr\s+(%\w+)", body):
        val, ptr = stm.group(1), stm.group(2)
        if ptr not in ptr_to_off:
            continue
        off = ptr_to_off[ptr]
        if val in val_to_arg:
            stores.append((off, val_to_arg[val]))
        elif val.lstrip("-").isdigit() and int(val) != 0:
            stores.append((off, val))
    min_stores = 2 if a2 is None else 3
    if len(stores) < min_stores:
        return None
    stores.sort()
    return (sym, int(sz_s), stores)


def _format_mem_kernel_init(linkage: str, spec: tuple[str, int, list[tuple[int, str]]]) -> str:
    sym, sz, stores = spec
    has_arg2 = any(expr == "%arg_2" for _, expr in stores)
    sig_args = "i64 %arg_0, i64 %arg_1, i64 %arg_2" if has_arg2 else "i64 %arg_0, i64 %arg_1"
    lines = [
        f"define {linkage} fastcc void @{sym}(ptr noalias nonnull align 8 dereferenceable({sz}) %__sret, {sig_args}) alwaysinline nounwind {{",
        f"  call void @llvm.memset.p0.i64(ptr align 8 %__sret, i8 0, i64 {sz}, i1 false)",
    ]
    for idx, (off, val) in enumerate(stores):
        lines.append(f"  %p{idx} = getelementptr inbounds i8, ptr %__sret, i64 {off}")
        lines.append(f"  store i64 {val}, ptr %p{idx}, align 8")
    lines.append("  ret void")
    lines.append("}")
    return "\n".join(lines)


def _inline_mem_kernel_init(
    text: str,
    spec: tuple[str, int, list[tuple[int, str]]] | None = None,
) -> tuple[str, int]:
    """Replace `Mem.kernel_init`'s 16-iter loop + 18 stores with `llvm.memset` + non-zero stores (`alwaysinline`)."""
    local_spec = _extract_mem_kernel_init_spec(text)
    eff = local_spec or spec
    if eff is None:
        return text, 0
    replaced = 0
    out = text
    if local_spec is not None:
        out, n = _MEM_INIT_DEF_RE.subn(_format_mem_kernel_init("internal", local_spec), out, count=1)
        replaced += n
    else:
        def _sub_decl(m: re.Match[str]) -> str:
            nonlocal replaced
            if m.group(1) != eff[0]:
                return m.group(0)
            replaced += 1
            return _format_mem_kernel_init("available_externally", eff)
        out = _MEM_INIT_DECL_RE.sub(_sub_decl, out)
    if replaced and "declare void @llvm.memset.p0.i64(" not in out:
        out = out.replace(
            f'target triple = "{TARGET_TRIPLE}"',
            f'target triple = "{TARGET_TRIPLE}"\ndeclare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg)',
            1,
        )
    return out, replaced


def _inline_native_hal_ops(
    text: str,
    *,
    legacy_xmm_hi: bool = True,
    xmm0_off: int = 48,
    xmm_ptr_off: int = 56,
) -> tuple[str, int]:
    """Replace external `declare` lines for trivial native CR3/atomic/base & fear_out ops with inlineable IR."""
    need_img_base_glob = False
    needed_intrinsics: set[str] = set()
    replaced = 0

    def _sub(m: re.Match[str]) -> str:
        nonlocal need_img_base_glob, replaced
        sym = m.group(1)
        if sym == "flex_native_image_base":
            need_img_base_glob = True
        replaced += 1
        return _NATIVE_INLINE_DEFS[sym]

    def _sub_fear(m: re.Match[str]) -> str:
        nonlocal need_img_base_glob, replaced
        ret_ty, sym, kind = m.group(1), m.group(2), m.group(3)
        body = _fear_inline_body(
            kind,
            ret_ty,
            sym,
            legacy_xmm_hi=legacy_xmm_hi,
            xmm0_off=xmm0_off,
            xmm_ptr_off=xmm_ptr_off,
        )
        if body is None:
            return m.group(0)
        if kind == "fear_img_va":
            need_img_base_glob = True
        elif kind == "fear_ctz":
            needed_intrinsics.add("declare i64 @llvm.cttz.i64(i64, i1 immarg)")
        elif kind == "fear_clz":
            needed_intrinsics.add("declare i64 @llvm.ctlz.i64(i64, i1 immarg)")
        elif kind in ("fear_popcnt", "fear_parity"):
            needed_intrinsics.add("declare i64 @llvm.ctpop.i64(i64)")
        elif kind == "fear_bswap":
            needed_intrinsics.add("declare i16 @llvm.bswap.i16(i16)")
            needed_intrinsics.add("declare i32 @llvm.bswap.i32(i32)")
            needed_intrinsics.add("declare i64 @llvm.bswap.i64(i64)")
        elif kind == "fear_rol":
            needed_intrinsics.add("declare i64 @llvm.fshl.i64(i64, i64, i64)")
        elif kind == "fear_ror":
            needed_intrinsics.add("declare i64 @llvm.fshr.i64(i64, i64, i64)")
        replaced += 1
        return body

    out = _NATIVE_INLINE_DECL_RE.sub(_sub, text)
    out = _FEAR_INLINE_DECL_RE.sub(_sub_fear, out)
    extra_decls: list[str] = []
    if need_img_base_glob and "@g_flex_image_base =" not in out:
        extra_decls.append("@g_flex_image_base = external global i64")
    for decl in sorted(needed_intrinsics):
        fn_hdr = decl.split("(", 1)[0] + "("
        if fn_hdr not in out:
            extra_decls.append(decl)
    if extra_decls:
        out = out.replace(
            f'target triple = "{TARGET_TRIPLE}"',
            f'target triple = "{TARGET_TRIPLE}"\n' + "\n".join(extra_decls),
            1,
        )
    return out, replaced


_IR_DEF_RE = re.compile(r"^define [^\n]*\{.*?\n\}", re.MULTILINE | re.DOTALL)
_IR_ALLOCA_I64_RE = re.compile(r"^\s*(%\w+)\s*=\s*alloca i64,\s*align 8\s*$", re.MULTILINE)
_IR_SWITCH_I64_RE = re.compile(r"switch i64 [^\[]+\[(.*?)\]", re.DOTALL)
_IR_ALLOCA_LINE_RE = re.compile(r"^%\w+\s*=\s*alloca i64,\s*align 8$")
_IR_LOAD_I64_LINE_RE = re.compile(r"^%\w+\s*=\s*load i64,\s*ptr %\w+,\s*align 8$")
_IR_STORE_I64_LINE_RE = re.compile(r"^store i64 [^,]+,\s*ptr %\w+,\s*align 8$")
_IR_TOK_RE = re.compile(r"%\w+")
_IR_LOAD_I64_SUB_RE = re.compile(r"^(\s*%\w+\s*=\s*)load i64,\s*ptr (%\w+),\s*align 8$", re.MULTILINE)
_IR_STORE_I64_SUB_RE = re.compile(r"^(\s*)store i64 ([^,]+),\s*ptr (%\w+),\s*align 8$", re.MULTILINE)


_UNIT_SELECT_RE = re.compile(r"^%\w+ = select i1 true, i8 0, i8 0$")
_SM_HDR_RE = re.compile(
    r"^(bb_\d+):\n"
    r"  (%\w+) = load i64, ptr (%\w+), align 8\n"
    r"  store i64 \2, ptr (%\w+), align 8\n"
    r"  (%\w+) = load i64, ptr \4, align 8\n"
    r"  switch i64 \5, label (%\w+) \[(.*?)\n  \]",
    re.MULTILINE | re.DOTALL,
)
_BLK_SPLIT_RE = re.compile(r"^(bb_\d+):\n(.*?)(?=^(?:bb_\d+:|\}))", re.MULTILINE | re.DOTALL)


def _devirtualize_pc_switch(text: str) -> tuple[str, int, int]:
    """Turn Blood-emitted `loop { match __pc { ... } }` state machines back into direct branches.

    When every transition stores a constant integer into the `%__pc` slot and branches
    through pure empty/unit-select trampolines back to the single dispatcher header,
    rewriting those edges directly to `br label %case_K` eliminates the dispatcher loop
    and lets LLVM run full `mem2reg`, SCCP, GVN, SimplifyCFG, and register allocation
    without needing `_mitigate_sm_phi_explosion` volatile spills (~40% smaller code).
    """
    if "switch i64 " not in text:
        return text, 0, 0
    out_parts: list[str] = []
    pos = 0
    rw_fns = 0
    rw_edges = 0
    for fm in _IR_DEF_RE.finditer(text):
        out_parts.append(text[pos : fm.start()])
        body = fm.group(0)
        pos = fm.end()
        if "switch i64 " not in body or " phi " in body:
            out_parts.append(body)
            continue
        sm = _SM_HDR_RE.search(body)
        if not sm:
            out_parts.append(body)
            continue
        hdr_lbl, rA, pc_slot, scr_slot, rB, def_lbl, cases_txt = sm.groups()
        cases = {int(k): lbl for k, lbl in re.findall(r"i64 (-?\d+), label (%\w+)", cases_txt)}
        if len(cases) < 4:
            out_parts.append(body)
            continue
        pc_loads = re.findall(rf"load i64, ptr {re.escape(pc_slot)}\b", body)
        pc_stores = re.findall(rf"store i64 ([^,]+), ptr {re.escape(pc_slot)}\b", body)
        if len(pc_loads) != 1 or not pc_stores or any(not v.lstrip("-").isdigit() for v in pc_stores):
            out_parts.append(body)
            continue
        # Only rewrite when the header block has nothing else and pc_slot is never escaped.
        blk_map: dict[str, list[str]] = {}
        for bm in _BLK_SPLIT_RE.finditer(body):
            blk_map[f"%{bm.group(1)}"] = [
                ln.strip()
                for ln in bm.group(2).splitlines()
                if ln.strip() and not _UNIT_SELECT_RE.match(ln.strip())
            ]
        hdr_aliases: set[str] = {f"%{hdr_lbl}"}
        for _ in range(16):
            added = False
            for bl, blines in blk_map.items():
                if bl in hdr_aliases:
                    continue
                if len(blines) == 1:
                    ln = blines[0]
                    bm1 = re.match(r"^br label (%\w+)$", ln)
                    bm2 = re.match(r"^br i1 true, label (%\w+), label %\w+$", ln)
                    tgt = bm1.group(1) if bm1 else (bm2.group(1) if bm2 else None)
                    if tgt in hdr_aliases:
                        hdr_aliases.add(bl)
                        added = True
            if not added:
                break
        # Reject if pc_slot address escapes into anything other than load/store/alloca/lifetime.
        escaped = False
        for ln in body.splitlines():
            ls = ln.strip()
            if pc_slot not in ls:
                continue
            if (
                ls == f"{pc_slot} = alloca i64, align 8"
                or ls == f"{rA} = load i64, ptr {pc_slot}, align 8"
                or re.match(rf"^store i64 -?\d+, ptr {re.escape(pc_slot)}, align 8$", ls)
                or "llvm.lifetime." in ls
            ):
                continue
            escaped = True
            break
        if escaped:
            out_parts.append(body)
            continue
        old_e = rw_edges

        def _sub(xm: re.Match[str]) -> str:
            nonlocal rw_edges
            k, mid, tgt = int(xm.group(1)), xm.group(2), xm.group(3)
            if tgt in hdr_aliases:
                rw_edges += 1
                return f"{mid}  br label {cases.get(k, def_lbl)}"
            return xm.group(0)

        new_body = re.sub(
            rf"  store i64 (-?\d+), ptr {re.escape(pc_slot)}, align 8\n((?:  %\w+ = select i1 true, i8 0, i8 0\n)*)  br label (%\w+)",
            _sub,
            body,
        )
        if rw_edges > old_e:
            rw_fns += 1
            if not re.findall(rf"store i64 [^,]+, ptr {re.escape(pc_slot)}\b", new_body):
                # Only collapse dispatcher to `unreachable` if no non-alias block jumps to hdr_lbl.
                # Every branch into hdr_lbl must come from hdr_aliases (which become dead).
                new_body = _SM_HDR_RE.sub(f"{hdr_lbl}:\n  unreachable", new_body, count=1)
            out_parts.append(new_body)
        else:
            out_parts.append(body)
    out_parts.append(text[pos:])
    return ("".join(out_parts), rw_fns, rw_edges) if rw_fns else (text, 0, 0)


def _mitigate_sm_phi_explosion(
    text: str,
    *,
    min_allocas: int = 40,
    min_switch_cases: int = 16,
) -> tuple[str, int]:
    """Prevent LLVM mem2reg from creating hundreds of loop-header PHIs on giant
    `match __pc` state-machine functions (`flex` fallback for irreducible CFGs).

    Without this, `RtlFindSetBits` (294 original x86 insns) balloons to 8,921
    insns with 8,292 `%rsp` spills (~59 KiB) from parallel PHI-copy shuffling.
    Only non-escaping `alloca i64, align 8` slots in functions with a large
    `switch i64` are marked `volatile`.
    """
    if "switch i64 " not in text:
        return text, 0
    out_parts: list[str] = []
    pos = 0
    patched = 0
    for m in _IR_DEF_RE.finditer(text):
        out_parts.append(text[pos : m.start()])
        fn = m.group(0)
        pos = m.end()
        if "switch i64 " in fn:
            allocs = set(_IR_ALLOCA_I64_RE.findall(fn))
            if len(allocs) >= min_allocas and any(
                sw.count("label %") >= min_switch_cases for sw in _IR_SWITCH_I64_RE.findall(fn)
            ):
                escaped: set[str] = set()
                for line in fn.splitlines():
                    ls = line.strip()
                    if (
                        _IR_ALLOCA_LINE_RE.match(ls)
                        or _IR_LOAD_I64_LINE_RE.match(ls)
                        or _IR_STORE_I64_LINE_RE.match(ls)
                        or "llvm.lifetime." in ls
                    ):
                        continue
                    for tok in _IR_TOK_RE.findall(ls):
                        if tok in allocs:
                            escaped.add(tok)
                safe_allocs = allocs - escaped
                if len(safe_allocs) >= min_allocas:
                    fn = _IR_LOAD_I64_SUB_RE.sub(
                        lambda x: (
                            f"{x.group(1)}load volatile i64, ptr {x.group(2)}, align 8"
                            if x.group(2) in safe_allocs
                            else x.group(0)
                        ),
                        fn,
                    )
                    fn = _IR_STORE_I64_SUB_RE.sub(
                        lambda x: (
                            f"{x.group(1)}store volatile i64 {x.group(2)}, ptr {x.group(3)}, align 8"
                            if x.group(3) in safe_allocs
                            else x.group(0)
                        ),
                        fn,
                    )
                    patched += 1
        out_parts.append(fn)
    out_parts.append(text[pos:])
    return ("".join(out_parts), patched) if patched else (text, 0)


@dataclass
class SectionInfo:
    name: str
    vsize: int
    va: int
    rsize: int
    rptr: int
    chars: int


@dataclass
class ManifestEntry:
    rva: int
    size: int
    name: str
    export_sym: str
    native_sym: str
    safe: int
    reason: str
    preserve_rax: int = 0


def align_up(val: int, align: int) -> int:
    if align <= 1:
        return val
    return (val + align - 1) & ~(align - 1)


def resolve_opt_levels(opt: str | None, flex_opt: str | None, size_opt: bool) -> tuple[str, str]:
    """Resolve effective clang `-O` levels for runtime C and Blood IR shards."""
    eff_opt = opt if opt is not None else ("s" if size_opt else "2")
    eff_flex_opt = flex_opt if flex_opt is not None else ("z" if size_opt else "1")
    return eff_opt, eff_flex_opt


def _check_rel32(src_rva: int, dst_rva: int, label: str) -> int:
    rel32 = dst_rva - (src_rva + 5)
    if not (-0x80000000 <= rel32 <= 0x7FFFFFFF):
        raise SystemExit(f"ERROR: {label} rel32 out of ±2 GiB range: 0x{src_rva:x} -> 0x{dst_rva:x}")
    return rel32


def _append_zero_pad(out: bytearray, align: int) -> int:
    pos = align_up(len(out), align)
    if len(out) < pos:
        out.extend(b"\x00" * (pos - len(out)))
    return pos


def _unique_sec_name(used: set[str], preferred: str, suffix: str = "x") -> str:
    cand = preferred[:8]
    idx = 0
    while cand in used:
        idx += 1
        tag = f"{idx}" if suffix == "num" else (suffix * idx)
        cand = (preferred[: max(1, 8 - len(tag))] + tag)[:8]
    used.add(cand)
    return cand


def _append_pad_section(
    new_sec_hdrs: list[SectionInfo],
    used_names: set[str],
    va: int,
    vsize: int,
    chars: int,
    preferred_name: str,
    *,
    numeric_suffix: bool = False,
) -> None:
    name = _unique_sec_name(used_names, preferred_name, "num" if numeric_suffix else "x")
    new_sec_hdrs.append(SectionInfo(name=name, vsize=vsize, va=va, rsize=0, rptr=0, chars=chars))


def _data_dir(pe: dict, idx: int) -> tuple[int, int]:
    return pe["dds"][idx] if len(pe["dds"]) > idx else (0, 0)


def pe_checksum(buf: bytes | bytearray, csum_off: int) -> int:
    """Exact Windows PE32+ 16-bit fold-with-carry OptionalHeader.CheckSum."""
    n = len(buf)
    raw = bytes(buf) if (n % 2 == 0) else (bytes(buf) + b"\x00")
    arr = array.array("H")
    arr.frombytes(raw)
    if sys.byteorder != "little":
        arr.byteswap()
    idx = csum_off // 2
    total = sum(arr) - arr[idx] - arr[idx + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF


def parse_pe(raw: bytes) -> dict:
    if len(raw) < 0x100 or raw[:2] != b"MZ":
        raise SystemExit("ERROR: invalid PE32+ binary (missing MZ)")
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    if raw[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise SystemExit("ERROR: invalid PE32+ signature")
    machine, nsec = struct.unpack_from("<HH", raw, e_lfanew + 4)
    opt_size, coff_chars = struct.unpack_from("<HH", raw, e_lfanew + 20)
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", raw, opt)[0]
    if magic != 0x20B:
        raise SystemExit(f"ERROR: expected PE32+ (0x20B), got 0x{magic:x}")
    size_code, size_idata, _size_udata, entry_rva = struct.unpack_from("<IIII", raw, opt + 4)
    image_base = struct.unpack_from("<Q", raw, opt + 24)[0]
    sec_align, file_align = struct.unpack_from("<II", raw, opt + 32)
    size_img, size_hdrs, checksum = struct.unpack_from("<III", raw, opt + 56)
    subsys, dll_chars = struct.unpack_from("<HH", raw, opt + 68)
    num_rvas = struct.unpack_from("<I", raw, opt + 108)[0]
    dds = [struct.unpack_from("<II", raw, opt + 112 + i * 8) for i in range(min(num_rvas, 16))]
    sec_tbl = opt + opt_size
    secs: list[SectionInfo] = []
    for i in range(nsec):
        s = sec_tbl + i * 40
        name = raw[s : s + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vs, va, rs, rp = struct.unpack_from("<IIII", raw, s + 8)
        ch = struct.unpack_from("<I", raw, s + 36)[0]
        secs.append(SectionInfo(name=name, vsize=vs, va=va, rsize=rs, rptr=rp, chars=ch))
    return {
        "e_lfanew": e_lfanew,
        "machine": machine,
        "nsec": nsec,
        "opt_size": opt_size,
        "coff_chars": coff_chars,
        "opt": opt,
        "size_code": size_code,
        "size_idata": size_idata,
        "entry_rva": entry_rva,
        "image_base": image_base,
        "sec_align": sec_align,
        "file_align": file_align,
        "size_img": size_img,
        "size_hdrs": size_hdrs,
        "checksum": checksum,
        "subsys": subsys,
        "dll_chars": dll_chars,
        "num_rvas": num_rvas,
        "dds": dds,
        "sec_tbl": sec_tbl,
        "secs": secs,
    }


def rva_to_off(secs: list[SectionInfo], rva: int, raw_len: int) -> int | None:
    for s in secs:
        if s.va <= rva < s.va + s.rsize:
            off = s.rptr + (rva - s.va)
            if off < raw_len:
                return off
    return None


def parse_pe_exports(raw: bytes, pe: dict) -> dict[str, int]:
    """Return {export_name: rva} from PE32+ DataDirectory[0]."""
    exp_rva, exp_sz = _data_dir(pe, DATA_DIR_EXPORT)
    if exp_rva == 0 or exp_sz == 0:
        return {}
    off = rva_to_off(pe["secs"], exp_rva, len(raw))
    if off is None:
        return {}
    num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from("<IIIII", raw, off + 20)
    funcs_off = rva_to_off(pe["secs"], funcs_rva, len(raw))
    names_off = rva_to_off(pe["secs"], names_rva, len(raw))
    ords_off = rva_to_off(pe["secs"], ords_rva, len(raw))
    if funcs_off is None or names_off is None or ords_off is None:
        return {}
    out: dict[str, int] = {}
    for i in range(num_names):
        nrva = struct.unpack_from("<I", raw, names_off + i * 4)[0]
        ord_idx = struct.unpack_from("<H", raw, ords_off + i * 2)[0]
        if ord_idx >= num_funcs:
            continue
        fn_rva = struct.unpack_from("<I", raw, funcs_off + ord_idx * 4)[0]
        noff = rva_to_off(pe["secs"], nrva, len(raw))
        if noff is not None:
            end = raw.find(b"\x00", noff)
            if end != -1:
                out[raw[noff:end].decode("ascii", errors="ignore")] = fn_rva
    return out


def parse_pe_relocs(raw: bytes, pe: dict) -> list[tuple[int, int]]:
    """Parse IMAGE_DIRECTORY_ENTRY_BASERELOC into [(rva, reloc_type), ...]."""
    rel_rva, rel_sz = _data_dir(pe, DATA_DIR_BASERELOC)
    if rel_rva == 0 or rel_sz == 0:
        return []
    base_off = rva_to_off(pe["secs"], rel_rva, len(raw))
    if base_off is None:
        return []
    end_off = min(base_off + rel_sz, len(raw))
    out: list[tuple[int, int]] = []
    pos = base_off
    while pos + 8 <= end_off:
        page_rva, blk_sz = struct.unpack_from("<II", raw, pos)
        if blk_sz < 8 or pos + blk_sz > end_off:
            break
        n_ent = (blk_sz - 8) // 2
        entries = struct.unpack_from(f"<{n_ent}H", raw, pos + 8)
        for entry in entries:
            rtype = (entry >> 12) & 0xF
            if rtype != 0:  # Skip IMAGE_REL_BASED_ABSOLUTE padding.
                out.append((page_rva + (entry & 0xFFF), rtype))
        pos += blk_sz
    return out


def encode_pe_relocs(relocs: list[tuple[int, int]]) -> bytes:
    """Encode sorted, deduplicated [(rva, reloc_type), ...] into PE32+ .reloc blocks."""
    by_page: dict[int, set[tuple[int, int]]] = {}
    for rva, rtype in relocs:
        if rtype != 0:
            by_page.setdefault(rva & ~0xFFF, set()).add((rva & 0xFFF, rtype))

    out = bytearray()
    for page in sorted(by_page):
        words = [(rt << 12) | roff for roff, rt in sorted(by_page[page])]
        if len(words) & 1:
            words.append(0)  # 4-byte alignment padding
        out += struct.pack(f"<II{len(words)}H", page, 8 + len(words) * 2, *words)
    return bytes(out)


def parse_pe_dvrt_bytes(raw: bytes, pe: dict) -> set[int]:
    """Return byte RVAs covered by Win11 DVRT (LoadConfig +0xE0/+0xE4) Sym 3/4/5/7 and VA relocs."""
    lc_rva, _ = _data_dir(pe, DATA_DIR_LOAD_CONFIG)
    if lc_rva == 0:
        return set()
    lc_off = rva_to_off(pe["secs"], lc_rva, len(raw))
    if lc_off is None or lc_off + 0xE6 > len(raw):
        return set()
    dvrt_off = struct.unpack_from("<I", raw, lc_off + 0xE0)[0]
    dvrt_sec_1based = struct.unpack_from("<H", raw, lc_off + 0xE4)[0]
    if dvrt_sec_1based == 0 or dvrt_sec_1based > len(pe["secs"]):
        return set()
    base = pe["secs"][dvrt_sec_1based - 1].rptr + dvrt_off
    if base + 8 > len(raw):
        return set()
    ver, sz = struct.unpack_from("<II", raw, base)
    if ver != 1 or base + 8 + sz > len(raw):
        return set()

    covered: set[int] = set()

    def _add_blocks(b_start: int, b_end: int, entry_bytes: int, width: int) -> None:
        p = b_start
        fmt = "<I" if entry_bytes == 4 else "<H"
        while p + 8 <= b_end:
            page_rva, blk_sz = struct.unpack_from("<II", raw, p)
            if blk_sz < 8 or p + blk_sz > b_end:
                break
            cur = p + 8
            lim = p + blk_sz
            while cur + entry_bytes <= lim:
                ent = struct.unpack_from(fmt, raw, cur)[0]
                if ent != 0:
                    r = page_rva + (ent & 0xFFF)
                    covered.update(range(r, r + width))
                cur += entry_bytes
            p += blk_sz

    pos = base + 8
    end = pos + sz
    while pos + 12 <= end:
        sym, bsz = struct.unpack_from("<QI", raw, pos)
        data_start = pos + 12
        data_end = data_start + bsz
        if bsz == 0 or data_end > end:
            break
        if sym == 3:
            _add_blocks(data_start, data_end, 4, 6)
        elif sym == 4:
            _add_blocks(data_start, data_end, 2, 3)
        elif sym == 5:
            _add_blocks(data_start, data_end, 2, 5)
        elif sym == 7 and data_start + 4 <= data_end:
            fo_sz = struct.unpack_from("<I", raw, data_start)[0]
            fp = data_start + 4
            fend = min(fp + fo_sz, data_end)
            while fp + 16 <= fend:
                _orig_rva, _bdd_off, rva_sz, rel_sz = struct.unpack_from("<IIII", raw, fp)
                rel_start = fp + 16 + rva_sz
                rel_end = rel_start + rel_sz
                if rel_end > fend:
                    break
                _add_blocks(rel_start, rel_end, 2, 5)
                fp = rel_end
        elif sym >= 0x10000:
            _add_blocks(data_start, data_end, 2, 8)
        pos = data_end
    return covered


def parse_pe_pdata(raw: bytes, pe: dict) -> list[tuple[int, int, int]]:
    """Parse IMAGE_DIRECTORY_ENTRY_EXCEPTION into [(begin_rva, end_rva, unwind_rva), ...]."""
    pd_rva, pd_sz = _data_dir(pe, DATA_DIR_EXCEPTION)
    if pd_rva == 0 or pd_sz == 0:
        return []
    off = rva_to_off(pe["secs"], pd_rva, len(raw))
    if off is None:
        return []
    out: list[tuple[int, int, int]] = []
    for i in range(pd_sz // 12):
        b, e, u = struct.unpack_from("<III", raw, off + i * 12)
        if b or e or u:
            out.append((b, e, u))
    return out


def _parse_int_hex_or_dec(s: str) -> int:
    s = s.strip()
    if s.startswith(("0x", "0X")) or any(c in "abcdefABCDEF" for c in s):
        return int(s, 16)
    return int(s, 0)


def parse_native_manifest(path: pathlib.Path) -> list[ManifestEntry]:
    """Parse `fear_native_manifest.tsv`."""
    entries: list[ManifestEntry] = []
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        cols = raw_line.split("\t")
        if lineno == 1 and cols[0].strip().lower() == "rva":
            continue
        if len(cols) < 6:
            continue
        entries.append(
            ManifestEntry(
                rva=_parse_int_hex_or_dec(cols[0]),
                size=int(cols[1].strip(), 0),
                name=cols[2].strip(),
                export_sym=cols[3].strip(),
                native_sym=cols[4].strip(),
                safe=int(cols[5].strip(), 0),
                reason=cols[6].strip() if len(cols) >= 7 else "",
                preserve_rax=int(cols[7].strip(), 0) if len(cols) >= 8 and cols[7].strip() else 0,
            )
        )
    return entries


def parse_rva_set(path: pathlib.Path | None) -> set[int]:
    """Parse a text/TSV file of hex or decimal RVAs (first column, `#` comments allowed)."""
    if path is None:
        return set()
    rvas: set[int] = set()
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        tok = re.split(r"[\s,]+", line, maxsplit=1)[0]
        if tok.lower() != "rva":
            rvas.add(_parse_int_hex_or_dec(tok))
    return rvas


def select_manifest_entries(
    entries: list[ManifestEntry],
    *,
    blood_names: str = "",
    blood_filter: str = "",
    blood_range: str = "",
    blood_count: int = 0,
    include_short_exports: bool = False,
    exclude_rvas: set[int] | None = None,
) -> list[ManifestEntry]:
    """Filter manifest entries to the selected subset to redirect into Blood `.btext`."""
    pool = [
        e
        for e in entries
        if (e.safe == 1 and e.size >= 5 and (e.native_sym or e.export_sym))
        or (include_short_exports and e.safe == 1 and e.size < 5 and bool(e.export_sym))
    ]
    if exclude_rvas:
        pool = [e for e in pool if e.rva not in exclude_rvas]
    pool.sort(key=lambda e: e.rva)

    if blood_names:
        wanted = {s.strip().lower() for s in blood_names.split(",") if s.strip()}
        pool = [
            e
            for e in pool
            if e.name.lower() in wanted or e.export_sym.lower() in wanted or e.native_sym.lower() in wanted
        ]
    if blood_filter:
        pat = re.compile(blood_filter)
        pool = [e for e in pool if pat.search(e.name) or pat.search(e.export_sym) or pat.search(e.native_sym)]
    if blood_range:
        if ":" not in blood_range:
            raise SystemExit(f"ERROR: --blood-range must be LO:HI (got {blood_range!r})")
        lo_s, hi_s = blood_range.split(":", 1)
        lo = int(lo_s) if lo_s.strip() else 0
        hi = int(hi_s) if hi_s.strip() else len(pool)
        pool = pool[lo:hi]
    if blood_count > 0:
        pool = pool[:blood_count]
    return pool


def _neutralize_native_blood_tls(text: str) -> str:
    """Eliminate cross-CPU races from stripped Blood runtime TLS globals inside flex wrappers."""
    text = _BLOOD_TLS_LOAD_ZERO_RE.sub(r"\1select i1 true, ptr null, ptr null", text)
    text = _BLOOD_TLS_I64_ZERO_RE.sub(r"\1add i64 0, 0", text)
    text = _BLOOD_TLS_STORE_RE.sub("  ; neutralized stripped Blood TLS store", text)
    text = _BLOOD_EXPORT_HOOK_RE.sub("  ; neutralized Blood export enter/leave hook", text)
    text = _BLOOD_DEAD_CS_SAVE_STORE_RE.sub(r"\1store \2", text)
    text = _BLOOD_DEAD_CS_SAVE_LOAD_RE.sub(r"\1load \2", text)
    return text


_FEAR_ICALL_DEF_RE = re.compile(
    r"^define\s+hidden\s+fastcc\s+noundef\s+i64\s+"
    r"@(blood\$fear_out_fear_out\.fear_indirect_call\$[0-9a-f]+)"
    r"\(ptr\s+[^,]+%(\w+),\s*i64\s+(?:noundef\s+)?%(\w+),\s*i64\s+(?:noundef\s+)?%(\w+),"
    r"\s*i64\s+(?:noundef\s+)?%(\w+),\s*i64\s+(?:noundef\s+)?%(\w+),\s*i64\s+(?:noundef\s+)?%(\w+),"
    r"\s*i64\s+(?:noundef\s+)?%\w+,\s*i64\s+(?:noundef\s+)?%\w+\)"
    r"[^\n]*\{.*?\n\}",
    re.MULTILINE | re.DOTALL,
)


_FEAR_ICALL_DECL_RE = re.compile(
    r"^declare\s+hidden\s+fastcc\s+noundef\s+i64\s+"
    r"@(blood\$fear_out_fear_out\.fear_indirect_call\$[0-9a-f]+)"
    r"\(([^)]*)\)[^\n]*$",
    re.MULTILINE,
)


def _rewrite_fear_indirect_call(
    text: str,
    *,
    mem_sz: int = 280,
    sp_off: int | None = None,
    has_last_unknown: bool = True,
    inline_decls: bool = False,
) -> tuple[str, int]:
    """Forward MS-x64 stack args a4..a14 (and inline `fear_indirect_call` decls in v15)."""
    if "fear_indirect_call$" not in text:
        return text, 0
    count = 0
    out = text

    def _build_body(linkage: str, sym: str, mem_p: str, tgt: str, a0: str, a1: str, a2: str, a3: str, eff_sp: int, eff_lu: int | None) -> str:
        extra = " alwaysinline" if linkage == "available_externally" else ""
        null_blk = (
            f"  %lu_p = getelementptr inbounds i8, ptr %{mem_p}, i64 {eff_lu}\n"
            f"  store i64 0, ptr %lu_p, align 8\n"
            f"  ret i64 0\n"
            if eff_lu is not None
            else "  ret i64 0\n"
        )
        return (
            f"define {linkage} fastcc noundef i64 @{sym}(ptr noalias nonnull align 8 dereferenceable({mem_sz}) %{mem_p}, "
            f"i64 noundef %{tgt}, i64 noundef %{a0}, i64 noundef %{a1}, i64 noundef %{a2}, i64 noundef %{a3}, "
            f"i64 noundef %_a4, i64 noundef %_a5){extra} nounwind {{\n"
            f"  %z = icmp eq i64 %{tgt}, 0\n"
            f"  br i1 %z, label %null_tgt, label %call_tgt\n"
            f"null_tgt:\n"
            f"{null_blk}"
            f"call_tgt:\n"
            f"  %sp_p = getelementptr inbounds i8, ptr %{mem_p}, i64 {eff_sp}\n"
            f"  %sp = load i64, ptr %sp_p, align 8\n"
            f"  %r = call i64 @flex_native_call_x64_sp(i64 %{tgt}, i64 %{a0}, i64 %{a1}, i64 %{a2}, i64 %{a3}, i64 %sp)\n"
            f"  ret i64 %r\n"
            f"}}"
        )

    if "define hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_indirect_call$" in out:
        m = _FEAR_ICALL_DEF_RE.search(out)
        if m:
            sym, mem_p, tgt, a0, a1, a2, a3 = m.groups()
            body = m.group(0)
            sp_m = re.search(r"getelementptr inbounds i8, ptr %" + re.escape(mem_p) + r", i64 (\d+)\s*\n\s*%\w+\s*=\s*load i64, ptr %\w+, align 8\s*\n\s*%\w+\s*=\s*icmp eq i64", body)
            eff_sp = sp_off if sp_off is not None else (int(sp_m.group(1)) if sp_m else 136)
            eff_lu: int | None = None
            if has_last_unknown:
                lu_m = re.search(r"getelementptr inbounds i8, ptr %" + re.escape(mem_p) + r", i64 (\d+)\s*\n\s*store i64", body)
                eff_lu = int(lu_m.group(1)) if lu_m else 144
            repl = _build_body("hidden", sym, mem_p, tgt, a0, a1, a2, a3, eff_sp, eff_lu)
            out = out[: m.start()] + repl + out[m.end() :]
            count += 1

    if inline_decls and sp_off is not None and not has_last_unknown:
        def _sub_decl(dm: re.Match[str]) -> str:
            nonlocal count
            count += 1
            return _build_body("available_externally", dm.group(1), "mem", "tgt", "a0", "a1", "a2", "a3", sp_off, None)
        out = _FEAR_ICALL_DECL_RE.sub(_sub_decl, out)

    if count and "declare i64 @flex_native_call_x64_sp(" not in out:
        out = out.replace(
            f'target triple = "{TARGET_TRIPLE}"',
            f'target triple = "{TARGET_TRIPLE}"\ndeclare i64 @flex_native_call_x64_sp(i64, i64, i64, i64, i64, i64) nounwind',
            1,
        )
    return out, count


_GS_LOAD_ASM = {
    "8": ("i8", 'movb %gs:($1), $0', "=q,r,~{memory}"),
    "16": ("i16", 'movw %gs:($1), $0', "=r,r,~{memory}"),
    "32": ("i32", 'movl %gs:($1), $0', "=r,r,~{memory}"),
    "64": ("i64", 'movq %gs:($1), $0', "=r,r,~{memory}"),
}
_GS_STORE_ASM = {
    "8": ("i8", 'movb $1, %gs:($0)', "r,q,~{memory}"),
    "16": ("i16", 'movw $1, %gs:($0)', "r,r,~{memory}"),
    "32": ("i32", 'movl $1, %gs:($0)', "r,r,~{memory}"),
    "64": ("i64", 'movq $1, %gs:($0)', "r,r,~{memory}"),
}
_GS_GEP_RE = re.compile(
    r"^\s*(%\w+)\s*=\s*getelementptr\s+inbounds\s+i8,\s*ptr\s+%arg_0,\s*i64\s+(\d+)\s*\n"
    r"\s*(%\w+)\s*=\s*load\s+i64,\s*ptr\s+\1,\s*align\s+8\s*\n"
    r"\s*store\s+i64\s+\3,\s*ptr\s+(%\w+),\s*align\s+8\s*$",
    re.MULTILINE,
)


def _rewrite_gs_loads(text: str, gs_off: int = 160) -> tuple[str, int]:
    """Rewrite `fear_load_u*`/`fear_store_u*` on `mem.gs_base (+ off)` into indivisible `%gs:` ops.

    Prevents SMP preemption between `rdgsbase` (followed by `memset(Mem, 0, 280)`) and the
    subsequent `gs:[0x188]` `CurrentThread` / KPCR access (which caused BugCheck `0x01`
    `APC_INDEX_MISMATCH` in `KeLeaveCriticalRegion` and `KeLeaveGuardedRegion`).
    """
    if f"i64 {gs_off}" not in text or ("fear_load_u" not in text and "fear_store_u" not in text):
        return text, 0
    total = 0
    out_parts: list[str] = []
    pos = 0
    for m in _IR_DEF_RE.finditer(text):
        out_parts.append(text[pos : m.start()])
        fn = m.group(0)
        pos = m.end()
        if f"i64 {gs_off}" in fn and ("fear_load_u" in fn or "fear_store_u" in fn):
            gs_slots: set[str] = set()
            for gm in _GS_GEP_RE.finditer(fn):
                if int(gm.group(2)) == gs_off:
                    slot = gm.group(4)
                    # Only rewrite when `%slot` is assigned exactly once in this function.
                    if len(re.findall(r"store\s+i64\s+[^,]+,\s*ptr\s+" + re.escape(slot) + r"\b", fn)) == 1:
                        gs_slots.add(slot)
            if gs_slots:
                gs_vals: set[str] = set()
                for sl in gs_slots:
                    for lm in re.finditer(r"^\s*(%\w+)\s*=\s*load\s+i64,\s*ptr\s+" + re.escape(sl) + r",\s*align\s+8\s*$", fn, re.MULTILINE):
                        gs_vals.add(lm.group(1))
                if gs_vals:
                    addr_to_off: dict[str, str] = {}
                    for am in re.finditer(
                        r"^\s*(%\w+)\s*=\s*call\s+fastcc\s+i64\s+@blood\$fear_out_fear_out\.fear_add\$[0-9a-f]+\(i64\s+(%\w+|\d+),\s*i64\s+(%\w+|\d+)\)\s*$",
                        fn,
                        re.MULTILINE,
                    ):
                        if am.group(2) in gs_vals:
                            addr_to_off[am.group(1)] = am.group(3)
                        elif am.group(3) in gs_vals:
                            addr_to_off[am.group(1)] = am.group(2)

                    def _emit_gs_load(lhs: str, bits: str, off_tok: str) -> str:
                        nonlocal total
                        aty, asm_s, cons = _GS_LOAD_ASM[bits]
                        total += 1
                        if bits == "64":
                            return f'  {lhs} = call i64 asm sideeffect "{asm_s}", "{cons}"(i64 {off_tok})'
                        tmp = f"{lhs}_gs{bits}"
                        return (
                            f'  {tmp} = call {aty} asm sideeffect "{asm_s}", "{cons}"(i64 {off_tok})\n'
                            f"  {lhs} = zext {aty} {tmp} to i64"
                        )

                    def _emit_gs_store(lhs: str, bits: str, off_tok: str, val_tok: str) -> str:
                        nonlocal total
                        aty, asm_s, cons = _GS_STORE_ASM[bits]
                        total += 1
                        if bits == "64":
                            return (
                                f'  call void asm sideeffect "{asm_s}", "{cons}"(i64 {off_tok}, i64 {val_tok})\n'
                                f"  {lhs} = add i8 0, 0"
                            )
                        tmp = f"{lhs}_gst{bits}"
                        return (
                            f"  {tmp} = trunc i64 {val_tok} to {aty}\n"
                            f'  call void asm sideeffect "{asm_s}", "{cons}"(i64 {off_tok}, {aty} {tmp})\n'
                            f"  {lhs} = add i8 0, 0"
                        )

                    def _sub_ld(lm: re.Match[str]) -> str:
                        lhs, bits, addr = lm.group(1), lm.group(2), lm.group(3)
                        if addr in addr_to_off:
                            return _emit_gs_load(lhs, bits, addr_to_off[addr])
                        if addr in gs_vals:
                            return _emit_gs_load(lhs, bits, "0")
                        return lm.group(0)

                    def _sub_st(sm: re.Match[str]) -> str:
                        lhs, bits, addr, val_tok = sm.group(1), sm.group(2), sm.group(3), sm.group(4)
                        if addr in addr_to_off:
                            return _emit_gs_store(lhs, bits, addr_to_off[addr], val_tok)
                        if addr in gs_vals:
                            return _emit_gs_store(lhs, bits, "0", val_tok)
                        return sm.group(0)

                    fn = re.sub(
                        r"^\s*(%\w+)\s*=\s*call\s+fastcc\s+i64\s+@blood\$fear_out_fear_out\.fear_load_u(8|16|32|64)\$[0-9a-f]+\(ptr\s+%arg_0,\s*i64\s+(%\w+)\)\s*$",
                        _sub_ld,
                        fn,
                        flags=re.MULTILINE,
                    )
                    fn = re.sub(
                        r"^\s*(%\w+)\s*=\s*call\s+fastcc\s+i8\s+@blood\$fear_out_fear_out\.fear_store_u(8|16|32|64)\$[0-9a-f]+\(ptr\s+%arg_0,\s*i64\s+(%\w+),\s*i64\s+(%\w+|\d+)\)\s*$",
                        _sub_st,
                        fn,
                        flags=re.MULTILINE,
                    )
        out_parts.append(fn)
    out_parts.append(text[pos:])
    return ("".join(out_parts), total) if total else (text, 0)


_FEAR_DISPATCH_DEF_RE = re.compile(
    r"^define\s+(available_externally|internal|hidden)\s+fastcc\s+noundef\s+i64\s+"
    r"@(blood\$fear_out_fear_out\.fear_dispatch\$[0-9a-f]+)"
    r"\(ptr\s+[^,]+%(\w+),\s*i64\s+(?:noundef\s+)?%(\w+),\s*i64\s+(?:noundef\s+)?%(\w+),"
    r"\s*i64\s+(?:noundef\s+)?%(\w+),\s*i64\s+(?:noundef\s+)?%(\w+),\s*i64\s+(?:noundef\s+)?%(\w+),"
    r"\s*i64\s+(?:noundef\s+)?%\w+,\s*i64\s+(?:noundef\s+)?%\w+\)"
    r"[^\n]*\{.*?\n\}",
    re.MULTILINE | re.DOTALL,
)
_FEAR_RECORD_HALT_DEF_RE = re.compile(
    r"^define\s+available_externally\s+fastcc\s+i8\s+"
    r"@(blood\$fear_out_fear_out\.fear_record_halt\$[0-9a-f]+)\([^\n]*\)\s*[^\n]*\{.*?\n\}",
    re.MULTILINE | re.DOTALL,
)
_FLEX_NB_MEMCPY_RE = re.compile(
    r"^\s*call\s+void\s+@llvm\.memcpy\.p0\.p0\.i64\(ptr\s+nonnull\s+align\s+8\s+%slot_\d+,\s*ptr\s+nonnull\s+align\s+8\s+(%areg_\d+),\s*i64\s+\d+,\s*i1\s+false\)\s*$",
    re.MULTILINE,
)


def _rewrite_fear_dispatch(
    text: str,
    sp_off: int = 136,
    lu_off: int | None = 144,
    mem_sz: int = 280,
) -> tuple[str, int]:
    """Short-circuit fear_dispatch directly through flex_native_call_x64_sp.

    In --native-x64 every patched kernel target carries a live E9 hook, so calling
    target_va directly hits Blood flex_nb_* or stock ntoskrnl.exe, forwards a0..a14,
    and lets /OPT:REF dead-strip all 41 fear_dispatch_b* binary-search buckets (~1.1 MB).
    """
    if "define available_externally fastcc noundef i64 @blood$fear_out_fear_out.fear_dispatch$" not in text and "define hidden fastcc noundef i64 @blood$fear_out_fear_out.fear_dispatch$" not in text and "define internal fastcc noundef i64 @blood$fear_out_fear_out.fear_dispatch$" not in text:
        return text, 0
    m = _FEAR_DISPATCH_DEF_RE.search(text)
    if not m:
        return text, 0
    linkage, sym, mem_p, tgt, a0, a1, a2, a3 = m.groups()
    extra_attr = " alwaysinline" if linkage == "available_externally" else ""
    null_blk = (
        f"  %lu_p = getelementptr inbounds i8, ptr %{mem_p}, i64 {lu_off}\n"
        f"  store i64 0, ptr %lu_p, align 8\n"
        f"  ret i64 0\n"
        if lu_off is not None
        else "  ret i64 0\n"
    )
    repl = (
        f"define {linkage} fastcc noundef i64 @{sym}(ptr noalias nonnull align 8 dereferenceable({mem_sz}) %{mem_p}, "
        f"i64 noundef %{tgt}, i64 noundef %{a0}, i64 noundef %{a1}, i64 noundef %{a2}, i64 noundef %{a3}, "
        f"i64 noundef %_a4, i64 noundef %_a5){extra_attr} nounwind {{\n"
        f"  %z = icmp eq i64 %{tgt}, 0\n"
        f"  br i1 %z, label %null_tgt, label %call_tgt\n"
        f"null_tgt:\n"
        f"{null_blk}"
        f"call_tgt:\n"
        f"  %sp_p = getelementptr inbounds i8, ptr %{mem_p}, i64 {sp_off}\n"
        f"  %sp = load i64, ptr %sp_p, align 8\n"
        f"  %r = call i64 @flex_native_call_x64_sp(i64 %{tgt}, i64 %{a0}, i64 %{a1}, i64 %{a2}, i64 %{a3}, i64 %sp)\n"
        f"  ret i64 %r\n"
        f"}}"
    )
    out = text[: m.start()] + repl + text[m.end() :]
    if "declare i64 @flex_native_call_x64_sp(" not in out:
        out = out.replace(
            f'target triple = "{TARGET_TRIPLE}"',
            f'target triple = "{TARGET_TRIPLE}"\ndeclare i64 @flex_native_call_x64_sp(i64, i64, i64, i64, i64, i64) nounwind',
            1,
        )
    return out, 1


def _inline_fear_record_halt(text: str) -> tuple[str, int]:
    """Turn fear_record_halt into an alwaysinline no-op (halted/last_unknown are write-only)."""
    if "fear_record_halt$" not in text:
        return text, 0
    cnt = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal cnt
        cnt += 1
        sym = m.group(1)
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %_m, i64 %_va, ptr %_msg) "
            f"alwaysinline nounwind {{\n  ret i8 0\n}}"
        )

    out = _FEAR_RECORD_HALT_DEF_RE.sub(_repl, text)
    return out, cnt


def _elide_kframe_zero_init(text: str) -> tuple[str, int]:
    """Skip redundant zero-init loops and memcpy of kframe in flex_nb_* wrappers.

    x64 calling conventions do not require zeroed stack frames below SP, and wrappers
    explicitly write outgoing stack args [sp+40..sp+64] when needed.
    """
    if "flex_native_frame_top" not in text or "llvm.memcpy.p0.p0.i64" not in text:
        return text, 0
    total = 0
    out_parts: list[str] = []
    pos = 0
    for m in _IR_DEF_RE.finditer(text):
        out_parts.append(text[pos : m.start()])
        fn = m.group(0)
        pos = m.end()
        if (
            "blood$fear_out_fear_out.flex_nb_" in fn
            and "flex_native_frame_top" in fn
            and "br label %arr_pre_0" in fn
            and "arr_done_0:" in fn
        ):
            mc = _FLEX_NB_MEMCPY_RE.search(fn)
            if mc:
                areg = mc.group(1)
                if f"getelementptr inbounds [" in fn and f", ptr {areg}," in fn:
                    fn = fn[: mc.start()] + fn[mc.end() :]
                    fn = fn.replace("br label %arr_pre_0", "br label %arr_done_0", 1)
                    total += 1
        out_parts.append(fn)
    out_parts.append(text[pos:])
    return ("".join(out_parts), total) if total else (text, 0)


def _drop_align64(text: str) -> tuple[str, int]:
    """Lower Blood-emitted `align 64`, `frame-pointer=non-leaf`, and add `minsize optsize` for size-opt builds."""
    out = text
    cnt = 0
    if " align 64 " in out:
        out, cnt = re.subn(r"^(define\s+[^\n]*?)\s+align\s+64(\s+)", r"\1 align 1\2", out, flags=re.MULTILINE)
    if '"frame-pointer"="non-leaf"' in out:
        out = out.replace('"frame-pointer"="non-leaf"', '"frame-pointer"="none"')
        cnt += 1
    if "attributes #0 = { nounwind " in out and " minsize " not in out:
        out = out.replace("attributes #0 = { nounwind ", "attributes #0 = { minsize optsize nounwind ", 1)
        cnt += 1
    return out, cnt


def _process_native_ll(
    ll: pathlib.Path,
    dst_dir: pathlib.Path,
    *,
    strip_fn_names: bool = False,
    inline_ops: bool = True,
    mem_init_spec: tuple[str, int, list[tuple[int, str]]] | None = None,
) -> tuple[str, str | None, int, int, str]:
    name = ll.name
    if name.endswith("-rt.ll") or "-glue_shard_" in name:
        return ("skip", None, 0, 0, "")
    if name.endswith("-entry.ll"):
        text = ll.read_text(encoding="utf-8", errors="strict")
        out_text, n_consts = bbe.extract_entry_consts_text(
            text, TARGET_TRIPLE, source_name="native_entry_consts", strip_fn_names=strip_fn_names
        )
        if n_consts > 0:
            out_name = f"{ll.stem}_consts.ll"
            out_bytes = out_text.encode("utf-8")
            (dst_dir / out_name).write_bytes(out_bytes)
            return ("entry", out_name, len(out_bytes), 0, hashlib.sha256(out_bytes).hexdigest())
        return ("skip", None, 0, 0, "")
    text = ll.read_text(encoding="utf-8", errors="strict")
    if bbe.is_std_only_shard(ll, text):
        return ("skip", None, 0, 0, "")
    mem_sz = mem_init_spec[1] if mem_init_spec is not None else 280
    is_v15_mem = mem_sz <= 64
    gs_off: int | None = None if is_v15_mem else 160
    sp_off = 0 if is_v15_mem else 136
    xmm_ptr_off = 56
    if mem_init_spec is not None:
        has_arg2 = any(expr == "%arg_2" for _, expr in mem_init_spec[2])
        for off, expr in mem_init_spec[2]:
            if expr == "%arg_0":
                sp_off = off
            elif expr == "%arg_1" and not is_v15_mem:
                gs_off = off
            elif expr == "%arg_1" and is_v15_mem and not has_arg2:
                xmm_ptr_off = off
            elif expr == "%arg_2" and is_v15_mem:
                xmm_ptr_off = off
    xmm0_off = max(0, xmm_ptr_off - 8)
    stripped, tl_c, _ = bbe.strip_ir_text(text, TARGET_TRIPLE)
    stripped = _neutralize_native_blood_tls(stripped)
    if inline_ops:
        stripped, _ = _inline_native_hal_ops(
            stripped,
            legacy_xmm_hi=not is_v15_mem,
            xmm0_off=xmm0_off,
            xmm_ptr_off=xmm_ptr_off,
        )
        stripped, _ = _inline_mem_kernel_init(stripped, mem_init_spec)
    stripped, _ = _inline_fear_record_halt(stripped)
    if gs_off is not None:
        stripped, _ = _rewrite_gs_loads(stripped, gs_off=gs_off)
    stripped, _ = _rewrite_fear_indirect_call(
        stripped,
        mem_sz=mem_sz,
        sp_off=sp_off if is_v15_mem else None,
        has_last_unknown=not is_v15_mem,
        inline_decls=inline_ops and is_v15_mem,
    )
    stripped, _ = _rewrite_fear_dispatch(
        stripped,
        sp_off=sp_off,
        lu_off=None if is_v15_mem else 144,
        mem_sz=mem_sz,
    )
    stripped, _ = _elide_kframe_zero_init(stripped)
    stripped, _ = _drop_align64(stripped)
    stripped, _, _ = _devirtualize_pc_switch(stripped)
    stripped, _ = _mitigate_sm_phi_explosion(stripped)
    out_bytes = stripped.encode("utf-8")
    (dst_dir / name).write_bytes(out_bytes)
    return ("keep", name, len(out_bytes), tl_c, hashlib.sha256(out_bytes).hexdigest())


def _emit_native_blood_shim(kept_ir: list[pathlib.Path], dst_ll: pathlib.Path, workers: int) -> pathlib.Path | None:
    """Emit freestanding LLVM IR shims for referenced `@__blood_drop_t_Str_*` / `@cstr_static$*`."""
    def _scan_one(p: pathlib.Path) -> tuple[set[str], set[str]]:
        txt = p.read_text(encoding="utf-8", errors="ignore")
        ds = set(bbe.DROP_SHIM_RE.findall(txt)) if "__blood_drop_t_Str_" in txt else set()
        cs = set(bbe.CSTR_SHIM_RE.findall(txt)) if "cstr_static$" in txt else set()
        return ds, cs

    drop_syms: set[str] = set()
    cstr_syms: set[str] = set()
    if kept_ir:
        with ThreadPoolExecutor(max_workers=min(workers, len(kept_ir))) as pool:
            for ds, cs in pool.map(_scan_one, kept_ir):
                drop_syms.update(ds)
                cstr_syms.update(cs)
    if not drop_syms and not cstr_syms:
        return None
    lines = [
        "; Auto-generated freestanding Blood drop/cstr shims for native PE payload.dll",
        f'target triple = "{TARGET_TRIPLE}"',
        "",
    ]
    for sym in sorted(drop_syms):
        lines.append(f"define dso_local void @{sym}(ptr %p) nounwind {{ ret void }}")
    for sym in sorted(cstr_syms):
        lines.append(f'define dso_local ptr @"{sym}"(ptr %p, i64 %n) nounwind {{ ret ptr %p }}')
    dst_ll.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dst_ll


def build_payload_dll(
    *,
    flex_native_dir: pathlib.Path | None,
    rt_dir: pathlib.Path,
    extra_c_sources: list[pathlib.Path],
    export_syms: list[str],
    build_dir: pathlib.Path,
    cache_dir: pathlib.Path,
    opt: str,
    flex_opt: str,
    workers: int,
    no_ir_cache: bool = False,
    strip_fn_names: bool = False,
    inline_ops: bool = True,
) -> tuple[pathlib.Path, list[pathlib.Path], list[pathlib.Path]]:
    """Compile flex --native-x64 Blood IR + flex_native_rt.{c,S} into a cached PE32+ payload.dll."""
    t0 = time.perf_counter()
    clang_exe = north_toolchain.require_tool("clang", north_toolchain.find_clang(), "set $CLANG or install LLVM")
    lld_link_exe = north_toolchain.require_tool("lld-link", north_toolchain.find_lld_link(), "set $LLD_LINK or install LLD")
    objdump_exe = north_toolchain.require_tool("llvm-objdump", north_toolchain.find_llvm_objdump(), "set $LLVM_OBJDUMP")
    readobj_exe = north_toolchain.require_tool("llvm-readobj", north_toolchain.find_llvm_readobj(), "set $LLVM_READOBJ")

    cache_dir.mkdir(parents=True, exist_ok=True)
    obj_dir = build_dir / "payload_obj"
    if obj_dir.exists():
        shutil.rmtree(obj_dir)
    obj_dir.mkdir(parents=True, exist_ok=True)

    # 1. Compile freestanding native runtime C/asm units.
    rt_c_files: list[pathlib.Path] = []
    native_rt_c = rt_dir / "flex_native_rt.c"
    if native_rt_c.is_file():
        rt_c_files.append(native_rt_c)
    rt_c_files.extend(p.resolve() for p in extra_c_sources)
    if not rt_c_files:
        raise SystemExit(f"ERROR: flex_native_rt.c not found in {rt_dir} (and no --extra-c provided)")

    hdr_hash = hashlib.sha256()
    for hp in sorted(rt_dir.glob("*.h")):
        hdr_hash.update(hp.name.encode("utf-8"))
        hdr_hash.update(hp.read_bytes())
    hdr_digest = hdr_hash.digest()

    c_flags = [
        str(clang_exe), f"--target={TARGET_TRIPLE}",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-red-zone",
        "-march=x86-64", "-mno-avx", "-mno-sse", "-funwind-tables",
        f"-O{opt}", "-ffunction-sections", "-fdata-sections",
        f"-I{rt_dir}", "-Wall", "-Wextra", "-c",
    ]
    asm_flags = [
        str(clang_exe), f"--target={TARGET_TRIPLE}",
        "-ffreestanding", "-fno-stack-protector", "-mno-red-zone", "-march=x86-64", "-c",
    ]
    rt_jobs = [(c_flags, src, obj_dir / f"rt_{src.stem}.obj", hdr_digest) for src in rt_c_files]
    native_rt_s = rt_dir / "flex_native_rt.S"
    if native_rt_s.is_file():
        rt_jobs.append((asm_flags, native_rt_s, obj_dir / "rt_flex_native_rt_asm.obj", b""))

    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(rt_jobs)))) as pool:
        rt_hits = sum(
            1
            for hit in pool.map(
                lambda j: bbe._compile_cached(j[0], j[1], j[2], cache_dir, extra_hash=j[3]),
                rt_jobs,
            )
            if hit
        )
    rt_objs = [j[2] for j in rt_jobs]

    # 2. Optional Blood `--native-x64` IR emit + strip + parallel compile (cached with blob dedup).
    ir_objs: list[pathlib.Path] = []
    kept_ir: list[pathlib.Path] = []
    if flex_native_dir is not None:
        blood_exe = north_toolchain.require_tool("blood", north_toolchain.find_blood(), "set $BLOOD or install Blood")
        flex_native_dir = flex_native_dir.resolve()
        src_hash = bbe._hash_flex_kernel_dir(flex_native_dir, blood_exe, workers)
        ir_raw_root = cache_dir / "native_ir_raw"
        ir_pe_root = cache_dir / "native_ir_pe"
        ir_raw_root.mkdir(parents=True, exist_ok=True)
        ir_pe_root.mkdir(parents=True, exist_ok=True)
        raw_cache = ir_raw_root / src_hash
        pe_key = hashlib.sha256(
            f"{NATIVE_IR_POSTPASS_VERSION}|{src_hash}|{TARGET_TRIPLE}|strip={int(strip_fn_names)}|inl={int(inline_ops)}".encode("utf-8")
        ).hexdigest()
        pe_cache = ir_pe_root / pe_key
        manifest_path = pe_cache / "manifest.json"

        kept_hashes: dict[pathlib.Path, bytes] = {}
        loaded = None if no_ir_cache else bbe._load_ir_cache_manifest(manifest_path, pe_cache, NATIVE_IR_POSTPASS_VERSION)
        if loaded is not None:
            kept_ir, kept_hashes, _ = loaded
            print(f"[flex-pe-link] native Blood IR cache HIT ({pe_key[:12]}, {len(kept_ir)} shards)")
        else:
            raw_sentinel = ".complete.json"
            if not no_ir_cache and (raw_cache / raw_sentinel).is_file():
                raw_dir = raw_cache
                print(f"[flex-pe-link] raw Blood IR cache HIT ({src_hash[:12]}) — running parallel strip")
            else:
                t_b = time.perf_counter()
                raw_tmp = ir_raw_root / f".{src_hash}.{os.getpid()}.{threading.get_ident()}.tmp"
                if raw_tmp.exists():
                    shutil.rmtree(raw_tmp)
                raw_tmp.mkdir(parents=True, exist_ok=True)
                blood_db = build_dir / "blood_db_native"
                blood_db.mkdir(parents=True, exist_ok=True)
                env = os.environ.copy()
                env["BLOOD_CPU"] = "generic"
                print(f"[flex-pe-link] blood build fear_out.main ({flex_native_dir}) --emit ir --release --target {TARGET_TRIPLE}")
                bbe.run(
                    [
                        str(blood_exe), "build", "fear_out.main",
                        "--target", TARGET_TRIPLE, "--emit", "ir", "--release",
                        "--db", str(blood_db), "-o", str(raw_tmp),
                    ],
                    cwd=flex_native_dir,
                    env=env,
                )
                print(f"  blood build done in {(time.perf_counter() - t_b)*1000:.0f} ms")
                (raw_tmp / raw_sentinel).write_text(
                    json.dumps({"src_hash": src_hash, "ll_count": len(list(raw_tmp.glob("*.ll")))}),
                    encoding="utf-8",
                )
                raw_dir = bbe._publish_dir_atomic(raw_tmp, raw_cache, raw_sentinel)

            t_p = time.perf_counter()
            ll_files = sorted(raw_dir.glob("*.ll"))
            mem_init_spec: tuple[str, int, list[tuple[int, str]]] | None = None
            if inline_ops:
                for ll in ll_files:
                    if "-shard_" in ll.name:
                        txt_scan = ll.read_text(encoding="utf-8", errors="ignore")
                        if "Mem.kernel_init$" in txt_scan:
                            mem_init_spec = _extract_mem_kernel_init_spec(txt_scan)
                            if mem_init_spec is not None:
                                break
            pe_tmp = ir_pe_root / f".{pe_key}.{os.getpid()}.{threading.get_ident()}.tmp"
            if pe_tmp.exists():
                shutil.rmtree(pe_tmp)
            pe_tmp.mkdir(parents=True, exist_ok=True)
            with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ll_files)))) as pool:
                post_res = list(
                    pool.map(
                        lambda ll: _process_native_ll(
                            ll, pe_tmp, strip_fn_names=strip_fn_names,
                            inline_ops=inline_ops, mem_init_spec=mem_init_spec,
                        ),
                        ll_files,
                    )
                )

            man_ents: list[dict[str, object]] = []
            tl_tot = 0
            for status, out_name, out_sz, tl_c, sha_hex in post_res:
                tl_tot += tl_c
                if status != "skip":
                    assert out_name is not None
                    bbe._dedup_cache_file(pe_tmp / out_name, sha_hex, cache_dir)
                    man_ents.append({"name": out_name, "size": out_sz, "sha256": sha_hex})
            (pe_tmp / "manifest.json").write_text(
                json.dumps({"version": NATIVE_IR_POSTPASS_VERSION, "src_hash": src_hash, "tl_stripped": tl_tot, "kept_files": man_ents}),
                encoding="utf-8",
            )
            pub_pe = bbe._publish_dir_atomic(pe_tmp, pe_cache, "manifest.json")
            for it in man_ents:
                p = pub_pe / str(it["name"])
                kept_ir.append(p)
                kept_hashes[p] = bytes.fromhex(str(it["sha256"]))
            print(f"  parallel strip done in {(time.perf_counter() - t_p)*1000:.0f} ms ({len(kept_ir)} shards, tl_stripped={tl_tot})")

        ir_cflags = [
            str(clang_exe), f"--target={TARGET_TRIPLE}",
            "-ffreestanding", "-fno-stack-protector", "-mno-red-zone",
            "-march=x86-64", "-mno-avx", "-mno-sse", "-mno-sse2",
            "-fno-vectorize", "-fno-slp-vectorize",
            "-funwind-tables", f"-O{flex_opt}",
            *(["-mllvm", "-inlinehint-threshold=0"] if flex_opt == "z" else []),
            "-ffunction-sections", "-fdata-sections",
            "-Wno-override-module", "-c",
        ]
        ir_jobs = [(ll, obj_dir / f"nb_{ll.stem}.obj", kept_hashes.get(ll)) for ll in kept_ir]
        sched_jobs = sorted(ir_jobs, key=lambda j: j[0].stat().st_size, reverse=True)
        t_cc = time.perf_counter()
        with ThreadPoolExecutor(max_workers=min(workers, max(1, len(sched_jobs)))) as pool:
            ir_hits = sum(
                1
                for hit in pool.map(
                    lambda j: bbe._compile_cached(ir_cflags, j[0], j[1], cache_dir, src_sha256=j[2]),
                    sched_jobs,
                )
                if hit
            )
        ir_objs = [j[1] for j in ir_jobs]
        shim_ll = _emit_native_blood_shim(kept_ir, build_dir / "native_blood_shim.ll", workers=workers)
        if shim_ll is not None:
            shim_obj = obj_dir / "nb_native_blood_shim.obj"
            bbe._compile_cached(ir_cflags, shim_ll, shim_obj, cache_dir)
            ir_objs.append(shim_obj)
        print(
            f"[flex-pe-link] compiled {len(ir_objs)} Blood IR shards{' (+drop_shim)' if shim_ll else ''} "
            f"in {(time.perf_counter()-t_cc)*1000:.0f} ms (hits={ir_hits}/{len(ir_jobs)}, rt_hits={rt_hits}/{len(rt_objs)})"
        )

    # 3. Verify zero TLS across kept IR shards and runtime objects.
    ir_tls_hits = bbe.verify_ir_zero_tls(kept_ir, workers=workers)
    if ir_tls_hits:
        raise SystemExit("VERIFY FAILED: forbidden thread_local/addrspace(256) in native Blood IR:\n  " + "\n  ".join(ir_tls_hits[:10]))
    rt_tls_hits = bbe.scan_objs_for_gs58(objdump_exe, rt_objs)
    if rt_tls_hits:
        raise SystemExit("VERIFY FAILED: forbidden gs:0x58 in flex_native_rt objects:\n  " + "\n  ".join(rt_tls_hits[:10]))

    # 4. Content-hash cache `payload.dll` so bisection across `--blood-range` skips re-linking.
    all_objs = rt_objs + ir_objs
    uniq_exports = sorted(set(export_syms))
    def_lines = ["LIBRARY flex_blood_payload", "EXPORTS"]
    def_lines.extend(f"  {rt_sym} DATA" for rt_sym in REQUIRED_RT_EXPORTS)
    def_lines.extend(f"  {sym}" for sym in uniq_exports if sym not in REQUIRED_RT_EXPORTS)
    def_text = "\n".join(def_lines) + "\n"

    ph = hashlib.sha256()
    ph.update(f"{PAYLOAD_CACHE_VERSION}|{lld_link_exe}|".encode("utf-8"))
    ph.update(def_text.encode("utf-8"))
    ph.update(b"\0OBJS\0")
    for o in all_objs:
        ph.update(o.name.encode("utf-8") + b":")
        ph.update(hashlib.sha256(o.read_bytes()).digest())
    pay_digest = ph.hexdigest()

    pay_cache_dir = cache_dir / "payload_dll_cache"
    pay_cache_dir.mkdir(parents=True, exist_ok=True)
    cached_dll = pay_cache_dir / f"{pay_digest}.dll"
    payload_dll = build_dir / "payload.dll"

    if cached_dll.is_file():
        bbe._link_or_copy(cached_dll, payload_dll)
        print(f"[flex-pe-link] payload.dll cache HIT ({pay_digest[:12]}, {payload_dll.stat().st_size:,} B) in {(time.perf_counter()-t0)*1000:.0f} ms")
        return payload_dll, rt_objs, kept_ir

    def_path = build_dir / "payload.def"
    def_path.write_text(def_text, encoding="utf-8")
    rsp_path = build_dir / "payload_objs.rsp"
    rsp_path.write_text("\n".join(f'"{o}"' if " " in str(o) else str(o) for o in all_objs) + "\n", encoding="utf-8")

    # Note: /align:0x200000 is mandatory for Win11 26100 MiInitNucleus (0x1A / 0x303030C),
    # which requires every RWX transition (.text -> .rdata -> .data) to start on a 2 MiB VA boundary.
    t_lnk = time.perf_counter()
    bbe.run([
        str(lld_link_exe),
        "/dll", "/driver", "/noentry", "/nodefaultlib",
        "/subsystem:native", "/machine:x64", "/fixed:no",
        "/dynamicbase", "/highentropyva", "/nxcompat",
        "/base:0x140000000",
        "/align:0x200000",
        "/filealign:0x200",
        "/merge:.xdata=.rdata",
        "/opt:ref", "/opt:icf",
        f"/def:{def_path}",
        f"/out:{payload_dll}",
        f"@{rsp_path}",
    ])
    imp_out = bbe.run([str(readobj_exe), "--coff-imports", str(payload_dll)]).stdout
    if "Import {" in imp_out:
        raise SystemExit(f"ERROR: unexpected PE DLL imports in freestanding payload.dll:\n{imp_out}")

    tmp_dll = pay_cache_dir / f".{pay_digest}.{os.getpid()}.{threading.get_ident()}.tmp"
    shutil.copyfile(payload_dll, tmp_dll)
    tmp_dll.replace(cached_dll)
    print(f"[flex-pe-link] linked payload.dll ({payload_dll.stat().st_size:,} B, {len(uniq_exports)} exports) in {(time.perf_counter()-t_lnk)*1000:.0f} ms")
    return payload_dll, rt_objs, kept_ir


def _adjust_unwind_info_rvas(
    sec_buffers: list[tuple[SectionInfo, bytearray]],
    unwind_old_rva: int,
    delta_rva: int,
    visited: set[int],
) -> None:
    """Shift any exception handler RVA or chained RUNTIME_FUNCTION inside UNWIND_INFO by +delta_rva."""
    if unwind_old_rva in visited:
        return
    visited.add(unwind_old_rva)
    target_buf: bytearray | None = None
    off = 0
    for sec, buf in sec_buffers:
        if sec.va <= unwind_old_rva < sec.va + len(buf):
            target_buf = buf
            off = unwind_old_rva - sec.va
            break
    if target_buf is None or off + 4 > len(target_buf):
        return
    flags = (target_buf[off] >> 3) & 0x1F
    code_cnt = target_buf[off + 2]
    codes_end = off + 4 + ((code_cnt + 1) & ~1) * 2
    if flags & 0x4:  # UNW_FLAG_CHAININFO
        if codes_end + 12 <= len(target_buf):
            cb, ce, cu = struct.unpack_from("<III", target_buf, codes_end)
            struct.pack_into("<III", target_buf, codes_end, cb + delta_rva, ce + delta_rva, cu + delta_rva)
            _adjust_unwind_info_rvas(sec_buffers, cu, delta_rva, visited)
    elif flags & 0x3:  # UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER
        if codes_end + 4 <= len(target_buf):
            handler_rva = struct.unpack_from("<I", target_buf, codes_end)[0]
            if handler_rva != 0:
                struct.pack_into("<I", target_buf, codes_end, handler_rva + delta_rva)


def _map_payload_sec_name(name: str, used: set[str]) -> str:
    preferred = {
        ".text": ".btext",
        ".rdata": ".brdata",
        ".data": ".bdata",
        ".xdata": ".bxdata",
        ".bss": ".bbss",
        ".pdata": ".bpdsrc",
    }.get(name, ".b" + name.lstrip(".")[:6])
    return _unique_sec_name(used, preferred, "num")


def _emit_ltcg_thunk(thunk_rva: int, target_rva: int, *, preserve_rax: bool = False) -> bytes:
    """Emit an 86-byte (88-byte with preserve_rax=True) inline MS-x64 -> /LTCG-safe thunk."""
    if preserve_rax:
        head = b"\x50" + _PUSH_VOLATILE_BASE + b"\x48\x83\xEC\x40" + _COPY_STACK_ARGS_A4_A7
        tail_regs = b"\x48\x83\xC4\x40" + _POP_VOLATILE_BASE + b"\x58\xC3"
    else:
        head = _PUSH_VOLATILE_BASE + b"\x48\x83\xEC\x48" + _COPY_STACK_ARGS_A4_A7
        tail_regs = b"\x48\x83\xC4\x48" + _POP_VOLATILE_BASE + b"\xC3"
    rel32 = _check_rel32(thunk_rva + len(head), target_rva, ".bthnk call")
    return head + b"\xE8" + struct.pack("<i", rel32) + tail_regs


def _emit_compact_common_trampoline(common_rva: int, anchor_rva: int, *, preserve_rax: bool = False) -> bytes:
    """Emit shared 103-byte (108-byte with preserve_rax) dispatcher for compact `.bthnk` stubs.

    Expects entry RSP = 16n with `[rsp] = sign_extend(target_rva - anchor_rva)` and
    `[rsp+8] = caller_retaddr`, preserving all volatile GPRs and forwarding stack args a4..a7.
    Note: preserve_rax must allocate 0x48 (not 0x38!) so `[rsp+0x38]` (forwarded a7) stays
    strictly below saved R11 at `[rsp+0x48]` (`entry_rsp - 0x40`).
    """
    if preserve_rax:
        head = b"\x50" + _PUSH_VOLATILE_BASE + b"\x48\x83\xEC\x48" + _COPY_STACK_ARGS_A4_A7_PRAX88
        tail = b"\x48\x83\xC4\x48" + _POP_VOLATILE_BASE + b"\x58\x48\x83\xC4\x08\xC3"
        # movsxd r11, dword ptr [rsp + 0x80] (disp32; 0x80 overflows signed disp8)
        movsxd = b"\x4C\x63\x9C\x24\x80\x00\x00\x00"
    else:
        head = _PUSH_VOLATILE_BASE + b"\x48\x83\xEC\x40" + _COPY_STACK_ARGS_A4_A7
        tail = b"\x48\x83\xC4\x40" + _POP_VOLATILE_BASE + b"\x48\x83\xC4\x08\xC3"
        # movsxd r11, dword ptr [rsp + 0x70]
        movsxd = b"\x4C\x63\x5C\x24\x70"
    lea_rva = common_rva + len(head) + len(movsxd)
    disp32 = anchor_rva - (lea_rva + 7)
    if not (-0x80000000 <= disp32 <= 0x7FFFFFFF):
        raise SystemExit(f"ERROR: compact .bthnk anchor disp32 out of range: 0x{lea_rva:x} -> 0x{anchor_rva:x}")
    dispatch = movsxd + b"\x4C\x8D\x15" + struct.pack("<i", disp32) + b"\x4D\x01\xD3\x41\xFF\xD3"
    return head + dispatch + tail


def _emit_compact_thunk_stub(stub_rva: int, target_rva: int, anchor_rva: int, common_rva: int) -> bytes:
    """Emit a 10-byte stub: `push imm32 (target - anchor); jmp common`."""
    delta32 = target_rva - anchor_rva
    if not (-0x80000000 <= delta32 <= 0x7FFFFFFF):
        raise SystemExit(f"ERROR: compact .bthnk target delta out of ±2 GiB range: 0x{anchor_rva:x} -> 0x{target_rva:x}")
    rel32 = _check_rel32(stub_rva + 5, common_rva, "compact .bthnk jmp")
    return b"\x68" + struct.pack("<i", delta32) + b"\xE9" + struct.pack("<i", rel32)


def _unwind_code(code_off: int, op: int, info: int) -> int:
    return (code_off & 0xFF) | (((info << 4) | (op & 0xF)) << 8)


def _pack_unwind_info(prolog_size: int, codes: list[int]) -> bytes:
    padded = list(codes)
    if len(padded) & 1:
        padded.append(0)
    return bytes([1, prolog_size, len(codes), 0]) + struct.pack(f"<{len(padded)}H", *padded)


def _build_bmeta_payload(
    *,
    patched_total: int,
    pay_exports: dict[str, int],
    delta_rva: int,
    rva_btext: int,
    btext_size: int,
    rva_first_blood_fn: int,
    rva_ki_init_boot_structs: int,
    bthnk_mode: str,
) -> bytes:
    """Build `.bmeta` (`NBLD` v1 header + shared `.bthnk` UNWIND_INFO v1 records)."""
    size = BMETA_COMPACT_SIZE if bthnk_mode == "compact" else BMETA_INLINE_SIZE
    payload = bytearray(size)
    struct.pack_into(
        "<IIIIIIIIIII",
        payload,
        0,
        NBLD_META_MAGIC,
        NBLD_META_VERSION,
        patched_total,
        pay_exports["g_flex_image_base"] + delta_rva,
        pay_exports["g_flex_native_trap_count"] + delta_rva,
        pay_exports["g_flex_native_last_trap_kind"] + delta_rva,
        pay_exports["g_flex_native_p0_hooks"] + delta_rva,
        rva_btext,
        btext_size,
        rva_first_blood_fn,
        rva_ki_init_boot_structs,
    )
    # Inline UNWIND_INFO records (offsets +64, +84 preserved for backward compatibility).
    uw_inline_no_rax = _pack_unwind_info(14, [
        _unwind_code(14, 2, 8),  # ALLOC_SMALL 0x48
        _unwind_code(10, 0, 11), _unwind_code(8, 0, 10), _unwind_code(6, 0, 9),
        _unwind_code(4, 0, 8), _unwind_code(2, 0, 2), _unwind_code(1, 0, 1),
    ])
    uw_inline_prax = _pack_unwind_info(15, [
        _unwind_code(15, 2, 7),  # ALLOC_SMALL 0x40
        _unwind_code(11, 0, 11), _unwind_code(9, 0, 10), _unwind_code(7, 0, 9),
        _unwind_code(5, 0, 8), _unwind_code(3, 0, 2), _unwind_code(2, 0, 1),
        _unwind_code(1, 0, 0),
    ])
    payload[BMETA_INLINE_NO_RAX_OFF : BMETA_INLINE_NO_RAX_OFF + len(uw_inline_no_rax)] = uw_inline_no_rax
    payload[BMETA_INLINE_PRAX_OFF : BMETA_INLINE_PRAX_OFF + len(uw_inline_prax)] = uw_inline_prax

    if bthnk_mode == "compact":
        uw_stub = _pack_unwind_info(5, [_unwind_code(5, 2, 0)])  # ALLOC_SMALL 0x08 after push imm32
        uw_common_no_rax = _pack_unwind_info(14, [
            _unwind_code(14, 2, 7),  # ALLOC_SMALL 0x40
            _unwind_code(10, 0, 11), _unwind_code(8, 0, 10), _unwind_code(6, 0, 9),
            _unwind_code(4, 0, 8), _unwind_code(2, 0, 2), _unwind_code(1, 0, 1),
            _unwind_code(0, 2, 0),   # ALLOC_SMALL 0x08 (delta pushed by stub)
        ])
        uw_common_prax = _pack_unwind_info(15, [
            _unwind_code(15, 2, 8),  # ALLOC_SMALL 0x48
            _unwind_code(11, 0, 11), _unwind_code(9, 0, 10), _unwind_code(7, 0, 9),
            _unwind_code(5, 0, 8), _unwind_code(3, 0, 2), _unwind_code(2, 0, 1),
            _unwind_code(1, 0, 0),
            _unwind_code(0, 2, 0),   # ALLOC_SMALL 0x08 (delta pushed by stub)
        ])
        payload[BMETA_COMPACT_STUB_OFF : BMETA_COMPACT_STUB_OFF + len(uw_stub)] = uw_stub
        payload[BMETA_COMPACT_NO_RAX_OFF : BMETA_COMPACT_NO_RAX_OFF + len(uw_common_no_rax)] = uw_common_no_rax
        payload[BMETA_COMPACT_PRAX_OFF : BMETA_COMPACT_PRAX_OFF + len(uw_common_prax)] = uw_common_prax
    return bytes(payload)


def _plan_bthnk_stubs(
    ltcg_patches: list[tuple[int, int, int, bool]],
    ltcg_preserve_rax_rvas: set[int] | None,
    *,
    icf_thunks: bool,
) -> tuple[list[tuple[int, bool]], list[int], int]:
    """Deduplicate identical `(target_new_rva, preserve_rax)` `.bthnk` stubs (ICF)."""
    rax_set = ltcg_preserve_rax_rvas or set()
    unique_stubs: list[tuple[int, bool]] = []
    stub_index_by_key: dict[tuple[int, bool], int] = {}
    patch_stub_map: list[int] = []
    folded = 0
    for _foff, ent_rva, target_new_rva, ent_prax in ltcg_patches:
        key = (target_new_rva, bool(ent_prax) or (ent_rva in rax_set))
        if icf_thunks and key in stub_index_by_key:
            patch_stub_map.append(stub_index_by_key[key])
            folded += 1
        else:
            idx = len(unique_stubs)
            unique_stubs.append(key)
            stub_index_by_key[key] = idx
            patch_stub_map.append(idx)
    return unique_stubs, patch_stub_map, folded


def _estimate_bthnk_size(unique_stubs: list[tuple[int, bool]], bthnk_mode: str) -> int:
    if bthnk_mode == "compact":
        return (
            BTHNK_COMPACT_COMMON_NO_RAX_SIZE
            + BTHNK_COMPACT_COMMON_PRAX_SIZE
            + len(unique_stubs) * BTHNK_COMPACT_STUB_SIZE
        )
    return sum(BTHNK_INLINE_PRAX_SIZE if use_prax else BTHNK_INLINE_NO_RAX_SIZE for _, use_prax in unique_stubs)


def _emit_bthnk_bytes(
    bthnk_rva: int,
    unique_stubs: list[tuple[int, bool]],
    *,
    bthnk_mode: str,
    bmeta_rva: int,
) -> tuple[bytes, list[int], list[tuple[int, int, int]]]:
    """Emit `.bthnk` bytes, returning `(raw_bytes, stub_rvas, pdata_entries)`."""
    buf = bytearray()
    stub_rvas: list[int] = []
    pdata: list[tuple[int, int, int]] = []
    if bthnk_mode == "compact":
        common_no_rax_rva = bthnk_rva
        common_no_rax = _emit_compact_common_trampoline(common_no_rax_rva, bthnk_rva, preserve_rax=False)
        common_prax_rva = common_no_rax_rva + len(common_no_rax)
        common_prax = _emit_compact_common_trampoline(common_prax_rva, bthnk_rva, preserve_rax=True)
        buf.extend(common_no_rax)
        buf.extend(common_prax)
        pdata.append((common_no_rax_rva, common_no_rax_rva + len(common_no_rax), bmeta_rva + BMETA_COMPACT_NO_RAX_OFF))
        pdata.append((common_prax_rva, common_prax_rva + len(common_prax), bmeta_rva + BMETA_COMPACT_PRAX_OFF))
        uw_stub_rva = bmeta_rva + BMETA_COMPACT_STUB_OFF
        for target_new_rva, use_prax in unique_stubs:
            srva = bthnk_rva + len(buf)
            stub = _emit_compact_thunk_stub(
                srva, target_new_rva, bthnk_rva, common_prax_rva if use_prax else common_no_rax_rva
            )
            buf.extend(stub)
            stub_rvas.append(srva)
            pdata.append((srva, srva + len(stub), uw_stub_rva))
    else:
        uw_no_rax_rva = bmeta_rva + BMETA_INLINE_NO_RAX_OFF
        uw_prax_rva = bmeta_rva + BMETA_INLINE_PRAX_OFF
        for target_new_rva, use_prax in unique_stubs:
            srva = bthnk_rva + len(buf)
            stub = _emit_ltcg_thunk(srva, target_new_rva, preserve_rax=use_prax)
            buf.extend(stub)
            stub_rvas.append(srva)
            pdata.append((srva, srva + len(stub), uw_prax_rva if use_prax else uw_no_rax_rva))
    return bytes(buf), stub_rvas, pdata


def _rebase_payload_relocs(
    pay_sec_bufs: list[tuple[SectionInfo, bytearray]],
    pay_relocs: list[tuple[int, int]],
    pay_exports: dict[str, int],
    pay_base: int,
    nt_base: int,
    first_pay_rva: int,
    delta_rva: int,
) -> list[tuple[int, int]]:
    """Rebase payload relocations and guarantee `g_flex_image_base` has a DIR64 entry at `nt_base`."""
    def _find_buf(old_rva: int, width: int) -> tuple[bytearray, int] | None:
        for s, buf in pay_sec_bufs:
            if s.va <= old_rva and (old_rva - s.va) + width <= len(buf):
                return buf, old_rva - s.va
        return None

    g_base_pay_rva = pay_exports["g_flex_image_base"]
    shifted: list[tuple[int, int]] = []
    saw_g_base = False
    for rel_rva, rtype in pay_relocs:
        loc = _find_buf(rel_rva, 8 if rtype == 10 else 4)
        if loc is None:
            continue
        buf, off = loc
        new_rel_rva = rel_rva + delta_rva
        if rtype == 10:  # IMAGE_REL_BASED_DIR64
            val = struct.unpack_from("<Q", buf, off)[0]
            target_old_rva = val - pay_base
            shift = 0 if (rel_rva == g_base_pay_rva or target_old_rva < first_pay_rva) else delta_rva
            struct.pack_into("<Q", buf, off, (nt_base + target_old_rva + shift) & 0xFFFFFFFFFFFFFFFF)
            shifted.append((new_rel_rva, 10))
            if rel_rva == g_base_pay_rva:
                saw_g_base = True
        elif rtype == 3:  # IMAGE_REL_BASED_HIGHLOW
            val32 = struct.unpack_from("<I", buf, off)[0]
            target_old_rva = val32 - (pay_base & 0xFFFFFFFF)
            shift = 0 if target_old_rva < first_pay_rva else delta_rva
            struct.pack_into("<I", buf, off, (nt_base + target_old_rva + shift) & 0xFFFFFFFF)
            shifted.append((new_rel_rva, 3))
        else:
            raise SystemExit(f"ERROR: unsupported payload relocation type {rtype} at RVA 0x{rel_rva:x}")

    gb_loc = _find_buf(g_base_pay_rva, 8)
    if gb_loc is None:
        raise SystemExit(f"ERROR: g_flex_image_base (RVA 0x{g_base_pay_rva:x}) is not backed by raw data in payload.dll")
    struct.pack_into("<Q", gb_loc[0], gb_loc[1], nt_base)
    if not saw_g_base:
        shifted.append((g_base_pay_rva + delta_rva, 10))
    return shifted


def _build_merged_pdata(
    orig_pdata: list[tuple[int, int, int]],
    pay_pdata: list[tuple[int, int, int]],
    pay_sec_bufs: list[tuple[SectionInfo, bytearray]],
    first_pay_rva: int,
    delta_rva: int,
) -> tuple[list[tuple[int, int, int]], list[tuple[int, int, int]]]:
    """Shift payload UNWIND_INFO chains/handlers and merge with stock `.pdata`."""
    shifted: list[tuple[int, int, int]] = []
    visited: set[int] = set()
    for b, e, u in pay_pdata:
        if b < first_pay_rva or e <= b:
            continue
        _adjust_unwind_info_rvas(pay_sec_bufs, u, delta_rva, visited)
        shifted.append((b + delta_rva, e + delta_rva, u + delta_rva))
    merged = sorted(orig_pdata + shifted, key=lambda x: (x[0], x[1]))
    prev_begin = -1
    for b, e, _u in merged:
        if b < prev_begin or e <= b:
            raise SystemExit(f"ERROR: invalid/unsorted .pdata entry begin=0x{b:x} end=0x{e:x} (prev=0x{prev_begin:x})")
        prev_begin = b
    return merged, shifted


def _serialize_pdata(entries: list[tuple[int, int, int]]) -> bytearray:
    buf = bytearray()
    prev_begin = -1
    for b, e, u in sorted(entries, key=lambda x: (x[0], x[1])):
        if b < prev_begin or e <= b:
            raise SystemExit(f"ERROR: invalid/unsorted .pdata entry begin=0x{b:x} end=0x{e:x} (prev=0x{prev_begin:x})")
        prev_begin = b
        buf += struct.pack("<III", b, e, u)
    return buf


def _build_short_export_slots(out: bytearray, nt_pe: dict) -> dict[str, tuple[int, int]]:
    exp_rva, _ = _data_dir(nt_pe, DATA_DIR_EXPORT)
    if exp_rva == 0:
        return {}
    exp_off = rva_to_off(nt_pe["secs"], exp_rva, len(out))
    if exp_off is None:
        return {}
    num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from("<IIIII", out, exp_off + 20)
    funcs_off = rva_to_off(nt_pe["secs"], funcs_rva, len(out))
    names_off = rva_to_off(nt_pe["secs"], names_rva, len(out))
    ords_off = rva_to_off(nt_pe["secs"], ords_rva, len(out))
    if funcs_off is None or names_off is None or ords_off is None:
        return {}
    slots: dict[str, tuple[int, int]] = {}
    for i in range(num_names):
        nrva = struct.unpack_from("<I", out, names_off + i * 4)[0]
        ord_idx = struct.unpack_from("<H", out, ords_off + i * 2)[0]
        if ord_idx >= num_funcs:
            continue
        noff = rva_to_off(nt_pe["secs"], nrva, len(out))
        if noff is not None:
            end = out.find(b"\x00", noff)
            if end != -1:
                slots[out[noff:end].decode("ascii", errors="ignore")] = (funcs_off + ord_idx * 4, ord_idx)
    return slots


def _patch_manifest_trampolines(
    out: bytearray,
    nt_pe: dict,
    selected_entries: list[ManifestEntry],
    pay_exports: dict[str, int],
    delta_rva: int,
    orig_reloc_bytes: set[int],
    orig_dvrt_bytes: set[int],
    *,
    export_redirect_short: bool,
    ltcg_preserve_regs: bool,
) -> tuple[int, int, int, int, list[tuple[int, int, int, bool]]]:
    nt_exports_map = _build_short_export_slots(out, nt_pe) if export_redirect_short else {}
    patched_count = 0
    short_redirect_count = 0
    rva_first_blood_fn = 0
    rva_ki_init_boot_structs = 0
    patched_rvas: set[int] = set()
    ltcg_patches: list[tuple[int, int, int, bool]] = []

    for ent in selected_entries:
        sym = ent.native_sym if ent.native_sym in pay_exports else ent.export_sym
        if not sym or sym not in pay_exports:
            raise SystemExit(
                f"ERROR: selected manifest symbol not found in payload.dll: "
                f"{ent.native_sym or ent.export_sym} (rva=0x{ent.rva:x})"
            )
        target_new_rva = pay_exports[sym] + delta_rva
        if rva_first_blood_fn == 0:
            rva_first_blood_fn = target_new_rva
        if "KiInitializeBootStructures" in (ent.name, ent.export_sym.removeprefix("flex_nt_"), ent.native_sym.removeprefix("flex_nt_")):
            rva_ki_init_boot_structs = ent.rva

        if ent.size >= 5:
            if ent.rva in patched_rvas:
                continue
            foff = rva_to_off(nt_pe["secs"], ent.rva, len(out))
            if foff is None or foff + 5 > len(out):
                raise SystemExit(f"ERROR: manifest RVA 0x{ent.rva:x} ({ent.name}) does not map to raw bytes in ntoskrnl.exe")
            for b_rva in range(ent.rva, ent.rva + 5):
                if b_rva in orig_reloc_bytes:
                    raise SystemExit(f"ERROR: original .reloc entry overlaps 5-byte trampoline at RVA 0x{ent.rva:x} ({ent.name})")
                if b_rva in orig_dvrt_bytes:
                    raise SystemExit(f"ERROR: Win11 DVRT entry overlaps 5-byte trampoline at RVA 0x{ent.rva:x} ({ent.name})")
            if ltcg_preserve_regs:
                ltcg_patches.append((foff, ent.rva, target_new_rva, bool(ent.preserve_rax)))
            else:
                rel32 = _check_rel32(ent.rva, target_new_rva, "E9")
                out[foff : foff + 5] = b"\xE9" + struct.pack("<i", rel32)
            patched_rvas.add(ent.rva)
            patched_count += 1
        elif export_redirect_short and ent.name in nt_exports_map:
            slot_off, _ = nt_exports_map[ent.name]
            struct.pack_into("<I", out, slot_off, target_new_rva)
            short_redirect_count += 1

    if rva_ki_init_boot_structs == 0 and "flex_nt_KiInitializeBootStructures" in pay_exports:
        rva_ki_init_boot_structs = pay_exports["flex_nt_KiInitializeBootStructures"] + delta_rva
    return patched_count, short_redirect_count, rva_first_blood_fn, rva_ki_init_boot_structs, ltcg_patches


def _compute_bpdata_and_bmeta_rvas(
    pay_sec_bufs: list[tuple[SectionInfo, bytearray]],
    first_pay_rva: int,
    delta_rva: int,
    sec_align: int,
    bpdata_byte_len: int,
) -> tuple[int, int]:
    """Compute exact `.bpdata` and `.bmeta` RVAs before emitting `.bthnk` when packing in `.btext`'s gap."""
    cur_rva = first_pay_rva + delta_rva
    for s, buf in pay_sec_bufs:
        new_va = s.va + delta_rva
        vsz = max(s.vsize, len(buf))
        cur_rva = align_up(max(cur_rva, new_va) + vsz, sec_align)
    bpdata_rva = align_up(cur_rva, LARGE_PAGE_ALIGN)
    bmeta_rva = align_up(bpdata_rva + bpdata_byte_len, sec_align)
    return bpdata_rva, bmeta_rva


def _write_ctxe_sentinel(
    out: bytearray,
    bpdata_fpos: int,
    bpdata_rva: int,
    bpdata_byte_len: int,
    final_size_of_image: int,
    stock_dd3_sum: int,
) -> None:
    sent_off = bpdata_fpos + bpdata_byte_len - 12
    prefix_u32_cnt = (bpdata_byte_len - 12) // 4
    cur_dd3_sum = (bpdata_rva + sum(struct.unpack_from(f"<{prefix_u32_cnt}I", out, bpdata_fpos))) & 0xFFFFFFFF
    sent_begin = final_size_of_image - 4
    sent_end = sent_begin + (2 if ((stock_dd3_sum - cur_dd3_sum - sent_begin - (sent_begin + 1)) & 1) else 1)
    sent_unwind = (stock_dd3_sum - cur_dd3_sum - sent_begin - sent_end) & 0xFFFFFFFF
    struct.pack_into("<III", out, sent_off, sent_begin, sent_end, sent_unwind)
    chk_dd3_sum = (bpdata_rva + sum(struct.unpack_from(f"<{bpdata_byte_len // 4}I", out, bpdata_fpos))) & 0xFFFFFFFF
    if chk_dd3_sum != stock_dd3_sum or (sent_unwind & 1) != 0 or not (sent_begin < sent_end <= final_size_of_image):
        raise SystemExit(
            f"ERROR: CTXE DD[3] sentinel mismatch: got=0x{chk_dd3_sum:x} expected=0x{stock_dd3_sum:x} "
            f"(begin=0x{sent_begin:x} end=0x{sent_end:x} unwind=0x{sent_unwind:x})"
        )


def _nop_win11_ctxe_check(out: bytearray, nt_pe: dict) -> None:
    ctxe_jne_foff = rva_to_off(nt_pe["secs"], WIN11_26100_CTXE_JNE_RVA, len(out))
    if ctxe_jne_foff is None or bytes(out[ctxe_jne_foff : ctxe_jne_foff + 6]) != WIN11_26100_CTXE_JNE_BYTES:
        got_hex = (
            bytes(out[ctxe_jne_foff : ctxe_jne_foff + 6]).hex()
            if ctxe_jne_foff is not None
            else "unmapped"
        )
        raise SystemExit(
            f"ERROR: --bpdata-option2 expected Win11 26100 CTXE jne {WIN11_26100_CTXE_JNE_BYTES.hex()} at "
            f"RVA 0x{WIN11_26100_CTXE_JNE_RVA:x} (foff={ctxe_jne_foff}), got {got_hex}"
        )
    out[ctxe_jne_foff : ctxe_jne_foff + 6] = b"\x90" * 6


def _compute_size_report(new_sec_hdrs: list[SectionInfo], file_align: int) -> tuple[int, int, int]:
    """Return `(appended_raw_bytes, appended_file_pad_bytes, virtual_gap_bytes)`."""
    appended_raw = 0
    file_pad = 0
    virt_gap = 0
    for s in new_sec_hdrs:
        if s.rsize > 0:
            appended_raw += s.rsize
            file_pad += max(0, align_up(s.vsize, file_align) - s.vsize) if s.rsize >= s.vsize else 0
        elif s.chars & IMAGE_SCN_CNT_UNINITIALIZED_DATA:
            virt_gap += s.vsize
    return appended_raw, file_pad, virt_gap


def merge_pe_dropin(
    *,
    base_ntoskrnl: pathlib.Path,
    payload_dll: pathlib.Path,
    selected_entries: list[ManifestEntry],
    out_path: pathlib.Path,
    export_redirect_short: bool = False,
    clear_guard_cf: bool = True,
    keep_orig_pdata: bool = False,
    bpdata_option2: bool = False,
    ltcg_preserve_regs: bool = False,
    ltcg_preserve_rax_rvas: set[int] | None = None,
    bthnk_mode: str = "inline",
    icf_thunks: bool = True,
    pack_bthnk: bool = True,
) -> dict:
    """Merge relocatable payload.dll into base ntoskrnl.exe, patch E9 trampolines,
    merge/sort .bpdata and .breloc, write .bmeta, update headers, and recompute CheckSum."""
    if bthnk_mode not in VALID_BTHNK_MODES:
        raise SystemExit(f"ERROR: invalid --bthnk-mode {bthnk_mode!r} (expected one of {VALID_BTHNK_MODES})")
    if bpdata_option2 and keep_orig_pdata:
        raise SystemExit("ERROR: --bpdata-option2 cannot be combined with --keep-orig-pdata")

    t0 = time.perf_counter()
    nt_raw = base_ntoskrnl.read_bytes()
    nt_pe = parse_pe(nt_raw)
    pay_raw = payload_dll.read_bytes()
    pay_pe = parse_pe(pay_raw)

    sec_align = nt_pe["sec_align"]
    file_align = nt_pe["file_align"]
    nt_base = nt_pe["image_base"]
    pay_base = pay_pe["image_base"]

    # 1. Strip trailing Authenticode signature cleanly at end of last raw section.
    orig_raw_end = align_up(max((s.rptr + s.rsize for s in nt_pe["secs"]), default=nt_pe["size_hdrs"]), file_align)
    out = bytearray(nt_raw[:orig_raw_end])
    if len(out) < orig_raw_end:
        out.extend(b"\x00" * (orig_raw_end - len(out)))

    orig_end_rva = align_up(max(s.va + max(s.vsize, s.rsize) for s in nt_pe["secs"]), sec_align)
    pay_start_rva = align_up(orig_end_rva, LARGE_PAGE_ALIGN)

    # 2. Extract payload exports, relocs, pdata, and kept sections.
    pay_exports = parse_pe_exports(pay_raw, pay_pe)
    for req in REQUIRED_RT_EXPORTS:
        if req not in pay_exports:
            raise SystemExit(f"ERROR: payload.dll missing required runtime export: {req}")
    pay_relocs = parse_pe_relocs(pay_raw, pay_pe)
    pay_pdata = parse_pe_pdata(pay_raw, pay_pe)

    kept_pay_secs: list[SectionInfo] = list(pay_pe["secs"])
    while kept_pay_secs and kept_pay_secs[-1].name in PAYLOAD_DROP_TRAILING_SECTIONS:
        kept_pay_secs.pop()
    if not kept_pay_secs:
        raise SystemExit("ERROR: payload.dll contains no code/data sections")

    first_pay_rva = kept_pay_secs[0].va
    delta_rva = pay_start_rva - first_pay_rva
    if (pay_start_rva % LARGE_PAGE_ALIGN) != 0:
        raise SystemExit(f"ERROR: pay_start_rva 0x{pay_start_rva:x} not aligned to 2 MiB")
    if (delta_rva % sec_align) != 0:
        raise SystemExit(f"ERROR: delta_rva 0x{delta_rva:x} not aligned to sec_align 0x{sec_align:x}")
    if len({s.chars & RWX_MASK for s in kept_pay_secs}) > 1 and (delta_rva % LARGE_PAGE_ALIGN) != 0:
        raise SystemExit(f"ERROR: delta_rva 0x{delta_rva:x} not aligned to 2 MiB for multi-RWX payload")

    pay_sec_bufs: list[tuple[SectionInfo, bytearray]] = []
    for s in kept_pay_secs:
        raw_slice = pay_raw[s.rptr : s.rptr + s.rsize] if s.rsize > 0 else b""
        buf = bytearray(align_up(len(raw_slice), file_align))
        buf[: len(raw_slice)] = raw_slice
        pay_sec_bufs.append((s, buf))

    # 3. Rebase payload relocations and build merged `.pdata`.
    shifted_pay_relocs = _rebase_payload_relocs(
        pay_sec_bufs, pay_relocs, pay_exports, pay_base, nt_base, first_pay_rva, delta_rva
    )
    orig_pdata = parse_pe_pdata(nt_raw, nt_pe)
    merged_pdata, shifted_pay_pdata = _build_merged_pdata(
        orig_pdata, pay_pdata, pay_sec_bufs, first_pay_rva, delta_rva
    )

    stock_dd3_sum: int | None = None
    orig_dd3_rva, orig_dd3_sz = _data_dir(nt_pe, DATA_DIR_EXCEPTION)
    if orig_dd3_rva != 0 and orig_dd3_sz >= 4 and (orig_dd3_sz % 4) == 0:
        orig_dd3_off = rva_to_off(nt_pe["secs"], orig_dd3_rva, len(nt_raw))
        if orig_dd3_off is not None and orig_dd3_off + orig_dd3_sz <= len(nt_raw):
            stock_dd3_sum = (orig_dd3_rva + sum(struct.unpack_from(f"<{orig_dd3_sz // 4}I", nt_raw, orig_dd3_off))) & 0xFFFFFFFF

    # 4. Compute reloc/DVRT protection sets and patch selected entrypoints.
    orig_relocs = parse_pe_relocs(nt_raw, nt_pe)
    orig_reloc_bytes: set[int] = set()
    for rva, rt in orig_relocs:
        orig_reloc_bytes.update(range(rva, rva + (8 if rt == 10 else 4)))
    orig_dvrt_bytes = parse_pe_dvrt_bytes(nt_raw, nt_pe)

    orig_dvrt_sec: int | None = None
    orig_dvrt_off: int | None = None
    cleared_reloc_rvas: set[int] = set()
    lc_rva, _ = _data_dir(nt_pe, DATA_DIR_LOAD_CONFIG)
    if lc_rva != 0:
        lc_off = rva_to_off(nt_pe["secs"], lc_rva, len(out))
        if lc_off is not None:
            if lc_off + 0xE6 <= len(nt_raw):
                orig_dvrt_off = struct.unpack_from("<I", nt_raw, lc_off + 0xE0)[0]
                orig_dvrt_sec = struct.unpack_from("<H", nt_raw, lc_off + 0xE4)[0]
            if clear_guard_cf and lc_off + 0x94 <= len(out):
                cleared_reloc_rvas.add(lc_rva + 0x80)
    orig_relocs_kept = [(r, t) for (r, t) in orig_relocs if r not in cleared_reloc_rvas]
    stripped_guard_relocs = len(orig_relocs) - len(orig_relocs_kept)

    patched_count, short_redirect_count, rva_first_blood_fn, rva_ki_init_boot_structs, ltcg_patches = (
        _patch_manifest_trampolines(
            out,
            nt_pe,
            selected_entries,
            pay_exports,
            delta_rva,
            orig_reloc_bytes,
            orig_dvrt_bytes,
            export_redirect_short=export_redirect_short,
            ltcg_preserve_regs=ltcg_preserve_regs,
        )
    )

    # 5. Plan `.bthnk` stubs (with ICF dedup) and reserve exact `.bpdata` size.
    want_bthnk = ltcg_preserve_regs and bool(ltcg_patches)
    unique_stubs: list[tuple[int, bool]] = []
    patch_stub_map: list[int] = []
    folded_stubs = 0
    if want_bthnk:
        unique_stubs, patch_stub_map, folded_stubs = _plan_bthnk_stubs(
            ltcg_patches, ltcg_preserve_rax_rvas, icf_thunks=icf_thunks
        )
    bthnk_est_size = _estimate_bthnk_size(unique_stubs, bthnk_mode) if want_bthnk else 0
    bthnk_pdata_count = (
        len(unique_stubs) + (2 if bthnk_mode == "compact" else 0)
        if want_bthnk
        else 0
    )
    reserve_ctxe_sentinel = (not keep_orig_pdata) and (not bpdata_option2) and (stock_dd3_sum is not None)
    bpdata_byte_len = (len(merged_pdata) + bthnk_pdata_count + (1 if reserve_ctxe_sentinel else 0)) * 12

    bpdata_rva_est, bmeta_rva_est = _compute_bpdata_and_bmeta_rvas(
        pay_sec_bufs, first_pay_rva, delta_rva, sec_align, bpdata_byte_len
    )

    # 6. Append Pad5 + payload sections (optionally packing `.bthnk` into `.btext`'s RX tail gap!).
    used_names = {s.name for s in nt_pe["secs"]}
    new_sec_hdrs: list[SectionInfo] = []
    rva_btext = 0
    btext_size = 0
    extra_code_bytes = 0
    extra_idata_bytes = 0
    cur_rva = orig_end_rva
    bthnk_emitted = False
    bthnk_packed_in_gap = False
    bthnk_bytes_len = 0
    bthnk_pdata_entries: list[tuple[int, int, int]] = []
    bthnk_chars = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_NOT_PAGED

    if pay_start_rva > cur_rva:
        last_orig = nt_pe["secs"][-1]
        _append_pad_section(
            new_sec_hdrs,
            used_names,
            cur_rva,
            pay_start_rva - cur_rva,
            (last_orig.chars & (RWX_MASK | IMAGE_SCN_MEM_DISCARDABLE)) | IMAGE_SCN_CNT_UNINITIALIZED_DATA,
            "Pad5",
            numeric_suffix=True,
        )
        cur_rva = pay_start_rva

    for idx, (s, buf) in enumerate(pay_sec_bufs):
        sec_name = _map_payload_sec_name(s.name, used_names)
        new_va = s.va + delta_rva
        if new_va < cur_rva:
            raise SystemExit(f"ERROR: overlapping payload section {s.name}: 0x{new_va:x} < 0x{cur_rva:x}")
        if new_va > cur_rva:
            _append_pad_section(
                new_sec_hdrs,
                used_names,
                cur_rva,
                new_va - cur_rva,
                (new_sec_hdrs[-1].chars & RWX_NOT_PAGED_MASK) | IMAGE_SCN_CNT_UNINITIALIZED_DATA,
                f"BPad{len(new_sec_hdrs)}",
            )
            cur_rva = new_va
        fpos = _append_zero_pad(out, file_align)
        raw_sz = len(buf)
        out.extend(buf)
        vsz = max(s.vsize, raw_sz)
        chars = (s.chars & ~IMAGE_SCN_MEM_DISCARDABLE) | IMAGE_SCN_MEM_NOT_PAGED
        if sec_name == ".btext":
            rva_btext = new_va
            btext_size = vsz
        if chars & IMAGE_SCN_CNT_CODE:
            extra_code_bytes += align_up(vsz, sec_align)
        elif chars & IMAGE_SCN_CNT_INITIALIZED_DATA:
            extra_idata_bytes += align_up(vsz, sec_align)
        new_sec_hdrs.append(SectionInfo(name=sec_name, vsize=vsz, va=new_va, rsize=raw_sz, rptr=fpos, chars=chars))
        cur_rva = align_up(new_va + vsz, sec_align)

        # Pack `.bthnk` (RX) directly into `.btext`'s trailing RX alignment gap when it fits!
        if want_bthnk and pack_bthnk and not bthnk_emitted and sec_name == ".btext":
            next_va = (pay_sec_bufs[idx + 1][0].va + delta_rva) if (idx + 1 < len(pay_sec_bufs)) else bpdata_rva_est
            if (chars & RWX_MASK) == (bthnk_chars & RWX_MASK) and align_up(cur_rva + bthnk_est_size, sec_align) <= next_va:
                bthnk_rva = cur_rva
                bthnk_raw, stub_rvas, bthnk_pdata_entries = _emit_bthnk_bytes(
                    bthnk_rva, unique_stubs, bthnk_mode=bthnk_mode, bmeta_rva=bmeta_rva_est
                )
                for (foff, ent_rva, _tgt, _prax), sidx in zip(ltcg_patches, patch_stub_map):
                    srva = stub_rvas[sidx]
                    rel32 = _check_rel32(ent_rva, srva, "E9 -> .bthnk")
                    out[foff : foff + 5] = b"\xE9" + struct.pack("<i", rel32)
                bt_fpos = _append_zero_pad(out, file_align)
                bt_padded = bytearray(align_up(len(bthnk_raw), file_align))
                bt_padded[: len(bthnk_raw)] = bthnk_raw
                out.extend(bt_padded)
                new_sec_hdrs.append(
                    SectionInfo(
                        name=".bthnk",
                        vsize=len(bthnk_raw),
                        va=bthnk_rva,
                        rsize=len(bt_padded),
                        rptr=bt_fpos,
                        chars=bthnk_chars,
                    )
                )
                extra_code_bytes += align_up(len(bthnk_raw), sec_align)
                cur_rva = align_up(bthnk_rva + len(bthnk_raw), sec_align)
                bthnk_bytes_len = len(bthnk_raw)
                bthnk_emitted = True
                bthnk_packed_in_gap = True

    # 7. Append `.bpdata` (aligned to 2 MiB boundary) and `.bmeta`.
    bpdata_rva = align_up(cur_rva, LARGE_PAGE_ALIGN)
    if bpdata_rva > cur_rva:
        _append_pad_section(
            new_sec_hdrs,
            used_names,
            cur_rva,
            bpdata_rva - cur_rva,
            (new_sec_hdrs[-1].chars & RWX_NOT_PAGED_MASK) | IMAGE_SCN_CNT_UNINITIALIZED_DATA,
            f"BPad{len(new_sec_hdrs)}",
        )
        cur_rva = bpdata_rva
    bpdata_fpos = _append_zero_pad(out, file_align)
    bpdata_padded = bytearray(align_up(bpdata_byte_len, file_align))
    out.extend(bpdata_padded)
    new_sec_hdrs.append(
        SectionInfo(
            name=".bpdata",
            vsize=bpdata_byte_len,
            va=bpdata_rva,
            rsize=len(bpdata_padded),
            rptr=bpdata_fpos,
            chars=IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_NOT_PAGED,
        )
    )
    extra_idata_bytes += align_up(bpdata_byte_len, sec_align)
    cur_rva = align_up(bpdata_rva + bpdata_byte_len, sec_align)

    bmeta_rva = cur_rva
    bmeta_payload = _build_bmeta_payload(
        patched_total=patched_count + short_redirect_count,
        pay_exports=pay_exports,
        delta_rva=delta_rva,
        rva_btext=rva_btext,
        btext_size=btext_size,
        rva_first_blood_fn=rva_first_blood_fn,
        rva_ki_init_boot_structs=rva_ki_init_boot_structs,
        bthnk_mode=bthnk_mode if want_bthnk else "inline",
    )
    bmeta_fpos = _append_zero_pad(out, file_align)
    bmeta_padded = bytearray(align_up(len(bmeta_payload), file_align))
    bmeta_padded[: len(bmeta_payload)] = bmeta_payload
    out.extend(bmeta_padded)
    new_sec_hdrs.append(
        SectionInfo(
            name=".bmeta",
            vsize=len(bmeta_payload),
            va=bmeta_rva,
            rsize=len(bmeta_padded),
            rptr=bmeta_fpos,
            chars=IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_NOT_PAGED,
        )
    )
    extra_idata_bytes += align_up(len(bmeta_payload), sec_align)
    cur_rva = align_up(bmeta_rva + len(bmeta_payload), sec_align)

    # Fallback: emit `.bthnk` at a fresh 2 MiB RX boundary after `.bmeta` if it didn't fit in `.btext`'s gap.
    if want_bthnk and not bthnk_emitted:
        bthnk_rva = align_up(cur_rva, LARGE_PAGE_ALIGN)
        if bthnk_rva > cur_rva:
            _append_pad_section(
                new_sec_hdrs,
                used_names,
                cur_rva,
                bthnk_rva - cur_rva,
                (new_sec_hdrs[-1].chars & RWX_NOT_PAGED_MASK) | IMAGE_SCN_CNT_UNINITIALIZED_DATA,
                "BPadT",
            )
            cur_rva = bthnk_rva
        bthnk_raw, stub_rvas, bthnk_pdata_entries = _emit_bthnk_bytes(
            bthnk_rva, unique_stubs, bthnk_mode=bthnk_mode, bmeta_rva=bmeta_rva
        )
        for (foff, ent_rva, _tgt, _prax), sidx in zip(ltcg_patches, patch_stub_map):
            srva = stub_rvas[sidx]
            rel32 = _check_rel32(ent_rva, srva, "E9 -> .bthnk")
            out[foff : foff + 5] = b"\xE9" + struct.pack("<i", rel32)
        bt_fpos = _append_zero_pad(out, file_align)
        bt_padded = bytearray(align_up(len(bthnk_raw), file_align))
        bt_padded[: len(bthnk_raw)] = bthnk_raw
        out.extend(bt_padded)
        new_sec_hdrs.append(
            SectionInfo(
                name=".bthnk",
                vsize=len(bthnk_raw),
                va=bthnk_rva,
                rsize=len(bt_padded),
                rptr=bt_fpos,
                chars=bthnk_chars,
            )
        )
        extra_code_bytes += align_up(len(bthnk_raw), sec_align)
        cur_rva = align_up(bthnk_rva + len(bthnk_raw), sec_align)
        bthnk_bytes_len = len(bthnk_raw)
        breloc_aligned = align_up(cur_rva, LARGE_PAGE_ALIGN)
        if breloc_aligned > cur_rva:
            _append_pad_section(
                new_sec_hdrs,
                used_names,
                cur_rva,
                breloc_aligned - cur_rva,
                (bthnk_chars & RWX_NOT_PAGED_MASK) | IMAGE_SCN_CNT_UNINITIALIZED_DATA,
                "BPadR",
            )
            cur_rva = breloc_aligned
    elif bthnk_packed_in_gap and bmeta_rva != bmeta_rva_est:
        raise SystemExit(f"ERROR: internal .bmeta RVA drift (0x{bmeta_rva:x} != 0x{bmeta_rva_est:x})")

    # Write sorted `.bpdata` entries now that all `.bthnk` RVAs are finalized.
    final_bpdata_entries = merged_pdata + bthnk_pdata_entries
    bpdata_serialized = _serialize_pdata(final_bpdata_entries)
    expected_prefix_bytes = bpdata_byte_len - (12 if reserve_ctxe_sentinel else 0)
    if len(bpdata_serialized) != expected_prefix_bytes:
        raise SystemExit(
            f"ERROR: .bpdata size mismatch ({len(bpdata_serialized)} != {expected_prefix_bytes})"
        )
    out[bpdata_fpos : bpdata_fpos + len(bpdata_serialized)] = bpdata_serialized

    # 8. Append `.breloc` (last section, R | DISCARDABLE — satisfies MiInitNucleus rule 3!).
    merged_reloc_bytes = encode_pe_relocs(orig_relocs_kept + shifted_pay_relocs)
    breloc_rva = cur_rva
    breloc_fpos = _append_zero_pad(out, file_align)
    breloc_padded = bytearray(align_up(len(merged_reloc_bytes), file_align))
    breloc_padded[: len(merged_reloc_bytes)] = merged_reloc_bytes
    out.extend(breloc_padded)
    new_sec_hdrs.append(
        SectionInfo(
            name=".breloc",
            vsize=len(merged_reloc_bytes),
            va=breloc_rva,
            rsize=len(breloc_padded),
            rptr=breloc_fpos,
            chars=IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_DISCARDABLE,
        )
    )
    extra_idata_bytes += align_up(len(merged_reloc_bytes), sec_align)
    final_size_of_image = align_up(breloc_rva + len(merged_reloc_bytes), sec_align)

    if reserve_ctxe_sentinel and stock_dd3_sum is not None:
        _write_ctxe_sentinel(out, bpdata_fpos, bpdata_rva, bpdata_byte_len, final_size_of_image, stock_dd3_sum)
    if bpdata_option2:
        _nop_win11_ctxe_check(out, nt_pe)

    # 9. Update PE headers and recompute exact CheckSum.
    total_nsec = nt_pe["nsec"] + len(new_sec_hdrs)
    sec_end_off = nt_pe["sec_tbl"] + total_nsec * 40
    if sec_end_off > nt_pe["size_hdrs"]:
        raise SystemExit(
            f"ERROR: not enough header space for {total_nsec} sections ({sec_end_off} > SizeOfHeaders {nt_pe['size_hdrs']})"
        )
    struct.pack_into("<H", out, nt_pe["e_lfanew"] + 6, total_nsec)
    for idx, sh in enumerate(new_sec_hdrs):
        off = nt_pe["sec_tbl"] + (nt_pe["nsec"] + idx) * 40
        struct.pack_into(
            "<8sIIIIIIHHI",
            out,
            off,
            sh.name.encode("ascii")[:8].ljust(8, b"\x00"),
            sh.vsize, sh.va, sh.rsize, sh.rptr, 0, 0, 0, 0, sh.chars,
        )

    opt = nt_pe["opt"]
    struct.pack_into("<I", out, opt + 4, (nt_pe["size_code"] + extra_code_bytes) & 0xFFFFFFFF)
    struct.pack_into("<I", out, opt + 8, (nt_pe["size_idata"] + extra_idata_bytes) & 0xFFFFFFFF)
    struct.pack_into("<I", out, opt + 56, final_size_of_image)
    if not keep_orig_pdata:
        struct.pack_into("<II", out, opt + 112 + DATA_DIR_EXCEPTION * 8, bpdata_rva, bpdata_byte_len)
    struct.pack_into("<II", out, opt + 112 + DATA_DIR_SECURITY * 8, 0, 0)
    struct.pack_into("<II", out, opt + 112 + DATA_DIR_BASERELOC * 8, breloc_rva, len(merged_reloc_bytes))

    if clear_guard_cf:
        new_dll_chars = nt_pe["dll_chars"] & ~(IMAGE_DLLCHARACTERISTICS_GUARD_CF | IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY)
        struct.pack_into("<H", out, opt + 70, new_dll_chars)
        if lc_rva != 0:
            lc_off = rva_to_off(nt_pe["secs"], lc_rva, len(out))
            if lc_off is not None and lc_off + 0x94 <= len(out):
                struct.pack_into("<QQ", out, lc_off + 0x80, 0, 0)
                old_gf = struct.unpack_from("<I", out, lc_off + 0x90)[0]
                struct.pack_into("<I", out, lc_off + 0x90, old_gf & ~GUARD_CF_CLEAR_MASK)

    new_csum = pe_checksum(out, opt + 64)
    struct.pack_into("<I", out, opt + 64, new_csum)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out)

    appended_raw, appended_file_pad, virt_gap = _compute_size_report(new_sec_hdrs, file_align)
    return {
        "out_bytes": len(out),
        "orig_raw_bytes": orig_raw_end,
        "appended_raw_bytes": appended_raw,
        "appended_file_pad_bytes": appended_file_pad,
        "virtual_gap_bytes": virt_gap,
        "size_of_image": final_size_of_image,
        "checksum": new_csum,
        "total_sections": total_nsec,
        "patched_e9": patched_count,
        "short_redirects": short_redirect_count,
        "orig_pdata": len(orig_pdata),
        "blood_pdata": len(shifted_pay_pdata),
        "bthnk_mode": bthnk_mode if want_bthnk else "none",
        "bthnk_bytes": bthnk_bytes_len,
        "bthnk_unique_stubs": len(unique_stubs),
        "bthnk_folded_stubs": folded_stubs,
        "bthnk_packed_in_btext_gap": bthnk_packed_in_gap,
        "orig_relocs": len(orig_relocs_kept),
        "stripped_guard_relocs": stripped_guard_relocs,
        "blood_relocs": len(shifted_pay_relocs),
        "orig_dvrt_sec": orig_dvrt_sec,
        "orig_dvrt_off": orig_dvrt_off,
        "g_flex_image_base_rva": pay_exports["g_flex_image_base"] + delta_rva,
        "btext_rva": rva_btext,
        "btext_size": btext_size,
        "bmeta_rva": bmeta_rva,
        "bpdata_rva": bpdata_rva,
        "breloc_rva": breloc_rva,
        "merge_ms": (time.perf_counter() - t0) * 1000.0,
    }


def validate_dropin_pe(out_path: pathlib.Path, info: dict, base_ntoskrnl: pathlib.Path | None = None) -> None:
    """Validate emitted ntoskrnl_blood.exe with llvm-readobj + full MiInitNucleus invariants."""
    readobj = north_toolchain.require_tool("llvm-readobj", north_toolchain.find_llvm_readobj(), "set $LLVM_READOBJ")
    raw = out_path.read_bytes()
    pe = parse_pe(raw)
    calc_csum = pe_checksum(raw, pe["opt"] + 64)
    if calc_csum != pe["checksum"]:
        raise SystemExit(f"VALIDATE FAILED: CheckSum mismatch header=0x{pe['checksum']:08x} computed=0x{calc_csum:08x}")

    ro = bbe.run([
        str(readobj), "--file-headers", "--sections", "--coff-exports", "--coff-imports", "--coff-basereloc", str(out_path)
    ]).stdout
    for needle, desc in (
        ("IMAGE_FILE_MACHINE_AMD64", "AMD64 machine"),
        ("IMAGE_SUBSYSTEM_NATIVE", "NATIVE subsystem"),
        ("Magic: 0x20B", "PE32+ magic"),
        ("Name: .btext", ".btext section"),
        ("Name: .bpdata", ".bpdata section"),
        ("Name: .bmeta", ".bmeta section"),
        ("Name: .breloc", ".breloc section"),
    ):
        if needle not in ro:
            raise SystemExit(f"VALIDATE FAILED: missing {desc} ({needle}) in llvm-readobj output")

    import_dlls = {
        m.group(1).strip().lower()
        for m in re.finditer(r"^\s*Name:\s+([^\s]+\.(?:dll|sys))\s*$", ro, re.MULTILINE | re.IGNORECASE)
    }
    if base_ntoskrnl is not None and base_ntoskrnl.is_file():
        base_imp_out = bbe.run([str(readobj), "--coff-imports", str(base_ntoskrnl)]).stdout
        orig_dlls = {
            m.group(1).strip().lower()
            for m in re.finditer(r"^\s*Name:\s+([^\s]+\.(?:dll|sys))\s*$", base_imp_out, re.MULTILINE | re.IGNORECASE)
        }
        missing_dlls = sorted(orig_dlls - import_dlls)
        if missing_dlls:
            raise SystemExit(f"VALIDATE FAILED: missing original kernel import DLL(s): {missing_dlls}")
    else:
        for dll in ("pshed.dll", "bootvid.dll", "kdcom.dll", "ci.dll"):
            if dll not in import_dlls:
                raise SystemExit(f"VALIDATE FAILED: missing original kernel import {dll}")

    export_cnt = ro.count("Export {")
    if export_cnt < 3300:
        raise SystemExit(f"VALIDATE FAILED: expected >= 3300 exports, found {export_cnt}")

    if _data_dir(pe, DATA_DIR_SECURITY) != (0, 0):
        raise SystemExit(f"VALIDATE FAILED: DD[4] SECURITY not zeroed: {_data_dir(pe, DATA_DIR_SECURITY)}")
    if pe["sec_tbl"] + pe["nsec"] * 40 > pe["size_hdrs"]:
        raise SystemExit("VALIDATE FAILED: section table exceeds SizeOfHeaders")

    # Verify section bounds, non-paged attributes, and Win11 26100 MiInitNucleus rules (0x303030C/D).
    hot_names = {".btext", ".brdata", ".bxdata", ".bdata", ".bpdata", ".bmeta", ".bthnk"}
    prev_va = 0
    expected_va = pe["secs"][0].va
    prev_rwx = pe["secs"][0].chars & RWX_MASK
    saw_disc_in_2m = False
    for s in pe["secs"]:
        if s.va <= prev_va or (s.va % pe["sec_align"]) != 0:
            raise SystemExit(f"VALIDATE FAILED: non-monotonic/unaligned section {s.name} VA=0x{s.va:x}")
        if s.va + s.vsize > pe["size_img"]:
            raise SystemExit(f"VALIDATE FAILED: section {s.name} exceeds SizeOfImage")
        if s.rsize > 0 and ((s.rptr % pe["file_align"]) != 0 or (s.rsize % pe["file_align"]) != 0 or s.rptr + s.rsize > len(raw)):
            raise SystemExit(f"VALIDATE FAILED: section {s.name} raw bounds/alignment invalid")
        if s.name in hot_names and (s.chars & IMAGE_SCN_MEM_NOT_PAGED) == 0:
            raise SystemExit(f"VALIDATE FAILED: hot appended section {s.name} missing IMAGE_SCN_MEM_NOT_PAGED")
        if s.va != expected_va:
            raise SystemExit(f"VALIDATE FAILED: VA gap/overlap at {s.name}: VA=0x{s.va:x} expected=0x{expected_va:x}")
        span = max(s.vsize, s.rsize)
        if span == 0:
            raise SystemExit(f"VALIDATE FAILED: zero-span section {s.name}")
        rwx = s.chars & RWX_MASK
        if rwx != prev_rwx:
            if (s.va & 0x1FFFFF) != 0:
                raise SystemExit(
                    f"VALIDATE FAILED: MiInitNucleus 0x303030C at {s.name}: RWX 0x{prev_rwx:x}->0x{rwx:x} at VA 0x{s.va:x}"
                )
            prev_rwx = rwx
            saw_disc_in_2m = False
        elif (s.va & 0x1FFFFF) == 0:
            saw_disc_in_2m = False
        if s.chars & IMAGE_SCN_MEM_DISCARDABLE:
            saw_disc_in_2m = True
        elif saw_disc_in_2m:
            raise SystemExit(
                f"VALIDATE FAILED: MiInitNucleus 0x303030D at {s.name}: non-discardable after discardable at VA 0x{s.va:x}"
            )
        prev_va = s.va
        expected_va = align_up(s.va + span, pe["sec_align"])

    relocs = parse_pe_relocs(raw, pe)
    gb_rva = info["g_flex_image_base_rva"]
    if (gb_rva, 10) not in set(relocs):
        raise SystemExit(f"VALIDATE FAILED: missing DIR64 relocation for g_flex_image_base at RVA 0x{gb_rva:x}")

    lc_rva, _ = _data_dir(pe, DATA_DIR_LOAD_CONFIG)
    if lc_rva != 0:
        lc_off = rva_to_off(pe["secs"], lc_rva, len(raw))
        if lc_off is not None and lc_off + 0x94 <= len(raw):
            if struct.unpack_from("<Q", raw, lc_off + 0x80)[0] == 0 and any(r == lc_rva + 0x80 for r, _ in relocs):
                raise SystemExit(f"VALIDATE FAILED: dangling reloc on zeroed GuardCFFunctionTable at RVA 0x{lc_rva + 0x80:x}")
        if lc_off is not None and lc_off + 0xE6 <= len(raw):
            dvrt_off = struct.unpack_from("<I", raw, lc_off + 0xE0)[0]
            dvrt_sec = struct.unpack_from("<H", raw, lc_off + 0xE4)[0]
            exp_dvrt_sec = info.get("orig_dvrt_sec")
            exp_dvrt_off = info.get("orig_dvrt_off")
            if base_ntoskrnl is not None and base_ntoskrnl.is_file():
                b_raw = base_ntoskrnl.read_bytes()
                b_pe = parse_pe(b_raw)
                b_lc_rva, _ = _data_dir(b_pe, DATA_DIR_LOAD_CONFIG)
                if b_lc_rva != 0:
                    b_lc_off = rva_to_off(b_pe["secs"], b_lc_rva, len(b_raw))
                    if b_lc_off is not None and b_lc_off + 0xE6 <= len(b_raw):
                        exp_dvrt_off = struct.unpack_from("<I", b_raw, b_lc_off + 0xE0)[0]
                        exp_dvrt_sec = struct.unpack_from("<H", b_raw, b_lc_off + 0xE4)[0]
            if exp_dvrt_sec is not None and (dvrt_sec != exp_dvrt_sec or dvrt_off != exp_dvrt_off):
                raise SystemExit(
                    f"VALIDATE FAILED: DVRT pointer altered (sec={dvrt_sec} expected {exp_dvrt_sec}, "
                    f"off=0x{dvrt_off:x} expected 0x{exp_dvrt_off:x})"
                )

    pdata = parse_pe_pdata(raw, pe)
    for i in range(1, len(pdata)):
        if pdata[i][0] < pdata[i - 1][0] or pdata[i][0] < pdata[i - 1][1]:
            raise SystemExit(
                f"VALIDATE FAILED: unsorted/overlapping .pdata at index {i}: "
                f"0x{pdata[i][0]:x} vs prev 0x{pdata[i - 1][0]:x}..0x{pdata[i - 1][1]:x}"
            )

    bthnk_msg = ""
    if info.get("bthnk_bytes", 0):
        bthnk_msg = (
            f" | bthnk={info['bthnk_mode']}:{info['bthnk_bytes']:,}B"
            f"(uniq={info['bthnk_unique_stubs']},icf={info['bthnk_folded_stubs']},"
            f"packed={int(info['bthnk_packed_in_btext_gap'])})"
        )
    print(
        f"VALIDATED: {out_path} ({info['out_bytes']:,} B, SizeOfImage=0x{info['size_of_image']:x}) | "
        f"appended={info['appended_raw_bytes']:,}B (file_pad={info['appended_file_pad_bytes']:,}B, "
        f"virt_gap={info['virtual_gap_bytes']:,}B) | CheckSum=0x{info['checksum']:08x} | "
        f"sections={info['total_sections']} | exports={export_cnt} | patched_e9={info['patched_e9']}{bthnk_msg} | "
        f"pdata={len(pdata)} ({info['orig_pdata']}+{info['blood_pdata']}) sorted | "
        f"relocs={len(relocs)} | merge={info['merge_ms']:.0f} ms"
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Link flex --native-x64 Blood code into drop-in winload.efi-bootable ntoskrnl_blood.exe"
    )
    parser.add_argument("--base-ntoskrnl", type=pathlib.Path, default=DEFAULT_NTOSKRNL, help="Original Win11 ntoskrnl.exe")
    parser.add_argument("--flex-native-dir", type=pathlib.Path, default=None, help="Directory emitted by `flex --native-x64`")
    parser.add_argument("--manifest", type=pathlib.Path, default=None, help="Override path to fear_native_manifest.tsv")
    parser.add_argument("--rt-dir", type=pathlib.Path, default=DEFAULT_RT_DIR, help="Directory containing flex_native_rt.{c,S}")
    parser.add_argument("--extra-c", type=pathlib.Path, action="append", default=[], help="Optional extra C source(s) to compile into payload.dll")
    parser.add_argument("--payload-dll", type=pathlib.Path, default=None, help="Reuse a prebuilt payload.dll (skips compile/link)")
    parser.add_argument("--link-all-safe", action="store_true", help="Link all safe=1 manifest symbols into payload.dll")
    parser.add_argument("--no-force-boot-export", action="store_true", help="Do not unconditionally root KiInitializeBootStructures in payload.dll")
    parser.add_argument("--blood-all-safe", action="store_true", help="Patch all safe=1 manifest functions")
    parser.add_argument("--blood-count", type=int, default=0, help="Patch first N safe=1 manifest functions")
    parser.add_argument("--blood-range", default="", help="Patch slice LO:HI of safe=1 manifest functions")
    parser.add_argument("--blood-filter", default="", help="Regex filter over manifest function names/symbols")
    parser.add_argument("--blood-names", default="", help="Comma-separated exact function/symbol names to patch")
    parser.add_argument("--exclude-rvas", type=pathlib.Path, default=None, help="File of hex/dec RVAs to exclude from selection")
    parser.add_argument("--export-redirect-short", action="store_true", help="Also redirect <5-byte safe exports directly in .edata")
    parser.add_argument("--keep-guard-cf", action="store_true", help="Do not clear GUARD_CF / LoadConfig.GuardFlags")
    parser.add_argument("--keep-orig-pdata", action="store_true", help="Keep DD[3] EXCEPTION pointing at original .pdata")
    parser.add_argument("--bpdata-option2", action="store_true", help="Enable native Win11 26100 .bpdata + .bthnk UNWIND_INFO")
    parser.add_argument("--ltcg-preserve-regs", action="store_true", help="Wrap E9 -> flex_nb_* through .bthnk stubs preserving volatile GPRs")
    parser.add_argument("--ltcg-preserve-rax-rvas", type=pathlib.Path, default=None, help="File of hex/dec RVAs whose .bthnk stub saves/restores RAX")
    parser.add_argument("--bthnk-mode", choices=VALID_BTHNK_MODES, default="inline", help="inline (86/88B/stub, Win11-proven) or compact (10B/stub + 2 shared trampolines)")
    parser.add_argument("--no-icf-thunks", action="store_true", help="Disable identical-target .bthnk stub deduplication")
    parser.add_argument("--no-pack-bthnk", action="store_true", help="Always place .bthnk on its own 2 MiB RX region after .bmeta")
    parser.add_argument("--build-dir", type=pathlib.Path, default=DEFAULT_BUILD_DIR)
    parser.add_argument("--cache-dir", type=pathlib.Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--out", type=pathlib.Path, required=True, help="Output drop-in ntoskrnl_blood.exe path")
    parser.add_argument("--opt", default=None, help="Clang -O level for runtime C sources (default: 2, or s with --size-opt)")
    parser.add_argument("--flex-opt", default=None, help="Clang -O level for Blood IR shards (default: 1, or z with --size-opt)")
    parser.add_argument("--size-opt", action="store_true", help="Optimize for binary size (--opt s --flex-opt z --strip-fn-names)")
    parser.add_argument("--strip-fn-names", action="store_true", help="Fold @.fn_* reflection strings to a shared 1-byte NUL constant")
    parser.add_argument("--no-inline-ops", action="store_true", help="Disable LLVM IR inlining of flex_native_*/hal_flex_* CR3/atomic ops")
    parser.add_argument("--workers", type=int, default=0)
    parser.add_argument("--no-ir-cache", action="store_true")
    parser.add_argument("--skip-validate", action="store_true")
    args = parser.parse_args()

    t_total = time.perf_counter()
    workers = args.workers if args.workers > 0 else (os.cpu_count() or 8)
    eff_opt, eff_flex_opt = resolve_opt_levels(args.opt, args.flex_opt, args.size_opt)
    base_ntos = args.base_ntoskrnl.resolve()
    if not base_ntos.is_file():
        raise SystemExit(f"ERROR: base ntoskrnl.exe not found: {base_ntos}")

    manifest_path = args.manifest
    if manifest_path is None and args.flex_native_dir is not None:
        manifest_path = args.flex_native_dir.resolve() / "fear_native_manifest.tsv"
    if manifest_path is None or not manifest_path.is_file():
        raise SystemExit(f"ERROR: fear_native_manifest.tsv not found: {manifest_path}")

    all_entries = parse_native_manifest(manifest_path)
    selected = select_manifest_entries(
        all_entries,
        blood_names=args.blood_names,
        blood_filter=args.blood_filter,
        blood_range=args.blood_range,
        blood_count=args.blood_count,
        include_short_exports=args.export_redirect_short,
        exclude_rvas=parse_rva_set(args.exclude_rvas),
    )
    if not selected and not args.blood_range:
        raise SystemExit(f"ERROR: 0 manifest entries selected from {manifest_path} (total rows={len(all_entries)})")

    if args.payload_dll is not None:
        payload_dll = args.payload_dll.resolve()
        if not payload_dll.is_file():
            raise SystemExit(f"ERROR: --payload-dll not found: {payload_dll}")
    else:
        link_entries = (
            [e for e in all_entries if e.safe == 1 and (e.native_sym or e.export_sym)]
            if args.link_all_safe
            else selected
        )
        export_syms = [e.native_sym or e.export_sym for e in link_entries if (e.native_sym or e.export_sym)]
        if not args.no_force_boot_export:
            for e in all_entries:
                if e.name == "KiInitializeBootStructures" and (e.native_sym or e.export_sym):
                    export_syms.append(e.native_sym or e.export_sym)
        args.build_dir.mkdir(parents=True, exist_ok=True)
        payload_dll, _, _ = build_payload_dll(
            flex_native_dir=args.flex_native_dir,
            rt_dir=args.rt_dir.resolve(),
            extra_c_sources=args.extra_c,
            export_syms=export_syms,
            build_dir=args.build_dir.resolve(),
            cache_dir=args.cache_dir.resolve(),
            opt=eff_opt,
            flex_opt=eff_flex_opt,
            workers=workers,
            no_ir_cache=args.no_ir_cache,
            strip_fn_names=args.strip_fn_names or args.size_opt,
            inline_ops=not args.no_inline_ops,
        )

    info = merge_pe_dropin(
        base_ntoskrnl=base_ntos,
        payload_dll=payload_dll,
        selected_entries=selected,
        out_path=args.out.resolve(),
        export_redirect_short=args.export_redirect_short,
        clear_guard_cf=not args.keep_guard_cf,
        keep_orig_pdata=args.keep_orig_pdata,
        bpdata_option2=args.bpdata_option2,
        ltcg_preserve_regs=args.ltcg_preserve_regs,
        ltcg_preserve_rax_rvas=parse_rva_set(args.ltcg_preserve_rax_rvas),
        bthnk_mode=args.bthnk_mode,
        icf_thunks=not args.no_icf_thunks,
        pack_bthnk=not args.no_pack_bthnk,
    )
    if not args.skip_validate:
        validate_dropin_pe(args.out.resolve(), info, base_ntoskrnl=base_ntos)

    print(f"[flex-pe-link] DONE in {(time.perf_counter()-t_total)*1000:.0f} ms (selected={len(selected)}/{len(all_entries)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
