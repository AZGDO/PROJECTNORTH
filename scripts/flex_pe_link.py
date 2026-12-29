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
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import inspect
import json
import os
import pathlib
import re
import shutil
import subprocess
import struct
import sys
import tempfile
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

NATIVE_IR_POSTPASS_VERSION = "native_v104_flex85_s32_vb_sysdt_segrd_wrfs_seh_span6_p4b_sysv_unescaped_frame_cni_fin_flt_alloca_div_zerocoal_cca_try_reusesc_cpx_ec_fear_minslot_pc_word_nb13_seh_exc_fin_coalesce_seh_pm_fsrtl_fin_seh_fin_e1_seh_chunk_noinline_icall_rax_sp_seh_fin_coalesce_internal_fear_inline_cr2_dr_seh_fsrtl_sys_priv_inline_comdat_any_ea_all_lockbt_ccflags_ea_gated_lkf_dead_shadow_sys"
# Bump when payload.dll link flags change in ways not captured by object hashes.
PAYLOAD_CACHE_VERSION = "payload_dll_v46_pack3_lkf_ptr_bb_preol"
# Bump when whole-kernel sup_1 opt/outliner pipeline or helper logic changes.
SUP_OBJ_CACHE_VERSION = "sup_obj_v70_pack3_lkf_ptr_bb_preol_regbase_and0"
DE_KFRAME_BUCKETS = (0, 128, 144, 160, 176, 192, 208, 224, 240, 256, 272, 288, 304, 320, 336, 384, 512, 640, 1024, 2048, 4096, 8192)
DE_UNWIND_INFO_SIZE = 28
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
BMETA_COMPACT_PASS_RAX_OFF = 156
BMETA_COMPACT_SIZE = 180

BTHNK_INLINE_NO_RAX_SIZE = 99
BTHNK_INLINE_PRAX_SIZE = 101
BTHNK_COMPACT_COMMON_NO_RAX_SIZE = 119
BTHNK_COMPACT_COMMON_PRAX_SIZE = 121
BTHNK_COMPACT_COMMON_PASS_RAX_SIZE = 120
BTHNK_COMPACT_COMMON_A4_NO_RAX_SIZE = 51
BTHNK_COMPACT_COMMON_A4_PRAX_SIZE = 53
BTHNK_COMPACT_STUB_SIZE = 10
VALID_BTHNK_MODES = ("inline", "compact")

_NB_FAST_ARGC_GT4 = frozenset({
    "nb_fast_HalFlushCommonBuffer",
    "nb_fast_FsRtlGetNextBaseMcbEntry",
    "nb_fast_FsRtlGetNextExtraCreateParameter",
    "nb_fast_RtlInitializeGenericTable",
    "nb_fast_RtlInitializeGenericTableAvl",
    "nb_fast_bsearch_s",
    "nb_fast_sub_140354108",
    "nb_fast_sub_140243770",
    "nb_fast_sub_140242cb4",
    "nb_fast_sub_140350244",
    "nb_fast_sub_140245020",
    "nb_fast_sub_140241ddc",
    "nb_fast_sub_14022d490",
    "nb_fast_sub_1402ba900",
    "nb_fast_sub_1402bb100",
    "nb_fast_sub_14092b940",
    "nb_fast_sub_14096d850",
    "nb_fast_sub_140a30454",
    "nb_fast_sub_140452d88",
    "nb_fast_sub_14096d5e0",
    "nb_fast_sub_14094f200",
    "nb_fast_sub_140278ed0",
    "nb_fast_sub_140644c00",
    "nb_fast_sub_140907eb0",
    "nb_fast_sub_14052dcc0",
    "nb_fast_sub_140536100",
    "nb_fast_RtlCompressChunks",
    "nb_fast_RtlDecompressChunks",
    "nb_fast_RtlDecompressFragment",
    "nb_fast_RtlDescribeChunk",
    "nb_fast_RtlReserveChunk",
    "nb_fast_RtlUTF8ToUnicodeN",
    "nb_fast_RtlUnicodeToUTF8N",
    "nb_fast_RtlAddResourceAttributeAce",
    "nb_fast_RtlIpv6AddressToStringExA",
    "nb_fast_RtlIpv6AddressToStringExW",
    "nb_fast_RtlMultiByteToUnicodeN",
    "nb_fast_RtlUnicodeToMultiByteN",
    "nb_fast_RtlCustomCPToUnicodeN",
    "nb_fast_RtlUnicodeToCustomCPN",
    "nb_fast_RtlSelfRelativeToAbsoluteSD",
    "nb_fast_RtlAddAccessFilterAce",
    "nb_fast_RtlAddAccessAllowedAceEx",
    "nb_fast_RtlAddAce",
    "nb_fast_RtlAddMandatoryAce",
    "nb_fast_RtlAddProcessTrustLabelAce",
    "nb_fast_RtlNormalizeSecurityDescriptor",
    "nb_fast_RtlGetProductInfo",
    "nb_fast_FsRtlLookupBaseMcbEntry",
    "nb_fast_RtlIoEncodeMemIoResource",
    "nb_fast_RtlCompareUnicodeStrings",
    "nb_fast_RtlInsertElementGenericTableFull",
    "nb_fast_RtlInsertElementGenericTableFullAvl",
    "nb_fast_RtlFindRange",
    "nb_fast_RtlUpcaseUnicodeToCustomCPN",
    "nb_fast_sub_140a3d2c0",
    "nb_fast_RtlInvertRangeListEx",
    "nb_fast_RtlAddRange",
    "nb_fast_IoCheckFunctionAccess",
    "nb_fast_IoSetLinkShareAccess",
    "nb_fast_KeFindConfigurationNextEntry",
    "nb_fast_RtlCopySidAndAttributesArray",
    "nb_fast_RtlCompressBuffer",
    "nb_fast_RtlDecompressBufferEx",
    "nb_fast_RtlIsRangeAvailable",
    "nb_fast_FsRtlAllocateExtraCreateParameter",
    "nb_fast_IoSetCompletionRoutineEx",
    "nb_fast_IoInitializeRemoveLockEx",
    "nb_fast_KeInitializeApc",
    "nb_fast__wsplitpath_s",
    "nb_fast__splitpath_s",
    "nb_fast__wmakepath_s",
    "nb_fast__makepath_s",
    "nb_fast_SeQuerySecureBootPolicyValue",
    "nb_fast_sub_14078c534",
    "nb_fast_sub_1405edce0",
    "nb_fast_sub_1406a2cc4",
    "nb_fast_sub_14059be88",
    "nb_fast_sub_140795650",
    "nb_fast_sub_140a368d4",
    "nb_fast_sub_140409a00",
    "nb_fast_sub_140663710",
    "nb_fast_FsRtlInitializeExtraCreateParameter",
    "nb_fast_IoCsqInitialize",
    "nb_fast_IoCsqInitializeEx",
    "nb_fast_sub_140796fec",
    "nb_fast_sub_140797744",
    "nb_fast_sub_140595a64",
    "nb_fast_sub_1404eee88",
    "nb_fast_sub_140662024",
    "nb_fast_sub_140a31a58",
    "nb_fast_sub_1403426b4",
    "nb_fast_sub_1404498a8",
    "nb_fast_sub_140a0b51c",
    "nb_fast_sub_14079e9e0",
    "nb_fast_sub_1405483a0",
    "nb_fast_sub_1406a56a0",
    "nb_fast_sub_1405ec998",
    "nb_fast_sub_14079e934",
    "nb_fast_sub_1403b7824",
    "nb_fast_sub_140c20db0",
    "nb_fast_sub_1404f11b0",
    "nb_fast_sub_1404184e4",
    "nb_fast_sub_1402ae25c",
    "nb_fast_sub_14044dcd4",
    "nb_fast_sub_140794688",
    "nb_fast_sub_140b5e694",
    "nb_fast_sub_1404186f0",
    "nb_fast_sub_140524c30",
    "nb_fast_sub_140666760",
    "nb_fast_sub_1407958f4",
    "nb_fast_sub_1407b1704",
    "nb_fast_sub_140c38e68",
    "nb_fast_sub_140c6b698",
    "nb_fast_sub_140797e24",
    "nb_fast_sub_140790b3c",
    "nb_fast_sub_14044b8b4",
    "nb_fast_sub_1402832e0",
    "nb_fast_sub_1406638a4",
    "nb_fast_sub_140382b6c",
    "nb_fast_sub_140a26790",
    "nb_fast_sub_14044b61c",
    "nb_fast_sub_14083e4a0",
    "nb_fast_sub_14079f0c4",
    "nb_fast_sub_14044b7e4",
    "nb_fast_sub_14060d300",
    "nb_fast_sub_1406625b8",
    "nb_fast_sub_140798cf4",
    "nb_fast_sub_14083dff4",
    "nb_fast_sub_140c7dfc8",
    "nb_fast_sub_1405592b0",
    "nb_fast_sub_14026bc18",
    "nb_fast_sub_140595be8",
    "nb_fast_sub_1409b9da8",
    "nb_fast_sub_1406a6f58",
    "nb_fast_sub_1408d7ee8",
    "nb_fast_sub_14047e424",
    "nb_fast_sub_140483b38",
    "nb_fast_sub_14047fcd4",
    "nb_fast_sub_14026c3b0",
    "nb_fast_sub_140593ee0",
    "nb_fast_sub_1406a7144",
    "nb_fast_sub_1406b7d70",
    "nb_fast_sub_1404544bc",
    "nb_fast_sub_1407c6f6c",
    "nb_fast_sub_140c3052c",
    "nb_fast_sub_1403cd6dc",
    "nb_fast_sub_14042e5e0",
    "nb_fast_sub_14049cac0",
    "nb_fast_sub_140791b34",
    "nb_fast_sub_140791c6c",
    "nb_fast_sub_1403c1e24",
    "nb_fast_sub_140483ae4",
    "nb_fast_sub_140508480",
    "nb_fast_sub_140524d78",
    "nb_fast_sub_140524e20",
    "nb_fast_sub_140526bac",
    "nb_fast_sub_14052d5d4",
    "nb_fast_sub_14052d700",
    "nb_fast_sub_140534108",
    "nb_fast_sub_140535980",
    "nb_fast_sub_140536e90",
    "nb_fast_sub_140593fc4",
    "nb_fast_sub_1405a147c",
    "nb_fast_sub_140666d60",
    "nb_fast_sub_1407925c0",
    "nb_fast_sub_140ab7ea4",
    "nb_fast_sub_140c244b4",
    "nb_fast_sub_140c7ddac",
    "nb_fast_sub_1405eb8c8",
    "nb_fast_sub_140741e28",
    "nb_fast_sub_140865e30",
    "nb_fast_sub_1408a74a8",
    "nb_fast_sub_140ac2444",
    "nb_fast_sub_14034cf50",
    "nb_fast_sub_140820f10",
    "nb_fast_sub_1408f3dcc",
    "nb_fast_sub_1403b5d90",
    "nb_fast_sub_140796b50",
    "nb_fast_sub_14082d810",
    "nb_fast_sub_140ababb4",
    "nb_fast_sub_140ac3ad8",
    "nb_fast_sub_1408cd460",
    "nb_fast_sub_14098f264",
    "nb_fast_sub_14034a7c0",
    "nb_fast_sub_14052583c",
    "nb_fast_sub_1405e9cac",
    "nb_fast_sub_140721910",
    "nb_fast_sub_140c2595c",
    "nb_fast_sub_14032ff7c",
    "nb_fast_sub_140c25140",
    "nb_fast_sub_140282660",
    "nb_fast_sub_14081211c",
    "nb_fast_sub_14081b0f8",
    "nb_fast_sub_140c5a3d8",
    "nb_fast_sub_1403b3574",
    "nb_fast_sub_14073f510",
    "nb_fast_sub_1408111dc",
    "nb_fast_sub_1409e92b4",
    "nb_fast_sub_140359890",
    "nb_fast_sub_140550e28",
    "nb_fast_sub_140795d44",
    "nb_fast_sub_1408217c0",
    "nb_fast_sub_1409ac494",
    "nb_fast_sub_1403cd960",
    "nb_fast_sub_14044b13c",
    "nb_fast_sub_140523c74",
    "nb_fast_sub_1403f5db4",
    "nb_fast_sub_14053a620",
    "nb_fast_sub_14069de10",
    "nb_fast_sub_1407a281c",
    "nb_fast_sub_140831f28",
    "nb_fast_sub_14052a824",
    "nb_fast_sub_1402285d0",
    "nb_fast_sub_14092aff4",
    "nb_fast_sub_140ab2b80",
    "nb_fast_sub_140605818",
    "nb_fast_sub_140734528",
    "nb_fast_sub_14078d484",
    "nb_fast_sub_1407f7664",
    "nb_fast_sub_14091cb00",
    "nb_fast_sub_1403cc9f4",
    "nb_fast_sub_140660f70",
    "nb_fast_sub_140705f10",
    "nb_fast_sub_1408f3580",
    "nb_fast_sub_14099b750",
    "nb_fast_sub_1405cea8c",
    "nb_fast_sub_1408c1c4c",
    "nb_fast_sub_140ba9874",
    "nb_fast_sub_1405732f0",
    "nb_fast_sub_140815544",
    "nb_fast_sub_1405425b4",
    "nb_fast_sub_1405705f0",
    "nb_fast_sub_1405a0cec",
    "nb_fast_sub_1405ee760",
    "nb_fast_sub_1409ef2d0",
    "nb_fast_sub_140666ff8",
    "nb_fast_sub_140470cc0",
    "nb_fast_sub_140791144",
    "nb_fast_sub_140c58f38",
    "nb_fast_sub_140411e10",
    "nb_fast_sub_1408651e0",
    "nb_fast_sub_14056e3ac",
    "nb_fast_sub_14075be30",
    "nb_fast_sub_140814510",
    "nb_fast_sub_14086cb78",
    "nb_fast_sub_14099dc5c",
    "nb_fast_sub_1406081a4",
    "nb_fast_sub_1406a6810",
    "nb_fast_sub_140816574",
    "nb_fast_sub_140a27158",
    "nb_fast_sub_1405233a4",
    "nb_fast_sub_1407ea7fc",
    "nb_fast_sub_140abc424",
    "nb_fast_sub_140b73a30",
    "nb_fast_sub_1402ec460",
    "nb_fast_sub_1407c9d80",
    "nb_fast_sub_1409631fc",
    "nb_fast_sub_140aad7c4",
    "nb_fast_sub_1407402cc",
    "nb_fast_sub_14088ebf0",
    "nb_fast_sub_1409db1d4",
    "nb_fast_sub_140983080",
    "nb_fast_sub_1409e8f20",
    "nb_fast_sub_14070e524",
    "nb_fast_sub_140b97650",
    "nb_fast_sub_140742ce4",
    "nb_fast_sub_140794800",
    "nb_fast_sub_1407f0b84",
    "nb_fast_sub_1409cdc30",
    "nb_fast_sub_14069ef60",
    "nb_fast_sub_140af0d50",
    "nb_fast_sub_14080c3c8",
    "nb_fast_sub_14085404c",
    "nb_fast_sub_140832a1c",
    "nb_fast_sub_1408ce350",
    "nb_fast_sub_140a2ffc4",
    "nb_fast_sub_14069e160",
    "nb_fast_sub_1408f8758",
    "nb_fast_sub_140657cf0",
    "nb_fast_sub_1407c6300",
    "nb_fast_sub_1408de200",
    "nb_fast_sub_1409581f0",
    "nb_fast_sub_14098b260",
    "nb_fast_sub_1409df1c4",
    "nb_fast_sub_140c5979c",
    "nb_fast_sub_14058d47c",
    "nb_fast_sub_14082dde4",
    "nb_fast_sub_1408df180",
    "nb_fast_sub_1405bc680",
    "nb_fast_b130_tt_parse_composite_glyph",
    "nb_fast_b131_convert_sd_to_sddl_string",
    "nb_fast_b131_pnp_enum_device_property_keys",
    "nb_fast_b131_pnp_set_mapped_device_property",
    "nb_fast_b131_reg_create_key_path_recursive",
    "nb_fast_b131_sdbp_check_matching_text_entry",
    "nb_fast_b132_mi_load_system_image_core",
    "nb_fast_b133_hal_translate_isa_irq_descriptor",
    "nb_fast_b133_mm_purge_section_subsections",
    "nb_fast_b133_se_query_security_attributes",
    "nb_fast_b134_ki_add_bugcheck_triage_blocks",
    "nb_fast_b134_rtl_mui_compare_languages",
    "nb_fast_b134_symcrypt_eckey_set_value",
    "nb_fast_b135_alpc_expose_message_attributes",
    "nb_fast_b136_se_select_object_audit_subcategory",
    "nb_fast_b137_pnp_convert_reg_value_to_devprop",
    "nb_fast_b137_ttmp_insert_power_request_to_terminal",
    "nb_fast_b138_cm_split_index_leaf",
    "nb_fast_b138_harvest_pages_to_mdl",
    "nb_fast_b139_pofx_create_device_context",
})

# `nb_fast_*` functions calling `Hal.retaddr()` or with extra stack args (must never sit in a Pass 4 mid slot).
_NB_FAST_RETADDR = frozenset({
    "nb_fast_ExReleaseSpinLockExclusiveFromDpcLevel",
    "nb_fast_IofCallDriver",
    "nb_fast_KeReleaseSpinLock",
    "nb_fast_sub_140243770",
    "nb_fast_sub_14029e2b0",
    "nb_fast_sub_140300ed0",
    "nb_fast_sub_14031fff0",
    "nb_fast_sub_140b800f0",
    "nb_fast_sub_1402add40",
    "nb_fast_sub_140644c00",
    "nb_fast_sub_140279010",
    "nb_fast_sub_14029ced0",
})

_NB_FAST_UNSAFE_MID = _NB_FAST_ARGC_GT4 | _NB_FAST_RETADDR

WIN11_26100_CTXE_JNE_RVA = 0xBF01C2
WIN11_26100_CTXE_JNE_BYTES = bytes.fromhex("0f858a5e0200")

# Shared MS-x64 shadow-space argument forwarding sequence (a4..a8 -> [rsp+0x20..0x40])
# when entry_rsp == rsp + 0x88 (inline, compact no_rax) or rsp + 0x98 (compact prax).
_COPY_STACK_ARGS_A4_A8 = (
    b"\x4C\x8B\x9C\x24\xB0\x00\x00\x00"  # mov r11, [rsp + 0xb0] (a4)
    b"\x4C\x89\x5C\x24\x20"              # mov [rsp + 0x20], r11
    b"\x4C\x8B\x9C\x24\xB8\x00\x00\x00"  # mov r11, [rsp + 0xb8] (a5)
    b"\x4C\x89\x5C\x24\x28"              # mov [rsp + 0x28], r11
    b"\x4C\x8B\x9C\x24\xC0\x00\x00\x00"  # mov r11, [rsp + 0xc0] (a6)
    b"\x4C\x89\x5C\x24\x30"              # mov [rsp + 0x30], r11
    b"\x4C\x8B\x9C\x24\xC8\x00\x00\x00"  # mov r11, [rsp + 0xc8] (a7)
    b"\x4C\x89\x5C\x24\x38"              # mov [rsp + 0x38], r11
    b"\x4C\x8B\x9C\x24\xD0\x00\x00\x00"  # mov r11, [rsp + 0xd0] (a8)
    b"\x4C\x89\x5C\x24\x40"              # mov [rsp + 0x40], r11
)
_COPY_STACK_ARGS_A4_A8_PRAX98 = (
    b"\x4C\x8B\x9C\x24\xC0\x00\x00\x00"  # mov r11, [rsp + 0xc0] (a4)
    b"\x4C\x89\x5C\x24\x20"              # mov [rsp + 0x20], r11
    b"\x4C\x8B\x9C\x24\xC8\x00\x00\x00"  # mov r11, [rsp + 0xc8] (a5)
    b"\x4C\x89\x5C\x24\x28"              # mov [rsp + 0x28], r11
    b"\x4C\x8B\x9C\x24\xD0\x00\x00\x00"  # mov r11, [rsp + 0xd0] (a6)
    b"\x4C\x89\x5C\x24\x30"              # mov [rsp + 0x30], r11
    b"\x4C\x8B\x9C\x24\xD8\x00\x00\x00"  # mov r11, [rsp + 0xd8] (a7)
    b"\x4C\x89\x5C\x24\x38"              # mov [rsp + 0x38], r11
    b"\x4C\x8B\x9C\x24\xE0\x00\x00\x00"  # mov r11, [rsp + 0xe0] (a8)
    b"\x4C\x89\x5C\x24\x40"              # mov [rsp + 0x40], r11
)
_COPY_STACK_ARGS_A4_A7_PASSRAX98 = (
    b"\x4C\x8B\x9C\x24\xC0\x00\x00\x00"  # mov r11, [rsp + 0xc0] (a4)
    b"\x4C\x89\x5C\x24\x20"              # mov [rsp + 0x20], r11
    b"\x4C\x8B\x9C\x24\xC8\x00\x00\x00"  # mov r11, [rsp + 0xc8] (a5)
    b"\x4C\x89\x5C\x24\x28"              # mov [rsp + 0x28], r11
    b"\x4C\x8B\x9C\x24\xD0\x00\x00\x00"  # mov r11, [rsp + 0xd0] (a6)
    b"\x4C\x89\x5C\x24\x30"              # mov [rsp + 0x30], r11
    b"\x4C\x8B\x9C\x24\xD8\x00\x00\x00"  # mov r11, [rsp + 0xd8] (a7)
    b"\x4C\x89\x5C\x24\x38"              # mov [rsp + 0x38], r11
    b"\x4C\x8B\x9C\x24\x88\x00\x00\x00"  # mov r11, [rsp + 0x88] (entry_rax)
    b"\x4C\x89\x5C\x24\x40"              # mov [rsp + 0x40], r11 (a8)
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
        "  %top = sub i64 %end, 80\n"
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
    "hal_flex_cmpxchg16b": (
        "define available_externally i8 @hal_flex_cmpxchg16b(i64 %addr, i64 %exp_lo, i64 %exp_hi, i64 %des_lo, i64 %des_hi) alwaysinline nounwind {\n"
        "  %p = inttoptr i64 %addr to ptr\n"
        '  %r = call { i64, i64, i8 } asm sideeffect "lock cmpxchg16b ($3); sete $2", "={ax},={dx},=q,r,{ax},{dx},{bx},{cx},~{dirflag},~{fpsr},~{flags},~{memory}"(ptr %p, i64 %exp_lo, i64 %exp_hi, i64 %des_lo, i64 %des_hi)\n'
        "  %ok = extractvalue { i64, i64, i8 } %r, 2\n"
        "  ret i8 %ok\n"
        "}"
    ),
    "hal_flex_lock_btr_u32": (
        "define available_externally i8 @hal_flex_lock_btr_u32(i64 %addr, i32 %bit) alwaysinline nounwind {\n"
        "  %p = inttoptr i64 %addr to ptr\n"
        '  %r = call i8 asm sideeffect "lock btrl $2, ($1)", "={@ccb},r,r,~{dirflag},~{fpsr},~{memory}"(ptr %p, i32 %bit)\n'
        "  ret i8 %r\n"
        "}"
    ),
    "hal_flex_lock_bts_u64": (
        "define available_externally i8 @hal_flex_lock_bts_u64(i64 %addr, i32 %bit) alwaysinline nounwind {\n"
        "  %p = inttoptr i64 %addr to ptr\n"
        "  %b = zext i32 %bit to i64\n"
        '  %r = call i8 asm sideeffect "lock btsq $2, ($1)", "={@ccb},r,r,~{dirflag},~{fpsr},~{memory}"(ptr %p, i64 %b)\n'
        "  ret i8 %r\n"
        "}"
    ),
    "hal_flex_call_va0": (
        "define available_externally i64 @hal_flex_call_va0(i64 %va) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = tail call i64 %fn()\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va1": (
        "define available_externally i64 @hal_flex_call_va1(i64 %va, i64 %a0) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = tail call i64 %fn(i64 %a0)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va2": (
        "define available_externally i64 @hal_flex_call_va2(i64 %va, i64 %a0, i64 %a1) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = tail call i64 %fn(i64 %a0, i64 %a1)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va3": (
        "define available_externally i64 @hal_flex_call_va3(i64 %va, i64 %a0, i64 %a1, i64 %a2) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = tail call i64 %fn(i64 %a0, i64 %a1, i64 %a2)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va4": (
        "define available_externally i64 @hal_flex_call_va4(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = tail call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va4_out_u32": (
        "define available_externally i32 @hal_flex_call_va4_out_u32(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3) alwaysinline nounwind {\n"
        "  %slot = alloca i64, align 8\n"
        "  store i64 0, ptr %slot, align 8\n"
        "  %s_i = ptrtoint ptr %slot to i64\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %s_i)\n"
        "  %v = load i32, ptr %slot, align 4\n"
        "  ret i32 %v\n"
        "}"
    ),
    "hal_flex_cli": (
        "define available_externally void @hal_flex_cli() alwaysinline nounwind {\n"
        '  call void asm sideeffect "cli", "~{memory}"()\n'
        "  ret void\n"
        "}"
    ),
    "hal_flex_sti": (
        "define available_externally void @hal_flex_sti() alwaysinline nounwind {\n"
        '  call void asm sideeffect "sti", "~{memory}"()\n'
        "  ret void\n"
        "}"
    ),
    "hal_flex_pause": (
        "define available_externally void @hal_flex_pause() alwaysinline nounwind {\n"
        '  call void asm sideeffect "pause", "~{memory}"()\n'
        "  ret void\n"
        "}"
    ),
    "hal_flex_call_va5": (
        "define available_externally i64 @hal_flex_call_va5(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va6": (
        "define available_externally i64 @hal_flex_call_va6(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va7": (
        "define available_externally i64 @hal_flex_call_va7(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va8": (
        "define available_externally i64 @hal_flex_call_va8(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va9": (
        "define available_externally i64 @hal_flex_call_va9(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va10": (
        "define available_externally i64 @hal_flex_call_va10(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va11": (
        "define available_externally i64 @hal_flex_call_va11(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9, i64 %a10) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9, i64 %a10)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va12": (
        "define available_externally i64 @hal_flex_call_va12(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9, i64 %a10, i64 %a11) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9, i64 %a10, i64 %a11)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va13": (
        "define available_externally i64 @hal_flex_call_va13(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9, i64 %a10, i64 %a11, i64 %a12) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9, i64 %a10, i64 %a11, i64 %a12)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va14": (
        "define available_externally i64 @hal_flex_call_va14(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9, i64 %a10, i64 %a11, i64 %a12, i64 %a13) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9, i64 %a10, i64 %a11, i64 %a12, i64 %a13)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va15": (
        "define available_externally i64 @hal_flex_call_va15(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9, i64 %a10, i64 %a11, i64 %a12, i64 %a13, i64 %a14) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9, i64 %a10, i64 %a11, i64 %a12, i64 %a13, i64 %a14)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_va16": (
        "define available_externally i64 @hal_flex_call_va16(i64 %va, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9, i64 %a10, i64 %a11, i64 %a12, i64 %a13, i64 %a14, i64 %a15) alwaysinline nounwind {\n"
        "  %fn = inttoptr i64 %va to ptr\n"
        "  %r = call i64 %fn(i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %a4, i64 %a5, i64 %a6, i64 %a7, i64 %a8, i64 %a9, i64 %a10, i64 %a11, i64 %a12, i64 %a13, i64 %a14, i64 %a15)\n"
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_call_icall4": (
        "define available_externally i64 @hal_flex_call_icall4(i64 %cfg_disp, i64 %fn_ptr, i64 %a0, i64 %a1, i64 %a2, i64 %a3) alwaysinline nounwind {\n"
        '  %r = call i64 asm sideeffect "subq $$0x20, %rsp\\0A\\09callq *$6\\0A\\09addq $$0x20, %rsp", "={ax},{ax},{cx},{dx},{r8},{r9},r,~{memory},~{cc},~{r10},~{r11}"(i64 %fn_ptr, i64 %a0, i64 %a1, i64 %a2, i64 %a3, i64 %cfg_disp)\n'
        "  ret i64 %r\n"
        "}"
    ),
    "hal_flex_fastfail": (
        "define available_externally void @hal_flex_fastfail(i32 %code) alwaysinline nounwind {\n"
        '  call void asm sideeffect "int $$0x29", "{cx},~{memory}"(i32 %code)\n'
        "  ret void\n"
        "}"
    ),
    "hal_flex_read_rflags": (
        "define available_externally i64 @hal_flex_read_rflags() alwaysinline nounwind {\n"
        '  %v = call i64 asm sideeffect "pushfq; popq $0", "=r,~{memory}"()\n'
        "  ret i64 %v\n"
        "}"
    ),
    "hal_flex_rdtsc": (
        "define available_externally i64 @hal_flex_rdtsc() alwaysinline nounwind {\n"
        '  %r = call { i32, i32 } asm sideeffect "rdtsc", "={ax},={dx},~{memory}"()\n'
        "  %lo = extractvalue { i32, i32 } %r, 0\n"
        "  %hi = extractvalue { i32, i32 } %r, 1\n"
        "  %lo64 = zext i32 %lo to i64\n"
        "  %hi64 = zext i32 %hi to i64\n"
        "  %sh = shl i64 %hi64, 32\n"
        "  %v = or i64 %sh, %lo64\n"
        "  ret i64 %v\n"
        "}"
    ),
    "hal_flex_monitorx": (
        "define available_externally void @hal_flex_monitorx(i64 %addr, i32 %ext, i32 %hint) alwaysinline nounwind {\n"
        '  call void asm sideeffect ".byte 0x0f, 0x01, 0xfa", "{ax},{cx},{dx},~{memory}"(i64 %addr, i32 %ext, i32 %hint)\n'
        "  ret void\n"
        "}"
    ),
    "hal_flex_mwaitx": (
        "define available_externally void @hal_flex_mwaitx(i32 %ext, i32 %hint, i32 %timeout) alwaysinline nounwind {\n"
        '  call void asm sideeffect ".byte 0x0f, 0x01, 0xfb", "{ax},{cx},{bx},~{memory}"(i32 %ext, i32 %hint, i32 %timeout)\n'
        "  ret void\n"
        "}"
    ),
    "hal_flex_retaddr": (
        "declare ptr @llvm.returnaddress(i32 immarg) nounwind readnone\n"
        "define available_externally i64 @hal_flex_retaddr() alwaysinline nounwind {\n"
        "  %p = call ptr @llvm.returnaddress(i32 0)\n"
        "  %v = ptrtoint ptr %p to i64\n"
        "  ret i64 %v\n"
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
_NATIVE_INLINE_DEFS["hal_flex_write_cr8"] = (
    "define available_externally void @hal_flex_write_cr8(i64 %val) alwaysinline nounwind {\n"
    "  call void asm sideeffect \"mov $0, %cr8\", \"r,~{memory}\"(i64 %val)\n"
    "  ret void\n"
    "}"
)
# Direct Ring-0 inline expansions for `hal_*` wrappers (drop-in `payload.dll`
# always has `g_flex_native_p0_hooks == NULL`; C symbols stay exported for test harnesses).
for _cr in (0, 2, 3, 4, 8):
    _NATIVE_INLINE_DEFS[f"hal_read_cr{_cr}"] = (
        f"define available_externally i64 @hal_read_cr{_cr}() alwaysinline nounwind {{\n"
        f'  %v = call i64 asm sideeffect "mov %cr{_cr}, $0", "=r"()\n'
        f"  ret i64 %v\n"
        f"}}"
    )
for _cr in (0, 3, 4, 8):
    _NATIVE_INLINE_DEFS[f"hal_write_cr{_cr}"] = (
        f"define available_externally void @hal_write_cr{_cr}(i64 %val) alwaysinline nounwind {{\n"
        f'  call void asm sideeffect "mov $0, %cr{_cr}", "r,~{{memory}}"(i64 %val)\n'
        f"  ret void\n"
        f"}}"
    )
for _sreg in ("cs", "ds", "ss"):
    _NATIVE_INLINE_DEFS[f"hal_read_{_sreg}"] = (
        f"define available_externally i16 @hal_read_{_sreg}() alwaysinline nounwind {{\n"
        f'  %v = call i16 asm sideeffect "mov %{_sreg}, $0", "=r"()\n'
        f"  ret i16 %v\n"
        f"}}"
    )
_NATIVE_INLINE_DEFS["hal_cli"] = (
    "define available_externally void @hal_cli() alwaysinline nounwind {\n"
    '  call void asm sideeffect "cli", "~{memory}"()\n'
    "  ret void\n"
    "}"
)
_NATIVE_INLINE_DEFS["hal_sti"] = (
    "define available_externally void @hal_sti() alwaysinline nounwind {\n"
    '  call void asm sideeffect "sti", "~{memory}"()\n'
    "  ret void\n"
    "}"
)
_NATIVE_INLINE_DEFS["hal_rdtsc"] = (
    "define available_externally i64 @hal_rdtsc() alwaysinline nounwind {\n"
    '  %r = call { i32, i32 } asm sideeffect "rdtsc", "={ax},={dx}"()\n'
    "  %lo = extractvalue { i32, i32 } %r, 0\n"
    "  %hi = extractvalue { i32, i32 } %r, 1\n"
    "  %lo64 = zext i32 %lo to i64\n"
    "  %hi64 = zext i32 %hi to i64\n"
    "  %hish = shl i64 %hi64, 32\n"
    "  %v = or i64 %hish, %lo64\n"
    "  ret i64 %v\n"
    "}"
)
_NATIVE_INLINE_DEFS["hal_rdmsr"] = (
    "define available_externally i64 @hal_rdmsr(i32 %msr) alwaysinline nounwind {\n"
    '  %r = call { i32, i32 } asm sideeffect "rdmsr", "={ax},={dx},{cx}"(i32 %msr)\n'
    "  %lo = extractvalue { i32, i32 } %r, 0\n"
    "  %hi = extractvalue { i32, i32 } %r, 1\n"
    "  %lo64 = zext i32 %lo to i64\n"
    "  %hi64 = zext i32 %hi to i64\n"
    "  %hish = shl i64 %hi64, 32\n"
    "  %v = or i64 %hish, %lo64\n"
    "  ret i64 %v\n"
    "}"
)
_NATIVE_INLINE_DEFS["hal_wrmsr"] = (
    "define available_externally void @hal_wrmsr(i32 %msr, i64 %val) alwaysinline nounwind {\n"
    "  %lo = trunc i64 %val to i32\n"
    "  %hish = lshr i64 %val, 32\n"
    "  %hi = trunc i64 %hish to i32\n"
    '  call void asm sideeffect "wrmsr", "{cx},{ax},{dx},~{memory}"(i32 %msr, i32 %lo, i32 %hi)\n'
    "  ret void\n"
    "}"
)
_NATIVE_INLINE_DEFS["hal_flex_invlpg"] = (
    "define available_externally void @hal_flex_invlpg(i64 %addr) alwaysinline nounwind {\n"
    "  %ok = icmp uge i64 %addr, 4096\n"
    "  br i1 %ok, label %do_inv, label %done\n"
    "do_inv:\n"
    '  call void asm sideeffect "invlpg ($0)", "r,~{memory}"(i64 %addr)\n'
    "  br label %done\n"
    "done:\n"
    "  ret void\n"
    "}"
)
_NATIVE_INLINE_DEFS["hal_read_rflags"] = (
    "define available_externally i64 @hal_read_rflags() alwaysinline nounwind {\n"
    '  %v = call i64 asm sideeffect "pushfq; popq $0", "=r,~{memory}"()\n'
    "  ret i64 %v\n"
    "}"
)
_NATIVE_INLINE_DEFS["hal_pause"] = (
    "define available_externally void @hal_pause() alwaysinline nounwind {\n"
    '  call void asm sideeffect "pause", "~{memory}"()\n'
    "  ret void\n"
    "}"
)
for _bits in (8, 16, 32, 64):
    _ty = f"i{_bits}"
    _at_align = _bits // 8
    _NATIVE_INLINE_DEFS[f"hal_flex_lock_rmw_u{_bits}"] = (
        f"define available_externally {_ty} @hal_flex_lock_rmw_u{_bits}(i32 %op, i64 %addr, {_ty} %val) alwaysinline nounwind {{\n"
        f"  %p = inttoptr i64 %addr to ptr\n"
        f"  switch i32 %op, label %def [\n"
        f"    i32 0, label %op_add\n"
        f"    i32 1, label %op_sub\n"
        f"    i32 2, label %op_and\n"
        f"    i32 3, label %op_or\n"
        f"    i32 4, label %op_xor\n"
        f"  ]\n"
        f"op_add:\n"
        f"  %r0 = atomicrmw volatile add ptr %p, {_ty} %val seq_cst, align {_at_align}\n"
        f"  ret {_ty} %r0\n"
        f"op_sub:\n"
        f"  %r1 = atomicrmw volatile sub ptr %p, {_ty} %val seq_cst, align {_at_align}\n"
        f"  ret {_ty} %r1\n"
        f"op_and:\n"
        f"  %r2 = atomicrmw volatile and ptr %p, {_ty} %val seq_cst, align {_at_align}\n"
        f"  ret {_ty} %r2\n"
        f"op_or:\n"
        f"  %r3 = atomicrmw volatile or ptr %p, {_ty} %val seq_cst, align {_at_align}\n"
        f"  ret {_ty} %r3\n"
        f"op_xor:\n"
        f"  %r4 = atomicrmw volatile xor ptr %p, {_ty} %val seq_cst, align {_at_align}\n"
        f"  ret {_ty} %r4\n"
        f"def:\n"
        f"  ret {_ty} 0\n"
        f"}}"
    )
for _bt_bits, _bt_ty, _bt_sfx, _bt_sh, _bt_m in (
    (16, "i16", "w", 4, 15),
    (32, "i32", "l", 5, 31),
    (64, "i64", "q", 0, 0),
):
    if _bt_sh:
        _bt_idx = (
            f"  %wi = ashr i64 %bit, {_bt_sh}\n"
            f"  %wp = getelementptr {_bt_ty}, ptr %p, i64 %wi\n"
            f"  %bm = and i64 %bit, {_bt_m}\n"
            f"  %bi = trunc i64 %bm to {_bt_ty}\n"
        )
        _bt_ptr = "%wp"
        _bt_arg = f"{_bt_ty} %bi"
    else:
        _bt_idx = ""
        _bt_ptr = "%p"
        _bt_arg = "i64 %bit"
    _NATIVE_INLINE_DEFS[f"hal_flex_lock_bt_u{_bt_bits}"] = (
        f"define available_externally i64 @hal_flex_lock_bt_u{_bt_bits}(i32 %op, i64 %addr, i64 %bit) alwaysinline nounwind {{\n"
        f"  %p = inttoptr i64 %addr to ptr\n"
        f"{_bt_idx}"
        f"  switch i32 %op, label %def [ i32 0, label %bts i32 1, label %btr i32 2, label %btc ]\n"
        f"bts:\n"
        f'  %c0 = call i8 asm sideeffect "lock bts{_bt_sfx} $2, ($1); setc $0", "=q,r,r,~{{dirflag}},~{{fpsr}},~{{flags}},~{{memory}}"(ptr {_bt_ptr}, {_bt_arg})\n'
        f"  %r0 = zext i8 %c0 to i64\n  ret i64 %r0\n"
        f"btr:\n"
        f'  %c1 = call i8 asm sideeffect "lock btr{_bt_sfx} $2, ($1); setc $0", "=q,r,r,i,~{{dirflag}},~{{fpsr}},~{{flags}},~{{memory}}"(ptr {_bt_ptr}, {_bt_arg}, i32 0)\n'
        f"  %r1 = zext i8 %c1 to i64\n  ret i64 %r1\n"
        f"btc:\n"
        f'  %c2 = call i8 asm sideeffect "lock btc{_bt_sfx} $2, ($1); setc $0", "=q,r,r,i,i,~{{dirflag}},~{{fpsr}},~{{flags}},~{{memory}}"(ptr {_bt_ptr}, {_bt_arg}, i32 0, i32 0)\n'
        f"  %r2 = zext i8 %c2 to i64\n  ret i64 %r2\n"
        f"def:\n  ret i64 0\n"
        f"}}"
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
    r"|atomic_(?:mfence|cmpxchg|xadd|xchg|rmw|bt)|sys_(?:cli|sti|rflags_rd|rflags_wr_if|pause|invlpg|swapgs|clac|stac|wbinvd|int2c|xsetbv|fxsave|fxrstor|ldmxcsr|stmxcsr|cet|cpuid|cpuid_reg|port_in|port_out|rdcr|wrcr|rdtsc|rdmsr|wrmsr|dt|seg_rd|wrfsbase)|img_va"
    r"|add|sub|mul|neg|not|and|or|xor|shl|shr|undef|signed_lt"
    r"|eq|ne|ult|ule|ugt|uge|slt|sle|sgt|sge|select|mask|sext|trunc|zext"
    r"|sar|sar_w|shl_w|shr_w|rol|ror|rol_w|ror_w|add_carry|sub_borrow"
    r"|add_overflow|sub_overflow|mulhi_u|mulhi_s|mulhi_u_w|mulhi_s_w"
    r"|div_u|rem_u|div_s|rem_s|bswap|popcnt|parity|ctz|clz"
    r"|xmm_get|xmm_set|xmm_hi|set_xmm_hi)"
)
_FEAR_INLINE_DECL_RE = re.compile(
    r"^declare\s+hidden\s+fastcc\s+(?:noundef\s+)?(i1|i8|i64|void)\s+"
    r"@(blood\$fear_out_fear_out\.(" + _FEAR_INLINE_NAMES + r")\$[0-9a-f]+)"
    r"\(([^)]*)\)[^\n]*$",
    re.MULTILINE,
)
_FEAR_INLINE_DEF_RE = re.compile(
    r"^define\s+(hidden|internal|available_externally)\s+fastcc\s+(?:noundef\s+)?(i1|i8|i64|void)\s+"
    r"@(blood\$fear_out_fear_out\.(" + _FEAR_INLINE_NAMES + r")\$[0-9a-f]+)"
    r"\([^\n]*\{\n.*?\n\}",
    re.MULTILINE | re.DOTALL,
)
_FEAR_BIN_OPS = {
    "fear_add": "add", "fear_sub": "sub", "fear_mul": "mul",
    "fear_and": "and", "fear_or": "or", "fear_xor": "xor",
}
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
    if kind in _FEAR_BIN_OPS and ret_ty == "i64":
        op = _FEAR_BIN_OPS[kind]
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b) alwaysinline nounwind {{\n"
            f"  %r = {op} i64 %a, %b\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_neg" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a) alwaysinline nounwind {{\n"
            f"  %r = sub i64 0, %a\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_not" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a) alwaysinline nounwind {{\n"
            f"  %r = xor i64 %a, -1\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_undef" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a) alwaysinline nounwind {{\n"
            f"  ret i64 0\n"
            f"}}"
        )
    if kind in ("fear_shl", "fear_shr") and ret_ty == "i64":
        op = "shl" if kind == "fear_shl" else "lshr"
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %a, i64 %b) alwaysinline nounwind {{\n"
            f"  %sh = and i64 %b, 63\n"
            f"  %r = {op} i64 %a, %sh\n"
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_signed_lt" and ret_ty == "i1":
        return (
            f"define available_externally fastcc i1 @{sym}(i64 %a, i64 %b) alwaysinline nounwind {{\n"
            f"  %r = icmp slt i64 %a, %b\n"
            f"  ret i1 %r\n"
            f"}}"
        )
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
    if kind == "fear_sys_rflags_rd" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem) alwaysinline nounwind {{\n"
            f'  %r = call i64 asm sideeffect "pushfq; popq $0", "=r,~{{memory}}"()\n'
            f"  ret i64 %r\n"
            f"}}"
        )
    if kind == "fear_sys_rflags_wr_if" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %val) alwaysinline nounwind {{\n"
            f'  call void asm sideeffect "testq $$0x200, $0; jz 1f; sti; jmp 2f; 1: cli; 2:", "r,~{{dirflag}},~{{fpsr}},~{{flags}},~{{memory}}"(i64 %val)\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_rdcr" and ret_ty == "i64":
        def _rdcr_arm(reg_nm: str, lbl: str, n_pad: int) -> str:
            # Distinct dummy `i` operand arity avoids LLVM 19 gvn-sink merging sibling mov %crN/%drN asms.
            pad_c = ",i" * n_pad
            pad_a = "".join(", i32 0" for _ in range(n_pad))
            return (
                f"{lbl}:\n"
                f'  %v_{lbl} = call i64 asm sideeffect "mov %{reg_nm}, $0", "=r{pad_c},~{{memory}}"({pad_a.lstrip(", ")})\n'
                f"  ret i64 %v_{lbl}\n"
            )
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem, i64 %idx) alwaysinline nounwind {{\n"
            f"  switch i64 %idx, label %def [ i64 0, label %cr0 i64 2, label %cr2 i64 3, label %cr3 i64 4, label %cr4 i64 8, label %cr8 "
            f"i64 16, label %dr0 i64 17, label %dr1 i64 18, label %dr2 i64 19, label %dr3 i64 22, label %dr6 i64 23, label %dr7 ]\n"
            f"{_rdcr_arm('cr0', 'cr0', 0)}{_rdcr_arm('cr2', 'cr2', 1)}{_rdcr_arm('cr3', 'cr3', 2)}{_rdcr_arm('cr4', 'cr4', 3)}{_rdcr_arm('cr8', 'cr8', 4)}"
            f"{_rdcr_arm('dr0', 'dr0', 5)}{_rdcr_arm('dr1', 'dr1', 6)}{_rdcr_arm('dr2', 'dr2', 7)}{_rdcr_arm('dr3', 'dr3', 8)}{_rdcr_arm('dr6', 'dr6', 9)}{_rdcr_arm('dr7', 'dr7', 10)}"
            f"def:\n  ret i64 0\n"
            f"}}"
        )
    if kind == "fear_sys_wrcr" and ret_ty == "i8":
        def _wrcr_arm(reg_nm: str, lbl: str, n_pad: int, mask15: bool = False) -> str:
            pad_c = ",i" * n_pad
            pad_a = "".join(", i32 0" for _ in range(n_pad))
            val_s = f"%m_{lbl}" if mask15 else "%val"
            pre = f"  %m_{lbl} = and i64 %val, 15\n" if mask15 else ""
            return (
                f"{lbl}:\n{pre}"
                f'  call void asm sideeffect "mov $0, %{reg_nm}", "r{pad_c},~{{memory}}"(i64 {val_s}{pad_a})\n'
                f"  ret i8 0\n"
            )
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %idx, i64 %val) alwaysinline nounwind {{\n"
            f"  switch i64 %idx, label %def [ i64 0, label %cr0 i64 2, label %cr2 i64 3, label %cr3 i64 4, label %cr4 i64 8, label %cr8 "
            f"i64 16, label %dr0 i64 17, label %dr1 i64 18, label %dr2 i64 19, label %dr3 i64 22, label %dr6 i64 23, label %dr7 ]\n"
            f"{_wrcr_arm('cr0', 'cr0', 0)}{_wrcr_arm('cr2', 'cr2', 1)}{_wrcr_arm('cr3', 'cr3', 2)}{_wrcr_arm('cr4', 'cr4', 3)}{_wrcr_arm('cr8', 'cr8', 4, mask15=True)}"
            f"{_wrcr_arm('dr0', 'dr0', 5)}{_wrcr_arm('dr1', 'dr1', 6)}{_wrcr_arm('dr2', 'dr2', 7)}{_wrcr_arm('dr3', 'dr3', 8)}{_wrcr_arm('dr6', 'dr6', 9)}{_wrcr_arm('dr7', 'dr7', 10)}"
            f"def:\n  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_rdtsc" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem) alwaysinline nounwind {{\n"
            f'  %r = call {{ i32, i32 }} asm sideeffect "rdtsc", "={{ax}},={{dx}},~{{memory}}"()\n'
            f"  %lo = extractvalue {{ i32, i32 }} %r, 0\n"
            f"  %hi = extractvalue {{ i32, i32 }} %r, 1\n"
            f"  %lo64 = zext i32 %lo to i64\n"
            f"  %hi64 = zext i32 %hi to i64\n"
            f"  %sh = shl i64 %hi64, 32\n"
            f"  %v = or i64 %sh, %lo64\n"
            f"  ret i64 %v\n"
            f"}}"
        )
    if kind == "fear_sys_rdmsr" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem, i64 %msr) alwaysinline nounwind {{\n"
            f"  %m32 = trunc i64 %msr to i32\n"
            f'  %r = call {{ i32, i32 }} asm sideeffect "rdmsr", "={{ax}},={{dx}},{{cx}},~{{memory}}"(i32 %m32)\n'
            f"  %lo = extractvalue {{ i32, i32 }} %r, 0\n"
            f"  %hi = extractvalue {{ i32, i32 }} %r, 1\n"
            f"  %lo64 = zext i32 %lo to i64\n"
            f"  %hi64 = zext i32 %hi to i64\n"
            f"  %sh = shl i64 %hi64, 32\n"
            f"  %v = or i64 %sh, %lo64\n"
            f"  ret i64 %v\n"
            f"}}"
        )
    if kind == "fear_sys_wrmsr" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %msr, i64 %val) alwaysinline nounwind {{\n"
            f"  %m32 = trunc i64 %msr to i32\n"
            f"  %lo = trunc i64 %val to i32\n"
            f"  %hi64 = lshr i64 %val, 32\n"
            f"  %hi = trunc i64 %hi64 to i32\n"
            f'  call void asm sideeffect "wrmsr", "{{cx}},{{ax}},{{dx}},~{{memory}}"(i32 %m32, i32 %lo, i32 %hi)\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_pause" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem) alwaysinline nounwind {{\n"
            f'  call void asm sideeffect "pause", "~{{memory}}"()\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_invlpg" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %addr) alwaysinline nounwind {{\n"
            f"  %p = inttoptr i64 %addr to ptr\n"
            f'  call void asm sideeffect "invlpg ($0)", "r,~{{memory}}"(ptr %p)\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_swapgs" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem) alwaysinline nounwind {{\n"
            f'  call void asm sideeffect "swapgs", "~{{memory}}"()\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_clac" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem) alwaysinline nounwind {{\n"
            f'  call void asm sideeffect "clac", "~{{memory}},~{{dirflag}},~{{flags}}"()\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_stac" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem) alwaysinline nounwind {{\n"
            f'  call void asm sideeffect "stac", "~{{memory}},~{{dirflag}},~{{flags}}"()\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_wbinvd" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem) alwaysinline nounwind {{\n"
            f'  call void asm sideeffect "wbinvd", "~{{memory}}"()\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_int2c" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem) alwaysinline nounwind {{\n"
            f'  call void asm sideeffect "int $$0x2c", "~{{memory}}"()\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_xsetbv" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %idx, i64 %val) alwaysinline nounwind {{\n"
            f"  %c = trunc i64 %idx to i32\n"
            f"  %lo = trunc i64 %val to i32\n"
            f"  %hi64 = lshr i64 %val, 32\n"
            f"  %hi = trunc i64 %hi64 to i32\n"
            f'  call void asm sideeffect "xsetbv", "{{cx}},{{ax}},{{dx}},~{{memory}}"(i32 %c, i32 %lo, i32 %hi)\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_fxsave" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %addr) alwaysinline nounwind {{\n"
            f"  %p = inttoptr i64 %addr to ptr\n"
            f'  call void asm sideeffect "fxsave64 ($0)", "r,~{{memory}}"(ptr %p)\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_fxrstor" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %addr) alwaysinline nounwind {{\n"
            f"  %p = inttoptr i64 %addr to ptr\n"
            f'  call void asm sideeffect "fxrstor64 ($0)", "r,~{{memory}}"(ptr %p)\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_ldmxcsr" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %val) alwaysinline nounwind {{\n"
            f"  %slot = alloca i32, align 4\n"
            f"  %v32 = trunc i64 %val to i32\n"
            f"  store i32 %v32, ptr %slot, align 4\n"
            f'  call void asm sideeffect "ldmxcsr $0", "*m,~{{memory}}"(ptr elementtype(i32) %slot)\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_stmxcsr" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem) alwaysinline nounwind {{\n"
            f"  %slot = alloca i32, align 4\n"
            f'  call void asm sideeffect "stmxcsr $0", "=*m,~{{memory}}"(ptr elementtype(i32) %slot)\n'
            f"  %v32 = load i32, ptr %slot, align 4\n"
            f"  %v64 = zext i32 %v32 to i64\n"
            f"  ret i64 %v64\n"
            f"}}"
        )
    if kind == "fear_sys_cet" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem, i64 %op, i64 %val) alwaysinline nounwind {{\n"
            f"  ret i64 %val\n"
            f"}}"
        )
    if kind == "fear_sys_wrfsbase" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %val) alwaysinline nounwind {{\n"
            f'  call void asm sideeffect "wrfsbaseq $0", "r,~{{memory}}"(i64 %val)\n'
            f"  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_dt" and ret_ty == "i8":
        # Distinct dummy `i` operand arity per switch arm prevents LLVM 19 gvn-sink from merging asm ptrs.
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %op, i64 %addr) alwaysinline nounwind {{\n"
            f"  %p = inttoptr i64 %addr to ptr\n"
            f"  switch i64 %op, label %def [ i64 0, label %o0 i64 1, label %o1 i64 2, label %o2 i64 3, label %o3 i64 4, label %o4 ]\n"
            f'o0:\n  call void asm sideeffect "sgdt ($0)", "r,~{{memory}}"(ptr %p)\n  ret i8 0\n'
            f'o1:\n  call void asm sideeffect "lgdt ($0)", "r,i,~{{memory}}"(ptr %p, i32 0)\n  ret i8 0\n'
            f'o2:\n  call void asm sideeffect "sidt ($0)", "r,i,i,~{{memory}}"(ptr %p, i32 0, i32 0)\n  ret i8 0\n'
            f'o3:\n  call void asm sideeffect "lidt ($0)", "r,i,i,i,~{{memory}}"(ptr %p, i32 0, i32 0, i32 0)\n  ret i8 0\n'
            f'o4:\n  call void asm sideeffect "invlpg ($0)", "r,i,i,i,i,~{{memory}}"(ptr %p, i32 0, i32 0, i32 0, i32 0)\n  ret i8 0\n'
            f"def:\n  ret i8 0\n"
            f"}}"
        )
    if kind == "fear_sys_seg_rd" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem, i64 %idx) alwaysinline nounwind {{\n"
            f"  switch i64 %idx, label %def [ i64 0, label %s0 i64 1, label %s1 i64 2, label %s2 i64 3, label %s3 i64 4, label %s4 i64 5, label %s5 i64 6, label %s6 i64 7, label %s7 ]\n"
            f's0:\n  %v0 = call i16 asm sideeffect "movw %es, $0", "=r"()\n  %z0 = zext i16 %v0 to i64\n  ret i64 %z0\n'
            f's1:\n  %v1 = call i16 asm sideeffect "movw %cs, $0", "=r,i"(i32 0)\n  %z1 = zext i16 %v1 to i64\n  ret i64 %z1\n'
            f's2:\n  %v2 = call i16 asm sideeffect "movw %ss, $0", "=r,i,i"(i32 0, i32 0)\n  %z2 = zext i16 %v2 to i64\n  ret i64 %z2\n'
            f's3:\n  %v3 = call i16 asm sideeffect "movw %ds, $0", "=r,i,i,i"(i32 0, i32 0, i32 0)\n  %z3 = zext i16 %v3 to i64\n  ret i64 %z3\n'
            f's4:\n  %v4 = call i16 asm sideeffect "movw %fs, $0", "=r,i,i,i,i"(i32 0, i32 0, i32 0, i32 0)\n  %z4 = zext i16 %v4 to i64\n  ret i64 %z4\n'
            f's5:\n  %v5 = call i16 asm sideeffect "movw %gs, $0", "=r,i,i,i,i,i"(i32 0, i32 0, i32 0, i32 0, i32 0)\n  %z5 = zext i16 %v5 to i64\n  ret i64 %z5\n'
            f's6:\n  %v6 = call i16 asm sideeffect "sldtw $0", "=r,i,i,i,i,i,i"(i32 0, i32 0, i32 0, i32 0, i32 0, i32 0)\n  %z6 = zext i16 %v6 to i64\n  ret i64 %z6\n'
            f's7:\n  %v7 = call i16 asm sideeffect "strw $0", "=r,i,i,i,i,i,i,i"(i32 0, i32 0, i32 0, i32 0, i32 0, i32 0, i32 0)\n  %z7 = zext i16 %v7 to i64\n  ret i64 %z7\n'
            f"def:\n  ret i64 0\n"
            f"}}"
        )
    if kind == "fear_sys_cpuid" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %leaf, i64 %subleaf) alwaysinline nounwind {{\n"
            f"  %l32 = trunc i64 %leaf to i32\n"
            f"  %s32 = trunc i64 %subleaf to i32\n"
            f'  %r = call {{ i32, i32, i32, i32 }} asm sideeffect "cpuid", "={{ax}},={{bx}},={{cx}},={{dx}},{{ax}},{{cx}},~{{memory}}"(i32 %l32, i32 %s32)\n'
            f"  %v0 = extractvalue {{ i32, i32, i32, i32 }} %r, 0\n"
            f"  %z0 = zext i32 %v0 to i64\n"
            f"  ret i64 %z0\n"
            f"}}"
        )
    if kind == "fear_sys_cpuid_reg" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(i64 %leaf, i64 %subleaf, i64 %reg) alwaysinline nounwind {{\n"
            f"  %l32 = trunc i64 %leaf to i32\n"
            f"  %s32 = trunc i64 %subleaf to i32\n"
            f'  %r = call {{ i32, i32, i32, i32 }} asm sideeffect "cpuid", "={{ax}},={{bx}},={{cx}},={{dx}},{{ax}},{{cx}},~{{memory}}"(i32 %l32, i32 %s32)\n'
            f"  switch i64 %reg, label %def [ i64 0, label %r0 i64 1, label %r1 i64 2, label %r2 i64 3, label %r3 ]\n"
            f"r0:\n  %v0 = extractvalue {{ i32, i32, i32, i32 }} %r, 0\n  %z0 = zext i32 %v0 to i64\n  ret i64 %z0\n"
            f"r1:\n  %v1 = extractvalue {{ i32, i32, i32, i32 }} %r, 1\n  %z1 = zext i32 %v1 to i64\n  ret i64 %z1\n"
            f"r2:\n  %v2 = extractvalue {{ i32, i32, i32, i32 }} %r, 2\n  %z2 = zext i32 %v2 to i64\n  ret i64 %z2\n"
            f"r3:\n  %v3 = extractvalue {{ i32, i32, i32, i32 }} %r, 3\n  %z3 = zext i32 %v3 to i64\n  ret i64 %z3\n"
            f"def:\n  ret i64 0\n"
            f"}}"
        )
    if kind == "fear_sys_port_in" and ret_ty == "i64":
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem, i64 %port, i64 %w) alwaysinline nounwind {{\n"
            f"  %p16 = trunc i64 %port to i16\n"
            f"  switch i64 %w, label %def [ i64 1, label %w1 i64 2, label %w2 i64 4, label %w4 ]\n"
            f'w1:\n  %v1 = call i8 asm sideeffect "inb $1, $0", "={{ax}},N{{dx}},~{{memory}}"(i16 %p16)\n  %z1 = zext i8 %v1 to i64\n  ret i64 %z1\n'
            f'w2:\n  %v2 = call i16 asm sideeffect "inw $1, $0", "={{ax}},N{{dx}},i,~{{memory}}"(i16 %p16, i32 0)\n  %z2 = zext i16 %v2 to i64\n  ret i64 %z2\n'
            f'w4:\n  %v4 = call i32 asm sideeffect "inl $1, $0", "={{ax}},N{{dx}},i,i,~{{memory}}"(i16 %p16, i32 0, i32 0)\n  %z4 = zext i32 %v4 to i64\n  ret i64 %z4\n'
            f"def:\n  ret i64 0\n"
            f"}}"
        )
    if kind == "fear_sys_port_out" and ret_ty == "i8":
        return (
            f"define available_externally fastcc i8 @{sym}(ptr %mem, i64 %port, i64 %val, i64 %w) alwaysinline nounwind {{\n"
            f"  %p16 = trunc i64 %port to i16\n"
            f"  switch i64 %w, label %def [ i64 1, label %w1 i64 2, label %w2 i64 4, label %w4 ]\n"
            f'w1:\n  %v1 = trunc i64 %val to i8\n  call void asm sideeffect "outb $0, $1", "{{ax}},N{{dx}},~{{memory}}"(i8 %v1, i16 %p16)\n  ret i8 0\n'
            f'w2:\n  %v2 = trunc i64 %val to i16\n  call void asm sideeffect "outw $0, $1", "{{ax}},N{{dx}},i,~{{memory}}"(i16 %v2, i16 %p16, i32 0)\n  ret i8 0\n'
            f'w4:\n  %v4 = trunc i64 %val to i32\n  call void asm sideeffect "outl $0, $1", "{{ax}},N{{dx}},i,i,~{{memory}}"(i32 %v4, i16 %p16, i32 0, i32 0)\n  ret i8 0\n'
            f"def:\n  ret i8 0\n"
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
    if kind == "fear_atomic_bt" and ret_ty == "i64":
        def _bt_arm(bw: int, ty: str, sfx: str, sh: int, m: int) -> str:
            if sh:
                idx_s = (
                    f"  %wi{bw} = ashr i64 %bit, {sh}\n"
                    f"  %wp{bw} = getelementptr {ty}, ptr %p, i64 %wi{bw}\n"
                    f"  %bm{bw} = and i64 %bit, {m}\n"
                    f"  %bi{bw} = trunc i64 %bm{bw} to {ty}\n"
                )
                ptr_s, arg_s = f"%wp{bw}", f"{ty} %bi{bw}"
            else:
                idx_s, ptr_s, arg_s = "", "%p", "i64 %bit"
            def _bt_arm_op(opn: str) -> str:
                # Distinct dummy `i` operand arity avoids LLVM 19 gvn-sink merging
                # sibling bts/btr/btc inline-asm calls into an illegal `select` of asm ptrs.
                if opn == "bts":
                    extra_c, extra_a = "", ""
                elif opn == "btr":
                    extra_c, extra_a = ",i", ", i32 0"
                else:
                    extra_c, extra_a = ",i,i", ", i32 0, i32 0"
                return (
                    f"w{bw}_{opn}:\n"
                    f'  %c{bw}_{opn} = call i8 asm sideeffect "lock {opn}{sfx} $2, ($1)", "={{@ccc}},r,r{extra_c},~{{dirflag}},~{{fpsr}},~{{memory}}"(ptr {ptr_s}, {arg_s}{extra_a})\n'
                    f"  %r{bw}_{opn} = zext i8 %c{bw}_{opn} to i64\n  ret i64 %r{bw}_{opn}"
                )
            ops = "\n".join(_bt_arm_op(opn) for opn in ("bts", "btr", "btc"))
            return (
                f"w{bw}:\n{idx_s}"
                f"  switch i64 %op, label %zero [ i64 0, label %w{bw}_bts i64 1, label %w{bw}_btr i64 2, label %w{bw}_btc ]\n"
                f"{ops}\n"
            )
        return (
            f"define available_externally fastcc i64 @{sym}(ptr %mem, i64 %op, i64 %bw, i64 %addr, i64 %bit) alwaysinline nounwind {{\n"
            f"  %p = inttoptr i64 %addr to ptr\n"
            f"  switch i64 %bw, label %w8 [ i64 2, label %w2 i64 4, label %w4 ]\n"
            f"{_bt_arm(2, 'i16', 'w', 4, 15)}{_bt_arm(4, 'i32', 'l', 5, 31)}{_bt_arm(8, 'i64', 'q', 0, 0)}"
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

    def _apply_fear_body(kind: str, ret_ty: str, sym: str, orig: str, linkage: str) -> str:
        nonlocal need_img_base_glob, replaced
        body = _fear_inline_body(
            kind,
            ret_ty,
            sym,
            legacy_xmm_hi=legacy_xmm_hi,
            xmm0_off=xmm0_off,
            xmm_ptr_off=xmm_ptr_off,
        )
        if body is None:
            return orig
        if linkage != "available_externally":
            body = body.replace("define available_externally ", f"define {linkage} ", 1)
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

    def _sub_fear(m: re.Match[str]) -> str:
        ret_ty, sym, kind = m.group(1), m.group(2), m.group(3)
        return _apply_fear_body(kind, ret_ty, sym, m.group(0), "available_externally")

    def _sub_fear_def(m: re.Match[str]) -> str:
        orig_lnk, ret_ty, sym, kind = m.group(1), m.group(2), m.group(3), m.group(4)
        out_lnk = "linkonce_odr" if orig_lnk == "hidden" else ("internal" if orig_lnk == "internal" else "available_externally")
        return _apply_fear_body(kind, ret_ty, sym, m.group(0), out_lnk)

    out = _NATIVE_INLINE_DECL_RE.sub(_sub, text)
    out = _FEAR_INLINE_DEF_RE.sub(_sub_fear_def, out)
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
        pc_re = re.compile(rf"{re.escape(pc_slot)}(?![\w.$-])")
        escaped = False
        for ln in body.splitlines():
            ls = ln.strip()
            if not pc_re.search(ls):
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


def parse_pe_exports_with_sidecar(raw: bytes, pe: dict, dll_path: pathlib.Path) -> dict[str, int]:
    """Return {export_name: rva}, resolving NONAME ordinal or map-only exports via `<dll>.exports.json`."""
    out = parse_pe_exports(raw, pe)
    sidecar = dll_path.with_name(dll_path.name + ".exports.json")
    if not sidecar.is_file():
        return out
    side_data = json.loads(sidecar.read_text(encoding="utf-8"))
    if isinstance(side_data, dict) and isinstance(side_data.get("rvas"), dict):
        for sym, fn_rva in side_data["rvas"].items():
            if fn_rva:
                out[str(sym)] = int(fn_rva)
        return out
    exp_rva, exp_sz = _data_dir(pe, DATA_DIR_EXPORT)
    if exp_rva == 0 or exp_sz == 0:
        return out
    off = rva_to_off(pe["secs"], exp_rva, len(raw))
    if off is None:
        return out
    ord_base = struct.unpack_from("<I", raw, off + 16)[0]
    num_funcs, _, funcs_rva, _, _ = struct.unpack_from("<IIIII", raw, off + 20)
    funcs_off = rva_to_off(pe["secs"], funcs_rva, len(raw))
    if funcs_off is None:
        return out
    for sym, ordinal in side_data.items():
        idx = int(ordinal) - ord_base
        if 0 <= idx < num_funcs:
            fn_rva = struct.unpack_from("<I", raw, funcs_off + idx * 4)[0]
            if fn_rva:
                out[str(sym)] = fn_rva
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


def parse_pe_dvrt_imm_rvas(raw: bytes, pe: dict) -> frozenset[int]:
    """Return verified executable-section `movabs r64, imm64` DVRT slot RVAs (`sym >= 0x10000`)."""
    lc_rva, _ = _data_dir(pe, DATA_DIR_LOAD_CONFIG)
    if lc_rva == 0:
        return frozenset()
    lc_off = rva_to_off(pe["secs"], lc_rva, len(raw))
    if lc_off is None or lc_off + 0xE6 > len(raw):
        return frozenset()
    dvrt_off = struct.unpack_from("<I", raw, lc_off + 0xE0)[0]
    dvrt_sec_1based = struct.unpack_from("<H", raw, lc_off + 0xE4)[0]
    if dvrt_sec_1based == 0 or dvrt_sec_1based > len(pe["secs"]):
        return frozenset()
    base = pe["secs"][dvrt_sec_1based - 1].rptr + dvrt_off
    if base + 8 > len(raw):
        return frozenset()
    ver, sz = struct.unpack_from("<II", raw, base)
    if ver != 1 or base + 8 + sz > len(raw):
        return frozenset()
    out: set[int] = set()
    pos, end = base + 8, base + 8 + sz
    while pos + 12 <= end:
        sym, bsz = struct.unpack_from("<QI", raw, pos)
        ds, de = pos + 12, pos + 12 + bsz
        if bsz == 0 or de > end:
            break
        if sym >= 0x10000:
            p = ds
            while p + 8 <= de:
                prva, blksz = struct.unpack_from("<II", raw, p)
                if blksz < 8 or p + blksz > de:
                    break
                cur = p + 8
                lim = p + blksz
                while cur + 2 <= lim:
                    ent = struct.unpack_from("<H", raw, cur)[0]
                    if ent != 0:
                        r = prva + (ent & 0xFFF)
                        sec = next((s for s in pe["secs"] if s.va <= r < s.va + max(s.vsize, s.rsize)), None)
                        off = rva_to_off(pe["secs"], r, len(raw))
                        if (
                            sec is not None
                            and (sec.chars & 0x20000000)
                            and off is not None
                            and off >= 2
                            and raw[off - 2] in (0x48, 0x49)
                            and 0xB8 <= raw[off - 1] <= 0xBF
                        ):
                            out.add(r)
                    cur += 2
                p += blksz
        pos = de
    return frozenset(out)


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


# Native RVAs whose exact instruction addresses or raw hardware entry frames cannot be wrapped:
# - `0x6B7290`: `MmAccessFault` matches `ExpInterlockedPopEntrySListFault` RIPs inside `0x6b7290..0x6b72c4`.
# - `0x6AF7C0`: `KxStartSystemThread` reads raw `KSTART_FRAME` at `[rsp/rsp+8/rsp+16]` before calling `__guard_dispatch_icall`.
# - `_local_unwind` + `__finally` callers (`0x7C7458`, `0xBED260`, `0xC7C2E4`, `0xC7C30D`, `0xC7D1FE`):
#   pass virtual `mem.sp` frame pointers and native `TargetIp`s to `nt!_local_unwind`, which expects a real hardware frame.
MUST_STAY_NATIVE_RVAS = frozenset({
    0x6B7290, 0x6AF7C0,
    0x7C7458, 0xBED260, 0xC7C2E4, 0xC7C30D, 0xC7D1FE,
})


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
        if (
            (e.safe == 1 and e.size >= 5 and (e.native_sym or e.export_sym))
            or (include_short_exports and e.safe == 1 and e.size < 5 and bool(e.export_sym))
        )
        and e.rva not in MUST_STAY_NATIVE_RVAS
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
_FLEX_NB_XMM_MEMCPY_RE = re.compile(
    r"^\s*call\s+void\s+@llvm\.memcpy\.p0\.p0\.i64\(ptr\s+nonnull\s+align\s+8\s+(%slot_\d+),\s*ptr\s+nonnull\s+align\s+8\s+(%areg_\d+),\s*i64\s+72,\s*i1\s+false\)\s*$",
    re.MULTILINE,
)
_BRIDGE_IMG_VA_RE = re.compile(
    r"call\s+fastcc\s+i64\s+@blood\$fear_out_fear_out\.fear_img_va\$[0-9a-f]+\(i64\s+(\d+)\)"
)
_SP_CALL_RE = re.compile(
    r"(call\s+i64\s+(?:\([^)]*\)\s+)?@)flex_native_call_x64_sp(\()"
)


def _rewrite_mem_bridges(
    text: str,
    mem_bridge_rvas: frozenset[int],
    sp8_mem_rvas: frozenset[int] = frozenset(),
    sp0_mem_rvas: frozenset[int] = frozenset(),
    sp14_mem_rvas: frozenset[int] = frozenset(),
) -> tuple[str, int]:
    """Use compact `sp0_mem` (56 B), `sp8_mem` (88 B), `sp14_mem` (136 B), or `sp_mem` (280 B) for `rax`/`xmm0` bridges."""
    if not mem_bridge_rvas or "@flex_native_call_x64_sp(" not in text:
        return text, 0
    total = 0
    used: dict[str, bool] = {
        "flex_native_call_x64_sp0_mem": False,
        "flex_native_call_x64_sp8_mem": False,
        "flex_native_call_x64_sp14_mem": False,
        "flex_native_call_x64_sp_mem": False,
    }
    out_parts: list[str] = []
    pos = 0
    call_pat = re.compile(
        r"call\s+i64\s+(?:\([^)]*\)\s+)?@flex_native_call_x64_sp\(([^,]+,[^,]+,[^,]+,[^,]+,[^,]+),\s*i64\s+[^)]+\)"
    )
    for m in _IR_DEF_RE.finditer(text):
        out_parts.append(text[pos : m.start()])
        fn = m.group(0)
        pos = m.end()
        if "@flex_native_call_x64_sp(" in fn and "fear_img_va$" in fn and len(fn) < 2500 and "ptr noalias nonnull align 8 dereferenceable(64) %arg_0" in fn:
            vas = _BRIDGE_IMG_VA_RE.findall(fn)
            if len(vas) == 1:
                rva_v = int(vas[0])
                if rva_v in mem_bridge_rvas:
                    if rva_v in sp0_mem_rvas:
                        sym = "flex_native_call_x64_sp0_mem"
                    elif rva_v in sp8_mem_rvas:
                        sym = "flex_native_call_x64_sp8_mem"
                    elif rva_v in sp14_mem_rvas:
                        sym = "flex_native_call_x64_sp14_mem"
                    else:
                        sym = "flex_native_call_x64_sp_mem"
                    fn, n = call_pat.subn(rf"call i64 @{sym}(\1, ptr %arg_0)", fn)
                    if n:
                        used[sym] = True
                        total += n
        out_parts.append(fn)
    out_parts.append(text[pos:])
    if not total:
        return text, 0
    out = "".join(out_parts)
    for sym, is_used in used.items():
        if is_used and f"declare i64 @{sym}(" not in out:
            out = out.replace(
                f'target triple = "{TARGET_TRIPLE}"',
                f'target triple = "{TARGET_TRIPLE}"\ndeclare i64 @{sym}(i64, i64, i64, i64, i64, ptr) nounwind',
                1,
            )
    return out, total


def _rewrite_sp8_bridges(
    text: str,
    sp8_rvas: frozenset[int],
    sp14_rvas: frozenset[int] = frozenset(),
    sp0_rvas: frozenset[int] = frozenset(),
) -> tuple[str, int]:
    """Use compact `sp0` (40 B, <=4 args), `sp8` (72 B, <=8 args), or `sp14` (120 B, <=14 args) instead of 264-byte `sp`."""
    if (not sp0_rvas and not sp8_rvas and not sp14_rvas) or "@flex_native_call_x64_sp(" not in text:
        return text, 0
    total = 0
    used: dict[str, bool] = {
        "flex_native_call_x64_sp0": False,
        "flex_native_call_x64_sp8": False,
        "flex_native_call_x64_sp14": False,
    }
    out_parts: list[str] = []
    pos = 0
    for m in _IR_DEF_RE.finditer(text):
        out_parts.append(text[pos : m.start()])
        fn = m.group(0)
        pos = m.end()
        if "@flex_native_call_x64_sp(" in fn and "fear_img_va$" in fn and len(fn) < 2500:
            vas = _BRIDGE_IMG_VA_RE.findall(fn)
            if len(vas) == 1:
                rva_v = int(vas[0])
                sym = ""
                if rva_v in sp0_rvas:
                    sym = "flex_native_call_x64_sp0"
                elif rva_v in sp8_rvas:
                    sym = "flex_native_call_x64_sp8"
                elif rva_v in sp14_rvas:
                    sym = "flex_native_call_x64_sp14"
                if sym:
                    fn, n = _SP_CALL_RE.subn(rf"\1{sym}\2", fn)
                    if n:
                        used[sym] = True
                        total += n
        out_parts.append(fn)
    out_parts.append(text[pos:])
    if not total:
        return text, 0
    out = "".join(out_parts)
    for sym, is_used in used.items():
        if is_used and f"declare i64 @{sym}(" not in out:
            out = out.replace(
                f'target triple = "{TARGET_TRIPLE}"',
                f'target triple = "{TARGET_TRIPLE}"\ndeclare i64 @{sym}(i64, i64, i64, i64, i64, i64) nounwind',
                1,
            )
    return out, total


_RSP_MEM_OP_RE = re.compile(r"(-?0x[0-9a-f]+)?\(%rsp(?:,[^)]+)?\)")
_JCC_TGT_RE = re.compile(r"\t(j[a-z]+)\t0x([0-9a-f]+)")


_LEAF_SP8_ALLOWED_TOKENS = frozenset({
    "mid_target",
    "pdata_interior",
    "calls_custom_abi",
    "dvrt_va_in_body",
    "seh_handler",
    "reads_retaddr",
    "large_var_bank",
    "calls_chkstk",
})
_LEAF_SP8_FORBIDDEN_OPS = (
    "call", "push", "pop", "enter", "leave", "syscall", "sysret",
    "int\t", "iret", "%rbp", "%ebp", "%esp", "<unknown>",
)
_LEAF_SP8_RSP_BAD_RE = re.compile(r"\(%rsp\s*,|-%?0x|\(%rsp\).*%rsp|,\s*%rsp\b")
_LEAF_SP8_RSP_DISP_RE = re.compile(r"(-?(?:0x)?[0-9a-fA-F]+)\(%rsp\)")
_LEAF_SP8_JMP_TGT_RE = re.compile(r"\t0x([0-9a-f]+)")


def _scan_leaf_sp8_rvas(
    base_ntoskrnl: pathlib.Path,
    eff_manifest: list[ManifestEntry],
    sp28_rvas: list[int],
) -> set[int]:
    """Strictly prove zero-frame <=8-arg leaf `safe=0` targets so they route to `sp8` (72 B) not `sp28` (264 B)."""
    objdump = north_toolchain.find_llvm_objdump()
    if not objdump or not base_ntoskrnl.is_file() or not sp28_rvas:
        return set()
    sp28_set = set(sp28_rvas)
    pe_data = base_ntoskrnl.read_bytes()
    pe_off = struct.unpack_from("<I", pe_data, 0x3C)[0]
    img_base = struct.unpack_from("<Q", pe_data, pe_off + 24 + 24)[0]
    cands: list[tuple[int, int]] = []
    for e in eff_manifest:
        if e.safe or e.rva not in sp28_set or not (0 < e.size <= 2048):
            continue
        toks = {t.strip() for t in e.reason.split(",") if t.strip()}
        if toks and toks <= _LEAF_SP8_ALLOWED_TOKENS:
            cands.append((e.rva, e.size))
    proved: set[int] = set()
    for r, sz in cands:
        out = subprocess.check_output(
            [objdump, "-d", f"--start-address=0x{img_base + r:x}", f"--stop-address=0x{img_base + r + sz:x}", str(base_ntoskrnl)],
            text=True,
        )
        ins = [l for l in out.splitlines() if "\t" in l and l[:1].isdigit()]
        if not ins:
            continue
        ok = True
        has_ret = False
        for l in ins:
            op = l.split("\t", 1)[1].strip()
            if any(x in op for x in _LEAF_SP8_FORBIDDEN_OPS):
                ok = False
                break
            if "%rsp" in op:
                if _LEAF_SP8_RSP_BAD_RE.search(op) or "%xmm" in op or "%ymm" in op or "%zmm" in op:
                    ok = False
                    break
                for d in _LEAF_SP8_RSP_DISP_RE.findall(op):
                    val = int(d, 16) if ("0x" in d or any(c in "abcdefABCDEF" for c in d)) else int(d, 10)
                    if val < 0 or val >= 0x48:
                        ok = False
                        break
                if not ok:
                    break
            if op.startswith("ret"):
                has_ret = True
            elif op.startswith(("jmp", "j")):
                jt = _LEAF_SP8_JMP_TGT_RE.search(op)
                if "*" in op or not jt:
                    ok = False
                    break
                tgt = int(jt.group(1), 16) - img_base
                if not (r <= tgt < r + sz):
                    ok = False
                    break
        if ok and has_ret:
            proved.add(r)
    return proved


_COPIED_CODE_TEMPLATE_PREFIXES = (
    b"\x2e\x48\x31\x11",  # xorq %rdx, %cs:(%rcx) (Win11 INIT copied decrypt stub template, e.g. sub_140c18690)
)


_BAD_SP_TIER_REASONS = (
    "data_not_code",
    "custom_abi_livein",
    "import_thunk",
    "dvrt_in_first5",
    "unknown",
    "special_abi",
    "invalid_insn",
    "int29_stub",
    "retpoline_rax",
    "xmm_abi_livein",
    "cfg_helper",
    "cfg_dispatch",
)


def _classify_sp_tiers(
    eff_manifest: list[ManifestEntry],
    proven_arg_off: dict[int, int],
    *,
    leaf_sp8: set[int] | frozenset[int] = frozenset(),
) -> dict[str, frozenset[int]]:
    """Classify `safe=0` RVAs strictly into `sp28`/`sp0`/`sp8`/`sp14` (and `*_mem`) tiers.

    Never assumes an unproven `safe=0` target takes <= 8 args based on missing reason tokens:
    every `safe=0` RVA starts in `sp28_rvas`, and `sp0`/`sp8`/`sp14` require a positive CFG+`.pdata`
    bound in `proven_arg_off` (or a strict zero-frame leaf proof in `leaf_sp8` for `sp28_rvas`,
    or a short non-`stack_args` `Zw*` syscall stub for `sp14_rvas`).
    """
    mem_bridge_rvas = frozenset(
        e.rva for e in eff_manifest
        if not e.safe and (
            e.preserve_rax in (1, 2)
            or "custom_abi" in e.reason
            or "xmm" in e.reason
        )
    )
    tier_ok = {
        e.rva for e in eff_manifest
        if not e.safe and not any(b in e.reason for b in _BAD_SP_TIER_REASONS)
    }
    proved_sp8 = {r for r in tier_ok if r in proven_arg_off and proven_arg_off[r] <= 0x40}
    drop_sp28 = set(leaf_sp8) | proved_sp8
    sp28_rvas = frozenset(
        e.rva for e in eff_manifest
        if not e.safe and e.rva not in drop_sp28
    )
    sp0_rvas = frozenset(
        e.rva for e in eff_manifest
        if not e.safe
        and e.rva not in mem_bridge_rvas
        and e.rva in tier_ok
        and e.rva in proven_arg_off
        and proven_arg_off[e.rva] <= 0x20
    )
    sp8_rvas = frozenset(
        e.rva for e in eff_manifest
        if not e.safe
        and e.rva not in mem_bridge_rvas
        and e.rva not in sp0_rvas
        and e.rva in proved_sp8
    )
    sp0_mem_rvas = frozenset(
        e.rva for e in eff_manifest
        if e.rva in mem_bridge_rvas
        and e.rva in tier_ok
        and e.rva in proven_arg_off
        and proven_arg_off[e.rva] <= 0x20
    )
    sp8_mem_rvas = frozenset(
        e.rva for e in eff_manifest
        if e.rva in mem_bridge_rvas
        and e.rva not in sp0_mem_rvas
        and e.rva in proved_sp8
    )
    sp14_mem_rvas = frozenset(
        e.rva for e in eff_manifest
        if e.rva in mem_bridge_rvas
        and e.rva not in sp0_mem_rvas
        and e.rva not in sp8_mem_rvas
        and e.rva in tier_ok
        and e.rva in proven_arg_off
        and proven_arg_off[e.rva] <= 0x70
    )
    sp14_rvas = frozenset(
        e.rva for e in eff_manifest
        if not e.safe
        and e.rva not in mem_bridge_rvas
        and e.rva not in sp0_rvas
        and e.rva not in sp8_rvas
        and (
            (e.name.startswith("Zw") and e.size <= 40 and "stack_args" not in e.reason)
            or (
                e.rva in tier_ok
                and e.rva in proven_arg_off
                and proven_arg_off[e.rva] <= 0x70
            )
        )
    )
    return {
        "mem_bridge_rvas": mem_bridge_rvas,
        "sp28_rvas": sp28_rvas,
        "sp0_rvas": sp0_rvas,
        "sp8_rvas": sp8_rvas,
        "sp14_rvas": sp14_rvas,
        "sp0_mem_rvas": sp0_mem_rvas,
        "sp8_mem_rvas": sp8_mem_rvas,
        "sp14_mem_rvas": sp14_mem_rvas,
    }


def _scan_safe_sp_tiers(
    base_ntoskrnl: pathlib.Path,
    eff_manifest: list[ManifestEntry],
) -> dict[int, int]:
    """Conservatively prove max `entry_rsp` arg offset for safe=0 targets in `.text`/`PAGE`/`INIT`.

    Returns `rva -> max_entry_rsp_off` (e.g. `<= 0x20` -> `sp0`, `<= 0x40` -> `sp8`, `<= 0x70` -> `sp14`).
    Only accepts functions with a single non-chained v1/v2 `.pdata` entry, no frame register, no
    escaping `%rsp` pointer or post-prologue `sub`/`and`/`push`/`xchg`/`mov %rsp,`, no indexed
    `(%rsp, reg)`, no `(%rsp)` reads after epilogue `pop`, no indirect `jmp *`, and no direct
    `jmp` outside `[begin, end)`.
    """
    objdump = north_toolchain.find_llvm_objdump()
    if not objdump or not base_ntoskrnl.is_file():
        return {}
    pe_data = base_ntoskrnl.read_bytes()
    pe_off = struct.unpack_from("<I", pe_data, 0x3C)[0]
    nsec = struct.unpack_from("<H", pe_data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", pe_data, pe_off + 20)[0]
    img_base = struct.unpack_from("<Q", pe_data, pe_off + 24 + 24)[0]
    sec_rows: list[tuple[str, int, int, int, int, int]] = []
    for i in range(nsec):
        s = pe_data[pe_off + 24 + opt_sz + i * 40 : pe_off + 24 + opt_sz + (i + 1) * 40]
        nm = s[:8].rstrip(b"\0").decode("ascii", "replace")
        vs, va, rs, ro = struct.unpack_from("<IIII", s, 8)
        chars = struct.unpack_from("<I", s, 36)[0]
        sec_rows.append((nm, va, vs, ro, rs, chars))

    def _r2o(rva: int) -> int | None:
        for _nm, va, vs, ro, rs, _ch in sec_rows:
            if va <= rva < va + max(vs, rs):
                return ro + (rva - va)
        return None

    # Resolve well-known kernel noreturn exports from the target PE EAT so CFG analysis
    # stops cleanly after `callq KeBugCheckEx; nop` instead of falling past chunk end.
    noreturn_rvas: set[int] = set()
    exp_va, exp_sz = struct.unpack_from("<II", pe_data, pe_off + 24 + 112)
    exp_off = _r2o(exp_va) if exp_va and exp_sz else None
    if exp_off is not None and exp_off + 40 <= len(pe_data):
        _nf, n_names, af_rva, an_rva, ao_rva = struct.unpack_from("<IIIII", pe_data, exp_off + 20)
        af_o, an_o, ao_o = _r2o(af_rva), _r2o(an_rva), _r2o(ao_rva)
        if af_o is not None and an_o is not None and ao_o is not None:
            for ni in range(n_names):
                if an_o + 4 * (ni + 1) > len(pe_data) or ao_o + 2 * (ni + 1) > len(pe_data):
                    break
                nr = struct.unpack_from("<I", pe_data, an_o + 4 * ni)[0]
                no = _r2o(nr)
                if no is None:
                    continue
                end_z = pe_data.find(b"\0", no)
                if end_z < 0:
                    continue
                enm = pe_data[no:end_z]
                if enm in (b"KeBugCheck", b"KeBugCheckEx", b"HalBugCheckSystem", b"PoShutdownBugCheck"):
                    oi = struct.unpack_from("<H", pe_data, ao_o + 2 * ni)[0]
                    if af_o + 4 * (oi + 1) <= len(pe_data):
                        noreturn_rvas.add(struct.unpack_from("<I", pe_data, af_o + 4 * oi)[0])
    call_tgt_re = re.compile(r"\tcallq?\t0x([0-9a-f]+)\b")

    exc_va, exc_sz = struct.unpack_from("<II", pe_data, pe_off + 24 + 112 + 3 * 8)
    eo = _r2o(exc_va)
    if eo is None or exc_sz < 12:
        return {}
    pdata_by_beg: dict[int, tuple[int, int]] = {}
    all_begs: set[int] = set()
    chained_targets: set[int] = set()
    for k in range(0, exc_sz - 11, 12):
        b, e, u = struct.unpack_from("<III", pe_data, eo + k)
        if b == 0 and e == 0:
            break
        pdata_by_beg[b] = (e, u)
        all_begs.add(b)
        uoff = _r2o(u)
        if uoff is not None and uoff + 4 <= len(pe_data):
            vf, _pr, nc, _fr = struct.unpack_from("<BBBB", pe_data, uoff)
            if ((vf >> 3) & 4) != 0:
                ch_off = uoff + 4 + ((nc + 1) & ~1) * 2
                if ch_off + 12 <= len(pe_data):
                    cb, _ce, _cu = struct.unpack_from("<III", pe_data, ch_off)
                    chained_targets.add(cb)

    def _uw_size_prolog(uw_rva: int) -> tuple[int, int] | None:
        off = _r2o(uw_rva)
        if off is None or off + 4 > len(pe_data):
            return None
        vf, pr, nc, fr = struct.unpack_from("<BBBB", pe_data, off)
        ver = vf & 7
        if ver not in (1, 2) or ((vf >> 3) & 4) != 0 or fr != 0:
            return None
        sz = 0
        i = 0
        while i < nc:
            _co, oi = struct.unpack_from("<BB", pe_data, off + 4 + i * 2)
            op = oi & 0xF
            info = oi >> 4
            if ver == 2 and op == 6:  # UWOP_EPILOG
                i += 1
                continue
            if op == 0:
                sz += 8
                i += 1
            elif op == 1:
                if info == 0:
                    if i + 1 >= nc:
                        return None
                    sz += struct.unpack_from("<H", pe_data, off + 4 + (i + 1) * 2)[0] * 8
                    i += 2
                else:
                    if i + 2 >= nc:
                        return None
                    sz += struct.unpack_from("<I", pe_data, off + 4 + (i + 1) * 2)[0]
                    i += 3
            elif op == 2:
                sz += info * 8 + 8
                i += 1
            elif op in (4, 8):
                i += 2
            elif op in (5, 9):
                i += 3
            else:
                return None
        return sz, pr

    scan_secs = [
        (nm, va, vs) for nm, va, vs, _ro, _rs, ch in sec_rows
        if (ch & 0x20000000) != 0 and nm in (".text", "PAGE", "INIT") and vs > 0
    ]
    # Allow `raw_priv`, `tail_to_raw_priv`, `reads_retaddr`, `stack_args`, and `calls_custom_abi`
    # because the CFG + unwind verifier below measures exact `entry_rsp` arg offsets directly.
    bad_reasons = (
        "data_not_code",
        "custom_abi_livein",
        "import_thunk",
        "unknown",
        "special_abi",
        "invalid_insn",
        "int29_stub",
        "retpoline_rax",
        "xmm_abi_livein",
        "cfg_helper",
        "cfg_dispatch",
    )
    # Group chained `.pdata` chunks (UNW_FLAG_CHAININFO = 4) by root entry RVA.
    def _chain_root(b: int) -> int:
        seen: set[int] = set()
        cur = b
        while cur in pdata_by_beg and cur not in seen:
            seen.add(cur)
            _ce, cu = pdata_by_beg[cur]
            uoff = _r2o(cu)
            if uoff is None or uoff + 4 > len(pe_data):
                return cur
            vf, _pr, nc, _fr = struct.unpack_from("<BBBB", pe_data, uoff)
            if ((vf >> 3) & 4) == 0:
                return cur
            ch_off = uoff + 4 + ((nc + 1) & ~1) * 2
            if ch_off + 12 > len(pe_data):
                return cur
            cur = struct.unpack_from("<I", pe_data, ch_off)[0]
        return cur

    chunks_by_root: dict[int, list[tuple[int, int, int]]] = {}
    for b, (e, u) in pdata_by_beg.items():
        chunks_by_root.setdefault(_chain_root(b), []).append((b, e, u))

    mem_alias_re = re.compile(r"(-?(?:0x[0-9a-f]+|\d+))?\(%(rsp|rbp|r11|rax)\b([^)]*)\)")
    mov_reg_reg_re = re.compile(r"\tmovq\t%(rsp|rbp|r11|rax),\s*%([a-z0-9]+)\b")
    lea_alias_re = re.compile(r"\tleaq\t(-?(?:0x[0-9a-f]+|\d+))?\(%(rsp|rbp|r11|rax)\),\s*%([a-z0-9]+)\b")
    sub_rsp_re = re.compile(r"\tsubq\t\$(0x[0-9a-f]+|\d+),\s*%rsp\b")
    add_rsp_re = re.compile(r"\taddq\t\$(0x[0-9a-f]+|\d+),\s*%rsp\b")
    push_re = re.compile(r"\tpush[ql]?\t")
    pop_re = re.compile(r"\tpop[ql]?\t")
    ret_re = re.compile(r"\t(?:ret\w*|ud2|int3|iret\w*|sysret\w*|hlt)\b")
    bad_stk_op_re = re.compile(r"\t(?:leave[ql]?|enter|pushf[qd]?|popf[qd]?)\b")
    rbp_write_re = re.compile(r",\s*%(?:r|e)?bp[l]?\b|\tpop[ql]?\t%rbp\b|\t(?:inc|dec|neg|not|xchg)\w*\s+%(?:r|e)?bp[l]?\b")
    r11_write_re = re.compile(r",\s*%r11[dwb]?\b|\tpop[ql]?\t%r11\b|\t(?:inc|dec|neg|not|xchg)\w*\s+%r11[dwb]?\b")
    rax_write_re = re.compile(r",\s*%(?:r|e)?ax\b|,\s*%a[lh]\b|\tpop[ql]?\t%rax\b|\t(?:inc|dec|neg|not|xchg|bswap)\w*\s+%(?:r|e)?ax\b|\t(?:call|cpuid|rdtsc|rdtscp|rdmsr|rdpmc|xgetbv|lahf|in[bwl]|lods|scas|cmpxchg|xadd|mul|imul|div|idiv|cbw|cwde|cdqe|cwd|cdq|cqo)\b")
    xmm_wide_re = re.compile(r"\b(?:mov(?:dqu|dqa|ups|aps|upd|apd|lpd|hpd)|[vp][a-z]+)\b[^\n]*%xmm")
    ymm_wide_re = re.compile(r"%ymm")

    def _parse_imm(s: str | None) -> int:
        if not s:
            return 0
        return int(s, 16) if "0x" in s else int(s, 10)

    def _extra_width(body: str) -> int:
        if ymm_wide_re.search(body):
            return 24
        if xmm_wide_re.search(body):
            return 8
        return 0

    def _eval_fn_max_arg(
        r: int,
        fsz: int,
        pro: int,
        insns: list[tuple[int, str]],
        *,
        allow_home_lea: bool = True,
    ) -> int | None:
        if not insns or insns[0][0] != r:
            return None
        idx_by_addr = {a: i for i, (a, _) in enumerate(insns)}
        rsp_off = 0
        aliases: dict[str, int] = {}
        start_i = len(insns)
        mx = 0
        lea_eos: set[int] = set()
        home_rdx_q = False
        home_r8_q = False
        home_r9_q = False
        for i, (a, body) in enumerate(insns):
            if a >= r + pro:
                start_i = i
                break
            if bad_stk_op_re.search(body) or "\tcall" in body or pop_re.search(body) or add_rsp_re.search(body):
                return None
            handled_alias = False
            if push_re.search(body):
                rsp_off -= 8
            elif (sm := sub_rsp_re.search(body)):
                rsp_off -= _parse_imm(sm.group(1))
            elif (mm_r := mov_reg_reg_re.search(body)):
                src, dst = mm_r.group(1), mm_r.group(2)
                if src == "rsp" or src in aliases:
                    base_off = rsp_off if src == "rsp" else aliases[src]
                    if dst in ("r11", "rbp", "rax"):
                        aliases[dst] = base_off
                        handled_alias = True
                    else:
                        return None
            elif (lm := lea_alias_re.search(body)):
                disp_s, src, dst = lm.group(1), lm.group(2), lm.group(3)
                if src == "rsp" or src in aliases:
                    base_off = rsp_off if src == "rsp" else aliases[src]
                    eo_dst = base_off + _parse_imm(disp_s)
                    if dst in ("r11", "rbp", "rax"):
                        aliases[dst] = eo_dst
                        handled_alias = True
                    elif eo_dst >= 0:
                        return None
            elif "%rsp" in body and (
                re.search(r"\bmov\w*\s+%rsp,", body)
                or "\tlea" in body
                or "\txchg" in body
                or re.search(r",\s*%rsp\b", body)
            ):
                return None
            if not handled_alias:
                if "r11" in aliases and r11_write_re.search(body):
                    del aliases["r11"]
                if "rbp" in aliases and rbp_write_re.search(body):
                    return None
                if "rax" in aliases and rax_write_re.search(body):
                    del aliases["rax"]
                if "\tlea" in body:
                    for mm in mem_alias_re.finditer(body):
                        ds, reg, rest = mm.group(1), mm.group(2), mm.group(3)
                        if reg == "rsp" or reg in aliases:
                            base_off = rsp_off if reg == "rsp" else aliases[reg]
                            if rest.strip() or base_off + _parse_imm(ds) >= 0:
                                return None
            xw = _extra_width(body)
            for mm in mem_alias_re.finditer(body):
                ds, reg, rest = mm.group(1), mm.group(2), mm.group(3)
                if reg == "rsp" and not rest.strip():
                    eop = rsp_off + _parse_imm(ds)
                    if eop == 0x10 and "\tmovq\t%rdx," in body:
                        home_rdx_q = True
                    elif eop == 0x18 and "\tmovq\t%r8," in body:
                        home_r8_q = True
                    elif eop == 0x20 and "\tmovq\t%r9," in body:
                        home_r9_q = True
                if reg in aliases and not rest.strip():
                    eo = aliases[reg] + _parse_imm(ds) + xw
                    if eo > mx:
                        mx = eo
        if rsp_off != -fsz or start_i >= len(insns):
            return None
        states: dict[int, tuple[int, bool, bool, bool]] = {
            start_i: (-fsz, "r11" in aliases, "rbp" in aliases, "rax" in aliases)
        }
        wl = [start_i]
        visited = 0
        while wl:
            i = wl.pop()
            _a, body = insns[i]
            ro, h11, hbp, hax = states[i]
            visited += 1
            if visited > 40000:
                return None
            if (
                ("\tjmp" in body and "*" in body)
                or ("rep" in body and "%rsp" in body)
                or bad_stk_op_re.search(body)
            ):
                return None
            cur_a: dict[str, int] = {"rsp": ro}
            if h11:
                cur_a["r11"] = aliases["r11"]
            if hbp:
                cur_a["rbp"] = aliases["rbp"]
            if hax:
                cur_a["rax"] = aliases["rax"]
            # Reject escaping copies of `%rsp` or any tracked alias register in the body.
            if (mm_r := mov_reg_reg_re.search(body)) and mm_r.group(1) in cur_a:
                return None
            is_lea = "\tlea" in body
            xw = _extra_width(body)
            for mm in mem_alias_re.finditer(body):
                ds, reg, rest = mm.group(1), mm.group(2), mm.group(3)
                if reg not in cur_a:
                    continue
                if rest.strip():
                    return None
                if reg == "rsp" and ds and ds.startswith("-"):
                    return None
                eo = cur_a[reg] + _parse_imm(ds)
                if eo == 0x10 and "\tmovq\t%rdx," in body:
                    home_rdx_q = True
                elif eo == 0x18 and "\tmovq\t%r8," in body:
                    home_r8_q = True
                elif eo == 0x20 and "\tmovq\t%r9," in body:
                    home_r9_q = True
                if eo >= 0 and is_lea:
                    # Reject return-address slot, caller stack args (>= 0x28), or disabled home-space lea.
                    if not allow_home_lea or eo == 0 or eo >= 0x28:
                        return None
                    lea_eos.add(eo)
                if eo > 0 and eo + xw > mx:
                    mx = eo + xw
            nro, nh11, nhbp, nhax = ro, h11, hbp, hax
            if "\tpopq\t%rbp" in body:
                nro += 8
                nhbp = False
            elif pop_re.search(body):
                nro += 8
            elif push_re.search(body):
                nro -= 8
            elif (am := add_rsp_re.search(body)):
                nro += _parse_imm(am.group(1))
            elif (sm := sub_rsp_re.search(body)):
                nro -= _parse_imm(sm.group(1))
            elif "%rsp" in body and (
                re.search(r",\s*%rsp\b", body)
                or "\txchg" in body
                or re.search(r"\bmov\w*\s+%rsp,", body)
            ):
                return None
            if "\tcall" in body:
                nh11 = False
                nhax = False
            else:
                if nh11 and r11_write_re.search(body):
                    nh11 = False
                if nhax and rax_write_re.search(body):
                    nhax = False
            if nhbp and rbp_write_re.search(body):
                return None
            if nro > 0:
                return None
            if ret_re.search(body):
                continue
            if noreturn_rvas and (cm := call_tgt_re.search(body)):
                if int(cm.group(1), 16) - img_base in noreturn_rvas:
                    continue
            jm = _JCC_TGT_RE.search(body)
            if jm:
                mnem, ts = jm.group(1), jm.group(2)
                tgt = int(ts, 16) - img_base
                ti = idx_by_addr.get(tgt)
                if ti is None:
                    return None
                succs = [ti] if mnem == "jmp" else [ti, i + 1]
            else:
                succs = [i + 1]
            for si in succs:
                if si >= len(insns):
                    return None
                st = (nro, nh11, nhbp, nhax)
                prev = states.get(si)
                if prev is None:
                    states[si] = st
                    wl.append(si)
                elif prev[0] != nro:
                    return None
                else:
                    merged = (nro, prev[1] and nh11, prev[2] and nhbp, prev[3] and nhax)
                    if merged != prev:
                        states[si] = merged
                        wl.append(si)
        # Order-independent check: reject home-space `leaq` only if it matches an MSVC x64 `va_list` spill.
        for eo in lea_eos:
            if (
                (eo == 0x08 and home_rdx_q and home_r8_q and home_r9_q)
                or (eo == 0x10 and home_rdx_q and home_r8_q and home_r9_q)
                or (eo == 0x18 and home_r8_q and home_r9_q)
                or (eo == 0x20 and home_r9_q)
            ):
                return None
        return mx

    max_arg_by_rva: dict[int, int] = {}
    hex_pfx = f"{img_base:x}"[:2]
    for _nm, sva, svs in scan_secs:
        wanted: list[tuple[int, list[tuple[int, int, int]], int, int]] = []
        for e in eff_manifest:
            if e.safe or any(b in e.reason for b in bad_reasons):
                continue
            if e.rva not in pdata_by_beg:
                continue
            chs = sorted(chunks_by_root.get(e.rva, ()))
            if not chs or chs[0][0] != e.rva:
                continue
            if all(sva <= b and ee <= sva + svs for b, ee, _ in chs):
                res = _uw_size_prolog(chs[0][2])
                if res is not None:
                    wanted.append((e.rva, chs, res[0], res[1]))
        if not wanted:
            continue
        chunk_map: dict[int, tuple[int, int]] = {}
        for r, chs, _, _ in wanted:
            for b, ee, _ in chs:
                chunk_map[b] = (r, ee)
        proc = subprocess.Popen(
            [
                str(objdump), "-d", "--no-show-raw-insn",
                f"--start-address=0x{img_base + sva:x}",
                f"--stop-address=0x{img_base + sva + svs:x}",
                str(base_ntoskrnl),
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        assert proc.stdout is not None
        fn_ins: dict[int, list[tuple[int, str]]] = {r: [] for r, _, _, _ in wanted}
        cur_r: int | None = None
        cur_ee = 0
        for ln in proc.stdout:
            if not ln.startswith(hex_pfx):
                continue
            colon = ln.find(":")
            if colon < 0:
                continue
            addr = int(ln[:colon], 16) - img_base
            if cur_r is not None and addr >= cur_ee:
                cur_r = None
            if cur_r is None and addr in chunk_map:
                cur_r, cur_ee = chunk_map[addr]
            if cur_r is not None:
                fn_ins[cur_r].append((addr, ln[colon + 1 :]))
        proc.wait()
        reason_by_rva = {e.rva: e.reason for e in eff_manifest if not e.safe}
        for r, _chs, fsz, pro in wanted:
            mx = _eval_fn_max_arg(
                r,
                fsz,
                pro,
                fn_ins[r],
                allow_home_lea=(
                    "stack_args>8" not in reason_by_rva.get(r, "")
                    and "returns_stack_ptr" not in reason_by_rva.get(r, "")
                ),
            )
            if mx is not None:
                max_arg_by_rva[r] = mx
    return max_arg_by_rva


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
    """Skip redundant zero-init loops/memcpy of kframe and deduplicate xmm_buf [9 x i64] in flex_nb_* wrappers.

    x64 calling conventions do not require zeroed stack frames below SP, and wrappers
    explicitly write outgoing stack args [sp+40..sp+64] when needed. For `xmm_buf: [u64; 9]`,
    keep it zero-initialized via a single `llvm.memset` directly in `%areg_*` and drop the
    duplicate 72-byte `%slot_*` copy + `rep movsb`.
    """
    if "llvm.memcpy.p0.p0.i64" not in text:
        return text, 0
    total = 0
    need_memset_decl = False
    out_parts: list[str] = []
    pos = 0
    for m in _IR_DEF_RE.finditer(text):
        out_parts.append(text[pos : m.start()])
        fn = m.group(0)
        pos = m.end()
        if "blood$fear_out_fear_out.flex_nb_" in fn:
            # 1. Deduplicate `xmm_buf: [u64; 9]` (72 bytes) before kframe elision strips memcpy.
            xm = _FLEX_NB_XMM_MEMCPY_RE.search(fn)
            if xm:
                xslot, xareg = xm.group(1), xm.group(2)
                alloca_ln = f"  {xslot} = alloca [9 x i64], align 8\n"
                if alloca_ln in fn:
                    loop_m = re.search(
                        r"br label %arr_pre_(\d+)\n+arr_pre_\1:\n.*?getelementptr inbounds \[9 x i64\], ptr "
                        + re.escape(xareg)
                        + r", i64 0, i64 %ari_\1\n.*?arr_done_\1:\n",
                        fn,
                        re.DOTALL,
                    )
                    fn = fn[: xm.start()] + fn[xm.end() :]
                    fn = fn.replace(alloca_ln, "", 1)
                    fn = re.sub(rf"{re.escape(xslot)}(?![0-9a-zA-Z_])", xareg, fn)
                    if loop_m is not None:
                        idx = loop_m.group(1)
                        fn = fn.replace(
                            f"br label %arr_pre_{idx}",
                            f"call void @llvm.memset.p0.i64(ptr nonnull align 8 {xareg}, i8 0, i64 72, i1 false)\n  br label %arr_done_{idx}",
                            1,
                        )
                        need_memset_decl = True
                    total += 1
            # 2. Elide redundant zero-init loop + memcpy of kframe (skip `i64 72` xmm_buf).
            if "flex_native_frame_top" in fn and "br label %arr_pre_0" in fn and "arr_done_0:" in fn:
                mc = _FLEX_NB_MEMCPY_RE.search(fn)
                if mc and "i64 72," not in mc.group(0):
                    areg = mc.group(1)
                    if "getelementptr inbounds [" in fn and f", ptr {areg}," in fn:
                        fn = fn[: mc.start()] + fn[mc.end() :]
                        fn = fn.replace("br label %arr_pre_0", "br label %arr_done_0", 1)
                        total += 1
        out_parts.append(fn)
    out_parts.append(text[pos:])
    if not total:
        return text, 0
    out = "".join(out_parts)
    if need_memset_decl and "@llvm.memset.p0.i64(" not in out:
        out = out.replace(
            f'target triple = "{TARGET_TRIPLE}"',
            f'target triple = "{TARGET_TRIPLE}"\ndeclare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg) nounwind',
            1,
        )
    return out, total


_VAR_BANK_MEMCPY_RE = re.compile(
    r"^\s*call void @llvm\.memcpy\.p0\.p0\.i64\(ptr(?: nonnull)? align 8 (%slot_\d+), ptr(?: nonnull)? align 8 (%areg_\d+), i64 (\d+), i1 false\)\s*$",
    re.MULTILINE,
)


def _elide_var_bank_memcpy_ir(text: str) -> tuple[str, int]:
    """Deduplicate `[N x i64]` var-bank allocas (`N >= 16`) in lifted `f_*` functions.

    Blood lowers `let __v: [u64; N] = [0u64; N]` into two `[N x i64]` allocas (`%areg_K` zeroed
    by `arr_pre_J..arr_done_J`, then `llvm.memcpy` into `%slot_M`), doubling stack usage.
    Drops `%slot_M` + `llvm.memcpy` whenever `%areg_K` is strictly private to the init loop +
    copy, and lowers the init loop to `llvm.memset` unless inside a giant non-chunked `switch`.
    """
    if "llvm.memcpy.p0.p0.i64" not in text or "blood$fear_out_fear_out.f_" not in text:
        return text, 0
    total = 0
    need_memset_decl = False
    out_parts: list[str] = []
    pos = 0
    for m in _IR_DEF_RE.finditer(text):
        out_parts.append(text[pos : m.start()])
        fn = m.group(0)
        pos = m.end()
        if "blood$fear_out_fear_out.f_" in fn and "llvm.memcpy.p0.p0.i64" in fn:
            is_big_switch = (
                "switch i64 " in fn
                and any(sw.count("label %") >= 16 for sw in _IR_SWITCH_I64_RE.findall(fn))
                and "_c0$" not in fn
            )
            changed = True
            while changed:
                changed = False
                for cm in _VAR_BANK_MEMCPY_RE.finditer(fn):
                    slot_v, areg_v, bsz_s = cm.group(1), cm.group(2), cm.group(3)
                    bsz = int(bsz_s)
                    if bsz < 128 or (bsz % 8) != 0:
                        continue
                    nelems = bsz // 8
                    slot_al = f"  {slot_v} = alloca [{nelems} x i64], align 8\n"
                    areg_al = f"  {areg_v} = alloca [{nelems} x i64], align 8\n"
                    if slot_al not in fn or areg_al not in fn:
                        continue
                    areg_uses = re.findall(rf"{re.escape(areg_v)}(?![0-9a-zA-Z_])", fn)
                    if len(areg_uses) != 3:
                        continue
                    loop_m = re.search(
                        rf"arr_pre_(\d+):\n  br label %arr_hdr_\1\narr_hdr_\1:\n"
                        rf"  %ari_\1 = phi i64 \[ 0, %arr_pre_\1 \], \[ %arn_\1, %arr_latch_\1 \]\n"
                        rf"  %arc_\1 = icmp ult i64 %ari_\1, {nelems}\n"
                        rf"  br i1 %arc_\1, label %arr_body_\1, label %arr_done_\1\n"
                        rf"arr_body_\1:\n"
                        rf"  %arp_\1 = getelementptr inbounds \[{nelems} x i64\], ptr {re.escape(areg_v)}, i64 0, i64 %ari_\1\n"
                        rf"  store i64 0, ptr %arp_\1, align 8\n"
                        rf"  br label %arr_latch_\1\n"
                        rf"arr_latch_\1:\n"
                        rf"  %arn_\1 = add nuw i64 %ari_\1, 1\n"
                        rf"  br label %arr_hdr_\1\n"
                        rf"arr_done_\1:\n",
                        fn,
                    )
                    if loop_m is None:
                        continue
                    idx = loop_m.group(1)
                    # Delete memcpy line and duplicate %slot alloca, then alias %slot -> %areg.
                    ln_end = cm.end() + (1 if cm.end() < len(fn) and fn[cm.end()] == "\n" else 0)
                    fn = fn[: cm.start()] + fn[ln_end:]
                    fn = fn.replace(slot_al, "", 1)
                    fn = re.sub(rf"{re.escape(slot_v)}(?![0-9a-zA-Z_])", areg_v, fn)
                    if not is_big_switch:
                        fn = fn.replace(
                            loop_m.group(0),
                            f"arr_pre_{idx}:\n"
                            f"  call void @llvm.memset.p0.i64(ptr nonnull align 8 {areg_v}, i8 0, i64 {bsz}, i1 false)\n"
                            f"  br label %arr_done_{idx}\n"
                            f"arr_done_{idx}:\n",
                            1,
                        )
                        need_memset_decl = True
                    total += 1
                    changed = True
                    break
        out_parts.append(fn)
    out_parts.append(text[pos:])
    if not total:
        return text, 0
    out = "".join(out_parts)
    if need_memset_decl and "@llvm.memset.p0.i64(" not in out:
        out = out.replace(
            f'target triple = "{TARGET_TRIPLE}"',
            f'target triple = "{TARGET_TRIPLE}"\ndeclare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg) nounwind',
            1,
        )
    return out, total


_SMALL_ARR_ZERO_LOOP_RE = re.compile(
    r"(arr_pre_(\d+):\n)"
    r"  br label %arr_hdr_\2\n"
    r"arr_hdr_\2:\n"
    r"  %ari_\2 = phi i64 \[ 0, %arr_pre_\2 \], \[ %arn_\2, %arr_latch_\2 \]\n"
    r"  %arc_\2 = icmp ult i64 %ari_\2, (\d+)\n"
    r"  br i1 %arc_\2, label %arr_body_\2, label %arr_done_\2\n"
    r"arr_body_\2:\n"
    r"  %arp_\2 = getelementptr inbounds \[\3 x i64\], ptr (%\S+), i64 0, i64 %ari_\2\n"
    r"  store i64 0, ptr %arp_\2, align (\d+)\n"
    r"  br label %arr_latch_\2\n"
    r"arr_latch_\2:\n"
    r"  %arn_\2 = add nuw i64 %ari_\2, 1\n"
    r"  br label %arr_hdr_\2\n"
    r"(arr_done_\2:)"
)


def _lower_small_arr_zero_loops(text: str, *, max_elems: int = 32) -> tuple[str, int]:
    """Replace Blood runtime `[N x i64]` zero-init loops (`N <= max_elems`) with `llvm.memset`.

    Large arrays in giant `match __pc` state-machine functions are intentionally left as
    loops so LLVM `mem2reg` does not explode them into hundreds of cross-edge PHIs.
    """
    if "arr_pre_" not in text:
        return text, 0
    total = 0

    def _repl_match(m: re.Match[str]) -> str:
        nonlocal total
        pre, aid, cnt_s, ptr, al, done = m.groups()
        cnt = int(cnt_s)
        if cnt <= 0 or cnt > max_elems:
            return m.group(0)
        total += 1
        return (
            f"{pre}"
            f"  call void @llvm.memset.p0.i64(ptr align {al} {ptr}, i8 0, i64 {cnt * 8}, i1 false)\n"
            f"  br label %arr_done_{aid}\n"
            f"{done}"
        )

    out_parts: list[str] = []
    pos = 0
    for m in _IR_DEF_RE.finditer(text):
        out_parts.append(text[pos : m.start()])
        fn = m.group(0)
        pos = m.end()
        if "arr_pre_" in fn and not (
            "switch i64 " in fn and any(sw.count("label %") >= 16 for sw in _IR_SWITCH_I64_RE.findall(fn))
        ):
            fn = _SMALL_ARR_ZERO_LOOP_RE.sub(_repl_match, fn)
        out_parts.append(fn)
    out_parts.append(text[pos:])
    if not total:
        return text, 0
    out = "".join(out_parts)
    if "declare void @llvm.memset.p0.i64(" not in out:
        out = out.replace(
            f'target triple = "{TARGET_TRIPLE}"',
            f'target triple = "{TARGET_TRIPLE}"\ndeclare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg) nounwind',
            1,
        )
    return out, total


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


_DIRECT_FN_DEF_RE = re.compile(
    r"^define (?:hidden|internal) fastcc noundef i64 @(blood\$fear_out_fear_out\.(f_[A-Za-z0-9_]+)\$[0-9a-f]+)\(",
    re.MULTILINE,
)
_WRAPPER_DEF_RE = re.compile(r"pub fn flex_nb_([0-9a-f]+)\([^)]*\).*?\n\}", re.DOTALL)
_WRAPPER_KFRAME_RE = re.compile(r"let kframe: \[u64; (\d+)\]")
_WRAPPER_TARGET_RE = re.compile(r"\n    (f_[A-Za-z0-9_]+)\(mut mem,")
_LOCAL_KF_RE = re.compile(r"^// LOCAL_KFRAME (f_[A-Za-z0-9_]+) (\d+)$", re.MULTILINE)
_READS_RA_RE = re.compile(r"^// READS_RETADDR (f_[A-Za-z0-9_]+)$", re.MULTILINE)
_SARGS16_RE = re.compile(r"^// SARGS16 (f_[A-Za-z0-9_]+)$", re.MULTILINE)
_SARGS24_RE = re.compile(r"^// SARGS24 (f_[A-Za-z0-9_]+)$", re.MULTILINE)
_SARGS32_RE = re.compile(r"^// SARGS32 (f_[A-Za-z0-9_]+)$", re.MULTILINE)
_NO_ENTRY_SP_RE = re.compile(r"^// NO_ENTRY_SP (f_[A-Za-z0-9_]+)$", re.MULTILINE)


def _scan_local_kframe_targets(flex_native_dir: pathlib.Path) -> dict[str, int]:
    """Map `f_<name> -> local_kframe_bytes` from `// LOCAL_KFRAME` markers in wrappers."""
    out: dict[str, int] = {}
    for wp in sorted(flex_native_dir.glob("fear_native_wrappers*.blood")):
        txt = wp.read_text(encoding="utf-8", errors="ignore")
        if "// LOCAL_KFRAME " not in txt:
            continue
        for m in _LOCAL_KF_RE.finditer(txt):
            kb = int(m.group(2))
            if kb > 0:
                out[m.group(1)] = max(out.get(m.group(1), 0), kb)
    return out


def _scan_reads_retaddr_keys(flex_native_dir: pathlib.Path) -> set[str]:
    """Return `f_<name>` keys carrying `// READS_RETADDR` markers in wrappers."""
    out: set[str] = set()
    for wp in sorted(flex_native_dir.glob("fear_native_wrappers*.blood")):
        txt = wp.read_text(encoding="utf-8", errors="ignore")
        if "// READS_RETADDR " not in txt:
            continue
        for m in _READS_RA_RE.finditer(txt):
            out.add(m.group(1))
    return out


def _scan_sargs16_keys(flex_native_dir: pathlib.Path) -> set[str]:
    """Return `f_<name>` keys carrying `// SARGS16`, `// SARGS24`, or `// SARGS32` markers."""
    out: set[str] = set()
    for wp in sorted(flex_native_dir.glob("fear_native_wrappers*.blood")):
        txt = wp.read_text(encoding="utf-8", errors="ignore")
        if "// SARGS16 " in txt:
            for m in _SARGS16_RE.finditer(txt):
                out.add(m.group(1))
        if "// SARGS24 " in txt:
            for m in _SARGS24_RE.finditer(txt):
                out.add(m.group(1))
        if "// SARGS32 " in txt:
            for m in _SARGS32_RE.finditer(txt):
                out.add(m.group(1))
    return out


def _scan_sargs24_keys(flex_native_dir: pathlib.Path) -> set[str]:
    """Return `f_<name>` keys carrying `// SARGS24` markers in wrappers."""
    out: set[str] = set()
    for wp in sorted(flex_native_dir.glob("fear_native_wrappers*.blood")):
        txt = wp.read_text(encoding="utf-8", errors="ignore")
        if "// SARGS24 " not in txt:
            continue
        for m in _SARGS24_RE.finditer(txt):
            out.add(m.group(1))
    return out


def _scan_sargs32_keys(flex_native_dir: pathlib.Path) -> set[str]:
    """Return `f_<name>` keys carrying `// SARGS32` markers in wrappers."""
    out: set[str] = set()
    for wp in sorted(flex_native_dir.glob("fear_native_wrappers*.blood")):
        txt = wp.read_text(encoding="utf-8", errors="ignore")
        if "// SARGS32 " not in txt:
            continue
        for m in _SARGS32_RE.finditer(txt):
            out.add(m.group(1))
    return out


def _scan_no_entry_sp_keys(flex_native_dir: pathlib.Path) -> set[str]:
    """Return `f_<name>` keys carrying `// NO_ENTRY_SP` markers in wrappers."""
    out: set[str] = set()
    for wp in sorted(flex_native_dir.glob("fear_native_wrappers*.blood")):
        txt = wp.read_text(encoding="utf-8", errors="ignore")
        if "// NO_ENTRY_SP " not in txt:
            continue
        for m in _NO_ENTRY_SP_RE.finditer(txt):
            out.add(m.group(1))
    return out


_INV_IMG_BASE_RE = re.compile(r"(load i64, ptr @g_flex_image_base, align 8)(?!, !invariant)")
_DVRT_IMG_VA_RE = re.compile(
    r"^\s*(%r_\d+)\s*=\s*call\s+fastcc\s+(?:noundef\s+)?i64\s+@blood\$fear_out_fear_out\.fear_img_va\$[0-9a-f]+\(i64\s+(\d+)\)\s*$",
    re.MULTILINE,
)
_DVRT_LOAD_U64_RE = re.compile(
    r"^(\s*)(%r_\d+)\s*=\s*call\s+fastcc\s+(?:noundef\s+)?i64\s+@blood\$fear_out_fear_out\.fear_load_u64\$[0-9a-f]+\(ptr\s+%arg_0,\s*i64\s+(%r_\d+)\)\s*$",
    re.MULTILINE,
)


def _rewrite_dvrt_invariant_loads(text: str, dvrt_imm_rvas: frozenset[int]) -> tuple[str, int]:
    """Rewrite loads of verified code-section DVRT `movabs` slots to non-volatile `!invariant.load`."""
    if not dvrt_imm_rvas or "fear_img_va$" not in text or "fear_load_u64$" not in text:
        return text, 0
    fn_re = re.compile(
        r"define (?:hidden|internal|available_externally) (?:fastcc|x86_64_sysvcc) (?:noundef )?i64 @blood\$fear_out_fear_out\.f_[^\n]+\n.*?\n\}",
        re.DOTALL,
    )
    cnt = 0

    def _repl_fn(m: re.Match[str]) -> str:
        nonlocal cnt
        body = m.group(0)
        if "fear_img_va$" not in body or "fear_load_u64$" not in body:
            return body
        reg_to_rva: dict[str, int] = {}
        for vm in _DVRT_IMG_VA_RE.finditer(body):
            rva = int(vm.group(2))
            if rva in dvrt_imm_rvas:
                reg_to_rva[vm.group(1)] = rva
        if not reg_to_rva:
            return body

        def _repl_ld(lm: re.Match[str]) -> str:
            nonlocal cnt
            rva = reg_to_rva.get(lm.group(3))
            if rva is None:
                return lm.group(0)
            ind, dst = lm.group(1), lm.group(2)
            idx = cnt
            cnt += 1
            return (
                f"{ind}%__dvrt_b_{idx} = load i64, ptr @g_flex_image_base, align 8, !invariant.load !{{}}\n"
                f"{ind}%__dvrt_a_{idx} = add i64 %__dvrt_b_{idx}, {rva}\n"
                f"{ind}%__dvrt_p_{idx} = inttoptr i64 %__dvrt_a_{idx} to ptr\n"
                f"{ind}{dst} = load i64, ptr %__dvrt_p_{idx}, align 1, !invariant.load !{{}}"
            )

        return _DVRT_LOAD_U64_RE.sub(_repl_ld, body)

    out = fn_re.sub(_repl_fn, text)
    if cnt and "@g_flex_image_base =" not in out:
        out = out.replace(
            f'target triple = "{TARGET_TRIPLE}"',
            f'target triple = "{TARGET_TRIPLE}"\n@g_flex_image_base = external global i64',
            1,
        )
    return out, cnt


def _mark_invariant_image_base(text: str) -> tuple[str, int]:
    """Annotate `@g_flex_image_base` loads as `!invariant.load` (patched once by PE base relocs)."""
    if "@g_flex_image_base" not in text:
        return text, 0
    return _INV_IMG_BASE_RE.subn(r"\1, !invariant.load !{}", text)


def _scan_local_kframe_sargs(flex_native_dir: pathlib.Path) -> set[str]:
    """Return `f_<name>` keys whose wrapper forwards MS-x64 stack args `a4..a7` (`raw_store_u64`)."""
    out: set[str] = set()
    for wp in sorted(flex_native_dir.glob("fear_native_wrappers_g*.blood")):
        txt = wp.read_text(encoding="utf-8", errors="ignore")
        if "raw_store_u64" not in txt:
            continue
        for m in _WRAPPER_DEF_RE.finditer(txt):
            body = m.group(0)
            if "raw_store_u64" not in body:
                continue
            tm = _WRAPPER_TARGET_RE.search(body)
            if tm is not None:
                out.add(tm.group(1))
    return out


def _scan_direct_enter_no_xmm_rvas(flex_native_dir: pathlib.Path) -> set[int]:
    """Return RVAs whose wrapper omits `xmm_buf` so `direct_enter` skips 72 B XMM allocation."""
    out: set[int] = set()
    for wp in sorted(flex_native_dir.glob("fear_native_wrappers_g*.blood")):
        txt = wp.read_text(encoding="utf-8", errors="ignore")
        for m in _WRAPPER_DEF_RE.finditer(txt):
            if "xmm_buf" not in m.group(0):
                out.add(int(m.group(1), 16))
    return out


_XMM_NZ_CALL_RE = re.compile(
    r"@blood\$fear_out_fear_out\.fear_(?:xmm_set|set_xmm_hi)\$[0-9a-f]+\(ptr %arg_0, i64 (?!0\))"
)
_XMM_GET_CALL_RE = re.compile(
    r"^(\s*)(%r_\d+)\s*=\s*call\s+fastcc\s+i64\s+@blood\$fear_out_fear_out\.fear_(xmm_get|xmm_hi)\$[0-9a-f]+\(ptr %arg_0, i64 (\d+)\)$",
    re.MULTILINE,
)
_XMM_SET_CALL_RE = re.compile(
    r"^(\s*)(%r_\d+)\s*=\s*call\s+fastcc\s+i8\s+@blood\$fear_out_fear_out\.fear_(xmm_set|set_xmm_hi)\$[0-9a-f]+\(ptr %arg_0, i64 (\d+), i64 ([^)]+)\)$",
    re.MULTILINE,
)
_XMM_ANY_DYN_RE = re.compile(
    r"@blood\$fear_out_fear_out\.fear_(?:xmm_get|xmm_set|xmm_hi|set_xmm_hi)\$[0-9a-f]+\(ptr %arg_0, i64 (?!\d+[),])"
)
_XMM_MOD_FN_RE = re.compile(r"(?:pub )?fn (f_[A-Za-z0-9_]+)\(")


def _scan_xmm_livein_writers(flex_native_dir: pathlib.Path) -> set[str]:
    """Return `f_*` writers of `xmm1..xmm5` that transitively reach any live-in `xmm1..xmm5` reader."""
    livein: set[str] = set()
    writers: set[str] = set()
    rev: dict[str, set[str]] = {}
    for p in sorted(flex_native_dir.glob("mod_*.blood")):
        txt = p.read_text(encoding="utf-8", errors="ignore")
        for fn in re.split(r"(?=^(?:pub )?fn f_)", txt, flags=re.M):
            m = _XMM_MOD_FN_RE.match(fn)
            if not m:
                continue
            nm = m.group(1)
            if "fear_xmm_" in fn or "fear_set_xmm_hi" in fn:
                g_lo = set(re.findall(r"fear_xmm_get\(mem,\s*(\d+)u64\)", fn))
                s_lo = set(re.findall(r"fear_xmm_set\(mut mem,\s*(\d+)u64", fn))
                g_hi = set(re.findall(r"fear_xmm_hi\(mem,\s*(\d+)u64\)", fn))
                s_hi = set(re.findall(r"fear_set_xmm_hi\(mut mem,\s*(\d+)u64", fn))
                if any(x != "0" and x not in s_lo for x in g_lo) or any(x != "0" and x not in s_hi for x in g_hi):
                    livein.add(nm)
                if any(x != "0" for x in s_lo | s_hi):
                    writers.add(nm)
            for cal in set(re.findall(r"\b(f_[A-Za-z0-9_]+)\(mut mem", fn)):
                if cal != nm:
                    rev.setdefault(cal, set()).add(nm)
    reach = set(livein)
    stack = list(livein)
    while stack:
        v = stack.pop()
        for u in rev.get(v, ()):
            if u not in reach:
                reach.add(u)
                stack.append(u)
    return writers & reach


def _inject_local_xmm_buf(
    text: str,
    livein_writers: set[str] | None = None,
) -> tuple[str, int]:
    """Keep `direct_enter` `has_xmm=False` (`mem.xmm_ptr = 0`) with zero bloat on pure-local writers.

    Pure-local `xmm1..xmm5` writers (1,532/1,551 in Win11 26H2) rewrite directly to scalar
    `alloca i64` slots that LLVM `mem2reg` promotes to registers (0 B stack, 0 asm barriers).
    Only the small `livein_writers` set (19 fns) uses `flex_lxmm_enter`.
    """
    if "fear_xmm_set$" not in text and "fear_set_xmm_hi$" not in text:
        return text, 0
    lw = livein_writers if livein_writers is not None else set()
    lw_46 = {k[:46] for k in lw if len(k) >= 46}
    cnt = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal cnt
        body = m.group(0)
        if not _XMM_NZ_CALL_RE.search(body):
            return body
        sn_m = re.search(r"@blood\$fear_out_fear_out\.(f_[A-Za-z0-9_]+)\$", body)
        sn = sn_m.group(1) if sn_m is not None else ""
        needs_buf = (
            sn in lw
            or (len(sn) == 46 and sn in lw_46)
            or bool(_XMM_ANY_DYN_RE.search(body))
        )
        lines = body.splitlines(keepends=True)
        ea_idx = -1
        for i, ln in enumerate(lines):
            if ln == "entry_alloca:\n":
                ea_idx = i
                break
        if ea_idx < 0:
            return body
        ins_idx = ea_idx + 1
        while ins_idx < len(lines) and " = alloca " in lines[ins_idx]:
            ins_idx += 1
        idx = cnt
        cnt += 1
        if needs_buf:
            alloca_ln = f"  %__lxmm_{idx} = alloca [64 x i8], align 8\n"
            setup = (
                f"  %__lxmm_p_{idx} = getelementptr inbounds i8, ptr %arg_0, i64 56\n"
                f'  %__lxmm_r_{idx} = call {{ i64, ptr }} asm sideeffect "call flex_lxmm_enter", '
                f'"={{rax}},={{r10}},{{rdi}},1,~{{r9}},~{{dirflag}},~{{fpsr}},~{{flags}},~{{memory}}"'
                f"(ptr %arg_0, ptr %__lxmm_{idx})\n"
                f"  %__lxmm_orig_{idx} = extractvalue {{ i64, ptr }} %__lxmm_r_{idx}, 0\n"
            )
            new_lines = lines[: ea_idx + 1] + [alloca_ln] + lines[ea_idx + 1 : ins_idx] + [setup] + lines[ins_idx:]
            out_body = "".join(new_lines)
            return re.sub(
                r"^(  ret i64 )",
                f"  store i64 %__lxmm_orig_{idx}, ptr %__lxmm_p_{idx}, align 8\n\\1",
                out_body,
                flags=re.MULTILINE,
            )
        # Pure-local writer: lower xmm1..3 lo and xmm1..5 hi to scalar `alloca i64` slots.
        used_slots: set[str] = set()

        def _repl_get(gm: re.Match[str]) -> str:
            ind, res, kind, k_s = gm.group(1), gm.group(2), gm.group(3), gm.group(4)
            k = int(k_s)
            if k == 0:
                return gm.group(0)
            if (kind == "xmm_get" and k > 3) or (kind == "xmm_hi" and k >= 6):
                return f"{ind}{res} = add i64 0, 0"
            slot = f"%__x{'lo' if kind == 'xmm_get' else 'hi'}_{idx}_{k}"
            used_slots.add(slot)
            return f"{ind}{res} = load i64, ptr {slot}, align 8"

        def _repl_set(sm: re.Match[str]) -> str:
            ind, res, kind, k_s, val = sm.group(1), sm.group(2), sm.group(3), sm.group(4), sm.group(5)
            k = int(k_s)
            if k == 0:
                return sm.group(0)
            if (kind == "xmm_set" and k > 3) or (kind == "set_xmm_hi" and k >= 6):
                return f"{ind}{res} = add i8 0, 0"
            slot = f"%__x{'lo' if kind == 'xmm_set' else 'hi'}_{idx}_{k}"
            used_slots.add(slot)
            return f"{ind}store i64 {val}, ptr {slot}, align 8\n{ind}{res} = add i8 0, 0"

        new_body = _XMM_GET_CALL_RE.sub(_repl_get, body)
        new_body = _XMM_SET_CALL_RE.sub(_repl_set, new_body)
        if not used_slots:
            return body
        nlines = new_body.splitlines(keepends=True)
        ea2 = -1
        for i, ln in enumerate(nlines):
            if ln == "entry_alloca:\n":
                ea2 = i
                break
        if ea2 < 0:
            return body
        ins2 = ea2 + 1
        while ins2 < len(nlines) and " = alloca " in nlines[ins2]:
            ins2 += 1
        allocas = [f"  {s} = alloca i64, align 8\n" for s in sorted(used_slots)]
        inits = [f"  store i64 0, ptr {s}, align 8\n" for s in sorted(used_slots)]
        return "".join(nlines[: ea2 + 1] + allocas + nlines[ea2 + 1 : ins2] + inits + nlines[ins2:])

    fn_re = re.compile(
        r"define (?:hidden|internal|available_externally) (?:fastcc|x86_64_sysvcc) (?:noundef )?i64 @blood\$fear_out_fear_out\.f_[^\n]+\n.*?\n\}",
        re.DOTALL,
    )
    out = fn_re.sub(_repl, text)
    return out, cnt


def _eval_rsp_expr(expr: str, rng: dict[str, tuple[int | None, int | None]]) -> tuple[int | None, int | None] | None:
    ex = expr.strip()
    if ex == "mem.sp":
        return (0, 0)
    if ex in rng:
        return rng[ex]
    for op in ("fear_add", "fear_sub", "fear_and"):
        if ex.startswith(op + "(") and ex.endswith(")"):
            inner = ex[len(op) + 1 : -1]
            depth = 0
            comma = -1
            for i, ch in enumerate(inner):
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                elif ch == "," and depth == 0:
                    comma = i
                    break
            if comma < 0:
                return None
            a, b = inner[:comma].strip(), inner[comma + 1 :].strip()
            ea = _eval_rsp_expr(a, rng)
            if ea is None:
                return None
            mb = re.fullmatch(r"(0x[0-9a-fA-F]+|\d+)u64", b)
            if mb is None:
                return (None, None)
            c = int(mb.group(1), 0)
            if op == "fear_and":
                if c >= (1 << 64) - 64:
                    align_span = (1 << 64) - c - 1
                    return (None if ea[0] is None else ea[0] - align_span, ea[1])
                return (None, None)
            sv = c - (1 << 64) if c >= (1 << 63) else c
            delta = sv if op == "fear_add" else -sv
            return (
                None if ea[0] is None else ea[0] + delta,
                None if ea[1] is None else ea[1] + delta,
            )
    return None


_RSP_CALL_RE = re.compile(
    r"\b(fear_load_u\d+|fear_store_u\d+|fear_cmpxchg\w*|fear_xadd\w*|fear_xchg\w*|fear_lock_\w+|fear_dispatch|fear_indirect_call|f_[A-Za-z0-9_]+|Hal\.[A-Za-z0-9_]+)\("
)
_RSP_ASSIGN_RE = re.compile(
    r"^(?:let\s+)?((?:mem\.)?[A-Za-z_][A-Za-z0-9_]*(?:\[\d+u64\])?)(?:\s*:\s*u64)?\s*=\s*([^/]+?)(?:\s*//.*)?$"
)
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*(?:\[\d+u64\])?")


def _compute_fn_home_slack(fn_body: str, *, sargs_mode: bool = False) -> int:
    """Return conservative `local_kframe` top slack above `kb_al`.

    For `nosargs` functions, returns 16, 32, or 48 B.
    For `sargs` (non-`s16`) functions, returns 64 B if proven `max_end <= 56` (`a4..a5` only,
    paired with `flex_lkf_enter[_ra]_s2`), else 80 B.
    """
    cap = 80 if sargs_mode else 48
    # Chunked/array-bank functions alias `r_rsp` into `__r[slot]` and locals into `__v[slot]`,
    # which the scalar tracker below cannot see; stay conservative so home-space stores never
    # overwrite saved callee-saved registers above `local_kf`.
    if "let __r: [u64;" in fn_body or "let __v: [u64;" in fn_body:
        return cap
    rng: dict[str, tuple[int | None, int | None]] = {}

    def _merge(var: str, lo: int | None, hi: int | None) -> bool:
        prev = rng.get(var)
        if prev is None:
            rng[var] = (lo, hi)
            return True
        nlo = None if prev[0] is None or lo is None else min(prev[0], lo)
        nhi = None if prev[1] is None or hi is None else max(prev[1], hi)
        if (nlo, nhi) != prev:
            rng[var] = (nlo, nhi)
            return True
        return False

    lines = fn_body.splitlines()
    for _ in range(8):
        changed = False
        for ln in lines:
            st = ln.strip()
            ma = _RSP_ASSIGN_RE.match(st)
            if ma is None:
                continue
            lhs, rhs = ma.group(1), ma.group(2).strip()
            if lhs in ("_", "__sp"):
                continue
            if lhs.startswith("mem."):
                if lhs != "mem.sp":
                    ev_m = _eval_rsp_expr(rhs, rng)
                    if ev_m is not None and (ev_m[1] is None or ev_m[1] >= 0):
                        return cap
                continue
            ev = _eval_rsp_expr(rhs, rng)
            if ev is not None:
                changed |= _merge(lhs, ev[0], ev[1])
            elif rng and not rhs.startswith((
                "fear_load_", "fear_store_", "fear_cmpxchg", "fear_xadd",
                "fear_xchg", "fear_lock_", "f_", "Hal.",
            )):
                if any(tok in rng for tok in _IDENT_RE.findall(rhs)):
                    changed |= _merge(lhs, None, None)
        if not changed:
            break

    max_end = 0
    for ln in lines:
        st = ln.strip()
        if st.startswith(("let r_rsp:", "__sp =", "mem.sp =", "//")):
            continue
        i = 0
        n = len(st)
        while i < n:
            cm = _RSP_CALL_RE.search(st, i)
            if cm is None:
                break
            fn_nm = cm.group(1)
            start = cm.end()
            depth = 1
            j = start
            cur = start
            args: list[str] = []
            while j < n and depth > 0:
                ch = st[j]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        args.append(st[cur:j].strip())
                elif ch == "," and depth == 1:
                    args.append(st[cur:j].strip())
                    cur = j + 1
                j += 1
            if fn_nm.startswith(("fear_load_u", "fear_store_u")):
                bits = int(fn_nm.rsplit("u", 1)[1])
                sz = max(1, bits // 8)
                if len(args) >= 2:
                    ev = _eval_rsp_expr(args[1], rng)
                    if ev is not None:
                        if ev[1] is None:
                            return cap
                        max_end = max(max_end, ev[1] + sz)
                # Storing an `r_rsp`-derived pointer (e.g. `&[entry_rsp+24]` into a stack arg
                # or struct) escapes home space to callees!
                if fn_nm.startswith("fear_store_u") and len(args) >= 3:
                    ev_v = _eval_rsp_expr(args[2], rng)
                    if ev_v is not None and (ev_v[1] is None or ev_v[1] >= 0):
                        return cap
            elif fn_nm.startswith(("fear_cmpxchg", "fear_xadd", "fear_xchg", "fear_lock_")):
                for a in args:
                    ev = _eval_rsp_expr(a, rng)
                    if ev is not None:
                        if ev[1] is None:
                            return cap
                        max_end = max(max_end, ev[1] + 16)
            elif fn_nm.startswith(("f_", "Hal.", "fear_dispatch", "fear_indirect_call")):
                for a in args:
                    if a in ("mut mem", "mem", "mem.sp"):
                        continue
                    ev = _eval_rsp_expr(a, rng)
                    if ev is not None and (ev[1] is None or ev[1] >= 0):
                        return cap
            i = start
    if sargs_mode:
        return 64 if max_end <= 56 else 80
    if max_end <= 8:
        return 16
    if max_end <= 24:
        return 32
    return 48


def _scan_local_kframe_home_slack(
    flex_native_dir: pathlib.Path,
    target_keys: set[str],
    sargs_keys: set[str] | None = None,
) -> dict[str, int]:
    """Compute per-function `local_kframe` top slack (16/32/48 for nosargs, 64/80 for sargs)."""
    if not target_keys:
        return {}
    s_set = sargs_keys or set()
    out: dict[str, int] = {}
    for mp in sorted(flex_native_dir.glob("mod_*.blood")):
        txt = mp.read_text(encoding="utf-8", errors="ignore")
        if "pub fn f_" not in txt:
            continue
        for fn_body in re.split(r"(?=^pub fn f_)", txt, flags=re.MULTILINE):
            m = _XMM_MOD_FN_RE.match(fn_body)
            if m is None or m.group(1) not in target_keys:
                continue
            k = m.group(1)
            out[k] = _compute_fn_home_slack(fn_body, sargs_mode=(k in s_set))
    return out


def _inject_local_kframe(
    text: str,
    local_kf: dict[str, int],
    sargs_keys: set[str] | None = None,
    home_slack: dict[str, int] | None = None,
    reads_retaddr_keys: set[str] | None = None,
    sargs16_keys: set[str] | None = None,
    sargs24_keys: set[str] | None = None,
    sargs32_keys: set[str] | None = None,
) -> tuple[str, int]:
    """Allocate a stack-local `kframe` inside `f_<name>` on entry for large-frame/SCC functions.

    When the target needs incoming `a4..a31` (`sargs32_keys`), calls `flex_lkf_enter_s32`
    (`flex_lkf_enter_ra_s32` when `[entry_sp+0]` return address is read) with +272 B top slack.
    When the target needs incoming `a4..a15` (`sargs16_keys`), calls `flex_lkf_enter_s16`
    (`flex_lkf_enter_ra_s16` when `[entry_sp+0]` return address is read) with +144 B top slack.
    When the target needs incoming `a4..a7` (or `sargs_keys is None`), calls zero-spill leaf
    `flex_lkf_enter` (`flex_lkf_enter_ra` when `[entry_sp+0]` return address is read) with +80 B
    top slack. When only `[entry_sp+0]` is needed, calls `flex_lkf_enter_ra_nosargs` with compact
    `max(home_slack, 16)` top slack. Otherwise updates `mem.sp` inline. Restores `mem.sp` on `ret`.
    """
    if not local_kf or "@blood$fear_out_fear_out.f_" not in text:
        return text, 0
    # Blood truncates mangled function identifiers to 46 chars in LLVM IR (`$<name[:46]>$<hash>`).
    local_kf_46: dict[str, int] = {}
    for k, v in local_kf.items():
        if len(k) > 46:
            p46 = k[:46]
            local_kf_46[p46] = max(local_kf_46.get(p46, 0), v)
    sargs_46: set[str] = {k[:46] for k in sargs_keys if len(k) >= 46} if sargs_keys is not None else set()
    ra_set: set[str] = reads_retaddr_keys or set()
    ra_46: set[str] = {k[:46] for k in ra_set if len(k) >= 46}
    s16_set: set[str] = sargs16_keys or set()
    s16_46: set[str] = {k[:46] for k in s16_set if len(k) >= 46}
    s24_set: set[str] = sargs24_keys or set()
    s24_46: set[str] = {k[:46] for k in s24_set if len(k) >= 46}
    s32_set: set[str] = sargs32_keys or set()
    s32_46: set[str] = {k[:46] for k in s32_set if len(k) >= 46}
    slack_46: dict[str, int] = {}
    if home_slack is not None:
        for k, v in home_slack.items():
            if len(k) > 46:
                p46 = k[:46]
                slack_46[p46] = max(slack_46.get(p46, 0), v)
    cnt = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal cnt
        body = m.group(0)
        sn_m = re.search(r"@blood\$fear_out_fear_out\.(f_[A-Za-z0-9_]+)\$", body)
        if sn_m is None:
            return body
        sn = sn_m.group(1)
        kb = local_kf.get(sn)
        if not kb and len(sn) == 46:
            kb = local_kf_46.get(sn)
        if not kb:
            return body
        need_s32 = sn in s32_set or (len(sn) == 46 and sn in s32_46)
        need_s24 = need_s32 or sn in s24_set or (len(sn) == 46 and sn in s24_46)
        need_s16 = need_s24 or sn in s16_set or (len(sn) == 46 and sn in s16_46)
        need_sargs = (
            need_s16
            or sargs_keys is None
            or sn in sargs_keys
            or (len(sn) == 46 and sn in sargs_46)
        )
        need_ra = sn in ra_set or (len(sn) == 46 and sn in ra_46)
        # Ensure 16-byte multiple + exact top slack (272 B for a4..a31 at +40..+256,
        # 208 B for a4..a23 at +40..+192, 144 B when copying a4..a15 at +40..+136,
        # 80 B when copying a4..a7 at +40..+72, 16/32/48 B otherwise from `r_rsp` home usage).
        kb_al = ((kb + 15) // 16) * 16
        if need_s32:
            top_slack = 272
        elif need_s24:
            top_slack = 208
        elif need_s16:
            top_slack = 144
        elif need_sargs:
            if home_slack is not None:
                # Truncated 46-char keys must stay conservative (max over collisions).
                top_slack = home_slack.get(sn, slack_46.get(sn, 80) if len(sn) == 46 else 80)
                if top_slack not in (64, 80):
                    top_slack = 80
            else:
                top_slack = 80
        elif home_slack is None:
            top_slack = 48
        else:
            top_slack = home_slack.get(sn, slack_46.get(sn, 48) if len(sn) == 46 else 48)
        if need_ra and top_slack < 16:
            top_slack = 16
        alloc_sz = kb_al + top_slack
        new_sp_off = kb_al + 8  # % 16 == 8 (Win64 ABI alignment at function entry)
        lines = body.splitlines(keepends=True)
        ea_idx = -1
        for i, ln in enumerate(lines):
            if ln == "entry_alloca:\n":
                ea_idx = i
                break
        if ea_idx < 0:
            return body
        # Keep all static allocas in entry_alloca so mem2reg/SROA still promotes %slot_*.
        ins_idx = ea_idx + 1
        while ins_idx < len(lines) and " = alloca " in lines[ins_idx]:
            ins_idx += 1
        idx = cnt
        cnt += 1
        alloca_ln = f"  %__lkf_{idx} = alloca [{alloc_sz} x i8], align 16\n"
        if need_sargs or need_ra:
            if need_s32:
                helper = "flex_lkf_enter_ra_s32" if need_ra else "flex_lkf_enter_s32"
            elif need_s24:
                helper = "flex_lkf_enter_ra_s24" if need_ra else "flex_lkf_enter_s24"
            elif need_s16:
                helper = "flex_lkf_enter_ra_s16" if need_ra else "flex_lkf_enter_s16"
            elif need_sargs and top_slack == 64:
                helper = "flex_lkf_enter_ra_s2" if need_ra else "flex_lkf_enter_s2"
            elif need_ra and need_sargs:
                helper = "flex_lkf_enter_ra"
            elif need_ra:
                helper = "flex_lkf_enter_ra_nosargs"
            else:
                helper = "flex_lkf_enter"
            setup = (
                f'  %__lkf_r_{idx} = call {{ i64, ptr }} asm sideeffect "call {helper}", '
                f'"={{rax}},={{r10}},{{rdi}},1,{{r11}},~{{r9}},~{{dirflag}},~{{fpsr}},~{{flags}},~{{memory}}"'
                f"(ptr %arg_0, ptr %__lkf_{idx}, i64 {new_sp_off})\n"
                f"  %__lkf_orig_{idx} = extractvalue {{ i64, ptr }} %__lkf_r_{idx}, 0\n"
            )
        else:
            setup = (
                f"  %__lkf_orig_{idx} = load i64, ptr %arg_0, align 8\n"
                f"  %__lkf_base_{idx} = ptrtoint ptr %__lkf_{idx} to i64\n"
                f"  %__lkf_nsp_{idx} = add i64 %__lkf_base_{idx}, {new_sp_off}\n"
                f"  store i64 %__lkf_nsp_{idx}, ptr %arg_0, align 8\n"
            )
        new_lines = lines[: ea_idx + 1] + [alloca_ln] + lines[ea_idx + 1 : ins_idx] + [setup] + lines[ins_idx:]
        out_body = "".join(new_lines)
        out_body = re.sub(
            r"^(  ret i64 )",
            f"  store i64 %__lkf_orig_{idx}, ptr %arg_0, align 8\n\\1",
            out_body,
            flags=re.MULTILINE,
        )
        return out_body

    fn_re = re.compile(
        r"define (?:hidden|internal|available_externally) (?:fastcc|x86_64_sysvcc) (?:noundef )?i64 @blood\$fear_out_fear_out\.f_[^\n]+\n.*?\n\}",
        re.DOTALL,
    )
    out = fn_re.sub(_repl, text)
    return out, cnt


def _build_exact_own_lkf(
    base_ntoskrnl: pathlib.Path,
    eff_manifest: list[ManifestEntry],
    old_lkf: dict[str, int],
    no_entry_sp_keys: set[str] | None = None,
) -> dict[str, int]:
    """Replace callee-chained `LOCAL_KFRAME` sizes with exact per-function `.pdata` own-frame bytes.

    Eliminates ~236 B/frame of cumulative callee/dyn_sp/indirect over-allocation so deep
    pure-Blood call chains stay far below the 24 KiB Win11 kernel stack limit, and lets
    every `direct_enter` trampoline drop `kframe_bytes` to 0 (144 B flat).
    """
    pe_data = base_ntoskrnl.read_bytes()
    pe = parse_pe(pe_data)
    eva, esz = pe["dds"][3]
    eo = rva_to_off(pe["secs"], eva, len(pe_data))
    if eo is None or esz < 12:
        return old_lkf
    pdata_by_beg: dict[int, int] = {}
    for k in range(0, esz - 11, 12):
        b, e, u = struct.unpack_from("<III", pe_data, eo + k)
        if b or e:
            pdata_by_beg[b] = u

    def _uw_sz(ur: int, depth: int = 0) -> int:
        if depth > 4:
            return -1
        o = rva_to_off(pe["secs"], ur, len(pe_data))
        if o is None or o + 4 > len(pe_data):
            return -1
        vf, _pr, nc, _fr = struct.unpack_from("<BBBB", pe_data, o)
        ver = vf & 7
        if ver not in (1, 2):
            return -1
        sz = 0
        i = 0
        while i < nc:
            _co, oi = struct.unpack_from("<BB", pe_data, o + 4 + i * 2)
            op, info = oi & 0xF, oi >> 4
            if ver == 2 and op == 6:
                i += 1
                continue
            if op == 0:
                sz += 8
                i += 1
            elif op == 1:
                if info == 0:
                    if i + 1 >= nc:
                        return -1
                    sz += struct.unpack_from("<H", pe_data, o + 4 + (i + 1) * 2)[0] * 8
                    i += 2
                else:
                    if i + 2 >= nc:
                        return -1
                    sz += struct.unpack_from("<I", pe_data, o + 4 + (i + 1) * 2)[0]
                    i += 3
            elif op == 2:
                sz += info * 8 + 8
                i += 1
            elif op == 3:
                # UWOP_SET_FPREG: 1 slot, sets frame pointer, adds 0 to stack allocation.
                i += 1
            elif op in (4, 8):
                i += 2
            elif op in (5, 9):
                i += 3
            elif op == 10:
                # UWOP_PUSH_MACHFRAME: 1 slot, 48 B with error code else 40 B.
                sz += 48 if info else 40
                i += 1
            else:
                return -1
        if (vf >> 3) & 4:
            ch_off = o + 4 + ((nc + 1) & ~1) * 2
            if ch_off + 12 > len(pe_data):
                return -1
            _cb, _ce, cu = struct.unpack_from("<III", pe_data, ch_off)
            cs = _uw_sz(cu, depth + 1)
            if cs < 0:
                return -1
            sz += cs
        return sz

    out: dict[str, int] = {}
    # Dataflow-audited floors for split/body-sub or missing-.pdata safe=1 functions in Win11 26H2.
    lkf_floors = {
        "f_sub_14064d1c8": 1536,
        "f_sub_14060c0ac": 1184,
        "f_sub_140c18690": 48,
        "f_sub_1406aee40": 48,
    }
    nesp = no_entry_sp_keys or set()
    for e in eff_manifest:
        if not e.safe and e.reason != "mid_target":
            continue
        nm = f"f_{e.name}"
        ur = pdata_by_beg.get(e.rva)
        if ur is not None:
            nsz = _uw_sz(ur)
            if nsz > 0:
                out[nm] = nsz + 8  # +8 B for outgoing call return-address slot
            elif nsz < 0 and nm in old_lkf:
                out[nm] = old_lkf[nm]
            elif nsz == 0 and nm in nesp:
                out[nm] = max(old_lkf.get(nm, 0), 48)
        elif nm in old_lkf:
            out[nm] = old_lkf[nm]
        elif nm in nesp:
            out[nm] = 48
        fl = lkf_floors.get(nm)
        if fl is not None and out.get(nm, 0) < fl:
            out[nm] = fl
    for nm in nesp:
        if nm not in out:
            out[nm] = max(old_lkf.get(nm, 0), 48)
    return out

_LKF_CALL_F_RE = re.compile(r"\b(f_[A-Za-z0-9_]+)\(")
_LKF_ARM_HDR_RE = re.compile(r"^\s*(\d+)u64\s*=>\s*\{")
_LKF_PC_SET_RE = re.compile(r"^\s*__pc\s*=\s*(\d+)u64\b")
_LKF_CONST_U64_RE = re.compile(r"(?:0x[0-9a-fA-F]+|\d+)u64")
_LKF_PROTECTED_FLOORS = frozenset({
    "f_sub_14064d1c8",
    "f_sub_14060c0ac",
    "f_sub_140c18690",
    "f_sub_1406aee40",
})


def _eval_lkf_rng_expr(
    expr: str, env: dict[str, tuple[int | None, int | None]]
) -> tuple[int | None, int | None] | None:
    """Evaluate exact `(lo, hi)` `r_rsp`-relative offset for `fear_add`/`fear_sub` expressions."""
    ex = expr.strip()
    if ex == "mem.sp":
        return (0, 0)
    if ex in env:
        return env[ex]
    for op in ("fear_add", "fear_sub"):
        if ex.startswith(op + "(") and ex.endswith(")"):
            inner = ex[len(op) + 1 : -1]
            depth = 0
            comma = -1
            for i, ch in enumerate(inner):
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                elif ch == "," and depth == 0:
                    comma = i
                    break
            if comma < 0:
                return None
            ea = _eval_lkf_rng_expr(inner[:comma], env)
            b = inner[comma + 1 :].strip()
            if ea is None or not _LKF_CONST_U64_RE.fullmatch(b):
                return None
            c = int(b[:-3], 0)
            sv = c - (1 << 64) if c >= (1 << 63) else c
            delta = sv if op == "fear_add" else -sv
            return (
                None if ea[0] is None else ea[0] + delta,
                None if ea[1] is None else ea[1] + delta,
            )
    return None


def _compute_fn_body_sp_need(fn_body: str) -> int:
    """Return deepest `r_rsp`-relative stack depth (bytes) reached inside a Blood `match __pc` body.

    Uses forward CFG dataflow over `match __pc` arms with exact acyclic `(lo, hi)` joins and
    backedge-only widening, so sequential same-arm `v1 = fear_sub(v1, K)` prologue steps evaluate
    exactly once while multi-path constant decrements (e.g. in-body `sub rsp, imm`) are all caught.
    """
    if "let __r: [u64;" in fn_body or "let __v: [u64;" in fn_body:
        return 0
    arms: dict[int, list[str]] = {}
    cur_pc: int | None = None
    cur_lines: list[str] | None = None
    for ln in fn_body.splitlines():
        ma = _LKF_ARM_HDR_RE.match(ln)
        if ma is not None:
            if cur_pc is not None and cur_lines is not None:
                arms[cur_pc] = cur_lines
            cur_pc = int(ma.group(1))
            cur_lines = []
        elif cur_pc is not None and cur_lines is not None:
            st = ln.strip()
            if st == "},":
                arms[cur_pc] = cur_lines
                cur_pc = None
                cur_lines = None
            else:
                cur_lines.append(st)
    if cur_pc is not None and cur_lines is not None:
        arms[cur_pc] = cur_lines
    if not arms:
        arms = {0: [ln.strip() for ln in fn_body.splitlines()]}

    succs_map: dict[int, set[int]] = {}
    for pc, sts in arms.items():
        s: set[int] = set()
        for st in sts:
            mp = _LKF_PC_SET_RE.match(st)
            if mp is not None:
                t = int(mp.group(1))
                if t in arms:
                    s.add(t)
        succs_map[pc] = s

    # Identify DFS backedges so widening only triggers across real loop edges.
    color: dict[int, int] = {}
    back_edges: set[tuple[int, int]] = set()
    if 0 in arms:
        stack: list[tuple[int, Any]] = [(0, iter(sorted(succs_map.get(0, ()))))]
        color[0] = 1
        while stack:
            u, it = stack[-1]
            try:
                v = next(it)
                cv = color.get(v, 0)
                if cv == 1:
                    back_edges.add((u, v))
                elif cv == 0:
                    color[v] = 1
                    stack.append((v, iter(sorted(succs_map.get(v, ())))))
            except StopIteration:
                color[u] = 2
                stack.pop()

    in_envs: dict[int, dict[str, tuple[int | None, int | None]]] = {0: {"r_rsp": (0, 0)}}
    wl: list[int] = [0]
    in_wl: set[int] = {0}
    visits: dict[int, int] = {}
    min_sp = 0
    min_lo = 0
    while wl:
        pc = wl.pop(0)
        in_wl.discard(pc)
        visits[pc] = visits.get(pc, 0) + 1
        if visits[pc] > 16:
            continue
        env = dict(in_envs[pc])
        for st in arms.get(pc, ()):
            if not st or st.startswith("//"):
                continue
            if st.startswith("mem.sp = "):
                rhs = st[9:].strip()
                if rhs not in ("__sp", "r_rsp", "mem.sp"):
                    ev = _eval_lkf_rng_expr(rhs, env)
                    if ev is not None and ev[0] is not None and ev[0] < min_sp:
                        min_sp = ev[0]
                continue
            ma2 = _RSP_ASSIGN_RE.match(st)
            if ma2 is not None:
                lhs, rhs = ma2.group(1), ma2.group(2).strip()
                if lhs in ("_", "__sp", "r_rsp") or lhs.startswith("mem."):
                    continue
                ev = _eval_lkf_rng_expr(rhs, env)
                if ev is not None:
                    env[lhs] = ev
                elif lhs in env:
                    del env[lhs]
                continue
            if any(tok in st for tok in ("fear_store_u", "fear_load_u", "fear_cmpxchg", "fear_xadd", "fear_xchg", "fear_lock_")):
                for cm in _RSP_CALL_RE.finditer(st):
                    fn_nm = cm.group(1)
                    if not fn_nm.startswith(("fear_load_u", "fear_store_u", "fear_cmpxchg", "fear_xadd", "fear_xchg", "fear_lock_")):
                        continue
                    start = cm.end()
                    d = 1
                    j = start
                    cur = start
                    args: list[str] = []
                    while j < len(st) and d > 0:
                        c = st[j]
                        if c == "(":
                            d += 1
                        elif c == ")":
                            d -= 1
                            if d == 0:
                                args.append(st[cur:j].strip())
                        elif c == "," and d == 1:
                            args.append(st[cur:j].strip())
                            cur = j + 1
                        j += 1
                    idxs = (1,) if fn_nm.startswith(("fear_load_u", "fear_store_u")) else range(len(args))
                    for ai in idxs:
                        if ai < len(args):
                            ev = _eval_lkf_rng_expr(args[ai], env)
                            if ev is not None and ev[0] is not None and ev[0] < min_lo:
                                min_lo = ev[0]
        for s in succs_map.get(pc, ()):
            is_back = (pc, s) in back_edges
            prev = in_envs.get(s)
            if prev is None:
                in_envs[s] = dict(env)
                if s not in in_wl:
                    wl.append(s)
                    in_wl.add(s)
            else:
                changed = False
                for vk, vv in env.items():
                    if vk not in prev:
                        prev[vk] = vv
                        changed = True
                    else:
                        pv = prev[vk]
                        if is_back:
                            nlo = None if (pv[0] is None or vv[0] is None or vv[0] < pv[0]) else pv[0]
                            nhi = None if (pv[1] is None or vv[1] is None or vv[1] > pv[1]) else pv[1]
                        else:
                            nlo = None if (pv[0] is None or vv[0] is None) else min(pv[0], vv[0])
                            nhi = None if (pv[1] is None or vv[1] is None) else max(pv[1], vv[1])
                        if (nlo, nhi) != pv:
                            prev[vk] = (nlo, nhi)
                            changed = True
                if changed and s not in in_wl:
                    wl.append(s)
                    in_wl.add(s)
    return max(0, -min_sp, -min_lo)


def _raise_lkf_body_sp_depth(
    flex_native_dir: pathlib.Path,
    exact_lkf: dict[str, int],
    *,
    max_single_raise: int = 65536,
) -> tuple[dict[str, int], int, int, frozenset[str]]:
    """Raise `exact_lkf[fn]` whenever in-body `sub rsp, imm` reaches below the `.pdata` prologue frame."""
    if not exact_lkf:
        return exact_lkf, 0, 0, frozenset()
    out = dict(exact_lkf)
    raised: list[str] = []
    added_bytes = 0
    for mp in sorted(flex_native_dir.glob("mod_*.blood")):
        txt = mp.read_text(encoding="utf-8", errors="ignore")
        if "pub fn f_" not in txt:
            continue
        for fn_body in re.split(r"(?=^pub fn f_)", txt, flags=re.MULTILINE):
            m = _XMM_MOD_FN_RE.match(fn_body)
            if m is None:
                continue
            k = m.group(1)
            orig = out.get(k)
            if orig is None:
                continue
            need = _compute_fn_body_sp_need(fn_body)
            if need > orig and (need - orig) <= max_single_raise:
                need_al = ((need + 15) // 16) * 16
                out[k] = need_al
                raised.append(k)
                added_bytes += need_al - orig
    return out, len(raised), added_bytes, frozenset(raised)


_LKF_BRIDGE_CALL_RE = re.compile(
    r"^(?:return\s+)?Hal\.native_call_x64_sp\(\s*fear_img_va\(\s*(0x[0-9a-fA-F]+|\d+)u64\s*\),\s*a0,\s*a1,\s*a2,\s*a3,\s*mem\.sp\s*\)$"
)


def _shrink_lkf_dead_shadow(
    flex_native_dir: pathlib.Path,
    exact_lkf: dict[str, int],
    ra_keys: set[str],
    sargs_keys: set[str],
    s16_keys: set[str],
    *,
    protected_keys: frozenset[str] = frozenset(),
    sp0_bridge_rvas: frozenset[int] = frozenset(),
) -> tuple[dict[str, int], int, int]:
    """Shrink dead MS-x64 shadow/retaddr space (`0x28 B`) off the bottom of `local_kf` buffers.

    When every callee of `F` is either in `local_kf - ra_keys`, a pure `Hal.native_call_x64_sp`
    bridge (runs on `payload.dll`'s own stack and never writes `[call_sp+0..+40)`), or a pure
    `fear_dispatch` / `fear_indirect_call` bridge, the bottom bound only needs to cover `min_lo`
    (lowest `r_rsp`-relative access) and, if any callee may read incoming stack args
    (`sargs`/`s16`/non-`sp0` bridge/indirect), `max(0, -min_sp - 40)` so `[call_sp+40..)`
    always starts strictly inside `%__lkf`.
    Returns `(new_lkf, n_shrunk, bytes_saved)`.
    """
    if not exact_lkf:
        return exact_lkf, 0, 0
    # Pass 1: collect non-`local_kf` functions in `mod_*.blood` that touch `mem.sp`/`r_rsp`,
    # separating pure 1-line `Hal.native_call_x64_sp(..., mem.sp)` bridges from real stack users.
    non_lkf_sp_touchers: set[str] = set()
    non_sp0_bridges: set[str] = set()
    sp0_bridges: set[str] = set()
    bodies: list[tuple[str, str]] = []
    for mp in sorted(flex_native_dir.glob("mod_*.blood")):
        txt = mp.read_text(encoding="utf-8", errors="ignore")
        if "pub fn f_" not in txt:
            continue
        for fn_body in re.split(r"(?=^pub fn f_)", txt, flags=re.MULTILINE):
            m = _XMM_MOD_FN_RE.match(fn_body)
            if m is None:
                continue
            k = m.group(1)
            if k in exact_lkf:
                bodies.append((k, fn_body))
                continue
            raw_lines = fn_body.splitlines()[1:]
            is_sp_touch = any(
                not ln.strip().startswith(("let r_rsp:", "let _ =", "//")) and ("r_rsp" in ln or "mem.sp" in ln)
                for ln in raw_lines
            )
            if not is_sp_touch:
                continue
            bl = [
                ln.strip()
                for ln in raw_lines
                if ln.strip() and not ln.strip().startswith(("//", "let _ =", "}", "{"))
            ]
            if len(bl) == 1:
                mb = _LKF_BRIDGE_CALL_RE.match(bl[0])
                if mb is not None:
                    brva = int(mb.group(1), 0)
                    if brva in sp0_bridge_rvas:
                        sp0_bridges.add(k)
                    else:
                        non_sp0_bridges.add(k)
                    continue
            non_lkf_sp_touchers.add(k)

    unsafe_callees = non_lkf_sp_touchers | ra_keys
    sarg_callees = sargs_keys | s16_keys | non_sp0_bridges
    safe_nosarg_callees = set(exact_lkf.keys()) | sp0_bridges
    out = dict(exact_lkf)
    n_shrunk = 0
    bytes_saved = 0
    all_protected = _LKF_PROTECTED_FLOORS | protected_keys
    for k, fn_body in bodies:
        if k in all_protected:
            continue
        if "let __r: [u64;" in fn_body or "let __v: [u64;" in fn_body:
            continue
        old_kb_al = ((exact_lkf[k] + 15) // 16) * 16
        if old_kb_al <= 16:
            continue
        callees = set(_LKF_CALL_F_RE.findall(fn_body)) - {k}
        if callees & unsafe_callees:
            continue
        has_ind = "fear_indirect_call(" in fn_body or "fear_dispatch(" in fn_body
        all_nosargs_lkf = (not has_ind) and all(
            (c in safe_nosarg_callees and c not in sarg_callees) for c in callees
        )
        lines = fn_body.splitlines()
        rng: dict[str, tuple[int | None, int | None]] = {"r_rsp": (0, 0)}
        bad = False
        for ln in lines[1:]:
            st = ln.strip()
            if "mem.sp" in st and not st.startswith(("let r_rsp:", "let __sp", "__sp =", "mem.sp =", "//")):
                bad = True
                break
        if bad:
            continue
        for _ in range(8):
            ch = False
            for ln in lines:
                st = ln.strip()
                ma = _RSP_ASSIGN_RE.match(st)
                if ma is None:
                    continue
                lhs, rhs = ma.group(1), ma.group(2).strip()
                if lhs in ("_", "__sp", "r_rsp") or lhs.startswith("mem."):
                    continue
                ev = _eval_rsp_expr(rhs, rng)
                if ev is not None:
                    prev = rng.get(lhs)
                    if prev is None:
                        rng[lhs] = ev
                        ch = True
                    else:
                        nlo = None if (prev[0] is None or ev[0] is None) else min(prev[0], ev[0])
                        nhi = None if (prev[1] is None or ev[1] is None) else max(prev[1], ev[1])
                        if (nlo, nhi) != prev:
                            rng[lhs] = (nlo, nhi)
                            ch = True
                elif any(tok in rng for tok in _IDENT_RE.findall(rhs)):
                    if rng.get(lhs) != (None, None):
                        rng[lhs] = (None, None)
                        ch = True
            if not ch:
                break

        min_lo = 0
        min_sp = 0
        for ln in lines:
            st = ln.strip()
            if st.startswith(("let r_rsp:", "__sp =", "//")):
                continue
            if st.startswith("mem.sp = "):
                rhs_sp = st[9:].strip()
                if rhs_sp in ("__sp", "r_rsp", "mem.sp"):
                    continue
                ev_sp = _eval_rsp_expr(rhs_sp, rng)
                if ev_sp is None or ev_sp[0] is None:
                    bad = True
                    break
                min_sp = min(min_sp, ev_sp[0])
                continue
            ma = _RSP_ASSIGN_RE.match(st)
            if ma is not None and ma.group(1).startswith("mem.") and ma.group(1) != "mem.sp":
                if _eval_rsp_expr(ma.group(2), rng) is not None:
                    bad = True
                    break
            i = 0
            n = len(st)
            while i < n:
                cm = _RSP_CALL_RE.search(st, i)
                if cm is None:
                    break
                fn_nm = cm.group(1)
                start = cm.end()
                d = 1
                j = start
                cur = start
                args: list[str] = []
                while j < n and d > 0:
                    ch2 = st[j]
                    if ch2 == "(":
                        d += 1
                    elif ch2 == ")":
                        d -= 1
                        if d == 0:
                            args.append(st[cur:j].strip())
                    elif ch2 == "," and d == 1:
                        args.append(st[cur:j].strip())
                        cur = j + 1
                    j += 1
                if fn_nm.startswith(("fear_load_u", "fear_store_u")):
                    if len(args) >= 2:
                        ev = _eval_rsp_expr(args[1], rng)
                        if ev is not None:
                            if ev[0] is None:
                                bad = True
                                break
                            min_lo = min(min_lo, ev[0])
                    if fn_nm.startswith("fear_store_u") and len(args) >= 3:
                        if _eval_rsp_expr(args[2], rng) is not None:
                            bad = True
                            break
                elif fn_nm.startswith(("fear_cmpxchg", "fear_xadd", "fear_xchg", "fear_lock_")):
                    for a in args:
                        ev = _eval_rsp_expr(a, rng)
                        if ev is not None:
                            if ev[0] is None:
                                bad = True
                                break
                            min_lo = min(min_lo, ev[0])
                elif fn_nm.startswith(("f_", "Hal.", "fear_dispatch", "fear_indirect_call")):
                    for a in args:
                        if a in ("mut mem", "mem", "mem.sp"):
                            continue
                        ev = _eval_rsp_expr(a, rng)
                        if ev is not None:
                            if ev[0] is None:
                                bad = True
                                break
                            min_lo = min(min_lo, ev[0])
                i = start
            if bad:
                break
        if bad:
            continue
        floor_sp = 0 if all_nosargs_lkf else max(0, -min_sp - 40)
        need_down = max(0, -min_lo, floor_sp)
        new_kb_al = max(16, ((need_down + 15) // 16) * 16)
        if new_kb_al < old_kb_al:
            out[k] = new_kb_al
            n_shrunk += 1
            bytes_saved += old_kb_al - new_kb_al
    return out, n_shrunk, bytes_saved


def _ensure_sargs16_in_local_kf(
    flex_native_dir: pathlib.Path,
    local_kf: dict[str, int],
    sargs16_keys: set[str],
) -> int:
    """Guarantee every `SARGS16` target has a `local_kf` entry so `direct_enter` uses bucket 0.

    `direct_enter` trampolines with `kframe_bytes > 0` only copy `[orig_sp+0x00, 0x28..0x40]`,
    silently dropping `a8..a15` (`0x48..0x80`). Putting every `SARGS16` function into `local_kf`
    routes entry through `flex_lkf_enter_[ra_]s16`, which copies all 12 qwords `a4..a15`.
    """
    missing = sargs16_keys - set(local_kf)
    if not missing:
        return 0
    wrapper_kb: dict[str, int] = {}
    for wp in sorted(flex_native_dir.glob("fear_native_wrappers_g*.blood")):
        txt = wp.read_text(encoding="utf-8", errors="ignore")
        for m in _WRAPPER_DEF_RE.finditer(txt):
            body = m.group(0)
            tm = _WRAPPER_TARGET_RE.search(body)
            if tm is None or tm.group(1) not in missing:
                continue
            km = _WRAPPER_KFRAME_RE.search(body)
            kb = int(km.group(1)) * 8 if km is not None else 0
            if kb > 0:
                t = tm.group(1)
                wrapper_kb[t] = max(wrapper_kb.get(t, 0), kb)
    added = 0
    for nm in sorted(missing):
        local_kf[nm] = max(16, wrapper_kb.get(nm, 256))
        added += 1
    return added


def _scan_direct_enter_targets(
    flex_native_dir: pathlib.Path,
    local_kf: dict[str, int] | None = None,
    sargs16_keys: set[str] | None = None,
) -> dict[str, list[tuple[int, int]]]:
    """Map `f_<name> -> [(rva, kframe_bucket), ...]` from `fear_native_wrappers_g*.blood`.

    Functions covered by `local_kf` allocate their own stack-local kframe via `flex_lkf_enter`,
    so their `direct_enter` trampoline uses bucket 0 (`kframe_bytes = 0`, `mem.sp = orig_sp`),
    saving 128 B of kernel stack on every call without dropping `a4..a7` forwarding.
    """
    by_target: dict[str, list[tuple[int, int]]] = {}
    lkf_keys = local_kf or {}
    s16_set = sargs16_keys or set()
    for wp in sorted(flex_native_dir.glob("fear_native_wrappers_g*.blood")):
        txt = wp.read_text(encoding="utf-8", errors="ignore")
        for m in _WRAPPER_DEF_RE.finditer(txt):
            rva = int(m.group(1), 16)
            body = m.group(0)
            tm = _WRAPPER_TARGET_RE.search(body)
            if tm is None:
                continue
            tgt_name = tm.group(1)
            if tgt_name in lkf_keys:
                kbytes = 0
            else:
                if tgt_name in s16_set:
                    raise ValueError(
                        f"SARGS16 target {tgt_name} (0x{rva:x}) missing from local_kf; "
                        "direct_enter kframe>0 drops stack args a8..a15"
                    )
                km = _WRAPPER_KFRAME_RE.search(body)
                kbytes = int(km.group(1)) * 8 if km is not None else 0
            bkt = -1
            for bi, lim in enumerate(DE_KFRAME_BUCKETS):
                if kbytes <= lim:
                    bkt = bi
                    break
            if bkt < 0:
                continue
            by_target.setdefault(tgt_name, []).append((rva, bkt))
    return by_target


_VOLATILE_SLOT_RE = re.compile(r"\b(load|store) volatile ([^,\n]+, ptr %slot_\d+)")
_F_DEF_BODY_RE = re.compile(
    r"define (?:hidden|internal|available_externally) fastcc (?:noundef )?i64 @blood\$fear_out_fear_out\.f_[^\n]+\n.*?\n\}",
    re.DOTALL,
)
_F_DECL_RE = re.compile(
    r"(declare (?:hidden |internal )?)fastcc( (?:noundef )?i64 @blood\$fear_out_fear_out\.f_[^(]+\(ptr[^,]*, i64(?: noundef)?, i64(?: noundef)?, i64(?: noundef)?, i64(?: noundef)?), i64(?: noundef)?, i64(?: noundef)?\)"
)
_F_CALL_RE = re.compile(
    r"((?:tail |musttail )?call )fastcc( (?:noundef )?i64 @blood\$fear_out_fear_out\.f_[^(]+\([^,]+,[^,]+,[^,]+,[^,]+,[^,]+), i64 [^,)]+, i64 [^)]+\)"
)
_F_ALIAS_RE = re.compile(
    r"(@flex_n[ex]_\d+_[0-9a-f]+ = dso_local alias i64 \(ptr, i64, i64, i64, i64), i64, i64(\), ptr )"
)
_F_SM_CHUNK_RE = re.compile(r"@blood\$fear_out_fear_out\.f_[^\s($]+__c\d+\$")


def _strip_volatile_slots(text: str) -> tuple[str, int]:
    """Strip `volatile` on non-escaping stack-local `%slot_N` allocas so LLVM mem2reg/SROA runs."""
    if "volatile " not in text:
        return text, 0
    return _VOLATILE_SLOT_RE.subn(r"\1 \2", text)


_SYSV_BRIDGE_DECL_RE = re.compile(
    r"^(declare )i64 @flex_native_(call_x64_sp(?:0|8|14|28)?(?:_mem(?:28)?)?|cmpxchg16b_out)\(",
    re.MULTILINE,
)
_SYSV_BRIDGE_CALL_RE = re.compile(
    r"\b((?:tail |musttail )?call )i64 (\([^)]*\) )?@flex_native_(call_x64_sp(?:0|8|14|28)?(?:_mem(?:28)?)?|cmpxchg16b_out)\("
)
_MEMSET_6C3A40_DEF_RE = re.compile(
    r"define (hidden|internal|available_externally) x86_64_sysvcc noundef i64 "
    r"(@blood\$fear_out_fear_out\.f_sub_1406c3a40\$[0-9a-f]+)\(([^\n]*?)\)\s*(?:align \d+\s*)?(?:#\d+\s*)?\{\n.*?\n\}",
    re.DOTALL,
)


def _rewrite_memset_6c3a40(text: str) -> tuple[str, int]:
    """Replace lifted `f_sub_1406c3a40` (184 B V256 memset) with zero-frame asm `flex_memset_6c3a40`."""
    if "f_sub_1406c3a40$" not in text:
        return text, 0
    cnt = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal cnt
        lnk, sym, params = m.group(1), m.group(2), m.group(3)
        if "%arg_3" not in params or "%arg_0" not in params:
            return m.group(0)
        cnt += 1
        return (
            f"define {lnk} x86_64_sysvcc noundef i64 {sym}({params}) nounwind {{\n"
            f"entry:\n"
            f"  %r = tail call x86_64_sysvcc i64 @flex_memset_6c3a40(ptr %arg_0, i64 %arg_1, i64 %arg_2, i64 %arg_3)\n"
            f"  ret i64 %r\n"
            f"}}"
        )

    out = _MEMSET_6C3A40_DEF_RE.sub(_repl, text)
    if cnt and "@flex_memset_6c3a40(" not in out.split("define ", 1)[0]:
        out = out.replace(
            f'target triple = "{TARGET_TRIPLE}"',
            f'target triple = "{TARGET_TRIPLE}"\ndeclare x86_64_sysvcc i64 @flex_memset_6c3a40(ptr, i64, i64, i64) nounwind',
            1,
        )
    return out, cnt


def _rewrite_bridges_to_sysv(text: str) -> tuple[str, int]:
    """Route all 6-arg `flex_native_call_x64_sp*` bridges and `flex_native_cmpxchg16b_out`
    through `x86_64_sysvcc` leaves so callers drop 32 B shadow space + stack-arg spills.
    """
    if "@flex_native_call_x64_sp" not in text and "@flex_native_cmpxchg16b_out" not in text:
        return text, 0
    out = _SYSV_BRIDGE_DECL_RE.sub(r"\1x86_64_sysvcc i64 @flex_sysv_\2(", text)
    out, n = _SYSV_BRIDGE_CALL_RE.subn(r"\1x86_64_sysvcc i64 \2@flex_sysv_\3(", out)
    return out, n


def _rewrite_f_to_sysv5(text: str) -> str:
    """Switch internal Win64 Blood `f_*` functions from 7-arg `fastcc` (MS-x64 shadow space + dead
    `a4, a5`) to 5-arg `x86_64_sysvcc` (`rdi=&mem, rsi=a0, rdx=a1, rcx=a2, r8=a3`, zero shadow space).
    """
    if "@blood$fear_out_fear_out.f_" not in text:
        return text

    def _repl_def(m: re.Match[str]) -> str:
        body = m.group(0)
        nl = body.find("\n")
        if nl < 0:
            return body
        hdr, rest = body[:nl], body[nl:]
        if ", i64 noundef %arg_5, i64 noundef %arg_6)" not in hdr and ", i64 %arg_5, i64 %arg_6)" not in hdr:
            return body
        hdr = hdr.replace(", i64 noundef %arg_5, i64 noundef %arg_6)", ")", 1)
        hdr = hdr.replace(", i64 %arg_5, i64 %arg_6)", ")", 1)
        hdr = re.sub(r"^(define (?:hidden|internal|available_externally) )fastcc ", r"\1x86_64_sysvcc ", hdr, count=1)
        rest = rest.replace("%arg_5", "0").replace("%arg_6", "0")
        return hdr + rest

    out = _F_DEF_BODY_RE.sub(_repl_def, text)
    out = _F_DECL_RE.sub(r"\1x86_64_sysvcc\2)", out)
    out = _F_CALL_RE.sub(r"\1x86_64_sysvcc\2)", out)
    out = _F_ALIAS_RE.sub(r"\1\2", out)
    for ln in out.splitlines():
        if "fastcc" in ln and "@blood$fear_out_fear_out.f_" in ln and not _F_SM_CHUNK_RE.search(ln):
            raise SystemExit(f"VERIFY FAILED: leftover fastcc @blood$...f_ after sysv5 rewrite:\n  {ln[:220]}")
    return out


_TBAA_DEF_RE = re.compile(
    r'^(define [^\n]*?@("[^"]+"|[\w.$]+)\(([^\n]*)\)[^\{\n]*\{\n)(.*?)(^\})',
    re.MULTILINE | re.DOTALL,
)
_TBAA_META_ID_RE = re.compile(r"^!(\d+)\s*=", re.MULTILINE)
_TBAA_GEP_ARG0_RE = re.compile(r"^\s*(%[\w.$-]+) = getelementptr inbounds (?:nuw )?i8, ptr %arg_0\b")
_TBAA_ITP_RE = re.compile(r"^\s*(%[\w.$-]+) = inttoptr i64 ")
_TBAA_LD_NV_RE = re.compile(r"^\s*%[\w.$-]+ = load (?!volatile )[^\n]*?, ptr (%[\w.$-]+)(?:,[^\n]*?)?$")
_TBAA_ST_NV_RE = re.compile(r"^\s*store (?!volatile )[^\n]*?, ptr (%[\w.$-]+)(?:,[^\n]*?)?$")
_TBAA_LD_V_RE = re.compile(r"^\s*%[\w.$-]+ = load volatile [^\n]*?, ptr (%[\w.$-]+)(?:,[^\n]*?)?$")
_TBAA_ST_V_RE = re.compile(r"^\s*store volatile [^\n]*?, ptr (%[\w.$-]+)(?:,[^\n]*?)?$")
_TBAA_PTR_ARG0_RE = re.compile(r"\bptr\b[^,]*%arg_0(?![\w.$-])")


def _extract_ptr_operand(ln: str) -> str | None:
    """Fast extraction of the final `ptr %reg` operand from a load/store line."""
    p = ln.find(", ptr %")
    if p < 0:
        return None
    s = p + 6
    e = ln.find(",", s)
    return ln[s:] if e < 0 else ln[s:e]


def _annotate_disjoint_tbaa(text: str) -> tuple[str, int, int]:
    """Tag `Mem` (`%arg_0` non-volatile) and guest (`inttoptr` volatile) accesses with disjoint `!tbaa`.

    Soundness: `%arg_0` (entry-thunk `Mem` struct) never escapes to guest memory (`ptr_escapes=0`)
    and `mem.sp`/`mem.xmm_ptr` point to disjoint stack buffers outside `Mem`.
    """
    if "load volatile " not in text and "store volatile " not in text:
        return text, 0, 0
    nxt = 0
    if "\n!" in text:
        for ln in text.splitlines():
            if len(ln) > 2 and ln[0] == "!" and ln[1].isdigit():
                eq = ln.find(" =")
                if eq > 1:
                    try:
                        v = int(ln[1:eq]) + 1
                        if v > nxt:
                            nxt = v
                    except ValueError:
                        pass
    n_root, n_mem_t, n_guest_t, n_mem_m, n_guest_m = nxt, nxt + 1, nxt + 2, nxt + 3, nxt + 4
    mem_suf = f", !tbaa !{n_mem_m}"
    guest_suf = f", !tbaa !{n_guest_m}"
    n_mem = 0
    n_guest = 0

    lines = text.splitlines()
    n_lines = len(lines)
    i = 0
    while i < n_lines:
        ln = lines[i]
        if not ln.startswith("define "):
            i += 1
            continue
        is_mem_fn = "%arg_0" in ln and "ptr " in ln and bool(_TBAA_PTR_ARG0_RE.search(ln))
        # Find closing `}` of function body.
        j = i + 1
        while j < n_lines and lines[j] != "}":
            j += 1
        if j >= n_lines:
            break
        mem_ptrs = {"%arg_0"} if is_mem_fn else set()
        guest_ptrs: set[str] = set()
        has_vol = False
        for k in range(i + 1, j):
            bl = lines[k]
            if is_mem_fn and " = getelementptr inbounds " in bl and "ptr %arg_0" in bl:
                if "i8, ptr %arg_0" in bl:
                    eq = bl.find(" = ")
                    if eq > 0:
                        mem_ptrs.add(bl[:eq].strip())
            elif " = inttoptr i64 " in bl:
                eq = bl.find(" = ")
                if eq > 0:
                    guest_ptrs.add(bl[:eq].strip())
            if not has_vol and "volatile " in bl:
                has_vol = True
        if mem_ptrs or (has_vol and guest_ptrs):
            for k in range(i + 1, j):
                bl = lines[k]
                if "!tbaa" in bl:
                    continue
                if "volatile " in bl:
                    if not guest_ptrs:
                        continue
                    s = bl.lstrip()
                    if s.startswith("store volatile ") or " = load volatile " in s:
                        op = _extract_ptr_operand(s)
                        if op is not None and op in guest_ptrs:
                            lines[k] = bl + guest_suf
                            n_guest += 1
                elif is_mem_fn and ("store " in bl or " = load " in bl):
                    s = bl.lstrip()
                    if s.startswith("store ") or " = load " in s:
                        op = _extract_ptr_operand(s)
                        if op is not None and op in mem_ptrs:
                            lines[k] = bl + mem_suf
                            n_mem += 1
        i = j + 1

    if n_mem == 0 and n_guest == 0:
        return text, 0, 0
    meta = (
        f'\n!{n_root} = !{{!"pn_tbaa_root"}}\n'
        f'!{n_mem_t} = !{{!"pn_mem", !{n_root}, i64 0}}\n'
        f'!{n_guest_t} = !{{!"pn_guest", !{n_root}, i64 0}}\n'
        f'!{n_mem_m} = !{{!{n_mem_t}, !{n_mem_t}, i64 0}}\n'
        f'!{n_guest_m} = !{{!{n_guest_t}, !{n_guest_t}, i64 0}}\n'
    )
    out = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
    return out + meta, n_mem, n_guest


_DM_FIELDS = (8, 16, 24, 32, 40, 48)
_DM_EXT_READS: dict[str, set[int]] = {
    "flex_sysv_call_x64_sp_mem": {8, 16, 48},
    "flex_sysv_call_x64_sp8_mem": {8, 16, 48},
    "flex_sysv_call_x64_sp0_mem": {8, 16, 48},
    "flex_sysv_call_x64_sp14_mem": {8, 16, 48},
    "flex_sysv_call_x64_sp_mem28": {8, 16, 48},
    "flex_memset_6c3a40": set(),
    "flex_icall_rax_sp0": {16},
    "flex_icall_rax_sp8": {16},
    "flex_icall_rax_sp14": {16},
    "flex_icall_rax_sp": {16},
}
_DM_SP_THUNK_RE = re.compile(r"^flex_sp(?:0|8|14)(m?)_b_[0-9a-f]+$")


def _dm_lookup_ext_reads(cal: str, ext_reads: dict[str, set[int]]) -> set[int] | None:
    s = ext_reads.get(cal)
    if s is not None:
        return s
    tm = _DM_SP_THUNK_RE.match(cal.strip('"'))
    if tm is not None:
        return {8, 16, 48} if tm.group(1) == "m" else set()
    return None


_DM_EXT_MUST_KILL: dict[str, set[int]] = {
    "flex_memset_6c3a40": {8, 24, 48},
}


def _split_llvm_call_args(args_s: str) -> list[str]:
    """Split an LLVM IR call argument list on top-level commas (respecting nested parens)."""
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(args_s):
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(args_s[start:idx])
            start = idx + 1
    parts.append(args_s[start:])
    return parts


_LKFP_FN_RE = re.compile(r'^(define [^\n]*\{\n)(.*?)(^\})', re.MULTILINE | re.DOTALL)
_LKFP_ALLOCA_RE = re.compile(r'^\s*(%__lkf_\d+)\s*=\s*alloca\s+\[(\d+)\s+x\s+i8\],\s*align\s+16\s*$')
_LKFP_PTI_RE = re.compile(r'^\s*(%[\w.$-]+)\s*=\s*ptrtoint\s+ptr\s+(%__lkf_\d+)\s+to\s+i64\s*$')
_LKFP_ARITH_RE = re.compile(
    r'^\s*(%[\w.$-]+)\s*=\s*(add|sub|or\s+disjoint)\s+(?:(?:nuw|nsw)\s+)*i64\s+(%[\w.$-]+),\s*(-?\d+)\s*$'
)
_LKFP_ITP_RE = re.compile(r'^(\s*)(%[\w.$-]+)\s*=\s*inttoptr\s+i64\s+(%[\w.$-]+)\s+to\s+ptr\s*$')
_LKFP_LD_V_RE = re.compile(
    r'^(\s*%[\w.$-]+\s*=\s*)load(?:\s+volatile)?\s+([a-z0-9]+),\s*ptr\s+(%[\w.$-]+)(,\s*align\s+\d+)(?:,\s*!tbaa\s+!\d+)?\s*$'
)
_LKFP_ST_V_RE = re.compile(
    r'^(\s*)store(?:\s+volatile)?\s+([a-z0-9]+)\s+([^,]+),\s*ptr\s+(%[\w.$-]+)(,\s*align\s+\d+)(?:,\s*!tbaa\s+!\d+)?\s*$'
)
_LKFP_GEP_PTR_RE = re.compile(
    r'^\s*(%[\w.$-]+)\s*=\s*getelementptr(?:\s+inbounds)?(?:\s+(?:nuw|nusw))*\s+i8,\s*ptr\s+(%[\w.$-]+),\s*i64\s+(-?\d+)\s*$'
)
_LKFP_ST_ARG0_RE = re.compile(
    r'^\s*store\s+i64\s+(%[\w.$-]+|-?\d+),\s*ptr\s+%arg_0,\s*align\s+8(?:,\s*![\w.]+\s+!\d+)*\s*$'
)
_LKFP_GEP_ARG0_RE = re.compile(
    r'^\s*%[\w.$-]+\s*=\s*getelementptr(?:\s+inbounds)?(?:\s+(?:nuw|nusw))*\s+i8,\s*ptr\s+%arg_0,\s*i64\s+([1-9]\d*)\s*$'
)
_LKFP_CALL_TGT_RE = re.compile(r'@("[^"]+"|[\w.$]+)\(')
_LKFP_TOK_RE = re.compile(r'%[\w.$-]+')


def _ir_scalar_bytes(ty: str) -> int:
    if ty == "ptr" or ty == "double":
        return 8
    if ty == "float":
        return 4
    if ty.startswith("i") and ty[1:].isdigit():
        bits = int(ty[1:])
        if bits > 0 and bits % 8 == 0:
            return bits // 8
    return 0


_HOIST_SA_ALLOC_RE = re.compile(
    r"^\s+(%__lkf_(\d+)) = alloca \[(\d+) x i8\], align 16$"
)
_HOIST_SA_CALL_RE = re.compile(
    r'^\s+(%__lkf_r_(\d+)) = call \{ i64, ptr \} asm sideeffect "call (flex_lkf_enter(?:_ra)?(?:_s2|_s16|_s24|_s32|_nosargs)?)", '
    r'"[^"]*"\(ptr(?: nonnull)? %arg_0, ptr(?: nonnull)? (%__lkf_\d+), i64 (\d+)\)(?: #\d+)?(?:, ![a-z.]+ !\d+)*$'
)
_HOIST_SA_ORIG_RE = re.compile(
    r"^\s+(%__lkf_orig_(\d+)) = extractvalue \{ i64, ptr \} (%__lkf_r_\d+), 0$"
)
_HOIST_SA_SP_LD_RE = re.compile(
    r"^\s*(%[\w.$-]+)\s*=\s*load i64, ptr %arg_0(?:, align \d+)?(?:, ![a-z.]+ !\d+)*$"
)
_HOIST_SA_ADD_RE = re.compile(
    r"^\s*(%[\w.$-]+)\s*=\s*add(?: nuw)?(?: nsw)? i64 (%[\w.$-]+), (-?\d+)$"
)
_HOIST_SA_SUB_RE = re.compile(
    r"^\s*(%[\w.$-]+)\s*=\s*sub(?: nuw)?(?: nsw)? i64 (%[\w.$-]+), (-?\d+)$"
)
_HOIST_SA_OR_RE = re.compile(
    r"^\s*(%[\w.$-]+)\s*=\s*or disjoint i64 (%[\w.$-]+), (-?\d+)$"
)
_HOIST_SA_I2P_RE = re.compile(
    r"^\s*(%[\w.$-]+)\s*=\s*inttoptr i64 (%[\w.$-]+) to ptr$"
)
_HOIST_SA_GEP_RE = re.compile(
    r"^\s*(%[\w.$-]+)\s*=\s*getelementptr(?:\s+inbounds)?(?:\s+(?:nuw|nusw))*\s+i8,\s*ptr\s+(%[\w.$-]+),\s*i64\s+(-?\d+)$"
)
_HOIST_SA_LD_RE = re.compile(
    r"^\s*(%[\w.$-]+)\s*=\s*load(?: volatile)? (i(?:8|16|32|64)), ptr (%[\w.$-]+)(?:, align \d+)?(?:, ![a-z.]+ !\d+)*$"
)
_HOIST_SA_ST_RE = re.compile(
    r"^\s*store(?: volatile)? (i(?:8|16|32|64)|ptr|float|double) [^,]+, ptr (%[\w.$-]+)(?:, align \d+)?(?:, ![a-z.]+ !\d+)*$"
)


def _hoist_sargs_from_lkf_ir(text: str) -> tuple[str, int, int, int]:
    """Hoist read-only incoming `sargs`/`ra` loads (`off == 0` or `40 <= off <= 1024`)
    out of `flex_lkf_enter*` into zero-frame `@flex_sarg_ld{8,16,32,64}` calls at entry,
    shrinking `%__lkf_N` top slack from `64..272 B` down to `max(16, align16(max_home_end))`
    and unlocking `_promote_lkf_slots_ir` on the converted functions.

    Returns `(new_text, funcs_rewritten, loads_hoisted, bytes_saved)`.
    """
    if "flex_lkf_enter" not in text:
        return text, 0, 0, 0
    n_fns = 0
    n_ops = 0
    b_saved = 0
    used_widths: set[int] = set()
    sa_id = 0

    def _tok_re(name: str) -> re.Pattern[str]:
        return re.compile(rf"{re.escape(name)}(?![A-Za-z0-9_.$-])")

    def _proc_fn(m: re.Match[str]) -> str:
        nonlocal n_fns, n_ops, b_saved, sa_id
        block = m.group(0)
        if "flex_lkf_enter" not in block or "musttail" in block:
            return block
        if block.count("call flex_lkf_enter") != 1:
            return block
        nl_first = block.find("\n")
        nl_last = block.rfind("\n}")
        if nl_first < 0 or nl_last <= nl_first:
            return block
        hdr = block[: nl_first + 1]
        lines = block[nl_first + 1 : nl_last].splitlines()
        end_b = block[nl_last + 1 :]

        alloc_idx = call_idx = orig_idx = -1
        lkf_var = lkf_r_var = orig_var = ""
        lkf_num = ""
        helper_nm = ""
        alloc_sz = new_sp_off = 0
        for i, ln in enumerate(lines):
            if alloc_idx < 0 and (ma := _HOIST_SA_ALLOC_RE.match(ln)):
                alloc_idx = i
                lkf_var, lkf_num, alloc_sz = ma.group(1), ma.group(2), int(ma.group(3))
            elif call_idx < 0 and (mc := _HOIST_SA_CALL_RE.match(ln)):
                call_idx = i
                lkf_r_var, helper_nm, new_sp_off = mc.group(1), mc.group(3), int(mc.group(5))
                if mc.group(2) != lkf_num or mc.group(4) != lkf_var:
                    return block
            elif orig_idx < 0 and (mo := _HOIST_SA_ORIG_RE.match(ln)):
                orig_idx = i
                orig_var = mo.group(1)
                if mo.group(2) != lkf_num or mo.group(3) != lkf_r_var:
                    return block
        if alloc_idx < 0 or call_idx < 0 or orig_idx < 0:
            return block
        if new_sp_off < 8 or (new_sp_off - 8) % 16 != 0 or new_sp_off > alloc_sz:
            return block
        is_ra_nosargs = helper_nm == "flex_lkf_enter_ra_nosargs"
        kb_al = new_sp_off - 8
        old_slack = alloc_sz - kb_al
        if old_slack <= 16 and not is_ra_nosargs:
            return block
        # Ensure `%__lkf_r_N` has no other uses (e.g. `extractvalue ..., 1`).
        r_tok = _tok_re(lkf_r_var)
        r_uses = sum(1 for i, ln in enumerate(lines) if i not in (call_idx, orig_idx) and r_tok.search(ln))
        if r_uses or len(r_tok.findall(lines[orig_idx])) != 1:
            return block

        # Index def/uses of `sp_vars`, derived `add`/`sub`/`or`/`gep` temps, and `inttoptr` pointers.
        use_lines: dict[str, list[int]] = {}
        for i, ln in enumerate(lines):
            if i in (alloc_idx, call_idx, orig_idx) or "%" not in ln:
                continue
            eq = ln.find(" = ")
            rhs = ln[eq + 3 :] if eq > 0 else ln
            for tok in re.findall(r"%[\w.$-]+", rhs):
                use_lines.setdefault(tok, []).append(i)

        def _is_save_restore_only(tok: str, depth: int = 0) -> bool:
            if depth > 2:
                return False
            for ui in use_lines.get(tok, ()):
                uln = lines[ui]
                if re.match(rf"^\s*store i64 {re.escape(tok)}, ptr %arg_0(?:, align \d+)?(?:, ![a-z.]+ !\d+)*$", uln):
                    continue
                mp = re.match(r"^\s*(%[\w.$-]+)\s*=\s*phi i64 \[", uln)
                if mp and _is_save_restore_only(mp.group(1), depth + 1):
                    continue
                return False
            return True

        # Check whether ANY non-setup / non-ret-restore instruction in the function can modify
        # `[%arg_0 + 0]` (either a store to `%arg_0`, a call/invoke passing `%arg_0`, or an
        # unrecognized `%arg_0` use). If none exist, `%arg_0` equals `new_sp` everywhere; otherwise
        # accept `%sp = load i64, ptr %arg_0` only inside the entry block before any mod.
        orig_restore_re = re.compile(
            rf"^\s*store i64 {re.escape(orig_var)}, ptr %arg_0(?:, align \d+)?(?:, ![a-z.]+ !\d+)*$"
        )
        has_any_arg0_mod = False
        for i, ln in enumerate(lines):
            if i in (alloc_idx, call_idx, orig_idx) or "%arg_0" not in ln:
                continue
            if _HOIST_SA_SP_LD_RE.match(ln) or orig_restore_re.match(ln) or _LKFP_GEP_ARG0_RE.match(ln):
                continue
            has_any_arg0_mod = True
            break

        sp_vars: set[str] = set()
        seen_mod = False
        in_entry = True
        for i, ln in enumerate(lines):
            if i in (alloc_idx, call_idx, orig_idx):
                continue
            if i > call_idx and ln and not ln[0].isspace() and ln.rstrip().endswith(":"):
                in_entry = False
                if has_any_arg0_mod:
                    seen_mod = True
            if (ms := _HOIST_SA_SP_LD_RE.match(ln)):
                if not seen_mod:
                    sp_vars.add(ms.group(1))
                elif not _is_save_restore_only(ms.group(1)):
                    return block
                continue
            if "%arg_0" in ln and not orig_restore_re.match(ln) and not _LKFP_GEP_ARG0_RE.match(ln):
                seen_mod = True
            elif has_any_arg0_mod and not in_entry:
                seen_mod = True
        if not sp_vars:
            return block

        # Verify every use of every `%sp_var` and classify offsets.
        max_home_end = 0
        hoist_loads: list[tuple[int, str, int, int]] = []  # (line_idx, dst_var, off, bits)
        seen_hl: set[int] = set()

        def _check_ptr_users(ptok: str, off: int, *, hoist: bool, depth: int = 0) -> bool:
            nonlocal max_home_end
            if depth > 6 or off > 1024:
                return False
            if off < 0 and new_sp_off + off < 0:
                return False
            for ui in use_lines.get(ptok, ()):
                uln = lines[ui]
                if (mg := _HOIST_SA_GEP_RE.match(uln)) and mg.group(2) == ptok:
                    off2 = off + int(mg.group(3))
                    hoist2 = off2 == 0 or off2 >= 40
                    if not _check_ptr_users(mg.group(1), off2, hoist=hoist2, depth=depth + 1):
                        return False
                elif (ml := _HOIST_SA_LD_RE.match(uln)) and ml.group(3) == ptok:
                    bits = int(ml.group(2)[1:])
                    if hoist:
                        if ui not in seen_hl:
                            seen_hl.add(ui)
                            hoist_loads.append((ui, ml.group(1), off, bits))
                    elif 0 < off < 40:
                        end = 8 + off + (bits // 8)
                        if end > max_home_end:
                            max_home_end = end
                elif not hoist and (mst := _HOIST_SA_ST_RE.match(uln)) and mst.group(2) == ptok:
                    w = _ir_scalar_bytes(mst.group(1))
                    if w <= 0:
                        return False
                    if 0 < off < 40:
                        end = 8 + off + w
                        if end > max_home_end:
                            max_home_end = end
                else:
                    return False
            return True

        def _check_addr_users(atok: str, off: int, depth: int = 0) -> bool:
            nonlocal max_home_end
            if depth > 8 or off > 1024:
                return False
            if off < 0 and new_sp_off + off < 0:
                return False
            hoist = off == 0 or off >= 40
            if hoist:
                # Offset == 0 or >= 40: follow chained add/sub/or/gep and require exclusively read-only loads.
                for ui in use_lines.get(atok, ()):
                    uln = lines[ui]
                    if (ma2 := _HOIST_SA_ADD_RE.match(uln)) and ma2.group(2) == atok:
                        if not _check_addr_users(ma2.group(1), off + int(ma2.group(3)), depth + 1):
                            return False
                    elif (ms2 := _HOIST_SA_SUB_RE.match(uln)) and ms2.group(2) == atok:
                        if not _check_addr_users(ms2.group(1), off - int(ms2.group(3)), depth + 1):
                            return False
                    elif (mo2 := _HOIST_SA_OR_RE.match(uln)) and mo2.group(2) == atok:
                        imm2 = int(mo2.group(3))
                        if off < 0 or imm2 < 0 or (off & imm2) != 0:
                            return False
                        if not _check_addr_users(mo2.group(1), off | imm2, depth + 1):
                            return False
                    elif (mi := _HOIST_SA_I2P_RE.match(uln)) and mi.group(2) == atok:
                        if not _check_ptr_users(mi.group(1), off, hoist=True):
                            return False
                    else:
                        return False
                return True
            # Offset < 0 or in [1, 39]: follow chained `add`/`sub`/`or disjoint` offsets so a negative
            # frame base like `(sp - 200) + 248` (`sp + 48`) can never escape above `new_slack`.
            for ui in use_lines.get(atok, ()):
                uln = lines[ui]
                if (ma2 := _HOIST_SA_ADD_RE.match(uln)) and ma2.group(2) == atok:
                    if not _check_addr_users(ma2.group(1), off + int(ma2.group(3)), depth + 1):
                        return False
                elif (ms2 := _HOIST_SA_SUB_RE.match(uln)) and ms2.group(2) == atok:
                    if not _check_addr_users(ms2.group(1), off - int(ms2.group(3)), depth + 1):
                        return False
                elif (mo2 := _HOIST_SA_OR_RE.match(uln)) and mo2.group(2) == atok:
                    imm2 = int(mo2.group(3))
                    if off < 0 or imm2 < 0 or (off & imm2) != 0:
                        return False
                    if not _check_addr_users(mo2.group(1), off | imm2, depth + 1):
                        return False
                elif (mi := _HOIST_SA_I2P_RE.match(uln)) and mi.group(2) == atok:
                    if not _check_ptr_users(mi.group(1), off, hoist=False):
                        return False
                elif re.match(rf"^\s*store i64 {re.escape(atok)}, ptr %arg_0(?:, align \d+)?(?:, ![a-z.]+ !\d+)*$", uln):
                    # Saving `r_sp - K` into `mem.sp` before a child call is safe iff within `__lkf`.
                    if off < 0 and new_sp_off + off < 0:
                        return False
                    if off > 0:
                        return False
                elif (
                    off <= -8
                    and new_sp_off + off >= 0
                    and "musttail" not in uln
                    and f"{atok}(" not in uln
                    and re.match(r"^\s*(?:%[\w.$-]+\s*=\s*)?(?:tail\s+)?(?:call|invoke)\s", uln)
                ):
                    # Passing `&local_var` (`r_sp - K`, strictly inside `__lkf`) as an `i64`
                    # value argument to a child call is safe (no escape above `orig_sp`).
                    tok_uses = len(re.findall(rf"{re.escape(atok)}(?![A-Za-z0-9_.$-])", uln))
                    arg_uses = len(
                        re.findall(rf"[(,]\s*i64(?:\s+[a-z]+)*\s+{re.escape(atok)}(?![A-Za-z0-9_.$-])", uln)
                    )
                    if tok_uses == 0 or tok_uses != arg_uses:
                        return False
                else:
                    return False
            return True

        for spv in sorted(sp_vars):
            for ui in use_lines.get(spv, ()):
                uln = lines[ui]
                if (ma := _HOIST_SA_ADD_RE.match(uln)) and ma.group(2) == spv:
                    if not _check_addr_users(ma.group(1), int(ma.group(3))):
                        return block
                elif (ms := _HOIST_SA_SUB_RE.match(uln)) and ms.group(2) == spv:
                    if not _check_addr_users(ms.group(1), -int(ms.group(3))):
                        return block
                elif (mo := _HOIST_SA_OR_RE.match(uln)) and mo.group(2) == spv:
                    imm = int(mo.group(3))
                    if imm < 0:
                        return block
                    if not _check_addr_users(mo.group(1), imm):
                        return block
                elif (mi := _HOIST_SA_I2P_RE.match(uln)) and mi.group(2) == spv:
                    if not _check_ptr_users(mi.group(1), 0, hoist=True):
                        return block
                elif re.match(rf"^\s*store i64 {re.escape(spv)}, ptr %arg_0(?:, align \d+)?(?:, ![a-z.]+ !\d+)*$", uln):
                    continue
                elif (mp := re.match(r"^\s*(%[\w.$-]+)\s*=\s*phi i64 \[", uln)) and _is_save_restore_only(mp.group(1)):
                    continue
                else:
                    return block

        new_slack = 16 if max_home_end == 0 else max(16, ((max_home_end + 15) // 16) * 16)
        if new_slack >= old_slack and not is_ra_nosargs:
            return block
        new_alloc_sz = kb_al + min(new_slack, old_slack)
        uniq_sargs = len({(off, bits) for _, _, off, bits in hoist_loads})
        if uniq_sargs > 3 and not (alloc_sz > 128 and new_alloc_sz <= 128) and (alloc_sz - new_alloc_sz) < 64:
            return block

        # Deduplicate hoisted entry calls by (off, bits).
        sa_map: dict[tuple[int, int], str] = {}
        entry_calls: list[str] = []
        repl_map: dict[str, str] = {}
        drop_idxs: set[int] = set()
        for li, dst_var, off, bits in sorted(hoist_loads):
            key = (off, bits)
            sv = sa_map.get(key)
            if sv is None:
                sa_id += 1
                sv = f"%__sa_{sa_id}"
                sa_map[key] = sv
                used_widths.add(bits)
                entry_calls.append(
                    f"  {sv} = call x86_64_sysvcc i{bits} @flex_sarg_ld{bits}(i64 {orig_var}, i64 {off})"
                )
            repl_map[dst_var] = sv
            drop_idxs.add(li)

        new_setup = [
            f"  {orig_var} = load i64, ptr %arg_0, align 8",
            *entry_calls,
            f"  %__lkf_base_{lkf_num} = ptrtoint ptr {lkf_var} to i64",
            f"  %__lkf_nsp_{lkf_num} = add i64 %__lkf_base_{lkf_num}, {new_sp_off}",
            f"  store i64 %__lkf_nsp_{lkf_num}, ptr %arg_0, align 8",
        ]
        # Build single combined replacement regex if needed.
        if repl_map:
            rep_re = re.compile(
                r"(?:" + "|".join(re.escape(k) for k in sorted(repl_map, key=len, reverse=True)) + r")(?![A-Za-z0-9_.$-])"
            )
            def _sub_tok(rm: re.Match[str]) -> str:
                return repl_map[rm.group(0)]
        else:
            rep_re = None

        out_lines: list[str] = []
        for i, ln in enumerate(lines):
            if i == alloc_idx:
                out_lines.append(f"  {lkf_var} = alloca [{new_alloc_sz} x i8], align 16")
            elif i == call_idx:
                out_lines.extend(new_setup)
            elif i == orig_idx or i in drop_idxs:
                continue
            elif rep_re is not None and "%" in ln:
                out_lines.append(rep_re.sub(_sub_tok, ln))
            else:
                out_lines.append(ln)

        n_fns += 1
        n_ops += len(hoist_loads)
        b_saved += (alloc_sz - new_alloc_sz)
        return hdr + "\n".join(out_lines) + "\n" + end_b

    out = _LKFP_FN_RE.sub(_proc_fn, text)
    if used_widths:
        decls = []
        for bits in sorted(used_widths):
            dln = f"declare x86_64_sysvcc i{bits} @flex_sarg_ld{bits}(i64, i64) nounwind willreturn memory(read)"
            if f"declare x86_64_sysvcc i{bits} @flex_sarg_ld{bits}(" not in out:
                decls.append(dln)
        if decls:
            out = out.rstrip() + "\n" + "\n".join(decls) + "\n"
    return out, n_fns, n_ops, b_saved


_DE_NX0_ALIAS_RE = re.compile(
    r'^@"?(flex_nx_0_[0-9a-f]+)"?\s*=\s*(?:(?:dso_local|hidden|internal|dllexport|local_unnamed_addr|unnamed_addr)\s+)*alias\s+[^\n]+,\s*ptr\s+@(?:"([^"]+)"|([^\s,]+))',
    re.MULTILINE,
)
_DE_ANY_ALIAS_RE = re.compile(
    r'^@(?:"([^"]+)"|([^\s=]+))\s*=\s*(?:(?:dso_local|hidden|internal|dllexport|local_unnamed_addr|unnamed_addr)\s+)*alias\s+[^\n]+,\s*ptr\s+@(?:"([^"]+)"|([^\s,]+))',
    re.MULTILINE,
)
_DE_FN_DEF_HDR_RE = re.compile(
    r'^define\s+(?:[^\n]*?\s)@(?:"([^"]+)"|([^\s(]+))\(',
    re.MULTILINE,
)


def _extract_balanced_params(text: str, open_end: int) -> tuple[str, int] | None:
    """Given index right after '(' in a `define ... @fn(`, return `(params, body_start)`."""
    depth = 1
    i = open_end
    nl = text.find("\n", open_end)
    if nl < 0:
        return None
    while i < nl:
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                brace = text.find("{", i + 1, nl + 1)
                if brace < 0:
                    return None
                return text[open_end:i], brace + 1
        i += 1
    return None


_DE_SP_LD_TMPL = r"^\s*%[\w.$-]+\s*=\s*load (?:volatile )?(?:i8|i16|i32|i64|ptr), ptr {p0}(?:, align \d+)?(?:, ![a-z.]+ !\d+)*$"
_DE_SP_ST_TMPL = r"^\s*store (?:volatile )?(?:i8|i16|i32|i64|ptr) (?:%[\w.$-]+|-?\d+|null|undef|poison|true|false), ptr {p0}(?:, align \d+)?(?:, ![a-z.]+ !\d+)*$"
_DE_MEM_GEP_TMPL = r"^\s*(%[\w.$-]+)\s*=\s*getelementptr(?: inbounds)?(?: nuw| nusw)* i8, ptr {p0}, i64 (0|8|16|24|32|40|48|56)$"
_DE_EXT_MEM_MASKS: dict[str, tuple[int, int]] = {
    "flex_icall_rax_sp0": (0, 0x04),
    "flex_icall_rax_sp8": (0, 0x05),
    "flex_icall_rax_sp14": (0, 0x05),
    "flex_icall_rax_sp": (0, 0x05),
    "flex_sysv_call_x64_sp_mem": (5, 0x4F),
    "flex_sysv_call_x64_sp0_mem": (5, 0x4F),
    "flex_sysv_call_x64_sp8_mem": (5, 0x4F),
    "flex_sysv_call_x64_sp14_mem": (5, 0x4F),
    "flex_sysv_call_x64_sp18_mem": (5, 0x4F),
    "flex_sysv_call_x64_sp_mem28": (5, 0x4F),
}
_DE_LKF_ASM_RE = re.compile(
    r'^\s*%[\w.$-]+\s*=\s*call \{ i64, ptr \} asm sideeffect "call flex_lkf_enter(?:_ra)?(?:_s2|_s16|_s24|_s32|_nosargs)?", '
    r'"=\{rax\},=\{r10\},\{rdi\},1,\{r11\},~\{r9\},~\{dirflag\},~\{fpsr\},~\{flags\},~\{memory\}"\((.+)\)(?: #\d+)?(?:, ![a-z.]+ !\d+)*$'
)
_DE_DIRECT_CALL_HDR_RE = re.compile(
    r'^\s*(?:%[\w.$-]+\s*=\s*)?(?:(?:tail|musttail|notail)\s+)?(?:call|invoke)\s+([^@]*?)@(?:"([^"]+)"|([^\s(]+))\('
)
_DE_BAD_ARG0_ATTR_RE = re.compile(r"\b(?:byval|sret|inalloca|preallocated|elementtype)\b")


def _split_top_level_first_arg(text: str, open_end: int) -> tuple[str, str, str] | None:
    """Given index right after '(' in a call/invoke line, return `(arg0, rest_args, trailer)`."""
    depth = 1
    first_comma = -1
    i = open_end
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                if first_comma < 0:
                    return text[open_end:i].strip(), "", text[i + 1 :]
                return text[open_end:first_comma].strip(), text[first_comma + 1 : i], text[i + 1 :]
        elif ch == "," and depth == 1 and first_comma < 0:
            first_comma = i
        i += 1
    return None


def _split_top_level_call_parens(text: str, open_end: int) -> tuple[list[str], str] | None:
    """Given index right after '(' in a call/invoke line, return `(args_list, trailer)`."""
    depth = 1
    i = open_end
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                inner = text[open_end:i]
                return _split_llvm_call_args(inner) if inner.strip() else [], text[i + 1 :]
        i += 1
    return None


_FEAR_VEC_CALL_RE = re.compile(
    r'^(\s*(?:tail |notail |musttail )?call (?:fastcc|x86_64_sysvcc) void )@"?blood\$fear_out_fear_out\.fear_v_(bin|un|bin_imm|un_imm)\$[0-9a-f]+"?'
    r'\(ptr sret\((%[\w.$]+)\)(?: align (\d+))? (%[\w.$-]+), i64 (\d+), i64 (\d+), i64 (\d+), '
    r'ptr (%[\w.$-]+)(?:, ptr (%[\w.$-]+))?(?:, i64 (-?\d+|%[\w.$-]+))?\)((?: #\d+)?)$',
    re.MULTILINE,
)


def _emit_fear_vec_swar_helper(
    sym: str,
    sret_ty: str,
    kind: str,
    intr: int,
    sub: int,
    bits: int,
    imm: int | None,
) -> tuple[str, bool] | None:
    """Emit a pure-GPR (zero SSE/AVX, zero struct-loop) LLVM IR helper matching `fear_prelude.blood`.

    Returns `(ir_def, is_supported)` or `None` for rare ops left on the Blood runtime fallback.
    All source values are read before any store to `%dst`, guaranteeing alias safety when `%dst == %a|%b`.
    """
    n_w = 4 if bits >= 256 else 2
    n128 = 2 if bits >= 256 else 1
    ec = 3 if sub == 0 else sub
    eb_map = {1: 8, 2: 16, 3: 32, 4: 64}
    if ec not in eb_map:
        return None
    eb = eb_map[ec]
    esz = eb // 8
    n_elem = bits // eb
    ety = f"i{eb}"

    def _gep(ptr: str, off: int, name: str) -> str:
        return ptr if off == 0 else f"  %{name} = getelementptr inbounds i8, ptr {ptr}, i64 {off}\n"

    def _ld(ptr: str, off: int, ty: str, name: str) -> str:
        p = ptr if off == 0 else f"%{name}_p"
        g = "" if off == 0 else f"  {p} = getelementptr inbounds i8, ptr {ptr}, i64 {off}\n"
        return g + f"  %{name} = load {ty}, ptr {p}, align 1\n"

    def _st(ptr: str, off: int, ty: str, val: str, name: str) -> str:
        p = ptr if off == 0 else f"%{name}_p"
        g = "" if off == 0 else f"  {p} = getelementptr inbounds i8, ptr {ptr}, i64 {off}\n"
        return g + f"  store {ty} {val}, ptr {p}, align 1\n"

    def _zero_hi(b: list[str]) -> None:
        if n_w == 2:
            b.append(_st("%dst", 16, "i64", "0", "zh2"))
            b.append(_st("%dst", 24, "i64", "0", "zh3"))

    def _wrap(sig_args: str, body: str, *, always_inline: bool = True) -> tuple[str, bool]:
        linkage = "available_externally" if always_inline else "internal"
        attr = "alwaysinline nounwind" if always_inline else "noinline nounwind"
        return (
            f"define {linkage} fastcc void @{sym}(ptr sret({sret_ty}) align 8 %dst{sig_args}) {attr} {{\n"
            f"{body}  ret void\n}}",
            True,
        )

    b: list[str] = []
    if kind == "bin":
        if intr in (16, 17, 18, 19):
            for i in range(n_w):
                b.append(_ld("%a", i * 8, "i64", f"a{i}"))
                b.append(_ld("%b", i * 8, "i64", f"b{i}"))
            for i in range(n_w):
                if intr == 16:
                    b.append(f"  %r{i} = and i64 %a{i}, %b{i}\n")
                elif intr == 17:
                    b.append(f"  %r{i} = or i64 %a{i}, %b{i}\n")
                elif intr == 18:
                    b.append(f"  %r{i} = xor i64 %a{i}, %b{i}\n")
                else:
                    b.append(f"  %na{i} = xor i64 %a{i}, -1\n")
                    b.append(f"  %r{i} = and i64 %na{i}, %b{i}\n")
                b.append(_st("%dst", i * 8, "i64", f"%r{i}", f"sd{i}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr in (24, 25):
            op = "add" if intr == 24 else "sub"
            for i in range(n_elem):
                b.append(_ld("%a", i * esz, ety, f"a{i}"))
                b.append(_ld("%b", i * esz, ety, f"b{i}"))
            for i in range(n_elem):
                b.append(f"  %r{i} = {op} {ety} %a{i}, %b{i}\n")
                b.append(_st("%dst", i * esz, ety, f"%r{i}", f"sd{i}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr == 42:
            for i in range(n_elem):
                b.append(_ld("%a", i * esz, ety, f"a{i}"))
                b.append(_ld("%b", i * esz, ety, f"b{i}"))
            for i in range(n_elem):
                b.append(f"  %c{i} = icmp eq {ety} %a{i}, %b{i}\n")
                b.append(f"  %r{i} = sext i1 %c{i} to {ety}\n")
                b.append(_st("%dst", i * esz, ety, f"%r{i}", f"sd{i}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr in (48, 49):
            op = "shl" if intr == 48 else "lshr"
            for i in range(n_elem):
                b.append(_ld("%a", i * esz, ety, f"a{i}"))
            b.append(_ld("%b", 0, "i64", "cnt"))
            b.append(f"  %oob = icmp uge i64 %cnt, {eb}\n")
            b.append("  %cs = select i1 %oob, i64 0, i64 %cnt\n")
            if eb < 64:
                b.append(f"  %ce = trunc i64 %cs to {ety}\n")
                cval = "%ce"
            else:
                cval = "%cs"
            for i in range(n_elem):
                b.append(f"  %s{i} = {op} {ety} %a{i}, {cval}\n")
                b.append(f"  %r{i} = select i1 %oob, {ety} 0, {ety} %s{i}\n")
                b.append(_st("%dst", i * esz, ety, f"%r{i}", f"sd{i}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr in (62, 63):
            per = 128 // eb
            half = per // 2
            off_idx = half if intr == 63 else 0
            vals: list[tuple[int, str]] = []
            for l in range(n128):
                base = l * per
                for k in range(half):
                    si = base + off_idx + k
                    b.append(_ld("%a", si * esz, ety, f"al_{l}_{k}"))
                    b.append(_ld("%b", si * esz, ety, f"bl_{l}_{k}"))
                    vals.append(((base + 2 * k) * esz, f"%al_{l}_{k}"))
                    vals.append(((base + 2 * k + 1) * esz, f"%bl_{l}_{k}"))
            for idx, (doff, val) in enumerate(vals):
                b.append(_st("%dst", doff, ety, val, f"sd{idx}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr == 67:
            b.append(_ld("%a", 0, "i64", "a0"))
            b.append(_ld("%b", 0, "i64", "b0"))
            b.append(_ld("%a", 16, "i64", "a2"))
            b.append(_ld("%b", 16, "i64", "b2"))
            b.append(_st("%dst", 0, "i64", "%a0", "sd0"))
            b.append(_st("%dst", 8, "i64", "%b0", "sd1"))
            b.append(_st("%dst", 16, "i64", "%a2", "sd2"))
            b.append(_st("%dst", 24, "i64", "%b2", "sd3"))
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr == 68:
            b.append(_ld("%b", 8, "i64", "b1"))
            b.append(_ld("%a", 8, "i64", "a1"))
            b.append(_ld("%b", 24, "i64", "b3"))
            b.append(_ld("%a", 24, "i64", "a3"))
            b.append(_st("%dst", 0, "i64", "%b1", "sd0"))
            b.append(_st("%dst", 8, "i64", "%a1", "sd1"))
            b.append(_st("%dst", 16, "i64", "%b3", "sd2"))
            b.append(_st("%dst", 24, "i64", "%a3", "sd3"))
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr == 61:
            nbytes = 32 if bits >= 256 else 16
            body = (
                f"entry:\n"
                f"  %ab = alloca [{nbytes} x i8], align 8\n"
                f"  %bb = alloca [{nbytes} x i8], align 8\n"
                f"  call void @llvm.memcpy.p0.p0.i64(ptr %ab, ptr %a, i64 {nbytes}, i1 false)\n"
                f"  call void @llvm.memcpy.p0.p0.i64(ptr %bb, ptr %b, i64 {nbytes}, i1 false)\n"
                f"  br label %loop\n"
                f"loop:\n"
                f"  %i = phi i64 [ 0, %entry ], [ %ni, %body ]\n"
                f"  %done = icmp eq i64 %i, {nbytes}\n"
                f"  br i1 %done, label %exit, label %body\n"
                f"body:\n"
                f"  %bp = getelementptr inbounds i8, ptr %bb, i64 %i\n"
                f"  %ctrl = load i8, ptr %bp, align 1\n"
                f"  %neg = icmp slt i8 %ctrl, 0\n"
                f"  %lane = and i64 %i, 16\n"
                f"  %idx8 = and i8 %ctrl, 15\n"
                f"  %idx = zext i8 %idx8 to i64\n"
                f"  %si = or i64 %lane, %idx\n"
                f"  %ap = getelementptr inbounds i8, ptr %ab, i64 %si\n"
                f"  %av = load i8, ptr %ap, align 1\n"
                f"  %rv = select i1 %neg, i8 0, i8 %av\n"
                f"  %dp = getelementptr inbounds i8, ptr %dst, i64 %i\n"
                f"  store i8 %rv, ptr %dp, align 1\n"
                f"  %ni = add nuw nsw i64 %i, 1\n"
                f"  br label %loop\n"
                f"exit:\n"
            )
            if n_w == 2:
                body += _st("%dst", 16, "i64", "0", "zh2") + _st("%dst", 24, "i64", "0", "zh3")
            return _wrap(", ptr %a, ptr %b", body, always_inline=False)
        return None
    if kind == "un":
        if intr == 64:
            b.append(_ld("%a", 0, ety, "v0"))
            for i in range(n_elem):
                b.append(_st("%dst", i * esz, ety, "%v0", f"sd{i}"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        if intr == 78:
            # CVTDQ2PS: signed i32 lanes -> float32 lanes.
            n_d = 8 if bits >= 256 else 4
            b.append(_ld("%a", 0, f"<{n_d} x i32>", "ai"))
            b.append(f"  %r = sitofp <{n_d} x i32> %ai to <{n_d} x float>\n")
            b.append(_st("%dst", 0, f"<{n_d} x float>", "%r", "sd0"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        if intr == 81:
            # CVTDQ2PD: signed i32 lanes -> float64 lanes.
            n_q = 4 if bits >= 256 else 2
            b.append(_ld("%a", 0, f"<{n_q} x i32>", "ai"))
            b.append(f"  %r = sitofp <{n_q} x i32> %ai to <{n_q} x double>\n")
            b.append(_st("%dst", 0, f"<{n_q} x double>", "%r", "sd0"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        if intr == 100:
            # CVTPS2PD: float32 lanes -> float64 lanes (was wrongly zeroing dst!).
            n_q = 4 if bits >= 256 else 2
            b.append(_ld("%a", 0, f"<{n_q} x float>", "af"))
            b.append(f"  %r = fpext <{n_q} x float> %af to <{n_q} x double>\n")
            b.append(_st("%dst", 0, f"<{n_q} x double>", "%r", "sd0"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        return None
    if kind == "un_imm" and imm is not None:
        if intr in (51, 52):
            sh = imm & 0xFF
            if sh >= 16:
                for i in range(4):
                    b.append(_st("%dst", i * 8, "i64", "0", f"sd{i}"))
                return _wrap(", ptr %a", "".join(b))
            for l in range(n128):
                b.append(_ld("%a", l * 16, "i64", f"lo_{l}"))
                b.append(_ld("%a", l * 16 + 8, "i64", f"hi_{l}"))
            for l in range(n128):
                lo, hi = f"%lo_{l}", f"%hi_{l}"
                if sh == 0:
                    r0, r1 = lo, hi
                elif intr == 52:
                    if sh < 8:
                        sb = sh * 8
                        rb = (8 - sh) * 8
                        b.append(f"  %t0_{l} = lshr i64 {lo}, {sb}\n")
                        b.append(f"  %t1_{l} = shl i64 {hi}, {rb}\n")
                        b.append(f"  %r0_{l} = or i64 %t0_{l}, %t1_{l}\n")
                        b.append(f"  %r1_{l} = lshr i64 {hi}, {sb}\n")
                        r0, r1 = f"%r0_{l}", f"%r1_{l}"
                    elif sh == 8:
                        r0, r1 = hi, "0"
                    else:
                        b.append(f"  %r0_{l} = lshr i64 {hi}, {(sh - 8) * 8}\n")
                        r0, r1 = f"%r0_{l}", "0"
                else:
                    if sh < 8:
                        sb = sh * 8
                        rb = (8 - sh) * 8
                        b.append(f"  %r0_{l} = shl i64 {lo}, {sb}\n")
                        b.append(f"  %t0_{l} = shl i64 {hi}, {sb}\n")
                        b.append(f"  %t1_{l} = lshr i64 {lo}, {rb}\n")
                        b.append(f"  %r1_{l} = or i64 %t0_{l}, %t1_{l}\n")
                        r0, r1 = f"%r0_{l}", f"%r1_{l}"
                    elif sh == 8:
                        r0, r1 = "0", lo
                    else:
                        b.append(f"  %r1_{l} = shl i64 {lo}, {(sh - 8) * 8}\n")
                        r0, r1 = "0", f"%r1_{l}"
                b.append(_st("%dst", l * 16, "i64", r0, f"sd0_{l}"))
                b.append(_st("%dst", l * 16 + 8, "i64", r1, f"sd1_{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        if intr == 58:
            for l in range(n128):
                for k in range(4):
                    b.append(_ld("%a", (l * 4 + k) * 4, "i32", f"d_{l}_{k}"))
            for l in range(n128):
                for k in range(4):
                    sel = (imm >> (k * 2)) & 3
                    b.append(_st("%dst", (l * 4 + k) * 4, "i32", f"%d_{l}_{sel}", f"sd_{l}_{k}"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        if intr in (59, 60):
            for l in range(n128):
                for k in range(8):
                    b.append(_ld("%a", (l * 8 + k) * 2, "i16", f"w_{l}_{k}"))
            for l in range(n128):
                for k in range(8):
                    if intr == 59 and k < 4:
                        sel = (imm >> (k * 2)) & 3
                    elif intr == 60 and k >= 4:
                        sel = 4 + ((imm >> ((k - 4) * 2)) & 3)
                    else:
                        sel = k
                    b.append(_st("%dst", (l * 8 + k) * 2, "i16", f"%w_{l}_{sel}", f"sd_{l}_{k}"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        return None
    if kind == "bin_imm" and imm is not None:
        if intr == 71 and bits >= 256:
            lo_sel = imm & 0xF
            hi_sel = (imm >> 4) & 0xF
            b.append(_ld("%a", 0, "i64", "a0"))
            b.append(_ld("%a", 8, "i64", "a1"))
            b.append(_ld("%a", 16, "i64", "a2"))
            b.append(_ld("%a", 24, "i64", "a3"))
            b.append(_ld("%b", 0, "i64", "b0"))
            b.append(_ld("%b", 8, "i64", "b1"))
            b.append(_ld("%b", 16, "i64", "b2"))
            b.append(_ld("%b", 24, "i64", "b3"))
            src_pairs = [("%a0", "%a1"), ("%a2", "%a3"), ("%b0", "%b1"), ("%b2", "%b3")]
            p_lo = ("0", "0") if (lo_sel & 8) else src_pairs[lo_sel & 3]
            p_hi = ("0", "0") if (hi_sel & 8) else src_pairs[hi_sel & 3]
            b.append(_st("%dst", 0, "i64", p_lo[0], "sd0"))
            b.append(_st("%dst", 8, "i64", p_lo[1], "sd1"))
            b.append(_st("%dst", 16, "i64", p_hi[0], "sd2"))
            b.append(_st("%dst", 24, "i64", p_hi[1], "sd3"))
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr == 92:
            sh = imm & 0xFF
            for l in range(n128):
                for k in range(16):
                    b.append(_ld("%a", l * 16 + k, "i8", f"ab_{l}_{k}"))
                    b.append(_ld("%b", l * 16 + k, "i8", f"bb_{l}_{k}"))
            for l in range(n128):
                for k in range(16):
                    si = k + sh
                    if si < 16:
                        val = f"%bb_{l}_{si}"
                    elif si < 32:
                        val = f"%ab_{l}_{si - 16}"
                    else:
                        val = "0"
                    b.append(_st("%dst", l * 16 + k, "i8", val, f"sd_{l}_{k}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr == 86:
            n_lane = 128 // eb
            pos = imm & (n_lane - 1)
            for k in range(n_lane):
                b.append(_ld("%a", k * esz, ety, f"a_{k}"))
            b.append(_ld("%b", 0, ety, "bv"))
            for k in range(n_lane):
                val = "%bv" if k == pos else f"%a_{k}"
                b.append(_st("%dst", k * esz, ety, val, f"sd_{k}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        return None
    return None


def _emit_fear_vec_sse2_helper(
    sym: str,
    sret_ty: str,
    kind: str,
    intr: int,
    sub: int,
    bits: int,
    imm: int | None,
) -> tuple[str, bool] | None:
    """Emit an `alwaysinline` SSE2 LLVM IR helper (`target-features=+sse2`, zero AVX, align-1).

    Falls back to `_emit_fear_vec_swar_helper` for SSSE3/rare ops (e.g. `pshufb`).
    """
    n128 = 2 if bits >= 256 else 1
    ec = 3 if sub == 0 else sub
    eb_map = {1: 8, 2: 16, 3: 32, 4: 64}
    if ec not in eb_map:
        return None
    eb = eb_map[ec]
    lanes = 128 // eb
    vty = f"<{lanes} x i{eb}>"

    def _ldv(ptr: str, off: int, ty: str, nm: str) -> str:
        p = ptr if off == 0 else f"%{nm}_p"
        g = "" if off == 0 else f"  {p} = getelementptr inbounds i8, ptr {ptr}, i64 {off}\n"
        return g + f"  %{nm} = load {ty}, ptr {p}, align 1\n"

    def _stv(ptr: str, off: int, ty: str, val: str, nm: str) -> str:
        p = ptr if off == 0 else f"%{nm}_p"
        g = "" if off == 0 else f"  {p} = getelementptr inbounds i8, ptr {ptr}, i64 {off}\n"
        return g + f"  store {ty} {val}, ptr {p}, align 1\n"

    def _zero_hi(b: list[str]) -> None:
        if n128 == 1:
            b.append(_stv("%dst", 16, "<2 x i64>", "zeroinitializer", "zh"))

    def _wrap(sig_args: str, body: str, feats: str = "+sse2") -> tuple[str, bool]:
        return (
            f'define available_externally fastcc void @{sym}(ptr sret({sret_ty}) align 8 %dst{sig_args}) alwaysinline nounwind "target-features"="{feats}" {{\n'
            f"{body}  ret void\n}}",
            True,
        )

    b: list[str] = []
    if kind == "bin":
        if intr in (16, 17, 18, 19):
            for l in range(n128):
                b.append(_ldv("%a", l * 16, "<2 x i64>", f"a{l}"))
                b.append(_ldv("%b", l * 16, "<2 x i64>", f"b{l}"))
            for l in range(n128):
                if intr == 16:
                    b.append(f"  %r{l} = and <2 x i64> %a{l}, %b{l}\n")
                elif intr == 17:
                    b.append(f"  %r{l} = or <2 x i64> %a{l}, %b{l}\n")
                elif intr == 18:
                    b.append(f"  %r{l} = xor <2 x i64> %a{l}, %b{l}\n")
                else:
                    b.append(f"  %na{l} = xor <2 x i64> %a{l}, <i64 -1, i64 -1>\n")
                    b.append(f"  %r{l} = and <2 x i64> %na{l}, %b{l}\n")
                b.append(_stv("%dst", l * 16, "<2 x i64>", f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr in (24, 25):
            op = "add" if intr == 24 else "sub"
            for l in range(n128):
                b.append(_ldv("%a", l * 16, vty, f"a{l}"))
                b.append(_ldv("%b", l * 16, vty, f"b{l}"))
            for l in range(n128):
                b.append(f"  %r{l} = {op} {vty} %a{l}, %b{l}\n")
                b.append(_stv("%dst", l * 16, vty, f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr == 42 and eb in (8, 16, 32):
            for l in range(n128):
                b.append(_ldv("%a", l * 16, vty, f"a{l}"))
                b.append(_ldv("%b", l * 16, vty, f"b{l}"))
            for l in range(n128):
                b.append(f"  %c{l} = icmp eq {vty} %a{l}, %b{l}\n")
                b.append(f"  %r{l} = sext <{lanes} x i1> %c{l} to {vty}\n")
                b.append(_stv("%dst", l * 16, vty, f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr in (48, 49) and eb in (16, 32, 64):
            op = "shl" if intr == 48 else "lshr"
            for l in range(n128):
                b.append(_ldv("%a", l * 16, vty, f"a{l}"))
            b.append(_ldv("%b", 0, "i64", "cnt"))
            b.append(f"  %oob = icmp uge i64 %cnt, {eb}\n")
            b.append("  %cs = select i1 %oob, i64 0, i64 %cnt\n")
            b.append(f"  %ce = trunc i64 %cs to i{eb}\n" if eb < 64 else "  %ce = add i64 %cs, 0\n")
            b.append(f"  %ins = insertelement {vty} poison, i{eb} %ce, i64 0\n")
            mask_z = ", ".join("i32 0" for _ in range(lanes))
            b.append(f"  %cv = shufflevector {vty} %ins, {vty} poison, <{lanes} x i32> <{mask_z}>\n")
            for l in range(n128):
                b.append(f"  %s{l} = {op} {vty} %a{l}, %cv\n")
                b.append(f"  %r{l} = select i1 %oob, {vty} zeroinitializer, {vty} %s{l}\n")
                b.append(_stv("%dst", l * 16, vty, f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr in (62, 63):
            half = lanes // 2
            off = half if intr == 63 else 0
            mask = ", ".join(f"i32 {x}" for k in range(half) for x in (off + k, lanes + off + k))
            for l in range(n128):
                b.append(_ldv("%a", l * 16, vty, f"a{l}"))
                b.append(_ldv("%b", l * 16, vty, f"b{l}"))
            for l in range(n128):
                b.append(f"  %r{l} = shufflevector {vty} %a{l}, {vty} %b{l}, <{lanes} x i32> <{mask}>\n")
                b.append(_stv("%dst", l * 16, vty, f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr in (67, 68):
            m = "i32 0, i32 2" if intr == 67 else "i32 3, i32 1"
            for l in range(n128):
                b.append(_ldv("%a", l * 16, "<2 x i64>", f"a{l}"))
                b.append(_ldv("%b", l * 16, "<2 x i64>", f"b{l}"))
            for l in range(n128):
                b.append(f"  %r{l} = shufflevector <2 x i64> %a{l}, <2 x i64> %b{l}, <2 x i32> <{m}>\n")
                b.append(_stv("%dst", l * 16, "<2 x i64>", f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr == 27 and eb in (8, 16):
            ity = "v16i8" if eb == 8 else "v8i16"
            for l in range(n128):
                b.append(_ldv("%a", l * 16, vty, f"a{l}"))
                b.append(_ldv("%b", l * 16, vty, f"b{l}"))
            for l in range(n128):
                b.append(f"  %r{l} = call {vty} @llvm.usub.sat.{ity}({vty} %a{l}, {vty} %b{l})\n")
                b.append(_stv("%dst", l * 16, vty, f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr == 36 and eb == 8:
            for l in range(n128):
                b.append(_ldv("%a", l * 16, "<16 x i8>", f"a{l}"))
                b.append(_ldv("%b", l * 16, "<16 x i8>", f"b{l}"))
            for l in range(n128):
                b.append(f"  %r{l} = call <8 x i16> @llvm.x86.ssse3.pmadd.ub.sw.128(<16 x i8> %a{l}, <16 x i8> %b{l})\n")
                b.append(_stv("%dst", l * 16, "<8 x i16>", f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b), feats="+sse2,+ssse3")
        if intr == 61:
            for l in range(n128):
                b.append(_ldv("%a", l * 16, "<16 x i8>", f"a{l}"))
                b.append(_ldv("%b", l * 16, "<16 x i8>", f"b{l}"))
            for l in range(n128):
                b.append(f"  %r{l} = call <16 x i8> @llvm.x86.ssse3.pshuf.b.128(<16 x i8> %a{l}, <16 x i8> %b{l})\n")
                b.append(_stv("%dst", l * 16, "<16 x i8>", f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b), feats="+sse2,+ssse3")
        if intr == 90 and eb == 8:
            for l in range(n128):
                b.append(_ldv("%a", l * 16, "<16 x i8>", f"a{l}"))
                b.append(_ldv("%b", l * 16, "<16 x i8>", f"b{l}"))
            for l in range(n128):
                b.append(f"  %r{l} = call <2 x i64> @llvm.x86.sse2.psad.bw(<16 x i8> %a{l}, <16 x i8> %b{l})\n")
                b.append(_stv("%dst", l * 16, "<2 x i64>", f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        return _emit_fear_vec_swar_helper(sym, sret_ty, kind, intr, sub, bits, imm)
    if kind == "un":
        if intr == 64:
            b.append(_ldv("%a", 0, f"i{eb}", "v0"))
            b.append(f"  %ins = insertelement {vty} poison, i{eb} %v0, i64 0\n")
            mask_z = ", ".join("i32 0" for _ in range(lanes))
            b.append(f"  %r = shufflevector {vty} %ins, {vty} poison, <{lanes} x i32> <{mask_z}>\n")
            for l in range(n128):
                b.append(_stv("%dst", l * 16, vty, "%r", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        if intr == 78:
            # CVTDQ2PS: signed i32 lanes -> float32 lanes.
            n_d = 8 if bits >= 256 else 4
            b.append(_ldv("%a", 0, f"<{n_d} x i32>", "ai"))
            b.append(f"  %r = sitofp <{n_d} x i32> %ai to <{n_d} x float>\n")
            b.append(_stv("%dst", 0, f"<{n_d} x float>", "%r", "sd0"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        if intr == 81:
            # CVTDQ2PD: signed i32 lanes -> float64 lanes.
            n_q = 4 if bits >= 256 else 2
            b.append(_ldv("%a", 0, f"<{n_q} x i32>", "ai"))
            b.append(f"  %r = sitofp <{n_q} x i32> %ai to <{n_q} x double>\n")
            b.append(_stv("%dst", 0, f"<{n_q} x double>", "%r", "sd0"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        if intr == 100:
            # CVTPS2PD: float32 lanes -> float64 lanes (was wrongly zeroing dst!).
            n_q = 4 if bits >= 256 else 2
            b.append(_ldv("%a", 0, f"<{n_q} x float>", "af"))
            b.append(f"  %r = fpext <{n_q} x float> %af to <{n_q} x double>\n")
            b.append(_stv("%dst", 0, f"<{n_q} x double>", "%r", "sd0"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        return _emit_fear_vec_swar_helper(sym, sret_ty, kind, intr, sub, bits, imm)
    if kind == "un_imm" and imm is not None:
        if intr in (51, 52):
            sh = imm & 0xFF
            if sh >= 16:
                b.append(_stv("%dst", 0, "<2 x i64>", "zeroinitializer", "sd0"))
                b.append(_stv("%dst", 16, "<2 x i64>", "zeroinitializer", "sd1"))
                return _wrap(", ptr %a", "".join(b))
            if intr == 52:
                idxs = [i + sh for i in range(16)]
            else:
                idxs = [i - sh if i >= sh else 16 for i in range(16)]
            mask = ", ".join(f"i32 {x}" for x in idxs)
            for l in range(n128):
                b.append(_ldv("%a", l * 16, "<16 x i8>", f"a{l}"))
            for l in range(n128):
                b.append(f"  %r{l} = shufflevector <16 x i8> %a{l}, <16 x i8> zeroinitializer, <16 x i32> <{mask}>\n")
                b.append(_stv("%dst", l * 16, "<16 x i8>", f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        if intr == 58:
            mask = ", ".join(f"i32 {(imm >> (k * 2)) & 3}" for k in range(4))
            for l in range(n128):
                b.append(_ldv("%a", l * 16, "<4 x i32>", f"a{l}"))
            for l in range(n128):
                b.append(f"  %r{l} = shufflevector <4 x i32> %a{l}, <4 x i32> poison, <4 x i32> <{mask}>\n")
                b.append(_stv("%dst", l * 16, "<4 x i32>", f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        if intr in (59, 60):
            idxs = [((imm >> (k * 2)) & 3) if (intr == 59 and k < 4) else (4 + ((imm >> ((k - 4) * 2)) & 3) if (intr == 60 and k >= 4) else k) for k in range(8)]
            mask = ", ".join(f"i32 {x}" for x in idxs)
            for l in range(n128):
                b.append(_ldv("%a", l * 16, "<8 x i16>", f"a{l}"))
            for l in range(n128):
                b.append(f"  %r{l} = shufflevector <8 x i16> %a{l}, <8 x i16> poison, <8 x i32> <{mask}>\n")
                b.append(_stv("%dst", l * 16, "<8 x i16>", f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a", "".join(b))
        return _emit_fear_vec_swar_helper(sym, sret_ty, kind, intr, sub, bits, imm)
    if kind == "bin_imm" and imm is not None:
        if intr == 92:
            sh = imm & 0xFF
            idxs = [k + sh if k + sh < 32 else 0 for k in range(16)]
            # Concat %b (0..15) and %a (16..31); indices >= 32 become 0 via second shuffle mask.
            for l in range(n128):
                b.append(_ldv("%a", l * 16, "<16 x i8>", f"a{l}"))
                b.append(_ldv("%b", l * 16, "<16 x i8>", f"b{l}"))
            for l in range(n128):
                if sh >= 32:
                    b.append(_stv("%dst", l * 16, "<16 x i8>", "zeroinitializer", f"sd{l}"))
                elif sh >= 16:
                    zidxs = [k + sh - 16 if k + sh < 32 else 16 for k in range(16)]
                    zm = ", ".join(f"i32 {x}" for x in zidxs)
                    b.append(f"  %r{l} = shufflevector <16 x i8> %a{l}, <16 x i8> zeroinitializer, <16 x i32> <{zm}>\n")
                    b.append(_stv("%dst", l * 16, "<16 x i8>", f"%r{l}", f"sd{l}"))
                else:
                    pm = ", ".join(f"i32 {x}" for x in idxs)
                    b.append(f"  %r{l} = shufflevector <16 x i8> %b{l}, <16 x i8> %a{l}, <16 x i32> <{pm}>\n")
                    b.append(_stv("%dst", l * 16, "<16 x i8>", f"%r{l}", f"sd{l}"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        if intr == 86:
            pos = imm & (lanes - 1)
            b.append(_ldv("%a", 0, vty, "a0"))
            b.append(_ldv("%b", 0, f"i{eb}", "bv"))
            b.append(f"  %r = insertelement {vty} %a0, i{eb} %bv, i64 {pos}\n")
            b.append(_stv("%dst", 0, vty, "%r", "sd0"))
            _zero_hi(b)
            return _wrap(", ptr %a, ptr %b", "".join(b))
        return _emit_fear_vec_swar_helper(sym, sret_ty, kind, intr, sub, bits, imm)
    return _emit_fear_vec_swar_helper(sym, sret_ty, kind, intr, sub, bits, imm)


def _specialize_fear_vec_sse2_ir(text: str, _skip_fns: frozenset[str] = frozenset()) -> tuple[str, int, int, int]:
    """Lower constant-opcode `fear_v_*` calls to `alwaysinline` SSE2 LLVM IR helpers.

    Runs after `_convert_internal_fastcc_to_sysv`. Every non-address-taken caller of an
    SSE2 helper is converted to `win64cc` + `"target-features"="+sse2"` (preserving
    `xmm6..15` per MS-x64 ABI), and its `@flex_n*` `x86_64_sysvcc` alias becomes a tiny
    `x86_64_sysvcc -> win64cc` tail wrapper so `.bthnk` stays untouched.
    """
    if "fear_v_" not in text:
        return text, 0, 0, 0
    # First rewrite calls with SSE2/SSSE3 helpers (falling back to SWAR for rare ops).
    helpers: dict[str, str] = {}
    sse_helpers: set[str] = set()
    ssse3_helpers: set[str] = set()
    n_rw = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal n_rw
        pfx, kind, sret_ty, sret_al, dst, intr_s, sub_s, bits_s, a_arg, b_arg, imm_s, trail = m.groups()
        intr, sub, bits = int(intr_s), int(sub_s), int(bits_s)
        imm_val: int | None = None
        if kind in ("bin_imm", "un_imm"):
            if imm_s is None or imm_s.startswith("%"):
                return m.group(0)
            imm_val = int(imm_s)
            sym = f"__pn_vec_sse_{kind}_{intr}_{sub}_{bits}_{imm_val & 0xFF}"
        else:
            sym = f"__pn_vec_sse_{kind}_{intr}_{sub}_{bits}"
        if sym not in helpers:
            res = _emit_fear_vec_sse2_helper(sym, sret_ty, kind, intr, sub, bits, imm_val)
            if res is None:
                return m.group(0)
            helpers[sym] = res[0]
            if '"target-features"="+sse2' in res[0]:
                sse_helpers.add(sym)
                if "+ssse3" in res[0]:
                    ssse3_helpers.add(sym)
        al_str = f" align {sret_al}" if sret_al else ""
        args_tail = f", ptr {a_arg}" + (f", ptr {b_arg}" if b_arg is not None else "")
        n_rw += 1
        pfx_out = pfx.replace("x86_64_sysvcc ", "fastcc ", 1)
        return f"{pfx_out}@{sym}(ptr sret({sret_ty}){al_str} {dst}{args_tail}){trail}"

    out = _FEAR_VEC_CALL_RE.sub(_repl, text)
    if not helpers:
        return text, 0, 0, 0
    decls: list[str] = []
    _all_h = "\n".join(helpers.values())
    if "llvm.memcpy.p0.p0.i64" in _all_h and "declare void @llvm.memcpy.p0.p0.i64(" not in out:
        decls.append("declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg) nounwind")
    for _iname, _idecl in (
        ("llvm.usub.sat.v16i8", "declare <16 x i8> @llvm.usub.sat.v16i8(<16 x i8>, <16 x i8>) nounwind"),
        ("llvm.usub.sat.v8i16", "declare <8 x i16> @llvm.usub.sat.v8i16(<8 x i16>, <8 x i16>) nounwind"),
        ("llvm.x86.ssse3.pmadd.ub.sw.128", "declare <8 x i16> @llvm.x86.ssse3.pmadd.ub.sw.128(<16 x i8>, <16 x i8>) nounwind"),
        ("llvm.x86.ssse3.pshuf.b.128", "declare <16 x i8> @llvm.x86.ssse3.pshuf.b.128(<16 x i8>, <16 x i8>) nounwind"),
        ("llvm.x86.sse2.psad.bw", "declare <2 x i64> @llvm.x86.sse2.psad.bw(<16 x i8>, <16 x i8>) nounwind"),
    ):
        if f"@{_iname}(" in _all_h and f"@{_iname}(" not in out:
            decls.append(_idecl)
    if not sse_helpers:
        out = out.rstrip() + "\n" + "\n".join(decls + list(helpers.values())) + "\n"
        return out, n_rw, len(helpers), 0

    # Find defs calling any SSE2/SSSE3 helper; convert safe ones to win64cc + target-features.
    sse_re = re.compile(r"@(" + "|".join(re.escape(s) for s in sorted(sse_helpers)) + r")\(")
    ssse3_re = (
        re.compile(r"@(" + "|".join(re.escape(s) for s in sorted(ssse3_helpers)) + r")\(")
        if ssse3_helpers
        else None
    )
    def_hdr_re = re.compile(r'^define\s+[^\n]*@(?:"([^"]+)"|([^\s(]+))\(([^)]*)\)([^\n]*)\{\s*$')
    alias_re = re.compile(r'^@(flex_n[exsmr]_\d+_[0-9a-f]+)\s*=\s*dso_local\s+alias\s+(i64 \([^)]*\)),\s*ptr\s+@(?:"([^"]+)"|([^\s\n]+))\s*$')
    lines = out.splitlines()
    sse_fns: set[str] = set()
    ssse3_fns: set[str] = set()
    cur_sym: str | None = None
    cur_uses_sse = False
    cur_uses_ssse3 = False
    for ln in lines:
        if ln.startswith("define "):
            dm = def_hdr_re.match(ln)
            cur_sym = (dm.group(1) or dm.group(2)) if dm else None
            cur_uses_sse = False
            cur_uses_ssse3 = False
        elif cur_sym is not None:
            if sse_re.search(ln):
                cur_uses_sse = True
            if ssse3_re is not None and ssse3_re.search(ln):
                cur_uses_ssse3 = True
            if ln.startswith("}"):
                if cur_uses_sse:
                    sse_fns.add(cur_sym)
                    if cur_uses_ssse3:
                        ssse3_fns.add(cur_sym)
                cur_sym = None
                cur_uses_sse = False
                cur_uses_ssse3 = False

    # Keep any address-taken SSE2 target (outside direct call/invoke and @flex_n* alias) on SWAR.
    addr_taken: set[str] = set()
    if sse_fns:
        sym_ref_re = re.compile(r'@(?:"([^"]+)"|([\w.$]+))')
        for ln in lines:
            if ln.startswith("define ") or alias_re.match(ln):
                continue
            if "call " in ln or "invoke " in ln:
                # Only allow direct callee position (before '('); flag any operand reference.
                ci = ln.find("(")
                tail = ln[ci:] if ci >= 0 else ""
                for rm in sym_ref_re.finditer(tail):
                    s = rm.group(1) or rm.group(2)
                    if s in sse_fns:
                        addr_taken.add(s)
            else:
                for rm in sym_ref_re.finditer(ln):
                    s = rm.group(1) or rm.group(2)
                    if s in sse_fns:
                        addr_taken.add(s)
    sse_fns -= addr_taken
    # If any fn is address-taken, keep it on SWAR while keeping all non-address-taken SIMD
    # callers on win64cc +sse2/+ssse3 (previously reverted ALL 115 fns, +150 KB bloat!).
    if addr_taken and not _skip_fns:
        return _specialize_fear_vec_sse2_ir(text, _skip_fns=frozenset(addr_taken))
    if _skip_fns:
        # Rewrite only `_skip_fns` back to their original bodies (then specialize them via SWAR).
        orig_by_sym: dict[str, str] = {}
        for _om in re.finditer(r'^(define\s+[^\n]*@(?:"([^"]+)"|([^\s(]+))\([^\n]*\{\n.*?\n\})', text, re.MULTILINE | re.DOTALL):
            _osym = _om.group(2) or _om.group(3)
            if _osym in _skip_fns:
                orig_by_sym[_osym] = _om.group(1)
        # Keep only the rewritten function body (strip appended SWAR helper defs, emitted once below).
        _sw_extra_defs: list[str] = []
        _sw_seen: set[str] = set()
        _sw_bodies: dict[str, str] = {}
        for _sym, _ob in orig_by_sym.items():
            _sw_full, _, _ = _specialize_fear_vec_ir(_ob)
            _first_end = _sw_full.find("\n}")
            _sw_bodies[_sym] = _sw_full[: _first_end + 2] if _first_end >= 0 else _ob
            if _first_end >= 0:
                for _hm in re.finditer(r'(define\s+[^\n]*@__pn_vec_[^\n]*\{\n.*?\n\})', _sw_full[_first_end + 2 :], re.DOTALL):
                    _hname = re.search(r'@(__pn_vec_[^\s(]+)', _hm.group(1))
                    if _hname and _hname.group(1) not in _sw_seen and f"@{_hname.group(1)}(" not in out:
                        _sw_seen.add(_hname.group(1))
                        _sw_extra_defs.append(_hm.group(1))
        def _restore_skip(m: re.Match[str]) -> str:
            _sym = m.group(2) or m.group(3)
            return _sw_bodies[_sym] if _sym in _sw_bodies else m.group(1)
        out = re.sub(r'^(define\s+[^\n]*@(?:"([^"]+)"|([^\s(]+))\([^\n]*\{\n.*?\n\})', _restore_skip, out, flags=re.MULTILINE | re.DOTALL)
        if _sw_extra_defs:
            helpers.update({f"__sw_{i}": d for i, d in enumerate(_sw_extra_defs)})
        sse_fns -= _skip_fns
        ssse3_fns -= _skip_fns
        lines = out.splitlines()

    # Rewrite @flex_n* aliases to x86_64_sysvcc -> win64cc tail wrappers, defs to win64cc + "+sse2",
    # and direct call/invoke sites to win64cc.
    call_re = re.compile(
        r'^(\s*(?:%[\w.$-]+\s*=\s*)?(?:(?:tail|notail|musttail)\s+)?(?:call|invoke)\s+[^\n]*?)\b(?:x86_64_sysvcc|fastcc)\s+([^\n]*?@(?:"([^"]+)"|([^\s(]+))\()'
    )
    new_lines: list[str] = []
    wrappers: list[str] = []
    n_w64 = 0
    for ln in lines:
        am = alias_re.match(ln)
        if am is not None:
            asym, fsig, q_tgt, u_tgt = am.groups()
            tgt = q_tgt or u_tgt
            if tgt in sse_fns and fsig.startswith("i64 (") and fsig.endswith(")"):
                ptys = [p.strip() for p in fsig[5:-1].split(",") if p.strip()]
                fparams = ", ".join(f"{t} %p{i}" for i, t in enumerate(ptys))
                fargs = ", ".join(f"{t} %p{i}" for i, t in enumerate(ptys))
                qt = f'@"{tgt}"' if "$" in tgt else f"@{tgt}"
                wrappers.append(
                    f"define dso_local x86_64_sysvcc i64 @{asym}({fparams}) nounwind {{\n"
                    f"  %r = tail call win64cc i64 {qt}({fargs})\n"
                    f"  ret i64 %r\n}}"
                )
                continue
        if ln.startswith("define "):
            dm = def_hdr_re.match(ln)
            sym = (dm.group(1) or dm.group(2)) if dm else None
            if sym in sse_fns:
                if "x86_64_sysvcc " in ln:
                    ln = ln.replace("x86_64_sysvcc ", "win64cc ", 1)
                elif "fastcc " in ln:
                    ln = ln.replace("fastcc ", "win64cc ", 1)
                elif "win64cc " not in ln:
                    ln = re.sub(r"^(define\s+(?:hidden\s+|internal\s+|dso_local\s+|private\s+)*)", r"\1win64cc ", ln, count=1)
                if '"target-features"' not in ln:
                    # LLVM IR requires fn attrs (incl. string attrs) before `align`/`section`/`personality`.
                    _tf = "+sse2,+ssse3" if sym in ssse3_fns else "+sse2"
                    cands_i = [ln.rfind(tok) for tok in (" align ", " section ", " personality ") if ln.rfind(tok) >= 0]
                    bi = min(cands_i) if cands_i else ln.rfind("{")
                    ln = ln[:bi] + f' "target-features"="{_tf}"' + ln[bi:] if cands_i else ln[:bi] + f'"target-features"="{_tf}" ' + ln[bi:]
                n_w64 += 1
        elif ("call " in ln or "invoke " in ln) and " asm " not in ln:
            cm = call_re.match(ln)
            if cm is not None:
                tgt = cm.group(3) or cm.group(4)
                if tgt in sse_fns:
                    ln = ln.replace("x86_64_sysvcc ", "win64cc ", 1) if "x86_64_sysvcc " in ln[cm.end(1) - 1:] else ln.replace("fastcc ", "win64cc ", 1)
        new_lines.append(ln)
    new_lines.extend(decls)
    new_lines.extend(wrappers)
    new_lines.extend(helpers.values())
    return "\n".join(new_lines) + "\n", n_rw, len(helpers), n_w64


def _specialize_fear_vec_ir(text: str) -> tuple[str, int, int]:
    """Replace constant-opcode `fear_v_{bin,un,bin_imm,un_imm}` calls with compact pure-GPR
    LLVM IR SWAR helpers (zero SSE/AVX, zero V256 software loops, alias-safe).
    Returns `(new_text, n_rewritten, n_helpers)`.
    """
    if "fear_v_" not in text:
        return text, 0, 0
    helpers: dict[str, str] = {}
    n_rw = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal n_rw
        pfx, kind, sret_ty, sret_al, dst, intr_s, sub_s, bits_s, a_arg, b_arg, imm_s, trail = m.groups()
        intr, sub, bits = int(intr_s), int(sub_s), int(bits_s)
        imm_val: int | None = None
        if kind in ("bin_imm", "un_imm"):
            if imm_s is None or imm_s.startswith("%"):
                return m.group(0)
            imm_val = int(imm_s)
            sym = f"__pn_vec_{kind}_{intr}_{sub}_{bits}_{imm_val & 0xFF}"
        else:
            sym = f"__pn_vec_{kind}_{intr}_{sub}_{bits}"
        if sym not in helpers:
            res = _emit_fear_vec_swar_helper(sym, sret_ty, kind, intr, sub, bits, imm_val)
            if res is None:
                return m.group(0)
            helpers[sym] = res[0]
        al_str = f" align {sret_al}" if sret_al else ""
        args_tail = f", ptr {a_arg}" + (f", ptr {b_arg}" if b_arg is not None else "")
        n_rw += 1
        pfx_out = pfx.replace("x86_64_sysvcc ", "fastcc ", 1)
        return f"{pfx_out}@{sym}(ptr sret({sret_ty}){al_str} {dst}{args_tail}){trail}"

    out = _FEAR_VEC_CALL_RE.sub(_repl, text)
    if not helpers:
        return text, 0, 0
    # Ensure pshufb helper entry label exists and llvm.memcpy is declared if used.
    decls: list[str] = []
    if any("llvm.memcpy.p0.p0.i64" in body for body in helpers.values()):
        if "declare void @llvm.memcpy.p0.p0.i64(" not in out:
            decls.append("declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg) nounwind")
    out = out.rstrip() + "\n" + "\n".join(decls + list(helpers.values())) + "\n"
    return out, n_rw, len(helpers)


_NB_FAST_SIGNED_I32_RETS = frozenset({
    "memcmp", "strcmp", "strncmp", "_stricmp", "_strnicmp", "wcscmp", "wcsncmp",
    "_wcsicmp", "_wcsnicmp", "atoi", "atol", "_wtoi", "_wtol",
})
_NB_FAST_DEF_RE = re.compile(
    r"^define\s+ccc\s+(?:(?:zeroext|signext|noundef)\s+)*(\S+)\s+@(nb_fast_[A-Za-z0-9_]+)\(([^)]*)\)",
    re.MULTILINE,
)
_NB_FAST_FEAR_DEF_RE = re.compile(
    r'^(define\s+[^\n]*?@"?blood\$fear_out_fear_out\.f_([A-Za-z0-9_]+)\$[0-9a-f]+"?\(((?:[^()\n]|\([^()\n]*\))*)\)[^\n]*\{\s*\n)(.*?)(^\})',
    re.MULTILINE | re.DOTALL,
)


_NB_FAST_SKIP_INTERNAL_REDIRECT = frozenset({
    # `fear_out` already emits a 1-instruction `return 1` without touching `mem.sp`.
    "nb_fast_HalFlushCommonBuffer",
    # `MmAccessFault` matches hardcoded `ExpInterlockedPopEntrySListFault` RIP inside native `0x6b7290..0x6b72c4`.
    "nb_fast_ExpInterlockedPopEntrySList",
})


_NB_FAST_SIGNEXT_ARGS: dict[str, set[int]] = {}


def _load_nb_fast_redirect_map(fast_dir: pathlib.Path | None) -> dict[str, tuple[str, str, list[str], bool]]:
    """Build `{fear_name_or_sub_rva: (nb_sym, ret_ty, arg_tys, sext_ret)}` from `--fast-dir`
    for `safe=1`, `preserve_rax=0`, `argc <= 6`, scalar `{void,i8,i16,i32,i64}` functions.
    For `argc > 4`, stack args 4..5 are read from `*(mem.sp + 0x28 + (i - 4) * 8)`.
    """
    _NB_FAST_SIGNEXT_ARGS.clear()
    if fast_dir is None:
        return {}
    man_p = fast_dir / "manifest.tsv"
    if not man_p.is_file():
        return {}
    sigs: dict[str, tuple[str, list[str]]] = {}
    for pp in sorted(fast_dir.glob("pp_*.ll")):
        for m in _NB_FAST_DEF_RE.finditer(pp.read_text(encoding="utf-8", errors="ignore")):
            rty, sym, raw_args = m.groups()
            atys: list[str] = []
            sext_idxs: set[int] = set()
            for a in raw_args.split(","):
                toks = a.strip().split()
                if not toks:
                    continue
                if "signext" in toks:
                    sext_idxs.add(len(atys))
                atys.append(toks[0])
            sigs[sym] = (rty, atys)
            if sext_idxs:
                _NB_FAST_SIGNEXT_ARGS[sym] = sext_idxs
            if sym.startswith("nb_fast_") and len(atys) > 4 and sym not in _NB_FAST_ARGC_GT4:
                raise SystemExit(
                    f"ERROR: {sym} has {len(atys)} args (>4) in {pp.name} but is missing from _NB_FAST_ARGC_GT4"
                )
    out: dict[str, tuple[str, str, list[str], bool]] = {}
    for ln in man_p.read_text(encoding="utf-8").splitlines()[1:]:
        ps = ln.split("\t")
        if len(ps) < 8 or ps[5] != "1" or ps[7] != "0":
            continue
        rva_s, _, name, _, nsym = ps[:5]
        if not nsym or name == "sub_1406c3a40" or rva_s.lower() == "0x6c3a40":
            continue
        if nsym in _NB_FAST_SKIP_INTERNAL_REDIRECT:
            continue
        sig = sigs.get(nsym)
        if sig is None:
            continue
        rty, atys = sig
        if len(atys) > 13:
            continue
        if len(atys) > 4 and nsym not in _NB_FAST_ARGC_GT4:
            continue
        if rty not in ("void", "i8", "i16", "i32", "i64") or any(a not in ("i8", "i16", "i32", "i64") for a in atys):
            continue
        sext_r = name in _NB_FAST_SIGNED_I32_RETS
        entry = (nsym, rty, atys, sext_r)
        out[name] = entry
        if rva_s.startswith(("0x", "0X")):
            out[f"sub_{0x140000000 + int(rva_s, 16):x}"] = entry
    return out


_NB_FAST_DEF_SIG_RE = re.compile(
    r"^define\s+(?:(?:dso_local|hidden|weak|linkonce_odr|ccc|win64cc|fastcc)\s+)*((?:(?:zeroext|signext|noundef|nonnull|align\s+\d+)\s+)*[A-Za-z0-9_{}\[\]<> *]+?)\s+@\"?(nb_fast_[A-Za-z0-9_.$]+)\"?\(([^)]*)\)",
    re.MULTILINE,
)


def _rewrite_nb_fast_calls_to_sysv_ir(text: str, sysv_syms: set[str]) -> tuple[str, int]:
    """Rewrite `win64cc @nb_fast_<X>` calls/invokes/declares to `x86_64_sysvcc @nb_sysv_<X>`."""
    if not sysv_syms or "@nb_fast_" not in text:
        return text, 0
    cnt = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal cnt
        pfx, mid, sym = m.group(1), m.group(2), m.group(3)
        if sym not in sysv_syms:
            return m.group(0)
        cnt += 1
        return f"{pfx} x86_64_sysvcc {mid}@nb_sysv_{sym[len('nb_fast_'):]}"

    out = re.sub(
        r"\b(declare|tail\s+call|musttail\s+call|notail\s+call|call|invoke)\s+win64cc\s+([^\n@]*?)@(nb_fast_[A-Za-z0-9_.$]+)(?=\()",
        _repl,
        text,
    )
    return out, cnt


_NB_IMGBASE_LD_RE = re.compile(
    r"^\s*(%[\w.$-]+)\s*=\s*load\s+i64,\s*ptr\s+@g_flex_image_base,\s*align\s+8(?:,\s*!invariant\.load\s+!\d+)?\s*$"
)
_NB_ADD_RVA_RE = re.compile(
    r"^\s*(%[\w.$-]+)\s*=\s*add(?:\s+nuw|\s+nsw)*\s+i64\s+(%[\w.$-]+),\s*(\d+)\s*$"
)
_NB_GEP_NT_RE = re.compile(
    r"^\s*(%[\w.$-]+)\s*=\s*getelementptr(?:\s+inbounds)?(?:\s+(?:nuw|nusw))*\s+i8,\s*ptr\s+@__nt_rva_0,\s*i64\s+(\d+)\s*$"
)
_NB_P2I_NT_RE = re.compile(
    r"^\s*(%[\w.$-]+)\s*=\s*ptrtoint\s+ptr\s+(%[\w.$-]+)\s+to\s+i64\s*$"
)
_NB_I2P_CALL_RE = re.compile(
    r"^(\s*(?:%[\w.$-]+\s*=\s*)?(?:tail\s+|musttail\s+|notail\s+)?call\s+(?:(?:win64cc|x86_64_sysvcc|fastcc|ccc)\s+)?i64\s+)(%[\w.$-]+)(\([^\n]*\))([^\n]*)$"
)
_NB_CE_CALL_RE = re.compile(
    r"^(\s*(?:%[\w.$-]+\s*=\s*)?(?:tail\s+|musttail\s+|notail\s+)?call\s+(?:(?:win64cc|x86_64_sysvcc|fastcc|ccc)\s+)?i64\s+)"
    r"getelementptr(?:\s+inbounds)?\s*\(\s*i8,\s*ptr\s+@__nt_rva_0,\s*i64\s+(\d+)\s*\)(\([^\n]*\))([^\n]*)$"
)


def _rewrite_nb_rip_rel_and_direct_calls_ir(
    text: str,
    max_rva: int,
) -> tuple[str, set[int], int]:
    """Inside `nb_sysv.ll` (under `--rip-rel-nt-base`):
      1. Tag `@g_flex_image_base` loads with `!invariant.load` so LLVM CSEs them.
      2. Rewrite `add i64 (load @g_flex_image_base), CONST_RVA` to `ptrtoint(gep @__nt_rva_0, RVA)`.
      3. Rewrite direct calls targeting `inttoptr(base + RVA)` or `gep(@__nt_rva_0, RVA)` into
         `call win64cc i64 (...) @__nt_rva_<hex>(...)` (5-byte `callq` vs 16-byte indirect `callq *%rax`!).
    Returns `(new_text, used_abs_call_rvas, n_rewritten)`.
    """
    if max_rva <= 0 or ("@g_flex_image_base" not in text and "@__nt_rva_0" not in text):
        return text, set(), 0
    if "@g_flex_image_base" in text:
        text, _ = _mark_invariant_image_base(text)
    used_call_rvas: set[int] = set()
    n_rw = 0
    p_seq = 0
    lead_nl = not text.startswith("\n")
    chunks = ("\n" + text if lead_nl else text).split("\ndefine ")
    out_parts = [chunks[0]]

    for ch in chunks[1:]:
        if "@g_flex_image_base" not in ch and "@__nt_rva_0" not in ch:
            out_parts.append(ch)
            continue
        lines = ch.splitlines()
        base_regs: set[str] = set()
        for ln in lines:
            mb = _NB_IMGBASE_LD_RE.match(ln)
            if mb is not None:
                base_regs.add(mb.group(1))
        va_rva: dict[str, int] = {}
        fn_rva: dict[str, int] = {}
        out_lns: list[str] = []
        for ln in lines:
            ma = _NB_ADD_RVA_RE.match(ln)
            if ma is not None and ma.group(2) in base_regs:
                rva = int(ma.group(3))
                if 0 <= rva < max_rva:
                    dst = ma.group(1)
                    va_rva[dst] = rva
                    p_seq += 1
                    ind = ln[: len(ln) - len(ln.lstrip())]
                    out_lns.append(f"{ind}%__nbr_{p_seq} = getelementptr i8, ptr @__nt_rva_0, i64 {rva}")
                    out_lns.append(f"{ind}{dst} = ptrtoint ptr %__nbr_{p_seq} to i64")
                    n_rw += 1
                    continue
            mg = _NB_GEP_NT_RE.match(ln)
            if mg is not None:
                rva = int(mg.group(2))
                if 0 <= rva < max_rva:
                    fn_rva[mg.group(1)] = rva
                out_lns.append(ln)
                continue
            mp2 = _NB_P2I_NT_RE.match(ln)
            if mp2 is not None and mp2.group(2) in fn_rva:
                va_rva[mp2.group(1)] = fn_rva[mp2.group(2)]
                out_lns.append(ln)
                continue
            mi = _HOIST_SA_I2P_RE.match(ln)
            if mi is not None and mi.group(2) in va_rva:
                fn_rva[mi.group(1)] = va_rva[mi.group(2)]
                out_lns.append(ln)
                continue
            mce = _NB_CE_CALL_RE.match(ln)
            if mce is not None:
                rva = int(mce.group(2))
                if 0 <= rva < max_rva:
                    used_call_rvas.add(rva)
                    pfx = re.sub(r"\b(?:x86_64_sysvcc|fastcc|ccc)\s+", "", mce.group(1))
                    if "win64cc" not in pfx:
                        pfx = pfx.replace("call ", "call win64cc ", 1)
                    out_lns.append(f"{pfx}(...) @__nt_rva_{rva:x}{mce.group(3)}{mce.group(4)}")
                    n_rw += 1
                    continue
            mc = _NB_I2P_CALL_RE.match(ln)
            if mc is not None and mc.group(2) in fn_rva:
                rva = fn_rva[mc.group(2)]
                used_call_rvas.add(rva)
                pfx = re.sub(r"\b(?:x86_64_sysvcc|fastcc|ccc)\s+", "", mc.group(1))
                if "win64cc" not in pfx:
                    pfx = pfx.replace("call ", "call win64cc ", 1)
                out_lns.append(f"{pfx}(...) @__nt_rva_{rva:x}{mc.group(3)}{mc.group(4)}")
                n_rw += 1
                continue
            out_lns.append(ln)
        out_parts.append("\n".join(out_lns))

    res = "\ndefine ".join(out_parts)
    if lead_nl and res.startswith("\n"):
        res = res[1:]
    if n_rw > 0:
        hdr_part = res.split("define ", 1)[0]
        decls: list[str] = []
        if "@__nt_rva_0 =" not in hdr_part:
            decls.append("@__nt_rva_0 = external dso_local global i8")
        for rva in sorted(used_call_rvas):
            sym = f"__nt_rva_{rva:x}"
            if f"@{sym}(" not in hdr_part:
                decls.append(f"declare dso_local win64cc i64 @{sym}(...)")
        if decls:
            res = re.sub(
                r"(target triple = [^\n]+\n)",
                r"\1" + "\n".join(decls) + "\n",
                res,
                count=1,
            )
    return res, used_call_rvas, n_rw


def _build_nb_fast_sysv_obj(
    fast_dir: pathlib.Path,
    out_obj: pathlib.Path,
    llvm_link_exe: str,
    opt_exe: str,
    llc_exe: str,
    *,
    rip_rel_nt: bool = False,
    nt_size_of_image: int = 0,
    abs_rvas_out: set[int] | None = None,
) -> tuple[set[str], set[str]]:
    """Build `nb_sysv.obj` from `fast_dir/pp_*.ll` with `x86_64_sysvcc` `@nb_sysv_<X>` bodies
    and thin `win64cc` `@nb_fast_<X>` tail-call shims, applying full IR + ASM size optimization
    (`frame-pointer=none`, volatile strip outside spin loops, RIP-rel direct NT calls,
    `-inline-threshold=0 -mergefunc-use-aliases`, leaf `.pdata` strip, ASM outliner, peepholes,
    and 1-byte COFF `.text` alignment).
    Returns `(sysv_syms_set_of_nb_fast_names, replaced_obj_names)`.
    """
    lls = sorted(fast_dir.glob("pp_*.ll"))
    if not lls:
        return set(), set()
    replaced_objs = {f"{p.stem[3:]}.obj" for p in lls if p.stem.startswith("pp_")}
    work = out_obj.parent
    work.mkdir(parents=True, exist_ok=True)
    merged_ll = work / "nb_sysv_merged.ll"
    sysv_ll = work / "nb_sysv.ll"
    sysv_bc = work / "nb_sysv.bc"
    sysv_opt_ll = work / "nb_sysv_opt.ll"
    sysv_opt2_bc = work / "nb_sysv_opt2.bc"
    sysv_s = work / "nb_sysv.s"
    sysv_ol_s = work / "nb_sysv_ol.s"
    subprocess.run([llvm_link_exe, "-S", *[str(p) for p in lls], "-o", str(merged_ll)], check=True)
    t = merged_ll.read_text(encoding="utf-8")
    sysv_syms: set[str] = set()
    shims: list[str] = []

    def _fix_def(m: re.Match[str]) -> str:
        line = m.group(0)
        if "@nb_fast_" in line:
            sm = _NB_FAST_DEF_SIG_RE.match(line)
            if sm is not None and "..." not in sm.group(3) and "byval" not in sm.group(3) and "sret" not in sm.group(3):
                rty_raw, nsym, params_raw = sm.group(1).strip(), sm.group(2), sm.group(3).strip()
                rty_bare = rty_raw.split()[-1] if rty_raw else "void"
                if rty_bare in ("void", "i8", "i16", "i32", "i64", "ptr"):
                    ps: list[str] = []
                    p_calls: list[str] = []
                    ok = True
                    if params_raw:
                        for pitem in params_raw.split(","):
                            toks = pitem.strip().split()
                            if len(toks) < 2 or not toks[-1].startswith("%"):
                                ok = False
                                break
                            p_calls.append(" ".join(toks))
                            ps.append(pitem.strip())
                    if ok:
                        sysv_syms.add(nsym)
                        ssym = "nb_sysv_" + nsym[len("nb_fast_"):]
                        p_hdr = ", ".join(ps)
                        p_arg = ", ".join(p_calls)
                        shim_attr = "nounwind noinline minsize optsize uwtable"
                        if rty_bare == "void":
                            shims.append(
                                f"define dso_local win64cc {rty_raw} @{nsym}({p_hdr}) {shim_attr} {{\n"
                                f"entry:\n  tail call x86_64_sysvcc void @{ssym}({p_arg}) noinline\n  ret void\n}}"
                            )
                        else:
                            shims.append(
                                f"define dso_local win64cc {rty_raw} @{nsym}({p_hdr}) {shim_attr} {{\n"
                                f"entry:\n  %r = tail call x86_64_sysvcc {rty_bare} @{ssym}({p_arg}) noinline\n  ret {rty_bare} %r\n}}"
                            )
                        line = re.sub(r"\b(?:ccc|win64cc|fastcc)\s+", "", line)
                        line = re.sub(r"^define\s+(?:dso_local\s+)?", "define dso_local x86_64_sysvcc ", line, count=1)
                        line = line.replace(f"@{nsym}", f"@{ssym}")
                        return line
            return line
        if re.search(r"@\"?blood\$", line):
            line = re.sub(r"\b(internal|private|weak|linkonce_odr|dso_local|hidden)\b\s*", "", line)
            line = line.replace("define ", "define internal ", 1)
            line = re.sub(r"\b(fastcc|ccc)\b", "x86_64_sysvcc", line)
            return line
        return line

    t2 = re.sub(r"^define [^\n]+\{", _fix_def, t, flags=re.MULTILINE)

    def _fix_glb(m: re.Match[str]) -> str:
        nm, rest = m.group(1), m.group(2)
        if any(k in nm for k in ("__blood_", "g_flex_", "__nt_rva_", "llvm.")):
            return m.group(0)
        if re.match(r"^(external|private|internal|available_externally)\b", rest):
            return m.group(0)
        rest = re.sub(r"\b(weak|linkonce_odr|linkonce|dso_local|hidden|external|common)\b\s*", "", rest)
        return f"{nm} = internal {rest}"

    t2 = re.sub(r"^@\.(?:site_\.fn_|fn_)[A-Za-z0-9_.$]+ = [^\n]*\n", "", t2, flags=re.MULTILINE)
    t2 = re.sub(r"\bptr @\.site_\.fn_[A-Za-z0-9_.$]+\b", "ptr null", t2)
    t2 = re.sub(r"^(@\"?[A-Za-z0-9_.$]+\"?)\s*=\s*([^\n]+)", _fix_glb, t2, flags=re.MULTILINE)
    if sysv_syms:
        def _fix_icall(m: re.Match[str]) -> str:
            kw, mid, sym = m.group(1), m.group(2), m.group(3)
            if sym not in sysv_syms:
                return m.group(0)
            return f"{kw} x86_64_sysvcc {mid}@nb_sysv_{sym[len('nb_fast_'):]}"
        t2 = re.sub(r"\b(call|invoke|tail\s+call)\s+(?:(?:fastcc|ccc|win64cc)\s+)?([^\n@]*?)@(nb_fast_[A-Za-z0-9_.$]+)(?=\()", _fix_icall, t2)
    else:
        raise RuntimeError(f"_build_nb_fast_sysv_obj matched 0 @nb_fast_ definitions across {len(lls)} pp_*.ll files")
    t2 = re.sub(r"\b(call|invoke|tail\s+call)\s+fastcc\s+([^\n@]*?)@(\"?)blood\$", r"\1 x86_64_sysvcc \2@\3blood$", t2)
    if shims:
        t2 = t2.rstrip() + "\n\n" + "\n\n".join(shims) + "\n"
    t2 = t2.replace('"frame-pointer"="non-leaf"', '"frame-pointer"="none"').replace('"frame-pointer"="all"', '"frame-pointer"="none"')
    t2 = _ensure_minsize_all_ir(t2)
    t2 = re.sub(r"^(attributes #\d+ = \{ )(?![^\n]*\bnoredzone\b)", r"\1noredzone ", t2, flags=re.MULTILINE)
    nb_abs_rvas: set[int] = set()
    if rip_rel_nt and nt_size_of_image > 0:
        t2, rvas1, _ = _rewrite_nb_rip_rel_and_direct_calls_ir(t2, nt_size_of_image)
        nb_abs_rvas |= rvas1
    t2, _, _, _ = _strip_non_seh_volatile_for_isel_ir(t2, keep_all_loops=False)
    sysv_ll.write_text(t2, encoding="utf-8")
    nb_opt_passes = (
        "default<Oz>,"
        "function(consthoist,gvn-hoist,gvn-sink,dse,instcombine<no-verify-fixpoint>,simplifycfg),"
        "mergefunc,globaldce,function(adce),mergefunc,globaldce"
    )
    subprocess.run([
        opt_exe,
        "-inlinehint-threshold=0",
        "-inline-threshold=0",
        "-mergefunc-use-aliases",
        "-consthoist-min-num-to-rebase=2",
        f"-passes={nb_opt_passes}",
        str(sysv_ll), "-o", str(sysv_bc),
    ], check=True)
    cg_in = sysv_bc
    llvm_dis_sv = shutil.which("llvm-dis") or "/opt/homebrew/opt/llvm/bin/llvm-dis"
    if pathlib.Path(llvm_dis_sv).is_file():
        subprocess.run([llvm_dis_sv, str(sysv_bc), "-o", str(sysv_opt_ll)], check=True)
        opt_txt = sysv_opt_ll.read_text(encoding="utf-8")
        changed_post = False
        if rip_rel_nt and nt_size_of_image > 0:
            opt_txt, rvas2, n_rw2 = _rewrite_nb_rip_rel_and_direct_calls_ir(opt_txt, nt_size_of_image)
            nb_abs_rvas |= rvas2
            if n_rw2:
                changed_post = True
        opt_txt, _, n_nl2, n_ns2 = _strip_non_seh_volatile_for_isel_ir(opt_txt, keep_all_loops=False)
        if n_nl2 or n_ns2:
            changed_post = True
        opt_txt = _ensure_minsize_all_ir(opt_txt)
        if changed_post:
            sysv_opt_ll.write_text(opt_txt, encoding="utf-8")
            subprocess.run([
                opt_exe,
                "-inlinehint-threshold=0",
                "-inline-threshold=0",
                "-mergefunc-use-aliases",
                "-consthoist-min-num-to-rebase=2",
                "-passes=function(sroa,early-cse,dse,instcombine<no-verify-fixpoint>,simplifycfg,consthoist,gvn-hoist,gvn-sink,adce),mergefunc,globaldce",
                str(sysv_opt_ll), "-o", str(sysv_opt2_bc),
            ], check=True)
            cg_in = sysv_opt2_bc
    if abs_rvas_out is not None:
        abs_rvas_out.update(nb_abs_rvas)
    clang_sv = shutil.which("clang") or "/opt/homebrew/opt/llvm/bin/clang"
    if pathlib.Path(clang_sv).is_file():
        nb_cc = [
            clang_sv, f"--target={TARGET_TRIPLE}",
            "-ffreestanding", "-fno-stack-protector", "-mno-red-zone",
            "-march=x86-64", "-mno-avx", "-mno-sse", "-mno-sse2",
            "-fno-vectorize", "-fno-slp-vectorize", "-Oz",
            "-mllvm", "-inlinehint-threshold=0",
            "-mllvm", "-inline-threshold=0",
            "-mllvm", "-x86-pad-for-align=false",
            "-mllvm", "-disable-tail-duplicate",
            "-mllvm", "-tail-merge-size=2",
            "-mllvm", "-tail-merge-threshold=1000",
            "-mllvm", "-tail-dup-placement-threshold=0",
            "-mllvm", "-phi-node-folding-threshold=1",
            "-mllvm", "-disable-machine-licm",
            "-mllvm", "-disable-lsr",
            "-mllvm", "-enable-ipra",
            "-mllvm", "-enable-gvn-sink",
            "-mllvm", "-x86-cmov-converter=false",
            "-ffunction-sections", "-fdata-sections",
            "-funwind-tables", "-Wno-override-module",
        ]
        subprocess.run([*nb_cc, "-S", str(cg_in), "-o", str(sysv_s)], check=True)
        nb_asm = sysv_s.read_text(encoding="utf-8")
        nb_asm, nb_ls = _strip_leaf_seh_asm(nb_asm)
        nb_asm, _, _ = _peephole_pre_ol_asm(nb_asm)
        nb_asm, _, _ = _peephole_bb_const_and_base_asm(nb_asm)
        nb_asm, nb_oh, nb_os = _outline_seh_safe_asm(
            nb_asm,
            clang_exe=pathlib.Path(clang_sv),
            sym_prefix="__pn_nb_",
        )
        nb_asm, _, _ = _peephole_push_pop_imm8_asm(nb_asm)
        nb_asm, _ = _strip_text_align_asm(nb_asm)
        sysv_ol_s.write_text(nb_asm, encoding="utf-8")
        subprocess.run([*nb_cc, "-c", str(sysv_ol_s), "-o", str(out_obj)], check=True)
        _force_coff_text_align1(out_obj)
        print(f"  nb_sysv asm-opt: leaf_seh_stripped={nb_ls} ol_helpers={nb_oh} est_saved={nb_os:,} B abs_nt_calls={len(nb_abs_rvas)}")
    else:
        subprocess.run([llc_exe, "-O2", "-enable-ipra", "-mattr=-sse,-sse2,-avx", "-filetype=obj", str(cg_in), "-o", str(out_obj)], check=True)
    return sysv_syms, replaced_objs


def _redirect_internal_nb_fast_ir(
    text: str,
    redirect_map: dict[str, tuple[str, str, list[str], bool]],
    sysv_syms: set[str] | None = None,
) -> tuple[str, int]:
    """Replace duplicate `fear_out` definitions matching pure-Blood `nb_fast_*` routines
    with tiny `win64cc` forwarding bodies so LLVM inlines/eliminates the bloated copies.
    Args 0..3 map to `%arg_1..%arg_4`; args 4..5 are loaded from `*(mem.sp + 0x28/0x30)`.
    """
    if not redirect_map or "blood$fear_out_fear_out.f_" not in text:
        return text, 0
    used_decls: dict[str, tuple[str, list[str]]] = {}
    n_rw = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal n_rw
        hdr, fname, params_s, _body, end_b = m.groups()
        spec = redirect_map.get(fname)
        if spec is None:
            return m.group(0)
        # Only rewrite functions returning `i64` (standard fear_out ABI).
        if not re.search(r"\bi64\s+@\"?blood\$fear_out_fear_out\.f_", hdr):
            return m.group(0)
        nsym, rty, atys, sext_r = spec
        # Parse available %arg_k parameters from the fear_out signature (skipping %arg_0).
        p_found = set(re.findall(r"%arg_\d+\b", params_s))
        n_reg = min(len(atys), 4)
        if any(f"%arg_{i + 1}" not in p_found for i in range(n_reg)):
            return m.group(0)
        if len(atys) > 4 and not re.search(r"\bptr\b[^,\n]*%arg_0\b", params_s):
            return m.group(0)
        lines: list[str] = ["entry:"]
        if len(atys) > 4:
            # `Mem.sp` lives at byte offset 0 of `%arg_0`; Win64 stack args 4..5 are at `[rsp+0x28/0x30]`.
            lines.append("  %nbf_sp = load i64, ptr %arg_0, align 8")
        call_args: list[str] = []
        sext_set = _NB_FAST_SIGNEXT_ARGS.get(nsym, set())
        for i, aty in enumerate(atys):
            a_attr = " signext" if i in sext_set else (" zeroext" if aty in ("i8", "i16") else "")
            if i < 4:
                src_a = f"%arg_{i + 1}"
                if aty == "i64":
                    call_args.append(f"i64 {src_a}")
                else:
                    tmp = f"%t{i}"
                    lines.append(f"  {tmp} = trunc i64 {src_a} to {aty}")
                    call_args.append(f"{aty}{a_attr} {tmp}")
            else:
                off = 0x28 + (i - 4) * 8
                lines.append(f"  %nbf_sa{i} = add i64 %nbf_sp, {off}")
                lines.append(f"  %nbf_sp{i} = inttoptr i64 %nbf_sa{i} to ptr")
                lines.append(f"  %t{i} = load {aty}, ptr %nbf_sp{i}, align 1")
                call_args.append(f"{aty}{a_attr} %t{i}")
        args_str = ", ".join(call_args)
        use_sysv = bool(sysv_syms and nsym in sysv_syms)
        cc_kw = "x86_64_sysvcc" if use_sysv else "win64cc"
        tgt_sym = ("nb_sysv_" + nsym[len("nb_fast_"):]) if use_sysv else nsym
        if rty == "void":
            lines.append(f"  call {cc_kw} void @{tgt_sym}({args_str})")
            lines.append("  ret i64 0")
        elif rty == "i64":
            lines.append(f"  %r = tail call {cc_kw} i64 @{tgt_sym}({args_str})")
            lines.append("  ret i64 %r")
        else:
            ext_op = "sext" if sext_r else "zext"
            lines.append(f"  %r = call {cc_kw} {rty} @{tgt_sym}({args_str})")
            lines.append(f"  %rx = {ext_op} {rty} %r to i64")
            lines.append("  ret i64 %rx")
        used_decls[tgt_sym] = (cc_kw, rty, atys)
        n_rw += 1
        out_hdr = hdr
        if out_hdr.startswith("define weak hidden "):
            out_hdr = "define hidden " + out_hdr[len("define weak hidden "):]
        out_hdr = re.sub(r"\s+personality\s+ptr\s+@__C_specific_handler\b", "", out_hdr)
        if "alwaysinline" not in out_hdr:
            rp = out_hdr.rfind(")")
            if rp >= 0:
                tail = re.sub(r"^(\s*(?:(?:local_)?unnamed_addr\s+)?)", r"\1alwaysinline ", out_hdr[rp + 1 :], count=1)
                out_hdr = out_hdr[: rp + 1] + tail
        return out_hdr + "\n".join(lines) + "\n" + end_b

    out = _NB_FAST_FEAR_DEF_RE.sub(_repl, text)
    if not used_decls:
        return text, 0
    decls = [
        f"declare {cc_kw} {rty} @{dsym}({', '.join(a + (' zeroext' if a in ('i8', 'i16') else '') for a in atys)})"
        for dsym, (cc_kw, rty, atys) in sorted(used_decls.items())
        if f"@{dsym}(" not in text
    ]
    if decls:
        out = out.rstrip() + "\n" + "\n".join(decls) + "\n"
    return out, n_rw


def _downgrade_de_mem_modes_ir(text: str) -> tuple[str, dict[str, str], int, int, int]:
    """Rewrite post-`opt` `flex_nx_0_<rva>` aliases using an interprocedural 8-qword `Mem` bitmask:
    - `flex_nm_0_<rva>` (`mask == 0`, `mem_kind=2`, `frame=0`, `-64 B`)
    - `flex_ns_0_<rva>` (`mask == 0x01`, `mem_kind=1`, `frame=0x10`, `-48 B`)
    - `flex_nr_0_<rva>` (`mask & ~0x0f == 0`, `mem_kind=3`, `frame=0x20`, `-32 B`)
    Returns `(new_text, renames, n_no_mem, n_sp_only, n_low32)`.
    """
    if "flex_nx_0_" not in text:
        return text, {}, 0, 0, 0
    alias_tgt: dict[str, str] = {}
    for am in _DE_ANY_ALIAS_RE.finditer(text):
        src = am.group(1) or am.group(2)
        dst = am.group(3) or am.group(4)
        alias_tgt[src] = dst

    def _resolve_alias(sym: str) -> str:
        cur = sym
        seen: set[str] = set()
        while cur in alias_tgt and cur not in seen:
            seen.add(cur)
            cur = alias_tgt[cur]
        return cur

    fn_body: dict[str, tuple[str, str]] = {}
    for fm in _DE_FN_DEF_HDR_RE.finditer(text):
        name = fm.group(1) or fm.group(2)
        parsed = _extract_balanced_params(text, fm.end())
        if parsed is None:
            continue
        params, body_start = parsed
        params = params.strip()
        end = text.find("\n}", body_start)
        if end < 0:
            continue
        p0_m = re.match(r"^ptr(?:\s+[^,]+?)?\s+(%[\w.$-]+)\s*(?:,|$)", params)
        p0 = p0_m.group(1) if p0_m else ""
        fn_body[name] = (p0, text[body_start:end])

    # Exact 8-bit Mem qword bitmask per defined function (bit 8 = 0x100 => BAD / full).
    mask: dict[str, int] = {}
    deps: dict[str, set[str]] = {}
    rev_deps: dict[str, list[str]] = {}
    for fn_name, (p0, body) in fn_body.items():
        if not p0:
            mask[fn_name] = 0x100
            continue
        if p0 not in body:
            mask[fn_name] = 0
            continue
        p0_esc = re.escape(p0)
        p0_re = re.compile(rf"{p0_esc}(?![A-Za-z0-9_.$-])")
        if not p0_re.search(body):
            mask[fn_name] = 0
            continue
        ld_re = re.compile(_DE_SP_LD_TMPL.format(p0=p0_esc))
        st_re = re.compile(_DE_SP_ST_TMPL.format(p0=p0_esc))
        gep_re = re.compile(_DE_MEM_GEP_TMPL.format(p0=p0_esc))
        arg0_re = re.compile(rf"^ptr(?:\s+.*)?\s+{p0_esc}$")
        fn_deps: set[str] = set()
        gep_defs: dict[str, tuple[int, int]] = {}  # gep_var -> (line_idx, bit)
        loc_m = 0
        lines = body.splitlines()
        for lidx, ln in enumerate(lines):
            if p0 not in ln or not p0_re.search(ln):
                continue
            if ld_re.match(ln):
                loc_m |= 0x01
                continue
            if st_re.match(ln):
                st_val = ln.split(",", 1)[0].rsplit(None, 1)[-1]
                if st_val == p0:
                    loc_m = 0x100
                    break
                loc_m |= 0x01
                continue
            gm = gep_re.match(ln)
            if gm is not None:
                gv = gm.group(1)
                bit = 1 << (int(gm.group(2)) // 8)
                loc_m |= bit
                gep_defs[gv] = (lidx, bit)
                continue
            am = _DE_LKF_ASM_RE.match(ln)
            if am is not None:
                first_res = _split_top_level_first_arg(f"({am.group(1)})", 1)
                if first_res is not None:
                    a0, rest, _tr = first_res
                    if arg0_re.match(a0) and not _DE_BAD_ARG0_ATTR_RE.search(a0) and not p0_re.search(rest):
                        loc_m |= 0x01
                        continue
                loc_m = 0x100
                break
            cm = _DE_DIRECT_CALL_HDR_RE.match(ln)
            if cm is not None:
                prefix = cm.group(1)
                if " asm " not in prefix and not p0_re.search(prefix):
                    callee = cm.group(2) or cm.group(3)
                    if not callee.startswith("llvm."):
                        ext_spec = _DE_EXT_MEM_MASKS.get(callee)
                        if ext_spec is not None:
                            arg_idx, ext_bits = ext_spec
                            cp = _split_top_level_call_parens(ln, cm.end())
                            if cp is not None:
                                args_l, trailer = cp
                                if (
                                    arg_idx < len(args_l)
                                    and arg0_re.match(args_l[arg_idx].strip())
                                    and not _DE_BAD_ARG0_ATTR_RE.search(args_l[arg_idx])
                                    and not p0_re.search(trailer)
                                    and all(not p0_re.search(a) for j, a in enumerate(args_l) if j != arg_idx)
                                ):
                                    loc_m |= ext_bits
                                    continue
                        else:
                            first_res = _split_top_level_first_arg(ln, cm.end())
                            if first_res is not None:
                                a0, rest, trailer = first_res
                                if (
                                    arg0_re.match(a0)
                                    and not _DE_BAD_ARG0_ATTR_RE.search(a0)
                                    and not p0_re.search(rest)
                                    and not p0_re.search(trailer)
                                ):
                                    fn_deps.add(_resolve_alias(callee))
                                    continue
            loc_m = 0x100
            break
        if loc_m < 0x100 and gep_defs:
            for gv, (def_idx, _bit) in gep_defs.items():
                gv_esc = re.escape(gv)
                gv_re = re.compile(rf"{gv_esc}(?![A-Za-z0-9_.$-])")
                g_ld_re = re.compile(_DE_SP_LD_TMPL.format(p0=gv_esc))
                g_st_re = re.compile(_DE_SP_ST_TMPL.format(p0=gv_esc))
                for lidx, ln in enumerate(lines):
                    if lidx == def_idx or gv not in ln or not gv_re.search(ln):
                        continue
                    if g_ld_re.match(ln):
                        continue
                    if g_st_re.match(ln):
                        st_val = ln.split(",", 1)[0].rsplit(None, 1)[-1]
                        if st_val != gv:
                            continue
                    loc_m = 0x100
                    break
                if loc_m >= 0x100:
                    break
        mask[fn_name] = loc_m
        if loc_m < 0x100 and fn_deps:
            deps[fn_name] = fn_deps
            for d in fn_deps:
                rev_deps.setdefault(d, []).append(fn_name)

    # Monotone BFS fixed-point: join callee masks into callers until convergence.
    queue: list[str] = []
    for fn_name, fn_deps in deps.items():
        cur_m = mask[fn_name]
        new_m = cur_m
        for d in fn_deps:
            new_m |= mask.get(d, 0x100)
        if new_m != cur_m:
            mask[fn_name] = new_m
            queue.append(fn_name)
    qi = 0
    while qi < len(queue):
        cur_fn = queue[qi]
        qi += 1
        cm = mask[cur_fn]
        for caller in rev_deps.get(cur_fn, ()):
            old_m = mask[caller]
            if old_m >= 0x100:
                continue
            new_m = old_m | cm
            if new_m != old_m:
                mask[caller] = new_m
                queue.append(caller)

    # Allow renaming `flex_nx_0_<rva>` even when called internally (`@sym`),
    # skipping any name that ever appears without an `@` or `@"` LLVM symbol prefix.
    unsafe_nx: set[str] = set()
    for um in re.finditer(r'(?<!@)(?<!@")flex_nx_0_[0-9a-f]+(?![A-Za-z0-9_])', text):
        unsafe_nx.add(um.group(0))

    renames: dict[str, str] = {}
    n_nm = 0
    n_ns = 0
    n_nr = 0
    candidates: list[tuple[str, str]] = []
    seen_cands: set[str] = set()
    for m in _DE_NX0_ALIAS_RE.finditer(text):
        aname = m.group(1)
        seen_cands.add(aname)
        candidates.append((aname, m.group(2) or m.group(3)))
    for fn_name in fn_body:
        if fn_name.startswith("flex_nx_0_") and fn_name not in seen_cands:
            seen_cands.add(fn_name)
            candidates.append((fn_name, fn_name))
    for aname, tgt in candidates:
        if aname in unsafe_nx:
            continue
        rtgt = _resolve_alias(tgt)
        mk = mask.get(rtgt, 0x100)
        if mk == 0:
            renames[aname] = "flex_nm_" + aname[len("flex_nx_") :]
            n_nm += 1
        elif mk == 0x01:
            renames[aname] = "flex_ns_" + aname[len("flex_nx_") :]
            n_ns += 1
        elif (mk & ~0x0F) == 0:
            renames[aname] = "flex_nr_" + aname[len("flex_nx_") :]
            n_nr += 1
    if not renames:
        return text, {}, 0, 0, 0
    rep_re = re.compile(
        r'(@"?)(' + "|".join(re.escape(k) for k in sorted(renames, key=len, reverse=True)) + r")(?![A-Za-z0-9_])"
    )
    out = rep_re.sub(lambda rm: rm.group(1) + renames[rm.group(2)], text)
    return out, renames, n_nm, n_ns, n_nr


_PRIV_NV_ADD_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*add(?:\s+(?:nuw|nsw))*\s+i64\s+(%[\w.$-]+),\s+(-?\d+)\s*$")
_PRIV_NV_ORD_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*or\s+disjoint\s+i64\s+(%[\w.$-]+),\s+(\d+)\s*$")
_PRIV_NV_P2I_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*ptrtoint\s+ptr\s+(%[\w.$-]+)\s+to\s+i64\s*$")
_PRIV_NV_LKF_CALL_RE = re.compile(r"^\s*(%__lkf_r_[\w.$]+)\s*=\s*call\s+\{\s*i64,\s*ptr\s*\}\s+asm\s+sideeffect\s+\"call\s+flex_lkf_enter(?:_[a-z0-9_]+)?\"[^\n]*\(ptr\s+(?:nonnull\s+)?%arg_0,\s*ptr\s+(?:nonnull\s+)?(%__lkf_\d+),\s*i64\s+(\d+)\)")
_PRIV_NV_LKF_SP_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*extractvalue\s+\{\s*i64,\s*ptr\s*\}\s+(%__lkf_r_[\w.$]+),\s*1\b")
_PRIV_NV_I2P_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*inttoptr\s+i64\s+(%[\w.$-]+)\s+to\s+ptr\s*$")
_PRIV_NV_GEP_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*getelementptr(?:\s+inbounds)?(?:\s+(?:nuw|nusw))*\s+i8,\s+ptr\s+(%[\w.$-]+),\s+i64\s+(-?\d+)\s*$")
_PRIV_NV_LD_SP_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*load\s+i64,\s+ptr\s+%arg_0\b")
_PRIV_NV_LKF_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*extractvalue\s+\{\s*i64,\s*ptr\s*\}\s+%__lkf_r_[\w.$]+,\s*0\b")
_PRIV_NV_LKF_P_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*alloca\s+\[(\d+)\s+x\s+i8\]")
_PRIV_NV_VOL_LD_RE = re.compile(r"^(\s*%[\w.$-]+\s*=\s*load\s+)volatile\s+(([^\s,]+)[^\n]*?\bptr\s+(%[\w.$-]+)\b[^\n]*)$")
_PRIV_NV_VOL_ST_RE = re.compile(r"^(\s*store\s+)volatile\s+(([^\s,]+)[^\n]*?,\s+ptr\s+(%[\w.$-]+)\b[^\n]*)$")
_PRIV_NV_LBL_RE = re.compile(r'^([A-Za-z0-9_.$"]+):(?:\s*;.*)?$')


_SEH_DEDUP_FN_RE = re.compile(r"^(define [^\n]*?\{[ \t]*\n)(.*?)(^\})", re.MULTILINE | re.DOTALL)
_SEH_DEDUP_LBL_RE = re.compile(r'^("?[\w.$-]+"?):(?:\s*;.*)?$')
_SEH_DEDUP_CS_RE = re.compile(r"^(%\S+)\s*=\s*catchswitch within none \[label %([^\s\]]+)\] unwind to caller$")
_SEH_DEDUP_CP_RE = re.compile(r"^(%\S+)\s*=\s*catchpad within (\S+) \[(.*)\]$")
_SEH_DEDUP_EC_RE = re.compile(r"^(%\S+)\s*=\s*call i32 @llvm\.eh\.exceptioncode\(token (\S+)\)$")
_SEH_DEDUP_CR_RE = re.compile(r"^catchret from (\S+) to label %(\S+)$")
_SEH_DEDUP_PHI_LINE_RE = re.compile(r"^(\s*%\S+\s*=\s*phi\s+.+?\s+)(\[.+)$")
_SEH_DEDUP_PHI_ARM_RE = re.compile(r"\[\s*([^,\]]+?)\s*,\s*%([^\s\]]+)\s*\]")


def _dedup_identical_seh_catchpads_ir(text: str) -> tuple[str, int, int]:
    """Post-`opt` pass: merge identical Win64 SEH `catchswitch`/`catchpad`/`catchret`
    handler pairs within each function when they share the exact same `(filter, target,
    has_exceptioncode)` AND identical incoming PHI values in `%target` (with the pad's
    own `llvm.eh.exceptioncode` normalized).

    Unlike `seh_switch_shared`, this introduces zero continuation `switch` blocks so
    LLVM `WinEHPrepare` cannot clone continuations. Returns `(new_text, n_fns, n_merged)`.
    """
    if "catchswitch within none" not in text:
        return text, 0, 0
    n_fns = 0
    n_merged = 0

    def _strip_comment(ln: str) -> str:
        # Preserve quoted strings; LLVM IR comments start at an unquoted ';'.
        in_q = False
        for i, ch in enumerate(ln):
            if ch == '"':
                in_q = not in_q
            elif ch == ";" and not in_q:
                return ln[:i]
        return ln

    def _proc_fn(m: re.Match[str]) -> str:
        nonlocal n_fns, n_merged
        hdr, body, end_b = m.group(1), m.group(2), m.group(3)
        if "catchswitch within none" not in body:
            return m.group(0)
        lines = body.splitlines()
        blocks: list[tuple[str, list[str]]] = []
        cur_lbl: str | None = None
        cur_lines: list[str] = []
        for ln in lines:
            lm = _SEH_DEDUP_LBL_RE.match(ln)
            if lm is not None:
                if cur_lbl is not None:
                    blocks.append((cur_lbl, cur_lines))
                cur_lbl = lm.group(1)
                cur_lines = [ln]
            else:
                if cur_lbl is None:
                    cur_lbl = "__hdr__"
                    cur_lines = [ln]
                else:
                    cur_lines.append(ln)
        if cur_lbl is not None:
            blocks.append((cur_lbl, cur_lines))
        bmap: dict[str, list[str]] = {lbl: bl for lbl, bl in blocks}

        # Pre-strip comments once for exact reference safety checks.
        body_nc = "\n".join(_strip_comment(ln) for ln in lines)

        # Match pure catchswitch -> catchpad -> [exceptioncode] -> catchret pairs.
        catch_info: dict[str, tuple[str, str, str, str | None]] = {}
        for lbl, bl in blocks:
            code = [_strip_comment(x).strip() for x in bl[1:] if _strip_comment(x).strip()]
            if len(code) != 1:
                continue
            cm = _SEH_DEDUP_CS_RE.match(code[0])
            if cm is None:
                continue
            cs_var, catch_lbl = cm.group(1), cm.group(2)
            cbl = bmap.get(catch_lbl)
            if cbl is None:
                continue
            ccode = [_strip_comment(x).strip() for x in cbl[1:] if _strip_comment(x).strip()]
            if len(ccode) == 3:
                m1 = _SEH_DEDUP_CP_RE.match(ccode[0])
                m2 = _SEH_DEDUP_EC_RE.match(ccode[1])
                m3 = _SEH_DEDUP_CR_RE.match(ccode[2])
                if not (m1 and m2 and m3 and m1.group(2) == cs_var and m2.group(2) == m1.group(1) and m3.group(1) == m1.group(1)):
                    continue
                flt, tgt, ec_var = m1.group(3).strip(), m3.group(2), m2.group(1)
            elif len(ccode) == 2:
                m1 = _SEH_DEDUP_CP_RE.match(ccode[0])
                m3 = _SEH_DEDUP_CR_RE.match(ccode[1])
                if not (m1 and m3 and m1.group(2) == cs_var and m3.group(1) == m1.group(1)):
                    continue
                flt, tgt, ec_var = m1.group(3).strip(), m3.group(2), None
            else:
                continue
            if tgt not in bmap:
                continue
            catch_info[lbl] = (catch_lbl, flt, tgt, ec_var)

        groups: dict[tuple[str, str, bool], list[str]] = {}
        for d, (_c, flt, tgt, ec_var) in catch_info.items():
            groups.setdefault((flt, tgt, ec_var is not None), []).append(d)

        remove_lbls: set[str] = set()
        remap_disp: dict[str, str] = {}
        remap_catch: dict[str, str] = {}
        remap_ec: dict[str, str] = {}
        for (_flt, tgt, _has_ec), d_list in groups.items():
            if len(d_list) < 2:
                continue
            tbl = bmap[tgt]
            phi_lines: list[str] = []
            phi_ok = True
            for raw_ln in tbl[1:]:
                nc_ln = _strip_comment(raw_ln)
                if " = phi " in nc_ln:
                    pm = _SEH_DEDUP_PHI_LINE_RE.match(nc_ln)
                    if pm is None:
                        phi_ok = False
                        break
                    arms_raw = _SEH_DEDUP_PHI_ARM_RE.findall(pm.group(2))
                    if len(arms_raw) != pm.group(2).count("[") or pm.group(2).count("[") != pm.group(2).count("]"):
                        phi_ok = False
                        break
                    phi_lines.append(nc_ln)
            if not phi_ok:
                continue
            phi_blob = "\n".join(phi_lines)
            sig_to_canon: dict[tuple[str, ...], tuple[str, str, str | None]] = {}
            for d in d_list:
                c, _flt_i, _tgt_i, ec_var = catch_info[d]
                # Ensure `d` is referenced exclusively via `unwind label %d`.
                d_pat = re.compile(rf"%{re.escape(d)}(?![\w.$-])")
                d_uw_pat = re.compile(rf"\bunwind label %{re.escape(d)}(?![\w.$-])")
                if len(d_pat.findall(body_nc)) != len(d_uw_pat.findall(body_nc)):
                    continue
                # Ensure `c` is referenced only in its catchswitch + target PHIs.
                c_pat = re.compile(rf"%{re.escape(c)}(?![\w.$-])")
                c_phi_hits = len(c_pat.findall(phi_blob))
                if len(c_pat.findall(body_nc)) != 1 + c_phi_hits:
                    continue
                # Ensure `ec_var` (if present) is used only in its own def + target PHIs.
                if ec_var is not None:
                    ec_pat = re.compile(rf"{re.escape(ec_var)}(?![\w.$-])")
                    if len(ec_pat.findall(body_nc)) != 1 + len(ec_pat.findall(phi_blob)):
                        continue
                vals: list[str] = []
                dup_arm = False
                for pl in phi_lines:
                    pm = _SEH_DEDUP_PHI_LINE_RE.match(pl)
                    assert pm is not None
                    matched = [v for v, pred in _SEH_DEDUP_PHI_ARM_RE.findall(pm.group(2)) if pred == c]
                    if len(matched) != 1:
                        dup_arm = True
                        break
                    v0 = matched[0].strip()
                    vals.append("<EC>" if (ec_var is not None and v0 == ec_var) else v0)
                if dup_arm:
                    continue
                sig = tuple(vals)
                if sig not in sig_to_canon:
                    sig_to_canon[sig] = (d, c, ec_var)
                else:
                    cd, cc, cec = sig_to_canon[sig]
                    remap_disp[d] = cd
                    remap_catch[c] = cc
                    if ec_var is not None and cec is not None:
                        remap_ec[ec_var] = cec
                    remove_lbls.add(d)
                    remove_lbls.add(c)

        if not remove_lbls:
            return m.group(0)

        out_l: list[str] = []
        for lbl, bl in blocks:
            if lbl in remove_lbls:
                continue
            for ln in bl:
                if "unwind label %" in ln:
                    ln = re.sub(
                        r"(unwind label %)([^\s,]+)",
                        lambda um: um.group(1) + remap_disp.get(um.group(2), um.group(2)),
                        ln,
                    )
                if " = phi " in ln:
                    pm = _SEH_DEDUP_PHI_LINE_RE.match(_strip_comment(ln))
                    if pm is not None:
                        arms = _SEH_DEDUP_PHI_ARM_RE.findall(pm.group(2))
                        seen_pred: set[str] = set()
                        new_arms: list[str] = []
                        changed = False
                        touched_preds: set[str] = {remap_catch[p] for _v, p in arms if p in remap_catch}
                        if touched_preds:
                            for val, pred in arms:
                                if pred in remap_catch:
                                    val = remap_ec.get(val, val)
                                    pred = remap_catch[pred]
                                    changed = True
                                if pred in touched_preds:
                                    if pred in seen_pred:
                                        changed = True
                                        continue
                                    seen_pred.add(pred)
                                new_arms.append(f"[ {val}, %{pred} ]")
                        if changed:
                            ln = pm.group(1) + ", ".join(new_arms)
                out_l.append(ln)
        n_fns += 1
        n_merged += len(remove_lbls) // 2
        return hdr + "\n".join(out_l) + "\n" + end_b

    return _SEH_DEDUP_FN_RE.sub(_proc_fn, text), n_fns, n_merged


_DEDUP_CS_ALLOCA_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*alloca\s+\{\s*ptr,\s*i64\s*\},\s*align\s+8\s*$")
_DEDUP_CS_ST_PTR_RE = re.compile(r"^\s*store\s+ptr\s+(%[\w.$-]+),\s*ptr\s+(%[\w.$-]+)(?:,\s*align\s+\d+)?\s*$")
_DEDUP_CS_GEP_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*getelementptr(?:\s+\w+)*\s+i8,\s*ptr\s+(%[\w.$-]+),\s*i64\s+8\s*$")
_DEDUP_CS_ST_LEN_RE = re.compile(r"^\s*store\s+i64\s+(\d+),\s*ptr\s+(%[\w.$-]+)(?:,\s*align\s+\d+)?\s*$")


def _dedup_chunk_slice_allocas_ir(text: str) -> tuple[str, int, int]:
    """Deduplicate identical `{ ptr, i64 }` fat-pointer allocas created per `__cN` chunk call
    in large state-machine functions (`0xa06df8`, `0x9329b0`, `0x9bb2e0`).

    Keeps the per-call-site `(base_ptr, const_len)` stores intact and reuses one canonical
    `{ ptr, i64 }` alloca per distinct `(base_ptr, const_len)` pair, saving ~1 KB of stack
    per chunked function without changing call-site semantics.
    Returns `(new_text, n_fns, n_removed)`.
    """
    if " = alloca { ptr, i64 }" not in text or "__c" not in text:
        return text, 0, 0
    lead_nl = not text.startswith("\n")
    chunks = ("\n" + text if lead_nl else text).split("\ndefine ")
    out_parts = [chunks[0]]
    n_fns = 0
    n_removed = 0
    for ch in chunks[1:]:
        if ch.count(" = alloca { ptr, i64 }") < 6 or "__c" not in ch:
            out_parts.append(ch)
            continue
        lines = ch.splitlines()
        cand: dict[str, int] = {}
        for i, ln in enumerate(lines):
            ma = _DEDUP_CS_ALLOCA_RE.match(ln)
            if ma is not None:
                cand[ma.group(1)] = i
        if len(cand) < 6:
            out_parts.append(ch)
            continue
        # Classify each candidate alloca strictly: one `store ptr %base`, one `gep +8` with one `store i64 LEN`,
        # and otherwise only passed directly as a `ptr %slot` arg to a `call` matching `__c\d+`.
        gep_to_slot: dict[str, str] = {}
        for ln in lines:
            mg = _DEDUP_CS_GEP_RE.match(ln)
            if mg is not None and mg.group(2) in cand:
                gep_to_slot[mg.group(1)] = mg.group(2)
        slot_base: dict[str, str] = {}
        slot_len: dict[str, str] = {}
        bad: set[str] = set()
        for i, ln in enumerate(lines):
            if "%" not in ln:
                continue
            toks = re.findall(r"%[\w.$-]+", ln)
            hit_s = [t for t in toks if t in cand]
            hit_g = [t for t in toks if t in gep_to_slot]
            if not hit_s and not hit_g:
                continue
            if i in cand.values():
                continue
            mp = _DEDUP_CS_ST_PTR_RE.match(ln)
            if mp is not None and mp.group(2) in cand and mp.group(1) not in cand:
                s = mp.group(2)
                if s in slot_base:
                    bad.add(s)
                slot_base[s] = mp.group(1)
                continue
            mg = _DEDUP_CS_GEP_RE.match(ln)
            if mg is not None and mg.group(2) in cand:
                continue
            ml = _DEDUP_CS_ST_LEN_RE.match(ln)
            if ml is not None and ml.group(2) in gep_to_slot:
                s = gep_to_slot[ml.group(2)]
                if s in slot_len:
                    bad.add(s)
                slot_len[s] = ml.group(1)
                continue
            if "call " in ln and "__c" in ln and not hit_g:
                # Only allow as call argument (each `ptr %slot` appears once per call).
                continue
            for s in hit_s:
                bad.add(s)
            for g in hit_g:
                bad.add(gep_to_slot[g])
        # Group valid slots by (base, const_len).
        canon: dict[tuple[str, str], str] = {}
        remap: dict[str, str] = {}
        drop_lines: set[int] = set()
        for s, idx in sorted(cand.items(), key=lambda kv: kv[1]):
            if s in bad or s not in slot_base or s not in slot_len:
                continue
            key = (slot_base[s], slot_len[s])
            if key not in canon:
                canon[key] = s
            else:
                remap[s] = canon[key]
                drop_lines.add(idx)
        if not remap:
            out_parts.append(ch)
            continue
        rep_re = re.compile(
            r"(" + "|".join(re.escape(k) for k in sorted(remap, key=len, reverse=True)) + r")(?![\w.$-])"
        )
        new_lines = [
            rep_re.sub(lambda rm: remap[rm.group(1)], ln)
            for i, ln in enumerate(lines)
            if i not in drop_lines
        ]
        n_fns += 1
        n_removed += len(drop_lines)
        out_parts.append("\n".join(new_lines))
    res = "\ndefine ".join(out_parts)
    return (res[1:] if lead_nl and res.startswith("\n") else res), n_fns, n_removed


_NV_ISEL_BB_RE = re.compile(r'^("[^"]+"|[A-Za-z0-9_.$-]+):')
_NV_ISEL_LBL_RE = re.compile(r'label %("[^"]+"|[A-Za-z0-9_.$-]+)')
_NV_ISEL_CALL_SYM_RE = re.compile(r'\b(?:call|invoke)\b[^@\n]*@(?:"([^"]+)"|([^\s(]+))\(')
_NV_ISEL_PURE_CALL_PFX = (
    "llvm.umin.", "llvm.umax.", "llvm.smin.", "llvm.smax.", "llvm.abs.",
    "llvm.bswap.", "llvm.ctpop.", "llvm.ctlz.", "llvm.cttz.",
    "llvm.fshl.", "llvm.fshr.", "llvm.bitreverse.", "llvm.sadd.", "llvm.uadd.",
    "llvm.ssub.", "llvm.usub.", "llvm.smul.", "llvm.umul.",
    "llvm.lifetime.", "llvm.dbg.", "llvm.assume", "llvm.expect.",
)


def _nv_line_is_real_mem_barrier(ln: str) -> bool:
    """True iff `ln` is a compiler memory barrier that prevents LLVM LICM/GVN from
    hoisting or CSEing an arbitrary non-volatile `inttoptr` load across it.
    """
    if "atomicrmw" in ln or "cmpxchg" in ln or "fence" in ln:
        return True
    if "asm sideeffect" in ln and "~{memory}" in ln:
        return True
    if "call " in ln or "invoke " in ln:
        if " asm " in ln:
            return "~{memory}" in ln
        cm = _NV_ISEL_CALL_SYM_RE.search(ln)
        if cm is None:
            return True
        sym = cm.group(1) or cm.group(2)
        if sym.startswith(_NV_ISEL_PURE_CALL_PFX):
            return False
        if " readonly" in ln or " readnone" in ln or " memory(none)" in ln or " memory(read)" in ln:
            return False
        return True
    return False


def _compute_seh_try_bbs(bbs: list[list[str]], bb_idx: dict[str, int]) -> list[bool]:
    """Conservative forward CFG taint marking every BB inside an active
    `llvm.seh.try.begin() .. llvm.seh.try.end()` scope, or containing `invoke`/EH pads.
    """
    n = len(bbs)
    in_try = [False] * n
    succs: list[list[int]] = [[] for _ in range(n)]
    has_begin = [False] * n
    has_end = [False] * n
    for bi, bls in enumerate(bbs):
        for ln in bls:
            if "@llvm.seh.try.begin()" in ln:
                has_begin[bi] = True
            if "@llvm.seh.try.end()" in ln:
                has_end[bi] = True
            if "invoke " in ln or "catchpad " in ln or "cleanuppad " in ln or "catchswitch " in ln:
                in_try[bi] = True
            if any(k in ln for k in ("br ", "switch ", "invoke ", "catchswitch ", "catchret ", "cleanupret ")):
                for tgt in _NV_ISEL_LBL_RE.findall(ln):
                    ti = bb_idx.get(tgt)
                    if ti is not None and ti not in succs[bi]:
                        succs[bi].append(ti)
    wl: list[int] = []
    for bi in range(n):
        if has_begin[bi]:
            joined = "\n".join(bbs[bi])
            for m_to in re.finditer(r"to label %(\"[^\"]+\"|[A-Za-z0-9_.$-]+)", joined):
                ti = bb_idx.get(m_to.group(1))
                if ti is not None and not in_try[ti]:
                    in_try[ti] = True
                    wl.append(ti)
    while wl:
        u = wl.pop()
        if has_end[u]:
            continue
        for v in succs[u]:
            if not in_try[v]:
                in_try[v] = True
                wl.append(v)
    return in_try


def _strip_non_seh_volatile_for_isel_ir(
    text: str,
    *,
    keep_all_loops: bool = False,
    allow_personality_non_try_bbs: bool = False,
) -> tuple[str, int, int, int]:
    """Drop `volatile` on `load`/`store` strictly for optimization/ISel folding
    while preserving full Win11 SMP/MMIO/SEH semantics.
    """
    if " volatile " not in text:
        return text, 0, 0, 0
    lead_nl = not text.startswith("\n")
    chunks = ("\n" + text if lead_nl else text).split("\ndefine ")
    out_parts = [chunks[0]]
    n_fns = n_ld = n_st = 0
    for ch in chunks[1:]:
        if " volatile " not in ch:
            out_parts.append(ch)
            continue
        lines = ch.splitlines()
        hdr = lines[0] if lines else ""
        if "@__pn_sehb_" in hdr or '@"__pn_sehb_' in hdr or "@__pn_seh_flt_" in hdr or '@"__pn_seh_flt_' in hdr:
            out_parts.append(ch)
            continue
        is_pers = "personality ptr @__C_specific_handler" in hdr
        if is_pers and not allow_personality_non_try_bbs:
            out_parts.append(ch)
            continue
        bbs: list[list[str]] = []
        bb_idx: dict[str, int] = {}
        pre: list[str] = []
        cur_bb: list[str] | None = None
        for ln in lines:
            bm = _NV_ISEL_BB_RE.match(ln)
            if bm is not None:
                bb_idx[bm.group(1)] = len(bbs)
                cur_bb = [ln]
                bbs.append(cur_bb)
            elif cur_bb is not None:
                cur_bb.append(ln)
            else:
                pre.append(ln)
        protect_bb = _compute_seh_try_bbs(bbs, bb_idx) if is_pers else [False] * len(bbs)
        for bi, bls in enumerate(bbs):
            for ln in bls:
                if "br " in ln or "switch " in ln:
                    for tgt in _NV_ISEL_LBL_RE.findall(ln):
                        ti = bb_idx.get(tgt)
                        if ti is not None and ti <= bi:
                            has_bar = False
                            if not keep_all_loops:
                                for k in range(ti, bi + 1):
                                    for bl in bbs[k]:
                                        if _nv_line_is_real_mem_barrier(bl):
                                            has_bar = True
                                            break
                                    if has_bar:
                                        break
                            if not has_bar:
                                for k in range(ti, bi + 1):
                                    protect_bb[k] = True
        fn_ld = fn_st = 0
        new_lines = list(pre)
        for bi, bls in enumerate(bbs):
            if protect_bb[bi]:
                new_lines.extend(bls)
                continue
            for ln in bls:
                if " = load volatile " in ln:
                    new_lines.append(ln.replace(" = load volatile ", " = load ", 1))
                    fn_ld += 1
                elif ln.lstrip().startswith("store volatile "):
                    new_lines.append(ln.replace("store volatile ", "store ", 1))
                    fn_st += 1
                else:
                    new_lines.append(ln)
        if fn_ld or fn_st:
            n_fns += 1
            n_ld += fn_ld
            n_st += fn_st
            out_parts.append("\n".join(new_lines))
        else:
            out_parts.append(ch)
    res = "\ndefine ".join(out_parts)
    return (res[1:] if lead_nl and res.startswith("\n") else res), n_fns, n_ld, n_st


def _strip_private_frame_volatile_ir(text: str) -> tuple[str, int, int, int]:
    """Drop `volatile` only on loads/stores strictly inside a function's own private stack frame.

    Matches `inttoptr(entry_sp + offset)` with `offset < 0`, in-bounds `%__lkf_*` alloca GEPs,
    and (outside SEH functions and barrier-free self-loops) in-bounds `inttoptr(ptrtoint(%__lkf_*) + off)`.
    Private stack slots are never MMIO; LLVM's non-volatile memory model still preserves every
    store/load across calls, atomics, fences, and remaining volatile operations when an address escapes.
    Returns `(new_text, n_fns, n_loads, n_stores)`.
    """
    if " volatile " not in text:
        return text, 0, 0, 0
    lead_nl = not text.startswith("\n")
    chunks = ("\n" + text if lead_nl else text).split("\ndefine ")
    out_parts = [chunks[0]]
    n_fns = n_ld = n_st = 0
    for ch in chunks[1:]:
        if " volatile " not in ch:
            out_parts.append(ch)
            continue
        lines = ch.splitlines()
        is_seh = bool(lines and "personality ptr @__C_specific_handler" in lines[0])
        sp_off: dict[str, int] = {}
        lkf_ptr: dict[str, tuple[str, int, int]] = {}
        lkf_r_info: dict[str, tuple[str, int, int]] = {}
        lkf_i_off: dict[str, tuple[str, int, int]] = {}
        for ln in lines:
            m = _PRIV_NV_LD_SP_RE.match(ln)
            if m is not None:
                sp_off[m.group(1)] = 0
                continue
            m = _PRIV_NV_LKF_RE.match(ln)
            if m is not None:
                sp_off[m.group(1)] = 0
                continue
            m = _PRIV_NV_LKF_P_RE.match(ln)
            if m is not None and m.group(1).startswith("%__lkf_"):
                lkf_ptr[m.group(1)] = (m.group(1), 0, int(m.group(2)))
                continue
            if not is_seh:
                mc = _PRIV_NV_LKF_CALL_RE.match(ln)
                if mc is not None and mc.group(2) in lkf_ptr:
                    b, _, sz = lkf_ptr[mc.group(2)]
                    lkf_r_info[mc.group(1)] = (b, int(mc.group(3)), sz)
                    continue
                ms = _PRIV_NV_LKF_SP_RE.match(ln)
                if ms is not None and ms.group(2) in lkf_r_info:
                    lkf_ptr[ms.group(1)] = lkf_r_info[ms.group(2)]
                    continue
            m = _PRIV_NV_ADD_RE.match(ln)
            if m is not None and m.group(2) in sp_off:
                sp_off[m.group(1)] = sp_off[m.group(2)] + int(m.group(3))
        if not is_seh and lkf_ptr:
            for ln in lines:
                mp = _PRIV_NV_P2I_RE.match(ln)
                if mp is not None and mp.group(2) in lkf_ptr:
                    b, o, sz = lkf_ptr[mp.group(2)]
                    lkf_i_off[mp.group(1)] = (b, o, sz)
            if lkf_i_off:
                changed = True
                iters = 0
                while changed and iters < 6:
                    changed = False
                    iters += 1
                    for ln in lines:
                        ma = _PRIV_NV_ADD_RE.match(ln)
                        if ma is not None and ma.group(2) in lkf_i_off and ma.group(1) not in lkf_i_off:
                            b, o, sz = lkf_i_off[ma.group(2)]
                            lkf_i_off[ma.group(1)] = (b, o + int(ma.group(3)), sz)
                            changed = True
                            continue
                        mo = _PRIV_NV_ORD_RE.match(ln)
                        if mo is not None and mo.group(2) in lkf_i_off and mo.group(1) not in lkf_i_off:
                            b, o, sz = lkf_i_off[mo.group(2)]
                            imm = int(mo.group(3))
                            if o >= 0 and (o & imm) == 0:
                                lkf_i_off[mo.group(1)] = (b, o + imm, sz)
                                changed = True
        priv_ptrs: set[str] = {p for p, (_, o, sz) in lkf_ptr.items() if 0 <= o < sz}
        priv_lkf_ptr: dict[str, tuple[str, int, int]] = {}
        for ln in lines:
            m = _PRIV_NV_I2P_RE.match(ln)
            if m is not None:
                src_i = m.group(2)
                if src_i in sp_off and sp_off[src_i] < 0:
                    priv_ptrs.add(m.group(1))
                elif not is_seh and src_i in lkf_i_off:
                    b, o, sz = lkf_i_off[src_i]
                    if 0 <= o < sz:
                        priv_lkf_ptr[m.group(1)] = (b, o, sz)
                continue
            m = _PRIV_NV_GEP_RE.match(ln)
            if m is not None and m.group(2) in lkf_ptr:
                b, o, sz = lkf_ptr[m.group(2)]
                no = o + int(m.group(3))
                lkf_ptr[m.group(1)] = (b, no, sz)
                if 0 <= no < sz:
                    priv_ptrs.add(m.group(1))
        # Defensive guard: never strip volatile on a pointer loaded inside a barrier-free self-loop.
        spin_ptrs: set[str] = set()
        if priv_lkf_ptr:
            cur_lbl: str | None = None
            bb_lines: list[str] = []

            def _flush_bb(lbl: str | None, bls: list[str]) -> None:
                if not lbl or not bls:
                    return
                if not any(f"label %{lbl}" in bl and bl.lstrip().startswith("br ") for bl in bls):
                    return
                if any(
                    k in bl
                    for bl in bls
                    for k in (" call ", " invoke ", "atomicrmw ", "cmpxchg ", "fence ")
                ):
                    return
                for bl in bls:
                    if "load volatile " in bl:
                        ml = _PRIV_NV_VOL_LD_RE.match(bl)
                        if ml is not None and ml.group(4) in priv_lkf_ptr:
                            spin_ptrs.add(ml.group(4))

            for ln in lines[1:]:
                mlbl = _PRIV_NV_LBL_RE.match(ln)
                if mlbl is not None:
                    _flush_bb(cur_lbl, bb_lines)
                    cur_lbl = mlbl.group(1)
                    bb_lines = []
                elif cur_lbl is not None:
                    bb_lines.append(ln)
            _flush_bb(cur_lbl, bb_lines)
        if priv_ptrs or priv_lkf_ptr:
            fn_hit = False
            for i, ln in enumerate(lines):
                if " volatile " not in ln:
                    continue
                m = _PRIV_NV_VOL_LD_RE.match(ln)
                if m is not None:
                    ty, ptr = m.group(3), m.group(4)
                    if ptr in priv_ptrs:
                        lines[i] = m.group(1) + m.group(2)
                        n_ld += 1
                        fn_hit = True
                        continue
                    info = priv_lkf_ptr.get(ptr)
                    if info is not None and ptr not in spin_ptrs:
                        bw = _ir_scalar_bytes(ty)
                        if bw > 0 and info[1] + bw <= info[2]:
                            lines[i] = m.group(1) + m.group(2)
                            n_ld += 1
                            fn_hit = True
                            continue
                m = _PRIV_NV_VOL_ST_RE.match(ln)
                if m is not None:
                    ty, ptr = m.group(3), m.group(4)
                    if ptr in priv_ptrs:
                        lines[i] = m.group(1) + m.group(2)
                        n_st += 1
                        fn_hit = True
                        continue
                    info = priv_lkf_ptr.get(ptr)
                    if info is not None and ptr not in spin_ptrs:
                        bw = _ir_scalar_bytes(ty)
                        if bw > 0 and info[1] + bw <= info[2]:
                            lines[i] = m.group(1) + m.group(2)
                            n_st += 1
                            fn_hit = True
                            continue
            if fn_hit:
                n_fns += 1
        out_parts.append("\n".join(lines))
    res = "\ndefine ".join(out_parts)
    return (res[1:] if lead_nl and res.startswith("\n") else res), n_fns, n_ld, n_st


def _scrub_zero_p0_calls_ir(text: str) -> tuple[str, int, int]:
    """Replace param-0 pointer args with `ptr undef` at direct call sites targeting functions
    that never reference their first `ptr` parameter (stripping incompatible param-0 attributes
    on those definitions). Safe because every `no_mem` callee ignores `rdi` completely.
    Returns `(new_text, defs_stripped, calls_scrubbed)`.
    """
    zero_p0: set[str] = set()
    for fm in _DE_FN_DEF_HDR_RE.finditer(text):
        name = fm.group(1) or fm.group(2)
        parsed = _extract_balanced_params(text, fm.end())
        if parsed is None:
            continue
        params, bs = parsed
        end = text.find("\n}", bs)
        if end < 0:
            continue
        p0_m = re.match(r"^ptr(?:\s+[^,]+?)?\s+(%[\w.$-]+)\s*(?:,|$)", params.strip())
        if p0_m is None:
            continue
        p0 = p0_m.group(1)
        body = text[bs:end]
        if p0 not in body or not re.search(re.escape(p0) + r"(?![A-Za-z0-9_.$-])", body):
            zero_p0.add(name)
    if not zero_p0:
        return text, 0, 0
    alias_tgt: dict[str, str] = {}
    for am in _DE_ANY_ALIAS_RE.finditer(text):
        alias_tgt[am.group(1) or am.group(2)] = am.group(3) or am.group(4)

    def _res(s: str) -> str:
        seen: set[str] = set()
        while s in alias_tgt and s not in seen:
            seen.add(s)
            s = alias_tgt[s]
        return s

    zero_syms: set[str] = set(zero_p0)
    for src in alias_tgt:
        if _res(src) in zero_p0:
            zero_syms.add(src)
    bad_attr_re = re.compile(
        r"\b(?:noundef|nonnull|dereferenceable(?:_or_null)?\(\d+\)|align\s+\d+|noalias|readonly|writeonly|nocapture|captures\([^)]*\))\s+"
    )
    n_def = 0
    n_call = 0
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if ln.startswith("define "):
            fm = _DE_FN_DEF_HDR_RE.match(ln)
            if fm is not None and (fm.group(1) or fm.group(2)) in zero_p0:
                lp = fm.end()
                pm = re.match(r"(ptr\s+)((?:[^,%]+\s+)*)(%[\w.$-]+)(\s*(?:,|\)))", ln[lp:])
                if pm is not None:
                    attrs = bad_attr_re.sub("", pm.group(2))
                    lines[i] = ln[:lp] + pm.group(1) + attrs + pm.group(3) + pm.group(4) + ln[lp + pm.end() :]
                    n_def += 1
        elif ("call " in ln or "invoke " in ln) and " asm " not in ln:
            cm = _DE_DIRECT_CALL_HDR_RE.match(ln)
            if cm is not None and (cm.group(2) or cm.group(3)) in zero_syms:
                cp = _split_top_level_call_parens(ln, cm.end())
                if cp is not None:
                    args_l, tr = cp
                    if args_l:
                        a0 = args_l[0]
                        a0s = a0.strip()
                        if (
                            a0s.startswith("ptr ")
                            and not a0s.endswith(" undef")
                            and not a0s.endswith(" null")
                            and "sret(" not in a0s
                            and "byval(" not in a0s
                        ):
                            lead = a0[: len(a0) - len(a0.lstrip())]
                            args_l[0] = f"{lead}ptr undef"
                            lines[i] = ln[: cm.end()] + ",".join(args_l) + ")" + tr
                            n_call += 1
    if not n_def and not n_call:
        return text, 0, 0
    return "\n".join(lines) + "\n", n_def, n_call


def _scrub_zero_p0_calls_fixpoint_ir(text: str, *, max_rounds: int = 12) -> tuple[str, int, int]:
    """Fixed-point wrapper over `_scrub_zero_p0_calls_ir` (with `invoke` support):
    scrubbing `ptr %arg_0 -> ptr undef` on exported/protected zero-p0 callees
    transitively makes pure pass-through callers zero-p0 too.
    """
    cur = text
    tot_def = tot_call = 0
    for _ in range(max_rounds):
        nxt, nd, nc = _scrub_zero_p0_calls_ir(cur)
        tot_def += nd
        tot_call += nc
        cur = nxt
        if nc == 0:
            break
    return cur, tot_def, tot_call


def _convert_internal_sysv_to_regcall_ir(text: str) -> tuple[str, int, int]:
    """Convert internal/direct-enter `x86_64_sysvcc` definitions (and direct call/invoke sites
    targeting them or their aliases) to `x86_regcallcc` on `x86_64-pc-windows-msvc`.

    Leaves all `declare`d runtime helpers, `win64cc` (`flex_nb_*`/`flex_nt_*`), and any
    address-taken or `sret`/`byval`/`va_arg`/`musttail` functions untouched in `x86_64_sysvcc`.
    Returns `(new_text, defs_rewritten, calls_rewritten)`.
    """
    ext_decls = {
        m.group(1).strip('"')
        for m in re.finditer(r'^declare [^\n]*?@("[^"]+"|[^\s(]+)\(', text, re.MULTILINE)
    }
    alias_tgt: dict[str, str] = {}
    for am in _DE_ANY_ALIAS_RE.finditer(text):
        alias_tgt[am.group(1) or am.group(2)] = am.group(3) or am.group(4)

    def _res(s: str) -> str:
        seen: set[str] = set()
        while s in alias_tgt and s not in seen:
            seen.add(s)
            s = alias_tgt[s]
        return s

    cand_defs: set[str] = set()
    for fm in _DE_FN_DEF_HDR_RE.finditer(text):
        name = fm.group(1) or fm.group(2)
        if "x86_64_sysvcc " not in fm.group(0):
            continue
        if name.startswith(("flex_nb_", "flex_nt_")) or name in ext_decls:
            continue
        parsed = _extract_balanced_params(text, fm.end())
        if parsed is None:
            continue
        params, bs = parsed
        end = text.find("\n}", bs)
        if end < 0:
            continue
        body = text[bs:end]
        if "sret(" in params or "byval(" in params or "musttail" in body or "va_arg" in body:
            continue
        cand_defs.add(name)
    if not cand_defs:
        return text, 0, 0

    cand_aliases = {src for src in alias_tgt if _res(src) in cand_defs}
    cand_all = cand_defs | cand_aliases

    # Exclude any symbol used in a non-call position (other than its `define` or `alias` LHS/RHS).
    bad_syms: set[str] = set()
    tok_re = re.compile(r'@(?:"([^"]+)"|([A-Za-z0-9_.$]+))')
    for ln in text.splitlines():
        if "@" not in ln:
            continue
        st = ln.lstrip()
        if st.startswith(("define ", "declare ")):
            continue
        if " = " in st and " alias " in st:
            continue
        for tm in tok_re.finditer(ln):
            sym = tm.group(1) or tm.group(2)
            if sym in cand_all:
                ep = tm.end()
                if ep >= len(ln) or ln[ep] != "(":
                    bad_syms.add(sym)
                    bad_syms.add(_res(sym))
    rc_defs = cand_defs - bad_syms
    if not rc_defs:
        return text, 0, 0
    rc_aliases = {src for src in cand_aliases if src not in bad_syms and _res(src) in rc_defs}
    rc_all = rc_defs | rc_aliases

    call_cc_re = re.compile(
        r'^(\s*(?:%[\w.$-]+ = )?(?:tail |musttail |notail )?(?:call|invoke) [^\n]*?)\bx86_64_sysvcc ([^\n]*?@(?:"([^"]+)"|([^\s(]+))\()'
    )
    n_defs = 0
    n_calls = 0
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if ln.startswith("define ") and "x86_64_sysvcc " in ln:
            fm = _DE_FN_DEF_HDR_RE.match(ln)
            if fm is not None and (fm.group(1) or fm.group(2)) in rc_defs:
                lines[i] = ln.replace("x86_64_sysvcc ", "x86_regcallcc ", 1)
                n_defs += 1
        elif "x86_64_sysvcc " in ln and ("call " in ln or "invoke " in ln) and " asm " not in ln:
            cm = call_cc_re.match(ln)
            if cm is not None:
                tgt = cm.group(3) or cm.group(4)
                if tgt in rc_all:
                    lines[i] = f"{cm.group(1)}x86_regcallcc {ln[cm.end(1) + len('x86_64_sysvcc '):]}"
                    n_calls += 1
    if not n_defs and not n_calls:
        return text, 0, 0
    return "\n".join(lines) + "\n", n_defs, n_calls


def _promote_lkf_slots_ir(
    text: str,
    lkf_preserves_arg0: frozenset[str] | set[str] = frozenset(),
) -> tuple[str, int, int]:
    """Promote provably non-escaping inline `%__lkf_N` stack slots from `inttoptr` volatile
    loads/stores to non-volatile `getelementptr inbounds i8, ptr %__lkf_N, i64 off`.

    Soundness: requires zero `flex_lkf_enter`/`musttail`/inline-asm in the function, every
    `call`/`invoke` touching `%arg_0` (non-`llvm.*`) in `lkf_preserves_arg0`, no other stores
    to `%arg_0`, no escaping uses of `%__lkf_N` or derived `i64` offsets, and every access
    strictly within `[0, alloc_sz)`. Lets LLVM SROA/mem2reg/DSE collapse dead holes to regs.
    """
    if "%__lkf_" not in text or "ptrtoint ptr %__lkf_" not in text:
        return text, 0, 0
    lkf_ok = {s.strip('"') for s in lkf_preserves_arg0}
    n_fns = 0
    n_ops = 0

    def _proc_fn(m: re.Match[str]) -> str:
        nonlocal n_fns, n_ops
        hdr, body, end_b = m.group(1), m.group(2), m.group(3)
        if "%__lkf_" not in body or "ptrtoint ptr %__lkf_" not in body:
            return m.group(0)
        if "flex_lkf_enter" in body or "musttail" in body:
            return m.group(0)
        lines = body.splitlines()
        allocas: list[tuple[str, int, int]] = []
        ptis: list[tuple[str, str, int]] = []
        for idx, ln in enumerate(lines):
            if "%__lkf_" not in ln:
                continue
            am = _LKFP_ALLOCA_RE.match(ln)
            if am is not None:
                allocas.append((am.group(1), int(am.group(2)), idx))
                continue
            pm = _LKFP_PTI_RE.match(ln)
            if pm is not None:
                ptis.append((pm.group(1), pm.group(2), idx))
        if len(allocas) != 1 or len(ptis) != 1:
            return m.group(0)
        lkf, sz, a_idx = allocas[0]
        base, pti_src, p_idx = ptis[0]
        if pti_src != lkf:
            return m.group(0)
        nsp_tok: str | None = None
        orig_tok: str | None = None
        lkf_gep_idxs: set[int] = set()
        for idx, ln in enumerate(lines):
            if lkf in _LKFP_TOK_RE.findall(ln) and idx not in (a_idx, p_idx):
                if "llvm.lifetime." in ln:
                    continue
                mg = _LKFP_GEP_PTR_RE.match(ln)
                if mg is not None and mg.group(2) == lkf:
                    lkf_gep_idxs.add(idx)
                    continue
                ml0 = _LKFP_LD_V_RE.match(ln)
                if ml0 is not None and ml0.group(3) == lkf:
                    continue
                ms0 = _LKFP_ST_V_RE.match(ln)
                if ms0 is not None and ms0.group(4) == lkf and lkf not in _LKFP_TOK_RE.findall(ms0.group(3)):
                    continue
                return m.group(0)
            if nsp_tok is None:
                ma = _LKFP_ARITH_RE.match(ln)
                if ma is not None and ma.group(1).startswith("%__lkf_nsp_") and ma.group(3) == base:
                    nsp_tok = ma.group(1)
            if orig_tok is None and "%__lkf_orig_" in ln and " = load i64, ptr %arg_0" in ln:
                orig_tok = ln.split("=", 1)[0].strip()
        # Check `%arg_0` stores and calls (any inline `asm` referencing `%arg_0` bails).
        for ln in lines:
            if "%arg_0" not in ln:
                continue
            gm = _LKFP_GEP_ARG0_RE.match(ln)
            if gm is not None and int(gm.group(1)) >= 8:
                continue
            if "store " in ln and "ptr %arg_0" in ln:
                sm = _LKFP_ST_ARG0_RE.match(ln)
                if sm is None:
                    return m.group(0)
                sv = sm.group(1)
                if sv not in (nsp_tok, orig_tok):
                    return m.group(0)
            elif "call " in ln or "invoke " in ln:
                if "%arg_0" not in _LKFP_TOK_RE.findall(ln):
                    continue
                if " asm " in ln:
                    return m.group(0)
                cm = _LKFP_CALL_TGT_RE.search(ln)
                if cm is None:
                    return m.group(0)
                tgt = cm.group(1).strip('"')
                if tgt.startswith("llvm."):
                    continue
                if (
                    tgt not in lkf_ok
                    and not tgt.startswith(("flex_sp0_b_", "flex_sp0m_b_", "nb_fast_", "nb_sysv_"))
                    and tgt not in ("flex_icall_rax_sp0", "flex_memset_6c3a40", "flex_memset_6c3a40_nomem")
                ):
                    return m.group(0)
                # Ensure `%arg_0` is passed only as the first argument (`ptr ... %arg_0`).
                arg_str = ln[cm.end():]
                paren_end = arg_str.find(")")
                if paren_end >= 0:
                    arg_parts = _split_llvm_call_args(arg_str[:paren_end])
                    if any("%arg_0" in _LKFP_TOK_RE.findall(ap) for ap in arg_parts[1:]):
                        return m.group(0)
            elif " = load i64, ptr %arg_0" in ln:
                continue
            else:
                return m.group(0)
        # Fixed-point constant offsets from `base`.
        ints: dict[str, int] = {base: 0}
        arith_idxs: set[int] = set()
        for _ in range(8):
            ch = False
            for idx, ln in enumerate(lines):
                if idx in arith_idxs:
                    continue
                ma = _LKFP_ARITH_RE.match(ln)
                if ma is None:
                    continue
                dst, op, src, imm = ma.group(1), ma.group(2), ma.group(3), int(ma.group(4))
                if src not in ints:
                    continue
                if op == "add":
                    val = ints[src] + imm
                elif op == "sub":
                    val = ints[src] - imm
                else:
                    if ints[src] < 0 or imm < 0 or (ints[src] & imm) != 0:
                        return m.group(0)
                    val = ints[src] | imm
                if dst in ints and ints[dst] != val:
                    return m.group(0)
                ints[dst] = val
                arith_idxs.add(idx)
                ch = True
            if not ch:
                break
        ptrs: dict[str, int] = {}
        itp_idxs: dict[int, tuple[str, str, int]] = {}
        gep_idxs: set[int] = set()
        for idx, ln in enumerate(lines):
            mp = _LKFP_ITP_RE.match(ln)
            if mp is not None and mp.group(3) in ints:
                off = ints[mp.group(3)]
                if off < 0 or off >= sz:
                    return m.group(0)
                ptrs[mp.group(2)] = off
                itp_idxs[idx] = (mp.group(1), mp.group(2), off)
        if not itp_idxs:
            return m.group(0)
        for _ in range(8):
            ch_g = False
            for idx, ln in enumerate(lines):
                if idx in gep_idxs:
                    continue
                mg = _LKFP_GEP_PTR_RE.match(ln)
                if mg is None:
                    continue
                dst_p, src_p, imm_g = mg.group(1), mg.group(2), int(mg.group(3))
                if src_p == lkf:
                    base_g = 0
                elif src_p in ptrs:
                    base_g = ptrs[src_p]
                else:
                    continue
                off_g = base_g + imm_g
                if off_g < 0 or off_g >= sz:
                    return m.group(0)
                if dst_p in ptrs and ptrs[dst_p] != off_g:
                    return m.group(0)
                ptrs[dst_p] = off_g
                gep_idxs.add(idx)
                ch_g = True
            if not ch_g:
                break
        # Strict escape verification across every line in the function body.
        rw_lines: dict[int, str] = {}
        for idx, ln in enumerate(lines):
            toks = set(_LKFP_TOK_RE.findall(ln))
            if not toks:
                continue
            hit_i = toks & ints.keys()
            hit_p = toks & ptrs.keys()
            if hit_i:
                if idx == p_idx or idx in arith_idxs or idx in itp_idxs:
                    pass
                else:
                    sm = _LKFP_ST_ARG0_RE.match(ln)
                    if sm is not None and sm.group(1) == nsp_tok and hit_i == {nsp_tok}:
                        pass
                    else:
                        return m.group(0)
            if hit_p:
                if idx in itp_idxs:
                    ind, pnm, off = itp_idxs[idx]
                    rw_lines[idx] = f"{ind}{pnm} = getelementptr inbounds i8, ptr {lkf}, i64 {off}"
                    continue
                if idx in gep_idxs:
                    continue
                ml = _LKFP_LD_V_RE.match(ln)
                if ml is not None and ml.group(3) in ptrs and len(hit_p) == 1:
                    bw = _ir_scalar_bytes(ml.group(2))
                    off = ptrs[ml.group(3)]
                    if bw <= 0 or off + bw > sz:
                        return m.group(0)
                    if " volatile " in ln:
                        rw_lines[idx] = f"{ml.group(1)}load {ml.group(2)}, ptr {ml.group(3)}{ml.group(4)}"
                    continue
                ms = _LKFP_ST_V_RE.match(ln)
                if ms is not None and ms.group(4) in ptrs and len(hit_p) == 1 and not hit_i:
                    bw = _ir_scalar_bytes(ms.group(2))
                    off = ptrs[ms.group(4)]
                    if bw <= 0 or off + bw > sz:
                        return m.group(0)
                    if ms.group(4) in _LKFP_TOK_RE.findall(ms.group(3)):
                        return m.group(0)
                    if " volatile " in ln:
                        rw_lines[idx] = f"{ms.group(1)}store {ms.group(2)} {ms.group(3)}, ptr {ms.group(4)}{ms.group(5)}"
                    continue
                return m.group(0)
        if not rw_lines:
            return m.group(0)
        for idx, new_ln in rw_lines.items():
            lines[idx] = new_ln
        n_fns += 1
        n_ops += len(rw_lines)
        return hdr + "\n".join(lines) + "\n" + end_b

    out = _LKFP_FN_RE.sub(_proc_fn, text)
    return out, n_fns, n_ops


_SYSV_DEF_RE = re.compile(
    r'^(define (?:dso_local )?(?:hidden |internal |available_externally )?(?:dso_local )?(?:(?:fastcc|win64cc) )?)(?:([^\n@]*?)@("[^"]+"|[\w.$]+)\()',
    re.MULTILINE,
)
_SYSV_CALL_RE = re.compile(
    r'(?m)^(\s*(?:%[\w.$-]+\s*=\s*)?(?:(?:tail|musttail)\s+)?(?:call|invoke)\s+)(?!x86_64_sysvcc\b)((?:fastcc|win64cc)\s+)?([^\n@]*?@("[^"]+"|[\w.$]+)\()'
)
_SYSV_DECL_RE = re.compile(
    r'(?m)^(declare\s+)(?!x86_64_sysvcc\b)((?:fastcc|win64cc)\s+)?([^\n@]*?@("[^"]+"|[\w.$]+)\()'
)
_SYSV_TRAP_CALL_RE = re.compile(
    r'(?m)^(\s*(?:tail\s+)?call\s+)(?:(?:fastcc|ccc)\s+)?void\s+@__blood_trap_integer_overflow\('
)
_SYSV_GS_CALL_RE = re.compile(
    r'(?m)^(\s*%[\w.$-]+\s*=\s*(?:tail\s+)?call\s+)(?:(?:fastcc|ccc)\s+)?i64\s+@hal_read_gs_base\('
)


def _convert_internal_fastcc_to_sysv(
    text: str,
    *,
    api_syms: frozenset[str] | set[str] = frozenset(),
    include_outlined: bool = False,
    include_win64: bool = True,
) -> tuple[str, int]:
    """Convert internal `blood$fear_out_fear_out.fear_*` (`fastcc`), internal simple
    `blood$fear_out_fear_out.f_*` (`win64cc`, when `include_win64=True`), optional
    `outlined_ir_func*` (`ccc`), `@__blood_trap_integer_overflow`, and `@hal_read_gs_base`
    calls to `x86_64_sysvcc` so callers drop 32 B of dead MS-x64 shadow space per frame.
    """
    api_clean = {s.strip('"') for s in api_syms}
    cand: set[str] = set()
    for m in _SYSV_DEF_RE.finditer(text):
        raw_hdr = m.group(1)
        sym = m.group(3).strip('"')
        if sym in api_clean:
            continue
        if sym.startswith("blood$fear_out_fear_out.fear_") and "fastcc " in raw_hdr:
            cand.add(sym)
        elif (
            include_win64
            and sym.startswith("blood$fear_out_fear_out.f_")
            and "internal " in raw_hdr
            and "win64cc " in raw_hdr
        ):
            pm = _extract_balanced_params(text, m.end())
            if pm is not None:
                pstr = pm[0]
                if not any(k in pstr for k in ("...", "byval", "sret", "inalloca", "float", "double", "<")) and pstr.count(",") < 6:
                    cand.add(sym)
        elif include_outlined and sym.startswith("outlined_ir_func"):
            if "x86_64_sysvcc" not in raw_hdr and "internal " in raw_hdr:
                cand.add(sym)
    # Exclude any symbol involved in `musttail`, `alias`, or non-call address-taking.
    bad: set[str] = set()
    if cand:
        # Check `musttail` inside candidate bodies or at call sites.
        for m in _LKFP_FN_RE.finditer(text):
            hdr, body = m.group(1), m.group(2)
            dm = _SYSV_DEF_RE.match(hdr)
            if dm is not None:
                dsym = dm.group(3).strip('"')
                if dsym in cand and ("musttail" in body or "va_arg" in body):
                    bad.add(dsym)
        for ln in text.splitlines():
            if "@" not in ln:
                continue
            if "musttail" in ln:
                for sm in re.findall(r'@("[^"]+"|[\w.$]+)', ln):
                    sc = sm.strip('"')
                    if sc in cand:
                        bad.add(sc)
            elif not ln.lstrip().startswith(("define ", "declare ")):
                for sm in re.finditer(r'@("[^"]+"|[\w.$]+)(?![\w.$])', ln):
                    sc = sm.group(1).strip('"')
                    if sc in cand:
                        end = sm.end()
                        if end >= len(ln) or ln[end] != "(":
                            bad.add(sc)
    syms = cand - bad
    n_rw = 0

    def _r_def(m: re.Match[str]) -> str:
        nonlocal n_rw
        sym = m.group(3).strip('"')
        if sym not in syms:
            return m.group(0)
        n_rw += 1
        pfx = m.group(1)
        if "fastcc " in pfx:
            pfx = pfx.replace("fastcc ", "x86_64_sysvcc ", 1)
        elif "win64cc " in pfx:
            pfx = pfx.replace("win64cc ", "x86_64_sysvcc ", 1)
        else:
            pfx = pfx + "x86_64_sysvcc "
        return f'{pfx}{m.group(2)}@{m.group(3)}('

    def _r_call(m: re.Match[str]) -> str:
        nonlocal n_rw
        sym = m.group(4).strip('"')
        if sym not in syms:
            return m.group(0)
        n_rw += 1
        return f"{m.group(1)}x86_64_sysvcc {m.group(3)}"

    def _r_decl(m: re.Match[str]) -> str:
        nonlocal n_rw
        sym = m.group(4).strip('"')
        if sym not in syms:
            return m.group(0)
        n_rw += 1
        return f"{m.group(1)}x86_64_sysvcc {m.group(3)}"

    out = text
    if syms:
        out = _SYSV_DEF_RE.sub(_r_def, out)
        out = _SYSV_CALL_RE.sub(_r_call, out)
        out = _SYSV_DECL_RE.sub(_r_decl, out)
    if "@__blood_trap_integer_overflow(" in out and "declare void @__blood_trap_integer_overflow(" in out:
        out, n_t = _SYSV_TRAP_CALL_RE.subn(r"\1x86_64_sysvcc void @flex_sysv_trap_integer_overflow(", out)
        if n_t:
            n_rw += n_t
            if "declare x86_64_sysvcc void @flex_sysv_trap_integer_overflow(" not in out:
                out = out + "\ndeclare x86_64_sysvcc void @flex_sysv_trap_integer_overflow(ptr) cold\n"
    if "@hal_read_gs_base(" in out and "declare i64 @hal_read_gs_base(" in out:
        out, n_g = _SYSV_GS_CALL_RE.subn(r"\1x86_64_sysvcc i64 @flex_sysv_read_gs_base(", out)
        if n_g:
            n_rw += n_g
            if "declare x86_64_sysvcc i64 @flex_sysv_read_gs_base(" not in out:
                out = out + "\ndeclare x86_64_sysvcc i64 @flex_sysv_read_gs_base()\n"
    return out, n_rw


def _eliminate_dead_mem_and_args(text: str) -> tuple[str, int, int]:
    """Whole-kernel interprocedural dead call-site arg scrubber and dead `Mem` store eliminator.

    Replaces internal call arguments targeting provably dead `i64 %arg_1..4` slots
    with `undef` (preserving every function signature and alias), then runs an exact backward
    may-liveness least fixpoint over `Mem` shadow offsets `{8, 16, 24, 32, 40, 48}` (treating
    entry-thunk exits as dead, `mem_bridge` as reading `{8, 16, 48}`, `flex_memset_6c3a40` as
    killing `{8, 24, 48}`, and conservatively pinning any unknown pointer escape).
    """
    ext_decls = set(re.findall(r'^declare [^\n]*?@("[^"]+"|[\w.$]+)\(', text, re.MULTILINE))
    call_re = re.compile(
        r'^(\s*(?:%[\w.$-]+ = )?(?:tail |musttail )?call [^\n]*?@("[^"]+"|[\w.$]+)\()([^\n]*)(\)[^\n]*)$'
    )
    label_re = re.compile(r'^("[^"]+"|[\w.$-]+):(?:\s*;.*)?$')
    br_lbl_re = re.compile(r'label %("[^"]+"|[\w.$-]+)')
    def_lhs_re = re.compile(r"^\s*(%[\w.$-]+) = (.*)")
    tok_re = re.compile(r"%[\w.$-]+")
    arg_pats = [re.compile(rf"%arg_{i}(?![\w.$-])") for i in range(1, 5)]
    ld_re = re.compile(r"^\s*(%[\w.$-]+) = load i64, ptr (%[\w.$-]+)(?:[,\s]|$)")
    st_re = re.compile(r"^\s*store i64 (%[\w.$-]+|-?\d+|undef|poison), ptr (%[\w.$-]+)(?:[,\s]|$)")
    memset_re = re.compile(
        r"^\s*call void @llvm\.memset\.p0\.i64\([^)]*ptr[^%]*?(%[\w.$-]+),\s*i8\s+\d+,\s*i64\s+(\d+),\s*i1\s+false\)"
    )
    phi_ptr_re = re.compile(r"^\s*(%[\w.$-]+) = phi ptr (.*)$")
    sel_i64_re = re.compile(r"^\s*(%[\w.$-]+) = select i1 [^,]+, i64 (\d+), i64 (\d+)\s*$")
    phi_i64_re = re.compile(r"^\s*(%[\w.$-]+) = phi i64 (.*)$")

    fns: dict[str, str] = {}
    fn_p0: dict[str, str] = {}
    fn_hdr: dict[str, str] = {}
    eligible_callees: set[str] = set()
    all_defs_body: dict[str, tuple[str, str]] = {}
    for m in _TBAA_DEF_RE.finditer(text):
        hdr, name, params, body = m.group(1), m.group(2), m.group(3), m.group(4)
        all_defs_body[name] = (params, body)
        if not name.startswith('"blood$fear_out_fear_out.'):
            continue
        if "personality " in hdr or "weak " in hdr or "invoke " in body:
            continue
        p0_s = params.split(",", 1)[0].strip()
        if not p0_s.startswith("ptr ") or "dereferenceable(32)" in p0_s or "sret(" in p0_s:
            continue
        if "dereferenceable(64)" not in p0_s and "x86_64_sysvcc" not in hdr:
            continue
        p0 = p0_s.rsplit(None, 1)[-1]
        if p0 not in ("%arg_0", "%0"):
            continue
        fns[name] = body
        fn_p0[name] = p0
        fn_hdr[name] = p0_s
        ps = [p.strip() for p in params.split(",")]
        if len(ps) == 5 and all(ps[i].startswith("i64 ") and "noundef" not in ps[i] and ps[i].endswith(f" %arg_{i}") for i in range(1, 5)):
            eligible_callees.add(name)

    if not fns:
        return text, 0, 0

    ext_reads: dict[str, set[int]] = {k: set(v) for k, v in _DM_EXT_READS.items()}
    # Auto-classify pure `readnone` internal helpers (e.g. `fear_sys_port_in`/`out`) taking `ptr %arg_0`.
    for name, body in fns.items():
        p0 = fn_p0[name]
        for ln in body.splitlines():
            if "call " in ln and p0 in ln:
                cm = call_re.match(ln)
                if cm:
                    cal = cm.group(2)
                    if cal not in fns and cal not in ext_decls and cal not in ext_reads:
                        info = all_defs_body.get(cal)
                        if info is not None:
                            cp, cb = info
                            cp0 = cp.split(",", 1)[0].strip()
                            if (
                                "readnone" in cp0
                                and "getelementptr" not in cb
                                and "load " not in cb
                                and "store " not in cb
                                and "call " not in cb.replace("asm sideeffect", "")
                            ):
                                ext_reads[cal] = set()

    # Step 1: exact dead-arg least fixpoint over `i64 %arg_1..4`.
    direct_use: dict[str, int] = {}
    arg_edges: dict[str, list[tuple[int, str, int]]] = {}
    for name, body in fns.items():
        du = 0
        edges: list[tuple[int, str, int]] = []
        for ln in body.splitlines():
            if "%arg_" not in ln:
                continue
            s = ln.strip()
            cm = call_re.match(ln)
            if cm and cm.group(2) in eligible_callees:
                parts = [p.strip() for p in _split_llvm_call_args(cm.group(3))]
                if len(parts) == 5:
                    for ci in range(1, 5):
                        for ai in range(4):
                            if arg_pats[ai].search(parts[ci]):
                                edges.append((ai, cm.group(2), ci - 1))
                    for ai in range(4):
                        if arg_pats[ai].search(parts[0]):
                            du |= 1 << ai
                    continue
            for ai in range(4):
                if arg_pats[ai].search(s):
                    du |= 1 << ai
        direct_use[name] = du
        if edges:
            arg_edges[name] = edges

    live_arg = dict(direct_use)
    changed = True
    while changed:
        changed = False
        for name, edges in arg_edges.items():
            lm = live_arg[name]
            for ab, cal, cb in edges:
                if (live_arg[cal] >> cb) & 1:
                    lm |= 1 << ab
            if lm != live_arg[name]:
                live_arg[name] = lm
                changed = True

    n_dead_args = 0

    def _scrub_args(m: re.Match[str]) -> str:
        nonlocal n_dead_args
        name = m.group(2)
        if name not in fns:
            return m.group(0)
        lines = m.group(4).splitlines()
        out_ln: list[str] = []
        mod = False
        for ln in lines:
            cm = call_re.match(ln)
            if cm and cm.group(2) in eligible_callees:
                lm = live_arg[cm.group(2)]
                if lm != 0b1111:
                    parts = _split_llvm_call_args(cm.group(3))
                    if len(parts) == 5:
                        pc = False
                        for ci in range(1, 5):
                            if not ((lm >> (ci - 1)) & 1):
                                ps = parts[ci].strip()
                                if ps.startswith("i64 "):
                                    val_s = ps[4:].strip()
                                    if val_s.startswith("noundef "):
                                        val_s = val_s[8:].strip()
                                    if val_s not in ("undef", "poison"):
                                        lead = parts[ci][: len(parts[ci]) - len(parts[ci].lstrip())]
                                        parts[ci] = f"{lead}i64 undef"
                                        n_dead_args += 1
                                        pc = True
                        if pc:
                            ln = f"{cm.group(1)}{','.join(parts)}{cm.group(4)}"
                            mod = True
            out_ln.append(ln)
        if mod:
            nb = "\n".join(out_ln)
            fns[name] = nb
            return m.group(1) + nb + "\n" + m.group(5)
        return m.group(0)

    out_text = _TBAA_DEF_RE.sub(_scrub_args, text)

    # Step 2: per-field backward may-liveness least fixpoint over `Mem` shadow offsets.
    fn_data: dict[str, tuple[list[tuple[list[tuple[int, int | str, int]], list[int], bool]], dict[int, set[int]], dict[tuple[int, int], set[int]]]] = {}
    pinned_field: dict[int, set[str]] = {f: set() for f in _DM_FIELDS}
    pinned_all: set[str] = set()
    store_line_idx: dict[str, dict[tuple[int, int], int]] = {}

    for name, body in fns.items():
        p0 = fn_p0[name]
        ep0 = re.escape(p0)
        gep_re = re.compile(rf"^\s*(%[\w.$-]+) = getelementptr(?: inbounds)?(?: nuw| nusw)* i8, ptr {ep0}, i64 (8|16|24|32|40|48)\b")
        gep_56_re = re.compile(rf"^\s*(%[\w.$-]+) = getelementptr(?: inbounds)?(?: nuw| nusw)* i8, ptr {ep0}, i64 56\b")
        gep_var_re = re.compile(rf"^\s*(%[\w.$-]+) = getelementptr(?: inbounds)?(?: nuw| nusw)* i8, ptr {ep0}, i64 (%[\w.$-]+)\b")
        p0_tok = re.compile(rf"{ep0}(?![\w.$-])")
        lines = body.splitlines()
        g2off = {gm.group(1): int(gm.group(2)) for ln in lines if (gm := gep_re.match(ln))}
        i64_sets: dict[str, set[int]] = {}
        for ln in lines:
            sm = sel_i64_re.match(ln)
            if sm:
                i64_sets[sm.group(1)] = {int(sm.group(2)), int(sm.group(3))}
            else:
                pm = phi_i64_re.match(ln)
                if pm:
                    vals = re.findall(r"\[\s*([^,\s]+)\s*,", pm.group(2))
                    if vals and all(v.isdigit() for v in vals):
                        i64_sets[pm.group(1)] = {int(v) for v in vals}
        var_g_offs: dict[str, set[int]] = {}
        for ln in lines:
            vm = gep_var_re.match(ln)
            if vm:
                if vm.group(2) in i64_sets:
                    var_g_offs[vm.group(1)] = i64_sets[vm.group(2)]
                else:
                    pinned_all.add(name)
        phi_ptrs: set[str] = set()
        p_chg = True
        while p_chg:
            p_chg = False
            for ln in lines:
                pm = phi_ptr_re.match(ln)
                if pm and pm.group(1) not in g2off:
                    incs = re.findall(r"\[\s*(%[\w.$-]+)\s*,", pm.group(2))
                    if incs and all(t in g2off for t in incs) and len({g2off[t] for t in incs}) == 1:
                        g2off[pm.group(1)] = g2off[incs[0]]
                        phi_ptrs.add(pm.group(1))
                        p_chg = True
        for ln in lines:
            if gep_56_re.match(ln):
                continue
            mm = memset_re.match(ln)
            if mm and mm.group(1) in g2off:
                continue
            vm = gep_var_re.match(ln)
            if vm and vm.group(1) in var_g_offs:
                continue
            if var_g_offs:
                ldm = ld_re.match(ln)
                if ldm and ldm.group(2) in var_g_offs:
                    for o in var_g_offs[ldm.group(2)]:
                        if o in pinned_field:
                            pinned_field[o].add(name)
                    continue
                stm = st_re.match(ln)
                if stm and stm.group(2) in var_g_offs:
                    for o in var_g_offs[stm.group(2)]:
                        if o in pinned_field:
                            pinned_field[o].add(name)
                    continue
                for t in tok_re.findall(ln):
                    if t in var_g_offs:
                        for o in var_g_offs[t]:
                            if o in pinned_field:
                                pinned_field[o].add(name)
            if g2off and not ld_re.match(ln) and not st_re.match(ln) and not gep_re.match(ln) and not phi_ptr_re.match(ln):
                for t in tok_re.findall(ln):
                    if t in g2off:
                        pinned_field[g2off[t]].add(name)
            elif phi_ptr_re.match(ln):
                pm = phi_ptr_re.match(ln)
                if pm and pm.group(1) not in phi_ptrs:
                    for t in tok_re.findall(pm.group(2)):
                        if t in g2off:
                            pinned_field[g2off[t]].add(name)
            if p0 in ln:
                if 'asm sideeffect "call flex_lkf_enter' in ln or 'asm sideeffect "call flex_lxmm_enter"' in ln:
                    continue
                cm = call_re.match(ln)
                if cm:
                    cal, args = cm.group(2), cm.group(3)
                    if _dm_lookup_ext_reads(cal, ext_reads) is not None:
                        continue
                    if cal in ext_decls or cal not in fns:
                        pinned_all.add(name)
                    elif not re.search(rf"^\s*ptr\b[^,]*{ep0}(?![\w.$-])", args):
                        pinned_all.add(name)
                elif not gep_re.match(ln) and not ld_re.match(ln) and not st_re.match(ln):
                    if p0_tok.search(ln):
                        pinned_all.add(name)

        bb_name = "entry"
        bbs: list[tuple[list[tuple[int, int | str, int]], list[str], bool]] = []
        bb_map: dict[str, int] = {}
        cur_events: list[tuple[int, int | str, int]] = []
        cur_succs: list[str] = []
        cur_is_ret = False
        store_info: dict[tuple[int, int], str] = {}
        load_info: dict[tuple[int, int], str] = {}
        loads_by_reg: dict[str, tuple[int, int]] = {}
        uses_of: dict[str, list[tuple[str, int | str, int]]] = {}
        phi_sel_deps: dict[str, list[str]] = {}
        first_blk = True
        sid_ctr: dict[int, int] = {}
        lid_ctr: dict[int, int] = {}
        sli: dict[tuple[int, int], int] = {}
        has_g = bool(g2off) and (name not in pinned_all)

        def _flush_bb() -> None:
            nonlocal cur_events, cur_succs, cur_is_ret
            bb_map[bb_name] = len(bbs)
            bbs.append((cur_events, cur_succs, cur_is_ret))
            cur_events = []
            cur_succs = []
            cur_is_ret = False

        for lidx, ln in enumerate(lines):
            lm = label_re.match(ln)
            if lm:
                if not first_blk or cur_events or cur_is_ret or cur_succs:
                    _flush_bb()
                first_blk = False
                bb_name = lm.group(1)
                continue
            s = ln.strip()
            if not s or s.startswith(";"):
                continue
            if has_g:
                ldm = ld_re.match(ln)
                if ldm and ldm.group(2) in g2off:
                    f = g2off[ldm.group(2)]
                    dest = ldm.group(1)
                    lid = lid_ctr.get(f, 0)
                    lid_ctr[f] = lid + 1
                    load_info[(f, lid)] = dest
                    loads_by_reg[dest] = (f, lid)
                    cur_events.append((0, f, lid))
                    continue
                stm = st_re.match(ln)
                if stm and stm.group(2) in g2off:
                    f = g2off[stm.group(2)]
                    val = stm.group(1)
                    sid = sid_ctr.get(f, 0)
                    sid_ctr[f] = sid + 1
                    store_info[(f, sid)] = val
                    sli[(f, sid)] = lidx
                    cur_events.append((1, f, sid))
                    if val.startswith("%"):
                        uses_of.setdefault(val, []).append(("st", f, sid))
                    continue
            if ("call " in s or "invoke " in s) and p0 in s:
                if "invoke " in s:
                    cur_events.append((2, "__seh_unknown_invoke", 0))
                else:
                    cm = call_re.match(ln)
                    if cm and (_dm_lookup_ext_reads(cm.group(2), ext_reads) is not None or cm.group(2) in fns):
                        cur_events.append((2, cm.group(2), 0))
            if s.startswith("ret "):
                cur_is_ret = True
            elif s.startswith(("br ", "switch ", "indirectbr ")):
                cur_succs.extend(br_lbl_re.findall(s))
            if has_g:
                dm = def_lhs_re.match(ln)
                if dm:
                    lhs, rhs = dm.group(1), dm.group(2)
                    if rhs.startswith(("phi ", "select ", "freeze ")):
                        rhs_regs = [t for t in tok_re.findall(rhs) if t != lhs]
                        phi_sel_deps[lhs] = rhs_regs
                        for t in rhs_regs:
                            uses_of.setdefault(t, []).append(("def", lhs, 0))
                    else:
                        for t in tok_re.findall(rhs):
                            uses_of.setdefault(t, []).append(("real", 0, 0))
                else:
                    for t in tok_re.findall(s):
                        uses_of.setdefault(t, []).append(("real", 0, 0))
        _flush_bb()
        store_line_idx[name] = sli
        rbbs = [(evs, [bb_map[sn] for sn in succs if sn in bb_map], is_ret) for evs, succs, is_ret in bbs]
        real_loads: dict[int, set[int]] = {}
        store_load_deps: dict[tuple[int, int], set[int]] = {}
        if has_g:
            for (f, lid), dest in load_info.items():
                seen: set[str] = set()
                stack = [dest]
                is_real = False
                while stack and not is_real:
                    r = stack.pop()
                    if r in seen:
                        continue
                    seen.add(r)
                    for u in uses_of.get(r, ()):
                        if u[0] == "real" or (u[0] == "st" and u[1] != f):
                            is_real = True
                            break
                        if u[0] == "def":
                            stack.append(str(u[1]))
                if is_real:
                    real_loads.setdefault(f, set()).add(lid)
            for (f, sid), val in store_info.items():
                if val.startswith("%"):
                    seen = set()
                    stack = [val]
                    deps: set[int] = set()
                    while stack:
                        r = stack.pop()
                        if r in seen:
                            continue
                        seen.add(r)
                        if r in loads_by_reg:
                            lf, lid = loads_by_reg[r]
                            if lf == f:
                                deps.add(lid)
                        elif r in phi_sel_deps:
                            stack.extend(phi_sel_deps[r])
                    if deps:
                        store_load_deps[(f, sid)] = deps
        fn_data[name] = (rbbs, real_loads, store_load_deps)

    callers_of: dict[str, set[str]] = {n: set() for n in fn_data}
    for name, (rbbs, _, _) in fn_data.items():
        for evs, _, _ in rbbs:
            for k, a, _ in evs:
                if k == 2 and isinstance(a, str) and a in callers_of:
                    callers_of[a].add(name)

    dead_lines_by_fn: dict[str, set[int]] = {}
    n_dead_stores = 0
    for f in _DM_FIELDS:
        pf = pinned_all | pinned_field[f]
        live_out_fn: set[str] = set()
        live_in_fn: set[str] = set(pf)
        live_stores: dict[str, set[int]] = {}
        live_loads: dict[str, set[int]] = {}
        for name, (_, rl, _) in fn_data.items():
            if f in rl:
                live_loads[name] = set(rl[f])
        work = set(fn_data.keys())
        while work:
            name = work.pop()
            rbbs, _, sld = fn_data[name]
            n = len(rbbs)
            lo_seed = name in live_out_fn
            cur_ll = live_loads.get(name)
            cur_ls = live_stores.get(name)
            in_live = [False] * n
            out_live = [False] * n
            new_live_callees: set[str] = set()
            changed_intra = True
            while changed_intra:
                changed_intra = False
                for bi in range(n - 1, -1, -1):
                    evs, succs, is_ret = rbbs[bi]
                    lv = lo_seed if is_ret else False
                    for s in succs:
                        if in_live[s]:
                            lv = True
                            break
                    if lv != out_live[bi]:
                        out_live[bi] = lv
                        changed_intra = True
                    for k, a, b in reversed(evs):
                        if k == 0:
                            if a == f and cur_ll and b in cur_ll:
                                lv = True
                        elif k == 1:
                            if a == f and lv:
                                if cur_ls is None:
                                    cur_ls = set()
                                    live_stores[name] = cur_ls
                                if b not in cur_ls:
                                    cur_ls.add(b)
                                    deps = sld.get((f, b))
                                    if deps:
                                        if cur_ll is None:
                                            cur_ll = set()
                                            live_loads[name] = cur_ll
                                        for dl in deps:
                                            if dl not in cur_ll:
                                                cur_ll.add(dl)
                                                changed_intra = True
                                lv = False
                        else:
                            er = _dm_lookup_ext_reads(str(a), ext_reads)
                            if er is not None:
                                if f in er:
                                    lv = True
                                elif str(a) in _DM_EXT_MUST_KILL and f in _DM_EXT_MUST_KILL[str(a)]:
                                    lv = False
                            else:
                                if lv:
                                    new_live_callees.add(str(a))
                                if str(a) in live_in_fn:
                                    lv = True
                    if lv != in_live[bi]:
                        in_live[bi] = lv
                        changed_intra = True
            if n > 0 and in_live[0] and name not in live_in_fn:
                live_in_fn.add(name)
                work.update(callers_of[name])
            for cal in new_live_callees:
                if cal not in live_out_fn:
                    live_out_fn.add(cal)
                    work.add(cal)
        for name, sli in store_line_idx.items():
            if name in pf:
                continue
            ls = live_stores.get(name, ())
            for (sf, sid), lidx in sli.items():
                if sf == f and sid not in ls:
                    dead_lines_by_fn.setdefault(name, set()).add(lidx)
                    n_dead_stores += 1

    if not dead_lines_by_fn:
        return out_text, n_dead_args, 0

    def _drop_stores(m: re.Match[str]) -> str:
        dl = dead_lines_by_fn.get(m.group(2))
        if not dl:
            return m.group(0)
        lines = m.group(4).splitlines()
        return m.group(1) + "\n".join(ln for i, ln in enumerate(lines) if i not in dl) + "\n" + m.group(5)

    return _TBAA_DEF_RE.sub(_drop_stores, out_text), n_dead_args, n_dead_stores


_LKF_FN_DEF_RE = re.compile(
    r'^(define [^\n]*?@("?blood\$fear_out_fear_out\.[^"\s(]+"?)\([^\n]*\{\n)([\s\S]*?)^\}',
    re.MULTILINE,
)
_LKF_ANY_FN_DEF_RE = re.compile(
    r'^(define [^\n]*?@("[^"]+"|[\w.$]+)\([^\n]*\{\n)([\s\S]*?)^\}',
    re.MULTILINE,
)
_LKF_SAFE_CAL_RE = re.compile(
    r'@"?blood\$fear_out_fear_out\.(fear_(?:add|sub|mul|and|or|xor|neg|not|shl|shr|sar|trunc|zext|sext'
    r'|mask|eq|ne|ult|ule|ugt|uge|slt|sle|sgt|sge|select|undef|img_va|load_u\d+|store_u\d+'
    r'|gs_load_u\d+|gs_store_u\d+|rol|ror|rol_w|ror_w|shl_w|shr_w|sar_w|bswap|popcnt|parity'
    r'|ctz|clz|add_carry|sub_borrow|add_overflow|sub_overflow|mulhi_\w+|div_\w+|rem_\w+|signed_lt))\b'
)
_LKF_ST_ARG0_RE = re.compile(r"^\s*store i64 (%[\w.$-]+|-?\d+), ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$")
_LKF_LD_ARG0_RE = re.compile(r"^\s*(%[\w.$-]+) = load i64, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$")
_LKF_ST_SLOT_RE = re.compile(r"^\s*store i64 (%[\w.$-]+|-?\d+), ptr (%slot_\d+), align 8\s*$")
_LKF_LD_SLOT_RE = re.compile(r"^\s*(%[\w.$-]+) = load i64, ptr (%slot_\d+), align 8\s*$")
_LKF_ALLOCA_SLOT_RE = re.compile(r"^\s*(%slot_\d+) = alloca i64, align 8\s*$")
_LKF_SLOT_TOK_RE = re.compile(r"%slot_\d+")
_LKF_CALL_ARG0_RE = re.compile(
    r'^\s*(?:%[\w.$-]+ = )?(?:tail )?call [^\n]*?@("?blood\$fear_out_fear_out\.[^"\s(]+"?)\(ptr [^,)]*%arg_0(?![\w.$-])'
)
_LKF_ANY_CALL_ARG0_RE = re.compile(
    r'^\s*(?:%[\w.$-]+ = )?(?:tail )?call [^\n]*?@("[^"]+"|[\w.$]+)\(ptr [^,)]*%arg_0(?![\w.$-])'
)


def _find_lkf_preserves_arg0(text: str) -> tuple[set[str], set[str]]:
    """Return `(good, bad)` callee names that ignore incoming `(%arg_0)` and restore it on every `ret`."""
    good: set[str] = set()
    bad: set[str] = set()
    for m in _LKF_FN_DEF_RE.finditer(text):
        hdr, nm, body = m.group(1), m.group(2), m.group(3)
        if "%arg_0" not in hdr or "musttail" in body:
            bad.add(nm)
            continue
        lines = body.splitlines()
        idx = 0
        while idx < len(lines) and (
            not lines[idx].strip() or lines[idx].strip().endswith(":") or " = alloca " in lines[idx]
        ):
            idx += 1
        if idx + 3 >= len(lines):
            bad.add(nm)
            continue
        om = re.match(r"^\s*(%__lkf_orig_\d+) = load i64, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$", lines[idx])
        if om is None:
            bad.add(nm)
            continue
        orig = om.group(1)
        if (
            not re.match(r"^\s*%__lkf_base_\d+ = ptrtoint ptr %__lkf_\d+ to i64\s*$", lines[idx + 1])
            or not re.match(r"^\s*%__lkf_nsp_\d+ = add i64 %__lkf_base_\d+, \d+\s*$", lines[idx + 2])
            or not re.match(r"^\s*store i64 %__lkf_nsp_\d+, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$", lines[idx + 3])
        ):
            bad.add(nm)
            continue
        ok = True
        oret = re.compile(rf"{re.escape(orig)}(?![\w.$-])")
        restore_re = re.compile(rf"^\s*store i64 {re.escape(orig)}, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$")
        for j in range(idx + 4, len(lines)):
            ln = lines[j]
            if oret.search(ln) and not restore_re.match(ln):
                ok = False
                break
            if ln.strip().startswith("ret ") and (j == idx + 4 or not restore_re.match(lines[j - 1])):
                ok = False
                break
        if ok:
            good.add(nm)
        else:
            bad.add(nm)
    return good, bad


_LKF_GEP_NZ_RE = re.compile(r"^\s*%[\w.$-]+\s*=\s*getelementptr(?: inbounds)?(?: nuw| nusw)* i8, ptr %arg_0, i64 (-?\d+)\s*$")
_LKF_ENT_CALL_RE = re.compile(
    r'^\s*(%__lkf_r_\d+)\s*=\s*call \{ i64, ptr \} asm sideeffect "call flex_lkf_enter(?:_ra)?(?:_s2|_s16|_s24|_s32|_nosargs)?",\s*"[^"]*"\(ptr[^,]*,\s*ptr[^,%]*(%__lkf_[\w.$-]+),\s*i64\s+(\d+)\)'
)
_LKF_ORIG_EV_RE = re.compile(
    r"^\s*(%__lkf_orig_\d+)\s*=\s*extractvalue \{ i64, ptr \} (%__lkf_r_\d+), 0\s*$"
)
_LKF_FEAR_TRAP_RE = re.compile(
    r'\bcall\s+(?:x86_64_sysvcc\s+|fastcc\s+)?void\s+@"?blood\$fear_out_fear_out\.fear_trap\$[0-9a-f]+"?\(\s*\)'
)
_LKF_SP0_CALL_RE = re.compile(
    r"^(\s*(?:%[\w.$-]+ = )?(?:tail )?call [^\n]*?@flex_sysv_call_x64_sp0\()"
)
_LKF_SYM_TOK_RE = re.compile(r'@(?:"([^"]+)"|([A-Za-z0-9_.$]+))')


def _find_lkf_preserves_arg0_any(text: str) -> set[str]:
    """Find renamed/internal pure-IR `lkf` defs that ignore incoming `(%arg_0)` and restore it on every `ret`.

    Strictly excludes `flex_lkf_enter*` asm helpers because they read incoming `[orig_sp+40..+64]` for stack args.
    """
    good: set[str] = set()
    for m in _LKF_ANY_FN_DEF_RE.finditer(text):
        hdr, nm, body = m.group(1), m.group(2), m.group(3)
        if "%arg_0" not in hdr or "musttail" in body or "%__lkf_orig_" not in body:
            continue
        lines = body.splitlines()
        idx = 0
        while idx < len(lines) and (
            not lines[idx].strip() or lines[idx].strip().endswith(":") or " = alloca " in lines[idx]
        ):
            idx += 1
        if idx + 3 >= len(lines):
            continue
        om = re.match(r"^\s*(%__lkf_orig_\d+) = load i64, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$", lines[idx])
        if om is None:
            continue
        orig = om.group(1)
        if (
            not re.match(r"^\s*%__lkf_base_\d+ = ptrtoint ptr %__lkf_\d+ to i64\s*$", lines[idx + 1])
            or not re.match(r"^\s*%__lkf_nsp_\d+ = add i64 %__lkf_base_\d+, \d+\s*$", lines[idx + 2])
            or not re.match(r"^\s*store i64 %__lkf_nsp_\d+, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$", lines[idx + 3])
        ):
            continue
        ok = True
        oret = re.compile(rf"{re.escape(orig)}(?![\w.$-])")
        restore_re = re.compile(rf"^\s*store i64 {re.escape(orig)}, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$")
        for j in range(idx + 4, len(lines)):
            ln = lines[j]
            if oret.search(ln) and not restore_re.match(ln):
                ok = False
                break
            if ln.strip().startswith("ret ") and (j == idx + 4 or not restore_re.match(lines[j - 1])):
                ok = False
                break
        if ok:
            good.add(nm)
            good.add(nm.strip('"'))
    return good


def _scrub_sp0_caller_sp_ir(text: str) -> tuple[str, int, int]:
    """Scrub unused 6th arg (`caller_sp`) on `flex_sysv_call_x64_sp0` direct calls and drop
    the resulting dead `load i64, ptr %arg_0` inside thin `sp0` wrappers so `_scrub_zero_p0_calls_ir`
    can pass `ptr undef` at every call site.
    """
    if "@flex_sysv_call_x64_sp0(" not in text:
        return text, 0, 0
    lines = text.splitlines()
    n_calls = 0
    for i, ln in enumerate(lines):
        if "@flex_sysv_call_x64_sp0(" not in ln or " asm " in ln:
            continue
        cm = _LKF_SP0_CALL_RE.match(ln)
        if cm is None:
            continue
        cp = _split_top_level_call_parens(ln, cm.end())
        if cp is None:
            continue
        args_l, tr = cp
        if len(args_l) == 6:
            a5 = args_l[5].strip()
            if a5.startswith("i64 ") and not a5.endswith(" undef"):
                lead = args_l[5][: len(args_l[5]) - len(args_l[5].lstrip())]
                args_l[5] = f"{lead}i64 undef"
                lines[i] = ln[: cm.end()] + ",".join(args_l) + ")" + tr
                n_calls += 1
    out_txt = "\n".join(lines) + "\n"
    n_ld = 0

    def _drop_dead_ld(m: re.Match[str]) -> str:
        nonlocal n_ld
        hdr, body = m.group(1), m.group(3)
        if "%arg_0" not in hdr or "@flex_sysv_call_x64_sp0(" not in body:
            return m.group(0)
        flines = body.splitlines()
        kill: set[int] = set()
        for idx, ln in enumerate(flines):
            lm = _LKF_LD_ARG0_RE.match(ln)
            if lm is None:
                continue
            reg = lm.group(1)
            tok = re.compile(rf"{re.escape(reg)}(?![\w.$-])")
            if all((k == idx) or (not tok.search(flines[k])) for k in range(len(flines))):
                kill.add(idx)
        if not kill:
            return m.group(0)
        n_ld += len(kill)
        return hdr + "\n".join(ln for i, ln in enumerate(flines) if i not in kill) + "\n}"

    out_txt = _LKF_ANY_FN_DEF_RE.sub(_drop_dead_ld, out_txt)
    return out_txt, n_calls, n_ld


def _elide_lkf_enter_reload_ir(text: str) -> tuple[str, int]:
    """Replace `load i64, ptr %arg_0` immediately following `call flex_lkf_enter*`
    (which sets `[%rdi] = %__lkf_N + new_sp_off`) with direct `ptrtoint(%__lkf_N) + new_sp_off`.

    Exposing the stack-alloca provenance lets LLVM `instcombine` fold `(%sp - K)` accesses into
    `getelementptr %__lkf_N, (new_sp_off - K)` -> compact `disp8(%rsp)` instead of `-0x588(%r14)`
    (`disp32` + REX + callee-saved register pressure).
    """
    if "call flex_lkf_enter" not in text:
        return text, 0
    n_el = 0
    ctr = 0

    def _proc(m: re.Match[str]) -> str:
        nonlocal n_el, ctr
        hdr, body = m.group(1), m.group(3)
        if "call flex_lkf_enter" not in body or "load i64, ptr %arg_0" not in body:
            return m.group(0)
        flines = body.splitlines()
        changed = False
        i = 0
        while i < len(flines):
            em = _LKF_ENT_CALL_RE.match(flines[i])
            if em is None:
                i += 1
                continue
            lkf_var, new_sp_off = em.group(2), em.group(3)
            j = i + 1
            while j < len(flines) and (
                not flines[j].strip()
                or _LKF_ORIG_EV_RE.match(flines[j]) is not None
            ):
                j += 1
            if j < len(flines):
                lm = _LKF_LD_ARG0_RE.match(flines[j])
                if lm is not None:
                    dst = lm.group(1)
                    ctr += 1
                    sp_b = f"%__lkf_sp_b_{ctr}"
                    flines[j] = (
                        f"  {sp_b} = ptrtoint ptr {lkf_var} to i64\n"
                        f"  {dst} = add i64 {sp_b}, {new_sp_off}"
                    )
                    n_el += 1
                    changed = True
                    i = j + 1
                    continue
            i += 1
        if not changed:
            return m.group(0)
        return hdr + "\n".join(flines) + "\n}"

    return _LKF_ANY_FN_DEF_RE.sub(_proc, text), n_el


_UORIG_DEF_RE = re.compile(
    r"^(define\s+[^\n]*?\s*@\"?([^\s\"(]+)\"?\(([^\n]*)\)\s+[^{}\n]*\{\n)(.*?)(^\})",
    re.MULTILINE | re.DOTALL,
)
_UORIG_CALL_RE = re.compile(r"\b(?:call|invoke)\b[^@\n]*@\"?([^\s\"(]+)\"?\(([^)]*)\)")
_UORIG_LBL_RE = re.compile(r"^([A-Za-z0-9_.$\"-]+):")
_UORIG_BR_RE = re.compile(r"\blabel\s+%([^\s,]+)")
_UORIG_LOAD_ORIG_RE = re.compile(r"^\s*(%__lkf_orig_\d+) = load i64, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$")
_UORIG_STORE_ARG0_RE = re.compile(r"^\s*store i64 [^,]+, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$")


def _elide_unobserved_lkf_orig_ir(text: str) -> tuple[str, int, int]:
    """Drop dead `%__lkf_orig_N` exit stores (and dead entry loads on `pure_lkf_orig` callees)
    using sound whole-kernel GFP backward liveness on `*(%arg_0)`.

    Soundness:
    - `.bthnk` direct-enter trampolines allocate a fresh stack-local `mem[64]` and discard it on return,
      so `ret_live` starts `False` for functions with no non-call references (`non_call_ref`).
    - Any symbol referenced outside a `call`/`invoke` (globals/metadata/tables), or passed `%arg_0`
      in any slot other than strictly arg0 (`ptr %arg_0`), or containing `musttail`, is conservatively
      marked observed (`obs`).
    - A `store i64 %__lkf_orig_N, ptr %arg_0` line is deleted iff `*(%arg_0)` is provably dead on all
      outgoing paths from that store (including `ret` when `fn not in obs`, and `invoke` unwind edges).
    - A `pure_lkf_orig` function (no `flex_lkf_enter*`, entry `load %__lkf_orig_N` only used by
      `store %__lkf_orig_N, ptr %arg_0`, no other `%arg_0` access before the first `store %nsp, %arg_0`)
      kills `*(%arg_0)` at callsites once all its exit restores are dead.
    - Non-`pure_lkf_orig` dead functions (`flex_lkf_enter*`, `flex_sarg_ld*`) keep their entry
      load/extractvalue and drop only their dead exit `store %__lkf_orig_N, ptr %arg_0`.
    """
    if "%__lkf_orig_" not in text:
        return text, 0, 0

    non_call_ref: set[str] = set()
    for ln in text.splitlines():
        if "@" not in ln:
            continue
        ls = ln.lstrip()
        if ls.startswith("define ") or "call " in ls or "invoke " in ls:
            continue
        for tm in _LKF_SYM_TOK_RE.finditer(ln):
            non_call_ref.add(tm.group(1) or tm.group(2))

    # Parse all functions into (match_span, hdr, nm, params, body) and locate lkf_orig candidates.
    fn_spans: dict[str, tuple[int, int, str, str, str]] = {}
    lkf_orig_meta: dict[str, tuple[str, int, bool]] = {}  # nm -> (orig_reg, orig_line_idx, is_pure_lkf)
    parsed_bbs: dict[str, list[tuple[str, list[tuple[int, str]]]]] = {}
    for m in _UORIG_DEF_RE.finditer(text):
        hdr, nm, params, body, _endb = m.groups()
        fn_spans[nm] = (m.start(), m.end(), hdr, params, body)
        if "%arg_0" not in params:
            continue
        flines = body.splitlines()
        # Build basic blocks preserving original line indices for exact safe deletion.
        bbs: list[tuple[str, list[tuple[int, str]]]] = []
        cur_lbl = "__entry__"
        cur_lns: list[tuple[int, str]] = []
        for idx, raw_ln in enumerate(flines):
            s = raw_ln.strip()
            if not s or s.startswith(";"):
                continue
            lm = _UORIG_LBL_RE.match(s)
            if lm:
                if cur_lns or cur_lbl != "__entry__":
                    bbs.append((cur_lbl, cur_lns))
                cur_lbl = lm.group(1).strip('"')
                cur_lns = []
            else:
                cur_lns.append((idx, s))
        if cur_lns:
            bbs.append((cur_lbl, cur_lns))
        parsed_bbs[nm] = bbs

        if "musttail" in body or "store i64 %__lkf_orig_" not in body or ", ptr %arg_0," not in body:
            continue
        orig_idx: int | None = None
        orig_reg = ""
        is_load = False
        for idx, raw_ln in enumerate(flines):
            om = _UORIG_LOAD_ORIG_RE.match(raw_ln)
            if om is not None:
                orig_idx = idx
                orig_reg = om.group(1)
                is_load = True
                break
            em = _LKF_ORIG_EV_RE.match(raw_ln)
            if em is not None:
                orig_idx = idx
                orig_reg = em.group(1)
                is_load = False
                break
        if orig_idx is None:
            continue
        oret = re.compile(rf"{re.escape(orig_reg)}(?![\w.$-])")
        rest_re = re.compile(rf"^\s*store i64 {re.escape(orig_reg)}, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$")
        only_stores = True
        has_store = False
        for j, raw_ln in enumerate(flines):
            if j == orig_idx:
                continue
            if oret.search(raw_ln):
                if rest_re.match(raw_ln):
                    has_store = True
                else:
                    only_stores = False
        if not has_store:
            continue
        is_pure = False
        if is_load and only_stores and "flex_lkf_enter" not in body:
            # Verify no other access/use of %arg_0 in entry block before the first `store i64 ..., ptr %arg_0`.
            seen_st = False
            ok_pure = True
            for idx, s in (bbs[0][1] if bbs else []):
                if _UORIG_STORE_ARG0_RE.match(s):
                    seen_st = True
                    break
                if idx == orig_idx:
                    continue
                if "%arg_0" in s:
                    ok_pure = False
                    break
            is_pure = ok_pure and seen_st
        lkf_orig_meta[nm] = (orig_reg, orig_idx, is_pure)

    if not lkf_orig_meta:
        return text, 0, 0

    lkf_set = set(lkf_orig_meta.keys())
    pure_set = {nm for nm, (_, _, is_p) in lkf_orig_meta.items() if is_p}

    # Precompute BB successors/predecessors and call tokens once.
    fn_calls_arg0: dict[str, list[tuple[int, str, bool]]] = {}  # nm -> [(bb_idx, callee, strict_arg0)]
    bb_cfg: dict[str, tuple[list[list[int]], list[bool], list[bool]]] = {}  # preds, is_ret, is_opaque_exit
    obs: set[str] = set(non_call_ref & lkf_set)
    for nm, bbs in parsed_bbs.items():
        lbl_to_i = {lbl: i for i, (lbl, _) in enumerate(bbs)}
        preds: list[list[int]] = [[] for _ in bbs]
        is_ret: list[bool] = [False] * len(bbs)
        is_opaque: list[bool] = [False] * len(bbs)
        c_list: list[tuple[int, str, bool]] = []
        for bi, (_lbl, lns) in enumerate(bbs):
            if not lns:
                continue
            term = lns[-1][1]
            if term.startswith("ret "):
                is_ret[bi] = True
            elif term.startswith("unreachable"):
                pass
            elif term.startswith(("resume ", "cleanupret ", "catchret ", "indirectbr ")):
                is_opaque[bi] = True
            else:
                for tm_lbl in _UORIG_BR_RE.findall(term):
                    ti = lbl_to_i.get(tm_lbl.strip('"'))
                    if ti is not None:
                        preds[ti].append(bi)
            for _lidx, s in lns:
                if "call " in s or "invoke " in s:
                    cm = _UORIG_CALL_RE.search(s)
                    if cm:
                        tgt, args = cm.group(1), cm.group(2)
                        strict_a0 = (
                            args.startswith("ptr %arg_0")
                            and (len(args) == 10 or args[10] == ",")
                            and ("%arg_0" not in args[10:])
                        )
                        if tgt in lkf_set and not strict_a0:
                            obs.add(tgt)
                        c_list.append((bi, tgt, strict_a0))
        bb_cfg[nm] = (preds, is_ret, is_opaque)
        fn_calls_arg0[nm] = c_list

    def _run_liveness(nm: str, ret_live: bool, kills: set[str]) -> tuple[list[bool], list[bool]]:
        bbs = parsed_bbs[nm]
        preds, is_ret, is_opaque = bb_cfg[nm]
        nb = len(bbs)
        gen = [False] * nb
        transp = [True] * nb
        for bi, (_lbl, lns) in enumerate(bbs):
            live = False
            killed = False
            for _lidx, s in reversed(lns):
                if _UORIG_STORE_ARG0_RE.match(s):
                    live = False
                    killed = True
                elif "load " in s and "%arg_0" in s:
                    live = True
                    killed = False
                elif "%arg_0" in s and ("call " in s or "invoke " in s):
                    if "fear_trap" in s or "llvm.lifetime." in s or "llvm.dbg." in s:
                        continue
                    cm = _UORIG_CALL_RE.search(s)
                    if cm:
                        tgt, args = cm.group(1), cm.group(2)
                        strict_a0 = (
                            args.startswith("ptr %arg_0")
                            and (len(args) == 10 or args[10] == ",")
                            and ("%arg_0" not in args[10:])
                        )
                        if strict_a0 and tgt in kills:
                            live = False
                            killed = True
                            continue
                    live = True
                    killed = False
            gen[bi] = live
            transp[bi] = (not killed) and (not live)
        live_out = [bool(is_opaque[bi] or (ret_live and is_ret[bi])) for bi in range(nb)]
        live_in = [bool(gen[bi] or (transp[bi] and live_out[bi])) for bi in range(nb)]
        wl = [bi for bi in range(nb) if live_in[bi]]
        inq = set(wl)
        while wl:
            x = wl.pop()
            inq.discard(x)
            for p in preds[x]:
                if not live_out[p]:
                    live_out[p] = True
                    if not live_in[p] and transp[p]:
                        live_in[p] = True
                        if p not in inq:
                            wl.append(p)
                            inq.add(p)
        return live_in, live_out

    def _walk_bb_dead(nm: str, live_out: list[bool], kills: set[str], record_dead_orig: str | None) -> tuple[set[str], set[int]]:
        new_obs: set[str] = set()
        dead_store_lines: set[int] = set()
        rest_re = (
            re.compile(rf"^\s*store i64 {re.escape(record_dead_orig)}, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$")
            if record_dead_orig is not None
            else None
        )
        for bi, (_lbl, lns) in enumerate(parsed_bbs[nm]):
            live = live_out[bi]
            for lidx, s in reversed(lns):
                if "call " in s or "invoke " in s:
                    cm = _UORIG_CALL_RE.search(s)
                    if cm:
                        tgt, args = cm.group(1), cm.group(2)
                        strict_a0 = (
                            args.startswith("ptr %arg_0")
                            and (len(args) == 10 or args[10] == ",")
                            and ("%arg_0" not in args[10:])
                        )
                        if tgt in lkf_set and live and tgt not in obs:
                            new_obs.add(tgt)
                        if "%arg_0" in s and "fear_trap" not in s and "llvm.lifetime." not in s and "llvm.dbg." not in s:
                            if strict_a0 and tgt in kills:
                                live = False
                            else:
                                live = True
                        continue
                if _UORIG_STORE_ARG0_RE.match(s):
                    if rest_re is not None and not live and rest_re.match(s):
                        dead_store_lines.add(lidx)
                    live = False
                elif "load " in s and "%arg_0" in s:
                    live = True
        return new_obs, dead_store_lines

    # GFP iteration (obs grows monotonically -> guaranteed termination).
    for _it in range(24):
        kills = pure_set - obs
        added: set[str] = set()
        for nm in parsed_bbs:
            if not fn_calls_arg0.get(nm):
                continue
            _li, lo = _run_liveness(nm, nm in obs, kills)
            no, _ = _walk_bb_dead(nm, lo, kills, None)
            added |= no
        if not added:
            break
        obs |= added

    # Apply exact deletions inside every lkf_orig function where one or more exit stores are dead.
    kills = pure_set - obs
    repls: list[tuple[int, int, str]] = []
    n_fns = 0
    n_ops = 0
    for nm, (orig_reg, orig_idx, is_pure) in lkf_orig_meta.items():
        _li, lo = _run_liveness(nm, nm in obs, kills)
        _, dead_st = _walk_bb_dead(nm, lo, kills, orig_reg)
        if not dead_st:
            continue
        start, end, hdr, _params, body = fn_spans[nm]
        flines = body.splitlines()
        kill_lines = set(dead_st)
        if is_pure and nm not in obs:
            rest_re = re.compile(rf"^\s*store i64 {re.escape(orig_reg)}, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$")
            all_st = {j for j, ln in enumerate(flines) if rest_re.match(ln)}
            if all_st and all_st <= dead_st:
                kill_lines.add(orig_idx)
        n_fns += 1
        n_ops += len(kill_lines)
        new_body = "\n".join(ln for i, ln in enumerate(flines) if i not in kill_lines)
        repls.append((start, end, hdr + new_body + "\n}"))

    if not repls:
        return text, 0, 0
    repls.sort(key=lambda r: r[0])
    out_parts: list[str] = []
    cur = 0
    for start, end, rep in repls:
        out_parts.append(text[cur:start])
        out_parts.append(rep)
        cur = end
    out_parts.append(text[cur:])
    return "".join(out_parts), n_fns, n_ops


_SP0_TRANSPARENT_EXT_RE = re.compile(
    r"^(?:flex_sp0_b_[0-9a-f]+|flex_sp0m_b_[0-9a-f]+|flex_icall_rax_sp0|"
    r"flex_memset_6c3a40|flex_sysv_call_x64_sp0(?:_mem)?|flex_sysv_read_gs_base|"
    r"flex_sarg_ld(?:8|16|32|64)|flex_seh_try_\w+|nb_fast_\w+|nb_sysv_\w+|llvm\.\w+)$"
)
_SP0_GEP_NZ_RE = re.compile(
    r"^\s*%[\w.$-]+\s*=\s*getelementptr(?:\s+inbounds)?(?:\s+(?:nuw|nusw))*\s+i8,\s*ptr\s+%arg_0,\s*i64\s+([1-9]\d*)\s*$"
)
_SP0_STORE_RE = re.compile(
    r"^\s*store\s+i64\s+(%[\w.$-]+|-?\d+|undef|poison),\s*ptr\s+%arg_0,\s*align\s+8(?:,\s*!tbaa\s+!\d+)?\s*$"
)
_SP0_LOAD_RE = re.compile(
    r"^\s*(%[\w.$-]+)\s*=\s*load\s+i64,\s*ptr\s+%arg_0,\s*align\s+8(?:,\s*!tbaa\s+!\d+)?\s*$"
)


def _elide_all_dead_sp0_stores_ir(
    text: str,
    lkf_preserves_arg0: set[str] | frozenset[str] = frozenset(),
) -> tuple[str, int, int]:
    """Whole-kernel interprocedural CFG backward liveness on `*(%arg_0)` (offset 0 = `mem.sp`)."""
    if ", ptr %arg_0" not in text:
        return text, 0, 0

    alias_tgt: dict[str, str] = {}
    for am in _DE_ANY_ALIAS_RE.finditer(text):
        alias_tgt[am.group(1) or am.group(2)] = am.group(3) or am.group(4)

    def _res_alias(s: str) -> str:
        seen: set[str] = set()
        while s in alias_tgt and s not in seen:
            seen.add(s)
            s = alias_tgt[s]
        return s

    non_call_ref: set[str] = set()
    for ln in text.splitlines():
        if "@" not in ln:
            continue
        ls = ln.lstrip()
        if ls.startswith(("define ", "declare ")) or "call " in ls or "invoke " in ls:
            continue
        if " alias " in ls and _DE_NX0_ALIAS_RE.match(ls):
            continue
        for tm in _LKF_SYM_TOK_RE.finditer(ln):
            s = tm.group(1) or tm.group(2)
            non_call_ref.add(s)
            non_call_ref.add(_res_alias(s))

    fn_spans: dict[str, tuple[int, int, str, str, str]] = {}
    parsed_bbs: dict[str, list[tuple[str, list[tuple[int, str]]]]] = {}
    bb_cfg: dict[str, tuple[list[list[int]], list[bool], list[bool]]] = {}
    fn_opaque_arg0: set[str] = set()
    pure_kill_cands: dict[str, tuple[str, int]] = {}
    obs: set[str] = set()

    for m in _UORIG_DEF_RE.finditer(text):
        hdr, nm, params, body, _endb = m.groups()
        fn_spans[nm] = (m.start(), m.end(), hdr, params, body)
        if "%arg_0" not in params:
            continue
        flines = body.splitlines()
        bbs: list[tuple[str, list[tuple[int, str]]]] = []
        cur_lbl = "__entry__"
        cur_lns: list[tuple[int, str]] = []
        for idx, raw_ln in enumerate(flines):
            s = raw_ln.strip()
            if not s or s.startswith(";"):
                continue
            lm = _UORIG_LBL_RE.match(s)
            if lm:
                if cur_lns or cur_lbl != "__entry__":
                    bbs.append((cur_lbl, cur_lns))
                cur_lbl = lm.group(1).strip('"')
                cur_lns = []
            else:
                cur_lns.append((idx, s))
        if cur_lns:
            bbs.append((cur_lbl, cur_lns))
        parsed_bbs[nm] = bbs

        if nm in non_call_ref or "musttail" in body:
            obs.add(nm)
        lbl_to_i = {lbl: i for i, (lbl, _) in enumerate(bbs)}
        preds: list[list[int]] = [[] for _ in bbs]
        is_ret = [False] * len(bbs)
        is_opaque = [False] * len(bbs)
        for bi, (_lbl, lns) in enumerate(bbs):
            if not lns:
                continue
            term = lns[-1][1]
            if term.startswith("ret "):
                is_ret[bi] = True
            elif term.startswith("unreachable"):
                pass
            elif term.startswith(("resume ", "cleanupret ", "catchret ", "indirectbr ")):
                is_opaque[bi] = True
            else:
                for tm_lbl in _UORIG_BR_RE.findall(term):
                    ti = lbl_to_i.get(tm_lbl.strip('"'))
                    if ti is not None:
                        preds[ti].append(bi)
            for _lidx, s in lns:
                if "%arg_0" not in s:
                    continue
                if _SP0_GEP_NZ_RE.match(s) or _SP0_STORE_RE.match(s) or _SP0_LOAD_RE.match(s):
                    continue
                if "call " in s or "invoke " in s:
                    if " asm " in s:
                        continue
                    cm = _UORIG_CALL_RE.search(s)
                    if cm:
                        tgt = _res_alias(cm.group(1))
                        args = cm.group(2)
                        strict_a0 = (
                            args.startswith("ptr %arg_0")
                            and (len(args) == 10 or args[10] == ",")
                            and ("%arg_0" not in args[10:])
                        )
                        if not strict_a0:
                            obs.add(tgt)
                            fn_opaque_arg0.add(nm)
                        continue
                fn_opaque_arg0.add(nm)
        bb_cfg[nm] = (preds, is_ret, is_opaque)

        if "flex_lkf_enter" not in body and "musttail" not in body and "store i64 %__lkf_orig_" in body:
            orig_idx = None
            orig_reg = ""
            for idx, raw_ln in enumerate(flines):
                om = _UORIG_LOAD_ORIG_RE.match(raw_ln)
                if om is not None:
                    orig_idx, orig_reg = idx, om.group(1)
                    break
            if orig_idx is not None:
                oret = re.compile(rf"{re.escape(orig_reg)}(?![\w.$-])")
                rest_re = re.compile(rf"^\s*store i64 {re.escape(orig_reg)}, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$")
                if all(
                    (j == orig_idx) or (not oret.search(rln)) or bool(rest_re.match(rln))
                    for j, rln in enumerate(flines)
                ):
                    seen_st = False
                    ok_p = True
                    for idx, s in (bbs[0][1] if bbs else ()):
                        if _SP0_STORE_RE.match(s):
                            seen_st = True
                            break
                        if idx == orig_idx or _SP0_GEP_NZ_RE.match(s):
                            continue
                        if "%arg_0" in s:
                            ok_p = False
                            break
                    if ok_p and seen_st:
                        pure_kill_cands[nm] = (orig_reg, orig_idx)

    preserves_set = {_res_alias(s.strip('"')) for s in lkf_preserves_arg0}
    may_read_in: set[str] = set(fn_opaque_arg0)
    obs |= fn_opaque_arg0

    def _classify_call(s: str, kills: set[str]) -> str:
        if "%arg_0" not in s:
            return "none"
        if "fear_trap" in s or "llvm.lifetime." in s or "llvm.dbg." in s:
            return "transparent"
        if " asm " in s:
            return "read"
        cm = _UORIG_CALL_RE.search(s)
        if cm is None:
            return "read"
        raw_tgt, args = cm.group(1), cm.group(2)
        if _SP0_TRANSPARENT_EXT_RE.match(raw_tgt):
            return "transparent"
        tgt = _res_alias(raw_tgt)
        strict_a0 = (
            args.startswith("ptr %arg_0")
            and (len(args) == 10 or args[10] == ",")
            and ("%arg_0" not in args[10:])
        )
        if not strict_a0:
            return "read"
        if tgt in kills:
            return "kill"
        if tgt in preserves_set:
            return "transparent"
        if tgt in parsed_bbs:
            return "read" if tgt in may_read_in else "transparent"
        return "read"

    def _analyze_fn(nm: str, ret_live: bool, kills: set[str]) -> tuple[list[bool], list[bool], set[str], set[int]]:
        bbs = parsed_bbs[nm]
        preds, is_ret, is_opaque = bb_cfg[nm]
        nb = len(bbs)
        gen = [False] * nb
        transp = [True] * nb
        for bi, (_lbl, lns) in enumerate(bbs):
            live = False
            killed = False
            for _lidx, s in reversed(lns):
                if _SP0_GEP_NZ_RE.match(s):
                    continue
                if _SP0_STORE_RE.match(s):
                    live = False
                    killed = True
                elif _SP0_LOAD_RE.match(s):
                    live = True
                    killed = False
                elif "%arg_0" in s and ("call " in s or "invoke " in s):
                    kind = _classify_call(s, kills)
                    if kind == "kill":
                        live = False
                        killed = True
                    elif kind == "read":
                        live = True
                        killed = False
                elif "%arg_0" in s:
                    live = True
                    killed = False
            gen[bi] = live
            transp[bi] = (not killed) and (not live)
        live_out = [bool(is_opaque[bi] or (ret_live and is_ret[bi])) for bi in range(nb)]
        live_in = [bool(gen[bi] or (transp[bi] and live_out[bi])) for bi in range(nb)]
        wl = [bi for bi in range(nb) if live_in[bi]]
        inq = set(wl)
        while wl:
            x = wl.pop()
            inq.discard(x)
            for p in preds[x]:
                if not live_out[p]:
                    live_out[p] = True
                    if not live_in[p] and transp[p]:
                        live_in[p] = True
                        if p not in inq:
                            wl.append(p)
                            inq.add(p)
        new_obs: set[str] = set()
        dead_st: set[int] = set()
        for bi, (_lbl, lns) in enumerate(bbs):
            live = live_out[bi]
            for lidx, s in reversed(lns):
                if _SP0_GEP_NZ_RE.match(s):
                    continue
                if "call " in s or "invoke " in s:
                    cm = _UORIG_CALL_RE.search(s) if " asm " not in s else None
                    if cm is not None:
                        tgt = _res_alias(cm.group(1))
                        if live and tgt in parsed_bbs and tgt not in obs:
                            new_obs.add(tgt)
                    kind = _classify_call(s, kills)
                    if kind == "kill":
                        live = False
                    elif kind == "read":
                        live = True
                    continue
                if _SP0_STORE_RE.match(s):
                    if not live:
                        dead_st.add(lidx)
                    live = False
                elif _SP0_LOAD_RE.match(s) or "%arg_0" in s:
                    live = True
        return live_in, live_out, new_obs, dead_st

    for _it in range(32):
        kills = set(pure_kill_cands) - obs
        added_obs: set[str] = set()
        added_rd: set[str] = set()
        for nm in parsed_bbs:
            li, _lo, no, _ds = _analyze_fn(nm, nm in obs, kills)
            added_obs |= no
            if li and li[0] and nm not in may_read_in and nm not in kills:
                added_rd.add(nm)
        if not added_obs and not added_rd:
            break
        obs |= added_obs
        may_read_in |= added_rd

    kills = set(pure_kill_cands) - obs
    repls: list[tuple[int, int, str]] = []
    n_fns = 0
    n_ops = 0
    for nm in parsed_bbs:
        _li, _lo, _no, dead_st = _analyze_fn(nm, nm in obs, kills)
        if not dead_st:
            continue
        start, end, hdr, _params, body = fn_spans[nm]
        flines = body.splitlines()
        kill_lines = set(dead_st)
        if nm in kills:
            orig_reg, orig_idx = pure_kill_cands[nm]
            rest_re = re.compile(rf"^\s*store i64 {re.escape(orig_reg)}, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$")
            all_st = {j for j, ln in enumerate(flines) if rest_re.match(ln)}
            if all_st and all_st <= dead_st:
                kill_lines.add(orig_idx)
        n_fns += 1
        n_ops += len(kill_lines)
        new_body = "\n".join(ln for i, ln in enumerate(flines) if i not in kill_lines)
        repls.append((start, end, hdr + new_body + "\n}"))

    if not repls:
        return text, 0, 0
    repls.sort(key=lambda r: r[0])
    out_parts: list[str] = []
    cur = 0
    for start, end, rep in repls:
        out_parts.append(text[cur:start])
        out_parts.append(rep)
        cur = end
    out_parts.append(text[cur:])
    return "".join(out_parts), n_fns, n_ops


_POST_LKF_ALLOCA_RE = re.compile(r"^\s*(%__lkf_[\w.$-]+)\s*=\s*alloca\s+\[(\d+)\s*x\s*i8\],\s*align\s+16\s*$")
_POST_LKF_P2I_RE = re.compile(r"^(%[\w.$-]+)\s*=\s*ptrtoint\s+ptr\s+(%[\w.$-]+)\s+to\s+i64$")
_POST_LKF_I2P_RE = re.compile(r"^(%[\w.$-]+)\s*=\s*inttoptr\s+i64\s+(%[\w.$-]+)\s+to\s+ptr$")
_POST_LKF_GEP_RE = re.compile(r"^(%[\w.$-]+)\s*=\s*getelementptr(?:\s+inbounds)?(?:\s+(?:nuw|nusw))*\s+i8,\s*ptr\s+(%[\w.$-]+),\s*i64\s+(-?\d+)$")
_POST_LKF_ADD_RE = re.compile(r"^(%[\w.$-]+)\s*=\s*(add|sub|or\s+disjoint)(?:\s+nuw|\s+nsw)*\s+i64\s+(%[\w.$-]+),\s*(-?\d+)$")
_POST_LKF_LD_RE = re.compile(r"^%[\w.$-]+\s*=\s*load(?:\s+volatile)?\s+([^,]+),\s*ptr\s+(%[\w.$-]+)(?:,|$)")
_POST_LKF_ST_RE = re.compile(r"^store(?:\s+volatile)?\s+([^,]+)\s+(%[\w.$-]+|\-?\d+|null|undef|poison|true|false|zeroinitializer),\s*ptr\s+(%[\w.$-]+)(?:,|$)")
_POST_LKF_TOK_RE = re.compile(r"%[\w.$-]+")
_POST_LKF_TY_SZ = {
    "i1": 1, "i8": 1, "i16": 2, "i32": 4, "i64": 8, "ptr": 8,
    "<2 x i64>": 16, "<4 x i32>": 16, "<8 x i16>": 16, "<16 x i8>": 16,
}


_ZERO_STORE_RE = re.compile(
    r"^(\s*)store\s+(i8|i16|i32|i64|ptr)\s+(0|null),\s*ptr\s+(%[A-Za-z0-9_.$-]+)(?:,\s*align\s+\d+)?(?:,\s*![A-Za-z0-9_.]+\s+!\d+)*\s*$"
)
_ZERO_STORE_GEP_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.$-]+)\s*=\s*getelementptr(?:\s+inbounds)?(?:\s+nuw)?(?:\s+nusw)?\s+i8,\s*ptr\s+(%[A-Za-z0-9_.$-]+),\s*i(?:32|64)\s+(-?\d+)\s*$"
)
_ZERO_STORE_ADD_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.$-]+)\s*=\s*add(?:\s+nuw|\s+nsw)*\s+i64\s+(%[A-Za-z0-9_.$-]+),\s*(-?\d+)\s*$"
)
_ZERO_STORE_I2P_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.$-]+)\s*=\s*inttoptr\s+i64\s+(%[A-Za-z0-9_.$-]+)\s+to\s+ptr\s*$"
)
_ZERO_STORE_P2I_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.$-]+)\s*=\s*ptrtoint\s+ptr\s+(%[A-Za-z0-9_.$-]+)\s+to\s+i64\s*$"
)
_ZERO_STORE_SZ = {"i8": 1, "i16": 2, "i32": 4, "i64": 8, "ptr": 8}


def _coalesce_zero_stores_ir(text: str) -> tuple[str, int, int, int]:
    """Coalesce straight-line contiguous non-volatile zero-store runs (>=16 B, <=128 B)
    into tiny shared `private x86_64_sysvcc @__pn_zero_<N>(ptr)` leaf helpers.
    Skips pure `getelementptr` instructions within a run and groups same-root runs
    across interleaved non-aliasing zero-stores within the same basic block.

    Returns `(new_text, num_helpers, num_sites, num_stores_replaced)`.
    """
    if "store " not in text:
        return text, 0, 0, 0

    fn_spans: list[tuple[int, int, str, str]] = []
    for m in _LKF_ANY_FN_DEF_RE.finditer(text):
        hdr, body = m.group(1), m.group(3)
        if (
            "personality " in hdr
            or "invoke " in body
            or "landingpad " in body
            or "catchpad " in body
            or "cleanuppad " in body
            or "llvm.eh." in body
        ):
            continue
        fn_spans.append((m.start(), m.end(), hdr, body))

    if not fn_spans:
        return text, 0, 0, 0

    # First pass: collect candidate sites grouped by total byte length.
    # Each site: (fn_idx, line_idxs_tuple, lo_ptr, total_bytes, indent, n_stores, est_store_b)
    all_sites: list[tuple[int, tuple[int, ...], str, int, str, int, int]] = []
    fn_lines_list: list[list[str]] = []

    def _flush_subrun(fn_idx: int, sub: list[tuple[int, int, int, str, str]]) -> None:
        if len(sub) < 2:
            return
        # sub entries: (line_idx, off, sz, ptr_reg, indent)
        intervals = sorted((off, off + sz) for _, off, sz, _, _ in sub)
        cur_lo, cur_hi = intervals[0]
        for a, b in intervals[1:]:
            if a > cur_hi:
                return
            if b > cur_hi:
                cur_hi = b
        total = cur_hi - cur_lo
        if total < 20 or total > 128:
            return
        if len(sub) < 3:
            return
        lo_ptr = ""
        for _, off, _, preg, _ in sub:
            if off == cur_lo:
                lo_ptr = preg
                break
        if not lo_ptr:
            return
        # Conservative x86-64 byte size per zero store (andq/movq $0, disp(%rX) ~ 6-8 B; narrower ~ 5 B).
        est_b = sum(6 if sz >= 4 else 5 for _, _, sz, _, _ in sub)
        # All store lines in this subrun are replaced at the position of the last store
        # (keeping any skipped interleaved GEPs/add/inttoptr intact and earlier stores removed).
        lidxs = tuple(x[0] for x in sub)
        all_sites.append((fn_idx, lidxs, lo_ptr, total, sub[0][4], len(sub), est_b))

    for fn_idx, (_, _, _, body) in enumerate(fn_spans):
        lines = body.splitlines()
        fn_lines_list.append(lines)
        p_map: dict[str, tuple[str, str, int]] = {}
        i_map: dict[str, tuple[str, str, int]] = {}
        for ln in lines:
            if "getelementptr" in ln:
                gm = _ZERO_STORE_GEP_RE.match(ln)
                if gm is not None:
                    p_map[gm.group(1)] = ("p", gm.group(2), int(gm.group(3)))
            elif "ptrtoint" in ln:
                pm = _ZERO_STORE_P2I_RE.match(ln)
                if pm is not None:
                    i_map[pm.group(1)] = ("p", pm.group(2), 0)
            elif " = add " in ln:
                am = _ZERO_STORE_ADD_RE.match(ln)
                if am is not None:
                    i_map[am.group(1)] = ("i", am.group(2), int(am.group(3)))
            elif "inttoptr" in ln:
                im = _ZERO_STORE_I2P_RE.match(ln)
                if im is not None:
                    p_map[im.group(1)] = ("i", im.group(2), 0)

        def _resolve(reg: str) -> tuple[str, int]:
            kind = "p"
            off = 0
            cur = reg
            for _ in range(16):
                nxt = p_map.get(cur) if kind == "p" else i_map.get(cur)
                if nxt is None:
                    break
                kind, cur, d = nxt
                off += d
            return f"{kind}:{cur}", off

        cur_by_root: dict[str, list[tuple[int, int, int, str, str]]] = {}

        def _flush_all() -> None:
            for sub in cur_by_root.values():
                _flush_subrun(fn_idx, sub)
            cur_by_root.clear()

        for li, ln in enumerate(lines):
            if "store " not in ln:
                if (
                    _ZERO_STORE_GEP_RE.match(ln) is not None
                    or _ZERO_STORE_ADD_RE.match(ln) is not None
                    or _ZERO_STORE_I2P_RE.match(ln) is not None
                    or _ZERO_STORE_P2I_RE.match(ln) is not None
                ):
                    continue
                if cur_by_root:
                    _flush_all()
                continue
            sm = _ZERO_STORE_RE.match(ln)
            if sm is None:
                if cur_by_root:
                    _flush_all()
                continue
            indent, ty, _, preg = sm.groups()
            sz = _ZERO_STORE_SZ[ty]
            root, off = _resolve(preg)
            # Only keep multiple active roots if they are distinct alloca/param names or
            # non-aliasing; wait — unknown pointer roots could alias, so conservatively
            # flush when a non-identical root has a zero store. (Still skips GEPs!)
            if cur_by_root and root not in cur_by_root:
                _flush_all()
            cur_by_root.setdefault(root, []).append((li, off, sz, preg, indent))
        if cur_by_root:
            _flush_all()

    if not all_sites:
        return text, 0, 0, 0

    by_total: dict[int, list[tuple[int, tuple[int, ...], str, int, str, int, int]]] = {}
    for site in all_sites:
        by_total.setdefault(site[3], []).append(site)

    emit_totals: set[int] = set()
    for total, sites in by_total.items():
        n_chunks = total // 8 + (1 if (total % 8) >= 4 else 0) + (1 if (total % 4) >= 2 else 0) + (total & 1)
        helper_cost = 4 + 4 * n_chunks
        net_save = sum(s[6] - 7 for s in sites) - helper_cost
        if len(sites) >= 2 and net_save >= 8:
            emit_totals.add(total)

    if not emit_totals:
        return text, 0, 0, 0

    repl_by_fn: dict[int, list[tuple[tuple[int, ...], str, int]]] = {}
    n_sites = 0
    n_stores = 0
    for fn_idx, lidxs, lo_ptr, total, indent, cnt, _ in all_sites:
        if total not in emit_totals:
            continue
        repl_by_fn.setdefault(fn_idx, []).append((lidxs, f"{indent}call x86_64_sysvcc void @__pn_zero_{total}(ptr {lo_ptr})", cnt))
        n_sites += 1
        n_stores += cnt

    out_parts: list[str] = []
    pos = 0
    for fn_idx, (st, en, hdr, _) in enumerate(fn_spans):
        out_parts.append(text[pos:st])
        if fn_idx not in repl_by_fn:
            out_parts.append(text[st:en])
        else:
            lines = fn_lines_list[fn_idx]
            del_idxs: set[int] = set()
            rep_at: dict[int, str] = {}
            for lidxs, call_ln, _ in repl_by_fn[fn_idx]:
                # Emit the call at the last store position so any interleaved GEPs defining
                # `lo_ptr` (which necessarily precedes its store) dominate the call.
                for li in lidxs[:-1]:
                    del_idxs.add(li)
                rep_at[lidxs[-1]] = call_ln
            new_lines = [rep_at[i] if i in rep_at else ln for i, ln in enumerate(lines) if i not in del_idxs]
            out_parts.append(hdr + "\n".join(new_lines) + "\n}")
        pos = en
    out_parts.append(text[pos:])

    # Emit compact align-1 leaf helpers (zero declarations required).
    helper_defs: list[str] = []
    for total in sorted(emit_totals):
        body_lns: list[str] = []
        off = 0
        while off + 8 <= total:
            pexpr = "%p" if off == 0 else f"%p{off}"
            if off != 0:
                body_lns.append(f"  {pexpr} = getelementptr i8, ptr %p, i64 {off}")
            body_lns.append(f"  store i64 0, ptr {pexpr}, align 1")
            off += 8
        for w, ty in ((4, "i32"), (2, "i16"), (1, "i8")):
            if off + w <= total:
                pexpr = "%p" if off == 0 else f"%p{off}"
                if off != 0:
                    body_lns.append(f"  {pexpr} = getelementptr i8, ptr %p, i64 {off}")
                body_lns.append(f"  store {ty} 0, ptr {pexpr}, align 1")
                off += w
        body_lns.append("  ret void")
        helper_defs.append(
            f"\ndefine private x86_64_sysvcc void @__pn_zero_{total}(ptr %p) noinline nounwind optsize {{\n"
            + "\n".join(body_lns)
            + "\n}\n"
        )
    out_parts.append("".join(helper_defs))
    return "".join(out_parts), len(emit_totals), n_sites, n_stores


def _shrink_post_opt_lkf_allocas_ir(text: str) -> tuple[str, int, int]:
    """Shrink dead post-opt `%__lkf_*` allocas after `lkf_orig`/`dead_lkf_sp` elimination.

    Soundness:
    - Only transforms functions with a single `%__lkf_* = alloca [SZ x i8], align 16` whose
      derived pointers/ints never escape outside known scalar/vector loads, stores, and
      `store i64 %v, ptr %arg_0`.
    - When `%__lkf_*` still stores a frame top `K` to `%arg_0`, `[0, K)` is preserved for
      callees and only unused top tail `align16(max(max_live, K)) < SZ` is trimmed.
    - When no `store` to `%arg_0` remains, trims to exact 16-byte-aligned `[lo, hi)` window
      (or removes the dead `alloca` completely if zero loads/stores remain), rewriting
      constant offsets directly from `%__lkf_*` so every `inbounds` stays non-negative.
    """
    if "%__lkf_" not in text:
        return text, 0, 0
    n_fns = 0
    b_saved = 0

    def _proc_fn(m: re.Match[str]) -> str:
        nonlocal n_fns, b_saved
        hdr, body = m.group(1), m.group(3)
        end_b = "}"
        if "%__lkf_" not in body:
            return m.group(0)
        lines = body.splitlines()
        alloc_hits = []
        for idx, ln in enumerate(lines):
            am = _POST_LKF_ALLOCA_RE.match(ln)
            if am is not None:
                alloc_hits.append((idx, am.group(1), int(am.group(2))))
        if len(alloc_hits) != 1:
            return m.group(0)
        alloc_idx, var, sz = alloc_hits[0]
        p_off: dict[str, int] = {var: 0}
        i_off: dict[str, int] = {}
        deriv_idxs: set[int] = set()
        for _ in range(8):
            changed = False
            for idx, ln in enumerate(lines):
                if idx == alloc_idx or idx in deriv_idxs:
                    continue
                s = ln.strip()
                if "%__lkf_" not in s and not any(t in s for t in ("ptrtoint", "inttoptr", "getelementptr", " = add ", " = sub ", " = or disjoint ")):
                    continue
                mp = _POST_LKF_P2I_RE.match(s)
                if mp is not None and mp.group(2) in p_off:
                    i_off[mp.group(1)] = p_off[mp.group(2)]
                    deriv_idxs.add(idx)
                    changed = True
                    continue
                mi = _POST_LKF_I2P_RE.match(s)
                if mi is not None and mi.group(2) in i_off:
                    p_off[mi.group(1)] = i_off[mi.group(2)]
                    deriv_idxs.add(idx)
                    changed = True
                    continue
                mg = _POST_LKF_GEP_RE.match(s)
                if mg is not None and mg.group(2) in p_off:
                    p_off[mg.group(1)] = p_off[mg.group(2)] + int(mg.group(3))
                    deriv_idxs.add(idx)
                    changed = True
                    continue
                ma = _POST_LKF_ADD_RE.match(s)
                if ma is not None and ma.group(3) in i_off:
                    op_a, base_o, imm_a = ma.group(2), i_off[ma.group(3)], int(ma.group(4))
                    if op_a == "add":
                        i_off[ma.group(1)] = base_o + imm_a
                        deriv_idxs.add(idx)
                        changed = True
                    elif op_a == "sub":
                        i_off[ma.group(1)] = base_o - imm_a
                        deriv_idxs.add(idx)
                        changed = True
                    elif base_o >= 0 and imm_a >= 0 and (base_o & imm_a) == 0:
                        i_off[ma.group(1)] = base_o | imm_a
                        deriv_idxs.add(idx)
                        changed = True
            if not changed:
                break
        toks = set(p_off) | set(i_off)
        min_o = sz
        max_o = 0
        stores_arg0: list[int] = []
        mem_idxs: dict[int, tuple[str, int, int, str]] = {}
        has_vec16 = False
        for idx, ln in enumerate(lines):
            if idx == alloc_idx or idx in deriv_idxs:
                continue
            s = ln.strip()
            if not s or "%" not in s:
                continue
            ltoks = _POST_LKF_TOK_RE.findall(s)
            if not any(t in toks for t in ltoks):
                continue
            ml = _POST_LKF_LD_RE.match(s)
            if ml is not None and ml.group(2) in p_off:
                ty = ml.group(1).strip()
                w = _POST_LKF_TY_SZ.get(ty)
                if w is None:
                    return m.group(0)
                o = p_off[ml.group(2)]
                if o < 0 or o + w > sz:
                    return m.group(0)
                if w == 16:
                    has_vec16 = True
                min_o = min(min_o, o)
                max_o = max(max_o, o + w)
                mem_idxs[idx] = ("ld", o, w, ml.group(2))
                continue
            ms = _POST_LKF_ST_RE.match(s)
            if ms is not None:
                ty, val_tok, dst_tok = ms.group(1).strip(), ms.group(2), ms.group(3)
                if dst_tok == "%arg_0" and ty == "i64" and val_tok in i_off:
                    k_off = i_off[val_tok]
                    if k_off < 0 or k_off > sz:
                        return m.group(0)
                    stores_arg0.append(k_off)
                    continue
                if dst_tok in p_off and val_tok not in toks:
                    w = _POST_LKF_TY_SZ.get(ty)
                    if w is None:
                        return m.group(0)
                    o = p_off[dst_tok]
                    if o < 0 or o + w > sz:
                        return m.group(0)
                    if w == 16:
                        has_vec16 = True
                    min_o = min(min_o, o)
                    max_o = max(max_o, o + w)
                    mem_idxs[idx] = ("st", o, w, dst_tok)
                    continue
            return m.group(0)
        if stores_arg0:
            hi = max(max_o, max(stores_arg0))
            new_sz = ((hi + 15) // 16) * 16
            if not (0 < new_sz < sz):
                return m.group(0)
            indent = lines[alloc_idx][: len(lines[alloc_idx]) - len(lines[alloc_idx].lstrip())]
            lines[alloc_idx] = f"{indent}{var} = alloca [{new_sz} x i8], align 16"
            n_fns += 1
            b_saved += sz - new_sz
            return hdr + "\n".join(lines) + "\n" + end_b
        # Zero stores to %arg_0: completely private local buffer.
        if max_o == 0:
            out_lines = [ln for i, ln in enumerate(lines) if i != alloc_idx and i not in deriv_idxs]
            n_fns += 1
            b_saved += sz
            return hdr + "\n".join(out_lines) + "\n" + end_b
        # Sparse interval compaction + align-8 down-alignment when zero 16-byte vector ops exist.
        al = 16 if has_vec16 else 8
        raw_ivs = sorted((o, o + w) for _, o, w, _ in mem_idxs.values())
        merged: list[tuple[int, int]] = []
        for a, b in raw_ivs:
            if merged and a <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], b))
            else:
                merged.append((a, b))
        iv_map: list[tuple[int, int, int]] = []  # (src_lo, src_hi, dst_base)
        cur_dst = 0
        for a, b in merged:
            # Preserve modulo-`al` offset within each interval so load/store alignments remain exact.
            rem = a % al
            if cur_dst % al != rem:
                cur_dst = ((cur_dst + al - 1) // al) * al + rem
            iv_map.append((a, b, cur_dst))
            cur_dst += (b - a)
        new_sz = max(al, ((cur_dst + al - 1) // al) * al)
        identity_map = all(dst == a for a, _, dst in iv_map)
        if not (0 < new_sz < sz) and (al == 16):
            return m.group(0)
        if new_sz > sz:
            return m.group(0)
        if identity_map:
            indent = lines[alloc_idx][: len(lines[alloc_idx]) - len(lines[alloc_idx].lstrip())]
            lines[alloc_idx] = f"{indent}{var} = alloca [{new_sz} x i8], align {al}"
            n_fns += 1
            b_saved += sz - new_sz
            return hdr + "\n".join(lines) + "\n" + end_b

        def _remap_off(orig_o: int) -> int:
            for a, b, dst in iv_map:
                if a <= orig_o < b:
                    return dst + (orig_o - a)
            return orig_o

        out_lines = []
        seq = 0
        for i, ln in enumerate(lines):
            if i == alloc_idx:
                indent = ln[: len(ln) - len(ln.lstrip())]
                out_lines.append(f"{indent}{var} = alloca [{new_sz} x i8], align {al}")
            elif i in deriv_idxs:
                continue
            elif i in mem_idxs:
                _kind, o, _w, old_p = mem_idxs[i]
                new_o = _remap_off(o)
                indent = ln[: len(ln) - len(ln.lstrip())]
                if new_o == 0:
                    repl_p = var
                else:
                    seq += 1
                    repl_p = f"%__lkfs_{seq}"
                    out_lines.append(f"{indent}{repl_p} = getelementptr inbounds i8, ptr {var}, i64 {new_o}")
                out_lines.append(re.sub(rf"{re.escape(old_p)}(?![A-Za-z0-9_.$-])", repl_p, ln))
            else:
                out_lines.append(ln)
        n_fns += 1
        b_saved += sz - new_sz
        return hdr + "\n".join(out_lines) + "\n" + end_b

    return _LKF_ANY_FN_DEF_RE.sub(_proc_fn, text), n_fns, b_saved


_DA0_HDR_RE = re.compile(r'^(define [^\n]*\bx86_64_sysvcc\b[^\n]*@("?[^\s("]+"?)\()')
_DA0_ORIG_RE = re.compile(r"^\s*(%__lkf_orig_\d+)\s*=\s*load i64, ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$")
_DA0_ST_RE = re.compile(r"^\s*store i64 (%__lkf_(?:nsp|orig)_\d+), ptr %arg_0, align 8(?:, !tbaa !\d+)?\s*$")
_DA0_CALL_RE = re.compile(r'^(\s*(?:%[\w.$-]+\s*=\s*)?(?:tail\s+|notail\s+)?call\s+[^\n]*@("?[^\s("]+"?)\()')
_DA0_REF_RE = re.compile(r'@("?[^\s(,)=]+"?)')
_DA0_P0_RE = re.compile(r"^ptr(?:\s+[^,]+?)?\s+%arg_0\s*(?:,\s*(.*)|\s*)$")


def _drop_dead_arg0_ir(
    text: str,
    api_syms: frozenset[str] | set[str] = frozenset(),
) -> tuple[str, int, int, int]:
    """Drop unused first `ptr %arg_0` parameter from non-exported, non-address-taken
    `x86_64_sysvcc` functions (fixed-point across pure pass-through callers and functions
    whose only `%arg_0` use is saving/restoring `%__lkf_orig`/`%__lkf_nsp`).

    Rewriting `@F(ptr %arg_0, A1, ...)` -> `@F(A1, ...)` eliminates `mov %rbx, %rdi` at
    every call site, shifts arguments down one SysV register slot (turning 7-arg calls
    register-only!), and frees `%rbx` + callee-saved push/pop pairs in callers.
    Returns `(new_text, n_fns, n_calls_rewritten, n_lkf_ops_dropped)`.
    """
    if "%arg_0" not in text or "x86_64_sysvcc" not in text:
        return text, 0, 0, 0
    lead_nl = not text.startswith("\n")
    chunks = ("\n" + text if lead_nl else text).split("\ndefine ")

    # Collect protected symbols: explicit api_syms, aliases, declarations, and any non-call ref.
    protected: set[str] = {s.strip('"') for s in api_syms}
    for ln in chunks[0].splitlines():
        if ln.startswith(("declare ", "@")) or " = " in ln:
            for rm in _DA0_REF_RE.finditer(ln):
                protected.add(rm.group(1).strip('"'))
    if len(chunks) > 1:
        # Check tail after last function's closing brace for globals/aliases/metadata refs.
        last_ch = chunks[-1]
        end_last = last_ch.find("\n}")
        if end_last >= 0:
            for rm in _DA0_REF_RE.finditer(last_ch[end_last + 2 :]):
                protected.add(rm.group(1).strip('"'))

    def _hdr_params(hdr_raw: str, open_end: int) -> tuple[str, int] | None:
        depth = 1
        k = open_end
        n_h = len(hdr_raw)
        while k < n_h:
            ch_k = hdr_raw[k]
            if ch_k == "(":
                depth += 1
            elif ch_k == ")":
                depth -= 1
                if depth == 0:
                    return hdr_raw[open_end:k], k
            k += 1
        return None

    # Parse every `define` taking `ptr ... %arg_0` as param 0.
    fn_info: dict[str, tuple[int, str, list[str], bool, set[int]]] = {}
    for ci in range(1, len(chunks)):
        ch = chunks[ci]
        nl = ch.find("\n")
        if nl < 0:
            continue
        hdr_raw = "define " + ch[:nl]
        body = ch[nl + 1 :]
        end_b = body.find("\n}")
        body_in = body[:end_b] if end_b >= 0 else body
        # Track non-call references inside function bodies (address-taken / invoke / musttail).
        for ln in body_in.splitlines():
            if "@" not in ln:
                continue
            cm = _DA0_CALL_RE.match(ln)
            if cm is not None and " asm " not in ln:
                # Only the callee itself is a direct call target; any `@sym` inside args is protected.
                args_part = ln[cm.end() :]
                for rm in _DA0_REF_RE.finditer(args_part):
                    protected.add(rm.group(1).strip('"'))
                # Check if callee appears as `musttail` or `invoke` via fallback below.
            else:
                for rm in _DA0_REF_RE.finditer(ln):
                    protected.add(rm.group(1).strip('"'))
        hm = _DA0_HDR_RE.match(hdr_raw)
        if hm is None:
            continue
        nm = hm.group(2).strip('"')
        parsed = _hdr_params(hdr_raw, hm.end())
        if parsed is None:
            continue
        params_s, _ = parsed
        if _DA0_P0_RE.match(params_s.strip()) is None:
            continue
        if "musttail" in body_in or "invoke " in body_in or "byval" in params_s or "sret" in params_s:
            protected.add(nm)
            continue
        if nm in protected:
            continue
        blines = body_in.splitlines()
        lkf_kill: set[int] = set()
        orig_vars: set[str] = set()
        callees: list[str] = []
        direct_use = False
        for li, ln in enumerate(blines):
            if "%arg_0" not in ln:
                continue
            om = _DA0_ORIG_RE.match(ln)
            if om is not None:
                orig_vars.add(om.group(1))
                lkf_kill.add(li)
                continue
            sm = _DA0_ST_RE.match(ln)
            if sm is not None:
                lkf_kill.add(li)
                continue
            cm = _DA0_CALL_RE.match(ln)
            if cm is not None and " asm " not in ln:
                cp = _split_top_level_call_parens(ln, cm.end())
                if cp is not None:
                    args_l, _ = cp
                    if args_l and re.match(r"^ptr(?:\s+[^,]+?)?\s+%arg_0$", args_l[0].strip()):
                        if all("%arg_0" not in a for a in args_l[1:]):
                            callees.append(cm.group(2).strip('"'))
                            continue
            direct_use = True
            break
        if direct_use:
            continue
        # Ensure `%__lkf_orig_*` vars are not referenced outside deleted save/restore lines.
        if orig_vars:
            ok_orig = True
            for li, ln in enumerate(blines):
                if li in lkf_kill:
                    continue
                if any(ov in ln and re.search(rf"{re.escape(ov)}(?![\w.$-])", ln) for ov in orig_vars):
                    ok_orig = False
                    break
            if not ok_orig:
                continue
        fn_info[nm] = (ci, hdr_raw, callees, bool(lkf_kill), lkf_kill)

    dead: set[str] = set()
    for _ in range(32):
        added = 0
        for nm, (_ci, _hdr, callees, _hk, _lk) in fn_info.items():
            if nm in dead or nm in protected:
                continue
            if all(c in dead for c in callees):
                dead.add(nm)
                added += 1
        if not added:
            break
    if not dead:
        return text, 0, 0, 0

    n_fns = 0
    n_calls = 0
    n_lkf_ops = 0
    for ci in range(1, len(chunks)):
        ch = chunks[ci]
        nl = ch.find("\n")
        if nl < 0:
            continue
        hdr_raw = "define " + ch[:nl]
        body = ch[nl + 1 :]
        end_b = body.find("\n}")
        body_in = body[:end_b] if end_b >= 0 else body
        body_tail = body[end_b:] if end_b >= 0 else ""

        hm = _DA0_HDR_RE.match(hdr_raw)
        nm_cur = hm.group(2).strip('"') if hm is not None else ""
        changed = False
        lkf_kill_cur: set[int] = set()
        if nm_cur in dead and hm is not None:
            parsed = _hdr_params(hdr_raw, hm.end())
            if parsed is not None:
                params_s, close_pos = parsed
                pm = _DA0_P0_RE.match(params_s.strip())
                if pm is not None:
                    rest = pm.group(1) or ""
                    hdr_raw = hdr_raw[: hm.end()] + rest + hdr_raw[close_pos:]
                    lkf_kill_cur = fn_info[nm_cur][4]
                    n_fns += 1
                    n_lkf_ops += len(lkf_kill_cur)
                    changed = True

        blines = body_in.splitlines()
        new_blines: list[str] = []
        for li, ln in enumerate(blines):
            if li in lkf_kill_cur:
                continue
            cm = _DA0_CALL_RE.match(ln)
            if cm is not None and " asm " not in ln:
                tgt = cm.group(2).strip('"')
                if tgt in dead:
                    cp = _split_top_level_call_parens(ln, cm.end())
                    if cp is not None:
                        args_l, tr = cp
                        if args_l and args_l[0].strip().startswith("ptr "):
                            new_args = ",".join(args_l[1:]).lstrip()
                            ln = ln[: cm.end()] + new_args + ")" + tr
                            n_calls += 1
                            changed = True
            new_blines.append(ln)
        if changed:
            chunks[ci] = hdr_raw[7:] + "\n" + "\n".join(new_blines) + body_tail
    res = "\ndefine ".join(chunks)
    return (res[1:] if lead_nl and res.startswith("\n") else res), n_fns, n_calls, n_lkf_ops


_RA_STORE_RE = re.compile(
    r"^\s*store\s+(?:volatile\s+)?i64\s+ptrtoint\s+\(ptr\s+getelementptr\s+\(i8,\s+ptr\s+@__nt_rva_0,\s+i64\s+\d+\)\s+to\s+i64\),\s+ptr\s+(%[\w.$-]+),"
)
_RA_P2I_LKF_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*ptrtoint\s+ptr\s+(%__lkf_\d+)\s+to\s+i64\s*$")
_RA_ADD_OFF_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*(?:add|or\s+disjoint)\s+i64\s+(%[\w.$-]+),\s+(-?\d+)\s*$")
_RA_I2P_RE = re.compile(r"^\s*(%[\w.$-]+)\s*=\s*inttoptr\s+i64\s+(%[\w.$-]+)\s+to\s+ptr\s*$")
_RA_CALL_TGT_RE = re.compile(r'\b(?:tail\s+|musttail\s+)?call\s+[^\n]*@("?[^\s("]+"?)\(')
_RA_STORE_ANY_RE = re.compile(r"^\s*store\s+(?:volatile\s+)?(?:i\d+|ptr)\s+[^\n]+,\s+ptr\s+(%[\w.$-]+),")
_RA_LOAD_ANY_RE = re.compile(r"^\s*%[\w.$-]+\s*=\s*load\s+(?:volatile\s+)?(?:i\d+|ptr)\s*,\s*ptr\s+(%[\w.$-]+)\b")
_RA_ENTER_NO_RA_RE = re.compile(r'\bcall\s+\{\s*i64,\s*ptr\s*\}\s+asm\s+sideeffect\s+"call\s+flex_lkf_enter(?:_s2|_s16|_s24)?"')
_RA_NOARG0_RE = re.compile(r"^(?:nb_fast_|nb_sysv_)")


def _scrub_dead_retaddr_stores_ir(
    text: str,
    lkf_no_ra_names: frozenset[str] | set[str] = frozenset(),
    reads_retaddr_keys: frozenset[str] | set[str] = frozenset(),
) -> tuple[str, int, int]:
    """Delete provably dead fake stock return-address stores into private `%__lkf_*` frames.

    Matches `store [volatile] i64 ptrtoint (ptr getelementptr (i8, ptr @__nt_rva_0, i64 RVA) to i64), ptr %p`
    only when:
      1. The enclosing function is NOT a Win64 SEH handler proc (`personality @__C_specific_handler`).
      2. `%p` is strictly derived from a local `%__lkf_*` alloca at a known constant byte offset.
      3. Before any intervening read of that slot (or any unknown/aliased load, escape, or branch),
         the basic block hits one of:
         - `ret ...` (local `%__lkf_*` frame dies);
         - an overwriting `store` to the exact same `(lkf_base, offset)` 8-byte slot;
         - a call to `nb_fast_*` / `nb_sysv_*` (no `%arg_0` parameter) with no `%__lkf_*` arg;
         - a call to a defined function proven to immediately replace `(%arg_0)` with its own
           `%__lkf_*` without reading incoming `[entry_sp+0]` (never `flex_lkf_enter_ra*` and
           never in `reads_retaddr_keys`), with no other `%__lkf_*`-derived argument passed.
    Returns `(new_text, n_fns, n_stores_deleted)`.
    """
    if "@__nt_rva_0" not in text or "%__lkf_" not in text:
        return text, 0, 0
    ra_set = set(reads_retaddr_keys)
    ra_46 = {k[:46] for k in ra_set if len(k) >= 46}

    def _is_ra_sensitive(sym: str) -> bool:
        s = sym.strip('"')
        if s in ra_set:
            return True
        m_fn = re.search(r"(f_[A-Za-z0-9_]+)(?:\$|$)", s)
        if m_fn is not None:
            fn_k = m_fn.group(1)
            if fn_k in ra_set or (len(fn_k) == 46 and fn_k in ra_46):
                return True
        return False

    # Collect defined callees proven to ignore incoming [entry_sp+0] (never flex_lkf_enter_ra*).
    no_ra_callees: set[str] = set()
    for nm in lkf_no_ra_names:
        s = nm.strip('"')
        if not _is_ra_sensitive(s):
            no_ra_callees.add(s)
    for m in _LKF_ANY_FN_DEF_RE.finditer(text):
        hdr, nm, body = m.group(1), m.group(2).strip('"'), m.group(3)
        if "%arg_0" not in hdr or "flex_lkf_enter_ra" in body or _is_ra_sensitive(nm):
            continue
        if _RA_ENTER_NO_RA_RE.search(body):
            no_ra_callees.add(nm)
    for nm in _find_lkf_preserves_arg0_any(text):
        s = nm.strip('"')
        if not _is_ra_sensitive(s):
            no_ra_callees.add(s)
    # Remove any callee whose definition contains `flex_lkf_enter_ra` (belt-and-suspenders).
    for m in _LKF_ANY_FN_DEF_RE.finditer(text):
        if "flex_lkf_enter_ra" in m.group(3):
            no_ra_callees.discard(m.group(2).strip('"'))

    lead_nl = not text.startswith("\n")
    chunks = ("\n" + text if lead_nl else text).split("\ndefine ")
    out_parts = [chunks[0]]
    n_fns = 0
    n_del = 0
    for ch in chunks[1:]:
        if "@__nt_rva_0" not in ch or "%__lkf_" not in ch:
            out_parts.append(ch)
            continue
        lines = ch.splitlines()
        if lines and "personality ptr @__C_specific_handler" in lines[0]:
            out_parts.append(ch)
            continue
        lkf_int: dict[str, tuple[str, int]] = {}
        lkf_ptr: dict[str, tuple[str, int]] = {}
        for ln in lines:
            mp = _RA_P2I_LKF_RE.match(ln)
            if mp is not None:
                lkf_int[mp.group(1)] = (mp.group(2), 0)
        if not lkf_int:
            out_parts.append(ch)
            continue
        for _ in range(4):
            changed = False
            for ln in lines:
                ma = _RA_ADD_OFF_RE.match(ln)
                if ma is not None and ma.group(2) in lkf_int and ma.group(1) not in lkf_int:
                    b, o = lkf_int[ma.group(2)]
                    lkf_int[ma.group(1)] = (b, o + int(ma.group(3)))
                    changed = True
            if not changed:
                break
        for ln in lines:
            mi = _RA_I2P_RE.match(ln)
            if mi is not None and mi.group(2) in lkf_int:
                lkf_ptr[mi.group(1)] = lkf_int[mi.group(2)]
        if not lkf_ptr:
            out_parts.append(ch)
            continue
        # Any SSA var derived from an `%__lkf_*` (ptr or int) cannot be passed directly to a call.
        lkf_vars: set[str] = set(lkf_int) | set(lkf_ptr)
        for ln in lines:
            m_al = re.match(r"^\s*(%__lkf_\d+)\s*=\s*alloca\b", ln)
            if m_al is not None:
                lkf_vars.add(m_al.group(1))
        # Also mark any pointer passed to a store/gep/call other than %arg_0 / RA store.
        def _has_lkf_var_arg(call_ln: str) -> bool:
            cp_idx = call_ln.find("(")
            if cp_idx < 0:
                return True
            args_part = call_ln[cp_idx + 1 :]
            for v in re.findall(r"%[\w.$-]+", args_part):
                if v in lkf_vars:
                    return True
            return False

        kill: set[int] = set()
        n_ln = len(lines)
        for i, ln in enumerate(lines):
            sm = _RA_STORE_RE.match(ln)
            if sm is None:
                continue
            pv = sm.group(1)
            slot = lkf_ptr.get(pv)
            if slot is None:
                continue
            base_k, off_k = slot
            dead = False
            for j in range(i + 1, n_ln):
                jl = lines[j]
                sj = jl.strip()
                if not sj:
                    continue
                if sj.endswith(":") or sj.startswith(("br ", "switch ", "unreachable", "invoke ", "indirectbr ")):
                    break
                if sj.startswith("ret "):
                    dead = True
                    break
                cm = _RA_CALL_TGT_RE.search(jl)
                if cm is not None:
                    if " asm " in jl or "indirect" in jl:
                        break
                    tgt = cm.group(1).strip('"')
                    if _has_lkf_var_arg(jl):
                        break
                    if _RA_NOARG0_RE.match(tgt) or tgt in no_ra_callees:
                        dead = True
                    break
                if " atomicrmw " in jl or " cmpxchg " in jl or " fence " in jl or " asm " in jl:
                    break
                # Check loads: only non-overlapping proven lkf_ptr or %arg_0 loads are safe.
                lm = _RA_LOAD_ANY_RE.match(jl)
                if lm is not None:
                    lpv = lm.group(1)
                    if lpv == "%arg_0":
                        continue
                    lslot = lkf_ptr.get(lpv)
                    if lslot is not None and (lslot[0] != base_k or abs(lslot[1] - off_k) >= 8):
                        continue
                    break
                # Check stores: exact overwrite of same 8 B slot proves the prior store dead;
                # non-overlapping proven lkf_ptr or %arg_0 stores are safe; anything else aborts.
                stm = _RA_STORE_ANY_RE.match(jl)
                if stm is not None:
                    spv = stm.group(1)
                    if spv == "%arg_0":
                        continue
                    sslot = lkf_ptr.get(spv)
                    if sslot is not None:
                        if sslot[0] == base_k and sslot[1] == off_k and (
                            " i64 " in jl or " ptr " in jl
                        ):
                            dead = True
                            break
                        if sslot[0] != base_k or abs(sslot[1] - off_k) >= 8:
                            continue
                    break
                # If `pv` itself is referenced by anything else (e.g. gep/phi/select/icmp), abort.
                if pv in jl and re.search(rf"{re.escape(pv)}(?![\w.$-])", jl):
                    break
            if dead:
                kill.add(i)
        if kill:
            n_fns += 1
            n_del += len(kill)
            out_parts.append("\n".join(ln for i, ln in enumerate(lines) if i not in kill))
        else:
            out_parts.append(ch)
    res = "\ndefine ".join(out_parts)
    return (res[1:] if lead_nl and res.startswith("\n") else res), n_fns, n_del


def _eliminate_dead_lkf_sp_pairs(
    text: str,
    lkf_names: frozenset[str] | set[str],
    *,
    allow_empty: bool = False,
) -> tuple[str, int]:
    """Delete dead `store new_sp, (%arg_0); call G; store old_sp, (%arg_0)` pairs for `G in lkf_names`.

    Soundness: every `G` in `lkf_names` strictly ignores incoming `(%arg_0)` (immediately overwrites
    it with its own stack-local kframe top) and restores the saved incoming value on every `ret`.
    When `(%arg_0)` holds value epoch `E` before `store new_sp`, deleting both stores leaves
    `(%arg_0)` identically equal to `E` before, after `G` returns, and at `store old_sp`.
    Non-zero GEPs (`%arg_0 + off`, `off != 0`) do not alias offset `0` and preserve pending stores.
    When `allow_empty=True`, also delete dead overwrite chains, consecutive identical stores,
    redundant loads within the same BB, and unobserved stores before `fear_trap`.
    """
    if (not lkf_names and not allow_empty) or ", ptr %arg_0" not in text:
        return text, 0
    tot_del = 0

    def _proc_fn(m: re.Match[str]) -> str:
        nonlocal tot_del
        hdr, body = m.group(1), m.group(3)
        if "%arg_0" not in hdr or ", ptr %arg_0" not in body:
            return m.group(0)
        lines = body.splitlines()
        escaped_slots: set[str] = set()
        for ln in lines:
            if "%slot_" not in ln:
                continue
            if (
                _LKF_ALLOCA_SLOT_RE.match(ln)
                or _LKF_LD_SLOT_RE.match(ln)
                or _LKF_ST_SLOT_RE.match(ln)
            ):
                continue
            for tok in _LKF_SLOT_TOK_RE.findall(ln):
                escaped_slots.add(tok)
        kill: set[int] = set()
        subst: dict[str, str] = {}
        epoch = 1
        reg_ep: dict[str, int] = {}
        slot_ep: dict[str, int] = {}
        pend_list: list[int] = []
        base_ep: int | None = None
        pend_saw_lkf = False
        cur_val: str | None = None
        cur_ep: int | None = None
        for i, ln in enumerate(lines):
            s = ln.strip()
            if not s:
                continue
            if s.endswith(":"):
                epoch += 1
                reg_ep.clear()
                slot_ep.clear()
                pend_list.clear()
                base_ep = None
                pend_saw_lkf = False
                cur_val = None
                cur_ep = None
                continue
            gm = _LKF_GEP_NZ_RE.match(ln)
            if gm is not None and int(gm.group(1)) != 0:
                continue
            lm = _LKF_LD_ARG0_RE.match(ln)
            if lm is not None:
                reg = lm.group(1)
                if allow_empty and cur_val is not None:
                    kill.add(i)
                    subst[reg] = cur_val
                    if cur_ep is not None:
                        reg_ep[reg] = cur_ep
                    continue
                pend_list.clear()
                base_ep = None
                pend_saw_lkf = False
                cur_val = reg
                cur_ep = epoch
                reg_ep[reg] = epoch
                continue
            lsm = _LKF_LD_SLOT_RE.match(ln)
            if lsm is not None:
                reg, sl = lsm.group(1), lsm.group(2)
                if sl not in escaped_slots and sl in slot_ep:
                    reg_ep[reg] = slot_ep[sl]
                else:
                    reg_ep.pop(reg, None)
                continue
            ssm = _LKF_ST_SLOT_RE.match(ln)
            if ssm is not None:
                val, sl = ssm.group(1), ssm.group(2)
                if sl not in escaped_slots and val in reg_ep:
                    slot_ep[sl] = reg_ep[val]
                else:
                    slot_ep.pop(sl, None)
                continue
            sm = _LKF_ST_ARG0_RE.match(ln)
            if sm is not None:
                val = sm.group(1)
                if allow_empty and cur_val == val:
                    kill.add(i)
                    continue
                if pend_list:
                    if (pend_saw_lkf or allow_empty) and base_ep is not None and reg_ep.get(val) == base_ep:
                        kill.update(pend_list)
                        kill.add(i)
                        epoch = base_ep
                        cur_val = val
                        cur_ep = base_ep
                        pend_list.clear()
                        base_ep = None
                        pend_saw_lkf = False
                        continue
                    if allow_empty:
                        kill.update(pend_list)
                        pend_list = [i]
                        pend_saw_lkf = False
                        epoch += 1
                        cur_val = val
                        cur_ep = epoch
                        reg_ep[val] = epoch
                        continue
                base_ep = epoch
                pend_list = [i]
                pend_saw_lkf = False
                epoch += 1
                cur_val = val
                cur_ep = epoch
                reg_ep[val] = epoch
                continue
            cm = (_LKF_ANY_CALL_ARG0_RE if allow_empty else _LKF_CALL_ARG0_RE).match(ln)
            if cm is not None:
                if cm.group(1) in lkf_names:
                    pend_saw_lkf = True
                    continue
                if _LKF_SAFE_CAL_RE.search(ln):
                    continue
                epoch += 1
                pend_list.clear()
                base_ep = None
                pend_saw_lkf = False
                cur_val = None
                cur_ep = None
                continue
            if "%arg_0" in ln:
                epoch += 1
                pend_list.clear()
                base_ep = None
                pend_saw_lkf = False
                cur_val = None
                cur_ep = None
            elif allow_empty and ("call " in s or "invoke " in s):
                if _LKF_FEAR_TRAP_RE.search(s) is not None and pend_list:
                    kill.update(pend_list)
                    pend_list.clear()
                    base_ep = None
                    pend_saw_lkf = False
                    cur_val = None
                    cur_ep = None
                    continue
                # Direct calls without `%arg_0` cannot observe `%arg_0`; indirect calls reset conservatively.
                if re.search(r"\b(?:call|invoke)\b[^\n@]*%[\w.$-]+\(", s):
                    epoch += 1
                    pend_list.clear()
                    base_ep = None
                    pend_saw_lkf = False
                    cur_val = None
                    cur_ep = None
                if "invoke " in s:
                    epoch += 1
                    reg_ep.clear()
                    slot_ep.clear()
                    pend_list.clear()
                    base_ep = None
                    pend_saw_lkf = False
                    cur_val = None
                    cur_ep = None
            elif s.startswith(("br ", "ret ", "switch ", "unreachable")):
                epoch += 1
                reg_ep.clear()
                slot_ep.clear()
                pend_list.clear()
                base_ep = None
                pend_saw_lkf = False
                cur_val = None
                cur_ep = None
        if not kill:
            return m.group(0)
        tot_del += len(kill)
        kept = [ln for i, ln in enumerate(lines) if i not in kill]
        if subst:
            def _res_sub(r: str) -> str:
                seen: set[str] = set()
                while r in subst and r not in seen:
                    seen.add(r)
                    r = subst[r]
                return r
            flat = {k: _res_sub(v) for k, v in subst.items()}
            sub_re = re.compile(
                "(?:" + "|".join(re.escape(k) for k in sorted(flat, key=len, reverse=True)) + r")(?![\w.$-])"
            )
            kept = [sub_re.sub(lambda mm: flat[mm.group(0)], ln) if "%" in ln else ln for ln in kept]
        return hdr + "\n".join(kept) + "\n}"

    return (_LKF_ANY_FN_DEF_RE if allow_empty else _LKF_FN_DEF_RE).sub(_proc_fn, text), tot_del


_SEH_LD_CALL_RE = re.compile(
    r'^(\s*)(?:(%[\w.$-]+)\s*=\s*)?(?:tail\s+)?call\s+fastcc\s+(?:noundef\s+)?i64\s+@"?blood\$fear_out_fear_out\.fear_load_u(8|16|32|64)\$[0-9a-f]+"?\(\s*ptr\s+%arg_0\s*,\s*i64\s+(?:noundef\s+)?([^)]+?)\s*\)\s*$'
)
_SEH_ST_CALL_RE = re.compile(
    r'^(\s*)(?:(%[\w.$-]+)\s*=\s*)?(?:tail\s+)?call\s+fastcc\s+(?:noundef\s+)?(?:i8|void)\s+@"?blood\$fear_out_fear_out\.fear_store_u(8|16|32|64)\$[0-9a-f]+"?\(\s*ptr\s+%arg_0\s*,\s*i64\s+(?:noundef\s+)?([^,]+?)\s*,\s*i64\s+(?:noundef\s+)?([^)]+?)\s*\)\s*$'
)
_SEH_PURE_PFX = (
    "fear_add", "fear_sub", "fear_mul", "fear_and", "fear_or", "fear_xor", "fear_not", "fear_neg",
    "fear_shl", "fear_shr", "fear_sar", "fear_rol", "fear_ror", "fear_trunc", "fear_zext", "fear_sext",
    "fear_mask", "fear_eq", "fear_ne", "fear_ult", "fear_ule", "fear_ugt", "fear_uge", "fear_slt",
    "fear_sle", "fear_sgt", "fear_sge", "fear_select", "fear_undef", "fear_img_va", "fear_bswap",
    "fear_popcnt", "fear_parity", "fear_gs_load", "fear_ctz", "fear_clz", "fear_seh_",
    "llvm.",
)
_SEH_ANY_CALL_RE = re.compile(
    r'^(\s*)(?:(%[\w.$-]+)\s*=\s*)?(?:tail |musttail )?call\s+(?:(fastcc|x86_64_sysvcc|ccc|win64cc)\s+)?((?:(?:noundef|zeroext|signext|noalias|nonnull|readonly|writeonly|inreg|align \d+|dereferenceable\(\d+\))\s+)*)(\S+)\s+@("[^"]+"|[\w.$]+)\((.*)\)(\s*(?:#\d+)?[^\n]*)$'
)
_SEH_INVOKE_CALLEE_RE = re.compile(r'\binvoke\b[^\n]*?@("[^"]+"|[\w.$]+)\(')
_SEH_LABEL_RE = re.compile(r'^("[^"]+"|[\w.$-]+):(?:\s*;.*)?$')
_SEH_PHI_LBL_RE = re.compile(r'(,\s*%("[^"]+"|[\w.$-]+))(\s*\])')
_SEH_ATTR_DEF_RE = re.compile(r'^attributes #(\d+) = \{([^}]*)\}', re.MULTILINE)


_SEH_FN_RE = re.compile(r'^(define [^\n]*?\{[ \t]*\n)(.*?)(^\})', re.MULTILINE | re.DOTALL)
_SEH_FN_NAME_RE = re.compile(r'@("[^"]+"|[\w.$]+)\(')
_SEH_BR_LBL_RE = re.compile(r'\blabel\s+%("[^"]+"|[\w.$-]+)')


def _has_seh_enter(text: str) -> bool:
    return (
        "fear_seh_enter$" in text
        or "fear_seh_enter_pm$" in text
        or "fear_seh_enter_fsrtl$" in text
        or "fear_seh_enter_fin$" in text
        or "fear_seh_enter_fin_e1$" in text
        or "fear_seh_enter_pm_fin$" in text
        or "fear_seh_enter_fsrtl_fin$" in text
        or "fear_seh_enter_eq$" in text
        or "fear_seh_enter_596$" in text
        or "fear_seh_enter_4c0_fin$" in text
        or "fear_seh_enter_a40$" in text
        or "fear_seh_enter_rpc$" in text
        or "fear_seh_enter_5ef$" in text
        or "fear_seh_enter_5e5$" in text
        or "fear_seh_enter_5ef_fin$" in text
        or "fear_seh_enter_bc34$" in text
        or "fear_seh_enter_bc5b$" in text
        or "fear_seh_enter_675$" in text
        or "fear_seh_enter_byte_nz$" in text
        or "fear_seh_enter_ptr_byte_eq1$" in text
        or "fear_seh_enter_bc135$" in text
        or "fear_seh_enter_status_norm$" in text
        or "fear_seh_enter_43e3e0$" in text
        or "fear_seh_enter_byte_eq1$" in text
        or "fear_seh_enter_eq_80_46$" in text
    )


def _is_eh_asynch_safe_fn(body: str, *, max_spans: int = 10000) -> bool:
    """Return True iff every `fear_seh_enter[_pm]..leave` span in `body` is balanced,
    contains no atomic/cmpxchg/xadd/lock ops, and has no branches crossing span boundaries.
    Keep `eh_asynch` enabled for multi-scope functions: falling back to `flex_seh_{ld,st}*`
    invokes exploded `$ehgcr_18383_1` (`flex_nx_0_9329b0`) by +555 KB and `.rdata` by +77 KB
    in v68 compared with v66 (`eh_asynch` on all safe spans).
    """
    if not _has_seh_enter(body):
        return False
    lines = body.splitlines()
    in_s = False
    s_beg = -1
    spans: list[tuple[int, int]] = []
    for i, ln in enumerate(lines):
        if _has_seh_enter(ln):
            if in_s:
                return False
            in_s = True
            s_beg = i
        elif "fear_seh_leave$" in ln:
            if not in_s:
                return False
            spans.append((s_beg, i))
            in_s = False
            s_beg = -1
        elif in_s:
            if (
                "atomicrmw " in ln
                or "cmpxchg " in ln
                or "fear_xadd" in ln
                or "fear_xchg" in ln
                or "fear_cmpxchg" in ln
                or "fear_lock_" in ln
            ):
                return False
    if in_s or not spans or len(spans) > max_spans:
        return False
    for bi, li in spans:
        inner_lines = lines[bi + 1 : li]
        inner_lbls: set[str] = set()
        for ln in inner_lines:
            lm = _SEH_LABEL_RE.match(ln)
            if lm is not None:
                inner_lbls.add(lm.group(1).strip('"'))
        inner_txt = "\n".join(inner_lines)
        if inner_lbls:
            outer_txt = "\n".join(lines[:bi] + lines[li + 1 :])
            for tg in _SEH_BR_LBL_RE.findall(outer_txt):
                if tg.strip('"') in inner_lbls:
                    return False
        for tg in _SEH_BR_LBL_RE.findall(inner_txt):
            if tg.strip('"') not in inner_lbls:
                return False
    return True


def _find_eh_asynch_safe_fns(text: str) -> frozenset[str]:
    if not _has_seh_enter(text):
        return frozenset()
    safe: set[str] = set()
    for m in _SEH_FN_RE.finditer(text):
        hdr, body = m.group(1), m.group(2)
        if _is_eh_asynch_safe_fn(body):
            nm = _SEH_FN_NAME_RE.search(hdr)
            if nm is not None:
                safe.add(nm.group(1).strip('"'))
    return frozenset(safe)


def _protect_seh_mem_ops_ir(text: str, *, skip_fns: frozenset[str] = frozenset()) -> tuple[str, int]:
    """Pre-inline rewrite: replace `fear_load_u*`/`fear_store_u*` inside `fear_seh_enter[_pm]..leave`
    with direct calls to external 2-insn Win64 leaf helpers `@flex_seh_ld*`/`@flex_seh_st*`.
    """
    if not _has_seh_enter(text):
        return text, 0
    used_lds: set[str] = set()
    used_sts: set[str] = set()
    n_rw = 0

    def _proc_fn(m: re.Match[str]) -> str:
        nonlocal n_rw
        body = m.group(2)
        if not _has_seh_enter(body):
            return m.group(0)
        if skip_fns:
            nm = _SEH_FN_NAME_RE.search(m.group(1))
            if nm is not None and nm.group(1).strip('"') in skip_fns:
                return m.group(0)
        lines = body.splitlines()
        out_l: list[str] = []
        in_seh = False
        for ln in lines:
            if _has_seh_enter(ln):
                in_seh = True
                out_l.append(ln)
                continue
            if "fear_seh_leave$" in ln:
                in_seh = False
                out_l.append(ln)
                continue
            if in_seh:
                lm = _SEH_LD_CALL_RE.match(ln)
                if lm is not None:
                    ind, lhs, bits, addr = lm.group(1), lm.group(2), lm.group(3), lm.group(4)
                    used_lds.add(bits)
                    lhs_s = f"{lhs} = " if lhs else ""
                    out_l.append(f"{ind}{lhs_s}call x86_64_sysvcc i64 @flex_seh_ld{bits}(i64 {addr})")
                    n_rw += 1
                    continue
                sm = _SEH_ST_CALL_RE.match(ln)
                if sm is not None:
                    ind, lhs, bits, addr, val = sm.group(1), sm.group(2), sm.group(3), sm.group(4), sm.group(5)
                    used_sts.add(bits)
                    out_l.append(f"{ind}call x86_64_sysvcc void @flex_seh_st{bits}(i64 {addr}, i64 {val})")
                    if lhs:
                        out_l.append(f"{ind}{lhs} = add i8 0, 0")
                    n_rw += 1
                    continue
            out_l.append(ln)
        return m.group(1) + "\n".join(out_l) + "\n" + m.group(3)

    fn_re = re.compile(r'^(define [^\n]*?\{[ \t]*\n)(.*?)(^\})', re.MULTILINE | re.DOTALL)
    out = fn_re.sub(_proc_fn, text)
    decls: list[str] = []
    for b in sorted(used_lds, key=int):
        if f"@flex_seh_ld{b}(" not in text or f"declare x86_64_sysvcc i64 @flex_seh_ld{b}(" not in out:
            decls.append(f"declare x86_64_sysvcc i64 @flex_seh_ld{b}(i64)")
    for b in sorted(used_sts, key=int):
        if f"@flex_seh_st{b}(" not in text or f"declare x86_64_sysvcc void @flex_seh_st{b}(" not in out:
            decls.append(f"declare x86_64_sysvcc void @flex_seh_st{b}(i64, i64)")
    if decls:
        out = out + "\n" + "\n".join(decls) + "\n"
    return out, n_rw


def _ensure_eh_asynch_flag_ir(text: str) -> str:
    """Attach LLVM module flag `!{i32 2, !"eh-asynch", i32 1}` when `@llvm.seh.try.begin` is used."""
    if "@llvm.seh.try.begin(" not in text or '"eh-asynch"' in text:
        return text
    max_id = max((int(m) for m in re.findall(r'^!(\d+)\s*=', text, re.MULTILINE)), default=-1)
    nid = max_id + 1
    if re.search(r'^!llvm\.module\.flags\s*=\s*!\{[^}]*\}', text, re.MULTILINE):
        out = re.sub(
            r'^(!llvm\.module\.flags\s*=\s*!\{)([^}]*)(\})',
            lambda m: f"{m.group(1)}{m.group(2) + ', ' if m.group(2).strip() else ''}!{nid}{m.group(3)}",
            text,
            count=1,
            flags=re.MULTILINE,
        )
        return out + f'\n!{nid} = !{{i32 2, !"eh-asynch", i32 1}}\n'
    return text + f'\n!llvm.module.flags = !{{!{nid}}}\n!{nid} = !{{i32 2, !"eh-asynch", i32 1}}\n'


def _mark_gs_base_readonly_ir(text: str) -> tuple[str, int]:
    """Annotate `@flex_sysv_read_gs_base()` as `memory(read)` so LLVM forwards `%arg_0` stores across it."""
    if "@flex_sysv_read_gs_base(" not in text:
        return text, 0
    return re.subn(
        r'^(declare x86_64_sysvcc i64 @flex_sysv_read_gs_base\(\))(?![^\n]*\bmemory\()([^\n]*)$',
        r'\1\2 memory(read)',
        text,
        flags=re.MULTILINE,
    )


_NORETURN_BUGCHECK_DECL_RE = re.compile(
    r'^(declare [^\n]*@(?:'
    r'flex_sp(?:0|8|14)m?_b_(?:4fd110|4fd130|2b92d0|5e5640|53fb30|75dd80)'
    r'|"?blood\$fear_out_fear_out\.f_(?:KeBugCheck|KeBugCheckEx|HalBugCheckSystem|PoShutdownBugCheck|ExRaiseStatus|ExRaiseAccessViolation|ExRaiseDatatypeMisalignment|ExRaiseException|RtlRaiseStatus)\$[0-9a-f]+"?'
    r'|nb_(?:fast|sysv)_ExRaiseDatatypeMisalignment'
    r'|hal_flex_trap'
    r')\([^)\n]*\))(?![^\n]*\bnoreturn\b)([^\n]*)$',
    re.MULTILINE,
)
_NORETURN_BUGCHECK_DEF_RE = re.compile(
    r'^(define [^\n]*@"?blood\$fear_out_fear_out\.(?:f_(?:KeBugCheck|KeBugCheckEx|HalBugCheckSystem|PoShutdownBugCheck|ExRaiseStatus|ExRaiseAccessViolation|ExRaiseDatatypeMisalignment|ExRaiseException|RtlRaiseStatus)|fear_trap)\$[0-9a-f]+"?\([^)\n]*\))([^{\n]*\{[ \t]*\n)(.*?)(^\})',
    re.MULTILINE | re.DOTALL,
)
_NORETURN_BUGCHECK_RET_RE = re.compile(r'^([ \t]*)ret\s+[^\n]+$', re.MULTILINE)


def _mark_bugcheck_noreturn_ir(text: str) -> tuple[str, int]:
    """Mark officially DECLSPEC_NORETURN kernel bugcheck / raise functions and their caller-SP
    thunks as LLVM `noreturn` (never `nounwind`, so SEH `invoke` unwind edges remain intact) so
    `SimplifyCFG` deletes dead normal-fallthrough `call fear_trap` and unreachable blocks.
    """
    n = 0
    if any(k in text for k in (
        "_b_4fd110", "_b_4fd130", "_b_2b92d0", "_b_5e5640", "_b_53fb30", "_b_75dd80",
        "f_KeBugCheck", "f_HalBugCheckSystem",
        "f_PoShutdownBugCheck", "f_ExRaiseStatus", "f_ExRaiseAccessViolation",
        "f_ExRaiseDatatypeMisalignment", "f_ExRaiseException",
        "f_RtlRaiseStatus", "ExRaiseDatatypeMisalignment", "hal_flex_trap", "fear_trap$",
    )):
        text, nd = _NORETURN_BUGCHECK_DECL_RE.subn(r'\1\2 cold noreturn', text)
        n += nd

        def _rewrite_def(m: re.Match[str]) -> str:
            nonlocal n
            sig, tail, body, end_b = m.group(1), m.group(2), m.group(3), m.group(4)
            # Replace returns only when the wrapper unconditionally invokes a native bugcheck/trap bridge
            # (never alters control flow if the wrapper could somehow return without bugchecking).
            if not re.search(
                r'@(?:flex_(?:sp(?:0|8|14)m?_b_(?:4fd110|4fd130|2b92d0|5e5640|53fb30|75dd80)|native_call_x64_sp|sysv_call_x64_sp_mem)|hal_flex_trap)\b',
                body,
            ):
                return m.group(0)
            if "br " in body or "switch " in body:
                return m.group(0)
            new_body, nr = _NORETURN_BUGCHECK_RET_RE.subn(r'\1unreachable', body)
            if nr == 0 and re.search(r'\bnoreturn\b', tail):
                return m.group(0)
            if not re.search(r'\bnoreturn\b', tail):
                tail = re.sub(r'(\s*\{[ \t]*\n)$', r' cold noreturn\1', tail)
            n += 1
            return f"{sig}{tail}{new_body}{end_b}"

        text = _NORETURN_BUGCHECK_DEF_RE.sub(_rewrite_def, text)
    return text, n


def _ensure_minsize_all_ir(text: str) -> str:
    """Ensure every IR `attributes #N = { ... }` group carries `minsize optsize` and drop `align > 1` on defines."""
    out = re.sub(
        r"^(attributes #\d+ = \{ )(?![^\n]*\bminsize\b)",
        r"\1minsize optsize ",
        text,
        flags=re.MULTILINE,
    )
    out = re.sub(r"^(define [^\n]*?)\s+align\s+(?:4|8|16|32|64)\b", r"\1 align 1", out, flags=re.MULTILINE)
    return out


def _lower_seh_except1_ir(
    text: str,
    *,
    eh_asynch: bool = False,
    eh_asynch_fns: frozenset[str] | None = None,
) -> tuple[str, int]:
    """Lower `fear_seh_{enter,leave,hit,code}` regions into real LLVM Win64 SEH `invoke`/
    `catchswitch`/`catchpad`/`llvm.eh.exceptioncode`/`catchret` using `personality ptr @__C_specific_handler`.
    When `eh_asynch=True`, bracket each span with `@llvm.seh.try.{begin,end}` and leave memory ops
    as direct `volatile` loads/stores (requires module flag `!{i32 2, !"eh-asynch", i32 1}`).
    If `eh_asynch_fns` is supplied, only those function names use `eh_asynch`; the rest stay on
    explicit `flex_seh_{ld,st}*` invokes.
    """
    if not _has_seh_enter(text):
        return text, 0
    attr_map: dict[str, str] = {m.group(1): m.group(2) for m in _SEH_ATTR_DEF_RE.finditer(text)}
    next_attr_id = max((int(k) for k in attr_map), default=0) + 1
    cloned_attr_cache: dict[str, str] = {}
    extra_attrs: list[str] = []

    def _unwind_attr_ref(aid: str) -> str:
        nonlocal next_attr_id
        if aid in cloned_attr_cache:
            return cloned_attr_cache[aid]
        body_a = attr_map.get(aid, "")
        cleaned_a = re.sub(r'\bnounwind\b', '', body_a)
        if not re.search(r'\buwtable\b', cleaned_a):
            cleaned_a = " uwtable " + cleaned_a
        cleaned_a = re.sub(r'\s+', ' ', cleaned_a).strip()
        nid = str(next_attr_id)
        next_attr_id += 1
        cloned_attr_cache[aid] = nid
        extra_attrs.append(f"attributes #{nid} = {{ {cleaned_a} }}")
        return nid

    n_scopes = 0
    n_ea_scopes = 0
    used_pm_flt = False
    used_fsrtl_flt = False
    used_fin = False
    used_eq_imms: set[int] = set()
    used_bc5b_imms: set[int] = set()
    used_ext_flts: set[str] = set()
    used_596_fns: list[tuple[str, str]] = []  # (fn_sym, kind: '596'|'4c0'|'a40')
    used_ptr_flts: list[tuple[str, str, int, int]] = []  # (fn_sym, kind: '675'|'bnz', idx0, idx1)
    used_seh_div: set[str] = set()
    used_try_ec: set[str] = set()
    used_ctx_flts: set[str] = set()
    sehb_helpers: dict[str, str] = {}
    _SEH_DIV_MAP = {
        "fear_div_u": "flex_seh_div64_u",
        "fear_rem_u": "flex_seh_rem64_u",
        "fear_div_s": "flex_seh_div64_s",
        "fear_rem_s": "flex_seh_rem64_s",
        "fear_div128_u": "flex_seh_div128_u",
        "fear_rem128_u": "flex_seh_rem128_u",
        "fear_div128_s": "flex_seh_div128_s",
        "fear_rem128_s": "flex_seh_rem128_s",
    }
    _se_alloca_re = re.compile(r'^\s*(%[\w.$-]+)\s*=\s*alloca\s+([^,\n]+?)(?:,\s*align\s+\d+)?\s*$')
    _se_def_re = re.compile(r'^\s*(%[\w.$-]+)\s*=')
    _se_ssa_ref_re = re.compile(r'%[\w.$-]+')
    _se_lbl_def_re = re.compile(r'^([A-Za-z0-9_.$-]+):(?:\s*;.*)?$')
    _se_lbl_ref_re = re.compile(r'\blabel\s+%([A-Za-z0-9_.$-]+)')
    _se_sehb_bad_tokens = (
        " alloca ",
        "ret ",
        "indirectbr ",
        "invoke ",
        "catchpad ",
        "cleanuppad ",
        "catchswitch ",
        "landingpad ",
        "llvm.eh.",
        "fear_seh_hit$",
        "fear_seh_code$",
        "fear_seh_enter",
        "fear_seh_leave",
        "llvm.localescape",
        "llvm.localaddress",
        "llvm.stacksave",
        "llvm.stackrestore",
        "va_start",
        "va_arg",
    )

    def _split_ll_call_args(raw_args: str) -> list[str]:
        out_a: list[str] = []
        d, s = 0, 0
        for ci, ch in enumerate(raw_args):
            if ch in "([":
                d += 1
            elif ch in ")]":
                d -= 1
            elif ch == "," and d == 0:
                out_a.append(raw_args[s:ci].strip())
                s = ci + 1
        if raw_args[s:].strip():
            out_a.append(raw_args[s:].strip())
        return out_a

    def _strip_i64_arg(a: str) -> str:
        return re.sub(r"^i64\s+(?:noundef\s+)?", "", a.strip())

    def _parse_fn_params(hdr_line: str) -> tuple[dict[str, str], bool]:
        """Extract `{param_name: type_str}` from an LLVM `define` header."""
        at_pos = hdr_line.find("@")
        if at_pos < 0:
            return {}, False
        lp = hdr_line.find("(", at_pos)
        if lp < 0:
            return {}, False
        depth = 0
        rp = -1
        for k in range(lp, len(hdr_line)):
            ch = hdr_line[k]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    rp = k
                    break
        if rp < 0:
            return {}, False
        inner = hdr_line[lp + 1 : rp].strip()
        if not inner:
            return {}, True
        parts: list[str] = []
        d = 0
        s = 0
        for k, ch in enumerate(inner):
            if ch in "([{<":
                d += 1
            elif ch in ")]}>":
                d -= 1
            elif ch == "," and d == 0:
                parts.append(inner[s:k].strip())
                s = k + 1
        if inner[s:].strip():
            parts.append(inner[s:].strip())
        params: dict[str, str] = {}
        for p in parts:
            if p == "..." or re.search(r'\b(?:byval|sret|inalloca|preallocated)\b', p):
                return {}, False
            pm = re.match(r'^(\S+).*?(%[\w.$-]+)\s*$', p)
            if pm is None:
                return {}, False
            params[pm.group(2)] = pm.group(1)
        return params, True

    def _outline_seh_body_spans_ir(hdr_line: str, body_text: str) -> tuple[str, int]:
        """Outline all remaining non-nested SEH spans (`e1`, `pm`, `fin`, `fsrtl`, `eq`,
        `bc5b`, `rpc`, `5ef`, `5e5`, `bc34`, `eq8046`, `596`, `4c0`, `a40`, `675`, `bnz`,
        `beq1`, `pbeq1`, `bc135`, `stnorm`, `43e3e0`) into `internal x86_64_sysvcc` helper
        functions using a single shared per-function `%__seh_frame = alloca [T x i64], align 8`
        and shared asm trampolines (`flex_seh_try_{call1,pm_call1,fin_call1,flt_call1}`) so
        the parent sheds `personality @__C_specific_handler`, `eh-asynch`, and `localescape`
        completely. All-or-nothing per function.
        """
        nonlocal used_try_ec, used_pm_flt, used_fsrtl_flt, used_eq_imms, used_bc5b_imms, used_ext_flts, used_ctx_flts, used_seh_div, sehb_helpers
        blines = body_text.splitlines()
        if not blines:
            return body_text, 0
        params, params_ok = _parse_fn_params(hdr_line)
        if not params_ok:
            return body_text, 0

        _EXT_KIND_MAP = (
            ("fear_seh_enter$", "e1"),
            ("fear_seh_enter_pm$", "pm"),
            ("fear_seh_enter_fin$", "fin"),
            ("fear_seh_enter_fsrtl$", "fsrtl"),
            ("fear_seh_enter_eq$", "eq"),
            ("fear_seh_enter_bc5b$", "bc5b"),
            ("fear_seh_enter_rpc$", "rpc"),
            ("fear_seh_enter_5ef$", "5ef"),
            ("fear_seh_enter_5e5$", "5e5"),
            ("fear_seh_enter_bc34$", "bc34"),
            ("fear_seh_enter_eq_80_46$", "eq8046"),
            ("fear_seh_enter_596$", "596"),
            ("fear_seh_enter_4c0_fin$", "4c0_NO"),  # nested fin; keep on native path
            ("fear_seh_enter_a40$", "a40"),
            ("fear_seh_enter_675$", "675"),
            ("fear_seh_enter_byte_nz$", "bnz"),
            ("fear_seh_enter_byte_eq1$", "beq1"),
            ("fear_seh_enter_ptr_byte_eq1$", "pbeq1"),
            ("fear_seh_enter_bc135$", "bc135"),
            ("fear_seh_enter_status_norm$", "stnorm"),
            ("fear_seh_enter_43e3e0$", "43e3e0"),
        )
        _CTX1_KINDS = ("bnz", "beq1", "bc135", "stnorm", "43e3e0")
        _CTX2_KINDS = ("675", "pbeq1")
        _EC32_KINDS = ("596", "a40")

        # Identify balanced non-nested supported spans.
        spans: list[tuple[int, int, str, list[str]]] = []  # (bi, li, kind, call_args)
        depth = 0
        s_beg = -1
        s_kind = ""
        s_args: list[str] = []
        for idx, ln in enumerate(blines):
            if _has_seh_enter(ln):
                if depth != 0:
                    return body_text, 0
                matched_k = ""
                for tok, kn in _EXT_KIND_MAP:
                    if tok in ln:
                        matched_k = kn
                        break
                if not matched_k or matched_k.endswith("_NO"):
                    return body_text, 0
                cm_e0 = _SEH_ANY_CALL_RE.match(ln)
                s_args = _split_ll_call_args(cm_e0.group(7)) if cm_e0 is not None else []
                if matched_k == "fin" and len(s_args) < 3:
                    return body_text, 0
                if matched_k in ("eq", "bc5b") and len(s_args) < 2:
                    return body_text, 0
                if matched_k in _CTX1_KINDS and len(s_args) < 2:
                    return body_text, 0
                if matched_k in _CTX2_KINDS and len(s_args) < 3:
                    return body_text, 0
                s_kind = matched_k
                depth = 1
                s_beg = idx
            elif "fear_seh_leave$" in ln:
                if depth != 1:
                    return body_text, 0
                spans.append((s_beg, idx, s_kind, s_args))
                depth = 0
                s_beg = -1
                s_kind = ""
                s_args = []
        # Measured ROI gate (v128_opt87): `1..6` multi-op spans are net-negative once
        # `.xdata` + `$ehgcr_*` savings are counted; `7+` multi-op spans cost +103..+1,774 B/fn.
        # (`_outline_sese_e1_mem_spans` already runs on 100% of functions before this gate.)
        if depth != 0 or not spans or len(spans) > 6:
            return body_text, 0

        # Map entry-block allocas.
        allocas: dict[str, tuple[int, str]] = {}  # name -> (line_idx, ty_str)
        entry_lbl_idx = -1
        last_alloca_idx = -1
        for idx, ln in enumerate(blines):
            if _se_lbl_def_re.match(ln) is not None:
                if entry_lbl_idx < 0:
                    entry_lbl_idx = idx
                    continue
                break
            if entry_lbl_idx >= 0:
                am = _se_alloca_re.match(ln)
                if am is not None:
                    allocas[am.group(1)] = (idx, am.group(2).strip())
                    last_alloca_idx = idx
        if entry_lbl_idx < 0:
            return body_text, 0
        if spans[0][0] <= last_alloca_idx:
            return body_text, 0

        # Track line membership in spans for fast external checks.
        in_span_line = [False] * len(blines)
        for bi, li, _sk, _sa in spans:
            for k in range(bi + 1, li):
                in_span_line[k] = True
        ext_lines_text = "\n".join(ln for k, ln in enumerate(blines) if not in_span_line[k])
        ext_ssa_refs: set[str] = set(_se_ssa_ref_re.findall(ext_lines_text))
        ext_lbl_refs: set[str] = set(_se_lbl_ref_re.findall(ext_lines_text))

        used_allocas_i64: list[str] = []
        used_allocas_ptr: list[str] = []  # non-i64 allocas passed by address (kept in parent)
        used_allocas_set: set[str] = set()
        used_params: list[str] = []
        used_params_set: set[str] = set()
        span_infos: list[tuple[int, int, str, list[str], list[str], list[str], list[str], list[str]]] = []

        for bi, li, sk, sa in spans:
            inner = blines[bi + 1 : li]
            inner_lbls: set[str] = set()
            inner_defs: set[str] = set()
            inner_refs: set[str] = set()
            for sl in inner:
                if any(tok in sl for tok in _se_sehb_bad_tokens):
                    return body_text, 0
                lm = _se_lbl_def_re.match(sl)
                if lm is not None:
                    lbl = lm.group(1)
                    if lbl == "__sehb_entry":
                        return body_text, 0
                    inner_lbls.add(lbl)
                dm = _se_def_re.match(sl)
                if dm is not None:
                    inner_defs.add(dm.group(1))
                sl_nolbl = _se_lbl_ref_re.sub("", sl)
                if " = phi " in sl_nolbl:
                    sl_nolbl = _SEH_PHI_LBL_RE.sub(r"\3", sl_nolbl)
                for sr in _se_ssa_ref_re.findall(sl_nolbl):
                    inner_refs.add(sr)
            if inner_defs & ext_ssa_refs:
                return body_text, 0
            if inner_lbls & ext_lbl_refs:
                return body_text, 0
            for sl in inner:
                for lr in _se_lbl_ref_re.findall(sl):
                    if lr not in inner_lbls:
                        return body_text, 0
                if " = phi " in sl:
                    for pm in _SEH_PHI_LBL_RE.finditer(sl):
                        if pm.group(2) not in inner_lbls:
                            return body_text, 0
            sp_allocas_i64: list[str] = []
            sp_allocas_ptr: list[str] = []
            sp_params: list[str] = []
            for ref in sorted(inner_refs - inner_defs):
                if ref in allocas:
                    if allocas[ref][1] == "i64":
                        sp_allocas_i64.append(ref)
                        if ref not in used_allocas_set:
                            used_allocas_set.add(ref)
                            used_allocas_i64.append(ref)
                    else:
                        sp_allocas_ptr.append(ref)
                        if ref not in used_allocas_set:
                            used_allocas_set.add(ref)
                            used_allocas_ptr.append(ref)
                elif ref in params:
                    if params[ref] not in ("ptr", "i64"):
                        return body_text, 0
                    sp_params.append(ref)
                    if ref not in used_params_set:
                        used_params_set.add(ref)
                        used_params.append(ref)
                else:
                    return body_text, 0
            # Parse immediate filter args before committing.
            if sk in ("eq", "bc5b"):
                try:
                    int(_strip_i64_arg(sa[1]))
                except ValueError:
                    return body_text, 0
            span_infos.append((bi, li, sk, sa, inner, sp_params, sp_allocas_i64, sp_allocas_ptr))

        # Classify each referenced i64 alloca as either pure-scalar (kept UNESCAPED in parent
        # with copy-in / unconditional copy-back around each span so LLVM mem2reg/GVN/LICM stay
        # at full power!) or address-escaped (passed by pointer once in entry_alloca).
        escaped_i64_set: set[str] = set()
        _se_scalar_ld_re = re.compile(r'^\s*%[\w.$-]+\s*=\s*load\s+(?:volatile\s+)?i64,\s*ptr\s+(%[\w.$-]+)(?:,\s*align\s+\d+)?(?:\s*,[^\n]*)?$')
        _se_scalar_st_re = re.compile(r'^\s*store\s+(?:volatile\s+)?i64\s+(?:%[\w.$-]+|-?\d+|undef|poison),\s*ptr\s+(%[\w.$-]+)(?:,\s*align\s+\d+)?(?:\s*,[^\n]*)?$')
        span_rw: list[tuple[set[str], set[str]]] = []  # (reads, writes) per span
        for _bi, _li, _sk, _sa, inner, _sp_p, sp_ai, _sp_ap in span_infos:
            sp_set = set(sp_ai)
            s_reads: set[str] = set()
            s_writes: set[str] = set()
            for sl in inner:
                if not sp_set:
                    break
                refs_here = {r for r in _se_ssa_ref_re.findall(sl) if r in sp_set}
                if not refs_here:
                    continue
                ml = _se_scalar_ld_re.match(sl)
                if ml is not None and ml.group(1) in sp_set and len(refs_here) == 1:
                    s_reads.add(ml.group(1))
                    continue
                ms = _se_scalar_st_re.match(sl)
                if ms is not None and ms.group(1) in sp_set and len(refs_here) == 1:
                    s_writes.add(ms.group(1))
                    continue
                escaped_i64_set.update(refs_here)
            span_rw.append((s_reads, s_writes))

        # Fixed frame slots: [params] + [non-i64 allocas by ptr] + [address-escaped i64 allocas by ptr].
        # Reused per-span scratch slots: [fixed_count .. fixed_count + max_span_scalars - 1].
        fixed_slot_idx: dict[str, int] = {}
        for p in used_params:
            fixed_slot_idx[p] = len(fixed_slot_idx)
        escaped_allocas_ptr: list[str] = list(used_allocas_ptr)
        for a in used_allocas_i64:
            if a in escaped_i64_set:
                escaped_allocas_ptr.append(a)
        for a in escaped_allocas_ptr:
            fixed_slot_idx[a] = len(fixed_slot_idx)
        fixed_count = len(fixed_slot_idx)
        max_span_scalars = 0
        span_scalar_lists: list[tuple[list[str], list[str], dict[str, int]]] = []  # (copy_in, copy_out, local_slot)
        for i_s, (_bi, _li, _sk, _sa, _inner, _sp_p, sp_ai, _sp_ap) in enumerate(span_infos):
            sc_list = [a for a in sp_ai if a not in escaped_i64_set]
            sc_map = {a: fixed_count + j for j, a in enumerate(sc_list)}
            if len(sc_list) > max_span_scalars:
                max_span_scalars = len(sc_list)
            s_reads, s_writes = span_rw[i_s]
            # Copy in every scalar that is read OR written (conservative for multi-BB/fault safety).
            # Copy out unconditionally only scalars that are actually written inside the span.
            copy_in = list(sc_list)
            copy_out = [a for a in sc_list if a in s_writes]
            span_scalar_lists.append((copy_in, copy_out, sc_map))
        total_slots = max(1, fixed_count + max_span_scalars)

        has_exc_span = any(si[2] != "fin" for si in span_infos)
        need_hit = has_exc_span and any("fear_seh_hit$" in ln for ln in blines)
        need_ec = has_exc_span and any("fear_seh_code$" in ln for ln in blines)
        need_ec32 = any(si[2] in _EC32_KINDS for si in span_infos)
        need_ctx2 = any(si[2] in _CTX2_KINDS for si in span_infos)

        # Build deduplicated helper definitions (lowering fear_div_*/fear_rem_* in place).
        span_syms: list[str] = []
        for i_s, (_bi, _li, sk, _sa, inner, sp_params, sp_allocas_i64, sp_allocas_ptr) in enumerate(span_infos):
            _ci, _co, sc_map = span_scalar_lists[i_s]
            h_lines: list[str] = ["__sehb_entry:"]
            for p in sp_params:
                pi = fixed_slot_idx[p]
                h_lines.append(f"  %__sp_{pi} = getelementptr i64, ptr %__sehb_frame, i64 {pi}")
                if params[p] == "ptr":
                    h_lines.append(f"  %__sv_{pi} = load i64, ptr %__sp_{pi}, align 8")
                    h_lines.append(f"  {p} = inttoptr i64 %__sv_{pi} to ptr")
                else:
                    h_lines.append(f"  {p} = load i64, ptr %__sp_{pi}, align 8")
            for a in sp_allocas_ptr:
                ai = fixed_slot_idx[a]
                h_lines.append(f"  %__sap_{ai} = getelementptr i64, ptr %__sehb_frame, i64 {ai}")
                h_lines.append(f"  %__sav_{ai} = load i64, ptr %__sap_{ai}, align 8")
                h_lines.append(f"  {a} = inttoptr i64 %__sav_{ai} to ptr")
            for a in sp_allocas_i64:
                if a in escaped_i64_set:
                    ai = fixed_slot_idx[a]
                    h_lines.append(f"  %__sap_{ai} = getelementptr i64, ptr %__sehb_frame, i64 {ai}")
                    h_lines.append(f"  %__sav_{ai} = load i64, ptr %__sap_{ai}, align 8")
                    h_lines.append(f"  {a} = inttoptr i64 %__sav_{ai} to ptr")
                else:
                    ai = sc_map[a]
                    h_lines.append(f"  {a} = getelementptr i64, ptr %__sehb_frame, i64 {ai}")
            for sl in inner:
                if "fear_div" in sl or "fear_rem" in sl:
                    cm_d = _SEH_ANY_CALL_RE.match(sl)
                    if cm_d is not None:
                        tail_sym = cm_d.group(6).strip('"').rsplit(".", 1)[-1].split("$", 1)[0]
                        if tail_sym in _SEH_DIV_MAP:
                            dsym = _SEH_DIV_MAP[tail_sym]
                            used_seh_div.add(dsym)
                            lhs_s = f"{cm_d.group(2)} = " if cm_d.group(2) else ""
                            sl = f"{cm_d.group(1)}{lhs_s}call x86_64_sysvcc {cm_d.group(4)}{cm_d.group(5)} @{dsym}({cm_d.group(7)}){cm_d.group(8)}"
                h_lines.append(sl)
            last_st = ""
            for sl in reversed(inner):
                s = sl.strip()
                if s and not s.startswith(";"):
                    last_st = s
                    break
            if not last_st.startswith(("br ", "switch ", "ret ", "unreachable")):
                h_lines.append("  ret void")
            h_body = "\n".join(h_lines)
            h_hash = hashlib.sha256(h_body.encode("utf-8")).hexdigest()[:12]
            hsym = f"__pn_sehb_{h_hash}"
            if hsym not in sehb_helpers:
                sehb_helpers[hsym] = (
                    f"define internal x86_64_sysvcc void @{hsym}(ptr %__sehb_frame) noinline nounwind uwtable optsize minsize {{\n"
                    f"{h_body}\n"
                    f"}}\n"
                )
            span_syms.append(hsym)

        # Rewrite body: keep ALL parent allocas UNESCAPED in entry_alloca, store fixed
        # param/escaped-alloca ptrs once in entry, copy scalar slots in before each span
        # and copy written scalar slots back unconditionally after each span.
        out_b: list[str] = []
        ins_after_allocas = last_alloca_idx if last_alloca_idx >= 0 else entry_lbl_idx
        span_by_bi = {si[0]: (i_s, si) for i_s, si in enumerate(span_infos)}
        pos = 0
        nb = len(blines)
        while pos < nb:
            if pos in span_by_bi:
                i_s, (bi, li, sk, sa, _inner, _sp_p, _sp_ai, _sp_ap) = span_by_bi[pos]
                copy_in, copy_out, sc_map = span_scalar_lists[i_s]
                hsym = span_syms[i_s]
                ind = blines[bi][: len(blines[bi]) - len(blines[bi].lstrip())]
                cm_e = _SEH_ANY_CALL_RE.match(blines[bi])
                if cm_e and cm_e.group(2):
                    out_b.append(f"{cm_e.group(1)}{cm_e.group(2)} = add i8 0, 0")
                for a in copy_in:
                    ai = sc_map[a]
                    out_b.append(f"{ind}%__sbi_v_{i_s}_{ai} = load i64, ptr {a}, align 8")
                    out_b.append(f"{ind}%__sbi_p_{i_s}_{ai} = getelementptr i64, ptr %__seh_frame, i64 {ai}")
                    out_b.append(f"{ind}store i64 %__sbi_v_{i_s}_{ai}, ptr %__sbi_p_{i_s}_{ai}, align 8")
                if sk == "fin":
                    used_try_ec.add("flex_seh_try_fin_call1")
                    fin_va = _strip_i64_arg(sa[1])
                    fin_est = _strip_i64_arg(sa[2])
                    out_b.append(
                        f"{ind}call x86_64_sysvcc void @flex_seh_try_fin_call1("
                        f"ptr @{hsym}, ptr %__seh_frame, i64 {fin_va}, i64 {fin_est})"
                    )
                elif sk in ("e1", "pm"):
                    tramp = "flex_seh_try_pm_call1" if sk == "pm" else "flex_seh_try_call1"
                    used_try_ec.add(tramp)
                    fv = f"%__sb_f_{i_s}"
                    out_b.append(f"{ind}{fv} = call x86_64_sysvcc i64 @{tramp}(ptr @{hsym}, ptr %__seh_frame)")
                    if need_hit:
                        hv = f"%__sb_h_{i_s}"
                        out_b.append(f"{ind}{hv} = and i64 {fv}, 1")
                        out_b.append(f"{ind}store i64 {hv}, ptr %__seh_hit, align 8")
                    if need_ec:
                        cv = f"%__sb_c_{i_s}"
                        out_b.append(f"{ind}{cv} = lshr i64 {fv}, 32")
                        out_b.append(f"{ind}store i64 {cv}, ptr %__seh_ec, align 8")
                else:
                    used_try_ec.add("flex_seh_try_flt_call1")
                    ctx_expr = "null"
                    if sk == "fsrtl":
                        used_fsrtl_flt = True
                        flt_sym = "@__pn_seh_flt_fsrtl"
                    elif sk == "eq":
                        imm = int(_strip_i64_arg(sa[1])) & 0xFFFFFFFF
                        used_eq_imms.add(imm)
                        flt_sym = f"@__pn_seh_flt_eq_{imm:08x}"
                    elif sk == "bc5b":
                        imm = int(_strip_i64_arg(sa[1])) & 0xFFFFFFFF
                        used_bc5b_imms.add(imm)
                        flt_sym = f"@__pn_seh_flt_bc5b_{imm:08x}"
                    elif sk in ("rpc", "5ef", "5e5", "bc34", "eq8046"):
                        used_ext_flts.add(sk)
                        flt_sym = f"@__pn_seh_flt_{sk}"
                    elif sk in _EC32_KINDS:
                        used_ctx_flts.add(sk)
                        flt_sym = f"@__pn_seh_flt_ctx_{sk}"
                        ctx_expr = "%__seh_ec32"
                    elif sk in _CTX1_KINDS:
                        used_ctx_flts.add(sk)
                        flt_sym = f"@__pn_seh_flt_ctx_{sk}"
                        cv_p = f"%__sb_cp_{i_s}"
                        out_b.append(f"{ind}{cv_p} = inttoptr i64 {_strip_i64_arg(sa[1])} to ptr")
                        ctx_expr = cv_p
                    elif sk in _CTX2_KINDS:
                        used_ctx_flts.add(sk)
                        flt_sym = f"@__pn_seh_flt_ctx_{sk}"
                        c0p = f"%__sb_c0p_{i_s}"
                        c1p = f"%__sb_c1p_{i_s}"
                        out_b.append(f"{ind}{c0p} = getelementptr i64, ptr %__seh_ctx2, i64 0")
                        out_b.append(f"{ind}store i64 {_strip_i64_arg(sa[1])}, ptr {c0p}, align 8")
                        out_b.append(f"{ind}{c1p} = getelementptr i64, ptr %__seh_ctx2, i64 1")
                        out_b.append(f"{ind}store i64 {_strip_i64_arg(sa[2])}, ptr {c1p}, align 8")
                        ctx_expr = "%__seh_ctx2"
                    else:
                        raise RuntimeError(f"unexpected SEH span kind: {sk}")
                    fv = f"%__sb_f_{i_s}"
                    out_b.append(
                        f"{ind}{fv} = call x86_64_sysvcc i64 @flex_seh_try_flt_call1("
                        f"ptr @{hsym}, ptr %__seh_frame, ptr {flt_sym}, ptr {ctx_expr})"
                    )
                    if need_hit:
                        hv = f"%__sb_h_{i_s}"
                        out_b.append(f"{ind}{hv} = and i64 {fv}, 1")
                        out_b.append(f"{ind}store i64 {hv}, ptr %__seh_hit, align 8")
                    if need_ec:
                        if sk in _EC32_KINDS:
                            e32 = f"%__sb_e32_{i_s}"
                            e64 = f"%__sb_e64_{i_s}"
                            out_b.append(f"{ind}{e32} = load i32, ptr %__seh_ec32, align 4")
                            out_b.append(f"{ind}{e64} = zext i32 {e32} to i64")
                            out_b.append(f"{ind}store i64 {e64}, ptr %__seh_ec, align 8")
                        else:
                            cv = f"%__sb_c_{i_s}"
                            out_b.append(f"{ind}{cv} = lshr i64 {fv}, 32")
                            out_b.append(f"{ind}store i64 {cv}, ptr %__seh_ec, align 8")
                for a in copy_out:
                    ai = sc_map[a]
                    out_b.append(f"{ind}%__sbo_p_{i_s}_{ai} = getelementptr i64, ptr %__seh_frame, i64 {ai}")
                    out_b.append(f"{ind}%__sbo_v_{i_s}_{ai} = load i64, ptr %__sbo_p_{i_s}_{ai}, align 8")
                    out_b.append(f"{ind}store i64 %__sbo_v_{i_s}_{ai}, ptr {a}, align 8")
                cm_l = _SEH_ANY_CALL_RE.match(blines[li])
                if cm_l and cm_l.group(2):
                    out_b.append(f"{cm_l.group(1)}{cm_l.group(2)} = add i8 0, 0")
                pos = li + 1
                continue
            ln = blines[pos]
            if "fear_seh_hit$" in ln:
                hm = _se_sc_hit_re.match(ln)
                if hm is not None:
                    ln = f"{hm.group(1)}{hm.group(2)} = load i64, ptr %__seh_hit, align 8"
            elif "fear_seh_code$" in ln:
                cm_c = _se_sc_code_re.match(ln)
                if cm_c is not None:
                    ln = f"{cm_c.group(1)}{cm_c.group(2)} = load i64, ptr %__seh_ec, align 8"
            out_b.append(ln)
            if pos == entry_lbl_idx:
                out_b.append(f"  %__seh_frame = alloca [{total_slots} x i64], align 8")
                if need_hit:
                    out_b.append("  %__seh_hit = alloca i64, align 8")
                if need_ec:
                    out_b.append("  %__seh_ec = alloca i64, align 8")
                if need_ec32:
                    out_b.append("  %__seh_ec32 = alloca i32, align 4")
                if need_ctx2:
                    out_b.append("  %__seh_ctx2 = alloca [2 x i64], align 8")
            if pos == ins_after_allocas:
                if need_hit:
                    out_b.append("  store i64 0, ptr %__seh_hit, align 8")
                if need_ec:
                    out_b.append("  store i64 0, ptr %__seh_ec, align 8")
                if need_ec32:
                    out_b.append("  store i32 0, ptr %__seh_ec32, align 4")
                for a in escaped_allocas_ptr:
                    ai = fixed_slot_idx[a]
                    out_b.append(f"  %__sfa_p_{ai} = getelementptr i64, ptr %__seh_frame, i64 {ai}")
                    out_b.append(f"  %__sfa_v_{ai} = ptrtoint ptr {a} to i64")
                    out_b.append(f"  store i64 %__sfa_v_{ai}, ptr %__sfa_p_{ai}, align 8")
                for p in used_params:
                    pi = fixed_slot_idx[p]
                    out_b.append(f"  %__sfi_p_{pi} = getelementptr i64, ptr %__seh_frame, i64 {pi}")
                    if params[p] == "ptr":
                        out_b.append(f"  %__sfi_v_{pi} = ptrtoint ptr {p} to i64")
                        out_b.append(f"  store i64 %__sfi_v_{pi}, ptr %__sfi_p_{pi}, align 8")
                    else:
                        out_b.append(f"  store i64 {p}, ptr %__sfi_p_{pi}, align 8")
            pos += 1
        return "\n".join(out_b) + "\n", len(span_infos)
    fn_re = re.compile(r'^(define [^\n]*?\{[ \t]*\n)(.*?)(^\})', re.MULTILINE | re.DOTALL)
    _se_ld_re = re.compile(
        r"^(\s*)(%[\w.$-]+)\s*=\s*load volatile\s+i(8|16|32|64),\s*ptr\s+(%[\w.$-]+)(?:,\s*align\s+\d+)?(?:\s*,[^\n]*)?$"
    )
    _se_st_re = re.compile(
        r"^(\s*)store volatile\s+i(8|16|32|64)\s+(%[\w.$-]+|-?\d+),\s*ptr\s+(%[\w.$-]+)(?:,\s*align\s+\d+)?(?:\s*,[^\n]*)?$"
    )
    _se_fld_re = re.compile(
        r'^(\s*)(%[\w.$-]+)\s*=\s*call\s+(?:(?:fastcc|x86_64_sysvcc)\s+)?i64\s+@"?[^\s("]*fear_load_u(8|16|32|64)\$[^\s("]*"?\(\s*ptr\s+[^,]+,\s*i64\s+(?:noundef\s+)?(%[\w.$-]+|-?\d+)\s*\)'
    )
    _se_fst_re = re.compile(
        r'^(\s*)(?:(%[\w.$-]+)\s*=\s*)?call\s+(?:(?:fastcc|x86_64_sysvcc)\s+)?i8\s+@"?[^\s("]*fear_store_u(8|16|32|64)\$[^\s("]*"?\(\s*ptr\s+[^,]+,\s*i64\s+(?:noundef\s+)?(%[\w.$-]+|-?\d+),\s*i64\s+(?:noundef\s+)?(%[\w.$-]+|-?\d+)\s*\)'
    )
    _se_copy_re = re.compile(
        r'^(\s*)(?:(%[\w.$-]+)\s*=\s*)?call\s+(?:(?:fastcc|x86_64_sysvcc)\s+)?i64\s+@"?[^\s("]*\.f_RtlCopyMemory\$[^\s("]*"?\(\s*ptr\s+[^,]+,\s*i64\s+(?:noundef\s+)?(%[\w.$-]+|-?\d+),\s*i64\s+(?:noundef\s+)?(%[\w.$-]+|-?\d+),\s*i64\s+(?:noundef\s+)?(%[\w.$-]+|-?\d+)(?:,\s*i64\s+[^,)]+)*\s*\)'
    )
    _se_probew_re = re.compile(
        r'^(\s*)(?:(%[\w.$-]+)\s*=\s*)?call\s+(?:(?:fastcc|x86_64_sysvcc)\s+)?i64\s+@"?[^\s("]*\.f_ProbeForWrite\$[^\s("]*"?\(\s*ptr\s+[^,]+,\s*i64\s+(?:noundef\s+)?(%[\w.$-]+|-?\d+),\s*i64\s+(?:noundef\s+)?(%[\w.$-]+|-?\d+),\s*i64\s+(?:noundef\s+)?(%[\w.$-]+|-?\d+)(?:,\s*i64\s+[^,)]+)*\s*\)'
    )
    _se_exdm_re = re.compile(
        r'^(\s*)(?:(%[\w.$-]+)\s*=\s*)?call\s+(?:(?:fastcc|x86_64_sysvcc)\s+)?i64\s+@"?[^\s("]*\.f_ExRaiseDatatypeMisalignment\$[^\s("]*"?\([^)]*\)'
    )
    _se_sc_enter_re = re.compile(r'fear_seh_enter\$[^\s("]*"?\(i64\s+(?:noundef\s+)?(\d+)\s*\)')
    _se_sc_hit_re = re.compile(
        r'^(\s*)(%[\w.$-]+)\s*=\s*call\s+(?:(?:fastcc|x86_64_sysvcc)\s+)?i64\s+@"?[^\s("]*fear_seh_hit\$[^\s("]*"?\(i64\s+(?:noundef\s+)?(\d+)\s*\)'
    )
    _se_sc_code_re = re.compile(
        r'^(\s*)(%[\w.$-]+)\s*=\s*call\s+(?:(?:fastcc|x86_64_sysvcc)\s+)?i64\s+@"?[^\s("]*fear_seh_code\$[^\s("]*"?\(i64\s+(?:noundef\s+)?(\d+)\s*\)'
    )

    def _outline_sese_e1_mem_spans(body_text: str) -> tuple[str, int]:
        """Rewrite simple plain `__except(1)` SESE spans wrapping a single volatile/fear load,
        single volatile/fear store, dead-tmp `(load, store)` pair, `RtlCopyMemory`,
        `ProbeForWrite`, or `ExRaiseDatatypeMisalignment` into calls to shared
        `@flex_seh_try_*_ec` Win64 SEH helpers.
        Supports reused raw scope IDs when `fear_seh_hit$` immediately follows `fear_seh_leave$`.
        Functions whose spans are all rewritten shed `personality @__C_specific_handler`
        and `eh-asynch` completely, restoring full LLVM regalloc/LICM/GVN.
        """
        nonlocal used_try_ec
        blines = body_text.splitlines()
        sc_counts: dict[str, int] = {}
        sc_has_code: set[str] = set()
        for ln in blines:
            if _has_seh_enter(ln):
                sm = _se_sc_enter_re.search(ln)
                if sm is not None:
                    sc_counts[sm.group(1)] = sc_counts.get(sm.group(1), 0) + 1
            elif "fear_seh_code$" in ln:
                cm_c0 = _se_sc_code_re.match(ln)
                if cm_c0 is not None:
                    sc_has_code.add(cm_c0.group(3))
        repls: list[tuple[int, int, str, str, list[str], str, str, bool]] = []
        i = 0
        nb = len(blines)
        while i < nb:
            ln = blines[i]
            if "fear_seh_enter$" in ln:
                sm = _se_sc_enter_re.search(ln)
                if sm is not None:
                    raw_sc = sm.group(1)
                    is_unique = sc_counts.get(raw_sc, 0) == 1
                    uid = f"u{i}"
                    j = i + 1
                    ok = True
                    mem_idxs: list[tuple[int, str, re.Match[str]]] = []
                    while j < nb and "fear_seh_leave$" not in blines[j]:
                        sl = blines[j]
                        st = sl.strip()
                        if st.endswith(":") or st.startswith(("br ", "switch ", "ret ", "indirectbr ")):
                            ok = False
                            break
                        if _has_seh_enter(sl) or "atomicrmw " in sl or "cmpxchg " in sl:
                            ok = False
                            break
                        if "load volatile " in sl:
                            ml = _se_ld_re.match(sl)
                            if ml is None:
                                ok = False
                                break
                            mem_idxs.append((j, "ld", ml))
                        elif "store volatile " in sl:
                            ms = _se_st_re.match(sl)
                            if ms is None:
                                ok = False
                                break
                            mem_idxs.append((j, "st", ms))
                        elif "fear_load_u" in sl and (mfl := _se_fld_re.match(sl)) is not None:
                            mem_idxs.append((j, "fld", mfl))
                        elif "fear_store_u" in sl and (mfs := _se_fst_re.match(sl)) is not None:
                            mem_idxs.append((j, "fst", mfs))
                        elif "f_RtlCopyMemory$" in sl and (mcpy := _se_copy_re.match(sl)) is not None:
                            mem_idxs.append((j, "cpy", mcpy))
                        elif "f_ProbeForWrite$" in sl and (mpw := _se_probew_re.match(sl)) is not None:
                            mem_idxs.append((j, "pw", mpw))
                        elif "f_ExRaiseDatatypeMisalignment$" in sl and (med := _se_exdm_re.match(sl)) is not None:
                            mem_idxs.append((j, "exdm", med))
                        elif "call " in sl:
                            cm = _SEH_ANY_CALL_RE.match(sl)
                            if cm is not None and _is_faulting_call(cm.group(6)):
                                ok = False
                                break
                        j += 1
                    hit_after = (
                        j + 1 < nb
                        and (hm_a := _se_sc_hit_re.match(blines[j + 1])) is not None
                        and hm_a.group(3) == raw_sc
                    )
                    if ok and j < nb and "fear_seh_leave$" in blines[j] and len(mem_idxs) in (1, 2) and (is_unique or hit_after):
                        ind = ln[: len(ln) - len(ln.lstrip())]
                        sc = uid
                        fl_var = f"%__st_f_{sc}"
                        hit_var = f"%__st_h_{sc}"
                        ec_var = f"%__st_c_{sc}"
                        new_mid: list[str] | None = None
                        if len(mem_idxs) == 1:
                            mi, kind, mm = mem_idxs[0]
                            if kind == "ld":
                                _ind_m, lhs, bits, ptr_v = mm.groups()
                                sym = f"flex_seh_try_ld{bits}_ec"
                                used_try_ec.add(sym)
                                rv = f"%__st_r_{sc}"
                                vv = f"%__st_v_{sc}"
                                rep_lines = [
                                    f"{_ind_m}{rv} = call x86_64_sysvcc {{ i64, i64 }} @{sym}(ptr {ptr_v})",
                                    f"{_ind_m}{fl_var} = extractvalue {{ i64, i64 }} {rv}, 1",
                                ]
                                if bits == "64":
                                    rep_lines.append(f"{_ind_m}{lhs} = extractvalue {{ i64, i64 }} {rv}, 0")
                                else:
                                    rep_lines.append(f"{_ind_m}{vv} = extractvalue {{ i64, i64 }} {rv}, 0")
                                    rep_lines.append(f"{_ind_m}{lhs} = trunc i64 {vv} to i{bits}")
                                new_mid = list(blines[i + 1 : mi]) + rep_lines + list(blines[mi + 1 : j])
                            elif kind == "fld":
                                _ind_m, lhs, bits, addr_v = mm.groups()
                                sym = f"flex_seh_try_ld{bits}_ec"
                                used_try_ec.add(sym)
                                pv = f"%__st_p_{sc}"
                                rv = f"%__st_r_{sc}"
                                rep_lines = [
                                    f"{_ind_m}{pv} = inttoptr i64 {addr_v} to ptr",
                                    f"{_ind_m}{rv} = call x86_64_sysvcc {{ i64, i64 }} @{sym}(ptr {pv})",
                                    f"{_ind_m}{lhs} = extractvalue {{ i64, i64 }} {rv}, 0",
                                    f"{_ind_m}{fl_var} = extractvalue {{ i64, i64 }} {rv}, 1",
                                ]
                                new_mid = list(blines[i + 1 : mi]) + rep_lines + list(blines[mi + 1 : j])
                            elif kind == "fst":
                                _ind_m, lhs_opt, bits, addr_v, val_v = mm.groups()
                                sym = f"flex_seh_try_st{bits}_ec"
                                used_try_ec.add(sym)
                                pv = f"%__st_p_{sc}"
                                rep_lines = [
                                    f"{_ind_m}{pv} = inttoptr i64 {addr_v} to ptr",
                                    f"{_ind_m}{fl_var} = call x86_64_sysvcc i64 @{sym}(ptr {pv}, i64 {val_v})",
                                ]
                                if lhs_opt:
                                    rep_lines.append(f"{_ind_m}{lhs_opt} = add i8 0, 0")
                                new_mid = list(blines[i + 1 : mi]) + rep_lines + list(blines[mi + 1 : j])
                            elif kind == "cpy":
                                _ind_m, lhs_opt, dst_v, src_v, len_v = mm.groups()
                                sym = "flex_seh_try_copy_ec"
                                used_try_ec.add(sym)
                                rep_lines = [
                                    f"{_ind_m}{fl_var} = call x86_64_sysvcc i64 @{sym}(i64 {dst_v}, i64 {src_v}, i64 {len_v})"
                                ]
                                if lhs_opt:
                                    rep_lines.append(f"{_ind_m}{lhs_opt} = add i64 {dst_v}, 0")
                                new_mid = list(blines[i + 1 : mi]) + rep_lines + list(blines[mi + 1 : j])
                            elif kind == "pw":
                                _ind_m, lhs_opt, addr_v, len_v, align_v = mm.groups()
                                sym = "flex_seh_try_probe_w_ec"
                                used_try_ec.add(sym)
                                rep_lines = [
                                    f"{_ind_m}{fl_var} = call x86_64_sysvcc i64 @{sym}(i64 {addr_v}, i64 {len_v}, i64 {align_v})"
                                ]
                                if lhs_opt:
                                    rep_lines.append(f"{_ind_m}{lhs_opt} = add i64 0, 0")
                                new_mid = list(blines[i + 1 : mi]) + rep_lines + list(blines[mi + 1 : j])
                            elif kind == "exdm":
                                _ind_m, lhs_opt = mm.groups()
                                sym = "flex_seh_try_exdm_ec"
                                used_try_ec.add(sym)
                                rep_lines = [
                                    f"{_ind_m}{fl_var} = call x86_64_sysvcc i64 @{sym}()"
                                ]
                                if lhs_opt:
                                    rep_lines.append(f"{_ind_m}{lhs_opt} = add i64 0, 0")
                                new_mid = list(blines[i + 1 : mi]) + rep_lines + list(blines[mi + 1 : j])
                            else:
                                _ind_m, bits, val_v, ptr_v = mm.groups()
                                sym = f"flex_seh_try_st{bits}_ec"
                                used_try_ec.add(sym)
                                if bits == "64" or not val_v.startswith("%"):
                                    arg_v = val_v
                                    pre = []
                                else:
                                    arg_v = f"%__st_z_{sc}"
                                    pre = [f"{_ind_m}{arg_v} = zext i{bits} {val_v} to i64"]
                                rep_lines = pre + [
                                    f"{_ind_m}{fl_var} = call x86_64_sysvcc i64 @{sym}(ptr {ptr_v}, i64 {arg_v})"
                                ]
                                new_mid = list(blines[i + 1 : mi]) + rep_lines + list(blines[mi + 1 : j])
                        else:
                            (m0, k0, mm0), (m1, k1, mm1) = mem_idxs
                            if k0 == "ld" and k1 == "st":
                                _i0, l_lhs, l_bits, l_ptr = mm0.groups()
                                _i1, s_bits, s_val, s_ptr = mm1.groups()
                                if l_bits == s_bits and s_val == l_lhs:
                                    tmp_re = re.compile(rf"{re.escape(l_lhs)}(?![\w.$-])")
                                    used_elsewhere = any(
                                        k != m1 and tmp_re.search(blines[k])
                                        for k in range(m0 + 1, nb)
                                    )
                                    if not used_elsewhere:
                                        sym = f"flex_seh_try_ldst{l_bits}_ec"
                                        used_try_ec.add(sym)
                                        new_mid = (
                                            list(blines[i + 1 : m0])
                                            + list(blines[m0 + 1 : m1])
                                            + [f"{_i1}{fl_var} = call x86_64_sysvcc i64 @{sym}(ptr {s_ptr}, ptr {l_ptr})"]
                                            + list(blines[m1 + 1 : j])
                                        )
                            elif k0 == "fld" and k1 == "fst":
                                _i0, l_lhs, l_bits, l_addr = mm0.groups()
                                _i1, s_lhs_opt, s_bits, s_addr, s_val = mm1.groups()
                                if l_bits == s_bits and s_val == l_lhs:
                                    tmp_re = re.compile(rf"{re.escape(l_lhs)}(?![\w.$-])")
                                    used_elsewhere = any(
                                        k != m1 and tmp_re.search(blines[k])
                                        for k in range(m0 + 1, nb)
                                    )
                                    if not used_elsewhere:
                                        sym = f"flex_seh_try_ldst{l_bits}_ec"
                                        used_try_ec.add(sym)
                                        dp = f"%__st_dp_{sc}"
                                        sp = f"%__st_sp_{sc}"
                                        rep_pair = [
                                            f"{_i1}{dp} = inttoptr i64 {s_addr} to ptr",
                                            f"{_i1}{sp} = inttoptr i64 {l_addr} to ptr",
                                            f"{_i1}{fl_var} = call x86_64_sysvcc i64 @{sym}(ptr {dp}, ptr {sp})",
                                        ]
                                        if s_lhs_opt:
                                            rep_pair.append(f"{_i1}{s_lhs_opt} = add i8 0, 0")
                                        new_mid = (
                                            list(blines[i + 1 : m0])
                                            + list(blines[m0 + 1 : m1])
                                            + rep_pair
                                            + list(blines[m1 + 1 : j])
                                        )
                        if new_mid is not None:
                            new_mid.append(f"{ind}{hit_var} = and i64 {fl_var}, 1")
                            if is_unique or raw_sc in sc_has_code:
                                new_mid.append(f"{ind}{ec_var} = lshr i64 {fl_var}, 32")
                            repls.append((i, j, raw_sc, uid, new_mid, hit_var, ec_var, is_unique))
                            i = j + 1
                            continue
            i += 1
        if not repls:
            return body_text, 0
        # For reused scope IDs that read `fear_seh_code$`, only rewrite them if ALL
        # enter* spans sharing that raw scope ID are rewritten in this pass.
        rw_by_sc: dict[str, int] = {}
        for r in repls:
            rw_by_sc[r[2]] = rw_by_sc.get(r[2], 0) + 1
        kept_repls = [
            r for r in repls
            if r[7] or r[2] not in sc_has_code or rw_by_sc[r[2]] == sc_counts.get(r[2], 0)
        ]
        if not kept_repls:
            return body_text, 0
        need_ec_slot_scs = sorted({r[2] for r in kept_repls if not r[7] and r[2] in sc_has_code})
        out_b: list[str] = []
        hit_map: dict[str, str] = {}
        ec_map: dict[str, str] = {}
        ec_slot_scs = set(need_ec_slot_scs)
        ridx = 0
        pos = 0
        while pos < nb:
            if ridx < len(kept_repls) and pos == kept_repls[ridx][0]:
                bi, li, raw_sc, uid, new_mid, hv, ev, is_unique = kept_repls[ridx]
                cm_e = _SEH_ANY_CALL_RE.match(blines[bi])
                if cm_e and cm_e.group(2):
                    out_b.append(f"{cm_e.group(1)}{cm_e.group(2)} = add i8 0, 0")
                out_b.extend(new_mid)
                if raw_sc in ec_slot_scs:
                    ind_s = blines[bi][: len(blines[bi]) - len(blines[bi].lstrip())]
                    out_b.append(f"{ind_s}store i64 {ev}, ptr %__st_ecs_{raw_sc}, align 8")
                cm_l = _SEH_ANY_CALL_RE.match(blines[li])
                if cm_l and cm_l.group(2):
                    out_b.append(f"{cm_l.group(1)}{cm_l.group(2)} = add i8 0, 0")
                if is_unique:
                    hit_map[raw_sc] = hv
                    ec_map[raw_sc] = ev
                elif li + 1 < nb:
                    hm_next = _se_sc_hit_re.match(blines[li + 1])
                    if hm_next is not None and hm_next.group(3) == raw_sc:
                        out_b.append(f"{hm_next.group(1)}{hm_next.group(2)} = add i64 {hv}, 0")
                        pos = li + 2
                        ridx += 1
                        continue
                pos = li + 1
                ridx += 1
                continue
            out_b.append(blines[pos])
            pos += 1
        if need_ec_slot_scs:
            # Insert `%__st_ecs_<sc>` alloca + zero-init right after entry label.
            ins_at = 0
            for k, sl in enumerate(out_b):
                if sl.strip().endswith(":"):
                    ins_at = k + 1
                    break
            add_a = [f"  %__st_ecs_{s} = alloca i64, align 8" for s in need_ec_slot_scs]
            add_i = [f"  store i64 0, ptr %__st_ecs_{s}, align 8" for s in need_ec_slot_scs]
            out_b[ins_at:ins_at] = add_a + add_i
        for k, sl in enumerate(out_b):
            if "fear_seh_hit$" in sl:
                hm = _se_sc_hit_re.match(sl)
                if hm is not None and hm.group(3) in hit_map:
                    out_b[k] = f"{hm.group(1)}{hm.group(2)} = add i64 {hit_map[hm.group(3)]}, 0"
            elif "fear_seh_code$" in sl:
                cm_c = _se_sc_code_re.match(sl)
                if cm_c is not None:
                    sc_c = cm_c.group(3)
                    if sc_c in ec_map:
                        out_b[k] = f"{cm_c.group(1)}{cm_c.group(2)} = add i64 {ec_map[sc_c]}, 0"
                    elif sc_c in ec_slot_scs:
                        out_b[k] = f"{cm_c.group(1)}{cm_c.group(2)} = load i64, ptr %__st_ecs_{sc_c}, align 8"
        return "\n".join(out_b) + "\n", len(kept_repls)

    def _is_faulting_call(sym_raw: str) -> bool:
        sn = sym_raw.strip('"')
        tail = sn.rsplit(".", 1)[-1].split("$", 1)[0]
        if tail.startswith(_SEH_PURE_PFX) or sn.startswith("llvm."):
            return False
        return True

    def _proc_fn(m: re.Match[str]) -> str:
        nonlocal n_scopes, n_ea_scopes, used_pm_flt, used_fsrtl_flt, used_fin, used_eq_imms, used_bc5b_imms, used_ext_flts, used_596_fns, used_ptr_flts, used_seh_div
        hdr, body, end_b = m.group(1), m.group(2), m.group(3)
        if not _has_seh_enter(body):
            return m.group(0)
        # Prevent inlining SEH-bearing chunked state-machine helpers (`__cN`, e.g. NtSetInformationProcess)
        # even after SEH outlining removes `personality`, so opt doesn't inline 25 chunks (+24 KB on 0x9329b0).
        fn_nm_hdr = ""
        nm_m0 = _SEH_FN_NAME_RE.search(hdr)
        if nm_m0 is not None:
            fn_nm_hdr = nm_m0.group(1).strip('"')
        chunk_ni = " noinline" if re.search(r"\.f_[A-Za-z0-9_]+__c\d+\$", fn_nm_hdr) and " noinline" not in hdr else ""
        if chunk_ni:
            hdr_s0 = hdr.rstrip("\n")
            if re.search(r'#\d+(\s*\{[ \t]*)$', hdr_s0):
                hdr_s0 = re.sub(r'(#\d+\s*\{[ \t]*)$', r'noinline \1', hdr_s0)
            else:
                hdr_s0 = re.sub(r'(\s*\{[ \t]*)$', r' noinline\1', hdr_s0)
            hdr = hdr_s0 + "\n"
            chunk_ni = ""
        fn_ea = eh_asynch
        if fn_ea and eh_asynch_fns is not None:
            fn_ea = fn_nm_hdr in eh_asynch_fns
        if fn_ea and "fear_seh_enter$" in body:
            body, n_ec_out = _outline_sese_e1_mem_spans(body)
            if n_ec_out and not _has_seh_enter(body):
                return hdr + body + end_b
        if fn_ea and _has_seh_enter(body):
            body, n_sb_out = _outline_seh_body_spans_ir(hdr, body)
            if n_sb_out and not _has_seh_enter(body):
                return hdr + body + end_b
        # Update function header: strip nounwind via cloned attr group, add uwtable + personality.
        if "personality ptr @__C_specific_handler" not in hdr:
            hdr_s = hdr.rstrip("\n")
            am = re.search(r'#(\d+)(\s*\{[ \t]*)$', hdr_s)
            if am is not None:
                new_aid = _unwind_attr_ref(am.group(1))
                hdr_s = hdr_s[: am.start()] + f"{chunk_ni} #{new_aid} personality ptr @__C_specific_handler" + am.group(2)
            else:
                hdr_s = re.sub(r'\bnounwind\b\s*', '', hdr_s)
                hdr_s = re.sub(r'(\s*\{[ \t]*)$', rf'{chunk_ni} uwtable personality ptr @__C_specific_handler\1', hdr_s)
            hdr = hdr_s + "\n"

        lines = body.splitlines()
        # First pass: locate balanced enter..leave spans and decide faulting calls / mem ops.
        _SEH_DIV_MAP = {
            "fear_div_u": "flex_seh_div64_u",
            "fear_rem_u": "flex_seh_rem64_u",
            "fear_div_s": "flex_seh_div64_s",
            "fear_rem_s": "flex_seh_rem64_s",
            "fear_div128_u": "flex_seh_div128_u",
            "fear_rem128_u": "flex_seh_rem128_u",
            "fear_div128_s": "flex_seh_div128_s",
            "fear_rem128_s": "flex_seh_rem128_s",
        }
        spans: list[tuple[int, int, list[int], bool, bool, bool, bool, bool, bool, int | None, int | None, str, str]] = []
        in_s = False
        s_beg = -1
        s_calls: list[int] = []
        s_mem = False
        s_pm = False
        s_fsrtl = False
        s_fin = False
        s_fin_e1 = False
        s_exc_fin = False
        s_eq_imm: int | None = None
        s_bc5b_imm: int | None = None
        s_st_kind = ""
        s_ext_flt = ""
        for idx, ln in enumerate(lines):
            if _has_seh_enter(ln):
                in_s = True
                s_beg = idx
                s_calls = []
                s_mem = False
                s_pm = "fear_seh_enter_pm$" in ln or "fear_seh_enter_pm_fin$" in ln
                s_fsrtl = "fear_seh_enter_fsrtl$" in ln or "fear_seh_enter_fsrtl_fin$" in ln
                s_fin = "fear_seh_enter_fin$" in ln
                s_fin_e1 = "fear_seh_enter_fin_e1$" in ln
                s_exc_fin = (
                    "fear_seh_enter_pm_fin$" in ln
                    or "fear_seh_enter_fsrtl_fin$" in ln
                    or "fear_seh_enter_4c0_fin$" in ln
                    or "fear_seh_enter_5ef_fin$" in ln
                )
                s_eq_imm = None
                s_bc5b_imm = None
                s_st_kind = (
                    "4c0"
                    if "fear_seh_enter_4c0_fin$" in ln
                    else ("a40" if "fear_seh_enter_a40$" in ln else ("596" if "fear_seh_enter_596$" in ln else ""))
                )
                s_ext_flt = (
                    "rpc"
                    if "fear_seh_enter_rpc$" in ln
                    else (
                        "5ef"
                        if ("fear_seh_enter_5ef$" in ln or "fear_seh_enter_5ef_fin$" in ln)
                        else (
                            "5e5"
                            if "fear_seh_enter_5e5$" in ln
                            else (
                                "bc34"
                                if "fear_seh_enter_bc34$" in ln
                                else (
                                    "675"
                                    if "fear_seh_enter_675$" in ln
                                    else (
                                        "bnz"
                                        if "fear_seh_enter_byte_nz$" in ln
                                        else (
                                            "pbeq1"
                                            if "fear_seh_enter_ptr_byte_eq1$" in ln
                                            else (
                                                "bc135"
                                                if "fear_seh_enter_bc135$" in ln
                                                else (
                                                    "stnorm"
                                                    if "fear_seh_enter_status_norm$" in ln
                                                    else (
                                                        "43e3e0"
                                                        if "fear_seh_enter_43e3e0$" in ln
                                                        else (
                                                            "beq1"
                                                            if "fear_seh_enter_byte_eq1$" in ln
                                                            else ("eq8046" if "fear_seh_enter_eq_80_46$" in ln else "")
                                                        )
                                                    )
                                                )
                                            )
                                        )
                                    )
                                )
                            )
                        )
                    )
                )
                if "fear_seh_enter_eq$" in ln:
                    em = re.search(r'fear_seh_enter_eq\$[^\s("]*"?\([^,]+,\s*i64\s+(?:noundef\s+)?(-?\d+)\s*\)', ln)
                    if em is None:
                        raise RuntimeError(f"failed to parse fear_seh_enter_eq immediate: {ln.strip()}")
                    s_eq_imm = int(em.group(1)) & 0xFFFFFFFF
                if "fear_seh_enter_bc5b$" in ln:
                    bm = re.search(r'fear_seh_enter_bc5b\$[^\s("]*"?\([^,]+,\s*i64\s+(?:noundef\s+)?(-?\d+)\s*\)', ln)
                    if bm is None:
                        raise RuntimeError(f"failed to parse fear_seh_enter_bc5b immediate: {ln.strip()}")
                    s_bc5b_imm = int(bm.group(1)) & 0xFFFFFFFF
            elif "fear_seh_leave$" in ln and in_s:
                spans.append((s_beg, idx, s_calls, s_mem, s_pm, s_fsrtl, s_fin, s_fin_e1, s_exc_fin, s_eq_imm, s_bc5b_imm, s_st_kind, s_ext_flt))
                in_s = False
                s_beg = -1
                s_calls = []
                s_mem = False
                s_pm = False
                s_fsrtl = False
                s_fin = False
                s_fin_e1 = False
                s_exc_fin = False
                s_eq_imm = None
                s_bc5b_imm = None
                s_st_kind = ""
                s_ext_flt = ""
            elif in_s:
                if fn_ea and ("load volatile " in ln or "store volatile " in ln or "atomicrmw " in ln or "cmpxchg " in ln):
                    s_mem = True
                if "call " in ln:
                    cm = _SEH_ANY_CALL_RE.match(ln)
                    if cm is not None and _is_faulting_call(cm.group(6)):
                        s_calls.append(idx)

        call_to_scope: dict[int, int] = {}
        scope_leave_idx: dict[int, int] = {}
        scope_enter_idx: dict[int, int] = {}
        scope_has_calls: dict[int, bool] = {}
        scope_is_pm: dict[int, bool] = {}
        scope_is_fsrtl: dict[int, bool] = {}
        scope_is_fin: dict[int, bool] = {}
        scope_is_fin_e1: dict[int, bool] = {}
        scope_is_exc_fin: dict[int, bool] = {}
        scope_eq_imm: dict[int, int] = {}
        scope_bc5b_imm: dict[int, int] = {}
        scope_st_kind: dict[int, str] = {}
        scope_ext_flt: dict[int, str] = {}
        fn_st_kinds: set[str] = set()
        fn_has_675 = False
        fn_has_bnz = False
        fn_has_pbeq1 = False
        fn_has_bc135 = False
        fn_has_stnorm = False
        fn_has_43e3e0 = False
        fn_has_beq1 = False
        spill_calls: dict[int, tuple[str, str, str]] = {}  # cidx -> (lhs, ty, alloca_name)
        spill_loads: dict[int, tuple[str, str, str]] = {}  # lidx -> (lhs, ty, alloca_name)
        need_hit = any("fear_seh_hit$" in ln for ln in lines)
        need_ec = any("fear_seh_code$" in ln for ln in lines)
        extra_allocas: list[str] = []
        extra_inits: list[str] = []
        if need_hit:
            extra_allocas.append("  %__seh_hit = alloca i64, align 8")
            extra_inits.append("  store i64 0, ptr %__seh_hit, align 8")
        if need_ec:
            extra_allocas.append("  %__seh_ec = alloca i64, align 8")
            extra_inits.append("  store i64 0, ptr %__seh_ec, align 8")
        active_sids: list[int] = []
        active_fin_sids: list[int] = []
        has_fin_e1 = False
        has_exc_fin = False
        call_seq = 0
        for sid, (bi, li, cidxs, has_mem, is_pm, is_fsrtl, is_fin, is_fin_e1, is_exc_fin, eq_imm, bc5b_imm, st_kind, ext_flt) in enumerate(spans):
            scope_enter_idx[bi] = sid
            scope_leave_idx[li] = sid
            scope_is_pm[sid] = is_pm
            scope_is_fsrtl[sid] = is_fsrtl
            scope_is_fin[sid] = is_fin
            scope_is_fin_e1[sid] = is_fin_e1
            scope_is_exc_fin[sid] = is_exc_fin
            if st_kind:
                scope_st_kind[sid] = st_kind
            if ext_flt:
                scope_ext_flt[sid] = ext_flt
            if eq_imm is not None:
                scope_eq_imm[sid] = eq_imm
            if bc5b_imm is not None:
                scope_bc5b_imm[sid] = bc5b_imm
            is_active = len(cidxs) > 0 or (fn_ea and has_mem)
            scope_has_calls[sid] = is_active
            if is_active:
                n_scopes += 1
                if fn_ea:
                    n_ea_scopes += 1
                if is_pm:
                    used_pm_flt = True
                if is_fsrtl:
                    used_fsrtl_flt = True
                if eq_imm is not None:
                    used_eq_imms.add(eq_imm)
                if bc5b_imm is not None:
                    used_bc5b_imms.add(bc5b_imm)
                if ext_flt:
                    if ext_flt == "675":
                        fn_has_675 = True
                    elif ext_flt == "bnz":
                        fn_has_bnz = True
                    elif ext_flt == "pbeq1":
                        fn_has_pbeq1 = True
                    elif ext_flt == "bc135":
                        fn_has_bc135 = True
                    elif ext_flt == "stnorm":
                        fn_has_stnorm = True
                    elif ext_flt == "43e3e0":
                        fn_has_43e3e0 = True
                    elif ext_flt == "beq1":
                        fn_has_beq1 = True
                    else:
                        used_ext_flts.add(ext_flt)
                if st_kind:
                    fn_st_kinds.add(st_kind)
                if is_fin:
                    used_fin = True
                    active_fin_sids.append(sid)
                if is_fin_e1:
                    used_fin = True
                    has_fin_e1 = True
                if is_exc_fin:
                    used_fin = True
                    has_exc_fin = True
                active_sids.append(sid)
                post_text = "\n".join(lines[li + 1 :])
                for ci in cidxs:
                    call_to_scope[ci] = sid
                    cm = _SEH_ANY_CALL_RE.match(lines[ci])
                    assert cm is not None
                    lhs, ty = cm.group(2), cm.group(5)
                    if lhs and ty != "void":
                        if re.search(rf"{re.escape(lhs)}(?![\w.$-])", post_text):
                            an = f"%__seh_v_{call_seq}"
                            zlit = "null" if ty == "ptr" else "0"
                            extra_allocas.append(f"  {an} = alloca {ty}, align 8")
                            extra_inits.append(f"  store {ty} {zlit}, ptr {an}, align 8")
                            spill_calls[ci] = (lhs, ty, an)
                    call_seq += 1
                if fn_ea and has_mem:
                    for mi in range(bi + 1, li):
                        ml = re.match(r"^\s*(%[\w.$-]+)\s*=\s*load volatile\s+(i\d+|ptr),", lines[mi])
                        if ml is not None:
                            lhs, ty = ml.group(1), ml.group(2)
                            if re.search(rf"{re.escape(lhs)}(?![\w.$-])", post_text):
                                an = f"%__seh_v_{call_seq}"
                                zlit = "null" if ty == "ptr" else "0"
                                extra_allocas.append(f"  {an} = alloca {ty}, align 8")
                                extra_inits.append(f"  store {ty} {zlit}, ptr {an}, align 8")
                                spill_loads[mi] = (lhs, ty, an)
                                call_seq += 1
        # Disabled: `seh_switch_shared` caused LLVM WinEHPrepare to clone continuations (+1.06 MB .btext).
        coalesce_seh = False
        # Coalescing disjoint `__finally` cleanuppads is always clone-free because
        # `cleanupret unwind to caller` never branches back into the parent function.
        coalesce_fin = len(active_fin_sids) > 0 or has_exc_fin
        if coalesce_fin or has_fin_e1:
            extra_allocas.append("  %__seh_fva_s = alloca i64, align 8")
            extra_allocas.append("  %__seh_est_s = alloca i64, align 8")
            extra_inits.append("  store i64 0, ptr %__seh_fva_s, align 8")
            extra_inits.append("  store i64 0, ptr %__seh_est_s, align 8")
        if fn_st_kinds or fn_has_675 or fn_has_bnz or fn_has_pbeq1 or fn_has_bc135 or fn_has_stnorm or fn_has_43e3e0 or fn_has_beq1:
            fn_m = _SEH_FN_NAME_RE.search(hdr)
            fn_sym_st = fn_m.group(1) if fn_m is not None else ""
            if fn_sym_st:
                esc_list: list[str] = []
                if fn_st_kinds:
                    for sk in sorted(fn_st_kinds):
                        used_596_fns.append((fn_sym_st, sk))
                    extra_allocas.append("  %__seh_ec32 = alloca i32, align 4")
                    extra_inits.append("  store i32 0, ptr %__seh_ec32, align 4")
                    esc_list.append("ptr %__seh_ec32")
                if fn_has_675:
                    idx_f = len(esc_list)
                    extra_allocas.append("  %__seh_675_f = alloca ptr, align 8")
                    extra_inits.append("  store ptr null, ptr %__seh_675_f, align 8")
                    esc_list.append("ptr %__seh_675_f")
                    idx_a = len(esc_list)
                    extra_allocas.append("  %__seh_675_a = alloca ptr, align 8")
                    extra_inits.append("  store ptr null, ptr %__seh_675_a, align 8")
                    esc_list.append("ptr %__seh_675_a")
                    used_ptr_flts.append((fn_sym_st, "675", idx_f, idx_a))
                if fn_has_bnz:
                    idx_b = len(esc_list)
                    extra_allocas.append("  %__seh_bnz_p = alloca ptr, align 8")
                    extra_inits.append("  store ptr null, ptr %__seh_bnz_p, align 8")
                    esc_list.append("ptr %__seh_bnz_p")
                    used_ptr_flts.append((fn_sym_st, "bnz", idx_b, -1))
                if fn_has_pbeq1:
                    idx_p = len(esc_list)
                    extra_allocas.append("  %__seh_pbeq1_p = alloca ptr, align 8")
                    extra_inits.append("  store ptr null, ptr %__seh_pbeq1_p, align 8")
                    esc_list.append("ptr %__seh_pbeq1_p")
                    idx_o = len(esc_list)
                    extra_allocas.append("  %__seh_pbeq1_o = alloca i64, align 8")
                    extra_inits.append("  store i64 0, ptr %__seh_pbeq1_o, align 8")
                    esc_list.append("ptr %__seh_pbeq1_o")
                    used_ptr_flts.append((fn_sym_st, "pbeq1", idx_p, idx_o))
                if fn_has_bc135:
                    idx_c = len(esc_list)
                    extra_allocas.append("  %__seh_bc135_p = alloca ptr, align 8")
                    extra_inits.append("  store ptr null, ptr %__seh_bc135_p, align 8")
                    esc_list.append("ptr %__seh_bc135_p")
                    used_ptr_flts.append((fn_sym_st, "bc135", idx_c, -1))
                if fn_has_stnorm:
                    idx_s = len(esc_list)
                    extra_allocas.append("  %__seh_stnorm_p = alloca ptr, align 8")
                    extra_inits.append("  store ptr null, ptr %__seh_stnorm_p, align 8")
                    esc_list.append("ptr %__seh_stnorm_p")
                    used_ptr_flts.append((fn_sym_st, "stnorm", idx_s, -1))
                if fn_has_43e3e0:
                    idx_4 = len(esc_list)
                    extra_allocas.append("  %__seh_43e3e0_p = alloca ptr, align 8")
                    extra_inits.append("  store ptr null, ptr %__seh_43e3e0_p, align 8")
                    esc_list.append("ptr %__seh_43e3e0_p")
                    used_ptr_flts.append((fn_sym_st, "43e3e0", idx_4, -1))
                if fn_has_beq1:
                    idx_e = len(esc_list)
                    extra_allocas.append("  %__seh_beq1_p = alloca ptr, align 8")
                    extra_inits.append("  store ptr null, ptr %__seh_beq1_p, align 8")
                    esc_list.append("ptr %__seh_beq1_p")
                    used_ptr_flts.append((fn_sym_st, "beq1", idx_e, -1))
                extra_inits.append(f"  call void (...) @llvm.localescape({', '.join(esc_list)})")

        # Second pass: emit rewritten body tracking `bb_tail[orig_bb]`.
        out_l: list[str] = []
        cur_orig_bb = ""
        cur_bb = ""
        bb_tail: dict[str, str] = {}
        entry_done = False
        in_entry_allocas = False
        active_sid: int | None = None
        active_rename: dict[str, str] = {}
        pending_after_leave: list[str] = []
        inv_seq = 0

        def _apply_renames(s_ln: str) -> str:
            for old_r, new_r in active_rename.items():
                s_ln = re.sub(rf"{re.escape(old_r)}(?![\w.$-])", new_r, s_ln)
            return s_ln

        for idx, ln in enumerate(lines):
            lm = _SEH_LABEL_RE.match(ln)
            if lm is not None:
                if cur_orig_bb:
                    bb_tail[cur_orig_bb] = cur_bb
                if in_entry_allocas and not entry_done:
                    out_l.extend(extra_inits)
                    entry_done = True
                    in_entry_allocas = False
                cur_orig_bb = lm.group(1)
                cur_bb = cur_orig_bb
                out_l.append(ln)
                if not entry_done:
                    out_l.extend(extra_allocas)
                    in_entry_allocas = True
                continue
            if in_entry_allocas and not entry_done and not ln.strip().startswith("%") and " = alloca " not in ln:
                out_l.extend(extra_inits)
                entry_done = True
                in_entry_allocas = False
            elif in_entry_allocas and not entry_done and " = alloca " not in ln:
                out_l.extend(extra_inits)
                entry_done = True
                in_entry_allocas = False

            if idx in scope_enter_idx:
                sid = scope_enter_idx[idx]
                active_sid = sid
                active_rename = {}
                pending_after_leave = []
                cm = _SEH_ANY_CALL_RE.match(ln)
                ind = cm.group(1) if cm else "  "
                if (scope_is_fin.get(sid) or scope_is_fin_e1.get(sid) or scope_is_exc_fin.get(sid)) and scope_has_calls[sid] and cm is not None:
                    raw_args = cm.group(7)
                    fin_args: list[str] = []
                    _d, _s = 0, 0
                    for _ci, _ch in enumerate(raw_args):
                        if _ch in "([":
                            _d += 1
                        elif _ch in ")]":
                            _d -= 1
                        elif _ch == "," and _d == 0:
                            fin_args.append(raw_args[_s:_ci].strip())
                            _s = _ci + 1
                    if raw_args[_s:].strip():
                        fin_args.append(raw_args[_s:].strip())
                    if len(fin_args) >= 3:
                        def _strip_i64_ty(a: str) -> str:
                            a = re.sub(r"^i64\s+(?:noundef\s+)?", "", a.strip())
                            return a
                        out_l.append(f"{ind}store i64 {_strip_i64_ty(fin_args[1])}, ptr %__seh_fva_s, align 8")
                        out_l.append(f"{ind}store i64 {_strip_i64_ty(fin_args[2])}, ptr %__seh_est_s, align 8")
                if scope_ext_flt.get(sid) in ("675", "bnz", "pbeq1", "bc135", "stnorm", "43e3e0", "beq1") and scope_has_calls[sid] and cm is not None:
                    raw_args = cm.group(7)
                    p_args: list[str] = []
                    _d, _s = 0, 0
                    for _ci, _ch in enumerate(raw_args):
                        if _ch in "([":
                            _d += 1
                        elif _ch in ")]":
                            _d -= 1
                        elif _ch == "," and _d == 0:
                            p_args.append(raw_args[_s:_ci].strip())
                            _s = _ci + 1
                    if raw_args[_s:].strip():
                        p_args.append(raw_args[_s:].strip())
                    def _strip_i64_p(a: str) -> str:
                        return re.sub(r"^i64\s+(?:noundef\s+)?", "", a.strip())
                    if scope_ext_flt[sid] == "675" and len(p_args) >= 3:
                        out_l.append(f"{ind}%__675_fp_{sid} = inttoptr i64 {_strip_i64_p(p_args[1])} to ptr")
                        out_l.append(f"{ind}store ptr %__675_fp_{sid}, ptr %__seh_675_f, align 8")
                        out_l.append(f"{ind}%__675_ap_{sid} = inttoptr i64 {_strip_i64_p(p_args[2])} to ptr")
                        out_l.append(f"{ind}store ptr %__675_ap_{sid}, ptr %__seh_675_a, align 8")
                    elif scope_ext_flt[sid] == "bnz" and len(p_args) >= 2:
                        out_l.append(f"{ind}%__bnz_p_{sid} = inttoptr i64 {_strip_i64_p(p_args[1])} to ptr")
                        out_l.append(f"{ind}store ptr %__bnz_p_{sid}, ptr %__seh_bnz_p, align 8")
                    elif scope_ext_flt[sid] == "pbeq1" and len(p_args) >= 3:
                        out_l.append(f"{ind}%__pbeq1_p_{sid} = inttoptr i64 {_strip_i64_p(p_args[1])} to ptr")
                        out_l.append(f"{ind}store ptr %__pbeq1_p_{sid}, ptr %__seh_pbeq1_p, align 8")
                        out_l.append(f"{ind}store i64 {_strip_i64_p(p_args[2])}, ptr %__seh_pbeq1_o, align 8")
                    elif scope_ext_flt[sid] == "bc135" and len(p_args) >= 2:
                        out_l.append(f"{ind}%__bc135_p_{sid} = inttoptr i64 {_strip_i64_p(p_args[1])} to ptr")
                        out_l.append(f"{ind}store ptr %__bc135_p_{sid}, ptr %__seh_bc135_p, align 8")
                    elif scope_ext_flt[sid] == "stnorm" and len(p_args) >= 2:
                        out_l.append(f"{ind}%__stnorm_p_{sid} = inttoptr i64 {_strip_i64_p(p_args[1])} to ptr")
                        out_l.append(f"{ind}store ptr %__stnorm_p_{sid}, ptr %__seh_stnorm_p, align 8")
                    elif scope_ext_flt[sid] == "43e3e0" and len(p_args) >= 2:
                        out_l.append(f"{ind}%__43e3e0_p_{sid} = inttoptr i64 {_strip_i64_p(p_args[1])} to ptr")
                        out_l.append(f"{ind}store ptr %__43e3e0_p_{sid}, ptr %__seh_43e3e0_p, align 8")
                    elif scope_ext_flt[sid] == "beq1" and len(p_args) >= 2:
                        out_l.append(f"{ind}%__beq1_p_{sid} = inttoptr i64 {_strip_i64_p(p_args[1])} to ptr")
                        out_l.append(f"{ind}store ptr %__beq1_p_{sid}, ptr %__seh_beq1_p, align 8")
                if need_hit and not scope_is_fin.get(sid) and not scope_is_fin_e1.get(sid):
                    out_l.append(f"{ind}store i64 0, ptr %__seh_hit, align 8")
                if coalesce_seh and scope_has_calls[sid]:
                    out_l.append(f"{ind}store volatile i32 {sid}, ptr %__seh_site, align 4")
                if cm and cm.group(2):
                    out_l.append(f"{ind}{cm.group(2)} = add i8 0, 0")
                if fn_ea and scope_has_calls[sid]:
                    tb_lbl = f"seh_tb_{sid}"
                    disp_tgt = (
                        "seh_disp_fin_shared"
                        if (coalesce_fin and scope_is_fin.get(sid))
                        else ("seh_disp_shared" if coalesce_seh else f"seh_disp_{sid}")
                    )
                    out_l.append(
                        f"{ind}invoke void @llvm.seh.try.begin()\n"
                        f"{ind}        to label %{tb_lbl} unwind label %{disp_tgt}"
                    )
                    out_l.append(f"{tb_lbl}:")
                    cur_bb = tb_lbl
                continue

            if idx in scope_leave_idx:
                sid = scope_leave_idx[idx]
                cm = _SEH_ANY_CALL_RE.match(ln)
                ind = cm.group(1) if cm else "  "
                if cm and cm.group(2):
                    out_l.append(f"{ind}{cm.group(2)} = add i8 0, 0")
                if scope_has_calls[sid]:
                    if fn_ea:
                        disp_tgt = (
                            "seh_disp_fin_shared"
                            if (coalesce_fin and scope_is_fin.get(sid))
                            else ("seh_disp_shared" if coalesce_seh else f"seh_disp_{sid}")
                        )
                        out_l.append(
                            f"{ind}invoke void @llvm.seh.try.end()\n"
                            f"{ind}        to label %seh_leave_{sid} unwind label %{disp_tgt}"
                        )
                    else:
                        out_l.append(f"{ind}br label %seh_leave_{sid}")
                    if not coalesce_seh and not (coalesce_fin and scope_is_fin.get(sid)):
                        if scope_is_exc_fin.get(sid):
                            # Inner `__except(pm|fsrtl)` nested in outer `__finally`: if filter returns 0,
                            # unwind runs the shared outer `__finally` cleanuppad before propagating to caller.
                            out_l.append(f"seh_disp_{sid}:")
                            out_l.append(f"  %__seh_cs_{sid} = catchswitch within none [label %seh_catch_{sid}] unwind label %seh_disp_fin_shared")
                            out_l.append(f"seh_catch_{sid}:")
                            if sid in scope_st_kind:
                                sk = scope_st_kind[sid]
                                fn_m = _SEH_FN_NAME_RE.search(hdr)
                                fn_clean = re.sub(r"[^A-Za-z0-9_]", "_", fn_m.group(1)) if fn_m is not None else "fn"
                                flt_sym = f"@__pn_seh_flt_{sk}_{fn_clean}"
                                out_l.append(f"  %__seh_cp_{sid} = catchpad within %__seh_cs_{sid} [ptr {flt_sym}]")
                                out_l.append(f"  %__seh_ec_{sid} = load i32, ptr %__seh_ec32, align 4")
                            else:
                                flt_sym = (
                                    "@__pn_seh_flt_prevmode"
                                    if scope_is_pm.get(sid)
                                    else (
                                        "@__pn_seh_flt_fsrtl"
                                        if scope_is_fsrtl.get(sid)
                                        else (
                                            f"@__pn_seh_flt_eq_{scope_eq_imm[sid]:08x}"
                                            if sid in scope_eq_imm
                                            else (
                                                f"@__pn_seh_flt_bc5b_{scope_bc5b_imm[sid]:08x}"
                                                if sid in scope_bc5b_imm
                                                else (
                                                    f"@__pn_seh_flt_{scope_ext_flt[sid]}_{re.sub(r'[^A-Za-z0-9_]', '_', _SEH_FN_NAME_RE.search(hdr).group(1))}"
                                                    if scope_ext_flt.get(sid) in ("675", "bnz", "pbeq1", "bc135", "stnorm", "43e3e0", "beq1") and _SEH_FN_NAME_RE.search(hdr) is not None
                                                    else (
                                                        f"@__pn_seh_flt_{scope_ext_flt[sid]}"
                                                        if sid in scope_ext_flt
                                                        else "null"
                                                    )
                                                )
                                            )
                                        )
                                    )
                                )
                                out_l.append(f"  %__seh_cp_{sid} = catchpad within %__seh_cs_{sid} [ptr {flt_sym}]")
                                out_l.append(f"  %__seh_ec_{sid} = call i32 @llvm.eh.exceptioncode(token %__seh_cp_{sid})")
                            if need_ec:
                                out_l.append(f"  %__seh_ec64_{sid} = zext i32 %__seh_ec_{sid} to i64")
                                out_l.append(f"  store i64 %__seh_ec64_{sid}, ptr %__seh_ec, align 8")
                            if need_hit:
                                out_l.append(f"  store i64 1, ptr %__seh_hit, align 8")
                            out_l.append(f"  catchret from %__seh_cp_{sid} to label %seh_leave_{sid}")
                        else:
                            if scope_is_fin_e1.get(sid):
                                # Inner `__finally` cleanup runs on abnormal unwind before outer `__except(1)`.
                                out_l.append(f"seh_disp_{sid}:")
                                out_l.append(f"  %__seh_cpf_{sid} = cleanuppad within none []")
                                out_l.append(f"  %__seh_fva_{sid} = load i64, ptr %__seh_fva_s, align 8")
                                out_l.append(f"  %__seh_est_{sid} = load i64, ptr %__seh_est_s, align 8")
                                out_l.append(
                                    f"  %__seh_frf_{sid} = call x86_64_sysvcc i64 @flex_sysv_call_x64_sp0("
                                    f"i64 %__seh_fva_{sid}, i64 1, i64 %__seh_est_{sid}, i64 0, i64 0, i64 undef) "
                                    f'[ "funclet"(token %__seh_cpf_{sid}) ]'
                                )
                                out_l.append(f"  cleanupret from %__seh_cpf_{sid} unwind label %seh_disp_fe1c_{sid}")
                                out_l.append(f"seh_disp_fe1c_{sid}:")
                            else:
                                out_l.append(f"seh_disp_{sid}:")
                            out_l.append(f"  %__seh_cs_{sid} = catchswitch within none [label %seh_catch_{sid}] unwind to caller")
                            out_l.append(f"seh_catch_{sid}:")
                            if sid in scope_st_kind:
                                sk = scope_st_kind[sid]
                                fn_m = _SEH_FN_NAME_RE.search(hdr)
                                fn_clean = re.sub(r"[^A-Za-z0-9_]", "_", fn_m.group(1)) if fn_m is not None else "fn"
                                flt_sym = f"@__pn_seh_flt_{sk}_{fn_clean}"
                                out_l.append(f"  %__seh_cp_{sid} = catchpad within %__seh_cs_{sid} [ptr {flt_sym}]")
                                out_l.append(f"  %__seh_ec_{sid} = load i32, ptr %__seh_ec32, align 4")
                            else:
                                flt_sym = (
                                    "@__pn_seh_flt_prevmode"
                                    if scope_is_pm.get(sid)
                                    else (
                                        "@__pn_seh_flt_fsrtl"
                                        if scope_is_fsrtl.get(sid)
                                        else (
                                            f"@__pn_seh_flt_eq_{scope_eq_imm[sid]:08x}"
                                            if sid in scope_eq_imm
                                            else (
                                                f"@__pn_seh_flt_bc5b_{scope_bc5b_imm[sid]:08x}"
                                                if sid in scope_bc5b_imm
                                                else (
                                                    f"@__pn_seh_flt_{scope_ext_flt[sid]}_{re.sub(r'[^A-Za-z0-9_]', '_', _SEH_FN_NAME_RE.search(hdr).group(1))}"
                                                    if scope_ext_flt.get(sid) in ("675", "bnz", "pbeq1", "bc135", "stnorm", "43e3e0", "beq1") and _SEH_FN_NAME_RE.search(hdr) is not None
                                                    else (
                                                        f"@__pn_seh_flt_{scope_ext_flt[sid]}"
                                                        if sid in scope_ext_flt
                                                        else "null"
                                                    )
                                                )
                                            )
                                        )
                                    )
                                )
                                out_l.append(f"  %__seh_cp_{sid} = catchpad within %__seh_cs_{sid} [ptr {flt_sym}]")
                                out_l.append(f"  %__seh_ec_{sid} = call i32 @llvm.eh.exceptioncode(token %__seh_cp_{sid})")
                            if need_ec:
                                out_l.append(f"  %__seh_ec64_{sid} = zext i32 %__seh_ec_{sid} to i64")
                                out_l.append(f"  store i64 %__seh_ec64_{sid}, ptr %__seh_ec, align 8")
                            if need_hit:
                                out_l.append(f"  store i64 1, ptr %__seh_hit, align 8")
                            out_l.append(f"  catchret from %__seh_cp_{sid} to label %seh_leave_{sid}")
                    out_l.append(f"seh_leave_{sid}:")
                    cur_bb = f"seh_leave_{sid}"
                    out_l.extend(pending_after_leave)
                active_sid = None
                active_rename = {}
                pending_after_leave = []
                continue

            if idx in call_to_scope:
                sid = call_to_scope[idx]
                disp_tgt = (
                    "seh_disp_fin_shared"
                    if (coalesce_fin and scope_is_fin.get(sid))
                    else ("seh_disp_shared" if coalesce_seh else f"seh_disp_{sid}")
                )
                cm = _SEH_ANY_CALL_RE.match(ln)
                assert cm is not None
                ind, lhs, cc, ty_attrs, ty, sym, args_s, tail_s = (
                    cm.group(1), cm.group(2), cm.group(3), cm.group(4),
                    cm.group(5), cm.group(6), cm.group(7), cm.group(8),
                )
                if active_rename:
                    args_s = _apply_renames(args_s)
                tail_s = re.sub(r'\bnounwind\b', '', tail_s).rstrip()
                ok_lbl = f"seh_ok_{inv_seq}"
                inv_seq += 1
                cc_s = f"{cc} " if cc else ""
                tail_sym = sym.strip('"').rsplit(".", 1)[-1].split("$", 1)[0]
                if tail_sym in _SEH_DIV_MAP:
                    sym = _SEH_DIV_MAP[tail_sym]
                    cc_s = "x86_64_sysvcc "
                    used_seh_div.add(sym)
                if idx in spill_calls:
                    orig_lhs, spill_ty, an = spill_calls[idx]
                    tmp_r = f"%__seh_r_{inv_seq}"
                    active_rename[orig_lhs] = tmp_r
                    out_l.append(
                        f"{ind}{tmp_r} = invoke {cc_s}{ty_attrs}{ty} @{sym}({args_s}){tail_s}\n"
                        f"{ind}        to label %{ok_lbl} unwind label %{disp_tgt}"
                    )
                    out_l.append(f"{ok_lbl}:")
                    out_l.append(f"{ind}store {spill_ty} {tmp_r}, ptr {an}, align 8")
                    pending_after_leave.append(f"{ind}{orig_lhs} = load {spill_ty}, ptr {an}, align 8")
                else:
                    lhs_s = f"{lhs} = " if lhs else ""
                    out_l.append(
                        f"{ind}{lhs_s}invoke {cc_s}{ty_attrs}{ty} @{sym}({args_s}){tail_s}\n"
                        f"{ind}        to label %{ok_lbl} unwind label %{disp_tgt}"
                    )
                    out_l.append(f"{ok_lbl}:")
                cur_bb = ok_lbl
                continue

            if "fear_seh_hit$" in ln:
                cm = _SEH_ANY_CALL_RE.match(ln)
                if cm and cm.group(2):
                    out_l.append(f"{cm.group(1)}{cm.group(2)} = load i64, ptr %__seh_hit, align 8")
                    continue
            if "fear_seh_code$" in ln:
                cm = _SEH_ANY_CALL_RE.match(ln)
                if cm and cm.group(2):
                    out_l.append(f"{cm.group(1)}{cm.group(2)} = load i64, ptr %__seh_ec, align 8")
                    continue

            if active_sid is not None and active_rename:
                ln = _apply_renames(ln)
            if idx in spill_loads:
                orig_lhs, spill_ty, an = spill_loads[idx]
                tmp_r = f"%__seh_r_{inv_seq}"
                inv_seq += 1
                ind_l = ln[: len(ln) - len(ln.lstrip())]
                out_l.append(re.sub(rf"^(\s*){re.escape(orig_lhs)}(\s*=)", rf"\1{tmp_r}\2", ln, count=1))
                out_l.append(f"{ind_l}store {spill_ty} {tmp_r}, ptr {an}, align 8")
                active_rename[orig_lhs] = tmp_r
                pending_after_leave.append(f"{ind_l}{orig_lhs} = load {spill_ty}, ptr {an}, align 8")
                continue
            out_l.append(ln)

        if cur_orig_bb:
            bb_tail[cur_orig_bb] = cur_bb
        if in_entry_allocas and not entry_done:
            out_l.extend(extra_inits)
        if coalesce_fin:
            out_l.append("seh_disp_fin_shared:")
            out_l.append("  %__seh_cp_fin = cleanuppad within none []")
            out_l.append("  %__seh_fva_fin = load i64, ptr %__seh_fva_s, align 8")
            out_l.append("  %__seh_est_fin = load i64, ptr %__seh_est_s, align 8")
            out_l.append(
                "  %__seh_fr_fin = call x86_64_sysvcc i64 @flex_sysv_call_x64_sp0("
                "i64 %__seh_fva_fin, i64 1, i64 %__seh_est_fin, i64 0, i64 0, i64 undef) "
                '[ "funclet"(token %__seh_cp_fin) ]'
            )
            out_l.append("  cleanupret from %__seh_cp_fin unwind to caller")
        if coalesce_seh:
            out_l.append("seh_disp_shared:")
            out_l.append("  %__seh_cs_s = catchswitch within none [label %seh_catch_shared] unwind to caller")
            out_l.append("seh_catch_shared:")
            out_l.append("  %__seh_cp_s = catchpad within %__seh_cs_s [ptr null]")
            out_l.append("  %__seh_ec_s = call i32 @llvm.eh.exceptioncode(token %__seh_cp_s)")
            if need_ec:
                out_l.append("  %__seh_ec64_s = zext i32 %__seh_ec_s to i64")
                out_l.append("  store i64 %__seh_ec64_s, ptr %__seh_ec, align 8")
            if need_hit:
                out_l.append("  store i64 1, ptr %__seh_hit, align 8")
            out_l.append("  catchret from %__seh_cp_s to label %seh_switch_shared")
            out_l.append("seh_switch_shared:")
            out_l.append("  %__seh_site_v = load i32, ptr %__seh_site, align 4")
            sw_cases = " ".join(f"i32 {s}, label %seh_leave_{s}" for s in active_sids[1:])
            out_l.append(f"  switch i32 %__seh_site_v, label %seh_leave_{active_sids[0]} [ {sw_cases} ]")

        # Rewrite any `phi` incoming labels whose predecessor block was split.
        moved_bbs = {k: v for k, v in bb_tail.items() if k != v}
        if moved_bbs:
            for i_l, ln in enumerate(out_l):
                if " = phi " in ln:
                    out_l[i_l] = _SEH_PHI_LBL_RE.sub(
                        lambda pm: f", %{moved_bbs[pm.group(2)]}{pm.group(3)}" if pm.group(2) in moved_bbs else pm.group(0),
                        ln,
                    )
        return hdr + "\n".join(out_l) + "\n" + end_b

    out = fn_re.sub(_proc_fn, text)
    if (
        n_scopes == 0
        and extra_attrs == []
        and not used_try_ec
        and not sehb_helpers
        and not used_ctx_flts
        and not used_seh_div
    ):
        return out, 0
    decls: list[str] = []
    for _ts in sorted(used_try_ec):
        if re.search(rf"^declare\b[^\n]*@{re.escape(_ts)}\(", out, re.MULTILINE):
            continue
        if _ts in ("flex_seh_try_call1", "flex_seh_try_pm_call1"):
            decls.append(f"declare x86_64_sysvcc i64 @{_ts}(ptr, ptr) nounwind")
        elif _ts == "flex_seh_try_fin_call1":
            decls.append(f"declare x86_64_sysvcc void @{_ts}(ptr, ptr, i64, i64) nounwind")
        elif _ts == "flex_seh_try_flt_call1":
            decls.append(f"declare x86_64_sysvcc i64 @{_ts}(ptr, ptr, ptr, ptr) nounwind")
        elif "_ldst" in _ts:
            decls.append(f"declare x86_64_sysvcc i64 @{_ts}(ptr, ptr) nounwind")
        elif _ts in ("flex_seh_try_copy_ec", "flex_seh_try_probe_w_ec"):
            decls.append(f"declare x86_64_sysvcc i64 @{_ts}(i64, i64, i64) nounwind")
        elif _ts == "flex_seh_try_exdm_ec":
            decls.append(f"declare x86_64_sysvcc i64 @{_ts}() nounwind")
        elif "_st" in _ts:
            decls.append(f"declare x86_64_sysvcc i64 @{_ts}(ptr, i64) nounwind")
        else:
            decls.append(f"declare x86_64_sysvcc {{ i64, i64 }} @{_ts}(ptr) nounwind")
    if sehb_helpers:
        decls.extend(sehb_helpers[k].rstrip("\n") for k in sorted(sehb_helpers))
    ctx_flt_defs: list[str] = []
    if used_ctx_flts:
        if (used_ctx_flts & {"bc135", "43e3e0"}) and "@__nt_rva_0 =" not in out:
            ctx_flt_defs.append("@__nt_rva_0 = external dso_local global i8")
        for csk in sorted(used_ctx_flts):
            fn_nm = f"__pn_seh_flt_ctx_{csk}"
            if f"i32 @{fn_nm}(" in out:
                continue
            if csk in ("596", "a40"):
                tail_ir = (
                    "  %cur = phi i32 [ %ec, %entry ], [ %i2, %ld_info2 ]\n"
                    "  %is_av = icmp eq i32 %cur, -1073741819\n"
                    "  br i1 %is_av, label %fix_av, label %done\n"
                    "fix_av:\n"
                    "  store i32 -1073741592, ptr %outp, align 4\n"
                    "  br label %done\n"
                    if csk == "a40"
                    else
                    "  %cur = phi i32 [ %ec, %entry ], [ %i2, %ld_info2 ]\n"
                    "  %is_al = icmp eq i32 %cur, -2147483646\n"
                    "  br i1 %is_al, label %fix_al, label %done\n"
                    "fix_al:\n"
                    "  store i32 -1073741115, ptr %outp, align 4\n"
                    "  br label %done\n"
                )
                ctx_flt_defs.append(
                    f"${fn_nm} = comdat any\n"
                    f"define linkonce_odr hidden win64cc i32 @{fn_nm}(ptr %ep, ptr %outp) nounwind comdat {{\n"
                    f"entry:\n"
                    f"  %er = load ptr, ptr %ep, align 8\n"
                    f"  %ec = load i32, ptr %er, align 4\n"
                    f"  store i32 %ec, ptr %outp, align 4\n"
                    f"  %is_inpage = icmp eq i32 %ec, -1073741818\n"
                    f"  br i1 %is_inpage, label %inpage, label %chk_next\n"
                    f"inpage:\n"
                    f"  %np_p = getelementptr i8, ptr %er, i64 24\n"
                    f"  %np = load i32, ptr %np_p, align 4\n"
                    f"  %has3 = icmp uge i32 %np, 3\n"
                    f"  br i1 %has3, label %ld_info2, label %done\n"
                    f"ld_info2:\n"
                    f"  %i2_p = getelementptr i8, ptr %er, i64 48\n"
                    f"  %i2 = load i32, ptr %i2_p, align 4\n"
                    f"  store i32 %i2, ptr %outp, align 4\n"
                    f"  br label %chk_next\n"
                    f"chk_next:\n"
                    f"{tail_ir}"
                    f"done:\n"
                    f"  ret i32 1\n"
                    f"}}"
                )
            elif csk == "675":
                ctx_flt_defs.append(
                    f"${fn_nm} = comdat any\n"
                    f"define linkonce_odr hidden win64cc i32 @{fn_nm}(ptr %ep, ptr %ctx) nounwind comdat {{\n"
                    f"entry:\n"
                    f"  %er = load ptr, ptr %ep, align 8\n"
                    f"  %ec = load i32, ptr %er, align 4\n"
                    f"  %m1 = icmp eq i32 %ec, -2147483647\n"
                    f"  %m2 = icmp eq i32 %ec, -1073741819\n"
                    f"  %m3 = icmp eq i32 %ec, -1073741818\n"
                    f"  %m12 = or i1 %m1, %m2\n"
                    f"  %okc = or i1 %m12, %m3\n"
                    f"  br i1 %okc, label %chk_np, label %done\n"
                    f"chk_np:\n"
                    f"  %npp = getelementptr i8, ptr %er, i64 24\n"
                    f"  %np = load i32, ptr %npp, align 4\n"
                    f"  %has2 = icmp ugt i32 %np, 1\n"
                    f"  br i1 %has2, label %rec, label %done\n"
                    f"rec:\n"
                    f"  %fp = load ptr, ptr %ctx, align 8\n"
                    f"  %a_p = getelementptr i64, ptr %ctx, i64 1\n"
                    f"  %ap = load ptr, ptr %a_p, align 8\n"
                    f"  store i32 1, ptr %fp, align 4\n"
                    f"  %i1p = getelementptr i8, ptr %er, i64 40\n"
                    f"  %i1 = load i64, ptr %i1p, align 8\n"
                    f"  store i64 %i1, ptr %ap, align 8\n"
                    f"  br label %done\n"
                    f"done:\n"
                    f"  ret i32 1\n"
                    f"}}"
                )
            elif csk == "bnz":
                ctx_flt_defs.append(
                    f"${fn_nm} = comdat any\n"
                    f"define linkonce_odr hidden win64cc i32 @{fn_nm}(ptr %ep, ptr %bp) nounwind comdat {{\n"
                    f"entry:\n"
                    f"  %v = load volatile i8, ptr %bp, align 1\n"
                    f"  %nz = icmp ne i8 %v, 0\n"
                    f"  %r = zext i1 %nz to i32\n"
                    f"  ret i32 %r\n"
                    f"}}"
                )
            elif csk == "beq1":
                ctx_flt_defs.append(
                    f"${fn_nm} = comdat any\n"
                    f"define linkonce_odr hidden win64cc i32 @{fn_nm}(ptr %ep, ptr %bp) nounwind comdat {{\n"
                    f"entry:\n"
                    f"  %v = load volatile i8, ptr %bp, align 1\n"
                    f"  %eq = icmp eq i8 %v, 1\n"
                    f"  %r = zext i1 %eq to i32\n"
                    f"  ret i32 %r\n"
                    f"}}"
                )
            elif csk == "pbeq1":
                ctx_flt_defs.append(
                    f"${fn_nm} = comdat any\n"
                    f"define linkonce_odr hidden win64cc i32 @{fn_nm}(ptr %ep, ptr %ctx) nounwind comdat {{\n"
                    f"entry:\n"
                    f"  %sp = load ptr, ptr %ctx, align 8\n"
                    f"  %o_p = getelementptr i64, ptr %ctx, i64 1\n"
                    f"  %off = load i64, ptr %o_p, align 8\n"
                    f"  %base = load volatile ptr, ptr %sp, align 8\n"
                    f"  %bp = getelementptr i8, ptr %base, i64 %off\n"
                    f"  %v = load volatile i8, ptr %bp, align 1\n"
                    f"  %eq = icmp eq i8 %v, 1\n"
                    f"  %r = zext i1 %eq to i32\n"
                    f"  ret i32 %r\n"
                    f"}}"
                )
            elif csk == "bc135":
                ctx_flt_defs.append(
                    f"${fn_nm} = comdat any\n"
                    f"define linkonce_odr hidden win64cc i32 @{fn_nm}(ptr %ep, ptr %sp) nounwind comdat {{\n"
                    f"entry:\n"
                    f"  %arg = load volatile ptr, ptr %sp, align 8\n"
                    f"  %fn = getelementptr i8, ptr @__nt_rva_0, i64 8255020\n"
                    f"  call win64cc void %fn(ptr %ep, ptr %arg) noreturn\n"
                    f"  unreachable\n"
                    f"}}"
                )
            elif csk == "43e3e0":
                ctx_flt_defs.append(
                    f"${fn_nm} = comdat any\n"
                    f"define linkonce_odr hidden win64cc i32 @{fn_nm}(ptr %ep, ptr %buf) nounwind comdat {{\n"
                    f"entry:\n"
                    f"  %er = load ptr, ptr %ep, align 8\n"
                    f"  %fn = getelementptr i8, ptr @__nt_rva_0, i64 4449248\n"
                    f"  call win64cc void %fn(ptr %buf, ptr %er)\n"
                    f"  ret i32 1\n"
                    f"}}"
                )
            elif csk == "stnorm":
                ctx_flt_defs.append(
                    f"${fn_nm} = comdat any\n"
                    f"define linkonce_odr hidden win64cc i32 @{fn_nm}(ptr %ep, ptr %dst) nounwind comdat {{\n"
                    f"entry:\n"
                    f"  %er = load ptr, ptr %ep, align 8\n"
                    f"  %ec0 = load i32, ptr %er, align 4\n"
                    f"  %is_in = icmp eq i32 %ec0, -1073741818\n"
                    f"  br i1 %is_in, label %chk_np, label %chk_mis\n"
                    f"chk_np:\n"
                    f"  %npp = getelementptr i8, ptr %er, i64 24\n"
                    f"  %np = load i32, ptr %npp, align 4\n"
                    f"  %has3 = icmp uge i32 %np, 3\n"
                    f"  br i1 %has3, label %ld_p2, label %chk_mis\n"
                    f"ld_p2:\n"
                    f"  %p2p = getelementptr i8, ptr %er, i64 48\n"
                    f"  %p2 = load i32, ptr %p2p, align 4\n"
                    f"  br label %chk_mis\n"
                    f"chk_mis:\n"
                    f"  %ec1 = phi i32 [ %ec0, %entry ], [ %ec0, %chk_np ], [ %p2, %ld_p2 ]\n"
                    f"  %is_mis = icmp eq i32 %ec1, -2147483646\n"
                    f"  %ec2 = select i1 %is_mis, i32 -1073741115, i32 %ec1\n"
                    f"  store volatile i32 %ec2, ptr %dst, align 4\n"
                    f"  ret i32 1\n"
                    f"}}"
                )
    decls.extend(ctx_flt_defs)
    if n_scopes == 0 and extra_attrs == []:
        # Still emit stateless filter / div / @__nt_rva_0 decls needed by outlined spans!
        need_stateless = used_fsrtl_flt or used_eq_imms or used_ext_flts or used_bc5b_imms or used_seh_div
        if not need_stateless:
            if decls:
                out = out.rstrip("\n") + "\n\n" + "\n".join(decls) + "\n"
            return out, len(used_try_ec) + len(sehb_helpers)
    if n_scopes > 0:
        if "declare i32 @__C_specific_handler(" not in out:
            decls.append("declare i32 @__C_specific_handler(...)")
        if "declare i32 @llvm.eh.exceptioncode(" not in out:
            decls.append("declare i32 @llvm.eh.exceptioncode(token)")
    if n_ea_scopes > 0:
        if "declare void @llvm.seh.try.begin(" not in out:
            decls.append("declare void @llvm.seh.try.begin()")
        if "declare void @llvm.seh.try.end(" not in out:
            decls.append("declare void @llvm.seh.try.end()")
    if used_fin and "declare x86_64_sysvcc i64 @flex_sysv_call_x64_sp0(" not in out:
        decls.append("declare x86_64_sysvcc i64 @flex_sysv_call_x64_sp0(i64, i64, i64, i64, i64, i64)")
    if used_pm_flt and "i32 @__pn_seh_flt_prevmode(" not in out:
        decls.append(
            "$__pn_seh_flt_prevmode = comdat any\n"
            "define linkonce_odr hidden win64cc i32 @__pn_seh_flt_prevmode(ptr %ep, ptr %frame) nounwind comdat {\n"
            "entry:\n"
            '  %th = call ptr asm sideeffect "movq %gs:0x188, $0", "=r"()\n'
            "  %pmp = getelementptr i8, ptr %th, i64 562\n"
            "  %pm = load volatile i8, ptr %pmp, align 1\n"
            "  %nz = icmp ne i8 %pm, 0\n"
            "  %r = zext i1 %nz to i32\n"
            "  ret i32 %r\n"
            "}"
        )
    if used_fsrtl_flt and "i32 @__pn_seh_flt_fsrtl(" not in out:
        decls.append(
            "$__pn_seh_flt_fsrtl = comdat any\n"
            "define linkonce_odr hidden win64cc i32 @__pn_seh_flt_fsrtl(ptr %ep, ptr %frame) nounwind comdat {\n"
            "entry:\n"
            "  %er = load ptr, ptr %ep, align 8\n"
            "  %ec = load i32, ptr %er, align 4\n"
            "  switch i32 %ec, label %exp [\n"
            "    i32 -2147483647, label %unexp\n"
            "    i32 -2147483646, label %unexp\n"
            "    i32 -2147483645, label %unexp\n"
            "    i32 -1073741819, label %unexp\n"
            "    i32 -1073741795, label %unexp\n"
            "    i32 -1073741754, label %unexp\n"
            "    i32 -1073741753, label %unexp\n"
            "    i32 -1073741684, label %unexp\n"
            "    i32 -1073741676, label %unexp\n"
            "    i32 -1073741674, label %unexp\n"
            "    i32 -1073741654, label %unexp\n"
            "    i32 -1073740791, label %unexp\n"
            "    i32 -1073740768, label %unexp\n"
            "  ]\n"
            "unexp:\n"
            "  ret i32 0\n"
            "exp:\n"
            "  ret i32 1\n"
            "}"
        )
    for eq_imm in sorted(used_eq_imms):
        fn_nm = f"__pn_seh_flt_eq_{eq_imm:08x}"
        if f"i32 @{fn_nm}(" not in out:
            s_imm = eq_imm - 0x100000000 if eq_imm >= 0x80000000 else eq_imm
            decls.append(
                f"${fn_nm} = comdat any\n"
                f"define linkonce_odr hidden win64cc i32 @{fn_nm}(ptr %ep, ptr %frame) nounwind comdat {{\n"
                f"entry:\n"
                f"  %er = load ptr, ptr %ep, align 8\n"
                f"  %ec = load i32, ptr %er, align 4\n"
                f"  %eq = icmp eq i32 %ec, {s_imm}\n"
                f"  %r = zext i1 %eq to i32\n"
                f"  ret i32 %r\n"
                f"}}"
            )
    if (
        (used_ext_flts or used_bc5b_imms or any(sk in ("bc135", "43e3e0") for _, sk, _, _ in used_ptr_flts))
        and "@__nt_rva_0 =" not in out
        and not any("@__nt_rva_0 =" in d for d in decls)
    ):
        decls.append("@__nt_rva_0 = external dso_local global i8")
    if used_ext_flts:
        if "rpc" in used_ext_flts and "i32 @__pn_seh_flt_rpc(" not in out:
            decls.append(
                "$__pn_seh_flt_rpc = comdat any\n"
                "define linkonce_odr hidden win64cc i32 @__pn_seh_flt_rpc(ptr %ep, ptr %frame) nounwind comdat {\n"
                "entry:\n"
                "  %er = load ptr, ptr %ep, align 8\n"
                "  %ec = load i32, ptr %er, align 4\n"
                "  %iatp = getelementptr i8, ptr @__nt_rva_0, i64 1378008\n"
                "  %fn = load ptr, ptr %iatp, align 8\n"
                "  %r = call win64cc i32 %fn(i32 %ec)\n"
                "  ret i32 %r\n"
                "}"
            )
        if "5ef" in used_ext_flts and "i32 @__pn_seh_flt_5ef(" not in out:
            decls.append(
                "$__pn_seh_flt_5ef = comdat any\n"
                "define linkonce_odr hidden win64cc i32 @__pn_seh_flt_5ef(ptr %ep, ptr %frame) nounwind comdat {\n"
                "entry:\n"
                "  %er = load ptr, ptr %ep, align 8\n"
                "  %ec = load i32, ptr %er, align 4\n"
                "  %fn = getelementptr i8, ptr @__nt_rva_0, i64 6223648\n"
                "  %r = call win64cc i32 %fn(i32 %ec, ptr %ep)\n"
                "  ret i32 %r\n"
                "}"
            )
        if "5e5" in used_ext_flts and "i32 @__pn_seh_flt_5e5(" not in out:
            decls.append(
                "$__pn_seh_flt_5e5 = comdat any\n"
                "define linkonce_odr hidden win64cc i32 @__pn_seh_flt_5e5(ptr %ep, ptr %frame) nounwind comdat {\n"
                "entry:\n"
                "  %er = load ptr, ptr %ep, align 8\n"
                "  %ec = load i32, ptr %er, align 4\n"
                "  %fn = getelementptr i8, ptr @__nt_rva_0, i64 6183564\n"
                "  %r = call win64cc i32 %fn(i32 %ec, ptr %ep)\n"
                "  ret i32 %r\n"
                "}"
            )
        if "bc34" in used_ext_flts and "i32 @__pn_seh_flt_bc34(" not in out:
            decls.append(
                "$__pn_seh_flt_bc34 = comdat any\n"
                "define linkonce_odr hidden win64cc i32 @__pn_seh_flt_bc34(ptr %ep, ptr %frame) nounwind comdat {\n"
                "entry:\n"
                "  %fn = getelementptr i8, ptr @__nt_rva_0, i64 5747536\n"
                "  call win64cc void %fn(ptr %ep) noreturn\n"
                "  unreachable\n"
                "}"
            )
        if "eq8046" in used_ext_flts and "i32 @__pn_seh_flt_eq8046(" not in out:
            decls.append(
                "$__pn_seh_flt_eq8046 = comdat any\n"
                "define linkonce_odr hidden win64cc i32 @__pn_seh_flt_eq8046(ptr %ep, ptr %frame) nounwind comdat {\n"
                "entry:\n"
                "  %er = load ptr, ptr %ep, align 8\n"
                "  %ec = load i32, ptr %er, align 4\n"
                "  %m1 = icmp eq i32 %ec, 128\n"
                "  %m2 = icmp eq i32 %ec, -1073741754\n"
                "  %m = or i1 %m1, %m2\n"
                "  %r = zext i1 %m to i32\n"
                "  ret i32 %r\n"
                "}"
            )
    if used_bc5b_imms:
        for bc_imm in sorted(used_bc5b_imms):
            fn_nm = f"__pn_seh_flt_bc5b_{bc_imm:08x}"
            if f"i32 @{fn_nm}(" not in out:
                s_imm = bc_imm - 0x100000000 if bc_imm >= 0x80000000 else bc_imm
                decls.append(
                    f"${fn_nm} = comdat any\n"
                    f"define linkonce_odr hidden win64cc i32 @{fn_nm}(ptr %ep, ptr %frame) nounwind comdat {{\n"
                    f"entry:\n"
                    f"  %fn = getelementptr i8, ptr @__nt_rva_0, i64 5969808\n"
                    f"  call win64cc void %fn(i32 {s_imm}, ptr %ep) noreturn\n"
                    f"  unreachable\n"
                    f"}}"
                )
    if used_seh_div:
        for dsym in sorted(used_seh_div):
            if f"declare x86_64_sysvcc i64 @{dsym}(" not in out:
                sig = "i64, i64, i64" if "128" in dsym else "i64, i64"
                decls.append(f"declare x86_64_sysvcc i64 @{dsym}({sig})")
    if (used_596_fns or used_ptr_flts):
        if "declare void @llvm.localescape(" not in out:
            decls.append("declare void @llvm.localescape(...)")
        if "declare ptr @llvm.localrecover(" not in out:
            decls.append("declare ptr @llvm.localrecover(ptr, ptr, i32)")
    if used_ptr_flts:
        seen_ptr_flt: set[tuple[str, str]] = set()
        for fn_sym, sk, idx0, idx1 in used_ptr_flts:
            if (fn_sym, sk) in seen_ptr_flt:
                continue
            seen_ptr_flt.add((fn_sym, sk))
            fn_clean = re.sub(r"[^A-Za-z0-9_]", "_", fn_sym)
            flt_nm = f"__pn_seh_flt_{sk}_{fn_clean}"
            if f"i32 @{flt_nm}(" in out:
                continue
            if sk == "675":
                decls.append(
                    f"define internal win64cc i32 @{flt_nm}(ptr %ep, ptr %frame) nounwind {{\n"
                    f"entry:\n"
                    f"  %er = load ptr, ptr %ep, align 8\n"
                    f"  %ec = load i32, ptr %er, align 4\n"
                    f"  %m1 = icmp eq i32 %ec, -2147483647\n"
                    f"  %m2 = icmp eq i32 %ec, -1073741819\n"
                    f"  %m3 = icmp eq i32 %ec, -1073741818\n"
                    f"  %m12 = or i1 %m1, %m2\n"
                    f"  %okc = or i1 %m12, %m3\n"
                    f"  br i1 %okc, label %chk_np, label %done\n"
                    f"chk_np:\n"
                    f"  %npp = getelementptr i8, ptr %er, i64 24\n"
                    f"  %np = load i32, ptr %npp, align 4\n"
                    f"  %has2 = icmp ugt i32 %np, 1\n"
                    f"  br i1 %has2, label %rec, label %done\n"
                    f"rec:\n"
                    f"  %fs = call ptr @llvm.localrecover(ptr @{fn_sym}, ptr %frame, i32 {idx0})\n"
                    f"  %as = call ptr @llvm.localrecover(ptr @{fn_sym}, ptr %frame, i32 {idx1})\n"
                    f"  %fp = load ptr, ptr %fs, align 8\n"
                    f"  %ap = load ptr, ptr %as, align 8\n"
                    f"  store i32 1, ptr %fp, align 4\n"
                    f"  %i1p = getelementptr i8, ptr %er, i64 40\n"
                    f"  %i1 = load i64, ptr %i1p, align 8\n"
                    f"  store i64 %i1, ptr %ap, align 8\n"
                    f"  br label %done\n"
                    f"done:\n"
                    f"  ret i32 1\n"
                    f"}}"
                )
            elif sk == "bnz":
                decls.append(
                    f"define internal win64cc i32 @{flt_nm}(ptr %ep, ptr %frame) nounwind {{\n"
                    f"entry:\n"
                    f"  %ps = call ptr @llvm.localrecover(ptr @{fn_sym}, ptr %frame, i32 {idx0})\n"
                    f"  %bp = load ptr, ptr %ps, align 8\n"
                    f"  %v = load volatile i8, ptr %bp, align 1\n"
                    f"  %nz = icmp ne i8 %v, 0\n"
                    f"  %r = zext i1 %nz to i32\n"
                    f"  ret i32 %r\n"
                    f"}}"
                )
            elif sk == "beq1":
                decls.append(
                    f"define internal win64cc i32 @{flt_nm}(ptr %ep, ptr %frame) nounwind {{\n"
                    f"entry:\n"
                    f"  %ps = call ptr @llvm.localrecover(ptr @{fn_sym}, ptr %frame, i32 {idx0})\n"
                    f"  %bp = load ptr, ptr %ps, align 8\n"
                    f"  %v = load volatile i8, ptr %bp, align 1\n"
                    f"  %eq = icmp eq i8 %v, 1\n"
                    f"  %r = zext i1 %eq to i32\n"
                    f"  ret i32 %r\n"
                    f"}}"
                )
            elif sk == "pbeq1":
                decls.append(
                    f"define internal win64cc i32 @{flt_nm}(ptr %ep, ptr %frame) nounwind {{\n"
                    f"entry:\n"
                    f"  %ps = call ptr @llvm.localrecover(ptr @{fn_sym}, ptr %frame, i32 {idx0})\n"
                    f"  %os = call ptr @llvm.localrecover(ptr @{fn_sym}, ptr %frame, i32 {idx1})\n"
                    f"  %sp = load ptr, ptr %ps, align 8\n"
                    f"  %off = load i64, ptr %os, align 8\n"
                    f"  %base = load volatile ptr, ptr %sp, align 8\n"
                    f"  %bp = getelementptr i8, ptr %base, i64 %off\n"
                    f"  %v = load volatile i8, ptr %bp, align 1\n"
                    f"  %eq = icmp eq i8 %v, 1\n"
                    f"  %r = zext i1 %eq to i32\n"
                    f"  ret i32 %r\n"
                    f"}}"
                )
            elif sk == "bc135":
                decls.append(
                    f"define internal win64cc i32 @{flt_nm}(ptr %ep, ptr %frame) nounwind {{\n"
                    f"entry:\n"
                    f"  %ps = call ptr @llvm.localrecover(ptr @{fn_sym}, ptr %frame, i32 {idx0})\n"
                    f"  %sp = load ptr, ptr %ps, align 8\n"
                    f"  %arg = load volatile ptr, ptr %sp, align 8\n"
                    f"  %fn = getelementptr i8, ptr @__nt_rva_0, i64 8255020\n"
                    f"  call win64cc void %fn(ptr %ep, ptr %arg) noreturn\n"
                    f"  unreachable\n"
                    f"}}"
                )
            elif sk == "43e3e0":
                decls.append(
                    f"define internal win64cc i32 @{flt_nm}(ptr %ep, ptr %frame) nounwind {{\n"
                    f"entry:\n"
                    f"  %ps = call ptr @llvm.localrecover(ptr @{fn_sym}, ptr %frame, i32 {idx0})\n"
                    f"  %buf = load ptr, ptr %ps, align 8\n"
                    f"  %er = load ptr, ptr %ep, align 8\n"
                    f"  %fn = getelementptr i8, ptr @__nt_rva_0, i64 4449248\n"
                    f"  call win64cc void %fn(ptr %buf, ptr %er)\n"
                    f"  ret i32 1\n"
                    f"}}"
                )
            elif sk == "stnorm":
                decls.append(
                    f"define internal win64cc i32 @{flt_nm}(ptr %ep, ptr %frame) nounwind {{\n"
                    f"entry:\n"
                    f"  %ps = call ptr @llvm.localrecover(ptr @{fn_sym}, ptr %frame, i32 {idx0})\n"
                    f"  %dst = load ptr, ptr %ps, align 8\n"
                    f"  %er = load ptr, ptr %ep, align 8\n"
                    f"  %ec0 = load i32, ptr %er, align 4\n"
                    f"  %is_in = icmp eq i32 %ec0, -1073741818\n"
                    f"  br i1 %is_in, label %chk_np, label %chk_mis\n"
                    f"chk_np:\n"
                    f"  %npp = getelementptr i8, ptr %er, i64 24\n"
                    f"  %np = load i32, ptr %npp, align 4\n"
                    f"  %has3 = icmp uge i32 %np, 3\n"
                    f"  br i1 %has3, label %ld_p2, label %chk_mis\n"
                    f"ld_p2:\n"
                    f"  %p2p = getelementptr i8, ptr %er, i64 48\n"
                    f"  %p2 = load i32, ptr %p2p, align 4\n"
                    f"  br label %chk_mis\n"
                    f"chk_mis:\n"
                    f"  %ec1 = phi i32 [ %ec0, %entry ], [ %ec0, %chk_np ], [ %p2, %ld_p2 ]\n"
                    f"  %is_mis = icmp eq i32 %ec1, -2147483646\n"
                    f"  %ec2 = select i1 %is_mis, i32 -1073741115, i32 %ec1\n"
                    f"  store volatile i32 %ec2, ptr %dst, align 4\n"
                    f"  ret i32 1\n"
                    f"}}"
                )
    if used_596_fns:
        seen_596: set[tuple[str, str]] = set()
        for fn_sym, sk in used_596_fns:
            if (fn_sym, sk) in seen_596:
                continue
            seen_596.add((fn_sym, sk))
            fn_clean = re.sub(r"[^A-Za-z0-9_]", "_", fn_sym)
            flt_nm = f"__pn_seh_flt_{sk}_{fn_clean}"
            if f"i32 @{flt_nm}(" not in out:
                if sk == "4c0":
                    tail_ir = "  br label %done\n"
                elif sk == "a40":
                    tail_ir = (
                        "  %cur = phi i32 [ %ec, %entry ], [ %i2, %ld_info2 ]\n"
                        "  %is_av = icmp eq i32 %cur, -1073741819\n"
                        "  br i1 %is_av, label %fix_av, label %done\n"
                        "fix_av:\n"
                        "  store i32 -1073741592, ptr %outp, align 4\n"
                        "  br label %done\n"
                    )
                else:
                    tail_ir = (
                        "  %cur = phi i32 [ %ec, %entry ], [ %i2, %ld_info2 ]\n"
                        "  %is_al = icmp eq i32 %cur, -2147483646\n"
                        "  br i1 %is_al, label %fix_al, label %done\n"
                        "fix_al:\n"
                        "  store i32 -1073741115, ptr %outp, align 4\n"
                        "  br label %done\n"
                    )
                decls.append(
                    f"define internal win64cc i32 @{flt_nm}(ptr %ep, ptr %frame) nounwind {{\n"
                    f"entry:\n"
                    f"  %outp = call ptr @llvm.localrecover(ptr @{fn_sym}, ptr %frame, i32 0)\n"
                    f"  %er = load ptr, ptr %ep, align 8\n"
                    f"  %ec = load i32, ptr %er, align 4\n"
                    f"  store i32 %ec, ptr %outp, align 4\n"
                    f"  %is_inpage = icmp eq i32 %ec, -1073741818\n"
                    f"  br i1 %is_inpage, label %inpage, label %chk_next\n"
                    f"inpage:\n"
                    f"  %np_p = getelementptr i8, ptr %er, i64 24\n"
                    f"  %np = load i32, ptr %np_p, align 4\n"
                    f"  %has3 = icmp uge i32 %np, 3\n"
                    f"  br i1 %has3, label %ld_info2, label %done\n"
                    f"ld_info2:\n"
                    f"  %i2_p = getelementptr i8, ptr %er, i64 48\n"
                    f"  %i2 = load i32, ptr %i2_p, align 4\n"
                    f"  store i32 %i2, ptr %outp, align 4\n"
                    f"  br label %chk_next\n"
                    f"chk_next:\n"
                    f"{tail_ir}"
                    f"done:\n"
                    f"  ret i32 1\n"
                    f"}}"
                )
    if decls or extra_attrs:
        out = out + "\n" + "\n".join(decls + extra_attrs) + "\n"
    if n_ea_scopes > 0:
        out = _ensure_eh_asynch_flag_ir(out)
    return out, n_scopes


def _find_seh_invoked_syms(text: str) -> set[str]:
    """Return all symbols targeted by `invoke` excluding external `flex_seh_*` leaf helpers."""
    if "invoke " not in text:
        return set()
    return {
        s.strip('"')
        for s in _SEH_INVOKE_CALLEE_RE.findall(text)
        if not s.strip('"').startswith("flex_seh_")
    }


def _mark_seh_invoked_weak(text: str, syms: frozenset[str] | set[str]) -> tuple[str, int]:
    """Mark internal definitions targeted by SEH `invoke` as `weak` without `nounwind` so
    LLVM `FunctionAttrs`/inliner never prove them `nounwind` and delete the `__except(1)` edge.
    """
    if not syms or "define " not in text:
        return text, 0
    attr_map: dict[str, str] = {m.group(1): m.group(2) for m in _SEH_ATTR_DEF_RE.finditer(text)}
    next_attr_id = max((int(k) for k in attr_map), default=0) + 1
    cloned_attr_cache: dict[str, str] = {}
    extra_attrs: list[str] = []
    cnt = 0

    def _unwind_attr_ref(aid: str) -> str:
        nonlocal next_attr_id
        if aid in cloned_attr_cache:
            return cloned_attr_cache[aid]
        body_a = attr_map.get(aid, "")
        cleaned_a = re.sub(r'\bnounwind\b', '', body_a)
        if not re.search(r'\buwtable\b', cleaned_a):
            cleaned_a = " uwtable " + cleaned_a
        cleaned_a = re.sub(r'\s+', ' ', cleaned_a).strip()
        nid = str(next_attr_id)
        next_attr_id += 1
        cloned_attr_cache[aid] = nid
        extra_attrs.append(f"attributes #{nid} = {{ {cleaned_a} }}")
        return nid

    def _repl_def_hdr(m: re.Match[str]) -> str:
        nonlocal cnt
        line = m.group(0)
        sn = m.group(1).strip('"')
        if sn not in syms:
            return line
        if re.match(r'^define\s+(?:weak|available_externally)\b', line):
            return line
        nl = re.sub(r'^define\s+(?:hidden\s+|internal\s+|dso_local\s+|private\s+|linkonce_odr\s+)*', 'define weak ', line)
        nl = re.sub(r'\binlinehint\b\s*', '', nl)
        am = re.search(r'#(\d+)(\s*(?:personality [^{]+)?\{[ \t]*)$', nl)
        if am is not None:
            new_aid = _unwind_attr_ref(am.group(1))
            nl = nl[: am.start()] + f"#{new_aid}" + am.group(2)
        else:
            nl = re.sub(r'\bnounwind\b\s*', '', nl)
        cnt += 1
        return nl

    out = re.sub(r'^define [^\n]*?@("[^"]+"|[\w.$]+)\([^\n]*$', _repl_def_hdr, text, flags=re.MULTILINE)
    if extra_attrs:
        out = out + "\n" + "\n".join(extra_attrs) + "\n"
    return out, cnt


_SEH_LEAF_ASM_RE = re.compile(
    r"^(\s*)callq\s+flex_seh_(ld|st)(8|16|32|64)\b(\s*(?:#.*)?)$"
)
_SEH_LEAF_ASM_INS: dict[tuple[str, str], str] = {
    ("ld", "8"): "movzbq\t(%rdi), %rax",
    ("ld", "16"): "movzwq\t(%rdi), %rax",
    ("ld", "32"): "movl\t(%rdi), %eax",
    ("ld", "64"): "movq\t(%rdi), %rax",
    ("st", "8"): "movb\t%sil, (%rdi)",
    ("st", "16"): "movw\t%si, (%rdi)",
    ("st", "32"): "movl\t%esi, (%rdi)",
    ("st", "64"): "movq\t%rsi, (%rdi)",
}


_SEH_LBL_DEF_RE = re.compile(r'^(\.L[A-Za-z0-9_.$]+):(?:\s*(?:#|//).*)?$')
_SEH_IMGREL_LONG_RE = re.compile(r'^\s*\.long\s+(\.L[A-Za-z0-9_.$]+)@IMGREL(?:\+\d+)?(?:\s*(?:#|//).*)?$')


def _strip_seh_self_handler_rows(lines: list[str]) -> list[str]:
    """Drop redundant LLVM 19 `eh-asynch` `.seh_handlerdata` 4-long rows where `LabelStart`
    and `ExceptionHandler` resolve to the exact same instruction position (keeping >= 1 row).
    """
    label_pos: dict[str, int] = {}
    pending_lbls: list[str] = []
    insn_idx = 0
    in_hdata = False
    for ln in lines:
        st = ln.strip()
        if not st or st.startswith(("#", "//")):
            continue
        if st.startswith(".seh_handlerdata"):
            in_hdata = True
            pending_lbls.clear()
            continue
        if in_hdata:
            if st.startswith((".text", ".seh_endproc")):
                in_hdata = False
            continue
        lm = _SEH_LBL_DEF_RE.match(st)
        if lm is not None:
            pending_lbls.append(lm.group(1))
            continue
        if st.startswith("."):
            continue
        for pl in pending_lbls:
            label_pos[pl] = insn_idx
        pending_lbls.clear()
        insn_idx += 1

    out: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        st = lines[i].strip()
        if st.startswith(".Llsda_begin"):
            out.append(lines[i])
            i += 1
            rows: list[list[str]] = []
            while i < n and not lines[i].strip().startswith(".Llsda_end"):
                if i + 3 < n and all(lines[i + k].strip().startswith(".long") for k in range(4)):
                    rows.append(lines[i : i + 4])
                    i += 4
                else:
                    rows.append([lines[i]])
                    i += 1
            kept: list[list[str]] = []
            for r in rows:
                if len(r) == 4:
                    ms = _SEH_IMGREL_LONG_RE.match(r[0])
                    mh = _SEH_IMGREL_LONG_RE.match(r[3])
                    if (
                        ms is not None
                        and mh is not None
                        and ms.group(1) in label_pos
                        and label_pos[ms.group(1)] == label_pos.get(mh.group(1))
                    ):
                        continue
                kept.append(r)
            if not any(len(r) == 4 for r in kept) and any(len(r) == 4 for r in rows):
                kept = rows
            # Merge adjacent/overlapping 4-long rows with identical (Handler, Target) in table order.
            # Preserves exact Win64 __C_specific_handler linear-scan first-match semantics.
            _exact_imgrel_re = re.compile(r'^\s*\.long\s+(\.L[A-Za-z0-9_.$]+)@IMGREL(?:\s*(?:#|//).*)?$')
            merged_rows: list[list[str]] = []
            for r in kept:
                if len(r) == 4 and merged_rows and len(merged_rows[-1]) == 4:
                    prev = merged_rows[-1]
                    ms1 = _exact_imgrel_re.match(prev[0])
                    me1 = _exact_imgrel_re.match(prev[1])
                    ms2 = _exact_imgrel_re.match(r[0])
                    me2 = _exact_imgrel_re.match(r[1])
                    if (
                        ms1 is not None
                        and me1 is not None
                        and ms2 is not None
                        and me2 is not None
                        and prev[2].split("#", 1)[0].strip() == r[2].split("#", 1)[0].strip()
                        and prev[3].split("#", 1)[0].strip() == r[3].split("#", 1)[0].strip()
                        and ms1.group(1) in label_pos
                        and me1.group(1) in label_pos
                        and ms2.group(1) in label_pos
                        and me2.group(1) in label_pos
                    ):
                        p_s1, p_e1 = label_pos[ms1.group(1)], label_pos[me1.group(1)]
                        p_s2, p_e2 = label_pos[ms2.group(1)], label_pos[me2.group(1)]
                        if p_s1 <= p_s2 <= p_e1 and p_e2 >= p_e1:
                            prev[1] = r[1]
                            continue
                merged_rows.append(r)
            for r in merged_rows:
                out.extend(r)
            continue
        out.append(lines[i])
        i += 1
    return out


def _rewrite_seh_handler_asm(asm_text: str) -> str:
    """Redirect LLVM's `@__C_specific_handler` to our KASLR-safe tramp, inline leaf
    `callq flex_seh_{ld,st}*` directly inside the enclosing `.xdata` SCOPE_TABLE range,
    and strip redundant `eh-asynch` `LabelStart == ExceptionHandler` `.seh_handlerdata` rows.
    """
    has_handler = ".seh_handler __C_specific_handler," in asm_text
    has_leaf = "flex_seh_" in asm_text
    has_lsda = ".Llsda_begin" in asm_text
    if not has_handler and not has_leaf and not has_lsda:
        return asm_text
    out = asm_text
    if has_handler:
        out = out.replace(".seh_handler __C_specific_handler,", ".seh_handler flex_c_specific_handler_tramp,")
    out_lines: list[str] = []
    for ln in out.splitlines():
        if has_handler and ".addrsig_sym __C_specific_handler" in ln:
            continue
        if has_leaf:
            m = _SEH_LEAF_ASM_RE.match(ln)
            if m is not None:
                ins = _SEH_LEAF_ASM_INS[(m.group(2), m.group(3))]
                out_lines.append(f"{m.group(1)}{ins}{m.group(4)}")
                continue
        out_lines.append(ln)
    if has_lsda:
        out_lines = _strip_seh_self_handler_rows(out_lines)
    return "\n".join(out_lines) + "\n"


def _inject_direct_enter_aliases(
    text: str,
    direct_targets: dict[str, list[tuple[int, int]]],
    no_xmm_rvas: set[int] | None = None,
) -> tuple[str, list[str]]:
    """Append `dso_local` COFF aliases `flex_n[ex]_<bkt>_<rva>` (`nx` = no xmm_buf)."""
    if not direct_targets or "@blood$fear_out_fear_out.f_" not in text:
        return text, []
    nx_set = no_xmm_rvas or set()
    # Match Blood's 46-char LLVM symbol truncation only when the 46-char prefix is unambiguous.
    by_p46: dict[str, list[str]] = {}
    for k in direct_targets:
        if len(k) >= 46:
            by_p46.setdefault(k[:46], []).append(k)
    unambig_46: dict[str, list[tuple[int, int]]] = {
        p: direct_targets[ks[0]] for p, ks in by_p46.items() if len(ks) == 1 and len(ks[0]) > 46
    }
    colliding_46 = {p for p, ks in by_p46.items() if len(ks) > 1}
    aliases: list[str] = []
    alias_lines: list[str] = []
    promote_syms: list[str] = []
    for m in _DIRECT_FN_DEF_RE.finditer(text):
        full_sym, short_name = m.group(1), m.group(2)
        if len(short_name) == 46 and short_name in colliding_46:
            continue
        entries = direct_targets.get(short_name)
        if not entries and len(short_name) == 46:
            entries = unambig_46.get(short_name)
        if not entries:
            continue
        if m.group(0).startswith("define internal "):
            promote_syms.append(full_sym)
        for rva, bkt in entries:
            pfx = "flex_nx" if rva in nx_set else "flex_ne"
            aname = f"{pfx}_{bkt}_{rva:x}"
            aliases.append(aname)
            alias_lines.append(
                f"@{aname} = dso_local alias i64 (ptr, i64, i64, i64, i64, i64, i64), ptr @{full_sym}"
            )
    if not alias_lines:
        return text, []
    out = text
    for full_sym in promote_syms:
        out = out.replace(
            f"define internal fastcc noundef i64 @{full_sym}(",
            f"define hidden fastcc noundef i64 @{full_sym}(",
            1,
        )
    return out + "\n" + "\n".join(alias_lines) + "\n", aliases


_CALLER_SP_BRIDGE_DEF_RE = re.compile(
    r"define (?:hidden|internal|available_externally) fastcc (?:noundef )?i64 "
    r"@(blood\$fear_out_fear_out\.f_[A-Za-z0-9_]+\$[0-9a-f]+)\("
    r"ptr noalias nonnull align 8 dereferenceable\(64\) %arg_0,[^\n]+\n.*?\n\}",
    re.DOTALL,
)
_CALLER_SP_ANY_CALL_RE = re.compile(r"\bcall\s+[^\n]*@([^\s(]+)\(")
_CALLER_SP_LKF_ALLOCA_RE = re.compile(r"%__lkf_\d+\s*=\s*alloca\s+\[(\d+)\s+x\s+i8\],\s*align\s+16")


def _scan_sp_bridge_syms(
    raw_ll_files: list[pathlib.Path],
    mem_bridge_rvas: frozenset[int],
    compact_rvas: frozenset[int],
) -> dict[str, tuple[int, bool]]:
    """Map full LLVM bridge symbol -> `(rva, is_mem)` for pure `flex_native_call_x64_sp` bridges
    that are not already lowered to callee-side `sp0`/`sp8`/`sp14` tiers.
    """
    out: dict[str, tuple[int, bool]] = {}
    for ll in raw_ll_files:
        if "-shard_" not in ll.name:
            continue
        txt = ll.read_text(encoding="utf-8", errors="ignore")
        if "@flex_native_call_x64_sp(" not in txt:
            continue
        for m in _CALLER_SP_BRIDGE_DEF_RE.finditer(txt):
            body = m.group(0)
            if len(body) >= 2500 or "@flex_native_call_x64_sp(" not in body or "fear_img_va$" not in body:
                continue
            vas = _BRIDGE_IMG_VA_RE.findall(body)
            if len(vas) != 1:
                continue
            rva_v = int(vas[0])
            if rva_v <= 0 or rva_v >= 0x80000000 or rva_v in compact_rvas:
                continue
            callees = _CALLER_SP_ANY_CALL_RE.findall(body)
            if callees.count("flex_native_call_x64_sp") != 1:
                continue
            if any(
                c != "flex_native_call_x64_sp" and "fear_img_va$" not in c
                for c in callees
            ):
                continue
            out[m.group(1)] = (rva_v, rva_v in mem_bridge_rvas)
    return out


def _scan_dispatch_rax_syms(raw_ll_files: list[pathlib.Path]) -> frozenset[str]:
    """Return full LLVM symbols for `dispatch_rax_stub` wrappers (e.g. `_guard_dispatch_icall`)
    whose entire body loads `mem.rax` (`+16`) and forwards `(mem, mem.rax, a0..a5)` to `fear_dispatch`.
    """
    out: set[str] = set()
    for ll in raw_ll_files:
        if "-shard_" not in ll.name:
            continue
        txt = ll.read_text(encoding="utf-8", errors="ignore")
        if "fear_dispatch$" not in txt:
            continue
        for m in _CALLER_SP_BRIDGE_DEF_RE.finditer(txt):
            body = m.group(0)
            if len(body) >= 2500 or "fear_dispatch$" not in body:
                continue
            if "getelementptr inbounds i8, ptr %arg_0, i64 16" not in body:
                continue
            callees = _CALLER_SP_ANY_CALL_RE.findall(body)
            if len(callees) == 1 and "fear_dispatch$" in callees[0]:
                out.add(m.group(1))
    return frozenset(out)


_CSP_ANY_CALL_RE = re.compile(
    r"^\s*(?:(%[^\s=]+)\s*=\s*)?(?:tail |musttail )?call [^\n]*@([^(]+)\(([^)]*)\)"
)
_CSP_OP_RE = re.compile(
    r"^\s*(%[^\s=]+)\s*=\s*call fastcc (?:noundef )?i64 @blood\$fear_out_fear_out\.fear_(add|sub)\$[0-9a-f]+\(i64 (%[^\s,]+),\s*i64 (\d+)\)$"
)
_CSP_STORE_RE = re.compile(
    r"fear_store_u(\d+)\$[0-9a-f]+\(ptr %arg_0,\s*i64 (%[^\s,]+),\s*([^)]+)\)"
)
_CSP_LD_SP_RE = re.compile(r"^\s*(%[^\s=]+)\s*=\s*load i64, ptr %arg_0, align 8")
_CSP_ST_SLOT_RE = re.compile(r"^\s*store i64 (%[^\s,]+),\s*ptr (%slot_\d+), align 8")
_CSP_LD_SLOT_RE = re.compile(r"^\s*(%[^\s=]+)\s*=\s*load i64,\s*ptr (%slot_\d+), align 8")
_CSP_ST_ARG0_RE = re.compile(r"^\s*store i64 (%[^\s,]+),\s*ptr %arg_0, align 8")
_CSP_RAW_ST_RE = re.compile(r"^\s*store\s+[^,]+,\s*ptr\s+(%[^\s,]+)")
_CSP_TOK_RE = re.compile(r"%[A-Za-z0-9_.$]+")
_CSP_PURE_PFX = (
    "fear_add$", "fear_sub$", "fear_load_u", "fear_store_u", "fear_mask$", "fear_trunc$",
    "fear_eq$", "fear_ne$", "fear_and$", "fear_or$", "fear_xor$", "fear_shl$", "fear_shr$",
    "fear_sar$", "fear_not$", "fear_lt", "fear_gt", "fear_le", "fear_ge", "fear_slt",
    "fear_sgt", "fear_sle", "fear_sge", "fear_zext", "fear_sext", "fear_select",
    "fear_img_va", "fear_undef", "fear_seh_", "flex_lkf_enter",
)


def _analyze_big_caller_sp_tiers(
    body: str,
    target_syms: set[str],
) -> dict[int, int]:
    """Conservatively prove per-line caller SP tier (`0`, `8`, or `14`) for `nosargs` `local_kf`
    functions with `alloc_sz > 0x78`.

    Tracks exact `entry_sp`-relative offsets (`int`) and conservatively taints unknown derivations
    (`SAVED_SP`/`TAINT`), rejecting any function with tainted stack-pointer escapes, raw non-slot
    stores of stack pointers, or calls escaping a stack pointer inside `[call_sp, call_sp+0x108)`.
    Returns `{line_index: tier}` for lines proven safe below `sp28`.
    """
    lines = body.splitlines()
    vals: dict[str, int | str] = {}
    for _ in range(6):
        changed = False
        saw_lkf = False
        first_sp_ld = True
        cur_sp: int | None = None
        for ln in lines:
            if "flex_lkf_enter" in ln or "__lkf_nsp_" in ln:
                saw_lkf = True
                cur_sp = 0
                continue
            if not saw_lkf:
                continue
            if re.match(r"^[A-Za-z0-9_.$]+:", ln):
                cur_sp = None
                continue
            if (lm := _CSP_LD_SP_RE.match(ln)):
                v = lm.group(1)
                if first_sp_ld:
                    nv: int | str = 0
                    first_sp_ld = False
                elif cur_sp is not None:
                    nv = cur_sp
                else:
                    nv = "SAVED_SP"
                prev = vals.get(v)
                if prev != nv and prev != "TAINT":
                    vals[v] = nv if prev is None else "TAINT"
                    changed = True
            elif (sa := _CSP_ST_ARG0_RE.match(ln)):
                sv_nm = sa.group(1)
                if "__lkf_orig_" not in sv_nm:
                    sv = vals.get(sv_nm)
                    cur_sp = sv if isinstance(sv, int) else None
            elif (sm := _CSP_ST_SLOT_RE.match(ln)):
                src, dst = sm.group(1), sm.group(2)
                if src in vals:
                    nv = vals[src]
                    prev = vals.get(dst)
                    if prev is None:
                        vals[dst] = nv
                        changed = True
                    elif prev != nv and prev != "TAINT":
                        if {prev, nv} <= {0, "SAVED_SP"}:
                            vals[dst] = "SAVED_SP"
                        else:
                            vals[dst] = "TAINT"
                        changed = True
            elif (lm := _CSP_LD_SLOT_RE.match(ln)):
                dst, src = lm.group(1), lm.group(2)
                if src in vals and vals.get(dst) != vals[src]:
                    vals[dst] = vals[src]
                    changed = True
            elif (om := _CSP_OP_RE.match(ln)):
                dst, op, src, imm_s = om.group(1), om.group(2), om.group(3), om.group(4)
                if src in vals:
                    sv = vals[src]
                    nv = sv if isinstance(sv, str) else sv + (int(imm_s) if op == "add" else -int(imm_s))
                    if vals.get(dst) != nv:
                        vals[dst] = nv
                        changed = True
            elif (acm := _CSP_ANY_CALL_RE.match(ln)):
                dst_o, sym_c, args_c = acm.group(1), acm.group(2), acm.group(3)
                if dst_o and any(t != "%arg_0" and t in vals for t in _CSP_TOK_RE.findall(args_c)):
                    if not ("fear_load_u" in sym_c or "fear_store_u" in sym_c or "fear_eq$" in sym_c or "fear_ne$" in sym_c or "fear_lt" in sym_c or "fear_gt" in sym_c or "fear_le" in sym_c or "fear_ge" in sym_c or "fear_slt" in sym_c or "fear_sgt" in sym_c or "fear_sle" in sym_c or "fear_sge" in sym_c):
                        if vals.get(dst_o) != "TAINT":
                            vals[dst_o] = "TAINT"
                            changed = True
            elif " = " in ln and (" phi " in ln or " select " in ln or " add " in ln or " sub " in ln or " and " in ln or " or " in ln or " xor " in ln or " inttoptr " in ln or " ptrtoint " in ln or " getelementptr " in ln or " bitcast " in ln):
                lhs_s, rhs_s = ln.split(" = ", 1)
                lhs_t = lhs_s.strip()
                if lhs_t.startswith("%") and not lhs_t.startswith("%__lkf_"):
                    if any(t != "%arg_0" and t in vals for t in _CSP_TOK_RE.findall(rhs_s)):
                        if vals.get(lhs_t) != "TAINT":
                            vals[lhs_t] = "TAINT"
                            changed = True
        if not changed:
            break

    store_ranges: list[tuple[int, int]] = []
    escaped_offs: list[int] = []
    for ln in lines:
        if (stm := _CSP_STORE_RE.search(ln)):
            sz = int(stm.group(1)) // 8
            addr, val_s = stm.group(2), stm.group(3).strip()
            if addr in vals:
                av = vals[addr]
                if not isinstance(av, int):
                    return {}
                store_ranges.append((av, av + sz))
            if any(t in vals for t in _CSP_TOK_RE.findall(val_s)):
                return {}
        elif (rm := _CSP_RAW_ST_RE.match(ln)):
            dst_p = rm.group(1)
            if dst_p != "%arg_0" and not dst_p.startswith("%slot_") and not dst_p.startswith("%__seh_"):
                if any(t != "%arg_0" and t != dst_p and t in vals for t in _CSP_TOK_RE.findall(ln)):
                    return {}
                if dst_p in vals:
                    return {}
        elif (acm := _CSP_ANY_CALL_RE.match(ln)):
            sym_c, args_c = acm.group(2), acm.group(3)
            if any(k in sym_c for k in _CSP_PURE_PFX):
                continue
            if any(k in sym_c for k in ("fear_cmpxchg", "fear_xadd", "fear_xchg", "fear_lock_")):
                if any(t in vals for t in _CSP_TOK_RE.findall(args_c)):
                    return {}
                continue
            for tok in _CSP_TOK_RE.findall(args_c):
                if tok == "%arg_0":
                    continue
                if tok in vals:
                    tv = vals[tok]
                    if not isinstance(tv, int):
                        return {}
                    escaped_offs.append(tv)

    proven: dict[int, int] = {}
    saw_lkf = False
    cur_sp = None
    for idx, ln in enumerate(lines):
        if "flex_lkf_enter" in ln or "__lkf_nsp_" in ln:
            saw_lkf = True
            cur_sp = 0
            continue
        if not saw_lkf:
            continue
        if re.match(r"^[A-Za-z0-9_.$]+:", ln):
            cur_sp = None
            continue
        if (sa := _CSP_ST_ARG0_RE.match(ln)):
            sv_nm = sa.group(1)
            if "__lkf_orig_" not in sv_nm:
                nv = vals.get(sv_nm)
                cur_sp = nv if isinstance(nv, int) else None
            continue
        if cur_sp is None or cur_sp >= 0:
            continue
        if not any(s in ln for s in target_syms) and "fear_indirect_call$" not in ln and "fear_dispatch$" not in ln:
            continue
        if any(cur_sp <= eo < cur_sp + 0x108 for eo in escaped_offs):
            continue
        mx = max(
            (hi - cur_sp for lo, hi in store_ranges if hi > cur_sp + 0x28 and lo < cur_sp + 0x108),
            default=0,
        )
        if mx == 0:
            proven[idx] = 0
        elif mx <= 0x48:
            proven[idx] = 8
        elif mx <= 0x78:
            proven[idx] = 14
    return proven


def _rewrite_caller_sp_bridges(
    text: str,
    sp_bridge_syms: dict[str, tuple[int, bool]],
    dispatch_rax_syms: frozenset[str] = frozenset(),
) -> tuple[str, list[str]]:
    """Rewrite `nosargs` `local_kf` caller sites invoking pure `sp`/`sp_mem` bridges,
    `dispatch_rax_stub` (`_guard_dispatch_icall`), or direct `fear_{indirect_call,dispatch}`
    to compact caller-frame-bounded `sp0`/`sp8`/`sp14` dispatchers.

    When `alloc_sz <= 0x78`, `alloc_sz` itself bounds outgoing args (`sp0`/`sp8`/`sp14`).
    When `alloc_sz > 0x78`, falls back to `_analyze_big_caller_sp_tiers` for a conservative
    per-call-site proof over whole-function `entry_sp`-relative stores and escapes.
    Callers with `sargs`, `s2`, `s16`, or no `local_kf` stay on `sp28`.
    """
    if (
        (not sp_bridge_syms and not dispatch_rax_syms and "fear_indirect_call$" not in text and "fear_dispatch$" not in text)
        or "%__lkf_" not in text
        or "@blood$fear_out_fear_out.f_" not in text
    ):
        return text, []
    used: set[str] = set()
    used_icall_rax: set[str] = set()
    used_sysv_sp: set[str] = set()
    icall_seq = 0
    call_re = re.compile(
        r"\b(?<!musttail )(?:tail )?call x86_64_sysvcc (noundef )?i64 @(blood\$fear_out_fear_out\.f_[A-Za-z0-9_]+\$[0-9a-f]+)\("
    )
    direct_ic_re = re.compile(
        r"^(?P<ind>[ \t]+)(?:(?P<lhs>%[^\s=]+)\s*=\s*)?(?:tail )?call fastcc (?:noundef )?i64 "
        r"@blood\$fear_out_fear_out\.fear_(?:indirect_call|dispatch)\$[0-9a-f]+"
        r"\(ptr %arg_0, i64 (?P<tgt>[^,]+), i64 (?P<a0>[^,]+), i64 (?P<a1>[^,]+), "
        r"i64 (?P<a2>[^,]+), i64 (?P<a3>[^,]+), i64 [^,]+, i64 [^)]+\)$",
        re.MULTILINE,
    )
    fn_re = re.compile(
        r"define (?:hidden|internal|available_externally) x86_64_sysvcc (?:noundef )?i64 @blood\$fear_out_fear_out\.f_[^\n]+\n.*?\n\}",
        re.DOTALL,
    )

    def _repl_fallback_icall(body: str) -> str:
        if not dispatch_rax_syms:
            return body
        def _repl_d(cm: re.Match[str]) -> str:
            if cm.group(2) not in dispatch_rax_syms:
                return cm.group(0)
            used_icall_rax.add("flex_icall_rax_sp")
            return f"call x86_64_sysvcc {cm.group(1) or ''}i64 @flex_icall_rax_sp("
        return call_re.sub(_repl_d, body)

    def _repl_fn(m: re.Match[str]) -> str:
        nonlocal icall_seq
        body = m.group(0)
        if "%__lkf_" not in body:
            return _repl_fallback_icall(body)
        if (
            "flex_lkf_enter_s16" in body
            or "flex_lkf_enter_ra_s16" in body
            or "flex_lkf_enter_s24" in body
            or "flex_lkf_enter_ra_s24" in body
            or "flex_lkf_enter_s32" in body
            or "flex_lkf_enter_ra_s32" in body
            or "flex_lkf_enter_s2" in body
            or "flex_lkf_enter_ra_s2" in body
            or '"call flex_lkf_enter"' in body
            or '"call flex_lkf_enter_ra"' in body
            or "call flex_lkf_enter\"" in body
            or "call flex_lkf_enter_ra\"" in body
            or "call flex_lkf_enter," in body
            or "call flex_lkf_enter_ra," in body
        ):
            return _repl_fallback_icall(body)
        am = _CALLER_SP_LKF_ALLOCA_RE.search(body)
        if am is None:
            return _repl_fallback_icall(body)
        alloc_sz = int(am.group(1))
        if alloc_sz <= 0x28:
            fixed_tier: int | None = 0
        elif alloc_sz <= 0x48:
            fixed_tier = 8
        elif alloc_sz <= 0x78:
            fixed_tier = 14
        else:
            fixed_tier = None

        if fixed_tier is not None:
            tier = fixed_tier

            def _repl_call(cm: re.Match[str]) -> str:
                sym = cm.group(2)
                nu = cm.group(1) or ""
                if sym in dispatch_rax_syms:
                    ic_sym = f"flex_icall_rax_sp{tier}"
                    used_icall_rax.add(ic_sym)
                    return f"call x86_64_sysvcc {nu}i64 @{ic_sym}("
                info = sp_bridge_syms.get(sym)
                if info is None:
                    return cm.group(0)
                rva_v, is_mem = info
                thunk = f"flex_sp{tier}{'m' if is_mem else ''}_b_{rva_v:x}"
                used.add(thunk)
                return f"call x86_64_sysvcc {nu}i64 @{thunk}("

            out_fn = call_re.sub(_repl_call, body)
            if not _has_seh_enter(out_fn) and ("fear_indirect_call$" in out_fn or "fear_dispatch$" in out_fn):
                sp_sym = f"flex_sysv_call_x64_sp{tier}"

                def _repl_dic(dm: re.Match[str]) -> str:
                    nonlocal icall_seq
                    used_sysv_sp.add(sp_sym)
                    ind = dm.group("ind")
                    lhs_s = f"{dm.group('lhs')} = " if dm.group("lhs") else ""
                    if tier == 0:
                        return (
                            f"{ind}{lhs_s}call x86_64_sysvcc i64 @{sp_sym}("
                            f"i64 {dm.group('tgt')}, i64 {dm.group('a0')}, i64 {dm.group('a1')}, "
                            f"i64 {dm.group('a2')}, i64 {dm.group('a3')}, i64 0)"
                        )
                    sp_v = f"%__csp_{icall_seq}"
                    icall_seq += 1
                    return (
                        f"{ind}{sp_v} = load i64, ptr %arg_0, align 8\n"
                        f"{ind}{lhs_s}call x86_64_sysvcc i64 @{sp_sym}("
                        f"i64 {dm.group('tgt')}, i64 {dm.group('a0')}, i64 {dm.group('a1')}, "
                        f"i64 {dm.group('a2')}, i64 {dm.group('a3')}, i64 {sp_v})"
                    )

                out_fn = direct_ic_re.sub(_repl_dic, out_fn)
            return out_fn

        # Large `nosargs` `local_kf` caller (`alloc_sz > 0x78`): prove per-call-site tier soundly.
        target_syms = set(sp_bridge_syms.keys()) | set(dispatch_rax_syms)
        if not any(s in body for s in target_syms) and "fear_indirect_call$" not in body and "fear_dispatch$" not in body:
            return body
        proven = _analyze_big_caller_sp_tiers(body, target_syms)
        if not proven:
            return _repl_fallback_icall(body)
        allow_dic = not _has_seh_enter(body)
        fn_lines = body.splitlines()
        for lidx, p_tier in proven.items():
            ln = fn_lines[lidx]

            def _repl_big_call(cm: re.Match[str]) -> str:
                sym = cm.group(2)
                nu = cm.group(1) or ""
                if sym in dispatch_rax_syms:
                    ic_sym = f"flex_icall_rax_sp{p_tier}"
                    used_icall_rax.add(ic_sym)
                    return f"call x86_64_sysvcc {nu}i64 @{ic_sym}("
                info = sp_bridge_syms.get(sym)
                if info is None:
                    return cm.group(0)
                rva_v, is_mem = info
                thunk = f"flex_sp{p_tier}{'m' if is_mem else ''}_b_{rva_v:x}"
                used.add(thunk)
                return f"call x86_64_sysvcc {nu}i64 @{thunk}("

            new_ln = call_re.sub(_repl_big_call, ln)
            if allow_dic and new_ln == ln and ("fear_indirect_call$" in ln or "fear_dispatch$" in ln):
                dm = direct_ic_re.match(ln)
                if dm is not None:
                    sp_sym = f"flex_sysv_call_x64_sp{p_tier}"
                    used_sysv_sp.add(sp_sym)
                    ind = dm.group("ind")
                    lhs_s = f"{dm.group('lhs')} = " if dm.group("lhs") else ""
                    if p_tier == 0:
                        new_ln = (
                            f"{ind}{lhs_s}call x86_64_sysvcc i64 @{sp_sym}("
                            f"i64 {dm.group('tgt')}, i64 {dm.group('a0')}, i64 {dm.group('a1')}, "
                            f"i64 {dm.group('a2')}, i64 {dm.group('a3')}, i64 0)"
                        )
                    else:
                        sp_v = f"%__csp_{icall_seq}"
                        icall_seq += 1
                        new_ln = (
                            f"{ind}{sp_v} = load i64, ptr %arg_0, align 8\n"
                            f"{ind}{lhs_s}call x86_64_sysvcc i64 @{sp_sym}("
                            f"i64 {dm.group('tgt')}, i64 {dm.group('a0')}, i64 {dm.group('a1')}, "
                            f"i64 {dm.group('a2')}, i64 {dm.group('a3')}, i64 {sp_v})"
                        )
            fn_lines[lidx] = new_ln
        return _repl_fallback_icall("\n".join(fn_lines))

    out = fn_re.sub(_repl_fn, text)
    if not used and not used_icall_rax and not used_sysv_sp:
        return text, []
    # Omit `nounwind` so `_lower_seh_except1_ir` keeps `invoke ... unwind label %seh_disp_N` edges.
    decls = [
        f"declare x86_64_sysvcc i64 @{th}(ptr, i64, i64, i64, i64)"
        for th in sorted(used | used_icall_rax)
        if f"declare x86_64_sysvcc i64 @{th}(" not in out
    ] + [
        f"declare x86_64_sysvcc i64 @{sp_s}(i64, i64, i64, i64, i64, i64)"
        for sp_s in sorted(used_sysv_sp)
        if f"declare x86_64_sysvcc i64 @{sp_s}(" not in out
    ]
    if decls:
        out = out.replace(
            f'target triple = "{TARGET_TRIPLE}"',
            f'target triple = "{TARGET_TRIPLE}"\n' + "\n".join(decls),
            1,
        )
    return out, sorted(used)


def _emit_caller_sp_thunks_asm(thunk_syms: list[str]) -> str:
    """Emit packed 10-byte `push $rva; jmp flex_sp{tier}{m}_rva_common` thunks."""
    lines = [
        '.section .text$flex_sp_thunks,"xr"',
    ]
    for th in sorted(set(thunk_syms)):
        # flex_sp{0|8|14}[m]_b_{hex_rva}
        tm = re.fullmatch(r"flex_sp(0|8|14)(m?)_b_([0-9a-f]+)", th)
        if tm is None:
            raise ValueError(f"invalid caller-sp thunk symbol: {th}")
        tier, m_flag, rva_hex = tm.group(1), tm.group(2), tm.group(3)
        rva_v = int(rva_hex, 16)
        if not (0 < rva_v < 0x80000000):
            raise ValueError(f"caller-sp thunk rva out of imm32 range: 0x{rva_v:x}")
        common = f"flex_sp{tier}{m_flag}_rva_common"
        lines.append(f".global {th}")
        lines.append(f".def {th}; .scl 2; .type 32; .endef")
        lines.append(f"{th}:")
        lines.append(f"    pushq $0x{rva_v:x}")
        lines.append(f"    jmp {common}")
    return "\n".join(lines) + "\n"


def _process_native_ll(
    ll: pathlib.Path,
    dst_dir: pathlib.Path,
    *,
    strip_fn_names: bool = False,
    inline_ops: bool = True,
    mem_init_spec: tuple[str, int, list[tuple[int, str]]] | None = None,
    sp8_rvas: frozenset[int] = frozenset(),
    sp14_rvas: frozenset[int] = frozenset(),
    sp0_rvas: frozenset[int] = frozenset(),
    direct_targets: dict[str, list[tuple[int, int]]] | None = None,
    local_kf: dict[str, int] | None = None,
    local_kf_sargs: set[str] | None = None,
    local_kf_slack: dict[str, int] | None = None,
    local_kf_ra: set[str] | None = None,
    local_kf_s16: set[str] | None = None,
    local_kf_s24: set[str] | None = None,
    local_kf_s32: set[str] | None = None,
    no_xmm_rvas: set[int] | None = None,
    mem_bridge_rvas: frozenset[int] = frozenset(),
    sp8_mem_rvas: frozenset[int] = frozenset(),
    sp0_mem_rvas: frozenset[int] = frozenset(),
    sp14_mem_rvas: frozenset[int] = frozenset(),
    lazy_xmm: bool = True,
    xmm_livein_writers: set[str] | None = None,
    dvrt_imm_rvas: frozenset[int] = frozenset(),
    sp_bridge_syms: dict[str, tuple[int, bool]] | None = None,
    dispatch_rax_syms: frozenset[str] = frozenset(),
) -> tuple[str, str | None, int, int, str, list[str], list[str]]:
    name = ll.name
    if name.endswith("-rt.ll") or "-glue_shard_" in name:
        return ("skip", None, 0, 0, "", [], [])
    if name.endswith("-entry.ll"):
        text = ll.read_text(encoding="utf-8", errors="strict")
        out_text, n_consts = bbe.extract_entry_consts_text(
            text, TARGET_TRIPLE, source_name="native_entry_consts", strip_fn_names=strip_fn_names
        )
        if n_consts > 0:
            out_name = f"{ll.stem}_consts.ll"
            out_bytes = out_text.encode("utf-8")
            (dst_dir / out_name).write_bytes(out_bytes)
            return ("entry", out_name, len(out_bytes), 0, hashlib.sha256(out_bytes).hexdigest(), [], [])
        return ("skip", None, 0, 0, "", [], [])
    text = ll.read_text(encoding="utf-8", errors="strict")
    if bbe.is_std_only_shard(ll, text):
        return ("skip", None, 0, 0, "", [], [])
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
    if sp0_rvas or sp8_rvas or sp14_rvas:
        stripped, _ = _rewrite_sp8_bridges(stripped, sp8_rvas, sp14_rvas, sp0_rvas)
    if mem_bridge_rvas and is_v15_mem and mem_sz == 64:
        stripped, _ = _rewrite_mem_bridges(stripped, mem_bridge_rvas, sp8_mem_rvas, sp0_mem_rvas, sp14_mem_rvas)
    if dvrt_imm_rvas and is_v15_mem and mem_sz == 64:
        stripped, _ = _rewrite_dvrt_invariant_loads(stripped, dvrt_imm_rvas)
    use_eh_asynch = True
    ea_safe_fns = _find_eh_asynch_safe_fns(stripped) if use_eh_asynch else frozenset()
    stripped, _ = _protect_seh_mem_ops_ir(stripped, skip_fns=ea_safe_fns)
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
    stripped, _ = _elide_var_bank_memcpy_ir(stripped)
    stripped, _ = _lower_small_arr_zero_loops(stripped)
    stripped, _ = _drop_align64(stripped)
    stripped, _, _ = _devirtualize_pc_switch(stripped)
    stripped, _ = _mitigate_sm_phi_explosion(stripped)
    stripped, _ = _strip_volatile_slots(stripped)
    de_aliases: list[str] = []
    use_lazy_xmm = lazy_xmm and is_v15_mem and mem_sz == 64 and sp_off == 0 and xmm_ptr_off == 56
    eff_no_xmm = None
    if direct_targets and is_v15_mem and mem_sz == 64 and sp_off == 0 and xmm_ptr_off == 56:
        if use_lazy_xmm:
            eff_no_xmm = {rva for ents in direct_targets.values() for rva, _ in ents}
        else:
            eff_no_xmm = no_xmm_rvas
        stripped, de_aliases = _inject_direct_enter_aliases(stripped, direct_targets, eff_no_xmm)
    if is_v15_mem and mem_sz == 64 and sp_off == 0 and xmm_ptr_off == 56:
        stripped = _rewrite_f_to_sysv5(stripped)
        stripped, _ = _rewrite_memset_6c3a40(stripped)
        stripped, _ = _rewrite_bridges_to_sysv(stripped)
        if use_lazy_xmm:
            stripped, _ = _inject_local_xmm_buf(stripped, xmm_livein_writers)
        if local_kf:
            stripped, _ = _inject_local_kframe(stripped, local_kf, local_kf_sargs, local_kf_slack, local_kf_ra, local_kf_s16, local_kf_s24, local_kf_s32)
    caller_sp_thunks: list[str] = []
    if local_kf and (sp_bridge_syms or dispatch_rax_syms or "fear_indirect_call$" in stripped or "fear_dispatch$" in stripped):
        stripped, caller_sp_thunks = _rewrite_caller_sp_bridges(stripped, sp_bridge_syms or {}, dispatch_rax_syms)
    stripped, _ = _mark_invariant_image_base(stripped)
    stripped, _ = _lower_seh_except1_ir(stripped, eh_asynch=use_eh_asynch, eh_asynch_fns=ea_safe_fns)
    stripped, _, _ = _annotate_disjoint_tbaa(stripped)
    out_bytes = stripped.encode("utf-8")
    (dst_dir / name).write_bytes(out_bytes)
    return ("keep", name, len(out_bytes), tl_c, hashlib.sha256(out_bytes).hexdigest(), de_aliases, caller_sp_thunks)


_STRIP_CTX: dict[str, object] = {}


def _init_strip_worker(ctx: dict[str, object]) -> None:
    global _STRIP_CTX
    _STRIP_CTX = ctx


def _process_native_ll_worker(ll: pathlib.Path) -> tuple[str, str | None, int, int, str, list[str], list[str]]:
    ctx = _STRIP_CTX
    return _process_native_ll(ll, ctx["dst_dir"], **ctx["kw"])  # type: ignore[arg-type]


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


_ZW_STUB_PREFIX = bytes.fromhex("488bc4fa4883ec10509c6a10488d05")


def _scan_zw_thunks(
    base_ntoskrnl: pathlib.Path,
    entries: list[ManifestEntry],
) -> tuple[list[tuple[int, int, str]], int, int]:
    """Identify Win11 x64 30-byte `Zw*` kernel service stubs matching the exact dispatch template.

    Returns `(thunks, link_rva, svc_rva)` where each thunk is `(rva, ssn, name)`.
    Requires every matched stub to agree on a single `KiServiceLinkage` (`retq`) RVA
    and a single `KiServiceInternal` RVA.
    """
    raw = base_ntoskrnl.read_bytes()
    pe = parse_pe(raw)
    secs = pe["secs"]
    hits: list[tuple[int, int, str, int, int]] = []
    for e in entries:
        if e.safe != 0 or "tail_to_raw_priv" not in e.reason or e.size != 30:
            continue
        off = rva_to_off(secs, e.rva, len(raw))
        if off is None or off + 30 > len(raw):
            continue
        b = raw[off : off + 30]
        if b[:15] != _ZW_STUB_PREFIX or b[19:21] != b"\x50\xb8" or b[25] != 0xE9:
            continue
        link_rel = struct.unpack_from("<i", b, 15)[0]
        ssn = struct.unpack_from("<I", b, 21)[0]
        jmp_rel = struct.unpack_from("<i", b, 26)[0]
        link_rva = e.rva + 19 + link_rel
        svc_rva = e.rva + 30 + jmp_rel
        link_off = rva_to_off(secs, link_rva, len(raw))
        if link_off is None or raw[link_off : link_off + 1] != b"\xC3":
            continue
        hits.append((e.rva, ssn, e.name, link_rva, svc_rva))
    if not hits:
        return [], 0, 0
    links = {h[3] for h in hits}
    svcs = {h[4] for h in hits}
    if len(links) != 1 or len(svcs) != 1:
        raise SystemExit(
            f"ERROR: ambiguous Zw* dispatch targets: links={[hex(x) for x in sorted(links)]} "
            f"svcs={[hex(x) for x in sorted(svcs)]}"
        )
    link_rva = next(iter(links))
    svc_rva = next(iter(svcs))
    if not (0 <= link_rva < 0x7FFF_FFFF and 0 <= svc_rva < 0x7FFF_FFFF):
        raise SystemExit(f"ERROR: Zw* dispatch RVA out of imm32 range: link=0x{link_rva:x} svc=0x{svc_rva:x}")
    return [(h[0], h[1], h[2]) for h in hits], link_rva, svc_rva


def _find_pe_export_rva(base_ntoskrnl: pathlib.Path, sym_name: str) -> int:
    """Resolve an exported symbol's RVA from `base_ntoskrnl`'s EAT (0 if absent)."""
    raw = base_ntoskrnl.read_bytes()
    pe = parse_pe(raw)
    exp_rva, _ = _data_dir(pe, DATA_DIR_EXPORT)
    if exp_rva == 0:
        return 0
    exp_off = rva_to_off(pe["secs"], exp_rva, len(raw))
    if exp_off is None:
        return 0
    num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from("<IIIII", raw, exp_off + 20)
    funcs_off = rva_to_off(pe["secs"], funcs_rva, len(raw))
    names_off = rva_to_off(pe["secs"], names_rva, len(raw))
    ords_off = rva_to_off(pe["secs"], ords_rva, len(raw))
    if funcs_off is None or names_off is None or ords_off is None:
        return 0
    target = sym_name.encode("ascii")
    for i in range(num_names):
        nrva = struct.unpack_from("<I", raw, names_off + i * 4)[0]
        noff = rva_to_off(pe["secs"], nrva, len(raw))
        if noff is None:
            continue
        end = raw.find(b"\x00", noff)
        if end != -1 and raw[noff:end] == target:
            ord_idx = struct.unpack_from("<H", raw, ords_off + i * 2)[0]
            if ord_idx < num_funcs:
                return struct.unpack_from("<I", raw, funcs_off + ord_idx * 4)[0]
    return 0


_FEAR_IMG_VA_CALL_RE = re.compile(
    r"^(\s*)(%\S+)\s*=\s*(?:tail\s+)?call\s+(?:fastcc\s+)?(?:noundef\s+)?i64\s+"
    r"@blood\$fear_out_fear_out\.fear_img_va\$[0-9a-f]+\(i64\s+(?:noundef\s+)?(\d+)\)\s*$",
    re.MULTILINE,
)


def _rewrite_img_va_to_rip_rel(text: str, max_rva: int) -> tuple[str, int]:
    """Rewrite `fear_img_va(CONST_RVA)` calls to `getelementptr i8, ptr @__nt_rva_0, i64 RVA`."""
    if max_rva <= 0 or "fear_img_va$" not in text:
        return text, 0
    cnt = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal cnt
        rva = int(m.group(3))
        if rva < 0 or rva >= max_rva:
            return m.group(0)
        cnt += 1
        ind, reg = m.group(1), m.group(2)
        pvar = f"%__ntrva_{cnt}"
        return f"{ind}{pvar} = getelementptr i8, ptr @__nt_rva_0, i64 {rva}\n{ind}{reg} = ptrtoint ptr {pvar} to i64"

    out = _FEAR_IMG_VA_CALL_RE.sub(_repl, text)
    if cnt > 0 and "@__nt_rva_0 =" not in out:
        decl = "@__nt_rva_0 = external dso_local global i8\n"
        if "target triple" in out:
            out = re.sub(r"(target triple = [^\n]+\n)", r"\1" + decl, out, count=1)
        else:
            out = decl + out
    return out, cnt


def _emit_coff_abs_syms_obj(out_path: pathlib.Path, syms: list[tuple[str, int]]) -> pathlib.Path:
    """Emit a minimal x64 COFF object defining IMAGE_SYM_ABSOLUTE symbols (zero sections/relocs)."""
    strtab = bytearray(4)
    sym_buf = bytearray()
    for name, val in syms:
        off = len(strtab)
        strtab += name.encode("ascii") + b"\x00"
        sym_buf += struct.pack("<II", 0, off) + struct.pack("<IhHBB", val & 0xFFFFFFFF, -1, 0, 2, 0)
    struct.pack_into("<I", strtab, 0, len(strtab))
    sym_off = 20
    coff = struct.pack("<HHIIIHH", 0x8664, 0, 0, sym_off, len(syms), 0, 0) + sym_buf + strtab
    out_path.write_bytes(coff)
    return out_path


def _emit_seh_helpers_asm(cspec_rva: int, *, rip_rel_nt_base: bool = False) -> str:
    """Emit KASLR-safe Win64 `__C_specific_handler` trampoline and `.pdata`/`.xdata` SEH primitives."""
    tramp_body = (
        [f"    jmp     __nt_rva_{cspec_rva:x}"]
        if rip_rel_nt_base
        else [
            "    movq    g_flex_image_base(%rip), %rax",
            f"    addq    $0x{cspec_rva:x}, %rax",
            "    jmpq    *%rax",
        ]
    )
    lines = [
        '.section .text,"xr"',
        ".p2align 4",
        ".global flex_c_specific_handler_tramp",
        ".def flex_c_specific_handler_tramp; .scl 2; .type 32; .endef",
        "flex_c_specific_handler_tramp:",
        *tramp_body,
        "",
        "/* Win64 SEH filter: saves ExceptionRecord->ExceptionCode to *(u32**)(EstablisherFrame + 0x28). */",
        ".p2align 4",
        "flex_seh_save_code_filter:",
        "    movq    (%rcx), %rax",
        "    movl    (%rax), %eax",
        "    movq    0x28(%rdx), %r8",
        "    testq   %r8, %r8",
        "    je      .Lseh_scf_done",
        "    movl    %eax, (%r8)",
        ".Lseh_scf_done:",
        "    movl    $1, %eax",
        "    ret",
    ]
    for bits, ld_ins, dst_reg in (
        (8, "movb    (%rcx), %al", "%al"),
        (16, "movw    (%rcx), %ax", "%ax"),
        (32, "movl    (%rcx), %eax", "%eax"),
        (64, "movq    (%rcx), %rax", "%rax"),
    ):
        st_out = {"%al": "movb    %al, (%rdx)", "%ax": "movw    %ax, (%rdx)", "%eax": "movl    %eax, (%rdx)", "%rax": "movq    %rax, (%rdx)"}[dst_reg]
        nm = f"flex_seh_try_load_u{bits}"
        lines.extend([
            "",
            ".p2align 4",
            f".global {nm}",
            f".def {nm}; .scl 2; .type 32; .endef",
            f".seh_proc {nm}",
            f"{nm}:",
            "    .seh_endprologue",
            f".Lld{bits}_beg:",
            f"    {ld_ins}",
            f".Lld{bits}_end:",
            f"    {st_out}",
            "    movl    $1, %eax",
            "    ret",
            f".Lld{bits}_exc:",
            "    xorl    %eax, %eax",
            "    ret",
            "    .seh_handler flex_c_specific_handler_tramp, @except",
            "    .seh_handlerdata",
            "    .long 1",
            f"    .long .Lld{bits}_beg@IMGREL",
            f"    .long .Lld{bits}_end@IMGREL",
            "    .long 1",
            f"    .long .Lld{bits}_exc@IMGREL",
            "    .text",
            ".seh_endproc",
        ])
    for bits, st_ins in (
        (8, "movb    %dl, (%rcx)"),
        (16, "movw    %dx, (%rcx)"),
        (32, "movl    %edx, (%rcx)"),
        (64, "movq    %rdx, (%rcx)"),
    ):
        nm = f"flex_seh_try_store_u{bits}"
        lines.extend([
            "",
            ".p2align 4",
            f".global {nm}",
            f".def {nm}; .scl 2; .type 32; .endef",
            f".seh_proc {nm}",
            f"{nm}:",
            "    .seh_endprologue",
            f".Lst{bits}_beg:",
            f"    {st_ins}",
            f".Lst{bits}_end:",
            "    movl    $1, %eax",
            "    ret",
            f".Lst{bits}_exc:",
            "    xorl    %eax, %eax",
            "    ret",
            "    .seh_handler flex_c_specific_handler_tramp, @except",
            "    .seh_handlerdata",
            "    .long 1",
            f"    .long .Lst{bits}_beg@IMGREL",
            f"    .long .Lst{bits}_end@IMGREL",
            "    .long 1",
            f"    .long .Lst{bits}_exc@IMGREL",
            "    .text",
            ".seh_endproc",
        ])
    lines.extend([
        "",
        "/* u32 flex_seh_try_call(fn, a0, a1, a2, a3, out_val, out_exc) */",
        ".p2align 4",
        ".global flex_seh_try_call",
        ".def flex_seh_try_call; .scl 2; .type 32; .endef",
        ".seh_proc flex_seh_try_call",
        "flex_seh_try_call:",
        "    subq    $0x48, %rsp",
        "    .seh_stackalloc 0x48",
        "    .seh_endprologue",
        "    movq    0x78(%rsp), %r10",
        "    movq    %r10, 0x20(%rsp)",
        "    movq    0x80(%rsp), %r11",
        "    movq    %r11, 0x28(%rsp)",
        "    movq    %rcx, %rax",
        "    movq    %rdx, %rcx",
        "    movq    %r8, %rdx",
        "    movq    %r9, %r8",
        "    movq    0x70(%rsp), %r9",
        ".Ltc_beg:",
        "    callq   *%rax",
        ".Ltc_end:",
        "    movq    0x20(%rsp), %r10",
        "    testq   %r10, %r10",
        "    je      .Ltc_ok",
        "    movq    %rax, (%r10)",
        ".Ltc_ok:",
        "    movl    $1, %eax",
        "    addq    $0x48, %rsp",
        "    ret",
        ".Ltc_exc:",
        "    xorl    %eax, %eax",
        "    addq    $0x48, %rsp",
        "    ret",
        "    .seh_handler flex_c_specific_handler_tramp, @except",
        "    .seh_handlerdata",
        "    .long 1",
        "    .long .Ltc_beg@IMGREL",
        "    .long .Ltc_end@IMGREL",
        "    .long flex_seh_save_code_filter@IMGREL",
        "    .long .Ltc_exc@IMGREL",
        "    .text",
        ".seh_endproc",
    ])
    # Leaf 2-instruction x86_64_sysvcc load/store helpers for LLVM Win64 SEH `invoke`
    # (no `.pdata`/stack adjustment, exact Win64 leaf unwind straight to caller landing pad).
    for nm, ins in (
        ("flex_seh_ld8", "movzbq  (%rdi), %rax"),
        ("flex_seh_ld16", "movzwq  (%rdi), %rax"),
        ("flex_seh_ld32", "movl    (%rdi), %eax"),
        ("flex_seh_ld64", "movq    (%rdi), %rax"),
        ("flex_seh_st8", "movb    %sil, (%rdi)"),
        ("flex_seh_st16", "movw    %si, (%rdi)"),
        ("flex_seh_st32", "movl    %esi, (%rdi)"),
        ("flex_seh_st64", "movq    %rsi, (%rdi)"),
    ):
        lines.extend([
            "",
            ".p2align 1",
            f".global {nm}",
            f".def {nm}; .scl 2; .type 32; .endef",
            f"{nm}:",
            f"    {ins}",
            "    ret",
        ])
    # Shared x86_64_sysvcc `__try/__except(1)` helpers (return `hit | (ec << 32)`) so
    # single-op SESE SEH callers shed `personality @__C_specific_handler` and `eh-asynch`.
    for bits, ld_ins in (
        (8, "movzbq  (%rdi), %rax"),
        (16, "movzwq  (%rdi), %rax"),
        (32, "movl    (%rdi), %eax"),
        (64, "movq    (%rdi), %rax"),
    ):
        nm = f"flex_seh_try_ld{bits}_ec"
        lines.extend([
            "",
            ".p2align 1",
            f".global {nm}",
            f".def {nm}; .scl 2; .type 32; .endef",
            f".seh_proc {nm}",
            f"{nm}:",
            "    subq    $0x38, %rsp",
            "    .seh_stackalloc 0x38",
            "    .seh_endprologue",
            "    leaq    0x30(%rsp), %rax",
            "    movq    %rax, 0x28(%rsp)",
            f".Lldec{bits}_beg:",
            f"    {ld_ins}",
            "    xorl    %edx, %edx",
            f".Lldec{bits}_end:",
            "    addq    $0x38, %rsp",
            "    retq",
            f".Lldec{bits}_exc:",
            "    movl    0x30(%rsp), %edx",
            "    shlq    $32, %rdx",
            "    orq     $1, %rdx",
            "    xorl    %eax, %eax",
            "    addq    $0x38, %rsp",
            "    retq",
            "    .seh_handler flex_c_specific_handler_tramp, @except",
            "    .seh_handlerdata",
            "    .long 1",
            f"    .long .Lldec{bits}_beg@IMGREL",
            f"    .long .Lldec{bits}_end@IMGREL",
            "    .long flex_seh_save_code_filter@IMGREL",
            f"    .long .Lldec{bits}_exc@IMGREL",
            "    .text",
            ".seh_endproc",
        ])
    for bits, st_ins in (
        (8, "movb    %sil, (%rdi)"),
        (16, "movw    %si, (%rdi)"),
        (32, "movl    %esi, (%rdi)"),
        (64, "movq    %rsi, (%rdi)"),
    ):
        nm = f"flex_seh_try_st{bits}_ec"
        lines.extend([
            "",
            ".p2align 1",
            f".global {nm}",
            f".def {nm}; .scl 2; .type 32; .endef",
            f".seh_proc {nm}",
            f"{nm}:",
            "    subq    $0x38, %rsp",
            "    .seh_stackalloc 0x38",
            "    .seh_endprologue",
            "    leaq    0x30(%rsp), %rax",
            "    movq    %rax, 0x28(%rsp)",
            f".Lstec{bits}_beg:",
            f"    {st_ins}",
            "    xorl    %eax, %eax",
            f".Lstec{bits}_end:",
            "    addq    $0x38, %rsp",
            "    retq",
            f".Lstec{bits}_exc:",
            "    movl    0x30(%rsp), %eax",
            "    shlq    $32, %rax",
            "    orq     $1, %rax",
            "    addq    $0x38, %rsp",
            "    retq",
            "    .seh_handler flex_c_specific_handler_tramp, @except",
            "    .seh_handlerdata",
            "    .long 1",
            f"    .long .Lstec{bits}_beg@IMGREL",
            f"    .long .Lstec{bits}_end@IMGREL",
            "    .long flex_seh_save_code_filter@IMGREL",
            f"    .long .Lstec{bits}_exc@IMGREL",
            "    .text",
            ".seh_endproc",
        ])
    for bits, ld_ins, st_ins in (
        (8, "movzbl  (%rsi), %eax", "movb    %al, (%rdi)"),
        (16, "movzwl  (%rsi), %eax", "movw    %ax, (%rdi)"),
        (32, "movl    (%rsi), %eax", "movl    %eax, (%rdi)"),
        (64, "movq    (%rsi), %rax", "movq    %rax, (%rdi)"),
    ):
        nm = f"flex_seh_try_ldst{bits}_ec"
        lines.extend([
            "",
            ".p2align 1",
            f".global {nm}",
            f".def {nm}; .scl 2; .type 32; .endef",
            f".seh_proc {nm}",
            f"{nm}:",
            "    subq    $0x38, %rsp",
            "    .seh_stackalloc 0x38",
            "    .seh_endprologue",
            "    leaq    0x30(%rsp), %rax",
            "    movq    %rax, 0x28(%rsp)",
            f".Lldstec{bits}_beg:",
            f"    {ld_ins}",
            f"    {st_ins}",
            "    xorl    %eax, %eax",
            f".Lldstec{bits}_end:",
            "    addq    $0x38, %rsp",
            "    retq",
            f".Lldstec{bits}_exc:",
            "    movl    0x30(%rsp), %eax",
            "    shlq    $32, %rax",
            "    orq     $1, %rax",
            "    addq    $0x38, %rsp",
            "    retq",
            "    .seh_handler flex_c_specific_handler_tramp, @except",
            "    .seh_handlerdata",
            "    .long 1",
            f"    .long .Lldstec{bits}_beg@IMGREL",
            f"    .long .Lldstec{bits}_end@IMGREL",
            "    .long flex_seh_save_code_filter@IMGREL",
            f"    .long .Lldstec{bits}_exc@IMGREL",
            "    .text",
            ".seh_endproc",
        ])
    # Shared x86_64_sysvcc `__try { RtlCopyMemory/ProbeForWrite/ExRaiseDatatypeMisalignment } __except(1)`
    # helpers returning `hit | (ec << 32)` so single-call SESE callers shed `personality`/`eh-asynch`.
    for nm, tag, rva, arg_moves in (
        (
            "flex_seh_try_copy_ec",
            "cpyec",
            0x6C3640,
            ["    movq    %rdi, %rcx", "    movq    %rdx, %r8", "    movq    %rsi, %rdx"],
        ),
        (
            "flex_seh_try_probe_w_ec",
            "pwec",
            0x8E8320,
            ["    movq    %rdi, %rcx", "    movq    %rdx, %r8", "    movq    %rsi, %rdx"],
        ),
        (
            "flex_seh_try_exdm_ec",
            "exdmec",
            0x8B66F0,
            [],
        ),
    ):
        call_ins = (
            [f"    callq   __nt_rva_{rva:x}"]
            if rip_rel_nt_base
            else [
                "    movq    g_flex_image_base(%rip), %rax",
                f"    addq    $0x{rva:x}, %rax",
                "    callq   *%rax",
            ]
        )
        lines.extend([
            "",
            ".p2align 1",
            f".global {nm}",
            f".def {nm}; .scl 2; .type 32; .endef",
            f".seh_proc {nm}",
            f"{nm}:",
            "    subq    $0x38, %rsp",
            "    .seh_stackalloc 0x38",
            "    .seh_endprologue",
            "    leaq    0x30(%rsp), %rax",
            "    movq    %rax, 0x28(%rsp)",
            *arg_moves,
            f".L{tag}_beg:",
            *call_ins,
            "    xorl    %eax, %eax",
            f".L{tag}_end:",
            "    addq    $0x38, %rsp",
            "    retq",
            f".L{tag}_exc:",
            "    movl    0x30(%rsp), %eax",
            "    shlq    $32, %rax",
            "    orq     $1, %rax",
            "    addq    $0x38, %rsp",
            "    retq",
            "    .seh_handler flex_c_specific_handler_tramp, @except",
            "    .seh_handlerdata",
            "    .long 1",
            f"    .long .L{tag}_beg@IMGREL",
            f"    .long .L{tag}_end@IMGREL",
            "    .long flex_seh_save_code_filter@IMGREL",
            f"    .long .L{tag}_exc@IMGREL",
            "    .text",
            ".seh_endproc",
        ])
    # Shared x86_64_sysvcc `__try { helper(frame) } __except(1 | PreviousMode != UserMode)`
    # trampolines returning `hit | (ec << 32)` so multi-op SEH callers shed `personality`/`eh-asynch`.
    lines.extend([
        "",
        "/* Win64 SEH filter: PreviousMode != KernelMode (KTHREAD+0x232 != 0), then save ExceptionCode. */",
        ".p2align 4",
        "flex_seh_prevmode_save_code_filter:",
        "    movq    %gs:0x188, %rax",
        "    cmpb    $0, 0x232(%rax)",
        "    jne     flex_seh_save_code_filter",
        "    xorl    %eax, %eax",
        "    ret",
    ])
    for nm, tag, flt in (
        ("flex_seh_try_call1", "tc1ec", "flex_seh_save_code_filter"),
        ("flex_seh_try_pm_call1", "tcp1ec", "flex_seh_prevmode_save_code_filter"),
    ):
        lines.extend([
            "",
            ".p2align 1",
            f".global {nm}",
            f".def {nm}; .scl 2; .type 32; .endef",
            f".seh_proc {nm}",
            f"{nm}:",
            "    subq    $0x38, %rsp",
            "    .seh_stackalloc 0x38",
            "    .seh_endprologue",
            "    leaq    0x30(%rsp), %rax",
            "    movq    %rax, 0x28(%rsp)",
            "    movq    %rdi, %rax",
            "    movq    %rsi, %rdi",
            f".L{tag}_beg:",
            "    callq   *%rax",
            "    xorl    %eax, %eax",
            f".L{tag}_end:",
            "    addq    $0x38, %rsp",
            "    retq",
            f".L{tag}_exc:",
            "    movl    0x30(%rsp), %eax",
            "    shlq    $32, %rax",
            "    orq     $1, %rax",
            "    addq    $0x38, %rsp",
            "    retq",
            "    .seh_handler flex_c_specific_handler_tramp, @except",
            "    .seh_handlerdata",
            "    .long 1",
            f"    .long .L{tag}_beg@IMGREL",
            f"    .long .L{tag}_end@IMGREL",
            f"    .long {flt}@IMGREL",
            f"    .long .L{tag}_exc@IMGREL",
            "    .text",
            ".seh_endproc",
        ])
    # Shared x86_64_sysvcc `__try { helper(frame) } __finally { if (abnormal) fin_fn(1, est); }`
    # and `__try { helper(frame) } __except(flt_fn(ep, ctx))` trampolines so finally & custom-filter
    # callers shed `personality @__C_specific_handler`, `eh-asynch`, and `llvm.localescape`.
    lines.extend([
        "",
        "/* Win64 SEH termination handler: calls fin_fn(1, est) when AbnormalTermination != 0. */",
        ".p2align 4",
        ".seh_proc flex_seh_fin_unwind_thunk",
        "flex_seh_fin_unwind_thunk:",
        "    subq    $0x28, %rsp",
        "    .seh_stackalloc 0x28",
        "    .seh_endprologue",
        "    testb   %cl, %cl",
        "    je      .Lfin_ut_done",
        "    movq    0x28(%rdx), %rax",
        "    movq    0x30(%rdx), %rdx",
        "    movl    $1, %ecx",
        "    callq   *%rax",
        ".Lfin_ut_done:",
        "    addq    $0x28, %rsp",
        "    retq",
        ".seh_endproc",
        "",
        ".p2align 1",
        ".global flex_seh_try_fin_call1",
        ".def flex_seh_try_fin_call1; .scl 2; .type 32; .endef",
        ".seh_proc flex_seh_try_fin_call1",
        "flex_seh_try_fin_call1:",
        "    subq    $0x38, %rsp",
        "    .seh_stackalloc 0x38",
        "    .seh_endprologue",
        "    movq    %rdx, 0x28(%rsp)",
        "    movq    %rcx, 0x30(%rsp)",
        "    movq    %rdi, %rax",
        "    movq    %rsi, %rdi",
        ".Ltfin1_beg:",
        "    callq   *%rax",
        ".Ltfin1_end:",
        "    addq    $0x38, %rsp",
        "    retq",
        "    .seh_handler flex_c_specific_handler_tramp, @unwind",
        "    .seh_handlerdata",
        "    .long 1",
        "    .long .Ltfin1_beg@IMGREL",
        "    .long .Ltfin1_end@IMGREL",
        "    .long flex_seh_fin_unwind_thunk@IMGREL",
        "    .long 0",
        "    .text",
        ".seh_endproc",
        "",
        "/* Win64 SEH dispatcher filter: calls flt_fn(ep, ctx); saves ExceptionCode on execute=1. */",
        ".p2align 4",
        ".seh_proc flex_seh_dispatch_filter",
        "flex_seh_dispatch_filter:",
        "    pushq   %rbx",
        "    .seh_pushreg %rbx",
        "    pushq   %rsi",
        "    .seh_pushreg %rsi",
        "    subq    $0x28, %rsp",
        "    .seh_stackalloc 0x28",
        "    .seh_endprologue",
        "    movq    %rcx, %rbx",
        "    movq    %rdx, %rsi",
        "    movq    0x28(%rdx), %rax",
        "    movq    0x30(%rdx), %rdx",
        "    callq   *%rax",
        "    cmpl    $1, %eax",
        "    jne     .Lflt_disp_done",
        "    movq    (%rbx), %rcx",
        "    movl    (%rcx), %ecx",
        "    movl    %ecx, 0x38(%rsi)",
        ".Lflt_disp_done:",
        "    addq    $0x28, %rsp",
        "    popq    %rsi",
        "    popq    %rbx",
        "    retq",
        ".seh_endproc",
        "",
        ".p2align 1",
        ".global flex_seh_try_flt_call1",
        ".def flex_seh_try_flt_call1; .scl 2; .type 32; .endef",
        ".seh_proc flex_seh_try_flt_call1",
        "flex_seh_try_flt_call1:",
        "    subq    $0x48, %rsp",
        "    .seh_stackalloc 0x48",
        "    .seh_endprologue",
        "    movq    %rdx, 0x28(%rsp)",
        "    movq    %rcx, 0x30(%rsp)",
        "    movq    %rdi, %rax",
        "    movq    %rsi, %rdi",
        ".Ltflt1_beg:",
        "    callq   *%rax",
        "    xorl    %eax, %eax",
        ".Ltflt1_end:",
        "    addq    $0x48, %rsp",
        "    retq",
        ".Ltflt1_exc:",
        "    movl    0x38(%rsp), %eax",
        "    shlq    $32, %rax",
        "    orq     $1, %rax",
        "    addq    $0x48, %rsp",
        "    retq",
        "    .seh_handler flex_c_specific_handler_tramp, @except",
        "    .seh_handlerdata",
        "    .long 1",
        "    .long .Ltflt1_beg@IMGREL",
        "    .long .Ltflt1_end@IMGREL",
        "    .long flex_seh_dispatch_filter@IMGREL",
        "    .long .Ltflt1_exc@IMGREL",
        "    .text",
        ".seh_endproc",
    ])
    return "\n".join(lines) + "\n"


_SEH_HELPER_EXPORTS = (
    "flex_c_specific_handler_tramp",
    "flex_seh_try_load_u8",
    "flex_seh_try_load_u16",
    "flex_seh_try_load_u32",
    "flex_seh_try_load_u64",
    "flex_seh_try_store_u8",
    "flex_seh_try_store_u16",
    "flex_seh_try_store_u32",
    "flex_seh_try_store_u64",
    "flex_seh_try_call",
)


def _emit_zw_thunks_asm(
    thunks: list[tuple[int, int, str]],
    link_rva: int,
    svc_rva: int,
    *,
    rip_rel_nt_base: bool = False,
) -> str:
    """Emit compact 10-byte `flex_zw_<rva>` stubs sharing one KASLR-safe `flex_zw_enter`."""
    enter_tail = (
        [
            f"    leaq    __nt_rva_{link_rva:x}(%rip), %r11",
            "    pushq   %r11",
            f"    jmp     __nt_rva_{svc_rva:x}",
        ]
        if rip_rel_nt_base
        else [
            "    movq    g_flex_image_base(%rip), %r10",
            f"    leaq    0x{link_rva:x}(%r10), %r11",
            "    pushq   %r11",
            f"    addq    $0x{svc_rva:x}, %r10",
            "    jmpq    *%r10",
        ]
    )
    lines = [
        '.section .text,"xr"',
        ".p2align 4",
        "flex_zw_enter:",
        "    movq    %rsp, %r10",
        "    cli",
        "    subq    $0x10, %rsp",
        "    pushq   %r10",
        "    pushfq",
        "    pushq   $0x10",
        *enter_tail,
    ]
    for rva, ssn, _name in thunks:
        sym = f"flex_zw_{rva:x}"
        lines.append(f".global {sym}")
        lines.append(f"{sym}:")
        lines.append(f"    movl    $0x{ssn:x}, %eax")
        lines.append("    jmp     flex_zw_enter")
    return "\n".join(lines) + "\n"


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
    manifest_entries: list[ManifestEntry] | None = None,
    outline_super_shards: int = 0,
    enable_sse2: bool = False,
    noname_exports: bool = False,
    no_payload_edata: bool = False,
    base_ntoskrnl: pathlib.Path | None = None,
    extra_objs: list[pathlib.Path] | None = None,
    zw_thunks: list[tuple[int, int, str]] | None = None,
    zw_targets: tuple[int, int] = (0, 0),
    seh_cspec_rva: int = 0,
    rip_rel_delta_rva: int = 0,
    nt_size_of_image: int = 0,
    regcall_internal: bool = False,
    fast_dir: pathlib.Path | None = None,
    skip_iroutliner: bool = True,
    reuse_sup_obj: bool = False,
    nb_sysv_syms: set[str] | None = None,
    nb_abs_rvas: set[int] | None = None,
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
    # Emit sorted `g_flex_sp28_rvas` table consumed by `flex_native_call_x64_sp{,_mem}` tail-dispatchers.
    # Every `safe=0` RVA starts in `sp28_rvas`; only positively proven <=8-arg targets drop out.
    proven_arg_off: dict[int, int] = {}
    leaf_sp8: set[int] = set()
    if native_rt_s.is_file():
        eff_m_sp = manifest_entries
        if eff_m_sp is None and flex_native_dir is not None and (flex_native_dir / "fear_native_manifest.tsv").is_file():
            eff_m_sp = parse_native_manifest(flex_native_dir / "fear_native_manifest.tsv")
        all_unsafe_rvas = sorted({e.rva for e in (eff_m_sp or []) if not e.safe})
        if eff_m_sp and base_ntoskrnl is not None:
            proven_arg_off = _scan_safe_sp_tiers(base_ntoskrnl, eff_m_sp)
            leaf_sp8 = _scan_leaf_sp8_rvas(base_ntoskrnl, eff_m_sp, all_unsafe_rvas)
        sp_tiers_tbl = _classify_sp_tiers(eff_m_sp or [], proven_arg_off, leaf_sp8=leaf_sp8)
        sp28_rvas = sorted(sp_tiers_tbl["sp28_rvas"])
        if all_unsafe_rvas and len(sp28_rvas) < len(all_unsafe_rvas):
            print(
                f"[flex-pe-link] sp28_shrink={len(all_unsafe_rvas)}->{len(sp28_rvas)} "
                f"(leaf_sp8={len(leaf_sp8)}, cfg_sp8={len(all_unsafe_rvas) - len(sp28_rvas) - len(leaf_sp8 & set(all_unsafe_rvas) - {r for r in proven_arg_off if proven_arg_off[r] <= 0x40})}, dropped={len(all_unsafe_rvas) - len(sp28_rvas)})"
            )
        stride = 64
        anc_rvas: list[int] = []
        anc_offs: list[int] = []
        delta_bytes: bytearray = bytearray()
        for i, r in enumerate(sp28_rvas):
            if (i % stride) == 0:
                anc_rvas.append(r)
                assert len(delta_bytes) <= 0xFFFF, f"sp28 delta offset overflow: {len(delta_bytes)}"
                anc_offs.append(len(delta_bytes))
            else:
                d = r - sp28_rvas[i - 1]
                assert d >= 0, f"unsorted sp28 rvas at {i}"
                while True:
                    b = d & 0x7F
                    d >>= 7
                    if d:
                        delta_bytes.append(b | 0x80)
                    else:
                        delta_bytes.append(b)
                        break
        tbl_lines = [
            '.section .rdata,"dr"',
            ".p2align 2",
            ".global g_flex_sp28_count",
            "g_flex_sp28_count:",
            f"    .long {len(sp28_rvas)}",
            ".global g_flex_sp28_anchor_count",
            "g_flex_sp28_anchor_count:",
            f"    .long {len(anc_rvas)}",
            ".global g_flex_sp28_anchor_rvas",
            "g_flex_sp28_anchor_rvas:",
            *[f"    .long 0x{r:x}" for r in anc_rvas],
            ".p2align 1",
            ".global g_flex_sp28_anchor_offs",
            "g_flex_sp28_anchor_offs:",
            *[f"    .short {o}" for o in anc_offs],
            ".global g_flex_sp28_deltas",
            "g_flex_sp28_deltas:",
        ]
        for j in range(0, len(delta_bytes), 16):
            tbl_lines.append("    .byte " + ",".join(f"0x{b:02x}" for b in delta_bytes[j : j + 16]))
        sp28_s = obj_dir / "rt_sp28_tbl.S"
        sp28_o = obj_dir / "rt_sp28_tbl.obj"
        sp28_s.write_text("\n".join(tbl_lines) + "\n", encoding="utf-8")
        bbe._compile_cached(asm_flags, sp28_s, sp28_o, cache_dir, extra_hash=b"")
        rt_objs.append(sp28_o)
    rip_rel_nt = rip_rel_delta_rva > 0 and nt_size_of_image > 0
    abs_syms: list[tuple[str, int]] = []
    if rip_rel_nt:
        abs_syms.append(("__nt_rva_0", 0))
        if nb_abs_rvas:
            for _nrva in sorted(nb_abs_rvas):
                abs_syms.append((f"__nt_rva_{_nrva:x}", _nrva))
    zw_export_syms: list[str] = []
    if zw_thunks and zw_targets[0] > 0 and zw_targets[1] > 0:
        zw_s = obj_dir / "rt_zw_thunks.S"
        zw_o = obj_dir / "rt_zw_thunks.obj"
        zw_s.write_text(
            _emit_zw_thunks_asm(zw_thunks, zw_targets[0], zw_targets[1], rip_rel_nt_base=rip_rel_nt),
            encoding="utf-8",
        )
        if rip_rel_nt:
            abs_syms.append((f"__nt_rva_{zw_targets[0]:x}", zw_targets[0]))
            abs_syms.append((f"__nt_rva_{zw_targets[1]:x}", zw_targets[1]))
        bbe._compile_cached(asm_flags, zw_s, zw_o, cache_dir, extra_hash=b"")
        rt_objs.append(zw_o)
        zw_export_syms = [f"flex_zw_{rva:x}" for rva, _, _ in zw_thunks]
        print(f"[flex-pe-link] zw_thunks={len(zw_thunks)} (link=0x{zw_targets[0]:x}, svc=0x{zw_targets[1]:x}, est={len(zw_thunks)*10 + 48:,} B, riprel={int(rip_rel_nt)})")
    seh_export_syms: list[str] = []
    if seh_cspec_rva > 0:
        seh_s = obj_dir / "rt_seh_helpers.S"
        seh_o = obj_dir / "rt_seh_helpers.obj"
        seh_s.write_text(
            _emit_seh_helpers_asm(seh_cspec_rva, rip_rel_nt_base=rip_rel_nt),
            encoding="utf-8",
        )
        if rip_rel_nt:
            abs_syms.append((f"__nt_rva_{seh_cspec_rva:x}", seh_cspec_rva))
            for _seh_rva in (0x6C3640, 0x8E8320, 0x8B66F0):
                abs_syms.append((f"__nt_rva_{_seh_rva:x}", _seh_rva))
        bbe._compile_cached(asm_flags, seh_s, seh_o, cache_dir, extra_hash=b"")
        rt_objs.append(seh_o)
        seh_export_syms = list(_SEH_HELPER_EXPORTS)
        print(f"[flex-pe-link] seh_helpers={len(seh_export_syms)} (__C_specific_handler=0x{seh_cspec_rva:x}, riprel={int(rip_rel_nt)})")
    if abs_syms:
        dedup_abs = sorted(set(abs_syms))
        abs_o = _emit_coff_abs_syms_obj(obj_dir / "rt_nt_rvas.obj", dedup_abs)
        rt_objs.append(abs_o)
        print(f"[flex-pe-link] rip-rel-nt-base: delta=0x{rip_rel_delta_rva:x}, abs_syms={len(dedup_abs)}")

    # 2. Optional Blood `--native-x64` IR emit + strip + parallel compile (cached with blob dedup).
    ir_objs: list[pathlib.Path] = []
    kept_ir: list[pathlib.Path] = []
    direct_alias_by_rva: dict[int, str] = {}
    if flex_native_dir is not None:
        blood_exe = north_toolchain.require_tool("blood", north_toolchain.find_blood(), "set $BLOOD or install Blood")
        flex_native_dir = flex_native_dir.resolve()
        eff_manifest = manifest_entries
        if eff_manifest is None and (flex_native_dir / "fear_native_manifest.tsv").is_file():
            eff_manifest = parse_native_manifest(flex_native_dir / "fear_native_manifest.tsv")
        # Route all safe=0 bridges that preserve/read entry RAX, XMM, or custom ABI (e.g. `0x6c3b80` ERMS memset!)
        # through `flex_native_call_x64_sp_mem` so `mem.rax` & 128-bit `mem.xmm0` are forwarded and `rdx`/`xmm0` written back.
        # Reuse CFG+chained `.pdata` proof already computed for `g_flex_sp28_rvas`.
        tiers = _classify_sp_tiers(eff_manifest or [], proven_arg_off, leaf_sp8=leaf_sp8)
        mem_bridge_rvas = tiers["mem_bridge_rvas"]
        sp0_rvas = tiers["sp0_rvas"]
        sp8_rvas = tiers["sp8_rvas"]
        sp0_mem_rvas = tiers["sp0_mem_rvas"]
        sp8_mem_rvas = tiers["sp8_mem_rvas"]
        sp14_mem_rvas = tiers["sp14_mem_rvas"]
        sp14_rvas = tiers["sp14_rvas"]
        if proven_arg_off:
            print(
                f"[flex-pe-link] sp-tiers proven={len(proven_arg_off)} "
                f"sp0={len(sp0_rvas)} sp8={len(sp8_rvas)} sp14={len(sp14_rvas)} "
                f"sp0m={len(sp0_mem_rvas)} sp8m={len(sp8_mem_rvas)} sp14m={len(sp14_mem_rvas)}"
            )
        sp8_digest = (
            "sp0:" + hashlib.sha256(",".join(f"{r:x}" for r in sorted(sp0_rvas)).encode("utf-8")).hexdigest()[:12]
            + ":sp8:" + hashlib.sha256(",".join(f"{r:x}" for r in sorted(sp8_rvas)).encode("utf-8")).hexdigest()[:12]
            + ":sp14:" + hashlib.sha256(",".join(f"{r:x}" for r in sorted(sp14_rvas)).encode("utf-8")).hexdigest()[:12]
            if (sp0_rvas or sp8_rvas or sp14_rvas)
            else "off"
        )
        mbr_digest = (
            "mbr:" + hashlib.sha256(",".join(f"{r:x}" for r in sorted(mem_bridge_rvas)).encode("utf-8")).hexdigest()[:12]
            + ":m0:" + hashlib.sha256(",".join(f"{r:x}" for r in sorted(sp0_mem_rvas)).encode("utf-8")).hexdigest()[:12]
            + ":m8:" + hashlib.sha256(",".join(f"{r:x}" for r in sorted(sp8_mem_rvas)).encode("utf-8")).hexdigest()[:12]
            + ":m14:" + hashlib.sha256(",".join(f"{r:x}" for r in sorted(sp14_mem_rvas)).encode("utf-8")).hexdigest()[:12]
            if mem_bridge_rvas
            else "off"
        )
        local_kf = _scan_local_kframe_targets(flex_native_dir)
        local_kf_sargs = _scan_local_kframe_sargs(flex_native_dir)
        local_kf_ra = _scan_reads_retaddr_keys(flex_native_dir)
        local_kf_s16 = _scan_sargs16_keys(flex_native_dir)
        local_kf_s24 = _scan_sargs24_keys(flex_native_dir)
        local_kf_s32 = _scan_sargs32_keys(flex_native_dir)
        local_kf_no_entry_sp = _scan_no_entry_sp_keys(flex_native_dir)
        if local_kf_ra:
            print(f"[flex-pe-link] reads_retaddr_keys={len(local_kf_ra)} (flex_lkf_enter_ra enabled)")
        if local_kf_s16:
            print(f"[flex-pe-link] sargs16_keys={len(local_kf_s16)} sargs24_keys={len(local_kf_s24)} sargs32_keys={len(local_kf_s32)} no_entry_sp={len(local_kf_no_entry_sp)}")
        dvrt_imm_rvas: frozenset[int] = frozenset()
        if base_ntoskrnl is not None and base_ntoskrnl.is_file():
            _nt_raw = base_ntoskrnl.read_bytes()
            dvrt_imm_rvas = parse_pe_dvrt_imm_rvas(_nt_raw, parse_pe(_nt_raw))
            if dvrt_imm_rvas:
                print(f"[flex-pe-link] dvrt_imm_rvas={len(dvrt_imm_rvas)} (invariant.load enabled)")
        if base_ntoskrnl is not None and base_ntoskrnl.is_file() and eff_manifest:
            exact_lkf = _build_exact_own_lkf(base_ntoskrnl, eff_manifest, local_kf, no_entry_sp_keys=local_kf_no_entry_sp)
            if exact_lkf:
                print(
                    f"[flex-pe-link] exact_own_lkf={len(exact_lkf)} "
                    f"(avg={sum(exact_lkf.values())/len(exact_lkf):.1f} B vs old {len(local_kf)} avg={sum(local_kf.values())/max(1,len(local_kf)):.1f} B)"
                )
                s16_added = _ensure_sargs16_in_local_kf(flex_native_dir, exact_lkf, local_kf_s16)
                if s16_added:
                    print(f"[flex-pe-link] sargs16_lkf_promoted={s16_added} (direct_enter bucket 0)")
                exact_lkf, bsp_n, bsp_b, bsp_keys = _raise_lkf_body_sp_depth(flex_native_dir, exact_lkf)
                if bsp_n:
                    print(
                        f"[flex-pe-link] body_sp_raised={bsp_n} fns (+{bsp_b:,} B): "
                        + ", ".join(f"{k}={exact_lkf[k]}" for k in sorted(bsp_keys))
                    )
                exact_lkf, sh_n, sh_b = _shrink_lkf_dead_shadow(
                    flex_native_dir, exact_lkf, local_kf_ra, local_kf_sargs, local_kf_s16,
                    protected_keys=bsp_keys,
                    sp0_bridge_rvas=frozenset(sp0_rvas | sp0_mem_rvas),
                )
                if sh_n:
                    print(
                        f"[flex-pe-link] dead_shadow_shrink: shrunk={sh_n}/{len(exact_lkf)} "
                        f"saved={sh_b:,} B (avg_saved={sh_b/sh_n:.1f} B, new_avg={sum(exact_lkf.values())/len(exact_lkf):.1f} B)"
                    )
                local_kf = exact_lkf
        if local_kf_s16:
            s16_added = _ensure_sargs16_in_local_kf(flex_native_dir, local_kf, local_kf_s16)
            if s16_added:
                print(f"[flex-pe-link] sargs16_lkf_promoted={s16_added} (direct_enter bucket 0)")
        local_kf_slack: dict[str, int] = {}
        if local_kf:
            slack_targets = set(local_kf.keys()) - local_kf_s16
            local_kf_slack = _scan_local_kframe_home_slack(flex_native_dir, slack_targets, local_kf_sargs)
            h16 = sum(1 for v in local_kf_slack.values() if v == 16)
            h32 = sum(1 for v in local_kf_slack.values() if v == 32)
            h48 = sum(1 for v in local_kf_slack.values() if v == 48)
            h64 = sum(1 for v in local_kf_slack.values() if v == 64)
            h80 = sum(1 for v in local_kf_slack.values() if v == 80)
            print(f"[flex-pe-link] local_kf_slack: 16B={h16} 32B={h32} 48B={h48} s2_64B={h64} s_80B={h80}")
        no_xmm_rvas = _scan_direct_enter_no_xmm_rvas(flex_native_dir)
        xmm_livein_writers = _scan_xmm_livein_writers(flex_native_dir)
        print(f"[flex-pe-link] xmm_livein_writers={len(xmm_livein_writers)} (rest use scalar mem2reg slots)")
        lkf_digest = (
            "lkf:" + hashlib.sha256(json.dumps([sorted(local_kf.items()), sorted(local_kf_sargs), sorted(local_kf_slack.items()), sorted(local_kf_ra), sorted(local_kf_s16), sorted(local_kf_s24), sorted(local_kf_s32), sorted(local_kf_no_entry_sp)]).encode("utf-8")).hexdigest()[:12]
            if local_kf
            else "off"
        )
        direct_targets = _scan_direct_enter_targets(flex_native_dir, local_kf, local_kf_s16)
        de_digest = (
            "de:" + hashlib.sha256(json.dumps([sorted(direct_targets.items()), sorted(no_xmm_rvas)]).encode("utf-8")).hexdigest()[:12]
            if direct_targets
            else "off"
        )
        src_hash = bbe._hash_flex_kernel_dir(flex_native_dir, blood_exe, workers)
        ir_raw_root = cache_dir / "native_ir_raw"
        ir_pe_root = cache_dir / "native_ir_pe"
        ir_raw_root.mkdir(parents=True, exist_ok=True)
        ir_pe_root.mkdir(parents=True, exist_ok=True)
        raw_cache = ir_raw_root / src_hash
        seh_h = hashlib.sha256(inspect.getsource(_lower_seh_except1_ir).encode("utf-8")).hexdigest()[:12]
        pe_key = hashlib.sha256(
            f"{NATIVE_IR_POSTPASS_VERSION}|{src_hash}|{TARGET_TRIPLE}|strip={int(strip_fn_names)}|inl={int(inline_ops)}|sp8={sp8_digest}|{mbr_digest}|{de_digest}|{lkf_digest}|xlw={len(xmm_livein_writers)}|dvrt={len(dvrt_imm_rvas)}|seh={seh_h}".encode("utf-8")
        ).hexdigest()
        pe_cache = ir_pe_root / pe_key
        manifest_path = pe_cache / "manifest.json"

        kept_hashes: dict[pathlib.Path, bytes] = {}
        caller_sp_thunks: list[str] = []
        loaded = None if no_ir_cache else bbe._load_ir_cache_manifest(manifest_path, pe_cache, NATIVE_IR_POSTPASS_VERSION)
        if loaded is not None:
            man_data = json.loads(manifest_path.read_text(encoding="utf-8"))
            for aname in man_data.get("direct_aliases", []):
                direct_alias_by_rva[int(aname.split("_")[3], 16)] = aname
            caller_sp_thunks = list(man_data.get("caller_sp_thunks", []))
        if loaded is not None:
            kept_ir, kept_hashes, _ = loaded
            print(f"[flex-pe-link] native Blood IR cache HIT ({pe_key[:12]}, {len(kept_ir)} shards, caller_sp_thunks={len(caller_sp_thunks)})")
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
            if inline_ops or direct_targets:
                de_seen: dict[str, set[str]] = {}
                for ll in ll_files:
                    if "-shard_" in ll.name:
                        txt_scan = ll.read_text(encoding="utf-8", errors="ignore")
                        if inline_ops and mem_init_spec is None and "Mem.kernel_init$" in txt_scan:
                            mem_init_spec = _extract_mem_kernel_init_spec(txt_scan)
                        if direct_targets and "@blood$fear_out_fear_out.f_" in txt_scan:
                            for dm in _DIRECT_FN_DEF_RE.finditer(txt_scan):
                                sn = dm.group(2)
                                if sn in direct_targets or (len(sn) == 46 and any(k.startswith(sn) for k in direct_targets)):
                                    de_seen.setdefault(sn, set()).add(dm.group(1))
                if direct_targets:
                    dup_sns = {sn for sn, syms in de_seen.items() if len(syms) > 1}
                    if dup_sns:
                        drop_keys = [k for k in direct_targets if k in dup_sns or (len(k) > 46 and k[:46] in dup_sns)]
                        for k in drop_keys:
                            del direct_targets[k]
                        print(f"  direct_enter skipped {len(drop_keys)} ambiguous symbol(s): {drop_keys[:5]}")
            compact_sp_rvas = sp0_rvas | sp8_rvas | sp14_rvas | sp0_mem_rvas | sp8_mem_rvas | sp14_mem_rvas
            sp_bridge_syms = _scan_sp_bridge_syms(ll_files, mem_bridge_rvas, compact_sp_rvas) if (local_kf and native_rt_s.is_file()) else {}
            dispatch_rax_syms = _scan_dispatch_rax_syms(ll_files) if (local_kf and native_rt_s.is_file()) else frozenset()
            if sp_bridge_syms or dispatch_rax_syms:
                print(f"  caller-sp candidate bridges: {len(sp_bridge_syms)} (non-compact sp/sp_mem), dispatch_rax={len(dispatch_rax_syms)}")
            pe_tmp = ir_pe_root / f".{pe_key}.{os.getpid()}.{threading.get_ident()}.tmp"
            if pe_tmp.exists():
                shutil.rmtree(pe_tmp)
            pe_tmp.mkdir(parents=True, exist_ok=True)
            strip_ctx = {
                "dst_dir": pe_tmp,
                "kw": {
                    "strip_fn_names": strip_fn_names,
                    "inline_ops": inline_ops,
                    "mem_init_spec": mem_init_spec,
                    "sp8_rvas": sp8_rvas,
                    "sp14_rvas": sp14_rvas,
                    "sp0_rvas": sp0_rvas,
                    "direct_targets": direct_targets,
                    "local_kf": local_kf,
                    "local_kf_sargs": local_kf_sargs,
                    "local_kf_slack": local_kf_slack,
                    "local_kf_ra": local_kf_ra,
                    "local_kf_s16": local_kf_s16,
                    "local_kf_s24": local_kf_s24,
                    "local_kf_s32": local_kf_s32,
                    "no_xmm_rvas": no_xmm_rvas,
                    "mem_bridge_rvas": mem_bridge_rvas,
                    "sp8_mem_rvas": sp8_mem_rvas,
                    "sp0_mem_rvas": sp0_mem_rvas,
                    "sp14_mem_rvas": sp14_mem_rvas,
                    "xmm_livein_writers": xmm_livein_writers,
                    "dvrt_imm_rvas": dvrt_imm_rvas,
                    "sp_bridge_syms": sp_bridge_syms,
                    "dispatch_rax_syms": dispatch_rax_syms,
                },
            }
            with ProcessPoolExecutor(
                max_workers=min(workers, max(1, len(ll_files))),
                initializer=_init_strip_worker,
                initargs=(strip_ctx,),
            ) as pool:
                post_res = list(pool.map(_process_native_ll_worker, ll_files))

            man_ents: list[dict[str, object]] = []
            tl_tot = 0
            all_de_aliases: list[str] = []
            all_sp_thunks: set[str] = set()
            for status, out_name, out_sz, tl_c, sha_hex, de_aliases, sp_thunks in post_res:
                tl_tot += tl_c
                if de_aliases:
                    all_de_aliases.extend(de_aliases)
                    for aname in de_aliases:
                        direct_alias_by_rva[int(aname.split("_")[3], 16)] = aname
                if sp_thunks:
                    all_sp_thunks.update(sp_thunks)
                if status != "skip":
                    assert out_name is not None
                    bbe._dedup_cache_file(pe_tmp / out_name, sha_hex, cache_dir)
                    man_ents.append({"name": out_name, "size": out_sz, "sha256": sha_hex})
            caller_sp_thunks = sorted(all_sp_thunks)
            (pe_tmp / "manifest.json").write_text(
                json.dumps({
                    "version": NATIVE_IR_POSTPASS_VERSION,
                    "src_hash": src_hash,
                    "tl_stripped": tl_tot,
                    "kept_files": man_ents,
                    "direct_aliases": sorted(set(all_de_aliases)),
                    "caller_sp_thunks": caller_sp_thunks,
                }),
                encoding="utf-8",
            )
            pub_pe = bbe._publish_dir_atomic(pe_tmp, pe_cache, "manifest.json")
            for it in man_ents:
                p = pub_pe / str(it["name"])
                kept_ir.append(p)
                kept_hashes[p] = bytes.fromhex(str(it["sha256"]))
            print(
                f"  parallel strip done in {(time.perf_counter() - t_p)*1000:.0f} ms "
                f"({len(kept_ir)} shards, tl_stripped={tl_tot}, direct_enter={len(direct_alias_by_rva)}, caller_sp_thunks={len(caller_sp_thunks)})"
            )
        if caller_sp_thunks:
            csp_s = obj_dir / "rt_caller_sp_thunks.S"
            csp_o = obj_dir / "rt_caller_sp_thunks.obj"
            csp_s.write_text(_emit_caller_sp_thunks_asm(caller_sp_thunks), encoding="utf-8")
            bbe._compile_cached(asm_flags, csp_s, csp_o, cache_dir, extra_hash=b"")
            rt_objs.append(csp_o)
            print(f"[flex-pe-link] caller_sp_thunks={len(caller_sp_thunks)} (est={len(caller_sp_thunks)*10:,} B)")

    # Compute mapped export list early so 2-stage whole-kernel outlining can internalize dead roots/wrappers.
    mapped_exports: list[str] = []
    for sym in export_syms:
        if direct_alias_by_rva and sym.startswith("flex_nb_"):
            try:
                rva_v = int(sym[8:], 16)
            except ValueError:
                rva_v = -1
            de_sym = direct_alias_by_rva.get(rva_v)
            mapped_exports.append(de_sym if de_sym is not None else sym)
        else:
            mapped_exports.append(sym)
    uniq_exports = sorted(set(mapped_exports))

    if flex_native_dir is not None:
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
        if outline_super_shards > 0 and kept_ir:
            llvm_link_exe = shutil.which("llvm-link") or "/opt/homebrew/opt/llvm/bin/llvm-link"
            opt_exe = shutil.which("opt") or "/opt/homebrew/opt/llvm/bin/opt"
            whole_kernel_mode = outline_super_shards == 1
            n_stage1 = max(1, min(8 if whole_kernel_mode else outline_super_shards, len(kept_ir)))
            # Balanced greedy packing by IR byte size so stage-1 super-shards optimize in parallel evenly.
            bins: list[list[pathlib.Path]] = [[] for _ in range(n_stage1)]
            bin_sz = [0] * n_stage1
            for ll in sorted(kept_ir, key=lambda p: p.stat().st_size, reverse=True):
                bi = min(range(n_stage1), key=lambda k: bin_sz[k])
                bins[bi].append(ll)
                bin_sz[bi] += ll.stat().st_size
            sup_cflags = [
                str(clang_exe), f"--target={TARGET_TRIPLE}",
                "-ffreestanding", "-fno-stack-protector", "-mno-red-zone",
                "-march=x86-64", "-mno-avx", *([] if enable_sse2 else ["-mno-sse", "-mno-sse2"]),
                "-fno-vectorize", "-fno-slp-vectorize",
                f"-O{flex_opt}",
                *(["-mllvm", "-inlinehint-threshold=0", "-mllvm", "-inline-threshold=0"] if flex_opt == "z" else []),
                "-mllvm", "-x86-pad-for-align=false",
                "-mllvm", "-disable-tail-duplicate",
                "-mllvm", "-tail-merge-size=2",
                "-mllvm", "-tail-merge-threshold=1000",
                "-mllvm", "-tail-dup-placement-threshold=0",
                "-mllvm", "-phi-node-folding-threshold=1",
                "-mllvm", "-x86-cmov-converter=false",
                "-mllvm", "-enable-gvn-sink",
                *(["-mllvm", "-disable-machine-licm", "-mllvm", "-disable-lsr"] if flex_opt == "z" else []),
                "-ffunction-sections", "-fdata-sections",
                "-funwind-tables",
                "-Wno-override-module", "-c",
            ]
            sup_dir = obj_dir / f"sup_{outline_super_shards}"
            sup_dir.mkdir(parents=True, exist_ok=True)
            t_cc = time.perf_counter()
            sup_cache_hit = False

            def _opt_stage1(idx_and_lls: tuple[int, list[pathlib.Path]]) -> tuple[pathlib.Path, int]:
                idx, group = idx_and_lls
                bc_raw = sup_dir / f"s{idx}.bc"
                bc_opt = sup_dir / f"s{idx}_opt.bc"
                cleaned: list[str] = []
                tmp_lls: list[pathlib.Path] = []
                n_lkf_del = 0
                for llp in group:
                    src_txt: str | None = None
                    mod_txt: str | None = None
                    if rip_rel_nt:
                        src_txt = llp.read_text(encoding="utf-8")
                        rw_txt, n_rw = _rewrite_img_va_to_rip_rel(src_txt, nt_size_of_image)
                        if n_rw > 0:
                            mod_txt = rw_txt
                    if lkf_preserves_arg0:
                        base_txt = mod_txt if mod_txt is not None else (src_txt if src_txt is not None else llp.read_text(encoding="utf-8"))
                        el_txt, n_el = _eliminate_dead_lkf_sp_pairs(base_txt, lkf_preserves_arg0)
                        if n_el > 0:
                            mod_txt = el_txt
                            n_lkf_del += n_el
                    if seh_invoked_syms:
                        base_txt = mod_txt if mod_txt is not None else (src_txt if src_txt is not None else llp.read_text(encoding="utf-8"))
                        wk_txt, n_wk = _mark_seh_invoked_weak(base_txt, seh_invoked_syms)
                        if n_wk > 0:
                            mod_txt = wk_txt
                    if mod_txt is not None:
                        tll = sup_dir / f"rr_{idx}_{llp.name}"
                        tll.write_text(mod_txt, encoding="utf-8")
                        cleaned.append(str(tll))
                        tmp_lls.append(tll)
                        continue
                    cleaned.append(str(llp))
                bbe.run([llvm_link_exe, *cleaned, "-o", str(bc_raw)])
                for tll in tmp_lls:
                    tll.unlink(missing_ok=True)
                bbe.run([
                    opt_exe,
                    *(["-inlinehint-threshold=0", "-inline-threshold=0"] if flex_opt == "z" else []),
                    f"-passes=default<O{flex_opt}>,mergefunc,dce",
                    str(bc_raw), "-o", str(bc_opt),
                ])
                bc_raw.unlink(missing_ok=True)
                return bc_opt, n_lkf_del

            lkf_preserves_arg0: frozenset[str] = frozenset()
            seh_invoked_syms: frozenset[str] = frozenset()
            de_renames: dict[str, str] = {}

            if whole_kernel_mode:
                api_set: set[str] = {
                    s for s in (set(REQUIRED_RT_EXPORTS) | set(uniq_exports))
                    if not s.startswith(("nb_fast_", "flex_zw_", "flex_seh_"))
                    and s != "flex_c_specific_handler_tramp"
                }
                _inv_found: set[str] = set()
                for _lp in kept_ir:
                    if "-shard_" in _lp.name:
                        _txt_i = _lp.read_text(encoding="utf-8", errors="ignore")
                        if "invoke " in _txt_i:
                            _inv_found.update(_find_seh_invoked_syms(_txt_i))
                seh_invoked_syms = frozenset(_inv_found)
                api_set.update(seh_invoked_syms)
                api_file = sup_dir / "exports.txt"
                api_syms = sorted(api_set)
                api_file.write_text("\n".join(api_syms) + "\n", encoding="utf-8")
                full_bc = sup_dir / "full.bc"
                full_ll = sup_dir / "full.ll"
                full_dm_ll = sup_dir / "full_dm.ll"
                full_opt_bc = sup_dir / "full_opt.bc"
                full_s = sup_dir / "full.s"
                full_ol_s = sup_dir / "full_ol.s"
                full_obj = sup_dir / "full.obj"
                llvm_dis_exe = shutil.which("llvm-dis") or "/opt/homebrew/opt/llvm/bin/llvm-dis"
                _iro_str = "" if skip_iroutliner else "iroutliner,iroutliner,iroutliner,iroutliner,iroutliner,"
                sup_opt_passes = (
                    f"internalize,globaldce,default<O{flex_opt}>,"
                    "function(consthoist,gvn-hoist,gvn-sink,dse,instcombine<no-verify-fixpoint>,simplifycfg),"
                    "mergefunc,globaldce,function(adce),mergefunc,globaldce,"
                    f"{_iro_str}"
                    "mergefunc,globaldce"
                )
                nb_fast_rmap = _load_nb_fast_redirect_map(fast_dir)
                nb_sysv_set = nb_sysv_syms or set()
                nb_fast_dig = hashlib.sha256(json.dumps([sorted(nb_fast_rmap.items()), sorted(nb_sysv_set)]).encode("utf-8")).hexdigest()[:12] if (nb_fast_rmap or nb_sysv_set) else "off"
                sh_key = hashlib.sha256()
                sh_base = hashlib.sha256()
                sh_base.update(
                    f"{SUP_OBJ_CACHE_VERSION}|{flex_opt}|{sup_opt_passes}|rr={int(rip_rel_nt)}:{nt_size_of_image}|rc={int(regcall_internal)}|".encode("utf-8")
                )
                sh_key.update(
                    f"{SUP_OBJ_CACHE_VERSION}|{flex_opt}|{sup_opt_passes}|rr={int(rip_rel_nt)}:{nt_size_of_image}|rc={int(regcall_internal)}|nbf={nb_fast_dig}|".encode("utf-8")
                )
                sh_key.update("|".join(sup_cflags).encode("utf-8"))
                sh_key.update(b"\0TOOLS\0")
                for _tp in (llvm_link_exe, opt_exe, llvm_dis_exe, str(clang_exe)):
                    _pp = pathlib.Path(_tp)
                    if _pp.is_file():
                        _st = _pp.stat()
                        sh_key.update(f"{_tp}:{_st.st_size}:{_st.st_mtime_ns}|".encode("utf-8"))
                    else:
                        sh_key.update(f"{_tp}:missing|".encode("utf-8"))
                sh_key.update(b"\0CODE\0")
                sh_key.update(inspect.getsource(_eliminate_dead_mem_and_args).encode("utf-8"))
                sh_key.update(inspect.getsource(_hoist_sargs_from_lkf_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_promote_lkf_slots_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_emit_fear_vec_swar_helper).encode("utf-8"))
                sh_key.update(inspect.getsource(_emit_fear_vec_sse2_helper).encode("utf-8"))
                sh_key.update(inspect.getsource(_specialize_fear_vec_sse2_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_specialize_fear_vec_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_downgrade_de_mem_modes_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_strip_private_frame_volatile_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_dedup_chunk_slice_allocas_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_ensure_eh_asynch_flag_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_mark_gs_base_readonly_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_mark_bugcheck_noreturn_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_lower_seh_except1_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_redirect_internal_nb_fast_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_scrub_zero_p0_calls_ir).encode("utf-8"))
                if regcall_internal:
                    sh_key.update(inspect.getsource(_convert_internal_sysv_to_regcall_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_convert_internal_fastcc_to_sysv).encode("utf-8"))
                sh_key.update(inspect.getsource(_find_lkf_preserves_arg0).encode("utf-8"))
                sh_key.update(inspect.getsource(_find_lkf_preserves_arg0_any).encode("utf-8"))
                sh_key.update(inspect.getsource(_scrub_sp0_caller_sp_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_elide_lkf_enter_reload_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_elide_unobserved_lkf_orig_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_eliminate_dead_lkf_sp_pairs).encode("utf-8"))
                sh_key.update(inspect.getsource(_find_seh_invoked_syms).encode("utf-8"))
                sh_key.update(inspect.getsource(_mark_seh_invoked_weak).encode("utf-8"))
                sh_key.update(inspect.getsource(_rewrite_seh_handler_asm).encode("utf-8"))
                sh_key.update(inspect.getsource(_rewrite_img_va_to_rip_rel).encode("utf-8"))
                sh_key.update(inspect.getsource(_outline_seh_safe_asm).encode("utf-8"))
                sh_key.update(f"sse2={int(enable_sse2)}|".encode("utf-8"))
                sh_key.update(inspect.getsource(_scrub_dead_retaddr_stores_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_drop_dead_arg0_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_strip_non_seh_volatile_for_isel_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_elide_all_dead_sp0_stores_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_scrub_zero_p0_calls_fixpoint_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_ensure_minsize_all_ir).encode("utf-8"))
                sh_key.update(inspect.getsource(_strip_leaf_seh_asm).encode("utf-8"))
                sh_key.update(inspect.getsource(_peephole_pre_ol_asm).encode("utf-8"))
                sh_key.update(inspect.getsource(_peephole_bb_const_and_base_asm).encode("utf-8"))
                sh_key.update(inspect.getsource(_outline_helper_pool_prefixes).encode("utf-8"))
                sh_key.update(inspect.getsource(_suffix_fold_helpers).encode("utf-8"))
                sh_key.update(inspect.getsource(_peephole_push_pop_imm8_asm).encode("utf-8"))
                sh_key.update(inspect.getsource(_strip_text_align_asm).encode("utf-8"))
                sh_key.update(inspect.getsource(_force_coff_text_align1).encode("utf-8"))
                sh_key.update(b"\0API\0")
                for _asym in api_syms:
                    sh_key.update(_asym.encode("utf-8") + b"\n")
                sh_key.update(b"\0SHARDS\0")
                for _lp in sorted(kept_ir, key=lambda p: p.name):
                    _dig = kept_hashes.get(_lp)
                    if _dig is None:
                        _dig = hashlib.sha256(_lp.read_bytes()).digest()
                    sh_key.update(_lp.name.encode("utf-8") + b":" + _dig + b"\n")
                    sh_base.update(_lp.name.encode("utf-8") + b":" + _dig + b"\n")
                sup_key = sh_key.hexdigest()
                sup_base_key = sh_base.hexdigest()
                sup_cache_root = cache_dir / "sup_obj_cache"
                sup_cache_dir = sup_cache_root / sup_key
                sup_reuse_ptr = sup_cache_root / "_reuse" / f"{sup_base_key}.json"
                sup_meta_path = sup_cache_dir / "meta.json"
                sup_cached_obj = sup_cache_dir / "full.obj"
                if (
                    reuse_sup_obj
                    and not (sup_cached_obj.is_file() and sup_meta_path.is_file())
                    and sup_reuse_ptr.is_file()
                ):
                    try:
                        _rptr = json.loads(sup_reuse_ptr.read_text(encoding="utf-8"))
                        _rdir = sup_cache_root / str(_rptr.get("sup_key", ""))
                        _robj = _rdir / "full.obj"
                        _rmeta = _rdir / "meta.json"
                        if _robj.is_file() and _rmeta.is_file():
                            _old_syms = set(_rptr.get("nb_fast_syms") or [])
                            _new_syms = set(nb_fast_rmap.keys())
                            if _old_syms.issubset(_new_syms):
                                sup_cache_dir = _rdir
                                sup_cached_obj = _robj
                                sup_meta_path = _rmeta
                                print(
                                    f"  sup_1 --reuse-sup-obj matched {sup_base_key[:12]} -> "
                                    f"{_rdir.name[:12]} (nbf_old={len(_old_syms)}, nbf_new={len(_new_syms)})"
                                )
                    except (OSError, ValueError):
                        pass
                if (
                    not no_ir_cache
                    and os.environ.get("PN_KEEP_IR") != "1"
                    and sup_cached_obj.is_file()
                    and sup_meta_path.is_file()
                ):
                    if full_obj.exists():
                        full_obj.unlink()
                    try:
                        os.link(sup_cached_obj, full_obj)
                    except OSError:
                        shutil.copy2(sup_cached_obj, full_obj)
                    sup_meta = json.loads(sup_meta_path.read_text(encoding="utf-8"))
                    de_renames = dict(sup_meta.get("de_renames") or {})
                    sup_cache_hit = True
                    print(
                        f"  sup_1 whole-kernel obj cache HIT ({sup_key[:12]}): "
                        f"scrubbed_args={sup_meta.get('n_da', 0):,} dead_mem_stores={sup_meta.get('n_ds', 0):,} "
                        f"de_nm={sup_meta.get('n_de_nm', 0)} de_ns={sup_meta.get('n_de_ns', 0)} de_nr={sup_meta.get('n_de_nr', 0)} "
                        f"ol_helpers={sup_meta.get('ol_helpers', 0)} est_saved={sup_meta.get('ol_saved', 0):,} B"
                    )
                else:
                    lkf_good: set[str] = set()
                    lkf_bad: set[str] = set()
                    for _lp in kept_ir:
                        if "-shard_" in _lp.name:
                            _g, _b = _find_lkf_preserves_arg0(_lp.read_text(encoding="utf-8", errors="ignore"))
                            lkf_good.update(_g)
                            lkf_bad.update(_b)
                    lkf_preserves_arg0 = frozenset(lkf_good - lkf_bad)
                    _ms_syms: set[str] = set()
                    for _lp in kept_ir:
                        if "-shard_" in _lp.name:
                            _txt_ms = _lp.read_text(encoding="utf-8", errors="ignore")
                            if "f_sub_1406c3a40$" in _txt_ms and "@flex_memset_6c3a40(" in _txt_ms:
                                for _mm in _LKF_FN_DEF_RE.finditer(_txt_ms):
                                    if "f_sub_1406c3a40$" in _mm.group(2) and "@flex_memset_6c3a40(" in _mm.group(3):
                                        if len(_mm.group(3).splitlines()) <= 4:
                                            _ms_syms.add(_mm.group(2))
                    if _ms_syms:
                        lkf_preserves_arg0 = lkf_preserves_arg0 | _ms_syms
                    if nb_fast_rmap:
                        _nb_syms: set[str] = set()
                        for _lp in kept_ir:
                            if "-shard_" in _lp.name:
                                for _mm in _NB_FAST_FEAR_DEF_RE.finditer(_lp.read_text(encoding="utf-8", errors="ignore")):
                                    _hdr_nb, _fn_nb, _par_nb = _mm.group(1), _mm.group(2), _mm.group(3)
                                    _sp_nb = nb_fast_rmap.get(_fn_nb)
                                    if _sp_nb is None:
                                        continue
                                    if not re.search(r'\bi64\s+@"?blood\$fear_out_fear_out\.f_', _hdr_nb):
                                        continue
                                    _pf_nb = set(re.findall(r"%arg_\d+\b", _par_nb))
                                    if any(f"%arg_{_ai + 1}" not in _pf_nb for _ai in range(len(_sp_nb[2]))):
                                        continue
                                    _sm = _SEH_FN_NAME_RE.search(_hdr_nb)
                                    if _sm is not None:
                                        _nb_syms.add(_sm.group(1).strip('"'))
                        if _nb_syms:
                            lkf_preserves_arg0 = lkf_preserves_arg0 | _nb_syms
                    _t_s1 = time.perf_counter()
                    with ThreadPoolExecutor(max_workers=min(workers, n_stage1)) as pool:
                        s1_res = list(pool.map(_opt_stage1, list(enumerate(bins))))
                    s1_bcs = [p for p, _ in s1_res]
                    n_lkf_sp = sum(c for _, c in s1_res)
                    _dt_s1 = time.perf_counter() - _t_s1
                    print(f"  dead lkf mem->sp pass: callees={len(lkf_preserves_arg0):,} deleted_stores={n_lkf_sp:,}")
                    _t_lk = time.perf_counter()
                    bbe.run([llvm_link_exe, *[str(p) for p in s1_bcs], "-o", str(full_bc)])
                    _dt_lk = time.perf_counter() - _t_lk
                    opt_in = full_bc
                    n_da = 0
                    n_ds = 0
                    _dt_pre = 0.0
                    n_erel_pre = 0
                    if pathlib.Path(llvm_dis_exe).is_file():
                        _t_pre = time.perf_counter()
                        bbe.run([llvm_dis_exe, str(full_bc), "-o", str(full_ll)])
                        dm_txt, n_da, n_ds = _eliminate_dead_mem_and_args(full_ll.read_text(encoding="utf-8"))
                        dm_txt, n_hs_fn, n_hs_ops, n_hs_b = _hoist_sargs_from_lkf_ir(dm_txt)
                        dm_txt, n_lp_fn, n_lp_ops = _promote_lkf_slots_ir(dm_txt, lkf_preserves_arg0)
                        dm_txt, n_erel_pre = _elide_lkf_enter_reload_ir(dm_txt)
                        dm_txt, n_nv_fn, n_nv_ld, n_nv_st = _strip_private_frame_volatile_ir(dm_txt)
                        dm_txt, n_nva_fn, n_nva_ld, n_nva_st = _strip_non_seh_volatile_for_isel_ir(
                            dm_txt, keep_all_loops=False, allow_personality_non_try_bbs=False
                        )
                        n_nv_ld += n_nva_ld
                        n_nv_st += n_nva_st
                        dm_txt, n_sv = _convert_internal_fastcc_to_sysv(dm_txt, api_syms=api_set)
                        dm_txt, n_vw_ops, n_vw_hlp, n_vw_w64 = _specialize_fear_vec_sse2_ir(dm_txt)
                        dm_txt, n_gs_ro = _mark_gs_base_readonly_ir(dm_txt)
                        dm_txt, n_nbf = _redirect_internal_nb_fast_ir(dm_txt, nb_fast_rmap, sysv_syms=nb_sysv_set)
                        dm_txt, n_nbf_sv = _rewrite_nb_fast_calls_to_sysv_ir(dm_txt, nb_sysv_set)
                        dm_txt, n_bc_nr = _mark_bugcheck_noreturn_ir(dm_txt)
                        dm_txt = _ensure_eh_asynch_flag_ir(dm_txt)
                        full_dm_ll.write_text(dm_txt, encoding="utf-8")
                        _dt_pre = time.perf_counter() - _t_pre
                        opt_in = full_dm_ll
                        print(
                            f"  dead-mem/arg pass: scrubbed_args={n_da:,} dead_mem_stores={n_ds:,} "
                            f"sargs_hoist={n_hs_fn:,} fns / {n_hs_ops:,} ops / -{n_hs_b:,} B "
                            f"lkf_promoted={n_lp_fn:,} fns / {n_lp_ops:,} ops "
                            f"vec_sse2={n_vw_ops:,} ops / {n_vw_hlp} hlp / {n_vw_w64} win64 "
                            f"priv_nv={n_nv_fn:,} fns / {n_nv_ld:,} ld / {n_nv_st:,} st gs_ro={n_gs_ro} bc_nr={n_bc_nr} nbf_rw={n_nbf} nbf_sv={n_nbf_sv} sysv_rw={n_sv:,}"
                        )
                    _t_opt = time.perf_counter()
                    bbe.run([
                        opt_exe,
                        f"-internalize-public-api-file={api_file}",
                        "-inlinehint-threshold=0",
                        "-inline-threshold=0",
                        "-enable-linkonceodr-ir-outlining",
                        "-mergefunc-use-aliases",
                        "-consthoist-min-num-to-rebase=2",
                        f"-passes={sup_opt_passes}",
                        str(opt_in), "-o", str(full_opt_bc),
                    ])
                    _dt_opt = time.perf_counter() - _t_opt
                    opt_cg_in = full_opt_bc
                    _dt_post = 0.0
                    if pathlib.Path(llvm_dis_exe).is_file():
                        _t_post = time.perf_counter()
                        full_opt_ll = sup_dir / "full_opt.ll"
                        bbe.run([llvm_dis_exe, str(full_opt_bc), "-o", str(full_opt_ll)])
                        ol_ir_txt, n_ol_sv = _convert_internal_fastcc_to_sysv(
                            full_opt_ll.read_text(encoding="utf-8"),
                            api_syms=api_set,
                            include_outlined=True,
                        )
                        ol_ir_txt, de_renames, n_de_nm, n_de_ns, n_de_nr = _downgrade_de_mem_modes_ir(ol_ir_txt)
                        ol_ir_txt, n_erel = _elide_lkf_enter_reload_ir(ol_ir_txt)
                        n_erel += n_erel_pre
                        ol_ir_txt, n_nv2_fn, n_nv2_ld, n_nv2_st = _strip_private_frame_volatile_ir(ol_ir_txt)
                        ol_ir_txt, n_sp0_c, n_sp0_ld = _scrub_sp0_caller_sp_ir(ol_ir_txt)
                        _pre_lkf_ok = set(lkf_preserves_arg0) | _find_lkf_preserves_arg0_any(ol_ir_txt)
                        for _mm_ck in _LKF_ANY_FN_DEF_RE.finditer(ol_ir_txt):
                            _nm_ck, _bd_ck = _mm_ck.group(2), _mm_ck.group(3)
                            if "f_sub_1406a9380$" in _nm_ck and ("53bab0" in _bd_ck) and "store " not in _bd_ck and len(_bd_ck.splitlines()) <= 35:
                                _pre_lkf_ok.add(_nm_ck)
                                _pre_lkf_ok.add(_nm_ck.strip('"'))
                        ol_ir_txt, n_uorig_fn, n_uorig_op = _elide_all_dead_sp0_stores_ir(ol_ir_txt, _pre_lkf_ok)
                        ol_ir_txt, n_pre_sp = _eliminate_dead_lkf_sp_pairs(ol_ir_txt, _pre_lkf_ok, allow_empty=True)
                        _post_lkf_ok = set(lkf_preserves_arg0) | _find_lkf_preserves_arg0_any(ol_ir_txt)
                        for _mm_ck in _LKF_ANY_FN_DEF_RE.finditer(ol_ir_txt):
                            _nm_ck, _bd_ck = _mm_ck.group(2), _mm_ck.group(3)
                            if "f_sub_1406a9380$" in _nm_ck and ("53bab0" in _bd_ck) and "store " not in _bd_ck and len(_bd_ck.splitlines()) <= 35:
                                _post_lkf_ok.add(_nm_ck)
                                _post_lkf_ok.add(_nm_ck.strip('"'))
                        ol_ir_txt, n_post_sp = _eliminate_dead_lkf_sp_pairs(ol_ir_txt, _post_lkf_ok, allow_empty=True)
                        n_post_sp += n_pre_sp
                        ol_ir_txt, n_ra_fn, n_ra_st = _scrub_dead_retaddr_stores_ir(
                            ol_ir_txt,
                            lkf_no_ra_names=_post_lkf_ok,
                            reads_retaddr_keys=local_kf_ra,
                        )
                        ol_ir_txt, n_zp_def, n_zp_call = _scrub_zero_p0_calls_fixpoint_ir(ol_ir_txt)
                        ol_ir_txt, n_da0_fn, n_da0_c, n_da0_lkf = _drop_dead_arg0_ir(
                            ol_ir_txt,
                            api_syms=api_set,
                        )
                        ol_ir_txt, n_lp2_fn, n_lp2_ops = _promote_lkf_slots_ir(ol_ir_txt, _post_lkf_ok)
                        ol_ir_txt, n_lkfs_fn, n_lkfs_b = _shrink_post_opt_lkf_allocas_ir(ol_ir_txt)
                        ol_ir_txt, n_cs_fn, n_cs_rm = _dedup_chunk_slice_allocas_ir(ol_ir_txt)
                        n_rc_d = n_rc_c = 0
                        if regcall_internal:
                            ol_ir_txt, n_rc_d, n_rc_c = _convert_internal_sysv_to_regcall_ir(ol_ir_txt)
                        ol_ir_txt, n_nv3_fn, n_nv3_ld, n_nv3_st = _strip_non_seh_volatile_for_isel_ir(
                            ol_ir_txt, keep_all_loops=False, allow_personality_non_try_bbs=True
                        )
                        ol_ir_txt, n_zc_h, n_zc_s, n_zc_st = _coalesce_zero_stores_ir(ol_ir_txt)
                        ol_ir_txt, n_nbf_sv2 = _rewrite_nb_fast_calls_to_sysv_ir(ol_ir_txt, nb_sysv_set)
                        ol_ir_txt, n_sd_fn, n_sd_mg = _dedup_identical_seh_catchpads_ir(ol_ir_txt)
                        ol_ir_txt = _ensure_minsize_all_ir(ol_ir_txt)
                        _p4b_ir_text = ol_ir_txt
                        if n_ol_sv or de_renames or n_nv2_ld or n_nv2_st or n_nv3_ld or n_nv3_st or n_sp0_c or n_sp0_ld or n_zp_call or n_erel or n_uorig_op or n_post_sp or n_ra_st or n_da0_fn or n_lp2_fn or n_lkfs_b or n_cs_rm or n_rc_d or n_rc_c or n_zc_s or n_nbf_sv2 or n_sd_mg:
                            full_opt_ll.write_text(ol_ir_txt, encoding="utf-8")
                            full_opt2_bc = sup_dir / "full_opt2.bc"
                            bbe.run([
                                opt_exe,
                                "-inlinehint-threshold=0",
                                "-inline-threshold=0",
                                "-mergefunc-use-aliases",
                                "-consthoist-min-num-to-rebase=2",
                                "-passes=function(sroa,early-cse,dse,instcombine<no-verify-fixpoint>,simplifycfg,consthoist,gvn-hoist,gvn-sink,adce),mergefunc,globaldce",
                                str(full_opt_ll),
                                "-o", str(full_opt2_bc),
                            ])
                            opt_cg_in = full_opt2_bc
                            if n_da0_fn:
                                print(f"  drop-dead-arg0 pass: fns={n_da0_fn:,} calls={n_da0_c:,} lkf_ops={n_da0_lkf:,}")
                            if n_lp2_fn:
                                print(f"  post-opt lkf_promoted: fns={n_lp2_fn:,} ops={n_lp2_ops:,}")
                            if n_nv3_ld or n_nv3_st:
                                print(f"  post-opt isel nonvol pass: fns={n_nv3_fn:,} ld={n_nv3_ld:,} st={n_nv3_st:,}")
                            if n_sd_mg:
                                print(f"  seh catchpad dedup pass: fns={n_sd_fn:,} merged={n_sd_mg:,}")
                            if n_cs_rm:
                                print(f"  chunk-slice alloca dedup: fns={n_cs_fn} removed={n_cs_rm} (-{n_cs_rm * 16:,} B stack)")
                            if n_zc_s:
                                print(f"  zero-store coalesce pass: helpers={n_zc_h} sites={n_zc_s:,} stores={n_zc_st:,}")
                            if n_ol_sv:
                                print(f"  outlined->sysvcc pass: rewrote {n_ol_sv:,} defs/calls")
                            if de_renames:
                                print(f"  de mem-mode pass: no_mem={n_de_nm:,} sp_only={n_de_ns:,} low32={n_de_nr:,}")
                            if n_nv2_ld or n_nv2_st:
                                print(f"  post-opt priv_nv pass: fns={n_nv2_fn:,} ld={n_nv2_ld:,} st={n_nv2_st:,}")
                            if n_sp0_c or n_sp0_ld:
                                print(f"  sp0 scrub pass: calls={n_sp0_c:,} dead_loads={n_sp0_ld:,}")
                            if n_zp_call:
                                print(f"  zero-p0 pass: defs={n_zp_def:,} scrubbed_calls={n_zp_call:,}")
                            if n_erel:
                                print(f"  lkf_enter reload pass: elided={n_erel:,}")
                            if n_uorig_op:
                                print(f"  bthnk-only lkf_orig pass: fns={n_uorig_fn:,} ops={n_uorig_op:,}")
                            if n_post_sp:
                                print(f"  post-opt dead lkf sp pass: deleted_stores={n_post_sp:,}")
                            if n_ra_st:
                                print(f"  dead retaddr store pass: fns={n_ra_fn:,} deleted_stores={n_ra_st:,}")
                            if n_lkfs_b:
                                print(f"  post-opt lkf alloca shrink: fns={n_lkfs_fn:,} saved={n_lkfs_b:,} B")
                            if n_rc_d or n_rc_c:
                                print(f"  regcall pass: defs={n_rc_d:,} calls={n_rc_c:,}")
                        _dt_post = time.perf_counter() - _t_post
                    else:
                        n_de_nm = n_de_ns = n_de_nr = 0
                        _p4b_ir_text = ""
                    sup_asm_flags = [f for f in sup_cflags if f != "-c"]
                    _t_cg = time.perf_counter()
                    bbe.run([*sup_asm_flags, "-S", str(opt_cg_in), "-o", str(full_s)])
                    _dt_cg = time.perf_counter() - _t_cg
                    _t_aol = time.perf_counter()
                    ol_txt_in, seh_nops_stripped = _strip_seh_redundant_nops_asm(
                        _rewrite_seh_handler_asm(full_s.read_text(encoding="utf-8"))
                    )
                    ol_txt_in, leaf_seh_stripped = _strip_leaf_seh_asm(ol_txt_in)
                    ol_txt_in, pre_pp_hits, pre_pp_saved = _peephole_pre_ol_asm(ol_txt_in)
                    ol_txt_in, bb_pp_hits, bb_pp_saved = _peephole_bb_const_and_base_asm(ol_txt_in)
                    # Compute IR-proven safe <=6-arg x86_64_sysvcc (no stack args, no retaddr)
                    # set for Pass 4b (`__pn_cca_*`) aligned pair outlining (from text IR, never binary .bc!).
                    p4b_extra_safe: set[str] = set()
                    _p4b_ir = _p4b_ir_text
                    for _pm in re.finditer(
                        r'^define [^\n]*\bx86_64_sysvcc\b[^\n]*@"?([^\s("]+)"?\(([^)\n]*)\)[^{\n]*\{(.*?)^\}',
                        _p4b_ir,
                        re.MULTILINE | re.DOTALL,
                    ):
                        _psym, _pargs, _pbody = _pm.group(1), _pm.group(2).strip(), _pm.group(3)
                        if _psym.startswith(("flex_seh_", "flex_sp", "flex_lkf_", "__pn_", "nb_sysv_", "nb_fast_")):
                            continue
                        if "..." in _pargs or re.search(r'\b(?:byval|sret|inalloca|preallocated)\b', _pargs):
                            continue
                        if "llvm.returnaddress" in _pbody or "llvm.localaddress" in _pbody:
                            continue
                        _nargs = 0 if not _pargs else (_pargs.count(",") + 1)
                        if _nargs <= 6:
                            p4b_extra_safe.add(_psym)
                    del _p4b_ir
                    ol_txt, ol_helpers, ol_saved = _outline_seh_safe_asm(
                        ol_txt_in,
                        clang_exe=clang_exe,
                        p4b_extra_safe=p4b_extra_safe,
                    )
                    ol_txt, pp_hits, pp_saved = _peephole_push_pop_imm8_asm(ol_txt)
                    ol_txt, align_stripped = _strip_text_align_asm(ol_txt)
                    full_ol_s.write_text(ol_txt, encoding="utf-8")
                    _dt_aol = time.perf_counter() - _t_aol
                    _t_aobj = time.perf_counter()
                    bbe.run([*sup_cflags, str(full_ol_s), "-o", str(full_obj)])
                    coff_a1 = _force_coff_text_align1(full_obj)
                    _dt_aobj = time.perf_counter() - _t_aobj
                    print(
                        f"  [sup_1 timings] stage1={_dt_s1:.1f}s link={_dt_lk:.1f}s pre_py={_dt_pre:.1f}s "
                        f"opt={_dt_opt:.1f}s post_py={_dt_post:.1f}s cg_S={_dt_cg:.1f}s "
                        f"asm_ol={_dt_aol:.1f}s asm_obj={_dt_aobj:.1f}s"
                    )
                    print(
                        f"  .seh-safe body outliner: {ol_helpers} leaf helpers, est_saved={ol_saved:,} B; "
                        f"leaf_seh_stripped={leaf_seh_stripped:,}; seh_nops_stripped={seh_nops_stripped:,}; "
                        f"pre_pp={pre_pp_hits:,}(-{pre_pp_saved:,}B) bb_pp={bb_pp_hits:,}(-{bb_pp_saved:,}B) "
                        f"push/pop={pp_hits:,}(-{pp_saved:,}B) align1={align_stripped:,}/{coff_a1:,}"
                    )
                    if not no_ir_cache:
                        sup_cache_root.mkdir(parents=True, exist_ok=True)
                        sup_tmp = sup_cache_root / f".{sup_key}.{os.getpid()}.{threading.get_ident()}.tmp"
                        if sup_tmp.exists():
                            shutil.rmtree(sup_tmp)
                        sup_tmp.mkdir(parents=True, exist_ok=True)
                        try:
                            os.link(full_obj, sup_tmp / "full.obj")
                        except OSError:
                            shutil.copy2(full_obj, sup_tmp / "full.obj")
                        (sup_tmp / "meta.json").write_text(
                            json.dumps({
                                "version": SUP_OBJ_CACHE_VERSION,
                                "sup_key": sup_key,
                                "n_da": n_da,
                                "n_ds": n_ds,
                                "n_de_nm": n_de_nm,
                                "n_de_ns": n_de_ns,
                                "n_de_nr": n_de_nr,
                                "de_renames": de_renames,
                                "ol_helpers": ol_helpers,
                                "ol_saved": ol_saved,
                            }),
                            encoding="utf-8",
                        )
                        bbe._publish_dir_atomic(sup_tmp, sup_cache_dir, "meta.json")
                        sup_reuse_ptr.parent.mkdir(parents=True, exist_ok=True)
                        sup_reuse_ptr.write_text(
                            json.dumps({
                                "sup_key": sup_key,
                                "nb_fast_dig": nb_fast_dig,
                                "nb_fast_syms": sorted(nb_fast_rmap.keys()),
                            }),
                            encoding="utf-8",
                        )
                    if os.environ.get("PN_KEEP_IR") != "1":
                        for p in s1_bcs:
                            p.unlink(missing_ok=True)
                        full_bc.unlink(missing_ok=True)
                        full_ll.unlink(missing_ok=True)
                        full_dm_ll.unlink(missing_ok=True)
                        full_opt_bc.unlink(missing_ok=True)
                        full_s.unlink(missing_ok=True)
                        full_ol_s.unlink(missing_ok=True)
                ir_objs = [full_obj]
                if de_renames:
                    uniq_exports = [de_renames.get(s, s) for s in uniq_exports]
            else:
                with ThreadPoolExecutor(max_workers=min(workers, n_stage1)) as pool:
                    s1_bcs = [p for p, _ in pool.map(_opt_stage1, list(enumerate(bins)))]

                def _compile_s1(bc_opt: pathlib.Path) -> pathlib.Path:
                    obj_out = bc_opt.with_suffix(".obj")
                    bbe.run([*sup_cflags, str(bc_opt), "-o", str(obj_out)])
                    bc_opt.unlink(missing_ok=True)
                    return obj_out

                with ThreadPoolExecutor(max_workers=min(workers, n_stage1)) as pool:
                    ir_objs = list(pool.map(_compile_s1, s1_bcs))

            ir_hits = 1 if sup_cache_hit else 0
            shim_ll = _emit_native_blood_shim(kept_ir, build_dir / "native_blood_shim.ll", workers=workers)
            if shim_ll is not None:
                shim_obj = obj_dir / "nb_native_blood_shim.obj"
                bbe._compile_cached(ir_cflags, shim_ll, shim_obj, cache_dir)
                ir_objs.append(shim_obj)
            mode_lbl = "8->1 whole-kernel (mergefunc+seh-ol)" if whole_kernel_mode else f"{n_stage1} super-shard(s)"
            print(
                f"[flex-pe-link] outlined {len(kept_ir)} Blood IR shards into {mode_lbl}"
                f"{' (+drop_shim)' if shim_ll else ''} in {(time.perf_counter()-t_cc)*1000:.0f} ms"
            )
        else:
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
    rt_tls_hits = bbe.scan_objs_for_gs58(objdump_exe, rt_objs + list(extra_objs or ()))
    if rt_tls_hits:
        raise SystemExit("VERIFY FAILED: forbidden gs:0x58 in flex_native_rt/extra objects:\n  " + "\n  ".join(rt_tls_hits[:10]))

    # 4. Content-hash cache `payload.dll` so bisection across `--blood-range` skips re-linking.
    all_objs = rt_objs + ir_objs + list(extra_objs or ())
    def_lines = ["LIBRARY flex_blood_payload", "EXPORTS"]
    ord_map: dict[str, int] = {}
    if noname_exports:
        ord_cur = 1
        for rt_sym in REQUIRED_RT_EXPORTS:
            def_lines.append(f"  {rt_sym} @{ord_cur} NONAME DATA")
            ord_map[rt_sym] = ord_cur
            ord_cur += 1
        for sym in uniq_exports:
            if sym not in REQUIRED_RT_EXPORTS:
                def_lines.append(f"  {sym} @{ord_cur} NONAME")
                ord_map[sym] = ord_cur
                ord_cur += 1
        for sym in zw_export_syms:
            if sym not in ord_map:
                def_lines.append(f"  {sym} @{ord_cur} NONAME")
                ord_map[sym] = ord_cur
                ord_cur += 1
        for sym in seh_export_syms:
            if sym not in ord_map:
                def_lines.append(f"  {sym} @{ord_cur} NONAME")
                ord_map[sym] = ord_cur
                ord_cur += 1
    else:
        def_lines.extend(f"  {rt_sym} DATA" for rt_sym in REQUIRED_RT_EXPORTS)
        def_lines.extend(f"  {sym}" for sym in uniq_exports if sym not in REQUIRED_RT_EXPORTS)
        def_lines.extend(f"  {sym}" for sym in zw_export_syms if sym not in uniq_exports and sym not in REQUIRED_RT_EXPORTS)
        def_lines.extend(f"  {sym}" for sym in seh_export_syms if sym not in uniq_exports and sym not in REQUIRED_RT_EXPORTS and sym not in zw_export_syms)
    def_text = "\n".join(def_lines) + "\n"

    ph = hashlib.sha256()
    pay_link_base = rip_rel_delta_rva if rip_rel_nt else 0x140000000
    use_map_only = bool(noname_exports and no_payload_edata)
    ph.update(f"{PAYLOAD_CACHE_VERSION}|{lld_link_exe}|sup={outline_super_shards}|nn={int(noname_exports)}|npe={int(use_map_only)}|base=0x{pay_link_base:x}|".encode("utf-8"))
    ph.update(def_text.encode("utf-8"))
    ph.update(b"\0OBJS\0")
    for o in all_objs:
        ph.update(o.name.encode("utf-8") + b":")
        ph.update(hashlib.sha256(o.read_bytes()).digest())
    pay_digest = ph.hexdigest()

    pay_cache_dir = cache_dir / "payload_dll_cache"
    pay_cache_dir.mkdir(parents=True, exist_ok=True)
    cached_dll = pay_cache_dir / f"{pay_digest}.dll"
    cached_sidecar = pay_cache_dir / f"{pay_digest}.exports.json"
    payload_dll = build_dir / "payload.dll"
    payload_sidecar = payload_dll.with_name(payload_dll.name + ".exports.json")

    if cached_dll.is_file() and (not noname_exports or cached_sidecar.is_file()):
        bbe._link_or_copy(cached_dll, payload_dll)
        if noname_exports:
            bbe._link_or_copy(cached_sidecar, payload_sidecar)
        elif payload_sidecar.exists():
            payload_sidecar.unlink()
        print(f"[flex-pe-link] payload.dll cache HIT ({pay_digest[:12]}, {payload_dll.stat().st_size:,} B) in {(time.perf_counter()-t0)*1000:.0f} ms")
        return payload_dll, rt_objs, kept_ir

    def_path = build_dir / "payload.def"
    def_path.write_text(def_text, encoding="utf-8")
    rsp_path = build_dir / "payload_objs.rsp"
    rsp_path.write_text("\n".join(f'"{o}"' if " " in str(o) else str(o) for o in all_objs) + "\n", encoding="utf-8")

    # Note: /align:0x200000 is mandatory for Win11 26100 MiInitNucleus (0x1A / 0x303030C),
    # which requires every RWX transition (.text -> .rdata -> .data) to start on a 2 MiB VA boundary.
    t_lnk = time.perf_counter()
    link_args = [
        str(lld_link_exe),
        "/dll", "/driver", "/noentry", "/nodefaultlib",
        "/subsystem:native", "/machine:x64", "/fixed:no",
        "/dynamicbase", "/highentropyva", "/nxcompat",
        f"/base:0x{pay_link_base:x}",
        "/align:0x200000",
        "/filealign:0x200",
        "/merge:.xdata=.rdata",
        "/opt:ref", "/opt:icf",
    ]
    map_path = build_dir / "payload.map"
    if use_map_only:
        inc_path = build_dir / "payload_inc.rsp"
        inc_path.write_text("\n".join(f"/include:{sym}" for sym in ord_map) + "\n", encoding="utf-8")
        link_args.extend([f"@{inc_path}", f"/map:{map_path}"])
    else:
        link_args.append(f"/def:{def_path}")
    link_args.extend([f"/out:{payload_dll}", f"@{rsp_path}"])
    bbe.run(link_args)
    imp_out = bbe.run([str(readobj_exe), "--coff-imports", str(payload_dll)]).stdout
    if "Import {" in imp_out:
        raise SystemExit(f"ERROR: unexpected PE DLL imports in freestanding payload.dll:\n{imp_out}")

    if noname_exports:
        if use_map_only:
            rva_map: dict[str, int] = {}
            wanted = set(ord_map)
            for mln in map_path.read_text(encoding="utf-8", errors="replace").splitlines():
                mm = re.match(r"^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]+\s+(\S+)\s+([0-9a-fA-F]+)\b", mln)
                if mm is None:
                    continue
                msym = mm.group(1)
                if msym in wanted and msym not in rva_map:
                    addr = int(mm.group(2), 16)
                    if addr >= pay_link_base:
                        rva_map[msym] = addr - pay_link_base
            missing_map = sorted(wanted - set(rva_map))
            if missing_map:
                raise SystemExit(
                    f"ERROR: --no-payload-edata map missing {len(missing_map)} symbols (sample: {missing_map[:8]})"
                )
            side_txt = json.dumps({"rvas": rva_map}, separators=(",", ":"))
        else:
            side_txt = json.dumps(ord_map, separators=(",", ":"))
        payload_sidecar.write_text(side_txt, encoding="utf-8")
        tmp_sc = pay_cache_dir / f".{pay_digest}.{os.getpid()}.{threading.get_ident()}.exports.tmp"
        tmp_sc.write_text(side_txt, encoding="utf-8")
        tmp_sc.replace(cached_sidecar)
    elif payload_sidecar.exists():
        payload_sidecar.unlink()
    xd_mg, xd_vs, xd_rs = _dedup_plain_xdata_pe_dll(payload_dll)
    if xd_mg:
        print(f"  plain .xdata dedup: merged={xd_mg:,} virt_saved={xd_vs:,} B raw_saved={xd_rs:,} B")
    tmp_dll = pay_cache_dir / f".{pay_digest}.{os.getpid()}.{threading.get_ident()}.tmp"
    shutil.copyfile(payload_dll, tmp_dll)
    tmp_dll.replace(cached_dll)
    print(f"[flex-pe-link] linked payload.dll ({payload_dll.stat().st_size:,} B, {len(uniq_exports)} exports) in {(time.perf_counter()-t_lnk)*1000:.0f} ms")
    return payload_dll, rt_objs, kept_ir


def _dedup_plain_xdata_pe_dll(dll_path: pathlib.Path) -> tuple[int, int, int]:
    """Deduplicate identical plain (flags == 0) Win64 UNWIND_INFO records packed at the
    tail of `.rdata` inside a linked `payload.dll`, rewriting `.pdata` UnwindInfoAddress
    RVAs and compacting `.rdata` raw size in place.

    Strictly verifies zero gaps, zero chained UNWIND_INFO entries, and no non-`.pdata`
    data-directory overlap with `[min_uw, rdata_end)`. Returns `(n_merged, virt_saved, raw_saved)`.
    """
    data = bytearray(dll_path.read_bytes())
    if len(data) < 0x100 or data[0:2] != b"MZ":
        return 0, 0, 0
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 + 0x70 > len(data) or data[pe : pe + 4] != b"PE\x00\x00":
        return 0, 0, 0
    n_sec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    if struct.unpack_from("<H", data, opt)[0] != 0x20B:
        return 0, 0, 0
    file_align = struct.unpack_from("<I", data, opt + 36)[0]
    num_dd = struct.unpack_from("<I", data, opt + 108)[0]
    if file_align == 0:
        return 0, 0, 0
    sec_tbl = opt + opt_sz
    secs: list[tuple[int, str, int, int, int, int]] = []
    rdata_info = pdata_info = None
    for i in range(n_sec):
        so = sec_tbl + i * 40
        nm = data[so : so + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vsz, vrva, rsz, rptr = struct.unpack_from("<IIII", data, so + 8)
        ent = (so, nm, vsz, vrva, rsz, rptr)
        secs.append(ent)
        if nm == ".rdata":
            rdata_info = ent
        elif nm == ".pdata":
            pdata_info = ent
    if rdata_info is None or pdata_info is None:
        return 0, 0, 0
    rd_so, _rd_nm, rd_vsz, rd_vrva, rd_rsz, rd_rptr = rdata_info
    _pd_so, _pd_nm, pd_vsz, _pd_vrva, pd_rsz, pd_rptr = pdata_info
    if pd_vsz == 0 or pd_vsz % 12 != 0 or pd_rptr + pd_vsz > len(data):
        return 0, 0, 0
    n_pd = pd_vsz // 12
    uw_set: set[int] = set()
    for i in range(n_pd):
        _b, _e, u = struct.unpack_from("<III", data, pd_rptr + i * 12)
        if u & 1:
            return 0, 0, 0
        uw_set.add(u)
    if not uw_set:
        return 0, 0, 0
    uws = sorted(uw_set)
    min_uw = uws[0]
    rd_end = rd_vrva + rd_vsz
    if min_uw < rd_vrva or min_uw >= rd_end:
        return 0, 0, 0
    # Ensure no non-.pdata data directory overlaps `[min_uw, rd_end)`.
    for ddi in range(min(num_dd, 16)):
        if ddi in (DATA_DIR_EXCEPTION, DATA_DIR_SECURITY):
            continue
        drva, dsz = struct.unpack_from("<II", data, opt + 112 + ddi * 8)
        if drva and dsz and drva < rd_end and drva + dsz > min_uw:
            return 0, 0, 0
    # Require `.rdata` to be followed cleanly in file layout by remaining sections only.
    after_secs = [s for s in secs if s[5] >= rd_rptr + rd_rsz]
    if any(rd_rptr < s[5] < rd_rptr + rd_rsz for s in secs):
        return 0, 0, 0
    # Walk every record strictly with zero gaps and build compacted tail buffer.
    new_tail = bytearray()
    remap: dict[int, int] = {}
    plain_seen: dict[bytes, int] = {}
    n_merged = 0
    for idx, u in enumerate(uws):
        span_end = uws[idx + 1] if idx + 1 < len(uws) else rd_end
        off = rd_rptr + (u - rd_vrva)
        if off + 4 > rd_rptr + rd_rsz:
            return 0, 0, 0
        flags = data[off] >> 3
        nc = data[off + 2]
        if flags & 4:
            return 0, 0, 0
        hdr_sz = 4 + 2 * nc
        if hdr_sz % 4:
            hdr_sz += 2
        if flags & 3:
            if off + hdr_sz + 8 > rd_rptr + rd_rsz:
                return 0, 0, 0
            cnt = struct.unpack_from("<I", data, off + hdr_sz + 4)[0]
            rec_sz = hdr_sz + 8 + cnt * 16
        else:
            rec_sz = hdr_sz
        if u + rec_sz != span_end:
            return 0, 0, 0
        blob = bytes(data[off : off + rec_sz])
        if flags == 0:
            canon = plain_seen.get(blob)
            if canon is not None:
                remap[u] = canon
                n_merged += 1
                continue
            new_u = min_uw + len(new_tail)
            plain_seen[blob] = new_u
            remap[u] = new_u
            new_tail += blob
        else:
            new_u = min_uw + len(new_tail)
            remap[u] = new_u
            new_tail += blob
    old_tail_sz = rd_end - min_uw
    virt_saved = old_tail_sz - len(new_tail)
    if n_merged == 0 or virt_saved <= 0:
        return 0, 0, 0
    new_rd_vsz = rd_vsz - virt_saved
    new_rd_rsz = align_up(new_rd_vsz, file_align)
    raw_saved = rd_rsz - new_rd_rsz
    # Rewrite `.pdata` unwind pointers.
    for i in range(n_pd):
        p_off = pd_rptr + i * 12 + 8
        old_u = struct.unpack_from("<I", data, p_off)[0]
        struct.pack_into("<I", data, p_off, remap[old_u])
    # Update `.rdata` bytes + headers, shift later raw sections down if raw_saved > 0.
    tail_f_off = rd_rptr + (min_uw - rd_vrva)
    data[tail_f_off : tail_f_off + len(new_tail)] = new_tail
    pad_len = new_rd_rsz - new_rd_vsz
    if raw_saved > 0 and all(s[5] >= rd_rptr + rd_rsz for s in after_secs):
        new_data = bytearray(data[: tail_f_off + len(new_tail)])
        new_data += b"\x00" * pad_len
        new_data += data[rd_rptr + rd_rsz :]
        data = new_data
        struct.pack_into("<II", data, rd_so + 8, new_rd_vsz, rd_vrva)
        struct.pack_into("<I", data, rd_so + 16, new_rd_rsz)
        for s_so, _snm, _svsz, _svrva, _srsz, s_rptr in after_secs:
            struct.pack_into("<I", data, s_so + 20, s_rptr - raw_saved)
        sz_init = struct.unpack_from("<I", data, opt + 8)[0]
        if sz_init >= raw_saved:
            struct.pack_into("<I", data, opt + 8, sz_init - raw_saved)
    else:
        raw_saved = 0
        end_f_off = rd_rptr + rd_rsz
        data[tail_f_off + len(new_tail) : end_f_off] = b"\x00" * (end_f_off - (tail_f_off + len(new_tail)))
        struct.pack_into("<I", data, rd_so + 8, new_rd_vsz)
    dll_path.write_bytes(data)
    return n_merged, virt_saved, raw_saved


def _adjust_unwind_info_rvas(
    sec_buffers: list[tuple[SectionInfo, bytearray]],
    unwind_old_rva: int,
    delta_rva: int,
    visited: set[int],
    scope_handler_rvas: frozenset[int] = frozenset(),
) -> None:
    """Shift any exception handler RVA, SCOPE_TABLE RVAs, or chained RUNTIME_FUNCTION inside UNWIND_INFO by +delta_rva."""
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
            _adjust_unwind_info_rvas(sec_buffers, cu, delta_rva, visited, scope_handler_rvas)
    elif flags & 0x3:  # UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER
        if codes_end + 4 <= len(target_buf):
            handler_rva = struct.unpack_from("<I", target_buf, codes_end)[0]
            if handler_rva != 0:
                struct.pack_into("<I", target_buf, codes_end, handler_rva + delta_rva)
                if handler_rva in scope_handler_rvas and codes_end + 8 <= len(target_buf):
                    sc_cnt = struct.unpack_from("<I", target_buf, codes_end + 4)[0]
                    for k in range(sc_cnt):
                        rec_off = codes_end + 8 + k * 16
                        if rec_off + 16 > len(target_buf):
                            raise SystemExit(f"ERROR: truncated SCOPE_TABLE in UNWIND_INFO 0x{unwind_old_rva:x}")
                        sb, se, hf, jt = struct.unpack_from("<IIII", target_buf, rec_off)
                        if sb != 0:
                            sb += delta_rva
                        if se != 0:
                            se += delta_rva
                        if hf not in (0, 1):
                            hf += delta_rva
                        if jt != 0:
                            jt += delta_rva
                        struct.pack_into("<IIII", target_buf, rec_off, sb, se, hf, jt)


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
    """Emit a 99-byte (101-byte with preserve_rax=True) inline MS-x64 -> /LTCG-safe thunk forwarding a4..a8."""
    if preserve_rax:
        head = b"\x50" + _PUSH_VOLATILE_BASE + b"\x48\x83\xEC\x50" + _COPY_STACK_ARGS_A4_A8
        tail_regs = b"\x48\x83\xC4\x50" + _POP_VOLATILE_BASE + b"\x58\xC3"
    else:
        head = _PUSH_VOLATILE_BASE + b"\x48\x83\xEC\x58" + _COPY_STACK_ARGS_A4_A8
        tail_regs = b"\x48\x83\xC4\x58" + _POP_VOLATILE_BASE + b"\xC3"
    rel32 = _check_rel32(thunk_rva + len(head), target_rva, ".bthnk call")
    return head + b"\xE8" + struct.pack("<i", rel32) + tail_regs


def _emit_compact_common_trampoline(common_rva: int, anchor_rva: int, *, preserve_rax: int | bool = 0) -> bytes:
    """Emit shared dispatcher for compact `.bthnk` stubs.

    rax_mode:
      0 (False): normal — do not save/restore RAX (`119` B, forwards `a4..a8`).
      1 (True):  preserve_rax — restore entry RAX after call (`121` B, forwards `a4..a8`).
      2:         pass_rax — pass entry RAX as 9th arg `a8` (`[rsp+0x40]`), keep returned RAX (`120` B).
      3:         argc<=4 no_rax — `sub rsp, 0x20`, zero stack-arg copies (`51` B, `96` B stack).
      4:         argc<=4 prax — `push rax; ... sub rsp, 0x28`, zero stack-arg copies (`53` B, `104` B stack).
    """
    mode = int(preserve_rax)
    if mode == 3:
        head = _PUSH_VOLATILE_BASE + b"\x48\x83\xEC\x20"
        tail = b"\x48\x83\xC4\x20" + _POP_VOLATILE_BASE + b"\x48\x83\xC4\x08\xC3"
        # movsxd r11, dword ptr [rsp + 0x50] (0x20 frame + 0x30 pushed rcx..r11)
        movsxd = b"\x4C\x63\x5C\x24\x50"
    elif mode == 4:
        head = b"\x50" + _PUSH_VOLATILE_BASE + b"\x48\x83\xEC\x28"
        tail = b"\x48\x83\xC4\x28" + _POP_VOLATILE_BASE + b"\x58\x48\x83\xC4\x08\xC3"
        # movsxd r11, dword ptr [rsp + 0x60] (0x28 frame + 0x38 pushed rax,rcx..r11)
        movsxd = b"\x4C\x63\x5C\x24\x60"
    elif mode == 2:
        head = b"\x50" + _PUSH_VOLATILE_BASE + b"\x48\x83\xEC\x58" + _COPY_STACK_ARGS_A4_A7_PASSRAX98
        tail = b"\x48\x83\xC4\x58" + _POP_VOLATILE_BASE + b"\x48\x83\xC4\x10\xC3"
        # movsxd r11, dword ptr [rsp + 0x90]
        movsxd = b"\x4C\x63\x9C\x24\x90\x00\x00\x00"
    elif mode == 1:
        head = b"\x50" + _PUSH_VOLATILE_BASE + b"\x48\x83\xEC\x58" + _COPY_STACK_ARGS_A4_A8_PRAX98
        tail = b"\x48\x83\xC4\x58" + _POP_VOLATILE_BASE + b"\x58\x48\x83\xC4\x08\xC3"
        # movsxd r11, dword ptr [rsp + 0x90] (disp32; 0x90 overflows signed disp8)
        movsxd = b"\x4C\x63\x9C\x24\x90\x00\x00\x00"
    else:
        head = _PUSH_VOLATILE_BASE + b"\x48\x83\xEC\x50" + _COPY_STACK_ARGS_A4_A8
        tail = b"\x48\x83\xC4\x50" + _POP_VOLATILE_BASE + b"\x48\x83\xC4\x08\xC3"
        # movsxd r11, dword ptr [rsp + 0x80] (disp32; 0x80 overflows signed disp8)
        movsxd = b"\x4C\x63\x9C\x24\x80\x00\x00\x00"
    lea_rva = common_rva + len(head) + len(movsxd)
    disp32 = anchor_rva - (lea_rva + 7)
    if not (-0x80000000 <= disp32 <= 0x7FFFFFFF):
        raise SystemExit(f"ERROR: compact .bthnk anchor disp32 out of range: 0x{lea_rva:x} -> 0x{anchor_rva:x}")
    dispatch = movsxd + b"\x4C\x8D\x15" + struct.pack("<i", disp32) + b"\x4D\x01\xD3\x41\xFF\xD3"
    return head + dispatch + tail


_OL_UNSAFE_MN_RE = re.compile(
    r"^(?:j[a-z]+|call|lcall|ret|lret|iret|loop|jecxz|jrcxz|push|pop|enter|leave|"
    r"int|sys|ud|hlt|nop|endbr|rep|lock|xchg|xadd|cmpxchg|lfence|mfence|sfence|pause|cli|sti|xgetbv|cpuid|rdtsc|rdmsr|wrmsr|"
    r"movaps|movdqa)"
)
_OL_SEH_UNSAFE_MN_RE = re.compile(
    r"^(?:i?div|movs|stos|scas|cmps|lods|ins|outs|xlat|bound|ldmxcsr|stmxcsr|fxsave|fxrstor|xsave|xrstor)"
)
_OL_SP_RE = re.compile(r"%(?:r|e)?sp\b")
_OL_RSP_MEM_RE = re.compile(r"(-?(?:0x[0-9a-fA-F]+|\d+))?\(%rsp\)")
_OL_R8_15_RE = re.compile(r"%r(?:[89]|1[0-5])[bwd]?\b")
_OL_SYM_IMM_RE = re.compile(r"\$(?!-?(?:0x[0-9a-fA-F]+|\d+)\b)")
_OL_CALL_SYM_RE = re.compile(r"^callq?\s+([A-Za-z_.$@][A-Za-z0-9_.$@]*)$")
_OL_FORBID_CALL_PFX = (".L", "LBB", "__chkstk", "flex_lkf_", "flex_lxmm_")


def _rewrite_ol_rsp_ins(norm: str) -> str | None:
    """Return leaf-helper form of `norm` shifting pure `disp(%rsp)` (`disp >= 0`) by `+8`,
    or `None` if `%rsp`/`%esp`/`%sp` is used in any unsafe way (writes `%rsp`, negative disp,
    indexed addressing, or multiple `%rsp` references).
    """
    if not _OL_SP_RE.search(norm):
        return norm
    if "%esp" in norm or "%sp" in norm or "%spl" in norm:
        return None
    parts = norm.split(None, 1)
    if len(parts) < 2:
        return None
    ops = parts[1]
    matches = list(_OL_RSP_MEM_RE.finditer(ops))
    if len(matches) != 1:
        return None
    m = matches[0]
    # Ensure no bare `%rsp` outside the matched `disp(%rsp)` operand (e.g. `mov %rax, %rsp`).
    scrubbed = ops[: m.start()] + ops[m.end() :]
    if "%rsp" in scrubbed:
        return None
    disp_s = m.group(1)
    disp = int(disp_s, 0) if disp_s else 0
    is_lea = parts[0] in ("lea", "leaq")
    if (disp < -0x8000 if is_lea else disp < 0) or disp > 0x7FFFFF00:
        return None
    new_disp = disp + 8
    if new_disp == 0:
        disp_out = ""
    elif new_disp < 0:
        disp_out = f"-0x{-new_disp:x}" if (disp_s and "0x" in disp_s) else str(new_disp)
    else:
        disp_out = f"0x{new_disp:x}" if (disp_s and "0x" in disp_s) else str(new_disp)
    return f"{parts[0]}\t{ops[:m.start()]}{disp_out}(%rsp){ops[m.end():]}"


def _estimate_x64_insn_bytes(ins: str) -> int:
    """Conservative x86-64 encoded byte-length estimate (never over-estimates)."""
    parts = ins.split(None, 1)
    if not parts:
        return 0
    mn = parts[0]
    ops = parts[1] if len(parts) > 1 else ""
    if mn.startswith("movabs"):
        return 10
    n = 2
    if mn.endswith("q") or mn.endswith("w"):
        n = 3
    elif _OL_R8_15_RE.search(ops):
        n = 3
    if "(%rip)" in ops:
        return n + 4  # RIP-relative disp32 encoding is always >= 6 bytes total
    if "(" in ops:
        dm = re.search(r"(-?(?:0x[0-9a-fA-F]+|\d+))\(", ops)
        if dm:
            val = int(dm.group(1), 0)
            n += 4 if (val < -128 or val > 127) else 1
        elif "(%r13)" in ops or "(%rbp)" in ops or "(%rsp)" in ops:
            n += 1
        if "(%rsp)" in ops or "," in ops.split("(", 1)[1].split(")", 1)[0]:
            n += 1
    im = re.search(r"\$(-?(?:0x[0-9a-fA-F]+|\d+))", ops)
    if im:
        val = int(im.group(1), 0)
        if -128 <= val <= 127:
            n += 1
        elif -2147483648 <= val <= 2147483647:
            n += 4
        else:
            n += 8
    return n


_MEAS_RIP_SYM_RE = re.compile(r"[A-Za-z_.$][\w.$]*(?:\+\d+)?\(%rip\)")


def _measure_x64_insn_bytes(
    insns: set[str],
    clang_exe: pathlib.Path | None,
) -> dict[str, int]:
    """Assemble unique x86-64 instructions once to obtain exact encoded byte lengths.

    Normalizes `sym+off(%rip)` operands to `0x12345(%rip)` so clang measures exact disp32 length.
    """
    out: dict[str, int] = {}
    norm_to_orig: dict[str, list[str]] = {}
    for ins in sorted(insns):
        if ins == "retq":
            out[ins] = 1
        elif ins.startswith("jmp\t"):
            out[ins] = 5
        else:
            key = _MEAS_RIP_SYM_RE.sub("0x12345(%rip)", ins) if "(%rip)" in ins else ins
            norm_to_orig.setdefault(key, []).append(ins)
    to_meas = sorted(norm_to_orig.keys())
    if not to_meas or clang_exe is None:
        for ins in (o for lst in norm_to_orig.values() for o in lst):
            out[ins] = _estimate_x64_insn_bytes(ins)
        return out
    clang_p = pathlib.Path(clang_exe)
    nm_exe = clang_p.with_name("llvm-nm")
    if not nm_exe.is_file():
        found = shutil.which("llvm-nm") or "/opt/homebrew/opt/llvm/bin/llvm-nm"
        nm_exe = pathlib.Path(found)
    if not nm_exe.is_file():
        for ins in (o for lst in norm_to_orig.values() for o in lst):
            out[ins] = _estimate_x64_insn_bytes(ins)
        return out
    try:
        with tempfile.TemporaryDirectory() as td:
            sp = pathlib.Path(td) / "m.s"
            op = pathlib.Path(td) / "m.obj"
            asm_lines = [".text"]
            for i, ins in enumerate(to_meas):
                asm_lines.append(f".globl _pm{i}")
                asm_lines.append(f"_pm{i}:")
                asm_lines.append(f"\t{ins}")
            asm_lines.append(".globl _pm_end")
            asm_lines.append("_pm_end:")
            sp.write_text("\n".join(asm_lines) + "\n", encoding="utf-8")
            r = subprocess.run(
                [str(clang_exe), f"--target={TARGET_TRIPLE}", "-march=x86-64", "-mno-avx", "-mno-sse", "-c", str(sp), "-o", str(op)],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                for ins in (o for lst in norm_to_orig.values() for o in lst):
                    out[ins] = _estimate_x64_insn_bytes(ins)
                return out
            nm = subprocess.run([str(nm_exe), "-n", str(op)], capture_output=True, text=True)
            if nm.returncode != 0:
                for ins in (o for lst in norm_to_orig.values() for o in lst):
                    out[ins] = _estimate_x64_insn_bytes(ins)
                return out
            addrs: dict[int, int] = {}
            end_addr: int | None = None
            for ln in nm.stdout.splitlines():
                parts = ln.split()
                if len(parts) < 3:
                    continue
                sym = parts[2]
                if sym == "_pm_end":
                    end_addr = int(parts[0], 16)
                elif sym.startswith("_pm"):
                    try:
                        addrs[int(sym[3:])] = int(parts[0], 16)
                    except ValueError:
                        pass
            if end_addr is None or len(addrs) != len(to_meas):
                for ins in (o for lst in norm_to_orig.values() for o in lst):
                    out[ins] = _estimate_x64_insn_bytes(ins)
                return out
            for i, key in enumerate(to_meas):
                nxt_a = addrs[i + 1] if i + 1 < len(to_meas) else end_addr
                d = nxt_a - addrs[i]
                for orig in norm_to_orig[key]:
                    out[orig] = d if d > 0 else _estimate_x64_insn_bytes(orig)
    except OSError:
        for ins in (o for lst in norm_to_orig.values() for o in lst):
            out[ins] = _estimate_x64_insn_bytes(ins)
    return out


def _suffix_fold_helpers(
    helpers: list[tuple[str, tuple[str, ...]]],
    *,
    min_jmp_save: int = 1,
    insn_sizes: dict[str, int] | None = None,
    sym_prefix: str = "__pn_",
    allow_rel8: bool = False,
) -> tuple[list[str], int, int]:
    """Fold identical helper suffixes via label aliasing (0 runtime cost) and
    longer shared suffixes via `jmp` (`suf_bytes - 5 >= min_jmp_save`, or tentative `>= 3`
    when `allow_rel8=True`, verified post-DFS for exact `rel8` distance).

    Every helper ends in `retq` or `jmp <sym>`, so jumping into a matching host suffix
    preserves `%rsp`, all registers, and flags identically with zero extra stack depth.
    """
    if not helpers:
        return [], 0, 0

    def _ins_sz(s: str) -> int:
        if insn_sizes is not None and s in insn_sizes:
            return insn_sizes[s]
        if s == "retq":
            return 1
        if s.startswith("jmp\t"):
            return 5
        return _estimate_x64_insn_bytes(s)

    sf_pfx = f"{sym_prefix}sf_"
    items_s = sorted(helpers, key=lambda x: len(x[1]), reverse=True)
    emitted: list[list[tuple[list[str], str]]] = []
    trie: dict[str, tuple[int, int, dict]] = {}
    tentative_short: dict[int, tuple[str, tuple[str, ...], int]] = {}
    full_fold = 0
    part_fold = 0
    alias_cnt = 0
    for nm, ins in items_s:
        n = len(ins)
        cur = trie
        hit = None
        matched = 0
        for k in range(n - 1, -1, -1):
            ent = cur.get(ins[k])
            if ent is None:
                break
            hid, pos, nxt = ent
            hit = (hid, pos)
            matched += 1
            cur = nxt
        if matched == n and hit is not None:
            emitted[hit[0]][hit[1]][0].append(nm)
            full_fold += 1
            continue
        if hit is not None and matched >= 1:
            suf_bytes = sum(_ins_sz(x) for x in ins[n - matched :])
            if suf_bytes - 5 >= min_jmp_save or (allow_rel8 and suf_bytes >= 3):
                hid, pos = hit
                if not emitted[hid][pos][0]:
                    emitted[hid][pos][0].append(f"{sf_pfx}{alias_cnt}")
                    alias_cnt += 1
                tgt = emitted[hid][pos][0][0]
                pref = ins[: n - matched] + (f"jmp\t{tgt}",)
                nhid = len(emitted)
                emitted.append([([nm] if k == 0 else [], pref[k]) for k in range(len(pref))])
                # Insert unmatched prefix into trie so shorter helpers 0-byte alias into it.
                cur_ins_node = cur
                for k in range(n - matched - 1, -1, -1):
                    x = ins[k]
                    if x not in cur_ins_node:
                        cur_ins_node[x] = (nhid, k, {})
                    _, _, cur_ins_node = cur_ins_node[x]
                if suf_bytes - 5 < min_jmp_save:
                    tentative_short[nhid] = (tgt, ins[n - matched :], suf_bytes)
                part_fold += 1
                continue
        nhid = len(emitted)
        emitted.append([([nm] if k == 0 else [], ins[k]) for k in range(n)])
        cur = trie
        for k in range(n - 1, -1, -1):
            x = ins[k]
            if x not in cur:
                cur[x] = (nhid, k, {})
            _, _, cur = cur[x]

    out_lines: list[str] = []
    n_em = len(emitted)
    lbl_to_blk: dict[str, tuple[int, int]] = {}
    for bi, blk in enumerate(emitted):
        for ii, (lbls, _) in enumerate(blk):
            for lb in lbls:
                lbl_to_blk[lb] = (bi, ii)
    children: dict[int, list[tuple[int, int]]] = {}
    roots: list[int] = []
    for bi, blk in enumerate(emitted):
        last_ins = blk[-1][1]
        if last_ins.startswith("jmp\t"):
            tgt_l = last_ins[4:]
            hit_t = lbl_to_blk.get(tgt_l)
            if hit_t is not None and hit_t[0] != bi:
                children.setdefault(hit_t[0], []).append((bi, hit_t[1]))
                continue
        roots.append(bi)

    def _blk_est(bi: int) -> int:
        return sum(2 if s.startswith(f"jmp\t{sf_pfx}") else _ins_sz(s) for _, s in emitted[bi])

    order: list[int] = []
    visited = bytearray(n_em)
    for r in roots:
        if visited[r]:
            continue
        stk: list[tuple[int, int]] = [(r, 0)]
        while stk:
            u, ph = stk.pop()
            if ph == 0:
                if visited[u]:
                    continue
                visited[u] = 1
                ch = [(c, pos) for c, pos in children.get(u, ()) if not visited[c]]
                if not ch:
                    order.append(u)
                    continue
                ch.sort(key=lambda cp: _blk_est(cp[0]))
                bef: list[int] = []
                aft: list[int] = []
                b_sz = 0
                a_sz = 0
                for c, pos in ch:
                    csz = _blk_est(c)
                    if pos == 0:
                        if b_sz <= a_sz:
                            bef.append(c)
                            b_sz += csz
                        else:
                            aft.append(c)
                            a_sz += csz
                    else:
                        if a_sz <= b_sz:
                            aft.append(c)
                            a_sz += csz
                        else:
                            bef.append(c)
                            b_sz += csz
                for c in reversed(aft):
                    stk.append((c, 0))
                stk.append((u, 1))
                for c in bef:
                    stk.append((c, 0))
            else:
                order.append(u)
    for bi in range(n_em):
        if not visited[bi]:
            order.append(bi)

    if tentative_short:
        # Post-DFS exact rel8 verification: revert any tentative short-suffix fold > +-124 B.
        blk_off: dict[int, int] = {}
        lbl_off: dict[str, int] = {}
        cur_off = 0
        for oi_idx, bi in enumerate(order):
            blk_off[bi] = cur_off
            nxt_lbls = set(emitted[order[oi_idx + 1]][0][0]) if oi_idx + 1 < len(order) else set()
            blk_em = emitted[bi]
            for ii_idx, (lbls, ins_s) in enumerate(blk_em):
                for lb in lbls:
                    lbl_off[lb] = cur_off
                if ii_idx == len(blk_em) - 1 and ins_s.startswith("jmp\t") and ins_s[4:] in nxt_lbls:
                    continue
                cur_off += 2 if (bi in tentative_short and ii_idx == len(blk_em) - 1) else _ins_sz(ins_s)
        for bi, (tgt, orig_suf, _sb) in tentative_short.items():
            if bi not in blk_off or tgt not in lbl_off:
                continue
            # Also check if it falls straight through into next block (0 B cost!).
            jmp_end = blk_off[bi] + sum(_ins_sz(s) for _, s in emitted[bi][:-1]) + 2
            dist = lbl_off[tgt] - jmp_end
            if not (-124 <= dist <= 124):
                emitted[bi] = emitted[bi][:-1] + [([], x) for x in orig_suf]

    for oi_idx, bi in enumerate(order):
        nxt_head_lbls = set(emitted[order[oi_idx + 1]][0][0]) if oi_idx + 1 < len(order) else set()
        blk_em = emitted[bi]
        for ii_idx, (lbls, ins_s) in enumerate(blk_em):
            for lb in lbls:
                out_lines.append(f"{lb}:")
            if ii_idx == len(blk_em) - 1 and ins_s.startswith("jmp\t") and ins_s[4:] in nxt_head_lbls:
                continue
            out_lines.append(f"\t{ins_s}")
    return out_lines, full_fold, part_fold


_PP_REG32_TO_64 = {
    "eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx",
    "esi": "rsi", "edi": "rdi", "ebp": "rbp",
    "r8d": "r8", "r9d": "r9", "r10d": "r10", "r11d": "r11",
    "r12d": "r12", "r13d": "r13", "r14d": "r14", "r15d": "r15",
}
_PP_MOVL_RE = re.compile(
    r"^(\s*)movl\s+\$(0x[0-9a-fA-F]+|\d+),\s+%(eax|ebx|ecx|edx|esi|edi|ebp|r(?:8|9|1[0-5])d)(\s*(?:#.*)?)$"
)
_PP_MOVQ_RE = re.compile(
    r"^(\s*)movq\s+\$(-?(?:0x[0-9a-fA-F]+|\d+)),\s+%(rax|rbx|rcx|rdx|rsi|rdi|rbp|r(?:8|9|1[0-5]))(\s*(?:#.*)?)$"
)
_PP_MOVQ_MEM_RE = re.compile(
    r"^(\s*)movq\s+\$(-?(?:0x[0-9a-fA-F]+|\d+)),\s+([^(#\n]*\([^)#\n]+\))(\s*(?:#.*)?)$"
)


_PP_MOVQ_RSP_RE = re.compile(
    r"^(\s*)movq\s+\$(-?(?:0x[0-9a-fA-F]+|\d+)),\s+(-?(?:0x[0-9a-fA-F]+|\d+))?\(%rsp\)(\s*(?:#.*)?)$"
)


def _pp_encoded_bytes(ins: str, raw_sz: int) -> int:
    """Return encoded byte length of `ins` after `_peephole_push_pop_imm8_asm`."""
    ml = _PP_MOVL_RE.match(ins)
    if ml is not None:
        val = int(ml.group(2), 0)
        if 1 <= val <= 127:
            r64 = _PP_REG32_TO_64[ml.group(3)]
            return 4 if (r64.startswith("r") and r64[1:].isdigit()) else 3
    mq = _PP_MOVQ_RE.match(ins)
    if mq is not None:
        val = int(mq.group(2), 0)
        if -128 <= val <= 127 and val != 0:
            r64 = mq.group(3)
            return 4 if (r64.startswith("r") and r64[1:].isdigit()) else 3
    mr = _PP_MOVQ_RSP_RE.match(ins)
    if mr is not None:
        val = int(mr.group(2), 0)
        disp = int(mr.group(3), 0) if mr.group(3) else 0
        if -128 <= val <= 127 and disp >= 0 and not (120 <= disp <= 127):
            return 6 if disp <= 119 else 9
    return raw_sz


def _peephole_push_pop_imm8_asm(asm_text: str) -> tuple[str, int, int]:
    """Shrink `movl $1..127, %reg32` (5/6->3/4 B), `movq $-128..127 (!=0), %reg64`
    (7->3/4 B), and non-faulting stack stores `movq $-128..127, disp(%rsp)` (`disp >= 0`,
    not `120..127`) into `pushq $imm; popq ...` (EFLAGS-preserving, `-mno-red-zone` & SEH safe).
    Never rewrites non-stack memory stores (a `#PF` inside a caller's `__try` would see `rsp-8`).
    Skips `#APP..#NO_APP`, `#PN_NO_PP_BEGIN..#PN_NO_PP_END`, `.seh_handler` procs,
    `.seh_handlerdata`, prologues, and epilogues.
    """
    lines = asm_text.splitlines()
    skip_seh: set[int] = set()
    sp_start: int | None = None
    sp_has_handler = False
    for li, ln in enumerate(lines):
        st = ln.strip()
        if st.startswith(".seh_proc"):
            sp_start = li
            sp_has_handler = False
        elif sp_start is not None:
            if st.startswith(".seh_handler"):
                sp_has_handler = True
            elif st.startswith(".seh_endproc"):
                if sp_has_handler:
                    skip_seh.update(range(sp_start, li + 1))
                sp_start = None
                sp_has_handler = False

    out: list[str] = []
    in_app = False
    in_no_pp = False
    in_fn = False
    in_body = False
    in_epi = False
    in_hdata = False
    hits = 0
    saved = 0
    for idx, ln in enumerate(lines):
        st = ln.strip()
        if st.startswith("#APP"):
            in_app = True
            out.append(ln)
            continue
        if st.startswith("#NO_APP"):
            in_app = False
            out.append(ln)
            continue
        if st == "#PN_NO_PP_BEGIN":
            in_no_pp = True
            out.append(ln)
            continue
        if st == "#PN_NO_PP_END":
            in_no_pp = False
            out.append(ln)
            continue
        if st.startswith(".seh_proc"):
            in_fn = True
            in_body = False
            in_epi = False
            out.append(ln)
            continue
        if st.startswith(".seh_endproc"):
            in_fn = False
            in_body = False
            in_epi = False
            in_hdata = False
            out.append(ln)
            continue
        if st.startswith(".seh_endprologue"):
            in_body = True
            out.append(ln)
            continue
        if st.startswith(".seh_startepilogue"):
            in_epi = True
            out.append(ln)
            continue
        if st.startswith(".seh_endepilogue"):
            in_epi = False
            out.append(ln)
            continue
        if st.startswith(".seh_handlerdata"):
            in_hdata = True
            out.append(ln)
            continue
        if in_hdata and st.startswith(".text"):
            in_hdata = False
            out.append(ln)
            continue
        if in_app or in_no_pp or in_hdata or idx in skip_seh or (in_fn and (not in_body or in_epi)):
            out.append(ln)
            continue
        ml = _PP_MOVL_RE.match(ln)
        if ml is not None:
            val = int(ml.group(2), 0)
            if 1 <= val <= 127:
                r64 = _PP_REG32_TO_64[ml.group(3)]
                out.append(f"{ml.group(1)}pushq\t${val}{ml.group(4)}")
                out.append(f"{ml.group(1)}popq\t%{r64}")
                hits += 1
                saved += 2
                continue
        mq = _PP_MOVQ_RE.match(ln)
        if mq is not None:
            val = int(mq.group(2), 0)
            if -128 <= val <= 127 and val != 0:
                r64 = mq.group(3)
                out.append(f"{mq.group(1)}pushq\t${val}{mq.group(4)}")
                out.append(f"{mq.group(1)}popq\t%{r64}")
                hits += 1
                saved += 3 if r64.startswith("r") and r64[1:].isdigit() else 4
                continue
        mr = _PP_MOVQ_RSP_RE.match(ln)
        if mr is not None:
            val = int(mr.group(2), 0)
            disp_s = mr.group(3)
            disp = int(disp_s, 0) if disp_s else 0
            if -128 <= val <= 127 and disp >= 0 and not (120 <= disp <= 127):
                new_d = disp + 8
                d_str = f"0x{new_d:x}" if (disp_s and "0x" in disp_s) else str(new_d)
                out.append(f"{mr.group(1)}pushq\t${val}{mr.group(4)}")
                out.append(f"{mr.group(1)}popq\t{d_str}(%rsp)")
                hits += 1
                saved += 2 if disp == 0 else 3
                continue
        out.append(ln)
    if hits == 0:
        return asm_text, 0, 0
    return "\n".join(out) + "\n", hits, saved


_LEAF_SEH_FORBID_DIR = (
    ".seh_pushreg", ".seh_stackalloc", ".seh_savereg", ".seh_savexmm",
    ".seh_setframe", ".seh_pushframe", ".seh_handler", ".seh_handlerdata",
)
_LEAF_SEH_BAD_INS_RE = re.compile(
    r"^(?:call|lcall|push|pop|enter|leave|int|syscall|sysret|iret)\b"
    r"|,\s*%(?:r|e)?sp\b|\bxchg\w*\s+[^#\n]*%(?:r|e)?sp\b"
)


def _strip_leaf_seh_asm(asm_text: str) -> tuple[str, int]:
    """Strip redundant 0-unwind-code `.seh_proc`/`.seh_endprologue`/`.seh_endproc`
    wrappers from proven Win64 leaf functions (0 stack alloc, 0 pushes, 0 calls,
    0 `.seh_handler`, 0 `%rsp` mutations). Saves 12 B `.pdata` per stripped leaf.
    """
    if ".seh_proc" not in asm_text:
        return asm_text, 0
    lines = asm_text.splitlines()
    n = len(lines)
    drop: set[int] = set()
    n_stripped = 0
    i = 0
    while i < n:
        if not lines[i].strip().startswith(".seh_proc"):
            i += 1
            continue
        start = i
        end = -1
        j = i + 1
        is_leaf = True
        in_app = False
        seh_dir_idxs: list[int] = [start]
        while j < n:
            st = lines[j].strip()
            if st.startswith("#APP"):
                in_app = True
            elif st.startswith("#NO_APP"):
                in_app = False
            elif st.startswith(".seh_endproc"):
                seh_dir_idxs.append(j)
                end = j
                break
            elif st.startswith(".seh_"):
                if st.startswith(_LEAF_SEH_FORBID_DIR):
                    is_leaf = False
                seh_dir_idxs.append(j)
            elif st and not st.startswith(("#", "//", ".")) and not st.endswith(":"):
                norm = st.split("#", 1)[0].strip()
                if in_app and ("%rsp" in norm or "%esp" in norm or "push" in norm or "pop" in norm or "call" in norm):
                    is_leaf = False
                elif _LEAF_SEH_BAD_INS_RE.search(norm):
                    is_leaf = False
            j += 1
        if end < 0:
            break
        if is_leaf:
            drop.update(seh_dir_idxs)
            n_stripped += 1
        i = end + 1
    if not drop:
        return asm_text, 0
    return "\n".join(ln for k, ln in enumerate(lines) if k not in drop) + "\n", n_stripped


def _strip_text_align_asm(asm_text: str) -> tuple[str, int]:
    """Remove `.p2align`/`.align` padding directives strictly inside `.text` code sections."""
    lines = asm_text.splitlines()
    n = len(lines)
    in_text = False
    drop: set[int] = set()
    for i, ln in enumerate(lines):
        st = ln.strip()
        if st.startswith((".text", ".section .text", ".section\t.text")):
            in_text = True
            continue
        if st.startswith((".section", ".data", ".rdata", ".rodata", ".bss", ".xdata", ".pdata", ".seh_handlerdata")):
            in_text = False
            continue
        if in_text and (st.startswith(".p2align") or st.startswith(".align")):
            j = i + 1
            is_data = False
            while j < n:
                nst = lines[j].strip()
                if not nst or nst.startswith(("#", "//")) or nst.endswith(":"):
                    j += 1
                    continue
                if nst.startswith((".byte", ".short", ".word", ".long", ".quad", ".octa", ".zero", ".space", ".ascii", ".asciz")):
                    is_data = True
                break
            if not is_data:
                drop.add(i)
    if not drop:
        return asm_text, 0
    return "\n".join(ln for i, ln in enumerate(lines) if i not in drop) + "\n", len(drop)


_BIGOBJ_CLSID = bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8")
_IMAGE_SCN_ALIGN_MASK = 0x00F00000
_IMAGE_SCN_ALIGN_1BYTES = 0x00100000


def _force_coff_text_align1(obj_path: pathlib.Path) -> int:
    """Rewrite COFF/BigObj `.text*` section alignment from 16 B -> 1 B so `lld-link`
    eliminates inter-COMDAT `0xCC` padding. Leaves `.rdata`/`.xdata`/`.pdata`/`.data` untouched.
    """
    buf = bytearray(obj_path.read_bytes())
    if len(buf) < 20:
        return 0
    sig1, sig2 = struct.unpack_from("<HH", buf, 0)
    if sig1 == 0 and sig2 == 0xFFFF and len(buf) >= 56 and buf[12:28] == _BIGOBJ_CLSID:
        ver, mach = struct.unpack_from("<HH", buf, 4)
        if ver != 2 or mach != 0x8664:
            return 0
        nsec = struct.unpack_from("<I", buf, 44)[0]
        sec_off = 56
    elif sig1 == 0x8664:
        nsec = sig2
        opt_sz = struct.unpack_from("<H", buf, 16)[0]
        sec_off = 20 + opt_sz
    else:
        return 0
    if sec_off + nsec * 40 > len(buf):
        return 0
    changed = 0
    for i in range(nsec):
        so = sec_off + i * 40
        nm = buf[so : so + 8]
        chars = struct.unpack_from("<I", buf, so + 36)[0]
        if (
            nm.startswith(b".text")
            and (chars & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)) == (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)
        ):
            cur_al = chars & _IMAGE_SCN_ALIGN_MASK
            if cur_al != _IMAGE_SCN_ALIGN_1BYTES:
                new_chars = (chars & ~_IMAGE_SCN_ALIGN_MASK) | _IMAGE_SCN_ALIGN_1BYTES
                struct.pack_into("<I", buf, so + 36, new_chars)
                changed += 1
    if changed:
        obj_path.write_bytes(buf)
    return changed


_REG64_TO_32 = {
    "rax": "eax", "rbx": "ebx", "rcx": "ecx", "rdx": "edx",
    "rsi": "esi", "rdi": "edi", "rbp": "ebp",
    "r8": "r8d", "r9": "r9d", "r10": "r10d", "r11": "r11d",
    "r12": "r12d", "r13": "r13d", "r14": "r14d", "r15": "r15d",
}
_REG64_TO_8 = {
    "rax": "al", "rbx": "bl", "rcx": "cl", "rdx": "dl",
    "rsi": "sil", "rdi": "dil", "rbp": "bpl",
    "r8": "r8b", "r9": "r9b", "r10": "r10b", "r11": "r11b",
    "r12": "r12b", "r13": "r13b", "r14": "r14b", "r15": "r15b",
}
_LEG64 = frozenset({"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp"})
_EXT_REG_RE = re.compile(r"%(?:r(?:[89]|1[0-5])[bwd]?|sil|dil|bpl|spl)\b")
_C1_MOVZ_RE = re.compile(r"^(\s*)movz(b|w)q\t([^#\n]+),\s+%(rax|rbx|rcx|rdx|rsi|rdi|rbp)(\s*(?:#.*)?)$")
_C2_CMP0_RE = re.compile(r"^(\s*)cmp([qlb])\t\$0,\s+%([a-z0-9]+)(\s*(?:#.*)?)$")
_C3_TESTQ_RE = re.compile(r"^(\s*)testq\t\$(0x[0-9a-fA-F]+|\d+),\s+%(r(?:ax|bx|cx|dx|si|di|bp|[89]|1[0-5]))(\s*(?:#.*)?)$")
_C4_ANDQ_RE = re.compile(r"^(\s*)andq\t\$(0x[0-9a-fA-F]+|\d+),\s+%(rax|rbx|rcx|rdx|rsi|rdi|rbp)(\s*(?:#.*)?)$")
_C5_MOVQ_U31_RE = re.compile(r"^(\s*)movq\t\$(0x[0-9a-fA-F]+|\d+),\s+%(r(?:ax|bx|cx|dx|si|di|bp|[89]|1[0-5]))(\s*(?:#.*)?)$")
_C6_LEARSP_RE = re.compile(r"^(\s*)leaq\t(?:0)?\(%rsp\),\s+%(r(?:ax|bx|cx|dx|si|di|bp|[89]|1[0-5]))(\s*(?:#.*)?)$")
_C7_SSE_MAP = {"movdqu": "movups", "pxor": "xorps", "pand": "andps", "por": "orps", "pandn": "andnps"}
_C7_SSE_RE = re.compile(r"^(\s*)(movdqu|movdqa|pxor|pand|por|pandn)\t([^#\n]+)(\s*(?:#.*)?)$")
_C8_MOVRR_RE = re.compile(r"^(\s*)movq\t%(r[a-z0-9]+),\s+%(r[a-z0-9]+)(\s*(?:#.*)?)$")
_C8_STRSP_RE = re.compile(r"^(\s*)movq\t%(r[a-z0-9]+),\s+((?:-?(?:0x[0-9a-fA-F]+|\d+))?\(%rsp\))(\s*(?:#.*)?)$")
_C8_LDRSP_RE = re.compile(r"^(\s*)movq\t((?:-?(?:0x[0-9a-fA-F]+|\d+))?\(%rsp\)),\s+%(r[a-z0-9]+)(\s*(?:#.*)?)$")
_C9_ADD1_RE = re.compile(r"^(\s*)(add|sub)([ql])\t\$(1|-1),\s+%([a-z0-9]+)(\s*(?:#.*)?)$")
_C9_SAFE_NEXT_RE = re.compile(r"^(?:cmp|test|xor|and|or|add|sub|imul|j(?:e|ne|z|nz|s|ns|l|ge|le|g|o|no)\b|retq?|callq?)")


def _peephole_pre_ol_asm(asm_text: str) -> tuple[str, int, int]:
    """Context-free, EFLAGS-exact, SEH-safe canonical x86-64 peephole pass (runs BEFORE outliner)."""
    lines = asm_text.splitlines()
    out: list[str] = []
    in_text = True
    in_app = False
    in_fn = False
    in_body = False
    in_epi = False
    in_hdata = False
    hits = 0
    saved = 0
    n = len(lines)
    i = 0
    while i < n:
        ln = lines[i]
        st = ln.strip()
        if st.startswith("#APP"):
            in_app = True; out.append(ln); i += 1; continue
        if st.startswith("#NO_APP"):
            in_app = False; out.append(ln); i += 1; continue
        if st.startswith((".text", ".section .text", ".section\t.text")):
            in_text = True; in_hdata = False; out.append(ln); i += 1; continue
        if st.startswith((".section", ".data", ".rdata", ".rodata", ".bss", ".xdata", ".pdata")):
            in_text = False; in_fn = False; in_body = False; out.append(ln); i += 1; continue
        if st.startswith(".seh_proc"):
            in_fn = True; in_body = False; in_epi = False; out.append(ln); i += 1; continue
        if st.startswith(".seh_endproc"):
            in_fn = False; in_body = False; in_epi = False; in_hdata = False; out.append(ln); i += 1; continue
        if st.startswith(".seh_endprologue"):
            in_body = True; out.append(ln); i += 1; continue
        if st.startswith(".seh_startepilogue"):
            in_epi = True; out.append(ln); i += 1; continue
        if st.startswith(".seh_endepilogue"):
            in_epi = False; out.append(ln); i += 1; continue
        if st.startswith(".seh_handlerdata"):
            in_hdata = True; out.append(ln); i += 1; continue
        if not in_text or in_app or in_hdata or (in_fn and (not in_body or in_epi)) or not st or st.startswith((".", "#", "//")) or st.endswith(":"):
            out.append(ln); i += 1; continue

        m1 = _C1_MOVZ_RE.match(ln)
        if m1 is not None and not _EXT_REG_RE.search(m1.group(3)):
            out.append(f"{m1.group(1)}movz{m1.group(2)}l\t{m1.group(3)}, %{_REG64_TO_32[m1.group(4)]}{m1.group(5)}")
            hits += 1; saved += 1; i += 1; continue

        m2 = _C2_CMP0_RE.match(ln)
        if m2 is not None and not (m2.group(2) == "b" and m2.group(3) == "al"):
            out.append(f"{m2.group(1)}test{m2.group(2)}\t%{m2.group(3)}, %{m2.group(3)}{m2.group(4)}")
            hits += 1; saved += 1; i += 1; continue

        m3 = _C3_TESTQ_RE.match(ln)
        if m3 is not None:
            iv = int(m3.group(2), 0)
            r64 = m3.group(3)
            if 0 <= iv <= 0x7F:
                out.append(f"{m3.group(1)}testb\t${iv}, %{_REG64_TO_8[r64]}{m3.group(4)}")
                hits += 1; saved += 4 if r64 in ("rax", "rbx", "rcx", "rdx") else 3; i += 1; continue
            if 0x80 <= iv <= 0x7FFFFFFF and r64 in _LEG64:
                out.append(f"{m3.group(1)}testl\t${iv}, %{_REG64_TO_32[r64]}{m3.group(4)}")
                hits += 1; saved += 1; i += 1; continue

        m4 = _C4_ANDQ_RE.match(ln)
        if m4 is not None:
            iv = int(m4.group(2), 0)
            if 0 <= iv <= 0x7FFFFFFF:
                out.append(f"{m4.group(1)}andl\t${iv}, %{_REG64_TO_32[m4.group(3)]}{m4.group(4)}")
                hits += 1; saved += 1; i += 1; continue

        m5 = _C5_MOVQ_U31_RE.match(ln)
        if m5 is not None:
            iv = int(m5.group(2), 0)
            if 128 <= iv <= 0x7FFFFFFF:
                out.append(f"{m5.group(1)}movl\t${iv}, %{_REG64_TO_32[m5.group(3)]}{m5.group(4)}")
                hits += 1; saved += 2; i += 1; continue

        m6 = _C6_LEARSP_RE.match(ln)
        if m6 is not None:
            out.append(f"{m6.group(1)}movq\t%rsp, %{m6.group(2)}{m6.group(3)}")
            hits += 1; saved += 1; i += 1; continue

        m7 = _C7_SSE_RE.match(ln)
        if m7 is not None:
            op, ops = m7.group(2), m7.group(3)
            if op == "movdqa":
                if "(" not in ops:
                    out.append(f"{m7.group(1)}movaps\t{ops}{m7.group(4)}")
                    hits += 1; saved += 1; i += 1; continue
            else:
                out.append(f"{m7.group(1)}{_C7_SSE_MAP[op]}\t{ops}{m7.group(4)}")
                hits += 1; saved += 1; i += 1; continue

        m8 = _C8_MOVRR_RE.match(ln)
        if m8 is not None:
            if m8.group(2) == m8.group(3):
                hits += 1; saved += 3; i += 1; continue
            if out:
                mp = _C8_MOVRR_RE.match(out[-1])
                if mp is not None and mp.group(2) == m8.group(3) and mp.group(3) == m8.group(2):
                    hits += 1; saved += 3; i += 1; continue
        m8l = _C8_LDRSP_RE.match(ln)
        if m8l is not None and out:
            m8s = _C8_STRSP_RE.match(out[-1])
            if m8s is not None and m8s.group(3) == m8l.group(2):
                if m8s.group(2) == m8l.group(3):
                    hits += 1; saved += 5; i += 1; continue
                out.append(f"{m8l.group(1)}movq\t%{m8s.group(2)}, %{m8l.group(3)}{m8l.group(4)}")
                hits += 1; saved += 2; i += 1; continue

        m9 = _C9_ADD1_RE.match(ln)
        if m9 is not None and i + 1 < n:
            nxt_st = lines[i + 1].strip().split("#", 1)[0].strip()
            if _C9_SAFE_NEXT_RE.match(nxt_st):
                op, sz, imm_s, reg = m9.group(2), m9.group(3), m9.group(4), m9.group(5)
                is_inc = (op == "add" and imm_s == "1") or (op == "sub" and imm_s == "-1")
                new_op = ("inc" if is_inc else "dec") + sz
                out.append(f"{m9.group(1)}{new_op}\t%{reg}{m9.group(6)}")
                hits += 1; saved += 1; i += 1; continue

        out.append(ln)
        i += 1
    return ("\n".join(out) + "\n", hits, saved) if hits else (asm_text, 0, 0)


_P2_REG_FAM = {
    **{r: "rax" for r in ("rax", "eax", "ax", "al", "ah")},
    **{r: "rbx" for r in ("rbx", "ebx", "bx", "bl", "bh")},
    **{r: "rcx" for r in ("rcx", "ecx", "cx", "cl", "ch")},
    **{r: "rdx" for r in ("rdx", "edx", "dx", "dl", "dh")},
    **{r: "rsi" for r in ("rsi", "esi", "si", "sil")},
    **{r: "rdi" for r in ("rdi", "edi", "di", "dil")},
    **{r: "rbp" for r in ("rbp", "ebp", "bp", "bpl")},
    **{r: "rsp" for r in ("rsp", "esp", "sp", "spl")},
    **{f"r{n}{s}": f"r{n}" for n in range(8, 16) for s in ("", "d", "w", "b")},
}
_P2_SAFE_2OP_WR_DST = frozenset({
    "movb", "movw", "movl", "movq", "movabsq", "movzbl", "movzwl", "movzbq", "movzwq",
    "movsbl", "movswl", "movsbq", "movswq", "movslq", "leal", "leaq",
    "addb", "addw", "addl", "addq", "subb", "subw", "subl", "subq",
    "andb", "andw", "andl", "andq", "orb", "orw", "orl", "orq",
    "xorb", "xorw", "xorl", "xorq", "adcb", "adcw", "adcl", "adcq",
    "sbbb", "sbbw", "sbbl", "sbbq", "shlb", "shlw", "shll", "shlq",
    "shrb", "shrw", "shrl", "shrq", "sarb", "sarw", "sarl", "sarq",
    "rolb", "rolw", "roll", "rolq", "rorb", "rorw", "rorl", "rorq",
    "imull", "imulq", "cmove", "cmovne", "cmovl", "cmovge", "cmovle", "cmovg",
    "cmovb", "cmovae", "cmovbe", "cmova", "cmovs", "cmovns", "cmovo", "cmovno",
    "bsfl", "bsfq", "bsrl", "bsrq", "popcntl", "popcntq", "tzcntl", "tzcntq", "lzcntl", "lzcntq",
})
_P2_PURE_READ_OP = frozenset({"cmpb", "cmpw", "cmpl", "cmpq", "testb", "testw", "testl", "testq", "btl", "btq"})
_P2_1OP_WR = frozenset({"incb", "incw", "incl", "incq", "decb", "decw", "decl", "decq", "negb", "negw", "negl", "negq", "notb", "notw", "notl", "notq", "bswapl", "bswapq"})
_P2_REG64_TO_16 = {
    "rax": "ax", "rbx": "bx", "rcx": "cx", "rdx": "dx",
    "rsi": "si", "rdi": "di", "rbp": "bp",
    **{f"r{n}": f"r{n}w" for n in range(8, 16)},
}
_P2_EFLAGS_CLOBBER = frozenset({
    "xorl", "xorq", "xorw", "xorb", "andl", "andq", "andw", "andb",
    "orl", "orq", "orw", "orb", "testl", "testq", "testw", "testb",
    "cmpl", "cmpq", "cmpw", "cmpb", "addl", "addq", "addw", "addb",
    "subl", "subq", "subw", "subb", "callq", "call",
})
_P2_EFLAGS_PRESERVE = frozenset({
    "movb", "movw", "movl", "movq", "movabsq", "movzbl", "movzwl", "movzbq", "movzwq",
    "movsbl", "movswl", "movsbq", "movswq", "movslq", "leal", "leaq",
    "movups", "movaps", "movdqu", "movdqa", "movsd", "movss", "xorps", "andps", "orps", "nop",
})
_P2_XORZ_RE = re.compile(r"^xorl\t%(e[a-z]{2}|r(?:[89]|1[0-5])d),\s+%\1$")
_P2_LEARIP_RE = re.compile(r"^leaq\t([A-Za-z_.$][\w.$]*)(?:\+(\d+))?\(%rip\),\s+%(r[a-z0-9]+)$")
_P2_LEABASE_RE = re.compile(
    r"^leaq\t(-?(?:0x[0-9a-fA-F]+|\d+))?\(%(r(?:ax|bx|cx|dx|si|di|bp|sp|[89]|1[0-5]))\),\s+%(r(?:ax|bx|cx|dx|si|di|bp|[89]|1[0-5]))$"
)
_P2_ADDSUB_IMM_RE = re.compile(
    r"^(addq|subq)\t\$(-?(?:0x[0-9a-fA-F]+|\d+)),\s+%(r(?:ax|bx|cx|dx|si|di|bp|[89]|1[0-5]))$"
)
_P2_RIP_MEM_RE = re.compile(r"([A-Za-z_.$][\w.$]*)(?:\+(\d+))?\(%rip\)")
_P2_REG_MEM_RE = re.compile(
    r"(?<![%A-Za-z0-9_.])(-?(?:0x[0-9a-fA-F]+|\d+))?\(%(r(?:ax|bx|cx|dx|si|di|bp|sp|[89]|1[0-5]))\)"
)
_P2_ST_IMM_RE = re.compile(r"^(\s*)mov([ql])\t\$(-?(?:0x[0-9a-fA-F]+|\d+)),\s+([^#\n]*\([^#\n]+\))(\s*(?:#.*)?)$")
_P2_AND0_MEM_RE = re.compile(r"^(\s*)and([qwl])\t\$(?:0|0x0),\s+([^#\n]*\([^#\n]+\))(\s*(?:#.*)?)$")
_P2_ALU_IMM_RE = re.compile(r"^(\s*)(cmp|add|sub|and|or|xor)([ql])\t\$(-?(?:0x[0-9a-fA-F]+|\d+)),\s+%([a-z0-9]+)(\s*(?:#.*)?)$")


def _p2_mem_enc_cost(reg: str, disp: int, has_other_ext: bool) -> int:
    db = 0 if (disp == 0 and reg not in ("rbp", "r13")) else (1 if -128 <= disp <= 127 else 4)
    sib = 1 if reg in ("rsp", "r12") else 0
    rex = 1 if (reg not in _LEG64 and reg != "rsp" and not has_other_ext) else 0
    return db + sib + rex


def _peephole_bb_const_and_base_asm(asm_text: str) -> tuple[str, int, int]:
    """Intra-BB P2 (constant-reg reuse + dead-EFLAGS `and $0, mem -> mov %zero, mem`) +
    P3 (RIP-base & general base-register rebasing `disp32(%r14) -> disp8(%rsi)`).
    Zero stack mutations, safe inside `.seh_handler` procs too.
    """
    lines = asm_text.splitlines()
    n_lines = len(lines)
    out: list[str] = []
    in_text = True
    in_app = False
    in_no_pp = False
    in_fn = False
    in_body = False
    in_epi = False
    in_hdata = False
    reg_const: dict[str, int] = {}
    reg_rip: dict[str, tuple[str, int]] = {}
    reg_base: dict[str, tuple[str, int]] = {}
    hits = 0
    saved = 0

    def _clear_all() -> None:
        reg_const.clear(); reg_rip.clear(); reg_base.clear()

    def _kill(r64: str) -> None:
        reg_const.pop(r64, None); reg_rip.pop(r64, None); reg_base.pop(r64, None)
        dead_k = [k for k, (rt, _) in reg_base.items() if rt == r64]
        for k in dead_k:
            del reg_base[k]

    def _eflags_dead_after(idx: int) -> bool:
        lim = min(n_lines, idx + 16)
        for k in range(idx + 1, lim):
            kst = lines[k].strip()
            if not kst or kst.startswith(("#", "//")):
                continue
            if kst.startswith(".") or kst.endswith(":"):
                return False
            knorm = kst.split("#", 1)[0].strip()
            kparts = knorm.split(None, 1)
            kmn = kparts[0]
            if kmn in _P2_EFLAGS_CLOBBER:
                if kmn in ("callq", "call") and len(kparts) > 1 and kparts[1].startswith("__pn_"):
                    return False
                return True
            if kmn in _P2_EFLAGS_PRESERVE:
                continue
            return False
        return False

    for idx, ln in enumerate(lines):
        st = ln.strip()
        if st.startswith("#APP"):
            in_app = True; _clear_all(); out.append(ln); continue
        if st.startswith("#NO_APP"):
            in_app = False; _clear_all(); out.append(ln); continue
        if st == "#PN_NO_PP_BEGIN":
            in_no_pp = True; _clear_all(); out.append(ln); continue
        if st == "#PN_NO_PP_END":
            in_no_pp = False; _clear_all(); out.append(ln); continue
        if st.startswith((".text", ".section .text", ".section\t.text")):
            in_text = True; in_hdata = False; _clear_all(); out.append(ln); continue
        if st.startswith((".section", ".data", ".rdata", ".rodata", ".bss", ".xdata", ".pdata")):
            in_text = False; in_fn = False; in_body = False; _clear_all(); out.append(ln); continue
        if st.startswith(".seh_proc"):
            in_fn = True; in_body = False; in_epi = False; _clear_all(); out.append(ln); continue
        if st.startswith(".seh_endproc"):
            in_fn = False; in_body = False; in_epi = False; in_hdata = False; _clear_all(); out.append(ln); continue
        if st.startswith(".seh_endprologue"):
            in_body = True; _clear_all(); out.append(ln); continue
        if st.startswith(".seh_startepilogue"):
            in_epi = True; _clear_all(); out.append(ln); continue
        if st.startswith(".seh_endepilogue"):
            in_epi = False; _clear_all(); out.append(ln); continue
        if st.startswith(".seh_handlerdata"):
            in_hdata = True; _clear_all(); out.append(ln); continue
        if not in_text or in_app or in_no_pp or in_hdata or (in_fn and (not in_body or in_epi)):
            out.append(ln); continue
        if not st or st.startswith(("#", "//")):
            out.append(ln); continue
        if st.startswith(".") or st.endswith(":"):
            _clear_all(); out.append(ln); continue

        norm = st.split("#", 1)[0].strip()
        parts = norm.split(None, 1)
        mn = parts[0]
        ops = parts[1] if len(parts) > 1 else ""
        if mn.startswith(("j", "call", "ret", "rep", "lock", "loop", "int", "sys", "ud", "hlt", "push", "pop", "leave", "enter")):
            _clear_all(); out.append(ln); continue

        cur_ln = ln
        if reg_const:
            ms = _P2_ST_IMM_RE.match(cur_ln)
            if ms is not None:
                ind, sz, imm_s, mem, trail = ms.groups()
                iv = int(imm_s, 0)
                mask = 0xFFFFFFFFFFFFFFFF if sz == "q" else 0xFFFFFFFF
                want = iv & mask
                cand_r = next((r for r, v in reg_const.items() if (v & mask) == want and r in _LEG64), None)
                if cand_r is None:
                    cand_r = next((r for r, v in reg_const.items() if (v & mask) == want), None)
                if cand_r is not None:
                    r_op = cand_r if sz == "q" else _REG64_TO_32[cand_r]
                    cur_ln = f"{ind}mov{sz}\t%{r_op}, {mem}{trail}"
                    hits += 1; saved += 4
            elif (ma0 := _P2_AND0_MEM_RE.match(cur_ln)) is not None:
                ind, sz, mem, trail = ma0.groups()
                z_leg = next((r for r, v in reg_const.items() if v == 0 and r in _LEG64), None)
                z_any = z_leg or next((r for r, v in reg_const.items() if v == 0), None)
                if z_any is not None and (z_leg is not None or sz == "q" or _EXT_REG_RE.search(mem)) and _eflags_dead_after(idx):
                    zr = z_leg or z_any
                    r_op = zr if sz == "q" else (_REG64_TO_32[zr] if sz == "l" else _P2_REG64_TO_16[zr])
                    cur_ln = f"{ind}mov{sz}\t%{r_op}, {mem}{trail}"
                    hits += 1; saved += 1
            else:
                ma = _P2_ALU_IMM_RE.match(cur_ln)
                if ma is not None:
                    ind, aop, sz, imm_s, dreg, trail = ma.groups()
                    iv = int(imm_s, 0)
                    if iv < -128 or iv > 127:
                        mask = 0xFFFFFFFFFFFFFFFF if sz == "q" else 0xFFFFFFFF
                        want = iv & mask
                        cand_r = next((r for r, v in reg_const.items() if (v & mask) == want and r in _LEG64), None)
                        if cand_r is not None:
                            r_op = cand_r if sz == "q" else _REG64_TO_32[cand_r]
                            cur_ln = f"{ind}{aop}{sz}\t%{r_op}, %{dreg}{trail}"
                            hits += 1; saved += 3 if sz == "l" else 4

        if reg_rip and "(%rip)" in cur_ln and not mn.startswith("lea"):
            rm = _P2_RIP_MEM_RE.search(cur_ln)
            if rm is not None:
                sym, off_s = rm.group(1), rm.group(2)
                off2 = int(off_s) if off_s else 0
                for br, (bsym, boff) in reg_rip.items():
                    if bsym == sym and -128 <= off2 - boff <= 127:
                        d = off2 - boff
                        rep = f"(%{br})" if d == 0 else f"{d}(%{br})"
                        cur_ln = cur_ln[: rm.start()] + rep + cur_ln[rm.end() :]
                        hits += 1; saved += 3
                        break

        if reg_base and "(%r" in cur_ln and "(%rip)" not in cur_ln and "%gs:" not in cur_ln and "%fs:" not in cur_ln and ",%" not in cur_ln:
            sm = _P2_REG_MEM_RE.search(cur_ln)
            if sm is not None:
                d_cur = int(sm.group(1), 0) if sm.group(1) else 0
                rbase = sm.group(2)
                if rbase in reg_base:
                    root, rbase_off = reg_base[rbase]
                else:
                    root, rbase_off = rbase, 0
                target_off = rbase_off + d_cur
                other_part = (cur_ln[: sm.start()] + cur_ln[sm.end() :]).split("#", 1)[0]
                has_other_ext = bool(_EXT_REG_RE.search(other_part))
                old_cost = _p2_mem_enc_cost(rbase, d_cur, has_other_ext)
                best_b = None
                best_save = 0
                cands: list[tuple[str, int]] = []
                if rbase != root:
                    cands.append((root, 0))
                for br, (broot, k_off) in reg_base.items():
                    if broot == root and br != rbase:
                        cands.append((br, k_off))
                for br, k_off in cands:
                    delta = target_off - k_off
                    if -128 <= delta <= 127:
                        # Avoid rewriting `leaq disp(%r), %dst` into `leaq (%dst), %dst` (no-op self-lea).
                        if mn == "leaq" and delta == 0 and cur_ln.split("#", 1)[0].rstrip().endswith(f", %{br}"):
                            continue
                        sv = old_cost - _p2_mem_enc_cost(br, delta, has_other_ext)
                        if sv > best_save:
                            best_save = sv; best_b = (br, delta)
                if best_b is not None:
                    br, delta = best_b
                    rep = f"(%{br})" if delta == 0 else f"{delta}(%{br})"
                    cur_ln = cur_ln[: sm.start()] + rep + cur_ln[sm.end() :]
                    hits += 1; saved += best_save

        out.append(cur_ln)

        if _P2_XORZ_RE.match(norm):
            r64 = _P2_REG_FAM[norm.split("%", 1)[1].split(",", 1)[0]]
            _kill(r64); reg_const[r64] = 0; continue
        mlr = _P2_LEARIP_RE.match(norm)
        if mlr is not None:
            r64 = mlr.group(3)
            _kill(r64); reg_rip[r64] = (mlr.group(1), int(mlr.group(2)) if mlr.group(2) else 0); continue
        mlb = _P2_LEABASE_RE.match(norm)
        if mlb is not None:
            disp_b = int(mlb.group(1), 0) if mlb.group(1) else 0
            src_b, dst_b = mlb.group(2), mlb.group(3)
            if src_b in reg_base:
                root_b, off_b = reg_base[src_b]
            else:
                root_b, off_b = src_b, 0
            _kill(dst_b)
            if root_b != dst_b:
                reg_base[dst_b] = (root_b, off_b + disp_b)
            continue
        mas = _P2_ADDSUB_IMM_RE.match(norm)
        if mas is not None:
            aop_s, iv_s, r64 = mas.group(1), int(mas.group(2), 0), mas.group(3)
            prev_b = reg_base.get(r64)
            _kill(r64)
            if prev_b is not None and prev_b[0] != r64:
                reg_base[r64] = (prev_b[0], prev_b[1] + (iv_s if aop_s == "addq" else -iv_s))
            continue
        if mn == "movl" and ops.startswith("$") and ", %" in ops and "(" not in ops:
            imm_p, dst_p = ops.split(", %", 1)
            r64 = _P2_REG_FAM.get(dst_p)
            if r64:
                _kill(r64); reg_const[r64] = int(imm_p[1:], 0) & 0xFFFFFFFF; continue
        if mn in ("movq", "movabsq") and ops.startswith("$") and ", %" in ops and "(" not in ops:
            imm_p, dst_p = ops.split(", %", 1)
            r64 = _P2_REG_FAM.get(dst_p)
            if r64:
                _kill(r64); reg_const[r64] = int(imm_p[1:], 0) & 0xFFFFFFFFFFFFFFFF; continue
        if mn == "movq" and ops.startswith("%") and ", %" in ops and "(" not in ops:
            sp, dp = ops[1:].split(", %", 1)
            if sp in _P2_REG_FAM and dp in _P2_REG_FAM:
                s64, d64 = _P2_REG_FAM[sp], _P2_REG_FAM[dp]
                sc, srip, sbase = reg_const.get(s64), reg_rip.get(s64), reg_base.get(s64)
                _kill(d64)
                if sc is not None: reg_const[d64] = sc
                if srip is not None: reg_rip[d64] = srip
                if sbase is not None and sbase[0] != d64:
                    reg_base[d64] = sbase
                elif s64 != d64:
                    reg_base[d64] = (s64, 0)
                continue
        if mn in _P2_PURE_READ_OP:
            continue
        if mn in _P2_SAFE_2OP_WR_DST:
            dst_op = ops.rsplit(",", 1)[-1].strip()
            if dst_op.startswith("%"):
                r64 = _P2_REG_FAM.get(dst_op[1:])
                if r64:
                    _kill(r64)
                else:
                    _clear_all()
            continue
        if mn in _P2_1OP_WR or mn.startswith("set"):
            dst_op = ops.strip()
            if dst_op.startswith("%"):
                r64 = _P2_REG_FAM.get(dst_op[1:])
                if r64:
                    _kill(r64)
                else:
                    _clear_all()
            continue
        _clear_all()
    return ("\n".join(out) + "\n", hits, saved) if hits else (asm_text, 0, 0)


def _outline_helper_pool_prefixes(
    folded_lines: list[str],
    *,
    exact_sizes: dict[str, int],
    clang_exe: pathlib.Path | None = None,
    sym_prefix: str = "__pn_",
) -> tuple[list[str], int, int]:
    """Second-order prefix/infix outliner over the emitted leaf helper pool.
    Factors shared non-terminator runs into depth-2 leaf helpers (`{sym_prefix}hh_<id>`,
    shifting `disp(%rsp)` by +8 again), then suffix-folds the new pool.
    """
    out = list(folded_lines)
    runs: list[tuple[list[int], list[str], list[int]]] = []
    cur_li: list[int] = []
    cur_ins: list[str] = []

    def _flush() -> None:
        if len(cur_ins) >= 2:
            runs.append((list(cur_li), list(cur_ins), [0] * len(cur_ins)))
        cur_li.clear()
        cur_ins.clear()

    for idx, ln in enumerate(out):
        st = ln.strip()
        if not st or st.endswith(":") or st.startswith("."):
            _flush()
            continue
        mn = st.split(None, 1)[0]
        if (
            mn in ("retq", "ret", "jmp", "callq", "call")
            or _OL_UNSAFE_MN_RE.match(mn)
            or "%cr" in st or "%dr" in st or "%gs:" in st
        ):
            _flush()
            continue
        rw = _rewrite_ol_rsp_ins(st)
        if rw is None:
            _flush()
            continue
        cur_li.append(idx)
        cur_ins.append(rw)
    _flush()
    if not runs:
        return folded_lines, 0, 0

    missing = {x for _, ins, _ in runs for x in ins if x not in exact_sizes}
    if missing and clang_exe is not None:
        exact_sizes.update(_measure_x64_insn_bytes(missing, clang_exe))
    for l_idxs, ins, bsz in runs:
        for k, x in enumerate(ins):
            orig_ins = out[l_idxs[k]].strip()
            rsz_orig = exact_sizes.get(orig_ins, _estimate_x64_insn_bytes(orig_ins))
            bsz[k] = _pp_encoded_bytes(orig_ins, rsz_orig)

    def _hlp_ins_sz(x: str) -> int:
        return _pp_encoded_bytes(x, exact_sizes.get(x, _estimate_x64_insn_bytes(x)))

    freq: dict[tuple[str, ...], int] = {}
    site_b_map: dict[tuple[str, ...], int] = {}
    hlp_b_map: dict[tuple[str, ...], int] = {}
    for _, ins, bsz in runs:
        L = len(ins)
        for n in range(2, min(L, 24) + 1):
            for i in range(0, L - n + 1):
                sb = sum(bsz[i : i + n])
                if sb < 7:
                    continue
                t = tuple(ins[i : i + n])
                freq[t] = freq.get(t, 0) + 1
                prev_sb = site_b_map.get(t)
                if prev_sb is None or sb < prev_sb:
                    site_b_map[t] = sb

    cands: list[tuple[int, int, tuple[str, ...]]] = []
    for pat, cnt in freq.items():
        if cnt < 2:
            continue
        sb = site_b_map[pat]
        hb = sum(_hlp_ins_sz(x) for x in pat) + 1
        hlp_b_map[pat] = hb
        save = cnt * (sb - 5) - hb
        if save >= 4:
            cands.append((save, len(pat), pat))
    if not cands:
        return folded_lines, 0, 0

    cands.sort(reverse=True)
    by_len: dict[int, set[tuple[str, ...]]] = {}
    for _, plen, pat in cands[:400000]:
        by_len.setdefault(plen, set()).add(pat)

    used = [bytearray(len(ins)) for _, ins, _ in runs]
    hh_helpers: list[tuple[str, tuple[str, ...]]] = []
    est_saved = 0
    for plen in sorted(by_len.keys(), reverse=True):
        pset = by_len[plen]
        occ: dict[tuple[str, ...], list[tuple[int, int]]] = {}
        for ri, (_, ins, _) in enumerate(runs):
            u = used[ri]
            for i in range(0, len(ins) - plen + 1):
                if any(u[i : i + plen]):
                    continue
                t = tuple(ins[i : i + plen])
                if t in pset:
                    occ.setdefault(t, []).append((ri, i))
        for pat in sorted(occ.keys(), key=lambda t: len(occ[t]) * (site_b_map[t] - 5), reverse=True):
            acc: list[tuple[int, int]] = []
            for ri, i in occ[pat]:
                u = used[ri]
                if not any(u[i : i + plen]):
                    for k in range(i, i + plen):
                        u[k] = 1
                    acc.append((ri, i))
            save = len(acc) * (site_b_map[pat] - 5) - hlp_b_map[pat]
            if len(acc) >= 2 and save >= 4:
                hid = len(hh_helpers)
                hh_helpers.append((f"{sym_prefix}hh_{hid}", pat + ("retq",)))
                est_saved += save
                for ri, i in acc:
                    l_idxs = runs[ri][0][i : i + plen]
                    out[l_idxs[0]] = f"\tcallq\t{sym_prefix}hh_{hid}"
                    for p in l_idxs[1:]:
                        out[p] = ""
            else:
                for ri, i in acc:
                    u = used[ri]
                    for k in range(i, i + plen):
                        u[k] = 0
    if not hh_helpers:
        return folded_lines, 0, 0
    hh_folded, _, _ = _suffix_fold_helpers(
        hh_helpers, min_jmp_save=1, insn_sizes=exact_sizes, sym_prefix=f"{sym_prefix}h", allow_rel8=True
    )
    cleaned = [ln for ln in out if ln != ""]
    return cleaned + hh_folded, len(hh_helpers), est_saved


def _strip_seh_redundant_nops_asm(asm_text: str) -> tuple[str, int]:
    """Remove redundant `nop` instructions emitted by LLVM `eh-asynch` right after
    `.LtmpN:` inside `.seh_handler` procs when immediately followed by a non-epilogue
    real instruction (never collapsing an empty `.Ltmp-.Ltmp` range or touching calls
    right before an epilogue). Preserves exact `BeginAddress <= ControlPc < EndAddress`.
    """
    lines = asm_text.splitlines()
    n = len(lines)
    sp_s: int | None = None
    sp_h = False
    in_seh: set[int] = set()
    for i, ln in enumerate(lines):
        st = ln.strip()
        if st.startswith(".seh_proc"):
            sp_s = i
            sp_h = False
        elif sp_s is not None:
            if st.startswith(".seh_handler"):
                sp_h = True
            elif st.startswith(".seh_endproc"):
                if sp_h:
                    in_seh.update(range(sp_s, i + 1))
                sp_s = None
                sp_h = False
    if not in_seh:
        return asm_text, 0
    drop: set[int] = set()
    for i in sorted(in_seh):
        if lines[i].strip() != "nop":
            continue
        p = i - 1
        while p >= 0 and (not lines[p].strip() or lines[p].strip().startswith(("#", "//"))):
            p -= 1
        if p < 0 or not lines[p].strip().startswith(".Ltmp"):
            continue
        nx = i + 1
        while nx < n and (not lines[nx].strip() or lines[nx].strip().startswith(("#", "//"))):
            nx += 1
        if nx >= n:
            continue
        nst = lines[nx].strip().split("#", 1)[0].strip()
        if not nst or nst.startswith(".") or nst.endswith(":"):
            continue
        if nst.startswith(("addq\t", "popq\t", "retq", "nop")):
            continue
        drop.add(i)
    if not drop:
        return asm_text, 0
    return "\n".join(ln for i, ln in enumerate(lines) if i not in drop) + "\n", len(drop)


def _outline_seh_safe_asm(
    asm_text: str,
    *,
    clang_exe: pathlib.Path | None = None,
    p4b_extra_safe: frozenset[str] | set[str] | None = None,
    sym_prefix: str = "__pn_",
) -> tuple[str, int, int]:
    """Outline repeated pure-body sequences strictly between `.seh_endprologue` and
    `.seh_startepilogue` into pure Win64 leaf helpers ending in `retq`.

    Preserves every `.seh_*` directive and `.pdata`/`.xdata` entry untouched.
    Pure non-negative `disp(%rsp)` memory operands are rewritten to `(disp+8)(%rsp)`
    inside the leaf helper to account for the pushed return address.
    Never outlines branches, calls, rets, `push`/`pop`, `lock`, labels, directives,
    negative/indexed `%rsp`, writes to `%rsp`, or `#APP..#NO_APP` asm.
    Returns `(new_asm_text, helpers_emitted, est_bytes_saved)`.
    """
    pfx = sym_prefix
    loc_pfx = sym_prefix.lstrip("_") or "pn_"
    lines = asm_text.splitlines()
    out_lines = list(lines)
    deleted_lines: set[int] = set()
    est_saved = 0

    # Never outline or rewrite epilogues inside `.seh_proc` blocks that carry a `.seh_handler`.
    # Track which `.seh_handler` procs establish `%rbp` via `.seh_setframe %rbp` so only those
    # allow `disp(%rbp)` stack-frame operands inside non-faulting Pass-1/Pass-2 helpers.
    skip_seh_lines: set[int] = set()
    rbp_seh_lines: set[int] = set()
    _sp_start: int | None = None
    _sp_has_handler = False
    _sp_has_rbp_frame = False
    for _li, _ln in enumerate(out_lines):
        _st = _ln.strip()
        if _st.startswith(".seh_proc"):
            _sp_start = _li
            _sp_has_handler = False
            _sp_has_rbp_frame = False
        elif _sp_start is not None:
            if _st.startswith(".seh_handler"):
                _sp_has_handler = True
            elif _st.startswith(".seh_setframe") and "%rbp" in _st:
                _sp_has_rbp_frame = True
            elif _st.startswith(".seh_endproc"):
                if _sp_has_handler:
                    skip_seh_lines.update(range(_sp_start, _li + 1))
                    if _sp_has_rbp_frame:
                        rbp_seh_lines.update(range(_sp_start, _li + 1))
                _sp_start = None
                _sp_has_handler = False
                _sp_has_rbp_frame = False

    # Pass 0 (`flex_lkf_enter*` trampolines): fold repeated
    # `[movq %rsp, %r10 | leaq N(%rsp), %r10]; movl $imm, %r11d; #APP; callq flex_lkf_enter*; #NO_APP`
    # (14-16 B) into `callq __pn_lkf_<id>` (5 B) with zero extra stack depth (`jmp flex_lkf_enter*`).
    _lkf_lea_re = re.compile(r"^leaq\s+(-?\d+)\(%rsp\),\s+%r10$")
    _lkf_imm_re = re.compile(r"^movl\t\$(\d+),\s+%r11d$")
    _lkf_call_re = re.compile(r"^callq\t(flex_lkf_enter[a-z0-9_]*)$")
    lkf_sites: list[tuple[int, int, int, int, int, str]] = []
    _i0 = 0
    _n_ol = len(out_lines)
    while _i0 < _n_ol:
        if _i0 in skip_seh_lines:
            _i0 += 1
            continue
        _cm0 = _lkf_call_re.match(out_lines[_i0].strip().split("#", 1)[0].strip())
        if _cm0 is not None:
            _tgt0 = _cm0.group(1)
            # Walk back past `#APP`, blanks, comments to `movl $imm, %r11d`.
            _j = _i0 - 1
            while _j >= 0 and (not out_lines[_j].strip() or out_lines[_j].strip().startswith(("#", "//"))):
                _j -= 1
            _im0 = _lkf_imm_re.match(out_lines[_j].strip().split("#", 1)[0].strip()) if _j >= 0 and _j not in skip_seh_lines else None
            if _im0 is not None:
                _k = _j - 1
                while _k >= 0 and (not out_lines[_k].strip() or out_lines[_k].strip().startswith(("#", "//"))):
                    _k -= 1
                _rsp_off: int | None = None
                if _k >= 0 and _k not in skip_seh_lines:
                    _sk = out_lines[_k].strip().split("#", 1)[0].strip()
                    if _sk == "movq\t%rsp, %r10":
                        _rsp_off = 0
                    else:
                        _lm0 = _lkf_lea_re.match(_sk)
                        if _lm0 is not None:
                            _rsp_off = int(_lm0.group(1))
                if _rsp_off is not None:
                    # Find closing `#NO_APP` line if present so we don't strand directives.
                    lkf_sites.append((_k, _j, _i0, _rsp_off, int(_im0.group(1)), _tgt0))
        _i0 += 1
    lkf_groups: dict[tuple[int, int, str], list[tuple[int, int, int]]] = {}
    for _k, _j, _c, _off, _imm, _tgt in lkf_sites:
        lkf_groups.setdefault((_off, _imm, _tgt), []).append((_k, _j, _c))
    lkf_helpers: list[tuple[int, int, int, str]] = []
    for (_off, _imm, _tgt), _slist in sorted(lkf_groups.items(), key=lambda kv: -len(kv[1])):
        _site_b = 14 if _off == 0 else 16
        _hlp_b = (4 if (_off + 8) <= 127 else 7) + 6 + 5  # leaq + movl + jmp
        _save = len(_slist) * (_site_b - 5) - _hlp_b
        if len(_slist) >= 2 and _save >= 4:
            _lid = len(lkf_helpers)
            lkf_helpers.append((_lid, _off + 8, _imm, _tgt))
            est_saved += _save
            for _k, _j, _c in _slist:
                out_lines[_k] = ""
                out_lines[_j] = ""
                deleted_lines.add(_k)
                deleted_lines.add(_j)
                out_lines[_c] = f"\tcallq\t{pfx}lkf_{_lid}"

    # Pass 0b (`__pn_gs_*` leaf helpers): fold repeated `movl $imm, %eX; [#APP;] mov[bwlq] %gs:(%rX), %rY; [#NO_APP]`
    # (8-10 B) into `callq __pn_gs_<id>` (5 B). EFLAGS-preserving, zero stack delta, exact register clobbers.
    _gs_r32_to_64 = {
        "eax": "rax", "ecx": "rcx", "edx": "rdx", "ebx": "rbx",
        "esi": "rsi", "edi": "rdi", "ebp": "rbp",
        "r8d": "r8", "r9d": "r9", "r10d": "r10", "r11d": "r11",
        "r12d": "r12", "r13d": "r13", "r14d": "r14", "r15d": "r15",
    }
    _gs_mov_imm_re = re.compile(r"^movl\t\$(0x[0-9a-fA-F]+|\d+),\s+%([a-z0-9]+)$")
    _gs_load_re = re.compile(r"^mov([bwlq])\t%gs:\(%([a-z0-9]+)\),\s+%([a-z0-9]+)$")
    gs_sites: list[tuple[int, int, str, str, str, str, str]] = []
    _in_text_gs = True
    _in_fn_gs = False
    _in_body_gs = False
    _ig = 0
    while _ig < _n_ol:
        _stg = out_lines[_ig].strip()
        if _stg.startswith((".text", ".section .text", '.section\t.text')):
            _in_text_gs = True; _ig += 1; continue
        if _stg.startswith((".section", ".data", ".rdata", ".rodata", ".bss", ".xdata", ".pdata", ".drectve", ".ident")):
            _in_text_gs = False; _in_fn_gs = False; _in_body_gs = False; _ig += 1; continue
        if not _in_text_gs:
            _ig += 1; continue
        if _stg.startswith(".seh_proc"):
            _in_fn_gs = True; _in_body_gs = False; _ig += 1; continue
        if _stg.startswith(".seh_endproc"):
            _in_fn_gs = False; _in_body_gs = False; _ig += 1; continue
        if _in_fn_gs and _stg.startswith(".seh_endprologue"):
            _in_body_gs = True; _ig += 1; continue
        if _in_fn_gs and _stg.startswith(".seh_startepilogue"):
            _in_body_gs = False; _ig += 1; continue
        # Allow Ring-0 `gs:[0x01..0x4000]` loads inside normal bodies, `.seh_handler` bodies,
        # and frameless leaf functions (never inside `.seh_proc` prologues/epilogues).
        if (_in_fn_gs and not _in_body_gs) or _ig in deleted_lines:
            _ig += 1; continue
        _mg1 = _gs_mov_imm_re.match(_stg.split("#", 1)[0].strip())
        if _mg1 is not None:
            _imm_s, _r32 = _mg1.group(1), _mg1.group(2)
            _r64 = _gs_r32_to_64.get(_r32)
            if _r64 is not None:
                _jg = _ig + 1
                while _jg < _n_ol:
                    _stj = out_lines[_jg].strip()
                    if not _stj or _stj.startswith("#APP") or _stj.startswith("//") or _jg in deleted_lines:
                        if _stj.startswith("#NO_APP"):
                            _jg = _n_ol
                            break
                        _jg += 1
                        continue
                    break
                if _jg < _n_ol:
                    _stj_raw = out_lines[_jg].strip()
                    _mg2 = _gs_load_re.match(_stj_raw.split("#", 1)[0].strip())
                    if _mg2 is not None and _mg2.group(2) == _r64:
                        _gs_sz, _, _dst = _mg2.groups()
                        _gs_imm_val = int(_imm_s, 0)
                        if 0 < _gs_imm_val <= 0x4000:
                            gs_sites.append((_ig, _jg, _imm_s, _r32, _r64, _gs_sz, _dst))
                            _ig = _jg + 1
                            continue
        _ig += 1
    gs_groups: dict[tuple[str, str, str, str, str], list[tuple[int, int]]] = {}
    for _ia, _ib, _imm_s, _r32, _r64, _gs_sz, _dst in gs_sites:
        gs_groups.setdefault((_imm_s, _r32, _r64, _gs_sz, _dst), []).append((_ia, _ib))
    gs_helpers: list[tuple[int, str, str, str, str, str]] = []
    for (_imm_s, _r32, _r64, _gs_sz, _dst), _slist in sorted(gs_groups.items(), key=lambda kv: -len(kv[1])):
        _site_b = (6 if _r32.startswith("r") else 5) + (4 if _gs_sz == "q" else 3)
        _hlp_b = _site_b + 1
        _save = len(_slist) * (_site_b - 5) - _hlp_b
        if len(_slist) >= 3 and _save >= 4:
            _gid = len(gs_helpers)
            gs_helpers.append((_gid, _imm_s, _r32, _r64, _gs_sz, _dst))
            est_saved += _save
            for _ia, _ib in _slist:
                out_lines[_ia] = ""
                deleted_lines.add(_ia)
                _np = _ib + 1
                while _np < _n_ol and not out_lines[_np].strip():
                    _np += 1
                if _np < _n_ol and out_lines[_np].strip() == "#NO_APP":
                    for _ap in range(_ia + 1, _ib):
                        if out_lines[_ap].strip() == "#APP":
                            out_lines[_ap] = ""
                            deleted_lines.add(_ap)
                    out_lines[_np] = ""
                    deleted_lines.add(_np)
                out_lines[_ib] = f"\tcallq\t{pfx}gs_{_gid}"

    # Pass 0c (`__pn_cr8_*` IRQL raise+check leaf helpers): fold repeated
    # `movl $imm, %eax; [#APP;] movq %rax, %cr8; [#NO_APP;] cmpl $0, __nt_rva_0+16543072(%rip)`
    # (16 B, 15 B post-push/pop) into `callq __pn_cr8_<id>` (5 B). `retq` preserves EFLAGS.
    _cr8_imm_re = re.compile(r"^movl\t\$(0x[0-9a-fA-F]+|\d+),\s+%eax$")
    _cr8_cmp_re = re.compile(r"^cmpl\t\$0,\s+__nt_rva_0\+\d+\(%rip\)$")
    cr8_sites: list[tuple[int, int, int, str, str]] = []
    _in_fn_c = False
    _in_body_c = False
    _ic = 0
    while _ic < _n_ol:
        if _ic in skip_seh_lines:
            _in_fn_c = False; _in_body_c = False; _ic += 1; continue
        _stc = out_lines[_ic].strip()
        if _stc.startswith(".seh_proc"):
            _in_fn_c = True; _in_body_c = False; _ic += 1; continue
        if _stc.startswith(".seh_endproc"):
            _in_fn_c = False; _in_body_c = False; _ic += 1; continue
        if _in_fn_c and _stc.startswith(".seh_endprologue"):
            _in_body_c = True; _ic += 1; continue
        if _in_fn_c and _stc.startswith(".seh_startepilogue"):
            _in_body_c = False; _ic += 1; continue
        if not (_in_fn_c and _in_body_c) or _ic in deleted_lines:
            _ic += 1; continue
        _mc1 = _cr8_imm_re.match(_stc.split("#", 1)[0].strip())
        if _mc1 is not None:
            _c_imm = _mc1.group(1)
            _c_val = int(_c_imm, 0)
            if 0 <= _c_val <= 15:
                _jc = _ic + 1
                while _jc < _n_ol:
                    _stj = out_lines[_jc].strip()
                    if not _stj or _stj == "#APP" or _stj.startswith("//") or _jc in deleted_lines:
                        _jc += 1; continue
                    break
                if _jc < _n_ol and _jc not in skip_seh_lines and out_lines[_jc].strip().split("#", 1)[0].strip() == "movq\t%rax, %cr8":
                    _kc = _jc + 1
                    while _kc < _n_ol:
                        _stk = out_lines[_kc].strip()
                        if not _stk or _stk == "#NO_APP" or _stk.startswith("//") or _kc in deleted_lines:
                            _kc += 1; continue
                        break
                    if _kc < _n_ol and _kc not in skip_seh_lines:
                        _cmp_s = out_lines[_kc].strip().split("#", 1)[0].strip()
                        if _cr8_cmp_re.match(_cmp_s):
                            cr8_sites.append((_ic, _jc, _kc, _c_imm, _cmp_s))
                            _ic = _kc + 1
                            continue
        _ic += 1
    cr8_groups: dict[tuple[str, str], list[tuple[int, int, int]]] = {}
    for _ia, _ib, _ik, _c_imm, _cmp_s in cr8_sites:
        cr8_groups.setdefault((_c_imm, _cmp_s), []).append((_ia, _ib, _ik))
    cr8_helpers: list[tuple[int, str, str]] = []
    for (_c_imm, _cmp_s), _slist in sorted(cr8_groups.items(), key=lambda kv: -len(kv[1])):
        _save_c = len(_slist) * 10 - 15
        if len(_slist) >= 3 and _save_c >= 8:
            _cid = len(cr8_helpers)
            cr8_helpers.append((_cid, _c_imm, _cmp_s))
            est_saved += _save_c
            for _ia, _ib, _ik in _slist:
                for _p in range(_ia, _ik):
                    out_lines[_p] = ""
                    deleted_lines.add(_p)
                out_lines[_ik] = f"\tcallq\t{pfx}cr8_{_cid}"

    # Pass 0c_t (`{pfx}tcr8_*`): fold `movq %cr8, %rXX; callq {pfx}cr8_<id>` (9 B)
    # into `callq {pfx}tcr8_<tid>` (5 B; helper `movq %cr8, %rXX; jmp {pfx}cr8_<id>` = 9 B).
    _tcr8_re = re.compile(r"^movq\t%cr8,\s+(%r[a-z0-9]+)$")
    _tcr8_call_re = re.compile(rf"^callq\t({re.escape(pfx)}cr8_\d+)$")
    tcr8_groups: dict[tuple[str, str], list[tuple[int, int]]] = {}
    _it = 0
    while _it < _n_ol:
        if _it in skip_seh_lines or _it in deleted_lines:
            _it += 1; continue
        _mt = _tcr8_re.match(out_lines[_it].strip())
        if _mt is not None:
            _dreg = _mt.group(1)
            _jt = _it + 1
            _ok_gap = True
            while _jt < _n_ol:
                _stj = out_lines[_jt].strip()
                if _jt in deleted_lines or not _stj or _stj in ("#APP", "#NO_APP") or _stj.startswith("//"):
                    _jt += 1; continue
                if _stj.endswith(":") or _stj.startswith(".") or _jt in skip_seh_lines:
                    _ok_gap = False
                break
            if _ok_gap and _jt < _n_ol:
                _mc = _tcr8_call_re.match(out_lines[_jt].strip())
                if _mc is not None:
                    tcr8_groups.setdefault((_dreg, _mc.group(1)), []).append((_it, _jt))
                    _it = _jt + 1
                    continue
        _it += 1
    tcr8_helpers: list[tuple[int, str, str]] = []
    for (_dreg, _ctgt), _tlist in sorted(tcr8_groups.items(), key=lambda kv: -len(kv[1])):
        _save_t = len(_tlist) * 4 - 9
        if len(_tlist) >= 3 and _save_t >= 3:
            _tid = len(tcr8_helpers)
            tcr8_helpers.append((_tid, _dreg, _ctgt))
            est_saved += _save_t
            for _ia, _ib in _tlist:
                out_lines[_ia] = ""
                deleted_lines.add(_ia)
                out_lines[_ib] = f"\tcallq\t{pfx}tcr8_{_tid}"

    # Pass 0c_w (`__pn_wcr8_*`): fold repeated IRQL writes
    # `andl $15, %eX; [#APP;] movq %rX, %cr8; [#NO_APP;]` (7-8 B) and
    # `movl $0..15, %eX; [#APP;] movq %rX, %cr8; [#NO_APP;]` (9-10 B) into
    # `callq __pn_wcr8_<id>` (5 B). Exact EFLAGS preservation, zero stack delta.
    _wcr8_op_re = re.compile(r"^(andl|movl)\t\$(0x[0-9a-fA-F]+|\d+),\s+%([a-z0-9]+)$")
    _wcr8_wr_re = re.compile(r"^movq\t%([a-z0-9]+),\s+%cr8$")
    wcr8_sites: list[tuple[int, int, str, str, str, str]] = []
    _in_fn_w = False
    _in_body_w = False
    _iw = 0
    while _iw < _n_ol:
        if _iw in skip_seh_lines:
            _in_fn_w = False; _in_body_w = False; _iw += 1; continue
        _stw = out_lines[_iw].strip()
        if _stw.startswith(".seh_proc"):
            _in_fn_w = True; _in_body_w = False; _iw += 1; continue
        if _stw.startswith(".seh_endproc"):
            _in_fn_w = False; _in_body_w = False; _iw += 1; continue
        if _in_fn_w and _stw.startswith(".seh_endprologue"):
            _in_body_w = True; _iw += 1; continue
        if _in_fn_w and _stw.startswith(".seh_startepilogue"):
            _in_body_w = False; _iw += 1; continue
        if not (_in_fn_w and _in_body_w) or _iw in deleted_lines:
            _iw += 1; continue
        _mw1 = _wcr8_op_re.match(_stw.split("#", 1)[0].strip())
        if _mw1 is not None:
            _wop, _wimm_s, _wr32 = _mw1.group(1), _mw1.group(2), _mw1.group(3)
            _wval = int(_wimm_s, 0)
            _wr64 = _gs_r32_to_64.get(_wr32)
            _imm_ok = (_wop == "andl" and _wval == 15) or (_wop == "movl" and 0 <= _wval <= 15)
            if _wr64 is not None and _imm_ok:
                _jw = _iw + 1
                while _jw < _n_ol:
                    _stj = out_lines[_jw].strip()
                    if not _stj or _stj == "#APP" or _stj.startswith("//") or _jw in deleted_lines:
                        _jw += 1; continue
                    break
                if _jw < _n_ol and _jw not in skip_seh_lines and _jw not in deleted_lines:
                    _mw2 = _wcr8_wr_re.match(out_lines[_jw].strip().split("#", 1)[0].strip())
                    if _mw2 is not None and _mw2.group(1) == _wr64:
                        wcr8_sites.append((_iw, _jw, _wop, _wimm_s, _wr32, _wr64))
                        _iw = _jw + 1
                        continue
        _iw += 1
    wcr8_groups: dict[tuple[str, str, str, str], list[tuple[int, int]]] = {}
    for _ia, _ib, _wop, _wimm_s, _wr32, _wr64 in wcr8_sites:
        wcr8_groups.setdefault((_wop, _wimm_s, _wr32, _wr64), []).append((_ia, _ib))
    wcr8_helpers: list[tuple[int, str, str, str, str]] = []
    for (_wop, _wimm_s, _wr32, _wr64), _slist in sorted(wcr8_groups.items(), key=lambda kv: -len(kv[1])):
        _is_ext = _wr64.startswith(("r8", "r9", "r1"))
        _site_b = (8 if _is_ext else 7) if _wop == "andl" else (10 if _is_ext else 9)
        _hlp_b = _site_b + 1
        _save_w = len(_slist) * (_site_b - 5) - _hlp_b
        if len(_slist) >= 3 and _save_w >= 4:
            _wid = len(wcr8_helpers)
            wcr8_helpers.append((_wid, _wop, _wimm_s, _wr32, _wr64))
            est_saved += _save_w
            for _ia, _ib in _slist:
                for _p in range(_ia, _ib):
                    if _p == _ia or out_lines[_p].strip() in ("", "#APP", "#NO_APP"):
                        out_lines[_p] = ""
                        deleted_lines.add(_p)
                _pk = _ib + 1
                while _pk < _n_ol and out_lines[_pk].strip() in ("", "#NO_APP"):
                    if out_lines[_pk].strip() == "#NO_APP":
                        out_lines[_pk] = ""
                        deleted_lines.add(_pk)
                        break
                    _pk += 1
                out_lines[_ib] = f"\tcallq\t{pfx}wcr8_{_wid}"

    # Pass 1 (tail-call setup outliner): outline repeated `<setup insns>; callq <sym>`
    # BEFORE pure-body outlining because folding `callq <sym>` -> `jmp <sym>` saves an extra
    # 5 B/site with zero extra stack depth and exact `%rsp % 16 == 8` alignment at `<sym>`.
    t_sites: list[tuple[list[int], list[str], list[int], int, str]] = []
    in_text = True
    in_fn = False
    in_body = False
    in_app = False
    prev_lock = False
    cur_li: list[int] = []
    cur_ins: list[str] = []
    cur_bsz: list[int] = []
    for idx, ln in enumerate(out_lines):
        if ln == "":
            continue
        st = ln.strip()
        if not st or st.startswith("#") or st.startswith("//"):
            if st.startswith("#APP"):
                in_app = True
                cur_li.clear(); cur_ins.clear(); cur_bsz.clear()
            elif st.startswith("#NO_APP"):
                in_app = False
                cur_li.clear(); cur_ins.clear(); cur_bsz.clear()
            continue
        if in_app:
            continue
        if st.startswith((".text", ".section .text", ".section\t.text")):
            in_text = True; cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
        if st.startswith((".section", ".data", ".rdata", ".rodata", ".bss", ".xdata", ".pdata", ".drectve", ".ident")):
            in_text = False; in_fn = False; in_body = False; cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
        if not in_text:
            continue
        in_seh_p1 = idx in skip_seh_lines
        if st.startswith(".seh_proc"):
            in_fn = True; in_body = False; cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
        if st.startswith(".seh_endproc"):
            in_fn = False; in_body = False; cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
        if in_fn:
            if st.startswith(".seh_endprologue"):
                in_body = True; cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
            if st.startswith(".seh_"):
                in_body = False; cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
            if not in_body:
                cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
        if st.startswith(".") or st.endswith(":"):
            cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
        norm = st.split("#", 1)[0].strip()
        if not norm:
            cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
        if prev_lock:
            prev_lock = False
            cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
        mn = norm.split(None, 1)[0]
        if mn == "lock":
            if len(norm.split(None, 1)) == 1:
                prev_lock = True
            cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
        cm = _OL_CALL_SYM_RE.match(norm)
        if cm is not None:
            tgt = cm.group(1)
            if cur_ins and not tgt.startswith(_OL_FORBID_CALL_PFX):
                t_sites.append((list(cur_li[-16:]), list(cur_ins[-16:]), list(cur_bsz[-16:]), idx, tgt))
            cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
        if (
            _OL_UNSAFE_MN_RE.match(mn)
            or ".L" in norm
            or "LBB" in norm
            or _OL_SYM_IMM_RE.search(norm)
            or "lock " in norm
            or ":" in norm
        ):
            cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
        # Inside `.seh_handler` procs, Pass 1 only absorbs non-faulting reg/imm/lea/stack (`%rsp`/`%rbp`)
        # setup instructions before `callq <sym>` within the same `.Ltmp` scope (zero stack delta via `jmp`).
        if in_seh_p1 and (
            _OL_SEH_UNSAFE_MN_RE.match(mn)
            or (
                not mn.startswith("lea")
                and "(" in norm
                and not (norm.count("(") == 1 and ("(%rsp)" in norm or ("(%rbp)" in norm and idx in rbp_seh_lines)))
            )
        ):
            cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
        rw = _rewrite_ol_rsp_ins(norm)
        if rw is None:
            cur_li.clear(); cur_ins.clear(); cur_bsz.clear(); continue
        cur_li.append(idx); cur_ins.append(rw); cur_bsz.append(0)

    # Measure exact encoded x86-64 lengths once across all unique Pass-1 instructions.
    exact_sizes: dict[str, int] = {}
    if clang_exe is not None and t_sites:
        uniq_t = {x for _, ins, _, _, _ in t_sites for x in ins}
        exact_sizes = _measure_x64_insn_bytes(uniq_t, clang_exe)
        for l_idxs, ins, bsz, _, _ in t_sites:
            for k, x in enumerate(ins):
                rsz = exact_sizes[x]
                bsz[k] = rsz if l_idxs[k] in skip_seh_lines else _pp_encoded_bytes(x, rsz)
    else:
        for l_idxs, ins, bsz, _, _ in t_sites:
            for k, x in enumerate(ins):
                rsz = _estimate_x64_insn_bytes(x)
                bsz[k] = rsz if l_idxs[k] in skip_seh_lines else _pp_encoded_bytes(x, rsz)

    t_freq: dict[tuple[str, tuple[str, ...]], int] = {}
    t_pb: dict[tuple[str, tuple[str, ...]], int] = {}
    for _, ins, bsz, _, tgt in t_sites:
        L = len(ins)
        for k in range(1, L + 1):
            pb = sum(bsz[L - k :])
            if pb < 2:
                continue
            key = (tgt, tuple(ins[L - k :]))
            t_freq[key] = t_freq.get(key, 0) + 1
            prev_pb = t_pb.get(key)
            if prev_pb is None or pb < prev_pb:
                t_pb[key] = pb
    t_cands = [
        (cnt * t_pb[key] - (t_pb[key] + 5), len(key[1]), key)
        for key, cnt in t_freq.items()
        if cnt >= 2 and cnt * t_pb[key] - (t_pb[key] + 5) >= 4
    ]
    t_helpers: list[tuple[str, tuple[str, ...]]] = []
    if t_cands:
        t_cands.sort(reverse=True)
        t_by_len: dict[int, set[tuple[str, tuple[str, ...]]]] = {}
        for _, klen, key in t_cands[:300000]:
            t_by_len.setdefault(klen, set()).add(key)
        t_used = bytearray(len(t_sites))
        for klen in sorted(t_by_len.keys(), reverse=True):
            pset = t_by_len[klen]
            occ_t: dict[tuple[str, tuple[str, ...]], list[int]] = {}
            for si, (_, ins, _, _, tgt) in enumerate(t_sites):
                if t_used[si] or len(ins) < klen:
                    continue
                key = (tgt, tuple(ins[len(ins) - klen :]))
                if key in pset:
                    occ_t.setdefault(key, []).append(si)
            for key in sorted(occ_t.keys(), key=lambda k: len(occ_t[k]) * t_pb[k], reverse=True):
                acc_t = [si for si in occ_t[key] if not t_used[si]]
                pb = t_pb[key]
                save_t = len(acc_t) * pb - (pb + 5)
                if len(acc_t) >= 2 and save_t >= 4:
                    tid = len(t_helpers)
                    t_helpers.append(key)
                    est_saved += save_t
                    for si in acc_t:
                        t_used[si] = 1
                        l_idxs, _, _, call_idx, _ = t_sites[si]
                        for p in l_idxs[len(l_idxs) - klen :]:
                            out_lines[p] = ""
                            deleted_lines.add(p)
                        out_lines[call_idx] = f"\tcallq\t{pfx}ol_t_{tid}"

    # Pass 3 (unwind-exact shared epilogues via Win64 UNWIND_INFO v2 UWOP_EPILOG):
    # Share repeated `[.seh_startepilogue;] [addq $imm, %rsp;] popq ...; [.seh_endepilogue;] retq`
    # (Pass 3: `__pn_epi_*`), `[rax-only prefix]; addq/popq/retq` (Pass 3x: `__pn_epix_*` with
    # `EpilogSize = .Le - .Lreal`), and `[addq $imm, %rsp;] popq ...; jmp <sym>` (Pass 3t: `__pn_epit_*`)
    # tails after `.seh_endprologue` into single `.pdata`/`.xdata`-backed stubs.
    _epi_reg_num = {"rbx": 3, "rbp": 5, "rsi": 6, "rdi": 7, "r12": 12, "r13": 13, "r14": 14, "r15": 15}
    _epi_add_re = re.compile(r"^addq\s+\$(-?(?:0x[0-9a-fA-F]+|\d+)),\s+%rsp$")
    _epi_pop_re = re.compile(r"^popq\s+%(rbx|rbp|rsi|rdi|r12|r13|r14|r15)$")
    _epi_tail_jmp_re = re.compile(r'^jmp\s+("?[^\s*."][^"\s]*"?)$')
    _epix_safe_pfx_re = re.compile(
        r"^(?:"
        r"xorl\s+%eax,\s+%eax"
        r"|mov[lq]\s+\$-?(?:0x[0-9a-fA-F]+|\d+),\s+%(?:eax|rax)"
        r"|movb\s+\$-?(?:0x[0-9a-fA-F]+|\d+),\s+%al"
        r"|movq\s+%(?:rax|rbx|rcx|rdx|rsi|rdi|rbp|r(?:[89]|1[0-5])),\s+%rax"
        r"|movl\s+%(?:eax|ebx|ecx|edx|esi|edi|ebp|r(?:[89]|1[0-5])d),\s+%eax"
        r"|movz(?:bl|wl|bq|wq)\s+%(?:al|bl|cl|dl|sil|dil|bpl|r(?:[89]|1[0-5])[bw]|ax|bx|cx|dx|si|di|bp),\s+%(?:eax|rax)"
        r"|(?:inc|dec|neg|not)[lq]\s+%(?:eax|rax)"
        r"|set(?:e|ne|b|ae|be|a|l|ge|le|g|s|ns|o|no)\s+%al"
        r")$"
    )
    epi_sites: list[tuple[list[int], int, tuple[str, ...], int]] = []
    epit_sites: list[tuple[list[int], int, tuple[str, ...], str, int]] = []
    in_fn = False
    in_body = False
    for ridx, rln in enumerate(out_lines):
        st = rln.strip()
        if not st or st.startswith("#") or st.startswith("//"):
            continue
        if ridx in skip_seh_lines:
            continue
        if st.startswith(".seh_proc"):
            in_fn = True; in_body = False; continue
        if st.startswith(".seh_endproc"):
            in_fn = False; in_body = False; continue
        if not in_fn:
            continue
        if st.startswith(".seh_endprologue"):
            in_body = True; continue
        if not in_body:
            continue
        norm = st.split("#", 1)[0].strip()
        is_ret = norm == "retq"
        tail_sym = ""
        if not is_ret:
            mtj = _epi_tail_jmp_re.match(norm)
            if mtj is None:
                continue
            cand_sym = mtj.group(1)
            cs_u = cand_sym.strip('"')
            if (
                cs_u.startswith((".", "LBB", f"{pfx}epi", f"{pfx}epit", f"{pfx}epix"))
                or cs_u.startswith(_OL_FORBID_CALL_PFX)
            ):
                continue
            tail_sym = cand_sym
        # Walk backwards strictly across uninterrupted popq + optional addq $imm, %rsp.
        matched_idxs: list[int] = [ridx]
        pops_rev: list[str] = []
        imm_val = 0
        saw_add = False
        saw_end_epi = False
        j = ridx - 1
        while j >= 0:
            jst = out_lines[j].strip()
            if not jst or jst.startswith("#") or jst.startswith("//"):
                j -= 1
                continue
            jnorm = jst.split("#", 1)[0].strip()
            if jnorm == ".seh_endepilogue" and not saw_end_epi and not pops_rev and not saw_add:
                saw_end_epi = True
                matched_idxs.append(j)
                j -= 1
                continue
            if jnorm == ".seh_startepilogue":
                matched_idxs.append(j)
                break
            if jnorm.startswith(".") or jnorm.endswith(":"):
                break
            if not saw_add:
                mp = _epi_pop_re.match(jnorm)
                if mp is not None and len(pops_rev) < 8:
                    pops_rev.append(mp.group(1))
                    matched_idxs.append(j)
                    j -= 1
                    continue
                ma = _epi_add_re.match(jnorm)
                if ma is not None:
                    iv = int(ma.group(1), 0)
                    if iv > 0 and (iv % 8) == 0 and iv <= 524280:
                        imm_val = iv
                        saw_add = True
                        matched_idxs.append(j)
                        j -= 1
                        continue
            break
        pops = list(reversed(pops_rev))
        matched_idxs.reverse()
        if pops or imm_val > 0:
            epi_len = (0 if imm_val == 0 else (4 if imm_val <= 127 else 7))
            epi_len += sum(1 if r in ("rbx", "rbp", "rsi", "rdi") else 2 for r in pops)
            epi_len += 1 if is_ret else 5  # retq (1 B) or jmp rel32 (5 B)
            if is_ret:
                if 6 <= epi_len <= 255:
                    epi_sites.append((matched_idxs, imm_val, tuple(pops), epi_len))
            else:
                if 8 <= epi_len <= 255:
                    epit_sites.append((matched_idxs, imm_val, tuple(pops), tail_sym, epi_len))

    # Pass 3x (`__pn_epix_*`, unwind-exact %rax-only prefix + epilogue):
    # Only emits when strictly profitable ABOVE Pass 3 (accounting for full .pdata+.xdata+stub cost).
    epi_base_counts: dict[tuple[int, tuple[str, ...]], int] = {}
    for _idxs, iv, pops_t, _elen in epi_sites:
        epi_base_counts[(iv, pops_t)] = epi_base_counts.get((iv, pops_t), 0) + 1
    epix_groups: dict[tuple[tuple[str, ...], int, tuple[str, ...], int, int], list[tuple[list[int], list[int]]]] = {}
    for idxs, iv, pops_t, elen in epi_sites:
        # Walk backwards up to 2 pure non-faulting %rax/%eax/%al-only prefix instructions.
        p_idxs: list[int] = []
        p_ins: list[str] = []
        k = idxs[0] - 1
        while k >= 0 and len(p_ins) < 2:
            kst = out_lines[k].strip()
            if not kst or kst.startswith(("#", "//")):
                k -= 1
                continue
            knorm = kst.split("#", 1)[0].strip()
            if knorm.startswith(".") or knorm.endswith(":") or "(" in knorm or "%rsp" in knorm:
                break
            if _epix_safe_pfx_re.match(knorm):
                p_idxs.append(k)
                p_ins.append("\t".join(knorm.split(None, 1)))
                k -= 1
                continue
            break
        if p_ins:
            p_idxs.reverse()
            p_ins.reverse()
            plen = sum(exact_sizes.get(x, _estimate_x64_insn_bytes(x)) for x in p_ins)
            if plen >= 2:
                epix_groups.setdefault((tuple(p_ins), iv, pops_t, plen, elen), []).append((p_idxs, idxs))

    epix_helpers: list[tuple[int, tuple[str, ...], int, tuple[str, ...], int]] = []
    used_epi_sites: set[int] = set()
    for (p_ins_t, iv, pops_t, plen, elen), pair_list in sorted(
        epix_groups.items(), key=lambda kv: -len(kv[1]) * kv[0][3]
    ):
        cnt = len(pair_list)
        if cnt < 4:
            continue
        meta_cost = 12 + (16 if iv > 128 else 12) + plen + elen
        # Compare strictly against Pass 3 if Pass 3 would already outline `(iv, pops_t)`.
        p3_would_outline = epi_base_counts.get((iv, pops_t), 0) >= 3
        net_vs_p3 = (cnt * plen - meta_cost) if p3_would_outline else (cnt * (plen + elen - 5) - meta_cost)
        if net_vs_p3 >= 8:
            xid = len(epix_helpers)
            epix_helpers.append((xid, p_ins_t, iv, pops_t, elen))
            est_saved += cnt * (plen + elen - 5) - (plen + elen)
            for p_idxs, m_idxs in pair_list:
                used_epi_sites.add(m_idxs[-1])
                for p in p_idxs:
                    out_lines[p] = ""
                for p in m_idxs[:-1]:
                    out_lines[p] = ""
                out_lines[m_idxs[-1]] = f"\tjmp\t{pfx}epix_{xid}"

    epi_groups: dict[tuple[int, tuple[str, ...], int], list[list[int]]] = {}
    for idxs, iv, pops_t, elen in epi_sites:
        if idxs[-1] in used_epi_sites:
            continue
        epi_groups.setdefault((iv, pops_t, elen), []).append(idxs)

    epi_helpers: list[tuple[int, int, tuple[str, ...], int]] = []
    for (iv, pops_t, elen), idxs_list in sorted(epi_groups.items(), key=lambda kv: -len(kv[1]) * (kv[0][2] - 5)):
        cnt = len(idxs_list)
        # Account for 12 B .pdata + ~16 B .xdata + elen B stub text.
        meta_cost = 12 + (16 if iv > 128 else 12) + elen
        net = cnt * (elen - 5) - meta_cost
        if cnt >= 3 and net >= 8:
            eid = len(epi_helpers)
            epi_helpers.append((eid, iv, pops_t, elen))
            est_saved += cnt * (elen - 5) - elen
            for m_idxs in idxs_list:
                used_epi_sites.add(m_idxs[-1])
                for p in m_idxs[:-1]:
                    out_lines[p] = ""
                out_lines[m_idxs[-1]] = f"\tjmp\t{pfx}epi_{eid}"

    # Fallback: share pure `popq ...; retq` tails after unique `addq $imm, %rsp`.
    pop_suffix_groups: dict[tuple[tuple[str, ...], int], list[list[int]]] = {}
    for idxs, _iv, pops_t, _elen in epi_sites:
        if idxs[-1] in used_epi_sites or not pops_t:
            continue
        p_elen = sum(1 if r in ("rbx", "rbp", "rsi", "rdi") else 2 for r in pops_t) + 1
        if 6 <= p_elen <= 255:
            p_idxs = [p for p in idxs if out_lines[p].strip().split("#", 1)[0].strip() in (".seh_endepilogue", "retq") or _epi_pop_re.match(out_lines[p].strip().split("#", 1)[0].strip())]
            if len(p_idxs) >= len(pops_t) + 1:
                pop_suffix_groups.setdefault((pops_t, p_elen), []).append(p_idxs)
    for (pops_t, p_elen), idxs_list in sorted(pop_suffix_groups.items(), key=lambda kv: -len(kv[1]) * (kv[0][1] - 5)):
        cnt = len(idxs_list)
        meta_cost = 24 + p_elen
        net = cnt * (p_elen - 5) - meta_cost
        if cnt >= 4 and net >= 8:
            eid = len(epi_helpers)
            epi_helpers.append((eid, 0, pops_t, p_elen))
            est_saved += cnt * (p_elen - 5) - p_elen
            for m_idxs in idxs_list:
                for p in m_idxs[:-1]:
                    out_lines[p] = ""
                out_lines[m_idxs[-1]] = f"\tjmp\t{pfx}epi_{eid}"

    # Pass 3t (`__pn_epit_*`, unwind-exact tail-call epilogues `[addq $iv, %rsp;] popq ...; jmp <sym>`):
    epit_groups: dict[tuple[int, tuple[str, ...], str, int], list[list[int]]] = {}
    for idxs, iv, pops_t, tsym, elen in epit_sites:
        epit_groups.setdefault((iv, pops_t, tsym, elen), []).append(idxs)
    epit_helpers: list[tuple[int, int, tuple[str, ...], str, int]] = []
    for (iv, pops_t, tsym, elen), idxs_list in sorted(epit_groups.items(), key=lambda kv: -len(kv[1]) * (kv[0][3] - 5)):
        cnt = len(idxs_list)
        meta_cost = 12 + (16 if iv > 128 else 12) + elen
        net = cnt * (elen - 5) - meta_cost
        if cnt >= 3 and net >= 8:
            tid = len(epit_helpers)
            epit_helpers.append((tid, iv, pops_t, tsym, elen))
            est_saved += cnt * (elen - 5) - elen
            for m_idxs in idxs_list:
                for p in m_idxs[:-1]:
                    out_lines[p] = ""
                out_lines[m_idxs[-1]] = f"\tjmp\t{pfx}epit_{tid}"

    # Pass 2 (pure-body leaf outliner): outline remaining straight-line runs into `retq` helpers.
    runs: list[tuple[list[int], list[str], list[int]]] = []
    in_text = True
    in_fn = False
    in_body = False
    in_app = False
    prev_lock = False
    cur_li = []
    cur_ins = []
    cur_bsz = []

    def _flush() -> None:
        if cur_ins:
            runs.append((list(cur_li), list(cur_ins), list(cur_bsz)))
        cur_li.clear()
        cur_ins.clear()
        cur_bsz.clear()

    for idx, ln in enumerate(out_lines):
        if ln == "":
            _flush()
            continue
        st = ln.strip()
        if not st or st.startswith("#") or st.startswith("//"):
            if st.startswith("#APP"):
                in_app = True
                _flush()
            elif st.startswith("#NO_APP"):
                in_app = False
                _flush()
            continue
        if in_app:
            continue
        if st.startswith((".text", ".section .text", ".section\t.text")):
            in_text = True
            _flush()
            continue
        if st.startswith((".section", ".data", ".rdata", ".rodata", ".bss", ".xdata", ".pdata", ".drectve", ".ident")):
            in_text = False
            in_fn = False
            in_body = False
            _flush()
            continue
        if not in_text:
            continue
        in_seh_proc_p2 = idx in skip_seh_lines
        if st.startswith(".seh_proc"):
            in_fn = True
            in_body = False
            _flush()
            continue
        if st.startswith(".seh_endproc"):
            in_fn = False
            in_body = False
            _flush()
            continue
        if in_fn:
            if st.startswith(".seh_endprologue"):
                in_body = True
                _flush()
                continue
            if st.startswith(".seh_"):
                in_body = False
                _flush()
                continue
            if not in_body:
                continue
        if st.startswith(".") or st.endswith(":"):
            _flush()
            continue
        norm = st.split("#", 1)[0].strip()
        if not norm:
            _flush()
            continue
        mn = norm.split(None, 1)[0]
        if prev_lock:
            prev_lock = False
            _flush()
            continue
        if mn == "lock":
            if len(norm.split(None, 1)) == 1:
                prev_lock = True
            _flush()
            continue
        if (
            _OL_UNSAFE_MN_RE.match(mn)
            or ".L" in norm
            or "LBB" in norm
            or _OL_SYM_IMM_RE.search(norm)
            or "lock " in norm
            or ":" in norm
        ):
            _flush()
            continue
        # Inside `.seh_handler` procs, Pass 2 only outlines pure non-faulting
        # register-to-register, `lea`, or stack-only (`%rsp`/`%rbp`) ops so `.xdata`
        # SCOPE_TABLE ranges stay unwind-exact.
        if in_seh_proc_p2 and (
            _OL_SEH_UNSAFE_MN_RE.match(mn)
            or (
                not mn.startswith("lea")
                and "(" in norm
                and not (norm.count("(") == 1 and ("(%rsp)" in norm or ("(%rbp)" in norm and idx in rbp_seh_lines)))
            )
        ):
            _flush()
            continue
        rw = _rewrite_ol_rsp_ins(norm)
        if rw is None:
            _flush()
            continue
        cur_li.append(idx)
        cur_ins.append(rw)
        cur_bsz.append(0)
    _flush()

    if clang_exe is not None and runs:
        missing_p2 = {x for _, ins, _ in runs for x in ins if x not in exact_sizes}
        if missing_p2:
            exact_sizes.update(_measure_x64_insn_bytes(missing_p2, clang_exe))
        for l_idxs, ins, bsz in runs:
            for k, x in enumerate(ins):
                rsz = exact_sizes[x]
                bsz[k] = rsz if l_idxs[k] in skip_seh_lines else _pp_encoded_bytes(x, rsz)
    else:
        for l_idxs, ins, bsz in runs:
            for k, x in enumerate(ins):
                rsz = _estimate_x64_insn_bytes(x)
                bsz[k] = rsz if l_idxs[k] in skip_seh_lines else _pp_encoded_bytes(x, rsz)

    helpers: list[tuple[str, ...]] = []
    if runs:
        freq: dict[tuple[str, ...], int] = {}
        pat_bytes: dict[tuple[str, ...], int] = {}
        for _, ins, bsz in runs:
            L = len(ins)
            for n in range(1, 33):
                if L < n:
                    continue
                for i in range(0, L - n + 1):
                    pb = sum(bsz[i : i + n])
                    if pb < 6:
                        continue
                    t = tuple(ins[i : i + n])
                    freq[t] = freq.get(t, 0) + 1
                    prev_pb = pat_bytes.get(t)
                    if prev_pb is None or pb < prev_pb:
                        pat_bytes[t] = pb

        cands: list[tuple[int, int, tuple[str, ...]]] = []
        for pat, cnt in freq.items():
            if cnt < 2:
                continue
            pb = pat_bytes[pat]
            save = cnt * (pb - 5) - (pb + 1)
            if save >= 2:
                cands.append((save, len(pat), pat))
        if cands:
            cands.sort(reverse=True)
            by_len: dict[int, set[tuple[str, ...]]] = {}
            for _, plen, pat in cands[:1500000]:
                by_len.setdefault(plen, set()).add(pat)

            used = [bytearray(len(ins)) for _, ins, _ in runs]
            repls: list[tuple[int, int, int]] = []
            for plen in sorted(by_len.keys(), reverse=True):
                pset = by_len[plen]
                occ: dict[tuple[str, ...], list[tuple[int, int]]] = {}
                for ri, (_, ins, _) in enumerate(runs):
                    u = used[ri]
                    L = len(ins)
                    for i in range(0, L - plen + 1):
                        if any(u[i : i + plen]):
                            continue
                        t = tuple(ins[i : i + plen])
                        if t in pset:
                            occ.setdefault(t, []).append((ri, i))
                for pat in sorted(occ.keys(), key=lambda t: len(occ[t]) * (pat_bytes[t] - 5), reverse=True):
                    acc: list[tuple[int, int]] = []
                    for ri, i in occ[pat]:
                        u = used[ri]
                        if not any(u[i : i + plen]):
                            for k in range(i, i + plen):
                                u[k] = 1
                            acc.append((ri, i))
                    pb = pat_bytes[pat]
                    cnt = len(acc)
                    save = cnt * (pb - 5) - (pb + 1)
                    if save >= 2 and cnt >= 2:
                        hid = len(helpers)
                        helpers.append(pat)
                        est_saved += save
                        for ri, i in acc:
                            l_idxs = runs[ri][0][i : i + plen]
                            repls.append((l_idxs[0], l_idxs[-1], hid))
                    else:
                        for ri, i in acc:
                            u = used[ri]
                            for k in range(i, i + plen):
                                u[k] = 0
            for first_ln, last_ln, hid in repls:
                out_lines[first_ln] = f"\tcallq\t{pfx}ol_{hid}"
                for p in range(first_ln + 1, last_ln + 1):
                    out_lines[p] = ""
                    deleted_lines.add(p)

    # Pass 2: outline repeated consecutive `callq {pfx}ol_A; ...; callq LAST` runs
    # into tail-chained helpers (`callq A; ...; jmp LAST`) — zero extra stack depth!
    rsp_helpers: set[str] = {
        f"{pfx}ol_{hid}"
        for hid, pat in enumerate(helpers)
        if any("%rsp" in ins for ins in pat)
    }
    # Never place `flex_nm_*` or `__pn_ol_t_*` in a non-final `callq` slot: the extra 8 B
    # return address leaves `%rsp % 16 == 0` at callee entry, breaking downstream Win64
    # `movaps` (e.g. `KiSwapContext` `0x6b646f` `#GP(0)`). Final `jmp LAST` stays exact.
    p2_runs: list[tuple[list[int], list[str], list[bool]]] = []
    p2_li: list[int] = []
    p2_tgts: list[str] = []
    p2_mid_ok: list[bool] = []
    for idx, ln in enumerate(out_lines):
        if idx in deleted_lines and idx not in skip_seh_lines:
            continue
        if ln == "" or idx in skip_seh_lines:
            if len(p2_tgts) >= 2:
                p2_runs.append((list(p2_li), list(p2_tgts), list(p2_mid_ok)))
            p2_li.clear()
            p2_tgts.clear()
            p2_mid_ok.clear()
            continue
        tgt = ""
        mid_ok = False
        if ln.startswith((f"\tcallq\t{pfx}ol_", f"\tcallq\t{pfx}gs_", f"\tcallq\t{pfx}cr8_", f"\tcallq\t{pfx}tcr8_", f"\tcallq\t{pfx}wcr8_")):
            tgt = ln.split("\t")[-1]
            mid_ok = (
                tgt.startswith((f"{pfx}gs_", f"{pfx}cr8_", f"{pfx}tcr8_", f"{pfx}wcr8_"))
                or ((not tgt.startswith(f"{pfx}ol_t_")) and (tgt not in rsp_helpers))
            )
        else:
            cm2 = _OL_CALL_SYM_RE.match(ln.strip())
            if cm2 is not None and not cm2.group(1).startswith(_OL_FORBID_CALL_PFX):
                tgt = cm2.group(1)
                mid_ok = False
        if tgt:
            p2_li.append(idx)
            p2_tgts.append(tgt)
            p2_mid_ok.append(mid_ok)
            if not mid_ok:
                if len(p2_tgts) >= 2 and all(p2_mid_ok[:-1]):
                    p2_runs.append((list(p2_li), list(p2_tgts), list(p2_mid_ok)))
                p2_li.clear()
                p2_tgts.clear()
                p2_mid_ok.clear()
        else:
            if len(p2_tgts) >= 2:
                p2_runs.append((list(p2_li), list(p2_tgts), list(p2_mid_ok)))
            p2_li.clear()
            p2_tgts.clear()
            p2_mid_ok.clear()
    if len(p2_tgts) >= 2:
        p2_runs.append((list(p2_li), list(p2_tgts), list(p2_mid_ok)))

    p2_freq: dict[tuple[str, ...], int] = {}
    for _, tgts, _ in p2_runs:
        L = len(tgts)
        for n in (2, 3, 4, 5, 6, 7, 8):
            if L < n:
                continue
            for i in range(0, L - n + 1):
                t = tuple(tgts[i : i + n])
                p2_freq[t] = p2_freq.get(t, 0) + 1
    p2_cands = [
        (cnt * (5 * len(t) - 5) - (5 * len(t)), len(t), t)
        for t, cnt in p2_freq.items()
        if cnt * (5 * len(t) - 5) - (5 * len(t)) >= 5
    ]
    p2_helpers: list[tuple[str, ...]] = []
    if p2_cands:
        p2_cands.sort(reverse=True)
        p2_by_len: dict[int, set[tuple[str, ...]]] = {}
        for _, plen, t in p2_cands[:200000]:
            p2_by_len.setdefault(plen, set()).add(t)
        p2_used = [bytearray(len(tgts)) for _, tgts, _ in p2_runs]
        for plen in sorted(p2_by_len.keys(), reverse=True):
            pset = p2_by_len[plen]
            occ2: dict[tuple[str, ...], list[tuple[int, int]]] = {}
            for ri, (_, tgts, _) in enumerate(p2_runs):
                u = p2_used[ri]
                for i in range(0, len(tgts) - plen + 1):
                    if any(u[i : i + plen]):
                        continue
                    t = tuple(tgts[i : i + plen])
                    if t in pset:
                        occ2.setdefault(t, []).append((ri, i))
            for pat in sorted(occ2.keys(), key=lambda t: len(occ2[t]), reverse=True):
                acc2: list[tuple[int, int]] = []
                for ri, i in occ2[pat]:
                    u = p2_used[ri]
                    if not any(u[i : i + plen]):
                        for k in range(i, i + plen):
                            u[k] = 1
                        acc2.append((ri, i))
                save2 = len(acc2) * (5 * plen - 5) - (5 * plen)
                if save2 >= 5:
                    h2 = len(p2_helpers)
                    p2_helpers.append(pat)
                    est_saved += save2
                    for ri, i in acc2:
                        l_idxs = p2_runs[ri][0][i : i + plen]
                        out_lines[l_idxs[0]] = f"\tcallq\t{pfx}ol2_{h2}"
                        for p in l_idxs[1:]:
                            out_lines[p] = ""
                else:
                    for ri, i in acc2:
                        u = p2_used[ri]
                        for k in range(i, i + plen):
                            u[k] = 0

    if not lkf_helpers and not gs_helpers and not cr8_helpers and not tcr8_helpers and not wcr8_helpers and not helpers and not t_helpers and not p2_helpers and not epi_helpers and not epit_helpers and not epix_helpers:
        return asm_text, 0, 0
    raw_helpers: list[tuple[str, tuple[str, ...]]] = []
    for _lid, _roff, _rimm, _rtgt in lkf_helpers:
        raw_helpers.append((f"{pfx}lkf_{_lid}", (f"leaq\t{_roff}(%rsp), %r10", f"movl\t${_rimm}, %r11d", f"jmp\t{_rtgt}")))
    for _gid, _imm_s, _r32, _r64, _gs_sz, _dst in gs_helpers:
        raw_helpers.append((f"{pfx}gs_{_gid}", (f"movl\t${_imm_s}, %{_r32}", f"mov{_gs_sz}\t%gs:(%{_r64}), %{_dst}", "retq")))
    for _cid, _c_imm, _cmp_s in cr8_helpers:
        raw_helpers.append((f"{pfx}cr8_{_cid}", (f"movl\t${_c_imm}, %eax", "movq\t%rax, %cr8", _cmp_s, "retq")))
    for _tid, _dreg, _ctgt in tcr8_helpers:
        raw_helpers.append((f"{pfx}tcr8_{_tid}", (f"movq\t%cr8, {_dreg}", f"jmp\t{_ctgt}")))
    for _wid, _wop, _wimm_s, _wr32, _wr64 in wcr8_helpers:
        raw_helpers.append((f"{pfx}wcr8_{_wid}", (f"{_wop}\t${_wimm_s}, %{_wr32}", f"movq\t%{_wr64}, %cr8", "retq")))
    for hid, pat in enumerate(helpers):
        raw_helpers.append((f"{pfx}ol_{hid}", pat + ("retq",)))
    for tid, (tgt, pat) in enumerate(t_helpers):
        raw_helpers.append((f"{pfx}ol_t_{tid}", pat + (f"jmp\t{tgt}",)))
    for h2, pat in enumerate(p2_helpers):
        raw_helpers.append((f"{pfx}ol2_{h2}", tuple(f"callq\t{tgt}" for tgt in pat[:-1]) + (f"jmp\t{pat[-1]}",)))
    pp_sizes = {x: _pp_encoded_bytes(x, sz) for x, sz in exact_sizes.items()} if exact_sizes else None
    folded_lines, n_ff, n_pf = _suffix_fold_helpers(
        raw_helpers,
        min_jmp_save=1,
        insn_sizes=pp_sizes,
        sym_prefix=pfx,
        allow_rel8=True,
    )
    folded_lines, n_hh, hh_saved = _outline_helper_pool_prefixes(
        folded_lines,
        exact_sizes=exact_sizes,
        clang_exe=clang_exe,
        sym_prefix=pfx,
    )
    est_saved += hh_saved
    # Pass 4 (zero-.pdata, non-RSP canonicalized `callq A; callq B` -> `callq __pn_cc_k`):
    # Runs after `_suffix_fold_helpers` so alias labels resolving to the same `__pn_sf_*`
    # entry share a single pattern key, and transitively verifies `canon(A)` never touches
    # `%rsp`/`%esp`/`%sp` or calls/jumps to any non-safe target.
    p4_canon: dict[str, str] = {}
    p4_body: dict[str, list[str]] = {}
    pending_lbls: list[str] = []
    active_lbls: list[str] = []
    for fln in folded_lines:
        fst = fln.strip()
        if not fst:
            continue
        if fst.endswith(":"):
            pending_lbls.append(fst[:-1])
            continue
        if pending_lbls:
            c0 = pending_lbls[0]
            for lb in pending_lbls:
                p4_canon[lb] = c0
                p4_body[lb] = []
            active_lbls.extend(pending_lbls)
            pending_lbls.clear()
        for lb in active_lbls:
            p4_body[lb].append(fst)
        if fst == "retq" or fst.startswith("jmp\t"):
            active_lbls.clear()
    p4_safe_mid: set[str] = set()
    _P4_LEAF_RT = frozenset({"flex_sarg_ld8", "flex_sarg_ld16", "flex_sarg_ld32", "flex_sarg_ld64", "flex_memset_6c3a40"})
    def _p4_is_safe_sym(sym: str) -> bool:
        return sym in p4_safe_mid or sym in _P4_LEAF_RT

    for _ in range(16):
        added_p4 = False
        for lb, blines in p4_body.items():
            if lb in p4_safe_mid or not blines:
                continue
            ok = True
            for bi_ln in blines:
                if "%rsp" in bi_ln or "%esp" in bi_ln or "%sp" in bi_ln:
                    ok = False
                    break
                if bi_ln.startswith(("movaps", "movdqa")):
                    ok = False
                    break
                if bi_ln.startswith(("callq\t", "jmp\t")):
                    jt = bi_ln.split("\t", 1)[1]
                    jt_c = p4_canon.get(jt, jt)
                    if not _p4_is_safe_sym(jt_c):
                        ok = False
                        break
            if ok:
                p4_safe_mid.add(lb)
                added_p4 = True
        if not added_p4:
            break

    p4_bad_pfx = _OL_FORBID_CALL_PFX + (f"{pfx}cc_", f"{pfx}epi_", f"{pfx}epit_", f"{pfx}epix_")
    p4_occs: dict[tuple[str, str], list[tuple[int, int]]] = {}
    prev_p4: tuple[int, str] | None = None
    for idx, ln in enumerate(out_lines):
        if ln == "":
            continue
        if idx in skip_seh_lines:
            prev_p4 = None
            continue
        cm4 = _OL_CALL_SYM_RE.match(ln.strip())
        if cm4 is None:
            prev_p4 = None
            continue
        sym4 = cm4.group(1)
        if sym4.startswith(p4_bad_pfx):
            prev_p4 = None
            continue
        csym4 = p4_canon.get(sym4, sym4)
        if prev_p4 is not None:
            p_idx, p_csym = prev_p4
            if _p4_is_safe_sym(p_csym):
                p4_occs.setdefault((p_csym, csym4), []).append((p_idx, idx))
        prev_p4 = (idx, csym4)

    p4_used: set[int] = set()
    p4_helpers: list[tuple[str, str]] = []
    for (ca, cb), pairs_list in sorted(p4_occs.items(), key=lambda kv: -len(kv[1])):
        acc4: list[tuple[int, int]] = []
        for i0, i1 in pairs_list:
            if i0 not in p4_used and i1 not in p4_used:
                p4_used.add(i0)
                p4_used.add(i1)
                acc4.append((i0, i1))
        save4 = len(acc4) * 5 - 10
        if len(acc4) >= 3 and save4 >= 5:
            cid = len(p4_helpers)
            p4_helpers.append((ca, cb))
            est_saved += save4
            for i0, i1 in acc4:
                out_lines[i0] = f"\tcallq\t{pfx}cc_{cid}"
                out_lines[i1] = ""
        else:
            for i0, i1 in acc4:
                p4_used.discard(i0)
                p4_used.discard(i1)

    # Pass 4b (`__pn_cca_*`, unwind-exact aligned pair outlining):
    # Fold repeated adjacent `callq A; callq B` where `A` is a safe <=6-arg `nb_sysv_*`
    # (or an `__pn_ol_t_*` tail-jumping to one, never using `%rsp`/`retaddr`) into a
    # `.seh_proc`-backed `subq $8, %rsp; callq A; addq $8, %rsp; jmp B` stub so both
    # `A` and `B` keep exact `%rsp % 16 == 8` alignment (cost: 18 B .text + 20 B .pdata/.xdata).
    p4b_unsafe_sysv = {"nb_sysv_" + s[len("nb_fast_"):] for s in _NB_FAST_UNSAFE_MID}
    p4b_extra = p4b_extra_safe or ()

    def _p4b_is_base_safe(sym: str) -> bool:
        if sym.startswith("nb_sysv_"):
            return sym not in p4b_unsafe_sysv
        if sym.startswith("nb_fast_"):
            return sym not in _NB_FAST_UNSAFE_MID
        if sym in (
            "flex_sysv_read_gs_base",
            "flex_icall_rax_sp0", "flex_icall_rax_sp8", "flex_icall_rax_sp14", "flex_icall_rax_sp",
        ):
            return True
        if sym.startswith((
            "flex_seh_try_", "flex_sp0_b_", "flex_sp8_b_", "flex_sp14_b_",
            "flex_sp0m_b_", "flex_sp8m_b_", "flex_sp14m_b_",
            "flex_sysv_call_x64_sp0", "flex_sysv_call_x64_sp8", "flex_sysv_call_x64_sp14",
        )):
            return True
        return sym in p4b_extra

    def _p4b_is_safe_mid(sym: str) -> bool:
        if sym in p4_safe_mid:
            return False
        if _p4b_is_base_safe(sym):
            return True
        if sym.startswith(f"{pfx}ol_t_") or sym.startswith(f"{pfx}sf_"):
            bl = p4_body.get(sym)
            if not bl or len(bl) > 8:
                return False
            if any("%rsp" in x or "%esp" in x or "%sp" in x for x in bl[:-1]):
                return False
            last = bl[-1]
            # Follow suffix-fold / tail-call aliasing (`jmp {pfx}sf_*`).
            seen = 0
            while last.startswith("jmp\t") and seen < 4:
                jt = last.split("\t", 1)[1]
                jt_c = p4_canon.get(jt, jt)
                if _p4b_is_base_safe(jt_c):
                    return True
                if jt_c.startswith((f"{pfx}sf_", f"{pfx}ol_t_")):
                    bl2 = p4_body.get(jt_c)
                    if not bl2 or any("%rsp" in x or "%esp" in x or "%sp" in x for x in bl2[:-1]):
                        return False
                    last = bl2[-1]
                    seen += 1
                    continue
                return False
        return False

    p4b_bad_pfx = _OL_FORBID_CALL_PFX + (f"{pfx}cc_", f"{pfx}cca_", f"{pfx}epi_", f"{pfx}epit_", f"{pfx}epix_")
    p4b_occs: dict[tuple[str, str], list[tuple[int, int]]] = {}
    prev_p4b: tuple[int, str] | None = None
    for idx, ln in enumerate(out_lines):
        if ln == "":
            continue
        if idx in skip_seh_lines:
            prev_p4b = None
            continue
        cm4b = _OL_CALL_SYM_RE.match(ln.strip())
        if cm4b is None:
            prev_p4b = None
            continue
        sym4b = cm4b.group(1)
        if sym4b.startswith(p4b_bad_pfx):
            prev_p4b = None
            continue
        csym4b = p4_canon.get(sym4b, sym4b)
        if prev_p4b is not None:
            p_idx, p_csym = prev_p4b
            if p_idx not in p4_used and idx not in p4_used and _p4b_is_safe_mid(p_csym):
                p4b_occs.setdefault((p_csym, csym4b), []).append((p_idx, idx))
        prev_p4b = (idx, csym4b)

    p4b_used: set[int] = set()
    p4b_helpers: list[tuple[str, str]] = []
    for (ca, cb), pairs_list in sorted(p4b_occs.items(), key=lambda kv: -len(kv[1])):
        acc4b: list[tuple[int, int]] = []
        for i0, i1 in pairs_list:
            if i0 not in p4b_used and i1 not in p4b_used:
                p4b_used.add(i0)
                p4b_used.add(i1)
                acc4b.append((i0, i1))
        save4b = len(acc4b) * 5 - 30
        if len(acc4b) >= 7 and save4b >= 5:
            aid = len(p4b_helpers)
            p4b_helpers.append((ca, cb))
            est_saved += save4b
            for i0, i1 in acc4b:
                out_lines[i0] = f"\tcallq\t{pfx}cca_{aid}"
                out_lines[i1] = ""
        else:
            for i0, i1 in acc4b:
                p4b_used.discard(i0)
                p4b_used.discard(i1)

    out_lines.append("\t.text")
    out_lines.extend(folded_lines)
    for cid, (ca, cb) in enumerate(p4_helpers):
        out_lines.append(f"{pfx}cc_{cid}:")
        out_lines.append(f"\tcallq\t{ca}")
        out_lines.append(f"\tjmp\t{cb}")
    for aid, (ca, cb) in enumerate(p4b_helpers):
        out_lines.append(f".seh_proc {pfx}cca_{aid}")
        out_lines.append(f"{pfx}cca_{aid}:")
        out_lines.append("\tsubq\t$8, %rsp")
        out_lines.append("\t.seh_stackalloc 8")
        out_lines.append("\t.seh_endprologue")
        out_lines.append(f"\tcallq\t{ca}")
        out_lines.append("\taddq\t$8, %rsp")
        out_lines.append(f"\tjmp\t{cb}")
        out_lines.append(".seh_endproc")
    if epi_helpers or epit_helpers or epix_helpers:
        epi_xdata: list[str] = ['\t.section .xdata,"dr"']
        epi_pdata: list[str] = ['\t.section .pdata,"dr"']
        out_lines.append("#PN_NO_PP_BEGIN")

        def _emit_epi_uw_v2(xd_lbl: str, b_lbl: str, real_lbl: str, e_lbl: str, iv: int, pops_t: tuple[str, ...]) -> None:
            alloc_slots = 0 if iv == 0 else (1 if iv <= 128 else 2)
            ncodes = 2 + alloc_slots + len(pops_t)
            epi_xdata.append("\t.p2align 2")
            epi_xdata.append(f"{xd_lbl}:")
            epi_xdata.append(f"\t.byte 0x02, 0x00, {ncodes}, 0x00")
            epi_xdata.append(f"\t.byte ({e_lbl} - {real_lbl}), 0x16")
            epi_xdata.append("\t.byte 0x00, 0x06")
            if iv > 0:
                if iv <= 128:
                    op_info = (iv // 8) - 1
                    epi_xdata.append(f"\t.byte 0x00, 0x{(op_info << 4) | 2:02x}")
                else:
                    epi_xdata.append("\t.byte 0x00, 0x01")
                    epi_xdata.append(f"\t.short {iv // 8}")
            for r in pops_t:
                epi_xdata.append(f"\t.byte 0x00, 0x{_epi_reg_num[r] << 4:02x}")
            if ncodes & 1:
                epi_xdata.append("\t.short 0")
            epi_pdata.append("\t.p2align 2")
            epi_pdata.append(f"\t.long {b_lbl}@IMGREL")
            epi_pdata.append(f"\t.long {e_lbl}@IMGREL")
            epi_pdata.append(f"\t.long {xd_lbl}@IMGREL")

        for eid, iv, pops_t, _elen in epi_helpers:
            b_lbl = f".L{loc_pfx}epi_b_{eid}"
            e_lbl = f".L{loc_pfx}epi_e_{eid}"
            xd_lbl = f".L{loc_pfx}epi_xd_{eid}"
            _emit_epi_uw_v2(xd_lbl, b_lbl, b_lbl, e_lbl, iv, pops_t)
            out_lines.append(f"{pfx}epi_{eid}:")
            out_lines.append(f"{b_lbl}:")
            if iv > 0:
                out_lines.append(f"\taddq\t${iv}, %rsp")
            for r in pops_t:
                out_lines.append(f"\tpopq\t%{r}")
            out_lines.append("\tretq")
            out_lines.append(f"{e_lbl}:")

        for xid, p_ins_t, iv, pops_t, _elen in epix_helpers:
            b_lbl = f".L{loc_pfx}epix_b_{xid}"
            r_lbl = f".L{loc_pfx}epix_real_{xid}"
            e_lbl = f".L{loc_pfx}epix_e_{xid}"
            xd_lbl = f".L{loc_pfx}epix_xd_{xid}"
            _emit_epi_uw_v2(xd_lbl, b_lbl, r_lbl, e_lbl, iv, pops_t)
            out_lines.append(f"{pfx}epix_{xid}:")
            out_lines.append(f"{b_lbl}:")
            for pins in p_ins_t:
                out_lines.append(f"\t{pins}")
            out_lines.append(f"{r_lbl}:")
            if iv > 0:
                out_lines.append(f"\taddq\t${iv}, %rsp")
            for r in pops_t:
                out_lines.append(f"\tpopq\t%{r}")
            out_lines.append("\tretq")
            out_lines.append(f"{e_lbl}:")

        for tid, iv, pops_t, tsym, _elen in epit_helpers:
            b_lbl = f".L{loc_pfx}epit_b_{tid}"
            e_lbl = f".L{loc_pfx}epit_e_{tid}"
            xd_lbl = f".L{loc_pfx}epit_xd_{tid}"
            _emit_epi_uw_v2(xd_lbl, b_lbl, b_lbl, e_lbl, iv, pops_t)
            out_lines.append(f"{pfx}epit_{tid}:")
            out_lines.append(f"{b_lbl}:")
            if iv > 0:
                out_lines.append(f"\taddq\t${iv}, %rsp")
            for r in pops_t:
                out_lines.append(f"\tpopq\t%{r}")
            out_lines.append(f"\tjmp\t{tsym}")
            out_lines.append(f"{e_lbl}:")

        out_lines.append("#PN_NO_PP_END")
        out_lines.extend(epi_xdata)
        out_lines.extend(epi_pdata)
        out_lines.append("\t.text")
    _ = (n_ff, n_pf)
    print(
        f"  outliner breakdown: lkf={len(lkf_helpers)} gs={len(gs_helpers)} cr8={len(cr8_helpers)} tcr8={len(tcr8_helpers)} wcr8={len(wcr8_helpers)} "
        f"ol={len(helpers)} t={len(t_helpers)} p2={len(p2_helpers)} hh={n_hh} cc4={len(p4_helpers)} cca={len(p4b_helpers)} "
        f"epi={len(epi_helpers)} epit={len(epit_helpers)} epix={len(epix_helpers)}"
    )
    return "\n".join(out_lines) + "\n", len(lkf_helpers) + len(gs_helpers) + len(cr8_helpers) + len(wcr8_helpers) + len(helpers) + len(t_helpers) + len(p2_helpers) + n_hh + len(p4_helpers) + len(p4b_helpers) + len(epi_helpers) + len(epit_helpers) + len(epix_helpers), est_saved


def _encode_de_mode(rax_mode: int, bkt: int, has_xmm: bool, mem_kind: int = 0) -> int:
    n = len(DE_KFRAME_BUCKETS)
    if mem_kind in (1, 2, 3):
        assert bkt == 0 and not has_xmm
        return 10 + 6 * n + (mem_kind - 1) * 3 + rax_mode
    base = 10 if has_xmm else (10 + 3 * n)
    return base + rax_mode * n + bkt


def _decode_de_mode_ex(mode: int) -> tuple[int, int, bool, int]:
    """Return `(rax_mode, bkt, has_xmm, mem_kind)` where `mem_kind`: 0=full, 1=sp_only, 2=no_mem, 3=low32."""
    n = len(DE_KFRAME_BUCKETS)
    if mode >= 10 + 6 * n:
        off = mode - (10 + 6 * n)
        return off % 3, 0, False, 1 + (off // 3)
    if mode >= 10 + 3 * n:
        off = mode - (10 + 3 * n)
        return off // n, off % n, False, 0
    off = mode - 10
    return off // n, off % n, True, 0


def _decode_de_mode(mode: int) -> tuple[int, int, bool]:
    rax_m, bkt, has_xmm, _mk = _decode_de_mode_ex(mode)
    return rax_m, bkt, has_xmm


def _de_frame_size(kframe_bytes: int, has_xmm: bool, rax_mode: int = 0, mem_kind: int = 0) -> int:
    # `rax_mode == 0` pushes 8 regs `rdi,rsi,rcx,rdx,r8,r9,r10,r11` (64 B -> rsp%16==0, frame%16==0).
    # `rax_mode != 0` also pushes `rax` (72 B -> rsp%16==8, frame%16==8).
    # Preserving all 6 MS-x64 volatile GPRs is required because Win11 26H2 `/LTCG` internal callers
    # (including callers of PE exports) assume `rcx..r11` survive across calls.
    pad = 8 if rax_mode != 0 else 0
    if mem_kind == 2:
        return pad
    if mem_kind == 1:
        return 0x10 + pad
    if mem_kind == 3:
        return 0x20 + pad
    if has_xmm:
        return 0x90 + pad + kframe_bytes
    return (0x40 + pad) if kframe_bytes == 0 else (0x50 + pad + kframe_bytes)


def _emit_direct_enter_trampoline(
    common_rva: int,
    anchor_rva: int,
    kframe_bytes: int,
    rax_mode: int,
    *,
    has_xmm: bool = True,
    mem_kind: int = 0,
    regcall: bool = False,
) -> bytes:
    """Emit shared compact `.bthnk` dispatcher that saves `rdi, rsi, rcx, rdx, r8, r9, r10, r11`
    (plus `rax` when `rax_mode != 0`), builds `Mem`, optional `xmm_buf`, and optional `kframe`,
    forwards `a0..a3` in registers, and calls 5-arg `x86_64_sysvcc` (or `x86_regcallcc` when
    `regcall=True`) Blood `f_<name>` directly.
    `mem_kind=1` (`sp_only`, `frame=0x10`) writes only `mem.sp`; `mem_kind=2` (`no_mem`, `frame=0`)
    skips `Mem` allocation and passes `0`; `mem_kind=3` (`low32`, `frame=0x20`) writes `mem.sp`
    and zeroes `[0x08..0x20)` (`xmm0_hi`, `rax`, `rdx`).
    """
    keep_rax = rax_mode != 0
    push_bytes = 0x48 if keep_rax else 0x40
    frame = _de_frame_size(kframe_bytes, has_xmm, rax_mode, mem_kind)
    assert ((frame + push_bytes) % 16 == 0) and (frame // 8) <= 0xFFFF
    out = bytearray()
    # Prolog: [push rax]; push rdi, rsi, rcx, rdx, r8, r9, r10, r11; [sub rsp, frame]
    if keep_rax:
        out += b"\x50"
    out += b"\x57\x56\x51\x52\x41\x50\x41\x51\x41\x52\x41\x53"
    if frame > 0:
        out += b"\x48\x81\xEC" + struct.pack("<I", frame)
    # Probe intermediate 4 KiB page(s) before touching [rsp] if frame >= 0x1000.
    p_off = frame - 0x1000
    while p_off > 0:
        out += b"\x85\x84\x24" + struct.pack("<I", p_off)
        p_off -= 0x1000
    # Forward MS-x64 a0..a3 (rcx, rdx, r8, r9) -> SysV (rsi, rdx, rcx, r8) or regcall (rcx, rdx, rdi, rsi).
    out += b"\x4C\x89\xC7\x4C\x89\xCE" if regcall else b"\x48\x89\xCE\x4C\x89\xC1\x4D\x89\xC8"
    orig_sp_off = frame + push_bytes + 0x08  # past pushed regs + stub's delta32
    zero_mem_reg = b"\x31\xC0" if regcall else b"\x31\xFF"  # xor eax,eax | xor edi,edi
    lea_mem_reg = b"\x48\x8D\x04\x24" if regcall else b"\x48\x8D\x3C\x24"  # lea (%rsp),%rax | %rdi
    if mem_kind == 2:
        out += zero_mem_reg
    elif mem_kind == 1:
        out += b"\x4C\x8D\x94\x24" + struct.pack("<I", orig_sp_off) + b"\x4C\x89\x14\x24"
        out += lea_mem_reg
    elif mem_kind == 3:
        # Write mem.sp ([rsp+0x00]) and zero [rsp+0x08..0x20) (xmm0_hi, rax, rdx).
        out += b"\x4C\x8D\x94\x24" + struct.pack("<I", orig_sp_off) + b"\x4C\x89\x14\x24"
        out += b"\x31\xC0\x48\x89\x44\x24\x08\x48\x89\x44\x24\x10\x48\x89\x44\x24\x18"
        out += lea_mem_reg
    else:
        # Zero Mem (64 B = 8 qwords) + optional xmm_buf (72 B = 9 qwords -> 17 total).
        zq = 17 if has_xmm else 8
        out += b"\x31\xC0\x4C\x8D\x14\x24\x41\xBB" + struct.pack("<I", zq) + b"\x49\x89\x02\x49\x83\xC2\x08\x41\xFF\xCB\x75\xF4"
        if has_xmm:
            out += b"\x4C\x8D\x54\x24\x40\x4C\x89\x54\x24\x38"
        if rax_mode == 2:
            # mem.rax = entry_rax ([rsp+frame+0x40] -> [rsp+0x10])
            out += b"\x4C\x8B\x94\x24" + struct.pack("<I", frame + 0x40) + b"\x4C\x89\x54\x24\x10"
        if kframe_bytes > 0:
            out += b"\x4C\x8D\x94\x24" + struct.pack("<I", frame - 0x50) + b"\x4C\x89\x14\x24"
            for rel_d, dst_d in ((0x00, 0x00), (0x28, 0x28), (0x30, 0x30), (0x38, 0x38), (0x40, 0x40)):
                out += b"\x4C\x8B\x9C\x24" + struct.pack("<I", orig_sp_off + rel_d)
                out += b"\x4D\x89\x5A" + bytes([dst_d])
        else:
            out += b"\x4C\x8D\x94\x24" + struct.pack("<I", orig_sp_off) + b"\x4C\x89\x14\x24"
        out += lea_mem_reg
    out += b"\x4C\x63\x9C\x24" + struct.pack("<I", frame + push_bytes)
    lea_rva = common_rva + len(out)
    disp32 = anchor_rva - (lea_rva + 7)
    if not (-0x80000000 <= disp32 <= 0x7FFFFFFF):
        raise SystemExit(f"ERROR: direct_enter .bthnk anchor disp32 out of range: 0x{lea_rva:x} -> 0x{anchor_rva:x}")
    out += b"\x4C\x8D\x15" + struct.pack("<i", disp32) + b"\x4D\x01\xD3\x41\xFF\xD3"
    if frame > 0:
        out += b"\x48\x81\xC4" + struct.pack("<I", frame)
    out += b"\x41\x5B\x41\x5A\x41\x59\x41\x58\x5A\x59\x5E\x5F"
    if rax_mode == 1:
        out += b"\x58\x48\x83\xC4\x08\xC3"
    elif rax_mode == 2:
        out += b"\x48\x83\xC4\x10\xC3"
    else:
        out += b"\x48\x83\xC4\x08\xC3"
    return bytes(out)


def _direct_enter_unwind_info(
    kframe_bytes: int,
    *,
    has_xmm: bool = True,
    rax_mode: int = 0,
    mem_kind: int = 0,
) -> bytes:
    keep_rax = rax_mode != 0
    frame = _de_frame_size(kframe_bytes, has_xmm, rax_mode, mem_kind)
    regs = (
        (1, 0), (2, 7), (3, 6), (4, 1), (5, 2), (7, 8), (9, 9), (11, 10), (13, 11)
    ) if keep_rax else (
        (1, 7), (2, 6), (3, 1), (4, 2), (6, 8), (8, 9), (10, 10), (12, 11)
    )
    prolog = (13 if keep_rax else 12) + (7 if frame > 0 else 0)
    codes = [_unwind_code(prolog, 1, 0), frame // 8] if frame > 0 else []
    for ro, rid in reversed(regs):
        codes.append(_unwind_code(ro, 0, rid))
    codes.append(_unwind_code(0, 2, 0))
    uw = _pack_unwind_info(prolog, codes)
    assert len(uw) <= DE_UNWIND_INFO_SIZE, len(uw)
    return uw + b"\x00" * (DE_UNWIND_INFO_SIZE - len(uw))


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
    direct_enter_modes: list[int] | None = None,
) -> bytes:
    """Build `.bmeta` (`NBLD` v1 header + shared `.bthnk` UNWIND_INFO v1 records)."""
    de_modes = direct_enter_modes or []
    base_size = BMETA_COMPACT_SIZE if bthnk_mode == "compact" else BMETA_INLINE_SIZE
    size = base_size + len(de_modes) * DE_UNWIND_INFO_SIZE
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
        uw_common_pass_rax = _pack_unwind_info(15, [
            _unwind_code(15, 2, 10),  # ALLOC_SMALL 0x58
            _unwind_code(11, 0, 11), _unwind_code(9, 0, 10), _unwind_code(7, 0, 9),
            _unwind_code(5, 0, 8), _unwind_code(3, 0, 2), _unwind_code(2, 0, 1),
            _unwind_code(1, 0, 0),
            _unwind_code(0, 2, 0),    # ALLOC_SMALL 0x08 (delta pushed by stub)
        ])
        payload[BMETA_COMPACT_STUB_OFF : BMETA_COMPACT_STUB_OFF + len(uw_stub)] = uw_stub
        payload[BMETA_COMPACT_NO_RAX_OFF : BMETA_COMPACT_NO_RAX_OFF + len(uw_common_no_rax)] = uw_common_no_rax
        payload[BMETA_COMPACT_PRAX_OFF : BMETA_COMPACT_PRAX_OFF + len(uw_common_prax)] = uw_common_prax
        payload[BMETA_COMPACT_PASS_RAX_OFF : BMETA_COMPACT_PASS_RAX_OFF + len(uw_common_pass_rax)] = uw_common_pass_rax
        for idx, dm in enumerate(de_modes):
            if dm in (3, 4):
                uw_de = _pack_unwind_info(
                    15 if dm == 4 else 14,
                    (
                        [
                            _unwind_code(15, 2, 4),  # ALLOC_SMALL 0x28
                            _unwind_code(11, 0, 11), _unwind_code(9, 0, 10), _unwind_code(7, 0, 9),
                            _unwind_code(5, 0, 8), _unwind_code(3, 0, 2), _unwind_code(2, 0, 1),
                            _unwind_code(1, 0, 0),
                            _unwind_code(0, 2, 0),   # ALLOC_SMALL 0x08 (delta pushed by stub)
                        ]
                        if dm == 4
                        else [
                            _unwind_code(14, 2, 3),  # ALLOC_SMALL 0x20
                            _unwind_code(10, 0, 11), _unwind_code(8, 0, 10), _unwind_code(6, 0, 9),
                            _unwind_code(4, 0, 8), _unwind_code(2, 0, 2), _unwind_code(1, 0, 1),
                            _unwind_code(0, 2, 0),   # ALLOC_SMALL 0x08 (delta pushed by stub)
                        ]
                    ),
                )
                assert len(uw_de) <= DE_UNWIND_INFO_SIZE, len(uw_de)
                uw_de = uw_de + b"\x00" * (DE_UNWIND_INFO_SIZE - len(uw_de))
            else:
                rax_m, bkt, has_xmm, mem_kind = _decode_de_mode_ex(dm)
                uw_de = _direct_enter_unwind_info(
                    DE_KFRAME_BUCKETS[bkt], has_xmm=has_xmm, rax_mode=rax_m, mem_kind=mem_kind
                )
            off = BMETA_COMPACT_SIZE + idx * DE_UNWIND_INFO_SIZE
            payload[off : off + len(uw_de)] = uw_de
    return bytes(payload)


def _plan_bthnk_stubs(
    ltcg_patches: list[tuple[int, int, int, int]],
    ltcg_preserve_rax_rvas: set[int] | None,
    *,
    icf_thunks: bool,
) -> tuple[list[tuple[int, int]], list[int], int]:
    """Deduplicate identical `(target_new_rva, rax_mode)` `.bthnk` stubs (ICF)."""
    rax_set = ltcg_preserve_rax_rvas or set()
    unique_stubs: list[tuple[int, int]] = []
    stub_index_by_key: dict[tuple[int, int], int] = {}
    patch_stub_map: list[int] = []
    folded = 0
    for _foff, ent_rva, target_new_rva, ent_rax_mode in ltcg_patches:
        mode = int(ent_rax_mode)
        if mode >= 10:
            rax_m, bkt, has_xmm, mem_kind = _decode_de_mode_ex(mode)
            if rax_m == 2 and mem_kind != 0:
                mem_kind = 0
                mode = _encode_de_mode(rax_m, bkt, has_xmm, 0)
            if rax_m == 0 and ent_rva in rax_set:
                mode = _encode_de_mode(1, bkt, has_xmm, mem_kind)
        elif mode == 3 and ent_rva in rax_set:
            mode = 4
        elif mode == 0 and ent_rva in rax_set:
            mode = 1
        key = (target_new_rva, mode)
        if icf_thunks and key in stub_index_by_key:
            patch_stub_map.append(stub_index_by_key[key])
            folded += 1
        else:
            idx = len(unique_stubs)
            unique_stubs.append(key)
            stub_index_by_key[key] = idx
            patch_stub_map.append(idx)
    return unique_stubs, patch_stub_map, folded


def _estimate_bthnk_size(unique_stubs: list[tuple[int, int]], bthnk_mode: str, *, regcall: bool = False) -> int:
    if bthnk_mode == "compact":
        de_modes = sorted({m for _, m in unique_stubs if m in (3, 4) or m >= 10})
        de_bytes = 0
        for m in de_modes:
            if m == 3:
                de_bytes += BTHNK_COMPACT_COMMON_A4_NO_RAX_SIZE
            elif m == 4:
                de_bytes += BTHNK_COMPACT_COMMON_A4_PRAX_SIZE
            else:
                rax_m, bkt, has_xmm, mem_kind = _decode_de_mode_ex(m)
                de_bytes += len(_emit_direct_enter_trampoline(0, 0, DE_KFRAME_BUCKETS[bkt], rax_m, has_xmm=has_xmm, mem_kind=mem_kind, regcall=regcall))
        return (
            BTHNK_COMPACT_COMMON_NO_RAX_SIZE
            + BTHNK_COMPACT_COMMON_PRAX_SIZE
            + BTHNK_COMPACT_COMMON_PASS_RAX_SIZE
            + de_bytes
            + len(unique_stubs) * BTHNK_COMPACT_STUB_SIZE
        )
    return sum(BTHNK_INLINE_PRAX_SIZE if mode else BTHNK_INLINE_NO_RAX_SIZE for _, mode in unique_stubs)


def _emit_bthnk_bytes(
    bthnk_rva: int,
    unique_stubs: list[tuple[int, int]],
    *,
    bthnk_mode: str,
    bmeta_rva: int,
    regcall: bool = False,
) -> tuple[bytes, list[int], list[tuple[int, int, int]]]:
    """Emit `.bthnk` bytes, returning `(raw_bytes, stub_rvas, pdata_entries)`."""
    buf = bytearray()
    stub_rvas: list[int] = []
    pdata: list[tuple[int, int, int]] = []
    if bthnk_mode == "compact":
        common_no_rax_rva = bthnk_rva
        common_no_rax = _emit_compact_common_trampoline(common_no_rax_rva, bthnk_rva, preserve_rax=0)
        common_prax_rva = common_no_rax_rva + len(common_no_rax)
        common_prax = _emit_compact_common_trampoline(common_prax_rva, bthnk_rva, preserve_rax=1)
        common_pass_rax_rva = common_prax_rva + len(common_prax)
        common_pass_rax = _emit_compact_common_trampoline(common_pass_rax_rva, bthnk_rva, preserve_rax=2)
        assert len(common_no_rax) == BTHNK_COMPACT_COMMON_NO_RAX_SIZE
        assert len(common_prax) == BTHNK_COMPACT_COMMON_PRAX_SIZE
        assert len(common_pass_rax) == BTHNK_COMPACT_COMMON_PASS_RAX_SIZE, len(common_pass_rax)
        buf.extend(common_no_rax)
        buf.extend(common_prax)
        buf.extend(common_pass_rax)
        pdata.append((common_no_rax_rva, common_no_rax_rva + len(common_no_rax), bmeta_rva + BMETA_COMPACT_NO_RAX_OFF))
        pdata.append((common_prax_rva, common_prax_rva + len(common_prax), bmeta_rva + BMETA_COMPACT_PRAX_OFF))
        pdata.append((common_pass_rax_rva, common_pass_rax_rva + len(common_pass_rax), bmeta_rva + BMETA_COMPACT_PASS_RAX_OFF))
        de_modes = sorted({m for _, m in unique_stubs if m in (3, 4) or m >= 10})
        de_common_rvas: dict[int, int] = {}
        for idx, dm in enumerate(de_modes):
            dm_rva = bthnk_rva + len(buf)
            if dm in (3, 4):
                dm_bytes = _emit_compact_common_trampoline(dm_rva, bthnk_rva, preserve_rax=dm)
                expected_sz = BTHNK_COMPACT_COMMON_A4_NO_RAX_SIZE if dm == 3 else BTHNK_COMPACT_COMMON_A4_PRAX_SIZE
                assert len(dm_bytes) == expected_sz, (dm, len(dm_bytes))
            else:
                rax_m, bkt, has_xmm, mem_kind = _decode_de_mode_ex(dm)
                dm_bytes = _emit_direct_enter_trampoline(
                    dm_rva, bthnk_rva, DE_KFRAME_BUCKETS[bkt], rax_m, has_xmm=has_xmm, mem_kind=mem_kind, regcall=regcall
                )
            buf.extend(dm_bytes)
            de_common_rvas[dm] = dm_rva
            pdata.append((dm_rva, dm_rva + len(dm_bytes), bmeta_rva + BMETA_COMPACT_SIZE + idx * DE_UNWIND_INFO_SIZE))
        uw_stub_rva = bmeta_rva + BMETA_COMPACT_STUB_OFF
        for target_new_rva, rax_mode in unique_stubs:
            srva = bthnk_rva + len(buf)
            if rax_mode in (3, 4) or rax_mode >= 10:
                target_common = de_common_rvas[rax_mode]
            elif rax_mode == 2:
                target_common = common_pass_rax_rva
            elif rax_mode == 1:
                target_common = common_prax_rva
            else:
                target_common = common_no_rax_rva
            stub = _emit_compact_thunk_stub(srva, target_new_rva, bthnk_rva, target_common)
            buf.extend(stub)
            stub_rvas.append(srva)
            pdata.append((srva, srva + len(stub), uw_stub_rva))
    else:
        uw_no_rax_rva = bmeta_rva + BMETA_INLINE_NO_RAX_OFF
        uw_prax_rva = bmeta_rva + BMETA_INLINE_PRAX_OFF
        for target_new_rva, rax_mode in unique_stubs:
            if rax_mode in (2, 3, 4) or rax_mode >= 10:
                raise SystemExit("ERROR: preserve_rax=2 / direct_enter requires --bthnk-mode compact")
            srva = bthnk_rva + len(buf)
            stub = _emit_ltcg_thunk(srva, target_new_rva, preserve_rax=bool(rax_mode))
            buf.extend(stub)
            stub_rvas.append(srva)
            pdata.append((srva, srva + len(stub), uw_prax_rva if rax_mode else uw_no_rax_rva))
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
    scope_handler_rvas: frozenset[int] = frozenset(),
) -> tuple[list[tuple[int, int, int]], list[tuple[int, int, int]]]:
    """Shift payload UNWIND_INFO chains/handlers and merge with stock `.pdata`."""
    shifted: list[tuple[int, int, int]] = []
    visited: set[int] = set()
    for b, e, u in pay_pdata:
        if b < first_pay_rva or e <= b:
            continue
        _adjust_unwind_info_rvas(pay_sec_bufs, u, delta_rva, visited, scope_handler_rvas)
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


def _build_short_export_slots_by_rva(out: bytearray, nt_pe: dict) -> dict[int, list[tuple[int, str]]]:
    """Map each original exported RVA to all EAT slot file offsets sharing that RVA."""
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
    by_rva: dict[int, list[tuple[int, str]]] = {}
    seen_slots: set[int] = set()
    for i in range(num_names):
        nrva = struct.unpack_from("<I", out, names_off + i * 4)[0]
        ord_idx = struct.unpack_from("<H", out, ords_off + i * 2)[0]
        if ord_idx >= num_funcs:
            continue
        slot_off = funcs_off + ord_idx * 4
        if slot_off in seen_slots:
            continue
        seen_slots.add(slot_off)
        frva = struct.unpack_from("<I", out, slot_off)[0]
        noff = rva_to_off(nt_pe["secs"], nrva, len(out))
        nm = ""
        if noff is not None:
            end = out.find(b"\x00", noff)
            if end != -1:
                nm = out[noff:end].decode("ascii", errors="ignore")
        by_rva.setdefault(frva, []).append((slot_off, nm))
    return by_rva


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
    nt_exports_by_rva = _build_short_export_slots_by_rva(out, nt_pe) if export_redirect_short else {}
    patched_count = 0
    short_redirect_count = 0
    redirected_slots: set[int] = set()
    rva_first_blood_fn = 0
    rva_ki_init_boot_structs = 0
    patched_rvas: set[int] = set()
    ltcg_patches: list[tuple[int, int, int, bool]] = []

    de_export_by_rva: dict[int, tuple[str, int, bool, int]] = {}
    for pname in pay_exports:
        if pname.startswith(("flex_ne_", "flex_nx_", "flex_ns_", "flex_nm_", "flex_nr_")):
            parts = pname.split("_")
            if len(parts) == 4:
                tag = parts[1]
                bkt = int(parts[2])
                mk = (2 if tag == "nm" else (1 if tag == "ns" else (3 if tag == "nr" else 0))) if bkt == 0 else 0
                de_export_by_rva[int(parts[3], 16)] = (pname, bkt, tag == "ne", mk)

    for ent in selected_entries:
        de_info = de_export_by_rva.get(ent.rva) if (ltcg_preserve_regs and ent.size >= 5) else None
        if de_info is not None:
            sym, de_bkt, de_has_xmm, de_mem_kind = de_info
        else:
            sym = ent.native_sym if ent.native_sym in pay_exports else ent.export_sym
            de_bkt = -1
            de_has_xmm = True
            de_mem_kind = 0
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
            if any(bytes(out[foff : foff + len(pfx)]) == pfx for pfx in _COPIED_CODE_TEMPLATE_PREFIXES):
                print(f"[flex-pe-link] skipped copied code template RVA 0x{ent.rva:x} ({ent.name})")
                continue
            for b_rva in range(ent.rva, ent.rva + 5):
                if b_rva in orig_reloc_bytes:
                    raise SystemExit(f"ERROR: original .reloc entry overlaps 5-byte trampoline at RVA 0x{ent.rva:x} ({ent.name})")
                if b_rva in orig_dvrt_bytes:
                    raise SystemExit(f"ERROR: Win11 DVRT entry overlaps 5-byte trampoline at RVA 0x{ent.rva:x} ({ent.name})")
            if ltcg_preserve_regs and not sym.startswith("flex_zw_"):
                if de_bkt >= 0:
                    ent_mode = _encode_de_mode(int(ent.preserve_rax), de_bkt, de_has_xmm, de_mem_kind if int(ent.preserve_rax) != 2 else 0)
                elif sym.startswith("nb_fast_") and sym not in _NB_FAST_ARGC_GT4 and int(ent.preserve_rax) in (0, 1):
                    ent_mode = 3 if int(ent.preserve_rax) == 0 else 4
                else:
                    ent_mode = int(ent.preserve_rax)
                ltcg_patches.append((foff, ent.rva, target_new_rva, ent_mode))
            else:
                rel32 = _check_rel32(ent.rva, target_new_rva, "E9")
                out[foff : foff + 5] = b"\xE9" + struct.pack("<i", rel32)
            patched_rvas.add(ent.rva)
            patched_count += 1
        elif export_redirect_short:
            slots = nt_exports_by_rva.get(ent.rva, [])
            if not slots and ent.name in nt_exports_map:
                slots = [(nt_exports_map[ent.name][0], ent.name)]
            for slot_off, _nm in slots:
                if slot_off not in redirected_slots:
                    struct.pack_into("<I", out, slot_off, target_new_rva)
                    redirected_slots.add(slot_off)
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
    regcall_internal: bool = False,
) -> dict:
    """Merge relocatable payload.dll into base ntoskrnl.exe, patch E9 trampolines,
    merge/sort .bpdata and .breloc, write .bmeta, update headers, and recompute CheckSum."""
    if bthnk_mode not in VALID_BTHNK_MODES:
        raise SystemExit(f"ERROR: invalid --bthnk-mode {bthnk_mode!r} (expected one of {VALID_BTHNK_MODES})")
    if bpdata_option2 and keep_orig_pdata:
        raise SystemExit("ERROR: --bpdata-option2 cannot be combined with --keep-orig-pdata")
    if bpdata_option2:
        for e in selected_entries:
            if e.rva <= WIN11_26100_CTXE_JNE_RVA < e.rva + e.size:
                raise SystemExit(
                    f"ERROR: --bpdata-option2 refuses to patch CTXE host {e.name} "
                    f"(0x{e.rva:x}..0x{e.rva + e.size:x} covers 0x{WIN11_26100_CTXE_JNE_RVA:x})"
                )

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
    pay_exports = parse_pe_exports_with_sidecar(pay_raw, pay_pe, payload_dll)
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
    if pay_base < 0x100000000 and delta_rva != pay_base:
        raise SystemExit(
            f"ERROR: RIP-relative payload /base=0x{pay_base:x} != actual delta_rva=0x{delta_rva:x}"
        )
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
    scope_handler_rvas = frozenset(
        r for n, r in pay_exports.items() if n == "flex_c_specific_handler_tramp"
    )
    merged_pdata, shifted_pay_pdata = _build_merged_pdata(
        orig_pdata, pay_pdata, pay_sec_bufs, first_pay_rva, delta_rva, scope_handler_rvas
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
    used_de_modes: list[int] = sorted({m for _, m in unique_stubs if m in (3, 4) or m >= 10}) if (want_bthnk and bthnk_mode == "compact") else []
    bthnk_est_size = _estimate_bthnk_size(unique_stubs, bthnk_mode, regcall=regcall_internal) if want_bthnk else 0
    bthnk_pdata_count = (
        len(unique_stubs) + (3 + len(used_de_modes) if bthnk_mode == "compact" else 0)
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
                    bthnk_rva, unique_stubs, bthnk_mode=bthnk_mode, bmeta_rva=bmeta_rva_est, regcall=regcall_internal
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
        direct_enter_modes=used_de_modes,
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
            bthnk_rva, unique_stubs, bthnk_mode=bthnk_mode, bmeta_rva=bmeta_rva, regcall=regcall_internal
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
    parser.add_argument("--fast-dir", type=pathlib.Path, default=None, help="Clean-room north_ntos_fast build dir (manifest.tsv, obj_x64/*.obj, optional prax.txt) overriding matching RVAs")
    parser.add_argument("--rewrite-zw-thunks", action="store_true", help="Rewrite verified 30-byte Zw* syscall stubs via compact 10-byte KASLR-safe thunks (bypasses .bthnk)")
    parser.add_argument("--enable-seh-helpers", action="store_true", help="Emit KASLR-safe flex_c_specific_handler_tramp + Win64 SEH try/load/store/call helpers with SCOPE_TABLE relocation")
    parser.add_argument("--rip-rel-nt-base", action="store_true", help="Lower fear_img_va(const) + Zw/SEH targets to KASLR-safe direct RIP-relative references via IMAGE_SYM_ABSOLUTE @__nt_rva_0")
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
    parser.add_argument("--fast-dev", action="store_true", help="Fast iteration preset (--outline-super-shards 8 --skip-iroutliner --reuse-sup-obj --workers 8)")
    parser.add_argument("--skip-iroutliner", action="store_true", help="Skip LLVM iroutliner x5 pass (default on: LLVM 19.1.6 iroutliner has a swapped-icmp miscompile)")
    parser.add_argument("--enable-sse2", action="store_true", help="Allow SSE2 16B movups/xorps in sup_1 codegen (movaps/movdqa guarded from outliner)")
    parser.add_argument("--enable-iroutliner", action="store_true", help="Opt in to LLVM iroutliner x5 pass (UNSAFE on LLVM 19.1.6)")
    parser.add_argument("--reuse-sup-obj", action="store_true", help="Reuse cached sup_1/full.obj across nb_fast body/additive changes when shards match")
    parser.add_argument("--outline-super-shards", type=int, default=0, help="Merge Blood IR into N balanced super-shards with opt mergefunc + x86 machine outliner (keeps Win64 uwtable)")
    parser.add_argument("--regcall-internal", action="store_true", help="Experimental (default off; v44_regcall saved -280 KB raw but regressed +40 KB post-outliner and hit 0xA): convert internal/direct-enter x86_64_sysvcc Blood defs and .bthnk direct_enter dispatchers to x86_regcallcc")
    parser.add_argument("--noname-exports", action="store_true", help="Emit NONAME ordinal-only exports in payload.dll with <dll>.exports.json sidecar")
    parser.add_argument("--no-payload-edata", action="store_true", help="With --noname-exports, keep roots via /include + /map instead of /def so payload.dll/.brdata drops dead .edata (~115 KB)")
    parser.add_argument("--strip-fn-names", action="store_true", help="Fold @.fn_* reflection strings to a shared 1-byte NUL constant")
    parser.add_argument("--no-inline-ops", action="store_true", help="Disable LLVM IR inlining of flex_native_*/hal_flex_* CR3/atomic ops")
    parser.add_argument("--workers", type=int, default=0)
    parser.add_argument("--no-ir-cache", action="store_true")
    parser.add_argument("--skip-validate", action="store_true")
    args = parser.parse_args()

    t_total = time.perf_counter()
    if args.fast_dev:
        if args.outline_super_shards == 0:
            args.outline_super_shards = 1
        args.skip_iroutliner = True
        args.reuse_sup_obj = True
        if args.workers == 0:
            args.workers = max(8, (os.cpu_count() or 8) - 2)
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

    base_entries = parse_native_manifest(manifest_path)
    all_entries = base_entries
    zw_thunks: list[tuple[int, int, str]] = []
    zw_targets: tuple[int, int] = (0, 0)
    if args.rewrite_zw_thunks:
        zw_thunks, zw_link_rva, zw_svc_rva = _scan_zw_thunks(base_ntos, base_entries)
        zw_targets = (zw_link_rva, zw_svc_rva)
        zw_by_rva = {rva: (rva, ssn, nm) for rva, ssn, nm in zw_thunks}
        if zw_by_rva:
            all_entries = [
                ManifestEntry(
                    rva=e.rva,
                    size=e.size,
                    name=e.name,
                    export_sym=f"flex_zw_{e.rva:x}",
                    native_sym=f"flex_zw_{e.rva:x}",
                    safe=1,
                    reason="zw_thunk",
                    preserve_rax=0,
                )
                if e.rva in zw_by_rva
                else e
                for e in all_entries
            ]
            print(f"[flex-pe-link] rewrite-zw-thunks: matched {len(zw_by_rva)} stubs (link=0x{zw_link_rva:x}, svc=0x{zw_svc_rva:x})")
    fast_objs: list[pathlib.Path] = []
    fast_prax_rvas: set[int] = set()
    if args.fast_dir is not None:
        fd = args.fast_dir.resolve()
        fm_path = fd / "manifest.tsv"
        fo_dir = fd / "obj_x64"
        if not fm_path.is_file() or not fo_dir.is_dir():
            raise SystemExit(f"ERROR: --fast-dir missing manifest.tsv or obj_x64/: {fd}")
        fast_entries = parse_native_manifest(fm_path)
        fast_by_rva = {e.rva: e for e in fast_entries if e.safe == 1 and (e.native_sym or e.export_sym)}
        fast_objs = [
            p for p in sorted(fo_dir.glob("*.obj"))
            if not p.name.startswith("rt")
        ]
        prax_path = fd / "prax.txt"
        if prax_path.is_file():
            fast_prax_rvas = parse_rva_set(prax_path) or set()
        merged_entries: list[ManifestEntry] = []
        seen_rvas: set[int] = set()
        n_ovr = 0
        n_res = 0
        for e in all_entries:
            fe = fast_by_rva.get(e.rva)
            if fe is not None:
                if e.safe == 1:
                    n_ovr += 1
                else:
                    n_res += 1
                merged_entries.append(fe)
            else:
                merged_entries.append(e)
            seen_rvas.add(e.rva)
        n_add = 0
        for rva, fe in fast_by_rva.items():
            if rva not in seen_rvas:
                merged_entries.append(fe)
                n_add += 1
        all_entries = merged_entries
        print(
            f"[flex-pe-link] fast-dir={fd.name}: {len(fast_by_rva)} entries "
            f"(override_safe={n_ovr}, rescue_unsafe={n_res}, added={n_add}, objs={len(fast_objs)}, prax={len(fast_prax_rvas)})"
        )
    selected = select_manifest_entries(
        all_entries,
        blood_names=args.blood_names,
        blood_filter=args.blood_filter,
        blood_range=args.blood_range,
        blood_count=args.blood_count,
        include_short_exports=args.export_redirect_short,
        exclude_rvas=parse_rva_set(args.exclude_rvas),
    )
    if args.bpdata_option2:
        ctxe_excluded = [e for e in selected if e.rva <= WIN11_26100_CTXE_JNE_RVA < e.rva + e.size]
        if ctxe_excluded:
            selected = [e for e in selected if not (e.rva <= WIN11_26100_CTXE_JNE_RVA < e.rva + e.size)]
            for ce in ctxe_excluded:
                print(
                    f"[flex-pe-link] bpdata-option2: excluded CTXE host {ce.name} "
                    f"(0x{ce.rva:x}..0x{ce.rva + ce.size:x} covers 0x{WIN11_26100_CTXE_JNE_RVA:x})"
                )
    if not selected and not args.blood_range:
        raise SystemExit(f"ERROR: 0 manifest entries selected from {manifest_path} (total rows={len(all_entries)})")

    if args.payload_dll is not None:
        payload_dll = args.payload_dll.resolve()
        if not payload_dll.is_file():
            raise SystemExit(f"ERROR: --payload-dll not found: {payload_dll}")
    else:
        link_entries = (
            [
                e for e in all_entries
                if e.safe == 1
                and (e.native_sym or e.export_sym)
                and not (args.bpdata_option2 and e.rva <= WIN11_26100_CTXE_JNE_RVA < e.rva + e.size)
            ]
            if args.link_all_safe
            else selected
        )
        export_syms = [
            e.native_sym or e.export_sym
            for e in link_entries
            if (e.native_sym or e.export_sym) and not (e.native_sym or "").startswith("flex_zw_")
        ]
        if not args.no_force_boot_export:
            for e in all_entries:
                if e.name == "KiInitializeBootStructures" and (e.native_sym or e.export_sym):
                    export_syms.append(e.native_sym or e.export_sym)
        args.build_dir.mkdir(parents=True, exist_ok=True)
        rip_rel_delta_rva = 0
        nt_size_of_image = 0
        if args.rip_rel_nt_base:
            nt_pe_cli = parse_pe(base_ntos.read_bytes())
            nt_size_of_image = nt_pe_cli["size_img"]
            btext_target_rva = align_up(nt_size_of_image, LARGE_PAGE_ALIGN)
            # payload.dll .text starts at 0x200000 (/align:0x200000).
            rip_rel_delta_rva = btext_target_rva - LARGE_PAGE_ALIGN
            if rip_rel_delta_rva <= 0:
                raise SystemExit(f"ERROR: invalid rip_rel_delta_rva=0x{rip_rel_delta_rva:x}")
        nb_sysv_syms: set[str] = set()
        nb_abs_rvas: set[int] = set()
        if args.fast_dir is not None:
            fd_sv = args.fast_dir.resolve()
            if list(fd_sv.glob("pp_*.ll")):
                _llvm_link_sv = shutil.which("llvm-link") or "/opt/homebrew/opt/llvm/bin/llvm-link"
                _opt_sv = shutil.which("opt") or "/opt/homebrew/opt/llvm/bin/opt"
                _llc_sv = shutil.which("llc") or "/opt/homebrew/opt/llvm/bin/llc"
                if pathlib.Path(_llvm_link_sv).is_file() and pathlib.Path(_opt_sv).is_file() and pathlib.Path(_llc_sv).is_file():
                    _sv_obj = args.build_dir.resolve() / "nb_sysv" / "nb_sysv.obj"
                    nb_sysv_syms, _sv_rep = _build_nb_fast_sysv_obj(
                        fd_sv, _sv_obj, _llvm_link_sv, _opt_sv, _llc_sv,
                        rip_rel_nt=(rip_rel_delta_rva > 0),
                        nt_size_of_image=nt_size_of_image,
                        abs_rvas_out=nb_abs_rvas,
                    )
                    if nb_sysv_syms:
                        fast_objs = [p for p in fast_objs if p.name not in _sv_rep] + [_sv_obj]
                        print(f"[flex-pe-link] nb_fast_sysv: {len(nb_sysv_syms)} syms (replaced {len(_sv_rep)} objs, {_sv_obj.stat().st_size:,} B)")
        seh_cspec_rva = _find_pe_export_rva(base_ntos, "__C_specific_handler") if args.enable_seh_helpers else 0
        if args.enable_seh_helpers and seh_cspec_rva == 0:
            raise SystemExit("ERROR: --enable-seh-helpers requested but __C_specific_handler not found in base ntoskrnl EAT")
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
            manifest_entries=base_entries,
            outline_super_shards=args.outline_super_shards,
            enable_sse2=args.enable_sse2,
            noname_exports=args.noname_exports,
            no_payload_edata=args.no_payload_edata,
            base_ntoskrnl=base_ntos,
            extra_objs=fast_objs,
            zw_thunks=zw_thunks,
            zw_targets=zw_targets,
            seh_cspec_rva=seh_cspec_rva,
            rip_rel_delta_rva=rip_rel_delta_rva,
            nt_size_of_image=nt_size_of_image,
            fast_dir=args.fast_dir.resolve() if args.fast_dir is not None else None,
            regcall_internal=args.regcall_internal,
            nb_sysv_syms=nb_sysv_syms,
            nb_abs_rvas=nb_abs_rvas,
            skip_iroutliner=(not args.enable_iroutliner),
            reuse_sup_obj=args.reuse_sup_obj,
        )

    ltcg_rax = set(parse_rva_set(args.ltcg_preserve_rax_rvas) or set())
    ltcg_rax |= fast_prax_rvas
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
        ltcg_preserve_rax_rvas=ltcg_rax or None,
        bthnk_mode=args.bthnk_mode,
        icf_thunks=not args.no_icf_thunks,
        pack_bthnk=not args.no_pack_bthnk,
        regcall_internal=args.regcall_internal,
    )
    if not args.skip_validate:
        validate_dropin_pe(args.out.resolve(), info, base_ntoskrnl=base_ntos)

    print(f"[flex-pe-link] DONE in {(time.perf_counter()-t_total)*1000:.0f} ms (selected={len(selected)}/{len(all_entries)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
