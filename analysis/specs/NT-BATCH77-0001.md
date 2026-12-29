# NT-BATCH77-0001 — Clean-Room Behavioral Specifications (Hyper-V Active/Started Processor Queries, Maximum Processor Count, IOCTL & Desired Access Checks, Processor Number Mapping, Affinity First-Set Lookup, Triage Dump Array Init, 5-Section Binary Table Validator, ProductSuite MULTI_SZ Bitmask Encoder, 7-Class Limit Recomputer, Packed Multi-String Record Builder, 128-Byte Hash-Intern Table, Cache Dirty-Page Window Updater, Aligned 32-Bit Bitmap Run Finder, XOR-Obfuscated Slab Occupancy Counter, Power-of-Two Hash Rehasher, Circular Set-Bit Selector, Sorted Equal-Range Binary Search, Aligned Descriptor Pack & Base-37 Hasher)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH77-0001` (items `NT-BATCH77-0001`..`NT-BATCH77-0020`, **0** co-specced helpers needed) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `pn_fast794_manifest.tsv` (803 entries) + full-text audit of all 20 prior `analysis/specs/NT-BATCH*.md` files (0 hits; explicit deferred exclusions `0x39cf00`, `0x4c8640`, `0x4fc6c0`, `0x89a2b0` honored) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes, `POOL_FLAG_*`, and `NTSTATUS` contracts; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch77`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 20 functions in `NT-BATCH77-0001` have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `size = 0xfe60`, 415 non-zero-type `sym=3` sites / 413 unique RVAs).
> - **All 20 functions** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`), **zero cold out-of-line chunks**, and **zero export aliases** (1 export each for the 8 exported targets; 0 exports for the 12 internal targets).
> - **All 20 functions are `safe=1` (`reason = ok`, `preserve_rax = 0`).**
> - **Zero targets acquire any spinlock, mutex, or pushlock; zero targets emit `lock`-prefixed instructions, memory `xchg`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` reads, control-register reads/writes, indirect calls/jumps, `int 0x29`, or cache-flush intrinsics (`clwb`/`clflushopt`/`clflush`).**
> - **External callee reuse:** Every external callee across all 20 functions is **already present in `pn_fast794_manifest.tsv`** (only 4 distinct manifest callees: `0x4205e0`, `0x6b7390`, `0x6c3640`, `0xb800f0`; **0** unimplemented callees, **0** extra helper functions required).
> - **Notable exclusions during scanning:** rejected `0x413c00` (`IoIs32bitProcess`), `0x40f310` (`IoWithinStackLimits`), `0x65c900` (`WheaGetCurrentProcessName`), `0x416b60` (`IoPropagateActivityIdToThread`), `0x5b9a10` (`KeGetClockTimerResolution`), `0x5e2d80` (`PsWrapApcWow64Thread`), `0x2e9430` (`PsGetCurrentProcessSessionId`), `0x296af0`, `0x2f3200`, and `0x2e07f0` (`gs:` segment reads); rejected `0x3e7500` (direct `KUSER_SHARED_DATA` reads at `0xFFFFF78000000300..0x369`); rejected `0x420c90` (`ObReferenceObjectByPointerWithTag`, delegates to atomic `ObfReferenceObjectWithTag`); rejected `0x6b77f0` (`gs:` + `lfence` + indirect tail jump); skipped `0x433fb0`/`0x3e19e4`/`0x4342c8` (image-base-relative RVA table references).
> - **3 `GT4` (`argc > 4`) functions** in this batch: `0xa368d4` (`sub_140a368d4`, `argc = 5`), `0x409a00` (`sub_140409a00`, `argc = 5`, `r8d` unused), and `0x663710` (`sub_140663710`, `argc = 6`).

---

## 1. Summary Matrix

### 1.1 Main 20-Function Roster (**6,805 B `.pdata` / 6,771 B manifest native** — 20 `safe=1`, 8 exports, 12 internal, 0 SEH, 0 locks, 0 `gs:`, **3 `GT4`**)

| Spec ID | RVA | Name (`E` = export) | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast794`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH77-0001` | `0x5841e0` | `HvlQueryActiveProcessors` (`E`) | `.text` / 1 ch | **129 B** | 126 B | 2 | `1` (`ok`) | `{0}` | Globals `0xfc6ad0`, `0xfc6cb4`, `0xfc6c80` |
| `NT-BATCH77-0002` | `0x4fa2c0` | `HvlQueryStartedProcessors` (`E`) | `.text` / 1 ch | **129 B** | 126 B | 2 | `1` (`ok`) | `{0}` | Globals `0xfc6ad0`, `0xfc6be0`, `0xfc6c80` |
| `NT-BATCH77-0003` | `0x27b960` | `KeQueryMaximumProcessorCountEx` (`E`) | `.text` / 1 ch | **107 B** | 102 B | 1 | `1` (`ok`) | `{0}` | Globals `0xfc6ae4`, `0xfc6ac0`, `0xfc5014`, `0xfc5018`, `0xfc6b28`, `0xfc7168`, `0xfc5044` |
| `NT-BATCH77-0004` | `0x4a9510` | `IoValidateDeviceIoControlAccess` (`E`) | `.text` / 1 ch | **70 B** | 67 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH77-0005` | `0x3468f0` | `KeGetProcessorNumberFromIndex` (`E`) | `.text` / 1 ch | **70 B** | 68 B | 2 | `1` (`ok`) | `{0}` | Globals `0xfc6b28`, `0xf22ad0` |
| `NT-BATCH77-0006` | `0x71c7f0` | `IoCheckDesiredAccess` (`E`) | `PAGE` / 1 ch | **69 B** | 68 B | 2 | `1` (`ok`) | `{0}` | Global `0xfc6b20` (`IoFileObjectType`) |
| `NT-BATCH77-0007` | `0x46f830` | `KeFindFirstSetRightAffinityEx` (`E`) | `.text` / 1 ch | **68 B** | 66 B | 1 | `1` (`ok`) | `{0}` | Global `0xf22ad8` |
| `NT-BATCH77-0008` | `0x4bc9a0` | `KeInitializeTriageDumpDataArray` (`E`) | `.text` / 1 ch | **67 B** | 64 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH77-0009` | `0x924624` | `sub_140924624` | `PAGE` / 1 ch | **843 B** | 842 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH77-0010` | `0x7c4dc8` | `sub_1407c4dc8` | `PAGE` / 1 ch | **803 B** | 802 B | 1 | `1` (`ok`) | `{0}` | 16 UTF-16 ptr globals `0xb493d8..0xb49458` |
| `NT-BATCH77-0011` | `0x4a31e8` | `sub_1404a31e8` | `.text` / 1 ch | **596 B** | 595 B | 1 | `1` (`ok`) | `{0}` | Globals `0xe0b520` (table), `0xf0c02c`, `0xe08300`, `0xf06dc0..0xf06de0` |
| `NT-BATCH77-0012` | `0xa368d4` | `sub_140a368d4` | `PAGE` / 1 ch | **455 B** | 454 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`), `0x6c3640*` (`RtlCopyMemory`) |
| `NT-BATCH77-0013` | `0x74f34c` | `sub_14074f34c` | `PAGE` / 1 ch | **452 B** | 451 B | 1 | `1` (`ok`) | `{0}` | `0x6b7390*` (`RtlCompareMemory`), `0xb800f0*` (`ExAllocatePool2`); global `0xf0e9c0` |
| `NT-BATCH77-0014` | `0x57af8c` | `sub_14057af8c` | `.text` / 1 ch | **450 B** | 449 B | 4 | `1` (`ok`) | `{0}` | Globals `0xfc521c`, `0xe65bd0` |
| `NT-BATCH77-0015` | `0x409a00` | `sub_140409a00` | `.text` / 1 ch | **447 B** | 446 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | Global `0x013410` (`.rdata` 32×`u32` mask table) |
| `NT-BATCH77-0016` | `0x35146c` | `sub_14035146c` | `.text` / 1 ch | **432 B** | 431 B | 4 | `1` (`ok`) | `{0}` | Global `0xe28348` |
| `NT-BATCH77-0017` | `0xa4f824` | `sub_140a4f824` | `PAGE` / 1 ch | **419 B** | 418 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH77-0018` | `0x42043c` | `sub_14042043c` | `.text` / 1 ch | **403 B** | 402 B | 2 | `1` (`ok`) | `{0}` | `0x4205e0*` (`RtlNumberOfSetBitsEx`) |
| `NT-BATCH77-0019` | `0x663710` | `sub_140663710` | `.text` / 1 ch | **398 B** | 397 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH77-0020` | `0x989974` | `sub_140989974` | `PAGE` / 1 ch | **398 B** | 397 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |

*Combined batch77 footprint (20 main functions, 0 extra helpers): **6,805 B `.pdata` / 6,771 B manifest native** (8 exports: 709 B `.pdata` / 687 B native; 12 internal: 6,096 B `.pdata` / 6,084 B native).*

### 1.2 `GT4` (`argc > 4`) Functions in This Batch (3 total)
1. `NT-BATCH77-0012` — `0xa368d4` `sub_140a368d4` (`argc = 5`: `rcx`, `dx`, `r8`, `r9d`, plus 1 stack arg `secondary_array` at `[entry_rsp+0x28]`)
2. `NT-BATCH77-0015` — `0x409a00` `sub_140409a00` (`argc = 5`: `rcx`, `edx`, unused `r8d`, `r9d`, plus 1 stack arg `out_index` at `[entry_rsp+0x28]`)
3. `NT-BATCH77-0019` — `0x663710` `sub_140663710` (`argc = 6`: `rcx`, `rdx`, `r8d`, `r9`, plus 2 stack args: `out_first` at `[entry_rsp+0x28]`, `out_count` at `[entry_rsp+0x30]`)

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Internal Callees (all 4 already in `pn_fast794_manifest.tsv`)

| RVA | In `pn_fast794` | Contract / Notes | Used By |
|---|---|---|---|
| `0x4205e0` | **Yes** (`RtlNumberOfSetBitsEx`) | `RtlNumberOfSetBitsEx(bitmap_ex: *const RTL_BITMAP_EX) -> usize`. Counts set bits across the `SizeOfBitMap`-bit array. | `0018` |
| `0x6b7390` | **Yes** (`RtlCompareMemory`) | `RtlCompareMemory(src1: *const u8, src2: *const u8, length: usize) -> usize`. Returns count of matching leading bytes. | `0013` |
| `0x6c3640` | **Yes** (`RtlCopyMemory`) | `memmove(dst: *mut u8, src: *const u8, count: usize) -> *mut u8`. | `0012` |
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags: u64, size: usize, tag: u32) -> *mut u8`. Used with `0x100` (`POOL_FLAG_PAGED`) in `0012` and `0x40` (`POOL_FLAG_NON_PAGED`) with tag `0x7452624F` (`'ObRt'`) in `0013`. | `0012`, `0013` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Initial Value | Type / Meaning | Used By |
|---|---|---|---|---|
| `0xfc6ad0` | `ALMOSTRO` | `0x00000000` | `u32` — Hypervisor flags; bit 1 (`0x02`) indicates hypervisor query support enabled. | `0001`, `0002` |
| `0xfc6cb4` | `ALMOSTRO` | `0x00000000` | `u32` — Count of active Hyper-V logical processors. | `0001` |
| `0xfc6be0` | `ALMOSTRO` | `0x00000000` | `u32` — Count of started Hyper-V logical processors. | `0002` |
| `0xfc6c80` | `ALMOSTRO` | `0x0000000000000000` | `*const u8` — Pointer to array of `0x68`-byte processor descriptor structs; `u32` VP index lives at entry offset `+0x04`. | `0001`, `0002` |
| `0xfc6ae4` | `ALMOSTRO` | `0x00` | `u8` — `KeDynamicPartitioningSupported` flag. | `0003` |
| `0xfc6ac0` | `ALMOSTRO` | `0x00000000` | `u32` — Static maximum processor count across all groups (when dynamic partitioning is disabled). | `0003` |
| `0xfc5014` | `ALMOSTRO` | `0x0020` (`32`) | `u16` — Maximum supported processor group count (dynamic partitioning). | `0003` |
| `0xfc5018` | `ALMOSTRO` | `0x0001` (`1`) | `u16` — Active processor group count. | `0003` |
| `0xfc6b28` | `ALMOSTRO` | `0x00000000` | `u32` — Total maximum processor count (dynamic partitioning) / index upper bound. | `0003`, `0005` |
| `0xfc7168` | `ALMOSTRO` | BSS (`0`) | `[u64; ...]` — Per-group active processor bitmask array indexed by group number. | `0003` |
| `0xfc5044` | `ALMOSTRO` | `0x00000040` (`64`) | `u32` — Maximum processors per group (when dynamic partitioning is enabled). | `0003` |
| `0xf22ad0` | `.data` | BSS (`0`) | `*const u32` — Array mapping global processor index to packed `(group << 6) | number` (`0` = invalid). | `0005` |
| `0xf22ad8` | `.data` | BSS (`0`) | `*const u32` — Array mapping `(group << 6) | bit_position` to global processor index. | `0007` |
| `0xfc6b20` | `ALMOSTRO` | `0x0000000000000000` | `*const OBJECT_TYPE` (`IoFileObjectType`); `GENERIC_MAPPING` (4×`u32`: Read, Write, Execute, All) at offsets `+0x4c`, `+0x50`, `+0x54`, `+0x58`. | `0006` |
| `0xb493d8..0xb49458` | `PAGE` | 16 pointers | `*const u16` — Pointers to NUL-terminated UTF-16 `ProductSuite` tokens in `PAGE` (`0xb54130..0xb54580`); see §3 `NT-BATCH77-0010` for the exact 16-entry map. | `0010` |
| `0xe0b520` | `.data` | 7×8 B entries | `[{ kind: u32, reset_flag: u8, pad: [u8; 3] }; 7]` — Initialized to `[(0,0), (1,1), (2,1), (6,1), (5,1), (3,0), (4,0)]`. | `0011` |
| `0xf0c02c` | `.data` | BSS (`0`) | `i32` — Active row index multiplied by `0x1e8` to select the entry inside each class table. | `0011` |
| `0xe08300` | `.data` | `0x140f06e00` (`.data`) | `*const u8` — Default table base pointer (used for `kind == 0`, `kind == 4`, default, and fallback when `kind == 3` table is NULL). | `0011` |
| `0xf06dc0` | `.data` | BSS (`0`) | `*const u8` — Optional table pointer for `kind == 1`. | `0011` |
| `0xf06dc8` | `.data` | BSS (`0`) | `*const u8` — Optional table pointer for `kind == 2`. | `0011` |
| `0xf06dd0` | `.data` | BSS (`0`) | `*const u8` — Optional table pointer for `kind == 6`. | `0011` |
| `0xf06dd8` | `.data` | BSS (`0`) | `*const u8` — Optional table pointer for `kind == 5`. | `0011` |
| `0xf06de0` | `.data` | BSS (`0`) | `*const u8` — Optional table pointer for `kind == 3` (falls back to `0xe08300` when NULL). | `0011` |
| `0xf0e9c0` | `.data` | BSS (`0`) | `*mut INTERN_TABLE` — Pointer to 128-byte block deduplication table (`next_id: u16` at `+0x00`, `capacity_id: u16` at `+0x02`, `chunks: [*mut u8; 16]` at `+0x08`, `slots: [u16; 16381]` at `+0x88`). | `0013` |
| `0xfc521c` | `ALMOSTRO` | `0x00` | `u8` — Cache-manager throttle floor override mode flag. | `0014` |
| `0xe65bd0` | `.data` | BSS (`0`) | `u32` — System memory tier/count; when `<= 1` and `0xfc521c != 0`, clamps both thresholds to `avg`. | `0014` |
| `0x013410` | `.rdata` | 128 B table | `[u32; 32]` — Exact trailing-ones bitmask table: `tbl[k] = (1u32 << k) - 1` for `k = 0..31` (verified word-for-word). | `0015` |
| `0xe28348` | `.data` | BSS (`0`) | `u32` — Per-boot XOR cookie used to decode slab header fields (`entry_size` and `page_offset`). | `0016` |

### 2.3 Verified Status & Error Constants (`official`)

| Constant | Hex | Decimal / Signed | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | `0` | `0001`, `0002`, `0004`, `0005`, `0006`, `0008`, `0009`, `0012`, `0019` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `-1073741811` | `0001`, `0002`, `0004`, `0005`, `0008`, `0012` |
| `STATUS_ALREADY_COMMITTED` | `0xC0000021` | `-1073741791` | `0012` |
| `STATUS_ACCESS_DENIED` | `0xC0000022` | `-1073741790` | `0001`, `0002`, `0004`, `0006` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | `-1073741789` | `0001`, `0002`, `0008` |
| `STATUS_INTEGER_OVERFLOW` | `0xC0000095` | `-1073741675` | `0012` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `-1073741670` | `0012` |
| `STATUS_INTERNAL_ERROR` | `0xC00000E5` | `-1073741595` | `0019` |
| `POOL_FLAG_NON_PAGED` | `0x00000040` | `64` | `0013` |
| `POOL_FLAG_PAGED` | `0x00000100` | `256` | `0012` |

---

## 3. Detailed Behavioral Specifications

### `NT-BATCH77-0001` — `HvlQueryActiveProcessors` (`0x5841e0`, `.text`, `129 B`, Export, `argc = 2`)
- **Signature:** `NTSTATUS HvlQueryActiveProcessors(u32 *count, u32 *vp_indices)` (`rcx`, `rdx`).
- **Behavior:**
  1. If bit 1 (`0x02`) of global `u32` `0xfc6ad0` is clear, return `STATUS_ACCESS_DENIED` (`0xC0000022`) without reading or writing `count`/`vp_indices`.
  2. If `count == NULL`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  3. Let `active = *(u32*)0xfc6cb4`, `status = STATUS_SUCCESS`.
  4. If `vp_indices != NULL`:
     - Let `in_cap = *count`, `to_copy = min(in_cap, active)`, `base = *(const u8**)0xfc6c80`.
     - For `i in 0..to_copy`: copy `*(u32*)(base + i * 0x68 + 0x04)` to `vp_indices[i]`.
     - Reload `active = *(u32*)0xfc6cb4`; if `in_cap < active`, set `status = STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
  5. Reload `active = *(u32*)0xfc6cb4`, store `*count = active`, and return `status`.
- **Edge cases:** `vp_indices == NULL` is a size-query returning `STATUS_SUCCESS` and writing `*count`. When `in_cap < active` and `vp_indices != NULL`, the first `in_cap` entries are still written before returning `STATUS_BUFFER_TOO_SMALL`.

---

### `NT-BATCH77-0002` — `HvlQueryStartedProcessors` (`0x4fa2c0`, `.text`, `129 B`, Export, `argc = 2`)
- **Signature:** `NTSTATUS HvlQueryStartedProcessors(u32 *count, u32 *vp_indices)` (`rcx`, `rdx`).
- **Behavior:** Identical to `NT-BATCH77-0001` (`HvlQueryActiveProcessors`), substituting global `*(u32*)0xfc6be0` (started processor count) for `0xfc6cb4` everywhere (for `to_copy`, the `STATUS_BUFFER_TOO_SMALL` comparison, and the final `*count` write). Shares the same `0xfc6ad0` bit-1 gate and `0xfc6c80` descriptor array (`0x68`-byte stride, `u32` at `+0x04`).

---

### `NT-BATCH77-0003` — `KeQueryMaximumProcessorCountEx` (`0x27b960`, `.text`, `107 B`, Export, `argc = 1`)
- **Signature:** `u32 KeQueryMaximumProcessorCountEx(u16 group_number)` (`cx`).
- **Behavior:**
  1. Read `dyn = *(u8*)0xfc6ae4`.
  2. **If `dyn == 0` (static partitioning):**
     - If `group_number == 0xFFFF` (`ALL_PROCESSOR_GROUPS`), return `*(u32*)0xfc6ac0`.
     - If `group_number >= *(u16*)0xfc5018`, return `0`.
     - Otherwise return `popcount(*(u64*)(0xfc7168 + 8 * group_number))`.
  3. **If `dyn != 0` (dynamic partitioning):**
     - If `group_number == 0xFFFF`, OR (`group_number == 0` and `*(u16*)0xfc5014 == 1`), return `*(u32*)0xfc6b28`.
     - If `group_number < *(u16*)0xfc5014`, return `*(u32*)0xfc5044`.
     - Otherwise return `0`.

---

### `NT-BATCH77-0004` — `IoValidateDeviceIoControlAccess` (`0x4a9510`, `.text`, `70 B`, Export, `argc = 2`)
- **Signature:** `NTSTATUS IoValidateDeviceIoControlAccess(IRP *irp, u32 required_access)` (`rcx`, `edx`).
- **Field layout:** `IRP.RequestorMode: u8` at `+0x40`; `IRP.Tail.Overlay.CurrentStackLocation: *const u8` at `+0xb8`; `IO_STACK_LOCATION.MajorFunction: u8` at `+0x00`; `IO_STACK_LOCATION.Flags: u8` at `+0x02`.
- **Behavior:**
  1. If `(required_access & 0x03) == 0`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. Load `stack = *(const u8**)(irp + 0xb8)` and `major = *(u8*)(stack + 0x00)`. If `major != 13` (`IRP_MJ_DEVICE_CONTROL`) and `major != 14` (`IRP_MJ_INTERNAL_DEVICE_CONTROL`), return `STATUS_INVALID_PARAMETER`.
  3. If `*(u8*)(irp + 0x40) == 0` (`KernelMode`), return `STATUS_SUCCESS` (`0`).
  4. Load `flags = *(u8*)(stack + 0x02)` and compute `granted_bits = (flags & 0x01) | ((flags >> 1) & 0x02)` (maps bit 0 -> bit 0, bit 2 -> bit 1; ignores bit 1 and bits 3..7).
  5. If `(granted_bits & required_access) == required_access`, return `STATUS_SUCCESS`; otherwise return `STATUS_ACCESS_DENIED` (`0xC0000022`).
- **Quirk:** Higher bits of `required_access` (outside `0x03`) cause step 5 to fail with `STATUS_ACCESS_DENIED` if `RequestorMode != 0`, because `granted_bits` only ever has bits 0 and 1 set — even when `(required_access & 0x03)` is non-zero.
- **Python-verified test vectors:** `(prev=1, major=14, flags=0x05, req=3) -> 0x0`; `(1, 14, 0x01, 2) -> 0xC0000022`; `(0, 14, 0x00, 3) -> 0x0`; `(1, 15, 0x05, 1) -> 0xC000000D`.

---

### `NT-BATCH77-0005` — `KeGetProcessorNumberFromIndex` (`0x3468f0`, `.text`, `70 B`, Export, `argc = 2`)
- **Signature:** `NTSTATUS KeGetProcessorNumberFromIndex(u32 proc_index, PROCESSOR_NUMBER *proc_number)` (`ecx`, `rdx`).
- **`PROCESSOR_NUMBER` layout (4 B):** `Group: u16` at `+0x00`, `Number: u8` at `+0x02`, `Reserved: u8` at `+0x03`.
- **Behavior:**
  1. If `proc_index == 0`, zero all 4 bytes of `*proc_number` (`Group=0, Number=0, Reserved=0`) and return `STATUS_SUCCESS`.
  2. If `proc_index >= *(u32*)0xfc6b28`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`) without modifying `*proc_number`.
  3. Load `table = *(const u32**)0xf22ad0` and `packed = table[proc_index]`.
  4. If `packed == 0`, return `STATUS_INVALID_PARAMETER` without modifying `*proc_number`.
  5. Write `Group = (u16)(packed >> 6)`, `Number = (u8)(packed & 0x3F)`, `Reserved = 0`, and return `STATUS_SUCCESS`.
- **Edge case:** Index `0` bypasses both the `0xfc6b28` bound check and the `0xf22ad0` table lookup.

---

### `NT-BATCH77-0006` — `IoCheckDesiredAccess` (`0x71c7f0`, `PAGE`, `69 B`, Export, `argc = 2`)
- **Signature:** `NTSTATUS IoCheckDesiredAccess(u32 *desired_access, u32 granted_access)` (`rcx`, `edx`).
- **Behavior:**
  1. Load `d = *desired_access` and `file_type = *(const u8**)0xfc6b20` (`IoFileObjectType`).
  2. Expand generic rights in order using `GENERIC_MAPPING` inside `OBJECT_TYPE`:
     - If bit 31 (`0x80000000`, `GENERIC_READ`) set: `d |= *(u32*)(file_type + 0x4c)`.
     - If bit 30 (`0x40000000`, `GENERIC_WRITE`) set: `d |= *(u32*)(file_type + 0x50)`.
     - If bit 29 (`0x20000000`, `GENERIC_EXECUTE`) set: `d |= *(u32*)(file_type + 0x54)`.
     - If bit 28 (`0x10000000`, `GENERIC_ALL`) set: `d |= *(u32*)(file_type + 0x58)`.
  3. Mask off generic bits: `d &= 0x0FFFFFFF`.
  4. Store `*desired_access = d` unconditionally (even on failure).
  5. If `(d & ~granted_access) == 0`, return `STATUS_SUCCESS`; otherwise return `STATUS_ACCESS_DENIED` (`0xC0000022`).
- **Python-verified test vectors** (`gm = (0x120089, 0x120116, 0x1200A0, 0x1F01FF)`): `(0x80000000, 0x1F01FF) -> (*desired=0x120089, 0x0)`; `(0x40000000, 0x120089) -> (*desired=0x120116, 0xC0000022)`.

---

### `NT-BATCH77-0007` — `KeFindFirstSetRightAffinityEx` (`0x46f830`, `.text`, `68 B`, Export, `argc = 1`)
- **Signature:** `u32 KeFindFirstSetRightAffinityEx(const GROUP_AFFINITY_EX *affinity)` (`rcx`).
- **Layout:** `Count: u16` at `+0x00`; `Bitmap: [u64; ...]` at `+0x08`.
- **Behavior:**
  1. For `g: i16` starting at `0` while `(i32)g < (i32)affinity->Count`:
     - Load `mask = affinity->Bitmap[g]`.
     - If `mask != 0`: compute `bit = ctz64(mask)`, `slot = ((g as i32) << 6) + (bit as i32)`, and return `(*(const u32**)0xf22ad8)[slot]`.
  2. If no group has a set bit (or `Count == 0`), return `0xFFFFFFFF` (`-1`).
- **Note:** Loop index `g` is sign-extended (`movsx`) when compared against zero-extended `Count` (`movzx`); for valid `Count <= 32767` this is identical to unsigned iteration.

---

### `NT-BATCH77-0008` — `KeInitializeTriageDumpDataArray` (`0x4bc9a0`, `.text`, `67 B`, Export, `argc = 2`)
- **Signature:** `NTSTATUS KeInitializeTriageDumpDataArray(KTRIAGE_DUMP_DATA_ARRAY *array, u32 size)` (`rcx`, `edx`).
- **Header layout (48 B / `0x30` initialized):**
  - `+0x00`: `Flink: *mut Self` = `array`
  - `+0x08`: `Blink: *mut Self` = `array`
  - `+0x10`: `ComponentCount: u32` = `0`
  - `+0x14`: `MaxBlocks: u32` = `(size - 0x30) >> 4`
  - `+0x18`: `CurrentBlockCount: u32` = `0`
  - `+0x1c`: `Flags/Reserved: u64` = `0x0000000002000000` (unaligned 8-byte write spanning `+0x1c..+0x23`: `u32` at `+0x1c` = `0x02000000`, `u32` at `+0x20` = `0`; note `+0x24..+0x27` is **not** modified!)
  - `+0x28`: `Blocks/Reserved: u64` = `0`
- **Validation order:**
  1. If `array == NULL`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. If `size < 0x40` (64 B), return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
  3. Populate the header fields above and return `STATUS_SUCCESS`.
- **Python-verified test vectors:** `size=0x3F -> 0xC0000023`; `size=0x40 -> max_blocks=1`; `size=0x100 -> max_blocks=13`; `size=0x10F -> max_blocks=13`.

---

### `NT-BATCH77-0009` — `sub_140924624` (`0x924624`, `PAGE`, `843 B`, Internal, `argc = 3`)
- **Purpose:** 5-section binary table header bounds & ordering validator (pure, 0 calls, 0 globals).
- **Signature:** `u32 sub_140924624(const TABLE_HDR *hdr, u32 total_size, TABLE_LAYOUT_OUT *out)` (`rcx`, `edx`, `r8`).
- **Input header offsets (`TABLE_HDR`):**

| Section `i` | `count: u32` offset | `offset: u32` offset | Entry size `es` | Overflow div check? | Error base `eb` |
|---:|---:|---:|---:|---|---:|
| 0 | `+0x08` | `+0x20` | `40` B | Yes (`total_size / 40`) | `0xFA0` (`4000`) |
| 1 | `+0x0c` | `+0x28` | `48` B | Yes (`total_size / 48`) | `0x1388` (`5000`) |
| 2 | `+0x10` | `+0x30` | `16` B | Yes (`total_size / 16`) | `0x1770` (`6000`) |
| 3 | `+0x14` | `+0x38` | `40` B | Yes (`total_size / 40`) | `0x1B58` (`7000`) |
| 4 | `+0x18` | `+0x40` | `1` B | No | `0x1F40` (`8000`) |

- **Output layout (`TABLE_LAYOUT_OUT`, 60 B / `0x3c`, zero-initialized at entry):**
  - Section 0: `{ off: u32 (+0x00), end: u32 (+0x04), count: u32 (+0x08) }`
  - Section 1: `{ off: u32 (+0x0c), end: u32 (+0x10), count: u32 (+0x14) }`
  - Section 2: `{ off: u32 (+0x18), end: u32 (+0x1c), count: u32 (+0x20) }`
  - Section 3: `{ off: u32 (+0x24), end: u32 (+0x28), count: u32 (+0x2c) }`
  - Section 4: `{ off: u32 (+0x30), end: u32 (+0x34) }` (no `count` field stored!)
  - `+0x38`: `u32` (always `0`).
- **Behavior:**
  1. Zero all 60 bytes of `*out`. Set `min_off = 0x80`.
  2. For each section `i` in `0..5` (with `eb = 4000 + i * 1000`):
     - If `count == 0`:
       - If `offset != 0`, return `eb + 100` (`0x1004`, `0x13ec`, `0x17d4`, `0x1bbc`, `0x1fa4`).
       - Otherwise leave `out` triple zeroed and `min_off` unchanged; continue to next section.
     - If `offset == 0`, return `eb` (`0xfa0`, `0x1388`, `0x1770`, `0x1b58`, `0x1f40`).
     - If `offset < min_off`, return `eb + 200` (`0x1068`, `0x1450`, `0x1838`, `0x1c20`, `0x2008`).
     - If `i < 4` and `(u64)count > (u64)total_size / (u64)es`, return `eb + 300` (`0x10cc`, `0x14b4`, `0x189c`, `0x1c84`).
     - Compute `nbytes = count.wrapping_mul(es)` (`u32`). If `offset >= total_size` OR `nbytes >= total_size` OR `offset > total_size - nbytes`, return `eb + 400` (`0x1130`, `0x1518`, `0x1900`, `0x1ce8`, `0x206c`).
     - Compute `end = offset + nbytes`; store `(offset, end)` (and `count` for `i < 4`) into `out`; set `min_off = end`.
  3. After section 4: if `min_off < total_size`, return `0x2328` (`9000`); otherwise return `0`.
- **Quirk:** Exact equality `offset + nbytes == total_size` is permitted (only `offset >= total_size` and `nbytes >= total_size` are rejected with `>=`). Returning `9000` (`0x2328`) means trailing unconsumed bytes exist (even if all 5 sections are empty and `total_size > 0x80`).
- **Python-verified test vectors:**
  - `counts=[2,1,3,1,16], offsets=[0x80,0xD0,0x100,0x130,0x158], total=0x168 -> 0`, triples `[(128,208,2), (208,256,1), (256,304,3), (304,344,1), (344,360)]`.
  - `counts=[1,0,0,0,0], offsets=[0x80,0,0,0,0], total=0x100 -> 9000` (`0x2328`).
  - `counts=[0,0,0,0,0], offsets=[0x80,0,0,0,0], total=0x100 -> 4100` (`0x1004`).
  - `counts=[1,0,0,0,0], offsets=[0x40,0,0,0,0], total=0x100 -> 4200` (`0x1068`).

---

### `NT-BATCH77-0010` — `sub_1407c4dc8` (`0x7c4dc8`, `PAGE`, `803 B`, Internal, `argc = 1`)
- **Purpose:** `ProductSuite` `REG_MULTI_SZ` wide-string parser returning a `VER_SUITE_*` bitmask (pure, 0 calls, 16 constant UTF-16 string pointers in `PAGE`).
- **Signature:** `u32 sub_1407c4dc8(const u16 *multi_sz)` (`rcx`).
- **Exact string-to-bit mapping (case-sensitive UTF-16 equality, checked in the exact order below; bit 8 `0x0100` is never matched):**

| Order | Pointer Global RVA | String RVA (`PAGE`) | UTF-16 Literal | Bit | Mask |
|---:|---|---|---|---:|---|
| 1 | `0xb493d8` | `0xb542a0` | `L"Small Business"` | 0 | `0x00001` |
| 2 | `0xb493f8` | `0xb54148` | `L"Small Business(Restricted)"` | 5 | `0x00020` |
| 3 | `0xb493e0` | `0xb54180` | `L"Enterprise"` | 1 | `0x00002` |
| 4 | `0xb493e8` | `0xb54198` | `L"CommunicationServer"` | 3 | `0x00008` |
| 5 | `0xb493f0` | `0xb54130` | `L"BackOffice"` | 2 | `0x00004` |
| 6 | `0xb49400` | `0xb541f0` | `L"Terminal Server"` | 4 | `0x00010` |
| 7 | `0xb49408` | `0xb54210` | `L"EmbeddedNT"` | 6 | `0x00040` |
| 8 | `0xb49410` | `0xb541c0` | `L"DataCenter"` | 7 | `0x00080` |
| 9 | `0xb49418` | `0xb541d8` | `L"Personal"` | 9 | `0x00200` |
| 10 | `0xb49420` | `0xb544e0` | `L"Blade"` | 10 | `0x00400` |
| 11 | `0xb49428` | `0xb544f0` | `L"Embedded(Restricted)"` | 11 | `0x00800` |
| 12 | `0xb49430` | `0xb54498` | `L"Security Appliance"` | 12 | `0x01000` |
| 13 | `0xb49438` | `0xb544c0` | `L"Storage Server"` | 13 | `0x02000` |
| 14 | `0xb49440` | `0xb54560` | `L"Compute Server"` | 14 | `0x04000` |
| 15 | `0xb49448` | `0xb54580` | `L"WH Server"` | 15 | `0x08000` |
| 16 | `0xb49458` | `0xb54550` | `L"PhoneNT"` | 16 | `0x10000` |

- **Behavior:** Initialize `mask = 0`. While `*multi_sz != 0`: compare the current NUL-terminated UTF-16 string against entries 1..16; on the first exact match, set the corresponding bit in `mask` and break out of the table search; advance `multi_sz` past the string and its NUL terminator (`wcslen + 1`). Return `mask`.
- **Python-verified test vectors:** `["Enterprise", "Terminal Server", "DataCenter", "Unknown"] -> 0x92`; `["Personal", "PhoneNT"] -> 0x10200`; `[] -> 0`.

---

### `NT-BATCH77-0011` — `sub_1404a31e8` (`0x4a31e8`, `.text`, `596 B`, Internal, `argc = 1`)
- **Purpose:** 7-slot class limit recomputer and change detector (pure, 0 calls, static 7-entry descriptor table at `0xe0b520`).
- **Signature:** `void sub_1404a31e8(CTX *ctx)` (`rcx`).
- **Context fields:** `base_limit: u16` at `+0x0a`; `state: u32` at `+0x4d0`; `changed: u8` at `+0x4d4`; `slot_limits: [u16; 7]` at `ctx + 0x4d6 + 2 * kind` (covering `kind = 0..6`, i.e., 14 bytes at `+0x4d6..+0x4e3`).
- **Descriptor table (`0xe0b520`, 7 entries of `{ kind: u32, reset_flag: u8, pad: [u8; 3] }`):**
  `[(0, 0), (1, 1), (2, 1), (6, 1), (5, 1), (3, 0), (4, 0)]`.
- **Behavior:**
  1. If `ctx->state <= 1`, return immediately.
  2. Set `cur = ctx->base_limit` (`u16`), `row = *(i32*)0xf0c02c`, `local_qword = 0`, `entry_ptr = NULL`.
  3. For each of the 7 descriptors `(kind, reset_flag)`:
     - If `reset_flag == 0`, reset `cur = ctx->base_limit`.
     - Resolve optional table base `tbl` by `kind`:
       - `kind == 0` or `kind == 4` or unrecognized: `tbl = *(const u8**)0xe08300` -> `entry_ptr = tbl + row * 0x1e8 + 0x28`; set bit 49 (`0x0002_0000_0000_0000`) of `local_qword` (leaving rest as previous value).
       - `kind == 3`: if `*(const u8**)0xf06de0 != NULL`, set `entry_ptr = tbl + row * 0x1e8 + 0x28` and load `local_qword` from `*(u64*)entry_ptr` (16-byte copy); else fall back to the `kind == 0` path above.
       - `kind == 1`: `tbl = *(const u8**)0xf06dc0`.
       - `kind == 2`: `tbl = *(const u8**)0xf06dc8`.
       - `kind == 5`: `tbl = *(const u8**)0xf06dd8`.
       - `kind == 6`: `tbl = *(const u8**)0xf06dd0`.
       - For `kind in {1, 2, 5, 6}`: if `tbl != NULL`, set `entry_ptr = tbl + row * 0x1e8 + 0x28` and load `local_qword` from `*(u64*)entry_ptr` (16-byte copy). If `tbl == NULL`, `entry_ptr` retains its value from the preceding iteration (starting from `NULL` on iteration 0).
     - If `entry_ptr != NULL` AND `(local_qword & 0x0002_0000_0000_0000) != 0`:
       - Let `lim = (u16)(*(u8*)(entry_ptr + 0x1e4))`.
       - If `cur == 0`, set `cur = lim`.
       - Else if `lim != 0`, set `cur = min(cur, lim)`.
     - Compute `stored = (cur < ctx->base_limit) ? cur : 0`, write `*(u16*)(ctx + 0x4d6 + 2 * kind) = stored`, and set `cur = stored`.
  4. Scan the 14 bytes `[ctx + 0x4d6 .. ctx + 0x4e4]`: if all 14 bytes are `0`, set `new_state = 2`, else `new_state = 3`.
  5. Set `ctx->changed = (new_state != old_state) as u8`, and write `ctx->state = new_state`.

---

### `NT-BATCH77-0012` — `sub_140a368d4` (`0xa368d4`, `PAGE`, `455 B`, Internal, `argc = 5` **`GT4`**)
- **Purpose:** Allocates and packs a variable-length header + primary `UNICODE_STRING` + `count` secondary `UNICODE_STRING` payloads into one contiguous paged-pool record.
- **Signature:** `NTSTATUS sub_140a368d4(OWNER *owner, u16 tag_kind, const UNICODE_STRING *primary, u32 count, const UNICODE_STRING *secondaries)` (`rcx`, `dx`, `r8`, `r9d`, **`[entry_rsp+0x28]`**).
- **Layout:** `OWNER` has `pool_cfg_ptr: *const u8` at `+0x00` (with `pool_tag: u32` at `pool_cfg_ptr + 0x18`) and `record_ptr: *mut u8` at `+0x40`. `UNICODE_STRING` has `Length: u16` at `+0x00`, `Buffer: *const u8` at `+0x08`.
- **Packed record layout:**
  - `+0x00`: `count: u32`
  - `+0x04`: `tag_kind: u16`
  - `+0x08`: `primary_chars: u32` = `primary->Length >> 1`
  - `+0x0c + 4*i`: `secondary_chars[i]: u32` = `secondaries[i].Length >> 1` for `i in 0..count`
  - `hdr_size = max(12 + 4 * count, 16)` (minimum 16 bytes even when `count == 0`).
  - Starting at `cursor = hdr_size`: copy `(primary->Length >> 1) * 2` bytes from `primary->Buffer` (note: drops odd low bit of `Length`!), advance `cursor`; then for each `i in 0..count`, copy `(secondaries[i].Length >> 1) * 2` bytes from `secondaries[i].Buffer` and advance `cursor`.
- **Validation order:**
  1. If `owner == NULL` OR `primary == NULL` OR `primary->Buffer == NULL`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. If `count != 0` AND `secondaries == NULL`, return `STATUS_INVALID_PARAMETER`.
  3. If `owner->record_ptr != NULL`, return `STATUS_ALREADY_COMMITTED` (`0xC0000021`).
  4. Check `4 * (u64)count <= 0xFFFFFFFF`; else return `STATUS_INTEGER_OVERFLOW` (`0xC0000095`).
  5. Check `4 * count + 12` does not wrap `u32`; else return `STATUS_INTEGER_OVERFLOW`.
  6. Set `hdr_size = max(4 * count + 12, 16)`, `total = hdr_size + primary->Length` (checked `u32` add; else `STATUS_INTEGER_OVERFLOW`).
  7. For each `i in 0..count`:
     - If `secondaries[i].Buffer == NULL`, return `STATUS_INVALID_PARAMETER`.
     - Add `secondaries[i].Length` to `total` (checked `u32` add; else `STATUS_INTEGER_OVERFLOW`).
  8. Call `ExAllocatePool2(POOL_FLAG_PAGED /* 0x100 */, total, *(u32*)(*owner + 0x18))`. If NULL, return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`).
  9. Write header, copy payloads via `RtlCopyMemory` (`0x6c3640`), store `owner->record_ptr = buf`, and return `STATUS_SUCCESS`.

---

### `NT-BATCH77-0013` — `sub_14074f34c` (`0x74f34c`, `PAGE`, `452 B`, Internal, `argc = 1`)
- **Purpose:** Interns a 128-byte block into a global open-addressed hash table (`0x3FFD` = `16,381` buckets) backed by paged-wait non-paged-flagged slab chunks of `1,024 × 128 B = 0x20000 B`.
- **Signature:** `u16 sub_14074f34c(const u8 *block128)` (`rcx`).
- **Global table layout (`tbl = *(INTERN_TABLE**)0xf0e9c0`):**
  - `+0x00`: `next_id: u16`
  - `+0x02`: `alloc_end_id: u16` (incremented by `0x400` = `1024` per allocated chunk)
  - `+0x08`: `chunks: [*mut u8; 16]` (chunk index = `id >> 10`, offset within chunk = `(id & 0x3FF) << 7`)
  - `+0x88`: `slots: [u16; 16381]` (`0xFFFF` = empty slot)
- **Behavior:**
  1. Compute hash over `block128[0..128]` as 32 pairs of little-endian `u16`: `sum = sum_{i=0..31} ((u16(2i) ^ u16(2i+2)))`; `start = (u16)((u32)sum % 0x3FFD)`. (Max sum is `32 * 0xFFFF = 0x1FFFFE`, quotient `<= 128`.)
  2. Probe `bucket = start`:
     - Reload `tbl = *(INTERN_TABLE**)0xf0e9c0`, read `id = tbl->slots[bucket]`.
     - If `id != 0xFFFF`: compare `block128` against `tbl->chunks[id >> 10] + ((id & 0x3FF) << 7)` via `RtlCompareMemory(..., 128)`. If return value `== 128`, return `id`.
     - Else (`id == 0xFFFF`, empty slot):
       - If `tbl->next_id == tbl->alloc_end_id`: allocate `ExAllocatePool2(POOL_FLAG_NON_PAGED /* 0x40 */, 0x20000, 0x7452624F /* 'ObRt' */)`. If NULL, return `0x3FFD` (`16381`, failure sentinel). Otherwise store chunk at `tbl->chunks[tbl->alloc_end_id >> 10]` and add `0x400` to `tbl->alloc_end_id`.
       - Allocate `new_id = tbl->next_id`, store `tbl->slots[bucket] = new_id`, copy all 128 bytes of `block128` into the new chunk slot, increment `tbl->next_id` by 1, and return `new_id`.
     - Advance `bucket = (bucket + 1) % 0x3FFD`; if `bucket == start` (table full), return `0x3FFD`.
- **Python-verified test vectors (hash):** 128 zero bytes -> `0`; bytes `0..127` -> `67`.

---

### `NT-BATCH77-0014` — `sub_14057af8c` (`0x57af8c`, `.text`, `450 B`, Internal, `argc = 4`)
- **Purpose:** Adjusts cache-manager write-throttle target and dirty-page threshold window based on current queue depth, available pages, and historical averages (pure, 0 calls, 2 globals).
- **Signature:** `void sub_14057af8c(CC_CTX *ctx, const CC_SAMPLE *sample, CC_WIN *win, u32 deduct)` (`rcx`, `rdx`, `r8`, `r9d`).
- **Layouts:**
  - `CC_CTX`: `+0x478`: `u64` (stat A), `+0x480`: `u64` (stat B), `+0x488`: `u64` (pending credit, cleared to `0`).
  - `CC_SAMPLE`: `+0x00`: `cur: u64`, `+0x08`: `prev_cur: u64`, `+0x10`: `avail: u32`.
  - `CC_WIN`: `+0x00`: `target: u64`, `+0x08`: `top: u64`, `+0x10`: `floor: u64`, `+0x18`: `high_water: u32`.
- **Behavior:**
  1. Compute `avail = sample->avail.wrapping_sub(deduct)` (`u32`). If `ctx->pending_credit != 0`: if `pending <= 0xFFFFFFFF` and `(u64)avail > pending`, subtract `(u32)pending` from `avail`, else set `avail = 0`; then set `ctx->pending_credit = 0`.
  2. Compute `step = (u32)min((u64)(max(avail, 0x200) >> 2), target)` (where `0x200 = 512`).
  3. Compute `mid = floor + ((target - floor) * 3) / 4`.
  4. Adjust `target`:
     - If `cur >= mid`: `target = max(target - step, floor)`.
     - Else if `top >= target`: if `cur < target - step` and `prev_cur <= target`, let `d = (target - cur) >> 3` and `gap = top - target`; if `d > step` set `target = (gap > d) ? (target + d) : top`, else set `target = (gap > step) ? (target + step) : top`.
     - Else (`top < target`): let `gap = target - top`; if `avail < 0x200`, `adj = ((gap >> 2) > 0x5000) ? (gap >> 2) : gap`, else `adj = (target - step >= top) ? step : gap`; set `target -= adj`.
  5. Write `win->target = target`, `win->top = top`, `win->floor = floor`, `win->high_water = (u32)min((target >> 2) + (target >> 1), 0xFFFFFFFF)`.
  6. Compute `avg = (ctx->stat_a + ctx->stat_b) >> 1`, `new_floor = max(avg >> 2, 0x200)`. Set `win->top = avg`, `win->floor = new_floor`.
  7. Let `override = *(u8*)0xfc521c`. If `avg < new_floor` OR `override == 0`, set `win->top = new_floor`. If `override != 0` AND `*(u32*)0xe65bd0 <= 1`, set both `win->floor = avg` and `win->top = avg`.

---

### `NT-BATCH77-0015` — `sub_140409a00` (`0x409a00`, `.text`, `447 B`, Internal, `argc = 5` **`GT4`**)
- **Purpose:** Searches a bitmap (`SizeOfBitMap >= 32`) starting at `start_bit` for a contiguous run of clear bits (up to `max_len`, at least 32 bits) aligned backward to a set bit boundary using `.rdata` mask table `0x013410` (`tbl[k] = (1 << k) - 1`).
- **Signature:** `u32 sub_140409a00(const RTL_BITMAP *bm, u32 start_bit, u32 _unused, u32 max_len, u32 *out_start)` (`rcx`, `edx`, unused `r8d`, `r9d`, **`[entry_rsp+0x28]`**).
- **Behavior:**
  1. If `max_len < 32` OR `bm->SizeOfBitMap < 32` OR `start_bit > bm->SizeOfBitMap - 32`, return `0` without writing `*out_start`.
  2. Set `buf = bm->Buffer`, `last_word = &buf[(size - 1) >> 5]`; if `size & 31 != 0`, step `last_word` back by 1 word (`-4` bytes).
  3. Starting at `word_ptr = &buf[start_bit >> 5]`, form `w = *word_ptr | tbl[start_bit & 31]`. Scan forward until a word `!= 0xFFFFFFFF` is found (or `word_ptr >= last_word`, in which case return `run_start = 0, len = 0`).
  4. When a non-full word `w` is found: find the highest set bit via `bsr64(w)` (`-1` if `w == 0`). If `highest == 31`, advance to the next word (same termination rule as step 3). Otherwise `run_start = (word_index * 32) + (w == 0 ? 0 : highest + 1)`.
  5. Clear bits `0..(run_start & 31)` in `w` (`w &= ~tbl[run_start & 31]`) and scan forward counting clear `u32` words (`accum += 32`) until either a non-zero word is found, `accum >= max_len` (and `accum - (run_start & 31) >= max_len`), or `word_ptr == last_word` (marking tail partial word).
  6. On the trailing partial word (if `size & 31 != 0`), OR in `~tbl[size & 31]` so bits past `SizeOfBitMap` act as set bits. Find the lowest set bit via `bsf64(w)` (`-1` if `w == 0`), add to `accum`, and subtract `(run_start & 31)`.
  7. Cap `run_len = min(accum, max_len)`. If `accum < 32` and not at tail (`word_ptr < last_word`), resume scanning from the next word at step 3!
  8. Store `*out_start = run_start` and return `run_len`.

---

### `NT-BATCH77-0016` — `sub_14035146c` (`0x35146c`, `.text`, `432 B`, Internal, `argc = 4`)
- **Purpose:** Counts occupied slots in an XOR-obfuscated slab bitmap and increments per-4 KiB-page `u16` occupancy counts (pure, 0 calls, 1 global XOR key `0xe28348`).
- **Signature:** `u32 sub_14035146c(const u8 *pool_base, const SLAB_HDR *slab, const u64 *bitmap_qwords, u16 *page_counts)` (`rcx`, `rdx`, `r8`, `r9`).
- **Slab header fields:** `+0x18`: `bitmap_total_bytes: u8`; `+0x22`: `used_bit_count: u8`; `+0x25`: `trailing_free: u8`; `+0x26`: `page_shift_extra: u8` (`u16` at `+0x26` holds `(span_pages << 8) | page_shift_extra`); `+0x28`: `xor_field: u32`; `+0x2c`: `meta_index: u16`.
- **Behavior:**
  1. Set `page_counts[0] = 1`.
  2. Decode `packed = ((u32)(slab >> 12)) ^ slab->xor_field ^ *(u32*)0xe28348`: `entry_size = packed & 0xFFFF`, `first_off = packed >> 16`.
  3. Compute `qword_count_minus_1 = (slab->bitmap_total_bytes - 8) - 1`, `tail_mask = 0xFFFF_FFFF_FFFF_FFFFu64 >> ((-(slab->used_bit_count + slab->trailing_free)) & 63)`.
  4. Walk `qwords[0..=qword_count_minus_1]` (masking the last qword with `tail_mask`):
     - Add `popcount(qw)` to `total_live`.
     - For each set bit `b` in `qw` (via `bsf` + `btc`), let `idx = base_bit + b`, `start = idx * entry_size + first_off`, `p0 = (start >> 12) >> shift`, `p1 = ((start + entry_size - 1) >> 12) >> shift`; increment `page_counts[p]` by `1` for every `p` in `p0..=p1`.
  5. If `slab->trailing_free != 0`:
     - Subtract `slab->trailing_free` from `total_live`.
     - Compute `span_bytes = ((u32)(u16_at_26 >> 8) << 12) << shift`.
     - If `span_bytes > 0x1000`, lookup `mod_magic = *(u32*)(pool_base + (meta_index << 6) + 0x48)` and for each `off` in `0x1000, 0x2000, ... < span_bytes`: compute `rem = (off - first_off) % entry_size` (via 64-bit high-half multiply by `mod_magic`). If `rem != 0`, decrement `page_counts[p]` by `1` for every `p` spanning `[off - rem, off - 1]`.
  6. Return `total_live`.

---

### `NT-BATCH77-0017` — `sub_140a4f824` (`0xa4f824`, `PAGE`, `419 B`, Internal, `argc = 3`)
- **Purpose:** Rehashes an intrusive singly-linked hash table into a caller-provided power-of-two bucket array (pure, 0 calls, 0 globals).
- **Signature:** `u8 sub_140a4f824(HASH_TABLE *tbl, void ***in_out_buckets, u32 desired_buckets)` (`rcx`, `rdx`, `r8d`).
- **Layout:** `HASH_TABLE`: `+0x00`: `entry_count: u32`; `+0x04`: `flags_and_buckets: u32` (low 5 bits = `shift_flags`, upper 27 bits = `bucket_count = flags_and_buckets >> 5`); `+0x08`: `buckets: *mut *mut NODE`. `NODE`: `+0x00`: `next: *mut NODE` (empty-bucket sentinel = `(usize)tbl | 1`); `+0x08`: `key: u64`.
- **Behavior:**
  1. Compute `old_buckets = tbl->flags_and_buckets >> 5`, `min_needed = (old_buckets == 0) ? 64 : (old_buckets * 2)`.
  2. If `tbl->entry_count < old_buckets * 2` OR `desired_buckets < min_needed`, jump to step 6 (no resize performed).
  3. Round `desired_buckets` **down** to the largest power of 2 `<= desired_buckets`, and cap at `0x4000000` (`67,108,864`). (`desired_buckets >= 64` is guaranteed by step 2.)
  4. Initialize all `new_buckets` entries of `new_arr = *in_out_buckets` to sentinel `(void*)((usize)tbl | 1)` (skipping `rep stosq` only on address-wrap overflow `new_arr > new_arr + 8 * new_buckets`).
  5. Compute `key_mask = (!0u64) << (tbl->flags_and_buckets & 31)`. For each old bucket `b in 0..old_buckets`: walk nodes until `(node & 1) != 0`; unlink `node`; compute `k = node->key & key_mask`; hash the 8 little-endian bytes `k[0..8]` as `h = k[0] + 0xB15DCB`, then `h = h * 37 + k[i]` for `i = 1..7` (mod `2^64`); insert at head of `new_arr[(u32)h & (new_buckets - 1)]`.
  6. Update `tbl->buckets = new_arr`, `tbl->flags_and_buckets = (tbl->flags_and_buckets & 31) | (new_buckets << 5)`, and store the old bucket pointer into `*in_out_buckets`.
  7. Return `(tbl->flags_and_buckets >= 32) ? 1 : 0`.
- **Python-verified test vectors:** `rehash_bucket(0x123456789ABCDEF0, flags=0, nb=64) = 7`; `rehash_bucket(0x123456789ABCDEF0, flags=4, nb=64) = 7`; `floor_pow2_cap(100) = 64`; `floor_pow2_cap(128) = 128`; `floor_pow2_cap(0x10000000) = 0x4000000`.

---

### `NT-BATCH77-0018` — `sub_14042043c` (`0x42043c`, `.text`, `403 B`, Internal, `argc = 2`)
- **Purpose:** Selects the `(index % popcount(mask))`-th set bit inside a 32-bit mask using `RtlNumberOfSetBitsEx` (`0x4205e0`) and circular bit scanning.
- **Signature:** `u16 sub_14042043c(const u64 *mask_ptr, u64 index)` (`rcx`, `rdx`).
- **Behavior:**
  1. Construct a stack-local `RTL_BITMAP_EX { SizeOfBitMap: 32, Buffer: mask_ptr }` and locate the first set bit `first` in `[0, 32)` (or `0xFFFFFFFFFFFFFFFF` if none).
  2. Call `pop = RtlNumberOfSetBitsEx(&bm)`.
  3. Compute `rem = index % pop` (note: caller precondition is `*mask_ptr != 0`, i.e., `pop > 0`; hardware `div` raises `#DE` if `pop == 0`).
  4. If `rem == 0`, return `(u16)first`.
  5. Repeat `rem` times: advance `pos = (cur + 1 < 32) ? (cur + 1) : 0`, search for the next set bit in `[pos, 32)`, and if none is found (and `pos != 0`) wrap around and search `[0, min(cur + 1, 32))`.
  6. Return `(u16)cur`.

---

### `NT-BATCH77-0019` — `sub_140663710` (`0x663710`, `.text`, `398 B`, Internal, `argc = 6` **`GT4`**)
- **Purpose:** Binary search on a sorted array of 8-byte entries keyed by leading `u32`, returning either the full equal-range `[first, end, count]` on match or the insertion index `end` on miss (pure, 0 calls, 0 globals).
- **Signature:** `NTSTATUS sub_140663710(const TABLE *tbl, const RANGE_DESC *desc, u32 target, u16 *out_end, u16 *out_first, u16 *out_count)` (`rcx`, `rdx`, `r8d`, `r9`, **`[entry_rsp+0x28]`**, **`[entry_rsp+0x30]`**).
- **Entry address formula:**
  - `count = desc->count` (`u16` at `desc + 0x04`).
  - `base_off = desc->base_off` (`u32` at `desc + 0x00`) `+ desc->hdr_count_mul` (`(u32)desc->byte_08 * count`).
  - `bias = (u32)tbl->bias` (`u16` at `tbl + 0x12`).
  - Key of element `i`: `*(const u32*)(tbl + base_off - bias + 8 * i)`.
- **Behavior:**
  1. Zero `*out_end = 0`, `*out_first = 0`, `*out_count = 0`.
  2. If `count == 0`, return `STATUS_SUCCESS`.
  3. Binary search `[lo = 0, hi = count - 1]` with `mid = (lo + hi) >> 1`:
     - **Hit (`key[mid] == target`):** expand `end_i` upward while `end_i + 1 < count && key[end_i + 1] == target`; expand `first_i` downward while `first_i > 0 && key[first_i - 1] == target`. Write `*out_first = (u16)first_i`, `*out_end = (u16)(end_i + 1)`, `*out_count = (u16)(end_i - first_i + 1)`, return `STATUS_SUCCESS`.
     - If `lo == hi`, break to miss path.
     - If `target < key[mid]`, set `hi = mid - 1`; else set `lo = mid + 1`.
  4. **Miss path:**
     - If `lo > mid`: if `target >= key[mid + 1]`, return `STATUS_INTERNAL_ERROR` (`0xC00000E5`); else `*out_end = (u16)(mid + 1)`, return `STATUS_SUCCESS`.
     - Else if `hi < mid`: if `target >= key[mid]`, return `STATUS_INTERNAL_ERROR`; else `*out_end = (u16)mid`, return `STATUS_SUCCESS`.
     - Else if `lo == hi`: `*out_end = (u16)(target < key[mid] ? mid : mid + 1)`, return `STATUS_SUCCESS`.
     - Else return `STATUS_INTERNAL_ERROR`.
- **Note:** On miss, `*out_first` and `*out_count` remain `0` while `*out_end` holds the insertion index; `STATUS_INTERNAL_ERROR` detects violated sort order on the boundary elements.
- **Python-verified test vectors (`keys = [10, 20, 20, 20, 40, 50]`):** `target=20 -> (0, first=1, end=4, count=3)`; `target=5 -> (0, 0, 0, 0)`; `target=30 -> (0, 0, 4, 0)`; `target=60 -> (0, 0, 6, 0)`; `keys=[], target=10 -> (0, 0, 0, 0)`.

---

### `NT-BATCH77-0020` — `sub_140989974` (`0x989974`, `PAGE`, `398 B`, Internal, `argc = 2`)
- **Purpose:** Computes the aligned total serialized size of an array of `(ptr, len, align)` descriptors together with an unrolled polynomial base-37 hash over all descriptor bytes (pure, 0 calls, 0 globals).
- **Signature:** `u64 sub_140989974(const PACK_DESC *hdr, u64 *out_total_size)` (`rcx`, `rdx`).
- **Layouts:**
  - `PACK_DESC`: `+0x00`: `base_size: u64`; `+0x08`: `items: *const ITEM_DESC`; `+0x10`: `item_count: u64`.
  - `ITEM_DESC` (32 B): `+0x00`: `data: *const u8`; `+0x08`: unused; `+0x10`: `byte_len: u64`; `+0x18`: `align_pow2: u64`.
- **Behavior:**
  1. Set `pos = hdr->base_size`, `hash = 0x4CB2Fu64`, `n = hdr->item_count`.
  2. For each `item` in `items[0..n]`:
     - Align `pos` upward to `align = item.align_pow2` (exact wrapping arithmetic: `pad = align - ((pos - 1 + align) & (align - 1))`, `pos = pos - 1 + pad + item.byte_len`; equivalent to `align_up(pos, align) + item.byte_len` for power-of-two `align >= 1`).
     - Update `hash = hash.wrapping_mul(37).wrapping_add(b)` for every byte `b` in `item.data[0..item.byte_len]` (8-byte unrolled loop + 0..7 byte tail).
  3. Store `*out_total_size = pos`.
  4. Return `pos.wrapping_add(hash)`.
- **Python-verified test vectors:**
  - `base=16, items=[] -> (*out=0x10, ret=0x4CB3F)`.
  - `base=3, items=[(b"AB", 8)] -> (*out=0x0A, ret=0x19A29808)`.
  - `base=1, items=[(b"abc", 4), (b"123456789", 16)] -> (*out=0x19, ret=0x8AA3457366B4B7B3)`.
