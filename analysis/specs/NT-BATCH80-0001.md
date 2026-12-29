# NT-BATCH80-0001 — Clean-Room Behavioral Specifications (Directed DRIPS Device Flags, File Event Auditing Query, Processor Group/Extended Affinity Operations, Cache Dirty-Page Threshold, Oplock Key Context, NTSTATUS Normalization, Device Queue Init, Xpress Huffman LZ77 Tokenizers [3-Byte & 4-Byte Min-Match], 256-Bucket Timer-Wheel Next-Expiration Search, Device State Snapshot/Restore, Bounded Bitmap Clear w/ Counter, WHEA MCA Error Decoder, 8/16/32-Bit Subtract ALU Flags, Compact Packet Header Encoder, Constant-Time 128-Byte Table Selector & Semicolon-Delimited UTF-16 Splitter)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH80-0001` (items `NT-BATCH80-0001`..`NT-BATCH80-0020`, **0** co-specced helpers needed) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `pn_fast855_manifest.tsv` (864 entries) + full-text audit of all 23 prior `analysis/specs/NT-BATCH*.md` files including `NT-BATCH79-0001.md` (0 hits across all 20 selected RVAs; explicit deferred exclusions `0x39cf00`, `0x4c8640`, `0x4fc6c0`, `0x89a2b0` honored) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes, `POOL_FLAG_*`, and `NTSTATUS` contracts; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch80`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 20 functions in `NT-BATCH80-0001` have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `ver = 1`, 416 non-zero-type `sym=3` sites / 414 unique RVAs).
> - **All 20 functions** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`), **zero cold out-of-line chunks** (`nat == pdata - 1` across all 20), and **zero export aliases** (1 export each for the 10 exported targets; 0 exports for the 10 internal targets).
> - **All 20 functions are `safe=1` (`reason = ok`, `preserve_rax = 0`)** in `/tmp/flex_native_ntoskrnl_v84/fear_native_manifest.tsv`.
> - **Zero targets acquire any spinlock, mutex, pushlock, or rundown protection; zero targets emit `lock`-prefixed instructions, memory `xchg`/`cmpxchg`/`xadd`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` reads, control-register reads/writes, indirect calls/jumps, `int 0x29`, or cache-flush intrinsics.**
> - **External callee reuse:** Every external callee across all 20 functions is **already present in `/tmp/pn_fast855_manifest.tsv`** (4 distinct manifest callees: `0x283f90`, `0x2ae460`, `0x6c3640`, `0xb800f0`; **0** unimplemented callees, **0** extra helper functions required).
> - **Milestone math:** 864 (`pn_fast855_manifest.tsv`) + 20 (`batch79`) + 20 (`batch80`) = **904 pure-Blood functions (crossing `900+`)**.
> - **Notable exclusions during scanning:** rejected `RtlQueryElevationFlags` (`0xa64cd0`), `KeGetXSaveFeatureFlags` (`0x5e5820`), and `RtlGetEnabledExtendedAndSupervisorFeatures` (`0x5e57a0`) (direct `KUSER_SHARED_DATA` reads); rejected `MmGetVirtualForPhysical` (`0x6726f0`) (hardcoded PFN database virtual base); excluded `mbtowc` (`0x5003b0`, hit in `NT-BATCH58-0001.md`), `sub_1405efe34` / `sub_14073cd54` (hits in `NT-BATCH76-0001.md`), and `sub_1407a2fc0` (hit in `NT-BATCH78-0001.md`); excluded spinlock/rundown/pushlock callers (`KeRegisterNmiCallback`, `ExInterlockedExtendZone`, `PsAcquireProcessExitSynchronization`, `ExfAcquirePushLockExclusive`, `sub_140504*`).
> - **3 `GT4` (`argc > 4`) functions** in this batch: `0x796fec` (`sub_140796fec`, `argc = 6`), `0x797744` (`sub_140797744`, `argc = 6`), and `0x595a64` (`sub_140595a64`, `argc = 5`).

---

## 1. Summary Matrix

### 1.1 Main 20-Function Roster (**8,035 B `.pdata` / 8,015 B manifest native** — 20 `safe=1`, 10 exports, 10 internal, 0 SEH, 0 locks, 0 `gs:`, **3 `GT4`**)

| Spec ID | RVA | Name (`E` = export) | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast855`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH80-0001` | `0x4fb010` | `PoDirectedDripsClearDeviceFlags` (`E`) | `.text` / 1 ch | **61 B** | 60 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH80-0002` | `0x79deb0` | `SeAuditingFileEvents` (`E`) | `PAGE` / 1 ch | **54 B** | 53 B | 1 | `1` (`ok`) | `{0}` | Globals `0xf04944`..`0xf04947` |
| `NT-BATCH80-0003` | `0x461130` | `KeProcessorGroupAffinity` (`E`) | `.text` / 1 ch | **52 B** | 51 B | 2 | `1` (`ok`) | `{0}` | Global `0xf22ad0` |
| `NT-BATCH80-0004` | `0x3fec40` | `KeRemoveProcessorAffinityEx` (`E`) | `.text` / 1 ch | **49 B** | 48 B | 2 | `1` (`ok`) | `{0}` | Global `0xf22ad0` |
| `NT-BATCH80-0005` | `0x460880` | `KeCheckProcessorGroupAffinity` (`E`) | `.text` / 1 ch | **46 B** | 45 B | 2 | `1` (`ok`) | `{0}` | Global `0xf22ad0` |
| `NT-BATCH80-0006` | `0x57ad50` | `CcSetDirtyPageThreshold` (`E`) | `.text` / 1 ch | **38 B** | 37 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH80-0007` | `0x5974f0` | `IoGetOplockKeyContext` (`E`) | `.text` / 1 ch | **38 B** | 37 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH80-0008` | `0x283f60` | `FsRtlNormalizeNtstatus` (`E`) | `.text` / 1 ch | **38 B** | 37 B | 2 | `1` (`ok`) | `{0}` | `0x283f90*` (`FsRtlIsNtstatusExpected`) |
| `NT-BATCH80-0009` | `0x3bc3e0` | `KeCountSetBitsAffinityEx` (`E`) | `.text` / 1 ch | **36 B** | 35 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH80-0010` | `0x4ba8d0` | `KeInitializeDeviceQueue` (`E`) | `.text` / 1 ch | **36 B** | 35 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH80-0011` | `0x796fec` | `sub_140796fec` | `PAGE` / 1 ch | **1,874 B** | 1,873 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH80-0012` | `0x797744` | `sub_140797744` | `PAGE` / 1 ch | **1,753 B** | 1,752 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH80-0013` | `0x5c53f8` | `sub_1405c53f8` | `.text` / 1 ch | **1,358 B** | 1,357 B | 4 | `1` (`ok`) | `{0}` | `ALMOSTRO` globals `0xfc5018`, `0xfc5034`, `0xfc6ae0`, `0xfc6bf8`, `0xfc6c88`, `0xfc8560`, `0xfc8568`, `0xfc8c80` |
| `NT-BATCH80-0014` | `0x72a7bc` | `sub_14072a7bc` | `PAGE` / 1 ch | **386 B** | 385 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH80-0015` | `0x595a64` | `sub_140595a64` | `.text` / 1 ch | **380 B** | 379 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | `0x2ae460*` (`RtlClearBitsEx`) |
| `NT-BATCH80-0016` | `0x53fd24` | `sub_14053fd24` | `.text` / 1 ch | **379 B** | 378 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH80-0017` | `0x577848` | `sub_140577848` | `.text` / 1 ch | **368 B** | 367 B | 1 | `1` (`ok`) | `{0}` | `.rdata` table `0x1a400` |
| `NT-BATCH80-0018` | `0x798eb4` | `sub_140798eb4` | `PAGE` / 1 ch | **363 B** | 362 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH80-0019` | `0x53aa94` | `sub_14053aa94` | `.text` / 1 ch | **363 B** | 362 B | 3 | `1` (`ok`) | `{0}` | `.rdata` constant `0x1a5b0` |
| `NT-BATCH80-0020` | `0x703944` | `sub_140703944` | `PAGE` / 1 ch | **363 B** | 362 B | 2 | `1` (`ok`) | `{0}` | `0x6c3640*` (`RtlCopyMemory`), `0xb800f0*` (`ExAllocatePool2`) |

*Combined batch80 footprint (20 main functions, 0 extra helpers): **8,035 B `.pdata` / 8,015 B manifest native** (10 exports: 448 B `.pdata` / 438 B native; 10 internal: 7,587 B `.pdata` / 7,577 B native).*

### 1.2 `GT4` (`argc > 4`) Functions in This Batch (3 total)
1. `NT-BATCH80-0011` — `0x796fec` `sub_140796fec` (`argc = 6`: `rcx = ctx`, `rdx = src`, `r8 = src_end`, `r9 = dst`, plus 2 stack args: `dst_end` at `[entry_rsp+0x28]`, `out_written` at `[entry_rsp+0x30]`).
2. `NT-BATCH80-0012` — `0x797744` `sub_140797744` (`argc = 6`: `rcx = ctx`, `rdx = src`, `r8 = src_end`, `r9 = dst`, plus 2 stack args: `dst_end` at `[entry_rsp+0x28]`, `out_written` at `[entry_rsp+0x30]`).
3. `NT-BATCH80-0015` — `0x595a64` `sub_140595a64` (`argc = 5`: `rcx = bitmap`, `rdx = out_cleared`, `r8 = start_bit`, `r9 = count`, plus 1 stack arg: `clamp` [`u8`] at `[entry_rsp+0x28]`).

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Internal Callees (all 4 already in `/tmp/pn_fast855_manifest.tsv`)

| RVA | In `pn_fast855` | Contract / Notes | Used By |
|---|---|---|---|
| `0x283f90` | **Yes** (`FsRtlIsNtstatusExpected`) | `FsRtlIsNtstatusExpected(status: NTSTATUS) -> u8` (BOOLEAN). Returns non-zero if `status` is an expected filesystem exception code. | `0008` |
| `0x2ae460` | **Yes** (`RtlClearBitsEx`) | `RtlClearBitsEx(bitmap: *mut RTL_BITMAP_EX, start_bit: u64, count: u64)`. Clears `count` contiguous bits starting at `start_bit`. | `0015` |
| `0x6c3640` | **Yes** (`RtlCopyMemory`) | `memmove(dst: *mut u8, src: *const u8, count: usize) -> *mut u8`. Overlap-safe copy. | `0020` |
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags: u64, size: usize, tag: u32) -> *mut u8`. Used in `0020` with `POOL_FLAG_PAGED` (`0x100`) and tag `0x46777445` (`'EtwF'`). | `0020` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Initial Value | Type / Meaning | Used By |
|---|---|---|---|---|
| `0xf22ad0` | `.data` | BSS (`0`, runtime-init) | `*const u32` — Index-to-encoded-`(group << 6) \| number` mapping table indexed by global processor index (same global documented in `NT-BATCH74-0001`, `NT-BATCH77-0001`, and `NT-BATCH79-0001`). | `0003`, `0004`, `0005` |
| `0xf04944` | `.data` | BSS (`0`, runtime-init) | `[u8; 4]` — Four independent file-event audit enable flags: `[0]` (`0xf04944`) primary success, `[1]` (`0xf04945`) primary failure, `[2]` (`0xf04946`) secondary success, `[3]` (`0xf04947`) secondary failure. | `0002` |
| `0x1a400` | `.rdata` | `00 01 01 02 01 02 02 03 01 02 02 03 02 03 03 04` | `[u8; 16]` — 4-bit nibble popcount lookup table (`popcnt(0..15)`). | `0017` |
| `0x1a5b0` | `.rdata` | `01 00 00 00` × 4 | `[u32; 4]` — SIMD lane increment vector `[1, 1, 1, 1]`. | `0019` |
| `0xfc5018` | `ALMOSTRO` | `01 00` | `u16` — Number of active timer-wheel bitmap nodes/groups. | `0013` |
| `0xfc5034` | `ALMOSTRO` | `01 00 00 00` | `u32` — Timer-wheel mode selector (`!= 0`: per-bucket table scan via `0xfc8c80`; `== 0`: caller-table bitmap scan). | `0013` |
| `0xfc6ae0` | `ALMOSTRO` | `00 00 00 00` | `u32` — Maximum timer increment (`KeMaximumIncrement`). | `0013` |
| `0xfc6bf8` | `ALMOSTRO` | `00 00 00 00` | `u32` — Current timer increment (`KeTimeIncrement`). | `0013` |
| `0xfc6c88` | `ALMOSTRO` | `00 00 00 00` | `u32` — Timer table scan-order override flag (`!= 0` forces forward order `0 -> 1`). | `0013` |
| `0xfc8560` | `ALMOSTRO` | BSS (`0`, runtime-init) | `[BitmapDesc; N]` — Array of 16-byte timer-wheel bitmap descriptors (`+0x00`: `size_bits: u64`, `+0x08`: `buffer: *const u64`; `0xfc8560` is slot 0 `size_bits`, `0xfc8568` is slot 0 `buffer`). | `0013` |
| `0xfc8c80` | `ALMOSTRO` | BSS (`0`, runtime-init) | `*const u8` — Pointer to timer-wheel table container used when `0xfc5034 != 0`. | `0013` |

### 2.3 Verified Status & Constant Values (`official`)

| Constant | Hex | Signed / Decimal | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | `0` | `0001`, `0011`, `0012`, `0015`, `0016`, `0018`, `0020` |
| `STATUS_NOT_IMPLEMENTED` | `0xC0000002` | `-1073741822` | `0018` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `-1073741811` | `0001`, `0018`, `0020` |
| `STATUS_NO_MEMORY` | `0xC0000017` | `-1073741801` | `0020` |
| `STATUS_INVALID_ADDRESS` | `0xC0000141` | `-1073741503` | `0015` |
| `POOL_FLAG_PAGED` | `0x00000100` | `256` | `0020` |
| `POOL_TAG_ETWF` | `0x46777445` | `'EtwF'` | `0020` |
| `KDEVICE_QUEUE_TYPE_SIZE` | `0x00280014` | `Type=0x14 (20), Size=0x28 (40)` | `0010` |
| `PACKET_HEADER_MAGIC` | `0xC039E510` | `-1069947632` | `0018` |

---

## 3. Detailed Behavioral Specifications

### `NT-BATCH80-0001` — `PoDirectedDripsClearDeviceFlags` (`0x4fb010`, `.text`, 61 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK contract for `NTSTATUS` and valid flag mask; `target-binary-fact` for `DEVICE_OBJECT` / `DEVOBJ_EXTENSION` offsets).
- **Signature:** `fn(device_object: *const u8, flags: u32) -> NTSTATUS` (`argc = 2`: `rcx`, `rdx`).
- **Referenced offsets:**
  - `device_object + 0x138`: `dev_ext: *const u8` (`DeviceObjectExtension`).
  - `dev_ext + 0x28`: `dev_node: *mut u8` (`DeviceNode`, nullable).
  - `dev_node + 0x2f8`: `u32` — Directed-DRIPS device flags bitmask.
- **Validation order & behavior:**
  1. If `device_object == NULL`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. Load `dev_node = *(ptr*)(*(ptr*)(device_object + 0x138) + 0x28)`. If `dev_node == NULL`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  3. If `(flags & 0xFFFFFFC0) != 0` (any bit above bit `5` set), return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  4. Clear the requested bits: `*(u32*)(dev_node + 0x2f8) &= !flags`.
  5. Return `STATUS_SUCCESS` (`0`).
- **Edge cases / quirks:**
  - No NULL check is performed on `*(ptr*)(device_object + 0x138)` before dereferencing `+0x28`.
  - Valid `flags` mask is `0x0000003F` (bits `0..5`); `flags == 0` succeeds as a no-op if `device_object` and `dev_node` are non-NULL.

---

### `NT-BATCH80-0002` — `SeAuditingFileEvents` (`0x79deb0`, `PAGE`, 54 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Signature:** `fn(access_granted: u8) -> u8` (`argc = 1`: `cl`; returns `0` = `FALSE` or `1` = `TRUE`).
- **Globals:** `.data` bytes at `0xf04944`, `0xf04945`, `0xf04946`, `0xf04947`.
- **Behavior:**
  - If `access_granted != 0`: return `1` iff `g[0xf04944] != 0 || g[0xf04946] != 0`; else `0`.
  - If `access_granted == 0`: return `1` iff `g[0xf04945] != 0 || g[0xf04947] != 0`; else `0`.
  - Evaluation order checks `0xf04944` (if granted), `0xf04945` (if denied), `0xf04946` (if granted), `0xf04947` (if denied), short-circuiting to `1` on the first match.

---

### `NT-BATCH80-0003` — `KeProcessorGroupAffinity` (`0x461130`, `.text`, 52 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for global `0xf22ad0`).
- **Signature:** `fn(group_affinity: *mut GROUP_AFFINITY, proc_index: u32)` (`argc = 2`: `rcx`, `edx`).
- **Referenced layout (`GROUP_AFFINITY`, 16 bytes):** `+0x00` `Mask: u64`, `+0x08` `Group: u16`, `+0x0a` `Reserved: [u16; 3]`.
- **Behavior:**
  1. Load `table = *(const u32**)0xf22ad0` and `enc = table[proc_index as usize]`.
  2. Zero `Reserved` (6 bytes at `group_affinity + 0x0a..+0x10`).
  3. Store `group_affinity.Group = (enc >> 6) as u16`.
  4. Store `group_affinity.Mask = 1u64 << (enc & 0x3F)`.
- **Edge cases / quirks:** No bounds check on `proc_index` and no NULL check on `group_affinity`.

---

### `NT-BATCH80-0004` — `KeRemoveProcessorAffinityEx` (`0x3fec40`, `.text`, 49 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`target-binary-fact` for `KAFFINITY_EX` layout and global `0xf22ad0`).
- **Signature:** `fn(affinity: *mut KAFFINITY_EX, proc_index: u32)` (`argc = 2`: `rcx`, `edx`).
- **Referenced layout (`KAFFINITY_EX`):** `+0x00` `Count: u16`, `+0x08` `Bitmap: [u64; Count]`.
- **Behavior:**
  1. Load `table = *(const u32**)0xf22ad0` and `enc = table[proc_index as usize]`.
  2. Let `group = enc >> 6` and `bit = enc & 0x3F`.
  3. If `(affinity.Count as u32) > group`: clear bit `bit` in `affinity.Bitmap[group as usize]`.
  4. Otherwise no-op.

---

### `NT-BATCH80-0005` — `KeCheckProcessorGroupAffinity` (`0x460880`, `.text`, 46 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`target-binary-fact` for global `0xf22ad0`).
- **Signature:** `fn(group_affinity: *const GROUP_AFFINITY, proc_index: u32) -> u32` (`argc = 2`: `rcx`, `edx`).
- **Behavior:**
  1. Load `table = *(const u32**)0xf22ad0` and `enc = table[proc_index as usize]`.
  2. Let `group = enc >> 6` and `bit = enc & 0x3F`.
  3. Return `1` iff `group == (group_affinity.Group as u32)` AND `((group_affinity.Mask >> bit) & 1) != 0`; otherwise return `0`.
- **Python-verified test vector (shared by `0003`–`0005`):**
  - With `table = [0x00, 0x01, 0x40, 0x45]` (`proc_index = 3` -> `enc = 0x45`): `group = 1`, `bit = 5`, `mask = 0x20`.
  - `KeProcessorGroupAffinity(out, 3)` writes `Mask = 0x20`, `Group = 1`, `Reserved = [0, 0, 0]`.
  - `KeCheckProcessorGroupAffinity(out, 3)` returns `1`.

---

### `NT-BATCH80-0006` — `CcSetDirtyPageThreshold` (`0x57ad50`, `.text`, 38 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for offsets).
- **Signature:** `fn(file_object: *const u8, dirty_page_threshold: u32)` (`argc = 2`: `rcx`, `edx`).
- **Referenced offsets:**
  - `file_object + 0x28`: `sop: *const u8` (`SectionObjectPointer`).
  - `sop + 0x08`: `shared_cache_map: *mut u8` (nullable).
  - `shared_cache_map + 0x110`: `u32` — dirty-page threshold.
  - `file_object + 0x18`: `fcb: *mut u8` (`FsContext`).
  - `fcb + 0x04`: `u8` — FCB flags byte (bit `2` = `0x04`).
- **Behavior:**
  1. Load `shared_cache_map = *(ptr*)(*(ptr*)(file_object + 0x28) + 0x08)`.
  2. If `shared_cache_map != NULL`, write `*(u32*)(shared_cache_map + 0x110) = dirty_page_threshold`.
  3. Unconditionally load `fcb = *(ptr*)(file_object + 0x18)` and ensure bit `0x04` is set in `*(u8*)(fcb + 0x04)` (performs read-before-write to avoid dirtying the cache line when already set).

---

### `NT-BATCH80-0007` — `IoGetOplockKeyContext` (`0x5974f0`, `.text`, 38 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for offsets).
- **Signature:** `fn(file_object: *const u8) -> *const u8` (`argc = 1`: `rcx`).
- **Referenced offsets:**
  - `file_object + 0xd0`: `ext: *const u8` (`FileObjectExtension`, nullable).
  - `ext + 0x38`: `oplock_ctx: *const u8` (nullable).
  - `oplock_ctx + 0x02`: `u8` — flags byte (bit `1` = `0x02` indicates valid V1 oplock key context).
  - `oplock_ctx + 0x14`: returned `POPLOCK_KEY_ECP_CONTEXT` address.
- **Behavior:**
  1. If `ext == NULL`, return `NULL`.
  2. If `oplock_ctx == NULL`, return `NULL`.
  3. If `(*(u8*)(oplock_ctx + 0x02) & 0x02) == 0`, return `NULL`.
  4. Return `oplock_ctx + 0x14`.

---

### `NT-BATCH80-0008` — `FsRtlNormalizeNtstatus` (`0x283f60`, `.text`, 38 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Signature:** `fn(exception: NTSTATUS, generic_exception: NTSTATUS) -> NTSTATUS` (`argc = 2`: `ecx`, `edx`).
- **Behavior:**
  1. Call `expected = FsRtlIsNtstatusExpected(exception)` (`0x283f90`).
  2. Return `exception` if `expected != 0`, otherwise return `generic_exception`.

---

### `NT-BATCH80-0009` — `KeCountSetBitsAffinityEx` (`0x3bc3e0`, `.text`, 36 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`target-binary-fact` for `KAFFINITY_EX` layout).
- **Signature:** `fn(affinity: *const KAFFINITY_EX) -> u32` (`argc = 1`: `rcx`).
- **Behavior:**
  1. Read `count = *(u16*)(affinity + 0x00)`.
  2. Initialize `total: u32 = 0`.
  3. For `i` in `0..count`: `total = total.wrapping_add(popcnt(*(u64*)(affinity + 0x08 + 8 * i)) as u32)`.
  4. Return `total`.
- **Edge cases / quirks:** If `count == 0`, returns `0` immediately without reading any bitmap slot.

---

### `NT-BATCH80-0010` — `KeInitializeDeviceQueue` (`0x4ba8d0`, `.text`, 36 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for `KDEVICE_QUEUE` layout).
- **Signature:** `fn(device_queue: *mut u8)` (`argc = 1`: `rcx`).
- **Referenced `KDEVICE_QUEUE` layout (40 bytes):**
  - `+0x00`: `Type: u16` (`0x0014` = 20)
  - `+0x02`: `Size: u16` (`0x0028` = 40)
  - `+0x04..+0x08`: padding (left unmodified)
  - `+0x08`: `DeviceListHead: LIST_ENTRY` (16 bytes: `Flink` at `+0x08`, `Blink` at `+0x10`)
  - `+0x18`: `Lock: u64`
  - `+0x20`: `Busy: u8` (plus bytes `+0x21..+0x28` zeroed)
- **Behavior:**
  1. Write `*(u32*)(device_queue + 0x00) = 0x00280014`.
  2. Set `*(u64*)(device_queue + 0x08) = head` and `*(u64*)(device_queue + 0x10) = head`, where `head = device_queue + 0x08`.
  3. Write `*(u64*)(device_queue + 0x18) = 0`.
  4. Clear `*(u64*)(device_queue + 0x20) = 0` (emitted as zeroing byte `+0x20` then masking the `u64` at `+0x20` with `0xFF`).
- **Edge cases / quirks:** Bytes `+0x04..+0x08` are intentionally left untouched.

---

### `NT-BATCH80-0011` — `sub_140796fec` (`0x796fec`, `PAGE`, 1,874 B `.pdata`) — Xpress Huffman LZ77 Tokenizer (`min_match = 3`, **`GT4`**)
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(ctx: *mut XpressEncCtx, src: *const u8, src_end: *const u8, dst: *mut u8, dst_end: *const u8, out_written: *mut u32) -> NTSTATUS` (`argc = 6`: `rcx`, `rdx`, `r8`, `r9`, `dst_end` at `[entry_rsp+0x28]`, `out_written` at `[entry_rsp+0x30]`).
- **Referenced `XpressEncCtx` layout:**
  - `+0x00`: `config_ptr: *const u16` — `window_bits = *config_ptr & 0x1F`; `window_size = 1u32 << window_bits`.
  - `+0x08`: `rep_offsets: [u32; 4]` — 4-slot MRU repeat-distance cache (`+0x08`, `+0x0c`, `+0x10`, `+0x14`).
  - `+0x18`: `extra_bits_total: u32` — reset to `0` on entry; accumulates extra-bit counts emitted for match distances and extended lengths.
  - `+0x1c`: `sym_hist: [u32; 704]` — frequency histogram indexed by emitted 16-bit symbol word (`0..703` -> `+0x1c..+0xb1c`).
  - `+0xb1c`: `ext_len_hist: [u32; 256]` — frequency histogram indexed by extended-length byte (`0..255`).
  - `+0x1620`: `hash1: [*const u8; 0xef2]` (3,826 entries, all initialized to `src`).
  - `+0x8db0`: `hash2: [*const u8; 0x12ee]` (4,846 entries, all initialized to `src`).
- **Token stream format (written sequentially to `dst`):**
  - **Literal byte `b`:** 2-byte LE `u16(b)`. Increments `sym_hist[b]`.
  - **Repeat match (`mode == 2`, cache slot `ri` in `0..3`):** 2-byte LE header `u16((0x10 + ri) << 4)` plus encoded length (see below). Rotates `rep_offsets[ri]` to slot `0` (shifting slots `0..ri-1` down by 1; slot `0` hit does not shift).
  - **Normal match (`mode == 1`, distance `dist = cur - cand`, `dist >= 1`):** let `bd = bsr32(dist)`. 2-byte LE header `u16((0x14 + bd) << 4)` plus encoded length. Shifts `rep_offsets = [dist, r0, r1, r2]`. If `bd != 0`, appends 4-byte LE `u32(dist - (1 << bd))` **after** the encoded length and adds `bd` to `extra_bits_total`.
  - **Length encoding (`lcode = match_len - 3`):**
    - If `lcode < 15`: add `lcode` into the low 4 bits of the 2-byte header word.
    - Else (`lcode >= 15`): add `15` into the header word;
      - If `lcode <= 0xF6`: append 1-byte `eb = (lcode - 15) as u8`.
      - Else (`lcode > 0xF6`): let `rem = lcode - 0xF6`, `bl = bsr32(rem)`. Append 1-byte `eb = (bl - 0x18) as u8`. If `rem > 1`, add `bl` to `extra_bits_total` and append 4-byte LE `u32(rem - (1 << bl))`.
      - Increment `ext_len_hist[eb]`.
    - Increment `sym_hist[final_header_u16]`.
- **Hash & 3-stage candidate lookup at position `cur`:**
  1. Primary hash: `h1(p) = (b1 << 3) + (b2 << 1) + b0` (max index `2,805 < 0xef2`). Swap `prev = hash1[h1(cur)]`; store `cur` into `hash1[h1(cur)]`. Candidate matches iff `src[prev..prev+3] == src[cur..cur+3]`, `(u32)(cur - prev) < window_size`, and `cur != prev`.
  2. If stage-0 matched, cascade through up to 3 secondary disambiguation slots in `hash2` (updating displaced previous candidate pointer into `hash2` at the differing byte's slot):
     - **Byte `+3`:** index `h1 + b3`. If equal, proceed; else probe/update `hash2[h1 + b3_c]` / `hash2[h1 + b3_p]` (requires 4-byte match, else caps candidate length at `3`).
     - **Byte `+4`:** index `h2_s2(cur) + b4`, where `h2_s2(p) = (((rol8(ror8((b1 + 0x61 + b2) & 0xFF, 1) ^ b0, 3)) << 2) + ror8(rol8((b0 + b3) & 0xFF, 3) ^ b1, 1)) << 1`. Requires 5-byte match, else caps at `4`.
     - **Byte `+5`:** index `h2_s3(cur) + b5`, where `h2_s3(p) = ((rol8(b0, b4) ^ b2) + (((rol8((ror8(b0, 1) + 0x45) ^ b4, 3)) + ror8(rol8(b3, 3) ^ b1, 1)) << 2)) << 1`. Requires 6-byte match, else caps at `5`.
     - If all 6 bytes match, extend match length starting at `k = 6` in 32-byte chunks (`u32` compares) while `cur + k < src_end - 0x28` and `k < (window_size - 0x20)`, then byte-by-byte up to `src_end`.
  3. **Repeat-offset scan:** check all 4 `rep_offsets[ri]` slots (`ri = 0..3`). If candidate `rp = cur - rep[ri]` has `rp != cur` and matches at least `3` bytes, extend byte-by-byte up to `src_end`. Replace the best candidate at `cur` whenever `ml >= cand_len` (ties prefer repeat match and higher slot index).
- **Lazy-matching window & main loop:**
  1. Emit `src[0]` unconditionally as a literal token; advance `pos = 1`.
  2. Set `fast_end = src_end - 0x28` and `dst_limit = dst_end - 0x0f`.
  3. While `pos < fast_end` and `dst_cur < dst_limit`: evaluate up to **3 consecutive positions** (`cur = pos`, `pos + 1`, `pos + 2`), keeping the candidate with maximum length (ties replaced: `>=`!). Emit literals for `pos..best_pos`, then emit the winning literal/match token and advance `pos = best_pos + adv`.
  4. **Tail literals:** while `pos < src_end` and `dst_cur < dst_end`, emit literal bytes.
  5. Write `*out_written = (dst_cur - dst) as u32` and return `STATUS_SUCCESS` (`0`).
- **Python-verified test vectors (`window_bits = 16`, `rep_init = [0, 0, 0, 0]`):**
  - `src = b"A" * 60` -> 5 bytes: `41 00 4f 01 29`, `rep = [1, 0, 0, 0]`, `extra_bits_total = 0`.
  - `src = b"ABCD" * 20` -> 15 bytes: `41 00 42 00 43 00 44 00 6f 01 3a 00 00 00 00`, `rep = [4, 0, 0, 0]`, `extra_bits_total = 2`.
  - `src = b"Z" * 300` -> 9 bytes: `5a 00 4f 01 ed 12 00 00 00`, `rep = [1, 0, 0, 0]`, `extra_bits_total = 5`.
  - `src = b"ABCD"*5 + b"XYZ!" + b"ABCD"*5 + b"PQRS" + b"ABCD"*5 + b"W"*50` -> 50 bytes: `41004200430044006d0100000000580059005a0021008d0104000000110150005100520053008f01020800000057004f011f`, `rep = [1, 24, 4, 20]`, `extra_bits_total = 10`.

---

### `NT-BATCH80-0012` — `sub_140797744` (`0x797744`, `PAGE`, 1,753 B `.pdata`) — Xpress Huffman LZ77 Tokenizer (`min_match = 4`, **`GT4`**)
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature & layout:** Identical to `NT-BATCH80-0011` (`argc = 6`, `[entry_rsp+0x28] = dst_end`, `[entry_rsp+0x30] = out_written`).
- **Exact differences vs `NT-BATCH80-0011`:**
  1. **Primary hash (`h1`):** `(b1 << 3) + (b3 << 2) + (b2 << 1) + b0` (max index `3,825 = 0xef1 < 0xef2`).
  2. **Minimum match length:** `4` bytes (checks bytes `+0..+3` in stage 0, `+4` in stage 1 with `hash2[h1 + b4]` capping at `4`, `+5` in stage 2 using the same `h2_s3` formula capping at `5`, and no separate `h2_s2` stage).
  3. **Repeat-offset scan:** requires `4`-byte match minimum.
  4. **Length bias:** `lcode = match_len - 4` (instead of `match_len - 3`).
- **Python-verified test vectors (`window_bits = 16`, `rep_init = [0, 0, 0, 0]`):**
  - `src = b"A" * 60` -> 5 bytes: `41 00 4f 01 28`, `rep = [1, 0, 0, 0]`, `extra_bits_total = 0`.
  - `src = b"ABCD" * 20` -> 15 bytes: `41 00 42 00 43 00 44 00 6f 01 39 00 00 00 00`, `rep = [4, 0, 0, 0]`, `extra_bits_total = 2`.
  - `src = b"Z" * 300` -> 9 bytes: `5a 00 4f 01 ed 11 00 00 00`, `rep = [1, 0, 0, 0]`, `extra_bits_total = 5`.

---

### `NT-BATCH80-0013` — `sub_1405c53f8` (`0x5c53f8`, `.text`, 1,358 B `.pdata`) — 256-Bucket Timer-Wheel Next-Expiration Search
- **Evidence class:** `decompiler-derived` (`target-binary-fact` for `ALMOSTRO` globals).
- **Signature:** `fn(table_base: *const u8, current_time: u64, allow_scan: u8, out_second: *mut u64) -> u64` (`argc = 4`: `rcx`, `rdx`, `r8b`, `r9`).
- **Globals (`ALMOSTRO`):** `0xfc5018` (`node_count: u16`), `0xfc5034` (`mode: u32`), `0xfc6ae0` (`max_inc: u32`), `0xfc6bf8` (`cur_inc: u32`), `0xfc6c88` (`force_fwd: u32`), `0xfc8560` (array of 16-byte `{ size_bits: u64, buffer: *const u64 }` bitmap descriptors), `0xfc8c80` (pointer to table container).
- **Behavior:**
  1. Initialize `best_first = u64::MAX`, `max_slot_delta = u32::MAX`.
  2. Determine table iteration order over `table_idx` in `{0, 1}`:
     - If `force_fwd == 0 && cur_inc == max_inc`: iterate `table_idx = 1`, then `0` (`step = -1`).
     - Else: iterate `table_idx = 0`, then `1` (`step = +1`).
  3. For each `table_idx` (`0 <= table_idx < 2`):
     - Compute `cur_bucket = (current_time >> 18) as u8` and `cand = u64::MAX`.
     - **Path A (`mode != 0`, per-bucket table scan via `container = *(const u8**)0xfc8c80`):**
       - If `allow_scan == 0`, skip scan (`cand = u64::MAX`).
       - Else read `hand = *(u32*)(container + 0x8310 + 4 * table_idx)`. Let `delta = (cur_bucket.wrapping_sub(hand as u8)) as u32`. If `delta > 1`, abort immediately returning `best_first`.
       - Compute `base_due = (current_time & !0x3FFFF) - (delta << 18) + 0x4000000` and scan bitmap descriptor `0` (`0xfc8560`/`0xfc8568`) starting at bit `start_b = hand as u8`, wrapping once, accumulating `slot_dist = ((found - start_b + 1) & 0xFF)`. Stop if `found == u64::MAX`, `acc_dist > 0x100`, or `acc_dist > max_slot_delta`.
       - For each active bucket `b = found`, inspect `entry_time = *(u64*)(container + (table_idx << 13) + (b << 5) + 0x4318)`. If `entry_time < cand` and `((entry_time >> 32) as u32) != 0xFFFFFFFF`: clamp/adjust relative to `base_due` (if `entry_time < base_due` and its bucket `(entry_time >> 18) as u8 != b`, add `((b - bucket) & 0xFF) << 18` to `entry_time & !0x3FFFF`, bounded by `best_cand`), else take `entry_time` and continue from `b + 1`.
     - **Path B (`mode == 0`, caller-table bitmap scan):**
       - Read `hand = *(u32*)(table_base + 0x8310 + 4 * table_idx)`. If `(hand & 0xFF) != table_idx`, abort immediately returning `best_first`.
       - If `allow_scan != 0`: scan `node_idx` in `0..node_count` over bitmap descriptor `0xfc8560[node_idx]` starting at bit `table_idx << 9` (wrapping once); take minimum `(found >> 9).wrapping_sub(table_idx) as u8`. If found (`!= u32::MAX`), `cand = (current_time & !0x3FFFF) + (min_delta << 18) + cur_inc`.
       - If `allow_scan == 0`: read `mask = *(u64*)(table_base + 0xc8)` and `slot = *(u8*)(table_base + 0xd0)`. Scan descriptor `0xfc8560[slot]` starting at `table_idx << 9` (wrapping once), checking bitmask `*(u64*)(desc.buffer + ((found >> 9) << 6)) & mask != 0` up to `acc_dist <= 0x100`. When matched, `cand = (current_time & !0x3FFFF) + (acc_dist << 18) + cur_inc`.
     - Commit: if `table_idx == 0`, `best_first = cand`; else `*out_second = cand`. If `cand != u64::MAX`, update `max_slot_delta = min(max_slot_delta, acc_dist + 1)`.
  4. Return `best_first`.
- **Edge cases / quirks:** All bit-scans use `not + bsf` over 64-bit words and treat `0xFFFFFFFF` in `HighPart` as an empty sentinel. When `mode == 0 && allow_scan == 0`, the bitmap stride uses `64` bytes (`<< 6`) per bucket slot.

---

### `NT-BATCH80-0014` — `sub_14072a7bc` (`0x72a7bc`, `PAGE`, 386 B `.pdata`) — Device State Snapshot / Restore
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(slots: *mut u8, slot_count: u32, list_head: *mut LIST_ENTRY, save: u8)` (`argc = 4`: `rcx`, `edx`, `r8`, `r9b`).
- **Referenced layouts:**
  - **Slot array (`slots`, stride `0x40` bytes):** at `slot + 0x20`, pointer to `SlotCtrl` (`+0x10`: `restore_tbl`, `+0x18`: `save_tbl`).
    - When `save != 0`: sets `ctrl.save_tbl = ctrl.restore_tbl` and uses `ctrl.restore_tbl`.
    - When `save == 0`: sets `ctrl.restore_tbl = ctrl.save_tbl` and uses `ctrl.save_tbl`.
  - **State table (`tbl = *selected_ptr`):** `+0x14` `entry_count: u32`, `+0x18` `entries: [*mut Entry; entry_count]`.
  - **Entry (`Entry`):** `+0x08` `active: u8`, `+0x20` `payload: *mut u8`.
    - When `active != 0`, copies **116 bytes (`0x74`)**:
      - If `save != 0`: `[payload + 0x28 .. +0x9c]` -> `[payload + 0xa0 .. +0x114]`.
      - If `save == 0`: `[payload + 0xa0 .. +0x114]` -> `[payload + 0x28 .. +0x9c]`.
  - **Circular list (`list_head`):** iterates `node = list_head.Flink` while `node != list_head`, copying **32 bytes (`0x20`)**:
    - If `save != 0`: copies `[node - 0x30 .. -0x20]` -> `[node - 0x20 .. -0x10]` and `[node + 0x00 .. +0x10]` -> `[node - 0x10 .. +0x00]`.
    - If `save == 0`: copies `[node - 0x20 .. -0x10]` -> `[node - 0x30 .. -0x20]` and `[node - 0x10 .. +0x00]` -> `[node + 0x00 .. +0x10]`.
- **Edge cases / quirks:**
  - In the circular-list pass, `save != 0` copies **`[node + 0x00..+0x10]`** (which includes `node.Flink` and `node.Blink`!) into `[node - 0x10..+0x00]`, and `save == 0` restores it directly back over `node.Flink`/`node.Blink` (requiring the list links to be valid at restore time).
  - If `slot_count == 0`, the slot-array pass is skipped and only the circular-list pass executes.

---

### `NT-BATCH80-0015` — `sub_140595a64` (`0x595a64`, `.text`, 380 B `.pdata`) — Bounded Bitmap Range Clear w/ Optional Counter (**`GT4`**)
- **Evidence class:** `decompiler-derived` (`official` `NTSTATUS` constants).
- **Signature:** `fn(bitmap: *mut RTL_BITMAP_EX, out_cleared: *mut u64, start_bit: u64, count: u64, clamp: u8) -> NTSTATUS` (`argc = 5`: `rcx`, `rdx`, `r8`, `r9`, `clamp` at `[entry_rsp+0x28]`).
- **Validation order & behavior:**
  1. If `count == 0`, return `STATUS_SUCCESS` (`0`) immediately.
  2. Let `size = bitmap.SizeOfBitMap` (`u64` at `+0x00`) and `end = start_bit.wrapping_add(count - 1)`.
  3. If `start_bit >= size`: return `STATUS_SUCCESS` (`0`) if `clamp != 0`, else `STATUS_INVALID_ADDRESS` (`0xC0000141`).
  4. If `end >= size`:
     - If `clamp == 0`, return `STATUS_INVALID_ADDRESS` (`0xC0000141`).
     - Else clamp: `end = size - 1`, `count = end - start_bit + 1`.
  5. If `count == 0`, return `STATUS_SUCCESS` (`0`).
  6. **Fast path (`out_cleared == NULL`):** call `RtlClearBitsEx(bitmap, start_bit, count)` (`0x2ae460`) and return `STATUS_SUCCESS` (`0`).
  7. **Counting path (`out_cleared != NULL`):** repeat with `cur = start_bit`:
     - Find the first set bit in `bitmap` starting at `cur` (scanning words from `cur` to `size - 1`, then wrapping once to `0..min(cur + 1, size) - 1`).
     - If no set bit is found (`u64::MAX`) OR `found < cur` (wrapped past `cur`), break and return `STATUS_SUCCESS` (`0`).
     - **QUIRK:** Calls `RtlClearBitsEx(bitmap, found, 1)` (`0x2ae460`) and increments `*out_cleared` by `1` **without first checking `found <= end`**.
     - Sets `cur = found + 1`. Continue while `cur <= end`.
- **Edge cases / quirks:**
  - `*out_cleared` is incremented, never zero-initialized — callers must initialize it before calling.
  - Because `found <= end` is checked **after** clearing (`cur = found + 1; cur <= end`), if a set bit exists at `k > end` (and no earlier bit in `[start_bit, end]` is found first), bit `k` is still cleared and counted once before the loop terminates.
- **Python-verified test vectors (`*out_cleared` initialized to `0`):**
  - `size=128, words=[0xFFFFFFFFFFFFFFFF, 0x0F], start=60, count=8, clamp=0` -> `STATUS_SUCCESS`, `words=[0x0FFFFFFFFFFFFFFF, 0x00]`, `*out_cleared=8`.
  - Quirk: `size=128, words=[0, 0x40], start=60, count=8, clamp=0` (only bit `70 > 67` set) -> `STATUS_SUCCESS`, `words=[0, 0]`, `*out_cleared=1`.
  - `size=64, words=[0xFF], start=60, count=8, clamp=0` -> `STATUS_INVALID_ADDRESS` (`0xC0000141`), unchanged, `*out_cleared=0`.
  - `size=64, words=[0xF00000000000000F], start=60, count=8, clamp=1` -> `STATUS_SUCCESS`, `words=[0x0F]`, `*out_cleared=4`.
  - `size=64, words=[0xFF], start=64, count=4, clamp=1` -> `STATUS_SUCCESS`, unchanged, `*out_cleared=0`.
  - `size=64, words=[0xFF], start=0, count=4, clamp=0, out_cleared=NULL` -> `STATUS_SUCCESS`, `words=[0xF0]`.

---

### `NT-BATCH80-0016` — `sub_14053fd24` (`0x53fd24`, `.text`, 379 B `.pdata`) — WHEA MCA `IA32_MCi_STATUS` Error Decoder
- **Evidence class:** `decompiler-derived` (`official` Intel SDM MCA compound error code encoding).
- **Signature:** `fn(src: *const u8, dst: *mut u8) -> NTSTATUS` (`argc = 2`: `rcx`, `rdx`; always returns `STATUS_SUCCESS` = `0`).
- **Referenced offsets:**
  - `src + 0x14`: `u8` — flags (bit `1` = `0x02`: optional address/field valid).
  - `src + 0x1c`: `u64` — optional field copied to `dst + 0xb8` when `src.+0x14 & 2 != 0`.
  - `src + 0x28`: `u64` — `IA32_MCi_STATUS` register value (low `u16` = compound error code `mc`).
  - `dst + 0x00`: `u64` — validation-bits bitmask (ORed in place; bit `4` = `0x10` is always set).
  - `dst + 0x0a`: `u8` — error-type code.
  - `dst + 0x0b`: `u8` — transaction-type code (written only for cache/bus branches).
  - `dst + 0x0c`: `u8` — status/attribute mask (filtered in place by bits `57`, `62`, `61` of `raw`).
  - `dst + 0x0d`: `u8` — cache/memory level (`mc & 3`, written only for TLB/cache/memory/bus branches).
  - `dst + 0xb8`: `u64` — optional field (written only when `src.+0x14 & 2 != 0`).
- **Compound error code (`mc = raw & 0xFFFF`) classification (exact priority order):**

| Priority | Match condition | `dst.+0x00` OR bits | `dst.+0x0a` | `dst.+0x0b` | `dst.+0x0d` |
|---:|---|---|---|---|---|
| 1 | `1 <= mc <= 5` OR `mc == 0x400` OR (`mc & 0xFC00 == 0x400 && mc & 0x3FF != 0`) | `0x14` | `8` | *(untouched)* | *(untouched)* |
| 2 | `(mc & 0xEFFC) == 0x000C` (generic cache hierarchy) | `0x34` | `1` | *(untouched)* | `mc & 3` |
| 3 | `(mc & 0xEFF0) == 0x0010` (TLB) | `0x34` | `2` | *(untouched)* | `mc & 3` |
| 4 | `(mc & 0xEF00) == 0x0100` (cache) | `0x3C` | `1` | `tt_map((mc >> 4) & 0xF)` | `mc & 3` |
| 5 | `(mc & 0xE800) == 0x0800` (bus/interconnect) | `0x3C` | `4` | `tt_map((mc >> 4) & 0xF)` | `mc & 3` |
| 6 | Default (fallback) | `0x14` | `0` | *(untouched)* | *(untouched)* |

  - `tt_map(x)`: `3 -> 1`, `4 -> 2`, `5 -> 3`, all other values -> `0`.
- **Upper-bit filtering of `dst.+0x0c` (sequential, applied after classification):**
  1. If bit `57` of `raw` is `0`: `dst[0x0c] &= 0x01`.
  2. If bit `62` of `raw` is `1`: `dst[0x0c] &= 0x04`.
  3. If bit `61` of `raw` is `0`: `dst[0x0c] &= 0x08`.
- **Optional field copy:** if `src[0x14] & 0x02 != 0`, set bit `12` (`0x1000`) in `dst.+0x00` and copy `u64` from `src+0x1c` to `dst+0xb8`.
- **Python-verified test vectors (`init_hdr = 0`, `init_c = 0x0F`):**
  - `raw = 0x0001, f14 = 0x00` -> `hdr = 0x14, +0x0a = 8, +0x0c = 0x00`.
  - `raw = 0x000D, f14 = 0x00` -> `hdr = 0x34, +0x0a = 1, +0x0c = 0x00, +0x0d = 1`.
  - `raw = 0x0012, f14 = 0x00` -> `hdr = 0x34, +0x0a = 2, +0x0c = 0x00, +0x0d = 2`.
  - `raw = 0x0131, f14 = 0x02, v1c = 0x12345678` -> `hdr = 0x103C, +0x0a = 1, +0x0b = 1, +0x0c = 0x00, +0x0d = 1, +0xb8 = 0x12345678`.
  - `raw = 0x0842, f14 = 0x00` -> `hdr = 0x3C, +0x0a = 4, +0x0b = 2, +0x0c = 0x00, +0x0d = 2`.
  - `raw = 0x6200000000000001, f14 = 0x00` -> `hdr = 0x14, +0x0a = 8, +0x0c = 0x04`.

---

### `NT-BATCH80-0017` — `sub_140577848` (`0x577848`, `.text`, 368 B `.pdata`) — 8/16/32-Bit Subtract ALU Flag Computer
- **Evidence class:** `decompiler-derived` (`target-binary-fact` for `.rdata` table `0x1a400`).
- **Signature:** `fn(state: *mut AluState)` (`argc = 1`: `rcx`).
- **Referenced `AluState` offsets:**
  - `+0x10`: `flags: u32` (updated in place).
  - `+0x68`: `op_a` (subtrahend, width per mode).
  - `+0x6c`: `op_b` (minuend, width per mode).
  - `+0x78`: `mode: u32` (`0` = 8-bit, `1` = 16-bit, `3` = 32-bit; `2` or any other value skips subtraction and leaves `res = cf = sf = zf = of = 0`).
- **Behavior (computes `res = op_b - op_a` wrapping at mode width `w` in `{8, 16, 32}`):**
  1. For `mode` in `{0, 1, 3}`:
     - `cf = (op_b < op_a) as u32` (unsigned).
     - `zf = (res == 0) as u32`.
     - `sf = (res >> (w - 1)) & 1`.
     - **QUIRK (`OF`):** `of = (((op_a ^ res) & (op_b ^ res)) >> (w - 1)) & 1` *(matches `ADD` overflow formula rather than standard `SUB` overflow `((op_b ^ op_a) & (op_b ^ res))`!)*.
  2. For `mode == 2` or `>= 4`: `res = cf = zf = sf = of = 0`.
  3. **Parity (`PF`, bit `2`):** `pf = (!(PARITY_NIBBLE[(res >> 4) & 0xF] + PARITY_NIBBLE[res & 0xF])) & 1`, where `PARITY_NIBBLE` is `.rdata` `0x1a400`.
  4. **Auxiliary carry (`AF`, bits `4..5`):** **QUIRK:** computed unconditionally from the low nibbles of bytes `+0x68` and `+0x6c` as `af_bits = ((byte[+0x6c] & 0xF) + (byte[+0x68] & 0xF)) & 0xFFFFFF30` (clears bits `4, 6, 7, 11` and sets bit `4` if sum >= 16).
  5. **Flag word merge:**
     - `f = (old_flags & !1) | cf`.
     - `f = (f & !4) ^ (pf << 2)`.
     - `f = (f & 0xFFFFFF2F) | af_bits | ((zf | (sf << 1)) << 6)`.
     - `f = (f & !(1 << 11)) | (of << 11)`.
     - Store `state.flags = f`.
- **Python-verified test vectors:**
  - `mode=0, a=0x01, b=0x01, old=0x000` -> `0x00000044` (`ZF=1, PF=1`).
  - `mode=0, a=0x05, b=0x03, old=0x000` -> `0x00000881` (`CF=1, SF=1, OF=1`).
  - `mode=0, a=0x80, b=0x7F, old=0x000` -> `0x00000085` (`CF=1, PF=1, SF=1, OF=0` — quirk!).
  - `mode=1, a=0x100, b=0x100, old=0x000` -> `0x00000044`.
  - `mode=3, a=0x01, b=0x00, old=0xFFF` -> `0x00000FAF`.
  - `mode=2, a=0x05, b=0x03, old=0x100` -> `0x00000104`.

---

### `NT-BATCH80-0018` — `sub_140798eb4` (`0x798eb4`, `PAGE`, 363 B `.pdata`) — Compact Packet Header / Feature Flag Encoder
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(in_desc: *const u8, out_hdr: *mut u8) -> NTSTATUS` (`argc = 2`: `rcx`, `rdx`).
- **Behavior:**
  1. Unconditionally initialize `*(u32*)(out_hdr + 0x00) = 0xC039E510` and `*(u16*)(out_hdr + 0x04) = 0`.
  2. Load `w0 = *(u16*)(in_desc + 0x00)` and map `f0 = w0 & 0x1F`:
     - `{12 -> 0, 13 -> 1, 14 -> 2, 16 -> 3, 18 -> 4, 20 -> 5, 22 -> 6, 24 -> 7}`.
     - Any other `f0` value: return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
     - Write intermediate `flags = code` to `*(u16*)(out_hdr + 0x04)`.
  3. Map `f1 = (w0 >> 5) & 7`:
     - `3` -> clear bit `3` (`flags &= 0xFFF7`).
     - `4` -> set bit `3` (`flags |= 0x0008`).
     - Any other value -> return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
     - Write intermediate `flags` to `*(u16*)(out_hdr + 0x04)`.
  4. Load `dw4 = *(u32*)(in_desc + 0x04)`:
     - If `dw4 >= 4`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
     - If `dw4 != 0` (`1..3`), return `STATUS_NOT_IMPLEMENTED` (`0xC0000002`).
  5. Pack final flags (`dw4 == 0`):
     - Clear bits `4..5` (`flags &= !0x0030`) and clear bits `6..11` (`flags &= 0xF03F`).
     - Copy bit `14` (`0x4000`) from `w0` into `flags`.
     - Write `*(u16*)(out_hdr + 0x04) = flags` and return `STATUS_SUCCESS` (`0`).
- **Python-verified test vectors:**
  - `w0 = 0x006C, dw4 = 0` -> `STATUS_SUCCESS`, `magic = 0xC039E510`, `flags = 0x0000`.
  - `w0 = 0x4098, dw4 = 0` -> `STATUS_SUCCESS`, `magic = 0xC039E510`, `flags = 0x400F`.
  - `w0 = 0x0070, dw4 = 2` -> `STATUS_NOT_IMPLEMENTED` (`0xC0000002`), `magic = 0xC039E510`, `flags = 0x0003`.
  - `w0 = 0x006B, dw4 = 0` -> `STATUS_INVALID_PARAMETER` (`0xC000000D`), `magic = 0xC039E510`, `flags = 0x0000`.
  - `w0 = 0x004C, dw4 = 0` -> `STATUS_INVALID_PARAMETER` (`0xC000000D`), `magic = 0xC039E510`, `flags = 0x0000`.

---

### `NT-BATCH80-0019` — `sub_14053aa94` (`0x53aa94`, `.text`, 363 B `.pdata`) — Constant-Time Branchless 128-Byte Table Selector
- **Evidence class:** `decompiler-derived` (`target-binary-fact` for `.rdata` constant `0x1a5b0`).
- **Signature:** `fn(table_desc: *const TableDesc, index: u32, out_buf: *mut [u8; 128])` (`argc = 3`: `rcx`, `edx`, `r8`).
- **Referenced `TableDesc` layout:** `+0x08` `count: u32`, `+0x10` `entries: *const [u8; 128]`.
- **Behavior:**
  1. Initialize a 128-byte accumulator from `entries[0]` masked with all-ones iff `index == 0` (else all-zeros).
  2. For `i` in `1..count` (using branchless SIMD `pcmpeqd` mask with vector counter initialized and incremented by `.rdata` `0x1a5b0 = [1, 1, 1, 1]`): bitwise-OR `entries[i]` masked with all-ones iff `index == i` (else all-zeros) into the 128-byte accumulator.
  3. Store the 128-byte accumulator to `*out_buf`.
- **Edge cases / quirks:**
  - Always scans all `count` entries regardless of `index` (constant-time memory access pattern to avoid cache-timing side channels).
  - Precondition: `count >= 1`; if `count == 0`, the loop counter underflows to `0xFFFFFFFF`.
  - If `index >= count`, writes 128 zero bytes to `*out_buf`.

---

### `NT-BATCH80-0020` — `sub_140703944` (`0x703944`, `PAGE`, 363 B `.pdata`) — Semicolon-Delimited UTF-16 Splitter (`'EtwF'`)
- **Evidence class:** `decompiler-derived` (`official` `POOL_FLAG_PAGED` and `NTSTATUS` contracts).
- **Signature:** `fn(src: *const WcharSpan, out_list: *mut *mut SplitList) -> NTSTATUS` (`argc = 2`: `rcx`, `rdx`).
- **Referenced layouts:**
  - `WcharSpan`: `+0x00` `buffer: *const u16`, `+0x08` `byte_len: u32`.
  - `SplitList` (header `0x18` bytes, followed by `count` entries of 16 bytes each at `+0x10`, followed by copied UTF-16 buffer):
    - `+0x00`: `count: u16` (number of semicolon-separated segments).
    - `+0x08 + 16 * i`: `seg_len_chars: u16` (for segment `i` in `0..count`, starting at `+0x08`).
    - `+0x10 + 16 * i`: `seg_ptr: *mut u16` (pointer into the copied UTF-16 buffer; segment `0` starts immediately at `base + 0x18 + 16 * count`).
- **Validation order & behavior:**
  1. If `*out_list != NULL`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. If `src->byte_len < 2` or `src->byte_len > 0x400` (1,024 bytes), return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  3. Let `wcnt = src->byte_len / 2`. Scan `idx` from `0` while `idx < wcnt && src->buffer[idx] != 0`, counting `count = 1 + (number of ';' [0x003B] chars seen)`.
  4. Let `eff = min(wcnt, idx + 1)`.
  5. Allocate `alloc_size = 0x18 + 16 * count + 2 * eff` bytes via `ExAllocatePool2(0x100, alloc_size, 0x46777445)` (`'EtwF'`). If NULL, return `STATUS_NO_MEMORY` (`0xC0000017`).
  6. Store `list->count = count as u16`. Copy `2 * eff` bytes from `src->buffer` into `str_base = list + 0x18 + 16 * count` via `RtlCopyMemory` (`0x6c3640`). Set `list->seg[0].ptr = str_base`.
  7. Walk `d` in `0..eff` (stopping at NUL `0x0000` or when `cur_seg >= count`): when `str_base[d] == ';'`:
     - Replace `str_base[d] = 0`.
     - Write `list->seg[cur_seg - 1].len = (d - start) as u16`.
     - Write `list->seg[cur_seg].ptr = &str_base[d + 1]`.
     - Set `start = d + 1`, `cur_seg += 1`.
  8. **QUIRK (final segment length):** Unconditionally writes `list->seg[cur_seg - 1].len = (eff - start - 1) as u16` (assumes a trailing NUL character inside `eff`; if input has no trailing NUL, the final length is 1 short, and if input ends in `';'`, it wraps to `0xFFFF`).
  9. Write `*out_list = list` and return `STATUS_SUCCESS` (`0`).
- **Python-verified test vectors:**
  - `"foo;bar;baz"` (no trailing NUL) -> `STATUS_SUCCESS`, `count = 3`, `alloc = 94`, segments `[(off=0, len=3), (off=4, len=3), (off=8, len=2)]`.
  - `"onlyone"` (no trailing NUL) -> `STATUS_SUCCESS`, `count = 1`, `alloc = 54`, segments `[(off=0, len=6)]`.
  - `"a;b\x00c;d"` -> `STATUS_SUCCESS`, `count = 2`, `alloc = 64`, segments `[(off=0, len=1), (off=2, len=1)]`.
  - `"a;"` (no trailing NUL) -> `STATUS_SUCCESS`, `count = 2`, `alloc = 60`, segments `[(off=0, len=1), (off=2, len=0xFFFF)]`.
