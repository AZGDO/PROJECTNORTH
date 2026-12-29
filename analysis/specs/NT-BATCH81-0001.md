# NT-BATCH81-0001 — Clean-Room Behavioral Specifications (FsRtl 32-Bit Process Check, Object Type Lookup, MDL Size Calc, EOF Lock Init, Adler-32 Checksum w/ SIMD Dispatch, DEFLATE Dynamic Tree Header Writer, Aligned Table Insertion, Unicode Codepoint-Pair Hash Lookup, Selective CPU Context Copy, Sparse Slot Compaction Descriptor Builder, Two-Level Directory Bounds Validator, Selective Config Struct Copier, 3-Mode Descriptor Lookup, ACL ACE Filter & Serializer, `schemaext-` Prefix Matcher, Dual 488-Byte Table Init, 256 KiB-Granule Bitmap Range Check/Mark, Hinted Bitmap Next-Set Allocator, Strided Binary Search w/ Unique Secondary Match & 28-Byte Descriptor Index Lookup)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH81-0001` (items `NT-BATCH81-0001`..`NT-BATCH81-0020`, **0** co-specced helpers needed) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `pn_fast875_manifest.tsv` (884 entries) + full-text audit of all 24 prior `analysis/specs/NT-BATCH*.md` files including `NT-BATCH80-0001.md` (0 hits across all 20 selected RVAs; explicit deferred exclusions `0x39cf00`, `0x4c8640`, `0x4fc6c0`, `0x89a2b0` honored) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes, RFC 1950/1951 definitions, `POOL_FLAG_*`, and `NTSTATUS` contracts; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch81`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 20 functions in `NT-BATCH81-0001` have **0 base `.reloc` overlaps** and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `ver = 1`, 416 non-zero-type `sym=3` sites / 414 unique RVAs).
> - **All 20 functions** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`), **zero cold out-of-line chunks** (`nat == pdata - 1` across all 20), and **zero export aliases** (1 export each for the 4 exported targets; 0 exports for the 16 internal targets).
> - **All 20 functions are `safe=1` (`reason = ok`, `preserve_rax = 0`)** in `/tmp/flex_native_ntoskrnl_v84/fear_native_manifest.tsv`.
> - **Zero targets acquire any spinlock, mutex, pushlock, or rundown protection; zero targets emit `lock`-prefixed instructions, memory `xchg`/`cmpxchg`/`xadd`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` reads, control-register reads/writes, indirect calls/jumps, `int 0x29`, or cache-flush intrinsics.**
> - **External callee reuse:** Every external callee across all 20 functions is **already present in `/tmp/pn_fast875_manifest.tsv`** (7 distinct manifest callees: `0x3e44d0`, `0x40c3b0`, `0x6008f8`, `0x600dbc`, `0x6c3640`, `0x91eb50`, `0xb800f0`; **0** unimplemented callees, **0** extra helper functions required).
> - **Milestone math:** 884 (`pn_fast875_manifest.tsv`) + 20 (`batch80`) + 20 (`batch81`) = **924 pure-Blood functions (`924+`)**.
> - **Notable exclusions during scanning:** rejected `ExGetCurrentProcessorCpuUsage` (`0x4b3950`) and `sub_1405695b0` (`0x5695b0`) (`gs:[0x20]` reads); rejected `PsGetProcessStartKey` (`0x459160`) (direct `KUSER_SHARED_DATA + 0x2c4` read via negative literal `-0x87ffffffd3c`); rejected `FsRtlGetNextFileLock` (`0x581320`) (acquires/releases spinlocks `KeAcquireSpinLockRaiseToDpc` / `KeReleaseSpinLock`); rejected `sub_1405627f8` (`0x5627f8`) (`sti` + CFG indirect call `0x6b77f0`); rejected `sub_140ada598` (`0xada598`) (unconditional write to address `0x0` when `r8 == NULL`); rejected `FsRtlAllocateResource` (`0x7130e0`) and `rand` (`0x500cc0`) (non-atomic shared mutable global counters/state).
> - **2 `GT4` (`argc > 4`) functions** in this batch: `0x4eee88` (`sub_1404eee88`, `argc = 8`) and `0x662024` (`sub_140662024`, `argc = 5`). (Note: `0x606f8c` `sub_140606f8c` reads `[rsp+0x68..0x78]` after `0x58` bytes of prologue, which resolve to home-space spills `[entry_rsp+0x10..0x20]` for `rdx`, `r8`, `r9`, so it is **`argc = 4`**, not `GT4`.)

---

## 1. Summary Matrix

### 1.1 Main 20-Function Roster (**6,282 B `.pdata` / 6,262 B manifest native** — 20 `safe=1`, 4 exports, 16 internal, 0 SEH, 0 locks, 0 `gs:`, **2 `GT4`**)

| Spec ID | RVA | Name (`E` = export) | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast875`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH81-0001` | `0x715a00` | `FsRtlIs32BitProcess` (`E`) | `PAGE` / 1 ch | **42 B** | 41 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH81-0002` | `0x9c1cc0` | `ObGetObjectType` (`E`) | `PAGE` / 1 ch | **41 B** | 40 B | 1 | `1` (`ok`) | `{0}` | `ALMOSTRO` globals `0xfc6e8c`, `0xfc7840` |
| `NT-BATCH81-0003` | `0x460990` | `MmSizeOfMdl` (`E`) | `.text` / 1 ch | **30 B** | 29 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH81-0004` | `0x459020` | `FsRtlInitializeEofLock` (`E`) | `.text` / 1 ch | **30 B** | 29 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH81-0005` | `0x5fee14` | `sub_1405fee14` | `.text` / 1 ch | **792 B** | 791 B | 3 | `1` (`ok`) | `{0}` | `0x600dbc*` (SIMD Adler-32); `.data` global `0xe67b0c` |
| `NT-BATCH81-0006` | `0x600660` | `sub_140600660` | `.text` / 1 ch | **656 B** | 655 B | 4 | `1` (`ok`) | `{0}` | `0x6008f8*` (`send_tree`); `.rdata` table `0x36fa0` |
| `NT-BATCH81-0007` | `0x6a7ed0` | `sub_1406a7ed0` | `.text` / 1 ch | **359 B** | 358 B | 3 | `1` (`ok`) | `{0}` | `0x6c3640*` (`RtlCopyMemory`) |
| `NT-BATCH81-0008` | `0x79197c` | `sub_14079197c` | `PAGE` / 1 ch | **355 B** | 354 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH81-0009` | `0x5e7154` | `sub_1405e7154` | `.text` / 1 ch | **348 B** | 347 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH81-0010` | `0x4eee88` | `sub_1404eee88` | `.text` / 1 ch | **345 B** | 344 B | **8 (`GT4`)** | `1` (`ok`) | `{0}` | `.data` sentinel address `0xe679a8` |
| `NT-BATCH81-0011` | `0x660c28` | `sub_140660c28` | `.text` / 1 ch | **344 B** | 343 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH81-0012` | `0x7e50b0` | `sub_1407e50b0` | `PAGE` / 1 ch | **344 B** | 343 B | 2 | `1` (`ok`) | `{0}` | `0x40c3b0*` (`RtlCopyUnicodeString`) |
| `NT-BATCH81-0013` | `0x83b340` | `sub_14083b340` | `PAGE` / 1 ch | **340 B** | 339 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH81-0014` | `0x606f8c` | `sub_140606f8c` | `.text` / 1 ch | **338 B** | 337 B | 4 | `1` (`ok`) | `{0}` | `0x6c3640*` (`RtlCopyMemory`), `0xb800f0*` (`ExAllocatePool2`) |
| `NT-BATCH81-0015` | `0x662468` | `sub_140662468` | `.text` / 1 ch | **330 B** | 329 B | 4 | `1` (`ok`) | `{0}` | `0x91eb50*` (`RtlCompareUnicodeString`); `.rdata` `0x39e30`, `0x39e40` |
| `NT-BATCH81-0016` | `0x4cbb30` | `sub_1404cbb30` | `.text` / 1 ch | **329 B** | 328 B | 1 | `1` (`ok`) | `{0}` | `.data` globals `0xf06e28`, `0xf07010` |
| `NT-BATCH81-0017` | `0x670fb8` | `sub_140670fb8` | `.text` / 1 ch | **328 B** | 327 B | 3 | `1` (`ok`) | `{0}` | `0x3e44d0*` (`RtlSetBitsEx`); `.data` global `0xe2dd30` (`0xe2cb80+0x11b0`) |
| `NT-BATCH81-0018` | `0x68b9b4` | `sub_14068b9b4` | `.text` / 1 ch | **316 B** | 315 B | 1 | `1` (`ok`) | `{0}` | `.rdata` table `0x110b0` |
| `NT-BATCH81-0019` | `0x662024` | `sub_140662024` | `.text` / 1 ch | **309 B** | 308 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH81-0020` | `0x83b818` | `sub_14083b818` | `PAGE` / 1 ch | **306 B** | 305 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |

*Combined batch81 footprint (20 main functions, 0 extra helpers): **6,282 B `.pdata` / 6,262 B manifest native** (4 exports: 143 B `.pdata` / 139 B native; 16 internal: 6,139 B `.pdata` / 6,123 B native).*

### 1.2 `GT4` (`argc > 4`) Functions in This Batch (2 total)
1. `NT-BATCH81-0010` — `0x4eee88` `sub_1404eee88` (**`argc = 8`**: `rcx = primary_tbl`, `rdx = fallback_tbl`, `r8 = count_out_arr`, `r9 = index_arr`, plus 4 stack args after `0x18` bytes of pushed registers `r13..r15`: `iov_arr` at `[entry_rsp+0x28]`, `count_pos_ptr` at `[entry_rsp+0x30]`, `index_pos_ptr` at `[entry_rsp+0x38]`, `iov_pos_ptr` at `[entry_rsp+0x40]`).
2. `NT-BATCH81-0019` — `0x662024` `sub_140662024` (**`argc = 5`**: `rcx = base_hdr`, `rdx = table_desc`, `r8d = primary_key`, `r9d = secondary_key`, plus 1 stack arg after `0x30` bytes of pushed registers `rsi, rdi, r12..r15`: `out_index` at `[entry_rsp+0x28]`).

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Internal Callees (all 7 already in `/tmp/pn_fast875_manifest.tsv`)

| RVA | In `pn_fast875` | Contract / Notes | Used By |
|---|---|---|---|
| `0x3e44d0` | **Yes** (`RtlSetBitsEx`) | `RtlSetBitsEx(bitmap: *mut RTL_BITMAP_EX, start_bit: u64, count: u64)`. Sets `count` contiguous bits starting at `start_bit`. | `0017` |
| `0x40c3b0` | **Yes** (`RtlCopyUnicodeString`) | `RtlCopyUnicodeString(dst: *mut UNICODE_STRING, src: *const UNICODE_STRING)`. Truncates to `dst.MaximumLength` if needed. | `0012` |
| `0x6008f8` | **Yes** (`sub_1406008f8`) | DEFLATE code-length RLE bitstream encoder (`send_tree(state, tree, max_code)`); specified in `NT-BATCH79-0013`. | `0006` |
| `0x600dbc` | **Yes** (`sub_140600dbc`) | SIMD-accelerated Adler-32 checksum (`adler32_simd(adler, buf, len) -> u32`); specified in `NT-BATCH79-0014`. | `0005` |
| `0x6c3640` | **Yes** (`RtlCopyMemory`) | `memmove(dst: *mut u8, src: *const u8, count: usize) -> *mut u8`. Overlap-safe copy. | `0007`, `0014` |
| `0x91eb50` | **Yes** (`RtlCompareUnicodeString`) | `RtlCompareUnicodeString(s1, s2, case_insensitive: u8) -> i32`. Returns `0` when equal. | `0015` |
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags: u64, size: usize, tag: u32) -> *mut u8`. Used in `0014` with `POOL_FLAG_PAGED` (`0x100`) and tag `0x614C6553` (`'SeLa'`). | `0014` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Initial Value | Type / Meaning | Used By |
|---|---|---|---|---|
| `0xfc6e8c` | `ALMOSTRO` | `00` (runtime-init) | `u8` — `ObHeaderCookie` XOR mask used to decode object header `TypeIndex`. | `0002` |
| `0xfc7840` | `ALMOSTRO` | BSS (`0`, runtime-init) | `[*const u8; 256]` — `ObTypeIndexTable` mapping decoded `u8` index to `POBJECT_TYPE`. | `0002` |
| `0xe67b0c` | `.data` | BSS (`0`, runtime-init) | `u32` — Runtime feature gate enabling SIMD Adler-32 dispatch (`0x600dbc`) when `!= 0`. | `0005` |
| `0x36fa0` | `.rdata` | `10 11 12 00 08 07 09 06 0a 05 0b 04 0c 03 0d 02 0e 01 0f` | `[u8; 19]` — RFC 1951 §3.2.7 DEFLATE code-length alphabet permutation order (`[16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]`). | `0006` |
| `0xe679a8` | `.data` | BSS (`0`, runtime-init) | `u8` (address taken) — Fallback pointer sentinel emitted when an index entry exceeds `fallback_tbl.count`. | `0010` |
| `0x39e30` | `.rdata` | `73 63 68 65 6d 61 65 78 74 2d 00` | `[u8; 11]` — ASCII NUL-terminated prefix literal `"schemaext-"`. | `0015` |
| `0x39e40` | `.rdata` | UTF-16LE `"schemaext-\0"` (22 bytes) | `[u16; 11]` — UTF-16LE NUL-terminated prefix literal `u"schemaext-"`. | `0015` |
| `0xf06e28` | `.data` | BSS (`0`, runtime-init) | `[u8; 488]` (`0x1e8` bytes) — Template block 1 copied to `ctx + 0x28..+0x210` before clearing `+0x28..+0x48`. | `0016` |
| `0xf07010` | `.data` | BSS (`0`, runtime-init) | `[u8; 488]` (`0x1e8` bytes) — Template block 2 copied to `ctx + 0x210..+0x3f8` before clearing `+0x210..+0x230`. | `0016` |
| `0xe2dd30` | `.data` | BSS (`0`, runtime-init) | `[u64; 512]` (`4,096` bytes / `0x8000` bits; also addressed as `0xe2cb80 + 0x11b0` / `0xe2cb80 + 8 * 0x236`) — 256 KiB-granule tracking bitmap buffer. | `0017` |
| `0x110b0` | `.rdata` | `[0x40000, 0x200, 0x10, 0x1]` | `[u64; 4]` (low `u32` read at `8 * idx` stride) — Restart-hint table indexed by `(flags >> 4) & 3`. | `0018` |

### 2.3 Verified Status & Constant Values (`official` / `target-binary-fact`)

| Constant | Hex | Signed / Decimal | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | `0` | `0007`, `0011`, `0013`, `0014` |
| `STATUS_UNSUCCESSFUL` | `0xC0000001` | `-1073741823` | `0013` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `-1073741811` | `0007`, `0013` |
| `STATUS_NO_MEMORY` | `0xC0000017` | `-1073741801` | `0014` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | `-1073741789` | `0007` |
| `STATUS_0xC00000E4` | `0xC00000E4` | `-1073741596` (exact binary status; macro name unverified in offline corpus) | `0011` |
| `STATUS_NOT_FOUND` | `0xC0000225` | `-1073741275` | `0014` |
| `POOL_FLAG_PAGED` | `0x00000100` | `256` | `0014` |
| `POOL_TAG_SELA` | `0x614C6553` | `'SeLa'` | `0014` |
| `IMAGE_FILE_MACHINE_I386` | `0x014C` | `332` | `0001` |
| `IMAGE_FILE_MACHINE_ARMNT` | `0x01C4` | `452` | `0001` |
| `ADLER32_MOD` | `0x0000FFF1` | `65521` | `0005` |
| `ADLER32_NMAX` | `0x000015B0` | `5552` | `0005` |

---

## 3. Detailed Behavioral Specifications

### `NT-BATCH81-0001` — `FsRtlIs32BitProcess` (`0x715a00`, `PAGE`, 42 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` PE machine constants; `target-binary-fact` for `EPROCESS` offsets).
- **Signature:** `fn(process: *const u8) -> u8` (`argc = 1`: `rcx`; returns `0` = `FALSE` or `1` = `TRUE`).
- **Referenced `EPROCESS` offsets:**
  - `process + 0x310`: `wow64_process: *const u8` (nullable).
  - `process + 0x6ec`: `machine: u16` (`IMAGE_FILE_MACHINE_*`).
- **Behavior:**
  1. If `*(const u64*)(process + 0x310) == 0`, return `0`.
  2. Read `m = *(const u16*)(process + 0x6ec)`.
  3. Return `1` iff `m == 0x014C` (I386) or `m == 0x01C4` (ARMNT); otherwise return `0`.
- **Edge cases / quirks:** No NULL check on `process`. Other 32-bit machine constants (if any) return `0`.

---

### `NT-BATCH81-0002` — `ObGetObjectType` (`0x9c1cc0`, `PAGE`, 41 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for `OBJECT_HEADER` offset `-0x30`, `TypeIndex` at `+0x18` relative to header / `-0x18` relative to object body, and `ALMOSTRO` globals).
- **Signature:** `fn(object: *const u8) -> *const u8` (`argc = 1`: `rcx`).
- **Globals:** `0xfc6e8c` (`ObHeaderCookie: u8`), `0xfc7840` (`ObTypeIndexTable: [*const u8; 256]`).
- **Behavior:**
  1. Let `header_addr = object as usize - 0x30`.
  2. Let `encoded = *(const u8*)(object - 0x18)` (header `TypeIndex`).
  3. Let `cookie = *(const u8*)0xfc6e8c`.
  4. Compute `index = (((header_addr >> 8) & 0xFF) ^ (encoded as usize) ^ (cookie as usize))`.
  5. Return `*(const *const u8*)(0xfc7840 + 8 * index)`.
- **Python-verified test vector:**
  - `object = 0xffffa00012345630`, `encoded = 0x42`, `cookie = 0x01` -> `header_addr = 0xffffa00012345600`, `(header_addr >> 8) & 0xFF = 0x56`, `index = 0x56 ^ 0x42 ^ 0x01 = 0x15` -> returns `ObTypeIndexTable[0x15]`.

---

### `NT-BATCH81-0003` — `MmSizeOfMdl` (`0x460990`, `.text`, 30 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK macro/export contract; `target-binary-fact` for `sizeof(MDL) = 0x30` on x64).
- **Signature:** `fn(base: *const u8, length: usize) -> usize` (`argc = 2`: `rcx`, `rdx`).
- **Behavior:**
  1. Compute `byte_offset = (base as usize) & 0x0FFF`.
  2. Compute `pages = length.wrapping_add(0x0FFF).wrapping_add(byte_offset) >> 12`.
  3. Return `0x30usize.wrapping_add(pages.wrapping_mul(8))`.
- **Edge cases / quirks:** Pure wrapping 64-bit arithmetic; no NULL check on `base` and no overflow saturation.
- **Python-verified test vectors:**
  | `base` | `length` | Return |
  |---|---|---|
  | `0x1000` | `0x0` | `0x30` (48) |
  | `0x1000` | `0x1` | `0x38` (56) |
  | `0x1000` | `0x1000` | `0x38` (56) |
  | `0x1001` | `0x1000` | `0x40` (64) |
  | `0x1fff` | `0x2` | `0x40` (64) |
  | `0x1000` | `0x4000` | `0x50` (80) |

---

### `NT-BATCH81-0004` — `FsRtlInitializeEofLock` (`0x459020`, `.text`, 30 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` `EOF_LOCK` semantics; `target-binary-fact` for struct layout).
- **Signature:** `fn(eof_lock: *mut u8, file_size_ptr: *const u8)` (`argc = 2`: `rcx`, `rdx`).
- **Referenced layout (40 bytes):**
  - `+0x00`: `u64` (zeroed)
  - `+0x08`: `LIST_ENTRY` (16 bytes; self-linked `Flink = Blink = eof_lock + 0x08`)
  - `+0x18`: `u64` (`file_size_ptr`)
  - `+0x20`: `u64` (zeroed)
- **Behavior:**
  1. Write `0u64` to offsets `+0x00`, `+0x10`, and `+0x20`.
  2. Write `file_size_ptr` to offset `+0x18`.
  3. Set `head = eof_lock + 0x08`, then write `head` to both `+0x08` (`Flink`) and `+0x10` (`Blink`). (Note: `+0x10` is written `0` first and then overwritten with `head`.)

---

### `NT-BATCH81-0005` — `sub_1405fee14` (`0x5fee14`, `.text`, 792 B `.pdata`) — Adler-32 Checksum w/ SIMD Fast-Path Dispatch
- **Evidence class:** `decompiler-derived` (`official` RFC 1950 §9 Adler-32 specification; `target-binary-fact` for global `0xe67b0c`).
- **Signature:** `fn(adler: u32, buf: *const u8, len: usize) -> u32` (`argc = 3`: `ecx`, `rdx`, `r8`).
- **Globals / Callees:**
  - `.data` global `0xe67b0c` (`u32`): SIMD enable flag.
  - Callee `0x600dbc*` (`NT-BATCH79-0014`): SIMD-accelerated Adler-32 implementation.
- **Behavior:**
  1. **SIMD dispatch:** If `buf != NULL && len >= 64 (0x40) && *(const u32*)0xe67b0c != 0`, tail-call `sub_140600dbc(adler, buf, len)` and return its result.
  2. Split `s1 = adler & 0xFFFF`, `s2 = (adler >> 16) & 0xFFFF`, `MOD = 65521` (`0xFFF1`).
  3. **Single-byte fast path (`len == 1`):** Note that this check runs **before** the `buf == NULL` check (so `buf == NULL, len == 1` dereferences `NULL`!). Read `b = *buf`; `s1 = s1 + b`; if `s1 >= 65521`, `s1 -= 65521`. Then `s2 = s2 + s1`; if `s2 >= 65521`, `s2 -= 65521`. Return `(s2 << 16) | s1`.
  4. **NULL buffer path (`buf == NULL && len != 1`):** Return `1` (`0x00000001`).
  5. **Short path (`len < 16`):** Loop over `len` bytes: `s1 += b; s2 += s1`. Reduce `s1` once conditionally (`if s1 >= 65521 { s1 -= 65521 }`), reduce `s2 %= 65521` (using exact magic multiplier `0x80078071` >> 47). Return `(s2 << 16) | s1`.
  6. **Full `NMAX` blocks (`while len >= 5552`):** For each block of `5552` (`0x15B0`) bytes (`347` unrolled iterations of 16 bytes), accumulate `s1 += b; s2 += s1` without intermediate modulo, then reduce `s1 %= 65521` and `s2 %= 65521`. Decrement `len` by `5552`.
  7. **Remaining 16-byte chunks (`while len >= 16`):** Accumulate 16 bytes per iteration into `s1`, `s2`.
  8. **Trailing bytes (`0..15`):** Accumulate remaining bytes one at a time into `s1`, `s2`.
  9. If any bytes remained after step 6 (or if step 6 did not run), reduce `s1 %= 65521` and `s2 %= 65521`.
  10. Return `(s2 << 16) | s1`.
- **Edge cases / quirks:**
  - `QUIRK-ZLIB-0001`: `len == 1` is checked prior to `buf == NULL`, matching classic zlib `adler32()` source order.
  - Barrett/magic constant `0x80078071` with shift `47` is exact for all `s2` reachable within a `5552`-byte block (verified up to `max_s2 = 4,294,690,200 < 2^32`).
- **Python-verified test vectors (cross-checked against `zlib.adler32`):**
  | Case | `adler` | `buf` | Return |
  |---|---|---|---|
  | `null` | `0x12345678` | `NULL` (`len=0`) | `0x00000001` |
  | `empty` | `1` | `b""` | `0x00000001` |
  | `single_a` | `1` | `b"a"` | `0x00620062` |
  | `hello` | `1` | `b"hello"` | `0x062C0215` |
  | `15_bytes` | `1` | `bytes(0..15)` | `0x023F006A` |
  | `16_bytes` | `1` | `bytes(0..16)` | `0x02B80079` |
  | `64_bytes` | `1` | `bytes(0..64)` | `0xAAE007E1` |
  | `5552_bytes` | `1` | `[i & 0xFF for i in 0..5552]` | `0x79CCB23F` |
  | `6000_bytes` | `0x00010002` | `[(i*37) & 0xFF for i in 0..6000]` | `0x093FAB8F` |

---

### `NT-BATCH81-0006` — `sub_140600660` (`0x600660`, `.text`, 656 B `.pdata`) — DEFLATE Dynamic Huffman Header Writer (`send_all_trees`)
- **Evidence class:** `decompiler-derived` (`official` RFC 1951 §3.2.7 dynamic Huffman block header; `target-binary-fact` for `.rdata` table `0x36fa0` and `DeflateState` offsets).
- **Signature:** `fn(state: *mut DeflateState, lcodes: i32, dcodes: i32, blcodes: i32)` (`argc = 4`: `rcx`, `edx`, `r8d`, `r9d`).
- **Referenced `DeflateState` offsets (consistent with `NT-BATCH79-0013`):**
  - `+0x10`: `pending_buf: *mut u8`
  - `+0x28`: `pending: u32`
  - `+0x10c`: `dyn_ltree: [CtData; ...]` (4 bytes each: `+0x00 code: u16`, `+0x02 len: u16`)
  - `+0xa00`: `dyn_dtree: [CtData; ...]`
  - `+0xaf4`: `bl_tree: [CtData; 19]` (`bl_tree[i].len` is at `state + 0xaf6 + 4 * i`)
  - `+0x175c`: `bi_buf: u16`
  - `+0x1760`: `bi_valid: i32`
- **Bit-writer helper semantics (`send_bits(val: u16, width: i32)`):**
  - If `bi_valid > 16 - width`: merge `val << bi_valid` into `bi_buf`, flush little-endian `u16` (`lo` then `hi`) to `pending_buf[pending++]`, set `bi_buf = val >> (16 - bi_valid)` (logical `u16` shift), and set `bi_valid = bi_valid + width - 16`.
  - Else: `bi_buf |= val << bi_valid`, `bi_valid += width`.
- **Behavior:**
  1. Emit `HLIT`: `send_bits((lcodes as u16).wrapping_sub(257), 5)`.
  2. Emit `HDIST`: `send_bits((dcodes as u16).wrapping_sub(1), 5)`.
  3. Emit `HCLEN`: `send_bits((blcodes as u16).wrapping_sub(4), 4)`.
  4. For `rank` in `0..blcodes` (skipped if `blcodes <= 0`): let `sym = BL_ORDER[rank]` from `.rdata` `0x36fa0` (`[16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]`); emit `send_bits(state.bl_tree[sym].len, 3)`.
  5. Call `sub_1406008f8(state, &state.dyn_ltree, lcodes - 1)` (`0x6008f8*`).
  6. Call `sub_1406008f8(state, &state.dyn_dtree, dcodes - 1)` (`0x6008f8*`).
- **Python-verified test vectors (header bits written prior to `send_tree` calls):**
  - `lcodes=257, dcodes=1, blcodes=4`, `bl_len = [3]*19`, init `bi_valid=0, bi_buf=0x0000` -> flushed `[0x00, 0xC0]`, `bi_buf=0x01B6`, `bi_valid=10`.
  - `lcodes=286, dcodes=30, blcodes=19`, `bl_len = [i % 8 for i in 0..19]`, init `bi_valid=5, bi_buf=0x0015` -> flushed `[0xB5, 0xF7, 0x47, 0x04, 0x3C, 0x56, 0x47, 0xAE]`, `bi_buf=0x0E72`, `bi_valid=12`.

---

### `NT-BATCH81-0007` — `sub_1406a7ed0` (`0x6a7ed0`, `.text`, 359 B `.pdata`) — 8-Byte-Aligned Table Entry Insertion w/ Bounds Check
- **Evidence class:** `decompiler-derived` (callee `0x6c3640*` `RtlCopyMemory`, 0 globals).
- **Signature:** `fn(holder: *const *mut u8, data: *const u8, data_len: u32) -> NTSTATUS` (`argc = 3`: `rcx`, `rdx`, `r8d`).
- **Referenced container layout (`buf = *holder`, max size `0x40000` = 256 KiB):**
  - `buf + 0x1038`: `flags: u32` (bit `11` = `0x800` must be set).
  - `buf + 0x2078`: `table_off: u32` (offset to array of 16-byte entry descriptors).
  - `buf + 0x207c`: `entry_count: u32`.
  - Entry descriptor (16 bytes): `+0x00`: `tag_or_ptr: u64` (set to `data`), `+0x08`: `payload_off: u32`, `+0x0c`: `payload_len: u32`.
- **Behavior:**
  1. If `data_len == 0`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. Load `buf = *holder`.
  3. Validate header:
     - `(buf.flags & 0x800) != 0`;
     - `entry_count != 0`;
     - `(entry_count as u64 * 16) + (table_off as u64) <= 0x40000`.
     If any fails, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  4. Scan all `entry_count` descriptors to find `min_off` (init `0x40000`) and `max_end` (init `0`):
     - Require `entry.payload_off` is 8-byte aligned (`(off + 7) & !7 == off`), else return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
     - Compute `aligned_end = (off.wrapping_add(len).wrapping_add(7)) & !7`.
     - Update `min_off = min(min_off, off)`, `max_end = max(max_end, aligned_end)`.
  5. Compute `free_space = 0x3FFFCu32.wrapping_sub(max_end)`.
     - If `free_space >= 0x40000`, return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
     - Compute `needed = ((data_len.wrapping_add(7)) & !7).wrapping_add(0x10)`.
     - If `needed > free_space`, return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
  6. Shift payload block up by `16` bytes using overlap-safe `memmove(buf + min_off + 16, buf + min_off, max_end - min_off)`.
  7. For each of the existing `entry_count` descriptors, add `16` to `entry.payload_off`.
  8. Append new descriptor at `table_off + 16 * entry_count`: `tag_or_ptr = data as u64`, `payload_off = max_end + 16`, `payload_len = data_len`; increment `entry_count`.
  9. Copy payload via `memmove(buf + max_end + 16, data, data_len)`.
  10. Return `STATUS_SUCCESS` (`0`).

---

### `NT-BATCH81-0008` — `sub_14079197c` (`0x79197c`, `PAGE`, 355 B `.pdata`) — Unicode Codepoint-Pair Hash Table Lookup (BMP & Surrogate Pairs)
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(table: *const u8, cp1: u32, cp2: u32) -> u32` (`argc = 3`: `rcx`, `edx`, `r8d`).
- **Referenced table layout:**
  - `+0x58`: `bucket_count: u32`.
  - `+0x60`: `buckets: *const u16` (array of `bucket_count + 1` offsets into `data`).
  - `+0x68`: `data: *const u16` (variable-length 3-`u16` BMP or 6-`u16` surrogate-pair records).
- **Behavior:**
  1. **Plane consistency check:** If `((cp1 & 0x1F0000) == 0) != ((cp2 & 0x1F0000) == 0)`, return `0`.
  2. If `bucket_count == 0`, return `0`.
  3. Compute signed bucket index: `hash = (cp2.wrapping_mul(0x30FD).wrapping_add(cp1)) as i32`; `idx = (hash % (bucket_count as i32)) as u16`.
  4. Read `pos = buckets[idx]` and `end = buckets[idx + 1]`.
  5. While `pos < end` (unsigned 16-bit comparison; `pos` advances with wrapping `u16` addition):
     - Let `w0 = data[pos]`, `w1 = data[pos + 1]`.
     - **Direct BMP match:** If `(w0 as u32) == cp1 && (w1 as u32) == cp2`, return `data[pos + 2] as u32`.
     - **Surrogate-pair record check:** Test `w0.wrapping_add(0x2800) <= 0x07FF` (true iff `w0` is in `0xD800..=0xDFFF`).
       - If **false**: advance `pos = pos.wrapping_add(3)` and continue.
       - If **true** and `(cp1 as i32) > 0xFFFF`:
         - Encode `cp1` as `(h1, l1)` and `cp2` as `(h2, l2)` where `h = ((cp - 0x10000) / 0x400) + 0xD800`, `l = ((cp - 0x10000) % 0x400) + 0xDC00` (computed in binary via signed `/ 0x400` and subtracting `0x2800` / `0x2400` mod `0x10000`).
         - If `w0 == h1 && w1 == l1 && data[pos + 2] == h2 && data[pos + 3] == l2`, return `((data[pos + 4] as u32).wrapping_sub(0xD7F7) << 10).wrapping_add(data[pos + 5] as u32)`.
       - Advance `pos = pos.wrapping_add(6)` and continue.
  6. Return `0`.
- **Python-verified test vectors:**
  - `hash_bucket(0x0041, 0x0042, 17) = 7`.
  - `hash_bucket(0x10400, 0x10401, 17) = 9`, surrogates `(0xD801, 0xDC00)` and `(0xD801, 0xDC01)`.
  - Reconstruction `((hi - 0xD7F7) << 10) + lo == cp` verified across `0x10000`, `0x10400`, `0x1F600`, and `0x10FFFF`.

---

### `NT-BATCH81-0009` — `sub_1405e7154` (`0x5e7154`, `.text`, 348 B `.pdata`) — Selective Extended-Context Region Copier
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(copy_flag: u8, dst: *mut u8, flags: u32, src: *const u8)` (`argc = 4`: `cl`, `rdx`, `r8d`, `r9`).
- **Constants:** `FLAG_MASK = 0x67FF_FFFF`, `BIT_PRESERVE = 0x4000_0000` (bit 30), `GROUP_BASE = 0x0020_0000`.
- **Behavior:**
  1. Unconditionally write `*(u32*)(dst + 0x00) = flags & 0x67FF_FFFF`.
  2. If `copy_flag == 0`, return immediately (header-only initialization).
  3. If `(flags & 0x4000_0000) != 0` (bit 30 set): merge masked bits from `src`: `*(u32*)(dst + 0x00) = (*(u32*)(src + 0x00) & !0x67FF_FFFF) | (flags & 0x67FF_FFFF)`.
  4. If `(flags & 0x0020_0001) == 0x0020_0001`: copy `16` bytes at offset `0x38..0x48` (four `u32`s: `+0x40`, `+0x38`, `+0x3c`, `+0x44`).
  5. If `(flags & 0x0020_0002) == 0x0020_0002`: copy `52` bytes at offset `0x04..0x38`.
  6. If `(flags & 0x0020_0004) == 0x0020_0004`: copy `4` bytes at offset `0x48..0x4c` plus `256` bytes at offset `0x50..0x150` (two 128-byte passes).
  7. If `(flags & 0x0020_0008) == 0x0020_0008`: copy `72` bytes at offset `0x150..0x198` (four 16-byte blocks + two `u32`s at `+0x190`, `+0x194`).
- **Edge cases / quirks:** Flag groups are independent bit tests; multiple groups copy in order `0x01`, `0x02`, `0x04`, `0x08`. Bytes `+0x4c..+0x50` are never copied by any group.

---

### `NT-BATCH81-0010` — `sub_1404eee88` (`0x4eee88`, `.text`, 345 B `.pdata`) — Sparse Pointer Slot Compaction & Scatter-Gather Descriptor Builder (**`GT4`**)
- **Evidence class:** `decompiler-derived` (`target-binary-fact` for `.data` sentinel address `0xe679a8`).
- **Signature:** `fn(primary: *const SlotTable, fallback: *const SlotTable, count_arr: *mut u16, idx_arr: *mut u16, iov_arr: *mut IoVec, count_pos: *mut u32, idx_pos: *mut u32, iov_pos: *mut u32)` (`argc = 8`: `rcx`, `rdx`, `r8`, `r9`, `[entry_rsp+0x28]`, `[entry_rsp+0x30]`, `[entry_rsp+0x38]`, `[entry_rsp+0x40]`).
- **Referenced layouts:**
  - `SlotTable`: `+0x00`: `count: u16`, `+0x08`: `slots: [u64; count]`.
  - `IoVec` (16 bytes): `+0x00`: `ptr: *const u8`, `+0x08`: `len: u64` (or two `u32`s: `+0x08 = 8`, `+0x0c = 0` for slot descriptors).
- **Behavior:**
  1. Let `scan_tbl = if primary != NULL { primary } else { fallback }`.
  2. Save `base_idx = *idx_pos`.
  3. Set `found: u16 = 0`. For `i` in `0..32u32`:
     - If `(i as u16) < scan_tbl.count && scan_tbl.slots[i as usize] != 0`:
       - Write `idx_arr[*idx_pos] = i as u16`, increment `*idx_pos`, increment `found`.
  4. Compute `count_slot_ptr = &mut count_arr[*count_pos]`, write `*count_slot_ptr = found`.
  5. If `primary == NULL`: emit one `IoVec` at `iov_arr[*iov_pos]` = `{ ptr: count_slot_ptr, len: 2 }`, and increment `*iov_pos`.
  6. For `k` in `0..found` (scanning `idx_ptr = &idx_arr[base_idx + k]`):
     - Emit `IoVec` at `iov_arr[p]` = `{ ptr: idx_ptr, len: 2 }`.
     - Let `slot_idx = *idx_ptr`.
     - Compute `val_ptr = if slot_idx < fallback.count { &fallback.slots[slot_idx] } else { 0xe679a8 }`.
     - Emit `IoVec` at `iov_arr[p + 1]` = `{ ptr: val_ptr, len: 8u32 (+0x08), pad: 0u32 (+0x0c) }`.
     - Set `*iov_pos = p + 2`.
  7. Increment `*count_pos` by `1`.
- **Edge cases / quirks:** Only the first `32` slots (`0..32`) are inspected even if `scan_tbl.count > 32`. When `slot_idx >= fallback.count`, the sentinel pointer is the address of global `0xe679a8`.

---

### `NT-BATCH81-0011` — `sub_140660c28` (`0x660c28`, `.text`, 344 B `.pdata`) — Two-Level Binary Directory & Sub-Entry Bounds Validator
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(base: *const u8, buf_size: u32) -> NTSTATUS` (`argc = 2`: `rcx`, `edx`).
- **Referenced binary format:**
  - Header (`0x14` bytes at `base`): `+0x04 total_len: u32`, `+0x08 opt_off: u32`, `+0x0c dir_off: u32`, `+0x10 opt_len: u16`, `+0x12 dir_count: u16`.
  - Directory entry (`0x14` bytes): `+0x00 name_off: u32`, `+0x04 sub_off: u32`, `+0x08 name_len: u16`, `+0x0a sub_count: u16`.
  - Sub-entry (`0x10` bytes): `+0x00 key_off: u32`, `+0x04 val_off: u32`, `+0x08 key_len: u16`, `+0x0a val_len: u16`.
- **Validation order & behavior (returns `0xC00000E4` on bounds failure, `0` otherwise):**
  1. Require `buf_size != 0`, `total_len != 0`, `total_len <= buf_size`, `buf_size >= 0x14`, `total_len >= 0x14`.
  2. If `opt_len != 0`:
     - Require `opt_off <= total_len`.
     - **Wrap quirk:** if `opt_off.wrapping_add(opt_len as u32) < opt_off`, immediately return `STATUS_SUCCESS` (`0`).
     - Require `opt_off + opt_len <= total_len`.
  3. If `dir_count == 0`, return `STATUS_SUCCESS` (`0`).
  4. Require `((dir_count as u64) + 1) * 20 <= total_len as u64`.
  5. For each of `dir_count` directory entries at `d = dir_off + 20 * i`:
     - Require `d as u64 <= total_len as u64 - 0x14`.
     - Require `name_off <= total_len`; if `name_off.wrapping_add(name_len) < name_off`, return `0`; require `name_off + name_len <= total_len`.
     - For each of `sub_count` sub-entries at `s = sub_off + 16 * j`:
       - Require `s as u64 <= total_len as u64 - 0x10`.
       - Check `(key_off, key_len)` against `total_len` with the same wrap-returns-`0` quirk.
       - Check `(val_off, val_len)` against `total_len` with the same wrap-returns-`0` quirk.
  6. Return `STATUS_SUCCESS` (`0`).
- **Edge cases / quirks:**
  - `QUIRK-BIN-0001`: On any of the four 32-bit `offset.wrapping_add(len) < offset` unsigned wraparounds, the binary branches straight to the `STATUS_SUCCESS` (`0`) epilogue rather than returning `0xC00000E4`.

---

### `NT-BATCH81-0012` — `sub_1407e50b0` (`0x7e50b0`, `PAGE`, 344 B `.pdata`) — Selective Config Struct Copier w/ Presence Bitmask
- **Evidence class:** `decompiler-derived` (callee `0x40c3b0*` `RtlCopyUnicodeString`, 0 globals).
- **Signature:** `fn(dst: *mut u8, src: *const u8)` (`argc = 2`: `rcx`, `rdx`).
- **Referenced layout:**
  - `+0x08`: `field_u32_a: u32` (guarded by `flags` bit `5` = `0x20`).
  - `+0x0c`: `field_u32_b: u32` (guarded by `flags` bit `6` = `0x40`).
  - `+0x20`, `+0x30`, `+0x40`, `+0x50`, `+0x60`: five `UNICODE_STRING` fields (16 bytes each; guarded by presence flags bits `7..11` = `0x80..0x800`).
  - `+0x320`: `flags: u32`.
- **Behavior:**
  1. Let `any_copied = false`.
  2. If `(src.flags & 0x20) != 0`: copy `u32` at `+0x08`, set `dst.flags |= 0x20`, `any_copied = true`.
  3. If `(src.flags & 0x40) != 0`: copy `u32` at `+0x0c`, set `dst.flags |= 0x40`, `any_copied = true`.
  4. For `(slot_off, flag_bit)` in `[(0x20, 7), (0x30, 8), (0x40, 9), (0x50, 10), (0x60, 11)]`:
     - If `src[slot_off].Buffer != NULL && src[slot_off].Length != 0`:
       - Call `RtlCopyUnicodeString(&mut dst[slot_off], &src[slot_off])` (`0x40c3b0*`).
       - Set `dst.flags |= 1 << flag_bit`, `any_copied = true`.
  5. If `any_copied`, set `dst.flags |= 0x04` (bit 2).

---

### `NT-BATCH81-0013` — `sub_14083b340` (`0x83b340`, `PAGE`, 340 B `.pdata`) — 3-Mode 28-Byte Descriptor Table Lookup
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(table: *const u8, mode: u32, key: i16, out_index: *mut i16) -> NTSTATUS` (`argc = 4`: `rcx`, `edx`, `r8w`, `r9`).
- **Referenced layouts:**
  - `table + 0x06`: `count: u16`.
  - `table + 0x10`: `entries: *const Entry28` (stride `28` = `0x1c` bytes).
  - `Entry28`: `+0x00 flags: u16`, `+0x04 key1: u16`, `+0x06 key2: u16`.
- **Behavior:**
  1. If `table == NULL || mode == 0`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. **`mode == 1` (search by `key1`):**
     - If `key == 0`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
     - Scan `i: i16` from `0` while `(i as i32) < (table.count as i32)`: if `(entries[i].key1 as i32) == (key as i32)` and `(entries[i].flags & 0x1020) == 0x0020`, write `*out_index = i` (if non-NULL) and return `STATUS_SUCCESS` (`0`).
     - Return `STATUS_UNSUCCESSFUL` (`0xC0000001`).
  3. **`mode == 3` (search by `key2`):**
     - If `key < 0`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
     - Scan `i: i16` from `0` while `(i as i32) < (table.count as i32)`: if `entries[i].key2 == (key as u16)` and `(entries[i].flags & 0x1020) == 0x0020`, write `*out_index = i` (if non-NULL) and return `STATUS_SUCCESS` (`0`).
     - Return `STATUS_UNSUCCESSFUL` (`0xC0000001`).
  4. **`mode == 2` (direct index validation):**
     - If `key < 0 || (key as i32) as u32 >= (table.count as u32)`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
     - If `(entries[key as usize].flags & 0x1020) == 0x0020`, write `*out_index = key` (if non-NULL) and return `STATUS_SUCCESS` (`0`).
     - Return `STATUS_UNSUCCESSFUL` (`0xC0000001`).
  5. Any other `mode`: return `STATUS_UNSUCCESSFUL` (`0xC0000001`).

---

### `NT-BATCH81-0014` — `sub_140606f8c` (`0x606f8c`, `.text`, 338 B `.pdata`) — ACL ACE Filter & Serializer
- **Evidence class:** `decompiler-derived` (`official` `ACL`/`ACE_HEADER` layout, `POOL_FLAG_PAGED`, and `NTSTATUS`; callees `0xb800f0*`, `0x6c3640*`).
- **Signature:** `fn(acl: *const u8, out_buf: *mut *mut u8, out_size: *mut u32, out_count: *mut u16) -> NTSTATUS` (`argc = 4`: `rcx`, `rdx`, `r8`, `r9`; prologue spills `rdx..r9` to home slots `[entry_rsp+0x10..0x20]`, later read as `[rsp+0x68..0x78]`).
- **Referenced ACL/ACE offsets:**
  - `acl + 0x04`: `ace_count: u16`; first ACE at `acl + 0x08`.
  - Input ACE: `+0x00 ace_type: u8`, `+0x01 ace_flags: u8`, `+0x02 ace_size: u16`, `+0x04 access_mask: u32`, `+0x08 sid` (`sub_auth_count: u8` at `ace + 0x09`; SID length = `8 + 4 * sub_auth_count`).
  - Accepted ACE types: `<= 3`, `0x11`, `0x14`, `0x15`.
  - Output record layout (size = `20 + 4 * sub_auth_count`): `+0x00 ace_type: u32`, `+0x04 ace_flags: u32`, `+0x08 access_mask: u32`, `+0x0c sid_bytes[8 + 4 * sub_auth_count]`.
- **Behavior:**
  1. Zero `*out_buf = NULL` and `*out_size = 0`.
  2. **Pass 1:** Walk `ace_count` ACEs advancing by `ace_size`. For each accepted ACE type, increment `matched_count: u16` and add `20 + 4 * sub_auth_count` (`+0x0c + 0x08 + 4 * sub_auth_count`) to `total_bytes: u32`.
     - **Quirk (`QUIRK-SE-0001`):** For non-matching ACE types, Pass 1 **still adds `12` (`0x0c`)** to `total_bytes` (line `+0x53`), slightly over-allocating the output buffer when skipped ACEs exist!
  3. If `ace_count == 0 || matched_count == 0`, return `STATUS_NOT_FOUND` (`0xC0000225`).
  4. Allocate `buf = ExAllocatePool2(0x100, total_bytes as usize, 0x614C6553)` (`POOL_FLAG_PAGED`, `'SeLa'`). If `NULL`, return `STATUS_NO_MEMORY` (`0xC0000017`).
  5. **Pass 2:** Walk `ace_count` ACEs again; for each accepted ACE type, emit the output record (zero-extended `ace_type`, zero-extended `ace_flags`, `access_mask`, `memmove` of `8 + 4 * sub_auth_count` SID bytes) and advance output cursor by `20 + 4 * sub_auth_count`.
  6. Write `*out_buf = buf`, `*out_size = total_bytes`, `*out_count = matched_count`, and return `STATUS_SUCCESS` (`0`).

---

### `NT-BATCH81-0015` — `sub_140662468` (`0x662468`, `.text`, 330 B `.pdata`) — `schemaext-` Prefix Matcher & Slice Extractor
- **Evidence class:** `decompiler-derived` (callee `0x91eb50*` `RtlCompareUnicodeString`; `target-binary-fact` for `.rdata` literals `0x39e30` & `0x39e40`).
- **Signature:** `fn(buf: *const u8, len_chars: u16, is_utf16: u8, out_desc: *mut u8) -> u8` (`argc = 4`: `rcx`, `dx`, `r8b`, `r9`; returns `0` or `1`).
- **Behavior:**
  1. Zero 40 bytes of `out_desc` (`+0x00..+0x28`).
  2. If `len_chars < 11` (`0x0b`), return `0`.
  3. **If `is_utf16 != 0`:** build stack `UNICODE_STRING` view with `Buffer = buf`, `Length = min(len_chars.wrapping_mul(2), 20)`, `MaximumLength = Length`, and call `RtlCompareUnicodeString(&view, &SCHEMAEXT_UTF16, 1)` (case-insensitive vs `0x39e40` `u"schemaext-"` length 20 bytes). Matched iff return value is `0`.
  4. **If `is_utf16 == 0`:** compare 10 bytes against ASCII `0x39e30` (`b"schemaext-"`): reject if any source byte is `0`; fold ASCII `'A'..'Z'` (`0x41..=0x5A`) by adding `0x20`; reject on mismatch. Matched iff all 10 match.
  5. If not matched, return `0` (leaving `out_desc` zeroed).
  6. If matched, populate `out_desc`:
     - `+0x00`: `slice_ptr = buf + (if is_utf16 != 0 { 20 } else { 10 })`
     - `+0x08`: `rem_chars: u16 = len_chars - 10`
     - `+0x0a`: `is_utf16: u8`
     - `+0x0c`: `u32 = 4`
     - `+0x12`: `rem_chars_cap: u16 = len_chars - 10`
     Return `1`.

---

### `NT-BATCH81-0016` — `sub_1404cbb30` (`0x4cbb30`, `.text`, 329 B `.pdata`) — Dual 488-Byte Template Table & Slot Initializer
- **Evidence class:** `decompiler-derived` (`target-binary-fact` for `.data` globals `0xf06e28`, `0xf07010`).
- **Signature:** `fn(ctx: *mut u8)` (`argc = 1`: `rcx`).
- **Behavior:**
  1. Copy `488` bytes (`0x1e8`: `3 * 128 + 6 * 16 + 8`) from `0xf06e28` to `ctx + 0x28..+0x210`.
  2. Copy `488` bytes (`0x1e8`: `3 * 128 + 6 * 16 + 8`) from `0xf07010` to `ctx + 0x210..+0x3f8`.
  3. Zero `32` bytes at `ctx + 0x28..+0x48`.
  4. Zero `32` bytes at `ctx + 0x210..+0x230`.
- **Edge cases / quirks:** Bytes `ctx + 0x00..+0x28` are untouched; the leading 32 bytes of each copied template are explicitly cleared after copying.

---

### `NT-BATCH81-0017` — `sub_140670fb8` (`0x670fb8`, `.text`, 328 B `.pdata`) — 256 KiB-Granule Bitmap Range Check / Mark
- **Evidence class:** `decompiler-derived` (callee `0x3e44d0*` `RtlSetBitsEx`; `target-binary-fact` for `.data` bitmap buffer `0xe2dd30`).
- **Signature:** `fn(base: u64, size: u64, query_only: u32) -> u32` (`argc = 3`: `rcx`, `rdx`, `r8d`).
- **Global:** `.data` bitmap buffer at `0xe2dd30` (`0x8000` bits = `4,096` bytes = `512` `u64` words; also referenced as `0xe2cb80 + 0x11b0`).
- **Behavior:**
  1. Compute `start_bit = base >> 18`, `end_bit = base.wrapping_add(size).wrapping_add(0x3FFFF) >> 18`, `CAP = 0x8000`.
  2. If `end_bit > CAP`:
     - If `query_only != 0`, return `1`.
     - Else clamp `end_bit = CAP`; if `start_bit >= CAP`, return `1`.
  3. Let `count = end_bit.wrapping_sub(start_bit)`.
  4. **Mark path (`query_only == 0`):** Build stack `RTL_BITMAP_EX { SizeOfBitMap: 0x8000, Buffer: &g[0xe2dd30] }`, call `RtlSetBitsEx(&bmp, start_bit, count)` (`0x3e44d0*`), and **return `1`**.
  5. **Query path (`query_only != 0`):**
     - If `start_bit >= CAP` or `count == 0`, return `1`.
     - If `count == 1`: return `1` if bit `start_bit` is set in `g[0xe2dd30]`, else `0`.
     - If `CAP - start_bit < count`, return `1`.
     - Test all bits in `[start_bit, end_bit - 1]` across `u64` words (handling single-word and multi-word spans). Return `0` iff every bit in the range is clear (`0`); otherwise return `1`.
- **Edge cases / quirks:**
  - `QUIRK-MM-0001`: The mark path (`query_only == 0`) unconditionally returns `1` after calling `RtlSetBitsEx`.

---

### `NT-BATCH81-0018` — `sub_14068b9b4` (`0x68b9b4`, `.text`, 316 B `.pdata`) — Hinted 32-Bit Word Bitmap Next-Set-Bit Allocator
- **Evidence class:** `decompiler-derived` (`target-binary-fact` for `.rdata` table `0x110b0`).
- **Signature:** `fn(ctx: *mut u8) -> u64` (`argc = 1`: `rcx`).
- **Referenced layouts:**
  - `ctx + 0x18`: `obj: *const u8` (`u32` flags at `obj + 0x88`).
  - `ctx + 0x28`: `range_desc: *const u8` (`+0x28 base: u64`, `+0x40 bit_count: u32`, `+0x48 words: *const u32`).
  - `ctx + 0x40`: `cur_hint: u32`.
- **Global `.rdata` table `0x110b0`:** `[0x40000, 0x200, 0x10, 0x1]` (`u64` stride `8`); `restart_hint = table[(obj.flags >> 4) & 3] as u32`.
- **Behavior:**
  1. Load `hint = ctx.cur_hint`, `bit_count = range_desc.bit_count`.
  2. If `bit_count <= hint`: write `ctx.cur_hint = restart_hint` and return `u64::MAX` (`-1`).
  3. Scan `words` starting at bit `hint` (masking off bits `< hint & 31` in the first `u32` word) up to word `(bit_count - 1) >> 5` for the first set bit `found_bit`.
  4. If no set bit is found or `found_bit > bit_count`, treat as empty: write `ctx.cur_hint = restart_hint` and return `u64::MAX`.
  5. Compute contiguous run length capped at `1` bit (clamped to `bit_count`). If the run length is `0` (possible only when `found_bit == bit_count`), reset `ctx.cur_hint = restart_hint` and return `u64::MAX`.
  6. Update `ctx.cur_hint = found_bit + 1` and return `range_desc.base.wrapping_add(found_bit as u64)`.

---

### `NT-BATCH81-0019` — `sub_140662024` (`0x662024`, `.text`, 309 B `.pdata`) — Binary Search + Unique Secondary-Key Match (**`GT4`**)
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(base_hdr: *const u8, table_desc: *const u8, primary_key: u32, secondary_key: u32, out_index: *mut u16) -> u8` (`argc = 5`: `rcx`, `rdx`, `r8d`, `r9d`, `[entry_rsp+0x28]`; returns `0` or `1`).
- **Referenced layouts:**
  - `base_hdr + 0x12`: `delta: u16` (subtracted from computed byte offsets).
  - `table_desc`: `+0x00 rows_off: u32`, `+0x04 count: u16`, `+0x08 row_stride: u8`.
  - Index array starts at `idx_base = base_hdr + rows_off + (count * row_stride) - delta`; each index entry is 8 bytes: `+0x00 key: u32`, `+0x04 row_idx: u16`.
  - Row array starts at `row_base = base_hdr + rows_off - delta`; each row's secondary key is `*(const u32*)(row_base + row_idx * row_stride)`.
- **Behavior:**
  1. Write `*out_index = 0xFFFF`.
  2. Binary-search the `count` sorted 8-byte index entries (`lo = 0`, `hi = count as i32 - 1`) by unsigned `u32` comparison against `primary_key`.
  3. If not found, return `0`.
  4. Walk backward while `mid > 0 && idx[mid - 1].key == primary_key` to find the first matching index entry.
  5. Walk forward while `pos < count && idx[pos].key == primary_key`:
     - Let `row_idx = idx[pos].row_idx`.
     - If `*(const u32*)(row_base + (row_idx as usize) * (row_stride as usize)) == secondary_key`:
       - Increment `matches`, record `saved_row = row_idx`.
       - If `matches > 1`, return `0` (ambiguous match rejected; `*out_index` stays `0xFFFF`).
  6. If `matches == 1`: write `*out_index = saved_row` and return `1`.
  7. Otherwise return `0`.

---

### `NT-BATCH81-0020` — `sub_14083b818` (`0x83b818`, `PAGE`, 306 B `.pdata`) — 28-Byte Descriptor Table Index Lookup
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(table: *const u8, entry: *const u8) -> i32` (`argc = 2`: `rcx`, `rdx`; returns 0-based index `0..count-1` or `-1`).
- **Referenced layouts:**
  - `table + 0x06`: `count: u16`.
  - `table + 0x10`: `entries: *const Entry28` (stride `28` = `0x1c` bytes).
  - `Entry28`: `+0x00 w0: u16`, `+0x04 w4: u16`, `+0x06 w6: i16`, `+0x08 w8: u16`, `+0x0a w10: u16`, `+0x0c arr: [u16; 4]`.
- **Behavior:**
  1. If `table == NULL || entry == NULL`, return `-1`.
  2. If `entry.w4 == 0 && entry.w6 < 0`, return `-1`.
  3. **Pointer-arithmetic fast path:** Compute signed `idx = ((entry as isize) - (table.entries as isize)) / 28` (using exact signed magic multiplier `0x4924924924924925`, `sar rdx, 3`, add sign bit). If `0 <= idx < (table.count as isize)`, return `idx as u16 as i32`.
  4. **Field-wise linear fallback:** Scan `i` from `0` to `table.count - 1`; match entry `e = &entries[i]` iff:
     - `e.w0 == entry.w0`, `e.w4 == entry.w4`, `e.w6 == entry.w6`, `e.w10 == entry.w10`;
     - `((e.w8 ^ entry.w8) & 0xC000) == 0`;
     - For `j` in `0..4`: `(((e.w8 ^ entry.w8) >> (2 * j)) & 0x3) == 0` AND `e.arr[j] == entry.arr[j]`.
     Return `i as u16 as i32` on first match.
  5. Otherwise return `-1`.
- **Python-verified note:** Signed magic division `0x4924924924924925` verified exact (truncating toward zero) for `x` in `{0, 27, 28, 55, 56, 2800, -1, -27, -28, -29, -2800}`.
- **Edge cases / quirks:** Fast path returns `idx` without verifying 28-byte alignment of `(entry - table.entries)`, so an interior pointer within `entries[k]` maps to `k`.

---

## 4. Compatibility Matrix & Documented Quirks

### 4.1 Quirks

| Quirk ID | Function | Description |
|---|---|---|
| `QUIRK-ZLIB-0001` | `sub_1405fee14` (`0x5fee14`) | Checks `len == 1` before `buf == NULL`, matching upstream zlib `adler32()` ordering; `buf == NULL, len != 1` returns `1`. |
| `QUIRK-BIN-0001` | `sub_140660c28` (`0x660c28`) | Any 32-bit unsigned `offset.wrapping_add(len) < offset` wraparound returns `STATUS_SUCCESS` (`0`) instead of `0xC00000E4`. |
| `QUIRK-SE-0001` | `sub_140606f8c` (`0x606f8c`) | Pass 1 adds `12` bytes to `total_bytes` for every ACE regardless of type, over-allocating slightly when non-matching ACEs are present. |
| `QUIRK-MM-0001` | `sub_140670fb8` (`0x670fb8`) | Mark path (`query_only == 0`) unconditionally returns `1` after invoking `RtlSetBitsEx`. |

### 4.2 Compatibility State

All 20 items (`NT-BATCH81-0001`..`NT-BATCH81-0020`) are specified and ready for clean-room Blood implementation (`status: spec-complete / implementation-pending` for `batch81`).
