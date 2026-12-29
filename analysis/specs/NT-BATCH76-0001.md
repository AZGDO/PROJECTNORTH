# NT-BATCH76-0001 — Clean-Room Behavioral Specifications (CRT `_wcslwr_s`/`wcstombs`/`mbstowcs`, ALPC Header Size, HAL Memory Caching Lookup, DPC Target Processor, DIF Perf Sampling Predicate, WHEA Alt-Context Check, Xpress-Style Block Decompressor, Pool Slot Selector, Two-Stream PFN Drain Merger, Canonical Huffman Decode Table Builder, Wide Path Canonicalizer, AVL/Bitmap Frame Collector, Unaligned Bitmap Range Copy, Deflate `longest_match`, 32-Bucket Hash Rehash & Slab Carve, Binary Section-Table Bounds Validator, XOR/Plain Interval BST Counter, XSAVE Area Layout Calculator)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH76-0001` (items `NT-BATCH76-0001`..`NT-BATCH76-0020`, plus 1 co-specced pure leaf helper `NT-BATCH76-H1` `0x50389c` [`47 B` `.pdata`]) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `pn_fast794_manifest.tsv` (803 entries) + full-text audit of all prior `analysis/specs/NT-BATCH*.md` (0 hits; explicit deferred exclusions `0x39cf00`, `0x4c8640`, `0x4fc6c0`, `0x89a2b0` honored) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK/CRT-documented prototypes, `POOL_FLAG_*`, `errno_t`, and `NTSTATUS` contracts; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch76`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 20 main targets and helper `NT-BATCH76-H1` (`0x50389c`) have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `size = 0xfe60`, 415 non-zero-type `sym=3` sites / 413 unique RVAs).
> - **All 20 main targets + `H1`** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`), **zero cold out-of-line chunks**, and **zero export aliases** (1 export each for the 8 exported targets; 0 exports for the 12 internal targets and `H1`).
> - **All 20 main targets + `H1` are `safe=1` (`reason = ok`, `preserve_rax = 0`).**
> - **Zero targets acquire any spinlock, mutex, or pushlock; zero targets emit `lock`-prefixed instructions, memory `xchg`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` reads, control-register reads/writes, indirect calls/jumps, `int 0x29`, or cache-flush intrinsics (`clwb`/`clflushopt`/`clflush`).**
> - **External callee reuse:** Every single external callee across all 20 main targets + `H1` is **already present in `pn_fast794_manifest.tsv`** (13 distinct manifest callees + 1 co-specced helper `H1`).
> - **Notable exclusions during scanning:** skipped `0x5efe34` (writes global diagnostic state at `0xe0c638`/`0xe0c668..0xe0c680`), `0x4503b0` (mentioned in `NT-BATCH70-0001.md` dispatch table), `0x73cd54` (mentioned as a callee in `NT-HOT-FRAME-FAST-0001.md`), `0x480ba0` (`PoSetPowerState`, acquires spinlock), `0x78a640` (`LdrEnumResources`, helper `0x47d924` has cold chunks), and `0x78cef0`/`0xa0ffa0` (call `ExFreePoolWithTag` or `ZwQueryValueKey` outside `pn_fast794_manifest.tsv`).
> - **2 `GT4` (`argc > 4`) functions** in this batch: `0x59be88` (`sub_14059be88`, `argc = 5`) and `0x795650` (`sub_140795650`, `argc = 9`, with slots `arg2` and `arg8` unused/overwritten as locals).

---

## 1. Summary Matrix

### 1.1 Main 20-Function Roster (**8,050 B `.pdata` / 8,028 B manifest native** — 20 `safe=1`, 8 exports, 12 internal, 0 SEH, 0 locks, 0 `gs:`, **2 `GT4`**)

| Spec ID | RVA | Name (`E` = export) | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast794`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH76-0001` | `0x4ffc10` | `_wcslwr_s` (`E`) | `.text` / 1 ch | **117 B** | 116 B | 2 | `1` (`ok`) | `{0}` | `0x501830*` (`wcsnlen`), `0x4a10c0*` (no-op `ret 0`) |
| `NT-BATCH76-0002` | `0x501c70` | `wcstombs` (`E`) | `.text` / 1 ch | **108 B** | 107 B | 3 | `1` (`ok`) | `{0}` | `0x899f70*` (`RtlUnicodeToMultiByteN`), `0x899860*` (`RtlUnicodeToMultiByteSize`) |
| `NT-BATCH76-0003` | `0x5002f0` | `mbstowcs` (`E`) | `.text` / 1 ch | **184 B** | 183 B | 3 | `1` (`ok`) | `{0}` | `0x50389c` (`H1`), `0x899c70*` (`RtlMultiByteToUnicodeN`) |
| `NT-BATCH76-0004` | `0x450130` | `AlpcGetHeaderSize` (`E`) | `.text` / 1 ch | **80 B** | 79 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH76-0005` | `0x48b370` | `HalGetMemoryCachingRequirements` (`E`) | `.text` / 1 ch | **117 B** | 116 B | 3 | `1` (`ok`) | `{0}` | Globals `0xfc2300`, `0xfc2308` |
| `NT-BATCH76-0006` | `0x48baf0` | `KeSetTargetProcessorDpc` (`E`) | `.text` / 1 ch | **124 B** | 123 B | 2 | `1` (`ok`) | `{0}` | `0x302b00*` (`KeQueryActiveProcessorCountEx`), `0x3468a0*` (`KeGetProcessorIndexFromNumber`); globals `0xfc6b32`, `0xfc5018` |
| `NT-BATCH76-0007` | `0x617b60` | `DifPluginSimplePerfControl` (`E`) | `.text` / 1 ch | **152 B** | 149 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH76-0008` | `0x65c9c0` | `WheaIsAltContextAllocPossible` (`E`) | `.text` / 1 ch | **169 B** | 168 B | 3 | `1` (`ok`) | `{0}` | `0x2ba550*` (`sub_1402ba550`) |
| `NT-BATCH76-0009` | `0x6a5818` | `sub_1406a5818` | `.text` / 1 ch | **1,025 B** | 1,024 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH76-0010` | `0x3d9af0` | `sub_1403d9af0` | `.text` / 1 ch | **924 B** | 923 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH76-0011` | `0x59be88` | `sub_14059be88` | `.text` / 1 ch | **716 B** | 715 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | Global `0xe0a9d0` |
| `NT-BATCH76-0012` | `0x795650` | `sub_140795650` | `PAGE` / 1 ch | **670 B** | 669 B | **9 (`GT4`)** | `1` (`ok`) | `{0}` | Global `0x34880` (`.rdata` bit-reversal table) |
| `NT-BATCH76-0013` | `0x81868c` | `sub_14081868c` | `PAGE` / 1 ch | **618 B** | 617 B | 3 | `1` (`ok`) | `{0}` | `0x501530*` (`wcschr`), `0x501770*` (`wcsncmp`), `0x6c3640*` (`RtlCopyMemory`); globals `0x1bb50`, `0x3f1f4` |
| `NT-BATCH76-0014` | `0x672b40` | `sub_140672b40` | `.text` / 1 ch | **553 B** | 552 B | 3 | `1` (`ok`) | `{0}` | Globals `0xe30060`, `0xe30100` |
| `NT-BATCH76-0015` | `0x42d5a4` | `sub_14042d5a4` | `.text` / 1 ch | **455 B** | 454 B | 4 | `1` (`ok`) | `{0}` | `0x6c3640*` (`RtlCopyMemory`) |
| `NT-BATCH76-0016` | `0x5f3e6c` | `sub_1405f3e6c` | `.text` / 1 ch | **442 B** | 441 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH76-0017` | `0xacc8a0` | `sub_140acc8a0` | `PAGE` / 1 ch | **404 B** | 403 B | 1 | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`) |
| `NT-BATCH76-0018` | `0x660dd4` | `sub_140660dd4` | `.text` / 1 ch | **404 B** | 403 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH76-0019` | `0x64a73c` | `sub_14064a73c` | `.text` / 1 ch | **399 B** | 398 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH76-0020` | `0x5e586c` | `sub_1405e586c` | `.text` / 1 ch | **389 B** | 388 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |

### 1.2 Co-Specced Pure Leaf Helper (**47 B `.pdata` / 46 B manifest native**)

| Helper ID | RVA | Manifest Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Callees (`*` = in `pn_fast794`) / Used By |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH76-H1` | `0x50389c` | `sub_14050389c` | `.text` / 1 ch | **47 B** | 46 B | 1 | `1` (`ok`) | `{0}` | `0x89a0d0*` (`RtlAnsiCharToUnicodeChar`); used by `0003` (`mbstowcs`) |

*Combined batch76 footprint (20 main functions + 1 co-specced helper): **8,097 B `.pdata` / 8,074 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch (2 total)
1. `NT-BATCH76-0011` — `0x59be88` `sub_14059be88` (`argc = 5`: `rcx`, `rdx`, `r8`, `r9`, plus 1 stack arg at `[entry_rsp+0x28]`)
2. `NT-BATCH76-0012` — `0x795650` `sub_140795650` (`argc = 9`: `rcx`, unused `edx`, `r8`, `r9d`, plus stack args at `[entry_rsp+0x28]` (`root_bits`), `[entry_rsp+0x30]` (`shift_bits`), `[entry_rsp+0x38]` (`subtables`), unused `[entry_rsp+0x40]`, and `[entry_rsp+0x48]` (`table`))

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Internal Callees (13 already in `pn_fast794_manifest.tsv` + 1 co-specced helper)

| RVA | In `pn_fast794` | Contract / Notes | Used By |
|---|---|---|---|
| `0x4a10c0` | **Yes** (`ExCleanupRundownProtectionCacheAware` label) | 3-byte stub (`c2 00 00`, `ret 0`) — COMDAT-folded CRT `_invalid_parameter` no-op. Safe to invoke or omit. | `0001` |
| `0x501830` | **Yes** (`wcsnlen`) | `wcsnlen(s, max_count) -> usize`. | `0001` |
| `0x899f70` | **Yes** (`RtlUnicodeToMultiByteN`) | `RtlUnicodeToMultiByteN(dst, max_bytes, out_bytes, src, src_bytes) -> NTSTATUS`. | `0002` |
| `0x899860` | **Yes** (`RtlUnicodeToMultiByteSize`) | `RtlUnicodeToMultiByteSize(out_bytes, src, src_bytes) -> NTSTATUS`. | `0002` |
| `0x899c70` | **Yes** (`RtlMultiByteToUnicodeN`) | `RtlMultiByteToUnicodeN(dst, max_bytes, out_bytes, src, src_bytes) -> NTSTATUS`. | `0003` |
| `0x89a0d0` | **Yes** (`RtlAnsiCharToUnicodeChar`) | `RtlAnsiCharToUnicodeChar(src_cursor: *mut *const u8) -> u16`. Advances cursor past one ANSI/DBCS character. | `H1` |
| `0x302b00` | **Yes** (`KeQueryActiveProcessorCountEx`) | `KeQueryActiveProcessorCountEx(group: u16) -> u32`. | `0006` |
| `0x3468a0` | **Yes** (`KeGetProcessorIndexFromNumber`) | `KeGetProcessorIndexFromNumber(proc_num: *const PROCESSOR_NUMBER) -> u32` (`0xFFFFFFFF` if invalid). | `0006` |
| `0x2ba550` | **Yes** (`sub_1402ba550`) | `sub_1402ba550(ctx_ptr, out_state: *mut u32, out_lo: *mut u64, out_hi: *mut u64)`. | `0008` |
| `0x501530` | **Yes** (`wcschr`) | `wcschr(s: *const u16, ch: u16) -> *const u16`. | `0013` |
| `0x501770` | **Yes** (`wcsncmp`) | `wcsncmp(a: *const u16, b: *const u16, count: usize) -> i32`. | `0013` |
| `0x6c3640` | **Yes** (`RtlCopyMemory`) | `memmove(dst, src, count) -> *mut u8`. | `0013`, `0015` |
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags: u64, size: usize, tag: u32) -> *mut u8`. Used with `0x40` (`POOL_FLAG_NON_PAGED`), tag `0x66506343` (`'CcPf'`). | `0017` |
| `0x50389c` | **Co-specced (`H1`)** | ANSI byte-length counter via `RtlAnsiCharToUnicodeChar`. | `0003` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Initial Value | Type / Meaning | Used By |
|---|---|---|---|---|
| `0xfc2300` | `.data` | BSS (`0`) | `*const MEM_CACHE_ENTRY` — Pointer to array of 24-byte entries `{ start_pfn: u64, page_count: u64, cache_type: u32, pad: u32 }`. | `0005` |
| `0xfc2308` | `.data` | BSS (`0`) | `u32` — Entry count of the `0xfc2300` caching table. | `0005` |
| `0xfc6b32` | `ALMOSTRO` | `0x00` | `u8` — Non-zero selects the last active group (`*(u16*)0xfc5018 - 1`) instead of group `0`. | `0006` |
| `0xfc5018` | `ALMOSTRO` | `0x0001` | `u16` — Active processor group count (decremented by 1 for 0-based group index when `0xfc6b32 != 0`). | `0006` |
| `0xe0a9d0` | `.data` | `0x00200000` | `u32` — Chunk stride in bytes (`2 MiB`) used as divisor for bucket index and page-offset computation. | `0011` |
| `0x034880` | `.rdata` | 256 B table | `[u8; 256]` — Exact 8-bit reversal lookup table (`tbl[b] = bitrev8(b)`: `0x00, 0x80, 0x40, 0xC0, 0x20, ...`, verified byte-for-byte). | `0012` |
| `0x01bb50` | `.rdata` | `L"\\??\\"` | NUL-terminated UTF-16 prefix (4 chars). | `0013` |
| `0x03f1f4` | `.rdata` | `L"\\\\"` | NUL-terminated UTF-16 prefix (2 chars). | `0013` |
| `0xe30060` | `.data` | BSS (`0`) | `*const MM_AVL_NODE` — Root pointer of intrusive memory-frame BST (left child at `+0x00`, right child at `+0x08`, parent+color at `+0x10`). | `0014` |
| `0xe30100` | `.data` | BSS (`0`) | `*const u64` — Array of per-region descriptor pointers indexed by `node.field_18 & 0x3FFFFF`. | `0014` |

### 2.3 Verified Status & Error Constants (`official`)

| Constant | Hex | Decimal / Signed | Used By |
|---|---|---|---|
| `0` (`STATUS_SUCCESS` / CRT success) | `0x00000000` | `0` | `0001`, `0005`, `0013`, `0017`, `0018` |
| `EINVAL` (CRT) | `0x00000016` | `22` | `0001` |
| `STATUS_UNSUCCESSFUL` | `0xC0000001` | `-1073741823` | `0005` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `-1073741811` | `0005` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | `-1073741789` | `0013` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `-1073741670` | `0017` |
| `STATUS_BAD_INHERITANCE_ACL` (validation fail) | `0xC00000E4` | `-1073741596` | `0018` |
| `POOL_FLAG_NON_PAGED` | `0x00000040` | `64` | `0017` |

---

## 3. Detailed Behavioral Specifications

### `NT-BATCH76-0001` — `_wcslwr_s` (`0x4ffc10`, `.text`, `117 B`, Export, `argc = 2`)
- **Signature:** `errno_t _wcslwr_s(wchar_t *str, size_t numberOfElements)` (`rcx`, `rdx`).
- **Behavior:**
  1. If `str == NULL`, invoke no-op stub `0x4a10c0` and return `EINVAL` (`22`).
  2. Call `len = wcsnlen(str, numberOfElements)` (`0x501830`).
  3. If `len >= numberOfElements`, write `str[0] = 0`, invoke no-op stub `0x4a10c0`, and return `EINVAL` (`22`).
  4. Walk UTF-16 code units `str[i]` until NUL (`0`). For each code unit strictly in ASCII uppercase range `0x0041..=0x005A` (`'A'..'Z'`), add `0x0020` in place (`'a'..'z'`). Non-ASCII code units (e.g. `0x00C0`) are left unmodified.
  5. Return `0`.
- **Edge cases:** `numberOfElements == 0` with non-NULL `str` yields `len == 0 >= 0`, so it writes `str[0] = 0` and returns `22` (matching MSVC CRT contract).
- **Python-verified test vectors:**
  - `(NULL, 4)` → `22`
  - `(L"ABC", 2)` → `22`, `str[0] = 0`
  - `([0x41, 0x62, 0x5A, 0x5B, 0x40, 0xC0, 0], 10)` → `0`, `[0x61, 0x62, 0x7A, 0x5B, 0x40, 0xC0, 0]`
  - `([0], 1)` → `0`, `[0]`
  - `([0x58], 0)` → `22`, `[0]`

### `NT-BATCH76-0002` — `wcstombs` (`0x501c70`, `.text`, `108 B`, Export, `argc = 3`)
- **Signature:** `size_t wcstombs(char *mbstr, const wchar_t *wcstr, size_t count)` (`rcx`, `rdx`, `r8`).
- **Behavior:**
  1. Zero-initialize an 8-byte local `out_bytes = 0` (ensures zero-extension when read as `u64` after callee writes a `u32`).
  2. Compute `n = wcslen(wcstr)` and `src_bytes = ((n * 2 + 2) as u32)` (includes terminating NUL `wchar_t`).
  3. If `mbstr != NULL`, call `st = RtlUnicodeToMultiByteN(mbstr, count as u32, &out_bytes_u32, wcstr, src_bytes)`.
  4. Else (`mbstr == NULL`), call `st = RtlUnicodeToMultiByteSize(&out_bytes_u32, wcstr, src_bytes)`.
  5. If `(st as i32) < 0`, return `(size_t)-1` (`0xFFFFFFFFFFFFFFFF`).
  6. Otherwise return `out_bytes - 1` (excludes the converted trailing NUL byte).
- **Edge cases:** `count` is truncated to `u32`; `src_bytes` wraps in 32-bit unsigned arithmetic if `n >= 2^31 - 1`.

### `NT-BATCH76-0003` — `mbstowcs` (`0x5002f0`, `.text`, `184 B`, Export, `argc = 3`)
- **Signature:** `size_t mbstowcs(wchar_t *wcstr, const char *mbstr, size_t count)` (`rcx`, `rdx`, `r8`).
- **Behavior:**
  1. If `wcstr != NULL && count == 0`, return `0`.
  2. If `count > 0x7FFFFFFF`, return `(size_t)-1`.
  3. If `wcstr == NULL`, compute and return `strlen(mbstr)` (scans bytes until `0x00`).
  4. Otherwise:
     - Call `src_len = H1(mbstr)` (`0x50389c`) as `u32` (counts ANSI/DBCS bytes strictly before the character decoding to U+0000).
     - Call `st = RtlMultiByteToUnicodeN(wcstr, (count * 2) as u32, &out_bytes_u32, mbstr, (src_len + 1) as u32)`.
     - If `(st as i32) < 0`, write `wcstr[0] = 0` and return `(size_t)-1`.
     - Compute `chars = ((out_bytes_u32 as i64) >> 1) as i32`. If `wcstr[(chars as isize) - 1] == 0`, decrement `chars` by 1. Return `chars as isize as size_t`.
- **Note:** `H1` uses `RtlAnsiCharToUnicodeChar` so multi-byte lead/trail bytes are traversed correctly when determining source length.

### `NT-BATCH76-H1` — `sub_14050389c` (`0x50389c`, `.text`, `47 B`, Internal Helper, `argc = 1`)
- **Signature:** `size_t mb_ansi_strlen(const char *src)` (`rcx`).
- **Behavior:**
  1. Store `cursor = src`.
  2. Repeatedly call `w = RtlAnsiCharToUnicodeChar(&cursor)` (`0x89a0d0`) until `w == 0`.
  3. Return `(cursor - src) - 1` (number of source bytes strictly preceding the NUL character).

### `NT-BATCH76-0004` — `AlpcGetHeaderSize` (`0x450130`, `.text`, `80 B`, Export, `argc = 1`)
- **Signature:** `ULONG AlpcGetHeaderSize(ULONG HeaderAttributes)` (`ecx`).
- **Behavior:** Pure bit-flag sum starting from base `8` bytes:
  - Base: `0x08`
  - Bit 31 (`0x80000000`, `ALPC_MESSAGE_SECURITY_ATTRIBUTE`): `+0x18`
  - Bit 30 (`0x40000000`, `ALPC_MESSAGE_VIEW_ATTRIBUTE`): `+0x20`
  - Bit 29 (`0x20000000`, `ALPC_MESSAGE_CONTEXT_ATTRIBUTE`): `+0x20`
  - Bit 28 (`0x10000000`, `ALPC_MESSAGE_HANDLE_ATTRIBUTE`): `+0x18`
  - Bit 27 (`0x08000000`, reserved/direct/work-on-behalf): `+0x18`
  - Bit 26 (`0x04000000`): `+0x08`
  - Bit 25 (`0x02000000`): `+0x08`
  - Bits `24..=0` are ignored.
- **Python-verified test vectors:**
  - `0x00000000` → `0x08` (`8`)
  - `0x80000000` → `0x20` (`32`)
  - `0x60000000` → `0x48` (`72`)
  - `0x18000000` → `0x38` (`56`)
  - `0x06000000` → `0x18` (`24`)
  - `0xFE000000` → `0xA0` (`160`)
  - `0x01FFFFFF` → `0x08` (`8`)

### `NT-BATCH76-0005` — `HalGetMemoryCachingRequirements` (`0x48b370`, `.text`, `117 B`, Export, `argc = 3`)
- **Signature:** `NTSTATUS HalGetMemoryCachingRequirements(ULONG64 PhysicalAddress, ULONG64 NumberOfBytes, PULONG CachingRequirements)` (`rcx`, `rdx`, `r8`).
- **Globals:** `0xfc2300` (table pointer), `0xfc2308` (`u32` entry count). Each table entry is **24 bytes**:
  - `+0x00`: `start_pfn: u64` (shifted left by 12 to form byte start `start`)
  - `+0x08`: `page_count: u64` (shifted left by 12, added to `start` to form exclusive byte end `end`)
  - `+0x10`: `cache_type: u32`
- **Behavior:**
  1. If `CachingRequirements == NULL`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. Write `*CachingRequirements = 0`.
  3. For `i` in `0..count`:
     - Compute `start = entry[i].start_pfn << 12`. If `PhysicalAddress < start`, continue.
     - Compute `end = start + (entry[i].page_count << 12)`.
     - If `PhysicalAddress + NumberOfBytes <= end` (wrapping 64-bit add, matching `lea`), write `*CachingRequirements = entry[i].cache_type` and return `STATUS_SUCCESS` (`0`).
     - Else if `PhysicalAddress < end` (partial overlap crossing end of entry), return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  4. If no entry matches, return `STATUS_UNSUCCESSFUL` (`0xC0000001`).
- **Python-verified test vectors** (table `[(0x100, 0x10, 6), (0x200, 0x20, 1)]`):
  - `(0x100000, 0x1000, non-NULL)` → `0x00000000`, `*out = 6`
  - `(0x10F000, 0x2000, non-NULL)` → `0xC000000D`, `*out = 0`
  - `(0x110000, 0x1000, non-NULL)` → `0xC0000001`, `*out = 0`
  - `(0x200000, 0x20000, non-NULL)` → `0x00000000`, `*out = 1`
  - `(0x100000, 0x1000, NULL)` → `0xC000000D`

### `NT-BATCH76-0006` — `KeSetTargetProcessorDpc` (`0x48baf0`, `.text`, `124 B`, Export, `argc = 2`)
- **Signature:** `VOID KeSetTargetProcessorDpc(PRKDPC Dpc, CCHAR Number)` (`rcx`, `dl`).
- **Globals:** `0xfc6b32` (`u8` flag, init `0x00`), `0xfc5018` (`u16` group count, init `0x0001`).
- **Behavior:**
  1. Sign-extend `Number` (`dl`) to `i32` (`target`).
  2. Determine `group: u16`: if `*(u8*)0xfc6b32 == 0`, `group = 0`; else `group = (*(u16*)0xfc5018).wrapping_sub(1)`.
  3. Call `active = KeQueryActiveProcessorCountEx(group)` (`0x302b00`).
  4. If `(target as u32) >= active`, return without modifying `Dpc`.
  5. Construct local `PROCESSOR_NUMBER { Group: group, Number: target as u8, Reserved: 0 }` and call `idx = KeGetProcessorIndexFromNumber(&proc_num)` (`0x3468a0`).
  6. If `idx == 0xFFFFFFFF`, return without modifying `Dpc`.
  7. If `*(u64*)(Dpc + 0x38) != 0` (`Dpc->ProcessorHistory` / extended target present), return without modifying `Dpc`.
  8. Write `*(u16*)(Dpc + 0x02) = (idx as u16).wrapping_add(0x0800)` (sets `Dpc->Number` encoded with `TARGET_NUMBER_OFFSET = 0x800` as a single 16-bit store covering `+0x02` and `+0x03`).
- **Edge cases:** Negative `Number` (`dl` with bit 7 set) sign-extends to `0xFFFFFFxx`, failing the unsigned `(target as u32) >= active` check cleanly.

### `NT-BATCH76-0007` — `DifPluginSimplePerfControl` (`0x617b60`, `.text`, `152 B`, Export, `argc = 3`)
- **Signature:** `BOOLEAN DifPluginSimplePerfControl(ULONG Count, ULONG Threshold, ULONG MaxCount)` (`ecx`, `edx`, `r8d`).
- **Behavior:** Pure logarithmic-stepped sampling predicate (all arithmetic is 32-bit wrapping unsigned):
  1. If `Count > MaxCount`, return `0` (`FALSE`).
  2. If `Count < Threshold`, return `1` (`TRUE`).
  3. Else select step size `S`:
     - If `Count < Threshold.wrapping_mul(10)`: `S = 10`
     - Else if `Count < Threshold.wrapping_mul(100)`: `S = 100`
     - Else if `Count < Threshold.wrapping_mul(1000)`: `S = 1000`
     - Else if `Count < Threshold.wrapping_mul(10000)`: `S = 10000`
     - Else: `S = 100000`
  4. Return `1` if `Count % S == 0`, else `0`.
  - Binary implements division by `S` via exact 32-bit unsigned magic reciprocals (`0xCCCCCCCD >> 35`, `0x51EB851F >> 37`, `0x10624DD3 >> 38`, `0xD1B71759 >> 45`, and `0x4F8B588F` high-multiply with add-shift `>> 16` for `100000`), verified exact across `[0, 0xFFFFFFFF]`.
- **Note:** Contains 2 dead `int3` alignment bytes between early `ret` instructions (never reachable).
- **Python-verified test vectors:**
  - `(15, 10, 100)` → `False`, `(10, 10, 100)` → `True`, `(9, 10, 100)` → `True`, `(105, 10, 100)` → `False`
  - `(100, 10, 1000)` → `True`, `(250, 10, 1000)` → `False`, `(200, 10, 1000)` → `True`
  - `(2500, 10, 5000)` → `False`, `(2000, 10, 5000)` → `True`
  - `(25000, 10, 50000)` → `False`, `(20000, 10, 50000)` → `True`
  - `(250000, 10, 500000)` → `False`, `(200000, 10, 500000)` → `True`
  - `(1, 10, 0)` → `False`

### `NT-BATCH76-0008` — `WheaIsAltContextAllocPossible` (`0x65c9c0`, `.text`, `169 B`, Export, `argc = 3`)
- **Signature:** `BOOLEAN WheaIsAltContextAllocPossible(PVOID Thread, BOOLEAN CheckDetails, PULONG OutReason)` (`rcx`, `dl`, `r8`).
- **Behavior:**
  1. Initialize `*OutReason = 0` and local `state: u32 = 0`, `lo: u64 = 0`, `hi: u64 = 0`.
  2. If `CheckDetails == 0`, return `1` (`TRUE`).
  3. Compute `base = (*(u64*)(Thread + 0x180) & ~0xF) - 0x1A0`.
  4. Call `sub_1402ba550(*(u64*)(Thread + 0x180), &state, &lo, &hi)` (`0x2ba550`).
  5. Evaluate checks in exact order; on first failure set `*OutReason` and return `0` (`FALSE`):
     - If `(*(u32*)(Thread + 0x178) & 0x200) == 0`: `*OutReason = 12` (`0x0C`), return `0`.
     - If `*(u8*)(Thread + 0x29) == 0x0F`: `*OutReason = 10` (`0x0A`), return `0`.
     - If `state == 5`: `*OutReason = 13` (`0x0D`), return `0`.
     - If `base < lo || base >= hi`: `*OutReason = 14` (`0x0E`), return `0`.
  6. Otherwise return `1` (`TRUE`) with `*OutReason == 0`.

### `NT-BATCH76-0009` — `sub_1406a5818` (`0x6a5818`, `.text`, `1,025 B`, Internal, `argc = 1`)
- **Signature:** `void xpress_plain_decompress(XpressCtx *ctx)` (`rcx`).
- **Context struct layout (`XpressCtx`):**
  - `+0x00`: `out_target_end: *mut u8` (exact expected end; if output finishes here, sets `done_flag = 1`)
  - `+0x08`: `out_base: *mut u8` (start of output window; back-references cannot precede this)
  - `+0x10`: `out_fast_end: *mut u8` (fast-path guard where at least 8 bytes can be copied unchecked)
  - `+0x18`: `out_end: *mut u8` (hard output buffer end)
  - `+0x20`: `out_cur: *mut u8` (updated on return)
  - `+0x28`: `in_end_m1: *const u8` (tail byte-read guard)
  - `+0x30`: `in_cur: *const u8` (initial input cursor)
  - `+0x38`: `in_fast_end: *const u8` (fast-path input guard)
  - `+0x40`: `in_end_m2: *const u8` (tail 2-byte read guard)
  - `+0x48`: `in_end_m4: *const u8` (tail 4-byte flag-word read guard)
  - `+0x58`: `in_saved: *const u8` (updated on return and during match copy)
  - `+0x60`: `ok: u32` (`1` on success, `0` on malformed stream/bounds failure)
  - `+0x64`: `reached_target: u32` (set to `1` if `out_cur == out_target_end` at EOF)
- **Behavior:** Standard LZ77 / Xpress-plain block decompressor with 32-bit MSB-first flag words (sentinel bit shifted in via `flags = (raw_u32 << 1) | 1`):
  - **Flag bit `0` (literal):** Copy 1 byte from `in_cur++` to `out_cur++`.
  - **Flag bit `1` (match):** Read `u16 tok = le16(in_cur); in_cur += 2`.
    - `offset = (tok >> 3) + 1` (negated relative to `out_cur`: `match_src = out_cur - offset`). If `match_src < out_base`, fail (`ok = 0`).
    - `len_field = tok & 7`.
    - If `len_field < 7`: `match_len = len_field + 3` (`3..=9`).
    - If `len_field == 7`: read next 4-bit nibble from `nibble_ptr` (low nibble of newly read byte first, high nibble on next `len_field == 7`, alternating `nibble_ptr` between `NULL` and byte pointer).
      - If `nibble < 15`: `match_len = nibble + 10` (`10..=24`).
      - Else read `u8 b`. If `b < 255`: `match_len = b + 25` (`25..=279`).
      - Else read `u16 w`. If `w < 0x115` (`277`), fail (`ok = 0`). Else `match_len = w + 3` (`280..=65538`).
    - Copy `match_len` bytes from `match_src` to `out_cur` (byte-wise when overlapping or tail; 8-byte unrolled in fast path), clamping to `out_end` in the checked tail path.
  - On reaching `out_cur >= out_end` in the tail path: if `out_cur == out_target_end`, set `reached_target = 1`; store `in_saved = in_cur`, `out_cur`, and `ok = 1`.
  - Note: in the fast path, when `len_field <= 5`, the decoder unconditionally copies 8 bytes from `match_src` to `out_cur` and advances `out_cur` by `len_field + 3` (safe because `out_cur < out_fast_end`).

### `NT-BATCH76-0010` — `sub_1403d9af0` (`0x3d9af0`, `.text`, `924 B`, Internal, `argc = 2`)
- **Signature:** `u16 *select_pool_slot(PoolCtx *ctx, u32 bucket)` (`rcx`, `edx`).
- **Context struct layout (`PoolCtx`):**
  - `+0x308`: `flags: u32` (bit `0x20000` enables descriptor check; low byte non-zero forces effective entry bucket to `0`)
  - `+0x320`: `ext_ptr: *const Ext` (if `*(u64*)(ext_ptr + 0x1CF0) == 0`, reads `limit = (field_328 + 1) >> 1` and `start_idx = field_5b4`; else both `0`; `*(u64*)(ext_ptr + 0x1B68)` is a pointer to a contiguous array of inline **8-byte descriptor structs** (`desc_array`), and `*(u64*)(ext_ptr + 0x1CF8)` is a sentinel address pointer)
  - `+0x328`: `max_count: u32`
  - `+0x330`: `head_seq: u16`, `+0x334`: `tail_seq: u16` (initial best key = `(head_seq - tail_seq + 1) & 0x1FFF`)
  - `+0x358`: `slot_count: u32`
  - `+0x578`: `slots: *mut u16` (16-bit entries: bits `12..0` = count/weight, bits `15..13` = bucket)
  - `+0x5A0`: `bm_bits: u32`, `+0x5A8`: `bm_words: *const u32`, `+0x5B0`: `use_bitmap: u32`
  - `+0x5B4`: `cursor: u32` (updated to `(chosen_idx + 1) % slot_count` on success)
  - `+0x658 + 8*bucket`: `bucket_hint: u32` (slot index to skip when matching zero-weight slot of another bucket)
- **Behavior:**
  1. **Phase 1 (bitmap fast-path):** If `use_bitmap != 0 && limit != 0`, iterate all `0`-bit runs in the `u32` bitmap (`bm_words`, `bm_bits`). For each clear bit index `i`, skip if `(flags & 0x20000) != 0` and for `desc_addr = *(u64*)(ext_ptr + 0x1B68) + i * 8`, either `(*(u16*)desc_addr & 0x7FFF) != 0` or `desc_addr == *(u64*)(ext_ptr + 0x1CF8)` (address comparison against sentinel pointer). Compute `entry_bucket = (flags as u8 != 0) ? 0 : (slots[i] >> 13)`. If `entry_bucket == bucket`, select `slots[i]`, update `cursor`, and return `&slots[i]`.
  2. **Phase 2 (ring scan fallback):** Starting at `start_idx` and scanning up to `slot_count` entries modulo `slot_count`, apply the same descriptor filter and compute `weight = slots[i] & 0x1FFF`. Only consider entries with `weight < best_weight`.
     - If `entry_bucket == bucket`: remember candidate; return immediately if `weight == 0 || weight < limit`.
     - Else if `weight == 0 && i != bucket_hint[bucket]`: select and return immediately.
  3. On success, store `cursor = (chosen_idx + 1 == slot_count) ? 0 : chosen_idx + 1` and return `&slots[chosen_idx]`. If nothing matched (or `best` stayed on the stack sentinel), return `NULL`.

### `NT-BATCH76-0011` — `sub_14059be88` (`0x59be88`, `.text`, `716 B`, Internal, `argc = 5` **`GT4`**)
- **Signature:** `BOOLEAN merge_two_pfn_streams(MergeCtx *ctx, u64 *out_pfns, u64 *out_ptr, u32 *out_count, u64 *out_chunk_idx)` (`rcx`, `rdx`, `r8`, `r9`, `[entry_rsp+0x28]`).
- **Global:** `0xe0a9d0` (`u32`, initial `0x00200000` = `2 MiB` chunk stride `stride`).
- **Context struct layout (`MergeCtx`):**
  - Stream A (chosen code `2`): `+0xC0` end count, `+0xE0` byte offset, `+0xE8` ptr-table virtual byte offset (in the same `stride`-chunked space as `+0xE0`, advancing by `8 * n` per merged page), `+0xF0` cur count, `+0xF8` end chunk idx, `+0x270` bitmap ptr (`u64*`).
  - Stream B (chosen code `1`): `+0xC8` end count, `+0x100` byte offset, `+0x108` ptr-table virtual byte offset (in the same `stride`-chunked space as `+0x100`, advancing by `8 * n` per merged page), `+0x110` cur count, `+0x118` end chunk idx, `+0x280` bitmap ptr (`u64*`).
  - Shared: `+0xD8` base chunk idx, `+0x2F0` chunk-pointer table (`*const *const u64`, indexed by `base_chunk_idx + q`).
- **Behavior:**
  1. If `A.cur == A.end && B.cur == B.end`, set `*out_count = 0` and return `0`.
  2. Compute `(chunk_a, rem_a) = divmod(A.byte_off, stride)` and `(chunk_b, rem_b) = divmod(B.byte_off, stride)`. Clamp remaining counts to `min(end - cur, (stride - rem) >> 12)`.
  3. Merge loop (chooses stream `chosen` = `1` for B or `2` for A on the first iteration based on smaller next PFN `entry >> 12`, keeping the same stream while its next PFN stays `<=` the other stream's next PFN):
     - Next PFN lookup for a stream uses `(pq, pr) = divmod(ptr_off + 8 * n, stride)`, `chunk_base = ptr_table[base_chunk_idx + pq]`, `pfn = *(u64*)(chunk_base + pr) >> 12`.
     - Writes `pfn` to `out_pfns[n]`, sets bit `pfn` in the chosen stream's bitmap (`bts [bitmap], pfn`), decrements remaining count, and increments `n`.
  4. If `n == 0`, set `*out_count = 0` and return `0`.
  5. Writes `*out_chunk_idx = base_chunk + chunk`, `*out_ptr = chunks[chunk] + rem`, `*out_count = n`.
  6. Advances the chosen stream's `cur += n`, `byte_off += n << 12`, `ptr_off += n << 3`.
  7. Returns `1` iff the chosen stream exhausted its remaining chunk count **and** `end_chunk_idx == base_chunk + chunk`; otherwise returns `0`.

### `NT-BATCH76-0012` — `sub_140795650` (`0x795650`, `PAGE`, `670 B`, Internal, `argc = 9` **`GT4`**)
- **Signature:** `u16 *build_huffman_decode_table(const u8 *lengths, u32 _unused2, const u16 *sorted_syms, u32 num_syms, u32 root_bits, u32 shift_bits, SubTableNode *subtables, u32 _unused8, u16 *table)`
  - ABI mapping: `rcx = lengths`, `edx = _unused2` (overwritten to `0`), `r8 = sorted_syms`, `r9d = num_syms`, `[entry_rsp+0x28] = root_bits`, `[entry_rsp+0x30] = shift_bits`, `[entry_rsp+0x38] = subtables`, `[entry_rsp+0x40] = _unused8` (overwritten to `0`), `[entry_rsp+0x48] = table`.
- **Global:** `0x034880` (`.rdata`, verified exact 256-byte 8-bit reversal lookup table).
- **SubTableNode layout (16 bytes):** `+0x00: next: *mut SubTableNode`, `+0x08: prefix_code: u16`, `+0x0A: code_len: u16`, `+0x0C..0x0F`: unused padding.
- **Behavior:** Builds a canonical LSB-first Huffman decode lookup table of 16-bit entries `(symbol << 4) | (effective_len & 0xFF)`:
  1. **Single-symbol fast path (`num_syms == 1`):** Let `sym = sorted_syms[0]`, `entry = (sym << 4) | lengths[sym]`. Fill all `(1u16 << root_bits)` entries of `table` with `entry` and return `table`.
  2. **General path (`num_syms != 1`):** Maintain canonical code counter `code: u16`, table cursor `base_off: u32`, symbol index, and a strict **FIFO** singly-linked queue of pending subtable descriptors (`head`/`tail`; new `SubTableNode` allocated sequentially from `subtables` and appended via `tail->next = node; tail = node`, consumed in FIFO order as `excess` steps down toward `0`).
     - For each table level (root table first, then queued subtables while `excess > 0`):
       - Compute `cur_max_len = max(lengths[sorted_syms[sym_idx]], head ? head->code_len : 0)`, `tbl_max_len = max(cur_max_len, root_bits)`, `excess = (cur_max_len > root_bits) ? (cur_max_len - shift_bits) : 0`, `tbl_bits = tbl_max_len - excess`, and `code = 1u16 << tbl_bits`.
       - For each entry while `code != 0`: if `head != NULL && head->code_len > excess`, pop `head` and compute `entry = ((head->prefix_code << shift_bits) - excess - base_off) + head->code_len` (32-bit wrapping, stored as `u16`); else read next leaf `sym = sorted_syms[sym_idx++]`, `len = lengths[sym]`, and compute `entry = (sym << 4) - excess + len`. Compute `prev = code.wrapping_sub(1u16 << (tbl_max_len - entry_len))`, and while `code > prev`, decrement `code`, bit-reverse the low `tbl_bits` bits of `code` using the 256-byte lookup table at `0x34880`, and store `table[base_off + rev] = entry as u16`.
       - Append a new `SubTableNode` recording `prefix_code = base_off >> shift_bits`, `code_len = excess`, `next = NULL`, and advance `base_off += 1 << tbl_bits`.
  3. Return `table + (base_off - (1 << root_bits))`.
- **Note:** `rev(val, bits)` reverses the low `bits` bits of `val` (up to 16 bits) byte-by-byte via `0x34880`, then shifts right by `(8 - rem)` for the final partial byte.

### `NT-BATCH76-0013` — `sub_14081868c` (`0x81868c`, `PAGE`, `618 B`, Internal, `argc = 3`)
- **Signature:** `NTSTATUS canonicalize_wide_path(const wchar_t *src, wchar_t *dst, size_t dst_chars)` (`rcx`, `rdx`, `r8`).
- **Globals:** `0x01bb50` (`L"\\??\\"`), `0x03f1f4` (`L"\\\\"`).
- **Callees:** `wcschr` (`0x501530`), `wcsncmp` (`0x501770`), `RtlCopyMemory` (`0x6c3640`).
- **Behavior:**
  1. Compute `src_len = wcslen(src)`. If `dst_chars < src_len + 1`, return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
  2. Determine protected `prefix_len`:
     - If `wcschr(src, ':')` returns `p`, `prefix_len = (p - src) + 1`.
     - Else if `wcsncmp(src, L"\\??\\", 4) == 0`, `prefix_len = 4`.
     - Else if `wcsncmp(src, L"\\\\", 2) == 0`, `prefix_len = 2`.
     - Else if `wcschr(src, '\\')` returns `p`, `prefix_len = (p - src) + 1`.
     - Else `prefix_len = 1`.
  3. Copy `prefix_len` UTF-16 code units from `src` to `dst` via `memmove`. Initialize `read_idx = write_idx = prefix_len`.
  4. While `read_idx < src_len`:
     - **`'\\'` or `'/'`:** Emit `'\\'` if `write_idx == 0 || dst[write_idx - 1] != '\\'`.
     - **`'.'`:**
       - If at end of string, break.
       - If followed by `'\\'` or `'/'`, skip both characters (`read_idx += 2`).
       - Else if followed by `'.'` and then end-of-string or `'\\'`/`'/'`, pop the trailing component by walking `write_idx` backward (zeroing popped slots) across up to two `'\\'` delimiters without dropping below `prefix_len`; advance `read_idx` past `".."` (leaving any trailing separator to be emitted as `'\\'` on the next iteration).
       - Else if `src[read_idx + 2]` is `'\\'` or `'/'`, skip the single `'.'` (`QUIRK-BATCH76-0002`).
       - Else copy characters until `'\\'`, `'/'`, or end-of-string; if the copied component ends in a single trailing `'.'` (preceded by non-`'.'` with `write_idx >= 2`), strip that trailing `'.'`.
     - **Any other char:** Copy component characters until `'\\'`, `'/'`, or end-of-string, stripping a single trailing `'.'` as above.
  5. Write NUL terminator `dst[write_idx] = 0` and return `STATUS_SUCCESS` (`0`).
- **Python-verified test vectors:**
  - `(L"C:\\a\\b\\..\\c", 32)` → `0`, `L"C:\\a\\c"`
  - `(L"C:\\a\\b\\..", 32)` → `0`, `L"C:\\a"`
  - `(L"C:\\a//b/./c\\", 32)` → `0`, `L"C:\\a\\b\\c\\"`
  - `(L"\\??\\C:\\dir\\.\\file.", 32)` → `0`, `L"\\??\\C:\\dir\\file"`
  - `(L"\\\\server\\share\\x\\..\\y", 32)` → `0`, `L"\\\\server\\share\\y"`
  - `(L"C:\\a\\..\\..\\z", 32)` → `0`, `L"C:\\z"`
  - `(L"a\\b\\c", 4)` → `0xC0000023`

### `NT-BATCH76-0014` — `sub_140672b40` (`0x672b40`, `.text`, `553 B`, Internal, `argc = 3`)
- **Signature:** `size_t collect_tree_frames(u64 *out_frames, size_t max_count, u32 flags)` (`rcx`, `rdx`, `r8d`).
- **Globals:** `0xe30060` (BST root pointer), `0xe30100` (descriptor pointer array).
- **Node layout:** `+0x00: left`, `+0x08: right`, `+0x10: parent_tagged` (low 2 bits masked off with `& ~3`), `+0x18: region_id_raw` (masked with `& 0x3FFFFF`), `+0x20: bitmap_ptr` (`0x40000` bits = `0x8000` bytes; secondary flag bitmap begins at `+0x8000`).
- **Behavior:**
  1. Walk to the leftmost node starting from `*(Node**)0xe30060`. If empty, return `0`.
  2. Perform in-order BST traversal until `collected == max_count` or traversal ends:
     - Look up `desc = (*(u64**)0xe30100)[node.region_id_raw & 0x3FFFFF]`.
     - If `(desc & 7) == 4`: require `flags & 1 != 0`, set `mark_bit62 = 0`.
     - Else: require `flags & 2 != 0`, set `mark_bit62 = 1`.
     - Scan all set bits (`0..0x40000`) in `node.bitmap_ptr`. For each set bit `bit`:
       - Compute `frame = ((region_id << 18) + bit)`.
       - Merge bits `51..0` of `frame` into `out_frames[collected]` preserving existing bits `63..52` (`mask = 0xFFF0000000000000`).
       - If bit `bit` is set in secondary bitmap `node.bitmap_ptr + 0x8000`, OR in `1u64 << 63`.
       - If `mark_bit62 != 0`, OR in `1u64 << 62`.
       - Increment `collected`; return `collected` immediately when `collected == max_count`.
  3. Return `collected`.

### `NT-BATCH76-0015` — `sub_14042d5a4` (`0x42d5a4`, `.text`, `455 B`, Internal, `argc = 4`)
- **Signature:** `void copy_bitmap_range_ex(const RTL_BITMAP_EX *src, RTL_BITMAP_EX *dst, u64 dst_bit, u64 bit_count)` (`rcx`, `rdx`, `r8`, `r9`).
- **Struct layout (`RTL_BITMAP_EX`):** `+0x00: size_in_bits: u64`, `+0x08: buffer: *mut u8`.
- **Behavior:** Copies `bit_count` bits from `src` starting at bit `0` into `dst` starting at bit `dst_bit`, preserving all destination bits outside `[dst_bit, dst_bit + bit_count)`.
  1. **Byte-aligned fast path (`dst_bit & 7 == 0`):** Let `dst_byte = dst_bit >> 3`, `whole = bit_count >> 3`, `tail = bit_count & 7`. If `tail > 0`, masked-copy the low `tail` bits of `src.buffer[whole]` into `dst.buffer[dst_byte + whole]`. If `whole > 0`, call `RtlCopyMemory(dst.buffer + dst_byte, src.buffer, whole)`.
  2. **Unaligned `u64`-word path (`dst_bit & 7 != 0`):** Let `bit_off = dst_bit & 63`, `tail_bits = bit_count & 63`, `whole_words = bit_count >> 6`.
     - If `tail_bits != 0`, copy the trailing `tail_bits` bits from `src[whole_words]` into `dst[(dst_bit >> 6) + whole_words]` (splitting across `dst[... + 1]` if `tail_bits > 64 - bit_off`).
     - Walk `whole_words` backward from `whole_words - 1` down to `0`, shifting each 64-bit source word left by `bit_off` into the low destination word and right by `64 - bit_off` into the high destination word while preserving unaffected outer bits.

### `NT-BATCH76-0016` — `sub_1405f3e6c` (`0x5f3e6c`, `.text`, `442 B`, Internal, `argc = 2`)
- **Signature:** `u32 deflate_longest_match(DeflateState *s, u32 cur_match)` (`rcx`, `edx`).
- **Context struct layout (`DeflateState`):**
  - `+0x94`: `w_size: u32`, `+0x9C`: `w_mask: u32`, `+0xA0`: `window: *const u8`, `+0xB0`: `prev: *const u16`
  - `+0xE4`: `strstart: u32`, `+0xE8`: `match_start: u32` (output), `+0xEC`: `lookahead: u32`
  - `+0xF0`: `prev_length: i32`, `+0xF4`: `max_chain_length: u32`
  - `+0x104`: `good_match: u32`, `+0x108`: `nice_match: i32`
- **Behavior:** Standard zlib/Deflate hash-chain `longest_match`:
  1. `limit = (strstart > w_size - 0x106) ? strstart - (w_size - 0x106) : 0`.
  2. `chain_length = (prev_length >= good_match) ? max_chain_length >> 2 : max_chain_length`.
  3. `nice_match = min(nice_match, lookahead)`.
  4. Loop while `cur_match > limit && chain_length > 0`:
     - Quick reject if `window[cur_match + best_len] != scan_end`, `window[cur_match + best_len - 1] != scan_end_m1`, `window[cur_match] != window[strstart]`, or `window[cur_match + 1] != window[strstart + 1]`.
     - Compare up to `MAX_MATCH` (`258` = `0x102`) bytes in 8-byte unrolled steps.
     - If match length `len > best_len`: update `s->match_start = cur_match`, `best_len = len`. Stop if `len >= nice_match`. Update `scan_end_m1` and `scan_end`.
     - Advance `cur_match = prev[cur_match & w_mask]`; decrement `chain_length`.
  5. Return `min(best_len, lookahead)`.

### `NT-BATCH76-0017` — `sub_140acc8a0` (`0xacc8a0`, `PAGE`, `404 B`, Internal, `argc = 1`)
- **Signature:** `NTSTATUS grow_and_rehash_pool_table(PoolHashTable *t)` (`rcx`).
- **Context struct layout (`PoolHashTable`):**
  - `+0x04`: `meta: u32` (bits `4..0` = `mask_shift`; bits `31..5` = current bucket count)
  - `+0x08`: `buckets: *mut *mut Node` (sentinel empty bucket pointer is `(t as usize) | 1`)
  - `+0x20`: `free_list: *mut Node` (singly-linked list via `+0x00`)
- **Node layout:** `+0x00: next: *mut Node`, `+0x08: key: u64`, size `0x78` (`120` bytes).
- **Behavior:**
  1. Allocate `page = ExAllocatePool2(POOL_FLAG_NON_PAGED /*0x40*/, 0x1000, 0x66506343 /*'CcPf'*/)`. If `NULL`, return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`).
  2. Fill the first `0x100` bytes (32 `u64` buckets) with sentinel `(t as u64) | 1`.
  3. Compute `key_mask = (~0u64) << (meta & 31)`.
  4. For each existing bucket `0..(meta >> 5)`, walk its singly-linked list (terminating when `node & 1 != 0`), mask `v = node.key & key_mask`, decompose `v` into little-endian bytes `b[0..8]`, compute bucket index:
     - `idx = (5 * (b[6] - 3*b[3] + 3) + 3 * (3*b[1] - b[4]) - 7*b[5] - 11*b[2] + 13*b[0] + b[7]) & 0x1F`
     and prepend `node` to `page_buckets[idx]`.
  5. Update `t->buckets = page` and `t->meta = (meta & 0x1F) | 0x400` (32 buckets = `1024 >> 5`).
  6. Carve the remaining `0x1000 - 0x108 = 0xEF8` (`3,832`) bytes starting at `align_up(page + 0x100, 8) = page + 0x108` into **31** nodes of `0x78` (`120`) bytes each (`3832 / 120 = 31`, exact match to magic multiply `0x8888888888888889 >> 70`), pushing each onto `t->free_list`.
  7. Return `STATUS_SUCCESS` (`0`).
- **Python-verified hash vectors:**
  - `(key=0x0, mb=0)` → `15`
  - `(key=0x0102030405060708, mb=0)` → `19`
  - `(key=0x0102030405060708, mb=12)` → `12`
  - `(key=0xFFFFFFFFFFFFFFFF, mb=0)` → `23`
  - `(key=0x123456789ABCDEF0, mb=5)` → `23`

### `NT-BATCH76-0018` — `sub_140660dd4` (`0x660dd4`, `.text`, `404 B`, Internal, `argc = 2`)
- **Signature:** `NTSTATUS validate_section_table_header(const Header *hdr, u32 buf_len)` (`rcx`, `edx`).
- **Header layout (minimum size `0x74` = `116` bytes):**
  - `+0x04`: `total_size: u32`
  - `+0x14`: `sub_a: u16`, `+0x16`: `sub_b: u16`, `+0x18`: `hdr_len: u32`, `+0x1C`: `extra_len: u32`
  - `+0x24`: `sec_start: u32`, `+0x28`: `sec_size: u32`
  - `+0x2C`: `off0: u32`, `+0x30`: `cnt0: u16` (entry size `20` B)
  - `+0x38`: `off1: u32`, `+0x3C`: `cnt1: u16` (entry size `20` B)
  - `+0x44`: `off2: u32`, `+0x48`: `cnt2: u16` (entry size `20` B)
  - `+0x50`: `off3: u32`, `+0x54`: `cnt3: u16` (entry size `12` B)
  - `+0x5C`: `off4: u32`, `+0x60`: `cnt4: u16` (entry size `20` B)
  - `+0x68`: `off5: u32`, `+0x6C`: `tail_size: u32`, `+0x70`: `tail_elem: u16`, `+0x72`: `tail_cnt: u16`
- **Behavior:** Returns `STATUS_SUCCESS` (`0`) or `0xC00000E4` after checking in order:
  1. `buf_len != 0`, `total_size != 0`, `total_size <= buf_len`, `buf_len >= 0x74`, `total_size >= 0x74`.
  2. `sec_start + sec_size <= total_size` (see `QUIRK-BATCH76-0001`).
  3. `tail_cnt != 0` and `(tail_elem as u32) * (tail_cnt as u32) == tail_size`.
  4. `hdr_len == (sub_a as u32) + (sub_b as u32)` and `sec_start == hdr_len + extra_len` (32-bit wrapping).
  5. Monotonic offsets: `sec_start <= off0 <= off1 <= off2 <= off3 <= off4 <= off5`.
  6. Section bounds: `off0 + 20*cnt0 <= off1`, `off1 + 20*cnt1 <= off2`, `off2 + 20*cnt2 <= off3`, `off3 + 12*cnt3 <= off4`, `off4 + 20*cnt4 <= off5`, and `off5 + tail_size <= total_size` (see `QUIRK-BATCH76-0001`).
- **`QUIRK-BATCH76-0001` (Win11 26H2 `10.0.26100.9457`):** On every `off + size` addition in steps 2 and 6, if the 32-bit unsigned sum overflows (`sum < off`), the binary branches directly to its `STATUS_SUCCESS` (`0`) epilogue instead of `0xC00000E4`.

### `NT-BATCH76-0019` — `sub_14064a73c` (`0x64a73c`, `.text`, `399 B`, Internal, `argc = 3`)
- **Signature:** `u64 count_interval_bst_gaps(const IntervalTree *tree, u64 start, u64 end)` (`rcx`, `rdx`, `r8`).
- **Layouts:**
  - `tree`: `+0x28`: `root: *const Node`, `+0x30`: `flags: u8` (bit 0 = XOR-encoded child links: `child = raw_child ^ node_addr` when `raw_child != 0`), `+0x40`: `granularity: u64` (power of 2).
  - `Node`: `+0x00: left`, `+0x08: right`, `+0x10: parent_tagged` (low 2 bits masked off with `& ~3`), `+0x18: lo: u64`, `+0x20: hi: u64` (inclusive interval `[lo, hi]`).
- **Behavior:** Counts uncovered granularity-aligned chunks in the range `[align_down(start, G), align_up(end, G))` across all intervals in the BST:
  1. Compute `cur = start & ~(G - 1)` and `limit = end + (G - ((end + G) & (G - 1)))`.
  2. Find the first node overlapping or immediately following `start` (handling XOR-encoded child links if `flags & 1 != 0`).
  3. While `node != NULL`:
     - If `node.lo > cur`:
       - If `node.lo >= limit`, break.
       - Add `(node.lo - cur) / G` to `total`.
     - Set `cur = node.hi + 1`.
     - If `end <= node.hi`, break.
     - Advance `node` to its in-order BST successor (plain pointers, matching the binary).
  4. If `end >= cur`: add trailing aligned chunk count `((end - cur) + (G - (((end - cur + 1) + G - 1) & (G - 1)))) / G` to `total`.
  5. Return `total`.

### `NT-BATCH76-0020` — `sub_1405e586c` (`0x5e586c`, `.text`, `389 B`, Internal, `argc = 1`)
- **Signature:** `void compute_xsave_layout(XStateConfig *cfg)` (`rcx`).
- **Context struct layout (`XStateConfig`):**
  - `+0x00`: `enabled_mask: u64`
  - `+0x08`: `user_mask_filtered: u64` (output: `enabled_mask & 0xBFFFFFFFFFFFFFEF`, clears bits 4 and 62)
  - `+0x10`: `size_std: u32` (output, starts at `0x240`)
  - `+0x14`: `flags: u32` (bit 1 = `XSAVEC`/compacted layout enabled)
  - `+0x18 + 8*i`: `{ offset: u32, size: u32 }` for component `i` in `0..64`
  - `+0x218`: `supervisor_mask: u64`
  - `+0x220`: `align_mask: u64`
  - `+0x228`: `size_compacted: u32` (output, starts at `0x240`)
  - `+0x22C + 4*i`: `compacted_size: u32` for component `i` in `2..64`
  - `+0x330`: `cet_mask_filtered: u64` (output: `supervisor_mask & 0x800`)
  - `+0x338`: `xstate_mask_338: u64` (updated in place with `&= enabled_mask`)
  - `+0x340`: `size_no_cet_u: u32` (output, starts at `0x240`, excludes component `18`)
- **Behavior:**
  1. Initialize `size_std = size_compacted = size_no_cet_u = 0x240`.
  2. **Compacted path (`flags & 2 != 0`):**
     - For `i = 2..64` where bit `i` is set in `enabled_mask`: if bit `i` is set in `align_mask`, align `size_std` up to 64 bytes; record `cfg.features[i].offset = size_std`; add `cfg.features[i].size` to `size_std`.
     - For `i = 2..64` where bit `i` is set in `enabled_mask | supervisor_mask`: align `size_compacted` if `align_mask` bit `i` is set and add `compacted_size[i]`; do the same for `size_no_cet_u` **except** when `i == 18`.
  3. **Non-compacted path (`flags & 2 == 0`):**
     - For `i = 0..64` where bit `i` is set in `enabled_mask`: `size_std = max(size_std, features[i].offset + features[i].size)` (32-bit wrapping add).
     - Set `size_compacted = size_no_cet_u = size_std`.
  4. Finalize masks: `cfg.xstate_mask_338 &= enabled_mask`, `cfg.user_mask_filtered = enabled_mask & 0xBFFFFFFFFFFFFFEF`, `cfg.cet_mask_filtered = supervisor_mask & 0x800`.
- **Python-verified test vectors:**
  - Compacted `{2: 256, 5: 64, 18: 16}`, `align = {2, 5}`, `sup = 0x800` → `size_std = 912`, `size_compacted = 912`, `size_no_cet_u = 896`, `offsets = {2: 576, 5: 832, 18: 896}`, `user_mask = 0x40024`, `cet_mask = 0x800`.
  - Non-compacted `{0: (0, 512), 2: (0x240, 256)}` → `size_std = size_compacted = size_no_cet_u = 832`, `user_mask = 5`, `cet_mask = 0`.
