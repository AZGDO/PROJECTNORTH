# NT-BATCH91-0001 — Clean-Room Behavioral Specifications (Registry Root-Index Subkey Binary Search, Memory-Manager Subsection File-Extent Acquisition & Commit, Two-Bucket AVL VA-Range Reclamation Worker, Asynchronous Registry Hive Loader System Thread, ETW String-Filter Hash-Table Builder, Thread Suspend-and-Deep-Unwait Routine, PnP Virtual/Software Child Device Reconciler, Object-Manager Target-Process Handle Duplicator & Scheduler/QoS Telemetry Context Initializer)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH91-0001` (items `NT-BATCH91-0001`..`NT-BATCH91-0009`, 9 functions, 0 co-specced helpers) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Source dossier | `analysis/corpus/wave1/batch91.txt` (pre-audited wave-1 shard; 0 overlaps with `pn_fast1259`, `NT-BATCH89`, or `batch90..139`) |
| Primary evidence class | `decompiler-derived` (machine-code behavioral analysis from pre-audited dossier; `official` for WDK-documented `UNICODE_STRING`, `STRING`, `LIST_ENTRY`, `RTL_BALANCED_NODE`, `DEVICE_OBJECT`, `IoCreateDevice`, `FsRtlGetFileExtents`, `RtlCompareUnicodeStrings`, `KeQueryPerformanceCounter`, `ExAllocatePool2`, `ExFreePoolWithTag`, `KUSER_SHARED_DATA` layout, and `[MS-ERREF]` `NTSTATUS` contracts; `target-binary-fact` for PE section, `.pdata`/native byte sizes, global RVAs, and literal tables; clean-room prose, tables, formulas, and verified concrete test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch91`) — see important audit notes below regarding `KUSER_SHARED_DATA` fixed VAs in `0006`/`0009`, `rdtsc` in `0002`, and LTCG register-carry call sites in `0002`/`0004`/`0007` |

> [!IMPORTANT]
> **Analyst Audit Findings Beyond Dossier Header:**
> 1. **Pre-audited binary gates:** All 9 functions have `safe = 1`, `UNWIND_INFO flags = 0` (0 SEH/handlers), 0 exports, 0 base `.reloc` entries, 0 DVRT entries, 0 floating-point arithmetic, 0 `fs:`/CR/DR/`rdmsr`/`wrmsr`/indirect calls or jumps, `nat == pdata - 1` across all 9, and `preserve_rax = 0` across all 9.
> 2. **Fixed-VA `KUSER_SHARED_DATA` reads (CRITICAL):** Two functions perform direct 64-bit loads from canonical `KUSER_SHARED_DATA` virtual addresses encoded as negative signed 64-bit immediates:
>    - `NT-BATCH91-0006` (`0x265dc4`) reads `0xFFFFF78000000008` (`KUSER_SHARED_DATA.InterruptTime`) and `0xFFFFF78000000014` (`KUSER_SHARED_DATA.SystemTime`).
>    - `NT-BATCH91-0009` (`0x468a54`) reads `0xFFFFF78000000320` (`KUSER_SHARED_DATA.TickCountQuad`) three times.
> 3. **Hardware timestamp counter (`rdtsc`) & atomics / fastfail:**
>    - `NT-BATCH91-0002` (`0xac2444`) executes `rdtsc` to seed initial extent-buffer capacity (`8..=15`).
>    - `NT-BATCH91-0003` (`0x678d80`), `NT-BATCH91-0004` (`0x7f3d60`), `NT-BATCH91-0006` (`0x265dc4`), and `NT-BATCH91-0007` (`0xac7d14`) execute atomic read-modify-write instructions (`lock inc/dec/add/xadd/bts/and/or`); `0003` and `0006` emit `int 0x29` fast-fail code `3` (`FAST_FAIL_CORRUPT_LIST_ENTRY`) on corrupted doubly-linked list links; `0006` executes `pause` inside its spinlock backoff loops.
> 4. **MSVC LTCG / IPA call-site optimizations:** `NT-BATCH91-0002` (`0x7fe958`, `0x67ee44`), `NT-BATCH91-0004` (`0x66b4f8`), and `NT-BATCH91-0007` (`0x5a9074`, `0x5a8d78`, `0x5a8e60`) omit reloading dead or IPA-preserved argument registers at specific call sites. Exact register contracts are documented per function.
> 5. **`GT4` (`argc > 4`) count:** **3 functions** — `NT-BATCH91-0001` (`argc = 5`), `NT-BATCH91-0002` (`argc = 6`), and `NT-BATCH91-0008` (`argc = 5`).

---

## 1. Summary Matrix

### 1.1 Main 9-Function Roster (**10,432 B `.pdata` / 10,423 B native** — 6 `PAGE`, 3 `.text`, **3 `GT4`**, **0 `preserve_rax != 0`**)

| Spec ID | RVA | Name | `.pdata` | `nat` | `sec` | `argc` | `GT4` | `preserve_rax` | Callees (`nb_fast_*` marked `*`; all others via `CALL_VA`) |
|---|---|---|---:|---:|---|---:|---|---:|---|
| `NT-BATCH91-0001` | `0x865e30` | `sub_140865e30` | **2,695 B** | 2,694 B | `PAGE` | **5** | **Yes** | `0` | `0x85d200*`, `0x85d250*`, `0x85d420`, `0x85e4e0*`, `0x8651c0*`, `0x8651e0`, `0x867690` (`RtlUpcaseUnicodeChar`), `0x88f680`, `0x95d240*` (`RtlCompareUnicodeStrings`) |
| `NT-BATCH91-0002` | `0xac2444` | `sub_140ac2444` | **1,500 B** | 1,499 B | `PAGE` | **6** | **Yes** | `0` | `0x2acc2c`, `0x2d1a10`, `0x316df8`, `0x3ca220`, `0x4370b4*`, `0x438970`, `0x49f978`, `0x4ddd10`, `0x580a10` (`FsRtlGetFileExtents`), `0x67db7c`, `0x67dfa8`, `0x67ea40`, `0x67ee44`, `0x67f4dc`, `0x696928`, `0x7f89b4`, `0x7fe958`, `0x7feb44`, `0x7fecfc`, `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH91-0003` | `0x678d80` | `sub_140678d80` | **1,182 B** | 1,181 B | `.text` | 1 | No | `0` | `0x28e100` (`KeShouldYieldProcessor`), `0x2ad370*` (`RtlAvlRemoveNode`), `0x300ed0*`, `0x3012a0*` (`ExAcquireSpinLockExclusive`), `0x3156a0`, `0x3156d0`, `0x316728`, `0x3167d4`, `0x3fe200`, `0x4585f8`, `0x49fb4c`, `0x4d3558`, `0x672a58`, `0x6792b0`, `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH91-0004` | `0x7f3d60` | `sub_1407f3d60` | **1,041 B** | 1,040 B | `PAGE` | 1 | No | `0` | `0x4035a0`, `0x42fea0`, `0x46e5a4`, `0x4764a0` (`SeFreePrivileges`), `0x491744`, `0x66b4d8`, `0x66b4f8`, `0x6c3640*` (`RtlCopyMemory`), `0x7e6abc`, `0x7f35ec`, `0x7f38c8`, `0x7f3a68`, `0x7f3acc`, `0x7f4178`, `0x99b750`, `0x99bad8`, `0x9a66c4`, `0x9ce410` (`PsTerminateSystemThread`) |
| `NT-BATCH91-0005` | `0xa105bc` | `sub_140a105bc` | **924 B** | 923 B | `PAGE` | 2 | No | `0` | `0x501060*` (`strnlen`), `0x6c3640*` (`RtlCopyMemory`), `0xa110b4`, `0xb800f0*` (`ExAllocatePool2`), `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH91-0006` | `0x265dc4` | `sub_140265dc4` | **850 B** | 849 B | `.text` | 2 | No | `0` | `0x2056d0`, `0x22b530*`, `0x22b560*`, `0x25dd60`, `0x2643f0`, `0x2c94a0`, `0x2e87a0`, `0x30a8a0` |
| `NT-BATCH91-0007` | `0xac7d14` | `sub_140ac7d14` | **798 B** | 797 B | `PAGE` | 2 | No | `0` | `0x219220` (`PsReferenceSiloContext`), `0x286bb0` (`IoDeleteDevice`), `0x2bbbd0*` (`ObfDereferenceObject`), `0x463050*` (`RtlInitUnicodeStringEx`), `0x4a0cd0` (`IoInvalidateDeviceRelations`), `0x5a8d78`, `0x5a8e60`, `0x5a9074`, `0x87efa0` (`ObSetSecurityObjectByPointer`), `0x8e65f0`, `0x98afa0`, `0x9b62b0` (`IoCreateDevice`), `0xa59c08`, `0xa5a364`, `0xaa2574`, `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH91-0008` | `0x8a74a8` | `sub_1408a74a8` | **737 B** | 736 B | `PAGE` | **5** | **Yes** | `0` | `0x219f10*` (`ObfReferenceObjectWithTag`), `0x2ba160*` (`ObfDereferenceObjectWithTag`), `0x3cb2f0*` (`ExfReleaseRundownProtection`), `0x436ed0`, `0x86b880`, `0x873350`, `0x876030`, `0x88ba1c`, `0x8a7790`, `0x8a8ac0`, `0x9b1b50` (`SeAuditingWithTokenForSubcategory`), `0xa5e41c`, `0xac59c8` |
| `NT-BATCH91-0009` | `0x468a54` | `sub_140468a54` | **705 B** | 704 B | `.text` | 2 | No | `0` | `0x36de20` (`KeQueryPerformanceCounter`), `0x468d1c`, `0x6c3a40*` (`memset`) |

### 1.2 `GT4` (`argc > 4`) Functions (3 total)

1. `NT-BATCH91-0001` (`0x865e30`, `sub_140865e30`): **`argc = 5`** (`rcx = hive`, `rdx = root_index`, `r8 = search_unicode`, `r9 = search_ansi`, `[entry_rsp+0x28] = out_cell`).
2. `NT-BATCH91-0002` (`0xac2444`, `sub_140ac2444`): **`argc = 6`** (`rcx = subsection`, `edx = page_index`, `r8 = context_arg`, `r9d = page_count`, `[entry_rsp+0x28] = flags`, `[entry_rsp+0x30] = arg6`).
3. `NT-BATCH91-0008` (`0x8a74a8`, `sub_1408a74a8`): **`argc = 5`** (`rcx = dup_ctx`, `rdx = dst_process`, `r8b = access_mode`, `r9 = out_handle`, `[entry_rsp+0x28] = out_access`).

---

## 2. Global RVAs, Fixed Virtual Addresses & Shared Constants

### 2.1 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Initial / Static Bytes | Type & Behavioral Role | Used By |
|---|---|---|---|---|
| `0x10660` | `.rdata` | `FF` × 16 | `[u64; 2]` = `[u64::MAX, u64::MAX]` — Initial per-bucket remaining-node scan cap. | `0003` |
| `0x26e50` | `.rdata` | `a6 04 00 00 04 01 a6 04 ...` | `EVENT_DESCRIPTOR` (ID `0x04a6`) passed to ETW trace helper `0x5a9074`. | `0007` |
| `0x270e0` | `.rdata` | `a7 04 00 00 04 02 a6 04 ...` | `EVENT_DESCRIPTOR` (ID `0x04a7`) passed to ETW trace helper `0x5a8e60`. | `0007` |
| `0xaf3420` | `PAGE` | `5c 00 00 00` | UTF-16LE string literal `L"\\"` (path separator for `0x98afa0`). | `0007` |
| `0xaf3560` | `PAGE` | `00 00` | UTF-16LE empty string literal `L""` (fallback trace string when node pointer is cleared). | `0007` |
| `0xe372c0` | `.data` | BSS (`0`) | Bucket 0 AVL tree root (`0xe372d0 - 0x10`). Bucket 1 is at `+0x40` (`0xe37300`). | `0003` |
| `0xe372c8` | `.data` | BSS (`0`) | Bucket 0 `total_count: u64` (`0xe372d0 - 0x08`). Bucket 1 at `0xe37308`. | `0003` |
| `0xe372d0` | `.data` | BSS (`0`) | Bucket 0 `secondary_count: u64` (base pointer for 2-element stride-`0x40` bucket array). Bucket 1 at `0xe37310`. | `0003` |
| `0xe372d8` | `.data` | BSS (`0`) | Bucket 0 `node_count: u64` (`0xe372d0 + 0x08`). Bucket 1 at `0xe37318`. | `0003` |
| `0xe372e0` | `.data` | BSS (`0`) | Bucket 0 persistent `cursor_key: u64` (`0xe372d0 + 0x10`). Bucket 1 at `0xe37320`. | `0003` |
| `0xe37350` | `.data` | BSS (`0`) | `EX_SPIN_LOCK` (`u32`) guarding final threshold check and work-item flag clear; also loop-end pointer for `0xe372d0 + 2*0x40`. | `0003` |
| `0xe37360` | `.data` | BSS (`0`) | Loop-end sentinel `0xe372e0 + 2*0x40` when writing back `cursor_key[0..2]`. | `0003` |
| `0xef0064` | `.data` | BSS (`0`) | `u8` ETW/trace enable bitmask; bit 6 (`0x40`) gates calls to `0x5a9074`, `0x5a8d78`, and `0x5a8e60`. | `0007` |
| `0xf0f3f8` | `.data` | BSS (`0`) | `*const u8` (`ObpKernelHandleTable`) — Compared against target handle table pointer to detect kernel-handle table. | `0008` |
| `0xf8a0e0` | `.data` | BSS (`0`) | `*mut DRIVER_OBJECT` — Driver object passed to `IoCreateDevice`. | `0007` |
| `0xf8bc38` | `.data` | BSS (`0`) | `*const u8` — Global container pointer; `*(ptr*)(*0xf8bc38 + 0x20)` is compared against `target_dev`. | `0007` |
| `0xfc52ac` | `ALMOSTRO` | `FF FF FF FF` | `u32` (`HvlLongSpinCountMask`) — Bitwise AND mask against spin iteration counter for hypervisor long-spin notification. | `0006` |
| `0xfc6ae0` | `ALMOSTRO` | `00 00 00 00` | `u32` (`KeMaximumIncrement`) — Tick increment in 100 ns units used in tick-scaling formula. | `0009` |
| `0xfc6af8` | `ALMOSTRO` | `00 00 00 00` | `u32` (`HvlEnlightenments`) — Bit 6 (`0x40`) enables hypervisor long-spin yield helper (`0x22b560`/`0x22b530`). | `0006` |
| `0xfc6b50` | `ALMOSTRO` | `00 00 00 00` | `u32` — Handle-tracing bitmask; bit 6 (`0x40`) gates `0xa5e41c` on successful handle duplication. | `0008` |
| `0xfc6e8c` | `ALMOSTRO` | `00` | `u8` (`ObHeaderCookie`) — XOR cookie used to decode `OBJECT_HEADER.TypeIndex`. | `0008` |
| `0xfc7020` | `ALMOSTRO` | `00 00 00 00` | `u32` — Global gate (`!= 0` disables deep-unwait path in `0006`). | `0006` |
| `0xfc7840` | `ALMOSTRO` | BSS (`0`) | `[*const OBJECT_TYPE; 256]` (`ObTypeIndexTable`) — Indexed by decoded `u8` type index. | `0008` |
| `0xfcf240` | `CACHEALI` | `00 00 00 00` | `u32` — Global epoch/sequence counter read after full memory barrier on exclusive lock upgrade. | `0003` |

### 2.2 Fixed Virtual Addresses (`KUSER_SHARED_DATA`)

| Canonical VA | Signed 64-bit Encoding | Width | `KUSER_SHARED_DATA` Field | Used By |
|---|---|---|---|---|
| `0xFFFFF78000000008` | `-0x87ffffffff8` | `u64` | `InterruptTime` (100 ns monotonic interrupt time) | `0006` |
| `0xFFFFF78000000014` | `-0x87fffffffec` | `u64` | `SystemTime` (100 ns wall-clock system time) | `0006` |
| `0xFFFFF78000000320` | `-0x87ffffffce0` | `i64` | `TickCountQuad` (64-bit system tick count) | `0009` |

### 2.3 Key Status Codes, Sentinels & Pool Tags (`official` / `target-binary-fact`)

| Constant | Hex | Meaning | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | Success | `0002`, `0004`, `0005`, `0008` |
| `STATUS_PENDING` | `0x00000103` | Required intermediate status from `0x7f4178` | `0004` |
| `STATUS_UNSUCCESSFUL` | `0xC0000001` | Empty extents rejected when `flags & 0x40` or `mode == 1` | `0002` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | Invalid filter descriptor, length, count, or malformed strings | `0005` |
| `STATUS_NO_MEMORY` | `0xC0000017` | Pool allocation failure | `0005` |
| `STATUS_CONFLICTING_ADDRESSES` | `0xC0000018` | `(flags & 0x40) != 0 && out_u32_flag > 1` | `0002` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | Extent/resource/handle allocation failure | `0002`, `0008` |
| `STATUS_PROCESS_IS_TERMINATING` | `0xC000010A` | Target process handle table unavailable (`0x8a7790` returned `NULL`) | `0008` |
| `STATUS_... (0xC0000189)` | `0xC0000189` | Invalid manager state (`!= 1` or `!= 2`) | `0004` |
| `STATUS_... (0xC000020A)` | `0xC000020A` | Normalized to `STATUS_SUCCESS` (`0`) after `0x67ee44` error | `0002` |
| `STATUS_... (0xC0000427)` | `0xC0000427` | Extent buffer validation (`0x7f89b4`) returned `0` | `0002` |
| `STATUS_... (0xC0000434)` | `0xC0000434` | Lock-upgrade retry trigger (restarts outer loop) | `0002` |
| `HCELL_NIL` | `0xFFFFFFFF` | Invalid / not-found hive cell index | `0001` |
| `CM_INDEX_ERROR` | `0x80000000` | Error return sentinel (cell map failure or compare returned `2`) | `0001` |
| `FAST_FAIL_CORRUPT_LIST_ENTRY` | `0x00000003` | `int 0x29` fast-fail code on `LIST_ENTRY` link integrity violation | `0003`, `0006` |
| `KERNEL_HANDLE_MASK` | `0xFFFFFFFF80000000` | Bitmask OR'd into handles inserted into `ObpKernelHandleTable` | `0008` |
| Pool tags | `0x3446694D` (`'MiF4'`), `0x36394D43` (`'CM96'`), `0x37394D43` (`'CM97'`), `0x46777445` (`'EtwF'`), `0x57706E50` (`'PnpW'`), `0x6E48624F` (`'ObHn'`), `0x746C6644` (`'Dflt'`) | Allocation / reference / lookup tags | `0002`, `0004`, `0005`, `0007`, `0008` |

---

## 3. Detailed Behavioral Specifications

---

### `NT-BATCH91-0001` — `sub_140865e30` (`0x865e30`, `PAGE`, 2,695 B `.pdata`, 2,694 B `nat`)

- **Evidence class:** `decompiler-derived` (`official` `UNICODE_STRING`/`STRING` and `RtlUpcaseUnicodeChar`/`RtlCompareUnicodeStrings` contracts; `target-binary-fact` for hive/index/key-node offsets).
- **Functional summary:** Binary search over a registry hive root index cell (`'ri'`) to locate the child leaf index (`'lf'`, `'lh'`, or `'li'`) that contains or bounds a case-insensitive target subkey name (supplied as either UTF-16LE `UNICODE_STRING` or optional 8-bit compressed `STRING`). Returns the 0-based index into `root_index.List[]` (or `0x80000000` on error) and writes the child leaf's `HCELL_INDEX` (or `HCELL_NIL = 0xFFFFFFFF`) to `*out_cell`.
- **Exact Signature (`argc = 5`, `GT4`, `preserve_rax = 0`):**
  - `fn(hive: *mut u8, root_index: *const u8, search_unicode: *const u8, search_ansi: *const u8, out_cell: *mut u32) -> u32`
  - Argument positions: `rcx = hive`, `rdx = root_index`, `r8 = search_unicode`, `r9 = search_ansi` (nullable), `[entry_rsp + 0x28] = out_cell`.

#### Struct Offsets & Widths

| Base Pointer | Offset | Width | Field / Meaning |
|---|---:|---:|---|
| `hive` (`rcx`) | `+0x8c` | `u32` (byte tested `& 0x01`) | Hive flags: bit 0 (`0x01`) selects flat/alternate cell mapper (`0x85d200` / release `0x8651c0`) vs normal paged mapper (`0x85d250` / release `0x85e4e0`). |
| `root_index` (`rdx`) | `+0x02` | `u16` | `Count`: number of child leaf cells (`>= 1` assumed; `high = Count - 1`). |
| `root_index` (`rdx`) | `+0x04 + 4*i` | `u32` | `List[i]`: `HCELL_INDEX` of child leaf `i`. |
| `search_unicode` (`r8`) | `+0x00` | `u16` | `Length` in bytes (`char_count = Length >> 1`). |
| `search_unicode` (`r8`) | `+0x08` | `*const u16` | `Buffer` of UTF-16LE code units. |
| `search_ansi` (`r9`, nullable) | `+0x00` | `u16` | `Length` in bytes (`char_count = Length`). |
| `search_ansi` (`r9`, nullable) | `+0x08` | `*const u8` | `Buffer` of 8-bit compressed name bytes. |
| `leaf` (mapped cell) | `+0x00` | `u16` | `Signature`: `0x666C` (`'lf'`), `0x686C` (`'lh'`), or other (plain `'li'`). Fast/hash test: `((Signature - 0x666C) & 0xFDFF) == 0`. |
| `leaf` (mapped cell) | `+0x02` | `u16` | `Count`: number of subkey entries in this leaf (`last = Count - 1`). |
| `leaf` (`'lf'` / `'lh'`) | `+0x04 + 8*j` | `u32` | `List[j].Cell`: `HCELL_INDEX` of subkey `CM_KEY_NODE`. |
| `leaf` (`'lf'`) | `+0x08 + 8*j` | `[u8; 4]` | `List[j].NameHint`: up to 4 NUL-terminated ASCII/Latin-1 prefix bytes of subkey name. |
| `leaf` (`'li'` / other) | `+0x04 + 4*j` | `u32` | `List[j]`: `HCELL_INDEX` of subkey `CM_KEY_NODE`. |
| `key_node` (mapped cell) | `+0x02` | `u16` (byte tested `& 0x20`) | `Flags`: bit 5 (`0x20`, `KEY_COMP_NAME`) indicates 8-bit compressed name; clear indicates UTF-16LE name. |
| `key_node` (mapped cell) | `+0x48` | `u16` | `NameLength` in bytes (`NameLength` bytes if compressed, `NameLength >> 1` UTF-16LE code units if uncompressed). |
| `key_node` (mapped cell) | `+0x4c` | `[u8]` / `[u16]` | Inline subkey name buffer. |
| `CellRef` (8-byte stack local) | `+0x00` | `u32` | Initialized to `0xFFFFFFFF` (`HCELL_NIL`) before each map call. |
| `CellRef` (8-byte stack local) | `+0x04` | `u32` | Initialized to `0` before each map call. |

#### Helper Operations & Callees

- **Cell mapping (`MapCell(hive, cell_idx, &ref_ctx) -> *const u8`)**:
  - If `(*(u8*)(hive + 0x8c) & 0x01) != 0`: call `nb_fast_sub_14085d200(hive, cell_idx, &ref_ctx)`.
  - Else: call `nb_fast_sub_14085d250(hive, cell_idx, &ref_ctx)`.
- **Cell release (`ReleaseCell(hive, &ref_ctx)`)**:
  - If `(*(u8*)(hive + 0x8c) & 0x01) != 0`: call `nb_fast_sub_1408651c0(hive, &ref_ctx)`.
  - Else: call `nb_fast_sub_14085e4e0(hive, &ref_ctx)`.
- **Upcase helper (`UpcaseChar(c: u16) -> u16`)**:
  - If `c < 0x61`: return `c`.
  - If `c <= 0x7a`: return `c - 0x20` (`c.wrapping_add(0xFFE0)`).
  - Else (`c > 0x7a`): return `CALL_VA(0x867690 /* RtlUpcaseUnicodeChar */, c) as u16`.
- **Full Key-Node Compare (`CompareKeyNode(search_unicode, search_ansi, key_node) -> i32`)** (returns `< 0`, `0`, or `> 0` for `search - key`):
  1. **Compressed `key_node` (`(*(u8*)(key_node + 0x02) & 0x20) != 0`)**:
     - If `search_ansi != NULL`: return `CALL_VA(0x88f680, search_ansi.Buffer, search_ansi.Length, key_node + 0x4c, key_node.NameLength) as i32`.
     - Else (`search_ansi == NULL`): iterate `u16` units of `search_unicode` (`len1 = Length >> 1`) against `u8` bytes of `key_node + 0x4c` (`len2 = NameLength`):
       - While `len1 != 0 && len2 != 0`: load `c1: u16` and `c2: u16 = *p2 as u16`; if `c1 != c2`, compute `d = (UpcaseChar(c1) as i32) - (UpcaseChar(c2) as i32)`; if `d != 0`, return `d`. Decrement `len1`, `len2`.
       - Return `(len1 as i32) - (len2 as i32)`.
  2. **Uncompressed UTF-16LE `key_node` (`(*(u8*)(key_node + 0x02) & 0x20) == 0`)**:
     - If `search_ansi == NULL`: return `nb_fast_RtlCompareUnicodeStrings(search_unicode.Buffer, search_unicode.Length >> 1, key_node + 0x4c, key_node.NameLength >> 1, 1)`.
     - Else (`search_ansi != NULL`): iterate `u16` units of `key_node + 0x4c` (`len_k = NameLength >> 1`) against `u8` bytes of `search_ansi` (`len_s = search_ansi.Length`):
       - While `len_k != 0 && len_s != 0`: load `ck: u16` and `cs: u16 = *ps as u16`; if `ck != cs`, compute `d = (UpcaseChar(ck) as i32) - (UpcaseChar(cs) as i32)`; if `d != 0`, return **`-d`** (negated so sign is `search - key`). Decrement `len_k`, `len_s`.
       - Return **`-((len_k as i32) - (len_s as i32))`**.

#### Exact Control Flow & Return Semantics

1. Initialize `low: u32 = 0`, `high: u32 = (*(u16*)(root_index + 0x02) as u32).wrapping_sub(1)`, and `leaf_ref = { 0xFFFFFFFF, 0 }`.
2. **Main Binary-Search Loop**:
   - `mid = low + ((high - low) >> 1)` (unsigned 32-bit arithmetic).
   - `mid_leaf_cell = *(u32*)(root_index + 4 * (mid as u64) + 4)`.
   - `leaf = MapCell(hive, mid_leaf_cell, &leaf_ref)`.
   - Write `*out_cell = 0xFFFFFFFF`.
   - If `leaf == NULL`: return `0x80000000` (without releasing `leaf_ref`).
   - Read `sig = *(u16*)(leaf + 0x00)` and `last_idx = (*(u16*)(leaf + 0x02) as u32).wrapping_sub(1)`.
   - **Compare against `leaf[last_idx]` -> `cmp_last: i32`**:
     - If `((sig.wrapping_sub(0x666C)) & 0xFDFF) == 0` (`'lf'` or `'lh'`):
       - If `sig == 0x666C` (`'lf'`): compute `hint_len` = first index in `0..4` where `leaf[8*last_idx + 8 + i] == 0` (else `4`); `search_len` = `search_ansi != NULL ? search_ansi.Length : (search_unicode.Length >> 1)`; `cmp_len = min(hint_len, search_len)`. For `i in 0..cmp_len`: load `c1` from search name and `c2 = leaf[8*last_idx + 8 + i] as u16`; upcase **both** via `UpcaseChar` unconditionally; if `up1 != up2`, set `cmp_last = if up1 > up2 { 1 } else { -1 }` and skip full key-node compare.
       - If `sig == 0x686C` (`'lh'`) or the `'lf'` hint matched for all `cmp_len` chars: init `key_ref = { 0xFFFFFFFF, 0 }`, map `key_cell = *(u32*)(leaf + 8*last_idx + 4)`; if `MapCell` returns `NULL`, set `*out_cell = 0xFFFFFFFF`, `ReleaseCell(hive, &leaf_ref)`, return `0x80000000`. Compute `raw = CompareKeyNode(...)`, call `ReleaseCell(hive, &key_ref)`. If `raw == 0`, temporarily write `*out_cell = key_cell` and set `cmp_last = 0`; else `cmp_last = if raw < 0 { -1 } else { 1 }`.
     - Else (`'li'` / other): init `key_ref = { 0xFFFFFFFF, 0 }`, map `key_cell = *(u32*)(leaf + 4*last_idx + 4)`; if `NULL`, set `*out_cell = 0xFFFFFFFF`, `ReleaseCell(hive, &leaf_ref)`, return `0x80000000`. Compute `raw = CompareKeyNode(...)`, call `ReleaseCell(hive, &key_ref)`. If `raw == 0`, temporarily write `*out_cell = key_cell` and set `cmp_last = 0`; else `cmp_last = if raw < 0 { -1 } else { 1 }`.
   - **Branch on `cmp_last`**:
     - `cmp_last == 0`: write `*out_cell = mid_leaf_cell`, `ReleaseCell(hive, &leaf_ref)`, return `mid`.
     - `cmp_last > 0`: set `low = mid`; proceed to convergence check below.
     - `cmp_last < 0`: **Compare against `leaf[0]` -> `cmp_first: i32`**:
       - Write `*out_cell = 0xFFFFFFFF`.
       - If `sig == 0x666C` (`'lf'`): run the same 4-byte `NameHint` prefix comparison against `leaf + 0x08`. If a mismatch occurs, set `cmp_first = if up1 > up2 { 1 } else { -1 }`. Otherwise fall through to `0x85d420`.
       - If `sig != 0x666C` OR `'lf'` hint matched: `cmp_first = CALL_VA(0x85d420, hive, search_unicode, search_ansi, *(u32*)(leaf + 0x04)) as i32`. If `cmp_first == 2`, error (`*out_cell = 0xFFFFFFFF`, release `leaf_ref`, return `0x80000000`). If `cmp_first == 0`, temporarily write `*out_cell = *(u32*)(leaf + 0x04)`.
       - Branch on `cmp_first`:
         - `cmp_first == 2`: error (`*out_cell = 0xFFFFFFFF`, release `leaf_ref`, return `0x80000000`).
         - `cmp_first >= 0`: write `*out_cell = mid_leaf_cell`, `ReleaseCell(hive, &leaf_ref)`, return `mid`.
         - `cmp_first < 0`: set `high = mid`; proceed to convergence check below.
   - **Convergence check**:
     - If `high.wrapping_sub(low) > 1` (unsigned): `ReleaseCell(hive, &leaf_ref)` and repeat loop.
     - Else (`high - low <= 1`): `ReleaseCell(hive, &leaf_ref)` and break to step 3.
3. **Final Narrowing (`high - low <= 1`)**:
   - **Inspect `leaf[low]`**: `low_cell = *(u32*)(root_index + 4*(low as u64) + 4)`. Map `leaf_low = MapCell(hive, low_cell, &leaf_ref)`. If `NULL`: `*out_cell = 0xFFFFFFFF`, return `0x80000000`.
   - Call `r1 = CALL_VA(0x8651e0, hive, search_unicode, search_ansi, (*(u16*)(leaf_low + 0x02) as u32).wrapping_sub(1), leaf_low, out_cell) as i32`.
   - If `r1 == 2`: `*out_cell = 0xFFFFFFFF`, `ReleaseCell(hive, &leaf_ref)`, return `0x80000000`.
   - If `r1 == 0`: `*out_cell = low_cell`, `ReleaseCell(hive, &leaf_ref)`, return `low`.
   - If `r1 < 0`: call `r2 = CALL_VA(0x8651e0, hive, search_unicode, search_ansi, 0, leaf_low, out_cell) as i32`.
     - If `r2 == 2`: `*out_cell = 0xFFFFFFFF`, `ReleaseCell(hive, &leaf_ref)`, return `0x80000000`.
     - If `r2 >= 0`: `*out_cell = low_cell`, `ReleaseCell(hive, &leaf_ref)`, return `low`.
     - If `r2 < 0`: `*out_cell = 0xFFFFFFFF`, `ReleaseCell(hive, &leaf_ref)`, return `low`.
   - If `r1 > 0`: `ReleaseCell(hive, &leaf_ref)`.
     - **Inspect `leaf[high]`**: `high_cell = *(u32*)(root_index + 4*(high as u64) + 4)`. Map `leaf_high = MapCell(hive, high_cell, &leaf_ref)`. If `NULL`: `*out_cell = 0xFFFFFFFF`, return `0x80000000`.
     - Call `r3 = CALL_VA(0x8651e0, hive, search_unicode, search_ansi, (*(u16*)(leaf_high + 0x02) as u32).wrapping_sub(1), leaf_high, out_cell) as i32`.
     - If `r3 == 2`: `*out_cell = 0xFFFFFFFF`, `ReleaseCell(hive, &leaf_ref)`, return `0x80000000`.
     - If `r3 <= 0`: `*out_cell = high_cell`, `ReleaseCell(hive, &leaf_ref)`, return `high`.
     - If `r3 > 0`: `*out_cell = 0xFFFFFFFF`, `ReleaseCell(hive, &leaf_ref)`, return `high`.

#### Quirks & Edge Cases
- **`QUIRK-CM-BATCH91-0001-OUTCELL`:** On exact match against `leaf[last_idx]` or `leaf[0]`, the inlined compare initially writes the subkey's `key_cell` into `*out_cell`, and the exit epilogue immediately overwrites `*out_cell` with the containing leaf's cell (`mid_leaf_cell` / `low_cell` / `high_cell`). Callers observe the **leaf cell index** in `*out_cell` (or `0xFFFFFFFF` when out-of-bounds below `leaf[0][0]` / above `leaf[Count-1][last]` / error).
- **`QUIRK-CM-BATCH91-0001-UPCASE-ALWAYS`:** In `'lf'` 4-byte `NameHint` loops, `UpcaseChar` is called on both characters even when `c1 == c2`, whereas full `CM_KEY_NODE` mixed-encoding loops short-circuit when `c1 == c2`.
- **`QUIRK-CM-BATCH91-0001-INSERTION-INDEX`:** When the target sorts strictly below the very first key (`r2 < 0`) or strictly above the very last key (`r3 > 0`), the function writes `*out_cell = 0xFFFFFFFF` but still returns `low` (`0`) or `high` (`Count - 1`), **not** `0x80000000`.

#### Concrete Test Vectors
1. **3-leaf `'lf'` root, exact hit in middle leaf (`Count = 3`, `List = [0x100, 0x200, 0x300]`):** Leaf `0x200` has first hint `"DATA"`, last hint `"INFO"`. Searching `L"delta"` (`search_ansi = NULL`): `mid = 1`, `"DELTA" < "INFO"` (`cmp_last = -1`), `"DELTA" > "DATA"` (`cmp_first = +1`) -> returns `1`, `*out_cell = 0x200`, calls `ReleaseCell` once.
2. **Search below minimum (`Count = 2`, `List = [0x100, 0x200]`):** Leaf `0x100` has range `"BETA".."GAMMA"`. Searching `L"ALPHA"`: `mid = 0`, `cmp_last = -1`, `cmp_first = -1` -> `high = 0`, `high - low == 0 <= 1` -> calls `0x8651e0` on `leaf[0]` last (`< 0`) and first (`< 0`) -> returns `0`, `*out_cell = 0xFFFFFFFF`.
3. **MapCell returns `NULL` on initial leaf:** `hive+0x8c = 1`, `nb_fast_sub_14085d200` returns `NULL` -> returns `0x80000000`, `*out_cell = 0xFFFFFFFF`, 0 `ReleaseCell` calls.
4. **Mixed compressed key & ANSI search (`search_ansi = "foo"`, `'li'` leaf `sig = 0x696c`, UTF-16LE key `L"FOB"`):** `len_k = 3, len_s = 3`; at index 2 `'B' (0x42) - 'O' (0x4F) = -13`, negated to `+13` -> `cmp_last = +1` (search `"foo"` > key `"FOB"`).

---

### `NT-BATCH91-0002` — `sub_140ac2444` (`0xac2444`, `PAGE`, 1,500 B `.pdata`, 1,499 B `nat`)

- **Evidence class:** `decompiler-derived` (`official` `FsRtlGetFileExtents`, `ExFreePoolWithTag`, `NTSTATUS`; `target-binary-fact` for `SUBSECTION`/`CONTROL_AREA`/`SEGMENT` offsets and retry codes).
- **Functional summary:** Queries on-disk file extents for a memory-manager `SUBSECTION` range via `FsRtlGetFileExtents` (growing the heap extent buffer if truncated), validates and converts the extents into a subsection extent mapping, upgrades the subsection lock (retrying the entire acquisition on `0xC0000434`), commits the mapping and optional auxiliary tracking/notification state, and releases all acquired locks and temporary buffers.
- **Exact Signature (`argc = 6`, `GT4`, `preserve_rax = 0`):**
  - `fn(subsec: *mut u8, page_index: u32, ctx_arg: u64, page_count: u32, flags: u32, arg6: u32) -> i32`
  - Argument positions: `rcx = subsec`, `edx = page_index`, `r8 = ctx_arg`, `r9d = page_count`, `[entry_rsp + 0x28] = flags`, `[entry_rsp + 0x30] = arg6`.

#### Struct Offsets & Widths

| Base Pointer | Offset | Width | Field / Meaning |
|---|---:|---:|---|
| `subsec` (`rcx`) | `+0x00` | `*mut u8` | `ControlArea` pointer (`ctrl_area`). |
| `subsec` (`rcx`) | `+0x08` | `u64` | `SubsectionBase` (nullable; non-zero selects `0x3ca220` offset query and PTE-relative image offset adjustment). |
| `subsec` (`rcx`) | `+0x20` | `u32` | Upper starting-sector bits: bits `6..15` (`& 0xFFC0`) shifted left 26 into bits `32..41` of base page index. |
| `subsec` (`rcx`) | `+0x24` | `u32` | Lower 32 bits of base page/sector index. |
| `subsec` (`rcx`) | `+0x6c` | `u32` | Written with `2` when `(flags & 0x41) == 0x41` on post-commit path. |
| `subsec` (`rcx`) | `+0x78` | struct | Embedded tracking substructure passed by pointer to `0x696928` or `0x2acc2c`. |
| `ctrl_area` (`*subsec`) | `+0x00` | `*const u8` | `Segment` pointer (`+0x40: u64` base PTE address for `(SubsectionBase - Segment.Base) >> 3 << 12`). |
| `ctrl_area` (`*subsec`) | `+0x38` | `u32` | Flags: bit 5 (`0x20`) = image/mode-1 section; bit 1 (`0x02`) = skip lock/upgrade/unlock calls when `mode == 1`. |
| `ctrl_area` (`*subsec`) | `+0x3e` | `u8` | Bits `2..3` (`& 0x0C`): `0x04` enables `0x67dfa8` / stack tracker `0x2acc2c`; `0x08` rejects empty extents with `0xC000009A` and runs `0x67ea40`/`0x67ee44` when `mode != 1`. |
| `ctrl_area` (`*subsec`) | `+0x60` | `u64` | Tagged pointer (`ptr = val & !7u64`); `*(u32*)(ptr + 0x38) & 0x1000` triggers PTE-relative `file_offset` override when `mode == 1 && subsec+0x08 != 0`. |
| `extents_buf` (alloc) | `+0x00` | `u32` | Input capacity (number of 16-byte extent slots). |
| `extents_buf` (alloc) | `+0x04` | `u32` | Output extent count written by `FsRtlGetFileExtents`. |
| `lock_state` (stack) | `0x00..0x28` | `40 B` | Zero-initialized opaque lock context passed to `0x67db7c`, `0x67f4dc`, `0x4ddd10`. |
| `tracker_ctx` (stack) | `0x00..0x30` | `48 B` | Zero-initialized tracker context: `+0x18: u64` (`(val & !3) \| 4`), `+0x20: u64` (`ctx_arg`, also sentinel `!= 0` for active tracker), `+0x28: u64` (`out_u64`). |

#### Exact Control Flow & Arithmetic Semantics

1. **Initialization**:
   - Compute `orig_byte_len: u64 = (page_count.wrapping_shl(12)) as u64` (**32-bit** shift zero-extended to `u64`!).
   - Zero `file_size: u64`, `aux_obj: *mut u8`, `lock_state[40]`, and `tracker_ctx[48]`.
2. **Outer Retry Label (`RETRY_OUTER`)**:
   - `ctrl_area = *(ptr*)(subsec + 0x00)`, `byte_len = orig_byte_len`.
   - **If `(*(u32*)(ctrl_area + 0x38) & 0x20) != 0`**:
     - `mode = 1`.
     - `file_offset = if *(u64*)(subsec + 0x08) == 0 { (page_index as u64) << 12 } else { CALL_VA(0x3ca220, subsec, ctx_arg, arg6) }`.
     - `file_size = CALL_VA(0x316df8, subsec)`.
     - If `file_offset == file_size && file_offset == 0`: return `STATUS_SUCCESS` (`0`).
     - If `file_offset.wrapping_add(byte_len) > file_size` (unsigned): `rem32 = (file_size.wrapping_sub(file_offset)) as u32`; `byte_len = ((rem32 as u64) + 0x1FF) & !0x1FFu64`.
   - **Else**:
     - `mode = 2`.
     - `hi = ((*(u32*)(subsec + 0x20) & 0xFFC0) as u64) << 26`.
     - `lo = (*(u32*)(subsec + 0x24)) as u64`.
     - `file_offset = ((hi | lo).wrapping_add(page_index as u64)) << 12`.
3. **File Reference & Extent Query Loop**:
   - `file_obj = nb_fast_sub_1404370b4(ctrl_area)`.
   - `tsc = rdtsc()`; `capacity: u32 = (((tsc >> 4) as u32) & 7) + 8` (`8..=15`); `allow_halve = 1`.
   - Loop:
     - If `capacity < 1`: `CALL_VA(0x438970, ctrl_area, file_obj)`; return `0xC000009A`.
     - `alloc_size: u64 = (((capacity.wrapping_sub(1)) as u64) << 4) + 0x18`.
     - `extents_buf = CALL_VA(0x2d1a10, 0x40, alloc_size, 0x3446694D)`.
     - If `extents_buf == NULL`: if `allow_halve == 0`, deref `file_obj` via `0x438970` and return `0xC000009A`; else `capacity >>= 1`, continue loop.
     - `*(u32*)(extents_buf) = capacity`; `*(u32*)(extents_buf + 4) = 0`; `allow_halve = 0`; `lock_acquired = 0`.
     - If `mode == 1`:
       - If `file_offset.wrapping_add(byte_len) > file_size` (unsigned): `byte_len = ((file_size.wrapping_sub(file_offset)) as u32) as u64`.
       - If `*(u64*)(subsec + 0x08) != 0` and `(*(u32*)((*(u64*)(ctrl_area + 0x60) & !7u64) + 0x38) & 0x1000) != 0`:
         - `delta: i64 = (*(u64*)(subsec + 0x08)).wrapping_sub(*(u64*)(*(ptr*)(ctrl_area) + 0x40)) as i64`.
         - `file_offset = ((delta >> 3) as u64) << 12`.
     - `byte_len = (byte_len.wrapping_add(0xFFF)) & !0xFFFu64`.
     - Unless `mode == 1 && (*(u32*)(ctrl_area + 0x38) & 0x02) != 0`:
       - `st = CALL_VA(0x67db7c, subsec, flags | 0x08, &lock_state)`.
       - If `st < 0`: `CALL_VA(0x438970, ctrl_area, file_obj)`; `ExFreePoolWithTag(extents_buf, 0)`; return `st`.
       - `lock_acquired = 1`.
     - `st = CALL_VA(0x580a10 /* FsRtlGetFileExtents */, file_obj, mode, file_offset, byte_len, extents_buf)`.
     - If `st < 0`: `CALL_VA(0x438970, ctrl_area, file_obj)`; if `lock_acquired != 0` `CALL_VA(0x67f4dc, subsec, &lock_state, 0)`; `ExFreePoolWithTag(extents_buf, 0)`; return `st`.
     - If `*(u32*)(extents_buf + 4) > capacity`:
       - If `lock_acquired != 0`: `CALL_VA(0x67f4dc, subsec, &lock_state, 0)`.
       - `new_cap = *(u32*)(extents_buf + 4)`; `*(u32*)(extents_buf + 4) = capacity`; `ExFreePoolWithTag(extents_buf, 0)`; `capacity = new_cap`; repeat loop.
     - Else break.
4. **Validation & Extent Map Construction**:
   - `CALL_VA(0x438970, ctrl_area, file_obj)`.
   - If `CALL_VA(0x7f89b4, extents_buf) == 0`: set `status = 0xC0000427`, go to `PRE_UPGRADE_CLEANUP`.
   - Init `out_u64 = 0`, `out_u32_flag = 3`, `extent_map = NULL`.
   - If `*(u32*)(extents_buf + 4) == 0`:
     - If `(flags & 0x40) != 0 || mode == 1`: `status = 0xC0000001`, go to `PRE_UPGRADE_CLEANUP`.
     - If `(*(u8*)(ctrl_area + 0x3e) & 0x0C) == 0x08`: `status = 0xC000009A`, go to `PRE_UPGRADE_CLEANUP`.
     - Else proceed to step 5 (lock upgrade).
   - Else (`*(u32*)(extents_buf + 4) != 0`):
     - `extent_map = CALL_VA(0x7fe958, extents_buf /* LTCG carry */, 0, &out_u64, &out_u32_flag)`.
     - If `extent_map == NULL`: `status = 0xC000009A`, go to `PRE_UPGRADE_CLEANUP`.
     - If `(flags & 0x40) != 0 && out_u32_flag > 1`: `status = 0xC0000018`, go to `PRE_UPGRADE_CLEANUP`.
     - If `mode == 1 && (*(u32*)(ctrl_area + 0x38) & 0x02) != 0`: free `extents_buf` (`ExFreePoolWithTag(extents_buf, 0)`) and jump directly to step 7 (`aux_obj == NULL` -> commit; else `status = 0` -> notify).
5. **Lock Upgrade (`flags | 0x10`)**:
   - `st = CALL_VA(0x67db7c, subsec, flags | 0x10, &lock_state)`.
   - If `st < 0`:
     - `ExFreePoolWithTag(extents_buf, 0)`; if `extent_map != NULL` `ExFreePoolWithTag(extent_map, 0)`.
     - If `st == 0xC0000434`: jump to `RETRY_OUTER`!
     - Else: return `st`.
6. **Post-Upgrade Auxiliary Processing**:
   - If `extent_map != NULL && (*(u8*)(ctrl_area + 0x3e) & 0x0C) == 0x04 && (flags & 0x01) == 0`:
     - `CALL_VA(0x67dfa8, ctx_arg, extent_map, out_u64)`.
   - If `mode != 1 && (*(u8*)(ctrl_area + 0x3e) & 0x0C) == 0x08`:
     - If `(flags & 0x01) != 0`:
       - `aux_obj = CALL_VA(0x67ea40, extents_buf, 0, 1)`.
       - If `aux_obj == NULL`: `status = 0xC000009A`; `CALL_VA(0x4ddd10, subsec, &lock_state, 0, 0)`; `ExFreePoolWithTag(extents_buf, 0)`; return `status` (note quirk below regarding `extent_map`).
       - Else: `ExFreePoolWithTag(extents_buf, 0)`; `status = 0`; jump directly to step 8 (skips `0x7feb44`).
     - Else (`(flags & 0x01) == 0`):
       - `st = CALL_VA(0x67ee44, subsec, extents_buf, 0 /* dead r8 */, &aux_obj)`.
       - If `st < 0`: if `st == 0xC000020A`, `st = 0`; `CALL_VA(0x4ddd10, subsec, &lock_state, 0, 0)`; `ExFreePoolWithTag(extents_buf, 0)`; if `aux_obj != NULL` `CALL_VA(0x7fecfc, aux_obj)`; return `st`.
   - `ExFreePoolWithTag(extents_buf, 0)`. If `aux_obj != NULL`, set `status = 0` and jump to step 8.
7. **Commit (`aux_obj == NULL`)**:
   - If `extent_map != NULL && (*(u32*)(ctrl_area + 0x38) & 0x20) == 0 && (flags & 0x01) != 0 && (*(u8*)(ctrl_area + 0x3e) & 0x0C) == 0x04`:
     - `tracker_ctx.+0x18 = (tracker_ctx.+0x18 & !3u64) | 4`; `tracker_ctx.+0x20 = ctx_arg`; `tracker_ctx.+0x28 = out_u64`; `CALL_VA(0x2acc2c, &tracker_ctx, 1)`.
   - `status = CALL_VA(0x7feb44, subsec, ctx_arg, flags, extent_map, out_u64)`.
   - If `status < 0`:
     - If `tracker_ctx.+0x20 != 0`: `CALL_VA(0x2acc2c, &tracker_ctx, 0)`.
     - Jump to step 9.
8. **Post-Commit Notification (`aux_obj != NULL` or `0x7feb44 >= 0`)**:
   - If `(flags & 0x01) != 0`:
     - If `(flags & 0x40) != 0`: `*(u32*)(subsec + 0x6c) = 2`.
     - `CALL_VA(0x49f978, subsec, ctx_arg, out_u32_flag, aux_obj)`.
     - `aux_obj = NULL` (ownership transferred).
     - If `tracker_ctx.+0x20 != 0`: `CALL_VA(0x696928, &tracker_ctx, subsec + 0x78)`.
     - Else if `(*(u32*)(ctrl_area + 0x38) & 0x20) == 0`: `CALL_VA(0x2acc2c, subsec + 0x78, 1)`.
   - Else: if `aux_obj != NULL`, set `aux_obj = NULL` (do not free via `0x7fecfc`).
9. **Final Unlock & Cleanup**:
   - Unless `mode == 1 && (*(u32*)(ctrl_area + 0x38) & 0x02) != 0`: `CALL_VA(0x4ddd10, subsec, &lock_state, page_count, 0)`.
   - If `aux_obj != NULL`: `CALL_VA(0x7fecfc, aux_obj)`.
   - If `extent_map != NULL`: `ExFreePoolWithTag(extent_map, 0)`.
   - Return `status`.
- **`PRE_UPGRADE_CLEANUP`**: if `lock_acquired != 0`, `CALL_VA(0x67f4dc, subsec, &lock_state, 0)`; `ExFreePoolWithTag(extents_buf, 0)`; if `aux_obj != NULL`, `CALL_VA(0x7fecfc, aux_obj)`; return `status`.

#### Quirks & Edge Cases
- **`QUIRK-MM-BATCH91-0002-LTCG`:** At `0x7fe958`, MSVC LTCG relies on `0x7f89b4` preserving `rcx = extents_buf` (passing `extents_buf` explicitly as arg1 is ABI-safe); `rdx` is dead. At `0x67ee44`, `r8` is dead/uninitialized across incoming paths.
- **`QUIRK-MM-BATCH91-0002-SHL32`:** `orig_byte_len` uses a 32-bit shift `(page_count << 12) as u64`, wrapping `page_count >= 0x100000`.
- **`QUIRK-MM-BATCH91-0002-EARLY-ERR`:** When `0x67ea40` returns `NULL` or `0x67ee44` returns `< 0`, cleanup frees `extents_buf` and `aux_obj` and returns directly without freeing `extent_map`.
- **`QUIRK-MM-BATCH91-0002-RDTSC`:** Initial `capacity` is derived from `((rdtsc() >> 4) & 7) + 8` (`8..=15`); allocation halving only retries while `allow_halve == 1`.

#### Concrete Test Vectors
1. **Zero-length image subsection early exit:** `ctrl_area+0x38 = 0x20`, `subsec+0x08 = 0`, `page_index = 0`, `0x316df8` returns `0` -> returns `STATUS_SUCCESS (0)` with zero pool/lock calls.
2. **Non-image offset arithmetic:** `ctrl_area+0x38 = 0`, `subsec+0x20 = 0x0080`, `subsec+0x24 = 0x0010`, `page_index = 3`, `page_count = 2` -> `file_offset = 0x2000_0001_3000`, `byte_len = 0x2000`, `mode = 2`.
3. **Image clamp & round-up:** `ctrl_area+0x38 = 0x20`, `subsec+0x08 = 0`, `page_index = 2`, `page_count = 4`, `0x316df8 = 0x3100` -> first clamp gives `0x1200`, second clamp gives `0x1100`, final page round-up passes `byte_len = 0x2000` to `FsRtlGetFileExtents`.
4. **Lock-upgrade `0xC0000434` retry:** `0x67db7c(..., flags | 0x10, ...)` returns `0xC0000434` once then `0` -> frees both `extents_buf` and `extent_map`, restarts from `RETRY_OUTER`, and succeeds on pass 2.

---

### `NT-BATCH91-0003` — `sub_140678d80` (`0x678d80`, `.text`, 1,182 B `.pdata`, 1,181 B `nat`)

- **Evidence class:** `decompiler-derived` (`official` `RTL_BALANCED_NODE`/`LIST_ENTRY`, `RtlAvlRemoveNode`, `ExAcquireSpinLockExclusive`, `ExFreePoolWithTag`, `KeShouldYieldProcessor`, `FAST_FAIL_CORRUPT_LIST_ENTRY`; `target-binary-fact` for global bucket layout and watermarks).
- **Functional summary:** Reclamation work-item routine scanning two global AVL trees of `0x200`-unit VA-range descriptors (high watermark `0x400`, low watermark `0x300` or non-zero secondary count), dynamically upgrading from shared to exclusive lock (with 64-node budget and cooperative yielding every 16 iterations), detaching zero-refcount nodes onto a local doubly-linked free list, freeing them outside the lock, and looping until both buckets fall below watermark before clearing `*(u64*)(ctx + 0x18)` under `EX_SPIN_LOCK` `0xe37350`.
- **Exact Signature (`argc = 1`, `preserve_rax = 0`):**
  - `fn(work_ctx: *mut u8) -> ()` (`rcx = work_ctx`; return value unspecified).

#### Struct & Global Offsets / Widths

| Base / Global | Offset | Width | Field / Meaning |
|---|---:|---:|---|
| `work_ctx` (`rcx`) | `+0x18` | `u64` | Cleared to `0` under spinlock `0xe37350` immediately before return. |
| Bucket `i` (`B = 0xe372d0 + i*0x40`, `i in 0..2`) | `B - 0x10` | `*mut u8` | `RTL_AVL_TREE` root pointer. |
| Bucket `i` | `B - 0x08` | `u64` | `total_count` (trigger if `>= 0x400`, stop reclaiming if `<= 0x300` after `lock xadd -1`). |
| Bucket `i` | `B + 0x00` | `u64` | `secondary_count` (triggers scan even when `total_count < 0x400`; `lock dec` when `0x3156d0(node.key) != 0`). |
| Bucket `i` | `B + 0x08` | `u64` | `node_count` (0 skips bucket; caps per-pass scan steps; `lock dec` on remove). |
| Bucket `i` | `B + 0x10` | `u64` | Persistent `cursor_key` (read at pass start, written back after lock release). |
| `AvlNode` | `+0x00` | `*mut u8` | `Left` child (reused as `LIST_ENTRY.Flink` once removed from AVL tree). |
| `AvlNode` | `+0x08` | `*mut u8` | `Right` child (reused as `LIST_ENTRY.Blink` once removed from AVL tree). |
| `AvlNode` | `+0x10` | `u64` | `ParentValue` (`parent = ParentValue & !3u64`). |
| `AvlNode` | `+0x18` | `u64` | `key` (covers `[key, key + 0x200)`). |
| `AvlNode` | `+0x20` | `u32` | `ref_count` (`0` = eligible for reclamation). |
| `AvlNode` | `+0x24` | `u32` | Passed as arg1 to `0x4585f8`. |
| `AvlNode` | `+0x28` | `u8` | Non-zero enables `0x4585f8`/`0x6792b0` drain check. |

#### Exact Control Flow & Synchronization Semantics

1. **Outer Pass Loop (`OUTER_PASS`)**:
   - Init local `free_list` empty (`Flink = Blink = &free_list`), `remaining = [u64::MAX, u64::MAX]` (from `0x10660`), `excl_budget = 0`, `excl_held = 0`, `epoch_snap = 0`, `flushed_once = 0`, `drained_flag = 0`, `iter_count = 0`.
   - Snapshot `orig_cursor[i] = cur_cursor[i] = *(u64*)(0xe372e0 + i*0x40)` for `i = 0, 1`.
   - Acquire shared lock: `old_irql: u8 = CALL_VA(0x3167d4, 1) as u8`.
2. **Bucket Loop (`i = 0, 1`, `B = 0xe372d0 + i*0x40`)**:
   - `BUCKET_START`: if `*(u64*)(B + 0x08) == 0`, advance to next bucket.
   - `remaining[i] = min(remaining[i], *(u64*)(B + 0x08))`.
   - If `*(u64*)(B - 0x08) < 0x400 && *(u64*)(B) == 0`, advance to next bucket.
   - **AVL Seek for `cur_cursor[i]`**: start at `node = *(ptr*)(B - 0x10)`. If `NULL`, go to wrap-check. Loop: if `cur_cursor[i] < node.key` go `Left`, else if `cur_cursor[i] < node.key + 0x200` break, else go `Right`; stop at last non-NULL node.
   - **In-Order Node Walk**:
     - If `node == NULL` (wrap-check): if `orig_cursor[i] == 0`, next bucket; else set `cur_cursor[i] = 0`, `orig_cursor[i] = 0`, jump to `BUCKET_START`.
     - Compute in-order successor `next_node` of `node` (leftmost of `node.Right`, or first ancestor where `cur == parent.Left` masking `ParentValue & !3u64`).
     - If `excl_budget != 0`: decrement `excl_budget`; if it reaches `0`, call `CALL_VA(0x4d3558)` and set `excl_held = 0`.
     - Save `was_excl = excl_held`.
     - **If `node.ref_count != 0`**:
       - `cur_cursor[i] = node.key + 0x200`; `remaining[i] -= 1`; if `0`, next bucket.
       - `iter_count += 1`. If `(iter_count & 0x0F) == 0`: if `CALL_VA(0x49fb4c, excl_held) != 0 || (old_irql != 0x11 && CALL_VA(0x28e100 /* KeShouldYieldProcessor */) != 0)`:
         - If `excl_held != 0`, set `excl_held = 0`, `excl_budget = 0`.
         - `CALL_VA(0x316728, old_irql, if was_excl != 0 { 2 } else { 1 })`; `CALL_VA(0x3167d4, 1)`; jump to `BUCKET_START`.
       - `node = next_node`; continue walk.
     - **If `node.ref_count == 0`**:
       - If `excl_held == 0` (**upgrade to exclusive**):
         - `cur_cursor[i] = node.key`; `CALL_VA(0x316728, old_irql, 1)`; `excl_held = 1`; `excl_budget = 0x40`; full fence (`lock or [rsp], 0`); `epoch_snap = *(u32*)(0xfcf240)`; `drained_flag = 0`; `flushed_once = 0`; `CALL_VA(0x3167d4, 2)`; jump to `BUCKET_START`.
       - Else (`excl_held != 0`):
         - `iter_count += 1`. `skip = CALL_VA(0x3156a0, node.key)`.
         - If `flushed_once == 0 && skip == 0`: `CALL_VA(0x3fe200)`; `flushed_once = 1`.
         - If `drained_flag == 0 && skip == 0 && node.flag_28 != 0`:
           - If `(CALL_VA(0x4585f8, node.field_24, epoch_snap, 0xFFFFFFFF) as u8) != 0`:
             - If `CALL_VA(0x6792b0, node) != 0`: `drained_flag = 1`.
             - Reset `iter_count = 0`, and use `0` for the yield check below (so `(0 & 0x0F) == 0` triggers a yield check!).
         - `nb_fast_RtlAvlRemoveNode(B - 0x10, node)`.
         - If `CALL_VA(0x3156d0, node.key) != 0`: atomic `lock dec *(u64*)(B)`.
         - `new_total = atomic_fetch_sub_u64(B - 0x08, 1) - 1`; atomic `lock dec *(u64*)(B + 0x08)`.
         - Prepend `node` to `free_list` (verifying `free_list.Flink.Blink == &free_list`, else `int 0x29` code `3`).
         - `cur_cursor[i] = node.key + 0x200`.
         - If `new_total <= 0x300`: next bucket.
         - `remaining[i] -= 1`; if `0`, next bucket.
         - If `(effective_iter & 0x0F) == 0`: if `CALL_VA(0x49fb4c, excl_held) != 0 || (old_irql != 0x11 && KeShouldYieldProcessor() != 0)`:
           - `excl_held = 0`; `excl_budget = 0`; `CALL_VA(0x316728, old_irql, 2)`; `CALL_VA(0x3167d4, 1)`; jump to `BUCKET_START`.
         - `node = next_node`; continue walk.
3. **End of Pass & Re-Check**:
   - `CALL_VA(0x316728, old_irql, if excl_held != 0 { 2 } else { 1 })`.
   - Write back `*(u64*)(0xe372e0) = cur_cursor[0]` and `*(u64*)(0xe37320) = cur_cursor[1]`.
   - Drain `free_list`: for each head `node`, verify `node.Flink.Blink == node && node.Blink.Flink == node` (else `int 0x29` code `3`), unlink, call `CALL_VA(0x672a58, node.key)`, call `ExFreePoolWithTag(node, 0)`.
   - `nb_fast_ExAcquireSpinLockExclusive(0xe37350)`.
   - If either bucket `i in 0..2` has `total_count >= 0x400 || secondary_count != 0`:
     - Release spinlock `nb_fast_sub_140300ed0(0xe37350, old_irql)` and jump to `OUTER_PASS`.
   - Else: write `*(u64*)(work_ctx + 0x18) = 0`; release spinlock `nb_fast_sub_140300ed0(0xe37350, old_irql)`; return.

#### Quirks & Edge Cases
- **`QUIRK-MM-BATCH91-0003-IRQL-REUSE`:** The return value of `ExAcquireSpinLockExclusive(0xe37350)` is discarded; `nb_fast_sub_140300ed0(0xe37350, old_irql)` passes the saved `old_irql` from the initial `0x3167d4(1)` call. Likewise, re-acquisitions via `0x3167d4(1)`/`0x3167d4(2)` do not overwrite `old_irql`.
- **`QUIRK-MM-BATCH91-0003-DRAIN-YIELD`:** When `0x4585f8` returns non-zero, `iter_count` is reset to `0`, guaranteeing `(effective_iter & 0x0F) == 0` on that node removal and triggering an immediate yield check.

#### Concrete Test Vectors
1. **Both buckets idle (`node_count == 0`, `total_count < 0x400`, `secondary_count == 0`):** Acquires/releases shared lock via `0x3167d4(1)`/`0x316728(irql, 1)`, writes back unchanged cursors, acquires `0xe37350`, clears `*(u64*)(work_ctx + 0x18) = 0`, releases `0xe37350`, returns.
2. **Single reclaimable node above watermark (`total_count = 0x400`, `node_count = 1`, `node.ref_count = 0`, `node.key = 0x1000`):** First visits node under shared lock -> saves `cur_cursor = 0x1000`, upgrades via `0x316728(irql, 1)` + `0x3167d4(2)`, reads `0xfcf240`, removes node, decrements `total_count` to `0x3FF`, decrements `node_count` to `0`, advances `cur_cursor = 0x1200`, drains `free_list` (`0x672a58(0x1000)`, `ExFreePoolWithTag(node, 0)`), clears `work_ctx+0x18`, returns.
3. **Corrupt `free_list` back-link:** Triggers `int 0x29` with `ecx = 3` (`FAST_FAIL_CORRUPT_LIST_ENTRY`).

---

### `NT-BATCH91-0004` — `sub_1407f3d60` (`0x7f3d60`, `PAGE`, 1,041 B `.pdata`, 1,040 B `nat`)

- **Evidence class:** `decompiler-derived` (`official` `UNICODE_STRING`, `PsTerminateSystemThread`, `RtlCopyMemory`, `NTSTATUS`; `target-binary-fact` for manager/hive/context offsets and diagnostic codes).
- **Functional summary:** System-thread start routine (`KSTART_ROUTINE`) that loads/mounts a registry hive under a manager object (`mgr`), duplicates the hive name string into both the hive and manager (`'CM96'`/`'CM97'`), transitions `mgr.state` `1 -> 2`, signals startup completion, waits on `mgr + 0xd0` for shutdown or one of 3 event slots (stride `0x38`), performs teardown/cleanup (`mgr.state = 3`), frees `start_ctx`, and terminates the system thread via `PsTerminateSystemThread`.
- **Exact Signature (`argc = 1`, `preserve_rax = 0`):**
  - `fn(start_ctx: *mut u8) -> u32` (`rcx = start_ctx`; returns `0` if `PsTerminateSystemThread` ever returns).

#### Struct Offsets & Widths

| Base Pointer | Offset | Width | Field / Meaning |
|---|---:|---:|---|
| `start_ctx` (`rcx`) | `+0x00` | `*mut u8` | `mgr` — Manager object pointer. |
| `start_ctx` (`rcx`) | `+0x08` | `*const u8` | `name` — `UNICODE_STRING` (`+0x00: u16 Length`, `+0x08: *const u8 Buffer`). |
| `start_ctx` (`rcx`) | `+0x10` | `u32` | `open_flags`. |
| `start_ctx` (`rcx`) | `+0x14` | `u32` | `load_flags`. |
| `start_ctx` (`rcx`) | `+0x18` | `*mut u8` | `create_flag_ptr` (byte read before load, written back on success). |
| `start_ctx` (`rcx`) | `+0x20` | `*mut u8` | `diag_ctx` (diagnostic/telemetry context). |
| `mgr` | `+0x00 + 0x38*k` | `u32` | Slot `k` (`k in 0..3`) status dword compared against `0x216`. |
| `mgr` | `+0xa8` | `u32` | `state`: must be `1` on entry, set to `2` when loaded, set to `3` on shutdown/failure. |
| `mgr` | `+0xb0` | struct | Embedded sub-object passed by address to `0x99b750`, `0x7f4178`, `0x7e6abc`, `0x99bad8`. |
| `mgr` | `+0xd0` | struct | Wait-objects container passed as `rdx` to `0x66b4f8`. |
| `mgr` | `+0x110` | struct | Event 1 signaled via `0x66b4d8(mgr + 0x110)`. |
| `mgr` | `+0x120` | struct | Event 2 signaled via `0x66b4d8(mgr + 0x120)` unconditionally during exit. |
| `mgr` | `+0x138 / +0x13a / +0x140` | `u16 / u16 / *mut u8` | Copy of `name` (`UNICODE_STRING`, allocated with tag `'CM97' = 0x37394D43`). |
| `mgr` | `+0x148 / +0x14c` | `u32 / u32` | Saved `open_flags` and `load_flags`. |
| `mgr` | `+0x170` | `*mut u8` | Owned `hive_obj` pointer. |
| `mgr` | `+0x178` | `i32` | Atomic active-thread counter (`lock inc` on entry, `lock dec` on exit). |
| `mgr` | `+0x17c` | `u8` | Saved `out_flag2` from `0x99bad8`. |
| `hive_obj` | `+0xbc` | `u32` | High 32 bits (`(out_u64 >> 32) as u32`) of output qword from `0x99b750`. |
| `hive_obj` | `+0x730 / +0x732 / +0x738` | `u16 / u16 / *mut u8` | Copy of `name` (`UNICODE_STRING`, allocated with tag `'CM96' = 0x36394D43`). |

#### Exact Control Flow & Callee Semantics

1. Zero `thread_ctx[24]`, `hive_obj = NULL`, `out_u32 = 0`, `out_flag2 = 0`, `out_u64 = 0`. Call `CALL_VA(0x4035a0, &thread_ctx)`.
2. Unpack `start_ctx` (`mgr`, `name`, `open_flags`, `load_flags`, `create_flag = *create_flag_ptr`, `diag_ctx`). Execute `lock inc *(i32*)(mgr + 0x178)`.
3. Lock manager: `CALL_VA(0x7f3a68, mgr)`; `lock_held = 1`.
4. If `*(u32*)(mgr + 0xa8) != 1`: `status = 0xC0000189`; `CALL_VA(0x46e5a4, diag_ctx, 0, 0x29, 0xC0000189, 0x20)`; go to `CLEANUP`.
5. `status = CALL_VA(0x99b750, name, open_flags, load_flags | 0x10, &out_u32, &create_flag, mgr + 0xb0, 0, &out_u64, diag_ctx)` (**9 args**). If `status < 0`: log `CALL_VA(0x46e5a4, diag_ctx, 0, 0x29, status, 0x40)`; go to `CLEANUP`.
6. `status = CALL_VA(0x7f4178, mgr + 0xb0, mgr, diag_ctx)`. If `status != 0x103`: log `CALL_VA(0x46e5a4, diag_ctx, 0, 0x29, status, 0x50)`; go to `CLEANUP`.
7. `status = CALL_VA(0x7e6abc, mgr + 0xb0, mgr, diag_ctx)`. If `status < 0`: log `CALL_VA(0x46e5a4, diag_ctx, 0, 0x29, status, 0x60)`; go to `CLEANUP`.
8. `status = CALL_VA(0x99bad8, &hive_obj, if create_flag != 0 { 0 } else { 5 }, open_flags, out_u32, 0, mgr + 0xb0, name, load_flags, 0, 0, 0, &out_flag2, diag_ctx)` (**13 args**). If `status < 0`: log `CALL_VA(0x46e5a4, diag_ctx, 0, 0x29, status, 0x70)`; go to `CLEANUP`.
9. Populate `hive_obj` and `mgr`:
   - `*(u32*)(hive_obj + 0xbc) = (out_u64 >> 32) as u32`.
   - `p1 = CALL_VA(0x491744, name.Length, 0x36394D43)`; `*(ptr*)(hive_obj + 0x738) = p1`; if `p1 != NULL`: set `hive_obj+0x730 = hive_obj+0x732 = name.Length`, `nb_fast_RtlCopyMemory(p1, name.Buffer, name.Length)`.
   - `p2 = CALL_VA(0x491744, name.Length, 0x37394D43)`; `*(ptr*)(mgr + 0x140) = p2`; if `p2 != NULL`: set `mgr+0x138 = mgr+0x13a = name.Length`, `nb_fast_RtlCopyMemory(p2, name.Buffer, name.Length)`.
   - `*(ptr*)(mgr + 0x170) = hive_obj`; `hive_obj = NULL`; `*(u32*)(mgr + 0x148) = open_flags`; `*(u32*)(mgr + 0x14c) = load_flags`; `*(u32*)(mgr + 0xa8) = 2`; `*(u8*)(mgr + 0x17c) = out_flag2`; `*create_flag_ptr = create_flag`.
   - Signal `CALL_VA(0x66b4d8, mgr + 0x110)`.
10. Release lock & wait:
    - `CALL_VA(0x7f3acc, mgr)`; `lock_held = 0`.
    - `wait_res: i32 = CALL_VA(0x66b4f8, mgr /* LTCG carry */, mgr + 0xd0) as i32`.
    - If `wait_res == 3`: `status = 0`; go to `CLEANUP`.
    - If `wait_res in {0, 1, 2}`: `slot_ptr = mgr + (wait_res as usize) * 0x38`, `has_slot = 1`; else `slot_ptr = NULL`, `has_slot = 0` (note: dereferenced next!).
    - If `*(u32*)slot_ptr == 0x216`: log `CALL_VA(0x46e5a4, 0, 0, 0x29, 0x216, 0x80)` (**does NOT overwrite `status`!**); go to `CLEANUP`.
    - Acquire lock `CALL_VA(0x7f3a68, mgr)`; `lock_held = 1`.
    - If `*(u32*)(mgr + 0xa8) != 2`: log `CALL_VA(0x46e5a4, 0, 0, 0x29, 0xC0000189, 0x90)` (**does NOT overwrite `status`!**); go to `CLEANUP`.
    - `*(u32*)(mgr + 0xa8) = 3`; `CALL_VA(0x7f3acc, mgr)`; `lock_held = 0`.
    - If `has_slot != 0`: `status = CALL_VA(0x7f35ec, mgr, wait_res as u32) as i32`.
    - `CALL_VA(0x7f38c8, mgr, 4)`.
11. **`CLEANUP`**:
    - If `hive_obj != NULL`: `CALL_VA(0x9a66c4, hive_obj)`.
    - If `status < 0`: `*(u32*)(mgr + 0xa8) = 3`; `CALL_VA(0x66b4d8, mgr + 0x110)`.
    - If `lock_held != 0`: `CALL_VA(0x7f3acc, mgr)`.
    - If `status < 0`: `CALL_VA(0x7f38c8, mgr, 1)`.
    - `lock dec *(i32*)(mgr + 0x178)`.
    - `CALL_VA(0x66b4d8, mgr + 0x120)`.
    - `CALL_VA(0x4764a0 /* SeFreePrivileges */, start_ctx)`.
    - `CALL_VA(0x42fea0, &thread_ctx)`.
    - `CALL_VA(0x9ce410 /* PsTerminateSystemThread */, status)`.
    - Return `0`.

#### Quirks & Edge Cases
- **`QUIRK-CM-BATCH91-0004-STATUS-CARRY`:** On the `0x80` (`*slot_ptr == 0x216`) and `0x90` (`mgr.state != 2` after wakeup) diagnostic paths, the jump lands directly at `0x46e5a4` setup without modifying `status` (`edi`), which remains the non-negative status returned by `0x99bad8`! Consequently, the `status < 0` cleanup branches (`mgr.state = 3`, `0x66b4d8(mgr+0x110)`, `0x7f38c8(mgr, 1)`) are **not** executed on those two paths.
- **`QUIRK-CM-BATCH91-0004-LTCG`:** `0x66b4f8` does not reload `rcx` after `0x7f3acc(mgr)`; passing `mgr` as arg1 preserves exact register state.
- **`QUIRK-CM-BATCH91-0004-WAIT-RANGE`:** `0x66b4f8` must return `0..=3`; any other value leaves `slot_ptr == NULL` and faults at `*(u32*)slot_ptr == 0x216`.

#### Concrete Test Vectors
1. **Invalid initial state (`mgr+0xa8 = 0`):** Increments `mgr+0x178`, locks `mgr`, logs `(diag_ctx, 0, 0x29, 0xC0000189, 0x20)`, sets `mgr+0xa8 = 3`, signals `mgr+0x110`, unlocks `mgr`, calls `0x7f38c8(mgr, 1)`, decrements `mgr+0x178`, signals `mgr+0x120`, frees `start_ctx`, cleans up `thread_ctx`, calls `PsTerminateSystemThread(0xC0000189)`.
2. **Clean load + `wait_res == 3`:** `0x99b750` writes `out_u64 = 0x12345678_00000001` (`*create_flag_ptr` starts `0` -> arg2 of `0x99bad8` is `5`), `0x7f4178` returns `0x103`, `0x7e6abc` returns `0`, `0x99bad8` returns `0` with `hive_obj` -> `hive_obj+0xbc = 0x12345678`, `mgr+0xa8 = 2`, `mgr+0x170 = hive_obj`, waits, receives `3` -> `PsTerminateSystemThread(0)`.
3. **Wakeup slot `1` with `*(u32*)(mgr + 0x38) == 0x216`:** Logs `(NULL, 0, 0x29, 0x216, 0x80)`, leaves `mgr+0xa8 == 2`, calls `PsTerminateSystemThread(0)` (status carried from `0x99bad8`).

---

### `NT-BATCH91-0005` — `sub_140a105bc` (`0xa105bc`, `PAGE`, 924 B `.pdata`, 923 B `nat`)

- **Evidence class:** `decompiler-derived` (`official` `ExAllocatePool2`, `ExFreePoolWithTag`, `RtlCopyMemory`, `strnlen`, `NTSTATUS`; `target-binary-fact` for payload header, hash constants, and output table layout).
- **Functional summary:** Validates an ETW string-list filter descriptor (`24..=4096` bytes), allocates a self-contained filter object (`'EtwF'`) and a 32-bucket (`0x100`-byte) chained hash table, copies and parses `string_count` packed NUL-terminated byte strings, hashes each string with a 64-bit polynomial rolling hash (`seed = 0x4CB2F`, `mul = 37`) and maps it into one of 32 buckets using the same polynomial hash over the 8 little-endian bytes of the string hash, and publishes the constructed object via `*out_table`.
- **Exact Signature (`argc = 2`, `preserve_rax = 0`):**
  - `fn(desc: *const u8, out_table: *mut *mut u8) -> i32` (`rcx = desc`, `rdx = out_table`).

#### Struct Offsets & Widths

| Structure | Offset | Width | Field / Meaning |
|---|---:|---:|---|
| `desc` (`rcx`) | `+0x00` | `*const u8` | `payload` buffer pointer. |
| `desc` (`rcx`) | `+0x08` | `u32` | `payload_size` (valid range: `0x18..=0x1000`, i.e., `24..=4096`). |
| `payload` | `+0x00` | `u64` | `match_any_keyword` (`0` normalized to `0xFFFFFFFFFFFFFFFF`). |
| `payload` | `+0x08` | `u64` | `match_all_keyword` (copied verbatim). |
| `payload` | `+0x10` | `u8` | `level` (`0` normalized to `0xFF`). |
| `payload` | `+0x11` | `u8` | `mode_flag` (copied verbatim). |
| `payload` | `+0x12` | `u16` | `string_count` (must be `>= 1`; `payload_size - 0x14 >= 2 * string_count`). |
| `payload` | `+0x14..` | `[u8]` | Packed NUL-terminated byte strings (`str_bytes_len = payload_size - 0x14`). |
| Output `table` (size `0x28 + 24*N + str_bytes_len`) | `+0x00` | `u8` | `payload[0x11]`. |
| Output `table` | `+0x01` | `u8` | `payload[0x10] == 0 ? 0xFF : payload[0x10]`. |
| Output `table` | `+0x08` | `u64` | `payload.match_any == 0 ? u64::MAX : payload.match_any`. |
| Output `table` | `+0x10` | `u64` | `payload.match_all`. |
| Output `table` (`ht = table + 0x18`) | `+0x18` (`ht+0x00`) | `u32` | `entry_count` (starts `0`, incremented per string to `N`). |
| Output `table` | `+0x1c` (`ht+0x04`) | `u32` | `ctl = 0x400` (`shift = ctl & 0x1F = 0`, `num_buckets = ctl >> 5 = 32`). |
| Output `table` | `+0x20` (`ht+0x08`) | `*mut u64` | `buckets` (separate `0x100`-byte pool alloc; each of 32 slots initialized to `((table + 0x18) as u64) \| 1`). |
| Output `table` Entry `k` (`k in 0..N`) | `+0x28 + 24*k + 0x00` | `u64` | `next` pointer in bucket chain (tail is `((table + 0x18) as u64) \| 1`). |
| Output `table` Entry `k` | `+0x28 + 24*k + 0x08` | `u64` | `hash` (64-bit string hash `H(s)`). |
| Output `table` Entry `k` | `+0x28 + 24*k + 0x10` | `*const u8` | `str_ptr` (pointer into copied string region inside `table`). |
| Output `table` String Copy | `+0x28 + 24*N` | `[u8; str_bytes_len]` | Exact byte copy of `payload[0x14..payload_size]`. |

#### Exact Validation, Hashing & Insertion Semantics

1. **Validation order**:
   - If `*out_table != NULL`: return `0xC000000D`.
   - `payload_size = *(u32*)(desc + 0x08)`. If `payload_size.wrapping_sub(0x18) > 0xFE8` (outside `24..=4096`): return `0xC000000D`.
   - `N = *(u16*)(payload + 0x12) as u32`. If `N == 0`: return `0xC000000D`.
   - `str_bytes_len = payload_size - 0x14`. If `str_bytes_len < 2 * N`: return `0xC000000D`.
2. **Allocations**:
   - `table = nb_fast_sub_140b800f0(0x40, (str_bytes_len as u64) + 0x28 + 24*(N as u64), 0x46777445)`. If `NULL`, return `0xC0000017`.
   - `buckets = nb_fast_sub_140b800f0(0x40, 0x100, 0x46777445)`. If `NULL`, call `ExFreePoolWithTag(table, 0)` and return `0xC0000017`.
3. **Header & String Copy**:
   - Populate `table+0x00..+0x28` as specified above; fill `buckets[0..32]` with `((table + 0x18) as u64) | 1`.
   - `strings_base = table + 0x28 + 24*(N as u64)`; `nb_fast_RtlCopyMemory(strings_base, payload + 0x14, str_bytes_len)`.
4. **Hash Formula**:
   - Define `poly37(bytes: &[u8]) -> u64`:
     $$\text{state}_0 = \text{0x4CB2F}\;(314159), \qquad \text{state}_{j+1} = (\text{state}_j \cdot 37 + \text{bytes}[j]) \bmod 2^{64}.$$
   - For each `k in 0..N` (with `offset: u32` starting at `0`):
     - If `offset >= str_bytes_len - 1`: teardown via `CALL_VA(0xa110b4, table)` and return `0xC000000D`.
     - `rem = str_bytes_len - offset`; `s_ptr = strings_base + offset`.
     - `slen = if s_ptr == NULL { 0 } else { nb_fast_strnlen(s_ptr, rem) }`; `consumed = (slen as u32).wrapping_add(1)`.
     - If `consumed > rem || consumed == 0`: `CALL_VA(0xa110b4, table)` and return `0xC000000D`.
     - `h: u64 = poly37(&s_ptr[0..slen as u32])`.
     - `offset += consumed`.
     - `e = table + 0x28 + 24*(k as u64)`; `e.hash = h`; `e.str_ptr = s_ptr`.
     - Read `ctl = *(u32*)(table + 0x1c)` (`0x400`); `shift = ctl & 0x1F` (`0`); `num_buckets = ctl >> 5` (`32`); `masked = h & ((!0u64) << shift)`.
     - Compute `bhash: u64 = poly37(&masked.to_le_bytes())` (note `0x4CB2F * 37 = 0xB15DCB`, matching the unrolled 8-byte loop).
     - `bucket_idx = ((bhash as u32) & (num_buckets - 1)) as usize` (`bhash & 31`).
     - Prepend `e`: `e.next = buckets[bucket_idx]`; `buckets[bucket_idx] = e as u64`; `*(u32*)(table + 0x18) += 1`.
5. **Finalization**:
   - If `offset != str_bytes_len`: `CALL_VA(0xa110b4, table)` and return `0xC000000D`.
   - Write `*out_table = table`; return `STATUS_SUCCESS` (`0`).

#### Quirks & Edge Cases
- **`QUIRK-ETW-BATCH91-0005-LAST-EMPTY`:** Because each iteration checks `offset >= str_bytes_len - 1`, an empty string `""` (`\0`) is accepted as a non-final string (if total `str_bytes_len >= 2 * N`), but a final 1-byte `"\0"` starting at `str_bytes_len - 1` is rejected with `0xC000000D`.
- **`QUIRK-ETW-BATCH91-0005-TRAILING`:** All `str_bytes_len` bytes must be consumed exactly (`offset == str_bytes_len`); extra trailing bytes trigger `0xa110b4(table)` and `0xC000000D`.

#### Concrete Test Vectors
1. **Valid 2-string payload (`payload_size = 25 = 0x19`, `N = 2`, `match_any = 0`, `match_all = 0x55`, `level = 0`, `mode_flag = 3`, strings `"a\0ab\0"` [5 bytes]):**
   - `table+0x00 = 3`, `table+0x01 = 0xFF`, `table+0x08 = 0xFFFFFFFFFFFFFFFF`, `table+0x10 = 0x55`, `table+0x18 = 2`, `table+0x1c = 0x400`.
   - Entry 0 (`"a"`): `hash = 0x0000000000B15E2C`, `bucket_idx = 30`.
   - Entry 1 (`"ab"`): `hash = 0x0000000019A29CBE`, `bucket_idx = 4`.
   - Returns `STATUS_SUCCESS (0)`, `*out_table = table`.
2. **Valid empty first string (`payload_size = 24 = 0x18`, `N = 2`, strings `"\0ab\0"` [4 bytes]):**
   - Entry 0 (`""`): `hash = 0x000000000004CB2F`, `bucket_idx = 9`.
   - Entry 1 (`"ab"`): `hash = 0x0000000019A29CBE`, `bucket_idx = 4`.
   - Returns `STATUS_SUCCESS (0)`.
3. **Rejection cases (all return `0xC000000D`):** `*out_table != NULL`; `payload_size = 23` or `4097`; `N = 0`; `payload_size = 24, N = 3` (`4 < 6`); missing NUL terminator; trailing unconsumed byte (`"a\0\0"` with `N = 1`).

---

### `NT-BATCH91-0006` — `sub_140265dc4` (`0x265dc4`, `.text`, 850 B `.pdata`, 849 B `nat`)

- **Evidence class:** `decompiler-derived` (`official` `KUSER_SHARED_DATA` fields `InterruptTime`/`SystemTime`, `LIST_ENTRY`, `FAST_FAIL_CORRUPT_LIST_ENTRY`; `target-binary-fact` for `KTHREAD`/`KWAIT_BLOCK`/`KTIMER` offsets and global enlightenment RVAs).
- **Functional summary:** Acquires a thread's embedded spinlock (`thread + 0x40`), checks suspension eligibility (`Flags1 & 0x4000`) and pending suspend count (`+0x2e4`), queues the embedded suspend APC (`+0x288`) if not yet inserted, and — when the thread is in an eligible wait state and global gate `0xfc7020 == 0` — unlinks its wait blocks, cancels/adjusts its thread timer against `KUSER_SHARED_DATA.InterruptTime`/`SystemTime`, optionally triggers `0x2056d0`, updates thread wait/timer flags under re-acquired thread lock, and optionally notifies `0x25dd60`. Returns `1` if `Flags1 & 0x4000` was set, else `0`.
- **Exact Signature (`argc = 2`, `preserve_rax = 0`):**
  - `fn(thread: *mut u8, ctx: *mut u8) -> u8` (`rcx = thread`, `rdx = ctx`; returns BOOLEAN `0` or `1` in `al`).

#### Struct Offsets & Widths

| Base Pointer | Offset | Width | Field / Meaning |
|---|---:|---:|---|
| `thread` (`rcx`) | `+0x40` | `u64` | `ThreadLock`: acquired via `lock bts [thread+0x40], 0`, released via store `0`. |
| `thread` | `+0x70` | `u8` | Wait/misc flags: `(val & 7) == 1` gate; written `3` during unwait; updated `(val & 0xFC) \| 0x04` after re-lock; bit 5 (`0x20`) triggers `0x25dd60`. |
| `thread` | `+0x74` | `u32` | `Flags1`: bit 14 (`0x4000`) gate; bit 18 (`0x40000`) set from `+0x187` bit 0; bit 9 (`0x200`) timer-active flag (copied to bit 17 `0x20000` and cleared after re-lock). |
| `thread` | `+0x78` | `u32` | `Flags2`: if bit 14 (`0x4000`) is set, `lock bts` bit 20 (`0x100000`); on `0 -> 1` transition calls `0x2056d0(*(ptr*)(thread + 0xb8))`. |
| `thread` | `+0xb8` | `*mut u8` | Passed to `0x2056d0`. |
| `thread` | `+0xc0` / `+0xc1` | `u8` / `u8` | `+0xc0 == 0` gate; `+0xc1` written `1` on unwait entry. |
| `thread` | `+0xd0` | `*mut u8` | `WaitBlockList` array of `0x30`-byte `KWAIT_BLOCK` entries. |
| `thread` | `+0x100` | struct | Embedded `KTIMER`: `+0x01: u8` flags (bit 0 = absolute), `+0x08/+0x10: *mut u8` `Flink`/`Blink`, `+0x18: u64` `DueTime`. |
| `thread` | `+0x184` | `u8` | `State` (must be `5` for deep-unwait). |
| `thread` | `+0x186` / `+0x187` | `u8` / `i8` | `+0x186 == 0` gate; `+0x187` bit 0 copied to `Flags1` bit 18. |
| `thread` | `+0x1d0` | struct | Embedded `TimerWaitBlock` (`+0x1e1` = block's `+0x11` `BlockState`, set to `4` if timer already expired). |
| `thread` | `+0x1e4` | `u32` | Must be `0` for deep-unwait. |
| `thread` | `+0x24a` / `+0x24b` | `u8` / `u8` | `+0x24a == 0` gate; `+0x24b` = `WaitBlockCount` (`>= 1`). |
| `thread` | `+0x288` | struct | Embedded `SuspendApc` (`+0x52` = `+0x2da`: `u8 Inserted`). |
| `thread` | `+0x2e4` | `u32` | `SuspendCount` (`== 0` exits early returning `1`; otherwise cleared to `0`). |
| `KWAIT_BLOCK` (`0x30` B) | `+0x00 / +0x08` | `*mut u8` / `*mut u8` | `WaitListEntry.Flink` / `Blink`. |
| `KWAIT_BLOCK` | `+0x10 / +0x11` | `u8` / `u8` | `WaitType` / `BlockState` (`< 5` triggers lock/unlink/set-to-6; `== 4` unlinks `LIST_ENTRY`). |
| `KWAIT_BLOCK` | `+0x20` | `*mut u32` | `Object` header pointer (locked via `0x30a8a0(obj)`, unlocked via `lock and [obj], 0xFFFFFF7F`). |

#### Exact Control Flow & Arithmetic Semantics

1. **Acquire `ThreadLock` (`AcquireThreadLock(thread)`)**:
   - `spin_count: u32 = 0`. Loop: if atomic `lock bts *(u64*)(thread + 0x40), 0` returns old bit `0`, acquired!
   - Else inner wait: increment `spin_count`; if `(spin_count & *(u32*)(0xfc52ac)) == 0 && (*(u32*)(0xfc6af8) & 0x40) != 0 && nb_fast_sub_14022b560() != 0`, call `nb_fast_sub_14022b530(spin_count)` (skipping `pause` on that iteration); else execute `pause`. Reload `*(u64*)(thread + 0x40)`: if `0`, retry `lock bts`; else repeat inner wait.
2. If `(*(u32*)(thread + 0x74) & 0x4000) == 0`: `*(u64*)(thread + 0x40) = 0`; return `0`.
3. If `*(u32*)(thread + 0x2e4) == 0`: `*(u64*)(thread + 0x40) = 0`; return `1`.
4. Set `*(u32*)(thread + 0x2e4) = 0`; `apc = thread + 0x288`; `inserted_now = 0`.
   - If `*(u8*)(apc + 0x52) == 0`: `inserted_now = 1`; `*(u8*)(apc + 0x52) = 1`; `CALL_VA(0x2643f0, apc)`.
5. **Deep-Unwait Gate** (all 8 conditions required):
   - `*(u32*)(0xfc7020) == 0` AND `*(u8*)(thread + 0x184) == 5` AND `(*(u8*)(thread + 0x70) & 7) == 1` AND `*(u32*)(thread + 0x1e4) == 0` AND `*(u8*)(thread + 0x186) == 0` AND `*(u8*)(thread + 0xc0) == 0` AND `*(u8*)(thread + 0x24a) == 0` AND (`*(u8*)(*(ptr*)(thread + 0xd0) + 0x11) == 5 || *(u8*)(*(ptr*)(thread + 0xd0) + 0x10) == 1`).
   - If **any** fails: if `inserted_now != 0`, `CALL_VA(0x2c94a0, ctx, apc, 2, 0)`; release `*(u64*)(thread + 0x40) = 0`; return `1`.
6. **Deep-Unwait Execution**:
   - Update `Flags1`: `f = *(u32*)(thread + 0x74)`; `b = ((*(i8*)(thread + 0x187) as i32) << 18) & 0x40000`; `*(u32*)(thread + 0x74) = (f & !0x40000) | (b as u32)`.
   - `*(u8*)(thread + 0x70) = 3`; `*(u8*)(thread + 0xc1) = 1`; release `*(u64*)(thread + 0x40) = 0`.
   - **Wait-block loop** (`wb = *(ptr*)(thread + 0xd0)`, `end = wb + 0x30 * (*(u8*)(thread + 0x24b) as usize)`, post-tested `do..while wb != end`):
     - If `*(u8*)(wb + 0x11) < 5`:
       - `obj = *(ptr*)(wb + 0x20)`; `CALL_VA(0x30a8a0, obj)`.
       - If `*(u8*)(wb + 0x11) == 4`: validate `wb.Flink.Blink == wb && wb.Blink.Flink == wb` (else `int 0x29` code `3`), unlink `wb`.
       - Atomic `lock and *(u32*)obj, 0xFFFFFF7F`; `*(u8*)(wb + 0x11) = 6`.
     - `wb += 0x30`.
   - **Timer adjustment if `(*(u32*)(thread + 0x74) & 0x200) != 0`**:
     - `now_int = *(u64*)(0xFFFFF78000000008)` (`KUSER_SHARED_DATA.InterruptTime`); `timer = thread + 0x100`.
     - If `(CALL_VA(0x2e87a0, timer, 1) as u8) == 0`:
       - `*(u64*)(timer + 0x18) = 0`; `*(u8*)(thread + 0x1e1) = 4`; `*(ptr*)(timer + 0x08) = thread + 0x1d0`; `*(ptr*)(timer + 0x10) = thread + 0x1d0`.
     - Else (`was_active != 0`):
       - `due = *(u64*)(timer + 0x18)`.
       - If `due <= now_int` (unsigned): `*(u64*)(timer + 0x18) = 0`.
       - Else if `(*(u8*)(timer + 0x01) & 0x01) != 0`: `now_sys = *(u64*)(0xFFFFF78000000014)`; `*(u64*)(timer + 0x18) = due.wrapping_sub(now_int).wrapping_add(now_sys)`.
       - Else: `*(u64*)(timer + 0x18) = now_int.wrapping_sub(due)`.
   - **Secondary flag**: if `(*(u32*)(thread + 0x78) & 0x4000) != 0`: if atomic `lock bts *(u32*)(thread + 0x78), 20` returns old bit `0`, call `CALL_VA(0x2056d0, *(ptr*)(thread + 0xb8))`.
   - Re-acquire `ThreadLock` (`AcquireThreadLock(thread)`).
   - **Flag transition**:
     - `f = *(u32*)(thread + 0x74)`; `bit9 = (f & 0x200) << 8`; `*(u32*)(thread + 0x74) = ((f & !0x20000) | bit9) & !0x200` (moves bit 9 into bit 17 and clears bit 9).
     - `w = (*(u8*)(thread + 0x70) & 0xFC) | 0x04`; `*(u8*)(thread + 0x70) = w`.
     - If `(w & 0x20) != 0`: `CALL_VA(0x25dd60, ctx, thread, 0x100, 0)`.
   - Release `*(u64*)(thread + 0x40) = 0`; return `1`.

#### Quirks & Edge Cases
- **`QUIRK-KE-BATCH91-0006-KUSD`:** Directly reads `KUSER_SHARED_DATA.InterruptTime` (`0xFFFFF78000000008`) and `KUSER_SHARED_DATA.SystemTime` (`0xFFFFF78000000014`) via hardcoded 64-bit VAs.
- **`QUIRK-KE-BATCH91-0006-DO-WHILE`:** Wait-block traversal is a post-tested loop (`wb != wb_start + 0x30 * WaitBlockCount`), requiring `WaitBlockCount >= 1`.

#### Concrete Test Vectors
1. **Ineligible (`Flags1 = 0`):** Acquires/releases `ThreadLock`, returns `0` with no other writes or calls.
2. **Active wait with relative timer (`Flags1 = 0x4200`, `+0x187 = 1`, `now_int = 1000`, `due = 2500`, `timer+1 = 0`, `0x2e87a0 = 1`, `wb[0].BlockState = 4`, `wb[0].WaitType = 1`):** Unlinks `wb[0]`, clears `obj` bit `0x80`, sets `wb[0].BlockState = 6`, writes `timer.DueTime = 0xFFFFFFFFFFFFFA24` (`-1500`), final `Flags1 = 0x00064000`, final `thread+0x70 = 0x04`, returns `1`.
3. **Active wait with absolute timer (`now_int = 1000`, `due = 2500`, `now_sys = 50000`, `timer+1 = 1`):** Writes `timer.DueTime = 51500`.
4. **Already-elapsed timer (`now_int = 3000`, `due = 2500`):** Writes `timer.DueTime = 0`.

---

### `NT-BATCH91-0007` — `sub_140ac7d14` (`0xac7d14`, `PAGE`, 798 B `.pdata`, 797 B `nat`)

- **Evidence class:** `decompiler-derived` (`official` `UNICODE_STRING`, `DEVICE_OBJECT`, `IoCreateDevice`, `IoDeleteDevice`, `IoInvalidateDeviceRelations`, `ObSetSecurityObjectByPointer`, `ObfDereferenceObject`, `RtlInitUnicodeStringEx`, `ExFreePoolWithTag`; `target-binary-fact` for container/child-list offsets, ETW descriptors `0x26e50`/`0x270e0`, and `PAGE` string literals `0xaf3420`/`0xaf3560`).
- **Functional summary:** Reconciles a PnP device-node child list (`node = arg2 - 0x60`) against `target_dev` (`arg1`): when removing (`node.flags & 0x02`), clears bit `0x08` on a matching child's device extension (and tears it down via `0xa59c08` if bit `0x04` is set); when adding/reconciling, either updates an existing matching child, detects an already-existing device by name via `0x8e65f0` (triggering `IoInvalidateDeviceRelations(target_dev, 5)` on first occurrence and saturating a retry counter at `node+0xc8`), or creates a new `FILE_DEVICE_UNKNOWN` device object via `IoCreateDevice` (`DeviceExtensionSize = 0x10`), applies optional security descriptor `node+0x98`, clears `DO_DEVICE_INITIALIZING`, registers it via `0xaa2574`, references the resulting device via `0x219220`, and emits optional ETW traces gated on `0xef0064 & 0x40`.
- **Exact Signature (`argc = 2`, `preserve_rax = 0`):**
  - `fn(target_dev: *mut u8, entry_plus_60: *mut u8) -> *mut u8` (`rcx = target_dev`, `rdx = node + 0x60`; returns referenced `DEVICE_OBJECT*` or `NULL`).

#### Struct Offsets & Widths (`node = entry_plus_60 - 0x60`)

| Base Pointer | Offset | Width | Field / Meaning |
|---|---:|---:|---|
| `node` | `+0x00` | `i32` | Reference count (`lock add [node], 1` on new device creation). |
| `node` | `+0x04` | `u32` | `flags` (bit 1 `0x02` = removal/teardown mode). |
| `node` | `+0x08` / `+0x10` | `u64` / `u64` | Wide string pointers (part 1 & part 2, joined with `L"\\"` via `0x98afa0` and passed to traces). |
| `node` | `+0x48` / `+0x50` | `u16` / `*const u16` | Prebuilt `UNICODE_STRING` (used directly if `Buffer != NULL && Length >= 2`). |
| `node` | `+0x70` | `*const u8` | Substruct (`+0x08: u64` passed to entry trace `0x5a9074`). |
| `node` | `+0x78` | `*mut u8` | `pending_dev` (nullable; cleaned via `0xa5a364` before creation, then overwritten with newly created device). |
| `node` | `+0x80` | `LIST_ENTRY` | Circular list of child records (`+0x00: Flink`, `+0x20: target_dev`, `+0x28: child_dev`). |
| `node` | `+0x98` | `*const u8` | Optional `SECURITY_DESCRIPTOR` (applied via `ObSetSecurityObjectByPointer(..., 0x1C, sd)`). |
| `node` | `+0xc8` | `u16` | `retry_counter` (saturating increment up to `0xFFFF` on `0x8e65f0` hit; reset to `0` on creation). |
| `DEVICE_OBJECT` | `+0x30` | `u32` | `Flags` (bit 7 `0x80` `DO_DEVICE_INITIALIZING` cleared via `btr`). |
| `DEVICE_OBJECT` | `+0x40` | `*mut u8` | `DeviceExtension` (`16 B`: `+0x00: *mut u8 node`, `+0x08: u32 ext_flags`). |

#### Exact Control Flow & Callee Semantics

1. Let `node = entry_plus_60 - 0x60`, `result_dev = NULL`, `alloc_str = NULL`, `created_flag = 1`.
2. **Entry trace**: if `(*(u8*)(0xef0064) & 0x40) != 0`:
   - `CALL_VA(0x5a9074, *(ptr*)(node + 0x70), 0x140026e50, 0 /* dead r8 */, *(u64*)(node + 0x08), *(u64*)(node + 0x10), *(u64*)(*(ptr*)(node + 0x70) + 0x08), *(u32*)(node + 0x04))`.
3. **List search** (`head = node + 0x80`): walk `cur = head.Flink` while `cur != head`; stop on first entry with `*(ptr*)(cur + 0x20) == target_dev` (`found = cur`, else `NULL`).
4. **Branch on `*(u32*)(node + 0x04) & 0x02`**:
   - **Removal mode (`!= 0`)**:
     - `trace_created = 0`.
     - If `found != NULL`: `dev = *(ptr*)(found + 0x28)`; `ext = *(ptr*)(dev + 0x40)`; `*(u32*)(ext + 0x08) &= !0x08`; if `(*(u32*)(ext + 0x08) & 0x04) != 0`, call `CALL_VA(0xa59c08, dev, 0)` and set `node = NULL` (prevents dereferencing potentially freed `node` in exit trace).
     - Go to step 5.
   - **Add/Reconcile mode (`== 0`)**:
     - **If `found != NULL`**:
       - `result_dev = *(ptr*)(found + 0x28)`; `ext = *(ptr*)(result_dev + 0x40)`; `*(u32*)(ext + 0x08) = (*(u32*)(ext + 0x08) & !0x40) | 0x08`; `trace_created = 0`; go to step 5.
     - **If `found == NULL`**:
       - If `target_dev == *(ptr*)(*(ptr*)(0xf8bc38) + 0x20)`:
         - Choose `name_us`: if `*(u64*)(node + 0x50) != 0 && *(u16*)(node + 0x48) >= 2`, use `node + 0x48`; else build `alloc_str` via `CALL_VA(0x98afa0, 0xC8, 0x57706E50, &alloc_str, 3, *(u64*)(node + 0x08), 0x140af3420 /* L"\\" */, *(u64*)(node + 0x10))` (7 args) and initialize `temp_us` via `nb_fast_RtlInitUnicodeStringEx(&temp_us, alloc_str)` (if either returns `< 0`, jump to `CREATE_DEV`).
         - Lookup `existing = CALL_VA(0x8e65f0, name_us, 0x746C6644)`.
         - If `existing != NULL`:
           - If `(*(u8*)(0xef0064) & 0x40) != 0`: `CALL_VA(0x5a8d78, *(u64*)(node + 0x10), 0, 0, *(u64*)(node + 0x08), *(u64*)(node + 0x10), *(u16*)(node + 0xc8) as u32)`.
           - `nb_fast_ObfDereferenceObject(existing)`.
           - If `*(u16*)(node + 0xc8) == 0`: `CALL_VA(0x4a0cd0 /* IoInvalidateDeviceRelations */, target_dev, 5)`.
           - Saturating increment: if `*(u16*)(node + 0xc8) < 0xFFFF`, `*(u16*)(node + 0xc8) += 1`.
           - `trace_created = 0`; go to step 5 (returning `NULL`).
       - **`CREATE_DEV`**:
         - `*(u16*)(node + 0xc8) = 0`.
         - If `*(ptr*)(node + 0x78) != NULL`: `CALL_VA(0xa5a364, *(ptr*)(node + 0x78))`.
         - `trace_created = 0`; `st = CALL_VA(0x9b62b0 /* IoCreateDevice */, *(ptr*)(0xf8a0e0), 0x10, 0, 0x22, 0x80, 0, &created_dev)` (7 args).
         - `result_dev = created_dev`. If `st < 0`, go to step 5.
         - Zero 16 bytes at `ext = *(ptr*)(result_dev + 0x40)`.
         - If `*(ptr*)(node + 0x98) != NULL`:
           - If `CALL_VA(0x87efa0 /* ObSetSecurityObjectByPointer */, result_dev, 0x1C, *(ptr*)(node + 0x98)) < 0`:
             - `CALL_VA(0x286bb0 /* IoDeleteDevice */, result_dev)`; `result_dev = NULL`; `trace_created = 1`; go to step 5.
         - `*(ptr*)(ext + 0x00) = node`; `lock add *(i32*)(node + 0x00), 1`; `*(ptr*)(node + 0x78) = result_dev`; `*(u32*)(ext + 0x08) |= 0x08`; `*(u32*)(result_dev + 0x30) &= !0x80`; `CALL_VA(0xaa2574, node, target_dev, result_dev)`; `trace_created = 1`.
5. **Cleanup, Reference & Exit Trace**:
   - If `alloc_str != NULL`: `ExFreePoolWithTag(alloc_str, 0x57706E50)`.
   - If `result_dev != NULL`: `CALL_VA(0x219220 /* PsReferenceSiloContext */, result_dev)`.
   - If `(*(u8*)(0xef0064) & 0x40) != 0`:
     - `s1 = node != NULL ? *(u64*)(node + 0x08) : 0x140af3560`; `s2 = node != NULL ? *(u64*)(node + 0x10) : 0x140af3560`.
     - `CALL_VA(0x5a8e60, (result_dev != NULL) as u32, 0x1400270e0, 0 /* dead r8 */, s1, s2, (result_dev != NULL) as u32, trace_created)`.
   - Return `result_dev`.

#### Quirks & Edge Cases
- **`QUIRK-PNP-BATCH91-0007-ETW-DEADARGS`:** ETW template helpers `0x5a9074`, `0x5a8d78`, and `0x5a8e60` leave unused `r8` (and `rdx` for `0x5a8d78`) unset per MSVC WPP/MC codegen.
- **`QUIRK-PNP-BATCH91-0007-TRACE-CREATED`:** `trace_created` (`esi`) is `1` even if `ObSetSecurityObjectByPointer` fails and deletes the device (while `result_dev` is `NULL`).

#### Concrete Test Vectors
1. **Existing child in list (`node.flags = 0`, `found.dev_ext+8 = 0x41`):** Updates `dev_ext+8 = (0x41 & !0x40) | 0x08 = 0x09`, references `found.child_dev` via `0x219220`, returns `found.child_dev`.
2. **Removal with teardown bit (`node.flags = 2`, `found.dev_ext+8 = 0x0C`):** Clears bit `0x08` -> `0x04`, sees bit `0x04` set -> calls `0xa59c08(child_dev, 0)`, clears `node = NULL` (exit trace uses `0xaf3560`), returns `NULL`.
3. **Existing named device on first retry (`node+0xc8 = 0`, `target_dev == *(*0xf8bc38 + 0x20)`, `0x8e65f0 != NULL`):** Derefs `existing`, calls `IoInvalidateDeviceRelations(target_dev, 5)`, increments `node+0xc8` to `1`, returns `NULL`. On `node+0xc8 = 0xFFFF`, stays `0xFFFF` and skips `IoInvalidateDeviceRelations`.

---

### `NT-BATCH91-0008` — `sub_1408a74a8` (`0x8a74a8`, `PAGE`, 737 B `.pdata`, 736 B `nat`)

- **Evidence class:** `decompiler-derived` (`official` `OB_POST_OPERATION_INFORMATION`, `ObfReferenceObjectWithTag`, `ObfDereferenceObjectWithTag`, `ExfReleaseRundownProtection`, `SeAuditingWithTokenForSubcategory`, `NTSTATUS`; `target-binary-fact` for `OBJECT_HEADER`, `EPROCESS`, `ObHeaderCookie`, `ObTypeIndexTable`, and `ObpKernelHandleTable` offsets).
- **Functional summary:** Inserts a duplicated object handle into a target process's handle table (or kernel handle table `0xf0f3f8`): obtains target handle table via `0x8a7790`, charges handle count (`0x876030`), decodes the `OBJECT_TYPE` via `ObHeaderCookie` (`0xfc6e8c`) and `ObTypeIndexTable` (`0xfc7840`), invokes pre-operation object callbacks (`0x88ba1c`) if registered, references the object (`'ObHn'`), creates the handle table entry (`0x873350`), optionally emits audit (`0x9b1b50`/`0xac59c8`), tags kernel handles with `0xFFFFFFFF80000000`, releases target process rundown protection (`dst_process + 0x1e8`), invokes post-operation callbacks (`0x8a8ac0`), writes `*out_handle` and `*out_access`, and emits optional ETW handle trace (`0xa5e41c`).
- **Exact Signature (`argc = 5`, `GT4`, `preserve_rax = 0`):**
  - `fn(dup_ctx: *const u8, dst_process: *mut u8, access_mode: u8, out_handle: *mut u64, out_access: *mut u32) -> i32`
  - Argument positions: `rcx = dup_ctx`, `rdx = dst_process`, `r8b = access_mode`, `r9 = out_handle`, `[entry_rsp + 0x28] = out_access`.

#### Struct Offsets & Widths

| Base Pointer | Offset | Width | Field / Meaning |
|---|---:|---:|---|
| `dup_ctx` (`rcx`) | `+0x00` | `*mut u8` | `src_process` (`+0x1d0: u32` PID/ID for ETW trace). |
| `dup_ctx` | `+0x08` | `u64` | `src_handle`. |
| `dup_ctx` | `+0x10` | `*mut u8` | `object` body pointer (`obj_hdr = object - 0x30`; `obj_hdr + 0x18` = `TypeIndex: u8`). |
| `dup_ctx` | `+0x18` | `u32` | `desired_access`. |
| `dup_ctx` | `+0x1c` | `u32` | Auxiliary field passed by pointer `&dup_ctx[0x1c]` to `0x873350`. |
| `dup_ctx` | `+0x24` | `u32` | `handle_attrs` (bit 2 `0x04` = audit duplication). |
| `dst_process` (`rdx`) | `+0x1d0` | `u32` | Target PID/ID passed to `0xa5e41c`. |
| `dst_process` | `+0x1e8` | `EX_RUNDOWN_REF` | Released via `nb_fast_ExfReleaseRundownProtection`. |
| `post_info` (48 B stack) | `+0x00 / +0x04` | `u32 / u32` | `Operation = 2` (`OB_OPERATION_HANDLE_DUPLICATE`), `Flags = is_kernel_table as u32`. |
| `post_info` | `+0x08 / +0x10` | `*mut u8 / *const u8` | `Object = dup_ctx.object`, `ObjectType = decoded obj_type`. |
| `post_info` | `+0x18 / +0x20 / +0x24 / +0x28` | `u64 / i32 / u32 / *mut u32` | `CallContext = 0`, `ReturnStatus = status`, `pad = 0`, `Parameters = &cb_access`. |

#### Exact Control Flow & Formulas

1. Write `*out_handle = 0`.
2. `ht = CALL_VA(0x8a7790, dst_process)`. If `ht == NULL`: return `0xC000010A` (`STATUS_PROCESS_IS_TERMINATING`) immediately (no rundown release, no ETW trace).
3. `is_kernel: u8 = (ht == *(ptr*)(0xf0f3f8)) as u8`; `granted_access = *(u32*)(dup_ctx + 0x18)`.
4. `status = CALL_VA(0x876030, 2, &granted_access, dst_process, *(ptr*)(dup_ctx + 0x10), access_mode, *(u32*)(dup_ctx + 0x24), 0)` (**7 args**). If `status < 0`: `nb_fast_ExfReleaseRundownProtection(dst_process + 0x1e8)`; return `status`.
5. **Object-type decode**:
   $$\text{obj\_hdr} = \text{object} - \text{0x30}, \qquad \text{idx} = \bigl((\text{obj\_hdr} \gg 8) \oplus \text{obj\_hdr}[+\text{0x18}] \oplus \text{*(u8*)(0xfc6e8c)}\bigr) \mathbin{\&} \text{0xFF},$$
   $$\text{obj\_type} = \text{*(ptr*)(0xfc7840} + 8 \cdot \text{idx)}.$$
6. Init empty `cb_list` (`Flink = Blink = &cb_list`). If `(CALL_VA(0x436ed0, obj_type) as u8) != 0`:
   - `cb_access = granted_access`.
   - `status = CALL_VA(0x88ba1c, object, is_kernel, &cb_access, dup_ctx.src_process, dst_process, &cb_list)` (**6 args**).
   - If `status < 0`: `CALL_VA(0x86b880, dst_process, obj_hdr)`; `nb_fast_ExfReleaseRundownProtection(dst_process + 0x1e8)`; return `status`.
   - If `is_kernel == 0`: `granted_access = cb_access`.
7. `nb_fast_ObfReferenceObjectWithTag(object, 0x6E48624F)`.
8. `raw_handle = CALL_VA(0x873350, ht, obj_hdr, granted_access, dup_ctx.handle_attrs, dup_ctx + 0x1c)` (**5 args**).
   - If `raw_handle == 0`: `nb_fast_ObfDereferenceObjectWithTag(object, 0x6E48624F)`; `CALL_VA(0x86b880, dst_process, obj_hdr)`; `status = 0xC000009A`; skip audit to step 10.
9. If `(dup_ctx.handle_attrs & 0x04) != 0` and `(CALL_VA(0x9b1b50 /* SeAuditingWithTokenForSubcategory */, 0x7C, 0) as u8) != 0`:
   - `CALL_VA(0xac59c8, dup_ctx.src_handle, raw_handle, dup_ctx.src_process, dst_process)`.
10. `final_handle = if is_kernel == 1 { raw_handle | 0xFFFFFFFF80000000u64 } else { raw_handle }`.
11. `nb_fast_ExfReleaseRundownProtection(dst_process + 0x1e8)`.
12. If `cb_list.Flink != &cb_list`: re-decode `obj_type` via step 5 formula, set `cb_access = granted_access`, populate `post_info`, call `CALL_VA(0x8a8ac0, &post_info, &cb_list)`.
13. If `status >= 0`: write `*out_handle = final_handle` and `*out_access = granted_access`.
14. If `(*(u32*)(0xfc6b50) & 0x40) != 0 && status >= 0`:
    - `CALL_VA(0xa5e41c, dup_ctx.src_handle, final_handle, object, *(u32*)(dup_ctx.src_process + 0x1d0), *(u32*)(dst_process + 0x1d0), saved_obj_type)` (**6 args**).
15. Return `status`.

#### Quirks & Edge Cases
- **`QUIRK-OB-BATCH91-0008-KERNEL-CB`:** Pre-operation callback modifications to `cb_access` are discarded when `is_kernel == 1` (`ht == *0xf0f3f8`).
- **`QUIRK-OB-BATCH91-0008-POST-ON-FAIL`:** If `0x873350` fails (`raw_handle == 0`, `status = 0xC000009A`) after pre-callbacks populated `cb_list`, post-operation callbacks (`0x8a8ac0`) are still invoked with `ReturnStatus = 0xC000009A`.

#### Concrete Test Vectors
1. **Terminating target (`0x8a7790` returns `NULL`):** Writes `*out_handle = 0`, does NOT modify `*out_access`, returns `0xC000010A`.
2. **Kernel-table duplication & cookie decode:** `object = 0xFFFF800000012330` (`obj_hdr = 0xFFFF800000012300`), `obj_hdr+0x18 = 0x45`, `0xfc6e8c = 0x12` -> `idx = 0x23 ^ 0x45 ^ 0x12 = 0x74`. With `ht == *0xf0f3f8` and `0x873350 = 0x48`: `*out_handle = 0xFFFFFFFF80000048`, `*out_access = desired_access` (even if callback stripped bits), returns `0`.
3. **Handle allocation failure (`0x873350 = 0`):** Derefs object with tag `'ObHn'`, calls `0x86b880`, releases rundown protection, skips `*out_handle`/`*out_access` write (`*out_handle` remains `0`), skips ETW `0xa5e41c`, returns `0xC000009A`.

---

### `NT-BATCH91-0009` — `sub_140468a54` (`0x468a54`, `.text`, 705 B `.pdata`, 704 B `nat`)

- **Evidence class:** `decompiler-derived` (`official` `KeQueryPerformanceCounter`, `KUSER_SHARED_DATA.TickCountQuad`, `memset`; `target-binary-fact` for exact target struct offsets, bucket limits, and QPC division magic constant).
- **Functional summary:** Zeroes and initializes a `0x910`-byte kernel context object (`obj`): clears `[0x000..0x910)`, invokes sub-initializer `0x468d1c(obj + 0xc0, &{0x0C, 0x04})`, initializes three `0x60`-byte queue/bucket substructs at `+0x6d8`, `+0x760`, `+0x7e8` with tick-scaled timestamps from `KUSER_SHARED_DATA.TickCountQuad` and `KeMaximumIncrement` (`0xfc6ae0`), writes range bounds, links `+0x10/+0x50/+0x90` to the three substructs, initializes two sentinel-tagged arrays (`6 × 24 B` at `+0x5c8` and `8 × 16 B` at `+0x658`), configures flags/constants at `+0x308/+0x360/+0x368/+0x570`, and computes a 10 ms QPC tick threshold at `+0x560`.
- **Exact Signature (`argc = 2`, `preserve_rax = 0`):**
  - `fn(obj: *mut u8, owner_ctx: u64) -> ()` (`rcx = obj`, `rdx = owner_ctx`; return value unspecified).

#### Exact Struct Map & Initialization Values (`obj` span: `0x000..0x910`)

| Offset | Width | Written Value / Formula |
|---:|---:|---|
| `0x000..0x0c0` | `192 B` | Zeroed via contiguous 16-byte / 8-byte stores. |
| `0x0c0..0x910` | `0x850 B` | Zeroed via `nb_fast_sub_1406c3a40(obj + 0xc0, 0, 0x850)`, then passed to `CALL_VA(0x468d1c, obj + 0xc0, &{ u32: 0x0C, u32: 0x04 })`. |
| `+0x010 / +0x050 / +0x090` | `3 × ptr` | `obj + 0x6d8`, `obj + 0x760`, `obj + 0x7e8` respectively. |
| `+0x308` | `u8` | `0x02`. |
| `+0x360` | `u32` | `(*(u32*)(obj + 0x360) & !1u32) \| 6` (read-modify-write after `0x468d1c`). |
| `+0x368` | `u32` | `0x00000004`. |
| `+0x560` | `u32` | `qpc_10ms(perf_freq)` (see formula below). |
| `+0x570` | `u32` | `0xFFFFD8EF` (`-10001` signed). |
| `+0x5c8 + 0x18*i` (`i in 0..6`) | `24 B` each | All 24 bytes zeroed, then `+0x00` set to `0xFFFFFFFF` (`u32`). |
| `+0x658 + 0x10*i` (`i in 0..8`) | `16 B` each | `+0x00` set to `0xFFFFFFFF` (`u32`) (bytes `+0x04..+0x10` untouched). |
| `S0 = +0x6d8` (`0x60 B` zeroed) | `+0x70c / +0x718 / +0x720` | `u32`: `tick_scaled()` (read #1); `u64`: `0`; `ptr`: `obj + 0x718`. |
| `+0x738 / +0x740 / +0x748 / +0x750 / +0x758` | `u32 / 4 × u64` | `0`, `1`, `1`, `0x1FFFFFFF`, `owner_ctx`. |
| `S1 = +0x760` (`0x60 B` zeroed) | `+0x794 / +0x7a0 / +0x7a8` | `u32`: `tick_scaled()` (read #2); `u64`: `0`; `ptr`: `obj + 0x7a0`. |
| `+0x7c0 / +0x7c8 / +0x7d0 / +0x7d8 / +0x7e0` | `u32 / 4 × u64` | **`2`** (written `1` then overwritten `2`!), `0x20000000`, `0x20000000`, `0x3FFFFFFF`, `owner_ctx` (written twice!). |
| `S2 = +0x7e8` (`0x60 B` zeroed) | `+0x81c / +0x828 / +0x830` | `u32`: `tick_scaled()` (read #3); `u64`: `0`; `ptr`: `obj + 0x828`. |
| `+0x850 / +0x858 / +0x860` | `3 × u64` | `0`, `0`, `0`. |

#### Exact Arithmetic Formulas

1. **Tick-scaled timestamp (`tick_scaled() -> u32`, re-evaluated 3 times for `S0`, `S1`, `S2`)**:
   - Read `tick_quad: i64 = *(i64*)(0xFFFFF78000000320)` and `max_inc: u32 = *(u32*)(0xfc6ae0)`.
   - Compute:
     $$t_1 = \bigl(((\text{tick\_quad} \gg_{\text{arith}} 12) \text{ as u32}) \text{ as u64}\bigr) \cdot_{\text{wrap}} (\text{max\_inc as u64}),$$
     $$\text{tick\_scaled} = \bigl((t_1 \text{ as i64}) \gg_{\text{arith}} 17\bigr) \text{ as u32}.$$
2. **QPC 10 ms threshold (`obj + 0x560`)**:
   - Call `CALL_VA(0x36de20 /* KeQueryPerformanceCounter */, &perf_freq)` (where `perf_freq: i64` is initialized to `0` before the call; return value discarded).
   - Compute `num: i64 = perf_freq.wrapping_mul(10_000)` (`0x2710`).
   - Exact signed division by `1_000_000` (truncating toward zero via `imul` high-word with `0x431BDE82D7B634DB`, `sar 18`, plus sign-bit correction):
     $$\text{q} = \left\lfloor \frac{\text{num} \cdot \text{0x431BDE82D7B634DB}}{2^{82}} \right\rfloor + \mathbf{1}[\text{num} < 0] = \operatorname{trunc}(\text{num} / 1{,}000{,}000),$$
     and store `q as u32` at `obj + 0x560`.

#### Quirks & Edge Cases
- **`QUIRK-KE-BATCH91-0009-KUSD`:** Directly reads `KUSER_SHARED_DATA.TickCountQuad` (`0xFFFFF78000000320`) three separate times.
- **`QUIRK-KE-BATCH91-0009-OVERWRITE-7C0`:** Offset `obj + 0x7c0` is written `1` after `S1` init and immediately overwritten with `2` after `S2` init (`obj + 0x848` remains `0`); similarly `obj + 0x7e0` is written with `owner_ctx` twice (`obj + 0x868` remains `0`). This exact layout must be preserved 1:1.
- **`QUIRK-KE-BATCH91-0009-RMW-360`:** `obj + 0x360` is updated via `(old & !1) | 6` **after** `0x468d1c` returns, preserving any bits set by `0x468d1c` other than bit 0.

#### Concrete Test Vectors
1. **Standard 10 MHz QPC & 15.625 ms tick (`TickCountQuad = 0x1000000`, `0xfc6ae0 = 156250`, `perf_freq = 10_000_000`, `owner_ctx = 0xDEAD`, `0x468d1c` sets `obj+0x360 = 0x11`):**
   - `tick_scaled = ((4096 * 156250) >> 17) = 4882 (0x1312)` written to `+0x70c`, `+0x794`, `+0x81c`.
   - `+0x360 = (0x11 & !1) | 6 = 0x16`, `+0x368 = 4`, `+0x308 = 2`, `+0x570 = 0xFFFFD8EF`.
   - `+0x560 = (10_000_000 * 10_000) / 1_000_000 = 100_000 (0x000186A0)`.
   - `+0x7c0 = 2`, `+0x758 = +0x7e0 = 0xDEAD`, `+0x10 = obj+0x6d8`, `+0x50 = obj+0x760`, `+0x90 = obj+0x7e8`.
   - All 6 entries at `+0x5c8..+0x658` start with `0xFFFFFFFF` followed by 20 zero bytes; all 8 entries at `+0x658..+0x6d8` start with `0xFFFFFFFF`.
2. **ACPI PM timer (`perf_freq = 3_579_545`):** `num = 35_795_450_000` -> `+0x560 = 35_795 (0x00008BD3)`.
3. **Negative `perf_freq` (`perf_freq = -10_000_000`):** `num = -100_000_000_000` -> `+0x560 = 0xFFFE7960` (`-100_000`).
