# NT-BATCH70-0001 — Clean-Room Behavioral Specifications (Compression Dispatch, Interlocked Bit-Run Clear/Set, BaseMcb Last-Entry Lookup, NLS Size Queries, Unicode Suffix Match, RangeList Availability/Iteration/Owner-Delete, AVL & Generic-Table Traversal, Elapsed Time Fields, ACL Info Query)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH70-0001` (items `NT-BATCH70-0001`..`NT-BATCH70-0015`, plus 1 newly co-specced pure leaf helper: `0x451f70`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavior analysis via Apple LLVM `objdump`; `official` noted for WDK-documented prototypes and NTSTATUS contracts; `target-binary-fact` for PE/export/constant-table bytes; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch70`, the 700+ pure-Blood functions milestone) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 15 main targets (plus the cold chunk of `0xa865a0` and co-specced leaf helper `0x451f70`) have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], 421 parsed `sym=3` sites).
> - **All 15 main targets + helper `0x451f70`** have **zero SEH / unwind handlers** (`flags = 0` — zero `UNW_FLAG_EHANDLER`, zero `UNW_FLAG_UHANDLER`, zero `CHAININFO`, zero `/GS` cookies) and are `safe=1` (`reason = ok`).
> - **Zero targets acquire any spinlock or mutex.** (`0x899310` and `0x8995d0` emit a `lock or [rsp], 0` read-acquire fence before reading silo globals; `0x467690` and `0x462dc0` use lock-prefixed `and`/`or` on individual partial 32-bit bitmap words only.)
> - **Zero targets use exotic cache-flush intrinsics (`clwb`/`clflushopt`/`clflush`) or `gs:` segment reads directly.** (Only pre-specced helper `0x89a2b0` from `NT-BATCH69-0001` reads `gs:[0x188]`.)
> - **One main target has a cold out-of-line chunk outside its primary `.pdata` entry** (audited and incorporated):
>   - `0xa865a0` (`RtlDeleteOwnersRanges`) → `0xb42278..0xb422bc` (68 B: merged-sublist scan/delete via `0x789ad8` + `__fastfail(3)` corrupt-list-entry trap).
> - **One export is a 4-way alias:** `0x8995d0` simultaneously exports `RtlUnicodeStringToAnsiSize`, `RtlUnicodeStringToOemSize`, `RtlxUnicodeStringToAnsiSize`, and `RtlxUnicodeStringToOemSize`.
> - **Why 0 `safe=0` rescues in this batch:** All 22 remaining zero-SEH `safe=0` exports in `fear_native_manifest.tsv` are `special_abi` context/unwind/process-attach/bugcheck routines (`RtlRestoreContext`, `RtlCaptureContext`, `KeSaveStateForHibernate`, `KeBugCheckEx`, `RtlWalkFrameChain`, `KeAttachProcess`, `RtlLookupFunctionEntry`, `RtlVirtualUnwind2`, `RtlVirtualUnwind`, `KeSaveExtendedProcessorState`, `ExRaiseStatus`, `KeDetachProcess`, `KeUnstackDetachProcess`, `KeFlushCurrentTbImmediately`, `KeStackAttachProcess`, `KeRestoreExtendedProcessorState`, `KeBugCheck`), `raw_priv` pushlock wait (`ExTimedWaitForUnblockPushLock`), `stack_args>8` audit alarm (`SeOpenObjectAuditAlarmForNonObObject`), `mid_target` (`KeSetLastBranchRecordInUse`, `FsRtlDismountComplete`), or `size<5` (`KeSweepLocalCaches`).

---

## 1. Summary Matrix

### 1.1 Main 15-Function Roster (**2,699 B `.pdata` [+68 B cold = 2,767 B total code] / 2,741 B manifest native** — 15 `safe=1`, **0 `safe=0` rescues**, 0 SEH, 0 locks)

| Spec ID | RVA | Export Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast693`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH70-0001` | `0x280e20` | `RtlCompressBuffer` | `.text` / 1 ch | **363 B** | 359 B | **8 (`GT4`)** | `1` (`ok`) | `{0}` | `0x280fa0`, `0xb73920`, `0x2825a0`, `0x6b77f0`; table `0x1000` |
| `NT-BATCH70-0002` | `0x3b1a30` | `RtlDecompressBufferEx` | `.text` / 1 ch | **182 B** | 180 B | **7 (`GT4`)** | `1` (`ok`) | `{0}` | `0x3b1af0`, `0x6b77f0`; table `0x2080` |
| `NT-BATCH70-0003` | `0x467690` | `RtlInterlockedClearBitRun` | `.text` / 1 ch | **181 B** | 180 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)**; lock-prefixed partial dword `and` |
| `NT-BATCH70-0004` | `0x462dc0` | `RtlInterlockedSetBitRun` | `.text` / 1 ch | **181 B** | 180 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)**; lock-prefixed partial dword `or` |
| `NT-BATCH70-0005` | `0x486780` | `FsRtlLookupLastBaseMcbEntryAndIndex` | `.text` / 1 ch | **172 B** | 171 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH70-0006` | `0x899310` | `RtlMultiByteToUnicodeSize` | `PAGE` / 1 ch | **170 B** | 169 B | 3 | `1` (`ok`) | `{0}` | `0x89a2b0` *(batch69)*, `0x2c0d70` *(batch63)*, `0x89a7b0*` |
| `NT-BATCH70-0007` | `0x7893c0` | `RtlSuffixUnicodeString` | `PAGE` / 1 ch | **167 B** | 166 B | 3 | `1` (`ok`) | `{0}` | `0x2c0d70` *(batch63)*, `0x40cb80*`, `0x6c3910*` |
| `NT-BATCH70-0008` | `0xa3d210` | `RtlIsRangeAvailable` | `PAGE` / 1 ch | **167 B** | 166 B | **8 (`GT4`)** | `1` (`ok`) | `{0}` | `0xa3d2c0*` *(only callee, already in `pn_fast693`)* |
| `NT-BATCH70-0009` | `0xa3d3b0` | `RtlGetNextRange` | `PAGE` / 1 ch | **167 B** | 164 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH70-0010` | `0x42bff0` | `RtlEnumerateGenericTableWithoutSplayingAvl` | `.text` / 1 ch | **164 B** | 161 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH70-0011` | `0x8995d0` | `RtlUnicodeStringToAnsiSize` *(+3 aliases)* | `PAGE` / 1 ch | **160 B** | 159 B | 1 | `1` (`ok`) | `{0}` | `0x89a2b0` *(batch69)*, `0x2c0d70` *(batch63)*, `0x89a340*` |
| `NT-BATCH70-0012` | `0x789f70` | `RtlTimeToElapsedTimeFields` | `PAGE` / 1 ch | **159 B** | 158 B | 2 | `1` (`ok`) | `{0}` | `0x451f70` *(co-specced pure leaf)* |
| `NT-BATCH70-0013` | `0x9fed40` | `RtlQueryInformationAcl` | `PAGE` / 1 ch | **156 B** | 152 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH70-0014` | `0xa865a0` | `RtlDeleteOwnersRanges` | `PAGE` / 1 ch (+68 B cold) | **156 B** | 223 B | 2 | `1` (`ok`) | `{0}` | `0xa6e118*`, `0x789ad8`; cold `0xb42278..0xb422bc` |
| `NT-BATCH70-0015` | `0x45d520` | `RtlGetElementGenericTable` | `.text` / 1 ch | **154 B** | 153 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |

*Aliases at `0x8995d0`: `RtlUnicodeStringToAnsiSize`, `RtlUnicodeStringToOemSize`, `RtlxUnicodeStringToAnsiSize`, `RtlxUnicodeStringToOemSize`.*

### 1.2 Co-Specced Pure Leaf Helper (**109 B `.pdata` / 108 B manifest native**, `safe=1`, 0 SEH, 0 locks)

| RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | Unwind | Role |
|---|---|---|---:|---:|---:|---|---|
| `0x451f70` | `sub_140451f70` (`RtlpTimeToDaysAndMilliseconds`) | `.text` / 1 ch | 109 B | 108 B | 3 | `{0}` | Pure 0-call 100-ns-to-`(days, rem_ms)` converter using magic-multiply constants at `0x145d0` and `0x145c8`; called by `0012` |

*Combined batch70 footprint (15 main + 1 newly co-specced helper): **2,808 B `.pdata` (+68 B cold = 2,876 B total code) / 2,849 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch
- `0x280e20` (`RtlCompressBuffer`): **8 args** (`CompressedBufferSize` at caller `[rsp+0x28]`, `UncompressedChunkSize` at `[rsp+0x30]`, `FinalCompressedSize` at `[rsp+0x38]`, `WorkSpace` at `[rsp+0x40]`).
- `0x3b1a30` (`RtlDecompressBufferEx`): **7 args** (`CompressedBufferSize` at caller `[rsp+0x28]`, `FinalUncompressedSize` at `[rsp+0x30]`, `WorkSpace` at `[rsp+0x38]`).
- `0xa3d210` (`RtlIsRangeAvailable`): **8 args** (`AttributeAvailableMask` at caller `[rsp+0x28]`, `Context` at `[rsp+0x30]`, `IsConflictRoutine` at `[rsp+0x38]`, `Available` at `[rsp+0x40]`).

---

## 2. Shared Callees, Global RVAs & Verified NTSTATUS Map

### 2.1 External / Internal Callees

| RVA | In `pn_fast693` | Signature / Role | Used By |
|---|---|---|---|
| `0x89a7b0` | **Yes** (`RtlUTF8ToUnicodeN`) | `RtlUTF8ToUnicodeN(out, out_max, out_len, src, src_bytes) -> i32` | `0006` |
| `0x89a340` | **Yes** (`RtlUnicodeToUTF8N`) | `RtlUnicodeToUTF8N(out, out_max, out_len, src, src_bytes) -> i32` | `0011` |
| `0x40cb80` | **Yes** (`sub_14040cb80`) | `RtlpUpcaseUnicodeChar(table: *const UpcaseTrie, ch: u16) -> u16` | `0007` |
| `0x6c3910` | **Yes** (`memcmp`) | `memcmp(a, b, len) -> i32` | `0007` |
| `0xa3d2c0` | **Yes** (`sub_140a3d2c0`) | `RtlpIsRangeAvailable(iter, start, end, attr_mask, shared_conflict, shared_avail, check_conflicts, ctx, cb) -> u8` (9 args) | `0008` |
| `0xa6e118` | **Yes** (`sub_140a6e118`) | `RtlpFreeRangeEntry(entry)` *(co-specced in `NT-BATCH68-0001`)* | `0014` |
| `0x89a2b0` | No *(batch69)* | `RtlpIsUtf8Process(unused: u32) -> u8` (reads `gs:[0x188]`, `flags=1` EHANDLER) | `0006`, `0011` |
| `0x2c0d70` | No *(batch63)* | `PsGetCurrentSiloGlobals() -> *const SiloGlobals` | `0006`, `0007`, `0011` |
| `0x789ad8` | No | `RtlpDeleteRangeFromMerged(sub_entry, merged_parent) -> i32` | `0014` (cold) |
| `0x280fa0` | No | Compression dispatch entry `[6]` (`CompressBuffer` fast path) | `0001` |
| `0xb73920` | No | Compression dispatch entry `[2]` (LZNT1 `CompressBuffer` fast path) | `0001` |
| `0x2825a0` | No | Compression dispatch entry `[4]` (XPRESS_HUFF `CompressBuffer` fast path) | `0001` |
| `0x3b1af0` | No | Decompression dispatch entry `[6]` (`DecompressBufferEx` fast path) | `0002` |
| `0x6b77f0` | No | `_guard_dispatch_icall` (CFG indirect call for remaining dispatch entries) | `0001`, `0002` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Type / Init Value | Meaning | Used By |
|---|---|---|---|
| `0x1000` | `[*const fn; 9]` | Compression handler table indexed by `fmt` (`0..=8`). Entries: `[0]=0`, `[1]=0`, `[2]=0xb73920`, `[3]=0x4213c0`, `[4]=0x2825a0`, `[5]=0x794350`, `[6]=0x280fa0`, `[7]=0x5ef270`, `[8]=0x5ef2c0` | `0001` |
| `0x2080` | `[*const fn; 9]` | Decompression handler table indexed by `fmt` (`0..=8`). Entries: `[0]=0`, `[1]=0`, `[2]=0xa0ed30`, `[3]=0x4503b0`, `[4]=0x3dcc00`, `[5]=0x794610`, `[6]=0x3b1af0`, `[7]=0x5ef430`, `[8]=0x5ef470` | `0002` |
| `0x145c8` | `u64 = 0xc6d750ebfa67b90e` | Unsigned reciprocal multiplier for `ms / 86_400_000` (with post-shift `>> 26`) | `0x451f70` |
| `0x145d0` | `u64 = 0xd1b71758e219652c` | Unsigned reciprocal multiplier for `ticks / 10_000` (with post-shift `>> 13`) | `0x451f70` |

### 2.3 Verified NTSTATUS Constants (`official` `ntstatus.h` + binary verification)

| Constant | Hex | Used By |
|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | `0006`, `0008`, `0009`, `0013`, `0014` |
| `STATUS_NO_MORE_ENTRIES` | `0x8000001A` | `0009` |
| `STATUS_INVALID_INFO_CLASS` | `0xC0000003` | `0013` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `0001`, `0002`, `0009`, `0013` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | `0013` |
| `STATUS_UNSUPPORTED_COMPRESSION` | `0xC000025F` | `0001`, `0002` |

---

## 3. Compression Dispatch Specifications

### 3.1 `NT-BATCH70-0001` — `0x280e20` (`RtlCompressBuffer`)

- **Evidence class:** `decompiler-derived` (`official` prototype).
- **Prototype (`official`, 8 args — `GT4`):**
  ```c
  NTSTATUS RtlCompressBuffer(
      USHORT CompressionFormatAndEngine, // arg1 (rcx)
      PUCHAR UncompressedBuffer,         // arg2 (rdx)
      ULONG  UncompressedBufferSize,     // arg3 (r8d)
      PUCHAR CompressedBuffer,           // arg4 (r9)
      ULONG  CompressedBufferSize,       // arg5 ([rsp+0x28])
      ULONG  UncompressedChunkSize,      // arg6 ([rsp+0x30])
      PULONG FinalCompressedSize,        // arg7 ([rsp+0x38])
      PVOID  WorkSpace                   // arg8 ([rsp+0x40])
  );
  ```
- **Validation order & behavior:**
  1. `format = CompressionFormatAndEngine & 0x00FF`.
  2. If `format < 2`: return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  3. If `format > 8`: return `STATUS_UNSUPPORTED_COMPRESSION` (`0xC000025F`).
  4. `engine = (CompressionFormatAndEngine & 0xFF00) as u32`.
  5. Look up `handler = CompressTable[format]` from RVA `0x1000`.
  6. Call `handler(engine, UncompressedBuffer, UncompressedBufferSize, CompressedBuffer, CompressedBufferSize, UncompressedChunkSize, FinalCompressedSize, WorkSpace)` (direct fast-path calls for `0x280fa0`, `0xb73920`, `0x2825a0`; CFG indirect call `0x6b77f0` for all other entries `[3, 5, 7, 8]`) and return its `NTSTATUS`.
- **Quirks:** No NULL checks on buffer/workspace pointers prior to dispatch; `engine` retains its unshifted upper-byte position (e.g., `0x0100` for `COMPRESSION_ENGINE_MAXIMUM`).
- **Python-verified test vectors (format/engine gate):**

| `CompressionFormatAndEngine` | `format` | `engine` | Result |
|---:|---:|---:|---|
| `0x0000` | `0` | `0x0000` | `0xC000000D` (`STATUS_INVALID_PARAMETER`) |
| `0x0001` | `1` | `0x0000` | `0xC000000D` (`STATUS_INVALID_PARAMETER`) |
| `0x0101` | `1` | `0x0100` | `0xC000000D` (`STATUS_INVALID_PARAMETER`) |
| `0x0002` | `2` | `0x0000` | Dispatch `table[2]` (`0xb73920`) with `engine = 0x0000` |
| `0x0102` | `2` | `0x0100` | Dispatch `table[2]` (`0xb73920`) with `engine = 0x0100` |
| `0x0004` | `4` | `0x0000` | Dispatch `table[4]` (`0x2825a0`) with `engine = 0x0000` |
| `0x0006` | `6` | `0x0000` | Dispatch `table[6]` (`0x280fa0`) with `engine = 0x0000` |
| `0x0008` | `8` | `0x0000` | Dispatch `table[8]` (`0x5ef2c0`) with `engine = 0x0000` |
| `0x0009` | `9` | `0x0000` | `0xC000025F` (`STATUS_UNSUPPORTED_COMPRESSION`) |
| `0x01FF` | `255` | `0x0100` | `0xC000025F` (`STATUS_UNSUPPORTED_COMPRESSION`) |

---

### 3.2 `NT-BATCH70-0002` — `0x3b1a30` (`RtlDecompressBufferEx`)

- **Evidence class:** `decompiler-derived` (`official` prototype).
- **Prototype (`official`, 7 args — `GT4`):**
  ```c
  NTSTATUS RtlDecompressBufferEx(
      USHORT CompressionFormat,     // arg1 (cx)
      PUCHAR UncompressedBuffer,    // arg2 (rdx)
      ULONG  UncompressedBufferSize,// arg3 (r8d)
      PUCHAR CompressedBuffer,      // arg4 (r9)
      ULONG  CompressedBufferSize,  // arg5 ([rsp+0x28])
      PULONG FinalUncompressedSize, // arg6 ([rsp+0x30])
      PVOID  WorkSpace              // arg7 ([rsp+0x38])
  );
  ```
- **Validation order & behavior:**
  1. `format = CompressionFormat & 0x00FF`. (Upper byte `0xFF00` is masked off and ignored.)
  2. If `format < 2`: return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  3. If `format > 8`: return `STATUS_UNSUPPORTED_COMPRESSION` (`0xC000025F`).
  4. Look up `handler = DecompressTable[format]` from RVA `0x2080`.
  5. Call `handler(UncompressedBuffer, UncompressedBufferSize, CompressedBuffer, CompressedBufferSize, 0u32 /* UncompressedFragmentOffset/flags */, FinalUncompressedSize, WorkSpace)` (direct fast-path call for `0x3b1af0`, CFG indirect call `0x6b77f0` for all other entries `[2, 3, 4, 5, 7, 8]`) and return its `NTSTATUS`.
- **Quirks:** Upper byte of `CompressionFormat` is silently ignored (e.g., `0x0102` dispatches as format `2`, and `0x0101` fails with `STATUS_INVALID_PARAMETER`).
- **Python-verified test vectors:** Same format gate table as `NT-BATCH70-0001` (`0..1 -> 0xC000000D`, `2..8 -> dispatch table[format]` at `0x2080` with 5th arg `0`, `9..255 -> 0xC000025F`).

---

## 4. Interlocked Bitmap-Run Specifications

### 4.1 `NT-BATCH70-0003` — `0x467690` (`RtlInterlockedClearBitRun`)

- **Evidence class:** `decompiler-derived` (0 calls, 0 globals; sister to `NT-BATCH69-0013` `RtlInterlockedClearBitRunEx`).
- **Prototype (`official`, 3 args):**
  ```c
  VOID RtlInterlockedClearBitRun(
      PRTL_BITMAP BitMapHeader, // arg1 (rcx): Buffer at +0x08 (SizeOfBitMap at +0x00 is NOT checked)
      ULONG       StartingIndex,// arg2 (edx)
      ULONG       NumberToClear // arg3 (r8d)
  );
  ```
- **Behavior & memory ordering:**
  1. Compute `word_ptr = (BitMapHeader->Buffer as *mut u32).add((StartingIndex >> 5) as usize)`.
  2. `bit = StartingIndex & 31` (`u32`, zero-extended to `u64`).
  3. `rem = NumberToClear` (`u32`, zero-extended to `u64`).
  4. **Single-word fast path** (`bit + rem <= 32`, computed in 64-bit unsigned arithmetic with no overflow):
     - If `rem == 32`: **non-atomic** plain store `*word_ptr = 0`.
     - Else: `mask = !(((1u32 << rem).wrapping_sub(1)) << bit)` and emit `lock and *word_ptr, mask` (note: when `rem == 0`, `mask = 0xFFFF_FFFF` and the `lock and` is still emitted).
  5. **Multi-word path** (`bit + rem > 32`):
     - If `bit != 0`:
       - `first = 32 - bit` (`1..=31`).
       - `mask = !(((1u32 << first).wrapping_sub(1)) << bit)`; emit `lock and *word_ptr, mask`.
       - `rem -= first`; `word_ptr = word_ptr.add(1)`.
     - While `rem >= 32`: **non-atomic** plain store `*word_ptr = 0`; `rem -= 32`; `word_ptr = word_ptr.add(1)`.
     - If `rem > 0` (`1..=31`): `mask = 0xFFFF_FFFFu32 << rem`; emit `lock and *word_ptr, mask`.
- **Quirks:** `QUIRK-RTL-BITRUN-01`: Does not bounds-check against `BitMapHeader->SizeOfBitMap`; full aligned 32-bit words use plain non-atomic stores while partial words use `lock and`; `NumberToClear == 0` still performs a `lock and` with `0xFFFF_FFFF`.
- **Python-verified test vectors:**

| Initial `[u32]` | `StartingIndex` | `NumberToClear` | Result `[u32]` | Emitted Word Ops |
|---|---:|---:|---|---|
| `[0xFFFFFFFF, 0x12345678]` | `4` | `8` | `[0xFFFFF00F, 0x12345678]` | `lock_and(0, 0xFFFFF00F)` |
| `[0xDEADBEEF]` | `5` | `0` | `[0xDEADBEEF]` | `lock_and(0, 0xFFFFFFFF)` |
| `[0xDEADBEEF]` | `0` | `32` | `[0x00000000]` | `plain_store(0, 0x00000000)` |
| `[0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF]` | `28` | `40` | `[0x0FFFFFFF, 0x00000000, 0xFFFFFFF0]` | `lock_and(0, 0x0FFFFFFF)`, `plain_store(1, 0x00000000)`, `lock_and(2, 0xFFFFFFF0)` |
| `[0xFFFFFFFF, 0xFFFFFFFF]` | `0` | `35` | `[0x00000000, 0xFFFFFFF8]` | `plain_store(0, 0x00000000)`, `lock_and(1, 0xFFFFFFF8)` |

---

### 4.2 `NT-BATCH70-0004` — `0x462dc0` (`RtlInterlockedSetBitRun`)

- **Evidence class:** `decompiler-derived` (0 calls, 0 globals; exact dual of `NT-BATCH70-0003`).
- **Prototype (`official`, 3 args):**
  ```c
  VOID RtlInterlockedSetBitRun(
      PRTL_BITMAP BitMapHeader, // arg1 (rcx): Buffer at +0x08 (SizeOfBitMap at +0x00 is NOT checked)
      ULONG       StartingIndex,// arg2 (edx)
      ULONG       NumberToSet   // arg3 (r8d)
  );
  ```
- **Behavior & memory ordering:** Exact bitwise dual of `RtlInterlockedClearBitRun`:
  - Full aligned 32-bit words use **non-atomic** plain store `0xFFFF_FFFF`.
  - Partial words (and `NumberToSet == 0` with mask `0`) use `lock or *word_ptr, mask`.
  - Trailing partial word (`1 <= rem <= 31`) uses `mask = (1u32 << rem) - 1`.
- **Python-verified test vectors:**

| Initial `[u32]` | `StartingIndex` | `NumberToSet` | Result `[u32]` | Emitted Word Ops |
|---|---:|---:|---|---|
| `[0x00000000, 0x12345678]` | `4` | `8` | `[0x00000FF0, 0x12345678]` | `lock_or(0, 0x00000FF0)` |
| `[0x12345678]` | `5` | `0` | `[0x12345678]` | `lock_or(0, 0x00000000)` |
| `[0x00000000]` | `0` | `32` | `[0xFFFFFFFF]` | `plain_store(0, 0xFFFFFFFF)` |
| `[0x00000001, 0x00000000, 0x80000000]` | `28` | `40` | `[0xF0000001, 0xFFFFFFFF, 0x8000000F]` | `lock_or(0, 0xF0000000)`, `plain_store(1, 0xFFFFFFFF)`, `lock_or(2, 0x0000000F)` |
| `[0x00000000, 0x00000000]` | `0` | `35` | `[0xFFFFFFFF, 0x00000007]` | `plain_store(0, 0xFFFFFFFF)`, `lock_or(1, 0x00000007)` |

---

## 5. `BASE_MCB`, NLS Size Queries & Unicode Suffix Specifications

### 5.1 `NT-BATCH70-0005` — `0x486780` (`FsRtlLookupLastBaseMcbEntryAndIndex`)

- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Prototype (`official`, 4 args):**
  ```c
  BOOLEAN FsRtlLookupLastBaseMcbEntryAndIndex(
      PBASE_MCB OpaqueMcb, // arg1 (rcx): PairCount (u32) at +0x04, Mapping (*const [u32; 2]) at +0x10
      PLONGLONG LargeVbn,  // arg2 (rdx)
      PLONGLONG LargeLbn,  // arg3 (r8)
      PULONG    Index      // arg4 (r9)
  );
  ```
- **Behavior:**
  1. Let `count = OpaqueMcb->PairCount`.
  2. If `count == 0`:
     - Set `ret = 0` (`FALSE`). Do **not** modify `LargeVbn->LowPart`, `LargeLbn->LowPart`, or `*Index`.
     - Proceed to step 4 (sign-extension tail!).
  3. Else (`count > 0`):
     - `last = count - 1`.
     - `next_vbn = Mapping[last][0]`, `lbn = Mapping[last][1]`.
     - If `lbn == 0xFFFF_FFFF` (hole): `LargeLbn->LowPart = 0xFFFF_FFFF`.
     - Else: `prev_next = if last == 0 { 0 } else { Mapping[last - 1][0] }`; `LargeLbn->LowPart = lbn.wrapping_add(next_vbn.wrapping_sub(prev_next)).wrapping_sub(1)`.
     - `LargeVbn->LowPart = next_vbn.wrapping_sub(1)`.
     - `*Index = last`.
     - `ret = 1` (`TRUE`).
  4. **Sign-extension tail (runs unconditionally, even when `ret == FALSE`):**
     - `LargeVbn->HighPart = if LargeVbn->LowPart == 0xFFFF_FFFF { 0xFFFF_FFFFu32 } else { 0 }`.
     - `LargeLbn->HighPart = if LargeLbn->LowPart == 0xFFFF_FFFF { 0xFFFF_FFFFu32 } else { 0 }`.
  5. Return `ret`.
- **Quirks:** `QUIRK-FSRTL-MCB-01`: Even when `PairCount == 0` and `FALSE` is returned, `LargeVbn->HighPart` and `LargeLbn->HighPart` are overwritten based solely on whether their pre-existing `LowPart` equals `0xFFFF_FFFF`.
- **Python-verified test vectors:**

| Pairs `[(NextVbn, Lbn)]` | Pre-init `(VbnLo, LbnLo)` | Return | `*LargeVbn` | `*LargeLbn` | `*Index` |
|---|---|---:|---:|---:|---:|
| `[]` | `(5, 7)` | `0` | `0x0000000000000005` | `0x0000000000000007` | *(unchanged)* |
| `[]` | `(0xFFFFFFFF, 0xFFFFFFFF)` | `0` | `0xFFFFFFFFFFFFFFFF` | `0xFFFFFFFFFFFFFFFF` | *(unchanged)* |
| `[(10, 100)]` | `(0, 0)` | `1` | `0x0000000000000009` | `0x000000000000006D` | `0` |
| `[(5, 0xFFFFFFFF)]` | `(0, 0)` | `1` | `0x0000000000000004` | `0xFFFFFFFFFFFFFFFF` | `0` |
| `[(10, 100), (16, 500)]` | `(0, 0)` | `1` | `0x000000000000000F` | `0x00000000000001F9` | `1` |
| `[(10, 100), (20, 0xFFFFFFFF)]` | `(0, 0)` | `1` | `0x0000000000000013` | `0xFFFFFFFFFFFFFFFF` | `1` |
| `[(0, 10)]` | `(0, 0)` | `1` | `0xFFFFFFFFFFFFFFFF` | `0x0000000000000009` | `0` |

---

### 5.2 `NT-BATCH70-0006` — `0x899310` (`RtlMultiByteToUnicodeSize`)

- **Evidence class:** `decompiler-derived` (`official` prototype; sister to `NT-BATCH69-0005` `RtlUnicodeToMultiByteSize`).
- **Prototype (`official`, 3 args):**
  ```c
  NTSTATUS RtlMultiByteToUnicodeSize(
      PULONG BytesInUnicodeString,   // arg1 (rcx)
      PCCH   MultiByteString,        // arg2 (rdx)
      ULONG  BytesInMultiByteString  // arg3 (r8d)
  );
  ```
- **Behavior:**
  1. Call `RtlpIsUtf8Process(0)` (`0x89a2b0`).
  2. **UTF-8 path** (`!= 0`):
     - If `BytesInMultiByteString == 0`: `*BytesInUnicodeString = 0`; return `STATUS_SUCCESS` (`0`).
     - Else: tail-call `RtlUTF8ToUnicodeN(NULL, 0, BytesInUnicodeString, MultiByteString, BytesInMultiByteString)` (`0x89a7b0`, in `pn_fast693`) and return its `NTSTATUS`.
  3. **Legacy ANSI path** (`== 0`):
     - Emit read-acquire fence (`lock or [rsp], 0`).
     - `globals = PsGetCurrentSiloGlobals()` (`0x2c0d70`).
     - `mb_tag = *(u16*)(globals + 0x414)`; `lead_table = *(const u16**)(globals + 0x498)`.
     - If `mb_tag == 0` (SBCS): `*BytesInUnicodeString = BytesInMultiByteString.wrapping_mul(2)`; return `STATUS_SUCCESS`.
     - Else (DBCS): walk `BytesInMultiByteString` bytes; each non-lead byte consumes 1 byte and adds `2` to `out`; each lead byte (`lead_table[b] != 0`) consumes 2 bytes (or 1 byte if dangling at end of buffer) and adds `2` to `out`. Store `*BytesInUnicodeString = out`; return `STATUS_SUCCESS`.
- **Quirks:** A dangling DBCS lead byte at end-of-buffer still counts as 1 UTF-16 code unit (`+2` bytes). No overflow check on `BytesInMultiByteString * 2` in SBCS mode (wrapping `u32`).
- **Python-verified test vectors (non-UTF8, lead set `{0x81}`):**
  - SBCS `b"hello"` → `10 B`, `STATUS_SUCCESS`.
  - DBCS `b""` → `0 B`; `b"abc"` → `6 B`; `[0x81, 0x40, 0x41]` → `4 B`; `[0x41, 0x81]` (dangling lead) → `4 B`; `[0x81, 0x81, 0x41]` (lead swallows second `0x81`, then `0x41`) → `4 B`.

---

### 5.3 `NT-BATCH70-0007` — `0x7893c0` (`RtlSuffixUnicodeString`)

- **Evidence class:** `decompiler-derived` (`official` prototype).
- **Prototype (`official`, 3 args):**
  ```c
  BOOLEAN RtlSuffixUnicodeString(
      PCUNICODE_STRING String1,        // arg1 (rcx): candidate suffix (Length u16 at +0x00, Buffer at +0x08)
      PCUNICODE_STRING String2,        // arg2 (rdx): full string
      BOOLEAN          CaseInSensitive // arg3 (r8b)
  );
  ```
- **Behavior:**
  1. Unconditionally call `globals = PsGetCurrentSiloGlobals()` (`0x2c0d70`) and load `upcase_trie = *(const void**)(globals + 0x4b0)`.
  2. `slen = String1->Length as u32`, `flen = String2->Length as u32`.
  3. If `(flen as u16) < (slen as u16)`: return `FALSE` (`0`).
  4. `start_wchars = (flen - slen) >> 1`; `count_wchars = slen >> 1`; `tail = String2->Buffer.add(start_wchars)`.
  5. If `CaseInSensitive != 0`: for `i = 0..count_wchars`, compare `RtlpUpcaseUnicodeChar(upcase_trie, tail[i])` (`0x40cb80`) with `RtlpUpcaseUnicodeChar(upcase_trie, String1->Buffer[i])`; return `FALSE` on first mismatch, `TRUE` if all match.
  6. Else (`CaseInSensitive == 0`): return `memcmp(String1->Buffer, tail, slen) == 0` (`0x6c3910`).
- **Quirks:** `QUIRK-RTL-SUFFIX-01`: `PsGetCurrentSiloGlobals()` is called unconditionally even for case-sensitive calls or length mismatches; case-insensitive mode compares `slen >> 1` UTF-16 code units (ignoring an odd trailing byte), whereas case-sensitive mode passes full `slen` bytes to `memcmp`.
- **Python-verified test vectors:**
  - `("", "abc", false)` → `1`; `("abcd", "abc", false)` → `0`; `("abc", "abc", false)` → `1`; `("TXT", "foo.txt", false)` → `0`; `("TXT", "foo.txt", true)` → `1`; `("bar", "foo.txt", true)` → `0`.

---

### 5.4 `NT-BATCH70-0011` — `0x8995d0` (`RtlUnicodeStringToAnsiSize` / 4-Way Export Alias)

- **Export aliases (`target-binary-fact`):** `RtlUnicodeStringToAnsiSize`, `RtlUnicodeStringToOemSize`, `RtlxUnicodeStringToAnsiSize`, `RtlxUnicodeStringToOemSize`.
- **Evidence class:** `decompiler-derived` (`official` prototype).
- **Prototype (`official`, 1 arg):**
  ```c
  ULONG RtlUnicodeStringToAnsiSize(PCUNICODE_STRING UnicodeString); // arg1 (rcx)
  ```
- **Behavior:**
  1. `len_bytes = UnicodeString->Length as u32`, `buf = UnicodeString->Buffer`, `out_len = 0u32`.
  2. Call `RtlpIsUtf8Process(0)` (`0x89a2b0`).
  3. **UTF-8 path** (`!= 0`):
     - If `len_bytes != 0`: call `RtlUnicodeToUTF8N(NULL, 0, &out_len, buf, len_bytes)` (`0x89a340`, in `pn_fast693`), **ignoring the returned `NTSTATUS`**.
     - Return `out_len.wrapping_add(1)` (includes NUL terminator).
  4. **Legacy path** (`== 0`):
     - Emit read-acquire fence (`lock or [rsp], 0`).
     - `globals = PsGetCurrentSiloGlobals()` (`0x2c0d70`).
     - `wchar_cnt = len_bytes >> 1` (truncates any odd trailing byte).
     - `mb_tag = *(u16*)(globals + 0x414)`; `uni_to_mb = *(const u16**)(globals + 0x430)`.
     - If `mb_tag == 0` (SBCS): `out_len = wchar_cnt`.
     - Else (DBCS): sum over `ch` in `buf[..wchar_cnt]`, adding `2` if `((uni_to_mb[ch] >> 8) & 0xFF) != 0`, else `1`.
     - Return `out_len.wrapping_add(1)` (includes NUL terminator).
- **Quirks:** `RtlUnicodeToUTF8N`'s `NTSTATUS` is ignored in UTF-8 mode; odd trailing byte in `UnicodeString->Length` is truncated (`>> 1`) in legacy mode; return value always adds `+1` for NUL (so empty string returns `1`).
- **Python-verified test vectors (non-UTF8, 2-byte set `{U+3042}`):**
  - SBCS `len=0` → `1 B`; SBCS `len=5` → `3 B`.
  - DBCS `len=0` → `1 B`; DBCS `len=6` `['A', U+3042, 'B']` → `5 B`; DBCS `len=3` `[U+3042, 'A']` (odd trailing byte ignored) → `3 B`.

---

## 6. Range-List Specifications

Shared layout (`RTL_RANGE_LIST` / `RTL_RANGE_LIST_ITERATOR` / `RTLP_RANGE_LIST_ENTRY`):
- `RTL_RANGE_LIST`: `+0x00` `ListHead` (`LIST_ENTRY`), `+0x14` `Count` (`u32`), `+0x18` `Stamp` (`u32`).
- `RTL_RANGE_LIST_ITERATOR`: `+0x00` `RangeListHead`, `+0x08` `MergedHead`, `+0x10` `Current`, `+0x18` `Stamp` (`u32`).
- `RTLP_RANGE_LIST_ENTRY`: `+0x00` `Start` (`u64`), `+0x08` `End` (`u64`), `+0x10` `UserData` / `Merged.ListHead.Flink`, `+0x18` `Owner` / `Merged.ListHead.Blink`, `+0x20` `Attributes` (`u8`), `+0x22` `PrivateFlags` (`u8`, bit `0` = `RTLP_RANGE_LIST_ENTRY_MERGED`), `+0x28` `ListEntry` (`LIST_ENTRY`: `+0x28` `Flink`, `+0x30` `Blink`).

### 6.1 `NT-BATCH70-0008` — `0xa3d210` (`RtlIsRangeAvailable`)

- **Evidence class:** `decompiler-derived` (`official` prototype).
- **Prototype (`official`, 8 args — `GT4`):**
  ```c
  NTSTATUS RtlIsRangeAvailable(
      PRTL_RANGE_LIST             RangeList,              // arg1 (rcx)
      ULONGLONG                   Start,                  // arg2 (rdx)
      ULONGLONG                   End,                    // arg3 (r8)
      ULONG                       Flags,                  // arg4 (r9b)
      UCHAR                       AttributeAvailableMask, // arg5 ([rsp+0x28])
      PVOID                       Context,                // arg6 ([rsp+0x30])
      PRTL_CONFLICT_RANGE_CALLBACK IsConflictRoutine,     // arg7 ([rsp+0x38])
      PBOOLEAN                    Available               // arg8 ([rsp+0x40])
  );
  ```
- **Behavior:**
  1. Build a stack `RTL_RANGE_LIST_ITERATOR` with `RangeListHead = RangeList`, `Stamp = RangeList->Stamp`, `Reserved = 0`.
  2. If `RangeList->ListHead.Flink == &RangeList->ListHead` (empty list): set `*Available = 1` (`TRUE`) and return `STATUS_SUCCESS` (`0`).
  3. Let `first = CONTAINING_RECORD(RangeList->ListHead.Flink, RTLP_RANGE_LIST_ENTRY, ListEntry)` (`link - 0x28`).
     - If `(first->PrivateFlags & 0x01) != 0` (merged): `iter.MergedHead = &first->Merged.ListHead` (`first + 0x10`); `iter.Current = CONTAINING_RECORD(first->Merged.ListHead.Flink, ..., ListEntry)`.
     - Else: `iter.MergedHead = NULL`; `iter.Current = first`.
  4. Call `avail = RtlpIsRangeAvailable(&iter, Start, End, AttributeAvailableMask, (Flags & 0x01) as u8, (Flags & 0x02) as u8, 1u8, Context, IsConflictRoutine)` (`0xa3d2c0`, already in `pn_fast693`).
  5. Store `*Available = avail` and return `STATUS_SUCCESS` (`0`).
- **Quirks:** Passes `SharedAvailable = (Flags & 0x02)` unshifted (either `0x02` or `0x00`), not normalized to `1`. Always returns `STATUS_SUCCESS`.

---

### 6.2 `NT-BATCH70-0009` — `0xa3d3b0` (`RtlGetNextRange`)

- **Evidence class:** `decompiler-derived` (0 calls, 0 globals; `official` prototype).
- **Prototype (`official`, 3 args):**
  ```c
  NTSTATUS RtlGetNextRange(
      PRTL_RANGE_LIST_ITERATOR Iterator,     // arg1 (rcx)
      PRTL_RANGE              *Range,        // arg2 (rdx)
      BOOLEAN                  MoveForwards  // arg3 (r8b)
  );
  ```
- **Validation order & behavior:**
  1. If `Iterator->RangeListHead->Stamp != Iterator->Stamp`: return `STATUS_INVALID_PARAMETER` (`0xC000000D`) without modifying `*Range` or `Iterator`.
  2. If `Iterator->Current == NULL`: set `*Range = NULL`; return `STATUS_NO_MORE_ENTRIES` (`0x8000001A`).
  3. Advance from `Current`: `link = if MoveForwards != 0 { Current->ListEntry.Flink } else { Current->ListEntry.Blink }`; `cand = link - 0x28`.
  4. If `Iterator->MergedHead != NULL`:
     - If `link != Iterator->MergedHead`: still in merged sublist → `Iterator->Current = cand`; `*Range = cand`; return `STATUS_SUCCESS` (`0`).
     - Else (finished merged sublist): let `outer = Iterator->MergedHead - 0x10`; `next_outer = if MoveForwards != 0 { outer->ListEntry.Flink } else { outer->ListEntry.Blink }`; `Iterator->MergedHead = NULL`; `cand = next_outer - 0x28`; fall through to step 5.
  5. Outer list check:
     - If `&cand->ListEntry == &Iterator->RangeListHead->ListHead`: `Iterator->Current = NULL`; `*Range = NULL`; return `STATUS_NO_MORE_ENTRIES` (`0x8000001A`).
     - If `(cand->PrivateFlags & 0x01) != 0` (entering a merged entry): `mhead = &cand->Merged.ListHead` (`cand + 0x10`); `Iterator->MergedHead = mhead`; `sub_link = if MoveForwards != 0 { mhead->Flink } else { mhead->Blink }`; `cand = sub_link - 0x28`.
     - `Iterator->Current = cand`; `*Range = cand`; return `STATUS_SUCCESS` (`0`).

---

### 6.3 `NT-BATCH70-0014` — `0xa865a0` (`RtlDeleteOwnersRanges`, + cold `0xb42278..0xb422bc`)

- **Evidence class:** `decompiler-derived` (`official` prototype).
- **Prototype (`official`, 2 args):**
  ```c
  NTSTATUS RtlDeleteOwnersRanges(
      PRTL_RANGE_LIST RangeList, // arg1 (rcx)
      PVOID           Owner      // arg2 (rdx)
  );
  ```
- **Behavior:**
  1. Initialize `status = STATUS_SUCCESS` (`0`).
  2. Outer loop starting at `link = RangeList->ListHead.Flink`:
     - While `link != &RangeList->ListHead`:
       - `entry = link - 0x28`; save `next = entry->ListEntry.Flink`.
       - **Merged branch** (`(entry->PrivateFlags & 0x01) != 0`, cold chunk `0xb42278..0xb422b0`):
         - Scan `sub_link = entry->Merged.ListHead.Flink` until `sub_link == &entry->Merged.ListHead`.
         - If `(sub_link - 0x28)->Owner == Owner`:
           - Call `status = RtlpDeleteRangeFromMerged(sub_entry, entry)` (`0x789ad8`).
           - If `status < 0`: return `status` immediately.
           - `RangeList->Count -= 1`; `RangeList->Stamp += 1`.
           - **Restart outer loop from `RangeList->ListHead.Flink`** (handles merged-entry collapse/unmerge).
         - If no sub-entry matches `Owner`, continue outer loop at `next`.
       - **Unmerged branch**:
         - If `entry->Owner == Owner`:
           - Verify list-entry integrity: `link->Flink->Blink == link && link->Blink->Flink == link`, else `__fastfail(3)` (`FAST_FAIL_CORRUPT_LIST_ENTRY`, `int 0x29` at `0xb422b5..0xb422ba`).
           - Unlink `link`; call `RtlpFreeRangeEntry(entry)` (`0xa6e118`, in `pn_fast693`).
           - `RangeList->Count -= 1`; `RangeList->Stamp += 1`; `status = STATUS_SUCCESS` (`0`).
         - Continue outer loop at `next`.
  3. Return `status`.
- **Quirks:** Only unmerged deletions reset `status` to `0`; a positive (success-severity) return from `0x789ad8` persists unless overwritten by a later deletion. Empty list returns `STATUS_SUCCESS`.

---

## 7. AVL / Generic Table, Time & ACL Specifications

### 7.1 `NT-BATCH70-0010` — `0x42bff0` (`RtlEnumerateGenericTableWithoutSplayingAvl`)

- **Evidence class:** `decompiler-derived` (0 calls, 0 globals; `official` prototype).
- **Prototype (`official`, 2 args):**
  ```c
  PVOID RtlEnumerateGenericTableWithoutSplayingAvl(
      PRTL_AVL_TABLE Table,      // arg1 (rcx): BalancedRoot (+0x00, root ptr at +0x10), NumberGenericTableElements (u32) at +0x2c
      PVOID         *RestartKey  // arg2 (rdx)
  );
  ```
- **Behavior:**
  1. If `Table->NumberGenericTableElements == 0`: return `NULL` (does **not** touch `*RestartKey`).
  2. If `*RestartKey == NULL` (first element):
     - Start at `node = Table->BalancedRoot.RightChild` (`Table + 0x10`).
     - Descend `node->LeftChild` (`+0x08`) while non-null.
     - Write `*RestartKey = node`; return `if node != NULL { node + 0x20 } else { NULL }`.
  3. Else (`node = *RestartKey != NULL`):
     - Compute in-order successor:
       - If `node->RightChild != NULL`: step to `RightChild`, then descend `LeftChild` while non-null.
       - Else: climb `Parent` (`+0x00`) while `parent->RightChild == node`. If `parent->LeftChild == node`, `next = parent`; else `next = NULL` (hit `BalancedRoot` sentinel, whose root hangs off `RightChild`).
     - If `next != NULL`: write `*RestartKey = next`; return `next + 0x20`.
     - Else: **leave `*RestartKey` unchanged** and return `NULL`.
- **Quirks:** Classic NT contract quirk: `*RestartKey` is **not** cleared to `NULL` on empty table or when iteration finishes past the last element.

---

### 7.2 `NT-BATCH70-0012` — `0x789f70` (`RtlTimeToElapsedTimeFields`) + Co-Specced Leaf `0x451f70`

#### Helper `0x451f70` (`sub_140451f70`, `RtlpTimeToDaysAndMilliseconds`)
- **Evidence class:** `decompiler-derived` (0 calls, `safe=1`, `flags=0`).
- **Behavior:** `(ticks_ptr: *const i64, days_out: *mut u32, rem_ms_out: *mut u32)`:
  1. `t = *ticks_ptr`; `neg = t < 0`; `abs_t = if neg { (-t) as u64 } else { t as u64 }`.
  2. `ms_u64 = (((abs_t as u128 * 0xd1b71758e219652cu128) >> 64) as u64) >> 13` (constant at RVA `0x145d0`).
  3. `ms = if neg { ms_u64.wrapping_neg() as i64 } else { ms_u64 as i64 }`.
  4. `ms_neg = ms < 0`; `abs_ms = if ms_neg { (ms as u64).wrapping_neg() } else { ms as u64 }`.
  5. `days_u64 = (((abs_ms as u128 * 0xc6d750ebfa67b90eu128) >> 64) as u64) >> 26` (constant at RVA `0x145c8`).
  6. `days = if ms_neg { days_u64.wrapping_neg() } else { days_u64 }`.
  7. `*days_out = days as u32`; `*rem_ms_out = (ms as u32).wrapping_sub((days as u32).wrapping_mul(86_400_000))`.

#### Main `NT-BATCH70-0012` — `0x789f70` (`RtlTimeToElapsedTimeFields`)
- **Prototype (`official`, 2 args):**
  ```c
  VOID RtlTimeToElapsedTimeFields(
      PLARGE_INTEGER Time,      // arg1 (rcx)
      PTIME_FIELDS   TimeFields // arg2 (rdx)
  );
  ```
- **Behavior:**
  1. Call `sub_140451f70(Time, &days, &rem_ms)` (`days: u32`, `rem_ms: u32`).
  2. Using **unsigned** 32-bit reciprocal multiplies:
     - `secs = (((rem_ms as u64 * 0x10624dd3) >> 32) as u32) >> 6`.
     - `ms_field = rem_ms.wrapping_sub(secs.wrapping_mul(1000)) as i16`.
     - `mins = (((secs as u64 * 0x88888889) >> 32) as u32) >> 5`.
     - `hrs  = (((mins as u64 * 0x88888889) >> 32) as u32) >> 5`.
     - `min_field = (mins as u16).wrapping_sub(((hrs as i16) as i32 * 60) as u16) as i16`.
     - `sec_field = (secs as u16).wrapping_sub(((mins as i16) as i32 * 60) as u16) as i16`.
  3. Write `TimeFields`:
     - `Year (+0x00) = 0`, `Month (+0x02) = 0`, `Day (+0x04) = days as u16`, `Hour (+0x06) = hrs as u16`, `Minute (+0x08) = min_field`, `Second (+0x0a) = sec_field`, `Milliseconds (+0x0c) = ms_field`.
     - **`Weekday (+0x0e)` is NOT written (left untouched).**
- **Quirks:** `QUIRK-RTL-TIME-01`: Negative `Time` values produce wrapped `days` / unsigned `rem_ms`, and `RtlTimeToElapsedTimeFields` decomposes `rem_ms` using **unsigned** division (e.g., `-10000` ticks yields `Hour=1193, Minute=2, Second=47, Milliseconds=295`). `Day` truncates modulo `65536`. `Weekday` is untouched.
- **Python-verified test vectors:**

| Input `Time` (100-ns ticks) | `days` | `rem_ms` | `(Year, Month, Day, Hour, Min, Sec, Ms)` |
|---:|---:|---:|---|
| `0` | `0` | `0` | `(0, 0, 0, 0, 0, 0, 0)` |
| `9999` | `0` | `0` | `(0, 0, 0, 0, 0, 0, 0)` |
| `10000` | `0` | `1` | `(0, 0, 0, 0, 0, 0, 1)` |
| `12345678900000` | `14` | `24967890` | `(0, 0, 14, 6, 56, 7, 890)` |
| `864000000000` | `1` | `0` | `(0, 0, 1, 0, 0, 0, 0)` |
| `937845670000` | `1` | `7384567` | `(0, 0, 1, 2, 3, 4, 567)` |
| `56623104000000000` | `65536` | `0` | `(0, 0, 0, 0, 0, 0, 0)` |
| `-864005000000` | `4294967295` | `0xFFFFFE0C` | `(0, 0, 65535, 1193, 2, 46, 796)` |
| `-10000` | `0` | `0xFFFFFFFF` | `(0, 0, 0, 1193, 2, 47, 295)` |

---

### 7.3 `NT-BATCH70-0013` — `0x9fed40` (`RtlQueryInformationAcl`)

- **Evidence class:** `decompiler-derived` (0 calls, 0 globals; `official` prototype).
- **Prototype (`official`, 4 args):**
  ```c
  NTSTATUS RtlQueryInformationAcl(
      PACL                  Acl,                  // arg1 (rcx): AclRevision u8 (+0x00), AclSize u16 (+0x02), AceCount u16 (+0x04)
      PVOID                 AclInformation,       // arg2 (rdx)
      ULONG                 AclInformationLength, // arg3 (r8d)
      ACL_INFORMATION_CLASS AclInformationClass   // arg4 (r9d)
  );
  ```
- **Validation order & behavior:**
  1. Check `Acl->AclRevision` in `2..=4`. Otherwise return `STATUS_INVALID_PARAMETER` (`0xC000000D`). *(Checked BEFORE class and length!)*
  2. Switch `AclInformationClass`:
     - `1` (`AclRevisionInformation`):
       - If `AclInformationLength < 4`: return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
       - Write `*(u32*)AclInformation = Acl->AclRevision as u32`; return `STATUS_SUCCESS` (`0`).
     - `2` (`AclSizeInformation`):
       - If `AclInformationLength < 12`: return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
       - `ace_count = Acl->AceCount as u32`; `p = Acl + 8`.
       - For `i = 0..ace_count`:
         - If `p >= Acl + (Acl->AclSize as u16)`: return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
         - `p += *(u16*)(p + 2)` (`AceSize`).
       - `end = Acl + (Acl->AclSize as u16)`.
       - Write `AceCount (+0x00) = ace_count`.
       - If `p > end`: write `AclBytesInUse (+0x04) = Acl->AclSize as u32`, `AclBytesFree (+0x08) = 0`.
       - Else: `used = (p - Acl) as u32`; write `AclBytesInUse (+0x04) = used`, `AclBytesFree (+0x08) = (Acl->AclSize as u32).wrapping_sub(used)`.
       - Return `STATUS_SUCCESS` (`0`).
     - Any other value: return `STATUS_INVALID_INFO_CLASS` (`0xC0000003`).
- **Quirks:** `QUIRK-RTL-ACL-01`: Revision checked before class/length; zero-size ACEs are accepted without error (loop terminates after `AceCount`); a final ACE whose `AceSize` extends past `AclSize` succeeds with `AclBytesInUse = AclSize, AclBytesFree = 0`.
- **Python-verified test vectors:**

| Case | Status | Output |
|---|---|---|
| `rev=1`, `len=0`, `cls=99` | `0xC000000D` | — |
| `rev=5`, `len=12`, `cls=2` | `0xC000000D` | — |
| `rev=2`, `len=3`, `cls=1` | `0xC0000023` | — |
| `rev=4`, `len=4`, `cls=1` | `0x00000000` | `Revision = 4` |
| `rev=2`, `len=12`, `cls=3` | `0xC0000003` | — |
| `rev=2`, `len=11`, `cls=2` | `0xC0000023` | — |
| `rev=2`, `AclSize=32`, ACEs `[]` | `0x00000000` | `(0, 8, 24)` |
| `rev=2`, `AclSize=64`, ACEs `[16, 20]` | `0x00000000` | `(2, 44, 20)` |
| `rev=2`, `AclSize=24`, ACEs `[20]` (overshoot) | `0x00000000` | `(1, 24, 0)` |
| `rev=2`, `AclSize=24`, ACEs `[16, 8]` (2nd at end) | `0xC000000D` | — |
| `rev=2`, `AclSize=16`, ACEs `[0, 0]` | `0x00000000` | `(2, 8, 8)` |

---

### 7.4 `NT-BATCH70-0015` — `0x45d520` (`RtlGetElementGenericTable`)

- **Evidence class:** `decompiler-derived` (0 calls, 0 globals; `official` prototype).
- **Prototype (`official`, 2 args):**
  ```c
  PVOID RtlGetElementGenericTable(
      PRTL_GENERIC_TABLE Table, // arg1 (rcx): InsertOrderList (+0x08), OrderedPointer (+0x18), WhichOrderedElement u32 (+0x20), NumberGenericTableElements u32 (+0x24)
      ULONG              I      // arg2 (edx): 0-based index
  );
  ```
- **Validation order & behavior:**
  1. If `I == 0xFFFF_FFFF`: return `NULL`.
  2. `target = I.wrapping_add(1)` (1-based).
  3. If `target > Table->NumberGenericTableElements`: return `NULL`.
  4. Let `which = Table->WhichOrderedElement`, `count = Table->NumberGenericTableElements`, `node = Table->OrderedPointer`.
  5. **4-way shortest-path cursor walk:**
     - `target == which`: cache hit (no walk, no cursor write).
     - `target < which`:
       - If `target > which / 2`: walk `Blink` (`+0x08`) `which - target` times from `node`.
       - Else: walk `Flink` (`+0x00`) `target` times from `&Table->InsertOrderList` (`Table + 0x08`).
     - `target > which`:
       - `dist_fwd = target - which`; `dist_back = (count - target) + 1`.
       - If `dist_fwd <= dist_back`: walk `Flink` (`+0x00`) `dist_fwd` times from `node`.
       - Else: walk `Blink` (`+0x08`) `dist_back` times from `&Table->InsertOrderList` (`Table + 0x08`).
  6. Update `Table->OrderedPointer = node`, `Table->WhichOrderedElement = target` (skipped on cache hit).
  7. Return `node + 0x10` (pointer to user data past `LIST_ENTRY`).
- **Python-verified cursor-selection vectors:**

| `(count, which, I)` | `target` | Selected Walk | New `which` |
|---|---:|---|---:|
| `(10, 5, 0xFFFFFFFF)` | — | `NULL` (`I == MAX`) | `5` |
| `(10, 5, 10)` | `11` | `NULL` (`target > count`) | `5` |
| `(10, 5, 4)` | `5` | `cached_hit` | `5` |
| `(10, 8, 5)` | `6` | `walk_blink_from_cursor(2)` | `6` |
| `(10, 8, 3)` | `4` | `walk_flink_from_head(4)` *(tie goes to head)* | `4` |
| `(10, 4, 6)` | `7` | `walk_flink_from_cursor(3)` *(tie goes to cursor)* | `7` |
| `(10, 2, 8)` | `9` | `walk_blink_from_head(2)` | `9` |
