# NT-BATCH72-0001 — Clean-Room Behavioral Specifications (Cache-Aware Rundown Init, Related Device Walk, Generic IRP Extension Get/Set, Affinity Equality, ECP List Alloc/Find, Expected NTSTATUS Filter, Zone Init/Extend, 128-by-64 Unsigned Division, FSFilter Callback Registration, EA Buffer Validation, Splay Generic Table Enumeration, Bitmap Intersection)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH72-0001` (items `NT-BATCH72-0001`..`NT-BATCH72-0015`, plus 1 co-specced pure leaf export helper: `0x4954a0`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `pn_fast709_manifest.tsv` (718 entries) + `NT-BATCH71-0001.md` (15 main + 2 helpers) — `pn_fast724_manifest.tsv` not present on disk |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes and `NTSTATUS` contracts; `target-binary-fact` for PE/export/global-data bytes; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch72`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 15 main targets and the 1 co-specced pure leaf helper (`0x4954a0`, `KeGetRecommendedSharedDataAlignment`) have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `size = 0xfe60`, 830 non-zero `sym=3` entries / 416 non-zero-type `sym=3` sites).
> - **All 15 main targets + helper `0x4954a0`** have **zero SEH / exception / termination handlers** (`flags = [0]`), **zero cold out-of-line chunks**, and **zero export aliases**.
> - **All 15 main targets + helper `0x4954a0` are `safe=1` (`reason = ok`).**
> - **Zero targets acquire any spinlock, mutex, or pushlock; zero targets emit `lock`-prefixed instructions, `gs:` segment reads, indirect calls, or cache-flush intrinsics (`clwb`/`clflushopt`/`clflush`).**
> - **Zero `GT4` (`argc > 4`) functions** in this batch (all 15 main targets take 1..4 arguments; helper `0x4954a0` takes 0 arguments).
> - **Why 0 `safe=0` rescues in this batch:** All remaining zero-SEH non-`Zw*` `safe=0` exports in `fear_native_manifest.tsv` with the target prefixes (`Rtl*`/`FsRtl*`/`Se*`/`SymCrypt*`/`Ke*`/`Ex*`/`Io*`/`Mm*`) are `calls_custom_abi`/`raw_priv`/`special_abi`/`context_capture`/`xmm_abi_livein` (`RtlRestoreContext`, `RtlCaptureContext`, `ExTimedWaitForUnblockPushLock`, `KeSaveStateForHibernate`, `KeBugCheckEx`, `RtlFlushNonVolatileMemory`), `mid_target` (`KeSetLastBranchRecordInUse`, `FsRtlDismountComplete`), `import_thunk`, `stack_args>8`, or `size<5`.

---

## 1. Summary Matrix

### 1.1 Main 15-Function Roster (**1,750 B `.pdata` / 1,726 B manifest native** — 15 `safe=1`, **0 `safe=0` rescues**, 0 SEH, 0 locks, 0 `gs:`, 0 `GT4`)

| Spec ID | RVA | Export Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast709`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH72-0001` | `0xa37390` | `ExInitializeRundownProtectionCacheAware` | `PAGE` / 1 ch | **152 B** | 151 B | 2 | `1` (`ok`) | `{0}` | `0x4954a0` *(co-specced pure leaf)* |
| `NT-BATCH72-0002` | `0x2b1e40` | `IoGetRelatedDeviceObject` | `.text` / 1 ch | **148 B** | 146 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH72-0003` | `0x470670` | `IoSetGenericIrpExtension` | `.text` / 1 ch | **133 B** | 132 B | 4 | `1` (`ok`) | `{0}` | `0x6c3640*` (`RtlCopyMemory`/`memmove`) |
| `NT-BATCH72-0004` | `0x3bd920` | `KeIsEqualAffinityEx` | `.text` / 1 ch | **120 B** | 118 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH72-0005` | `0x981c10` | `FsRtlFindExtraCreateParameter` | `PAGE` / 1 ch | **120 B** | 118 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH72-0006` | `0x283f90` | `FsRtlIsNtstatusExpected` | `.text` / 1 ch | **118 B** | 115 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH72-0007` | `0x9d5d10` | `FsRtlAllocateExtraCreateParameterList` | `PAGE` / 1 ch | **115 B** | 113 B | 2 | `1` (`ok`) | `{0}` | `0x402e60*` (`ExAllocateFromPagedLookasideList`), `0xb800f0*` (`ExAllocatePool2`); global `0xe11d40` |
| `NT-BATCH72-0008` | `0x657450` | `ExInitializeZone` | `.text` / 1 ch | **112 B** | 111 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH72-0009` | `0x5ed730` | `RtlUdiv128` | `.text` / 1 ch | **111 B** | 110 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH72-0010` | `0x580be0` | `FsRtlRegisterFileSystemFilterCallbacks` | `.text` / 1 ch | **109 B** | 108 B | 2 | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`), `0x6c3640*` (`RtlCopyMemory`/`memmove`) |
| `NT-BATCH72-0011` | `0xa34310` | `IoCheckEaBufferValidity` | `PAGE` / 1 ch | **105 B** | 103 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH72-0012` | `0x397330` | `RtlEnumerateGenericTable` | `.text` / 1 ch | **104 B** | 103 B | 2 | `1` (`ok`) | `{0}` | `0x3973a0*` (`RtlRealSuccessor`), `0x398640*` (`RtlSplay`) |
| `NT-BATCH72-0013` | `0x5e4dc0` | `RtlIntersectBitMaps` | `.text` / 1 ch | **102 B** | 101 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH72-0014` | `0x441a30` | `IoGetGenericIrpExtension` | `.text` / 1 ch | **101 B** | 99 B | 3 | `1` (`ok`) | `{0}` | `0x6c3640*` (`RtlCopyMemory`/`memmove`) |
| `NT-BATCH72-0015` | `0x6573e0` | `ExExtendZone` | `.text` / 1 ch | **100 B** | 98 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |

### 1.2 Co-Specced Pure Leaf Helper (**8 B `.pdata` / 7 B manifest native**, 0 SEH, 0 locks, 0 calls)

| RVA | Export Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Role |
|---|---|---|---:|---:|---:|---|---|---|
| `0x4954a0` | `KeGetRecommendedSharedDataAlignment` | `.text` / 1 ch | 8 B | 7 B | 0 | `1` (`ok`) | `{0}` | Pure 0-call export returning `u32` at global RVA `0xfc511c`; called by `0001` |

*Combined batch72 footprint (15 main + 1 newly co-specced export helper): **1,758 B `.pdata` / 1,733 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch
- **None.** All 15 main functions accept 1 to 4 parameters in `rcx`, `rdx`, `r8`, `r9`; helper `0x4954a0` accepts 0 parameters.

---

## 2. Shared Callees, Global RVAs & Verified NTSTATUS Map

### 2.1 External / Internal Callees

| RVA | In `pn_fast709` | Signature / Role | Used By |
|---|---|---|---|
| `0x6c3640` | **Yes** (`RtlCopyMemory`) | `RtlCopyMemory` / `memmove` (`exports: memcpy, memmove, RtlCopyMemory, RtlMoveMemory`): `(dst: *mut u8, src: *const u8, len: usize) -> *mut u8` | `0003`, `0010`, `0014` |
| `0x402e60` | **Yes** (`ExAllocateFromPagedLookasideList`) | `ExAllocateFromPagedLookasideList(lookaside: *mut PAGED_LOOKASIDE_LIST) -> *mut u8` | `0007` |
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags: u64, size: usize, tag: u32) -> *mut u8` | `0007`, `0010` |
| `0x3973a0` | **Yes** (`RtlRealSuccessor`) | `RtlRealSuccessor(links: *const RTL_SPLAY_LINKS) -> *mut RTL_SPLAY_LINKS` | `0012` |
| `0x398640` | **Yes** (`RtlSplay`) | `RtlSplay(links: *mut RTL_SPLAY_LINKS) -> *mut RTL_SPLAY_LINKS` | `0012` |
| `0x4954a0` | No *(co-specced here)* | `KeGetRecommendedSharedDataAlignment() -> u32` | `0001` |

*Note:* Every callee of the 15 main targets is either already in `pn_fast709` or is the single 8 B pure export helper `0x4954a0` co-specced in this document.

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Type / Raw File Value | Meaning | Used By |
|---|---|---|---|---|
| `0xfc511c` | `ALMOSTRO` | `u32` LE bytes `40 00 00 00` (`64`) | Recommended shared-data alignment / cache-line stride in bytes returned by `KeGetRecommendedSharedDataAlignment` | `H1` (`0x4954a0`), `0001` |
| `0xe11d40` | `.data` | `PAGED_LOOKASIDE_LIST` (runtime-init, uninitialized in raw file) | Lookaside list for paged `0x18`-byte `ECP_LIST` allocations when `(Flags & 1) == 0` | `0007` |

### 2.3 Verified NTSTATUS Constants (`official` `ntstatus.h` + binary verification)

| Constant | Hex | Signed `i32` | Used By |
|---|---|---:|---|
| `STATUS_SUCCESS` | `0x00000000` | `0` | `0003`, `0005`, `0007`, `0008`, `0010`, `0011`, `0014`, `0015` |
| `STATUS_GUARD_PAGE_VIOLATION` | `0x80000001` | `-2147483647` | `0006` |
| `STATUS_DATATYPE_MISALIGNMENT` | `0x80000002` | `-2147483646` | `0006` |
| `STATUS_BREAKPOINT` | `0x80000003` | `-2147483645` | `0006` |
| `STATUS_EA_LIST_INCONSISTENT` | `0x80000014` | `-2147483628` | `0011` |
| `STATUS_UNSUCCESSFUL` | `0xC0000001` | `-1073741823` | `0015` |
| `STATUS_ACCESS_VIOLATION` | `0xC0000005` | `-1073741819` | `0006` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `-1073741811` | `0003`, `0008`, `0010`, `0014` |
| `STATUS_ILLEGAL_INSTRUCTION` | `0xC000001D` | `-1073741795` | `0006` |
| `STATUS_ALREADY_COMMITTED` | `0xC0000021` | `-1073741791` | `0003` |
| `STATUS_MUTANT_NOT_OWNED` | `0xC0000046` | `-1073741754` | `0006` |
| `STATUS_SEMAPHORE_LIMIT_EXCEEDED` | `0xC0000047` | `-1073741753` | `0006` (branch pivot) |
| `STATUS_ARRAY_BOUNDS_EXCEEDED` | `0xC000008C` | `-1073741684` | `0006` |
| `STATUS_INTEGER_DIVIDE_BY_ZERO` | `0xC0000094` | `-1073741676` | `0006` |
| `STATUS_PRIVILEGED_INSTRUCTION` | `0xC0000096` | `-1073741674` | `0006` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `-1073741670` | `0003`, `0007`, `0010` |
| `STATUS_INSTRUCTION_MISALIGNMENT` | `0xC00000AA` | `-1073741654` | `0006` |
| `STATUS_NOT_FOUND` | `0xC0000225` | `-1073741275` | `0005`, `0014` |
| `STATUS_STACK_BUFFER_OVERRUN` | `0xC0000409` | `-1073740791` | `0006` |
| `STATUS_ASSERTION_FAILURE` | `0xC0000420` | `-1073740768` | `0006` |

---

## 3. Synchronization, Zone & Math Specifications

### 3.1 `NT-BATCH72-0001` — `0xa37390` (`ExInitializeRundownProtectionCacheAware`) & Helper `0x4954a0` (`KeGetRecommendedSharedDataAlignment`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototypes; `target-binary-fact` for `0xfc511c` = `64`).
- **Prototypes (`official`, 2 args / 0 args):**
  ```c
  VOID ExInitializeRundownProtectionCacheAware(
      PEX_RUNDOWN_REF_CACHE_AWARE RunRefCacheAware,  // arg1 (rcx)
      SIZE_T                      RunRefSize         // arg2 (edx — truncated to u32)
  );

  ULONG KeGetRecommendedSharedDataAlignment(VOID);   // helper 0x4954a0
  ```
- **Structure layout (`EX_RUNDOWN_REF_CACHE_AWARE`, size `0x18`):**
  | Offset | Size | Type | Field |
  |---:|---:|---|---|
  | `+0x00` | 8 | `*mut u64` | `RunRefPool` (address of slot 0) |
  | `+0x08` | 8 | `u64` | `PoolToFree` (set to magic sentinel `0x000000000BADCA11`) |
  | `+0x10` | 4 | `u32` | `RunRefSize` (byte stride between consecutive slots) |
  | `+0x14` | 4 | `u32` | `Number` (slot count) |
- **Helper behavior (`0x4954a0`):** Reads and returns the 32-bit unsigned value stored at global RVA `0xfc511c` (raw binary initial value `64` / `0x40`). No parameters, no side effects.
- **Main behavioral rules (`0xa37390`):**
  1. Compute `rem: u32 = (RunRefSize as u32).wrapping_sub(0x18)` and candidate slot base `ptr: u64 = RunRefCacheAware + 0x18`.
  2. **Compact single-slot fast path:** If `rem == 8` (i.e., low 32 bits of `RunRefSize` equal `0x20`):
     - Do **not** call `KeGetRecommendedSharedDataAlignment()`.
     - Keep `ptr = RunRefCacheAware + 0x18` without alignment adjustment.
     - Set `stride = 8u32`, `count = 1u32`.
  3. **Cache-aligned multi-slot path (`rem != 8`):**
     - Call `stride = KeGetRecommendedSharedDataAlignment()` (`u32`).
     - Compute `count = (rem / stride).wrapping_sub(1)` using 32-bit unsigned division (if `stride == 0`, hardware `#DE` occurs; if `rem < stride`, `count` wraps to `0xFFFFFFFF`).
     - Compute `mask = stride.wrapping_sub(1) as u64` (zero-extended from 32 bits).
     - Align `ptr = ptr.wrapping_add(mask) & !mask`.
  4. Write header fields: `RunRefPool = ptr`, `PoolToFree = 0x0BADCA11`, `RunRefSize = stride`, `Number = count`.
  5. If `count != 0`, loop `i` from `0` while `i < count`:
     - Compute `slot_idx = i % count` (always equal to `i`, performed with 32-bit unsigned division in the binary).
     - Write `0u64` to address `RunRefPool + (slot_idx.wrapping_mul(stride) as u64)`.
- **Quirks:**
  - `QUIRK-EX-0072-01`: Only the low 32 bits of `RunRefSize` (`edx`) are inspected; bits `32..63` are ignored.
  - `QUIRK-EX-0072-02`: `PoolToFree` is unconditionally written as `0x0BADCA11` to mark caller-owned memory.
  - `QUIRK-EX-0072-03`: When `(RunRefSize as u32) == 0x20`, the function skips alignment completely and writes a single 8-byte slot at `+0x18` even if `RunRefCacheAware + 0x18` is not cache-line aligned.
  - `QUIRK-EX-0072-04`: There is no bounds check ensuring `rem >= stride` (nor `stride != 0`); for example `RunRefSize = 0x57` with `stride = 64` produces `count = 0xFFFFFFFF` and loops out of bounds.
- **Python-verified test vectors (assuming `alignment = 64`):**
  | `RunRefCacheAware` | `RunRefSize` | `RunRefPool` | `PoolToFree` | `stride` | `count` | Zeroed Slot Addresses |
  |---|---:|---|---|---:|---:|---|
  | `0x10000` | `0x20` | `0x10018` | `0x0BADCA11` | `8` | `1` | `[0x10018]` |
  | `0x10000` | `0x100` | `0x10040` | `0x0BADCA11` | `64` | `2` | `[0x10040, 0x10080]` |
  | `0x10010` | `0x118` | `0x10040` | `0x0BADCA11` | `64` | `3` | `[0x10040, 0x10080, 0x100c0]` |
  | `0x10000` | `0x98` | `0x10040` | `0x0BADCA11` | `64` | `1` | `[0x10040]` |
  | `0x10000` | `0x57` | `0x10040` | `0x0BADCA11` | `64` | `0xFFFFFFFF` *(underflow quirk)* | OOB loop starting at `0x10040, 0x10080, ...` |

---

### 3.2 `NT-BATCH72-0008` — `0x657450` (`ExInitializeZone`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 4 args):**
  ```c
  NTSTATUS ExInitializeZone(
      PZONE_HEADER Zone,        // arg1 (rcx)
      ULONG        BlockSize,   // arg2 (edx)
      PVOID        InitialSegment, // arg3 (r8)
      ULONG        SegmentSize  // arg4 (r9d)
  );
  ```
- **Structure layouts:**
  - `ZONE_HEADER`: `+0x00` `FreeList.Next` (`*mut u8`), `+0x08` `SegmentList.Next` (`*mut u8`), `+0x10` `BlockSize` (`u32`), `+0x14` `TotalSegmentSize` (`u32`).
  - `ZONE_SEGMENT_HEADER` (16 bytes at start of segment): `+0x00` `SegmentList.Next` (`*mut u8`), `+0x08` `Reserved` (`*mut u8`).
- **Validation order & error returns:**
  1. Verify `(BlockSize & 7) == 0` **and** `((InitialSegment as usize) & 7) == 0`. Both flags are evaluated before branching; if either is false, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. Verify `BlockSize <= SegmentSize` (unsigned 32-bit compare). If false, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  *(Note: `SegmentSize` alignment is **not** checked in `ExInitializeZone`, unlike `ExExtendZone` — see `NT-BATCH72-0015`.)*
- **State transitions on valid input:**
  1. Set `Zone.SegmentList.Next = InitialSegment`, `Zone.BlockSize = BlockSize`, `Zone.FreeList.Next = NULL`.
  2. Zero the 16-byte header at `InitialSegment` (`[+0x00] = 0`, `[+0x08] = 0`).
  3. Compute `rem = SegmentSize - BlockSize` (32-bit unsigned).
  4. Initialize `cur_off = 0x10u32`, `cur_ptr = InitialSegment + 0x10`, `prev = NULL`.
  5. While `cur_off <= rem`:
     - Write `prev` (`u64`) at `cur_ptr`.
     - Set `prev = cur_ptr` and `Zone.FreeList.Next = cur_ptr`.
     - Advance `cur_off = cur_off.wrapping_add(BlockSize)` and `cur_ptr += BlockSize as usize`.
  6. Store `Zone.TotalSegmentSize = cur_off`.
  7. Return `STATUS_SUCCESS` (`0x00000000`).
- **Quirks:**
  - `QUIRK-EX-0072-05`: `Zone.TotalSegmentSize` records `0x10 + carved_count * BlockSize` (not `SegmentSize`), and equals `0x10` when `SegmentSize - BlockSize < 0x10` (0 blocks carved).
  - `QUIRK-EX-0072-06`: Free-list blocks are linked in LIFO order: the **last** carved block is at `Zone.FreeList.Next`, pointing backward to the first carved block, which points to `NULL`.
  - `QUIRK-EX-0072-07`: `BlockSize == 0` is not rejected; if `SegmentSize >= 0x10`, the loop does not terminate.
  - `QUIRK-EX-0072-08`: Unlike `ExExtendZone`, `ExInitializeZone` does **not** check `(SegmentSize & 7) == 0`, and returns `STATUS_INVALID_PARAMETER` (`0xC000000D`) instead of `STATUS_UNSUCCESSFUL` (`0xC0000001`).
- **Python-verified test vectors:**
  | `BlockSize` | `InitialSegment` | `SegmentSize` | Return | `FreeList.Next` | `SegmentList.Next` | `TotalSegmentSize` | Carved Blocks |
  |---:|---|---:|---|---|---|---:|---:|
  | `16` | `0x2000` | `64` | `0x00000000` | `0x2030` | `0x2000` | `64` | `3` (`0x2030->0x2020->0x2010->0`) |
  | `16` | `0x2000` | `24` | `0x00000000` | `0x0` | `0x2000` | `16` | `0` |
  | `16` | `0x2000` | `32` | `0x00000000` | `0x2010` | `0x2000` | `32` | `1` (`0x2010->0`) |
  | `12` | `0x2000` | `64` | `0xC000000D` | unchanged | unchanged | unchanged | — |
  | `16` | `0x2004` | `64` | `0xC000000D` | unchanged | unchanged | unchanged | — |
  | `64` | `0x2000` | `32` | `0xC000000D` | unchanged | unchanged | unchanged | — |

---

### 3.3 `NT-BATCH72-0015` — `0x6573e0` (`ExExtendZone`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 3 args):**
  ```c
  NTSTATUS ExExtendZone(
      PZONE_HEADER Zone,        // arg1 (rcx)
      PVOID        Segment,     // arg2 (rdx)
      ULONG        SegmentSize  // arg3 (r8d)
  );
  ```
- **Validation order & error returns:**
  1. Verify `((Segment as usize) & 7) == 0` **and** `(SegmentSize & 7) == 0`. If either is false, return `STATUS_UNSUCCESSFUL` (`0xC0000001`).
  2. Verify `Zone.BlockSize <= SegmentSize` (unsigned 32-bit compare). If false, return `STATUS_UNSUCCESSFUL` (`0xC0000001`).
- **State transitions on valid input:**
  1. Prepend `Segment` to `Zone.SegmentList`: write old `Zone.SegmentList.Next` to `*(Segment + 0x00)`, then set `Zone.SegmentList.Next = Segment`. (Note: `Segment + 0x08` is not cleared.)
  2. Compute `limit = SegmentSize - Zone.BlockSize` (32-bit unsigned).
  3. Set `cur_off = 0x10u32`, `cur_ptr = Segment + 0x10`.
  4. While `cur_off <= limit`:
     - Write current `Zone.FreeList.Next` at `cur_ptr`.
     - Set `Zone.FreeList.Next = cur_ptr`.
     - Advance `cur_off = cur_off.wrapping_add(Zone.BlockSize)` and `cur_ptr += Zone.BlockSize as usize`.
  5. Add `cur_off` to `Zone.TotalSegmentSize` (`Zone.TotalSegmentSize = Zone.TotalSegmentSize.wrapping_add(cur_off)`).
  6. Return `STATUS_SUCCESS` (`0x00000000`).
- **Quirks:**
  - `QUIRK-EX-0072-09`: Returns `STATUS_UNSUCCESSFUL` (`0xC0000001`) on validation failure (not `STATUS_INVALID_PARAMETER`), and enforces `(SegmentSize & 7) == 0`.
  - `QUIRK-EX-0072-10`: Adds `0x10 + carved_count * BlockSize` to `TotalSegmentSize` (even adding `0x10` when 0 blocks fit).
  - `QUIRK-EX-0072-11`: Leaves `Segment + 0x08` untouched and does not guard against `Zone.BlockSize == 0`.
- **Python-verified test vectors (starting from `BlockSize=16, FreeList=0x2030, SegmentList=0x2000, TotalSegmentSize=0x40`):**
  | `Segment` | `SegmentSize` | Return | `FreeList.Next` | `SegmentList.Next` | `Segment->Next` | `TotalSegmentSize` | Added Blocks |
  |---|---:|---|---|---|---|---:|---:|
  | `0x3000` | `64` | `0x00000000` | `0x3030` | `0x3000` | `0x2000` | `128` (`0x80`) | `3` |
  | `0x3000` | `24` | `0x00000000` | `0x2030` | `0x3000` | `0x2000` | `80` (`0x50`) | `0` |
  | `0x3004` | `64` | `0xC0000001` | unchanged | unchanged | unchanged | unchanged | — |
  | `0x3000` | `60` | `0xC0000001` | unchanged | unchanged | unchanged | unchanged | — |
  | `0x3000` | `32` (`BlockSize=64`) | `0xC0000001` | unchanged | unchanged | unchanged | unchanged | — |

---

### 3.4 `NT-BATCH72-0009` — `0x5ed730` (`RtlUdiv128`)

- **Evidence class:** `decompiler-derived` (software 128-by-64 restoring division).
- **Prototype (4 args):**
  ```c
  ULONG64 RtlUdiv128(
      ULONG64  HighDividend,  // arg1 (rcx)
      ULONG64  LowDividend,   // arg2 (rdx)
      ULONG64  Divisor,       // arg3 (r8)
      PULONG64 Remainder      // arg4 (r9, optional / nullable)
  );
  ```
- **Behavioral rules:**
  1. Initialize `hi = HighDividend`, `lo = LowDividend`.
  2. Repeat exactly **64 iterations**:
     - `carry_mask: u64 = if (hi >> 63) != 0 { u64::MAX } else { 0 }`.
     - `new_hi = (hi << 1) | (lo >> 63)`.
     - `new_lo = lo << 1`.
     - `cmp_val = new_hi | carry_mask`.
     - If `cmp_val >= Divisor` (unsigned 64-bit compare):
       - `hi = new_hi.wrapping_sub(Divisor)`.
       - `lo = new_lo | 1`.
     - Else:
       - `hi = new_hi`.
       - `lo = new_lo`.
  3. If `Remainder != NULL`, store `hi` (`u64`) to `*Remainder`.
  4. Return `lo` (`u64`).
- **Quirks:**
  - `QUIRK-RTL-0072-01`: Does **not** raise `#DE` on `Divisor == 0` or on quotient overflow (`HighDividend >= Divisor`). When `Divisor == 0`, every iteration satisfies `cmp_val >= 0` and subtracts `0`, yielding `quotient = u64::MAX` and `remainder = LowDividend` (all 64 bits of `HighDividend` shift out). When `HighDividend < Divisor` and `Divisor != 0`, the result is mathematically exact `divmod((HighDividend << 64) | LowDividend, Divisor)`.
- **Python-verified test vectors (exact 64-step instruction-level simulation):**
  | `HighDividend` | `LowDividend` | `Divisor` | Return (Quotient) | `*Remainder` |
  |---|---|---|---:|---:|
  | `0x0` | `0x64` (`100`) | `0x7` | `0xe` (`14`) | `0x2` |
  | `0x1` | `0x0` | `0x2` | `0x8000000000000000` | `0x0` |
  | `0x1` | `0x0` | `0x3` | `0x5555555555555555` | `0x1` |
  | `0x5` | `0x123456789ABCDEF0` | `0x10` | `0x5123456789ABCDEF` | `0x0` |
  | `0x12345678` | `0x9ABCDEF012345678` | `0xFFFFFFFF` | `0x12345678ACF13568` | `0xBF258BE0` |
  | `0x8000000000000000` | `0x1` | `0x8000000000000001` | `0xFFFFFFFFFFFFFFFE` | `0x3` |
  | `0xFFFFFFFFFFFFFFFF` | `0xFFFFFFFFFFFFFFFF` | `0xFFFFFFFFFFFFFFFF` | `0x8000000000000000` *(overflow quirk)* | `0x7FFFFFFFFFFFFFFF` |
  | `0x0` | `0x0` | `0x1` | `0x0` | `0x0` |
  | `0x1` | `0x0` | `0x0` | `0xFFFFFFFFFFFFFFFF` *(div-by-0 quirk)* | `0x0` |

---

## 4. Affinity, Generic Table & Bitmap Specifications

### 4.1 `NT-BATCH72-0004` — `0x3bd920` (`KeIsEqualAffinityEx`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (2 args):**
  ```c
  BOOLEAN KeIsEqualAffinityEx(
      PKAFFINITY_EX Affinity1,  // arg1 (rcx)
      PKAFFINITY_EX Affinity2   // arg2 (rdx)
  );
  ```
- **Structure layout (`KAFFINITY_EX`):** `+0x00` `Count: u16`, `+0x08` `Bitmap: [u64; Count]`.
- **Behavioral rules:**
  1. Read `c1 = Affinity1.Count`, `c2 = Affinity2.Count` (`u16`).
  2. Set `min_c = min(c1, c2)` and `longer = if c1 >= c2 { Affinity1 } else { Affinity2 }`.
  3. For `i` in `0..min_c`: if `Affinity1.Bitmap[i] != Affinity2.Bitmap[i]`, return `0` (`FALSE`).
  4. For `i` in `min_c..longer.Count`: if `longer.Bitmap[i] != 0`, return `0` (`FALSE`).
  5. Return `1` (`TRUE`).
- **Quirk:**
  - `QUIRK-KE-0072-01`: Different `Count` values still compare equal as long as every extra trailing group mask in the longer structure is zero (e.g., `Count=1, [0]` equals `Count=0, []`).
- **Python-verified test vectors:**
  | `Affinity1.Bitmap` | `Affinity2.Bitmap` | Return |
  |---|---|---:|
  | `[]` | `[]` | `1` |
  | `[0xFF]` | `[0xFF]` | `1` |
  | `[0xFF]` | `[0xFF, 0x00, 0x00]` | `1` |
  | `[0xFF, 0x00, 0x01]` | `[0xFF]` | `0` |
  | `[0x0F, 0x10]` | `[0x0F, 0x20]` | `0` |
  | `[0x00]` | `[]` | `1` |

---

### 4.2 `NT-BATCH72-0012` — `0x397330` (`RtlEnumerateGenericTable`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 2 args):**
  ```c
  PVOID RtlEnumerateGenericTable(
      PRTL_GENERIC_TABLE Table,    // arg1 (rcx)
      BOOLEAN            Restart   // arg2 (dl)
  );
  ```
- **Structure offsets:**
  - `RTL_GENERIC_TABLE`: `+0x00` `TableRoot` (`*mut RTL_SPLAY_LINKS`).
  - `RTL_SPLAY_LINKS`: `+0x08` `LeftChild` (`*mut RTL_SPLAY_LINKS`).
  - User element payload begins at `node + 0x28` (immediately following `RTL_SPLAY_LINKS` + `LIST_ENTRY`).
- **Behavioral rules:**
  1. Read `root = Table.TableRoot`. If `root == NULL`, return `NULL`.
  2. If `Restart != 0`:
     - Walk `node = root` following `node.LeftChild` while non-null to locate the leftmost (minimum) node.
     - Call `Table.TableRoot = RtlSplay(node)` (`0x398640*`).
     - Return `node + 0x28`.
  3. If `Restart == 0`:
     - Call `succ = RtlRealSuccessor(root)` (`0x3973a0*`).
     - If `succ == NULL`, return `NULL` (leaves `Table.TableRoot` unchanged).
     - Call `Table.TableRoot = RtlSplay(succ)` (`0x398640*`).
     - Return `succ + 0x28`.
- **Test cases (structural):**
  - Empty table (`TableRoot == NULL`), `Restart = 0` or `1` -> returns `NULL`.
  - 3-node BST (`A < B < C`, root `B`):
    - `Restart = 1` -> walks to `A`, splays `A` to `TableRoot`, returns `A + 0x28`.
    - `Restart = 0` -> `RtlRealSuccessor(A) == B`, splays `B` to `TableRoot`, returns `B + 0x28`.
    - `Restart = 0` -> `RtlRealSuccessor(B) == C`, splays `C` to `TableRoot`, returns `C + 0x28`.
    - `Restart = 0` -> `RtlRealSuccessor(C) == NULL`, `TableRoot` remains `C`, returns `NULL`.

---

### 4.3 `NT-BATCH72-0013` — `0x5e4dc0` (`RtlIntersectBitMaps`)

- **Evidence class:** `decompiler-derived`.
- **Prototype (2 args):**
  ```c
  VOID RtlIntersectBitMaps(
      PRTL_BITMAP  BitMap1,  // arg1 (rcx — modified in place)
      PCRTL_BITMAP BitMap2   // arg2 (rdx — read-only)
  );
  ```
- **Structure layout (`RTL_BITMAP`):** `+0x00` `SizeOfBitMap: u32`, `+0x08` `Buffer: *mut u32`.
- **Behavioral rules:**
  1. Compute `rem = min(BitMap1.SizeOfBitMap, BitMap2.SizeOfBitMap)` (unsigned 32-bit).
  2. If `rem == 0`, return immediately without touching either buffer.
  3. Set `i = 0u32`. On each iteration (reloading `BitMap1.Buffer` and `BitMap2.Buffer` each step):
     - If `rem >= 32`:
       - `BitMap1.Buffer[i] &= BitMap2.Buffer[i]`.
       - `i += 1`, `rem -= 32`.
       - Continue if `rem != 0`.
     - Else (`1 <= rem <= 31`):
       - Compute `preserve_hi: u32 = ((1u64 << rem) as u32).wrapping_neg()` (bits `[rem..32)` are `1`, bits `[0..rem)` are `0`).
       - `BitMap1.Buffer[i] &= preserve_hi | BitMap2.Buffer[i]`.
       - Stop and return.
- **Quirk:**
  - `QUIRK-RTL-0072-02`: Only bits `[0 .. min(Size1, Size2))` are intersected; all higher bits in `BitMap1` — including unused high bits of the final partial `u32` word — are strictly preserved.
- **Python-verified test vectors:**
  | `BitMap1` (`size`, words) | `BitMap2` (`size`, words) | Resulting `BitMap1` words |
  |---|---|---|
  | `(0, [0xFFFFFFFF])` | `(32, [0x00000000])` | `[0xFFFFFFFF]` |
  | `(12, [0xFFFFFFFF])` | `(20, [0x00000AAA])` | `[0xFFFFFAAA]` |
  | `(37, [0xDEADBEEF, 0xFFFFFFFF])` | `(40, [0x0F0F0F0F, 0x00000015])` | `[0x0E0D0E0F, 0xFFFFFFF5]` |
  | `(64, [0xF0F0F0F0, 0x12345678])` | `(64, [0x00FF00FF, 0x0000FFFF])` | `[0x00F000F0, 0x00005678]` |
  | `(32, [0xFFFFFFFF])` | `(7, [0x00000055])` | `[0xFFFFFFD5]` |

---

## 5. I/O Manager & IRP Extension Specifications

### 5.1 `NT-BATCH72-0002` — `0x2b1e40` (`IoGetRelatedDeviceObject`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 1 arg):**
  ```c
  PDEVICE_OBJECT IoGetRelatedDeviceObject(
      PFILE_OBJECT FileObject  // arg1 (rcx)
  );
  ```
- **Structure offsets:**
  - `FILE_OBJECT`: `+0x08` `DeviceObject`, `+0x10` `Vpb`, `+0x50` `Flags` (`0x800` = `FO_DIRECT_DEVICE_OPEN`), `+0xD0` `FileObjectExtension`.
  - `DEVICE_OBJECT`: `+0x18` `AttachedDevice`, `+0x38` `Vpb`.
  - `VPB`: `+0x08` `DeviceObject`.
  - `FileObjectExtension`: `+0x10` optional hint descriptor pointer; descriptor `+0x00` holds candidate target `PDEVICE_OBJECT`.
- **Behavioral rules (exact branch order):**
  1. **Base device selection:**
     - If `FileObject.Vpb != NULL` and `FileObject.Vpb.DeviceObject != NULL`: `dev = FileObject.Vpb.DeviceObject`.
     - Else if `(FileObject.Flags & 0x800) == 0` and `FileObject.DeviceObject.Vpb != NULL` and `FileObject.DeviceObject.Vpb.DeviceObject != NULL`: `dev = FileObject.DeviceObject.Vpb.DeviceObject`.
     - Else: `dev = FileObject.DeviceObject`.
  2. **Early return if unattached:** If `dev.AttachedDevice == NULL`, return `dev`.
  3. **Optional file-object-extension hint check:**
     - If `FileObject.FileObjectExtension != NULL`:
       - Read `hint = *(FileObject.FileObjectExtension + 0x10)`.
       - If `hint != NULL`:
         - Read `target = *(hint + 0x00)`.
         - If `target != NULL`:
           - Walk `cur = dev` along `cur.AttachedDevice` while `cur != NULL`:
             - If `cur == target`, return `target` immediately.
  4. **Fallback to top of stack:** Walk `while dev.AttachedDevice != NULL { dev = dev.AttachedDevice; }` and return `dev`.
- **Quirk:**
  - `QUIRK-IO-0072-01`: Does **not** take any reference or lock on any `DEVICE_OBJECT` or `VPB`; if the extension hint device is not present in the `AttachedDevice` chain starting at `dev`, it silently falls through and returns the topmost attached device.
- **Test cases:**
  - Direct open (`Flags = 0x800`), `FileObject.Vpb = NULL`, `dev.AttachedDevice = NULL` -> returns `FileObject.DeviceObject` even if `DeviceObject.Vpb != NULL`.
  - `FileObject.Vpb != NULL`, `Vpb.DeviceObject = fs_dev`, `fs_dev -> filt1 -> filt2`, no extension -> returns `filt2`.
  - Same chain with extension hint pointing to `filt1` -> returns `filt1`.
  - Same chain with extension hint pointing to unrelated `other_dev` -> hint walk fails, falls through and returns `filt2`.
  - `FileObject.Vpb != NULL` with `Vpb.DeviceObject == NULL`, `Flags = 0`, `DeviceObject.Vpb.DeviceObject = fs_dev2` -> falls back to checking `Flags & 0x800`, then selects `fs_dev2`.

---

### 5.2 `NT-BATCH72-0003` — `0x470670` (`IoSetGenericIrpExtension`) & `NT-BATCH72-0014` — `0x441a30` (`IoGetGenericIrpExtension`)

- **Evidence class:** `decompiler-derived`.
- **Prototypes (4 args / 3 args):**
  ```c
  NTSTATUS IoSetGenericIrpExtension(
      PIRP    Irp,       // arg1 (rcx)
      PVOID   Buffer,    // arg2 (rdx)
      USHORT  Size,      // arg3 (r8w — max 4)
      BOOLEAN Force      // arg4 (r9b)
  );

  NTSTATUS IoGetGenericIrpExtension(
      PIRP   Irp,        // arg1 (rcx)
      PVOID  Buffer,     // arg2 (rdx)
      USHORT Size        // arg3 (r8w — max 4)
  );
  ```
- **Relevant `IRP` & extension header offsets:**
  - `IRP + 0x47` (`u8`): flag byte; bit 7 (`0x80`, sign bit `< 0`) marks an **inline generic IRP extension** stored inside the 8-byte slot at `IRP + 0xC8`.
  - `IRP + 0xC4` (`u8[...]`): pseudo-header base for inline mode (`(IRP + 0xC4) + 4 == IRP + 0xC8`).
  - `IRP + 0xC8` (`u64`): either pointer to out-of-line extension structure (when bit 7 of `+0x47` is `0`) or inline payload bytes (when bit 7 of `+0x47` is `1`).
  - Out-of-line extension header: `+0x02` (`u16`) flags where bit 2 (`0x04`) indicates a generic extension payload is present at `ext + 0x04`.
- **`IoSetGenericIrpExtension` (`0x470670`) rules & validation order:**
  1. If `Size > 4` (unsigned `u16`): return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. If `Force == 0`:
     - Read `ext = *(u64*)(Irp + 0xC8)` and `flags = *(i8*)(Irp + 0x47)`.
     - If `flags < 0` (inline generic extension already present) **or** (`ext != NULL && (*(u8*)(ext + 0x02) & 0x04) != 0`): return `STATUS_ALREADY_COMMITTED` (`0xC0000021`).
  3. Re-read `ext = *(u64*)(Irp + 0xC8)` and `flags = *(u8*)(Irp + 0x47)`.
  4. Select destination header `dst_hdr`:
     - If `ext != NULL`:
       - If `(flags as i8) < 0` (already inline — note `ext` holds payload bytes, **not** a pointer!): `dst_hdr = Irp + 0xC4`.
       - Else: set `*(u16*)(ext + 0x02) |= 0x04`, `dst_hdr = ext`.
     - Else (`ext == NULL`):
       - Set `*(u8*)(Irp + 0x47) |= 0x80`.
       - `dst_hdr = Irp + 0xC4`.
  5. Dead-code defensive check: if `dst_hdr == 0`, return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`).
  6. Call `RtlCopyMemory(dst_hdr + 4, Buffer, Size as usize)` (`0x6c3640*`).
  7. Return `STATUS_SUCCESS` (`0x00000000`).
- **`IoGetGenericIrpExtension` (`0x441a30`) rules & validation order:**
  1. If `Size > 4` (unsigned `u16`): return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. Read `ext = *(u64*)(Irp + 0xC8)` and `flags = *(i8*)(Irp + 0x47)`.
  3. If `flags < 0`: `src = Irp + 0xC8` (`(Irp + 0xC4) + 4`), copy `Size` bytes to `Buffer` via `RtlCopyMemory`, return `STATUS_SUCCESS` (`0x00000000`).
  4. Else if `ext != NULL && (*(u8*)(ext + 0x02) & 0x04) != 0`: `src = ext + 4`, copy `Size` bytes to `Buffer` via `RtlCopyMemory`, return `STATUS_SUCCESS` (`0x00000000`).
  5. Else: return `STATUS_NOT_FOUND` (`0xC0000225`).
- **Quirks:**
  - `QUIRK-IO-0072-02`: Neither function stores or validates the original written `Size` — callers can write 2 bytes and read 4 bytes (reading stale/zero bytes from the 4-byte slot).
  - `QUIRK-IO-0072-03`: When `Force != 0` overwrites an existing inline extension whose payload bytes happen to be non-zero, `ext != NULL` is true; checking bit 7 of `+0x47` prevents dereferencing the inline payload as a pointer.
  - `QUIRK-IO-0072-04`: `Size == 0` is accepted by both functions and still marks the extension as present on `Set` (returning `STATUS_ALREADY_COMMITTED` on a subsequent `Force == 0` call).
- **Test matrix:**
  | Call | Initial `(Irp[+0x47], *(Irp+0xC8), ext[+0x02])` | `Size` / `Force` | Return | Side Effect |
  |---|---|---|---|---|
  | `Set` | any | `5` / `1` | `0xC000000D` | none |
  | `Set` | `(0x00, NULL, -)` | `4` / `0` | `0x00000000` | `Irp[+0x47] = 0x80`, copies 4 B into `Irp+0xC8` |
  | `Set` | `(0x80, 0x11223344, -)` | `4` / `0` | `0xC0000021` | none |
  | `Set` | `(0x80, 0x11223344, -)` | `4` / `1` | `0x00000000` | overwrites `Irp+0xC8` inline (no deref) |
  | `Set` | `(0x00, ext, 0x00)` | `4` / `0` | `0x00000000` | `ext[+0x02] |= 0x04`, copies 4 B into `ext+0x04` |
  | `Set` | `(0x00, ext, 0x04)` | `4` / `0` | `0xC0000021` | none |
  | `Get` | any | `5` / — | `0xC000000D` | none |
  | `Get` | `(0x00, NULL, -)` | `4` / — | `0xC0000225` | none |
  | `Get` | `(0x00, ext, 0x00)` | `4` / — | `0xC0000225` | none |
  | `Get` | `(0x80, 0x11223344, -)` | `4` / — | `0x00000000` | copies 4 B from `Irp+0xC8` to `Buffer` |
  | `Get` | `(0x00, ext, 0x04)` | `2` / — | `0x00000000` | copies 2 B from `ext+0x04` to `Buffer` |

---

### 5.3 `NT-BATCH72-0011` — `0xa34310` (`IoCheckEaBufferValidity`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 3 args):**
  ```c
  NTSTATUS IoCheckEaBufferValidity(
      PFILE_FULL_EA_INFORMATION EaBuffer,     // arg1 (rcx)
      ULONG                     EaLength,     // arg2 (edx)
      PULONG                    ErrorOffset   // arg3 (r8)
  );
  ```
- **Entry layout (`FILE_FULL_EA_INFORMATION`):** `+0x00` `NextEntryOffset: u32`, `+0x04` `Flags: u8`, `+0x05` `EaNameLength: u8`, `+0x06` `EaValueLength: u16`, `+0x08` `EaName[EaNameLength]`, followed by NUL byte (`0x00`), followed by `EaValue[EaValueLength]`.
- **Validation order & behavioral rules:**
  1. If `EaLength > 0x7FFFFFFF` (unsigned): write `*ErrorOffset = 0`, return `STATUS_EA_LIST_INCONSISTENT` (`0x80000014`).
  2. Set `cur = EaBuffer`, `rem = EaLength`.
  3. Loop:
     - If `rem < 8`: fail at `offset = (cur - EaBuffer) as u32`.
     - Read `name_len = cur[5] as u32` and `val_len = u16::from_le(cur[6..8]) as u32`.
     - Compute `entry_size = (name_len + 9).wrapping_add(val_len)` (32-bit; max value is `65799`, cannot overflow).
     - If `rem < entry_size`: fail at `offset`.
     - If `cur[8 + name_len] != 0`: fail at `offset`.
     - Read `next_off = u32::from_le(cur[0..4])`.
     - If `next_off == 0`: return `STATUS_SUCCESS` (`0x00000000`) immediately (does **not** modify `*ErrorOffset`).
     - Compute `aligned = (entry_size + 3) & !3`.
     - If `next_off != aligned`: fail at `offset`.
     - If `(next_off as i32) < 0` (redundant guard after step above): fail at `offset`.
     - If `rem < next_off`: fail at `offset`.
     - Advance `rem -= next_off`, `cur += next_off`, and repeat.
  4. On failure: write `*ErrorOffset = offset`, return `STATUS_EA_LIST_INCONSISTENT` (`0x80000014`).
- **Quirks:**
  - `QUIRK-IO-0072-05`: When the final entry has `NextEntryOffset == 0`, trailing bytes beyond `entry_size` inside `EaLength` are ignored and validation succeeds.
  - `QUIRK-IO-0072-06`: Neither `Flags` (`+0x04`) nor the bytes of `EaName` (other than the NUL terminator at `+8 + EaNameLength`) are validated.
- **Python-verified test vectors:**
  | Case | `EaLength` | Input Hex | Return | `*ErrorOffset` |
  |---|---:|---|---|---|
  | `single_valid_14` | `0x0E` | `0000000000020300414200313233` | `0x00000000` | untouched |
  | `single_trailing_15` | `0x0F` | `000000000002030041420031323399` | `0x00000000` | untouched |
  | `single_truncated_13` | `0x0D` | `00000000000203004142003132` | `0x80000014` | `0` |
  | `two_valid_27` | `0x1B` | `100000000002030041420031323300000000000000010100430078` | `0x00000000` | untouched |
  | `len_0x80000000` | `0x80000000` | *(empty)* | `0x80000014` | `0` |
  | `short_rem_7` | `0x07` | `00000000000000` | `0x80000014` | `0` |
  | `non_nul_name` | `0x0C` | `000000000002010041420178` | `0x80000014` | `0` |
  | `bad_next_20` | `0x14` | `1400000000020300414200313233000000000000` | `0x80000014` | `0` |
  | `rem_lt_next_14` | `0x0E` | `1000000000020300414200313233` | `0x80000014` | `0` |
  | `second_short_20` | `0x14` | `1000000000020300414200313233000000000000` | `0x80000014` | `16` |
  | `empty_0` | `0x00` | *(empty)* | `0x80000014` | `0` |

---

## 6. File System Runtime (`FsRtl*`) Specifications

### 6.1 `NT-BATCH72-0005` — `0x981c10` (`FsRtlFindExtraCreateParameter`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 4 args):**
  ```c
  NTSTATUS FsRtlFindExtraCreateParameter(
      PECP_LIST EcpList,         // arg1 (rcx)
      LPCGUID   EcpType,         // arg2 (rdx)
      PVOID     *EcpContext,     // arg3 (r8, optional)
      ULONG     *EcpContextSize  // arg4 (r9, optional)
  );
  ```
- **Structure offsets:**
  - `ECP_LIST`: `+0x08` circular doubly-linked list head (`Flink`).
  - `ECP_HEADER` (size `0x48`): `+0x00` `Flink`, `+0x10..+0x20` 16-byte `GUID EcpType`, `+0x28` `Flags: u32` (`0x04` = accessed flag), `+0x2C` `Size: u32` (`SizeOfContext + 0x48`), `+0x40` caller `EcpContext` start.
- **Behavioral rules & validation order:**
  1. If `EcpContext != NULL`, write `*EcpContext = NULL`.
  2. If `EcpContextSize != NULL`, write `*EcpContextSize = 0`.
  3. Set `sentinel = EcpList + 0x08`, `cur = *(u64*)sentinel`.
  4. While `cur != sentinel`:
     - Compare 16-byte GUID at `cur + 0x10` against `*EcpType` as two 64-bit little-endian words (first `+0x10` vs `+0x00`, then `+0x18` vs `+0x08`).
     - If equal:
       - Set `*(u32*)(cur + 0x28) |= 0x04`.
       - If `EcpContext != NULL`, write `*EcpContext = cur + 0x40`.
       - If `EcpContextSize != NULL`, write `*EcpContextSize = (*(u32*)(cur + 0x2C)).wrapping_sub(0x48)`.
       - Return `STATUS_SUCCESS` (`0x00000000`).
     - Advance `cur = *(u64*)cur`.
  5. Return `STATUS_NOT_FOUND` (`0xC0000225`).
- **Quirk:**
  - `QUIRK-FSRTL-0072-01`: Output pointers are unconditionally zeroed **before** traversing the list, even if the entry is not found; on match, `Flags |= 0x04` is mutated in place even if both `EcpContext` and `EcpContextSize` are `NULL`.

---

### 6.2 `NT-BATCH72-0006` — `0x283f90` (`FsRtlIsNtstatusExpected`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 1 arg):**
  ```c
  BOOLEAN FsRtlIsNtstatusExpected(
      NTSTATUS Exception  // arg1 (ecx)
  );
  ```
- **Behavioral rules:**
  - Returns `0` (`FALSE`) if and only if `Exception` equals one of the exact 13 values below; returns `1` (`TRUE`) for all other 32-bit `NTSTATUS` values.
  - Binary dispatches with a signed `i32` pivot compare against `0xC0000047` (`-1073741753`):
    - **Equal to pivot:** `0xC0000047` (`STATUS_SEMAPHORE_LIMIT_EXCEEDED`) -> `FALSE`.
    - **Signed `< 0xC0000047`:**
      - `0x80000001` (`STATUS_GUARD_PAGE_VIOLATION`)
      - `0x80000002` (`STATUS_DATATYPE_MISALIGNMENT`)
      - `0x80000003` (`STATUS_BREAKPOINT`)
      - `0xC0000005` (`STATUS_ACCESS_VIOLATION`)
      - `0xC000001D` (`STATUS_ILLEGAL_INSTRUCTION`)
      - `0xC0000046` (`STATUS_MUTANT_NOT_OWNED`)
    - **Signed `> 0xC0000047`:**
      - `0xC000008C` (`STATUS_ARRAY_BOUNDS_EXCEEDED`)
      - `0xC0000094` (`STATUS_INTEGER_DIVIDE_BY_ZERO`)
      - `0xC0000096` (`STATUS_PRIVILEGED_INSTRUCTION`)
      - `0xC00000AA` (`STATUS_INSTRUCTION_MISALIGNMENT`)
      - `0xC0000409` (`STATUS_STACK_BUFFER_OVERRUN`)
      - `0xC0000420` (`STATUS_ASSERTION_FAILURE`)
- **Python-verified test vectors:**
  - All 13 codes above return `0` (`FALSE`); pivot equivalence verified in Python across all 13 codes plus `0x00000000`, `0xC000000D`, `0xC000009A`, `0x80000004`, `0xC0000048`, `0x7FFFFFFF`, `0xFFFFFFFF` (all returning `1` / `TRUE`).

---

### 6.3 `NT-BATCH72-0007` — `0x9d5d10` (`FsRtlAllocateExtraCreateParameterList`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 2 args):**
  ```c
  NTSTATUS FsRtlAllocateExtraCreateParameterList(
      FSRTL_ALLOCATE_ECP_FLAGS Flags,    // arg1 (cl — bit 0 tested)
      PECP_LIST                *EcpList  // arg2 (rdx)
  );
  ```
- **Behavioral rules:**
  1. Immediately write `*EcpList = NULL`.
  2. Branch on `(Flags & 0x01) != 0` (`FSRTL_ALLOCATE_ECP_FLAG_CHARGE_QUOTA`):
     - **Bit 0 clear (`0`):** call `ptr = ExAllocateFromPagedLookasideList(&global_0xe11d40)` (`0x402e60*`), set `init_flags = 6` (`0x02 | 0x04`).
     - **Bit 0 set (`1`):** call `ptr = ExAllocatePool2(0x103, 0x18, 0x6c655346)` (`0xb800f0*`, flags = `POOL_FLAG_PAGED | POOL_FLAG_UNINITIALIZED | POOL_FLAG_USE_QUOTA`, size = `24`, tag = `b"FSel"`), set `init_flags = 2`.
  3. If `ptr == NULL`: return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`).
  4. Initialize `ECP_LIST` (24 bytes):
     - `[+0x00]` `u32`: `0x4c706345` (`b"EcpL"` signature)
     - `[+0x04]` `u32`: `init_flags` (`6` for lookaside, `2` for pool)
     - `[+0x08]` `u64`: `ptr + 0x08` (`Flink` self-loop)
     - `[+0x10]` `u64`: `ptr + 0x08` (`Blink` self-loop)
  5. Write `*EcpList = ptr` and return `STATUS_SUCCESS` (`0x00000000`).
- **Quirk:**
  - `QUIRK-FSRTL-0072-02`: Only bit 0 of `Flags` is inspected; bits `1..7` (and upper bits of the 32-bit argument) are ignored. Bit 0 selects **paged** quota-charged pool (`0x103`), not non-paged pool.
- **Test matrix:**
  | `Flags` | Allocator Called | Return | `ECP_LIST` Header (`+0x00`, `+0x04`, `+0x08`, `+0x10`) |
  |---:|---|---|---|
  | `0x00` | `ExAllocateFromPagedLookasideList(&0xe11d40)` -> `ptr` | `0x00000000` | `(0x4c706345, 6, ptr+8, ptr+8)` |
  | `0x01` | `ExAllocatePool2(0x103, 0x18, 0x6c655346)` -> `ptr` | `0x00000000` | `(0x4c706345, 2, ptr+8, ptr+8)` |
  | `0x00` (OOM) | `NULL` | `0xC000009A` | `*EcpList == NULL` |
  | `0x01` (OOM) | `NULL` | `0xC000009A` | `*EcpList == NULL` |

---

### 6.4 `NT-BATCH72-0010` — `0x580be0` (`FsRtlRegisterFileSystemFilterCallbacks`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 2 args):**
  ```c
  NTSTATUS FsRtlRegisterFileSystemFilterCallbacks(
      PDRIVER_OBJECT        FilterDriverObject,  // arg1 (rcx)
      PFS_FILTER_CALLBACKS  Callbacks            // arg2 (rdx)
  );
  ```
- **Structure offsets:**
  - `DRIVER_OBJECT + 0x30`: `DriverExtension` (`*mut DRIVER_EXTENSION`).
  - `DRIVER_EXTENSION + 0x30`: `FsFilterCallbacks` (`*mut FS_FILTER_CALLBACKS`).
  - `FS_FILTER_CALLBACKS + 0x00`: `SizeOfFsFilterCallbacks` (`u32`).
- **Validation order & behavioral rules:**
  1. If `FilterDriverObject == NULL` **or** `Callbacks == NULL`: return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. Read `drv_ext = FilterDriverObject.DriverExtension` (`+0x30`).
  3. Read `size = Callbacks.SizeOfFsFilterCallbacks` (`u32` at `+0x00`).
  4. Call `buf = ExAllocatePool2(0x42, size as usize, 0x676d5346)` (`0xb800f0*`, flags = `POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED`, tag = `b"FSmg"`).
  5. If `buf == NULL`: return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`).
  6. Re-read `size = Callbacks.SizeOfFsFilterCallbacks` (`u32` at `+0x00`) and copy via `RtlCopyMemory(buf, Callbacks, size as usize)` (`0x6c3640*`).
  7. Store `drv_ext.FsFilterCallbacks = buf` (`+0x30`).
  8. Return `STATUS_SUCCESS` (`0x00000000`).
- **Quirks:**
  - `QUIRK-FSRTL-0072-03`: Does **not** validate `Callbacks.Version` (`+0x04`), does **not** check `DriverExtension != NULL`, does **not** free a previously registered callbacks buffer, and re-reads `SizeOfFsFilterCallbacks` for the copy (TOCTOU if caller mutates `Callbacks` concurrently).
- **Test matrix:**
  | `FilterDriverObject` | `Callbacks` | Allocator Result | Return | Side Effect |
  |---|---|---|---|---|
  | `NULL` | non-null | not called | `0xC000000D` | none |
  | non-null | `NULL` | not called | `0xC000000D` | none |
  | non-null | `size = N` | `NULL` | `0xC000009A` | `drv_ext+0x30` unchanged |
  | non-null | `size = N` | `buf` | `0x00000000` | copies `N` bytes to `buf`; `drv_ext+0x30 = buf` |

---

## 7. Clean-Room Verification Summary

- Zero `.blood` or Rust implementation files were modified.
- Zero pseudocode, disassembly, ReactOS, Wine, or leaked source snippets appear in this specification.
- Every `NTSTATUS`, global byte, tag literal, pool flag, offset, and test vector was independently computed and verified in Python against Win11 26H2 `ntoskrnl.exe` (`d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`).
- Zero temporary files were created in `/tmp`.
