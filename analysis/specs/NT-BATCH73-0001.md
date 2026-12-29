# NT-BATCH73-0001 — Clean-Room Behavioral Specifications (Active Processor Affinity Query, Interrupt Partition Query, Driver Path Query, 32/64-bit Bitmap Merge & Intersect, APC Init, Notify Sync Init, AVL/Splay Table Enumeration, MDL Zero-Page Verification, Dynamic Hash Table Strong Enumeration, IRP NTSTATUS Validation, Single-Group Affinity Test, Queue Init)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH73-0001` (items `NT-BATCH73-0001`..`NT-BATCH73-0015`, 0 newly co-specced helpers — all 7 callees are already in `pn_fast740_manifest.tsv`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `pn_fast740_manifest.tsv` (749 entries) + prior `analysis/specs/*.md` (523 specced RVAs — e.g. skips `0x715c50` `FsRtlDissectDbcs`, `0x396d10` `RtlDelete`, `0x9e5960` `FsRtlDoesDbcsContainWildCards`, already specced in earlier batches) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes, `POOL_FLAG_*`, `MDL_*`, and `NTSTATUS` contracts; `target-binary-fact` for PE/export/global-data metadata; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch73`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 15 main targets have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `size = 0xfe60`, 828 non-zero `sym=3` entries / 415 non-zero-type `sym=3` sites).
> - **All 15 main targets** have **zero SEH / exception / termination handlers** (`flags = [0]`), **zero cold out-of-line chunks**, and **zero export aliases**.
> - **All 15 main targets are `safe=1` (`reason = ok`).**
> - **Zero targets acquire any spinlock, mutex, or pushlock; zero targets emit `lock`-prefixed instructions, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` absolute reads, control-register reads/writes, indirect calls, or cache-flush intrinsics (`clwb`/`clflushopt`/`clflush`).**
> - **Every callee of all 15 main targets (7 unique callees) is already present in `pn_fast740_manifest.tsv`.**
> - **1 `GT4` (`argc > 4`) function** in this batch: `0x431380` (`KeInitializeApc`, `argc = 8`).
> - **Why 0 `safe=0` rescues in this batch:** After excluding `pn_fast740_manifest.tsv`, only 4 zero-SEH `safe=0` exports remain in the target prefixes (`Rtl*`/`FsRtl*`/`Se*`/`SymCrypt*`/`Ke*`/`Ex*`/`Io*`/`Mm*`) in `fear_native_manifest.tsv`: `RtlRestoreContext` (`0x4fe340`), `RtlCaptureContext` (`0x4fe040`), `KeSaveStateForHibernate` (`0x6ae770`), and `KeBugCheckEx` (`0x4fd130`) — all genuinely `special_abi`/`raw_priv`/`context_capture`/`stack_args>8`.

---

## 1. Summary Matrix

### 1.1 Main 15-Function Roster (**1,389 B `.pdata` / 1,371 B manifest native** — 15 `safe=1`, **0 `safe=0` rescues**, 0 SEH, 0 locks, 0 `gs:`, **1 `GT4`**)

| Spec ID | RVA | Export Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast740`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH73-0001` | `0x46aa10` | `KeQueryActiveProcessorAffinity2` | `.text` / 1 ch | **108 B** | 107 B | 1 | `1` (`ok`) | `{0}` | 0 calls; globals `0xfc6ac0`, `0xfc7160`, `0xfc7168` |
| `NT-BATCH73-0002` | `0x47f5d0` | `KeQueryInterruptPartitionInformation` | `.text` / 1 ch | **107 B** | 106 B | 3 | `1` (`ok`) | `{0}` | 0 calls; globals `0xf104cc`, `0xf104d0` |
| `NT-BATCH73-0003` | `0x40c270` | `IoQueryFullDriverPath` | `.text` / 1 ch | **99 B** | 98 B | 2 | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`), `0x40c3b0*` (`RtlCopyUnicodeString`) |
| `NT-BATCH73-0004` | `0x440f70` | `RtlMergeBitMaps` | `.text` / 1 ch | **97 B** | 96 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH73-0005` | `0x431380` | `KeInitializeApc` | `.text` / 1 ch | **92 B** | 91 B | **8 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH73-0006` | `0x5e4e30` | `RtlMergeBitMapsEx` | `.text` / 1 ch | **92 B** | 90 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH73-0007` | `0xa7fc20` | `FsRtlNotifyInitializeSync` | `PAGE` / 1 ch | **91 B** | 90 B | 1 | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`), `0x413860*` (`KeInitializeEvent`) |
| `NT-BATCH73-0008` | `0x3ed710` | `RtlEnumerateGenericTableAvl` | `.text` / 1 ch | **91 B** | 90 B | 2 | `1` (`ok`) | `{0}` | `0x3ed780*` (`sub_1403ed780`, AVL successor) |
| `NT-BATCH73-0009` | `0x494de0` | `MmMdlPagesAreZero` | `.text` / 1 ch | **91 B** | 89 B | 1 | `1` (`ok`) | `{0}` | 0 calls; global `0xe37480` |
| `NT-BATCH73-0010` | `0x425370` | `RtlStronglyEnumerateEntryHashTable` | `.text` / 1 ch | **90 B** | 89 B | 2 | `1` (`ok`) | `{0}` | `0x4253d0*` (`sub_1404253d0`, HT bucket head) |
| `NT-BATCH73-0011` | `0xb91e20` | `IoIsValidIrpStatus` | `PAGEVRFY` / 1 ch | **90 B** | 88 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH73-0012` | `0x479a90` | `KeIsSingleGroupAffinityEx` | `.text` / 1 ch | **88 B** | 87 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH73-0013` | `0x481590` | `KeInitializeQueue` | `.text` / 1 ch | **85 B** | 84 B | 2 | `1` (`ok`) | `{0}` | `0x302b00*` (`KeQueryActiveProcessorCountEx`) |
| `NT-BATCH73-0014` | `0x43e610` | `RtlIntersectBitMapsEx` | `.text` / 1 ch | **85 B** | 84 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH73-0015` | `0x49f150` | `RtlEnumerateGenericTableWithoutSplaying` | `.text` / 1 ch | **83 B** | 82 B | 2 | `1` (`ok`) | `{0}` | `0x3973a0*` (`RtlRealSuccessor`) |

*Combined batch73 footprint (15 main functions, 0 newly co-specced helpers): **1,389 B `.pdata` / 1,371 B manifest native**.*

### 1.2 Co-Specced Pure Leaf Helpers
- **None required.** All 7 callees are already present in `pn_fast740_manifest.tsv` (including `0x3ed780`, which has `safe=0` [`tail_to_raw_priv`] in `fear_native_manifest.tsv` but is already rescued in `pn_fast740`).

### 1.3 `GT4` (`argc > 4`) Functions in This Batch
- `NT-BATCH73-0005` — `0x431380` `KeInitializeApc` (**8 parameters**: 4 in `rcx`/`rdx`/`r8d`/`r9`, 4 stack arguments at `[rsp+0x28]`, `[rsp+0x30]`, `[rsp+0x38]`, `[rsp+0x40]`).

---

## 2. Shared Callees, Global RVAs & Verified NTSTATUS Map

### 2.1 External / Internal Callees (all 7 already in `pn_fast740`)

| RVA | In `pn_fast740` | Signature / Contract | Used By |
|---|---|---|---|
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags: u64, size: usize, tag: u32) -> *mut u8`. Requires exactly one of `0x40` (`POOL_FLAG_NON_PAGED`), `0x80` (`POOL_FLAG_NON_PAGED_EXECUTE`), `0x100` (`POOL_FLAG_PAGED`); `0x20` = `POOL_FLAG_RAISE_ON_FAILURE`; `0x02` = `POOL_FLAG_UNINITIALIZED`. | `0003`, `0007` |
| `0x40c3b0` | **Yes** (`RtlCopyUnicodeString`) | `RtlCopyUnicodeString(dst: *mut UNICODE_STRING, src: *const UNICODE_STRING)`. Clamps `copy_len = min(src.Length, dst.MaximumLength)`, sets `dst.Length = copy_len`, copies `copy_len` bytes, and writes a UTF-16 NUL (`0x0000`) at `dst.Buffer[copy_len / 2]` iff `copy_len + 2 <= dst.MaximumLength`. | `0003` |
| `0x413860` | **Yes** (`KeInitializeEvent`) | `KeInitializeEvent(event: *mut KEVENT, event_type: u8, state: u8)`. Writes `Type = event_type` (`+0x00`), `u16` at `+0x01` = `0x0600` (`Size = 6`), `SignalState = state as u32` (`+0x04`), self-links `WaitListHead` (`+0x08`). | `0007` |
| `0x3ed780` | **Yes** (`sub_1403ed780`) | `RtlAvlSuccessor(node: *const RTL_BALANCED_LINKS) -> *mut RTL_BALANCED_LINKS`. In-order successor inside AVL tree using `Parent` (`+0x00`), `LeftChild` (`+0x08`), `RightChild` (`+0x10`); returns `NULL` at maximum node. *(Manifest lists `safe=0`/`tail_to_raw_priv`, already rescued in `pn_fast740`.)* | `0008` |
| `0x4253d0` | **Yes** (`sub_1404253d0`) | `RtlpHashTableGetBucket(ht: *const RTL_DYNAMIC_HASH_TABLE, bucket_idx: u32) -> *mut LIST_ENTRY`. If `TableSize <= 0x80`, returns `Directory + 16 * bucket_idx`. Otherwise computes `v = bucket_idx + 0x80`, `msb = bsr(v)`, `dir_idx = msb - 7`, `slot = v ^ (1 << msb)`, returns `Directory[dir_idx] + 16 * slot`. | `0010` |
| `0x302b00` | **Yes** (`KeQueryActiveProcessorCountEx`) | `KeQueryActiveProcessorCountEx(group_number: u16) -> u32`. When `group_number == 0xFFFF`, returns `*(u32*)(0xfc6ac0)`. | `0013` |
| `0x3973a0` | **Yes** (`RtlRealSuccessor`) | `RtlRealSuccessor(links: *const RTL_SPLAY_LINKS) -> *mut RTL_SPLAY_LINKS`. In-order successor in splay tree (`Parent` `+0x00`, `LeftChild` `+0x08`, `RightChild` `+0x10`). | `0015` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Raw File State | Type / Meaning | Used By |
|---|---|---|---|---|
| `0xfc6ac0` | `ALMOSTRO` | `00 00 00 00` (runtime-init) | `u32` — Total active logical processor count (`KeNumberProcessors_0` / active count returned by `KeQueryActiveProcessorCountEx(0xFFFF)`). | `0001`, `0013` (via `0x302b00`) |
| `0xfc7160` | `ALMOSTRO` | `<BSS/uninit>` | `u16` — Number of active processor groups. | `0001` |
| `0xfc7168` | `ALMOSTRO` | `<BSS/uninit>` | `[u64; ...]` — Array of active processor bitmasks indexed by group number. | `0001`, `0013` (via `0x302b00`) |
| `0xf104cc` | `.data` | `<BSS/uninit>` | `u8` — Non-zero once interrupt partition metadata is initialized. | `0002` |
| `0xf104d0` | `.data` | `<BSS/uninit>` | `*const INTERRUPT_PARTITION_TABLE` — Pointer to table with `u8 Count` at `+0x02` and `0x10`-byte entries whose `u64` affinity mask sits at `+0x10 + 0x10 * index`. | `0002` |
| `0xe37480` | `.data` | `<BSS/uninit>` | `u64` — PFN of the system zeroed dummy/zero page compared against every PFN in an MDL. | `0009` |

### 2.3 Verified NTSTATUS Constants (`official` `ntstatus.h` + binary verification)

| Constant | Hex | Signed `i32` | Used By |
|---|---|---:|---|
| `STATUS_SUCCESS` | `0x00000000` | `0` | `0002`, `0003` |
| `STATUS_PENDING` | `0x00000103` | `259` | `0002` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `-1073741670` | `0003` |
| `STATUS_NOT_SUPPORTED` | `0xC00000BB` | `-1073741637` | `0002` |
| `STATUS_INVALID_PARAMETER_2` | `0xC00000F0` | `-1073741584` | `0002` |
| `STATUS_NOT_FOUND` | `0xC0000225` | `-1073741275` | `0003` |

---

## 3. Processor Affinity, Interrupt Partition & Queue Specifications

### 3.1 `NT-BATCH73-0001` — `0x46aa10` (`KeQueryActiveProcessorAffinity2`)

- **Evidence class:** `decompiler-derived` (`official` prototype; `target-binary-fact` for globals `0xfc6ac0`, `0xfc7160`, `0xfc7168`).
- **Prototype (`official`, 1 arg):**
  ```c
  ULONG KeQueryActiveProcessorAffinity2(PKAFFINITY_EX Affinity); // rcx
  ```
- **Structure layout (`KAFFINITY_EX`):**
  | Offset | Type | Field |
  |---:|---|---|
  | `+0x00` | `u16` | `Count` |
  | `+0x02` | `u16` | `Size` (caller-supplied capacity in `u64` group slots) |
  | `+0x04` | `u32` | `Reserved` |
  | `+0x08` | `[u64; Size]` | `Bitmap` |
- **Behavior:**
  1. Read `max_size = Affinity.Size` (`u16`) and `active_groups = *(u16*)(0xfc7160)`.
  2. Compute `copy_count = min(max_size, active_groups)` (unsigned 16-bit).
  3. Write `Affinity.Size = max_size`, `Affinity.Count = copy_count`, `Affinity.Reserved = 0`.
  4. For `i` in `0..copy_count`: write `Affinity.Bitmap[i] = active_masks[i]` from `0xfc7168`.
  5. For `i` in `copy_count..max_size`: write `Affinity.Bitmap[i] = 0`.
  6. Return `*(u32*)(0xfc6ac0)` (total active processor count).
- **Quirk (`QUIRK-KE-0001`):** When `Affinity.Size < active_groups`, `Count` and copied masks are truncated to `Affinity.Size`, but the returned `ULONG` is **still** the full global active processor count at `0xfc6ac0` — not the popcount of copied groups. Also, `Size = 0` performs zero bitmap writes and still returns `*(u32*)(0xfc6ac0)`.
- **Deterministic test vectors (Python-verified):**
  | Case | `Size` | `active_groups` | `active_masks` | `0xfc6ac0` | Expected `Count` / `Size` / `Reserved` | Expected `Bitmap` | Return |
  |---|---:|---:|---|---:|---|---|---:|
  | T1 normal | `4` | `2` | `[0xff, 0xf]` | `12` | `2` / `4` / `0` | `[0xff, 0xf, 0x0, 0x0]` | `12` |
  | T2 truncate | `1` | `2` | `[0xff, 0xf]` | `12` | `1` / `1` / `0` | `[0xff]` | `12` |
  | T3 zero size | `0` | `2` | `[0xff, 0xf]` | `12` | `0` / `0` / `0` | `[]` | `12` |
  | T4 zero active | `3` | `0` | `[]` | `0` | `0` / `3` / `0` | `[0x0, 0x0, 0x0]` | `0` |

### 3.2 `NT-BATCH73-0002` — `0x47f5d0` (`KeQueryInterruptPartitionInformation`)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for globals `0xf104cc`, `0xf104d0`).
- **Prototype (3 args):**
  ```c
  NTSTATUS KeQueryInterruptPartitionInformation(
      USHORT          Group,           // cx
      ULONG           PartitionIndex,  // edx
      PGROUP_AFFINITY OutAffinity      // r8 (16 bytes: u64 Mask@+0x00, u16 Group@+0x08, u16[3] Reserved@+0x0A)
  );
  ```
- **Validation order & behavior:**
  1. If `*(u8*)(0xf104cc) == 0`: zero all 16 bytes of `*OutAffinity` and return `STATUS_PENDING` (`0x00000103`).
  2. Load `table = *(u64*)(0xf104d0)`. If `table == 0` **or** `Group != 0`: return `STATUS_NOT_SUPPORTED` (`0xC00000BB`) **without modifying `*OutAffinity`**.
  3. Load `count = *(u8*)(table + 0x02)`. If `count <= PartitionIndex` (unsigned 32-bit comparison): return `STATUS_INVALID_PARAMETER_2` (`0xC00000F0`) **without modifying `*OutAffinity`**.
  4. Zero all 16 bytes of `*OutAffinity`, set `OutAffinity.Group = Group` (always `0`), set `OutAffinity.Mask = *(u64*)(table + 0x10 + 0x10 * (u64)PartitionIndex)`, and return `STATUS_SUCCESS` (`0x00000000`).
- **Quirk (`QUIRK-KE-0002`):** `*OutAffinity` is zeroed on `STATUS_PENDING` and `STATUS_SUCCESS`, but left **untouched** on `STATUS_NOT_SUPPORTED` and `STATUS_INVALID_PARAMETER_2`. Only group `0` is supported.
- **Deterministic test vectors (Python-verified, sentinel `OutAffinity = (0xDEAD, 0xBEEF, 1, 2, 3)`, table `count = 2, masks = [0x0003, 0x000C]`):**
  | Case | `init` | `table` | `Group` | `PartitionIndex` | Return | Resulting `OutAffinity` `(Mask, Group, R0, R1, R2)` |
  |---|---:|---|---:|---:|---|---|
  | T1 uninit | `0` | valid | `0` | `0` | `0x00000103` | `(0x0, 0, 0, 0, 0)` |
  | T2 null table | `1` | `NULL` | `0` | `0` | `0xC00000BB` | `(0xDEAD, 0xBEEF, 1, 2, 3)` |
  | T3 nonzero group | `1` | valid | `1` | `0` | `0xC00000BB` | `(0xDEAD, 0xBEEF, 1, 2, 3)` |
  | T4 index OOB | `1` | valid | `0` | `2` | `0xC00000F0` | `(0xDEAD, 0xBEEF, 1, 2, 3)` |
  | T5 partition 0 | `1` | valid | `0` | `0` | `0x00000000` | `(0x3, 0, 0, 0, 0)` |
  | T6 partition 1 | `1` | valid | `0` | `1` | `0x00000000` | `(0xC, 0, 0, 0, 0)` |

### 3.3 `NT-BATCH73-0005` — `0x431380` (`KeInitializeApc`) — **`GT4` (`argc = 8`)**

- **Evidence class:** `decompiler-derived` (`official` WDK prototype & `KAPC` field contract).
- **Prototype (`official`, 8 args — `GT4`):**
  ```c
  VOID KeInitializeApc(
      PKAPC             Apc,            // rcx
      PKTHREAD          Thread,         // rdx
      KAPC_ENVIRONMENT  Environment,    // r8d
      PKKERNEL_ROUTINE  KernelRoutine,  // r9
      PKRUNDOWN_ROUTINE RundownRoutine, // [rsp+0x28]
      PKNORMAL_ROUTINE  NormalRoutine,  // [rsp+0x30]
      KPROCESSOR_MODE   ApcMode,        // [rsp+0x38] (low byte)
      PVOID             NormalContext   // [rsp+0x40]
  );
  ```
- **Field writes on `KAPC` (size `0x58` = 88 bytes):**
  | Offset | Type | Value Written |
  |---:|---|---|
  | `+0x00` | `u8` | `0x12` (`ApcObject`) |
  | `+0x01` | `u8` | `0x00` (`AllFlags`) |
  | `+0x02` | `u8` | `0x58` (`sizeof(KAPC)`) |
  | `+0x08` | `u64` | `Thread` |
  | `+0x20` | `u64` | `KernelRoutine` |
  | `+0x28` | `u64` | `RundownRoutine` |
  | `+0x30` | `u64` | `NormalRoutine` |
  | `+0x38` | `u64` | `NormalContext` if `NormalRoutine != NULL`, else `0` |
  | `+0x50` | `u8` | `*(u8*)(Thread + 0x24A)` (`Thread->ApcStateIndex`) if `Environment == 2` (`CurrentApcEnvironment`), else `Environment as u8` |
  | `+0x51` | `u8` | `ApcMode` if `NormalRoutine != NULL`, else `0` (`KernelMode`) |
  | `+0x52` | `u8` | `0x00` (`Inserted = FALSE`) |
- **Quirk (`QUIRK-KE-0005`):** Offsets `+0x03..+0x07`, `+0x10..+0x1F` (`ApcListEntry`), `+0x40..+0x4F` (`SystemArgument1`/`2`), and `+0x53..+0x57` are **not** modified. When `NormalRoutine == NULL`, both `ApcMode` and `NormalContext` are forcibly cleared to `0` regardless of caller arguments.
- **Deterministic test vectors (Python-verified):**
  | Case | `Thread+0x24A` | `Env` | `Kfn` | `Rfn` | `Nfn` | `Mode` | `Ctx` | `ApcStateIndex` | `ApcMode` | `NormalContext` |
  |---|---:|---:|---|---|---|---|---|---:|---:|---|
  | T1 normal user | `1` | `0` | `0x1111` | `0x2222` | `0x3333` | `1` | `0x4444` | `0` | `1` | `0x4444` |
  | T2 current env | `1` | `2` | `0x1111` | `0x2222` | `0x3333` | `1` | `0x4444` | `1` | `1` | `0x4444` |
  | T3 null normal | `0` | `1` | `0x1111` | `0x2222` | `0x0` | `1` | `0x4444` | `1` | `0` | `0x0` |
  | T4 insert env | `1` | `3` | `0xAAAA` | `0x0` | `0xBBBB` | `0` | `0x0` | `3` | `0` | `0x0` |

  *(All 4 cases also write `Type = 0x12`, `AllFlags = 0`, `Size = 0x58`, `Inserted = 0`.)*

### 3.4 `NT-BATCH73-0012` — `0x479a90` (`KeIsSingleGroupAffinityEx`)

- **Evidence class:** `decompiler-derived`.
- **Prototype (2 args):**
  ```c
  BOOLEAN KeIsSingleGroupAffinityEx(
      PKAFFINITY_EX Affinity, // rcx
      PUSHORT       Group     // rdx (nullable)
  );
  ```
- **Behavior:**
  1. Select output slot `out = if Group != NULL { Group } else { &local_u16 }`.
  2. Write `*out = 0x20` (`32`, sentinel meaning "no non-zero group seen").
  3. For `idx` from `0` while `idx < Affinity.Count` (`u16` at `+0x00`):
     - If `Affinity.Bitmap[idx]` (`u64` at `+0x08 + 8 * idx`) != `0`:
       - If `*out != 0x20`: return `FALSE` (`0`) immediately (leaving `*out` equal to the **first** non-zero group index).
       - Write `*out = idx`.
  4. Return `TRUE` (`1`) if `*out != 0x20`, else `FALSE` (`0`).
- **Quirk (`QUIRK-KE-0012`):** On an empty or all-zero affinity, returns `FALSE` and leaves `*Group = 0x20` (`32`). On a multi-group affinity, returns `FALSE` and leaves `*Group` set to the lowest non-zero group index. The loop uses `Affinity.Count` directly without clamping to `Affinity.Size`.
- **Deterministic test vectors (Python-verified):**
  | Case | `Count` | `Bitmap` | Return | Final `*Group` |
  |---|---:|---|---:|---:|
  | T1 empty count 0 | `0` | `[]` | `0` | `32` (`0x20`) |
  | T2 all zero | `3` | `[0, 0, 0]` | `0` | `32` (`0x20`) |
  | T3 single group 0 | `3` | `[0x5, 0, 0]` | `1` | `0` |
  | T4 single group 2 | `3` | `[0, 0, 0x80]` | `1` | `2` |
  | T5 multi 0 & 2 | `3` | `[0x1, 0, 0x2]` | `0` | `0` |
  | T6 multi 1 & 2 | `3` | `[0, 0x10, 0x20]` | `0` | `1` |

### 3.5 `NT-BATCH73-0013` — `0x481590` (`KeInitializeQueue`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 2 args):**
  ```c
  VOID KeInitializeQueue(
      PRKQUEUE Queue, // rcx (size 0x40)
      ULONG    Count  // edx
  );
  ```
- **Behavior:**
  1. `Queue.Header.Type` (`u8` at `+0x00`) = `0x04` (`QueueObject`).
  2. `u16` at `+0x01` = `0x1000` (bytes `+0x01 = 0x00`, `+0x02 = 0x10` = `sizeof(KQUEUE) / 4`).
  3. `Queue.Header.SignalState` (`u32` at `+0x04`) = `0`.
  4. Self-link three `LIST_ENTRY` heads (`Flink = Blink = &head`):
     - `Header.WaitListHead` at `+0x08`
     - `EntryListHead` at `+0x18`
     - `ThreadListHead` at `+0x30`
  5. `Queue.CurrentCount` (`u32` at `+0x28`) = `0`.
  6. If `Count == 0`: `Count = KeQueryActiveProcessorCountEx(0xFFFF)`.
  7. `Queue.MaximumCount` (`u32` at `+0x2C`) = `Count`.
- **Note:** Bytes `+0x03` and `+0x40..` are not touched.
- **Deterministic test vectors (Python-verified, `active_all = 8`):**
  | Case | `Count` arg | `Type` | `u16@+1` | `SignalState` | `CurrentCount` | `MaximumCount` | Lists |
  |---|---:|---:|---:|---:|---:|---:|---|
  | T1 default | `0` | `4` | `0x1000` | `0` | `0` | `8` | self-linked at `+0x08`, `+0x18`, `+0x30` |
  | T2 explicit | `3` | `4` | `0x1000` | `0` | `0` | `3` | self-linked at `+0x08`, `+0x18`, `+0x30` |

---

## 4. I/O, FsRtl & Memory Manager Specifications

### 4.1 `NT-BATCH73-0003` — `0x40c270` (`IoQueryFullDriverPath`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype, `POOL_FLAG_PAGED`, `NTSTATUS` constants).
- **Prototype (`official`, 2 args):**
  ```c
  NTSTATUS IoQueryFullDriverPath(
      PDRIVER_OBJECT  DriverObject, // rcx
      PUNICODE_STRING FullPath      // rdx
  );
  ```
- **Validation order & behavior:**
  1. Load `ext = DriverObject->DriverExtension` (`*const DRIVER_EXTENSION` at `rcx + 0x28`).
  2. If `ext == NULL`: return `STATUS_NOT_FOUND` (`0xC0000225`) without modifying `*FullPath`.
  3. Read `alloc_len = ext->ServiceKeyName.MaximumLength` (`u16` at `ext + 0x4A`, zero-extended to `usize`).
  4. Allocate `buf = ExAllocatePool2(0x100 /* POOL_FLAG_PAGED */, alloc_len, 0x324e6f49 /* 'IoN2' */)`.
  5. Store `FullPath->Buffer = buf` (`rdx + 0x08`) **unconditionally** (even when `buf == NULL`).
  6. If `buf == NULL`: return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`).
  7. Set `FullPath->MaximumLength = ext->ServiceKeyName.MaximumLength` (`u16` at `rdx + 0x02`).
  8. Call `RtlCopyUnicodeString(FullPath, &ext->ServiceKeyName)` (`ext + 0x48`), which clamps `copy_len = min(src.Length, dst.MaximumLength)`, sets `FullPath->Length = copy_len`, copies `copy_len` bytes, and writes a trailing UTF-16 NUL (`0x0000`) when `copy_len + 2 <= dst.MaximumLength`.
  9. Return `STATUS_SUCCESS` (`0x00000000`).
- **Quirk (`QUIRK-IO-0003`):** Reads `DriverExtension->ServiceKeyName` (at `+0x48`), not `DriverObject->DriverName`. On OOM, `FullPath->Buffer` is overwritten with `NULL` while `Length` and `MaximumLength` retain their previous values.
- **Deterministic test vectors (Python-verified, initial `FullPath = (2, 4, "ORIG")`):**
  | Case | `ext` | `ServiceKeyName` `(Len, Max, bytes)` | Pool ok? | Return | Pool call `(flags, size, tag)` | Final `FullPath` `(Len, Max, buf)` |
  |---|---|---|---|---|---|---|
  | T1 null ext | `NULL` | — | — | `0xC0000225` | *(none)* | `(2, 4, "ORIG")` |
  | T2 OOM | valid | `(6, 8, "abc" UTF-16)` | No | `0xC000009A` | `(0x100, 8, 0x324e6f49)` | `(2, 4, NULL)` |
  | T3 ok + NUL | valid | `(6, 8, "610062006300")` | Yes | `0x00000000` | `(0x100, 8, 0x324e6f49)` | `(6, 8, "6100620063000000")` |
  | T4 empty max0 | valid | `(0, 0, "")` | Yes | `0x00000000` | `(0x100, 0, 0x324e6f49)` | `(0, 0, "")` |
  | T5 clamped no NUL | valid | `(8, 4, "6100620063006400")` | Yes | `0x00000000` | `(0x100, 4, 0x324e6f49)` | `(4, 4, "61006200")` |

### 4.2 `NT-BATCH73-0007` — `0xa7fc20` (`FsRtlNotifyInitializeSync`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype & `POOL_FLAG_*` bits verified against `ExAllocatePool2` at `0xb800f0`).
- **Prototype (`official`, 1 arg):**
  ```c
  VOID FsRtlNotifyInitializeSync(PNOTIFY_SYNC *NotifySync); // rcx
  ```
- **Behavior:**
  1. Write `*NotifySync = NULL`.
  2. Call `sync = ExAllocatePool2(0x62, 0x48, 0x4e725346)` where:
     - `0x62` = `POOL_FLAG_NON_PAGED (0x40) | POOL_FLAG_RAISE_ON_FAILURE (0x20) | POOL_FLAG_UNINITIALIZED (0x02)`
     - `0x48` = `72` bytes
     - `0x4e725346` = `'FSrN'` (little-endian ASCII bytes `46 53 72 4e`)
  3. Initialize `sync` fields (no NULL check — `POOL_FLAG_RAISE_ON_FAILURE` raises on OOM):
     - `+0x00` (`i32` `FastMutex.Count`) = `1`
     - `+0x08` (`u64` `FastMutex.Owner`) = `0`
     - `+0x10` (`u32` `FastMutex.Contention`) = `0`
     - `+0x18..+0x2F`: call `KeInitializeEvent(sync + 0x18, 1 /* SynchronizationEvent */, 0 /* unsignaled */)`
     - `+0x38` (`u64` `OwningThread`) = `0`
     - `+0x40` (`u32` `OwnerCount`) = `0`
  4. Write `*NotifySync = sync`.
- **Quirk (`QUIRK-FSRTL-0007`):** Because `POOL_FLAG_UNINITIALIZED` (`0x02`) is set, padding/unwritten fields (`+0x04..+0x07`, `+0x14..+0x17`, `+0x30..+0x37`, `+0x44..+0x47`) are **not** guaranteed zeroed by the allocator and are not written here.
- **Deterministic test vector (Python-verified):**
  - Input: valid `*mut *mut u8` initially holding `0xDEAD`.
  - Expected: initially cleared to `0`; `ExAllocatePool2(0x62, 0x48, 0x4e725346)` called once; final `*NotifySync == sync`; `*(i32*)(sync+0x00) == 1`, `*(u64*)(sync+0x08) == 0`, `*(u32*)(sync+0x10) == 0`, `*(u8*)(sync+0x18) == 1`, `*(u16*)(sync+0x19) == 0x0600`, `*(u32*)(sync+0x1C) == 0`, self-linked list at `sync+0x20`, `*(u64*)(sync+0x38) == 0`, `*(u32*)(sync+0x40) == 0`.

### 4.3 `NT-BATCH73-0009` — `0x494de0` (`MmMdlPagesAreZero`)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for global `0xe37480`).
- **Prototype (1 arg):**
  ```c
  BOOLEAN MmMdlPagesAreZero(PMDL MemoryDescriptorList); // rcx
  ```
- **Relevant `MDL` offsets:**
  | Offset | Type | Field |
  |---:|---|---|
  | `+0x0A` | `u16` | `MdlFlags` |
  | `+0x20` | `u32` (low half of `StartVa`) | `StartVa` low 32 bits |
  | `+0x28` | `u32` | `ByteCount` |
  | `+0x2C` | `u32` | `ByteOffset` |
  | `+0x30` | `[u64; ...]` | `PFN_NUMBER` array |
- **Validation order & behavior:**
  1. Check `(Mdl.MdlFlags & 0x4002) == 0x4002` (`0x0002` = `MDL_PAGES_LOCKED`, `0x4000` = `MDL_PAGE_CONTENTS_INVARIANT` / historically `MDL_ALLOCATED_MUST_SUCCEED`). If not, return `FALSE` (`0`).
  2. Compute page count:
     - `off_sum = (Mdl.ByteOffset.wrapping_add(Mdl.StartVa as u32)) & 0xFFF`
     - `page_count = ((Mdl.ByteCount as u64) + 0xFFF + (off_sum as u64)) >> 12`
  3. For `i` in `0..page_count`:
     - Read `zero_pfn = *(u64*)(0xe37480)` (reloaded on each iteration).
     - If `Mdl.PfnArray[i] != zero_pfn`: return `FALSE` (`0`).
  4. Return `TRUE` (`1`).
- **Quirk (`QUIRK-MM-0009`):** When `ByteCount == 0` and `(ByteOffset + StartVa) & 0xFFF == 0`, `page_count == 0` and the function returns `TRUE` vacuously. When `ByteCount == 0` and `off_sum != 0`, `page_count == 1` and `PfnArray[0]` is checked.
- **Deterministic test vectors (Python-verified, `zero_pfn = 0x55`):**
  | Case | `MdlFlags` | `StartVa` (lo32) | `ByteCount` | `ByteOffset` | `Pfns` | Return |
  |---|---:|---:|---:|---:|---|---:|
  | T1 missing `0x4000` | `0x0002` | `0` | `4096` | `0` | `[0x55]` | `0` |
  | T2 missing `0x0002` | `0x4000` | `0` | `4096` | `0` | `[0x55]` | `0` |
  | T3 zero len aligned | `0x4002` | `0x1000` | `0` | `0` | `[]` | `1` |
  | T4 zero len unaligned hit | `0x4002` | `0x1000` | `0` | `1` | `[0x55]` | `1` |
  | T5 zero len unaligned miss | `0x4002` | `0x1000` | `0` | `1` | `[0x56]` | `0` |
  | T6 spans 2 pages ok | `0x4002` | `0x1F00` | `0x200` | `0x0` | `[0x55, 0x55]` | `1` |
  | T7 spans 2 pages 2nd bad | `0x4002` | `0x1F00` | `0x200` | `0x0` | `[0x55, 0x99]` | `0` |
  | T8 va+off wraps 4 KiB | `0x4002` | `0x1800` | `0x1000` | `0x800` | `[0x55]` | `1` |

### 4.4 `NT-BATCH73-0011` — `0xb91e20` (`IoIsValidIrpStatus`)

- **Evidence class:** `decompiler-derived` (`official` `NTSTATUS` bit layout).
- **Prototype (1 arg):**
  ```c
  BOOLEAN IoIsValidIrpStatus(NTSTATUS Status); // ecx
  ```
- **Bit layout:**
  - `code = Status & 0x0000_FFFF`
  - `customer = (Status >> 29) & 1`
  - `facility_shifted = Status & 0x0FFF_0000`
  - `severity = Status >> 30` (`0` = Success, `1` = Informational, `2` = Warning, `3` = Error)
- **Validation order & exact decision rules:**
  1. If `customer == 1`: return `TRUE` (`1`).
  2. If `facility_shifted >= 0x00F0_0000` (i.e. facility `>= 0xF0`): return `FALSE` (`0`).
  3. Match `severity`:
     - `0` (Success): return `code < 0x0250` (`592`).
     - `1` (Informational): return `code < 0x0400` (`1024`).
     - `2` (Warning): if `facility_shifted == 0x0007_0000` (`FACILITY_WIN32`), return `TRUE` (`1`); else return `code < 0x0400` (`1024`).
     - `3` (Error): return `TRUE` (`1`).
- **Quirk (`QUIRK-IO-0011`):** Setting the Customer bit (`0x2000_0000`) bypasses **both** the facility `< 0xF0` check and all code bounds. `FACILITY_WIN32` (`7`) warnings bypass the `< 0x400` code bound. Non-customer error statuses (`0xC...`) with facility `< 0xF0` accept any 16-bit code.
- **Deterministic test vectors (Python-verified):**
  | `Status` | Return | Reason |
  |---|---:|---|
  | `0x00000000` | `1` | Success, `0 < 0x250` |
  | `0x00000103` | `1` | `STATUS_PENDING`, `0x103 < 0x250` |
  | `0x0000024F` | `1` | Success max valid code |
  | `0x00000250` | `0` | Success first invalid code |
  | `0x20F0FFFF` | `1` | Customer bit bypasses facility & code |
  | `0x00F00000` | `0` | Facility `0xF0` rejected |
  | `0xC0F00001` | `0` | Error with facility `0xF0` rejected |
  | `0x400003FF` | `1` | Info max valid code |
  | `0x40000400` | `0` | Info first invalid code |
  | `0x80000014` | `1` | Warning `0x14 < 0x400` |
  | `0x800003FF` | `1` | Warning max valid code |
  | `0x80000400` | `0` | Warning first invalid code |
  | `0x80070005` | `1` | Win32 warning |
  | `0x8007FFFF` | `1` | Win32 warning bypasses `< 0x400` |
  | `0xC000000D` | `1` | Error, facility `0` |
  | `0xC000FFFF` | `1` | Error, any 16-bit code |
  | `0xC0EF0001` | `1` | Error, facility `0xEF < 0xF0` |

---

## 5. RTL Bitmap, Generic Table & Hash Table Specifications

### 5.1 `NT-BATCH73-0004` — `0x440f70` (`RtlMergeBitMaps`)

- **Evidence class:** `decompiler-derived`.
- **Prototype (2 args):**
  ```c
  VOID RtlMergeBitMaps(
      PRTL_BITMAP BitMapHeader1, // rcx (dst: u32 SizeOfBitMap@+0x00, *mut u32 Buffer@+0x08)
      PRTL_BITMAP BitMapHeader2  // rdx (src: u32 SizeOfBitMap@+0x00, *const u32 Buffer@+0x08)
  );
  ```
- **Behavior:**
  1. `rem = min(BitMapHeader1.SizeOfBitMap, BitMapHeader2.SizeOfBitMap)` (unsigned 32-bit).
  2. `i = 0`. While `rem != 0`:
     - Reload `dst = BitMapHeader1.Buffer` and `src = BitMapHeader2.Buffer` from the headers.
     - If `rem < 32`: `mask = ((1u64 << rem) - 1) as u32`; `dst[i] |= src[i] & mask`; stop.
     - Else: `dst[i] |= src[i]`; `i += 1`; `rem -= 32`.
- **Quirk (`QUIRK-RTL-0004`):** Both buffer pointers are reloaded from their headers on every 32-bit word iteration. Bits strictly above `min(Size1, Size2)` in `dst` are never modified.
- **Deterministic test vectors (Python-verified):**
  | Case | `Size1` / `Buf1` | `Size2` / `Buf2` | Expected `Buf1` |
  |---|---|---|---|
  | T1 zero | `0` / `[0x12345678]` | `32` / `[0xFFFFFFFF]` | `[0x12345678]` |
  | T2 exact 32 | `32` / `[0x0F0F0F0F]` | `32` / `[0xF0F000F0]` | `[0xFFFF0FFF]` |
  | T3 partial 5 | `5` / `[0xFFFFFF00]` | `32` / `[0xFFFFFFFF]` | `[0xFFFFFF1F]` |
  | T4 multi 65 | `65` / `[0, 0, 0x10]` | `70` / `[0xAAAAAAAA, 0x55555555, 0xFFFFFFFF]` | `[0xAAAAAAAA, 0x55555555, 0x00000011]` |
  | T5 src shorter | `64` / `[0x1, 0x200]` | `35` / `[0x2, 0xFF]` | `[0x00000003, 0x00000207]` |

### 5.2 `NT-BATCH73-0006` — `0x5e4e30` (`RtlMergeBitMapsEx`)

- **Evidence class:** `decompiler-derived`.
- **Prototype (2 args):**
  ```c
  VOID RtlMergeBitMapsEx(
      PRTL_BITMAP_EX BitMapHeader1, // rcx (dst: u64 SizeOfBitMap@+0x00, *mut u64 Buffer@+0x08)
      PRTL_BITMAP_EX BitMapHeader2  // rdx (src: u64 SizeOfBitMap@+0x00, *const u64 Buffer@+0x08)
  );
  ```
- **Behavior:** Exact 64-bit counterpart of `NT-BATCH73-0004`:
  1. `rem = min(BitMapHeader1.SizeOfBitMap, BitMapHeader2.SizeOfBitMap)` (unsigned 64-bit).
  2. `i = 0`. While `rem != 0`:
     - Reload `dst = BitMapHeader1.Buffer` and `src = BitMapHeader2.Buffer`.
     - If `rem < 64`: `mask = (1u64 << rem) - 1`; `dst[i] |= src[i] & mask`; stop.
     - Else: `dst[i] |= src[i]`; `i += 1`; `rem -= 64`.
- **Deterministic test vectors (Python-verified):**
  | Case | `Size1` / `Buf1` | `Size2` / `Buf2` | Expected `Buf1` |
  |---|---|---|---|
  | T1 zero | `0` / `[0x1122334455667788]` | `64` / `[0xFFFFFFFFFFFFFFFF]` | `[0x1122334455667788]` |
  | T2 exact 64 | `64` / `[0x0F0F0F0F0F0F0F0F]` | `64` / `[0xF0F00000000000F0]` | `[0xFFFF0F0F0F0F0FFF]` |
  | T3 partial 5 | `5` / `[0xFFFFFFFFFFFFFF00]` | `64` / `[0xFFFFFFFFFFFFFFFF]` | `[0xFFFFFFFFFFFFFF1F]` |
  | T4 multi 129 | `129` / `[0, 0, 0x10]` | `192` / `[0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0xFFFFFFFFFFFFFFFF]` | `[0xAAAAAAAAAAAAAAAA, 0x5555555555555555, 0x0000000000000011]` |
  | T5 src shorter | `128` / `[0x1, 0x200]` | `67` / `[0x2, 0xFF]` | `[0x0000000000000003, 0x0000000000000207]` |

### 5.3 `NT-BATCH73-0014` — `0x43e610` (`RtlIntersectBitMapsEx`)

- **Evidence class:** `decompiler-derived`.
- **Prototype (2 args):**
  ```c
  VOID RtlIntersectBitMapsEx(
      PRTL_BITMAP_EX BitMapHeader1, // rcx (dst: u64 SizeOfBitMap@+0x00, *mut u64 Buffer@+0x08)
      PRTL_BITMAP_EX BitMapHeader2  // rdx (src: u64 SizeOfBitMap@+0x00, *const u64 Buffer@+0x08)
  );
  ```
- **Behavior:**
  1. `rem = min(BitMapHeader1.SizeOfBitMap, BitMapHeader2.SizeOfBitMap)` (unsigned 64-bit).
  2. `i = 0`. While `rem != 0`:
     - Reload `dst = BitMapHeader1.Buffer` and `src = BitMapHeader2.Buffer`.
     - If `rem < 64`: `keep_mask = !((1u64 << rem) - 1)`; `dst[i] &= src[i] | keep_mask`; stop.
     - Else: `dst[i] &= src[i]`; `i += 1`; `rem -= 64`.
- **Quirk (`QUIRK-RTL-0014`):** Bits in `dst` strictly above `min(Size1, Size2)` are explicitly **preserved** (via OR with `keep_mask`), never cleared.
- **Deterministic test vectors (Python-verified):**
  | Case | `Size1` / `Buf1` | `Size2` / `Buf2` | Expected `Buf1` |
  |---|---|---|---|
  | T1 zero | `0` / `[0xFFFFFFFFFFFFFFFF]` | `64` / `[0]` | `[0xFFFFFFFFFFFFFFFF]` |
  | T2 exact 64 | `64` / `[0xFFFF0000FFFF0000]` | `64` / `[0x0F0F0F0F0F0F0F0F]` | `[0x0F0F00000F0F0000]` |
  | T3 partial 5 | `5` / `[0xFFFFFFFFFFFFFFFF]` | `64` / `[0x000000000000000A]` | `[0xFFFFFFFFFFFFFFEA]` |
  | T4 multi 67 | `128` / `[~0, ~0]` | `67` / `[0x123456789ABCDEF0, 0x0]` | `[0x123456789ABCDEF0, 0xFFFFFFFFFFFFFFF8]` |
  | T5 dst shorter | `67` / `[~0, ~0]` | `128` / `[0, 0]` | `[0x0000000000000000, 0xFFFFFFFFFFFFFFF8]` |

### 5.4 `NT-BATCH73-0008` — `0x3ed710` (`RtlEnumerateGenericTableAvl`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 2 args):**
  ```c
  PVOID RtlEnumerateGenericTableAvl(
      PRTL_AVL_TABLE Table,  // rcx
      BOOLEAN        Restart // dl
  );
  ```
- **Relevant `RTL_AVL_TABLE` offsets:**
  - `+0x10`: `BalancedRoot.RightChild` (`*mut RTL_BALANCED_LINKS`, true tree root)
  - `+0x2C`: `NumberGenericTableElements` (`u32`)
  - `+0x38`: `RestartKey` (`*mut RTL_BALANCED_LINKS`)
  - User payload offset within each AVL node: `+0x20` (`sizeof(RTL_BALANCED_LINKS)`)
- **Behavior:**
  1. If `Restart != 0`: write `Table.RestartKey = NULL`.
  2. If `Table.NumberGenericTableElements == 0`: return `NULL`.
  3. If `Table.RestartKey != NULL`:
     - `next = sub_1403ed780(Table.RestartKey)` (`pn_fast740` in-order AVL successor).
     - If `next == NULL`: return `NULL` (leave `Table.RestartKey` unchanged).
  4. Else (`Table.RestartKey == NULL`):
     - `cur = Table.BalancedRoot.RightChild`.
     - Walk `cur = cur.LeftChild` (`+0x08`) while `cur.LeftChild != NULL`.
     - `next = cur`.
  5. Write `Table.RestartKey = next`.
  6. Return `next + 0x20`.
- **Quirk (`QUIRK-RTL-0008`):** On exhaustion (`next == NULL`), `RestartKey` is **not** reset to `NULL`; it retains the last visited node.
- **Deterministic test vectors (Python-verified; tree root `20` with `10(R=15)` and `30`):**
  | Case | `Count` | Initial `RestartKey` | `Restart` | Return | Final `RestartKey` |
  |---|---:|---|---:|---|---|
  | T1 empty | `0` | `99` | `0` | `NULL` | `99` |
  | T2 empty restart | `0` | `99` | `1` | `NULL` | `NULL` |
  | T3 full walk (5 calls) | `4` | `NULL` | `1,0,0,0,0` | `10+0x20, 15+0x20, 20+0x20, 30+0x20, NULL` | `10, 15, 20, 30, 30` |
  | T4 restart mid-walk | `4` | `30` | `1` | `10+0x20` | `10` |

### 5.5 `NT-BATCH73-0010` — `0x425370` (`RtlStronglyEnumerateEntryHashTable`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 2 args):**
  ```c
  PRTL_DYNAMIC_HASH_TABLE_ENTRY RtlStronglyEnumerateEntryHashTable(
      PRTL_DYNAMIC_HASH_TABLE            HashTable,  // rcx
      PRTL_DYNAMIC_HASH_TABLE_ENUMERATOR Enumerator  // rdx
  );
  ```
- **Relevant offsets:**
  - `HashTable`: `+0x08` = `u32 TableSize`, `+0x20` = `Directory` (used by `0x4253d0*`).
  - `Enumerator`: `+0x00` = `HashEntry.Link.Flink` (stores returned `*mut ENTRY`), `+0x18` = `ChainHead`, `+0x20` = `u32 BucketIndex`.
  - `Entry`: `+0x00` = `Link.Flink`, `+0x10` = `u64 Signature` (`0` = dummy/pivot node, skipped).
- **Behavior:**
  1. `idx = Enumerator.BucketIndex`.
  2. While `idx < HashTable.TableSize`:
     - If `idx == Enumerator.BucketIndex`:
       - `cur = Enumerator.HashEntry.Link.Flink` (`*(u64*)(rdx + 0x00)`)
       - `head = Enumerator.ChainHead` (`*(u64*)(rdx + 0x18)`)
     - Else:
       - `head = sub_1404253d0(HashTable, idx)`
       - `cur = head`
     - Inner loop:
       - `cur = *(u64*)(cur + 0x00)` (`cur.Flink`)
       - If `cur == head`: `idx += 1`; break inner loop (continue outer loop).
       - If `*(u64*)(cur + 0x10) != 0`:
         - `Enumerator.BucketIndex = idx`
         - `Enumerator.ChainHead = head`
         - `Enumerator.HashEntry.Link.Flink = cur`
         - Return `cur`.
  3. Return `NULL` (leaving `Enumerator` unchanged).
- **Quirk (`QUIRK-RTL-0010`):** Entries with `Signature == 0` are treated as dummy/pivot nodes and silently skipped. On exhaustion mid-enumeration, `Enumerator.BucketIndex` is **not** updated to `TableSize` (stays at the last bucket that yielded a real entry).
- **Deterministic test vectors (Python-verified; 4 buckets: `0:[D0(0)]`, `1:[A(11), D1(0), B(22)]`, `2:[]`, `3:[C(33)]`):**
  | Case | Initial `(Bucket, Head, Pos)` | Returns & Updated Enumerator States |
  |---|---|---|
  | T1 OOB start | `(4, H4, -1)` | `NULL` / `(4, H4, -1)` |
  | T2 full walk (4 calls) | `(0, H0, -1)` | `(A, (1,H1,0))`, `(B, (1,H1,2))`, `(C, (3,H3,0))`, `(NULL, (3,H3,0))` |
  | T3 `0x4253d0` dir map (`TableSize > 0x80`) | `idx = 0, 127, 128, 255, 256` | `(dir, slot) = (0,0), (0,127), (1,0), (1,127), (1,128)` |

### 5.6 `NT-BATCH73-0015` — `0x49f150` (`RtlEnumerateGenericTableWithoutSplaying`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 2 args):**
  ```c
  PVOID RtlEnumerateGenericTableWithoutSplaying(
      PRTL_GENERIC_TABLE Table,      // rcx
      PVOID              *RestartKey // rdx
  );
  ```
- **Relevant offsets:**
  - `Table`: `+0x00` = `TableRoot` (`*mut RTL_SPLAY_LINKS`).
  - `RTL_SPLAY_LINKS`: `+0x08` = `LeftChild`.
  - User payload offset from node link: `+0x28` (`sizeof(RTL_SPLAY_LINKS) + sizeof(LIST_ENTRY)` = `0x18 + 0x10`).
- **Behavior:**
  1. If `Table.TableRoot == NULL`: return `NULL` (leaving `*RestartKey` untouched).
  2. If `*RestartKey == NULL`:
     - Walk `cur = Table.TableRoot`, then `cur = cur.LeftChild` while `cur.LeftChild != NULL`.
     - Write `*RestartKey = cur`.
     - Return `cur + 0x28`.
  3. Else:
     - `next = RtlRealSuccessor(*RestartKey)` (`0x3973a0*`).
     - If `next == NULL`: return `NULL` (leaving `*RestartKey` untouched).
     - Write `*RestartKey = next`.
     - Return `next + 0x28`.
- **Quirk (`QUIRK-RTL-0015`):** On exhaustion (`next == NULL`), `*RestartKey` retains the last visited node. Unlike `RtlEnumerateGenericTable`, no splay is performed.
- **Deterministic test vectors (Python-verified; tree root `20` with `10(R=15)` and `30`):**
  | Case | `TableRoot` | Initial `*RestartKey` | Return | Final `*RestartKey` |
  |---|---|---|---|---|
  | T1 empty | `NULL` | `99` | `NULL` | `99` |
  | T2 full walk (5 calls) | `20` | `NULL` | `10+0x28, 15+0x28, 20+0x28, 30+0x28, NULL` | `10, 15, 20, 30, 30` |

---

## 6. Clean-Room Verification Checklist

- [x] Zero `.blood` implementation code written (spec only).
- [x] Zero copied pseudocode, disassembly, or ReactOS/Wine/ntoskrnl source code.
- [x] All 15 main targets excluded from `pn_fast740_manifest.tsv` (749 entries) and prior `analysis/specs/*.md` (523 specced RVAs).
- [x] All 15 main targets verified: 0 `.reloc` overlaps, 0 DVRT overlaps, `flags = [0]`, 0 cold chunks, 0 export aliases, `safe = 1 (ok)`, 0 locks, 0 `gs:`/`fs:`, 0 `clwb`/`clflushopt`/`clflush`, 0 indirect calls.
- [x] All 7 callees verified present in `pn_fast740_manifest.tsv`.
- [x] All `NTSTATUS`, `POOL_FLAG_*`, and `MDL_*` constants verified against `ntoskrnl.exe` and official WDK semantics.
- [x] All deterministic test vectors computed and cross-checked with Python reference models.
- [x] No temp files left in `/tmp`.
