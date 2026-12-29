# NT-BATCH79-0001 — Clean-Room Behavioral Specifications (Interrupt Affinity Query, Splay-Tree Predecessor, DPC Target Processor Assignment, Cancel-Safe IRP Queue Init / Ex, OS Version Condition Mask, Extended IRP Size, ALPC Message Attribute Lookup, Guarded Mutex Init, Extended Processor Affinity Test, 64-Bit Masked Equality Filter, Self-Describing Event Schema Validator, DEFLATE Code-Length RLE Bitstream Encoder, SIMD-Accelerated Adler-32 Checksum, Security-Context Attribute Descriptor Builder, 32-Byte Keyed Polynomial Hash Table Lookup, Constant-Time Multi-Precision Montgomery Reduction, Sorted Ascending Key-Merge & Bitfield Sync, Relocation-Aware Multi-Section Record Copier & Ensure Null-Terminated Wide String)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH79-0001` (items `NT-BATCH79-0001`..`NT-BATCH79-0020`, **0** co-specced helpers needed) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `pn_fast835_manifest.tsv` (844 entries) + `NT-BATCH78-0001.md` (20 entries, 0 in `pn_fast835_manifest.tsv`) + full-text audit of all 22 prior `analysis/specs/NT-BATCH*.md` files (0 hits; explicit deferred exclusions `0x39cf00`, `0x4c8640`, `0x4fc6c0`, `0x89a2b0` honored) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes, `POOL_FLAG_*`, and `NTSTATUS` contracts; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch79`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 20 functions in `NT-BATCH79-0001` have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `size = 0xfe60`, 415 non-zero-type `sym=3` sites / 413 unique RVAs).
> - **All 20 functions** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`), **zero cold out-of-line chunks**, and **zero export aliases** (1 export each for the 10 exported targets; 0 exports for the 10 internal targets).
> - **All 20 functions are `safe=1` (`reason = ok`, `preserve_rax = 0`)** in `/tmp/flex_native_ntoskrnl_v84/fear_native_manifest.tsv`.
> - **Zero targets acquire any spinlock, mutex, pushlock, or rundown protection; zero targets emit `lock`-prefixed instructions, memory `xchg`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` reads, control-register reads/writes, indirect calls/jumps, `int 0x29`, or cache-flush intrinsics (`clwb`/`clflushopt`/`clflush`).**
> - **External callee reuse:** Every external callee across all 20 functions is **already present in `/tmp/pn_fast835_manifest.tsv`** (7 distinct manifest callees: `0x3468a0`, `0x3468f0`, `0x450130`, `0x45d5f0`, `0x6c3640`, `0x6c3910`, `0xb800f0`; **0** unimplemented callees, **0** extra helper functions required).
> - **Milestone math:** 844 (`pn_fast835_manifest.tsv`) + 20 (`batch78`) + 20 (`batch79`) = **884 pure-Blood functions** (crossing **880+**).
> - **Notable exclusions during scanning:** rejected `0x417a50` (synthesizes direct `KUSER_SHARED_DATA + 0x3b0` address `0xFFFFF780000003B0`); excluded `0x2a8ab8` and `0x2e24e4` (call `ExAcquireSpinLockExclusiveAtDpcLevel` / `ExReleaseSpinLockExclusiveFromDpcLevel`); excluded `0x93b3a0` (`PsGetThreadExitStatus`, calls rundown protection); excluded `0x377c30` (calls `ObfReferenceObjectWithTag`).
> - **2 `GT4` (`argc > 4`) functions** in this batch: `0x496c60` (`IoCsqInitialize`, `argc = 7`) and `0x4b82b0` (`IoCsqInitializeEx`, `argc = 7`).

---

## 1. Summary Matrix

### 1.1 Main 20-Function Roster (**7,285 B `.pdata` / 7,264 B manifest native** — 20 `safe=1`, 10 exports, 10 internal, 0 SEH, 0 locks, 0 `gs:`, **2 `GT4`**)

| Spec ID | RVA | Name (`E` = export) | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast835`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH79-0001` | `0x5a4e10` | `IoGetAffinityInterrupt` (`E`) | `.text` / 1 ch | **74 B** | 73 B | 2 | `1` (`ok`) | `{0}` | `0x3468f0*` (`KeGetProcessorNumberFromIndex`) |
| `NT-BATCH79-0002` | `0x4bf1d0` | `RtlRealPredecessor` (`E`) | `.text` / 1 ch | **59 B** | 58 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH79-0003` | `0x346850` | `KeSetTargetProcessorDpcEx` (`E`) | `.text` / 1 ch | **59 B** | 58 B | 2 | `1` (`ok`) | `{0}` | `0x3468a0*` (`KeGetProcessorIndexFromNumber`) |
| `NT-BATCH79-0004` | `0x496c60` | `IoCsqInitialize` (`E`) | `.text` / 1 ch | **54 B** | 53 B | **7 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH79-0005` | `0x4b82b0` | `IoCsqInitializeEx` (`E`) | `.text` / 1 ch | **54 B** | 53 B | **7 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH79-0006` | `0x46da30` | `VerSetConditionMask` (`E`) | `.text` / 1 ch | **53 B** | 51 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH79-0007` | `0x4a9ea0` | `IoSizeOfIrpEx` (`E`) | `.text` / 1 ch | **52 B** | 51 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH79-0008` | `0x450090` | `AlpcGetMessageAttribute` (`E`) | `.text` / 1 ch | **51 B** | 50 B | 2 | `1` (`ok`) | `{0}` | `0x450130*` (`AlpcGetHeaderSize`) |
| `NT-BATCH79-0009` | `0x467820` | `KeInitializeGuardedMutex` (`E`) | `.text` / 1 ch | **41 B** | 40 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH79-0010` | `0x3be360` | `KeCheckProcessorAffinityEx` (`E`) | `.text` / 1 ch | **48 B** | 46 B | 2 | `1` (`ok`) | `{0}` | Global `0xf22ad0` |
| `NT-BATCH79-0011` | `0x26be00` | `sub_14026be00` | `.text` / 1 ch | **1,315 B** | 1,314 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH79-0012` | `0x7c1684` | `sub_1407c1684` | `PAGE` / 1 ch | **1,264 B** | 1,263 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH79-0013` | `0x6008f8` | `sub_1406008f8` | `.text` / 1 ch | **1,211 B** | 1,210 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH79-0014` | `0x600dbc` | `sub_140600dbc` | `.text` / 1 ch | **634 B** | 633 B | 3 | `1` (`ok`) | `{0}` | `.rdata` constants `0x10400`, `0x42e00`, `0x42e20`, `0x42e30` |
| `NT-BATCH79-0015` | `0xa9af84` | `sub_140a9af84` | `PAGE` / 1 ch | **408 B** | 407 B | 2 | `1` (`ok`) | `{0}` | `0x45d5f0*` (`RtlLengthSid`); `.rdata` constants `0x1c4f8`, `0x1c500` |
| `NT-BATCH79-0016` | `0x988794` | `sub_140988794` | `PAGE` / 1 ch | **392 B** | 391 B | 3 | `1` (`ok`) | `{0}` | `0x6c3910*` (`memcmp`) |
| `NT-BATCH79-0017` | `0x53b1c0` | `sub_14053b1c0` | `.text` / 1 ch | **388 B** | 388 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH79-0018` | `0x8379e4` | `sub_1408379e4` | `PAGE` / 1 ch | **382 B** | 381 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH79-0019` | `0x662ec0` | `sub_140662ec0` | `.text` / 1 ch | **375 B** | 374 B | 1 | `1` (`ok`) | `{0}` | `0x6c3640*` (`RtlCopyMemory`) |
| `NT-BATCH79-0020` | `0x9e5470` | `sub_1409e5470` | `PAGE` / 1 ch | **371 B** | 370 B | 3 | `1` (`ok`) | `{0}` | `0x6c3640*` (`RtlCopyMemory`), `0xb800f0*` (`ExAllocatePool2`) |

*Combined batch79 footprint (20 main functions, 0 extra helpers): **7,285 B `.pdata` / 7,264 B manifest native** (10 exports: 545 B `.pdata` / 533 B native; 10 internal: 6,740 B `.pdata` / 6,731 B native).*

### 1.2 `GT4` (`argc > 4`) Functions in This Batch (2 total)
1. `NT-BATCH79-0004` — `0x496c60` `IoCsqInitialize` (`argc = 7`: `rcx`, `rdx`, `r8`, `r9`, plus 3 stack args: `CsqAcquireLock` at `[entry_rsp+0x28]`, `CsqReleaseLock` at `[entry_rsp+0x30]`, `CsqCompleteCanceledIrp` at `[entry_rsp+0x38]`).
2. `NT-BATCH79-0005` — `0x4b82b0` `IoCsqInitializeEx` (`argc = 7`: `rcx`, `rdx`, `r8`, `r9`, plus 3 stack args: `CsqAcquireLock` at `[entry_rsp+0x28]`, `CsqReleaseLock` at `[entry_rsp+0x30]`, `CsqCompleteCanceledIrp` at `[entry_rsp+0x38]`).

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Internal Callees (all 7 already in `/tmp/pn_fast835_manifest.tsv`)

| RVA | In `pn_fast835` | Contract / Notes | Used By |
|---|---|---|---|
| `0x3468a0` | **Yes** (`KeGetProcessorIndexFromNumber`) | `KeGetProcessorIndexFromNumber(proc_num: *const PROCESSOR_NUMBER) -> u32`. Returns global processor index or `0xFFFFFFFF` if invalid. | `0003` |
| `0x3468f0` | **Yes** (`KeGetProcessorNumberFromIndex`) | `KeGetProcessorNumberFromIndex(proc_index: u32, proc_num: *mut PROCESSOR_NUMBER) -> NTSTATUS`. Writes group/number to `*proc_num` on success. | `0001` |
| `0x450130` | **Yes** (`AlpcGetHeaderSize`) | `AlpcGetHeaderSize(attr_mask: u32) -> u32`. Returns byte size of header plus attributes preceding a requested flag. | `0008` |
| `0x45d5f0` | **Yes** (`RtlLengthSid`) | `RtlLengthSid(sid: *const SID) -> u32`. Returns `8 + 4 * SubAuthorityCount`. | `0015` |
| `0x6c3640` | **Yes** (`RtlCopyMemory`) | `memmove(dst: *mut u8, src: *const u8, count: usize) -> *mut u8`. Overlap-safe copy. | `0019`, `0020` |
| `0x6c3910` | **Yes** (`memcmp`) | `memcmp(a: *const u8, b: *const u8, count: usize) -> i32`. Returns `0` iff all `count` bytes are equal. | `0016` |
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags: u64, size: usize, tag: u32) -> *mut u8`. Used in `0020` with `POOL_FLAG_PAGED` (`0x100`) and tag `0x75737050` (`'Pspu'`). | `0020` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Initial Value | Type / Meaning | Used By |
|---|---|---|---|---|
| `0xf22ad0` | `.data` | BSS (`0`, runtime-init) | `*const u32` — Index-to-encoded-`(group << 6) \| number` mapping table indexed by global processor index (same global documented in `NT-BATCH74-0001` and `NT-BATCH77-0001`). | `0010` |
| `0x10400` | `.rdata` | 16 zero bytes | `[u8; 16]` — All-zero SIMD constant used for horizontal byte sum (`psadbw`) and zero upper lanes (`punpckldq`). | `0014` |
| `0x42e00` | `.rdata` | `01 00` × 8 | `[u16; 8]` — Eight `u16` ones (`[1,1,1,1,1,1,1,1]`) for horizontal `pmaddwd` reduction. | `0014` |
| `0x42e20` | `.rdata` | `10 0f 0e 0d 0c 0b 0a 09 08 07 06 05 04 03 02 01` | `[u8; 16]` — Descending byte weights `16..1` for upper 16 bytes of a 32-byte Adler-32 block. | `0014` |
| `0x42e30` | `.rdata` | `20 1f 1e 1d 1c 1b 1a 19 18 17 16 15 14 13 12 11` | `[u8; 16]` — Descending byte weights `32..17` for lower 16 bytes of a 32-byte Adler-32 block. | `0014` |
| `0x1c4f8` | `.rdata` | `01 00 00 00` | `u32` — Constant `1` (address stored in attribute descriptor slot 6 when optional secondary SID is present). | `0015` |
| `0x1c500` | `.rdata` | `00 00 00 00` | `u32` — Constant `0` (address stored in attribute descriptor slot 6 when optional secondary SID is NULL). | `0015` |

### 2.3 Verified Status & Constant Values (`official`)

| Constant | Hex | Signed / Decimal | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | `0` | `0001`, `0003`, `0004`, `0005`, `0012`, `0020` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `-1073741811` | `0003`, `0012`, `0020` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `-1073741670` | `0020` |
| `POOL_FLAG_PAGED` | `0x00000100` | `256` | `0020` |
| `IO_CSQ_TYPE_DEFAULT` | `0x00000002` | `2` | `0004` (`IoCsqInitialize`) |
| `IO_CSQ_TYPE_EX` | `0x00000003` | `3` | `0005` (`IoCsqInitializeEx`) |
| `VER_CONDITION_MASK_HIGH_BIT` | `0x8000000000000000` | — | `0006` (`VerSetConditionMask`) |
| `ADLER32_BASE` | `0x0000FFF1` | `65521` | `0014` |
| `EVENT_SCHEMA_MAGIC` | `0x1A66` | `6758` (`version=1, id=0x0A66`) | `0012` |
| `POOL_TAG_PSPU` | `0x75737050` | `'Pspu'` | `0020` |

---

## 3. Detailed Behavioral Specifications

### `NT-BATCH79-0001` — `IoGetAffinityInterrupt` (`0x5a4e10`, `.text`, 74 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for `KINTERRUPT` offsets).
- **Signature:** `fn(interrupt: *const u8, group_affinity: *mut GROUP_AFFINITY) -> NTSTATUS` (`argc = 2`: `rcx`, `rdx`).
- **Referenced layout:**
  - `interrupt + 0x60`: `u32` — global processor index (`Number`).
  - `interrupt - 0x68`: `u64` — **negative offset** from `KINTERRUPT` holding the 64-bit group affinity bitmask.
  - `GROUP_AFFINITY` (16 bytes): `+0x00` `Mask: u64`, `+0x08` `Group: u16`, `+0x0a` `Reserved: [u16; 3]`.
- **Behavior:**
  1. Zero-initialize a 4-byte stack `PROCESSOR_NUMBER` (`proc_num = 0`).
  2. Call `status = KeGetProcessorNumberFromIndex(*(u32*)(interrupt + 0x60), &proc_num)` (`0x3468f0`).
  3. If `status < 0` (sign bit set), return `status` immediately without modifying `*group_affinity`.
  4. Zero all 16 bytes of `*group_affinity`.
  5. Write `group_affinity.Group = *(u16*)(&proc_num)` (the first `u16` of `PROCESSOR_NUMBER`).
  6. Write `group_affinity.Mask = *(u64*)(interrupt - 0x68)`.
  7. Return `STATUS_SUCCESS` (`0`).
- **Edge cases / quirks:**
  - Negative offset `interrupt - 0x68` is a Win11 26H2 `KINTERRUPT` container-layout fact; callers must provide memory backed at least `0x68` bytes before `interrupt`.
  - No NULL checks are performed on either pointer.

---

### `NT-BATCH79-0002` — `RtlRealPredecessor` (`0x4bf1d0`, `.text`, 59 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Signature:** `fn(links: *const RTL_SPLAY_LINKS) -> *const RTL_SPLAY_LINKS` (`argc = 1`: `rcx`).
- **Referenced layout (`RTL_SPLAY_LINKS`, 24 bytes):** `+0x00` `Parent`, `+0x08` `LeftChild`, `+0x10` `RightChild` (all pointer-width).
- **Behavior:**
  1. Load `left = links->LeftChild`.
  2. If `left != NULL`:
     - Set `cur = left`.
     - While `cur->RightChild != NULL`, set `cur = cur->RightChild`.
     - Return `cur`.
  3. Otherwise (`left == NULL`):
     - Set `cur = links`.
     - Loop: load `parent = cur->Parent`.
       - If `parent->LeftChild == cur`: set `cur = parent` and repeat.
       - If `parent->RightChild == cur`: return `parent`.
       - Otherwise (root sentinel where `parent == cur` and neither child matches `cur`): return `NULL`.
- **Edge cases / quirks:**
  - Assumes standard NT splay-tree invariant where the root node's `Parent` points to itself (`root->Parent == root`).
  - No NULL check on `links`.

---

### `NT-BATCH79-0003` — `KeSetTargetProcessorDpcEx` (`0x346850`, `.text`, 59 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for `KDPC` offsets).
- **Signature:** `fn(dpc: *mut u8, proc_number: *const PROCESSOR_NUMBER) -> NTSTATUS` (`argc = 2`: `rcx`, `rdx`).
- **Referenced `KDPC` offsets:**
  - `+0x02`: `u16` — `Number` (encoded target processor number).
  - `+0x38`: `u64` — `DpcData` (non-NULL when DPC is already queued/targeted).
- **Behavior:**
  1. Call `idx = KeGetProcessorIndexFromNumber(proc_number)` (`0x3468a0`).
  2. If `idx == 0xFFFFFFFF` (`-1`), return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  3. If `*(u64*)(dpc + 0x38) == 0`: write `*(u16*)(dpc + 0x02) = (idx as u16).wrapping_add(0x0800)`.
  4. Return `STATUS_SUCCESS` (`0`).
- **Edge cases / quirks:**
  - When `DpcData != NULL`, the function silently skips updating `dpc + 0x02` and still returns `STATUS_SUCCESS`.
  - The `0x0800` offset encodes the NT extended processor number representation (`0x800 + index`, distinct from legacy `< 0x800` single-group encodings).
- **Test vectors:**
  - Valid `idx = 0`, `DpcData = 0` -> `*(u16*)(dpc + 0x02) = 0x0800`, return `0`.
  - Valid `idx = 5`, `DpcData = 0` -> `*(u16*)(dpc + 0x02) = 0x0805`, return `0`.
  - Valid `idx = 5`, `DpcData = 0x1000` -> `dpc + 0x02` unchanged, return `0`.
  - Invalid `idx = 0xFFFFFFFF` -> `dpc + 0x02` unchanged, return `0xC000000D`.

---

### `NT-BATCH79-0004` — `IoCsqInitialize` (`0x496c60`, `.text`, 54 B `.pdata`, **`GT4` `argc = 7`**)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Signature:**
  `fn(csq: *mut IO_CSQ, insert_irp: usize, remove_irp: usize, peek_next_irp: usize, acquire_lock: usize, release_lock: usize, complete_canceled_irp: usize) -> NTSTATUS`
- **Argument locations (`argc = 7`):**
  `rcx = csq`, `rdx = insert_irp`, `r8 = remove_irp`, `r9 = peek_next_irp`, `[entry_rsp+0x28] = acquire_lock`, `[entry_rsp+0x30] = release_lock`, `[entry_rsp+0x38] = complete_canceled_irp`.
- **Behavior:** Write the 64-byte `IO_CSQ` structure verbatim and return `STATUS_SUCCESS` (`0`):
  - `+0x00` (`u32`): `2` (`IO_CSQ_TYPE_DEFAULT`) — bytes `+0x04..+0x07` left untouched.
  - `+0x08` (`u64`): `insert_irp`.
  - `+0x10` (`u64`): `remove_irp`.
  - `+0x18` (`u64`): `peek_next_irp`.
  - `+0x20` (`u64`): `acquire_lock`.
  - `+0x28` (`u64`): `release_lock`.
  - `+0x30` (`u64`): `complete_canceled_irp`.
  - `+0x38` (`u64`): `0` (`ReservePointer = NULL`).
- **Edge cases / quirks:** No NULL checks on `csq` or callbacks; padding at `+0x04..+0x07` is not cleared.

---

### `NT-BATCH79-0005` — `IoCsqInitializeEx` (`0x4b82b0`, `.text`, 54 B `.pdata`, **`GT4` `argc = 7`**)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Signature:** Identical to `NT-BATCH79-0004` (`IoCsqInitialize`), with `argc = 7` and identical stack argument offsets (`[entry_rsp+0x28]`, `[entry_rsp+0x30]`, `[entry_rsp+0x38]`).
- **Behavior:** Identical to `IoCsqInitialize` except writes `3` (`IO_CSQ_TYPE_EX`) to `*(u32*)(csq + 0x00)`. Returns `STATUS_SUCCESS` (`0`).
- **Edge cases / quirks:** Identical to `IoCsqInitialize` (padding `+0x04..+0x07` untouched; no NULL checks).

---

### `NT-BATCH79-0006` — `VerSetConditionMask` (`0x46da30`, `.text`, 53 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Signature:** `fn(condition_mask: u64, type_mask: u32, condition: u8) -> u64` (`argc = 3`: `rcx`, `edx`, `r8b`).
- **Behavior:**
  1. Mask `cond = (condition & 0x07) as u64`.
  2. If `type_mask == 0`, return `condition_mask` **unchanged** (do **not** set bit 63).
  3. Find the 0-based index `idx` of the **highest** set bit of `type_mask` (`floor(log2(type_mask))`, computed by shifting `type_mask` right by 1 until zero).
  4. Compute `shift = (3 * idx) & 63` (x64 `u64` variable shift masks shift count by `0x3f`).
  5. Return `condition_mask | (cond << shift) | 0x8000000000000000`.
- **Edge cases / quirks:**
  - ORs the new 3-bit condition value into the slot **without clearing** any prior bits in that slot.
  - `type_mask` values with bits `>= 21` wrap the shift count modulo 64 (e.g., `0x00200000` -> `shift = 63`, overlapping bit 63; `0x80000000` -> `shift = 93 & 63 = 29`).
- **Python-verified test vectors:**

| `condition_mask` | `type_mask` | `condition` | Result |
|---|---|---|---|
| `0x0000000000000000` | `0x00000000` | `5` | `0x0000000000000000` |
| `0x0000000000000000` | `0x00000001` | `3` | `0x8000000000000003` |
| `0x0000000000000000` | `0x00000002` | `3` | `0x8000000000000018` |
| `0x8000000000000003` | `0x00000002` | `2` | `0x8000000000000013` |
| `0x0000000000000000` | `0x00000080` | `6` | `0x8000000000c00000` |
| `0x0000000000000000` | `0x00200000` | `4` | `0x8000000000000000` |
| `0x0000000000000000` | `0x80000000` | `7` | `0x80000000e0000000` |

---

### `NT-BATCH79-0007` — `IoSizeOfIrpEx` (`0x4a9ea0`, `.text`, 52 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for flag offset `+0x30`).
- **Signature:** `fn(device_object: *const u8, stack_size: i8) -> u16` (`argc = 2`: `rcx`, `dl`).
- **Behavior:**
  1. Determine whether to add 2 extra stack locations:
     - If `device_object == NULL`: do **not** add 2.
     - Else if `device_object == usize::MAX` (`-1`): **do** add 2 (without dereferencing `device_object`).
     - Else: read `flags = *(u32*)(device_object + 0x30)`; add 2 iff `(flags & 0x08000000) != 0`.
  2. If adding 2: compute 8-bit wrapping `dl = (stack_size as u8).wrapping_add(2)`.
  3. Sign-extend `dl` from `i8` to `i16`/`i32`: `s = (dl as i8) as u16`.
  4. Return `(s.wrapping_mul(72)).wrapping_add(0x00d0)` (computed as `((s + (s << 3)) << 3) + 0xd0` truncated to 16 bits).
- **Edge cases / quirks:**
  - `stack_size` is treated as **signed 8-bit** *after* the wrapping `+ 2` addition, so `stack_size = 126` with `+2` wraps to `-128` -> `0xdcd0`.
  - Sentinel `device_object == -1` bypasses memory dereference and forces `+2`.
- **Python-verified test vectors:**

| `device_object` case | `stack_size` (u8) | Return (`u16` dec / hex) |
|---|---|---|
| `NULL` (or flag clear) | `0` | `208` (`0x00d0`) |
| `NULL` (or flag clear) | `1` | `280` (`0x0118`) |
| `NULL` (or flag clear) | `4` | `496` (`0x01f0`) |
| `-1` (or flag set) | `1` | `424` (`0x01a8`) |
| `-1` (or flag set) | `4` | `640` (`0x0280`) |
| `-1` (or flag set) | `126` | `56528` (`0xdcd0`) |
| `-1` (or flag set) | `127` | `56600` (`0xdd18`) |
| `NULL` (or flag clear) | `255` | `136` (`0x0088`) |

---

### `NT-BATCH79-0008` — `AlpcGetMessageAttribute` (`0x450090`, `.text`, 51 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype; pairs with `NT-BATCH78-0001` `AlpcInitializeMessageAttribute`).
- **Signature:** `fn(buffer: *mut u8, attribute_flag: u32) -> *mut u8` (`argc = 2`: `rcx`, `edx`).
- **Behavior:**
  1. Read `allocated = *(u32*)(buffer + 0x00)` (`ALPC_MESSAGE_ATTRIBUTES.AllocatedAttributes`).
  2. If `(attribute_flag & allocated) == 0`, return `NULL`.
  3. If `(attribute_flag & attribute_flag.wrapping_sub(1)) != 0` (i.e. `attribute_flag` is not a single power-of-two bit), return `NULL`.
  4. Compute mask of all **strictly higher** attribute bits that are allocated:
     `preceding_mask = (attribute_flag.wrapping_mul(0xFFFFFFFE)) & allocated` (i.e. `(-2 * attribute_flag) & allocated` in 32-bit arithmetic; clears `attribute_flag` itself and all lower bits).
  5. Call `offset = AlpcGetHeaderSize(preceding_mask)` (`0x450130`), zero-extended to `u64`.
  6. Return `buffer + offset`.
- **Edge cases / quirks:**
  - Notice `NT` stores attributes in reverse bit order (higher bit flags sit earlier in the attribute buffer), so `preceding_mask` selects bits `> attribute_flag`.
  - Passing `attribute_flag = 0` returns `NULL` at step 2.
- **Test vectors (pre-mask check):**
  - `allocated = 0x0f, flag = 0x01` -> valid, `preceding_mask = 0x0e`.
  - `allocated = 0x0f, flag = 0x04` -> valid, `preceding_mask = 0x08`.
  - `allocated = 0x0f, flag = 0x08` -> valid, `preceding_mask = 0x00`.
  - `allocated = 0x0f, flag = 0x05` -> `NULL` (multiple bits set).
  - `allocated = 0x0f, flag = 0x10` -> `NULL` (not in `allocated`).
  - `allocated = 0x0f, flag = 0x00` -> `NULL`.

---

### `NT-BATCH79-0009` — `KeInitializeGuardedMutex` (`0x467820`, `.text`, 41 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for `KGUARDED_MUTEX` offsets).
- **Signature:** `fn(mutex: *mut u8)` (`argc = 1`: `rcx`).
- **Behavior:** Initialize `KGUARDED_MUTEX` (56 bytes spanned):
  - `+0x00` (`u32`): `1` (`Count = FM_LOCK_BIT`).
  - `+0x08` (`u64`): `0` (`Owner = NULL`).
  - `+0x10` (`u32`): `0` (`Contention = 0`).
  - `+0x18` (`u16`): `1` (`Gate/Event.Header.Type = NotificationEvent(0)` / `SynchronizationEvent(1)` -> `1`, `Header.Hand/Absolute = 0`).
  - `+0x1a` (`u8`): `6` (`Header.Size = 6` dwords = 24 bytes).
  - `+0x1c` (`u32`): `0` (`Header.SignalState = 0`).
  - `+0x20` (`u64`): `mutex + 0x20` (`WaitListHead.Flink`).
  - `+0x28` (`u64`): `mutex + 0x20` (`WaitListHead.Blink`).
- **Edge cases / quirks:** Bytes `+0x04..+0x07`, `+0x14..+0x17`, and `+0x1b` are **not** written.

---

### `NT-BATCH79-0010` — `KeCheckProcessorAffinityEx` (`0x3be360`, `.text`, 48 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for global `0xf22ad0`).
- **Signature:** `fn(affinity: *const KAFFINITY_EX, proc_index: u32) -> u32` (`argc = 2`: `rcx`, `edx`).
- **Referenced layout (`KAFFINITY_EX`):** `+0x00` `Count: u16`, `+0x08` `Bitmap: [u64; Count]`.
- **Behavior:**
  1. Zero-extend `idx = proc_index as usize`.
  2. Read `table = *(const *const u32)(0xf22ad0)`.
  3. Read `encoded = table[idx]`.
  4. Compute `word = (encoded >> 6) as usize`, `bit = encoded & 0x3f`.
  5. If `word >= (affinity->Count as usize)`, return `0`.
  6. Return `((affinity->Bitmap[word] >> bit) & 1) as u32`.
- **Edge cases / quirks:** No bounds check on `proc_index` against the global table length; assumes valid logical processor index.

---

### `NT-BATCH79-0011` — `sub_14026be00` (`0x26be00`, `.text`, 1,315 B `.pdata`) — 64-Bit Masked Equality Filter
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(target_value: u64, bitmask: u64, values: *const u64, out_matches: *mut u64) -> u8` (`argc = 4`: `rcx`, `rdx`, `r8`, `r9`).
- **Behavior:**
  1. Initialize `matched = 0u64`.
  2. For each bit position `i` in `0..64` (implemented as two unrolled 32-bit passes covering `0..31` and `32..63`, verified exhaustively across all 32 unrolled offsets `-2..+29` and branch/rejoin targets):
     - If `(bitmask & (1u64 << i)) != 0` and `values[i] == target_value`:
       - Set bit `i` in `matched` (`matched |= 1u64 << i`).
  3. Store `*out_matches = matched`.
  4. Return `if matched != 0 { 1 } else { 0 }`.
- **Edge cases / quirks:**
  - `values[i]` is **only dereferenced** when bit `i` of `bitmask` is set.
  - When `bitmask == 0`, `values` is never dereferenced, `*out_matches = 0`, returns `0`.
- **Test vectors:**
  - `bitmask = 0`, `values = NULL` -> `*out_matches = 0`, return `0`.
  - `target = 0xAA`, `bitmask = (1<<0) | (1<<5) | (1<<63)`, `values[0]=0xAA, values[5]=0xBB, values[63]=0xAA` -> `*out_matches = (1<<0)|(1<<63)`, return `1`.
  - Same `bitmask` with no matches -> `*out_matches = 0`, return `0`.

---

### `NT-BATCH79-0012` — `sub_1407c1684` (`0x7c1684`, `PAGE`, 1,264 B `.pdata`) — Self-Describing Event Schema Validator
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(expected_guid: *const [u8; 16], buf: *const u8, size: u32) -> NTSTATUS` (`argc = 3`: `rcx`, `rdx`, `r8d`).
- **Binary packet layout (`buf`, total `size` bytes, all multi-byte integers little-endian):**
  - **Header (56 bytes, `0x00..0x38`):**
    - `+0x00` (`u16`): `magic` — low 12 bits (`& 0x0fff`) must equal `0x0a66`; top 4 bits (`& 0xf000`) must equal `0x1000` (i.e. exact value `0x1a66`).
    - `+0x02` (`u16`): `total_size` — must equal `size`.
    - `+0x04` (`u16`): `value_count` — must be `<= 0xaa` (170).
    - `+0x06` (`u16`): `reserved` — must equal `0`.
    - `+0x08` (`u64`): `group_hash_mask` — must exactly equal the OR of `1u64 << (group.id % 63)` across all groups.
    - `+0x10` (`[u8; 16]`): `guid` — must byte-for-byte equal `*expected_guid` (compared as two `u64`s).
    - `+0x20` (`u16`): `groups_off` — must equal `0x38 + 24 * value_count`.
    - `+0x22` (`u16`): `groups_len` — byte length (must be divisible by `12`, 4-byte aligned via offset checks).
    - `+0x24` (`u16`): `fields_off` — must equal `groups_off + groups_len`.
    - `+0x26` (`u16`): `fields_len` — must be divisible by `4`.
    - `+0x28` (`u16`): `buckets_off` — must equal `fields_off + fields_len`.
    - `+0x2a` (`u16`): `buckets_len` — must be divisible by `4`.
    - `+0x2c` (`u16`): `utf16_off` — must equal `buckets_off + buckets_len`.
    - `+0x2e` (`u16`): `utf16_len` — must be divisible by `2` (even).
    - `+0x30` (`u16`): `utf8_off` — must equal `utf16_off + utf16_len`.
    - `+0x32` (`u16`): `utf8_len` — must satisfy `utf8_off + utf8_len == size`.
    - *(Note: header bytes `+0x34..+0x37` are not inspected.)*
  - **Value table (`0x38`, `value_count` entries × 24 B):**
    - `+0x00` (`u16`): `field_idx` (local to enclosing group).
    - `+0x08` (`u64`): pool offset (for string types `3` = UTF-8 bytes from `utf8_off`, `4` = UTF-16LE code units from `utf16_off`; must match running consumed cursor).
    - `+0x10` (`u64`): must equal `0` for string types `3` and `4`.
  - **Group table (`groups_off`, `num_groups = groups_len / 12`, entries × 12 B):**
    - `+0x00` (`u16`): `group_id` (sets bit `group_id % 63` in running `computed_mask`).
    - `+0x03` (`u8`): `max_field_idx` (inclusive upper bound for `value.field_idx` inside this group).
    - `+0x04` (`u16`): `field_start` (must equal running `field_cursor`).
    - `+0x06` (`u16`): `field_count` (must fit in `num_fields - field_cursor`).
    - `+0x08` (`u16`): `bucket_start` (must equal running `bucket_cursor`).
    - `+0x0a` (`u16`): `bucket_count` (must fit in `num_buckets - bucket_cursor`).
  - **Field descriptor table (`fields_off`, `num_fields = fields_len / 4`, entries × 4 B):**
    - `+0x00` (`u8`): `type_byte` — must be `< 0x40` AND `(type_byte & 0x0f) < 9`.
    - `+0x01` (`u8`): must be `< 0x40`.
    - `+0x02` (`u16`): must be `< 0x40`.
  - **Bucket descriptor table (`buckets_off`, `num_buckets = buckets_len / 4`, entries × 4 B):**
    - `+0x00` (`u16`): `flags_and_count` — `(w & 0xfc) <= 0x20`; `val_count = (w >> 2) & 0x3f`.
    - `+0x02` (`u16`): `val_start` — must equal running `value_cursor`, and `val_count <= value_count - value_cursor`.
- **Validation order (any failure returns `STATUS_INVALID_PARAMETER = 0xC000000D`):**
  1. `0x50 <= size <= 0x1000` and `total_size == size`.
  2. `magic == 0x1a66`, `value_count <= 0xaa`, `reserved == 0`, `guid == *expected_guid`.
  3. Contiguous section chaining from `0x38 + 24 * value_count` through `size`.
  4. `groups_len % 12 == 0`, `fields_len % 4 == 0`, `buckets_len % 4 == 0`, `utf16_len % 2 == 0`, and all of `groups_off`, `fields_off`, `buckets_off`, `utf16_off` are 4-byte aligned (`& 3 == 0`).
  5. Walk groups `0..num_groups`:
     - Update `computed_mask |= 1u64 << (group.group_id % 63)` (implemented via magic `0x4104105`, Python-verified exact).
     - Validate `field_start == field_cursor`, `field_count <= num_fields - field_cursor`, advance `field_cursor += field_count`, and validate all `field_count` field descriptors.
     - Validate `bucket_start == bucket_cursor`, `bucket_count <= num_buckets - bucket_cursor`, advance `bucket_cursor += bucket_count`.
     - For each bucket in the group: validate `(flags_and_count & 0xfc) <= 0x20`, `val_start == value_cursor`, `val_count <= value_count - value_cursor`, advance `value_cursor += val_count`.
       - For each value in the bucket: check `field_idx < num_fields`, `field_idx < group.field_count`, and `field_idx <= group.max_field_idx`.
       - Look up `kind = fields[group.field_start + field_idx].type_byte & 0x0f`:
         - If `kind == 3` (ASCIIZ/UTF-8 string): require `val.+0x08 == utf8_consumed`, `val.+0x10 == 0`; scan forward from `utf8_ptr` up to `utf8_end - 1` stopping at the first `0x00` byte, advance `p += 1`, require `p <= utf8_end`, add `(p - utf8_ptr)` to `utf8_consumed`, set `utf8_ptr = p`.
         - If `kind == 4` (UTF-16LE string): require `val.+0x08 == utf16_consumed_chars`, `val.+0x10 == 0`; scan forward by 2-byte `u16` steps from `utf16_ptr` up to `utf16_end - 2` stopping at `0x0000`, advance `p += 2`, require `p <= utf16_end`, add `(p - utf16_ptr) / 2` to `utf16_consumed_chars`, set `utf16_ptr = p`.
         - Any other `kind` (`0..2`, `5..8`): no pool consumption or offset check on `val.+0x08`/`val.+0x10`.
  6. Require exact exhaustion of **all 6** accumulators:
     - `computed_mask == header.group_hash_mask`
     - `value_cursor == header.value_count`
     - `field_cursor == num_fields`
     - `bucket_cursor == num_buckets`
     - `utf16_consumed_chars == utf16_len / 2`
     - `utf8_consumed == utf8_len`
  7. Return `STATUS_SUCCESS` (`0`).
- **Edge cases / quirks:**
  - Because `size >= 0x50` (`80`), header `0x38` (`56`), and exact exhaustion requires any non-value bytes in `utf8_pool`/`utf16_pool` to be consumed by string values, a valid packet **must contain at least 1 value item** (`0x38 + 0x18 = 0x50`).
  - Wait: if a string pool has `0` remaining bytes when a `kind == 3` or `kind == 4` value is encountered, `utf8_ptr` still reads 1 byte (`[rcx]`) before checking `rcx > rdx`! (Safe only when `utf8_len` / `utf16_len` matches or caller allocates slack, so malformed packets with truncated string pools fail at `p <= end`.)
  - For `kind == 3`/`kind == 4` with no NUL terminator inside the pool, the scan stops at `end - 1` / `end - 2`, advances by 1 / 2 to `end`, and **accepts** the unterminated span as long as `p <= end`!

---

### `NT-BATCH79-0013` — `sub_1406008f8` (`0x6008f8`, `.text`, 1,211 B `.pdata`) — DEFLATE Code-Length RLE Bitstream Encoder (`send_tree`)
- **Evidence class:** `decompiler-derived` (`official` RFC 1951 Section 3.2.7 deflate block header encoding; 0 calls, 0 globals).
- **Signature:** `fn(state: *mut DeflateState, tree: *const CtData, max_code: i32)` (`argc = 3`: `rcx`, `rdx`, `r8d`).
- **Referenced layouts:**
  - `CtData` (4 bytes): `+0x00` `code: u16`, `+0x02` `len: u16`.
  - `DeflateState`:
    - `+0x0010`: `pending_buf: *mut u8`
    - `+0x0028`: `pending: u32`
    - `+0x0af4`: `bl_tree: [CtData; 19]` (`bl_tree[16]` at `+0x0b34`, `bl_tree[17]` at `+0x0b38`, `bl_tree[18]` at `+0x0b3c`)
    - `+0x175c`: `bi_buf: u16`
    - `+0x1760`: `bi_valid: u32` (0..16)
- **Bit-emission primitive `send_bits(val: u16, length: u32)`:**
  - If `bi_valid > 16 - length`:
    - `bi_buf |= val << bi_valid` (16-bit)
    - Write `bi_buf` little-endian (2 bytes) to `pending_buf[pending..pending+2]`, `pending += 2`.
    - `bi_buf = val >> (16 - bi_valid)`.
    - `bi_valid = bi_valid + length - 16`.
  - Else:
    - `bi_buf |= val << bi_valid` (16-bit)
    - `bi_valid += length`.
- **Behavior:**
  1. If `max_code < 0`, return immediately.
  2. Initialize `prevlen = 0xFFFFFFFFu32`, `nextlen = tree[0].len as u32`, `count = 0`, `max_count = if nextlen == 0 { 138 } else { 7 }`, `min_count = if nextlen == 0 { 3 } else { 4 }`.
  3. For `n` in `0..=(max_code as usize)`:
     - `curlen = nextlen`; `nextlen = tree[n + 1].len as u32` (caller must place a sentinel entry at `tree[max_code + 1]`, e.g. `0xFFFF`).
     - `count += 1`.
     - If `count < max_count && curlen == nextlen`: continue.
     - Else if `count < min_count`: emit `bl_tree[curlen]` exactly `count` times via `send_bits`.
     - Else if `curlen != 0`:
       - If `curlen != prevlen`: emit `bl_tree[curlen]` once and decrement `count -= 1`.
       - Emit `bl_tree[16]`, then `send_bits((count - 3) as u16, 2)`.
     - Else if `count <= 10`:
       - Emit `bl_tree[17]`, then `send_bits((count - 3) as u16, 3)`.
     - Else (`11 <= count <= 138`):
       - Emit `bl_tree[18]`, then `send_bits((count - 11) as u16, 7)`.
     - Reset `count = 0`, `prevlen = curlen`.
     - Update thresholds: if `nextlen == 0` -> `(138, 3)`; else if `curlen == nextlen` -> `(6, 3)`; else -> `(7, 4)`.
- **Python-verified test vectors** (using identity 5-bit table `bl_tree[i] = { code: i, len: 5 }`, starting `bi_buf = 0, bi_valid = 0`):

| Case | `lens` (with sentinel `0xFFFF`) | `max_code` | Emitted bytes | Final `bi_buf` | Final `bi_valid` |
|---|---|---|---|---|---|
| `single_zero` | `[0, 0xffff]` | `0` | `[]` | `0x0000` | `5` |
| `three_zeros` | `[0, 0, 0, 0xffff]` | `2` | `[]` | `0x0011` | `8` |
| `eleven_zeros` | `[0]*11 + [0xffff]` | `10` | `[]` | `0x0012` | `12` |
| `repeat_nz_5` | `[3]*5 + [0xffff]` | `4` | `[]` | `0x0603` | `12` |
| `repeat_nz_8` | `[3]*8 + [0xffff]` | `7` | `[0x03, 0x3e]` | `0x0000` | `1` |
| `mixed` | `[0]*4 + [5]*7 + [0]*12 + [0xffff]` | `22` | `[0x31, 0x05]` | `0x032e` | `16` |

---

### `NT-BATCH79-0014` — `sub_140600dbc` (`0x600dbc`, `.text`, 634 B `.pdata`) — SIMD-Accelerated Adler-32 Checksum
- **Evidence class:** `decompiler-derived` (`official` RFC 1950 Section 9 Adler-32 definition; `target-binary-fact` for `.rdata` SIMD weight tables `0x10400`, `0x42e00`, `0x42e20`, `0x42e30`).
- **Signature:** `fn(adler: u32, buf: *const u8, len: usize) -> u32` (`argc = 3`: `ecx`, `rdx`, `r8`).
- **Behavior:**
  1. Split `s1 = adler & 0xFFFF`, `s2 = adler >> 16`, `MOD = 65521` (`0xFFF1`).
  2. Split `blocks = len >> 5` (32-byte blocks) and `rem = len & 31`.
  3. While `blocks > 0`:
     - Take `k = min(blocks, 173)` (`0xAD`; max `173 * 32 = 5536` bytes per reduction chunk — proven never to overflow `u32` `s2` since max intermediate `s2 = 4,271,543,760 < 2^32`).
     - Accumulate exact Adler-32 recurrence over those `k * 32` bytes using integer SIMD (`psadbw` against `0x10400`, `pmaddubsw` against `0x42e30`/`0x42e20`, `pmaddwd` against `0x42e00`, `pslld 5`, horizontal `pshufd`/`paddd`).
     - Reduce both `s1 %= 65521` and `s2 %= 65521` (implemented via unsigned magic multiply `0x80078071`, `hi >> 15`, subtract `q * 65521`).
     - Subtract `k` from `blocks`.
  4. If `rem > 0`:
     - Process 16 bytes (unrolled when `rem >= 16`), then remaining `rem` bytes: `s1 += byte; s2 += s1`.
     - Reduce `s2 %= 65521` via magic `0x80078071`.
     - Reduce `s1 = if s1 >= 65521 { s1 - 65521 } else { s1 }` (safe because `65520 + 31 * 255 = 73425 < 2 * 65521`).
  5. Return `(s2 << 16) | s1`.
- **Edge cases / quirks:**
  - **Unreduced zero-length quirk:** When `len == 0`, both the chunk loop and tail loop are skipped, so an unreduced input `adler` is returned **unchanged** (e.g. `adler = 0xfff1fff1, len = 0` returns `0xfff1fff1`, **not** `0x00000000`).
  - When `len > 0` and `len % 32 == 0`, the chunk loop already reduces both `s1` and `s2` modulo `65521`.
  - Pure integer SSE2/SSSE3; zero floating-point operations.
- **Python-verified test vectors (compared against `zlib.adler32`):**

| `adler` | `len` / data | `batch79` result | `zlib.adler32` | Notes |
|---|---|---|---|---|
| `0x00000001` | `0` (`""`) | `0x00000001` | `0x00000001` | Exact match |
| `0x00000000` | `0` (`""`) | `0x00000000` | `0x00000000` | Exact match |
| `0xfff1fff1` | `0` (`""`) | `0xfff1fff1` | `0x00000000` | **Quirk: unreduced passthrough** |
| `0x00000001` | `9` (`"Wikipedia"`) | `0x11e60398` | `0x11e60398` | Exact match |
| `0x00000001` | `32` (`0..31`) | `0x157001f1` | `0x157001f1` | Exact 1 SIMD block |
| `0x00000001` | `33` (`0..31, 0`) | `0x17810211` | `0x17810211` | 1 SIMD block + 1 tail byte |
| `0x00000001` | `5536` (`0xff * 5536`) | `0xafd08b9c` | `0xafd08b9c` | Max 173-block chunk |
| `0x00000001` | `5552` (`0xff * 5552`) | `0xf18f9b8c` | `0xf18f9b8c` | 173 blocks + 16 tail bytes |
| `0x00000001` | `6000` (`0xff * 6000`) | `0xa49759ea` | `0xa49759ea` | Multi-chunk + tail |
| `0x12345678` | `1000` (`(i*37+13)&0xff`) | `0xb94e48ba` | `0xb94e48ba` | Unreduced high/low seed + tail |

---

### `NT-BATCH79-0015` — `sub_140a9af84` (`0xa9af84`, `PAGE`, 408 B `.pdata`) — Security-Context Attribute Descriptor Array Builder
- **Evidence class:** `decompiler-derived` (`target-binary-fact` for `.rdata` constants `0x1c4f8`, `0x1c500`).
- **Signature:** `fn(out_desc: *mut AttrDesc, arg: *const u8) -> u32` (`argc = 2`: `rcx`, `rdx`).
- **Output entry layout (`AttrDesc`, 16 bytes):** `+0x00` `ptr: u64`, `+0x08` `len: u32`, `+0x0c` `reserved: u32` (written as `0` via `u64` store of `4`/`8`, or explicit `0u32` for dynamic SID/optional entries).
- **Behavior:** Let `subj = *(const *const u8)(arg + 0x08)`:
  1. Write fixed leading slots `0..5`:
     - `[0]` (`+0x00`): `{ ptr: arg, len: 4, reserved: 0 }`
     - `[1]` (`+0x10`): `{ ptr: subj + 0x00, len: 4, reserved: 0 }`
     - `[2]` (`+0x20`): `{ ptr: subj + 0x04, len: 4, reserved: 0 }`
     - `[3]` (`+0x30`): `{ ptr: subj + 0x08, len: 4, reserved: 0 }`
     - `[4]` (`+0x40`): `{ ptr: subj + 0x0c, len: 4, reserved: 0 }`
     - `[5]` (`+0x50`): `{ ptr: sid1, len: RtlLengthSid(sid1), reserved: 0 }` where `sid1 = *(subj + 0x18)`.
  2. Inspect `sid2 = *(subj + 0x28)`:
     - **If `sid2 != NULL`:**
       - `[6]` (`+0x60`): `{ ptr: &0x1c4f8 /* 1u32 */, len: 4, reserved: 0 }`
       - `[7]` (`+0x70`): `{ ptr: sid2, len: RtlLengthSid(sid2), reserved: 0 }`
       - `next = 8`, `count = 13`.
     - **If `sid2 == NULL`:**
       - `[6]` (`+0x60`): `{ ptr: &0x1c500 /* 0u32 */, len: 4, reserved: 0 }`
       - `next = 7`, `count = 12`.
  3. Write trailing 5 fixed slots starting at `next` (`8..12` if `sid2 != NULL`, else `7..11`):
     - `[next + 0]`: `{ ptr: subj + 0x10, len: 4, reserved: 0 }`
     - `[next + 1]`: `{ ptr: subj + 0x30, len: 4, reserved: 0 }`
     - `[next + 2]`: `{ ptr: subj + 0x34, len: 4, reserved: 0 }`
     - `[next + 3]`: `{ ptr: arg + 0x10, len: 8, reserved: 0 }`
     - `[next + 4]`: `{ ptr: subj + 0x40, len: 4, reserved: 0 }`
  4. If `*(u32*)(subj + 0x40) > 0`:
     - Write `[count] = { ptr: *(u64*)(arg + 0x18), len: *(u32*)(arg + 0x20), reserved: 0 }`.
     - Increment `count += 1`.
  5. Return `count` (`12`, `13`, or `14`).
- **Edge cases / quirks:** Caller must allocate at least `14 * 16 = 224` bytes for `out_desc` when both `sid2 != NULL` and `*(u32*)(subj + 0x40) > 0`.

---

### `NT-BATCH79-0016` — `sub_140988794` (`0x988794`, `PAGE`, 392 B `.pdata`) — 32-Byte Keyed Polynomial Hash Table Lookup
- **Evidence class:** `decompiler-derived`.
- **Signature:** `fn(table: *const HashTable, key: *const [u8; 32], out_hash: *mut u64) -> *mut HashNode` (`argc = 3`: `rcx`, `rdx`, `r8`).
- **Referenced layouts:**
  - `HashTable`: `+0x34` `meta: u32` (`shift = meta & 0x1f`, `num_buckets = meta >> 5`), `+0x38` `buckets: *const *mut HashNode`.
  - `HashNode`: `+0x00` `next: *mut HashNode` (low bit `1` marks end-of-bucket sentinel), `+0x08` `hash: u64`, `+0x10` `key: [u8; 32]`.
- **Behavior:**
  1. Compute 64-bit wrapping polynomial hash over the 32 bytes of `key`:
     - Initialize `h = 0x4cb2fu64`.
     - For each byte `b` in `key[0..32]`: `h = h.wrapping_mul(0x25).wrapping_add(b as u64)`.
  2. Write `*out_hash = h` (unconditionally, even if the table is empty or lookup misses).
  3. Compute `mask = u64::MAX << (table->meta & 0x1f)` and `masked = h & mask`.
  4. If `num_buckets = (table->meta >> 5) == 0`, return `NULL`.
  5. Compute bucket hash over the 8 little-endian bytes of `masked`:
     - Initialize `bh = 0xb15dcbu64`.
     - For each byte `b` in `masked.to_le_bytes()`: `bh = bh.wrapping_mul(0x25).wrapping_add(b as u64)`.
     - Bucket index: `bucket = ((bh as u32) & (num_buckets - 1)) as usize` (power-of-two `num_buckets` assumed).
  6. Walk `node = table->buckets[bucket]`:
     - Stop and return `NULL` if `(node as usize) & 1 != 0`.
     - If `(node->hash & mask) == masked` and `memcmp(&node->key, key, 32) == 0`: return `node`.
     - Else advance `node = node->next` and continue.
- **Edge cases / quirks:**
  - `*out_hash` is always written even when `num_buckets == 0` or the key is absent.
  - Bucket chain terminator is an odd pointer (`ptr | 1`), never `NULL`; `node == NULL` would dereference `NULL + 8`.
- **Python-verified test vectors:**

| Key (32 B) | `meta` (`(num_buckets<<5)\|shift`) | `raw_hash` | `masked_hash` | `bucket` |
|---|---|---|---|---|
| `0x00 * 32` | `(16 << 5) \| 0` | `0x4f6d51a30cd20faf` | `0x4f6d51a30cd20faf` | `11` |
| `0..31` | `(64 << 5) \| 4` | `0x6764301c1bad629f` | `0x6764301c1bad6290` | `0` |
| `0xff * 32` | `(32 << 5) \| 8` | `0xa7ff0eb3cda445cf` | `0xa7ff0eb3cda44500` | `16` |

---

### `NT-BATCH79-0017` — `sub_14053b1c0` (`0x53b1c0`, `.text`, 388 B `.pdata`) — Constant-Time Multi-Precision Montgomery Reduction
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(ctx: *const MonCtx, t: *mut u64, out: *mut u64)` (`argc = 3`: `rcx`, `rdx`, `r8`).
- **Referenced `MonCtx` layout (all little-endian `u64` limbs):**
  - `+0x04` (`u32`): `groups_minus_1` — number of 3-limb (192-bit) groups minus 1. Total modulus limb count is `N = 3 * (groups_minus_1 + 1)`.
  - `+0x18` (`u64`): `n0 = -m^(-1) mod 2^64` (Montgomery inverse constant).
  - `+0x80`: `m: [u64; N]` (odd modulus in little-endian limb order).
- **Behavior:** Given `2*N`-limb input `t` (mutated **in place** as scratch) with `0 <= t < m * R` (`R = 2^(64*N)`), computes `out = t * R^(-1) mod m`:
  1. Initialize `carry_top = 0u64`.
  2. For `i` in `0..N`:
     - `u = t[i].wrapping_mul(n0)`.
     - Inner multiply-accumulate across `N` limbs (`N / 3` unrolled triples): `c = 0`; for `j` in `0..N`, `(lo, hi) = (m[j] as u128) * (u as u128) + (t[i + j] as u128) + (c as u128)`; `t[i + j] = lo`; `c = hi`.
     - Propagate carry into `t[i + N]`: `(sum, c1) = t[i + N] + c + carry_top`; `t[i + N] = sum`; `carry_top = c1`.
  3. Branchless conditional subtraction of `m` from `t[N..2*N]`:
     - Compute `diff[j] = t[N + j] - m[j] - borrow` for `j` in `0..N` (writing into `out[j]`).
     - Compute `mask = if carry_top < borrow { u64::MAX } else { 0u64 }`.
     - For `j` in `0..N`: `out[j] = out[j] ^ ((t[N + j] ^ out[j]) & mask)` (selects `t[N + j]` if subtraction borrowed, else `diff[j]`, with zero data-dependent branches).
- **Edge cases / quirks:**
  - `t` is destroyed in place (its lower `N` limbs become zero and upper `N` limbs hold the unsubtracted residue).
  - Modulus width `N` must be a positive multiple of 3 limbs (`192, 384, 576, ...` bits).
- **Python-verified test vectors (NIST P-192 `N=3` and P-384 `N=6`):**
  - P-192 (`m = 0xfffffffffffffffffffffffffffffffeffffffffffffffff`, `groups_minus_1 = 0`):
    - `x = 0` -> `0x0`
    - `x = 1` -> `0xffffffffffffffff0000000000000000`
    - `x = m` -> `0x0`
    - `x = m + 5` -> `0x4fffffffffffffffb0000000000000000`
    - `x = (1 << 380) + 0xdeadbeef` -> `0x10000000deadbeeeffffffff215241110000000000000000`
  - P-384 (`m = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff`, `groups_minus_1 = 1`):
    - `x = 0` -> `0x0`
    - `x = 1` -> `0x14000000140000000c00000002fffffffcfffffffafffffffbfffffffdffffffebffffffd8ffffffe100000006`
    - `x = m` -> `0x0`
    - `x = (m << 1) - 1` -> `0xffffffebffffffebfffffff3fffffffd0000000300000005000000040000000100000013000000270000001ffffffff9`

---

### `NT-BATCH79-0018` — `sub_1408379e4` (`0x8379e4`, `PAGE`, 382 B `.pdata`) — Sorted Ascending Key-Merge & Bitfield Sync
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(table: *const MergeTable, incoming: *const IncomingList, state_arr: *mut u32)` (`argc = 3`: `rcx`, `rdx`, `r8`).
- **Referenced layouts:**
  - `MergeTable`: `+0x00` `count_raw: u32` (`entry_count = count_raw & 0xFFFF`), `+0x08` `entries_offset: u64` (byte offset relative to `table`).
  - `TableEntry` (16 bytes at `table + entries_offset`): `+0x00` `key: u32`, `+0x0c` `meta: u32`.
  - `IncomingList` (nullable): `+0x00` `in_count: u32`, `+0x04` `records: [IncomingRec; in_count]`.
  - `IncomingRec` (16 bytes): `+0x00` `key: u32`, `+0x04` `flags_in: u32`.
- **Behavior (merges two arrays sorted by **ascending** `u32` `key`):**
  1. `i = 0`, `j = 0`.
  2. If `incoming != NULL`: while `i < incoming.in_count && j < entry_count`:
     - If `incoming[i].key > entries[j].key` (table entry unmatched):
       - `state_arr[j] &= 0xFFFFFF81` (clears bits `1..6`; **preserves bit `0` and bits `7..31`**).
       - `entries[j].meta = (entries[j].meta & 0xFF7FFF80) | 0x007FFF80` (clears bits `0..6` and bit `23`; sets bits `7..22` to `0xFFFF`).
       - `j += 1`.
     - Else if `incoming[i].key < entries[j].key` (incoming record skipped):
       - `i += 1`.
     - Else (`incoming[i].key == entries[j].key`): let `f = incoming[i].flags_in`:
       - `state_arr[j]`: set bit `0 = 1`; replace bits `1..7` with `(f & 0x7F) << 1`; preserve bits `8..31`.
       - `entries[j].meta`: set bit `0 = 1`; replace bits `1..2` with `(f >> 3) & 0x06` (`f` bits `4..5`); replace bits `3..6` with `(f << 3) & 0x78` (`f` bits `0..3`); replace bits `7..22` with `(j << 7) & 0x7FFF80`; replace bit `23` with `(f << 17) & 0x800000` (`f` bit `6`); preserve bits `24..31`.
       - `i += 1; j += 1`.
  3. Trailing cleanup (also executed immediately when `incoming == NULL`): while `j < entry_count`:
     - `state_arr[j] &= 0xFFFFFF81`.
     - `entries[j].meta = (entries[j].meta & 0xFF7FFF80) | 0x007FFF80`.
     - `j += 1`.
- **Edge cases / quirks:**
  - Unmatched path clears `state_arr[j]` bits `1..6` (`& ~0x7E`) while leaving bit `0` and bit `7` intact — unlike the matched path which overwrites bits `0..7`.
- **Python-verified test vectors:**
  - Ascending match (`entries = [(10, 0xaa000000), (20, 0xbb000000), (30, 0xcc000000), (40, 0xdd000000)]`, `state = [0x17e, 0x101, 0x1ff, 0x100]`, `incoming = [(5, 0x7f), (20, 0x55), (25, 0x00), (30, 0x4f)]`):
    - `[0]` unmatched: `meta = 0xaa7fff80`, `state = 0x00000100`.
    - `[1]` matched (`j=1, f=0x55`): `meta = 0xbb8000ab`, `state = 0x000001ab`.
    - `[2]` matched (`j=2, f=0x4f`): `meta = 0xcc800179`, `state = 0x0000019f`.
    - `[3]` unmatched: `meta = 0xdd7fff80`, `state = 0x00000100`.
  - `incoming = NULL` (`entries = [(10, 0xaa80007f), (20, 0xbb000000)]`, `state = [0x1ff, 0x101]`):
    - `[0]`: `meta = 0xaa7fff80`, `state = 0x00000181`.
    - `[1]`: `meta = 0xbb7fff80`, `state = 0x00000101`.

---

### `NT-BATCH79-0019` — `sub_140662ec0` (`0x662ec0`, `.text`, 375 B `.pdata`) — Relocation-Aware Multi-Section Record Copier
- **Evidence class:** `decompiler-derived`.
- **Signature:** `fn(ctx: *const CopyCtx)` (`argc = 1`: `rcx`).
- **Referenced `CopyCtx` layout:**
  - `+0x08`: `src: *const u8`
  - `+0x10`: `include_optional: u8`
  - `+0x20`: `dst: *mut u8`
- **Address translation:** Both `src` and `dst` store a `u16` base adjustment at offset `+0x12`. For every section offset field `off_field` (`u32`), the resolved pointer is `base + (off_field as u64 - *(u16*)(base + 0x12) as u64)`.
- **Behavior:** Invoke `RtlCopyMemory(dst_ptr, src_ptr, byte_len)` (`0x6c3640`) for 8 sections in exact order:

| Order | Offset field (`u32`) | Size / Count field | Byte length | Condition |
|---|---|---|---|---|
| 1 | `+0x24` | `src + 0x28` (`u32`) | `src.+0x28` | Always |
| 2 | `+0x18` | `src + 0x1c` (`u32`) | `src.+0x1c` | Only if `ctx.+0x10 != 0 && src.+0x1c != 0` |
| 3 | `+0x2c` | `src + 0x30` (`u16`) | `src.+0x30 * 20` | Always |
| 4 | `+0x38` | `src + 0x3c` (`u16`) | `src.+0x3c * 20` | Always |
| 5 | `+0x44` | `src + 0x48` (`u16`) | `src.+0x48 * 20` | Always |
| 6 | `+0x5c` | `src + 0x60` (`u16`) | `src.+0x60 * 20` | Always *(before `+0x50/+0x54`!)* |
| 7 | `+0x50` | `src + 0x54` (`u16`) | `src.+0x54 * 12` | Always |
| 8 | `+0x68` | `src + 0x6c` (`u32`) | `src.+0x6c` | Always |

- **Edge cases / quirks:**
  - Section `+0x5c/+0x60` is copied **before** `+0x50/+0x54`, and uses 20-byte elements while `+0x50/+0x54` uses 12-byte elements.
  - All lengths/counts are read exclusively from `src`.

---

### `NT-BATCH79-0020` — `sub_1409e5470` (`0x9e5470`, `PAGE`, 371 B `.pdata`) — Ensure Null-Terminated Wide String
- **Evidence class:** `decompiler-derived` (`official` `UNICODE_STRING` layout & `POOL_FLAG_PAGED` contract).
- **Signature:** `fn(out_buf: *mut *mut u16, out_bytes: *mut u32, src: *const UNICODE_STRING) -> NTSTATUS` (`argc = 3`: `rcx`, `rdx`, `r8`).
- **Validation order & behavior:**
  1. If `out_buf == NULL` or `src == NULL`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. If `src->MaximumLength < 2` or `src->Buffer == NULL`:
     - Set `*out_buf = NULL`; if `out_bytes != NULL`, set `*out_bytes = 0`.
     - Return `STATUS_SUCCESS` (`0`).
  3. If `src->Length > src->MaximumLength`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  4. **If `src->Length == 0`:**
     - If `src->Buffer[0] == 0`: reuse in place (`*out_buf = src->Buffer`; if `out_bytes != NULL`, set `*out_bytes = src->MaximumLength`; return `STATUS_SUCCESS`).
     - Else: allocate 2 bytes via `ExAllocatePool2(0x100, 2, 0x75737050)` (`'Pspu'`). If NULL, return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`). Store `0u16` at `ptr[0]`, set `*out_buf = ptr`, if `out_bytes != NULL` set `*out_bytes = 2`, return `STATUS_SUCCESS`.
  5. **If `src->Length > 0`:**
     - Check in-place reuse (if any condition holds, set `*out_buf = src->Buffer`, if `out_bytes != NULL` set `*out_bytes = src->MaximumLength`, return `STATUS_SUCCESS`):
       - `src->Buffer[0] == 0`; OR
       - `src->Length == src->MaximumLength` and `src->Buffer[(src->Length / 2) - 1] == 0`; OR
       - `src->Length <= src->MaximumLength - 2` and (`src->Buffer[(src->Length / 2) - 1] == 0` OR `src->Buffer[src->Length / 2] == 0`).
     - Otherwise allocate `alloc_len = (src->Length as usize) + 2` via `ExAllocatePool2(0x100, alloc_len, 0x75737050)` (`'Pspu'`).
     - If NULL, return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`).
     - Call `RtlCopyMemory(ptr, src->Buffer, src->Length)` (`0x6c3640`).
     - Write `ptr[src->Length / 2] = 0u16`.
     - Set `*out_buf = ptr`; if `out_bytes != NULL`, set `*out_bytes = alloc_len as u32`.
     - Return `STATUS_SUCCESS` (`0`).
- **Edge cases / quirks:**
  - When reusing `src->Buffer` in place, `*out_bytes` receives `src->MaximumLength` (not `src->Length + 2`).
  - Assumes even `src->Length`: if `src->Length == 1` and `src->Buffer[0] != 0`, the `(Length >> 1) - 1` index underflows to `-1` (`-2` bytes before `src->Buffer`).
  - A buffer whose first `u16` is `0x0000` is always treated as already null-terminated and reused in place even if `src->Length > 0`.
