# NT-BATCH74-0001 — Clean-Room Behavioral Specifications (Secondary Interrupt Init, Secure Boot Platform Manifest Query, Hardware Counter Config, Hard-Link Audit Check, Auto-Expand PushLock Alloc, Range List First/Last Init, WorkItem Alloc, Wildcard Name Check, Hash Table Next Entry, Tunnel Cache Init, Processor Affinity Add & Index Lookup, Correlation Vector Extend)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH74-0001` (items `NT-BATCH74-0001`..`NT-BATCH74-0015`, plus 1 co-specced pure leaf helper `0x7a0930` [`30 B .pdata / 29 B manifest`]) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `pn_fast755_manifest.tsv` (764 entries) + full-text audit of all prior `analysis/specs/*.md` (e.g. skips `0x39cf00` `RtlInitializeSidEx`, already specced in `NT-BATCH66-0001.md`) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes, `POOL_FLAG_*`, `SECURITY_DESCRIPTOR_CONTROL`, and `NTSTATUS` contracts; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch74`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 15 main targets and the 1 co-specced helper (`0x7a0930`) have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `size = 0xfe60`, 830 non-zero `sym=3` entries / 416 non-zero-type `sym=3` sites).
> - **All 15 main targets + 1 helper** have **zero SEH / exception / termination handlers** (`flags = [0]`), **zero cold out-of-line chunks**, and **zero export aliases** (1 export each for the 15 main targets; 0 exports for helper `0x7a0930`).
> - **All 15 main targets + 1 helper are `safe=1` (`reason = ok`).**
> - **Zero targets acquire any spinlock, mutex, or pushlock; zero targets emit `lock`-prefixed instructions, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` absolute reads, control-register reads/writes, indirect calls, or cache-flush intrinsics (`clwb`/`clflushopt`/`clflush`).**
> - **Exclusions for non-pure candidates in the same size band:** skipped `IoLoadCrashDumpDriver` (`0x592500`, delegates to `MmLoadSystemImage`), `FsRtlCheckLockForOplockRequest` (`0x4a54d0`), `KeRegisterNmiCallback` (`0x5b1430`), and `ExInterlockedExtendZone` (`0x6574d0`, all acquire spinlocks), `RtlQueryElevationFlags` (`0xa64cd0`) and `KeGetXSaveFeatureFlags` (`0x5e5820`, both read `KUSER_SHARED_DATA`), and `MmGetVirtualForPhysical` (`0x6726f0`, hardcodes PFN database virtual base `0xFFFFFA8000000008`).
> - **0 `GT4` (`argc > 4`) functions** in this batch (largest `argc` is `3`: `0x701800`, `0xa828b0`, `0x746710`, and helper `0x7a0930`).
> - **Why 0 `safe=0` rescues in this batch:** After excluding `pn_fast755_manifest.tsv` and prior specs (`0x39cf00` `RtlInitializeSidEx` is already specced as `NT-BATCH66-0014`), all remaining zero-SEH `safe=0` exports in the target prefixes (`Rtl*`/`FsRtl*`/`Se*`/`SymCrypt*`/`Ke*`/`Ex*`/`Io*`/`Mm*`) are genuinely `raw_priv`, `special_abi`, `context_capture`, `stack_args>8`, `mid_target`, or `size<5`.

---

## 1. Summary Matrix

### 1.1 Main 15-Function Roster (**1,273 B `.pdata` / 1,250 B manifest native** — 15 `safe=1`, **0 `safe=0` rescues**, 0 SEH, 0 locks, 0 `gs:`, **0 `GT4`**)

| Spec ID | RVA | Export Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast755`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH74-0001` | `0x745fb0` | `KeInitializeSecondaryInterruptServices` | `PAGE` / 1 ch | **194 B** | 193 B | 0 | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`), `0x413860*` (`KeInitializeEvent`), `0x45c010*` (`KeInitializeDpc`); fn ptr `0x5bd130`; globals `0xf10688`, `0xf10690`, `0xf106a0`, `0xf106a8`, `0xf106c0`, `0xf10700`, `0xf10708` |
| `NT-BATCH74-0002` | `0x7a03f0` | `SeQuerySecureBootPlatformManifest` | `PAGE` / 1 ch | **106 B** | 105 B | 2 | `1` (`ok`) | `{0}` | `0x500010*` (`bsearch_s`), helper `0x7a0930`; global `0xf04c40` |
| `NT-BATCH74-0003` | `0x7467d0` | `KeSetHardwareCounterConfiguration` | `PAGE` / 1 ch | **82 B** | 79 B | 2 | `1` (`ok`) | `{0}` | 0 calls; globals `0xe668f0`, `0xf104e0` |
| `NT-BATCH74-0004` | `0x79e000` | `SeAuditingHardLinkEvents` | `PAGE` / 1 ch | **81 B** | 78 B | 2 | `1` (`ok`) | `{0}` | 0 calls; globals `0xf04944`, `0xf04945` |
| `NT-BATCH74-0005` | `0x655bf0` | `ExAllocateAutoExpandPushLock` | `.text` / 1 ch | **77 B** | 76 B | 1 | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`) |
| `NT-BATCH74-0006` | `0x701800` | `RtlGetLastRange` | `PAGE` / 1 ch | **76 B** | 75 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH74-0007` | `0xa828b0` | `RtlGetFirstRange` | `PAGE` / 1 ch | **75 B** | 74 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH74-0008` | `0x422bd0` | `IoAllocateWorkItem` | `.text` / 1 ch | **75 B** | 74 B | 1 | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`); fn ptr `0x32a7a0` |
| `NT-BATCH74-0009` | `0x42ee50` | `FsRtlDoesNameContainWildCards` | `.text` / 1 ch | **75 B** | 73 B | 1 | `1` (`ok`) | `{0}` | 0 calls; `.rdata`/table `0x13f00` (64 B) |
| `NT-BATCH74-0010` | `0x447990` | `RtlGetNextEntryHashTable` | `.text` / 1 ch | **73 B** | 71 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH74-0011` | `0xa98220` | `FsRtlInitializeTunnelCache` | `PAGE` / 1 ch | **72 B** | 71 B | 1 | `1` (`ok`) | `{0}` | `0x413860*` (`KeInitializeEvent`) |
| `NT-BATCH74-0012` | `0x2722f0` | `KeAddProcessorAffinityEx` | `.text` / 1 ch | **72 B** | 71 B | 2 | `1` (`ok`) | `{0}` | 0 calls; global `0xf22ad0` |
| `NT-BATCH74-0013` | `0x746710` | `KeQueryHardwareCounterConfiguration` | `PAGE` / 1 ch | **72 B** | 70 B | 3 | `1` (`ok`) | `{0}` | 0 calls; globals `0xe668f0`, `0xf104e0` |
| `NT-BATCH74-0014` | `0x3468a0` | `KeGetProcessorIndexFromNumber` | `.text` / 1 ch | **72 B** | 70 B | 1 | `1` (`ok`) | `{0}` | 0 calls; globals `0xfc5018`, `0xf22ad8` |
| `NT-BATCH74-0015` | `0x7905c0` | `RtlExtendCorrelationVector` | `PAGE` / 1 ch | **71 B** | 70 B | 1 | `1` (`ok`) | `{0}` | `0x5eaffc*` (`sub_1405eaffc`), `0xabd8c8*` (`sub_140abd8c8`) |

### 1.2 Co-Specced Pure Leaf Helpers (**30 B `.pdata` / 29 B manifest native**)

| Helper ID | RVA | Manifest Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Callees (`*` = in `pn_fast755`) / Used By |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH74-H1` | `0x7a0930` | `sub_1407a0930` | `PAGE` / 1 ch | **30 B** | 29 B | 3 | `1` (`ok`) | `{0}` | `0x6c3910*` (`memcmp`); used by `NT-BATCH74-0002` |

*Combined batch74 footprint (15 main functions + 1 co-specced helper): **1,303 B `.pdata` / 1,279 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch
- **None (0 `GT4` functions).** All 15 main targets and helper `0x7a0930` take 0 to 3 arguments.

---

## 2. Shared Callees, Global RVAs & Verified NTSTATUS Map

### 2.1 External / Internal Callees (7 already in `pn_fast755` + 1 co-specced helper)

| RVA | In `pn_fast755` | Signature / Contract | Used By |
|---|---|---|---|
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags: u64, size: usize, tag: u32) -> *mut u8`. Requires exactly one of `0x40` (`POOL_FLAG_NON_PAGED`), `0x80` (`POOL_FLAG_NON_PAGED_EXECUTE`), or `0x100` (`POOL_FLAG_PAGED`). Zero-initializes memory unless `POOL_FLAG_UNINITIALIZED` (`0x02`) is set. | `0001`, `0005`, `0008` |
| `0x413860` | **Yes** (`KeInitializeEvent`) | `KeInitializeEvent(event: *mut KEVENT, event_type: u8, state: u8)`. Writes `Type = event_type` (`+0x00`), `u16` at `+0x01` = `0x0600` (`Size = 6`), `SignalState = state as u32` (`+0x04`), and self-links `WaitListHead` (`+0x08`). | `0001`, `0011` |
| `0x45c010` | **Yes** (`KeInitializeDpc`) | `KeInitializeDpc(dpc: *mut KDPC, deferred_routine: *const (), deferred_context: *mut ())`. Writes `u32` at `+0x00` = `0x113` (`Type=0x13`, `Importance=1`, `Number=0`), clears `DpcListEntry.Flink` (`+0x10` = `0`) and `DpcData` (`+0x38` = `0`), sets `DeferredRoutine` (`+0x18`), `DeferredContext` (`+0x20`). | `0001` |
| `0x500010` | **Yes** (`bsearch_s`) | `bsearch_s(key, base, num, width, compare, context) -> *mut u8`. Standard C11/WDK binary search over `num` sorted elements of byte size `width`; returns matching element pointer or `NULL`. Validates `base != NULL \|\| num == 0`, `width != 0`, and `compare != NULL`. | `0002` |
| `0x6c3910` | **Yes** (`memcmp`) | `memcmp(a: *const u8, b: *const u8, n: usize) -> i32`. Unsigned byte-wise lexicographical comparison returning `< 0`, `0`, or `> 0`. | `H1` (`0x7a0930`) |
| `0x5eaffc` | **Yes** (`sub_1405eaffc`) | `RtlpCvStrlen(cv: *const CORRELATION_VECTOR) -> i32`. Calls `0xabd8c8(cv)` for max length `ml`; scans `cv->Value[0..ml]` (starting at offset `+0x01`) for the first `0x00` byte. Returns the index `idx` if `idx < ml`, otherwise `-1`. | `0015` |
| `0xabd8c8` | **Yes** (`sub_140abd8c8`) | `RtlpCvMaxLength(cv: *const CORRELATION_VECTOR) -> i32`. Reads `ver = *(u8*)(cv + 0x00)`: returns `0x41` (`65`) for `ver == 1`, `0x81` (`129`) for `ver == 2`, and `-1` otherwise. | `0015` |
| `0x7a0930` | **Co-specced (`H1`)** | `SeQuerySecureBootPlatformManifest_cmp(ctx: *mut (), a: *const u8, b: *const u8) -> i32`. Ignores `ctx`, calls `memcmp(a, b, 0x20)` (`0x6c3910*`). | `0002` |

### 2.2 Opaque Function Pointers Stored (Never Called by These Functions)

| RVA | Present in `pn_fast755` | Role | Stored By |
|---|---|---|---|
| `0x5bd130` | No (address stored only) | Secondary interrupt service DPC deferred routine stored in global `KDPC` at `0xf106c0+0x18`. | `0001` |
| `0x32a7a0` | No (address stored only) | Internal worker trampoline (`IopProcessWorkItem`) stored in `IO_WORKITEM.WorkItem.WorkerRoutine` (`+0x10`). | `0008` |

### 2.3 Global Data & Constant Table RVAs (`target-binary-fact`)

| RVA | Section | Raw File State | Type / Meaning | Used By |
|---|---|---|---|---|
| `0x13f00` | (read-only table) | 64-byte slice (`FsRtlLegalAnsiCharacterArray+0x88f8`) | `[u8; 64]` — Legal ANSI character flag table for code points `0x00..0x3F`; bit 3 (`0x08`) marks wildcard characters. Only `{0x22 '"', 0x2A '*', 0x3C '<', 0x3E '>', 0x3F '?'}` have bit 3 set. | `0009` |
| `0xe668f0` | `.data` | `<BSS/uninit>` | `u32` — Active hardware counter configuration entry count (`0..=16`). | `0003`, `0013` |
| `0xf04944` | `.data` | `<BSS/uninit>` | `u8` — Non-zero when hard-link **success** auditing is enabled. | `0004` |
| `0xf04945` | `.data` | `<BSS/uninit>` | `u8` — Non-zero when hard-link **failure** auditing is enabled. | `0004` |
| `0xf04c40` | `.data` | `<BSS/uninit>` | `*const SECUREBOOT_MANIFEST_TABLE` — Pointer to table with `u32 EntryCount` at `+0x04` and `*const [u8; 32]` sorted SHA-256 hash array pointer at `+0x10`. | `0002` |
| `0xf104e0` | `.data` | `<BSS/uninit>` | `[u32; 16]` — Stored hardware counter configuration indices (`Index` values copied from/to `HARDWARE_COUNTER` entries). | `0003`, `0013` |
| `0xf10688` | `.data` | `<BSS/uninit>` | `u8` — Secondary interrupt services initialized flag (set to `1` on success). | `0001` |
| `0xf10690` | `.data` | `<BSS/uninit>` | `*mut u8` — Pointer to allocated 256-entry (`0x3000`-byte, stride `0x30`) secondary interrupt array. | `0001` |
| `0xf106a0` | `.data` | `<BSS/uninit>` | `LIST_ENTRY` (`+0x00` `Flink`, `+0x08` `Blink` at `0xf106a8`) — Self-linked secondary interrupt list head. | `0001` |
| `0xf106c0` | `.data` | `<BSS/uninit>` | `KDPC` — Global secondary interrupt deferred procedure call object. | `0001` |
| `0xf10700` | `.data` | `<BSS/uninit>` | `u8` — Secondary interrupt state byte (cleared to `0`). | `0001` |
| `0xf10708` | `.data` | `<BSS/uninit>` | `u64` — Secondary interrupt state qword (cleared to `0`). | `0001` |
| `0xf22ad0` | `.data` | `<BSS/uninit>` | `*const u32` — Index-to-encoded-`(group << 6) \| number` table indexed by global processor index. | `0012` |
| `0xf22ad8` | `.data` | `<BSS/uninit>` | `*const u32` — `(group << 6) \| number`-to-global-processor-index reverse table (`0` means unmapped). | `0014` |
| `0xfc5018` | `ALMOSTRO` | `01 00` (`1`) | `u16` — Maximum processor group count used for bounds-checking `Group`. | `0014` |

### 2.4 Verified NTSTATUS Constants (`official` `ntstatus.h` + binary verification)

| Constant | Hex | Signed `i32` | Used By |
|---|---|---:|---|
| `STATUS_SUCCESS` | `0x00000000` | `0` | `0001`, `0002`, `0003`, `0006`, `0007`, `0013`, `0015` |
| `STATUS_BUFFER_OVERFLOW` | `0x80000005` | `-2147483643` | `0015` |
| `STATUS_NO_MORE_ENTRIES` | `0x8000001A` | `-2147483622` | `0006`, `0007` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `-1073741811` | `0002`, `0003` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | `-1073741789` | `0013` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `-1073741670` | `0001` |
| `STATUS_NOT_FOUND` | `0xC0000225` | `-1073741275` | `0002` |
| `STATUS_WMI_ALREADY_ENABLED` | `0xC0000303` | `-1073741053` | `0003` |
| `STATUS_PLATFORM_MANIFEST_NOT_ACTIVE` | `0xC0EB0006` | `-1058340858` | `0002` |

---

## 3. Kernel Executive, Interrupt, Hardware Counter & Processor Affinity Specifications

### 3.1 `NT-BATCH74-0001` — `0x745fb0` (`KeInitializeSecondaryInterruptServices`)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for globals `0xf10688`..`0xf10708` and DPC target `0x5bd130`).
- **Prototype (0 args):**
  ```c
  NTSTATUS KeInitializeSecondaryInterruptServices(VOID);
  ```
- **Pool parameters:** `Flags = 0x40` (`POOL_FLAG_NON_PAGED`), `Size = 0x3000` (`256 * 0x30`), `Tag = 0x6953654B` (`'KeSi'`).
- **Validation order & behavior:**
  1. Call `buf = ExAllocatePool2(0x40, 0x3000, 'KeSi')` (`0xb800f0*`).
  2. Store `*(u64*)(0xf10690) = buf` **unconditionally** (even when `buf == NULL`).
  3. If `buf == NULL`: return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`) without touching any other global.
  4. For `i` in `0..256`:
     - Let `entry = buf + 0x30 * i`.
     - Write `*(u64*)(entry + 0x00) = 0`.
     - Call `KeInitializeEvent(entry + 0x08, SynchronizationEvent=1, State=1)` (`0x413860*`).
  5. Self-link the `LIST_ENTRY` at `0xf106a0`: write `*(u64*)(0xf106a0) = 0xf106a0` and `*(u64*)(0xf106a8) = 0xf106a0`.
  6. Call `KeInitializeDpc(0xf106c0, 0x5bd130, NULL)` (`0x45c010*`).
  7. Write `*(u64*)(0xf10708) = 0`, `*(u8*)(0xf10700) = 0`, and `*(u8*)(0xf10688) = 1`.
  8. Return `STATUS_SUCCESS` (`0x00000000`).
- **Quirk (`QUIRK-KE-0074-01`):** `0xf10690` is overwritten with `0` before the `NULL` check on allocation failure. Each per-slot `KEVENT` is initialized as a **signaled** (`State = 1`) synchronization event (`Type = 1`).
- **Deterministic test vectors (Python-verified):**
  | Case | `ExAllocatePool2` return | Function return | `0xf10690` | `0xf10688` | Initialized state |
  |---|---|---|---|---:|---|
  | T1 alloc fail | `NULL` | `0xC000009A` | `0` | unchanged | No loop, list, or DPC init |
  | T2 alloc ok | `0x10000` | `0x00000000` | `0x10000` | `1` | 256 slots (`0x30` stride, `+0x00=0`, `+0x08` event `(Type=1, Size=6, SignalState=1)`), list head self-linked, DPC routine=`0x5bd130`, ctx=`NULL`, `0xf10708=0`, `0xf10700=0` |

### 3.2 `NT-BATCH74-0003` — `0x7467d0` (`KeSetHardwareCounterConfiguration`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype & `NTSTATUS` contract; `target-binary-fact` for globals `0xe668f0`, `0xf104e0`).
- **Prototype (`official`, 2 args):**
  ```c
  NTSTATUS KeSetHardwareCounterConfiguration(
      PHARDWARE_COUNTER CounterArray, // rcx (stride 0x10; u32 Index at +0x08)
      ULONG             Count         // edx
  );
  ```
- **Validation order & behavior:**
  1. If `Count > 16` (`0x10`, unsigned): return `STATUS_INVALID_PARAMETER` (`0xC000000D`) without modifying any global.
  2. If `Count == 0`: skip the active-check and copy loop, write `*(u32*)(0xe668f0) = 0`, and return `STATUS_SUCCESS` (`0x00000000`).
  3. If `*(u32*)(0xe668f0) != 0`: return `STATUS_WMI_ALREADY_ENABLED` (`0xC0000303`) without modifying any global.
  4. For `i` in `0..Count`: write `((u32*)0xf104e0)[i] = *(u32*)(CounterArray + 0x10 * i + 0x08)`.
  5. Write `*(u32*)(0xe668f0) = Count` and return `STATUS_SUCCESS` (`0x00000000`).
- **Quirk (`QUIRK-KE-0074-03`):** Setting `Count == 0` always clears the active count to `0` even if previously non-zero, **without** clearing prior entries in `0xf104e0`. Only the low 32 bits at `+0x08` of each 16-byte `HARDWARE_COUNTER` entry are stored (`Type` at `+0x00` and `Reserved` at `+0x04` and upper 32 bits of `Index` at `+0x0C` are ignored).
- **Deterministic test vectors (Python-verified):**
  | Case | Initial `0xe668f0` | Initial `0xf104e0[0..4]` | Input `Count` / `Index[i]` | Return | Final `0xe668f0` | Final `0xf104e0[0..4]` |
  |---|---:|---|---|---|---|---|
  | T1 over max | `0` | `[9,9,9,9]` | `17` / `0..16` | `0xC000000D` | `0` | `[9,9,9,9]` |
  | T2 clear | `2` | `[5,6,7,8]` | `0` / `[]` | `0x00000000` | `0` | `[5,6,7,8]` |
  | T3 already set | `1` | `[5,6,7,8]` | `2` / `[10,20]` | `0xC0000303` | `1` | `[5,6,7,8]` |
  | T4 set 3 | `0` | `[0,0,0,9]` | `3` / `[11,22,33]` | `0x00000000` | `3` | `[11,22,33,9]` |
  | T5 max 16 | `0` | `[0;16]` | `16` / `100..115` | `0x00000000` | `16` | `100..115` |

### 3.3 `NT-BATCH74-0013` — `0x746710` (`KeQueryHardwareCounterConfiguration`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for globals `0xe668f0`, `0xf104e0`).
- **Prototype (`official`, 3 args):**
  ```c
  NTSTATUS KeQueryHardwareCounterConfiguration(
      PHARDWARE_COUNTER CounterArray,    // rcx (stride 0x10)
      ULONG             MaximumCount,    // edx
      PULONG            Count            // r8
  );
  ```
- **Validation order & behavior:**
  1. Read `stored = *(u32*)(0xe668f0)` and unconditionally write `*Count = stored`.
  2. If `stored > MaximumCount` (unsigned 32-bit): return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`) without writing `CounterArray`.
  3. For `i` in `0..stored`:
     - Write `*(u32*)(CounterArray + 0x10 * i + 0x00) = 0` (`Type = PMCCounter` / `0`).
     - Write `*(u32*)(CounterArray + 0x10 * i + 0x04) = 0` (`Reserved = 0`).
     - Write `*(u64*)(CounterArray + 0x10 * i + 0x08) = (u64)(((u32*)0xf104e0)[i])` (zero-extended from `u32`).
  4. Return `STATUS_SUCCESS` (`0x00000000`).
- **Deterministic test vectors (Python-verified):**
  | Case | `0xe668f0` | `0xf104e0` | `MaximumCount` | Return | `*Count` | `CounterArray` `(Type, Reserved, Index)` |
  |---|---:|---|---:|---|---:|---|
  | T1 too small | `3` | `[10,20,30]` | `2` | `0xC0000023` | `3` | untouched |
  | T2 zero | `0` | `[]` | `0` | `0x00000000` | `0` | `[]` |
  | T3 exact 2 | `2` | `[10, 0xDEADBEEF]` | `2` | `0x00000000` | `2` | `[(0,0,10), (0,0,0x00000000DEADBEEF)]` |

### 3.4 `NT-BATCH74-0005` — `0x655bf0` (`ExAllocateAutoExpandPushLock`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype & `POOL_FLAG_*`).
- **Prototype (`official`, 1 arg):**
  ```c
  PEX_PUSH_LOCK ExAllocateAutoExpandPushLock(ULONG Flags); // ecx
  ```
- **Pool parameters:** `Size = 0x10` (16 bytes), `Tag = 0x6C706541` (`'Aepl'`).
- **Behavior:**
  1. Compute `is_nonpaged = (Flags & 1)`. All upper bits (`1..31`) are ignored.
  2. Set `pool_flags = is_nonpaged ? 0x40 : 0x100` (`POOL_FLAG_NON_PAGED` vs `POOL_FLAG_PAGED`).
  3. Call `ptr = ExAllocatePool2(pool_flags, 0x10, 'Aepl')` (`0xb800f0*`).
  4. If `ptr == NULL`: return `NULL`.
  5. Clear `*(u64*)(ptr + 0x00) = 0` and `*(u64*)(ptr + 0x08) = 0`.
  6. If `is_nonpaged == 0`: set `*(u32*)(ptr + 0x08) |= 0x4`.
  7. Return `ptr`.
- **Quirk (`QUIRK-EX-0074-05`):** Only bit `0` of `Flags` is inspected (`Flags = 0xFE` allocates **paged** pool and sets bit `2` at `+0x08`).
- **Deterministic test vectors (Python-verified):**
  | Case | `Flags` | `alloc_ok` | `ExAllocatePool2` `(pool_flags, size, tag)` | Return | Resulting `[u64; 2]` |
  |---|---:|---|---|---|---|
  | T1 paged | `0x00` | `true` | `(0x100, 0x10, 'Aepl')` | `ptr` | `(0, 4)` |
  | T2 nonpaged | `0x01` | `true` | `(0x040, 0x10, 'Aepl')` | `ptr` | `(0, 0)` |
  | T3 upper bits clear bit0 | `0xFE` | `true` | `(0x100, 0x10, 'Aepl')` | `ptr` | `(0, 4)` |
  | T4 upper bits set bit0 | `0xFF` | `true` | `(0x040, 0x10, 'Aepl')` | `ptr` | `(0, 0)` |
  | T5 alloc fail | `0x01` | `false` | `(0x040, 0x10, 'Aepl')` | `NULL` | — |

### 3.5 `NT-BATCH74-0012` — `0x2722f0` (`KeAddProcessorAffinityEx`)

- **Evidence class:** `decompiler-derived` (`official` prototype; `target-binary-fact` for global `0xf22ad0`).
- **Prototype (2 args):**
  ```c
  VOID KeAddProcessorAffinityEx(PKAFFINITY_EX Affinity, ULONG ProcIndex); // rcx, edx
  ```
- **Behavior:**
  1. Read `encoded = (*(const u32**)(0xf22ad0))[ProcIndex]`.
  2. Compute `group = encoded >> 6` (unsigned 32-bit) and `bit = encoded & 0x3F`.
  3. Read `count = Affinity.Count` (`u16` at `+0x00`).
  4. If `count <= group`:
     - Read `size = Affinity.Size` (`u16` at `+0x02`).
     - If `size <= group`: return immediately (**no-op**; `Affinity` is untouched).
     - Write `Affinity.Count = (u16)(group + 1)`.
  5. Set bit `bit` in `Affinity.Bitmap[group]` (`u64` at `+0x08 + 8 * group`).
- **Quirk (`QUIRK-KE-0074-12`):** Performs no bounds check on `ProcIndex` against global processor count; relies on the caller passing a valid index. When `group >= Affinity.Size`, it silently drops the request without updating `Count` or `Bitmap`. When expanding `Count` from e.g. `1` to `3`, intermediate bitmap slots are **not** zeroed.
- **Deterministic test vectors (Python-verified; table `[0x00, 0x05, 0x40, 0x7F, 0x82]`):**
  | Case | Initial `(Count, Size, Bitmap)` | `ProcIndex` (`encoded`) | Final `(Count, Size, Bitmap)` |
  |---|---|---|---|
  | T1 existing group 0 | `(1, 2, [0x01, 0x00])` | `1` (`0x05`: g0,b5) | `(1, 2, [0x21, 0x00])` |
  | T2 grow `Count` | `(1, 2, [0x01, 0x00])` | `3` (`0x7F`: g1,b63) | `(2, 2, [0x01, 0x8000000000000000])` |
  | T3 `group >= Size` | `(1, 2, [0x01, 0x00])` | `4` (`0x82`: g2,b2) | `(1, 2, [0x01, 0x00])` |
  | T4 `Size = 0` | `(0, 0, [])` | `0` (`0x00`: g0,b0) | `(0, 0, [])` |

### 3.6 `NT-BATCH74-0014` — `0x3468a0` (`KeGetProcessorIndexFromNumber`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for globals `0xfc5018`, `0xf22ad8`).
- **Prototype (`official`, 1 arg):**
  ```c
  ULONG KeGetProcessorIndexFromNumber(PPROCESSOR_NUMBER ProcNumber); // rcx
  ```
- **Structure layout (`PROCESSOR_NUMBER`):** `+0x00` `u16 Group`, `+0x02` `u8 Number`, `+0x03` `u8 Reserved`.
- **Validation order & behavior:**
  1. If `ProcNumber->Reserved != 0`: return `0xFFFFFFFF` (`INVALID_PROCESSOR_INDEX`).
  2. If `ProcNumber->Group == 0 && ProcNumber->Number == 0`: return `0` immediately (fast path; skips `0xfc5018` and `0xf22ad8`).
  3. If `ProcNumber->Group >= *(u16*)(0xfc5018)` **or** `ProcNumber->Number >= 64` (`0x40`): return `0xFFFFFFFF`.
  4. Compute `slot = ((u64)Group << 6) + (u64)Number`.
  5. Read `idx = (*(const u32**)(0xf22ad8))[slot]`.
  6. If `idx == 0`: return `0xFFFFFFFF`. Otherwise return `idx`.
- **Quirk (`QUIRK-KE-0074-14`):** `(Group=0, Number=0, Reserved=0)` returns `0` even if `*(u16*)(0xfc5018) == 0`. For every other `(Group, Number)` pair, a table entry of `0` is interpreted as **unmapped** and returns `0xFFFFFFFF`.
- **Deterministic test vectors (Python-verified; `max_groups = 2`, `table = {(0,1): 1, (1,0): 64}`):**
  | Case | `(Group, Number, Reserved)` | Return |
  |---|---|---|
  | T1 nonzero reserved | `(0, 0, 1)` | `0xFFFFFFFF` |
  | T2 fast path `(0,0,0)` (even `max_groups=0`) | `(0, 0, 0)` | `0x00000000` |
  | T3 group OOB | `(2, 0, 0)` | `0xFFFFFFFF` |
  | T4 number >= 64 | `(0, 64, 0)` | `0xFFFFFFFF` |
  | T5 unmapped slot (0) | `(0, 5, 0)` | `0xFFFFFFFF` |
  | T6 valid `(1,0)` | `(1, 0, 0)` | `64` (`0x40`) |

---

## 4. Security, I/O & FsRtl Specifications

### 4.1 `NT-BATCH74-0002` — `0x7a03f0` (`SeQuerySecureBootPlatformManifest`) + Helper `0x7a0930`

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for global `0xf04c40`; `official` `NTSTATUS` values).
- **Prototype (2 args):**
  ```c
  NTSTATUS SeQuerySecureBootPlatformManifest(
      const UCHAR *HashBuffer, // rcx (32-byte SHA-256 digest)
      ULONG        HashLength  // edx
  );
  ```
- **Helper `NT-BATCH74-H1` (`0x7a0930`, 30 B `.pdata` / 29 B manifest):**
  ```c
  int SeQuerySecureBootPlatformManifest_cmp(
      void       *Context, // rcx (ignored)
      const void *Key,     // rdx
      const void *Element  // r8
  );
  ```
  Calls `memcmp(Key, Element, 0x20)` (`0x6c3910*`) and returns its `i32` result.
- **Validation order & behavior:**
  1. Load `table = *(const u64*)(0xf04c40)`. If `table == 0`: return `STATUS_PLATFORM_MANIFEST_NOT_ACTIVE` (`0xC0EB0006`).
  2. If `HashBuffer == NULL`: return `STATUS_NOT_FOUND` (`0xC0000225`).
  3. If `HashLength != 32` (`0x20`): return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  4. Call `hit = bsearch_s(HashBuffer, *(const u8**)(table + 0x10), *(const u32*)(table + 0x04), 0x20, &0x7a0930, NULL)` (`0x500010*`).
  5. If `hit != NULL`: return `STATUS_SUCCESS` (`0x00000000`). Else return `STATUS_NOT_FOUND` (`0xC0000225`).
- **Quirk (`QUIRK-SE-0074-02`):** `HashBuffer == NULL` returns `STATUS_NOT_FOUND` (`0xC0000225`) — **not** `STATUS_INVALID_PARAMETER` — and is checked **before** `HashLength != 32`.
- **Deterministic test vectors (Python-verified; sorted table `[0x10*32, 0x20*32, 0x30*32]`):**
  | Case | `table` | `HashBuffer` | `HashLength` | Return |
  |---|---|---|---:|---|
  | T1 null table | `NULL` | `0x10*32` | `32` | `0xC0EB0006` |
  | T2 null hash | valid | `NULL` | `32` | `0xC0000225` |
  | T3 bad len 31 | valid | `0x10*32` | `31` | `0xC000000D` |
  | T4 bad len 33 | valid | `0x10*32` | `33` | `0xC000000D` |
  | T5 miss | valid | `0x25*32` | `32` | `0xC0000225` |
  | T6 empty table (`Count=0`) | `[]` | `0x10*32` | `32` | `0xC0000225` |
  | T7 hit first | valid | `0x10*32` | `32` | `0x00000000` |
  | T8 hit last | valid | `0x30*32` | `32` | `0x00000000` |
  | T9 null + bad len | valid | `NULL` | `16` | `0xC0000225` |

### 4.2 `NT-BATCH74-0004` — `0x79e000` (`SeAuditingHardLinkEvents`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype & `SECURITY_DESCRIPTOR_CONTROL` flags; `target-binary-fact` for globals `0xf04944`, `0xf04945`).
- **Prototype (`official`, 2 args):**
  ```c
  BOOLEAN SeAuditingHardLinkEvents(
      BOOLEAN              AccessGranted,     // cl
      PSECURITY_DESCRIPTOR SecurityDescriptor // rdx
  );
  ```
- **Relevant offsets:**
  - `SECURITY_DESCRIPTOR`: `+0x02` `u16 Control` (`0x0010` = `SE_SACL_PRESENT`, `0x8000` = `SE_SELF_RELATIVE`), `+0x0C` `u32 SaclOffset` (self-relative), `+0x18` `PACL Sacl` (absolute).
  - `ACL`: `+0x04` `u16 AceCount`.
- **Validation order & behavior:**
  1. Read `ctrl = *(u16*)(SecurityDescriptor + 0x02)`. If `(ctrl & 0x10) == 0`: return `FALSE` (`0`).
  2. Resolve `sacl`:
     - If `(ctrl & 0x8000) != 0` (`SE_SELF_RELATIVE`): read `off = *(u32*)(SecurityDescriptor + 0x0C)`; if `off == 0`, return `FALSE` (`0`); else `sacl = SecurityDescriptor + off`.
     - Else (absolute): `sacl = *(u64*)(SecurityDescriptor + 0x18)`; if `sacl == 0`, return `FALSE` (`0`).
  3. If `*(u16*)(sacl + 0x04) == 0` (`AceCount == 0`): return `FALSE` (`0`).
  4. If `*(u8*)(0xf04944) != 0 && AccessGranted != 0`: return `TRUE` (`1`).
  5. If `*(u8*)(0xf04945) != 0 && AccessGranted == 0`: return `TRUE` (`1`).
  6. Return `FALSE` (`0`).
- **Deterministic test vectors (Python-verified):**
  | Case | `AccessGranted` (`cl`) | `Control` | `SaclOff` / `SaclPtr` | `AceCount` | `(g_succ, g_fail)` | Return |
  |---|---:|---|---|---|---|---:|
  | T1 no `SE_SACL_PRESENT` | `1` | `0x8004` | `0x20` / `0` | `1` | `(1, 1)` | `0` |
  | T2 self-rel offset 0 | `1` | `0x8010` | `0x00` / `0` | `1` | `(1, 1)` | `0` |
  | T3 abs ptr NULL | `1` | `0x0010` | `0x20` / `0` | `1` | `(1, 1)` | `0` |
  | T4 `AceCount == 0` | `1` | `0x8010` | `0x20` / `0` | `0` | `(1, 1)` | `0` |
  | T5 granted, succ on | `1` | `0x8010` | `0x20` / `0` | `2` | `(1, 0)` | `1` |
  | T6 granted, succ off | `1` | `0x8010` | `0x20` / `0` | `2` | `(0, 1)` | `0` |
  | T7 denied, fail on | `0` | `0x0010` | `0x00` / `0x5000` | `1` | `(0, 1)` | `1` |
  | T8 denied, fail off | `0` | `0x0010` | `0x00` / `0x5000` | `1` | `(1, 0)` | `0` |
  | T9 low-byte zero (`0x100`) | `0x100` (`cl=0`) | `0x8010` | `0x20` / `0` | `1` | `(1, 1)` | `1` (fail path) |

### 4.3 `NT-BATCH74-0008` — `0x422bd0` (`IoAllocateWorkItem`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for worker routine address `0x32a7a0`).
- **Prototype (`official`, 1 arg):**
  ```c
  PIO_WORKITEM IoAllocateWorkItem(PDEVICE_OBJECT DeviceObject); // rcx
  ```
- **Pool parameters:** `Flags = 0x40` (`POOL_FLAG_NON_PAGED`), `Size = 0x58` (88 bytes), `Tag = 0x49576F49` (`'IoWI'`).
- **Behavior:**
  1. Call `wi = ExAllocatePool2(0x40, 0x58, 'IoWI')` (`0xb800f0*`).
  2. If `wi == NULL`: return `NULL`.
  3. Write fields:
     - `*(u64*)(wi + 0x00) = 0` (`WorkItem.List.Flink = NULL`)
     - `*(u64*)(wi + 0x10) = 0x32a7a0` (`WorkItem.WorkerRoutine = &IopProcessWorkItem`)
     - `*(u64*)(wi + 0x18) = wi` (`WorkItem.Parameter = wi`)
     - `*(u64*)(wi + 0x28) = DeviceObject` (`IoObject`)
     - `*(u64*)(wi + 0x38) = 0` (`Routine = NULL`)
     - `*(u32*)(wi + 0x40) = 1` (`Type` / work-item flags = `1`)
  4. Return `wi`. (All other bytes remain zero from `ExAllocatePool2`.)
- **Deterministic test vectors (Python-verified):**
  | Case | `DeviceObject` | `ExAllocatePool2` return | Return | Fields written |
  |---|---|---|---|---|
  | T1 alloc fail | `0x88000` | `NULL` | `NULL` | none |
  | T2 alloc ok | `0x88000` | `0x20000` | `0x20000` | `+0x00=0`, `+0x10=0x32a7a0`, `+0x18=0x20000`, `+0x28=0x88000`, `+0x38=0`, `+0x40=1` |

### 4.4 `NT-BATCH74-0009` — `0x42ee50` (`FsRtlDoesNameContainWildCards`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for table at RVA `0x13f00`).
- **Prototype (`official`, 1 arg):**
  ```c
  BOOLEAN FsRtlDoesNameContainWildCards(PUNICODE_STRING Name); // rcx
  ```
- **Behavior:**
  1. Read `len_bytes = Name->Length` (`u16` at `+0x00`). If `len_bytes == 0`: return `FALSE` (`0`).
  2. Read `buf = Name->Buffer` (`*const u16` at `+0x08`) and `n = len_bytes >> 1`.
  3. Scan **backward** from `i = n - 1` down to `0`:
     - Let `ch = buf[i]`.
     - If `ch == 0x005C` (`'\\'`): return `FALSE` (`0`) immediately (only the final path component is inspected).
     - If `ch < 0x0040` and `(table_0x13f00[ch] & 0x08) != 0`: return `TRUE` (`1`).
  4. Return `FALSE` (`0`).
- **Verified wildcard set in `table_0x13f00` (`target-binary-fact`):**
  `{ 0x22 ('"'), 0x2A ('*'), 0x3C ('<'), 0x3E ('>'), 0x3F ('?') }` (matches DOS wildcards `DOS_STAR`, `DOS_QM`, `DOS_DOT`, `*`, `?`).
- **Quirk (`QUIRK-FSRTL-0074-09`):** Scans backward and stops at the last backslash (`'\\'`), so wildcards in parent directory components return `FALSE`. An odd `Length` silently drops the trailing single byte via `len_bytes >> 1`.
- **Deterministic test vectors (Python-verified directly against PE table bytes at `0x13f00`):**
  | Input `Name` | Return |
  |---|---:|
  | `""` | `0` (`FALSE`) |
  | `"foo.txt"` | `0` (`FALSE`) |
  | `"dir\\a*b.txt"` | `1` (`TRUE`) |
  | `"dir*\\abc.txt"` | `0` (`FALSE`) |
  | `"a?b"` | `1` (`TRUE`) |
  | `"a<b>c"` | `1` (`TRUE`) |
  | `"a\"b"` | `1` (`TRUE`) |
  | `"dir\\file<1"` | `1` (`TRUE`) |
  | `"\\*"` | `1` (`TRUE`) |
  | `"*\\"` | `0` (`FALSE`) |
  | `"a?"` | `1` (`TRUE`) |
  | `"a@"` (`0x40` boundary) | `0` (`FALSE`) |
  | `"a*"` | `1` (`TRUE`) |

### 4.5 `NT-BATCH74-0011` — `0xa98220` (`FsRtlInitializeTunnelCache`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 1 arg):**
  ```c
  VOID FsRtlInitializeTunnelCache(PTUNNEL Cache); // rcx
  ```
- **Behavior:**
  1. Initialize embedded `FAST_MUTEX` at `Cache + 0x00`:
     - `*(u32*)(Cache + 0x00) = 1` (`Count`)
     - `*(u64*)(Cache + 0x08) = 0` (`Owner`)
     - `*(u32*)(Cache + 0x10) = 0` (`Contention`)
     - Call `KeInitializeEvent(Cache + 0x18, SynchronizationEvent=1, State=0)` (`0x413860*`)
     - Note: `OldIrql` at `+0x30` is **not** written.
  2. Write `*(u64*)(Cache + 0x38) = 0` (`Cache` splay root pointer).
  3. Self-link `LIST_ENTRY` (`TimerQueue`) at `Cache + 0x40`: write `Flink = Blink = Cache + 0x40`.
  4. Write `*(u16*)(Cache + 0x50) = 0` (`NumEntries`).
- **Deterministic test vectors (Python-verified for `Cache = 0x50000`):**
  | Offset | Field | Expected Value |
  |---:|---|---|
  | `+0x00` | `Mutex.Count` (`u32`) | `1` |
  | `+0x08` | `Mutex.Owner` (`u64`) | `0` |
  | `+0x10` | `Mutex.Contention` (`u32`) | `0` |
  | `+0x18` | `Mutex.Event` (`KEVENT`) | `Type=1`, `Size=6`, `SignalState=0`, `WaitListHead=(0x50020, 0x50020)` |
  | `+0x38` | `SplayRoot` (`u64`) | `0` |
  | `+0x40` | `TimerQueue` (`LIST_ENTRY`) | `(0x50040, 0x50040)` |
  | `+0x50` | `NumEntries` (`u16`) | `0` |

---

## 5. RTL Range List, Hash Table & Correlation Vector Specifications

### 5.1 `NT-BATCH74-0006` — `0x701800` (`RtlGetLastRange`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype & `STATUS_NO_MORE_ENTRIES`).
- **Prototype (`official`, 3 args):**
  ```c
  NTSTATUS RtlGetLastRange(
      PRTL_RANGE_LIST          RangeList, // rcx
      PRTL_RANGE_LIST_ITERATOR Iterator,  // rdx
      PRTL_RANGE               *Range     // r8
  );
  ```
- **Relevant offsets:**
  - `RTL_RANGE_LIST`: `+0x00` `LIST_ENTRY ListHead` (`Flink`, `Blink` at `+0x08`), `+0x18` `u32 Stamp`.
  - `RTL_RANGE_LIST_ITERATOR`: `+0x00` `RangeListHead`, `+0x08` `MergedHead`, `+0x10` `Current`, `+0x18` `u32 Stamp`.
  - Entry link `L` (`Flink`/`Blink` points to `Node + 0x28`): `u8 Flags` at `L - 0x06` (`0x01` = merged range list node); if merged, inner `LIST_ENTRY` sits at `L - 0x18` with inner `Blink` at `L - 0x10`.
- **Behavior:**
  1. Write `Iterator->RangeListHead = RangeList` and `Iterator->Stamp = RangeList->Stamp`.
  2. If `RangeList->ListHead.Flink == RangeList` (empty list):
     - Write `Iterator->MergedHead = NULL`, `Iterator->Current = NULL`, `*Range = NULL`.
     - Return `STATUS_NO_MORE_ENTRIES` (`0x8000001A`).
  3. Read `link = RangeList->ListHead.Blink`.
  4. If `(*(u8*)(link - 0x06) & 0x01) != 0` (merged entry):
     - Write `Iterator->MergedHead = link - 0x18`.
     - Update `link = *(u64*)(link - 0x10)` (inner list `Blink`).
  5. Else: write `Iterator->MergedHead = NULL`.
  6. Compute `cur = link - 0x28`. Write `Iterator->Current = cur`, `*Range = cur`.
  7. Return `STATUS_SUCCESS` (`0x00000000`).
- **Deterministic test vectors (Python-verified; `head = 0x1000`, `stamp = 7`):**
  | Case | Empty | `Blink` | Merged bit | Inner `Blink` | Return | `Iterator` `(Head, MergedHead, Current, Stamp)` | `*Range` |
  |---|---|---|---|---|---|---|---|
  | T1 empty | `true` | `0x1000` | `false` | `0` | `0x8000001A` | `(0x1000, 0, 0, 7)` | `0` |
  | T2 unmerged | `false` | `0x2028` | `false` | `0` | `0x00000000` | `(0x1000, 0, 0x2000, 7)` | `0x2000` |
  | T3 merged | `false` | `0x3028` | `true` | `0x4028` | `0x00000000` | `(0x1000, 0x3010, 0x4000, 7)` | `0x4000` |

### 5.2 `NT-BATCH74-0007` — `0xa828b0` (`RtlGetFirstRange`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype & `STATUS_NO_MORE_ENTRIES`).
- **Prototype (`official`, 3 args):**
  ```c
  NTSTATUS RtlGetFirstRange(
      PRTL_RANGE_LIST          RangeList, // rcx
      PRTL_RANGE_LIST_ITERATOR Iterator,  // rdx
      PRTL_RANGE               *Range     // r8
  );
  ```
- **Behavior:** Exact forward mirror of `RtlGetLastRange`:
  1. Write `Iterator->RangeListHead = RangeList` and `Iterator->Stamp = RangeList->Stamp`.
  2. Read `link = RangeList->ListHead.Flink`. If `link == RangeList` (empty list):
     - Write `Iterator->MergedHead = NULL`, `Iterator->Current = NULL`, `*Range = NULL`.
     - Return `STATUS_NO_MORE_ENTRIES` (`0x8000001A`).
  3. If `(*(u8*)(link - 0x06) & 0x01) != 0` (merged entry):
     - Write `Iterator->MergedHead = link - 0x18`.
     - Update `link = *(u64*)(link - 0x18)` (inner list `Flink`).
  4. Else: write `Iterator->MergedHead = NULL`.
  5. Compute `cur = link - 0x28`. Write `Iterator->Current = cur`, `*Range = cur`.
  6. Return `STATUS_SUCCESS` (`0x00000000`).
- **Deterministic test vectors (Python-verified; `head = 0x1000`, `stamp = 9`):**
  | Case | Empty | `Flink` | Merged bit | Inner `Flink` | Return | `Iterator` `(Head, MergedHead, Current, Stamp)` | `*Range` |
  |---|---|---|---|---|---|---|---|
  | T1 empty | `true` | `0x1000` | `false` | `0` | `0x8000001A` | `(0x1000, 0, 0, 9)` | `0` |
  | T2 unmerged | `false` | `0x2028` | `false` | `0` | `0x00000000` | `(0x1000, 0, 0x2000, 9)` | `0x2000` |
  | T3 merged | `false` | `0x3028` | `true` | `0x4028` | `0x00000000` | `(0x1000, 0x3010, 0x4000, 9)` | `0x4000` |

### 5.3 `NT-BATCH74-0010` — `0x447990` (`RtlGetNextEntryHashTable`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 2 args):**
  ```c
  PRTL_DYNAMIC_HASH_TABLE_ENTRY RtlGetNextEntryHashTable(
      PRTL_DYNAMIC_HASH_TABLE         HashTable, // rcx
      PRTL_DYNAMIC_HASH_TABLE_CONTEXT Context    // rdx
  );
  ```
- **Relevant offsets:**
  - `HashTable`: `+0x1C` `u32 NumEnumerators` (non-zero means dummy pivot nodes with `Signature == 0` may be present).
  - `Context`: `+0x00` `ChainHead`, `+0x08` `PrevLinkage` (pointer to node immediately **before** the current entry), `+0x10` `u64 Signature`.
  - `Entry`: `+0x00` `Link.Flink`, `+0x10` `u64 Signature`.
- **Behavior:**
  1. Read `head = Context->ChainHead`, `prev = Context->PrevLinkage`.
  2. Compute `cur = prev->Flink` and `next = cur->Flink`.
  3. If `next == head`: return `NULL` (leaving `Context` unchanged).
  4. If `HashTable->NumEnumerators != 0`:
     - Loop while `next->Signature == 0`:
       - Set `cur = next`, `next = next->Flink`.
       - If `next == head`: reset `next` back to the last visited dummy node (`cur`) and break.
  5. If `next->Signature != Context->Signature`: return `NULL` (leaving `Context` unchanged).
  6. Write `Context->PrevLinkage = cur` and return `next`.
- **Quirk (`QUIRK-RTL-0074-10`):** When `NumEnumerators != 0` and the chain ends in a dummy node (`Signature == 0`) while `Context->Signature == 0`, the loop exits with `next == cur == dummy_node`, passes the signature check (`0 == 0`), sets `Context->PrevLinkage = dummy_node`, and returns `dummy_node`.
- **Deterministic test vectors (Python-verified; `prev` starts at `H`, so `cur = A`):**
  | Case | `NumEnumerators` | Chain | `Context.Signature` | Return | Final `Context.PrevLinkage` |
  |---|---:|---|---:|---|---|
  | T1 match | `0` | `[A(11), B(11)]` | `11` | `B` | `A` |
  | T2 sig mismatch | `0` | `[A(11), C(22)]` | `11` | `NULL` | `H` |
  | T3 end of chain | `0` | `[A(11)]` | `11` | `NULL` | `H` |
  | T4 skip dummy | `1` | `[A(11), D(0), B(11), C(22)]` | `11` | `B` | `D` |
  | T5 dummy not skipped | `0` | `[A(11), D(0), B(11), C(22)]` | `11` | `NULL` | `H` |
  | T6 dummy then end | `1` | `[A(11), D(0)]` | `11` | `NULL` | `H` |
  | T7 dummy then end (`sig=0` quirk) | `1` | `[A(11), D(0)]` | `0` | `D` | `D` |

### 5.4 `NT-BATCH74-0015` — `0x7905c0` (`RtlExtendCorrelationVector`)

- **Evidence class:** `decompiler-derived` (`official` prototype & `STATUS_BUFFER_OVERFLOW`).
- **Prototype (`official`, 1 arg):**
  ```c
  NTSTATUS RtlExtendCorrelationVector(PCORRELATION_VECTOR CorrelationVector); // rcx
  ```
- **Structure layout (`CORRELATION_VECTOR`):** `+0x00` `u8 Version` (`1` -> max len `0x41` [65]; `2` -> max len `0x81` [129]; any other -> invalid), `+0x01` `char Value[...]` (NUL-terminated ASCII).
- **Behavior:**
  1. Call `slen = sub_1405eaffc(CorrelationVector)` (`0x5eaffc*`, bounded strlen using max length from `0xabd8c8*`).
  2. If `slen < 0` (invalid `Version` or no NUL within max length): return `STATUS_BUFFER_OVERFLOW` (`0x80000005`).
  3. Call `max_len = sub_140abd8c8(CorrelationVector)` (`0xabd8c8*`).
  4. If `slen >= max_len - 3` (signed 32-bit comparison): return `STATUS_BUFFER_OVERFLOW` (`0x80000005`).
  5. Write `CorrelationVector->Value[slen] = '.'` (`0x2E`), `CorrelationVector->Value[slen + 1] = '0'` (`0x30`), `CorrelationVector->Value[slen + 2] = '\0'` (`0x00`).
  6. Return `STATUS_SUCCESS` (`0x00000000`).
- **Quirk (`QUIRK-RTL-0074-15`):** Invalid `Version` values (not `1` or `2`) and unterminated buffers both return `STATUS_BUFFER_OVERFLOW` (`0x80000005`) rather than `STATUS_INVALID_PARAMETER`.
- **Deterministic test vectors (Python-verified):**
  | Case | `Version` | Input `Value` | Return | Resulting `Value` / Length |
  |---|---:|---|---|---|
  | T1 invalid version | `0` | `"abc"` | `0x80000005` | `"abc"` (unchanged) |
  | T2 v1 normal | `1` | `"abc.1"` | `0x00000000` | `"abc.1.0"` |
  | T3 v1 exact fit (`len=61`) | `1` | `'a' * 61` | `0x00000000` | length `63` (plus NUL = `64 < 65`) |
  | T4 v1 overflow (`len=62`) | `1` | `'a' * 62` | `0x80000005` | length `62` (unchanged) |
  | T5 v2 exact fit (`len=125`) | `2` | `'b' * 125` | `0x00000000` | length `127` (plus NUL = `128 < 129`) |
  | T6 v2 overflow (`len=126`) | `2` | `'b' * 126` | `0x80000005` | length `126` (unchanged) |
  | T7 v1 no NUL in 65 B | `1` | `'x' * 70` | `0x80000005` | unchanged (`sub_1405eaffc` returns `-1`) |

---

## 6. Clean-Room Verification Checklist

- [x] Zero `.blood` implementation code written (spec only).
- [x] Zero copied pseudocode, disassembly, or ReactOS/Wine/ntoskrnl source code.
- [x] All 15 main targets and helper `0x7a0930` excluded from `pn_fast755_manifest.tsv` (764 entries) and all prior `analysis/specs/*.md` (full-text RVA + name scan).
- [x] All 15 main targets + helper `0x7a0930` verified: 0 `.reloc` overlaps, 0 DVRT overlaps, `flags = [0]`, 0 cold chunks, 0 export aliases, `safe = 1 (ok)`, 0 locks, 0 `gs:`/`fs:`, 0 `KUSER_SHARED_DATA` reads, 0 `clwb`/`clflushopt`/`clflush`, 0 indirect calls.
- [x] All 7 external callees verified present in `pn_fast755_manifest.tsv`; only 1 tiny pure leaf helper (`0x7a0930`, 30 B `.pdata`) co-specced.
- [x] All `NTSTATUS` constants verified against `ntoskrnl.exe` and official `ntstatus.h` definitions (including `0xC0000303` = `STATUS_WMI_ALREADY_ENABLED` and `0xC0EB0006` = `STATUS_PLATFORM_MANIFEST_NOT_ACTIVE`).
- [x] Wildcard table at RVA `0x13f00` read directly from `ntoskrnl.exe` and cross-checked with Python test vectors.
- [x] All deterministic test vectors computed and cross-checked with Python reference models.
- [x] No temp files left in `/tmp`.
