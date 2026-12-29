# NT-BATCH98-0001 — Clean-Room Behavioral Specifications (Thread/PRCB Cycle & PMC Accounting, PatchGuard Region Checksum & Dual-Hash Verifier, HAL DMA Domain Common Buffer Allocator, SDB `Policy` Data Query, ACPI HMAT Table Parser & Cache Sorter, SDB Application Attribute Matcher, WMI Registration Instance-Name Parser, Periodic 16-Bucket Latency Histogram Collector, and Kernel Directory Enumerator)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH98-0001` (items `NT-BATCH98-0001`..`NT-BATCH98-0009`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Dossier source | `analysis/corpus/wave1/batch98.txt` (9 functions, `9,711 B` `.pdata`, `9,702 B` native) |
| Primary evidence class | `decompiler-derived` (machine-code behavioral specification rewritten into clean-room prose, tables, algebraic formulas, and concrete test vectors — zero copied pseudocode, disassembly, or implementation code); `official` for WDK-documented `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, `IO_STATUS_BLOCK`, `LIST_ENTRY`, `FILE_BOTH_DIR_INFORMATION`, `ZwOpenFile`, `ZwQueryDirectoryFile`, `ZwWaitForSingleObject`, `ZwClose`, `MmAllocateContiguousMemoryEx`, `MmAllocatePagesForMdlEx`, `MmAllocateNodePagesForMdlEx`, `MmMapLockedPagesSpecifyCache`, `MmGetPhysicalAddress`, `MmUnmapLockedPages`, `MmFreeContiguousMemory`, `ExAllocatePool2`, `ExFreePoolWithTag`, `KeQueryPerformanceCounter`, `HalRequestSoftwareInterrupt`, `KUSER_SHARED_DATA`, ACPI HMAT, and `[MS-ERREF]` `NTSTATUS`/Win32 error contracts; `target-binary-fact` for PE `.pdata` spans, sections, global RVAs, and read-only constant bytes |
| Clean-room status | Spec complete; review hardware/ABI callouts below prior to implementation |

> [!WARNING]
> **Critical Hardware, `KUSER_SHARED_DATA`, Atomic & Indirect-Call Audit Findings (exceeding dossier pre-audit header):**
> 1. **`NT-BATCH98-0001` (`0x36d480`) accesses `KUSER_SHARED_DATA`, executes `rdpmc`, and emits `lock add`:**
>    - Reads fixed architectural virtual addresses `0xFFFFF780_00000300` (`u64`, `QpcFrequency`), `0xFFFFF780_00000360` (`u64`, `QpcInterruptTimeIncrement`), and `0xFFFFF780_00000369` (`u8`, `QpcInterruptTimeIncrementShift`) when `prcb.u8[+0x86dc] != 0` and global `g_fc6ad5 != 0`.
>    - Emits `lock add qword` (atomic 64-bit fetch-add) on `owner_acct[+0x40/+0x48 + 16*bucket]` when `(thread.u8[+0x02] & 0x20) != 0` and `thread.ptr[+0x650] != NULL`.
>    - Executes hardware `rdpmc` for each set bit in `pmc_blk.u64[+0x20]` when `(thread.u8[+0x02] & 0x02) != 0`.
>    - Uses bit-scan (`bsr`) and population count (`popcnt`).
> 2. **`NT-BATCH98-0002` (`0x51bc08`) reads/writes `cr8` and dispatches via `rax`-carrying thunk `0xbe8a60`:**
>    - Reads/writes IRQL (`cr8`), raising to `2` (`DISPATCH_LEVEL`), lowering to `old_irql` to perform a volatile byte read `*(volatile u8*)page` on `STATUS_RETRY` (`0xC000022D`) when `old_irql <= 1`, then re-raising to `2`.
>    - At both `0xbe8a60` call sites, loads the target function pointer into **`rax`** from `ctx.ptr[+0x468]` immediately before calling `0xbe8a60(page, 0)`. An implementation invoking `0xbe8a60` must preserve the `rax` indirect-target ABI (or invoke `ctx.ptr[+0x468]` directly via CFG/indirect dispatch).
> 3. **`NT-BATCH98-0003` (`0x3b3574`) and `NT-BATCH98-0009` (`0x73f510`) call `_guard_dispatch_icall` (`0x6b77f0`):**
>    - `0x6b77f0` dispatches to the target function pointer supplied in **`rax`** (4 IOMMU vtable callbacks from `g_fc0d98` in `0003`; 2 caller callbacks from `arg3` in `0009`).
>    - `0003` also invokes `MmAllocateContiguousMemoryEx` (`0x3b4590`) with **10 arguments**, and `0009` invokes `ZwQueryDirectoryFile` (`0x6aa4b0`) with **11 arguments** and `__fastfail(3)` (`int 0x29`, `FAST_FAIL_CORRUPT_LIST_ENTRY`) on corrupt `LIST_ENTRY`.

---

## 1. Summary Matrix

| Spec ID | Name | RVA Range | `.pdata` | `nat` | Sec | `argc` | `GT4` | `preserve_rax` | Callees (`*` = `nb_fast_*`, `CFG` = `rax` indirect target) |
|---|---|---|---:|---:|---|---:|---|---:|---|
| `NT-BATCH98-0001` | `sub_14036d480` | `0x36d480..0x36dcc7` | 2,119 B | 2,118 B | `.text` | 3 | No | `0` | `0x36cdd0`, `0x36de20` (`KeQueryPerformanceCounter`), `0x36e4ec`, `0x401ea0` (`HalRequestSoftwareInterrupt`) |
| `NT-BATCH98-0002` | `sub_14051bc08` | `0x51bc08..0x51c1a2` | 1,434 B | 1,433 B | `.text` | 2 | No | `0` | `0x51aa1c`, `0xbe6384`, `0xbe8a60` (`CFG`) |
| `NT-BATCH98-0003` | `sub_1403b3574` | `0x3b3574..0x3b39f9` | 1,157 B | 1,156 B | `.text` | **9** | **Yes** | `0` | `0x2348d0` (`MmMapLockedPagesSpecifyCache`), `0x2f3560` (`MmGetPhysicalAddress`), `0x2ffa70` (`MmUnmapLockedPages`), `0x3b4404`, `0x3b4518`, `0x3b4590` (`MmAllocateContiguousMemoryEx`), `0x3b52d0` (`MmAllocatePagesForMdlEx`), `0x3b5330` (`MmAllocateNodePagesForMdlEx`), `0x3f75bc`, `0x3f7b40` (`MmFreeContiguousMemory`), `0x3f8ee0`, `0x4fcd98`, `0x6b77f0` (`CFG`), `0x708cf4`, `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH98-0004` | `sub_1408111dc` | `0x8111dc..0x8115e0` | 1,028 B | 1,027 B | `PAGE` | **7** | **Yes** | `0` | `0x286480`, `0x471adc`, `0x501530*` (`wcschr`), `0x6c3640*` (`RtlCopyMemory`), `0x814b5c`, `0x940fe4`, `0x9416a4`, `0x942d78`, `0x943694`, `0x943718`, `0x943ba0`, `0x943cbc`, `0x943e5c`, `0xada194` |
| `NT-BATCH98-0005` | `sub_140c20980` | `0xc20980..0xc20d0e` | 910 B | 909 B | `INIT` | 4 | No | `0` | `0x5004c0` (`qsort`), `0x558c90`, `0x558d00`, `0x559260*`, `0x6c3640*` (`RtlCopyMemory`), `0x6c3a40*` (`memset`) |
| `NT-BATCH98-0006` | `sub_140699aa4` | `0x699aa4..0x699df0` | 844 B | 843 B | `.text` | 4 | No | `0` | `0x4490f0`, `0x53e1b4`, `0x53e244`, `0x814b5c`, `0x816874`, `0x816a04`, `0x816a4c`, `0x816bc0`, `0x816c08`, `0x942d78`, `0x942e14`, `0x943718`, `0x943cbc`, `0x943d30`, `0x943e5c` |
| `NT-BATCH98-0007` | `sub_1409e92b4` | `0x9e92b4..0x9e95c5` | 785 B | 784 B | `PAGE` | **5** | **Yes** | `0` | `0x471adc`, `0x9e95cc`, `0x9ed990`, `0xb800f0*` (`ExAllocatePool2`), `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH98-0008` | `sub_140714c4c` | `0x714c4c..0x714f28` | 732 B | 731 B | `PAGE` | 0 | No | `0` | `0x432ce0`, `0x581e6c`, `0x6c3a40*` (`memset`), `0x714a90` |
| `NT-BATCH98-0009` | `sub_14073f510` | `0x73f510..0x73f7ce` | 702 B | 701 B | `PAGE` | **7** | **Yes** | `0` | `0x40c3b0*` (`RtlCopyUnicodeString`), `0x415e40*` (`RtlAppendUnicodeToString`), `0x415f00*` (`RtlAppendUnicodeStringToString`), `0x431490*` (`RtlInitUnicodeString`), `0x4ffb50*` (`_wcsicmp`), `0x6a9e90` (`ZwWaitForSingleObject`), `0x6a9ff0` (`ZwClose`), `0x6aa470` (`ZwOpenFile`), `0x6aa4b0` (`ZwQueryDirectoryFile`), `0x6b77f0` (`CFG`), `0xb800f0*` (`ExAllocatePool2`), `0xb80870` (`ExFreePoolWithTag`) |

**Batch Totals:** **9 functions** (`4 .text`, `4 PAGE`, `1 INIT`) | **`9,711 B` `.pdata`** (`9,702 B` native; every function satisfies `nat == pdata - 1`) | **`4` `GT4` functions** (`0003`, `0004`, `0007`, `0009`) | **`0` `preserve_rax` functions**.

### 1.1 `GT4` (`argc > 4`) Calling-Convention Summary

1. **`NT-BATCH98-0003` (`0x3b3574`, `argc = 9`):** `rcx = domain`, `rdx = min_phys_ptr`, `r8 = max_phys_ptr`, `r9d = byte_len`, stack `[entry_rsp+0x28..+0x48]`: `arg5 = use_2mb_pages: u8`, `arg6 = cache_type_ptr: *const u32`, `arg7 = preferred_node: u32`, `arg8 = out_logical_addr: *mut u64`, `arg9 = out_va: *mut *mut u8`.
2. **`NT-BATCH98-0004` (`0x8111dc`, `argc = 7`):** `rcx = pdb`, `edx = parent_tag_id`, `r8 = ignored_name` (constant-specialized to `L"Policy"`), `r9 = out_data_type`, stack `[entry_rsp+0x28..+0x38]`: `arg5 = out_buf: *mut u8`, `arg6 = io_buf_size: *mut u32`, `arg7 = out_tag_id: *mut u32`.
3. **`NT-BATCH98-0007` (`0x9e92b4`, `argc = 5`):** `rcx = reg_guid`, `rdx = reg_info_base`, `r8d = reg_info_size`, `r9 = inst_set`, stack `[entry_rsp+0x28]`: `arg5 = provider_id: u32`.
4. **`NT-BATCH98-0009` (`0x73f510`, `argc = 7`):** `rcx = dir_path`, `edx = flags`, `r8 = callback`, `r9 = callback_ctx`, stack `[entry_rsp+0x28..+0x38]`: `arg5 = dir_info_buf: *mut u8`, `arg6 = unused_buf_len` (slot reused as 2-byte spill; length constant-folded to `0x3fe`), `arg7 = subdir_list_head: *mut LIST_ENTRY`.

---

## 2. Clean-Room Behavioral Specifications

---

### `NT-BATCH98-0001` — `sub_14036d480` (`.text`, `0x36d480..0x36dcc7`, 2,119 B `.pdata` / 2,118 B nat, `argc = 3`, `preserve_rax = 0`)

- **Purpose:** Performs end-of-slice/transition cycle-time, tick, hierarchical scheduling-group, per-process, P-state/heterogeneous-core, and hardware PMC (`rdpmc`) accounting for a thread on a processor control block (`KPRCB`), records accounting-overhead cycles via a second QPC sample, and dispatches a deferred `DISPATCH_LEVEL` software interrupt if pending.
- **Exact Signature:**
  `fn(prcb: *mut Kprcb, thread: *mut Kthread, out_scaled_ts: *mut u64) -> u64`
  - `out_scaled_ts` (`r8`) is optional (nullable).
  - Returns the updated `thread.u64[+0x48]` (`CycleTime`).

#### Exact Structure Byte Offsets & Widths

| Base | Offset | Width | Access | Meaning / Contract |
|---|---:|---|---|---|
| `prcb` (`rcx`) | `+0x06` | `u8` | R/W | Deferred software-interrupt request flag (`InterruptRequest`); tested and cleared to `0` at exit. |
| `prcb` | `+0x18` | `u64` (ptr) | R | Idle thread pointer (`IdleThread`); compared against `thread`. |
| `prcb` | `+0x20` | `u8` | W | Active-accounting nesting flag (`NestingLevel`); set to `1` on entry, `0` on exit. |
| `prcb` | `+0xac` | `u8` | R | Left-shift count `s` (`0..=63` effective) applied to raw QPC prior to `mulhi` scaling. |
| `prcb` | `+0xb0` | `u64` | R | Q0.64 reciprocal/scale multiplier `M` for converting QPC to scaled cycles. |
| `prcb` | `+0xc0` | `*const SubNode` | R | Sub-node descriptor (`+0x80: u64 proc_mask`, `+0x88: u16 group`). |
| `prcb` | `+0xd8` | `u32` | R | Zero-extended byte offset added to `thread.ptr[+0x68]` to locate per-CPU scheduling-group node. |
| `prcb` | `+0x8644` | `u32` | R/W | Kernel-time tick accumulator (`+= delta_ticks`, plus overhead ticks). |
| `prcb` | `+0x8648` | `u32` | R/W | User/sampled-time tick accumulator (`+= delta_ticks`). |
| `prcb` | `+0x8650` | `u32` | R/W | Overhead tick accumulator (`+= delta_ovh_ticks`). |
| `prcb` | `+0x866c` | `u32` | R/W | Low-priority / constrained-group tick accumulator (`+= delta_ticks`). |
| `prcb` | `+0x8680` | `u64` | R/W | Last committed scaled timestamp (`r15`). |
| `prcb` | `+0x8688 + 8*idx` | `[u64; 256]` | R/W | Per-state cycle table indexed by `thread.u8[+0x7c]`. |
| `prcb` | `+0x86a8` | `u64` | R/W | Affinity-mismatch cycle accumulator. |
| `prcb` | `+0x86b0` | `*mut u64` | R | Optional per-QoS/execution-class cycle table base (nullable). |
| `prcb` | `+0x86b8` | `u32` | R | Fixed-point Q16.16 rate multiplier for updating `thread.u32[+0x50]`. |
| `prcb` | `+0x86dc` | `u8` | R | Enable flag for QPC cycle sampling (`0` skips both QPC samples). |
| `prcb` | `+0x86f8` | `u64` | R/W | Last committed raw QPC timestamp. |
| `prcb` | `+0x8700` | `u64` | R/W | Cumulative accounting-overhead raw QPC delta. |
| `prcb` | `+0x8778` | `u64` | R/W | Cumulative accounting-overhead scaled cycle delta. |
| `prcb` | `+0x8780 + 16*b + 8*c` | `[[u64; 2]; 4]` | R/W | Per-perf-bucket (`b in 0..=3`), per-core-class (`c in 0..=1`) overhead scaled cycles. |
| `prcb` | `+0x89b0` | `*const PerfA` | R | Optional perf descriptor A (nullable; `+0x210: u32 cap_perf`). |
| `prcb` | `+0x89b8` | `*const PerfB` | R | Optional perf descriptor B (nullable; `+0x50: u32 nom_perf`, `+0x70: u8 override_flag`, `+0x84: u32 override_perf`). |
| `prcb` | `+0x8a08` | `u8` | R | Heterogeneous core-class selector (`0` -> column 0, non-zero -> column 1). |
| `prcb` | `+0x8a6a` | `[u16; 3]` | R | Three ascending performance bucket thresholds classifying `perf` into `0..=3`. |
| `prcb` | `+0x8bb0` | `*const *const *mut u64` | R | Three-level process-cycle radix table base. |
| `thread` (`rdx`) | `+0x02` | `u8` | R | Accounting feature bitmask (`0x02` PMC, `0x08` affinity check, `0x10` state bucket, `0x20` energy/P-state, `0x40` toggle ctx, `0x80` radix table; also `0x04` triggers Step 3g). |
| `thread` | `+0x48` | `u64` | R/W | Thread `CycleTime` (updated by `+= delta_cycles`; returned). |
| `thread` | `+0x50` | `u32` | R/W | Saturating scaled quantum/charge counter. |
| `thread` | `+0x54` | `u32` | R | Secondary charge counter compared via `max(u32[+0x50], u32[+0x54])`. |
| `thread` | `+0x68` | `*mut u8` | R | Optional scheduling-group base (nullable). Node at `base + prcb.u32[+0xd8]`: `+0x00: u64 cycles`, `+0x70: u8 flags` (bit 1 = `0x02`), `+0x7c: u32 weight`, `+0x1a0: *mut Node parent`. |
| `thread` | `+0x74` | `u32` | R | Flags word (bit 10 = `0x400` forces kernel-time tick attribution). |
| `thread` | `+0x78` | `u32` | R | Flags word (bit 9 = `0x200` suppresses scheduling-group low-priority check). |
| `thread` | `+0x7c` | `u8` | R | Index into `prcb.u64[+0x8688 + 8*idx]`. |
| `thread` | `+0xc3` | `i8` | R | Signed thread priority (compared against signed `16` and `8`). |
| `thread` | `+0x168` | `*mut PmcBlk` | R | Optional PMC/profiling block (nullable; `+0x20: u64 active_mask`, `+0x30 + 0x18*i: u64 counter_val`). |
| `thread` | `+0x204` | `u8` | R | Execution/QoS class (`< 7` for `prcb+0x86b0`; `{2, 5, 6}` for secondary energy column). |
| `thread` | `+0x205` | `u8` | R | Sub-class index added to `prcb+0x86b0` slot index. |
| `thread` | `+0x220` | `*const Kproc` | R | Owning process pointer (`+0x190: u32 radix_tag`); compared against `image_base + 0xfcff00`. |
| `thread` | `+0x240` | `*const AffTbl` | R | Thread group-affinity table (`+0x08 + 8*group: u64 mask`). |
| `thread` | `+0x28c` | `u32` | R/W | Thread kernel-time tick counter. |
| `thread` | `+0x2dc` | `u32` | R/W | Thread user/sampled-time tick counter. |
| `thread` | `+0x3c8` | `*mut ToggleCtx` | R | Optional context (nullable; `+0x40: u8 active`, cleared to `0` in Phase 3 and set to `1` in Phase 4). |
| `thread` | `+0x44c` | `u32` | R | 32-bit user-sampling ratio mask (weight = `popcnt(mask)` out of 32). |
| `thread` | `+0x650` | `*const Owner` | R | Optional owning charge entity (nullable; `+0x688: *mut Acct` where `[+0x40/+0x48 + 16*b]` is atomically incremented). |
| `thread` | `+0x688` | `*mut Acct` | R | Optional energy/P-state accounting block (nullable): `+0x00 + 16*b + 8*c: u64 primary`, `+0x80 + 16*b + 8*c: u64 owner_mirror`, `+0xc0: u32 gen`, `+0xc4: u32 hist_mask`. |

#### Global RVAs & Architectural Fixed Addresses

| Address / RVA | Section | Width / Init | Meaning |
|---|---|---|---|
| `VA 0xFFFFF780_00000300` | `KUSER_SHARED_DATA` | `u64` | `QpcFrequency`; if `0`, tick conversion is skipped. |
| `VA 0xFFFFF780_00000360` | `KUSER_SHARED_DATA` | `u64` | `QpcInterruptTimeIncrement` (`mulhi` factor). |
| `VA 0xFFFFF780_00000369` | `KUSER_SHARED_DATA` | `u8` | `QpcInterruptTimeIncrementShift` (left-shift before `mulhi`). |
| `RVA 0x0e668f0` | `.data` | `u32` (`0x0c`) | Hardware PMC array length (`count`). |
| `RVA 0x0f10088` | `.data` | `u32` | Global energy-accounting epoch generation counter (`cur_gen`). |
| `RVA 0x0f104e0` | `.data` | `[u32; count]` | Hardware PMC index table passed to `rdpmc(ecx)`. |
| `RVA 0x0fc5374` | `ALMOSTRO` | `u32` (`0x5f5e100`) | Charge threshold (`100_000_000`) for selecting high/low QoS bucket. |
| `RVA 0x0fc53e0` | `ALMOSTRO` | `u32` (`0x01`) | Stride multiplier for `prcb+0x86b0` table. |
| `RVA 0x0fc6ad5` | `ALMOSTRO` | `u8` (`0`) | Tick-accounting enable flag. |
| `RVA 0x0fc6b1e` | `ALMOSTRO` | `u8` (`0`) | Callback enable flag gating `sub_14036cdd0(prcb, thread, delta, 0)`. |
| `RVA 0x0fc6c06` | `ALMOSTRO` | `i8` (`0`) | Right-shift count (`sign-extended`, masked `& 63` by `shr`) for tick reciprocal division. |
| `RVA 0x0fc6da0` | `ALMOSTRO` | `u32` (`0`) | When `0`, enables extra column-1 energy addition for `thread.u8[+0x204] in {2, 5, 6}`. |
| `RVA 0x0fc7358` | `ALMOSTRO` | `u64` (`0`) | Reciprocal multiplier for converting QPC-scaled interrupt time to clock ticks. |
| `RVA 0x0fcff00` | `CACHEALI` | Sentinel address | System/idle `KPROCESS` address excluded from QoS and affinity-mismatch accounting. |

#### Exact Control-Flow, Arithmetic & Return Semantics

Define helper `mulhi(a: u64, b: u64) -> u64 = ((u128::from(a) * u128::from(b)) >> 64) as u64`, `scale_qpc(prcb, qpc) = mulhi(prcb.u64[+0xb0], qpc.wrapping_shl((prcb.u8[+0xac] & 63) as u32))`, and `to_ticks(qpc) = mulhi(g_fc7358.u64, mulhi(KSD_360, qpc.wrapping_shl((KSD_369 & 63) as u32))) >> (g_fc6c06.i8 as u32 & 63)`.

1. **Entry:** Write `prcb.u8[+0x20] = 1`. Initialize `qpc1 = 0`, `ts1 = 0`, `delta = 0`.
2. **Phase 1 — First QPC & Tick Attribution:** If `prcb.u8[+0x86dc] != 0`:
   - `qpc1 = KeQueryPerformanceCounter(NULL)` (`0x36de20`).
   - `ts1 = scale_qpc(prcb, qpc1)`.
   - `delta = ts1.wrapping_sub(prcb.u64[+0x8680])`.
   - If `g_fc6ad5.u8 != 0` and `*(u64*)0xFFFFF780_00000300 != 0`:
     - `prev_qpc = prcb.u64[+0x86f8]`.
     - `delta_ticks = (to_ticks(qpc1) as u32).wrapping_sub(to_ticks(prev_qpc) as u32)`.
     - If `delta_ticks != 0`:
       - If `(thread.u32[+0x74] & 0x400) == 0` and `(((qpc1 >> 4) & 0x1f) as u32) < popcnt(thread.u32[+0x44c])`:
         - `prcb.u32[+0x8648] += delta_ticks`; `thread.u32[+0x2dc] += delta_ticks`.
       - Else:
         - `prcb.u32[+0x8644] += delta_ticks`; `thread.u32[+0x28c] += delta_ticks`.
       - If `thread != prcb.ptr[+0x18]`:
         - Let `inc_low = false`.
         - If `thread.i8[+0xc3] < 16` (signed) and `thread.ptr[+0x68] != NULL` and `(thread.u32[+0x78] & 0x200) == 0`:
           - Let `head = thread.ptr[+0x68] + (prcb.u32[+0xd8] as usize)`.
           - Walk `cur = head` via `cur.ptr[+0x1a0]`: if any node has `(cur.u8[+0x70] & 2) != 0`, set `inc_low = true`.
           - If not yet true, walk `cur = head` via `cur.ptr[+0x1a0]`: if any node has `cur.u32[+0x7c] != 0`, set `inc_low = true`.
         - If `!inc_low` and `thread.i8[+0xc3] < 8` (signed): `inc_low = true`.
         - If `inc_low`: `prcb.u32[+0x866c] += delta_ticks`.
3. **Phase 2 — Commit Primary Timestamps & Thread Counters:**
   - `prcb.u64[+0x86f8] = qpc1`; `prcb.u64[+0x8680] = ts1`.
   - `ret_cycles = thread.u64[+0x48].wrapping_add(delta)`; `thread.u64[+0x48] = ret_cycles`.
   - If `thread != prcb.ptr[+0x18]`:
     - `scaled = ((prcb.u32[+0x86b8] as u64).wrapping_mul(delta)) >> 16`.
     - `thread.u32[+0x50] = min_u64((thread.u32[+0x50] as u64).wrapping_add(scaled), 0xFFFF_FFFF) as u32`.
4. **Phase 3 — Flag-Driven Accounting (`flags = thread.u8[+0x02]`):**
   - **Master gate (`QUIRK-B98-001`):** If `(flags & 0xBE) == 0` (i.e., none of bits `1, 2, 3, 4, 5, 7` is set), skip ALL of Phase 3 (Steps 4a–4g), including bit `0x40`, `g_fc6b1e`, and `prcb+0x86b0`!
   - **4a (Bit `0x80`):** If `(flags & 0x80) != 0`:
     - `tag = thread.ptr[+0x220]->u32[+0x190]`, `hi = (tag >> 13) & 0x3ffff`, `slot = (tag >> 4) & 0x1ff`.
     - `msb = bsr(hi)` (`31 - hi.leading_zeros()`), `idx1 = msb.wrapping_sub(2)` (`u32` zero-extended), `idx2 = (1u32 << (msb & 31)) ^ hi`.
     - `l1 = prcb.ptr[+0x8bb0][idx1]`, `l2 = *(u64*)(l1 + 8*idx2 + 8)`, `l2[slot] += delta`.
     - `flags &= 0x7f`.
   - **4b (Bit `0x10`):** If `(flags & 0x10) != 0`:
     - `prcb.u64[+0x8688 + 8 * (thread.u8[+0x7c] as usize)] += delta`; `flags &= 0xef`.
   - **4c (Bit `0x20`):** If `(flags & 0x20) != 0`:
     - If `acct = thread.ptr[+0x688]` is non-null:
       - Compute `perf: u32`: if `p1 = prcb.ptr[+0x89b0]` is NULL or `p2 = prcb.ptr[+0x89b8]` is NULL -> `100`; else if `p2.u8[+0x70] != 0` -> `p2.u32[+0x84]`; else -> `min_u32(p2.u32[+0x50], p1.u32[+0x210])`.
       - Compute `bucket` in `0..=3`: smallest `i in 0..3` with `perf <= (prcb.u16[+0x8a6a + 2*i] as u32)`, else `3`.
       - `col = if prcb.u8[+0x8a08] != 0 { 8usize } else { 0usize }`.
       - `acct.u64[16*bucket + col] += delta`.
       - Epoch mask update: `cur_gen = g_f10088.u32`, `rec_gen = acct.u32[+0xc0]`. If `cur_gen <= rec_gen`: if `rec_gen - cur_gen < 32`, `acct.u32[+0xc4] |= 1u32 << (rec_gen - cur_gen)`. Else (`cur_gen > rec_gen`): `new_mask = if cur_gen - rec_gen < 32 { (acct.u32[+0xc4] << (cur_gen - rec_gen)) | 1 } else { 1 }`; write 64-bit `(cur_gen as u64) | ((new_mask as u64) << 32)` to `acct.u64[+0xc0]`.
       - If `g_fc6da0.u32 == 0` and `thread.u8[+0x204] in {2, 5, 6}`: `acct.u64[16*bucket + 8] += delta`.
       - If `owner = thread.ptr[+0x650]` is non-null:
         - `acct.u64[0x80 + 16*bucket + col] += delta`.
         - `owner_acct = owner.ptr[+0x688]`, `base_off = if col != 0 { 0x48 } else { 0x40 }`.
         - **Atomic (`lock add`):** `atomic_fetch_add_u64(owner_acct + base_off + 16*bucket, delta)`.
     - `flags &= 0xdf`.
   - **4d (Bit `0x40`):** If `(flags & 0x40) != 0` and `ctx = thread.ptr[+0x3c8]` is non-null: `ctx.u8[+0x40] = 0`.
   - **4e (Global hook):** If `g_fc6b1e.u8 != 0`: call `sub_14036cdd0(prcb, thread, delta, 0)` (`0x36cdd0`, 4 args).
   - **4f (Per-PRCB QoS table):** If `prcb.ptr[+0x86b0] != NULL` and `thread.ptr[+0x220] != image_base + 0xfcff00`:
     - `cls = thread.u8[+0x204] as u32`; if `cls < 7`:
       - `hi_bit = if max_u32(thread.u32[+0x50], thread.u32[+0x54]) >= g_fc5374.u32 { 1u32 } else { 0u32 }`.
       - `slot = (hi_bit + 2*cls).wrapping_mul(g_fc53e0.u32).wrapping_add(thread.u8[+0x205] as u32)`.
       - `prcb.ptr[+0x86b0][slot as usize] += delta`.
   - **4g (Remaining bits `flags & 0xBE != 0`, i.e., original `thread.u8[+0x02] & 0x0E != 0`):**
     - If `scb = thread.ptr[+0x68]` is non-null: walk `cur = scb + prcb.u32[+0xd8]` via `cur.ptr[+0x1a0]`, adding `cur.u64[+0x00] += delta`.
     - If `(thread.u8[+0x02] & 0x08) != 0` and `thread.ptr[+0x220] != image_base + 0xfcff00`:
       - `sub = prcb.ptr[+0xc0]`, `grp = sub.u16[+0x88] as usize`, `pmask = sub.u64[+0x80]`, `tmask = thread.ptr[+0x240]->u64[8*grp + 8]`.
       - If `(pmask & tmask) != pmask`: `prcb.u64[+0x86a8] += delta`.
     - If `thread.ptr[+0x168] != NULL`: call `sub_14036e4ec(thread)` (`0x36e4ec`, 1 arg).
5. **Phase 4 — Output Store & Accounting-Overhead Sample:**
   - If `out_scaled_ts != NULL`: `*out_scaled_ts = ts1`.
   - Initialize `qpc2 = 0`, `ts2 = 0`, `ovh_qpc = 0`, `ovh_cycles = 0`.
   - If `prcb.u8[+0x86dc] != 0`:
     - `qpc2 = KeQueryPerformanceCounter(NULL)`.
     - `ts2 = scale_qpc(prcb, qpc2)`.
     - `ovh_cycles = ts2.wrapping_sub(prcb.u64[+0x8680])`, `ovh_qpc = qpc2.wrapping_sub(prcb.u64[+0x86f8])`.
     - If `g_fc6ad5.u8 != 0` and `*(u64*)0xFFFFF780_00000300 != 0`:
       - `delta_ovh = (to_ticks(qpc2) as u32).wrapping_sub(to_ticks(prcb.u64[+0x86f8]) as u32)`.
       - If `delta_ovh != 0`: `prcb.u32[+0x8644] += delta_ovh`; `prcb.u32[+0x8650] += delta_ovh`.
   - `prcb.u64[+0x8700] += ovh_qpc`; `prcb.u64[+0x8778] += ovh_cycles`.
   - If `(thread.u8[+0x02] & 0x20) != 0`:
     - Recompute `perf` (default `100` if `p1 == NULL || p2 == NULL`), `bucket in 0..=3`, `c = (prcb.u8[+0x8a08] != 0) as usize`.
     - `prcb.u64[+0x8780 + 16*bucket + 8*c] += ovh_cycles`.
   - If `(thread.u8[+0x02] & 0x40) != 0` and `ctx = thread.ptr[+0x3c8]` is non-null: `ctx.u8[+0x40] = 1`.
   - `prcb.u64[+0x86f8] = qpc2`; `prcb.u64[+0x8680] = ts2`.
6. **Phase 5 — Hardware PMC Sampling (`rdpmc`):**
   - If `(thread.u8[+0x02] & 0x02) != 0`:
     - `pmc_blk = thread.ptr[+0x168]`, `mask = pmc_blk.u64[+0x20]`, `count = g_e668f0.u32`.
     - If `mask != 0` and `count != 0`:
       - For `i` in `0..count`: if `((1u64.wrapping_shl(i)) & mask) != 0` (exact loop uses `bit = 1; bit = bit.wrapping_add(bit)` each iteration, so `i >= 64` has `bit == 0`), read `rdpmc(g_f104e0[i])` into `pmc_blk.u64[+0x30 + 0x18*i]`.
7. **Phase 6 — Exit & Deferred Interrupt:**
   - Read `req = prcb.u8[+0x06]`; write `prcb.u8[+0x20] = 0`.
   - If `req != 0`: write `prcb.u8[+0x06] = 0`; call `HalRequestSoftwareInterrupt(2)` (`0x401ea0`, 1 arg: `DISPATCH_LEVEL`).
   - Return `ret_cycles`.

#### Quirks
- **`QUIRK-B98-001`:** Phase 3 is gated by `(thread.u8[+0x02] & 0xBE) != 0`, which excludes bit `0x40`. If `thread.u8[+0x02] == 0x40`, Phase 3 does NOT clear `thread.ptr[+0x3c8]->u8[+0x40] = 0`, whereas Phase 4 still writes `1`.
- **`QUIRK-B98-002`:** When `g_fc6da0 == 0` and `thread.u8[+0x204] in {2, 5, 6}` while `prcb.u8[+0x8a08] != 0`, `acct.u64[16*bucket + 8]` receives `delta` twice (once for primary column 1, once for the secondary class addition).

#### Concrete Test Vectors
- **V1.1 (Disabled QPC):** `prcb[+0x86dc] = 0`, `prcb[+0x06] = 0`, `thread[+0x48] = 500`, `thread[+0x02] = 0`, `out_scaled_ts = &out` -> returns `500`, `*out = 0`, `prcb[+0x20] = 0`, `prcb[+0x86f8] = 0`, `prcb[+0x8680] = 0`, zero callees invoked.
- **V1.2 (Scaled QPC + Saturation + State Bucket + SW Interrupt):** `prcb[+0x86dc] = 1`, `prcb[+0xac] = 0`, `prcb[+0xb0] = 0x8000_0000_0000_0000` (0.5), `prcb[+0x8680] = 100`, `prcb[+0x86b8] = 0x20000` (2.0), `g_fc6ad5 = 0`, `g_fc6b1e = 0`, `prcb[+0x86b0] = NULL`, `prcb[+0x06] = 1`, `thread != prcb[+0x18]`, `thread[+0x48] = 1000`, `thread[+0x50] = 0xFFFF_FF00`, `thread[+0x02] = 0x10`, `thread[+0x7c] = 3`, `prcb[+0x86a0] = 50`; QPC mock returns `2000` then `2020` -> `ts1 = 1000`, `delta = 900`, `thread[+0x48] = 1900`, `thread[+0x50]` saturates to `0xFFFF_FFFF`, `prcb[+0x86a0] = 950`, `*out = 1000`, `ts2 = 1010`, `prcb[+0x8700] += 20`, `prcb[+0x8778] += 10`, `prcb[+0x86f8] = 2020`, `prcb[+0x8680] = 1010`, `prcb[+0x06] = 0`, calls `HalRequestSoftwareInterrupt(2)`, returns `1900`.
- **V1.3 (`QUIRK-B98-001`):** `thread[+0x02] = 0x40`, `thread[+0x3c8] = &ctx` (`ctx[+0x40] = 7`), `prcb[+0x86dc] = 0` -> Phase 3 skipped (no intermediate write of `0`), Phase 4 writes `ctx[+0x40] = 1`.

---

### `NT-BATCH98-0002` — `sub_14051bc08` (`.text`, `0x51bc08..0x51c1a2`, 1,434 B `.pdata` / 1,433 B nat, `argc = 2`, `preserve_rax = 0`)

- **Purpose:** Verifies integrity of a kernel memory region described by `entry` using a fast 31-bit rolling rotate-XOR checksum followed by a secondary 128-bit hash (`sub_14051aa1c`). On mismatch, optionally validates/faults in each 4 KiB page at `DISPATCH_LEVEL` via `ctx.ptr[+0x468]` (through `0xbe8a60`), records the first violation into `ctx`, and optionally decrypts & verifies the protected context payload (invoking `sub_140be6384` on self-check mismatch).
- **Exact Signature:**
  `fn(ctx: *mut PgCtx, entry: *const PgEntry) -> ()`

#### Exact Structure Byte Offsets & Widths

| Base | Offset | Width | Access | Meaning / Contract |
|---|---:|---|---|---|
| `ctx` (`rcx`) | `+0x468` | `u64` (fn ptr) | R | Indirect page-probe routine passed in **`rax`** to thunk `0xbe8a60(page: u64, flags: u32 = 0) -> NTSTATUS`. |
| `ctx` | `+0x588` | `*mut PgReport` | R | Violation report buffer (`+0x00: u64 ctx_va`, `+0x10: u32 end_off`, `+0x18: u64 xor_diff`). |
| `ctx` | `+0x804` | `u32` | R | End byte offset of self-encrypted region in `ctx`. |
| `ctx` | `+0x834` | `u32` | R | Initial left-rotation count `rot` for 31-bit checksum. |
| `ctx` | `+0x838` | `u64` | R | Initial accumulator & mixing seed `seed`. |
| `ctx` | `+0x848` | `u32` | R/W | Scanned-work counter (`+= len` before fast pass, `+= (len << 4)` after 128-bit pass). |
| `ctx` | `+0x918` | `u32` | R/W | Violation-recorded latch (`0` = clean, set to `1` on first recorded mismatch). |
| `ctx` | `+0x920` | `u64` | W | Obfuscated `ctx` address: `(ctx as u64).wrapping_add(0xA3A0_3F58_91C8_B4E8)`. |
| `ctx` | `+0x928` | `u64` | W | Obfuscated `entry` address: `(entry as u64).wrapping_add(0xB3B7_4BDE_E445_3415)`. |
| `ctx` | `+0x930` | `u64` | W | Sign-extended `entry.i32[+0x00] as i64 as u64`. |
| `ctx` | `+0x938` | `u64` | W | Region base pointer `entry.u64[+0x08]`. |
| `ctx` | `+0x9d8` | `u32` | R | Mode flags: decrypt gate requires bit 29 (`0x2000_0000`) == 0 AND bit 0 (`0x1`) == 1. |
| `ctx` | `+0x9dc` | `u32` | R/W | Feature flags: bit 6 (`0x40`) enables IRQL-2 page validation; bit 21 (`0x0020_0000`) gates and is cleared by self-decryption. |
| `ctx` | `+0xa74` | `u32` | R | Start byte offset of self-encrypted region in `ctx`. |
| `ctx` | `+0xa78` | `u64` | R | Initial key/state `k` for self-decryption loop. |
| `ctx` | `+0xa80` | `u64` | R | Expected post-decryption key/checksum compared against final `k`. |
| `entry` (`rdx`) | `+0x00` | `i32` | R | Entry type/tag (`== 0` participates in Phase 1 `no_pagein`; sign-extended into `ctx+0x930`). |
| `entry` | `+0x08` | `*const u8` | R | Region base virtual address `base`. |
| `entry` | `+0x10` | `u32` | R | Region byte length `len`. |
| `entry` | `+0x14` | `u32` | R | Expected 31-bit rolling checksum. |
| `entry` | `+0x18` | `[u8; 16]` | R | Expected 128-bit digest (`u32[+0x18] != 0` also participates in Phase 1 `no_pagein`). |
| `entry` | `+0x28` | `u32` | R | Entry flags: bit 2 (`0x04`) skips entry immediately; bit 0 (`0x01`) sets Phase 2 `no_pagein`. |

#### Global RVAs
None (all state is accessed through `ctx` and `entry`).

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Skip Gate:** If `(entry.u32[+0x28] & 0x04) != 0`, return immediately.
2. **Fast 31-Bit Rolling Checksum:**
   - `base = entry.ptr[+0x08]`, `len = entry.u32[+0x10]`, `ctx.u32[+0x848] += len`.
   - `rot = ctx.u32[+0x834]`, `seed = ctx.u64[+0x838]`, `acc = seed`, `p = base`.
   - (Non-semantic `prefetchnta` every `0x40` bytes over `[base, base + len)`.)
   - **128-byte blocks (`blocks = len >> 7`):** Repeat `blocks` times:
     - Repeat 8 times: `acc = (acc ^ *(u64*)p).rotate_left(rot & 63)`; `acc = (acc ^ *(u64*)(p + 8)).rotate_left(rot & 63)`; `p += 16`.
     - Re-key `rot`: `d = ((p as u64).wrapping_sub(base as u64)) ^ seed`; `x = d ^ d.rotate_left(17)`; `prod = u128::from(x) * u128::from(0x7010_0080_0400_2001u64)`; `t = ((prod as u32) ^ ((prod >> 64) as u32) ^ rot) & 0x3f`; `rot = if t != 0 { t } else { 1 }`.
   - **Remaining 8-byte words (`rem = len & 0x7f`; `words = rem >> 3`):** Repeat `words` times: `acc = (acc ^ *(u64*)p).rotate_left(rot & 63)`; `p += 8`; `rem -= 8`.
   - **Remaining bytes (`rem` in `0..7`):** Repeat `rem` times: `acc = (acc ^ (*(u8*)p as u64)).rotate_left(rot & 63)`; `p += 1`.
   - **31-bit fold:** `chk: u32 = ((acc as u32) ^ ((acc >> 31) as u32) ^ ((acc >> 62) as u32)) & 0x7FFF_FFFF`.
3. **Helper Procedure `ValidatePages(ctx, base, len, no_pagein) -> bool` (returns `true` if mismatch is suppressed):**
   - If `len == 0` or `(ctx.u32[+0x9dc] & 0x40) == 0`: return `false`.
   - `old_irql = read_cr8() as u8`; `write_cr8(2)`.
   - `page = (base as u64) & !0xFFF`; `end_last = ((base as u64).wrapping_add(len as u64).wrapping_sub(1)) | 0xFFF`.
   - Loop over `page` stepping by `0x1000` until `(page - 1) == end_last`:
     - Call `st = thunk_0xbe8a60(rax = ctx.ptr[+0x468], rcx = page, rdx = 0)`.
     - If `st == 0xC000022D` (`STATUS_RETRY`):
       - If `no_pagein != 0`: `write_cr8(old_irql)`; return `false`.
       - If `old_irql <= 1`: `write_cr8(old_irql)`; `_ = *(volatile u8*)page`; `_ = read_cr8()`; `write_cr8(2)`; retry same `page`.
       - Else (`old_irql > 1`): advance to next page.
     - Else if `(st as i32) < 0`: `write_cr8(old_irql)`; return `false`.
     - Else: advance to next page.
   - `write_cr8(old_irql)`; return `true`.
4. **Helper Procedure `RecordViolation(ctx, entry, write_xor_diff, chk)`:**
   - If `write_xor_diff` and `ctx.u32[+0x918] == 0`:
     - `ctx.ptr[+0x588]->u64[+0x18] = (entry.u32[+0x14] as u64) ^ (chk as u64)`.
   - If `ctx.u32[+0x918] != 0`: return.
   - `ctx.u64[+0x920] = (ctx as u64).wrapping_add(0xA3A0_3F58_91C8_B4E8)`.
   - `ctx.u64[+0x928] = (entry as u64).wrapping_add(0xB3B7_4BDE_E445_3415)`.
   - `ctx.u64[+0x930] = (entry.i32[+0x00] as i64) as u64`.
   - `ctx.u64[+0x938] = entry.u64[+0x08]`.
   - `f9d8 = ctx.u32[+0x9d8]`; `ctx.u32[+0x918] = 1`.
   - If `(f9d8 & 0x2000_0000) == 0` and `(ctx.u32[+0x9dc] & 0x0020_0000) != 0` and `(f9d8 & 1) != 0`:
     - `off = ctx.u32[+0xa74]`, `end_off = ctx.u32[+0x804]`, `seed = ctx.u64[+0x838]`, `k = ctx.u64[+0xa78]`.
     - `n_qwords = (end_off.wrapping_sub(off)) >> 3`, `q = ctx + (off as usize)`.
     - Repeat `n_qwords` times: `v = (*(u64*)q) ^ k`; `*(u64*)q = v`; `k = k.rotate_right((k & 0x3f) as u32).wrapping_add(v ^ seed) ^ 0xefa`; `q += 8`.
     - `ctx.u32[+0x9dc] &= !0x0020_0000`.
     - If `k != ctx.u64[+0xa80]`:
       - `rpt = ctx.ptr[+0x588]`; `rpt.u64[+0x00] = ctx as u64`; `rpt.u32[+0x10] = ctx.u32[+0x804]`.
       - (If `ctx.u32[+0x918] == 0` [unreachable here]: `rpt.u64[+0x18] = ctx.u64[+0xa80] ^ k`.)
       - Call `sub_140be6384(ctx, 0, k, 0x100)` (`0xbe6384`, 4 args).
5. **Phase 1 Check:** If `chk != entry.u32[+0x14]`:
   - `no_pagein = if entry.u32[+0x00] == 0 && entry.u32[+0x18] != 0 { 1 } else { 0 }`.
   - If `!ValidatePages(ctx, base, len, no_pagein)`: call `RecordViolation(ctx, entry, true, chk)`.
6. **Phase 2 — Secondary 128-Bit Hash Check:**
   - Re-read `len = entry.u32[+0x10]`. If `len == 0`, return immediately (does not add `len << 4`).
   - Call `sub_14051aa1c(ctx, entry.ptr[+0x08], len, &mut digest_16)` (`0x51aa1c`, 4 args).
   - Compare 16 bytes `digest_16[0..16]` against `entry[+0x18..+0x28]`.
   - If mismatch:
     - `no_pagein = entry.u32[+0x28] & 1`.
     - If `!ValidatePages(ctx, entry.ptr[+0x08], len, no_pagein)`: call `RecordViolation(ctx, entry, false, 0)`.
   - `ctx.u32[+0x848] = ctx.u32[+0x848].wrapping_add(len << 4)` and return.

#### Quirks
- Phase 1 and Phase 2 compute `no_pagein` differently (`entry[+0x00] == 0 && entry[+0x18] != 0` vs `entry[+0x28] & 1`), and only Phase 1 writes `rpt.u64[+0x18] = expected ^ chk`.
- Both `ValidatePages` sites invoke `0xbe8a60` with `rax = ctx.ptr[+0x468]` as an implicit target register.

#### Concrete Test Vectors
- **V2.1 (Skip flag):** `entry[+0x28] = 4`, `ctx[+0x848] = 100` -> returns immediately; `ctx[+0x848]` stays `100`.
- **V2.2 (8-byte exact match):** `ctx[+0x834] = 1`, `ctx[+0x838] = 0`, `ctx[+0x848] = 0`, `entry[+0x28] = 0`, `entry[+0x10] = 8`, region `u64 = 0x4000_0001`, `entry[+0x14] = 3`; `acc = 0x8000_0002`, folded `chk = (0x8000_0002 ^ 1) & 0x7FFF_FFFF = 3` (matches!). With matching 16-byte digest from `0x51aa1c`: `ctx[+0x848] = 8 + 128 = 136`, `ctx[+0x918]` remains `0`.
- **V2.3 (Checksum mismatch without page probe):** Same 8-byte region (`chk = 3`) with `entry[+0x14] = 0x10`, `entry[+0x00] = -5`, `ctx[+0x918] = 0`, `ctx[+0x9dc] = 0`, `ctx[+0x9d8] = 0` -> writes `rpt.u64[+0x18] = 0x13`, `ctx[+0x920] = ctx + 0xA3A0_3F58_91C8_B4E8`, `ctx[+0x928] = entry + 0xB3B7_4BDE_E445_3415`, `ctx[+0x930] = 0xFFFF_FFFF_FFFF_FFFB`, `ctx[+0x938] = base`, `ctx[+0x918] = 1`; proceeds to `0x51aa1c` and adds `128` to `ctx[+0x848]`.

---

### `NT-BATCH98-0003` — `sub_1403b3574` (`.text`, `0x3b3574..0x3b39f9`, 1,157 B `.pdata` / 1,156 B nat, **`argc = 9` `GT4`**, `preserve_rax = 0`)

- **Purpose:** Allocates a DMA common buffer for a HAL DMA domain (`domain`), preferring contiguous physical memory (with optional confidential-computing bounce/mark via `g_fc0ee0`) and falling back to MDL page allocation for remapped domains (`domain_type == 2` or `>= 3`), maps through the IOMMU dispatch table (`g_fc0d98`) when required, and registers the buffer via `sub_1403b4404`.
- **Exact Signature:**
  `fn(domain: *mut DmaDomain, min_phys_ptr: *const u64, max_phys_ptr: *const u64, byte_len: u32, use_2mb_pages: u8, cache_type_ptr: *const u32, preferred_node: u32, out_logical_addr: *mut u64, out_va: *mut *mut u8) -> NTSTATUS`

#### Exact Structure Byte Offsets & Widths

| Base | Offset | Width | Access | Meaning / Contract |
|---|---:|---|---|---|
| `domain` (`rcx`) | `+0x10` | `u64` | R | Domain upper physical address limit (`max_phys`); passed directly to MDL allocators, clamped with `*max_phys_ptr` for contiguous alloc & IOMMU map. |
| `domain` | `+0x18` | `u64` | R | Default physical boundary/alignment passed to `MmAllocateContiguousMemoryEx`. |
| `domain` | `+0x20` | `u8` | R | Default cacheability boolean (`0` = non-cached, non-zero = cached) when `cache_type_ptr == NULL`. |
| `domain` | `+0x28` | `*mut IommuDomain` | R | Underlying IOMMU domain object passed as arg1 to `g_fc0d98` vtable callbacks. |
| `domain` | `+0x30` | `u32` | R | Translation type: `0` = direct/untranslated, `1` = identity IOMMU map, `2` = contiguous-first with remapped-MDL fallback, other (`>= 3`) = remapped MDL only. |
| `domain` | `+0x38` | `*mut DomainExt` | R | Optional extension object (nullable); if non-null, writes `u8[+0x20c] = 1`. |
| `iommu_vtbl` (`*g_fc0d98`) | `+0x38` | fn ptr | R | Remapped IOMMU map: `fn(iommu_dom, 3, *const Desc, 0, *const u64 min, *const u64 max, *mut u64 io_addr) -> NTSTATUS` (7 args). |
| `iommu_vtbl` | `+0x40` | fn ptr | R | Remapped IOMMU unmap: `fn(iommu_dom, logical_addr: u64, page_count: u64) -> NTSTATUS` (3 args). |
| `iommu_vtbl` | `+0x48` | fn ptr | R | Identity IOMMU map: `fn(iommu_dom, 3, *const Desc) -> NTSTATUS` (3 args). |
| `iommu_vtbl` | `+0x50` | fn ptr | R | Identity IOMMU unmap: `fn(iommu_dom, *const Desc) -> NTSTATUS` (2 args). |
| Stack `Desc` (`0x18` B) | `+0x00` | `u32` | W | Descriptor kind: `1` for contiguous physical range, `0` for MDL. |
| Stack `Desc` | `+0x08` | `u64` | W | Physical base address (`mdl == NULL`) or `mdl` pointer (`mdl != NULL`). |
| Stack `Desc` | `+0x10` | `u64` | W | Byte length `aligned_len as u64` (`mdl == NULL`); low `u32` zeroed for MDL. |

#### Global RVAs

| RVA | Section | Width / Init | Meaning |
|---|---|---|---|
| `0x0024fa0` | `.rdata` | ASCII string | `"Marking common buffer as..."` passed as arg1 to `sub_1404fcd98`. |
| `0x0fc0d98` | `.data` | `*const IommuVtbl` | Global HAL IOMMU function-pointer table. |
| `0x0fc0ee0` | `.data` | `u8` | Confidential-computing / shared-memory conversion enable flag gating `sub_140708cf4` + `sub_1404fcd98`. |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Length Alignment & Domain Acquire:**
   - `aligned_len = (byte_len.wrapping_add(0xfff)) & 0xffff_f000`; `mdl_flags = 0x15u32`; `need_iommu_direct = false`; `need_iommu_remap = false`; `iommu_direct_done = false`; `iommu_remap_done = false`; `mdl = NULL`; `va = NULL`; `orig_va = NULL`.
   - `st = sub_1403b4518(domain)` (`0x3b4518`, 1 arg). If `st < 0`, return `st` immediately (without calling `0x3f75bc`).
   - If `domain.ptr[+0x38] != NULL`: `domain.ptr[+0x38]->u8[+0x20c] = 1`.
2. **Bounds & Cache Type Validation:**
   - `min_phys = if min_phys_ptr != NULL { *min_phys_ptr } else { 0 }`.
   - `max_phys = domain.u64[+0x10]`; if `max_phys_ptr != NULL`: `max_phys = min_u64(max_phys, *max_phys_ptr)`.
   - `cache_type = if domain.u8[+0x20] != 0 { 1u32 } else { 0u32 }`.
   - If `cache_type_ptr != NULL`:
     - `cache_type = *cache_type_ptr`.
     - If `cache_type != 0 && cache_type != 1`: set `st = 0xC000000D` (`STATUS_INVALID_PARAMETER`) and jump to Cleanup.
3. **Protection & Optional 2 MiB Large-Page Alignment:**
   - `boundary = domain.u64[+0x18]`; `protect = if cache_type != 0 { 0x04u32 } else { 0x204u32 }`.
   - If `(use_2mb_pages & 1) != 0`:
     - `aligned_len = (aligned_len.wrapping_add(0x1f_ffff)) & 0xffe0_0000`.
     - Find smallest `cl in 1..=63` with `(1u64 << cl) >= (aligned_len as u64)`; `boundary = 1u64 << cl`; `mdl_flags = 0x65`.
4. **Allocation Path Selection (`domain_type = domain.u32[+0x30]`):**
   - If `domain_type == 0`: `contig_flags = 0`, proceed to Step 5.
   - Else if `domain_type == 1`: `contig_flags = 0`, `need_iommu_direct = true`, proceed to Step 5.
   - Else if `domain_type == 2`: `contig_flags = 1`, proceed to Step 5.
   - Else (`domain_type >= 3`): jump directly to Step 6 (MDL path) with `flags = mdl_flags` (preserving bit `0x10`).
5. **Contiguous Allocation:**
   - `alloc_len = aligned_len as u64`; `io_size = alloc_len`; `contig_va = NULL`.
   - `st = MmAllocateContiguousMemoryEx(&mut io_size, min_phys, max_phys, boundary, preferred_node, protect, 0, 0x446c6148 /* 'HalD' */, contig_flags, &mut contig_va)` (`0x3b4590`, 10 args).
   - If `st >= 0`:
     - If `g_fc0ee0.u8 != 0` and `io_size == alloc_len`:
       - `orig_va = contig_va`.
       - `st2 = sub_140708cf4(orig_va, aligned_len, &mut contig_va, &mut extra_out)` (`0x708cf4`, 4 args).
       - `va = contig_va`.
       - `ret_log = sub_1404fcd98(&g_24fa0, orig_va, io_size, va, extra_out)` (`0x4fcd98`, 5 args).
       - If `st2 < 0`: call `MmFreeContiguousMemory(ret_log)` (`0x3f7b40`; see `QUIRK-B98-003`), set `st = st2`, jump to Cleanup.
     - Else: `va = contig_va`.
     - If `io_size == alloc_len`: jump to Step 7.
     - Else: call `MmFreeContiguousMemory(va)` (`0x3f7b40`), `va = NULL`.
   - Contiguous failed or partial: `va = NULL`. If `domain.u32[+0x30] != 2`, set `st = 0xC000009A` (`STATUS_INSUFFICIENT_RESOURCES`) and jump to Cleanup. Otherwise clear bit 4 (`flags = mdl_flags & !0x10`) and fall through to Step 6.
6. **MDL Allocation & Mapping:**
   - `need_iommu_remap = true`; `alloc_len = aligned_len as u64`.
   - If `preferred_node == 0x8000_0000`:
     - `mdl = MmAllocatePagesForMdlEx(min_phys, domain.u64[+0x10], 0, alloc_len, cache_type, flags)` (`0x3b52d0`, 6 args; note unclamped `domain.u64[+0x10]`).
   - Else:
     - `mdl = MmAllocateNodePagesForMdlEx(min_phys, domain.u64[+0x10], 0, alloc_len, cache_type, preferred_node, flags)` (`0x3b5330`, 7 args).
   - If `mdl == NULL`: set `st = 0xC000009A`, jump to Cleanup.
   - `va = MmMapLockedPagesSpecifyCache(mdl, 0, cache_type, NULL, 0, 0x4000_0010)` (`0x2348d0`, 6 args).
7. **Physical Address, IOMMU Mapping & Domain Registration:**
   - If `va == NULL`: set `st = 0xC000009A`, jump to Cleanup.
   - `addr = MmGetPhysicalAddress(va)` (`0x2f3560`, 1 arg).
   - Build `desc`: if `mdl == NULL`, `desc = { kind: 1, ptr: addr, len: alloc_len }`; else `desc = { kind: 0, ptr: mdl, len_lo: 0 }`.
   - If `need_iommu_remap`:
     - Call `st = _guard_dispatch_icall(rax = (*g_fc0d98).ptr[+0x38])(domain.ptr[+0x28], 3, &desc, 0, &min_phys, &max_phys, &mut addr)` (7 args).
     - If `st < 0`, jump to Cleanup; else `iommu_remap_done = true`.
   - Else if `need_iommu_direct`:
     - Call `st = _guard_dispatch_icall(rax = (*g_fc0d98).ptr[+0x48])(domain.ptr[+0x28], 3, &desc)` (3 args).
     - If `st < 0`, jump to Cleanup; else `iommu_direct_done = true`.
   - Call `st = sub_1403b4404(mdl, va, addr, domain, 1u8, orig_va)` (`0x3b4404`, 6 args).
   - If `st >= 0`: `*out_logical_addr = addr`; `*out_va = va`; return `st`.
   - Else (`st < 0`):
     - If `iommu_direct_done`: call `_guard_dispatch_icall(rax = (*g_fc0d98).ptr[+0x50])(domain.ptr[+0x28], &desc)` (2 args).
     - Else if `iommu_remap_done`: call `_guard_dispatch_icall(rax = (*g_fc0d98).ptr[+0x40])(domain.ptr[+0x28], addr, alloc_len >> 12)` (3 args).
8. **Cleanup:**
   - Call `sub_1403f75bc(domain)` (`0x3f75bc`, 1 arg).
   - If `va != NULL`:
     - If `mdl != NULL`: call `MmUnmapLockedPages(va, mdl)` (`0x2ffa70`), then `sub_1403f8ee0(mdl, 0, 0, 0)` (`0x3f8ee0`), then `ExFreePoolWithTag(mdl, 0)` (`0xb80870`).
     - Else: call `MmFreeContiguousMemory(va)` (`0x3f7b40`).
   - Else if `mdl != NULL`:
     - Call `sub_1403f8ee0(mdl, 0, 0, 0)` (`0x3f8ee0`), then `ExFreePoolWithTag(mdl, 0)` (`0xb80870`).
   - Return `st`.

#### Quirks
- **`QUIRK-B98-003`:** When `g_fc0ee0 != 0` and `sub_140708cf4` returns `< 0`, `MmFreeContiguousMemory` is invoked with the `u64` return value (`rax`) of `sub_1404fcd98`, and Cleanup also frees `va` (`contig_va`) if non-null.
- MDL allocation passes unclamped `domain.u64[+0x10]` as `HighAddress`, whereas contiguous allocation and IOMMU mapping use `min(domain.u64[+0x10], *max_phys_ptr)`.

#### Concrete Test Vectors
- **V3.1 (Invalid cache type):** `0x3b4518` -> `0`, `*cache_type_ptr = 2` -> calls `0x3f75bc(domain)`, returns `0xC000000D`.
- **V3.2 (Direct contiguous success):** `domain[+0x30] = 0`, `domain[+0x20] = 1`, `byte_len = 0x1001`, `use_2mb_pages = 0`, `cache_type_ptr = NULL`, `g_fc0ee0 = 0` -> rounds length to `0x2000`, passes `protect = 0x04`, `tag = 0x446c6148`, `flags = 0`; maps VA `0xFFFF8000_00100000` / PA `0x100000`; registers via `0x3b4404(NULL, va, 0x100000, domain, 1, NULL)` -> writes `*out_logical_addr = 0x100000`, `*out_va = va`, returns `0`.
- **V3.3 (2 MiB alignment & power-of-2 boundary):** `byte_len = 0x400001`, `use_2mb_pages = 1` -> 4 KiB round `0x401000` -> 2 MiB round `0x600000` -> smallest `1 << cl >= 0x600000` gives `cl = 23`, `boundary = 0x800000`, `mdl_flags = 0x65`.

---

### `NT-BATCH98-0004` — `sub_1408111dc` (`PAGE`, `0x8111dc..0x8115e0`, 1,028 B `.pdata` / 1,027 B nat, **`argc = 7` `GT4`**, `preserve_rax = 0`)

- **Purpose:** Specialized `SdbQueryDataExTagID` implementation hardwired to query the `L"Policy"` data sub-entry under `parent_tag_id` in an AppCompat SDB database (`pdb`), returning its registry-typed payload (`REG_NONE`, `REG_SZ`, `REG_BINARY`, `REG_DWORD`, or `REG_QWORD`), byte size, type code, and resolved `TAGID`.
- **Exact Signature:**
  `fn(pdb: *mut Pdb, parent_tag_id: u32, ignored_name: *const u16, out_data_type: *mut u32, out_buf: *mut u8, io_buf_size: *mut u32, out_tag_id: *mut u32) -> u32` (Win32 error code)

#### Exact Structure Byte Offsets & Widths
`pdb` is an opaque handle forwarded to SDB helpers. Caller out-pointers (`out_data_type`, `io_buf_size`, `out_tag_id`) are each nullable `*mut u32` (`+0x00: u32`).

#### Global RVAs

| RVA | Section | Initial Content | Meaning |
|---|---|---|---|
| `0x0013e98` | `.rdata` | `u16 = 0x0000` (`L""`) | Empty UTF-16LE fallback string when `REG_SZ` entry has no `0x601e` tag. |
| `0x003cd48` | `.rdata` | `"The entry 0x%x contains ..."` | Log format string (line `0x1c2e`: missing value tag for non-`REG_SZ`). |
| `0x003cd98` | `.rdata` | `"The entry 0x%x contains ..."` | Log format string (line `0x1c05`: `REG_SZ` string pointer NULL). |
| `0x003cdc8` | `.rdata` | `"The entry 0x%x contains ..."` | Log format string (line `0x1c13`: `REG_BINARY` data pointer NULL). |
| `0x003cdf8` | `.rdata` | `"The entry 0x%x does not ..."` | Log format string (line `0x1bca`: missing `0x4018` value-type tag). |
| `0x003ce30` | `.rdata` | `"The entry 0x%x contains ..."` | Log format string (line `0x1bef`: unsupported value type). |
| `0x003ce68` | `.rdata` | `"One of lpBuffer or lpcbB..."` | Log format string (line `0x1b8d`: both `out_buf` and `io_buf_size` NULL). |
| `0x003cea0` | `.rdata` | `"Cannot allocate temporar..."` | Log format string (line `0x1b99`: temporary buffer OOM). |
| `0x003cee0` | `.rdata` | `"SdbQueryDataExTagID"` | Function name passed as arg2 to logger `0x943e5c`. |
| `0x0af4b50` | `PAGE` | UTF-16LE `L"Policy\0"` | Specialized query path overriding `arg3`. |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Parameter Validation:** If `out_buf == NULL && io_buf_size == NULL`, call `sub_140943e5c(1, &g_3cee0, 0x1b8d, &g_3ce68)` (4 args) and return `0x57` (`ERROR_INVALID_PARAMETER`).
2. **Temporary Buffer Allocation:** Let `name_ptr = &g_af4b50` (`L"Policy"`), `char_count = wcslen(name_ptr) + 1` (`7`). Call `tmp_buf = sub_1409416a4(pdb, char_count * 2)` (`0x9416a4`, allocates `rdx = 14` B; `rcx` passes `pdb`). If `tmp_buf == NULL`, call `sub_140943e5c(1, &g_3cee0, 0x1b99, &g_3cea0, name_ptr)` (5 args) and return `0x8` (`ERROR_NOT_ENOUGH_MEMORY`).
3. **Path Traversal (`\`-separated):** Initialize `cur_tag = parent_tag_id`, `cur = name_ptr`. Loop:
   - `slash = wcschr(cur, 0x5c)` (`0x501530`).
   - If `slash == NULL`: call `hr = sub_140286480(tmp_buf, char_count, cur)` (`0x286480`, 3 args); if `hr < 0`, set `err = 0x7a`, free `tmp_buf` via `sub_140940fe4(_, tmp_buf)` (`0x940fe4`), return `0x7a`; `cur = NULL`.
   - Else: `seg = (slash - cur) / 2`; call `hr = sub_140471adc(tmp_buf, char_count, cur, seg)` (`0x471adc`, 4 args); if `hr < 0`, set `err = 0x7a`, free `tmp_buf`, return `0x7a`; `tmp_buf[seg] = 0`; `cur = slash + 2`.
   - `cur_tag = sub_140ada194(pdb, cur_tag, 0x700f, 0x6001, tmp_buf, 0)` (`0xada194`, 6 args).
   - Continue while `cur != NULL && *cur != 0 && cur_tag != 0`.
   - If `cur_tag == 0`: free `tmp_buf`, return `0x490` (`ERROR_NOT_FOUND`).
4. **Type & Value Lookup:**
   - `type_tag = sub_140943cbc(pdb, cur_tag, 0x4018)` (`0x943cbc`, 3 args).
   - If `type_tag == 0`: log `sub_140943e5c(1, &g_3cee0, 0x1bca, &g_3cdf8, cur_tag)` (5 args); set `data_type = 0, data_size = 0, err = 0`, jump to Step 6.
   - `data_type = sub_140942d78(pdb, type_tag, 0)` (`0x942d78`, 3 args); `data_size = 0`.
   - If `data_type == 0`: `err = 0`, jump to Step 6.
   - Map `data_type` -> `val_tag_type`: `1 -> 0x601e`, `3 -> 0x9005`, `4 -> 0x4019`, `11 -> 0x5007`. Otherwise log `sub_140943e5c(1, &g_3cee0, 0x1bef, &g_3ce30, cur_tag, data_type)` (6 args), free `tmp_buf`, return `0x54e` (`ERROR_INTERNAL_DB_CORRUPTION`).
   - `val_tag = sub_140943cbc(pdb, cur_tag, val_tag_type)`.
   - If `val_tag == 0`:
     - If `data_type == 1`: `src_ptr = &g_13e98`, `data_size = 2`, `err = 0`, jump to Step 5.
     - Else: log `sub_140943e5c(1, &g_3cee0, 0x1c2e, &g_3cd48, cur_tag)` (5 args), free `tmp_buf`, return `0x490`.
   - Extract payload:
     - `data_type == 1`: `src_ptr = sub_140943718(pdb, val_tag)` (`0x943718`, 2 args); if `NULL`, log `(1, &g_3cee0, 0x1c05, &g_3cd98, cur_tag, val_tag)` (6 args), free `tmp_buf`, return `0x490`; `data_size = (wcslen(src_ptr) * 2 + 2) as u32`.
     - `data_type == 3`: `data_size = sub_140943ba0(pdb, val_tag)` (`0x943ba0`, 2 args); `src_ptr = sub_140943694(pdb, val_tag)` (`0x943694`, 2 args); if `NULL`, log `(1, &g_3cee0, 0x1c13, &g_3cdc8, cur_tag, val_tag)` (6 args), free `tmp_buf`, return `0x490`.
     - `data_type == 4`: `dw = sub_140942d78(pdb, val_tag, 0)`; `src_ptr = &dw`, `data_size = 4`.
     - `data_type == 11`: `qw = sub_140814b5c(pdb, val_tag, 0)` (`0x814b5c`, 3 args); `src_ptr = &qw`, `data_size = 8`.
5. **Copy Payload (`err = 0`):** If `data_size != 0`:
   - If `out_buf == NULL || io_buf_size == NULL || *io_buf_size < data_size`: `err = 0x7a` (`ERROR_INSUFFICIENT_BUFFER`).
   - Else: call `RtlCopyMemory(out_buf, src_ptr, (*io_buf_size) as usize)` (`0x6c3640`; see `QUIRK-B98-004`).
6. **Out-Parameters & Cleanup:**
   - If `io_buf_size != NULL`: `*io_buf_size = data_size`.
   - If `out_data_type != NULL`: `*out_data_type = data_type`.
   - If `out_tag_id != NULL`: `*out_tag_id = cur_tag`.
   - Call `sub_140940fe4(_, tmp_buf)` (`0x940fe4`), return `err`.

#### Quirks
- **`QUIRK-B98-004`:** When copying payload (`*io_buf_size >= data_size`), `RtlCopyMemory` is invoked with `len = *io_buf_size` (the caller's full buffer size), NOT `data_size`, before `*io_buf_size` is overwritten with `data_size`. Callers passing `*io_buf_size > data_size` cause an over-read past `src_ptr` (including past the stack `u32`/`u64` locals for `REG_DWORD`/`REG_QWORD`).
- `arg3` (`r8`) is completely ignored; the queried name is fixed to `L"Policy"` (`0xaf4b50`).

#### Concrete Test Vectors
- **V4.1 (Null buffer & size):** `out_buf = NULL, io_buf_size = NULL` -> logs line `0x1b8d`, returns `0x57`.
- **V4.2 (`REG_DWORD` hit):** `cur_tag = 0x100`, `data_type = 4`, `dw = 0xCAFEBABE`, `*io_buf_size = 4` -> writes `0xCAFEBABE` into `out_buf`, sets `*io_buf_size = 4`, `*out_data_type = 4`, `*out_tag_id = 0x100`, frees `tmp_buf`, returns `0`.
- **V4.3 (`REG_SZ` empty fallback + size query):** `data_type = 1`, `val_tag = 0`, `out_buf = NULL`, `io_buf_size = &sz` -> sets `*io_buf_size = 2`, `*out_data_type = 1`, `*out_tag_id = 0x100`, frees `tmp_buf`, returns `0x7a`.

---

### `NT-BATCH98-0005` — `sub_140c20980` (`INIT`, `0xc20980..0xc20d0e`, 910 B `.pdata` / 909 B nat, `argc = 4`, `preserve_rax = 0`)

- **Purpose:** Parses the global ACPI HMAT table (`g_f8fc68`) into a caller-supplied flat output buffer containing a 24-byte header followed by packed Type 0 (Memory Proximity Domain, 12 B/entry), Type 1 (System Locality Latency/Bandwidth, variable length), and Type 2 (Memory Side Cache, 40 B/entry, sorted via `qsort`) sections.
- **Exact Signature:**
  `fn(unused_arg1: u64, out_buf: *mut u8, out_buf_len: u32, out_written_len: *mut u32) -> NTSTATUS`

#### Exact Structure Byte Offsets & Widths

| Structure | Offset | Width | Access | Meaning / Contract |
|---|---:|---|---|---|
| ACPI HMAT (`*g_f8fc68`) | `+0x04` | `u32` | R | Total table byte length (`table_end = table + len`). |
| ACPI HMAT | `+0x08` | `u8` | R | Table revision (`< 2` skips subtable types `0` and `1`). |
| ACPI HMAT | `+0x28` | subtables | R | First HMAT subtable (`+0x00: u16 type`, `+0x04: u32 length`). |
| Subtable Type 0 | `+0x08` | `u16` | R | Flags (bit 0 copied to output `+0x00`). |
| Subtable Type 0 | `+0x0c` | `u32` | R | Initiator proximity domain -> output `u32[+0x04]`. |
| Subtable Type 0 | `+0x10` | `u32` | R | Memory proximity domain -> output `u32[+0x08]`. |
| Subtable Type 1 | `+0x08` | `u8` | R | Bits `0..3` = data kind (`0..=3`, else `0xC014000F`) -> output `u32[+0x04]`; bits `4..5` -> output `u8[+0x08]` bits `0..1`. |
| Subtable Type 1 | `+0x09` | `u8` | R | Copied to output `u8[+0x09]`. |
| Subtable Type 1 | `+0x0a` | `u8` | R | Copied to output `u8[+0x0a]`. |
| Subtable Type 1 | `+0x0c` | `u32` | R | Initiator count `m` -> passed to `0x558c90` and output `u32[+0x0c]`. |
| Subtable Type 1 | `+0x10` | `u32` | R | Target count `n` -> passed to `0x558c90` and output `u32[+0x10]`. |
| Subtable Type 1 | `+0x18` | `u64` | R | Base unit -> output `u64[+0x18]`. |
| Subtable Type 1 | `+0x20` | `[u8; entry_sz - 0x28]` | R | Variable matrix payload copied to output `+0x20`. |
| Subtable Type 2 | `+0x08` | `u32` | R | Memory proximity domain -> passed to `0x559260` and output `u32[+0x04]`. |
| Subtable Type 2 | `+0x10` | `u64` | R | Cache size -> output `u64[+0x08]`. |
| Subtable Type 2 | `+0x18` | `u32` | R | Four 4-bit nibbles unpacked into output `u32[+0x10, +0x14, +0x18, +0x1c]`. |
| Subtable Type 2 | `+0x1a` | `u16` | R | Zero-extended into output `u32[+0x20]` (note overlap with bits `16..31` of `+0x18`). |
| Output Header (`out_buf`) | `+0x00/+0x04/+0x08` | `3 x u32` | W | `cnt0`, `cnt1`, `cnt2` (entry counts per section). |
| Output Header | `+0x0c/+0x10/+0x14` | `3 x u32` | W | Byte offsets: `0x18`, `0x18 + sz0`, `0x18 + sz0 + sz1`. |
| Output Type 0 (`0x0c` B) | `+0x00/+0x04/+0x08` | `u16`, `u32`, `u32` | W | Flag bit 0 (`+0x00`), initiator domain (`+0x04`), memory domain (`+0x08`). |
| Output Type 1 (`entry_sz` B) | `+0x00..+0x20+payload` | variable | W | `+0x00: u32 entry_sz`, `+0x04: u32 kind`, `+0x08..+0x0a: 3 x u8`, `+0x0c: u32 m`, `+0x10: u32 n`, `+0x18: u64 base_unit`, `+0x20: payload` (`entry_sz - 0x28` B). |
| Output Type 2 (`0x28` B) | `+0x00..+0x27` | `40 B` | W | `+0x00: u32 group`, `+0x04: u32 domain`, `+0x08: u64 size`, `+0x10/+0x14/+0x18/+0x1c: 4 x u32 nibbles`, `+0x20: u32 attr1a`, `+0x24: u32 0`. |

#### Global RVAs

| RVA | Section | Meaning |
|---|---|---|
| `0x0c20030` | `INIT` | Native `qsort` comparator for 40-byte Type 2 entries (passed as `image_base + 0xc20030` to `qsort`). |
| `0x0f8fc68` | `.data` | `*const AcpiHmat` global pointer to cached ACPI HMAT table. |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Size Computation:** Call `st = sub_140558d00(*g_f8fc68, &mut sz0, &mut sz1, &mut sz2, &mut total_sz)` (`0x558d00`, 5 args).
   - If `st < 0`: jump to Error Zeroing (`Step 5`).
   - If `out_buf_len == 0`:
     - If `out_written_len != NULL`: `*out_written_len = total_sz`, return `st`.
     - Else: return `0xC000000D` (`STATUS_INVALID_PARAMETER`).
   - If `out_buf_len < total_sz`: set `st = 0xC0000023` (`STATUS_BUFFER_TOO_SMALL`), jump to Error Zeroing (`Step 5`).
2. **Initialize Buffer:** `memset(out_buf, 0, total_sz as usize)` (`0x6c3a40`). Write header offsets: `out_buf.u32[+0x0c] = 0x18`, `out_buf.u32[+0x10] = 0x18 + sz0`, `out_buf.u32[+0x14] = 0x18 + sz0 + sz1`. Set cursors `p0 = out_buf + 0x18`, `p1 = out_buf + 0x18 + sz0`, `p2_base = out_buf + 0x18 + sz0 + sz1`, `p2 = p2_base`, `cnt0 = cnt1 = cnt2 = 0`.
3. **Subtable Loop:** Start `sub = table + 0x28`, `end = table + table.u32[+0x04]`:
   - Stop if `sub + 8 > end` or `sub.u32[+0x04] < 8` or `sub + sub.u32[+0x04] > end`.
   - If `table.u8[+0x08] < 2` and `sub.u16[+0x00] <= 1`: advance `sub += sub.u32[+0x04]`, continue.
   - Switch `sub.u16[+0x00]`:
     - `0`: write 12-byte entry at `p0`, `p0 += 12`, `cnt0 += 1`.
     - `1`: call `st2 = sub_140558c90(sub.u32[+0x0c], sub.u32[+0x10], &mut entry_sz)` (`0x558c90`, 3 args); if `st2 < 0` or `(sub.u8[+0x08] & 0xf) > 3`, set `st = 0xC014000F` and jump to Step 5. Populate `p1` fields, call `RtlCopyMemory(p1 + 0x20, sub + 0x20, (entry_sz as u64).wrapping_sub(0x28))` (`0x6c3640`), `p1 += p1.u32[+0x00]`, `cnt1 += 1`.
     - `2`: call `st2 = nb_fast_sub_140559260(sub.u32[+0x08], &mut grp_u16)` (`0x559260`, 2 args); if `st2 < 0`, set `st = 0xC0000260` and jump to Step 5. Populate 40-byte entry at `p2`, `p2 += 40`, `cnt2 += 1`.
     - Other: ignore.
   - Advance `sub += sub.u32[+0x04]`.
4. **Finalize & Sort:** Write `out_buf.u32[+0x00/+0x04/+0x08] = cnt0, cnt1, cnt2`. If `cnt2 > 1`, call `qsort(p2_base, cnt2 as usize, 0x28, image_base + 0xc20030)` (`0x5004c0`, 4 args). If `out_written_len != NULL`, `*out_written_len = total_sz`. Return `0`.
5. **Error Zeroing:** If `out_buf_len != 0`: call `memset(out_buf, 0, out_buf_len as usize)`; if `out_written_len != NULL`, write **`*out_written_len = out_buf_len`** (see `QUIRK-B98-005`). Return `st`.

#### Quirks
- **`QUIRK-B98-005`:** On any error path where `out_buf_len != 0` — including `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`) — `*out_written_len` is written with `out_buf_len` (the caller's undersized capacity), NOT `total_sz`. Callers must pass `out_buf_len == 0` to query `total_sz`.

#### Concrete Test Vectors
- **V5.1 (Size query):** `0x558d00` returns `0` with `total_sz = 0x60`; `out_buf_len = 0, out_written_len = &w` -> `*w = 0x60`, returns `0`. Same with `out_written_len = NULL` -> returns `0xC000000D`.
- **V5.2 (`QUIRK-B98-005` undersized):** `out_buf_len = 0x20 < 0x60` -> zeroes `out_buf[0..0x20]`, writes `*w = 0x20`, returns `0xC0000023`.
- **V5.3 (Rev-2 HMAT with 1x Type 0 + 1x Type 2):** Type 0 (`flags=3, init=1, mem=2`) + Type 2 (`dom=2, size=0x200000, attr=0x4321, word1a=0x40`, `0x559260(2)->grp=5`) -> header `[1, 0, 1, 0x18, 0x24, 0x24]`, Type 0 `[1, 1, 2]`, Type 2 `[5, 2, 0x200000, 1, 2, 3, 4, 0x40, 0]`, `*w = 0x4c`, `qsort` skipped (`cnt2 == 1`), returns `0`.

---

### `NT-BATCH98-0006` — `sub_140699aa4` (`.text`, `0x699aa4..0x699df0`, 844 B `.pdata` / 843 B nat, `argc = 4`, `preserve_rax = 0`)

- **Purpose:** Evaluates `SdbpCheckApplicationType` by reporting WIL feature usage (if bit 4 of `g_fc43d8` is clear) and iterating over the 16-entry attribute-mapping table at `g_e0ed40`, matching every SDB tag present under `entry_tag_id` against the corresponding attribute in `attr_list`.
- **Exact Signature:**
  `fn(out_match: *mut u32, pdb: *mut Pdb, entry_tag_id: u32, attr_list: *const AttrList) -> u32` (`1` = evaluation succeeded, `0` = error)

#### Exact Structure Byte Offsets & Widths

| Base | Offset | Width | Access | Meaning / Contract |
|---|---:|---|---|---|
| `out_match` (`rcx`) | `+0x00` | `u32` | W | Cleared to `0` at entry; set to `matched` (`0` or `1`) on successful completion. |
| `attr_list` (`r9`) | `+0x08` | `u64` | R | Element stride in bytes (arg1 to checked-multiply `sub_1404490f0`). |
| `attr_list` | `+0x10` | `u64` | R | Number of elements `attr_count`. |
| `attr_list` | `+0x28` | `u64` (ptr) | R | Base pointer to element array. |
| `AttrElem` (`*cand`) | `+0x00` | `u16` | R | Attribute ID compared against `g_e0ed40[i].attr_id`. |
| `AttrElem` | `+0x08` | `u32` / `u64` / `*const u16` | R | Attribute payload (`u32` for `0x4045`, `u64` for `0x5014..0x5019`, `*const u16` for string tags). |
| `g_e0ed40[i]` (`0x40` B) | `+4*i` | `u16`, `u16` | R | Pair `(sdb_tag: u16, attr_id: u16)` for `i in 0..16`. |

#### Global RVAs

| RVA | Section | Initial Content / Meaning |
|---|---|---|
| `0x003cb88` | `.rdata` | `"Failed to find Attribute..."` (log format string, line `0x143c`). |
| `0x003cbb8` | `.rdata` | `"SdbpCheckApplicationType"` (log function name). |
| `0x00df7a8` | `.rdata` | WIL feature descriptor pointer struct passed to `0x53e1b4` and `0x53e244`. |
| `0x0e0ed40` | `.data` | 16-entry `(u16 sdb_tag, u16 attr_id)` table (`0x40` bytes). |
| `0x0fc43d8` | `.data` | `u32` WIL feature cached state (bit 4 = `0x10` suppresses usage reporting). |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Init & WIL Feature Reporting:** `*out_match = 0`; `matched = 1u32`. Read `st = g_fc43d8.u32`. If `(st & 0x10) == 0`: let `v: u64 = (st | 1) as u64`; call `sub_14053e1b4(&g_df7a8, v, 3, 1)` (`0x53e1b4`, 4 args) and `sub_14053e244(v, 3, &g_df7a8)` (`0x53e244`, 3 args).
2. **Table Scan (`i` from `0` to `15`, byte offset `4*i`):**
   - `sdb_tag = g_e0ed40[i].sdb_tag`, `attr_id = g_e0ed40[i].attr_id`.
   - `tag_id = sub_140943cbc(pdb, entry_tag_id, sdb_tag as u32)` (`0x943cbc`, 3 args). If `tag_id == 0`, continue.
   - Linear scan `j` in `0..attr_list.u64[+0x10]`:
     - `off = 0u64`; `hr = sub_1404490f0(attr_list.u64[+0x08], j, &mut off)` (`0x4490f0`, 3 args).
     - `cand = if hr < 0 { 0 } else { let b = attr_list.u64[+0x28]; let p = b.wrapping_add(off); if p < b { 0 } else { p } }`.
     - Read `*(u16*)cand` (`QUIRK-B98-006`): if equal to `attr_id`, break with `found = cand`.
   - **If not found (or `found == NULL`):**
     - If `sdb_tag == 0x6001`: continue (missing `TAG_NAME` is non-fatal and leaves `matched` unchanged).
     - Call `parent_tag = sub_140943d30(pdb, entry_tag_id)` (`0x943d30`, 2 args).
     - If `(parent_tag as u16) == 0x7060`: set `matched = 0`, continue.
     - Else: log `sub_140943e5c(1, &g_3cbb8, 0x143c, &g_3cb88)` (4 args) and return `0`.
   - **If found:** Dispatch on `sdb_tag` to compute `ok: u32` (any `NULL` / `-1` read or unknown tag returns `0` immediately):
     - `0x6001, 0x6011, 0x6029, 0x602a, 0x602b, 0x6042, 0x6048`: `s = sub_140943718(pdb, tag_id)`; if `NULL` return `0`; `ok = sub_140942e14(s, found.ptr[+0x08])`.
     - `0x6044`: `s = sub_140943718(pdb, tag_id)`; if `NULL` return `0`; `ok = sub_140816a4c(s, found.ptr[+0x08])`.
     - `0x6046`: `s = sub_140943718(pdb, tag_id)`; if `NULL` return `0`; `ok = sub_140816874(s, found.ptr[+0x08])`.
     - `0x4045`: `v = sub_140942d78(pdb, tag_id, 0xFFFF_FFFF)`; if `v == 0xFFFF_FFFF` return `0`; `ok = (v == found.u32[+0x08]) as u32`.
     - `0x5014, 0x5017`: `v = sub_140814b5c(pdb, tag_id, u64::MAX)`; if `v == u64::MAX` return `0`; `ok = sub_140816c08(v, found.u64[+0x08])`.
     - `0x5015, 0x5018`: `v = sub_140814b5c(pdb, tag_id, u64::MAX)`; if `v == u64::MAX` return `0`; `ok = sub_140816a04(v, found.u64[+0x08])`.
     - `0x5016, 0x5019`: `v = sub_140814b5c(pdb, tag_id, u64::MAX)`; if `v == u64::MAX` return `0`; `ok = sub_140816bc0(v, found.u64[+0x08])`.
     - Any other `sdb_tag`: return `0`.
   - Update `matched = if matched != 0 && ok != 0 { 1 } else { 0 }`. (Does NOT short-circuit on `matched == 0`.)
3. **Completion:** `*out_match = matched`; return `1`.

#### Quirks
- **`QUIRK-B98-006`:** Inside the `attr_list` scan loop, `*(u16*)cand` is dereferenced before checking `cand != NULL`, so an arithmetic overflow from `0x4490f0` would fault on a real NULL dereference; valid callers never overflow. Also, the loop intentionally continues evaluating remaining entries after `matched` becomes `0`.

#### Concrete Test Vectors
- **V6.1 (No tags present, WIL cached):** `g_fc43d8 = 0x10`, all 16 `0x943cbc` calls return `0` -> skips WIL calls, writes `*out_match = 1`, returns `1`.
- **V6.2 (`0x4045` DWORD mismatch):** `0x4045` yields `0x10` vs `found.u32[+0x08] = 0x20`, all other tags absent -> writes `*out_match = 0`, returns `1`.
- **V6.3 (Missing attribute on non-`0x7060` parent):** `sdb_tag = 0x4045` found in PDB, `attr_count = 0`, `0x943d30` returns `0x7001` -> logs line `0x143c`, leaves `*out_match = 0`, returns `0`.

---

### `NT-BATCH98-0007` — `sub_1409e92b4` (`PAGE`, `0x9e92b4..0x9e95c5`, 785 B `.pdata` / 784 B nat, **`argc = 5` `GT4`**, `preserve_rax = 0`)

- **Purpose:** Parses WMI provider `WMIREGGUIDW` flags and instance-name metadata (either a static list of counted UTF-16LE names or a single base name) out of `reg_info_base[0..reg_info_size]` and populates a `WMI_INSTANCESET` descriptor (`inst_set`).
- **Exact Signature:**
  `fn(reg_guid: *const WmiRegGuid, reg_info_base: *const u8, reg_info_size: u32, inst_set: *mut WmiInstanceSet, provider_id: u32) -> NTSTATUS`

#### Exact Structure Byte Offsets & Widths

| Base | Offset | Width | Access | Meaning / Contract |
|---|---:|---|---|---|
| `reg_guid` (`rcx`) | `+0x10` | `u32` | R | Input flags: `0x01` expensive, `0x04` static name list, `0x08` base name, `0x20` PDO base name, `0x40` event-only, `0x1000` trace-subflag, `0x80000` traced GUID. |
| `reg_guid` | `+0x14` | `u32` | R | Instance count `count`. |
| `reg_guid` | `+0x18` | `u32` | R | Byte offset into `reg_info_base` of first counted UTF-16LE string (`+0x00: u16 byte_len`, `+0x02: [u16; byte_len/2]`). |
| `inst_set` (`r9`) | `+0x10` | `u32` | R/W | Output flags: clears bits `{0, 1, 2, 15, 17}` (`& 0xFFFD_7FF8`) then sets translated flags. |
| `inst_set` | `+0x48` | `u32` | W | Receives `count` (`reg_guid.u32[+0x14]`). |
| `inst_set` | `+0x4c` | `u32` | W | Cleared to `0`. |
| `inst_set` | `+0x50` | `u32` | W | Receives `provider_id` (`arg5`). |
| `inst_set` | `+0x58` | `*mut u8` | W | Allocated names block (`'Wmip'`, `POOL_FLAG_PAGED = 0x100`): base-name mode = `{ u32 base_idx, [u16] nul_str }`; static-list mode = `{ [*mut u16; count], packed_nul_strs... }`. |

#### Global RVAs
None.

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Header Init & Flag Translation:**
   - `count = reg_guid.u32[+0x14]`; `inst_set.u32[+0x48] = count`; `inst_set.u32[+0x4c] = 0`; `inst_set.u32[+0x50] = provider_id`.
   - `of = inst_set.u32[+0x10] & 0xFFFD_7FF8`; `inst_set.u32[+0x10] = of`.
   - If `(reg_guid.u32[+0x10] & 0x01) != 0`: `of |= 0x04`; `inst_set.u32[+0x10] = of`.
   - If `(reg_guid.u32[+0x10] & 0x80000) != 0`: `of |= 0x1000`; `inst_set.u32[+0x10] = of`; if `(reg_guid.u32[+0x10] & 0x1000) != 0`: `of |= 0x80000`; `inst_set.u32[+0x10] = of`.
   - If `(reg_guid.u32[+0x10] & 0x40) != 0`: `of |= 0x8000`; `inst_set.u32[+0x10] = of`.
2. **Branch A — Static Instance Name List (`(reg_guid.u32[+0x10] & 0x04) != 0`):**
   - **Pass 1 (size & validation):** `total_alloc = 1u64`, `max_wchars = 0u64`, `cur_off: u64 = reg_guid.u32[+0x18] as u64`.
     - For `i` in `0..count`:
       - Let `off32 = cur_off as u32`. Fail with `0xC000000D` if `off32 > reg_info_size` or `(off32 & 1) != 0` or `off32 == 0`.
       - `p = reg_info_base + (off32 as usize)`. Fail with `0xC000000D` if `(*(u16*)p as u32).wrapping_add(off32) > reg_info_size` or `p == NULL`.
       - `w = (*(u16*)p as u64) >> 1`; `max_wchars = max(max_wchars, w)`; `total_alloc += 2*w + 0x16`.
       - Checked advance: `n1 = w + 1` (if `< 1` -> `0xC0000095`); `adv = n1.checked_mul(2)` (overflow -> `0xC0000095`); `next = cur_off.checked_add(adv)` (overflow -> `0xC0000095`); `cur_off = next`.
   - Allocate `out_blk = ExAllocatePool2(0x100, total_alloc, 0x70696d57)` (`0xb800f0`). If `NULL`, return `0xC000009A`.
   - `inst_set.u32[+0x10] |= 0x02`; `inst_set.ptr[+0x58] = out_blk`.
   - Allocate `tmp = ExAllocatePool2(0x100, 2 * max_wchars + 2, 0x70696d57)`. If `NULL`, return `0xC000009A` (leaving `out_blk` attached; see `QUIRK-B98-007`).
   - **Pass 2 (copy & format):** `src = reg_info_base + (reg_guid.u32[+0x18] as usize)`, `dst = out_blk + 8 * (count as usize)`.
     - For `i` in `0..count`:
       - `((u64*)out_blk)[i] = dst as u64`.
       - `w = (*(u16*)src as u64) >> 1`; `src += 2`.
       - Call `sub_140471adc(tmp, max_wchars + 1, src, w)` (`0x471adc`, 4 args).
       - Call `st = sub_1409e95cc(reg_guid, tmp, w + 7, dst)` (`0x9e95cc`, 4 args). If `st < 0`, call `ExFreePoolWithTag(tmp, 0)` (`0xb80870`) and return `st`.
       - `dst += (wcslen(dst) + 1) * 2`; `src += 2 * w`.
   - Call `ExFreePoolWithTag(tmp, 0)` and return `0`.
3. **Branch B — Base Instance Name (`(in_flags & 0x04) == 0 && (in_flags & 0x08) != 0`):**
   - `off = reg_guid.u32[+0x18]`, `p = if off == 0 { NULL } else { reg_info_base + (off as usize) }`.
   - Fail with `0xC000000D` if `off > reg_info_size` or `(off & 1) != 0` or `p == NULL` or `(*(u16*)p as u32).wrapping_add(off) > reg_info_size`.
   - `w = (*(u16*)p as u64) >> 1`.
   - Allocate `blk = ExAllocatePool2(0x100, 2 * w + 6, 0x70696d57)`. If `NULL`, return `0xC000009A`.
   - Call `sub_140471adc(blk + 4, w + 1, p + 2, w)`.
   - `blk.u32[+0x00] = sub_1409ed990(reg_guid, blk + 4)` (`0x9ed990`, 2 args).
   - `inst_set.ptr[+0x58] = blk`; `of = inst_set.u32[+0x10] | 0x01`; `inst_set.u32[+0x10] = of`.
   - If `(reg_guid.u32[+0x10] & 0x20) != 0`: `inst_set.u32[+0x10] = of | 0x20000`.
   - Return `0`.
4. **Branch C — Neither `0x04` nor `0x08`:** Return `0`.

#### Quirks
- **`QUIRK-B98-007`:** `total_alloc` starts at `1`, so even `count == 0` in static-list mode allocates a 1-byte `out_blk` and 2-byte `tmp`. If the second `ExAllocatePool2` fails, `out_blk` remains attached to `inst_set.ptr[+0x58]` and is not freed.

#### Concrete Test Vectors
- **V7.1 (Base name + PDO + event-only):** `in_flags = 0x68`, `count = 3`, `off = 0x20`, `reg_info_size = 0x40`, `provider_id = 0x99`, `inst_set[+0x10] = 0xFFFF_FFFF`, string at `+0x20` = `{ u16 4, L"AB" }`, `0x9ed990` -> `7` -> allocates 10 B, writes `blk.u32[+0x00] = 7` + `L"AB\0"`, sets `inst_set[+0x10] = 0xFFFF_FFF9`, `inst_set[+0x48] = 3`, `inst_set[+0x4c] = 0`, `inst_set[+0x50] = 0x99`, returns `0`.
- **V7.2 (Odd offset rejected):** `in_flags = 0x08`, `off = 0x21` -> returns `0xC000000D`.
- **V7.3 (Static list `count = 0`):** `in_flags = 0x04`, `count = 0` -> allocates 1 B `out_blk`, sets `inst_set[+0x10] |= 2`, allocates & frees 2 B `tmp`, returns `0`.

---

### `NT-BATCH98-0008` — `sub_140714c4c` (`PAGE`, `0x714c4c..0x714f28`, 732 B `.pdata` / 731 B nat, `argc = 0`, `preserve_rax = 0`)

- **Purpose:** Captures a 256-byte (16-bucket) latency histogram snapshot from global kernel statistics structures, converts elapsed time to milliseconds and an auxiliary tick accumulator to nanoseconds, and (when `g_e65c60 != 0`) computes per-bucket count/nanosecond deltas, cumulative median bucket threshold, mean latency, log/bucket summaries via `sub_140714a90`, and rolls the snapshot forward.
- **Exact Signature:**
  `fn() -> ()`

#### Exact Structure Byte Offsets & Widths

| Base | Offset | Width | Access | Meaning / Contract |
|---|---:|---|---|---|
| `root` (`*g_e65df0`) | `+0x00` | `*mut Inner` | R | Inner bucket-array container. |
| `root` | `+0x08` | `u64` | R/W | Previous timestamp (100 ns units); updated to `now` only when `g_e65c60 != 0`. |
| `inner` (`root->[+0x00]`) | `+0x00` | `*const [BucketPair; 16]` | R | Live 256-byte bucket array (each `BucketPair`: `+0x00: u64 count`, `+0x08: u64 raw_ticks`). |
| `inner` | `+0x08` | `*mut [BucketPair; 16]` | R/W | Previous 256-byte bucket snapshot. |
| `inner` | `+0x10` | `u64` | R/W | Auxiliary tick counter read and reset to `0`. |

#### Global RVAs (all `.data`)

| RVA | Width | Access | Meaning |
|---|---|---|---|
| `0x0e65c50` | `*mut [BucketPair; 16]` | R | Pointer to working 256-byte snapshot copy (`cur_snap`). |
| `0x0e65c58` | `u64` | W | Latest timestamp `now` returned by `sub_140432ce0(1)`. |
| `0x0e65c60` | `u8` | R | Active-stats enable flag (`0` skips reset, delta math, and snapshot roll-forward). |
| `0x0e65c70` | `*mut [u64; 16]` | R | Pointer to output array of 16 bucket count deltas. |
| `0x0e65c78` | `*mut [u64; 16]` | R | Pointer to output array of 16 bucket nanosecond deltas. |
| `0x0e65c90` | `u16` | R/W | Count-delta write cursor (part of 80-byte block `0xe65c90..0xe65cdf` zeroed when `g_e65c60 != 0`; ends at `16`). |
| `0x0e65c92` | `u16` | R/W | Nanosecond-delta write cursor (ends at `16`). |
| `0x0e65c98` | `i64` | R/W | `total_count` = sum of 16 bucket count deltas. |
| `0x0e65ca0` | `i64` | R/W | `total_ns` = sum of 16 bucket nanosecond deltas. |
| `0x0e65ca8` | `i64` | W | `avg_ns` = `if total_count > 0 { total_ns / total_count } else { 0 }` (signed `idiv`). |
| `0x0e65cb0` | `u64` | R/W | `extra_ns` = `sub_140581e6c(old_inner_q10, 1_000_000_000, g_e65de0)`. |
| `0x0e65cb8` | `u64` | W | `sub_140714a90(g_e65cb0)`. |
| `0x0e65cc0` | `u64` | W | `sub_140714a90(avg_ns as u64)`. |
| `0x0e65cc8` | `u64` | W | Median bucket threshold `g_e65d60[k]` for first `k in 0..16` with signed `cum >= total_count / 2`. |
| `0x0e65cd0` | `u64` | W | `elapsed = now.wrapping_sub(root.u64[+0x08])`. |
| `0x0e65cd8` | `u64` | W | `elapsed / 10_000` (exact unsigned division via magic reciprocal `/10` then `/1000`). |
| `0x0e65d60` | `[u64; 16]` | R | Static 16-entry bucket threshold lookup table. |
| `0x0e65de0` | `u64` | R | QPC frequency divisor passed as arg3 to `sub_140581e6c`. |
| `0x0e65df0` | `*mut Root` | R | Global pointer to `root`. |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. If `g_e65c60.u8 != 0`: call `memset(&g_e65c90, 0, 0x50)` (`0x6c3a40`).
2. Copy 256 bytes from `(*g_e65df0)->[+0x00]->[+0x00]` to `*g_e65c50`.
3. Read `raw_extra = (*g_e65df0)->[+0x00]->u64[+0x10]`, write `0` to `inner.u64[+0x10]`, store `g_e65cb0 = sub_140581e6c(raw_extra, 0x3b9aca00, g_e65de0)` (`0x581e6c`, 3 args).
4. `now = sub_140432ce0(1u8)` (`0x432ce0`, 1 arg); `g_e65c58 = now`; `elapsed = now.wrapping_sub((*g_e65df0)->u64[+0x08])`; `g_e65cd0 = elapsed`; `g_e65cd8 = elapsed / 10_000` (exact unsigned quotient).
5. If `g_e65c60.u8 == 0`: return.
6. `(*g_e65df0)->u64[+0x08] = now`.
7. For `i` in `0..16`:
   - `d_cnt = cur_snap[i].count.wrapping_sub(prev_buckets[i].count)`.
   - `d_raw = cur_snap[i].raw_ticks.wrapping_sub(prev_buckets[i].raw_ticks)`.
   - `d_ns = sub_140581e6c(d_raw, 0x3b9aca00, g_e65de0)`.
   - `(*g_e65c70)[g_e65c90 as usize] = d_cnt`; `g_e65c98 += d_cnt`; `g_e65c90 += 1`.
   - `(*g_e65c78)[g_e65c92 as usize] = d_ns`; `g_e65ca0 += d_ns`; `g_e65c92 += 1`.
8. Median scan: `cum = 0i64`, `half = g_e65c98 / 2` (signed truncation toward zero). For `k` in `0..16`: `cum = cum.wrapping_add((*g_e65c70)[k] as i64)`; if `cum >= half`, set `g_e65cc8 = g_e65d60[k]` and break.
9. Mean: `avg = if g_e65c98 > 0 { g_e65ca0 / g_e65c98 } else { 0 }` (signed `idiv`); `g_e65ca8 = avg`.
10. Summaries: `g_e65cc0 = sub_140714a90(avg as u64)` (`0x714a90`, 1 arg); `g_e65cb8 = sub_140714a90(g_e65cb0)`.
11. Copy 256 bytes from `*g_e65c50` into `(*g_e65df0)->[+0x00]->[+0x08]` (`prev_buckets`) and return.

#### Quirks
- `elapsed / 10_000` is unsigned, whereas `total_count / 2` and `total_ns / total_count` use signed 64-bit `idiv` (safe against `i64::MIN / -1` because the divisor is `2` or guarded by `total_count > 0`).

#### Concrete Test Vectors
- **V8.1 (`g_e65c60 == 0`):** `root[+0x08] = 100_000`, `inner[+0x10] = 500`, `0x581e6c` -> `50_000`, `0x432ce0(1)` -> `350_000` -> copies 256 B to `cur_snap`, clears `inner[+0x10] = 0`, writes `g_e65cb0 = 50_000`, `g_e65c58 = 350_000`, `g_e65cd0 = 250_000`, `g_e65cd8 = 25`; leaves `root[+0x08] = 100_000` and `prev_buckets` untouched.
- **V8.2 (`g_e65c60 == 1`):** Same setup; `live_buckets[2] = (10, 400)`, `live_buckets[5] = (6, 600)`, others `(0, 0)`, `prev_buckets` all zero, `0x581e6c(ticks, ...)` = `100 * ticks` -> `g_e65c90 = g_e65c92 = 16`, `g_e65c98 = 16`, `g_e65ca0 = 100_000`, `half = 8`, `cum` hits `10 >= 8` at `k = 2` -> `g_e65cc8 = g_e65d60[2]`, `g_e65ca8 = 6250`, invokes `0x714a90(6250)` -> `g_e65cc0` and `0x714a90(50_000)` -> `g_e65cb8`, copies 256 B to `prev_buckets`, updates `root[+0x08] = 350_000`.

---

### `NT-BATCH98-0009` — `sub_14073f510` (`PAGE`, `0x73f510..0x73f7ce`, 702 B `.pdata` / 701 B nat, **`argc = 7` `GT4`**, `preserve_rax = 0`)

- **Purpose:** Opens a kernel directory via `ZwOpenFile`, enumerates entries using `ZwQueryDirectoryFile` (`FileBothDirectoryInformation`), builds full `dir_path\entry_name` `UNICODE_STRING` nodes (pool tag `'IoFu'`), invokes the caller's callback for selected files/directories, optionally enqueues non-dot subdirectories onto `subdir_list_head`, and normalizes `STATUS_NO_MORE_FILES` (`0x80000006`) to `STATUS_SUCCESS`.
- **Exact Signature:**
  `fn(dir_path: *const UNICODE_STRING, flags: u32, callback: DirEnumCallback, callback_ctx: *mut u8, dir_info_buf: *mut u8, unused_buf_len: u64, subdir_list_head: *mut LIST_ENTRY) -> NTSTATUS`
  where `DirEnumCallback = fn(full_path: *const UNICODE_STRING, entry_name: *const UNICODE_STRING, file_attrs: u32, ctx: *mut u8) -> NTSTATUS`.

#### Exact Structure Byte Offsets & Widths

| Structure | Offset | Width | Access | Meaning / Contract |
|---|---:|---|---|---|
| `UNICODE_STRING` (`dir_path`, `entry_name`) | `+0x00/+0x02/+0x08` | `u16`, `u16`, `*mut u16` | R/W | `Length`, `MaximumLength`, `Buffer`. |
| `FILE_BOTH_DIR_INFORMATION` (`dir_info_buf`) | `+0x00` | `u32` | R | `NextEntryOffset` (`0` = last entry in batch). |
| `FILE_BOTH_DIR_INFORMATION` | `+0x38` | `u32` | R | `FileAttributes` (bit 4 = `0x10` `FILE_ATTRIBUTE_DIRECTORY`). |
| `FILE_BOTH_DIR_INFORMATION` | `+0x3c` | `u32` | R | `FileNameLength` in bytes (`wchars = len >> 1`). |
| `FILE_BOTH_DIR_INFORMATION` | `+0x5e` | `[u16; ...]` | R/W | `FileName`; `FileName[wchars]` temporarily overwritten with `0` and restored. Caller buffer must have `>= 0x400` B (`0x3fe` passed to `ZwQueryDirectoryFile` + 2 B for temporary NUL). |
| Allocated `DirNode` (`'IoFu'`) | `+0x00/+0x08` | `2 x *mut LIST_ENTRY` | W | `Flink`, `Blink` (`LIST_ENTRY`) linked into `subdir_list_head`. |
| Allocated `DirNode` | `+0x10..+0x1f` | `UNICODE_STRING` | R/W | `full_path` (`MaximumLength = u16(entry.Length + 2 + dir_path.Length)`, `Buffer = node + 0x20`). |
| Allocated `DirNode` | `+0x20` | `[u16; ...]` | W | Inline UTF-16LE buffer (`total alloc = (MaximumLength as usize) + 0x26`). |
| `OBJECT_ATTRIBUTES` (stack, `0x30` B) | `+0x00/+0x08/+0x10/+0x18/+0x20/+0x28` | `0x30` B | W | `Length = 0x30`, `RootDirectory = NULL`, `ObjectName = dir_path`, `Attributes = 0x240`, `SD = NULL`, `SQOS = NULL`. |
| `IO_STATUS_BLOCK` (stack, `0x10` B) | `+0x00/+0x08` | `NTSTATUS`, `usize` | R/W | `Status` (read after `STATUS_PENDING` wait), `Information`. |

#### Global RVAs (all `PAGE`)

| RVA | Initial Content | Meaning |
|---|---|---|
| `0x0af3420` | UTF-16LE `L"\\\0"` | Path separator passed to `RtlAppendUnicodeToString`. |
| `0x0af6cf0` | UTF-16LE `L".\0"` | Current-directory name passed to `_wcsicmp`. |
| `0x0af6d00` | UTF-16LE `L"..\0"` | Parent-directory name passed to `_wcsicmp`. |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Open Directory:**
   - `create_opts = if (flags & 0x10) == 0 { 0x0020_4001u32 } else { 0x0000_4001u32 }`.
   - Call `st = ZwOpenFile(&mut handle, 0x0010_0001, &obj_attr, &mut iosb, 1, create_opts)` (`0x6aa470`, 6 args).
   - If `st < 0`, return `st` directly (does not call `ZwClose` or normalize `0x80000006`).
2. **Outer Query Loop (`restart = 1u8` initially, `0u8` after first call):**
   - Call `st = ZwQueryDirectoryFile(handle, NULL, NULL, NULL, &mut iosb, dir_info_buf, 0x3fe, 3, 0u8, NULL, restart)` (`0x6aa4b0`, 11 args).
   - If `st < 0`, break to Step 4.
   - `restart = 0`.
   - If `st == 0x103` (`STATUS_PENDING`): call `ZwWaitForSingleObject(handle, 1u8, NULL)` (`0x6a9e90`, 3 args); `st = iosb.status`; if `st < 0`, break to Step 4.
3. **Inner Entry Loop (`cur = dir_info_buf`):**
   - `wchars = (cur.u32[+0x3c] as usize) >> 1`; `saved = cur.u16[0x5e + 2*wchars]`; `cur.u16[0x5e + 2*wchars] = 0`.
   - `RtlInitUnicodeString(&mut entry_name, &cur.u16[+0x5e])` (`0x431490`).
   - `max_len: u16 = entry_name.Length.wrapping_add(2).wrapping_add(dir_path.Length)`.
   - `node = ExAllocatePool2(0x100, (max_len as usize) + 0x26, 0x75466f49 /* 'IoFu' */)` (`0xb800f0`). If `NULL`, set `st = 0xC000009A` and break to Step 4.
   - Init `node.full_path = { Length: 0, MaximumLength: max_len, Buffer: node + 0x20 }`.
   - Call `RtlCopyUnicodeString(&mut node.full_path, dir_path)` (`0x40c3b0`), `RtlAppendUnicodeToString(&mut node.full_path, &g_af3420)` (`0x415e40`), `RtlAppendUnicodeStringToString(&mut node.full_path, &entry_name)` (`0x415f00`).
   - `attrs = cur.u32[+0x38]`, `free_node = true`.
   - **If `(attrs & 0x10) != 0` (directory):**
     - `is_dot = (_wcsicmp(&cur.u16[+0x5e], &g_af6cf0) == 0) || (_wcsicmp(&cur.u16[+0x5e], &g_af6d00) == 0)` (`0x4ffb50`).
     - If `(flags & 0x02) != 0`:
       - If `(flags & 0x04) != 0 && is_dot`: skip callback AND skip enqueue (free `node`).
       - Else: `st = _guard_dispatch_icall(rax = callback)(&node.full_path, &entry_name, cur.u32[+0x38], callback_ctx)` (4 args).
     - If `!is_dot && (flags & 0x08) != 0` (only when not skipped by the `flags & 4 && is_dot` jump):
       - `prev = subdir_list_head.Blink`; if `prev.Flink != subdir_list_head`: **`__fastfail(3)`** (`int 0x29`).
       - Link `node` at tail: `node.Flink = subdir_list_head`, `node.Blink = prev`, `prev.Flink = node`, `subdir_list_head.Blink = node`; `free_node = false`.
   - **Else (non-directory):**
     - If `(flags & 0x01) != 0`: `st = _guard_dispatch_icall(rax = callback)(&node.full_path, &entry_name, attrs, callback_ctx)` (4 args).
   - If `free_node`: call `ExFreePoolWithTag(node, 0)` (`0xb80870`).
   - If `st < 0`: break to Step 4.
   - Restore `cur.u16[0x5e + 2*((cur.u32[+0x3c] as usize) >> 1)] = saved`.
   - If `cur.u32[+0x00] != 0`: `cur += cur.u32[+0x00] as usize`, continue Step 3; else continue Step 2.
4. **Close & Normalize Status:** Call `ZwClose(handle)` (`0x6a9ff0`, 1 arg). If `st == 0x80000006` (`STATUS_NO_MORE_FILES`), set `st = 0`. Return `st`.

#### Quirks
- **`QUIRK-B98-008`:** For a non-dot directory with `(flags & 0x08) != 0`, `node` is linked into `subdir_list_head` (and NOT freed) even if `callback` returned a negative `NTSTATUS`; the negative check happens immediately afterward. Additionally, `saved` is not restored on `ExAllocatePool2` OOM or negative `callback` status.

#### Concrete Test Vectors
- **V9.1 (Open failure & reparse flag):** `flags = 0x00` passes `CreateOptions = 0x0020_4001`; `flags = 0x10` passes `0x0000_4001`. If `ZwOpenFile` returns `0xC0000034`, returns `0xC0000034` without calling `ZwClose`.
- **V9.2 (Empty directory):** `ZwOpenFile` -> `0`, `ZwQueryDirectoryFile(..., RestartScan=1)` -> `0x80000006` -> calls `ZwClose`, normalizes to `0` (`STATUS_SUCCESS`).
- **V9.3 (Mixed entries, `flags = 0x0F`):** File `"a.txt"` (`0x20`) invokes callback and frees node; dir `"."` (`0x10`) skips callback and enqueue and frees node; dir `"sub"` (`0x10`) invokes callback and inserts node at tail of `subdir_list_head` without freeing; next query (`RestartScan=0`) returns `0x80000006` -> closes handle, returns `0`.
- **V9.4 (Corrupt list):** `subdir_list_head.Blink.Flink != subdir_list_head` on non-dot directory with `flags & 0x08 != 0` -> executes `__fastfail(3)`.
