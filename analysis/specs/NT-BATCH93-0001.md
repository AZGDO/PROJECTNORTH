# NT-BATCH93-0001 — Clean-Room Behavioral Specifications (PPM Core-Parking Policy Evaluator, PnP Upper/Lower Filter Property Resolver, Compressed Token-Stream Huffman/Bitstream Block Encoder, Big-Page Pool Tracker Hash Inserter, Prefetcher Section Batch Executor, PnP Registry `REG_MULTI_SZ` Append/Remove Builder, `KeGenericCallDpc` Two-Phase Rendezvous Callback, CM Hive Root Key Node Creator, and Huge-PFN Bucket Scanner/Allocator)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH93-0001` (items `NT-BATCH93-0001`..`NT-BATCH93-0009`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Dossier source | `analysis/corpus/wave1/batch93.txt` (9 functions, **9,972 B `.pdata`** / **9,963 B `nat`**) |
| Primary evidence class | `decompiler-derived` (direct machine-code behavioral analysis from pre-audited wave1 dossier; `official` for WDK-documented `DEVPROPKEY`/`DEVPROP_TYPE_*`, `UNICODE_STRING`, `RTL_BITMAP`, `KEY_VALUE_FULL_INFORMATION`, `ExAllocatePool2`, `ExFreePoolWithTag`, `SeAssignSecurity`, `SeDeassignSecurity`, `KeEnumerateNextProcessor`, `RtlCopyBitMap`, `RtlInitUnicodeString`, `RtlEqualUnicodeString`, `KDEFERRED_ROUTINE`, `KUSER_SHARED_DATA` layout, and `[MS-ERREF]` `NTSTATUS` contracts; `target-binary-fact` for RVAs, `.pdata` spans, section names, and `.rdata`/`PAGE`/`.data`/`ALMOSTRO` constants; clean-room prose, tables, formulas, and test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch93`) |

> [!IMPORTANT]
> **Critical hardware / ABI findings from full instruction-level audit:**
> - **Pre-audited binary gates:** All 9 functions are `safe=1`, `UNWIND_INFO flags=[0]` (zero SEH/termination handlers), `0` exports, `0` base `.reloc`, `0` DVRT, `0` real FP math, `0` indirect calls/jumps, `0` overlaps with prior batches, and **`preserve_rax = 0`** across all 9 functions.
> - **`GT4` (`argc > 4`) count:** **5 of 9** functions have `argc > 4`: `NT-BATCH93-0002` (`argc=10`), `NT-BATCH93-0003` (`argc=7`), `NT-BATCH93-0004` (`argc=6`), `NT-BATCH93-0006` (`argc=8`), and `NT-BATCH93-0008` (`argc=5`).
> - **Hardcoded `KUSER_SHARED_DATA` reads (negative sign-extended `movabs` addresses):** Two functions read `KUSER_SHARED_DATA` directly via 64-bit absolute virtual addresses:
>   - `NT-BATCH93-0005` (`0x926758`): reads `0xFFFFF78000000004` (`TickCountMultiplier`, `u32`) and `0xFFFFF78000000320` (`TickCountQuad`, `u64`).
>   - `NT-BATCH93-0008` (`0xac3ad8`): reads `0xFFFFF78000000014` (`SystemTime`, `u64`).
> - **Privilege / synchronization primitives:**
>   - `NT-BATCH93-0004` (`0x3b5d90`): reads/writes `CR8` (IRQL raise to `2` / restore), executes `lock cmpxchg` (32/64-bit), `lock inc`/`dec`/`and`/`or`/`bts`, `pause`, and reads the caller's return address from `[rsp_entry + 0x00]` for lock-profiling helpers.
>   - `NT-BATCH93-0007` (`0x654930`): executes `lock xadd`, `lock cmpxchg`, `lock dec`, `xchg`, and `pause` implementing a two-phase sense-reversing barrier (`KeSignalCallDpcSynchronize` + `KeSignalCallDpcDone`).
>   - `NT-BATCH93-0009` (`0x4e19c4`): executes `lock xadd` and `lock and` on per-entry lock bitmaps.
> - **LTCG cross-call preserved-register quirks (MUST pass explicitly in clean-room code):**
>   - `NT-BATCH93-0001` (`0x5ddd60`): callee `0x4195e4` preserves `rcx` (`ppm_state`), and callee `0x4186f0` preserves `r9d` (threshold byte) across consecutive calls.
>   - `NT-BATCH93-0003` (`0x796b50`): callee `0x794800` preserves `r9d` (`0`) across its two calls.
>   - `NT-BATCH93-0004` (`0x3b5d90`): callee `0x3b6a80` only consumes `r8` (`&mut old_tables_list`); `rcx`/`rdx` are dead/uninitialized at both call sites.
>   - `NT-BATCH93-0005` (`0x926758`): callee `0x4aeb30` preserves `rdx` (`sec_entry`) and `r8b` (`arg2`) before the subsequent call to `0x926f04`.
> - **16-byte XMM operations (`hal=['xmm_zero_copy']`):** In `NT-BATCH93-0001`, `0003`, `0006`, and `0009`, all XMM instructions (`xorps`/`movups`) are pure 16-byte zero-fills (equivalent to two `u64` zero stores).

---

## 1. Summary Table

Total: **9 functions**, **9,972 B `.pdata`**, **9,963 B `nat`** (`4 .text` = 4,808 B `.pdata`, `5 PAGE` = 5,164 B `.pdata`), **5 `GT4`**, **0 `preserve_rax != 0`**.

In the Callees column, `*` denotes a pre-existing `nb_fast_*` binding listed in the dossier; all other RVAs are invoked via `CALL_VA(image_base + RVA, ...)`.

| Spec ID | Name | RVA (`start..end`) | `.pdata` | `nat` | Sec | `argc` | `GT4` | `preserve_rax` | Callees |
|---|---|---|---:|---:|---|---:|---:|---:|---|
| `NT-BATCH93-0001` | `sub_1405ddd60` | `0x5ddd60..0x5de63e` | 2,270 B | 2,269 B | `.text` | 0 | No | `0` | `0x341fa0*`, `0x4186f0*`, `0x4195e4`, `0x4199a0`, `0x41a560`, `0x41db00*` (`KeEnumerateNextProcessor`), `0x4f0d04`, `0x4f13cc`, `0x4f3690`, `0x4f46d0`, `0x5004c0` (`qsort`) |
| `NT-BATCH93-0002` | `sub_14082d810` | `0x82d810..0x82ddde` | 1,486 B | 1,485 B | `PAGE` | **10** | **Yes** | `0` | `0x69fc10`, `0x82d55c`, `0x8e1570`, `0x8f63f8`, `0x98ed6c`, `0x9ca4f4`, `0xaf0d50`, `0xb800f0*` (`ExAllocatePool2`), `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH93-0003` | `sub_140796b50` | `0x796b50..0x796fe6` | 1,174 B | 1,173 B | `PAGE` | **7** | **Yes** | `0` | `0x46a190*` (`RtlCopyBitMap`), `0x794800` |
| `NT-BATCH93-0004` | `sub_1403b5d90` | `0x3b5d90..0x3b619f` | 1,039 B | 1,038 B | `.text` | **6** | **Yes** | `0` | `0x22b530*`, `0x22b560*`, `0x293a40`, `0x2b3430` (`ExReleaseSpinLockShared`), `0x2b3488`, `0x2d8850`, `0x333dc0` (`ExReleaseSpinLockExclusive`), `0x333e14`, `0x3b5ce0` (`ExTryConvertSharedSpinLockExclusive`), `0x3b61a8`, `0x3b6a80`, `0x4f5088*`, `0x4f50ec*`, `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH93-0005` | `sub_140926758` | `0x926758..0x926af3` | 923 B | 922 B | `PAGE` | 2 | No | `0` | `0x493988`, `0x4aeb30`, `0x6c3a40*` (`memset`), `0x926f04`, `0x9272e0`, `0x9283a0` (`MmPrefetchPages` internal), `0xb800f0*` (`ExAllocatePool2`), `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH93-0006` | `sub_140ababb4` | `0xababb4..0xabaf02` | 846 B | 845 B | `PAGE` | **8** | **Yes** | `0` | `0x431490*` (`RtlInitUnicodeString`), `0x4b9ff8`, `0x4bf8d4`, `0x4c5490*`, `0x4e0a40`, `0x6c3640*` (`RtlCopyMemory`), `0x9195e0*` (`RtlEqualUnicodeString`), `0x94d69c`, `0xb800f0*` (`ExAllocatePool2`), `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH93-0007` | `sub_140654930` | `0x654930..0x654c4b` | 795 B | 794 B | `.text` | 4 | No | `0` | `0x221420`, `0x22b530*`, `0x22b560*`, `0x4fb50c`, `0x4fbcfc`, `0x654680` |
| `NT-BATCH93-0008` | `sub_140ac3ad8` | `0xac3ad8..0xac3db7` | 735 B | 734 B | `PAGE` | **5** | **Yes** | `0` | `0x6c3a40*` (`memset`), `0x7eac3c`, `0x8487e8`, `0x853748`, `0x857efc`, `0x859820`, `0x85e4b0*`, `0x85e4e0*`, `0x861e34`, `0x861e84`, `0x862234`, `0x862ccc`, `0x863164`, `0x863538`, `0x8651c0*`, `0x8907a8`, `0x8cd230` (`SeAssignSecurity`), `0x99da28`, `0x99dbb4`, `0xa37e50` (`SeDeassignSecurity`), `0xb80870` (`ExFreePoolWithTag`), `0xbc79c8` |
| `NT-BATCH93-0009` | `sub_1404e19c4` | `0x4e19c4..0x4e1c84` | 704 B | 703 B | `.text` | 3 | No | `0` | `0x23c4e0`, `0x4033b0`, `0x43ea30` |

---

## 2. Detailed Behavioral Specifications

---

### 2.1 `NT-BATCH93-0001` — `sub_1405ddd60` (PPM Core-Parking Policy Evaluator)

- **Location & metrics:** RVA `0x5ddd60..0x5de63e`, `.pdata = 2,270 B`, `nat = 2,269 B`, section `.text`.
- **Signature:** `fn sub_1405ddd60() -> u8` (`argc = 0`, `GT4 = false`, `preserve_rax = 0`).
  - All four register shadow slots (`[rsp_entry + 0x08..0x20]`) are overwritten before any read and used purely as local scratch storage.
  - Always returns `1u8` (`TRUE`) on every exit path.
- **Evidence class:** `decompiler-derived` (`official` for `KeEnumerateNextProcessor` and `qsort` contracts).

#### Global RVAs & Static Data

| RVA | Section | Width / Type | Role |
|---|---|---|---|
| `0x47edc0` | `.text` | `fn(*const u32, *const u32) -> i32` | Descending `u32` comparator pointer (`image_base + 0x47edc0`) passed as 4th argument to `qsort` (`0x5004c0`). |
| `0xe08300` | `.data` | `u64` (ptr) | Base pointer `g_profile_base` to active PPM profile table. |
| `0xe0b820` | `.data` | `u32` | Overdrive utilization-ratio ceiling (`0x28` = 40 default); overdrive triggers only if `ratio_pct <= *(u32*)(base + 0xe0b820)`. |
| `0xe677e0` | `.data` | `u32` | Power/slider policy state controlling overdrive blocking (`{2, 4, 6}`) and threshold scaling (`{1, 2} -> 70%`, `{5, 6} -> 30%`, else `50%`). |
| `0xf066a0` | `.data` | `*mut u32` (`arr_a`) | Scratch array of per-CPU primary utilization samples. |
| `0xf066a8` | `.data` | `*mut u64` (`arr_w`) | Scratch array of suffix cumulative weighted utilization sums. |
| `0xf066b0` | `.data` | `*mut u32` (`arr_b`) | Scratch array of per-CPU secondary/over-utilized samples. |
| `0xf079f0` | `.data` | `u32` (`node_count`) | Number of parking domain nodes; re-read at loop exit condition. |
| `0xf079f8` | `.data` | `*mut ParkingNode` | Base pointer to contiguous array of `0x510`-byte `ParkingNode` records. |
| `0xf08734` | `.data` | `u8` (bool) | Overdrive/soft-park boost feature enable flag. |
| `0xf0a878` | `.data` | `u32` | Parking evaluation mode; value `5` skips subtracting `ppm+0x30` and commits `sub+0x286` immediately with flag `0x10`. |
| `0xf0c02c` | `.data` | `i32` (sign-ext) | Active policy entry index; selects `policy_cfg = *(u64*)(0xe08300) + 0x28 + (idx as i64) * 0x1e8`. |
| `0xfc5038` | `ALMOSTRO` | `u32` | Global core-parking enable mode (entry requires `== 4`; inside loop, value `0` skips hetero-zero nodes). |
| `0xfc6ac6` | `ALMOSTRO` | `u8` (bool) | Heterogeneous/override core-parking mode flag. |

#### Exact Struct Layouts

1. **`PolicyCfg`** (at `*(u64*)(base + 0xe08300) + 0x28 + (*(i32*)(base + 0xf0c02c) as i64) * 0x1e8`):
   - `+0x0b1` (`u8`): Park/decrease hysteresis threshold (minimum consecutive decrease ticks before committing).
   - `+0x0b2` (`u8`): Unpark/increase hysteresis threshold (minimum consecutive increase ticks before committing).
   - `+0x0b3..+0x0f2` (`[u8; 64]`): Park/decrease threshold table indexed by `min(idx, 0x3f)`.
   - `+0x133..+0x172` (`[u8; 64]`): Unpark/increase threshold table indexed by `min(idx, 0x3f)`.

2. **`ParkingNode`** (stride `0x510`, element `i` at `*(u64*)(base + 0xf079f8) + (i as u64) * 0x510`):
   - `+0x00a` (`u16`): `weight_count` (also used as `max_cores` when `*(u8*)(0xfc6ac6) != 0`).
   - `+0x030` (`KAFFINITY_EX`): Domain processor affinity mask; `+0x038` (`u64`) is read as initial `CurrentMask` for `KeEnumerateNextProcessor`.
   - `+0x468` (`*const u64`): Weight array `weights` — **1-indexed**: reads `weights[1]` through `weights[weight_count]` (`weights + 8 * k` for `k = weight_count..=1`).
   - `+0x4a0` (`u8`): Status bitfield; updated as `(old & 0xfd) | 0x04` (clear bit 1, set bit 2).
   - `+0x4a2` (`u8`): Consecutive tick count in the current direction.
   - `+0x4a4` (`i8`): Previous direction (`0` = steady, `1` = decrease/park, `2` = increase/unpark; sign-extended to `i32` for comparison).
   - `+0x4b0` (`u8`): Active overdrive core count.
   - `+0x4b1` (`u8`): Pending overdrive core count.
   - `+0x4f0` (`u16`): Mirrored unparked core target written when `*(u8*)(0xfc6ac6) != 0`.
   - `+0x508` (`*mut SubNode`): Pointer to associated target-count sub-record.

3. **`SubNode`** (`*(u64*)(node + 0x508)`):
   - `+0x280` (`u16`): `max_cores` when `*(u8*)(0xfc6ac6) == 0`; also tested for `== 0` in the hetero skip guard.
   - `+0x286` (`u16`): Pending/committed target unparked core count.
   - `+0x288` (`u16`): Current unparked core count (`cur_unparked`); overwritten from `+0x286` when `*(u8*)(0xfc6ac6) != 0`.

4. **`Prcb`** (returned by `0x341fa0(proc_num)`):
   - `+0x89b0`: Embedded `ppm_state` pointer passed to `0x4195e4`.
   - `+0x89d8` (`ppm_state + 0x28`, `u32`): Raw primary metric `metric_a`.
   - `+0x89e0` (`ppm_state + 0x30`, `u32`): Primary metric deduction subtracted from `metric_a` iff `*(u32*)(0xf0a878) != 5`.
   - `+0x89e4` (`ppm_state + 0x34`, `u32`): Raw secondary metric `metric_b`.

5. **Stack `KAFFINITY_ENUMERATION_CONTEXT`** (24 bytes, zero-initialized on entry):
   - `+0x00` (`u64`): Pointer to `node + 0x30`.
   - `+0x08` (`u64`): Initialized to `*(u64*)(node + 0x38)`.
   - `+0x10` (`u16`): Initialized to `0` (`+0x12..+0x17` zero).

#### Callee Signatures

| RVA | Signature | Notes |
|---|---|---|
| `0x341fa0*` | `(proc_num: u32) -> u64` | Returns `Prcb` pointer. |
| `0x4186f0*` | `(total_weight: u64, util: u64, weighted_sum: u64, threshold_pct: u32, flag: u32) -> u32` | Threshold predicate; always called with `flag = 0`. Native LTCG preserves `r9d`. |
| `0x4195e4` | `(ppm_state: u64, raw_metric: u32) -> u32` | Normalizes CPU metric. Native LTCG preserves `rcx`. |
| `0x4199a0` | `() -> ()` | Finalizer called on all exits except the `0x41a560() != 0` early-out. |
| `0x41a560` | `() -> u8` | Returns non-zero to divert to `0x4f0d04()`. |
| `0x41db00*` | `(out_proc: *mut u32, ctx: *mut u8) -> i32` | `KeEnumerateNextProcessor`; returns `0` while yielding processors, non-zero when exhausted. |
| `0x4f0d04` | `() -> ()` | Alternate path handler when `0x41a560() != 0`. |
| `0x4f13cc` | `(node: u64, arr_a: u64, arr_w: u64, total_weight: u64, target: u16, flags: u32) -> ()` | Report/commit helper when `0x4f46d0() == 0`. |
| `0x4f3690` | `(node: u64, arr_a: u64, arr_w: u64, total_weight: u64, target: u16, flags: u32, ratio_pct: u32, overdrive_cnt: u16) -> ()` | Extended report/commit helper when `0x4f46d0() != 0`. |
| `0x4f46d0` | `() -> u32` | Returns non-zero when extended overdrive/ratio tracking is enabled. |
| `0x5004c0` | `(base: u64, num: u64, width: u64, cmp: u64) -> ()` | `qsort` (`width = 4`, `cmp = image_base + 0x47edc0`). |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Setup & early exits:**
   - Compute `policy_cfg = (*(u64*)(base + 0xe08300)).wrapping_add(0x28).wrapping_add(((*(i32*)(base + 0xf0c02c) as i64) * 0x1e8) as u64)`.
   - Load `arr_a = *(u64*)(base + 0xf066a0)`, `arr_w = *(u64*)(base + 0xf066a8)`, `arr_b = *(u64*)(base + 0xf066b0)`.
   - If `*(u32*)(base + 0xfc5038) != 4`: call `0x4199a0()`, return `1u8`.
   - If `(0x41a560() & 0xff) != 0`: call `0x4f0d04()`, return `1u8` (skips `0x4199a0`).
   - If `*(u32*)(base + 0xf079f0) == 0`: call `0x4199a0()`, return `1u8`.

2. **Per-node loop (`node_idx: u32 = 0`; repeat while `node_idx < *(u32*)(base + 0xf079f0)`):**
   - `node = *(u64*)(base + 0xf079f8) + (node_idx as u64) * 0x510`; `flags_out: u32 = 0`.
   - **Skip guard:** If `*(u8*)(base + 0xfc6ac6) != 0`, read `sub = *(u64*)(node + 0x508)`; if `*(u16*)(sub + 0x280) == 0` and `*(u32*)(base + 0xfc5038) == 0`, skip to `node_idx += 1`.
   - Initialize `cur_unparked: u32 = *(u16*)(*(u64*)(node + 0x508) + 0x288) as u32`, `cpu_count = 0u32`, `sum_a = 0u64`, `sum_b = 0u64`, `ratio_pct = 0u32`, `overdrive_cnt = 0u32`, `overdrive_blocked = 0u32`.
   - **Overdrive pre-check:** If `0x4f46d0() != 0` and `*(u8*)(base + 0xf08734) != 0`:
     - Let `s = *(u32*)(base + 0xe677e0)`.
     - Let `is_block_state = (s == 2 || s == 4 || s == 6)` (exact machine condition: `((s.wrapping_sub(2) & 0xfffffff9) == 0) && (s != 8)`).
     - `overdrive_cnt = *(u8*)(node + 0x4b0) as u32`.
     - `overdrive_blocked = if overdrive_cnt != 0 && is_block_state { 1 } else { 0 }`.
   - **Processor sample collection:**
     - Initialize `enum_ctx = { node + 0x30, *(u64*)(node + 0x38), 0u16 }` and `proc_num = 0u32`.
     - While `KeEnumerateNextProcessor(&mut proc_num, &mut enum_ctx) == 0`:
       - `ppm_state = 0x341fa0(proc_num) + 0x89b0`.
       - `raw_a = *(u32*)(ppm_state + 0x28)`; if `*(u32*)(base + 0xf0a878) != 5`, `raw_a = raw_a.wrapping_sub(*(u32*)(ppm_state + 0x30))`.
       - `va = 0x4195e4(ppm_state, raw_a)`; `*(u32*)(arr_a + 4 * cpu_count) = va`.
       - `vb = 0x4195e4(ppm_state, *(u32*)(ppm_state + 0x34))`; `*(u32*)(arr_b + 4 * cpu_count) = vb`.
       - `sum_b = sum_b.wrapping_add(vb as u64)`; `sum_a = sum_a.wrapping_add(va as u64)`.
       - `cpu_count = cpu_count.wrapping_add(1)`.
   - **Sort:** Call `qsort(arr_a, cpu_count as u64, 4, base + 0x47edc0)` and `qsort(arr_b, cpu_count as u64, 4, base + 0x47edc0)`.
   - **Cumulative weights:**
     - `n = *(u16*)(node + 0x0a) as u32`, `weights = *(u64*)(node + 0x468)`, `total_weight = 0u64`, `accum_a = 0u64`.
     - For `k` descending from `n` down to `1` (skipped if `n == 0`):
       - `w_k = *(u64*)(weights + 8 * (k as u64))`.
       - `accum_a = accum_a.wrapping_add(sum_a.wrapping_mul(w_k))`.
       - `*(u64*)(arr_w + 8 * ((k - 1) as u64)) = accum_a`.
       - `total_weight = total_weight.wrapping_add((k as u64).wrapping_mul(w_k))`.
   - **Subtract currently unparked cores:**
     - For `i` in `0..cur_unparked`:
       - `sum_b = sum_b.wrapping_sub(*(u32*)(arr_b + 4 * (i as u64)) as u64)`.
       - If `0x4f46d0() != 0`: `sum_a = sum_a.wrapping_sub(*(u32*)(arr_a + 4 * (i as u64)) as u64)`.
   - **Upper core bound & ratio percentage:**
     - `max_cores: u16 = if *(u8*)(base + 0xfc6ac6) != 0 { *(u16*)(node + 0x0a) } else { *(u16*)(*(u64*)(node + 0x508) + 0x280) }`.
     - If `0x4f46d0() != 0`:
       - `denom = if sum_a < 1 { 1 } else { sum_a }`.
       - `q32 = (sum_b.wrapping_mul(100) / denom) as u32`.
       - `ratio_pct = if q32 > 100 { 100 } else { q32 }`.
   - **Unpark (increase) loop (`target = cur_unparked`):**
     - While `target < (max_cores as u32)`:
       - `t_idx = min(target, 0x3f)`; `thresh = *(u8*)(policy_cfg + 0x133 + t_idx as u64) as u32`.
       - If `0x4186f0(total_weight, *(u32*)(arr_a + 4 * target) as u64, *(u64*)(arr_w + 8 * target), thresh, 0) == 0`: break.
       - If `0x4186f0(total_weight, sum_b, 0, thresh, 0) == 0`: break.
       - `sum_b = sum_b.wrapping_sub(*(u32*)(arr_b + 4 * target) as u64)`.
       - `target += 1`.
   - **Overdrive extra-core check:**
     - Define helper `scale_thresh(t: u32) -> u32`: let `s = *(u32*)(base + 0xe677e0)`; `factor = match s { 1 | 2 => 70, 5 | 6 => 30, _ => 50 }`; return `(t * factor) / 100` (exact integer division via `mul 0x51eb851f; shr edx, 5`).
     - If `0x4f46d0() != 0` and `*(u8*)(base + 0xf08734) != 0` and `(overdrive_blocked as u8) == 0` and `target == cur_unparked`:
       - If `target < (max_cores as u32)` and `ratio_pct <= *(u32*)(base + 0xe0b820)` and `sum_a >= 0x3e8`:
         - `t_idx = min(target, 0x3f)`; `base_t = *(u8*)(policy_cfg + 0x133 + t_idx as u64) as u32`; `scaled_t = scale_thresh(base_t)`.
         - If `0x4186f0(total_weight, *(u32*)(arr_a + 4 * target) as u64, *(u64*)(arr_w + 8 * target), base_t, 0) != 0` and `0x4186f0(total_weight, sum_b, 0, scaled_t, 0) != 0`:
           - `overdrive_cnt += 1`; `target += 1`; `*(u8*)(node + 0x4b1) = (*(u8*)(node + 0x4b1)).wrapping_add(1)`.
   - **Direction decision & park (decrease) loop:**
     - If `target > cur_unparked`: `direction = 2u32` (skip park loop).
     - Else:
       - If `target != 0`:
         - `cur_sum_b = sum_b`.
         - Loop while `target > 0`:
           - `prev_t = target`; `target -= 1`.
           - `cur_sum_b = cur_sum_b.wrapping_add(*(u32*)(arr_b + 4 * target) as u64)`.
           - `t_idx = min(target, 0x3f)`; `ext = 0x4f46d0()`; `park_t = *(u8*)(policy_cfg + 0xb3 + t_idx as u64) as u32`.
           - If `ext != 0`:
             - `eff_t = if overdrive_cnt != 0 && *(u8*)(base + 0xf08734) != 0 { scale_thresh(park_t) } else { park_t }`.
             - If `0x4186f0(total_weight, *(u32*)(arr_a + 4 * target) as u64, *(u64*)(arr_w + 8 * target), park_t, 0) != 0` and `0x4186f0(total_weight, cur_sum_b, 0, eff_t, 0) != 0`: `target = prev_t`; break.
             - If `overdrive_cnt != 0 && *(u8*)(base + 0xf08734) != 0`: `overdrive_cnt -= 1`.
           - Else:
             - If `0x4186f0(total_weight, *(u32*)(arr_a + 4 * target) as u64, *(u64*)(arr_w + 8 * target), park_t, 0) != 0` and `0x4186f0(total_weight, cur_sum_b, 0, park_t, 0) != 0`: `target = prev_t`; break.
       - `direction = if target < cur_unparked { 1u32 } else { 0u32 }`.
   - **Hysteresis & target commit:**
     - If `(*(i8*)(node + 0x4a4) as i32) == (direction as i32)`:
       - `consec: u8 = (*(u8*)(node + 0x4a2)).wrapping_add(1)`; `*(u8*)(node + 0x4a2) = consec`; `consec_u32 = consec as u32`.
     - Else:
       - `*(u8*)(node + 0x4a4) = direction as u8`; `*(u8*)(node + 0x4a2) = 1`; `consec_u32 = 1`; `flags_out = 4`.
       - If `0x4f46d0() != 0` and `direction != 2` and `*(u8*)(node + 0x4b1) > 0` and `*(u8*)(base + 0xf08734) != 0`:
         - `*(u8*)(node + 0x4b1) = 0`; `flags_out = 0x804`.
     - Commit rules:
       - If `*(u32*)(base + 0xf0a878) == 5`: `*(u16*)(*(u64*)(node + 0x508) + 0x286) = target as u16`; `flags_out |= 0x10`.
       - Else if `direction == 2` and `consec_u32 >= *(u8*)(policy_cfg + 0xb2) as u32`:
         - `*(u16*)(*(u64*)(node + 0x508) + 0x286) = target as u16`; `flags_out |= 0x20`.
         - If `0x4f46d0() != 0` and `*(u8*)(node + 0x4b1) > 0` and `*(u8*)(base + 0xf08734) != 0`:
           - `*(u8*)(node + 0x4b0) = (*(u8*)(node + 0x4b0)).wrapping_add(1)`; `flags_out |= 0x200`; `*(u8*)(node + 0x4b1) = 0`.
       - Else if `direction == 1` and `consec_u32 >= *(u8*)(policy_cfg + 0xb1) as u32`:
         - `*(u16*)(*(u64*)(node + 0x508) + 0x286) = target as u16`; `flags_out |= 0x40`.
         - If `0x4f46d0() != 0` and `*(u8*)(node + 0x4b0) > 0` and `*(u8*)(base + 0xf08734) != 0`:
           - `*(u8*)(node + 0x4b0) = overdrive_cnt as u8`; `flags_out |= 0x400`.
     - Update flags & optional hetero mirror:
       - `*(u8*)(node + 0x4a0) = (*(u8*)(node + 0x4a0) & 0xfd) | 0x04`.
       - If `*(u8*)(base + 0xfc6ac6) != 0`:
         - `flags_out |= 0x80`; `v = *(u16*)(*(u64*)(node + 0x508) + 0x286)`; `*(u16*)(*(u64*)(node + 0x508) + 0x288) = v`; `*(u16*)(node + 0x4f0) = v`.
       - `flags_out |= 1`.
     - Report:
       - If `0x4f46d0() == 0`: call `0x4f13cc(node, arr_a, arr_w, total_weight, target as u16, flags_out)`.
       - Else: call `0x4f3690(node, arr_a, arr_w, total_weight, target as u16, flags_out, ratio_pct, overdrive_cnt as u16)`.
3. **Finalization:** Call `0x4199a0()`, return `1u8`.

#### Quirks
- `QUIRK-PPM-9301`: `weights` at `node + 0x468` is accessed at 1-based indices `1..=weight_count` (index `0` is never read), while output `arr_w` is written at 0-based indices `0..weight_count`.
- `QUIRK-PPM-9302`: In native codegen, `0x4195e4` preserves `rcx` and `0x4186f0` preserves `r9d`; clean-room implementations must pass both arguments explicitly on every call.
- `QUIRK-PPM-9303`: Ratio clamping truncates `(sum_b * 100) / max(1, sum_a)` to `u32` prior to clamping against `100`.
- `QUIRK-PPM-9304`: `*(u32*)(base + 0xfc5038)` is re-read inside the loop for the hetero-zero skip check, and `*(u32*)(base + 0xf079f0)` is re-read at the end of every iteration.

#### Concrete Test Vectors
- **TV-01A (Mode gate):** `*(u32*)(0xfc5038) = 0` -> calls `0x4199a0()` once, `0x41a560` not called, returns `1`.
- **TV-01B (Alternate diversion):** `*(u32*)(0xfc5038) = 4`, `0x41a560() -> 1` -> calls `0x4f0d04()`, skips `0x4199a0()`, returns `1`.
- **TV-01C (Single-node unpark commit):** `node_count = 1`, `0xfc5038 = 4`, `0xfc6ac6 = 0`, `0xf0a878 = 0`, `0x4f46d0() = 0`, `policy_cfg[0xb2] = 1`, `policy_cfg[0x134] = 50`, `node+0x0a = 2`, `weights[1..=2] = [100, 200]`, `sub+0x280 = 2`, `sub+0x288 = 1`, `node+0x4a0 = 0x02`, `node+0x4a4 = 0`, two CPUs with `(va, vb) = (800, 600)` and `(400, 200)`, `0x4186f0 -> 1` -> computes `arr_w = [360000, 240000]`, `total_weight = 500`, `target = 2`, `direction = 2`, sets `node+0x4a4 = 2`, `node+0x4a2 = 1`, `sub+0x286 = 2`, `node+0x4a0 = 0x04`, calls `0x4f13cc(node, arr_a, arr_w, 500, 2, 0x25)` and `0x4199a0()`, returns `1`.
- **TV-01D (Overdrive scaling & block predicate):** For `base_t = 80`: `*(u32*)(0xe677e0) = 1|2 -> 56`, `5|6 -> 24`, `0|3|4|8 -> 40`. When `node+0x4b0 = 1`, `overdrive_blocked = 1` for `0xe677e0 in {2, 4, 6}` and `0` for `{0, 1, 3, 5, 7, 8}`.

---

### 2.2 `NT-BATCH93-0002` — `sub_14082d810` (PnP Upper/Lower Filter Property Resolver)

- **Location & metrics:** RVA `0x82d810..0x82ddde`, `.pdata = 1,486 B`, `nat = 1,485 B`, section `PAGE`.
- **Signature:** `fn sub_14082d810(ctx: u64, dev_key: u64, reg_handle: u64, aux_ctx: u64, prop_key: *const DevPropKey, legacy_key: u64, out_prop_type: *mut u32, out_buf: u64, out_buf_size: u32, out_req_size: u64) -> u32` (**`argc = 10`**, **`GT4 = true`**, `preserve_rax = 0`).
  - Parameter mapping: `rcx=ctx`, `rdx=dev_key`, `r8=reg_handle`, `r9=aux_ctx`, `[rsp_entry+0x28]=prop_key`, `[rsp_entry+0x30]=legacy_key`, `[rsp_entry+0x38]=out_prop_type`, `[rsp_entry+0x40]=out_buf`, `[rsp_entry+0x48]=out_buf_size (u32)`, `[rsp_entry+0x50]=out_req_size`.
- **Evidence class:** `decompiler-derived` (`official` for `DEVPROPKEY`, `DEVPROP_TYPE_STRING=0x12`, `DEVPROP_TYPE_STRING_LIST=0x2012`, `ExAllocatePool2`, `ExFreePoolWithTag`, and `[MS-ERREF]` `NTSTATUS`).

#### Global RVAs & Static Constants

| RVA | Section | Width / Value | Role |
|---|---|---|---|
| `0x14130` | `.rdata` | `u64 = 0x40e856266a3433f4` | First 8 bytes of Upper-Filter `DEVPROPKEY.fmtid` (`{6a3433f4-5626-40e8-a9b9-dbd9ecd2884b}`). |
| `0x14138` | `.rdata` | `u64 = 0x4b88d2ecd9dbb9a9` | Second 8 bytes of Upper-Filter `DEVPROPKEY.fmtid` (paired with `pid == 0x14`). |
| `0x21a80` | `.rdata` | `*const DevPropKey` | Upper `key_cached` (`DEVPROP_TYPE_STRING_LIST` cached property key). |
| `0x22a10` | `.rdata` | `*const DevPropKey` | Upper `key_single` (`DEVPROP_TYPE_STRING` single-filter key). |
| `0x22d60` | `.rdata` | `*const DevPropKey` | Upper `key_extra` (auxiliary expansion property key). |
| `0x21ef0` | `.rdata` | `*const DevPropKey` | Lower `key_cached`. |
| `0x21cd0` | `.rdata` | `*const DevPropKey` | Lower `key_single`. |
| `0x22168` | `.rdata` | `*const DevPropKey` | Lower `key_extra`. |
| `0xb04320` | `PAGE` | UTF-16LE `L"*Upper\0"` | Upper placeholder token string pointer. |
| `0xb04330` | `PAGE` | UTF-16LE `L"*Lower\0"` | Lower placeholder token string pointer. |

#### Exact Struct Layouts

- **`DevPropKey`** (`prop_key`, 20 bytes):
  - `+0x00` (`u64`): `fmtid_lo`
  - `+0x08` (`u64`): `fmtid_hi`
  - `+0x10` (`u32`): `pid`

#### Callee Signatures

| RVA | Signature |
|---|---|
| `0x69fc10` | `() -> u32` |
| `0x82d55c` | `(ctx: u64, aux_ctx: u64, buf_extra: u64, buf_single: u64, placeholder: u64, out_buf: u64, out_size: u32, out_req: *mut u32) -> u32` (8 args) |
| `0x8e1570` | `(ctx: u64, dev_key: u64, kind: u32, reg_handle: u64, locale: u64, key: u64, out_type: *mut u32, buf: u64, buf_size: u32, out_req: *mut u32, flags: u32) -> u32` (11 args) |
| `0x8f63f8` | `(ctx: u64, dev_key: u64, kind: u32, reg_handle: u64, locale: u64, key: u64, prop_type: u32, buf: u64, buf_size: u32, flags: u32) -> u32` (10 args) |
| `0x98ed6c` | `(ctx: u64, aux_ctx: u64, out_flag: *mut u32, p4: u32, p5: u64, p6: u64, p7: u64) -> u32` (7 args) |
| `0x9ca4f4` | `(ctx: u64, dev_key: u64, reg_handle: u64, legacy_key: u64, out_type: *mut u32, buf: u64, buf_size: u32, out_req: *mut u32) -> u32` (8 args) |
| `0xaf0d50` | `(buf_cached: u64, buf_legacy: u64, placeholder: u64, out_buf: u64, out_buf_size: u32, out_req_size: u64) -> u32` (6 args) |
| `0xb800f0*` | `(pool_flags: u64, size: u64, tag: u32) -> u64` (`ExAllocatePool2`, called with `0x100`, `req_size`, `0x52504e50` `'PNPR'`) |
| `0xb80870` | `(ptr: u64, tag: u32) -> ()` (`ExFreePoolWithTag`, called with `tag = 0`) |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Pre-check:** Initialize `req_size = 0u32`, `prop_type = 0u32`, `has_info = 0u32`, `buf_cached = 0u64`, `buf_single = 0u64`, `buf_extra = 0u64`, `buf_legacy = 0u64`.
   - Call `st = 0x98ed6c(ctx, aux_ctx, &mut has_info, 0, 0, 0, 0)`.
   - If `(st as i32) < 0` or `has_info == 0`: return `0xc0000225` (`STATUS_NOT_FOUND`).
2. **Upper vs. Lower key selection:**
   - Upper iff `*(u32*)(prop_key + 0x10) == 0x14` and `*(u64*)(prop_key) == *(u64*)(base + 0x14130)` and `*(u64*)(prop_key + 8) == *(u64*)(base + 0x14138)`.
   - Select `(key_cached, key_single, key_extra, placeholder)` from the Upper or Lower table above.
3. **Phase 1 — Query cached multi-string (`key_cached`):**
   - `st = 0x8e1570(ctx, dev_key, 2, reg_handle, 0, key_cached, &mut prop_type, 0, 0, &mut req_size, 0)`.
   - If `st == 0xc0000023` (`STATUS_BUFFER_TOO_SMALL`) and `prop_type == 0x2012`:
     - `buf_cached = ExAllocatePool2(0x100, req_size as u64, 0x52504e50)`. If `0`: return `0xc0000017` (`STATUS_NO_MEMORY`).
     - `st = 0x8e1570(ctx, dev_key, 2, reg_handle, 0, key_cached, &mut prop_type, buf_cached, req_size, &mut req_size, 0)`.
     - If `(st as i32) < 0`: `status = st`; goto cleanup.
     - Else: skip Phase 2 and proceed to Phase 3.
4. **Phase 2 — Synthesize & cache filter list when `key_cached` absent:**
   - `st = 0x8e1570(ctx, dev_key, 2, reg_handle, 0, key_single, &mut prop_type, 0, 0, &mut req_size, 0)`.
   - **If `st == 0xc0000023`:**
     - If `prop_type != 0x12`: goto **Special Status Map** (step 6).
     - `buf_single = ExAllocatePool2(0x100, req_size as u64, 0x52504e50)`; if `0`: return `0xc0000017`.
     - `st = 0x8e1570(ctx, dev_key, 2, reg_handle, 0, key_single, &mut prop_type, buf_single, req_size, &mut req_size, 0)`; if `(st as i32) < 0`: `status = st`; goto cleanup.
     - `st2 = 0x8e1570(ctx, dev_key, 2, reg_handle, 0, key_extra, &mut prop_type, 0, 0, &mut req_size, 0)`; if `st2 != 0xc0000023`: `status = 0xc0000225`; goto cleanup.
     - `buf_extra = ExAllocatePool2(0x100, req_size as u64, 0x52504e50)`; if `0`: `status = 0xc0000017`; goto cleanup.
     - `st = 0x8e1570(ctx, dev_key, 2, reg_handle, 0, key_extra, &mut prop_type, buf_extra, req_size, &mut req_size, 0)`; if `(st as i32) < 0`: `status = st`; goto cleanup.
   - **Else if `st == 0xc0000225`:**
     - Set `buf_single = placeholder` (static pointer; `buf_extra` stays `0`).
   - **Else:** goto **Special Status Map** (step 6).
   - **Expand & persist:**
     - `st = 0x82d55c(ctx, aux_ctx, buf_extra, buf_single, placeholder, 0, 0, &mut req_size)`.
     - If `st == 0`: `status = 0xc000003e` (`STATUS_DATA_ERROR`); goto cleanup.
     - If `st != 0xc0000023`: `status = st`; goto cleanup.
     - `buf_cached = ExAllocatePool2(0x100, req_size as u64, 0x52504e50)`; if `0`: `status = 0xc0000017`; goto cleanup.
     - `st = 0x82d55c(ctx, aux_ctx, buf_extra, buf_single, placeholder, buf_cached, req_size, &mut req_size)`; if `(st as i32) < 0`: `status = st`; goto cleanup.
     - Call `0x8f63f8(ctx, dev_key, 2, reg_handle, 0, key_cached, 0x2012, buf_cached, req_size, 0)` (return value ignored).
5. **Phase 3 — Legacy query & final merge:**
   - `st = 0x9ca4f4(ctx, dev_key, reg_handle, legacy_key, &mut prop_type, 0, 0, &mut req_size)`.
   - If `st == 0xc0000225`: `req_size = 0`.
   - Else if `st != 0xc0000023`: `status = st`; goto cleanup.
   - `force_read = 0x69fc10()`.
   - If `req_size != 0` and (`force_read != 0` or `out_buf_size > 0`):
     - `buf_legacy = ExAllocatePool2(0x100, req_size as u64, 0x52504e50)`; if `0`: `status = 0xc0000017`; goto cleanup.
     - `st = 0x9ca4f4(ctx, dev_key, reg_handle, legacy_key, &mut prop_type, buf_legacy, req_size, &mut req_size)`; if `(st as i32) < 0`: `status = st`; goto cleanup.
   - `status = 0xaf0d50(buf_cached, buf_legacy, placeholder, out_buf, out_buf_size, out_req_size)`.
   - If `(status as i32) >= 0` or `status == 0xc0000023`: write `*(u32*)(out_prop_type) = 0x2012`.
   - Goto cleanup.
6. **Special Status Map (no pool allocations exist):**
   - If `prop_type == 0x2012` and `st != 0xc000090b` and `st != 0`: return `st`.
   - Else: return `0xc0000225` (`STATUS_NOT_FOUND`).
7. **Cleanup:**
   - If `buf_single != 0` and `buf_single != placeholder`: `ExFreePoolWithTag(buf_single, 0)`.
   - If `buf_cached != 0`: `ExFreePoolWithTag(buf_cached, 0)`.
   - If `buf_legacy != 0`: `ExFreePoolWithTag(buf_legacy, 0)`.
   - If `buf_extra != 0`: `ExFreePoolWithTag(buf_extra, 0)`.
   - Return `status`.

#### Quirks
- `QUIRK-PNP-9305`: `buf_single` aliases the static `PAGE` string `placeholder` when `key_single` returns `0xc0000225`; cleanup MUST guard `buf_single != placeholder` before calling `ExFreePoolWithTag`.
- `QUIRK-PNP-9306`: In Phase 3, if `0x69fc10() == 0` and `out_buf_size == 0`, `buf_legacy` is intentionally NOT allocated or read even when `req_size != 0` (`NULL` is passed to `0xaf0d50`).
- `QUIRK-PNP-9307`: `0x82d55c` returning `0` on a zero-byte size query is treated as `0xc000003e` (`STATUS_DATA_ERROR`).

#### Concrete Test Vectors
- **TV-02A:** `0x98ed6c` returns `0` with `has_info = 0` -> returns `0xc0000225`, `*out_prop_type` untouched.
- **TV-02B:** `prop_key = {0x40e856266a3433f4, 0x4b88d2ecd9dbb9a9, 0x14}`; Phase 1 `0x8e1570` returns `0xc0000023` (`prop_type = 0x2012`, `req_size = 32`) then `0`; `0x9ca4f4` returns `0xc0000225`; `0xaf0d50` returns `0xc0000023` -> writes `*out_prop_type = 0x2012`, frees `buf_cached`, returns `0xc0000023`.
- **TV-02C:** Non-upper `prop_key`; Phase 1 returns `0xc0000225`; Phase 2 `key_single` returns `0xc0000225` -> calls `0x82d55c` with `buf_extra = 0, buf_single = base+0xb04330, placeholder = base+0xb04330`; if `0x82d55c` returns `0`, does NOT free `placeholder` and returns `0xc000003e`.
- **TV-02D:** Phase 2 `key_single` returns `0xc0000001` with `prop_type = 0x2012` -> returns `0xc0000001`; returns `0xc000090b` with `prop_type = 0x2012` -> returns `0xc0000225`.

---

### 2.3 `NT-BATCH93-0003` — `sub_140796b50` (Compressed Token-Stream Huffman/Bitstream Block Encoder)

- **Location & metrics:** RVA `0x796b50..0x796fe6`, `.pdata = 1,174 B`, `nat = 1,173 B`, section `PAGE`.
- **Signature:** `fn sub_140796b50(ctx: *mut CompressCtx, raw_buf: u64, raw_byte_len: u32, token_buf: *const u8, token_byte_len: u32, bit_writer: *mut BitWriter, out_compressed: *mut u32) -> u32` (**`argc = 7`**, **`GT4 = true`**, `preserve_rax = 0`).
  - Parameter mapping: `rcx=ctx`, `rdx=raw_buf`, `r8d=raw_byte_len`, `r9=token_buf`, `[rsp_entry+0x28]=token_byte_len (u32)`, `[rsp_entry+0x30]=bit_writer`, `[rsp_entry+0x38]=out_compressed`.
- **Evidence class:** `decompiler-derived` (`official` for `RTL_BITMAP` / `RtlCopyBitMap` and `NTSTATUS`).

#### Global RVAs & Static Data

| RVA | Section | Contents |
|---|---|---|
| `0x34850` | `.rdata` | `u32` bitmask lookup table `[0, 1, 3, 7, 0xf, 0x1f, 0x3f, 0x7f, 0xff, ...]` where low byte of entry `k` (`0..=8`) is `((1u32 << k) - 1) as u8`. |

#### Exact Struct Layouts

1. **`CompressCtx`** (`ctx`):
   - `+0x00` (`*const u16`): Pointer to configuration header word `hdr`.
   - `+0x08..+0x17` (`[u8; 16]`): Zeroed on uncompressed fallback path only.
   - `+0x18` (`u32`): `base_bits` (pre-computed token-payload bit count).
   - `+0x1c` (`[u32; ...]`): Primary Huffman code table (lit/match tokens); each entry encodes `nbits = entry & 0x1f`, `code = entry >> 5`.
   - `+0xb1c` (`[u32; ...]`): Secondary Huffman code table (extra-length tokens); same encoding.
   - `+0x1620`: Scratch workspace passed to `0x794800`.

2. **`BitWriter`** (`bit_writer`):
   - `+0x00` (`*mut u8`): Output byte buffer.
   - `+0x08` (`u32`): Current bit position `bit_pos`.
   - `+0x0c` (`u32`): Buffer capacity in bits `bit_cap`.

3. **Stack `RTL_BITMAP`** (16 bytes each, built on uncompressed fallback):
   - `+0x00` (`u32`): `SizeOfBitMap`
   - `+0x04` (`u32`): `0` (padding)
   - `+0x08` (`u64`): `Buffer`

#### Callee Signatures

| RVA | Signature | Notes |
|---|---|---|
| `0x46a190*` | `(src: *const RtlBitMap, dst: *mut RtlBitMap, dst_bit_off: u32) -> ()` | `RtlCopyBitMap` |
| `0x794800` | `(workspace: u64, table: u64, sym_count: u32, flag: u32, table_again: u64, bit_writer: u64, out_bits: *mut u32) -> u32` | 7 args; always called with `flag = 0`. Native LTCG preserves `r9d`. |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Compute alphabet sizes:**
   - `hdr = *(u16*)(*(u64*)ctx)`; `saved_bit_pos = *(u32*)(bit_writer + 0x08)`; `total_bits = *(u32*)(ctx + 0x18)`.
   - `w = (hdr & 0x1f) as u32`; `sub_f = ((hdr >> 5) & 7) as u32`.
   - `val = (1u32 << w).wrapping_sub(sub_f).wrapping_sub(0xf6)`.
   - `msb = 31 - val.leading_zeros()` (x86 `bsr`; callers ensure `val > 0`).
   - `count1 = w.wrapping_add(0x14) << 4`.
   - `count2 = (if (val & val.wrapping_sub(1)) != 0 { msb + 1 } else { msb }).wrapping_add(0xe8)`.
2. **Emit Huffman tables:**
   - `bits_out = 0u32`.
   - `st = 0x794800(ctx + 0x1620, ctx + 0x1c, count1, 0, ctx + 0x1c, bit_writer, &mut bits_out)`; if `(st as i32) < 0`: return `st`.
   - `total_bits = total_bits.wrapping_add(bits_out)`.
   - `st = 0x794800(ctx + 0x1620, ctx + 0xb1c, count2, 0, ctx + 0xb1c, bit_writer, &mut bits_out)`; if `(st as i32) < 0`: return `st`.
   - `total_bits = total_bits.wrapping_add(bits_out)`.
3. **Compare against uncompressed size (`raw_bits = raw_byte_len.wrapping_mul(8)`, `bit_cap = *(u32*)(bit_writer + 0x0c)`):**
   - **If `total_bits >= raw_bits` (uncompressed fallback):**
     - Restore `*(u32*)(bit_writer + 0x08) = saved_bit_pos`.
     - If `saved_bit_pos.wrapping_add(raw_bits) > bit_cap`: return `0xc0000023` (`STATUS_BUFFER_TOO_SMALL`).
     - Call `RtlCopyBitMap(&{ raw_bits, 0, raw_buf }, &{ bit_cap, 0, *(u64*)bit_writer }, saved_bit_pos)`.
     - `*(u32*)(bit_writer + 0x08) = saved_bit_pos.wrapping_add(raw_bits)`.
     - `*(u32*)out_compressed = 0`.
     - Zero 16 bytes at `ctx + 0x08..ctx + 0x17`.
     - Return `0`.
4. **Compressed path (`total_bits < raw_bits`):**
   - `*(u32*)out_compressed = 1`.
   - If `saved_bit_pos.wrapping_add(total_bits) > bit_cap`: return `0xc0000023`.
   - Define `write_bits_le(bit_writer, bit_cap, val: u32, mut nbits: u32)`:
     - `pos = *(u32*)(bit_writer + 0x08)`; `buf = *(u64*)bit_writer`.
     - If `pos.wrapping_add(nbits) > bit_cap`: `nbits = bit_cap.wrapping_sub(pos)`; if `nbits == 0`: return.
     - `p = buf + (pos >> 3) as u64`; `bit_off = pos & 7`; `space = 8 - bit_off`; `take = min(space, nbits)`.
     - `*(u8*)p |= ((val as u8) & (((1u32 << take) - 1) as u8)) << bit_off`.
     - `rem = nbits - take`; `v = val >> space`; `p += 1`.
     - While `rem >= 8`: `*(u8*)p = v as u8` (**overwrite store, not OR**); `v >>= 8`; `rem -= 8`; `p += 1`.
     - If `rem > 0`: `*(u8*)p |= (v as u8) & (((1u32 << rem) - 1) as u8)`.
     - `*(u32*)(bit_writer + 0x08) = pos.wrapping_add(nbits)`.
   - `tok_ptr = token_buf`; `tok_end = token_buf.wrapping_add(token_byte_len as u64)`.
   - While `tok_ptr < tok_end`:
     - If `*(u32*)(bit_writer + 0x08) >= bit_cap`: return `0xc0000023`.
     - `tok = *(u16*)tok_ptr`; `e1 = *(u32*)(ctx + 0x1c + 4 * (tok as u64))`; `write_bits_le(..., e1 >> 5, e1 & 0x1f)`; `tok_ptr += 2`.
     - If `tok >= 0x100` and `(tok & 0x0f) == 0x0f`:
       - `len_sym = *(u8*)tok_ptr`; `e2 = *(u32*)(ctx + 0xb1c + 4 * (len_sym as u64))`; `write_bits_le(..., e2 >> 5, e2 & 0x1f)`; `tok_ptr += 1`.
       - If `len_sym > 0xe8` (unsigned `u8` compare):
         - `extra_len = *(u32*)tok_ptr`; `write_bits_le(..., extra_len, (len_sym as u32) - 0xe8)`; `tok_ptr += 4`.
     - If `tok > 0x14f`:
       - `extra_off = *(u32*)tok_ptr`; `nbits_off = ((tok as u32) - 0x140) >> 4`; `write_bits_le(..., extra_off, nbits_off)`; `tok_ptr += 4`.
   - Return `0`.

#### Quirks
- `QUIRK-CMP-9308`: `write_bits_le` uses `|=` on the first and last partial bytes, but a direct `=` store on full middle bytes (`rem >= 8`).
- `QUIRK-CMP-9309`: `0x794800` preserves `r9d = 0` in native LTCG; clean-room callers must explicitly pass `0` as the 4th argument on both calls.
- `QUIRK-CMP-9310`: On the compressed path, the loop checks `bit_pos >= bit_cap` at the top of each token; if the preceding token filled `bit_pos` to `bit_cap` and another token remains, it returns `0xc0000023`.

#### Concrete Test Vectors
- **TV-03A (Alphabet sizing):** `hdr = 0x006c` (`w=12, sub_f=3`) -> `val = 3847`, `count1 = 512`, `count2 = 244`. `hdr = 0x0048` (`w=8, sub_f=2`) -> `val = 8` (power of 2), `count1 = 448`, `count2 = 235`.
- **TV-03B (Uncompressed fallback):** `ctx+0x18 = 10`, `bits1 = 30`, `bits2 = 24` (`total_bits = 64`), `raw_byte_len = 8` (`raw_bits = 64`), `saved_bit_pos = 0`, `bit_cap = 64` -> restores `bit_pos = 0`, calls `RtlCopyBitMap`, sets `bit_pos = 64`, `*out_compressed = 0`, zeroes `ctx+0x08..+0x17`, returns `0`.
- **TV-03C (All 4 bit-write stages):** `bit_pos = 3`, `buf[0] = 0x05`, `buf[1] = 0x00`, `bit_cap = 128`, `raw_byte_len = 16`, `total_bits = 40`, 11-byte token `[tok=0x015f, len_sym=0xeb, extra_len=5u32, extra_off=1u32]`, `table1[0x15f] = (0x16 << 5) | 5`, `table2[0xeb] = (0x0d << 5) | 4` -> writes `buf[0] = 0xb5`, `buf[1] = 0xdd`, `bit_pos = 16`, `*out_compressed = 1`, returns `0`.

---

### 2.4 `NT-BATCH93-0004` — `sub_1403b5d90` (Big-Page Pool Tracker Hash Table Inserter)

- **Location & metrics:** RVA `0x3b5d90..0x3b619f`, `.pdata = 1,039 B`, `nat = 1,038 B`, section `.text`.
- **Signature:** `fn sub_1403b5d90(va: u64, tag: u32, number_of_bytes: u64, pool_type: u32, extra_hi12: u16, extra_lo8: u8) -> u32` (**`argc = 6`**, **`GT4 = true`**, `preserve_rax = 0`).
  - Parameter mapping: `rcx=va`, `edx=tag`, `r8=number_of_bytes`, `r9d=pool_type`, `[rsp_entry+0x28]=extra_hi12 (u16)`, `[rsp_entry+0x30]=extra_lo8 (u8)`.
  - Returns `1u32` (`TRUE`) on insert success, `0u32` (`FALSE`) if table expansion fails.
- **Evidence class:** `decompiler-derived` (`official` for `EX_SPIN_LOCK` / IRQL `DISPATCH_LEVEL=2` / `ExFreePoolWithTag` contracts).

#### Global RVAs

| RVA | Section | Width / Type | Role |
|---|---|---|---|
| `0xefab78` | `.data` | `*mut BigPageEntry` | `PoolBigPageTable` base pointer (array of `0x20`-byte entries; may be `0`). |
| `0xefab80` | `.data` | `u64` | `PoolBigPageTableSize` (entry count, power of 2). |
| `0xefab88` | `.data` | `u32` (`EX_SPIN_LOCK`) | `PoolBigPageTableLock` (bit 31 = exclusive, bit 30 = waiting writer, bits 0..29 = shared reader count). |
| `0xefebb4` | `.data` | `u32` | Expansion-failure counter (non-atomically incremented on `return 0`). |
| `0xf0d498` | `.data` | `u32` | Fast-path force / bugcheck-active flag (`!= 0` bypasses lock-profiling helpers). |
| `0xfc52ac` | `ALMOSTRO` | `u32` | `HvlLongSpinCountMask` (default `0xffffffff`). |
| `0xfc6af8` | `ALMOSTRO` | `u32` | `HvlEnlightenments` (bit 6 = `0x40` enables hypervisor long-spin yield). |
| `0xfc6b46` | `ALMOSTRO` | `u8` | Spinlock diagnostics bitmask (bit 0 = `0x01`, bit 5 = `0x20`). |
| `0xfc6d60` | `ALMOSTRO` | `u32` | IRQL ETW tracing enable flag. |
| `0xfc7268` | `ALMOSTRO` | `u64` | Secret XOR key applied to `va` when storing `entry + 0x18`. |
| `0xfcf100` | `CACHEALI` | `i32` / `u32` | Active big-page entry count (`lock inc` on insert; sign-extended when compared to `size` at entry). |

#### Exact Struct Layout (`BigPageEntry`, `0x20` bytes)

- `+0x00` (`u64`): `va` — bit 0 == `1` marks an empty/free slot; claimed via `lock cmpxchg` replacing old value with `va`.
- `+0x08` (`u32`): `tag` (`arg2`).
- `+0x0c` (`u32`): Bit-packed metadata `(((extra_hi12 as u32) & 0xfff) << 20) | ((pool_type & 0xfff) << 8) | (extra_lo8 as u32)`.
- `+0x10` (`u64`): `number_of_bytes` (`arg3`).
- `+0x18` (`u64`): Conditionally written ONLY when `(pool_type & 1) != 0` with `va ^ *(u64*)(base + 0xfc7268)`; left unmodified otherwise.

#### Callee Signatures

| RVA | Signature | Notes |
|---|---|---|
| `0x22b530*` | `(spin_count: u32) -> ()` | Hypervisor long-spin notification. |
| `0x22b560*` | `() -> u8` | Returns non-zero if hypervisor yield is active. |
| `0x293a40` | `(lock: u64, old_irql: u32) -> ()` | Instrumented shared spinlock acquire. |
| `0x2b3430` | `(lock: u64, old_irql: u32) -> ()` | `ExReleaseSpinLockShared`. |
| `0x2b3488` | `(lock: u64, ret_addr: u64) -> ()` | Instrumented shared spinlock release (at `DISPATCH_LEVEL`). |
| `0x2d8850` | `(lock: u64, old_irql: u32) -> ()` | Contended shared spinlock acquire slow path. |
| `0x333dc0` | `(lock: u64, old_irql: u32) -> ()` | `ExReleaseSpinLockExclusive`. |
| `0x333e14` | `(lock: u64, ret_addr: u64) -> ()` | Instrumented exclusive spinlock release (at `DISPATCH_LEVEL`). |
| `0x3b5ce0` | `(lock: u64) -> u32` | `ExTryConvertSharedSpinLockExclusive` (returns `1` on success). |
| `0x3b61a8` | `(lock: u64, ret_addr: u64) -> u32` | Instrumented shared-to-exclusive convert (returns non-zero on success). |
| `0x3b6a80` | `(_unused1: u64, _unused2: u64, out_old_list: *mut u64) -> u32` | Expands hash table; prepends displaced table nodes onto `*out_old_list` (`*(u64*)node` = `next`). Only `r8` is live! |
| `0x4f5088*` | `(cur_irql: u64, new_irql: u32) -> ()` | ETW IRQL-lower trace. |
| `0x4f50ec*` | `(old_irql: u32, new_irql: u32) -> ()` | ETW IRQL-raise trace. |
| `0xb80870` | `(ptr: u64, tag: u32) -> ()` | `ExFreePoolWithTag(ptr, 0)`. |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Hash & init:**
   - `h0 = (va >> 12).wrapping_mul(0x9e5f)`; `hash = (h0 >> 32) ^ h0`.
   - `probe_count: u32 = 0`; `old_tables: u64 = 0`.
2. **Retry loop:**
   - **Raise IRQL:** `old_irql = read_cr8() as u8`; `write_cr8(2)`; if `*(u32*)(base + 0xfc6d60) != 0`, call `0x4f50ec(old_irql as u32, 2)`.
   - **Acquire `lock_ptr = base + 0xefab88` shared:**
     - If `(*(u8*)(base + 0xfc6b46) & 0x21) != 0` and `*(u32*)(base + 0xf0d498) == 0`: call `0x293a40(lock_ptr, old_irql as u32)`.
     - Else: `expected = (*(u32*)lock_ptr) & 0x7fffffff`; loop `prev = atomic_cmpxchg_u32(lock_ptr, expected, expected.wrapping_add(1))`; if `prev == expected`, break; if `(prev as i32) >= 0`, `expected = prev` and retry; else call `0x2d8850(lock_ptr, old_irql as u32)` and break.
   - **Linear-probe insert:**
     - `table = *(u64*)(base + 0xefab78)`; `size = *(u64*)(base + 0xefab80)`.
     - If `table != 0` and `(*(i32*)(base + 0xfcf100) as i64 as u64) != size`:
       - `start_idx = (((size.wrapping_sub(1)) & hash) as u32) as u64`.
       - `start_slot = table + (start_idx << 5)`; `end_slot = table + (size << 5)`; `slot = start_slot`.
       - Loop:
         - `old = *(u64*)slot`.
         - If `(old & 1) != 0` and `atomic_cmpxchg_u64(slot, old, va) == old`:
           - Write `slot+0x08 = tag`, `slot+0x0c = (((extra_hi12 as u32) & 0xfff) << 20) | ((pool_type & 0xfff) << 8) | (extra_lo8 as u32)`, `slot+0x10 = number_of_bytes`.
           - If `(pool_type & 1) != 0`: write `slot+0x18 = va ^ *(u64*)(base + 0xfc7268)`.
           - `atomic_inc_u32(base + 0xfcf100)`.
           - **Proactive expansion:** If `probe_count >= 0x10` and `*(u32*)(base + 0xfcf100) > ((size >> 2) as u32)`:
             - If `ExTryConvertSharedSpinLockExclusive(lock_ptr) == 1`:
               - Call `0x3b6a80(0, 0, &mut old_tables)`.
               - Call `ExReleaseSpinLockExclusive(lock_ptr, old_irql as u32)`.
               - Free singly linked list `old_tables` via `ExFreePoolWithTag(p, 0)`.
               - Return `1u32`.
             - Else: call `ExReleaseSpinLockShared(lock_ptr, old_irql as u32)`, return `1u32`.
           - **Normal shared release:**
             - If `(*(u8*)(base + 0xfc6b46) & 0x01) != 0` and `*(u32*)(base + 0xf0d498) == 0`: call `0x2b3488(lock_ptr, ret_addr)`.
             - Else: `atomic_and_u32(lock_ptr, 0xbfffffff)`; `atomic_dec_u32(lock_ptr)`.
             - If `*(u32*)(base + 0xfc6d60) != 0`: call `0x4f5088(read_cr8(), old_irql as u32)`.
             - `write_cr8(old_irql as u64)`; return `1u32`.
         - `slot += 0x20`; `probe_count = probe_count.wrapping_add(1)`; if `slot >= end_slot`: `slot = table`; if `slot == start_slot`: break.
   - **Table full or `NULL` — upgrade to exclusive & expand:**
     - If `(*(u8*)(base + 0xfc6b46) & 0x21) != 0` and `*(u32*)(base + 0xf0d498) == 0`:
       - If `0x3b61a8(lock_ptr, ret_addr) == 0`: call `ExReleaseSpinLockShared(lock_ptr, old_irql as u32)`, continue retry loop.
     - Else:
       - If `atomic_bts_u32(lock_ptr, 31)` was already set: call `ExReleaseSpinLockShared(lock_ptr, old_irql as u32)`, continue retry loop.
       - `spins = 0u32`; while `(*(u32*)lock_ptr & 0xbfffffff) != 0x80000001`:
         - If `(*(u32*)lock_ptr & 0x40000000) == 0`: `atomic_or_u32(lock_ptr, 0x40000000)`.
         - `spins = spins.wrapping_add(1)`.
         - If `(spins & *(u32*)(base + 0xfc52ac)) == 0` and `(*(u32*)(base + 0xfc6af8) & 0x40) != 0` and `0x22b560() != 0`: call `0x22b530(spins)`.
         - Else: `pause`.
     - Call `expanded = 0x3b6a80(0, 0, &mut old_tables)`.
     - Release exclusive lock: if `(*(u8*)(base + 0xfc6b46) & 0x01) != 0` and `*(u32*)(base + 0xf0d498) == 0`: call `0x333e14(lock_ptr, ret_addr)`; else `*(u32*)lock_ptr = 0`.
     - Lower IRQL: if `*(u32*)(base + 0xfc6d60) != 0`: call `0x4f5088(read_cr8(), old_irql as u32)`; `write_cr8(old_irql as u64)`.
     - If `expanded == 0`: `*(u32*)(base + 0xefebb4) = (*(u32*)(base + 0xefebb4)).wrapping_add(1)`; return `0u32`.
     - Free singly linked list `old_tables` via `ExFreePoolWithTag(p, 0)`, reset `old_tables = 0`, and continue retry loop.

#### Quirks
- `QUIRK-EX-9311`: `probe_count` (`r14d`) is NOT reset to `0` on retry iterations; it accumulates across retries.
- `QUIRK-EX-9312`: Profiling helpers (`0x3b61a8`, `0x2b3488`, `0x333e14`) receive `ret_addr = *(u64*)(rsp_entry + 0x00)` (`_ReturnAddress()`).
- `QUIRK-EX-9313`: `0x3b6a80` only reads `r8` (`&mut old_tables`); `rcx`/`rdx` are unused.

#### Concrete Test Vectors
- **TV-04A (Direct insert):** `va = 0x5000`, `tag = 0x54455354`, `number_of_bytes = 0x4000`, `pool_type = 0x123`, `extra_hi12 = 0x0abc`, `extra_lo8 = 0x45`, `*(u64*)(0xfc7268) = 0x1122334455667788`, `size = 0x100`, `count = 0`, slot `0xdb` (`0x5 * 0x9e5f = 0x317db`, `& 0xff = 0xdb`) has `*(u64*)slot = 1` -> writes `slot+0x00 = 0x5000`, `slot+0x08 = 0x54455354`, `slot+0x0c = 0xabc12345`, `slot+0x10 = 0x4000`, `slot+0x18 = 0x1122334455662788`, increments `count` to `1`, returns `1`.
- **TV-04B (NULL table + expansion failure):** `table = 0`, `0x3b6a80 -> 0` -> increments `*(u32*)(0xefebb4)`, restores IRQL & lock to `0`, returns `0`.

---

### 2.5 `NT-BATCH93-0005` — `sub_140926758` (Prefetcher Section Batch Executor)

- **Location & metrics:** RVA `0x926758..0x926af3`, `.pdata = 923 B`, `nat = 922 B`, section `PAGE`.
- **Signature:** `fn sub_140926758(ctx: *mut PrefetchCtx, is_phase2: u8) -> u32` (`argc = 2`, `GT4 = false`, `preserve_rax = 0`).
  - Parameter mapping: `rcx=ctx`, `dl=is_phase2`.
- **Evidence class:** `decompiler-derived` (`official` for `KUSER_SHARED_DATA`, `ExAllocatePool2`, `ExFreePoolWithTag`, and `NTSTATUS`).

#### Absolute Hardware / Kernel-Shared Addresses (CRITICAL)

| Absolute VA | Signed `movabs` literal | Width | Field |
|---|---|---|---|
| `0xFFFFF78000000004` | `-0x87ffffffffc` | `u32` | `KUSER_SHARED_DATA->TickCountMultiplier` (8.24 fixed-point ms/tick). |
| `0xFFFFF78000000320` | `-0x87ffffffce0` | `u64` | `KUSER_SHARED_DATA->TickCountQuad` (64-bit tick counter). |

Helper formula `query_tick_ms() -> u32`:
`let tick = *(u64*)0xFFFFF78000000320; let mult = *(u32*)0xFFFFF78000000004;`
`((((tick as u32) as u64).wrapping_mul(mult as u64) >> 24) as u32).wrapping_add((((tick >> 32) as u32).wrapping_mul(mult)) << 8)`

#### Exact Struct Layouts

1. **`PrefetchCtx`** (`ctx`):
   - `+0x00` (`*mut ScenarioHdr`): Scenario header pointer `hdr` (re-read from `*(u64*)ctx` on timing epilogue).
   - `+0x10` (`*const VolEntry`): Volume/file-state array (stride `0x40`); reads `u64` flags at `vol_entry + 0x18` (requires bit 34 = `0x4_0000_0000` set).
   - `+0x28` (`u64`): Cleanup context handle passed to `0x9272e0`.
2. **`ScenarioHdr`** (`hdr`):
   - `+0x08` (`u32`): `file_count` (re-read on Pass 2 loop condition).
   - `+0x1c` (`u32`): Low 3 bits form bits `0..2` of `prio_flags`.
   - `+0x1e` (`u16`): Low 3 bits shifted `<< 3` form bits `3..5` of `prio_flags`.
   - `+0x20` (`*const FileEntry`): File descriptor array (stride `0x28`).
   - `+0x54` (`u32`): Phase-1 eligible section counter (incremented in Pass 1 when `is_phase2 == 0`).
   - `+0x60` (`u32`): Phase-1 total prefetched pages accumulator (`is_phase2 == 0`).
   - `+0x64` (`u32`): Phase-2 total prefetched pages accumulator (`is_phase2 != 0`).
   - `+0x70` (`u32`): Phase-1 elapsed ms accumulator (`is_phase2 == 0`).
   - `+0x74` (`u32`): Phase-2 elapsed ms accumulator (`is_phase2 != 0`).
3. **`FileEntry`** (stride `0x28`):
   - `+0x0c` (`u32`): `sec_count_x2` (section count is `sec_count_x2 >> 1`; skipped if `(sec_count_x2 & 0xfffffffe) == 0`).
   - `+0x10` (`*const SecEntry`): Section entry array (stride `0x30`).
4. **`SecEntry`** (stride `0x30`):
   - `+0x00` (`u32`): `flags` (eligible iff `(flags & 0x0a) == 0`, and if `is_phase2 != 0`, `(flags & 0x01) != 0`).
   - `+0x10` (`u32`): Must be `!= 0` for eligibility.
5. **`WorkItem`** (stride `0x38`, inside allocated `eligible_count << 6` byte buffer):
   - `+0x00` (`*mut ReadList`): `read_list` pointer.
   - `+0x10` (`u64`): Copied to `*(u64*)(read_list + 0x00)`.
6. **`ReadList`** (`*(u64*)(item + 0x00)`):
   - `+0x00` (`u64`): Written with `*(u64*)(item + 0x10)`.
   - `+0x08` (`u32`): `num_entries` (summed into `total_pages`; if `!= 0`, triggers flag OR).
   - `+0x10` (`u64`): OR'd with `prio_flags as u64` when `num_entries != 0`.

#### Callee Signatures

| RVA | Signature | Notes |
|---|---|---|
| `0x493988` | `(ctx: u64) -> u32` | Non-zero aborts prefetch with `0xc0000240`. |
| `0x4aeb30` | `(item: u64) -> ()` | Initializes `WorkItem`. Native LTCG preserves `rdx` (`sec`) and `r8b` (`is_phase2`). |
| `0x6c3a40*` | `(dst: u64, val: u32, len: u64) -> u64` | `memset`. |
| `0x926f04` | `(ctx: u64, sec: u64, file_idx: u32, is_phase2: u8, item: u64) -> u32` | 5 args; populates `WorkItem`. |
| `0x9272e0` | `(cleanup_ctx: u64, item: u64) -> ()` | Releases `WorkItem` resources. |
| `0x9283a0` | `(count: u32, read_lists: *const u64, flags: u32) -> u32` | Prefetch execution (`flags = 0`). |
| `0xb800f0*` | `(0x100, size: u64, 0x41536650) -> u64` | `ExAllocatePool2` (tag `'PfSA'`). |
| `0xb80870` | `(ptr: u64, 0) -> ()` | `ExFreePoolWithTag`. |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. `hdr = *(u64*)ctx`; `start_ms = query_tick_ms()`.
2. `prio_flags = (((*(u16*)(hdr + 0x1e) & 7) as u32) << 3) | (*(u32*)(hdr + 0x1c) & 7)`.
3. If `*(u32*)(hdr + 0x08) == 0`: `status = 0xc0000225`; goto step 8 (timing epilogue).
4. **Pass 1 (count eligible sections):** `eligible = 0u32`; iterate `i` in `0..*(u32*)(hdr + 0x08)`:
   - Skip file `i` if `(*(u64*)(*(u64*)(ctx + 0x10) + i*0x40 + 0x18) & 0x4_0000_0000) == 0` or `(*(u32*)(file + 0x0c) & 0xfffffffe) == 0`.
   - Iterate `j = 0` while `j < (*(u32*)(file + 0x0c) >> 1)`:
     - `sec = *(u64*)(file + 0x10) + j*0x30`; `f = *(u32*)sec`.
     - If `(f & 0x0a) == 0` and `*(u32*)(sec + 0x10) != 0`:
       - If `is_phase2 == 0`: `*(u32*)(hdr + 0x54) = (*(u32*)(hdr + 0x54)).wrapping_add(1)`; `eligible += 1`.
       - Else if `(f & 0x01) != 0`: `eligible += 1`.
   - If `eligible == 0`: `status = 0xc0000225`; goto step 8.
5. **Allocate combined buffer:** `alloc_bytes = eligible << 6` (32-bit shift, zero-extended); `buf = ExAllocatePool2(0x100, alloc_bytes as u64, 0x41536650)`.
   - If `buf == 0`: `status = 0xc000009a` (`STATUS_INSUFFICIENT_RESOURCES`); goto step 8.
   - `read_list_ptrs = buf + (eligible as u64) * 0x38`; call `memset(buf, 0, alloc_bytes as u64)`.
6. **Pass 2 (build `WorkItem`s):** `built = 0u32`; iterate `i = 0` while `i < *(u32*)(hdr + 0x08)`:
   - Same volume bit-34 and section-eligibility filters (without touching `hdr + 0x54`).
   - For each eligible section: `item = buf + (built as i32 as i64 as u64) * 0x38`; call `0x4aeb30(item)`; `st = 0x926f04(ctx, sec, i, is_phase2, item)`.
   - If `(st as i32) < 0`: call `0x9272e0(*(u64*)(ctx + 0x28), item)` then `0x4aeb30(item)`.
   - Else: `built += 1`.
   - If `built == 0`: `status = 0xc0000225`; `ExFreePoolWithTag(buf, 0)`; goto step 8.
7. **Abort check, prefetch, and cleanup:**
   - If `0x493988(ctx) != 0`: `status = 0xc0000240`.
   - Else:
     - `total_pages = 0u32`; for `k` in `0..(built as i32)`:
       - `item = buf + (k as u64) * 0x38`; `rl = *(u64*)item`; `*(u64*)rl = *(u64*)(item + 0x10)`; `*(u64*)(read_list_ptrs + (k as u64) * 8) = rl`.
       - `n = *(u32*)(rl + 0x08)`; `total_pages = total_pages.wrapping_add(n)`; if `n != 0`: `*(u64*)(rl + 0x10) |= prio_flags as u64`.
     - If `is_phase2 != 0`: `*(u32*)(hdr + 0x64) = (*(u32*)(hdr + 0x64)).wrapping_add(total_pages)`; else `*(u32*)(hdr + 0x60) = (*(u32*)(hdr + 0x60)).wrapping_add(total_pages)`.
     - `status = 0x9283a0(built, read_list_ptrs, 0)`.
   - For `k` in `0..(built as i32)`: call `0x9272e0(*(u64*)(ctx + 0x28), buf + (k as u64) * 0x38)`.
   - `ExFreePoolWithTag(buf, 0)`.
8. **Timing epilogue:** `elapsed = query_tick_ms().wrapping_sub(start_ms)`; `hdr_now = *(u64*)ctx`; if `is_phase2 != 0`: `*(u32*)(hdr_now + 0x74) += elapsed`; else `*(u32*)(hdr_now + 0x70) += elapsed` (wrapping 32-bit add). Return `status`.

#### Quirks
- `QUIRK-PF-9314`: Reads `KUSER_SHARED_DATA` directly at `0xFFFFF78000000004` and `0xFFFFF78000000320`.
- `QUIRK-PF-9315`: `0x4aeb30` preserves `rdx` (`sec`) and `r8b` (`is_phase2`) in native LTCG; clean-room callers must pass all 5 arguments explicitly to `0x926f04`.
- `QUIRK-PF-9316`: `alloc_bytes = (eligible << 6)` is computed in 32-bit arithmetic before zero-extension.

#### Concrete Test Vectors
- **TV-05A (`query_tick_ms`):** `mult = 0x0fa00000` (15.625 ms/tick), `tick_start = 0x00000001_00000100` (`start_ms = 0xa0000fa0`), `tick_end = 0x00000001_00000102` (`end_ms = 0xa0000fbf`) -> `elapsed = 31` (`0x1f`).
- **TV-05B (Empty scenario):** `hdr+0x08 = 0`, `is_phase2 = 0` -> adds `elapsed` to `hdr+0x70`, returns `0xc0000225`.
- **TV-05C (Single eligible section, phase 2):** `hdr+0x1c = 0x105`, `hdr+0x1e = 0x023` (`prio_flags = 0x1d`), `vol[0]+0x18 = 0x4_0000_0000`, `file[0]+0x0c = 2`, `sec[0] = {flags=1, +0x10=4}`, `is_phase2 = 1`, `0x926f04 -> 0` (`rl.num_entries = 12, rl.flags = 0x100`), `0x493988 -> 0`, `0x9283a0 -> 0` -> `hdr+0x54` unchanged, `rl.flags = 0x11d`, `hdr+0x64 += 12`, `hdr+0x74 += elapsed`, returns `0`.

---

### 2.6 `NT-BATCH93-0006` — `sub_140ababb4` (PnP Registry `REG_MULTI_SZ` Append/Remove Builder)

- **Location & metrics:** RVA `0xababb4..0xabaf02`, `.pdata = 846 B`, `nat = 845 B`, section `PAGE`.
- **Signature:** `fn sub_140ababb4(reg_type: u32, data_len: u32, data_ptr: *const u16, flags: u32, key_handle: u64, value_name: u64, out_len: *mut u32, out_buf: *mut u64) -> u32` (**`argc = 8`**, **`GT4 = true`**, `preserve_rax = 0`).
  - Parameter mapping: `ecx=reg_type`, `edx=data_len`, `r8=data_ptr`, `r9d=flags`, `[rsp_entry+0x28]=key_handle`, `[rsp_entry+0x30]=value_name`, `[rsp_entry+0x38]=out_len`, `[rsp_entry+0x40]=out_buf`.
- **Evidence class:** `decompiler-derived` (`official` for `REG_SZ=1`, `REG_EXPAND_SZ=2`, `REG_MULTI_SZ=7`, `KEY_VALUE_FULL_INFORMATION`, `UNICODE_STRING`, `RtlInitUnicodeString`, `RtlEqualUnicodeString`, `RtlCopyMemory`, `ExAllocatePool2`, `ExFreePoolWithTag`).

#### Exact Struct Layouts

1. **`KEY_VALUE_FULL_INFORMATION`** (`kv_info`, returned via `&mut kv_info` by `0x94d69c`):
   - `+0x08` (`u32`): `DataOffset` (byte offset from `kv_info` to UTF-16LE `REG_MULTI_SZ` data).
   - `+0x0c` (`u32`): `DataLength` (byte length of existing data).
2. **`UNICODE_STRING`** (16 bytes, two stack instances):
   - `+0x00` (`u16`): `Length` (bytes, excluding NUL).
   - `+0x02` (`u16`): `MaximumLength`.
   - `+0x08` (`*const u16`): `Buffer`.

#### Callee Signatures

| RVA | Signature | Notes |
|---|---|---|
| `0x431490*` | `(dst: *mut UnicodeString, src: *const u16) -> ()` | `RtlInitUnicodeString`. |
| `0x4b9ff8` | `(data: *const u16, len: u32) -> u8` | Validates `REG_SZ` / `REG_EXPAND_SZ` payload. |
| `0x4bf8d4` | `(data: *const u16, len: u32) -> u8` | Validates `REG_MULTI_SZ` payload. |
| `0x4c5490*` | `(multi_sz: *const u16, needle: *const u16) -> u64` | Case-insensitive `REG_MULTI_SZ` element search (non-zero if found). |
| `0x4e0a40` | `(kv_info: u64) -> u8` | Validates queried `KEY_VALUE_FULL_INFORMATION` is valid `REG_MULTI_SZ`. |
| `0x6c3640*` | `(dst: u64, src: u64, len: u64) -> u64` | `RtlCopyMemory` / `memmove`. |
| `0x9195e0*` | `(s1: *const UnicodeString, s2: *const UnicodeString, case_insensitive: u8) -> u8` | `RtlEqualUnicodeString`. |
| `0x94d69c` | `(key: u64, value_name: u64, flag: u32, out_kv: *mut u64) -> u32` | Queries registry value (`flag = 0`). |
| `0xb800f0*` | `(0x100, size: u64, 0x63647050) -> u64` | `ExAllocatePool2` (tag `'Ppdc'`). |
| `0xb80870` | `(ptr: u64, 0) -> ()` | `ExFreePoolWithTag`. |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Zero outputs:** `*out_len = 0`; `*out_buf = 0`; `kv_info = 0u64`; `res_buf = 0u64`.
2. **Input validation:**
   - If `reg_type == 1 || reg_type == 2`: if `0x4b9ff8(data_ptr, data_len) == 0`, return `0xc0000001`.
   - Else if `reg_type == 7`: if `0x4bf8d4(data_ptr, data_len) == 0`, return `0xc0000001`.
   - Else: return `0xc0000001`.
3. **Query existing value:** `st = 0x94d69c(key_handle, value_name, 0, &mut kv_info)`.
   - **If `(st as i32) < 0`:**
     - If `st != 0xc0000034` (`STATUS_OBJECT_NAME_NOT_FOUND`): goto cleanup returning `st`.
     - `status = 0`.
     - If `(flags & 0x40000) == 0` (remove mode): `res_len = 0`; goto write_outputs.
     - Else (append mode on absent value):
       - `alloc_len = if reg_type == 7 { data_len } else { data_len.wrapping_add(2) }`.
       - `res_buf = ExAllocatePool2(0x100, alloc_len as u64, 0x63647050)`; if `0`: `status = 0xc000009a`; goto cleanup.
       - `RtlCopyMemory(res_buf, data_ptr, data_len as u64)`; `res_len = alloc_len`; goto write_outputs.
   - **Else (`st >= 0`):**
     - `saved_st = st`. If `0x4e0a40(kv_info) == 0`: `status = 0xc0000001`; goto cleanup.
4. **Append mode (`(flags & 0x40000) != 0`):**
   - `ex_len = *(u32*)(kv_info + 0x0c)`; `ex_ptr = kv_info + (*(u32*)(kv_info + 0x08) as u64)`.
   - If `ex_len == 0`: `ex_len = 2`.
   - `alloc_len = ex_len.wrapping_add(data_len)`.
   - `res_buf = ExAllocatePool2(0x100, alloc_len as u64, 0x63647050)`; if `0`: `status = 0xc000009a`; goto cleanup.
   - `write_off = 0u32`; if `ex_len > 2`: `RtlCopyMemory(res_buf, ex_ptr, ex_len as u64)`; `write_off = ex_len - 2`.
   - `allow_dup = (flags & 0x20000) != 0`; `res_len = ex_len`.
   - If `reg_type == 7`:
     - If `allow_dup`: `RtlCopyMemory(res_buf + write_off as u64, data_ptr, data_len as u64)`; `res_len = alloc_len.wrapping_sub(2)`.
     - Else: `p = data_ptr`; while `*(u16*)p != 0`:
       - Compute `n = wcslen(p)` (count of non-zero `u16`s), `eb = ((n * 2) + 2) as u32`.
       - If `0x4c5490(ex_ptr, p) == 0`: `RtlCopyMemory(res_buf + write_off as u64, p, eb as u64)`; `write_off += eb`; `res_len += eb`.
       - `p += ((eb >> 1) as u64) * 2`.
   - Else (`reg_type` is `1` or `2`):
     - If `!allow_dup && ex_len != 2 && 0x4c5490(ex_ptr, data_ptr) != 0`: (skip copy; keep `res_len = ex_len`).
     - Else: `RtlCopyMemory(res_buf + write_off as u64, data_ptr, data_len as u64)`; `res_len = alloc_len`.
   - `status = saved_st`; goto write_outputs.
5. **Remove mode (`(flags & 0x40000) == 0`):**
   - `res_buf = ExAllocatePool2(0x100, *(u32*)(kv_info + 0x0c) as u64, 0x63647050)`; if `0`: `status = 0xc000009a`; goto cleanup.
   - If `reg_type != 7`: `RtlInitUnicodeString(&mut us_target, data_ptr)`.
   - `cur = kv_info + (*(u32*)(kv_info + 0x08) as u64)`; `res_len = 2u32`; `write_off = 0u32`.
   - While `*(u16*)cur != 0`:
     - `RtlInitUnicodeString(&mut us_elem, cur)`.
     - `matched = if reg_type == 7 { 0x4c5490(data_ptr, us_elem.Buffer) != 0 } else { RtlEqualUnicodeString(&us_target, &us_elem, 1) != 0 }`.
     - If `!matched`: `cb = (us_elem.Length as u32) + 2`; `RtlCopyMemory(res_buf + write_off as u64, us_elem.Buffer, cb as u64)`; `write_off += cb`; `res_len += cb`.
     - `cur += (((us_elem.Length as u64) >> 1) * 2) + 2`.
   - `status = saved_st`.
6. **Write outputs & cleanup:**
   - If `res_buf != 0`: write trailing NUL `*(u16*)(res_buf + ((res_len >> 1) as u64) * 2 - 2) = 0`.
   - `*out_len = res_len`; `*out_buf = res_buf`.
   - Cleanup: if `kv_info != 0`: `ExFreePoolWithTag(kv_info, 0)`. Return `status`.

#### Quirks
- `QUIRK-PNP-9317`: Dedup in Append `REG_MULTI_SZ` checks each element only against the *pre-existing* value `ex_ptr`, NOT against earlier elements within `data_ptr` itself.
- `QUIRK-PNP-9318`: Return status on existing-value success is `saved_st` from `0x94d69c` (any non-negative `NTSTATUS`), whereas on `STATUS_OBJECT_NAME_NOT_FOUND` it is normalized to `0`.

#### Concrete Test Vectors
- **TV-06A:** `reg_type = 4` -> `*out_len = 0`, `*out_buf = 0`, returns `0xc0000001`.
- **TV-06B:** `reg_type = 1`, `data = L"foo\0"` (`data_len = 8`), `flags = 0x40000`, `0x94d69c -> 0xc0000034` -> allocates 10 B, produces `L"foo\0\0"`, `*out_len = 10`, returns `0`.
- **TV-06C:** `reg_type = 7`, `flags = 0x40000` (dedup), existing `L"A\0B\0\0"` (10 B), input `L"B\0C\0\0"` (10 B) -> produces `L"A\0B\0C\0\0"`, `*out_len = 14`, returns `0`.
- **TV-06D:** `reg_type = 1`, `flags = 0` (remove), existing `L"A\0B\0C\0\0"` (14 B), input `L"b\0"` -> case-insensitively strips `"B"`, produces `L"A\0C\0\0"`, `*out_len = 10`, returns `0`.

---

### 2.7 `NT-BATCH93-0007` — `sub_140654930` (`KeGenericCallDpc` Two-Phase Rendezvous Callback)

- **Location & metrics:** RVA `0x654930..0x654c4b`, `.pdata = 795 B`, `nat = 794 B`, section `.text`.
- **Signature:** `fn sub_140654930(_dpc: u64, work_batch: *const WorkBatch, done_counter: *mut u32, barrier: *mut DpcBarrier) -> ()` (`argc = 4`, `GT4 = false`, `preserve_rax = 0`).
  - Parameter mapping: `rcx=_dpc` (unused `KDPC*`), `rdx=work_batch`, `r8=done_counter` (`SystemArgument1`), `r9=barrier` (`SystemArgument2`).
- **Evidence class:** `decompiler-derived` (`official` for `KDEFERRED_ROUTINE` / `KeGenericCallDpc` callback contract).

#### Global RVAs

| RVA | Section | Width | Role |
|---|---|---|---|
| `0xfc52ac` | `ALMOSTRO` | `u32` | `HvlLongSpinCountMask` (default `0xffffffff`). |
| `0xfc6af8` | `ALMOSTRO` | `u32` | `HvlEnlightenments` (bit 6 = `0x40`). |
| `0xfc6b78` | `ALMOSTRO` | `u32` | Hypervisor monitor-wait capability flags (bit 17 = `0x20000`). |

#### Exact Struct Layouts

1. **`WorkBatch`** (`work_batch`):
   - `+0x00` (`u32`): `count` (number of items; re-read on every iteration).
   - `+0x08` (`[WorkEntry; count]`): Array of `0x38`-byte entries; entry `i` address is `work_batch + 0x08 + (i as u64) * 0x38`.
2. **`DpcBarrier`** (`barrier`, 8 bytes):
   - `+0x00` (`u32`): `state` — bit 31 (`0x80000000`) = sense/generation bit; bit 30 (`0x40000000`) = parked-waiter flag; bits `0..29` (`0x3fffffff`) = remaining arrivals.
   - `+0x04` (`u32`): `total_cpus` — reset count OR'd with new sense bit when last CPU arrives.

#### Callee Signatures

| RVA | Signature | Notes |
|---|---|---|
| `0x221420` | `(barrier: u64) -> ()` | Wakes parked waiters when old barrier word had bit 30 set. |
| `0x22b530*` | `(spin_count: u32) -> ()` | Hypervisor long-spin yield. |
| `0x22b560*` | `() -> u8` | Returns non-zero if hypervisor yield is active. |
| `0x4fb50c` | `(addr: u64, expected_ptr: *const u32, width: u32) -> ()` | Monitor-wait (`width = 4`) while `*(u32*)addr == *expected_ptr`. |
| `0x4fbcfc` | `() -> u8` | Returns non-zero if monitor-wait parking is enabled. |
| `0x654680` | `(entry: u64) -> ()` | Executes one `0x38`-byte `WorkEntry` (called ONLY by the Barrier-1 leader CPU). |

#### Exact Control-Flow, Arithmetic & Return Semantics

Define helper `wait_barrier_sense(barrier: *mut u32, target_sense: u32)`:
- `spins = 0u32`; `hv_yields = 0u32`.
- While `(*(u32*)barrier & 0x80000000) != target_sense`:
  - `spins = spins.wrapping_add(1)`.
  - If `(spins & *(u32*)(base + 0xfc52ac)) == 0` and `(*(u32*)(base + 0xfc6af8) & 0x40) != 0` and `0x22b560() != 0`:
    - `hv_yields = hv_yields.wrapping_add(1)`.
    - If `0x4fbcfc() != 0` and `(*(u32*)(base + 0xfc6b78) & 0x20000) != 0` and `(hv_yields & 7) == 0`:
      - `c = *(u32*)barrier`.
      - While `(c & 0x80000000) != target_sense`:
        - `desired = c | 0x40000000`; `prev = atomic_cmpxchg_u32(barrier, c, desired)`.
        - If `prev == c`:
          - `expected_slot = desired`; do `{ 0x4fb50c(barrier, &expected_slot, 4); c = *(u32*)barrier; }` while `c == desired`.
        - Else: `c = prev`.
    - Else: call `0x22b530(spins)`.
  - Else: `pause`.

Define helper `barrier_arrive(barrier: *mut DpcBarrier) -> bool` (returns `true` if caller was last arriver):
- `new_val = atomic_fetch_add_u32(&barrier.state, 0xffffffffu32).wrapping_sub(1)`.
- `target_sense = (!new_val) & 0x80000000`.
- If `(new_val & 0x3fffffff) == 0`:
  - `prev = atomic_swap_u32(&barrier.state, target_sense | *(u32*)(barrier + 4))`.
  - If `(prev & 0x40000000) != 0`: call `0x221420(barrier)`.
  - Return `true`.
- Else:
  - `wait_barrier_sense(&barrier.state, target_sense)`.
  - Return `false`.

Main body:
1. `is_leader = barrier_arrive(barrier)` (Phase 1 corral).
2. If `is_leader`:
   - `i = 0u32`; while `i < *(u32*)work_batch`: call `0x654680(work_batch + 0x08 + (i as u64) * 0x38)`; `i += 1`.
3. `_ = barrier_arrive(barrier)` (Phase 2 release — both leader and followers synchronize here).
4. `atomic_dec_u32(done_counter)` (`KeSignalCallDpcDone`).

#### Quirks
- `QUIRK-KE-9319`: Only the CPU that arrives *last* at Barrier 1 executes the `0x654680` work loop; all earlier CPUs wait at Barrier 1 and proceed directly to Barrier 2, guaranteeing exclusive stop-the-world execution of the work batch.

#### Concrete Test Vectors
- **TV-07A (1-CPU leader fast path):** `barrier = [1, 1]`, `work_batch = { count: 2, ... }`, `done_counter = 1` -> Barrier 1 flips `barrier[0]` to `0x80000001`, calls `0x654680(work_batch+0x08)` and `0x654680(work_batch+0x40)`, Barrier 2 flips `barrier[0]` back to `0x00000001`, decrements `done_counter` to `0`.
- **TV-07B (2-CPU waiter wake):** `barrier = [2, 2]`, `done_counter = 2`. Follower arrives first (`state` becomes `1`, sets bit 30 -> `0x40000001`), leader arrives second (`new_val = 0x40000000`), `xchg` writes `0x80000002` and sees bit 30 set -> calls `0x221420(barrier)`, runs work loop once, both cross Barrier 2 (`state` -> `2`), both decrement `done_counter` (`2 -> 0`).

---

### 2.8 `NT-BATCH93-0008` — `sub_140ac3ad8` (CM Hive Root Key Node Creator)

- **Location & metrics:** RVA `0xac3ad8..0xac3db7`, `.pdata = 735 B`, `nat = 734 B`, section `PAGE`.
- **Signature:** `fn sub_140ac3ad8(hive: u64, parse_ctx: u64, name: *const UnicodeString, diag_ctx: u64, out_root_cell: *mut u32) -> u32` (**`argc = 5`**, **`GT4 = true`**, `preserve_rax = 0`).
  - Parameter mapping: `rcx=hive`, `rdx=parse_ctx`, `r8=name`, `r9=diag_ctx`, `[rsp_entry+0x28]=out_root_cell`.
- **Evidence class:** `decompiler-derived` (`official` for `KUSER_SHARED_DATA->SystemTime`, `SeAssignSecurity`, `SeDeassignSecurity`, `ExFreePoolWithTag`, `CM_KEY_NODE` signature `'nk'`, and `NTSTATUS`).

#### Global RVAs & Absolute Kernel-Shared Address

| Address / RVA | Section | Width | Role |
|---|---|---|---|
| `0xFFFFF78000000014` (`-0x87fffffffec`) | `KUSER_SHARED_DATA` | `u64` | Current `SystemTime` written to `knode->LastWriteTime` (`+0x04`). |
| `0xfc6b00` (RVA) | `ALMOSTRO` | `*const ObjectType` | `CmKeyObjectType` (`+0x4c` = `GenericMapping`, `+0x64` = `u32 PoolType`). |

#### Exact Struct Layouts

1. **`Hive`** (`hive`):
   - `+0x40` (`*mut BaseBlock`): `BaseBlock`; `+0x24` (`u32`) is `RootCell` written on commit.
   - `+0x8c` (`u8`): Bit 0 (`0x01`) selects cell-release helper (`0x8651c0` if set, `0x85e4e0` if clear).
   - `+0x1010` (`u32`): Hive flags; bit 5 (`0x20`) selects direct SD helper `0x7eac3c` + `ExFreePoolWithTag` instead of `SeAssignSecurity`.
2. **`ParseCtx`** (`parse_ctx`):
   - `+0x0c` (`u32`): Flags; bit 26 (`0x04000000`) guards freeing old `*(u64*)(holder + 0x30)` and is cleared (`btr 0x1a`) when transferring `sec_desc`.
   - `+0x20`: Embedded `SECURITY_SUBJECT_CONTEXT` (`parse_ctx + 0x20` passed by address).
   - `+0x40` (`u64`): Explicit `PSECURITY_DESCRIPTOR` passed as `rdx` to `SeAssignSecurity`.
   - `+0x48` (`*mut SdHolder`): Holder struct; `+0x30` (`u64`) receives transferred `sec_desc`.
3. **`DiagCtx`** (`diag_ctx`):
   - `+0x00` (`u32`): Flags (bit 0 = `0x01`).
   - `+0x18` (`u32`): Flags2 (bit 2 = `0x04`). Both bits set -> call `SeDeassignSecurity(&mut sec_desc)` during cleanup.
   - `+0x30` (`u64`): Sub-context handle passed to `0x861e34`, `0x99da28`, `0x99dbb4`, `0x861e84`.
4. **`CM_KEY_NODE`** (`knode`, size `0x4c + name_size`):
   - `+0x00` (`u32`): `0x000c6b6e` (`Signature = 0x6b6e` `'nk'`, `Flags = 0x000c` `KEY_HIVE_ENTRY | KEY_NO_DELETE`).
   - `+0x02` (`u16`): OR'd with `0x0020` (`KEY_COMP_NAME`) if `copied_len < name->Length`.
   - `+0x04` (`u64`): `LastWriteTime = *(u64*)0xFFFFF78000000014`.
   - `+0x10`, `+0x1c`, `+0x20`, `+0x28`, `+0x2c`, `+0x30` (each `u32`): Initialized to `0xffffffff` (`HCELL_NIL`).
   - `+0x48` (`u16`): `NameLength = copied_len`.
   - `+0x4c`: `Name` bytes populated by `0x863538`.

#### Callee Signatures

| RVA | Signature |
|---|---|
| `0x6c3a40*` | `(dst: u64, val: u32, len: u64) -> u64` (`memset`) |
| `0x7eac3c` | `(subj_ctx: u64) -> u64` |
| `0x8487e8` | `(hive: u64, cell: u32, knode: u64, storage_type: u32, sd: u64, flag: u8, out_sec_cell: u64) -> u32` (7 args) |
| `0x853748` | `(hive: u64) -> ()` |
| `0x857efc` | `(hive: u64) -> ()` |
| `0x859820` | `(diag_ctx: u64, checkpoint: u32, status: u32) -> ()` |
| `0x85e4b0*` | `(release_ctx: *mut u64) -> ()` |
| `0x85e4e0*` | `(hive: u64, release_ctx: *mut u64) -> ()` |
| `0x861e34` | `(sub_ctx: u64) -> ()` |
| `0x861e84` | `(sub_ctx: u64) -> ()` |
| `0x862234` | `(hive: u64, size: u32, storage: u32, out_cell: *mut u32, out_ptr: *mut u64, release_ctx: *mut u64) -> u32` (6 args) |
| `0x862ccc` | `(hive: u64, cell: u32) -> ()` |
| `0x863164` | `(name: *const UnicodeString) -> u16` |
| `0x863538` | `(dst: u64, name: *const UnicodeString) -> u16` |
| `0x8651c0*` | `(hive: u64, release_ctx: *mut u64) -> ()` |
| `0x8907a8` | `(hive: u64) -> ()` |
| `0x8cd230` | `(parent_sd: u64, explicit_sd: u64, out_sd: *mut u64, is_dir: u8, subj_ctx: u64, gen_map: u64, pool_type: u32) -> u32` (`SeAssignSecurity`, 7 args) |
| `0x99da28` | `(sub_ctx: u64) -> ()` |
| `0x99dbb4` | `(sub_ctx: u64) -> u32` |
| `0xa37e50` | `(sd_ptr: *mut u64) -> u32` (`SeDeassignSecurity`) |
| `0xb80870` | `(ptr: u64, tag: u32) -> ()` (`ExFreePoolWithTag`, `tag = 0`) |
| `0xbc79c8` | `(hive: u64) -> ()` |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. Initialize `cell_index = 0xffffffffu32`, `release_ctx = 0u64`, `knode = 0u64`, `sec_desc = 0u64`.
2. Call `0x85e4b0(&mut release_ctx)` and `0x857efc(hive)`.
3. `alloc_size = (0x863164(name) as u32) + 0x4c`.
4. `st = 0x862234(hive, alloc_size, 0, &mut cell_index, &mut knode, &mut release_ctx)`.
   - If `(st as i32) < 0`: call `0x859820(diag_ctx, 0x30100, st)`; `status = st`; `cell_to_free = cell_index`; goto cleanup.
5. Zero & populate `knode`:
   - `memset(knode, 0, alloc_size as u64)`.
   - Write `knode+0x00 = 0x000c6b6e`, `knode+0x04 = *(u64*)0xFFFFF78000000014`, and `0xffffffff` to offsets `+0x10, +0x1c, +0x20, +0x28, +0x2c, +0x30`.
   - `copied = 0x863538(knode + 0x4c, name)`; `*(u16*)(knode + 0x48) = copied`; if `copied < *(u16*)name`: `*(u16*)(knode + 0x02) |= 0x20`.
6. Create security descriptor:
   - If `(*(u32*)(hive + 0x1010) & 0x20) != 0`:
     - `sec_desc = 0x7eac3c(parse_ctx + 0x20)`.
     - If `sec_desc == 0`: `status = 0xc000009a`; call `0x859820(diag_ctx, 0x30200, status)`; `cell_to_free = cell_index`; goto cleanup.
   - Else:
     - `ot = *(u64*)(base + 0xfc6b00)`.
     - `st = SeAssignSecurity(0, *(u64*)(parse_ctx + 0x40), &mut sec_desc, 1, parse_ctx + 0x20, ot + 0x4c, *(u32*)(ot + 0x64))`.
     - If `(st as i32) < 0`: `status = st`; call `0x859820(diag_ctx, 0x30300, status)`; `cell_to_free = cell_index`; goto cleanup.
7. Assign security cell:
   - Call `0x853748(hive)`; `cell_to_free = cell_index`.
   - `st = 0x8487e8(hive, cell_to_free, knode, cell_to_free >> 31, sec_desc, 0, knode + 0x2c)`.
   - Call `0xbc79c8(hive)`.
   - If `(st as i32) < 0`: `status = st`; call `0x859820(diag_ctx, 0x30400, status)`; goto cleanup.
8. Commit transaction:
   - Call `0x861e34(*(u64*)(diag_ctx + 0x30))`, `0x99da28(*(u64*)(diag_ctx + 0x30))`, `st = 0x99dbb4(*(u64*)(diag_ctx + 0x30))`, `0x861e84(*(u64*)(diag_ctx + 0x30))`.
   - If `(st as i32) < 0`: `status = st`; call `0x859820(diag_ctx, 0x30500, status)`; goto cleanup.
   - Write `*(u32*)(*(u64*)(hive + 0x40) + 0x24) = cell_to_free` and `*out_root_cell = cell_to_free`.
   - Set `cell_to_free = 0xffffffffu32` (disarm rollback cell free) and `status = 0`.
9. **Cleanup (always runs):**
   - If `sec_desc != 0`:
     - If `(*(u32*)(hive + 0x1010) & 0x20) != 0`: `ExFreePoolWithTag(sec_desc, 0)`.
     - Else if `(*(u32*)diag_ctx & 1) != 0` and `(*(u32*)(diag_ctx + 0x18) & 4) != 0`: `SeDeassignSecurity(&mut sec_desc)`.
     - Else:
       - `holder = *(u64*)(parse_ctx + 0x48)`.
       - If `(*(u32*)(parse_ctx + 0x0c) & 0x04000000) == 0` and `*(u64*)(holder + 0x30) != 0`: `ExFreePoolWithTag(*(u64*)(holder + 0x30), 0)`.
       - `*(u32*)(parse_ctx + 0x0c) &= !0x04000000`.
       - `*(u64*)(holder + 0x30) = sec_desc`.
   - If `knode != 0`:
     - If `(*(u8*)(hive + 0x8c) & 1) != 0`: call `0x8651c0(hive, &mut release_ctx)`; else call `0x85e4e0(hive, &mut release_ctx)`.
   - If `cell_to_free != 0xffffffff`: call `0x862ccc(hive, cell_to_free)`.
   - Call `0x8907a8(hive)`.
   - Return `status`.

#### Quirks
- `QUIRK-CM-9320`: Reads `KUSER_SHARED_DATA->SystemTime` directly at `0xFFFFF78000000014`.
- `QUIRK-CM-9321`: When `sec_desc != 0`, `hive+0x1010 & 0x20 == 0`, and NOT (`diag_ctx+0x00 & 1 && diag_ctx+0x18 & 4`), ownership of `sec_desc` is transferred into `*(u64*)(*(u64*)(parse_ctx + 0x48) + 0x30)` even on error paths!

#### Concrete Test Vectors
- **TV-08A (Success, compressed ASCII name):** `name = { Length: 8, Buffer: L"ROOT" }`, `0x863164 -> 4`, `0x862234 -> 0 (cell=0x20)`, `0x863538 -> 4 (< 8)` -> `knode+0x00 = 0x002c6b6e`, `knode+0x48 = 4`, `base_block+0x24 = 0x20`, `*out_root_cell = 0x20`, `0x862ccc` NOT called, returns `0`.
- **TV-08B (Rollback on `0x8487e8` failure):** `hive+0x1010 = 0x20`, `hive+0x8c = 1`, `0x7eac3c -> sd`, `0x8487e8 -> 0xc000009a` -> logs checkpoint `0x30400`, calls `ExFreePoolWithTag(sd, 0)`, `0x8651c0`, `0x862ccc(hive, cell)`, `0x8907a8(hive)`, returns `0xc000009a`.

---

### 2.9 `NT-BATCH93-0009` — `sub_1404e19c4` (Huge-PFN Bucket Scanner & Allocator)

- **Location & metrics:** RVA `0x4e19c4..0x4e1c84`, `.pdata = 704 B`, `nat = 703 B`, section `.text`.
- **Signature:** `fn sub_1404e19c4(ctx: u64, node_info: u64, counter_ptr: *mut u32) -> u64` (`argc = 3`, `GT4 = false`, `preserve_rax = 0`).
  - Parameter mapping: `rcx=ctx`, `rdx=node_info`, `r8=counter_ptr`.
  - Returns non-zero 22-bit huge-PFN index (`1..=0x3fffff`, zero-extended to `u64`) on success, or `0u64` if no matching entry is found.
- **Evidence class:** `decompiler-derived`.

#### Global RVAs

| RVA | Section | Width / Type | Role |
|---|---|---|---|
| `0xe2dd00` | `.data` | `[u32; 4]` | Bucket counts per color class (`0..=3`); element `0` is also used as `bucket_count` and node-list stride multiplier. |
| `0xe300f8` | `.data` | `*const u64` | Huge-PFN validity bitmap base pointer (`bt [valid_bm], cand_idx`). |
| `0xe30100` | `.data` | `*mut u64` | Huge-PFN entry array base pointer (8 bytes per entry; `pfn_ptr = pfn_db + cand_idx * 8`). |
| `0xe30108` | `.data` | `*mut u32` | Huge-PFN per-entry lock bitmap base pointer (1 bit per entry, unlocked via `lock and`). |

#### Exact Struct Layouts

1. **`NodeInfo`** (`node_info`):
   - `+0x3a88` (`*const Partition`): Pointer to parent partition descriptor `part`.
2. **`Partition`** (`part`):
   - `+0x00` (`u16`): `part_id` (matched against `(pfn_val >> 4) & 0x7ff`).
   - `+0x10` (`u64`): Base address of `NodeInfo` array; node index is `(((node_info.wrapping_sub(base_addr)) as i64) >> 7).wrapping_mul(-0xae1a583265f11c1i64)`.
   - `+0x4110` (`*const u64`): Base pointer of per-node bucket head table.
3. **Stack `ColorInfo`** (16 bytes, zero-initialized, populated by `0x23c4e0`):
   - `+0x08` (`u64`): `color_word`; `color_class = (color_word >> 16) & 3`.
4. **Bucket entry (`*(u64*)(list_base + slot_idx * 8)`):**
   - Bits `37..58` (`(entry >> 37) & 0x3fffff`): 22-bit candidate huge-PFN index (`0` = empty bucket).
5. **Huge-PFN entry (`*(u64*)pfn_ptr`):**
   - Bits `0..2`: State (must equal `2`).
   - Bits `4..14`: Partition ID (must equal `part_id`).
   - Bit `59` (`0x3b`): Ineligible/busy flag (must be `0`).

#### Callee Signatures

| RVA | Signature |
|---|---|
| `0x23c4e0` | `(p1: u32, p2: u32, node_id_plus1: u32, out_color: *mut [u8; 16]) -> ()` (`p1=0, p2=0`) |
| `0x4033b0` | `(pfn_ptr: u64) -> ()` (acquires PFN entry lock bit) |
| `0x43ea30` | `(ctx: u64, flag: u32, pfn_ptr: u64, mode: u32) -> u32` (`flag=0, mode=1`; non-zero = claimed) |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Setup:**
   - `part = *(u64*)(node_info + 0x3a88)`; `part_id = *(u16*)part`.
   - `node_idx = (((node_info.wrapping_sub(*(u64*)(part + 0x10))) as i64) >> 7).wrapping_mul(-0xae1a583265f11c1i64)`.
   - Zero 16-byte `color_info`; call `0x23c4e0(0, 0, (node_idx as u32).wrapping_add(1), &mut color_info)`.
   - `bucket_count = *(u32*)(base + 0xe2dd00)`.
   - `seq = atomic_fetch_add_u32(counter_ptr, 1)`.
   - `color_class = (*(u64*)(&color_info + 8) >> 16) & 3`.
   - `slot_idx = ((seq % *(u32*)(base + 0xe2dd00 + color_class * 4)) & 0xff) as u64`.
   - Re-read `n_buckets = *(u32*)(base + 0xe2dd00)` and `part2 = *(u64*)(node_info + 0x3a88)`.
   - Recompute `node_idx2` identically; `prod = (node_idx2 as u32).wrapping_mul(n_buckets)`; `off_qwords = ((prod.wrapping_add(prod)) as u64).wrapping_add(n_buckets as u64)`.
   - `list_base = (*(u64*)(part2 + 0x4110)).wrapping_add(off_qwords << 3)`.
2. **Helper `unlock_pfn(pfn_ptr: u64)`:**
   - `idx = (((pfn_ptr.wrapping_sub(*(u64*)(base + 0xe30100))) as i64) >> 3) as u32 & 0x3fffff`.
   - `atomic_and_u32(*(u64*)(base + 0xe30108) + ((idx >> 5) as u64) * 4, !(1u32 << (idx & 31)))`.
3. **Two-pass scan (`pass = 0`, `saw_locked = false`):**
   - While `pass < 2`:
     - `scanned = 0u32`.
     - Do-while loop (exits when `scanned == bucket_count`):
       - `cand_idx = (*(u64*)(list_base + slot_idx * 8) >> 37) & 0x3fffff`.
       - If `cand_idx == 0`: goto **advance**.
       - **Valid-bitmap check:** Let `valid_bm = *(u64*)(base + 0xe300f8)`. If `((*(u64*)(valid_bm + ((cand_idx >> 6) << 3)) >> (cand_idx & 63)) & 1) == 0`: **retry loop condition immediately WITHOUT advancing `slot_idx` or `scanned`** (see `QUIRK-MM-9322`).
       - `pfn_db = *(u64*)(base + 0xe30100)`; `pfn_ptr = pfn_db + cand_idx * 8`.
       - If `pass == 0`:
         - `idx_u = (cand_idx as u32) & 0x3fffff`; `lock_bm = *(u64*)(base + 0xe30108)`.
         - If `((*(i32*)(lock_bm + ((idx_u >> 5) as u64) * 4) >> (idx_u & 31)) & 1) != 0`:
           - `saw_locked = true`; goto **advance**.
       - Call `0x4033b0(pfn_ptr)` (acquire lock).
       - `pfn_val = *(u64*)pfn_ptr`.
       - If `((pfn_val >> 4) & 0x7ff) != (part_id as u64)` or `(pfn_val & 7) != 2`:
         - `unlock_pfn(pfn_ptr)`; **retry loop condition immediately WITHOUT advancing `slot_idx` or `scanned`** (see `QUIRK-MM-9322`).
       - If `((pfn_val >> 59) & 1) != 0`:
         - `unlock_pfn(pfn_ptr)`; goto **advance**.
       - If `0x43ea30(ctx, 0, pfn_ptr, 1) != 0`:
         - `unlock_pfn(pfn_ptr)`; **return `cand_idx`**.
       - Else:
         - `unlock_pfn(pfn_ptr)`; goto **advance**.
       - **advance:**
         - `seq2 = atomic_fetch_add_u32(counter_ptr, 1)`.
         - `slot_idx = ((seq2 % *(u32*)(base + 0xe2dd00 + color_class * 4)) & 0xff) as u64`.
         - `scanned = scanned.wrapping_add(1)`.
     - If `!saw_locked`: break.
     - `pass += 1`.
   - Return `0u64`.

#### Quirks
- `QUIRK-MM-9322`: When `valid_bm` bit `cand_idx` is `0`, OR when locked `pfn_val` fails the `part_id` or `state == 2` check, control jumps directly to the loop-exit check WITHOUT incrementing `scanned` or advancing `counter_ptr`/`slot_idx`, re-polling the same bucket entry (designed for lock-free concurrent list pops). Single-threaded test harnesses must not leave stale invalid/mismatched entries pinned in `list_base[slot_idx]` without a mutating callback.
- `QUIRK-MM-9323`: The inner loop is a post-tested do-while (`scanned != bucket_count`); callers must maintain `*(u32*)(base + 0xe2dd00) > 0` and non-zero `*(u32*)(base + 0xe2dd00 + color_class * 4)` (otherwise division by zero).
- `QUIRK-MM-9324`: Native codegen stores `slot_idx` via `((rem ^ color_lo) & 0xff) ^ color_lo` and reads only the low byte `dil`, which algebraically simplifies to `rem & 0xff`.

#### Concrete Test Vectors
- **TV-09A (Pass-0 hit):** `node_idx = 0`, `part_id = 7`, `*(u32*)(0xe2dd00) = 4`, `color_word = 0` (`color_class = 0`), `*counter_ptr = 2` -> `slot_idx = 2`, `list_base = table + 32`, `list_base[2] = 5u64 << 37`, `valid_bm` bit 5 set, `lock_bm` bit 5 clear, `pfn_db[5] = (7 << 4) | 2 = 0x72`, `0x43ea30 -> 1` -> clears bit 5 in `lock_bm`, `*counter_ptr = 3`, returns `5`.
- **TV-09B (Pass-0 locked -> Pass-1 hit):** `bucket_count = 1`, `list_base[0] = 9u64 << 37`, `valid_bm` bit 9 set, `lock_bm` bit 9 initially set -> Pass 0 skips & sets `saw_locked = true`; Pass 1 acquires lock via `0x4033b0`, `0x43ea30 -> 1`, clears bit 9 in `lock_bm`, returns `9`.
- **TV-09C (All empty):** `bucket_count = 2`, `list_base[0..2] = [0, 0]` -> advances `*counter_ptr` twice (`+3` total with initial fetch), `saw_locked == false` -> exits after Pass 0, returns `0`.
