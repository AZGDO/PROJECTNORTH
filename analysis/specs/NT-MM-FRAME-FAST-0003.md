# NT-MM-FRAME-FAST-0003 — Clean-room behavioral spec (Next 5 `v64` `0x7f(8)` compiled-frame hotspots)

Target binary: `/tmp/flex-corpus/ntoskrnl.exe` — Windows 11 26H2 `10.0.26100.9457` (`ImageBase: 0x140000000`, `SHA-256: d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`).  
Primary evidence class: `decompiler-derived` (read-only machine-code inspection; clean-room behavioral prose, tables, and state machines only — no copied pseudocode, no assembly dumps, no committed Microsoft artifacts).  
DVRT source: `LoadConfig + 0xE0` -> section `36` (`.reloc`), offset `0x66dc`, version `1`, size `0xfe60`, audited via `scripts/flex_pe_link.py` (`parse_pe_dvrt_bytes`, `parse_pe_dvrt_imm_rvas`) plus full walk of DVRT `sym` `3`, `4`, `5`, `7`, and `>= 0x10000`.

## Summary Matrix

| RVA | Blood Frame (`v64`) | Role | Direct `E8` Callers | Chunks / Total B | `argc` (`>4`?) | Return | Native Frame | Base `.reloc` | DVRT (`bytes` / `imm`) | `[entry_rsp]`? | `preserve_rax`? |
|---|---:|---|---:|---:|---|---|---|---|---|---|---|
| `0x241ddc` | `344 B` (`s4_b04`) | Seg-heap page-range run coalescer & commit/decommit | `6` | 1 / `1,217 B` | **`6`** (`>4`!) | `NTSTATUS` (`eax`) | `0xb0 B` | `0` | **`0`** (`0 B` / `0`) | **No** | **No** |
| `0x22d490` | `472 B` (`s2_b03`) | `KiIpiSendPacket`-style IPI packet dispatch & wait | `15` | 1 / `1,693 B` | **`5`** (`>4`!) | `void` | `0x120 B` | `0` | `2× sym=7(0x6c3a40)` (`10 B` / `0`) | **No** | **No** |
| `0x22f800` | `536 B` (`s4_b04`) | Batch PTE clear & TLB-flush accumulator | `1` (`0x22fe4e`) | 1 / `1,337 B` | `4` (no) | `void` | `0x160 B` | `0` | `1× sym=7` + `2× PTE_BASE` + `2× PTE_TOP` (`37 B` / `4`) | **No** | **No** |
| `0x24ef9c` | `344 B` (`s2_b03`) | `_MMPFN` range lock, cache/attr update & TB flush | `40` | 1 / `993 B` | `4` (no) | `void` | `0x90 B` | `0` | `1× MmPfnDatabase` + `1× PTE_BASE` (`16 B` / `2`) | **No** | **No** |
| `0x29dbd0` | `376 B` (`s2_b03`) | `MiChargeCommit` (partition commit charging & wait) | `47` | **2 / `2,019 B`** *(incl. `0x6d7196..0x6d72a2`)* | `3` (no) | `u32` (`eax`, bool) | `0x80 B` | `0` | **`0`** (`0 B` / `0`) | **No** | **No** |

*(All 5 functions use standard MS-x64 ABI; no LTCG volatile-register preservation assumptions observed. UNWIND `flags=3` on `0x22f800` and `0x22d490` both point to handler `0x5038d4` = `__GSHandlerCheck` for `/GS` cookie `0xe0a740` — no custom `__try/__except`!)*

## Dynamic DVRT Constants Note
- **`PTE_BASE` (`0xfffff68000000000`)**: read **`pte_base()` = `*(u64*)(nt_base + 0xfc54c8)`** (`ALMOSTRO`, the **sole** non-code DVRT slot across all `sym >= 0x10000` in `10.0.26100.9457`).
- **`PTE_TOP` (`0xfffff6ffffffffff`)**: compute as **`pte_base() | 0x7fffffffff`** (`pte_base() + 0x7fffffffff`).
- **`MmPfnDatabase` (`0xffffde0000000000`)**: has **NO non-code DVRT slot** anywhere in the image. Expose **`pfn_database()`** by reading a zero-bias resident DVRT `movabs` slot in `.text` (e.g., **`*(u64*)(nt_base + 0x2008a1)`**, verified exact `0xffffde0000000000`; note `0x24f1c7` inside `0x24ef9c` carries a **`+0x20` bias**, `0xffffde0000000020`).

---

## 1. `sub_140241ddc` (`0x241ddc`) — Seg-Heap Page-Range Run Coalescer & Commit/Decommit

### 1.1 `.pdata`, DVRT & ABI
- Single chunk `0x241ddc..0x24229d` (`1,217 B`), `.text`, `unwind=0x61304`, `flags=0`, `prolog=31`.
- **Base `.reloc`**: `0`. **DVRT**: `0` (`0 B` / `0 imm`). **RIP globals**: `0`. **Privileged ops**: none (only `lock add qword`).
- **Signature** (`argc = 6` -> **add to `_NB_FAST_ARGC_GT4`!**; `8` pushes + `sub rsp, 0x68` + ret = `0xb0`, so `[rsp+0xd0]` = caller `[rsp+0x20]`):
  - `rcx`: `SegCtx*` (`+0x00` `u64` page-table base mask, `+0x09` `u8` unit shift `cl`, `+0x0d` low 3 bits = mode, `+0x16` `i16` signed offset to commit-total slot, `+0x38` `HeapMgr*` where `+0x14` bit `7` enables ETW/tracking callbacks `0x4f9a34`/`0x4f9ab4`).
  - `rdx`: `SegDesc*` (32-byte-stride descriptor array; `+0x19` `u8` committed sub-page count per descriptor; `+0x1c` `u16` inverted free/commit count updated via `~((~v) + delta)`).
  - `r8d`: `u32 StartUnit` (starting allocation unit index).
  - `r9d`: `i32 DeltaUnits` (signed: `> 0` = commit, `<= 0` = decommit).
  - `[rsp+0x20]`: `u32 Flags` (`bit 1` `0x02` = commit with `0x40001000` zero-fill vs `0x1000`; `bit 23` `0x800000` shifted `>> 22 & 2` = `arg7` for `0x242cb4`).
  - `[rsp+0x28]`: `u32* OutDeltaPages` (optional; receives accumulated committed/decommitted page delta when loop finishes with `status == 0`).
- Return: `NTSTATUS` (`eax`). `preserve_rax`: **no**. `[entry_rsp]`: **no**.

### 1.2 Callees
- `0x242cb4` (**7 args**, already specced in `NT-MM-BOUNCE-FAST-0001.md` §1!): `(SegCtx, aligned_base, page_off, run_pages, run_delta, flags, arg7) -> NTSTATUS`.
- `0x4f9a34`: `(SegCtx, va, bytes)` (called when `run_delta <= 0` and `*(i8*)(HeapMgr+0x14) < 0`).
- `0x4f9ab4`: `(SegCtx, va, bytes, 0xa)` (called when `run_delta > 0` and `*(i8*)(HeapMgr+0x14) < 0`).

### 1.3 Behavioral Specification
1. Compute `gran_mask = ((*(u8*)(SegCtx+0x0d) & 7) < 1) ? 0x7fff : 0x1ff` (32,768 vs 512 units per chunked pass).
2. Compute `base_page_off = ((SegDesc - (SegDesc & *(u64*)SegCtx)) >> 5) << *(u8*)(SegCtx+0x09)`.
3. Compute `end_unit = (DeltaUnits > 0) ? (StartUnit + DeltaUnits) : (StartUnit - DeltaUnits)`; initialize `acc_delta = 0`.
4. **Loop while `StartUnit < end_unit` (unsigned)**:
   - Slice current pass `pass_units = min((gran_mask - ((StartUnit + base_page_off) & gran_mask)) + 1, end_unit - StartUnit)`.
   - Walk 32-byte `SegDesc` entries covering `[StartUnit, StartUnit + pass_units)`, inspecting committed count `byte [entry+0x19]` against sub-range capacity (`1 << shift` for full interior entries, partial head/tail bounds for boundary entries).
   - **Commit (`DeltaUnits > 0`)**: accumulate contiguous deficit run `[run_start, run_end)` where `byte [entry+0x19] < cap` without modifying `entry+0x19` yet.
   - **Decommit (`DeltaUnits <= 0`)**: accumulate negative delta run where `byte [entry+0x19]` exceeds desired tail/interior level, eagerly lowering `byte [entry+0x19]` during the scan (and re-updating on pass 2 only when committing).
   - If `run_delta == 0`: advance `StartUnit += pass_units` and continue.
   - Call `st = 0x242cb4(SegCtx, *(u64*)SegCtx & SegDesc, base_page_off + run_start, run_len, run_delta, commit_or_decommit_flags, (Flags >> 22) & 2)` where `commit_or_decommit_flags` is `0x4000` if `run_delta <= 0`, `0x40001000` if `run_delta > 0 && (Flags & 2)`, else `0x1000`.
   - If `(i32)st < 0`: return `st` immediately.
   - If `run_delta > 0`: perform second scan over `[run_start, run_start + run_len)` updating `byte [entry+0x19]` to full/target counts (shrinking `run_len` if already partially filled concurrently).
   - `lock add qword [SegCtx + *(i16*)(SegCtx+0x16) + 0x08], (i64)run_delta`.
   - Update inverted 16-bit header counter: `*(u16*)(SegDesc+0x1c) = ~((~*(u16*)(SegDesc+0x1c)).wrapping_add(run_delta as u16))`.
   - If `*(i8*)(*(u64*)(SegCtx+0x38) + 0x14) < 0`: call `0x4f9ab4(SegCtx, aligned_base + ((base_page_off + run_start) << 12), run_len << 12, 0xa)` (if `run_delta > 0`) or `0x4f9a34(...)` (if `run_delta <= 0`).
   - Add `run_delta` to `acc_delta`, `StartUnit += pass_units`, loop.
5. If `OutDeltaPages != NULL`, write `*OutDeltaPages = acc_delta`. Return `0`.

### 1.4 Quirks & Notes
- `QUIRK-MM-SEGH-0005`: Pure zero-DVRT, zero-global function — **#1 easiest win in Task #9 (`344 B` Blood frame saved immediately!)**. Note decommit updates `byte [entry+0x19]` before calling `0x242cb4` (and does NOT roll it back on `st < 0`), while commit updates it in a second pass **after** `0x242cb4` succeeds.

---

## 2. `sub_14022d490` (`0x22d490`) — `KiIpiSendPacket`-Style IPI Dispatch & Wait

### 2.1 `.pdata`, DVRT & ABI
- Single chunk `0x22d490..0x22db2d` (`1,693 B`), `.text`, `unwind=0x5f7b0`, `flags=3` (handler `0x5038d4` = `__GSHandlerCheck`), `prolog=42`.
- **Base `.reloc`**: `0`. **DVRT**: `10 B` (`0` `movabs`) — `2× sym=7(0x6c3a40)` at `0x22d522`, `0x22d53b`.
- **Signature** (`argc = 5` -> **add to `_NB_FAST_ARGC_GT4`!**; `rbp = caller_rsp - 0x5f`, so `[rbp+0x7f]` = caller `[rsp+0x20]`):
  - `rcx`: `KPRCB* SourcePrcb` (`+0x24` `u32 Number`, `+0x2d80` `u32` packet active flag, `+0x2d84` `u32` remaining target count, `+0x2fc8` `KAFFINITY_EX` target set [`0x108 B`], `+0x30d0` `KAFFINITY_EX` sent set [`0x108 B`], `+0x8ecc`/`+0x8ed0` telemetry counters).
  - `edx`: `u32 Mode` (`0` = target-mask `r8`, `1` = all-other processors, `2` = all processors; invalid -> `KeBugCheckEx(0x5c, 0x201, ...)`).
  - `r8`: `KAFFINITY_EX* TargetMask` (used when `Mode == 0`).
  - `r9`: `u64 WorkerFn` (encoded into `packet+0x08 = (WorkerFn << 7) | (Flags & 0xf)`).
  - `[rsp+0x20]`: `u64 Flags` (low 4 bits into `packet+0x08`; value `5` copies 32-byte payload from `WorkerFn` pointer into `packet+0x10..0x2f`; bit `31` intersects with `0xf10580` when `Mode != 0`).
- Return: `void`. `preserve_rax`: **no**. `[entry_rsp]`: **no**.

### 2.2 Globals, Callees & Ops
- **Globals**: `0xe0a740` (`/GS` cookie), `0xfc6b48` (`ALMOSTRO`, bit `22` `0x400000` ETW gate), `0xfc7160` (`u16` max group count), `0xfc7168` (full active affinity words), `0xf10580` (`KAFFINITY_EX` active set), `0xf21130` (`u16` group-node count), `0xf21128` (array of node-mask structs: `+0x80` `u64 mask`, `+0x88` `u16 group`), `0xf22ad8` (group/bit -> processor index table), `0xf22ad0` (processor index -> logical affinity index), `0xfc8c80` (`KiProcessorBlock[]`), `0xe10210` (bugcheck arg 2).
- **Callees**: `0x6c3a40` (`sym=7` `memset`), `0x3ae670` (ETW capture when `0xfc6b48 & 0x400000`), `0x4ba450` (ETW emit), `0x33fbb8` (affinity intersection), `0x4532e0` (IPI packet prep/wait on `KAFFINITY_EX`), `0x33c2a0` (`KeIsEmptyAffinityEx`), `0x30af20` (`HalSendSoftwareInterrupt` with vector `0xe1`), `0x4fd130` (`KeBugCheckEx(0x5c, 0x201, *(u64*)0xe10210, -0x3ffffff3, arg)`), `0x6a9380` (`__security_check_cookie`).
- **Special ops**: `bsf`, `popcnt`, `lock cmpxchg` (64-bit, packet push to `target_prcb + 0x9ac0`), `lock xadd` (32-bit, `SourcePrcb + 0x2d84`), `lock inc` (`target_prcb->+0x8eb8->+0x20`). Zero `gs:`, zero `cr8`, zero `cli`/`sti`, zero `int`.

### 2.3 Behavioral Summary & Quirks
1. If `*(u32*)0xfc6b48 & 0x400000`: call `0x3ae670(&etw_ctx, 0x40400000)` and set `trace = 1`.
2. Initialize `SourcePrcb+0x2fc8` and `+0x30d0` as empty `KAFFINITY_EX` (`u64` header `0x200001`, zero `0x100 B`).
3. Populate `+0x2fc8`: if `Mode == 0`, copy `TargetMask`; else copy global `0xfc7168` (capped by `0xfc7160`), clear self bit if `Mode == 1`, and if bit `31` of `Flags` set, intersect with `0xf10580` (`0x33fbb8` resets `Mode = 0` on mismatch).
4. Set `SourcePrcb+0x2d80 = 1`, `SourcePrcb+0x2d84 = *(u16*)0xf21130`.
5. For each group/node in `0xf21128[0..0xf21130]`: mask against `+0x2fc8`, iterate set bits via `bsf`/`btr`, push packet `target_prcb + (src_num + 0x33b) * 0x40` onto `target_prcb + 0x9ac0` via `lock cmpxchg` (updating `target_prcb->+0x8eb8->+0x20` if non-null), mark bit in `+0x30d0` (only when queue was previously empty), and decrement `SourcePrcb+0x2d84` for empty nodes via `lock xadd` (returning early if count hits `0`).
6. Send IPI (`0x30af20(&req, 0xe1)`) for `Mode` `0 -> req_type=2`, `1 -> 4`, `2 -> 3` (after checking `KeIsEmptyAffinityEx` on `+0x30d0` when sending deferred packet); bugcheck `0x5c(0x201, *(u64*)0xe10210, 0xc000000d, ...)` on empty or negative status. Emit ETW (`0x4ba450`) if `trace != 0`.
- `QUIRK-KE-IPI-0001`: Contains unreachable compiled dead branch at `0x22d797` reading `[8*r14 + 0x8]` (never taken because `r8d == r14d + 1` ensures `r14d >= r8d` on the preceding `inc`).

---

## 3. `sub_14022f800` (`0x22f800`) — Batch PTE Clear & TLB-Flush Accumulator

### 3.1 `.pdata`, DVRT & ABI
- Single chunk `0x22f800..0x22fd39` (`1,337 B`), `.text`, `unwind=0x5fc84`, `flags=3` (handler `0x5038d4` = `__GSHandlerCheck`), `prolog=41`.
- **Base `.reloc`**: `0`.
- **DVRT**: `37 B` (`4` `movabs` + `1× sym=7`):
  - `0x22f848`: `sym=7(0x6c3a40)` (`memset` `0xc8 B` batch struct at `[rsp+0x40]`).
  - `0x22f8ed`, `0x22fb2a`: `sym=0xfffff68000000000` (`PTE_BASE` -> `pte_base()`).
  - `0x22f8e3`, `0x22fb63`: `sym=0xfffff6ffffffffff` (`PTE_TOP` -> **`pte_base() | 0x7fffffffff`**).
- **Signature** (`argc = 4`, return `void`, `preserve_rax = no`, `[entry_rsp] = no`, sole caller `0x22fe4e`):
  - `rcx`: `EPROCESS*` (`+0xb8` low nibble = mode, bit `11` `0x800` -> `batch+0x18`; if mode `0` and `rcx != gs:[0x188]->+0xb8 + 0x400`, sets `batch+0x10 |= 9`).
  - `rdx`: `u64* PtePtr`.
  - `r8`: `u64 PteCount`.
  - `r9d`: `u32 SkipInvalidCheck` (`0` = allocate stack `0xc8 B` batch & bugcheck `0x1a(0x5100, ...)` on non-zero/present PTE; nonzero = allocate external batch via `0x2fb8a0()` and skip non-empty PTEs).

### 3.2 Globals, Callees & Ops
- **Globals**: `0xe0a740` (`/GS` cookie), `0xe2dcc0` (`u64` PTE mask cleared on zero/software PTEs), `0x10410` (`u64` `ZeroPte` = `0`).
- **Callees**: `0x6c3a40` (`sym=7`), `0x2fb8a0` (alloc external batch), `0x236eb4` (`(u32 hi_pte) -> u8 bool`), `0x2aa390` (`(batch, va, 1, 0)`), `0x5004c0` (`qsort` with unsigned `u64` comparator `0x692b60`), `0x4046b4` (dedup/compact sorted batch), `0x22e090` (flush accumulated TLB batch), `0x22fd40` (free external batch), `0x4fd130` (`KeBugCheckEx(0x1a, 0x5100, pte_ptr, remaining, pte_val)`), `0x6a9380`.
- **Special ops**: `gs:[0x188]`. Zero `cr8`, `cli`/`sti`, `lock`, `int`.

### 3.3 Behavioral Summary
1. Zero `0xc8`-byte stack batch. If `SkipInvalidCheck != 0`, call `batch = 0x2fb8a0()` and initialize header (`+0x00` proc, `+0x10` flags, `+0x14` = `1`, `+0x18` bit 11); else use stack batch (`+0x0c` cap = `0x14`, `+0x10` flags = `0x08`, `+0x14` = `1`).
2. Loop `i = 0 .. PteCount - 1`: read `pte = *PtePtr`.
   - If `(pte & 0xc01) == 0 && (pte & 0x3e0) == 0`: clear mask (`0xe2dcc0` / bit 4), write `*PtePtr = *(u64*)0x10410` (`0`), coalesce adjacent entries sharing the same high 32-bit `tag = pte >> 32`. When a tag run finishes (or `batch->Count == batch->Cap`), reconstruct `va = (i64)((pte_ptr << 25) - (pte_base() << 25)) >> 16`, merge contiguous pages up to `0x400` pages per slot (`low 10 bits = count - 1`), and when full either call `qsort` (`0x692b60`) + `0x4046b4(batch)` (when `SkipInvalidCheck == 0`) or set overflow flag `byte [batch+0x19] = 1`.
   - Else if `SkipInvalidCheck == 0`: `KeBugCheckEx(0x1a, 0x5100, PtePtr, PteCount - i, pte)`.
3. Call `0x22e090(batch)`; if `batch != &stack_batch`, call `0x22fd40(batch)`.
- **Note**: Only 1 caller (`0x22fe4e`), but eliminates the single largest frame (**`536 B`**) in `s4_b04`!

---

## 4. `sub_14024ef9c` (`0x24ef9c`) — `_MMPFN` Range Lock, Cache/Attribute Update & TB Flush

### 4.1 `.pdata`, DVRT & ABI
- Single chunk `0x24ef9c..0x24f37d` (`993 B`), `.text`, `unwind=0x61dd0`, `flags=0`, `prolog=25`.
- **Base `.reloc`**: `0`.
- **DVRT**: `16 B` (`2` `movabs` slots):
  - `0x24f1c7`: `sym=0xffffde0000000000` (with **`+0x20` bias** = `MmPfnDatabase + 0x20` -> replace with `pfn_database() + 0x20`).
  - `0x24f220`: `sym=0xfffff68000000000` (`PTE_BASE` -> replace with `pte_base()`).
- **Signature** (`argc = 4`, return `void`, `preserve_rax = no`, `[entry_rsp] = no`, `40` callers):
  - `rcx`: `MMPFN* StartPfn` (stride `0x30` / `48 B`; `+0x18` `u64` share/flags where bit `63` is PFN lock, `+0x20` `u32` word whose byte `+0x22` bits `7..6` hold cache attribute).
  - `edx`: `u32 NewCacheAttr` (low 2 bits written to `pfn+0x22` bits `7..6`; `2` triggers special `0x24ebe0` arg flag, `3` triggers `0x3fe200`).
  - `r8d`: `u32 Flags` (`0x01` already locked / skip lock & unlock, `0x02` force TB flush, `0x04` skip TB flush, `0x08` call `0x203b30` first, `0x10` inline spinlock `lock bts [pfn+0x18], 63` with HVL backoff).
  - `r9`: *(unused on entry)*.

### 4.2 Globals, Callees & Ops
- **Globals**: `0x110b0` (`u64[4]` page counts `[0x40000, 0x200, 0x10, 0x1]`), `0x10410` (`ZeroPte`), `0xe2dc94`/`0xe2dc98`/`0xe2dc9c` (telemetry counters & flush threshold), `0xfcf080` (`u32`), `0xfc52ac` (spin-wait mask), `0xfc6af8` (bit `6` `0x40` HVL enable).
- **Callees**: `0x3e26fc`, `0x2387e0` (level index `0..3` into `0x110b0`), `0x203b30`, `0x2a16bc`, `0x236410` (lock PFN -> `saved_irql`), `0x2364b0` (unlock PFN), `0x461f88(0)`, `0x205210`, `0x28e100` (`KeShouldYieldProcessor`), `0x22b560`/`0x22b530` (HVL long-spin wait), `0x4585f8`, `0x3fe200`, `0x24ebe0`, `0x3fe370` (`KeInvalidateRangeAllCachesNoIpi`), `0x3fe3e0` (`KeInvalidateAllCaches`).
- **Special ops**: `lock bts [pfn+0x18], 63`, `lock and [pfn+0x18], 0x7fffffffffffffff`, `lock or [rsp], 0` (memory barrier), `gs:[0x20]+0x8838`, `pause`. Zero `cr8`, `cli`/`sti`, `int`.

### 4.3 Behavioral Summary
1. Call `0x3e26fc()`; if nonzero, set `Flags |= 1` (skip locking). Get `count = 0x110b0[0x2387e0(StartPfn)]`; `end_pfn = StartPfn + count * 0x30`. Read `old_attr = (*(u32*)(StartPfn+0x20) >> 22) & 3`.
2. If `Flags & 8`: call `0x203b30(StartPfn, NewCacheAttr)`; if nonzero and `(*(u64*)(StartPfn+0x10) & 0x3e0) == 0`, call `0x2a16bc(StartPfn + 0x10)`.
3. Loop while `cur < end_pfn`: lock contiguous batch (inline `lock bts` with HVL backoff when `Flags & 0x10`, else `0x236410`/`0x2364b0`), yielding every 64 PFNs if `irql < 2` and `KeShouldYieldProcessor() != 0`; if `0x461f88(0) != 0`, call `0x205210(cur)` and switch `Flags` to `(Flags & ~4) | 2`.
4. If `old_attr != 3`: flush TB (`0x3fe200`) unless `Flags & 4`, using `lock or [rsp], 0` + `0x4585f8` when `!(Flags & 2)` and bits `61..59` of `StartPfn+0x18` are nonzero; if `old_attr == 1` and `locked_count >= *(u32*)0xe2dc9c`, call `KeInvalidateAllCaches` (`0x3fe3e0`) and mark `flushed_all = 1`.
5. For each locked PFN in batch: update bits `7..6` of `pfn+0x22` to `NewCacheAttr`. If `!flushed_all && old_attr == 1`: compute `pfn_index = ((pfn + 0x20 - (pfn_database() + 0x20)) >> 4) * (-0x5555555555555555u64)` (exact `/ 0x30`), call `va = 0x24ebe0(pfn_index, 0, 0xc0000000 | (NewCacheAttr == 2 ? 2 : 0))`, call `KeInvalidateRangeAllCachesNoIpi(va, 0x1000)`, clear `**(u64**)(gs:[0x20]+0x8838)` and `va`'s PTE via `pte_base()` (`ZeroPte = *(u64*)0x10410`), and call `0x3fe200()` if `NewCacheAttr == 3`. Clear bits `61..59` (`-0x3800000000000001`) of `pfn+0x18`; unlock batch (`0x2364b0` or `lock and` bit `63`).

---

## 5. `sub_14029dbd0` (`0x29dbd0`) — `MiChargeCommit` (Partition Commit Charging & Wait)

### 5.1 `.pdata`, DVRT & ABI
- **2 chained chunks (`2,019 B` total)**:
  - Chunk 0: `0x29dbd0..0x29e2a7` (`1,751 B`), `.text`, `unwind=0x6769c`, `flags=0`, `prolog=20`.
  - Chunk 1: `0x6d7196..0x6d72a2` (`268 B`), `.text`, `unwind=0x676b8`, `flags=4` -> chunk 0 *(cold wait-event block inside `strncpy` region)*.
- **Base `.reloc`**: `0`. **DVRT**: **`0`** (`0 B` / `0 imm`).
- **Signature** (`argc = 3`, return `u32` bool `0`/`1` in `eax`, `preserve_rax = no`, `[entry_rsp] = no`, `47` callers incl. `0x245020`):
  - `rcx`: `Partition*` (default system partition = `&0xe38d40`).
  - `rdx`: `u64 Pages`.
  - `r8d`: `u32 Flags` (`0x01` skip pagefile extend/charge-fail notify, `0x02` fail immediately if over limit, `0x04` allow over-limit charge / bypass wait, `0x08` kernel-thread / reserve-pool mode, `0x10` bypass per-PRCB cache & peak update).

### 5.2 Globals, Key Partition Offsets, Callees & Ops
- **Globals**: `0xe38d40` (default partition), `0x19ca0` (`i64 -100000` = `-10 ms` wait timeout), `0xe30280`/`0xe30284` (overflow telemetry counters), `0xfc6d60` (IRQL trace gate).
- **Key `Partition*` offsets**: `+0x128`/`+0x130`/`+0x138` (`KEVENT*` commit threshold events), `+0x6c0` (waiter spinlock), `+0x998` (`u32` waiter count), `+0x99c` (`u32` wait enabled), `+0x9a0` (`KEVENT` inline waiter event), `+0x41c0` (peak), `+0x41c8` (hard cap), `+0x41d8`/`+0x41e0`/`+0x41e8` (low/high/soft thresholds), `+0x41f8` (`KSPIN_LOCK` commit lock), `+0x4200` (headroom), `+0x4850` (extra limit), `+0x4b40` (`TotalCommittedPages`), `+0x4b80` (`PeakCommitted`), `+0x4c98` (`TotalCommitLimit`), `+0x4cf0..+0x4cfc` (failure counters).
- **Callees** (`18`): `ExAcquireSpinLockShared/Exclusive[AtDpcLevel]`, `ExReleaseSpinLockSharedFromDpcLevel`, `0x300ed0` (release spinlock), `0x3ca5c0` (release shared spinlock), `KeSetEvent`, `KeResetEvent`, `KeWaitForSingleObject` (`0x217eb0`, **5 args**), `0x4f5088`, `0x475984` (threshold notify), `0x475a14` (extend commit / pagefile), `0x440230` (replenish PRCB cache), `0x4b672c`, `0x4e39a8`, `0x48b1b0`, `0x244020`.
- **Special ops**: `gs:[0x20]+0x8b98` (PRCB cached commit pages `u32`), `gs:[0x188]+0x5a4`, `gs:[0x3a3c]` (hard-fault/reentrancy flags), `cr8`, `lock cmpxchg`, `lock xadd`.

### 5.3 Behavioral Summary & Porting Note
1. **Ultra-fast path**: when `Partition == &0xe38d40` and `!(Flags & 0x10)`, CAS-decrement `*(u32*)(gs:[0x20] + 0x8b98)` by `Pages` if `Pages <= cached`; on success return `1`.
2. Determine `headroom` (from `Flags & 0x08` thread flags `gs:[0x188]+0x5a4 & 2` and `gs:[0x3a3c]`, capped by `0x40` / `Partition+0x4850 >> 6`; or `Partition+0x4200` when `!(Flags & 7)`).
3. **Retry loop**: read `cur = TotalCommittedPages`, check overflow (`cur + Pages <= cur` -> `0x4b672c` or fail), compare `cur + Pages + headroom <= TotalCommitLimit`.
   - If over limit: acquire shared spinlock `+0x41f8` (handling `cr8 == 2` vs `< 2`), re-check; if still over, release lock and call `0x475a14` to extend commit (or return `0` if `Flags & 2` or extension fails).
   - If over soft threshold `+0x41e8` and `!(Flags & 4)` and `!(gs:[0x188]->+0xb8->+0x5fc & 0x1000)` and `cr8 < 2`: enter **cold chunk `0x6d7196`** (increment waiter count `+0x998` under lock `+0x6c0`, init inline event `+0x9a0` on first waiter, wait `-10 ms` via `KeWaitForSingleObject`, decrement `+0x998`).
   - CAS-update `TotalCommittedPages (+0x4b40)` -> `cur + Pages`. On transition across `+0x41d8`/`+0x41e0`, acquire exclusive lock `+0x41f8` and `KeSetEvent`/`KeResetEvent` on `+0x128`/`+0x130`/`+0x138` (tail in cold chunk `0x6d7268`).
   - Update peak counters (`+0x4b80`, `+0x41c0`), notify `0x475984` (unless `Flags & 2`), optionally replenish PRCB cache (`0x440230`), return `1`.
- **Defer/split note**: At `2,019 B` across 2 chunks with 18 callees, `0x29dbd0` is best ported **last** in this batch (after `0x241ddc`, `0x22d490`, `0x22f800`, and `0x24ef9c`), or fast-pathed to cover step 1 (PRCB cache CAS) + uncontended step 3 CAS while bouncing cold chunk / pagefile extension to native.

---

## 6. Recommended Implementation Order
1. **`0x241ddc`** (`1,217 B`, `0` DVRT, `0` globals, `6` args, **`344 B` frame**) — cleanest immediate win; pairs directly with `0x242cb4`.
2. **`0x22d490`** (`1,693 B`, `2× sym=7`, `0` `movabs`, `5` args, `15` callers, **`472 B` frame**) — huge `s2_b03` win, no `PTE_BASE`/`MmPfnDatabase` dependency.
3. **`0x22f800`** (`1,337 B`, `1× sym=7` + `PTE_BASE` + `PTE_TOP`, **`536 B` frame**) — largest single Blood frame in `s4_b04`.
4. **Expose `pfn_database()`** (`*(u64*)(nt_base + 0x2008a1)`), then port **`0x24ef9c`** (`993 B`, `40` callers, **`344 B` frame**).
5. **Last / optional split — `0x29dbd0`** (`2,019 B`, `2` chunks, `0` DVRT, `47` callers, **`376 B` frame**).

## 7. Provenance & Uncertainties
- Compatibility matrix status: **spec-only (`not yet measured`)** — no Blood/Rust/script files modified in this pass.
- Build-specific offsets (`0xfc54c8`, `0x2008a1`, `0xe2dcc0`, `0xf21128`/`0xf21130`, `0xf22ad0`/`0xf22ad8`, `0xf10580`, `0x110b0`, `0x10410`, `0x19ca0`, `KPRCB+0x2fc8/+0x30d0/+0x8b98/+0x9ac0`, `Partition+0x128..+0x4cfc`) apply to Win11 26H2 `10.0.26100.9457`; re-verify on other builds.
- Exact semantics of secondary callees (`0x4f9a34`, `0x4f9ab4`, `0x4532e0`, `0x22e090`, `0x4046b4`, `0x4844e0`, `0x236410`, `0x2364b0`, `0x475a14`, `0x475984`) should be verified before replacing them; calling existing targets directly is sufficient for porting the 5 parent functions above.

---

## 8. Addendum — Verified Scan, Layout, IPI & `MmPfnDatabase` Slot Details

### 8.1 `0x241ddc` — Exact `SegDesc` Scan, Pass 2 & Counter Math
- `shift = *(u8*)(SegCtx + 0x09)`, `cap = 1u32 << shift`, `unit_mask = cap - 1`, `gran_mask = ((*(u8*)(SegCtx + 0x0d) & 7) < 1) ? 0x7fff : 0x1ff`.
- `base_page_off = ((i64)(SegDesc - (SegDesc & *(u64*)SegCtx)) >> 5) << shift`.
- `end_unit = ((i32)DeltaUnits > 0) ? StartUnit.wrapping_add(DeltaUnits as u32) : StartUnit.wrapping_sub(DeltaUnits as u32)`.
- Per outer iteration (`StartUnit < end_unit` unsigned):
  - `pass_units = min(gran_mask - ((StartUnit + base_page_off as u32) & gran_mask) + 1, end_unit - StartUnit)`.
  - `first_entry = SegDesc + (((u64)StartUnit >> shift) << 5)`, `first_unit_base = (StartUnit >> shift) << shift`, `head_off = StartUnit & unit_mask`.
  - `last_rel = head_off.wrapping_sub(1).wrapping_add(pass_units)`, `last_entry = first_entry + (((u64)last_rel >> shift) << 5)`, `tail_end = (last_rel & unit_mask) + 1` (`1..=cap`).
- **Pass 1 does NOT break early** on full/zero entries — it scans all entries in `[first_entry, last_entry]`, setting `run_start` on the first affected entry, extending `run_end` on every affected entry, and summing `run_delta`:
  - **Head** (only if `head_off != 0`; `target = (first_entry == last_entry) ? tail_end : cap`):
    - Commit: if `cur_cnt < target`, `run_start = unit_base + cur_cnt`, `run_end = unit_base + target`, `run_delta = (target - cur_cnt) as i32` *(does NOT write `entry+0x19`)*.
    - Decommit: if `cur_cnt > head_off`, `run_start = unit_base + head_off`, `run_end = unit_base + cur_cnt`, `run_delta = (head_off as i32) - (cur_cnt as i32)`, **immediately writes `*(u8*)(entry + 0x19) = head_off as u8`**.
  - **Interior** (`entry < last_entry`):
    - Commit: if `cur_cnt < cap`, update `run_start` (if `u32::MAX`) to `unit_base + cur_cnt`, `run_end = unit_base + cap`, `run_delta += (cap - cur_cnt) as i32` *(no write)*.
    - Decommit: if `cur_cnt != 0`, update `run_start` (if `u32::MAX`) to `unit_base`, `run_end = unit_base + cur_cnt`, `run_delta -= cur_cnt as i32`, **immediately writes `*(u8*)(entry + 0x19) = 0`**.
  - **Tail** (`entry == last_entry`, skipped if `head_off != 0 && first_entry == last_entry`):
    - Commit: if `cur_cnt < tail_end`, update `run_start` (if `u32::MAX`) to `unit_base + cur_cnt`, `run_end = unit_base + tail_end`, `run_delta += (tail_end - cur_cnt) as i32` *(no write)*.
    - Decommit: if `cur_cnt != 0`, update `run_start` (if `u32::MAX`) to `unit_base`, `run_end = unit_base + cur_cnt`, `run_delta -= cur_cnt as i32`, **immediately writes `*(u8*)(entry + 0x19) = 0`**.
- Call `0x242cb4(SegCtx, *(u64*)SegCtx & SegDesc, (base_page_off as u32).wrapping_add(run_start), run_end - run_start, run_delta, flags, (Flags >> 22) & 2)`. Return `st` on `(i32)st < 0` without updating `*OutDeltaPages`.
- **Pass 2 (commit `run_delta > 0` only)**: re-scans `[run_start, run_end)` writing `*(u8*)(entry + 0x19) = target` (or `cap` / `tail_end`) wherever `cur_cnt < target`, tracking `new_start`, `new_end`, and `added`. If `added != 0`, shrinks `span_len = new_end - new_start` (`run_start` / `page_off` passed to `0x4f9ab4` stays unchanged!).
- **Counter & callbacks**:
  - `lock add qword [SegCtx + *(i16*)(SegCtx + 0x16) + 0x08], (i64)run_delta` (uses `run_delta`, NOT `added`).
  - `*(u16*)(SegDesc + 0x1c) = !((!*(u16*)(SegDesc + 0x1c)).wrapping_add(run_delta as u16))` (plain 16-bit store; equals `old - run_delta`).
  - If `*(i8*)(*(u64*)(SegCtx + 0x38) + 0x14) < 0`: `va = aligned_base + ((page_off as u64) << 12)`, `bytes = (span_len as u64) << 12`; call `0x4f9ab4(SegCtx, va, bytes, 0xa)` (`run_delta > 0`) or `0x4f9a34(SegCtx, va, bytes)` (`run_delta <= 0`).

### 8.2 `0x22f800` — Exact `0xc8 B` `batch` Layout, `0x236eb4`, Coalescing & Helpers
- **`batch` struct (`0xc8 B` = `200 B`)**:

| Offset | Width | Field | Value / Notes |
|---:|---:|---|---|
| `+0x00` | `u64` | `Process` | `rcx` (`EPROCESS*`) |
| `+0x08` | `u32` | `ModeIsZero` | `1` iff `(proc+0xb8 & 0xf) == 0` AND `proc == gs:[0x188]->+0xb8 + 0x400`, else `0` |
| `+0x0c` | `u32` | `Capacity` | `0x14` (`20`) on stack batch; set by `0x2fb8a0()` on external batch |
| `+0x10` | `u32` | `Flags` | starts `0x08` (stack); clears `0x24`; OR `0x09` if mode `0` and not self `+0x400`; OR `0x04` if `ModeIsZero != 1` and `va in [pte_base(), pte_base()\|0x7fffffffff]`; `0x02` disables merge |
| `+0x14` | `u32` | `Kind` | `1` |
| `+0x18` | `u8` | `Flag11` | `(*(u32*)(proc + 0xb8) >> 11) & 1` |
| `+0x19` | `u8` | `Overflow` | `0` initially; set to `1` if `SkipInvalidCheck != 0` and `Count == Capacity` |
| `+0x1c` | `u32` | `Count` | active slot count |
| `+0x20` | `u64` | `TotalPages` | cumulative pages appended |
| `+0x28` | `u64[Cap]` | `Slots[]` | stride `8 B`; `20 × 8 = 0xa0` -> ends at `0xc8`; `bits 63..12` = 4 KB VA, `bits 11..10` = flags (`0x0c00`), `bits 9..0` = `page_count - 1` (`0..=0x3ff`) |

- **`0xe2dcc0` / bit `4` clear**: when `(pte & 0xc01) == 0 && (pte & 0x3e0) == 0`, if `mask = *(u64*)0xe2dcc0 != 0`, clear bit `4` (`pte &= !0x10`) if bit `4` is set, else `pte &= !mask`; then write `*PtePtr = *(u64*)0x10410` (`0`).
- **Tag / `0x236eb4` vs inline append**: `tag = (u32)(pte >> 32)`. If `tag == 0`: reset `run_active = 0`, `prev_tag = 0`. If `tag != prev_tag`: call **`0x236eb4(tag) -> u8`**; if `!= 0`, call **`0x2aa390(batch, va, 1, 0)`** (`va = (i64)((PtePtr << 25) - (pte_base() << 25)) >> 16`) and set `run_active = 1`, `prev_tag = tag` (else `run_active = 0`, `prev_tag = tag`). When `tag == prev_tag && run_active != 0`, execute **inline merge/append** with `pages = 1`:
  - If `Count != 0 && !(Flags & 2)` and `(last_slot & 0xc00) == 0`: merge **after** (`last_base + ((last_cnt + 1) << 12) == va`) or **before** (`va + (pages << 12) == last_base`) while `last_cnt + pages` stays in `(last_cnt, 0x3ff]`.
  - If `Count == Capacity`: when `SkipInvalidCheck == 0` (and `Overflow == 0`), call **`qsort(&batch->Slots[0], Count, 8, &0x692b60)`** (`u64` comparator returning `-1/0/1`) then **`0x4046b4(batch)`**; when `SkipInvalidCheck != 0`, set `Overflow = 1` and skip.
  - Otherwise append chunks of up to `0x400` pages (`(va & !0xfff) | ((chunk - 1) & 0x3ff)`).
- **Final flush/free**: **`0x22e090(batch)`**; if `batch != &stack_batch`, call **`0x22fd40(batch)`** *(note native binary doesn't reload `rcx` after `0x22e090`; pass `batch` explicitly)*.

### 8.3 `0x22d490` — Exact Tables, Packet Layout & Helper Args
- `*(u64*)0xf21128` is a `u64*[]` (stride `8`, count `*(u16*)0xf21130`); each `node` holds `u64 mask` at `+0x80` and `u16 group` at `+0x88`.
- `*(u64*)0xf22ad8` is `u32*` indexed by `(group << 6) + bit -> target_proc_num` (index into `0xfc8c80` `KiProcessorBlock[]`).
- `*(u64*)0xf22ad0` is `u32*` indexed by `target_proc_num -> logical_affinity_idx` (word `idx >> 6`, bit `idx & 0x3f` in `SourcePrcb + 0x30d0`).
- **Packet `pkt = target_prcb + ((u64)SourcePrcb->Number + 0x33b) * 0x40`**:
  - `+0x38` (`u32`): set on first target bit of the node (`rsi == 0` -> `rsi = pkt + 0x38`) to `popcnt(group_mask & target_mask)`.
  - `+0x30` (`u64`): `rsi`.
  - `+0x10..+0x2f` (`32 B`): copied from `WorkerFn` only when `Flags == 5` (`*(u64*)(pkt + 0x28)` saved for ETW arg3).
  - `+0x08` (`u64`): `(WorkerFn << 7) | (Flags & 0xf)`.
  - `+0x00` (`u64`): `next` link for **`lock cmpxchg qword [target_prcb + 0x9ac0], pkt`** (if returned `rax != 0`, sets `need_deferred = 1`; else sets bit in `SourcePrcb + 0x30d0` and `has_sent = 1`).
- **Trigger**: if `ext = *(u64*)(target_prcb + 0x8eb8) != 0`, **`lock inc dword [ext + 0x20]`**.
- **Helper args**:
  - `0x3ae670(&etw_ctx_32b, 0x40400000)`
  - `0x33fbb8(SourcePrcb+0x2fc8, SourcePrcb+0x2fc8, SourcePrcb+0x2fc8, *(u16*)(SourcePrcb+0x2fca))`
  - `0x4532e0(aff_ptr)` (`+0x2fc8` or `+0x30d0`)
  - `0x33c2a0(SourcePrcb+0x30d0) -> u32`
  - `0x30af20(&ipi_req_20b, 0xe1) -> NTSTATUS` where `ipi_req_20b = { u32 Type (+0x00), u32 pad (+0x04), u64 AffPtr (+0x08), u32 pad (+0x10) }`, `Type` = `2` (`Mode==0`/deferred), `4` (`Mode==1`), `3` (`Mode==2`).
  - `0x4ba450(&etw_ctx_32b, Flags_u32, saved_pkt_28_u64, Mode_u32, SourcePrcb+0x2fc8)` (**5 args** — `call_va5`).

### 8.4 `MmPfnDatabase` Slot `0x2008a1` Verification
- **Confirmed safe**: `0x2008a1` sits at **`+0x161` (`353 B`)** inside `.text` `.pdata` chunk `0x200740..0x200921` (`481 B`), instruction `movabs rax, 0xffffde0000000000` (`48 b8` at `0x20089f`), zero bias, far outside any 5-byte `E9` trampoline patch window. (Backup safe zero-bias slots: `0x20103c` `+276 B`, `0x201089` `+353 B`, `0x202c0e` `+266 B`.)
