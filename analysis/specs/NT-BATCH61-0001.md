# NT-BATCH61-0001 — Clean-Room Behavioral Specifications (`FsRtl*BaseMcb*`, `RtlGenerate8dot3Name`, `RtlAddResourceAttributeAce`, Atom Table Audit)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH61-0001` (items `NT-BATCH61-0001`..`NT-BATCH61-0004`, plus adjacent `FsRtl*BaseMcb*` catalog and skipped table) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/reloc/DVRT audit + machine-code behavior analysis; `official` noted for WDK-documented prototypes and NTSTATUS meanings; prose, tables, state transitions, and verified test vectors only — zero pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch61`) |

> [!NOTE]
> **Relocation & DVRT audit:** All 6 requested targets have **0 base `.reloc` overlaps** and **0 DVRT hits** (`LoadConfig` size `0x148`, `dvrt_off = 0x0`, `dvrt_sec = 0`). Handler `0x5038d4` used by `RtlGenerate8dot3Name` and `RtlAddResourceAttributeAce` is pure `__GSHandlerCheck` (stack-cookie validation only — no `__try/__except` or `__finally`).

---

## 1. Summary Matrix (Specced vs. Skipped/Deferred)

### 1.1 Specced (Rewritable, No SEH / No Heavy Locks / No PatchGuard)

| Spec ID | RVA | Name | Section / Chunks | Native Code Size | `argc` | Flags | SEH / `/GS` | Internal / External Callees | Verdict |
|---|---|---|---|---:|---:|---|---|---|---|
| `NT-BATCH61-0001` | `0x3909d0` | `FsRtlAddBaseMcbEntryEx` | `.text` / 6 chunks *(cold `0x6e2b4a..0x6e2c45`)* | **1,879 B** *(6 chunks incl. padding)* | **4** | none | None / No | 2 internal + 5 exported | **Clean — Rewrite** |
| `NT-BATCH61-0002` | `0x3904d0` | `FsRtlRemoveBaseMcbEntry` | `.text` / 2 chunks *(cold `0x6e2b3e..0x6e2b49`)* | **1,240 B** *(2 chunks)* | **3** | none | None / No | 2 internal + 1 exported | **Clean — Rewrite** |
| `NT-BATCH61-0003` | `0x89b0a0` | `RtlGenerate8dot3Name` | `PAGE` / 2 chunks *(cold `0xb10b1e..0xb10bad`)* | **1,815 B** *(2 chunks)* | **4** | none | None / `/GS` (`0x5038d4`) | 3 internal + 2 exported + 2 globals | **Clean — Rewrite** |
| `NT-BATCH61-0004` | `0x78c170` | `RtlAddResourceAttributeAce` | `PAGE` / 1 chunk | **881 B** | **7** | **`GT4`** | None / `/GS` (`0x5038d4`) | 4 internal + 6 exported | **Clean — Rewrite** |

*(Note: caller-reported payload/native sizes were `2,368 B / 1,877 B` for `0x3909d0`, `1,502 B / 1,239 B` for `0x3904d0`, `1,584 B / 1,814 B` for `0x89b0a0`, `1,032 B / 880 B` for `0x78c170`, `1,459 B / 1,465 B` for `0x98d560`, and `1,098 B / 877 B` for `0x9b2b70`. Minor 1–2 B differences reflect inclusive end-byte accounting in `.pdata`.)*

### 1.2 Skipped / Deferred

| RVA | Name | Section / Chunks | Native Size | `argc` | Handler / Unwind | Reason Skipped |
|---|---|---|---|---:|---|---|
| `0x98d560` | `RtlLookupAtomInAtomTable` | `PAGE` / 1 chunk (`0x98d560..0x98db1a`) | 1,466 B | 3 | `flags=1`, `__C_specific_handler` (`0x4fcee0`), 1 scope `[0x98d5f0..0x98dab0)` -> `__finally` `0x98dab0` | **SEH + PushLock:** Acquires exclusive push lock on `[table + 8]` (`KeEnterCriticalRegion`, `KeAbPreAcquire` `0x219a30`, `ExfAcquirePushLockExclusiveEx` `0x219490`) and relies on `__finally` (`0x98dab0`) to release push lock (`lock xadd`, `0x34abd0`) and leave critical region (`0x275bf0`). |
| `0x9b2b70` | `RtlQueryAtomInAtomTable` | `PAGE` / 1 chunk (`0x9b2b70..0x9b2ede`) | 878 B | 6 (`GT4`) | `flags=3`, `__GSHandlerCheck_SEH` (`0x6a92e4`), 1 scope `[0x9b2bd3..0x9b2e6f)` -> `__finally` `0x9b2e6f` (`gs_data = 0xa9`) | **SEH + PushLock:** Calls lock helper `0x9b2ef0` (validates `'Atom'` tag and acquires push lock) and relies on `__finally` (`0x9b2e6f`) to release push lock (`lock xadd`, `ExfTryToWakePushLock`, `0x34abd0`) and leave critical region (`0x275bf0`). |

---

## 2. Adjacent `FsRtl*BaseMcb*` Export & Helper Catalog

All 14 `FsRtl*BaseMcb*` exports in `.text` have **no SEH (`flags=0`)**. None acquire locks (caller-synchronized by `LARGE_MCB` guarded mutex wrappers).

| RVA | Export / Helper | Size | `argc` | Summary Behavior & Notable Quirks |
|---|---|---:|---:|---|
| `0x3904d0` | `FsRtlRemoveBaseMcbEntry` | 1,240 B *(2 chunks)* | 3 | Specced in §4 (`NT-BATCH61-0002`). |
| `0x3909b0` | `FsRtlAddBaseMcbEntry` | 20 B | 4 | Tail-wrapper calling `FsRtlAddBaseMcbEntryEx(mcb, vbn, lbn, count)`; returns `1` if `NTSTATUS >= 0`, else `0` (`(status >> 31) ^ 1`). |
| `0x3909d0` | `FsRtlAddBaseMcbEntryEx` | 1,879 B *(6 chunks)* | 4 | Specced in §3 (`NT-BATCH61-0001`). |
| `0x391040` | *(internal)* `FsRtlpInsertBaseMcbEntries` | 320 B | 3 | `(mcb, index, count) -> u8`: shifts `[index..PairCount)` right by `count`, growing buffer if `PairCount + count > MaximumPairCount` (same growth/lookaside policy as §3). Raises `0xC000009A` if `Flags & 1`, else returns `0`. |
| `0x391300` | *(internal)* `FsRtlpRemoveBaseMcbEntries` | 75 B | 3 | `(mcb, index, count) -> void`: if `index + count < PairCount`, copies `(PairCount - index - count) * 8` bytes left via `RtlCopyMemory`; subtracts `count` from `PairCount`. Never shrinks buffer. |
| `0x402b90` | `FsRtlTruncateBaseMcb` | 262 B | 2 | `(mcb, new_vbn: i64) -> void`: truncates to `u32` `new_vbn`; if `0`, sets `PairCount = 0`. Else finds `new_vbn - 1` via `0x402ca0`; if hole, sets `PairCount = idx`; if run, sets `PairCount = idx + 1` and clamps `Mapping[idx].NextVbn = min(old, new_vbn)`. Shrinks buffer if `PairCount < MaximumPairCount / 4 && MaximumPairCount > 15` (`new_cap = max(PairCount * 2, 15)`, lookaside if `new_cap == 15`). |
| `0x402ca0` | *(internal)* `FsRtlpFindLargeIndex` | 120 B | 3 | `(mcb, vbn: u32, out_idx: *mut u32) -> u8`: binary search for `vbn` in `[0, PairCount - 1]`. On miss writes `*out_idx = PairCount` and returns `0`. |
| `0x402de0` | `FsRtlInitializeBaseMcbEx` | 111 B | 3 | `(mcb, pool_type: u16, flags: u16) -> u8`: zeroes `PairCount`, stores `PoolType`/`Flags`, allocates initial 15-pair block from paged (`0xe11e40`, if `pool_type == 1`) or non-paged (`0xe11dc0`) lookaside list. On OOM, raises `0xC000009A` if `flags & 1`, else returns `0`. |
| `0x410120` | `FsRtlLookupBaseMcbEntry` | 320 B | 7 (`GT4`) | `(mcb, vbn: i64, lbn: *mut i64, sec_cnt_from_lbn: *mut i64, start_lbn: *mut i64, index_sec_cnt: *mut i64, index: *mut u32) -> u8`: binary search on `vbn as u32`; optional out-pointers; **sign-extends** hole `Lbn` to `0xFFFFFFFFFFFFFFFF`. |
| `0x413770` | `FsRtlGetNextBaseMcbEntry` | 137 B | 5 (`GT4`) | `(mcb, run_idx: u32, vbn: *mut i64, lbn: *mut i64, sec_cnt: *mut i64) -> u8`: returns `0` if `run_idx >= PairCount`; **sign-extends** `0xFFFFFFFF` to `0xFFFFFFFFFFFFFFFF` for both `vbn` and `lbn`. |
| `0x447a20` | `FsRtlUninitializeBaseMcb` | 424 B | 1 | `(mcb) -> void`: if `MaximumPairCount == 15`, returns buffer to lookaside (`0xe11e40` or `0xe11dc0`; includes inlined `ExpInterlockedPushEntrySList` + optional pool-verify path); else calls `ExFreePoolWithTag(Mapping, 0)` and clears `Mapping = NULL`. |
| `0x448f30` | `FsRtlLookupLastBaseMcbEntry` | 114 B *(0x448f30..0x448fa2)* | 3 | `(mcb, vbn: *mut i64, lbn: *mut i64) -> u8`. **QUIRK-MCB-0001:** **zero-extends** `0xFFFFFFFF` to **`0x00000000FFFFFFFF`** for both `*lbn` (hole) and `*vbn` (when `last.NextVbn == 0`), unlike `LookupLastBaseMcbEntryAndIndex`, `LookupBaseMcbEntry`, and `GetNextBaseMcbEntry` which sign-extend to `0xFFFFFFFFFFFFFFFF`! |
| `0x457670` | `FsRtlNumberOfRunsInBaseMcb` | 5 B | 1 | `(mcb) -> u32`: returns `mcb->PairCount`. *(COMDAT-folded with `KeReadStateSemaphore`.)* |
| `0x486780` | `FsRtlLookupLastBaseMcbEntryAndIndex` | 172 B | 4 | `(mcb, vbn: *mut i64, lbn: *mut i64, index: *mut u32) -> u8`: returns `0` if empty; **sign-extends** `0xFFFFFFFF` to `0xFFFFFFFFFFFFFFFF` for both `*vbn` and `*lbn`. |
| `0x4b6720` | `FsRtlResetBaseMcb` | 6 B | 1 | `(mcb) -> void`: sets `PairCount = 0` without freeing or shrinking `Mapping`. |
| `0x580d00` | `FsRtlInitializeBaseMcb` | 21 B | 2 | `(mcb, pool_type: u16) -> void`: calls `FsRtlInitializeBaseMcbEx(mcb, pool_type, 1)`. |
| `0x580eb0` | `FsRtlSplitBaseMcb` | 365 B | 3 | `(mcb, vbn: i64, amount: i64) -> u8`: shifts runs from `vbn` upward by `amount as u32`, splitting a run with a hole of length `amount` if `vbn` falls inside it. Returns `0` on OOM (or raises if `Flags & 1`). |

---

## 3. `NT-BATCH61-0001` — `0x3909d0` (`FsRtlAddBaseMcbEntryEx`)

### 3.1 ABI & Data Layout
- **Prototype (`official` + `decompiler-derived`, 4 args):**
  `FsRtlAddBaseMcbEntryEx(mcb: *mut BASE_MCB, vbn: i64, lbn: i64, sector_count: i64) -> i32` (`NTSTATUS`)
  - `rcx` = `mcb`, `rdx` = `vbn`, `r8` = `lbn`, `r9` = `sector_count`.
- **`BASE_MCB` (24 bytes, `#[repr(C)]`):**
  | Offset | Type | Field | Notes |
  |---:|---|---|---|
  | `0x00` | `u32` | `MaximumPairCount` | Allocated capacity in 8-byte pairs. Initial lookaside size is `15` (`0xF`). |
  | `0x04` | `u32` | `PairCount` | Active pairs in `Mapping`. |
  | `0x08` | `u16` | `PoolType` | `1` = `PagedPool` (uses lookaside `0xe11e40`); any other value uses non-paged lookaside `0xe11dc0`. |
  | `0x0A` | `u16` | `Flags` | Bit `0` (`0x1`): raise `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`) via `ExRaiseStatus` on allocation failure instead of returning it. |
  | `0x0C` | `u32` | *(padding)* | Unused. |
  | `0x10` | `*mut MAPPING_PAIR` | `Mapping` | Array of `{ NextVbn: u32, Lbn: u32 }`. |
- **Pair semantics:** Pair `i` spans half-open VBN range `[base_vbn(i), NextVbn(i))` where `base_vbn(0) = 0` and `base_vbn(i) = Mapping[i - 1].NextVbn`. Sentinel `Lbn == 0xFFFFFFFF` marks a **hole** (unmapped range).

### 3.2 External Calls & Globals
| RVA | Symbol / Role | Signature |
|---|---|---|
| `0x391040` | `FsRtlpInsertBaseMcbEntries` *(internal)* | `(mcb: *mut BASE_MCB, index: u32, count: u32) -> u8` |
| `0x391300` | `FsRtlpRemoveBaseMcbEntries` *(internal)* | `(mcb: *mut BASE_MCB, index: u32, count: u32)` |
| `0x6c3640` | `RtlCopyMemory` | `(dst: *mut u8, src: *const u8, len: usize)` *(note: handles overlap; shifts right in `0x390b57` and `0x391096`, left in `0x391337` — implementer MUST use `memmove` semantics!)* |
| `0xb80010` | `ExAllocatePoolWithTag` | `(pool_type: u32, bytes: usize, tag: u32) -> *mut u8` (`tag = 0x6d695346` = `'FSim'`) |
| `0xb80870` | `ExFreePoolWithTag` | `(ptr: *mut u8, tag: u32)` (`tag = 0`) |
| `0x391190` | `ExFreeToPagedLookasideList` | `(list: *mut PAGED_LOOKASIDE_LIST, entry: *mut u8)` (`list = nt_base + 0xe11e40`) |
| `0x396e30` | `ExFreeToNPagedLookasideList` | `(list: *mut NPAGED_LOOKASIDE_LIST, entry: *mut u8)` (`list = nt_base + 0xe11dc0`) |
| `0x2b92d0` | `ExRaiseStatus` | `(status: i32) -> !` (`0xC000009A`) |

### 3.3 Behavioral Contract & State Transitions
1. **Input validation (64-bit signed):** If `vbn < 0`, `lbn < 0`, or `sector_count <= 0`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
2. **32-bit truncation (`QUIRK-MCB-0002`):** After step 1, truncate `v = vbn as u32`, `l = lbn as u32`, `n = sector_count as u32`. All subsequent arithmetic is wrapping `u32`.
3. **Initial binary search:** Find `idx` covering `v` (`base_vbn(idx) <= v <= NextVbn(idx).wrapping_sub(1)`).
   - **If `v` is in a mapped run (`Mapping[idx].Lbn != 0xFFFFFFFF`):**
     - Expected LBN is `exp_l = Mapping[idx].Lbn.wrapping_sub(base_vbn(idx)).wrapping_add(v)`.
     - If `l != exp_l`, return `STATUS_UNSUCCESSFUL` (`0xC0000001`).
     - Compute `end_incl = v.wrapping_sub(1).wrapping_add(n)`. If `end_incl <= Mapping[idx].NextVbn.wrapping_sub(1)`, the request is already mapped identically: return `STATUS_SUCCESS` (`0`).
     - Otherwise trim the request to start right after `idx`: `new_v = Mapping[idx].NextVbn`, `new_l = Mapping[idx].Lbn.wrapping_add(new_v.wrapping_sub(base_vbn(idx)))`, `new_n = end_incl.wrapping_add(1).wrapping_sub(new_v)`. Continue to step 4 with `(new_v, new_l, new_n)`.
   - **If `v` is in a hole (`Mapping[idx].Lbn == 0xFFFFFFFF`):**
     - Binary search `[0, PairCount - 1]` for `end_incl = v.wrapping_sub(1).wrapping_add(n)` -> `end_idx`.
     - If found and `idx == end_idx - 1`: verify `Mapping[end_idx].Lbn == base_vbn(end_idx).wrapping_sub(v).wrapping_add(l)`. If unequal, return `STATUS_UNSUCCESSFUL` (`0xC0000001`). Otherwise trim `n = base_vbn(end_idx).wrapping_sub(v)` so the new run ends flush with `end_idx`.
     - Continue to step 4.
4. **Append path (`PairCount == 0` or `Mapping[PairCount - 1].NextVbn <= v`):**
   - If `PairCount > 0` and `Mapping[PairCount - 1].NextVbn == v`:
     - Compute `prev_end_l`: if `last.Lbn != 0xFFFFFFFF`, `last.Lbn.wrapping_sub(base_vbn(PairCount - 1)).wrapping_add(last.NextVbn)`, else `0`.
     - If `prev_end_l == l` (note: **exact quirk** — checks `prev_end_l == l` even if `last` were a hole with `l == 0`, though valid MCBs never end in a hole), set `last.NextVbn = v.wrapping_add(n)` and return `0`.
     - Otherwise grow by 1 if `PairCount + 1 > MaximumPairCount` (inline growth policy below), append `(v.wrapping_add(n), l)`, return `0`.
   - Else if `v != 0` (gap after end or from 0 on empty MCB): call `FsRtlpInsertBaseMcbEntries(mcb, PairCount, 2)`; write `(v, 0xFFFFFFFF)` at `PairCount - 2` and `(v.wrapping_add(n), l)` at `PairCount - 1`; return `0`.
   - Else (`PairCount == 0 && v == 0`): grow by 1 if needed, write `(n, l)` at index `0`, increment `PairCount`, return `0`.
   - **Growth policy (shared with `0x391040`):** `new_cap = if cap >= 0x800 { cap.wrapping_add(0x800) } else { cap.wrapping_mul(2) }`. If `(new_cap as u64) * 8 > 0xFFFFFFFF`, fail with `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`, or `ExRaiseStatus` if `Flags & 1`). Allocate `ExAllocatePoolWithTag(PoolType, new_cap * 8, 'FSim')`; if NULL, fail similarly. Copy `PairCount * 8` bytes, free old buffer (to paged lookaside `0xe11e40` if `cap == 15 && PoolType == 1`, non-paged lookaside `0xe11dc0` if `cap == 15 && PoolType != 1`, else `ExFreePoolWithTag(old, 0)`), update `Mapping` and `MaximumPairCount = new_cap`.
5. **Hole-fill path (search `v` again -> `idx`):**
   - If not found or `Mapping[idx].Lbn != 0xFFFFFFFF`, return `STATUS_UNSUCCESSFUL` (`0xC0000001`).
   - Let `v_start = base_vbn(idx)`, `v_next = Mapping[idx].NextVbn`, `end_excl = v.wrapping_add(n)`, `end_incl = end_excl.wrapping_sub(1)`.
   - If `v_start > v` or `end_incl > v_next.wrapping_sub(1)`, return `STATUS_UNSUCCESSFUL` (`0xC0000001`). *(A single call cannot span past a mapped run into another hole/run.)*
   - Four exact geometric cases:
     1. **Strictly inside (`v_start < v && end_incl < v_next - 1`):** `Insert(idx, 2)`; write `Mapping[idx] = (v, 0xFFFFFFFF)`, `Mapping[idx+1] = (end_excl, l)`; `Mapping[idx+2]` remains `(v_next, 0xFFFFFFFF)`.
     2. **Flush start (`v_start == v && end_incl < v_next - 1`):**
        - If `idx > 0 && Mapping[idx-1].Lbn != 0xFFFFFFFF && prev_end_l == l`: extend `Mapping[idx-1].NextVbn += n`.
        - Else `Insert(idx, 1)`; write `Mapping[idx] = (end_excl, l)`. *(Note: when `idx == 0 && l == 0`, native fast-paths directly to `Insert(0, 1); Mapping[0] = (n, 0)`.)*
     3. **Flush end (`v_start < v && end_incl == v_next - 1`):**
        - `next_l = if idx < PairCount - 1 { Mapping[idx+1].Lbn } else { 0xFFFFFFFF }`.
        - If `next_l == l.wrapping_add(n)`: set `Mapping[idx].NextVbn = v`, `Mapping[idx+1].Lbn = l`.
        - Else `Insert(idx, 1)`; write `Mapping[idx] = (v, 0xFFFFFFFF)`, `Mapping[idx+1] = (v_next, l)`.
     4. **Fills entire hole (`v_start == v && end_incl == v_next - 1`):**
        - Let `prev_end_l = if idx > 0 && Mapping[idx-1].Lbn != 0xFFFFFFFF { end_lbn(idx - 1) } else { 0 }`; `next_l = if idx < PairCount - 1 { Mapping[idx+1].Lbn } else { 0xFFFFFFFF }`.
        - Both match (`prev_end_l == l && next_l == l + n`): if `idx == 0`, set `Mapping[1].Lbn = l` and `Remove(0, 1)`; else set `Mapping[idx-1].NextVbn = Mapping[idx+1].NextVbn` and `Remove(idx, 2)`.
        - Right matches only: set `Mapping[idx+1].Lbn = l` and `Remove(idx, 1)`.
        - Left matches only (`idx > 0 && Mapping[idx-1].Lbn != 0xFFFFFFFF`): set `Mapping[idx-1].NextVbn = v_next` and `Remove(idx, 1)`.
        - Neither matches: set `Mapping[idx].Lbn = l`.
   - If any `Insert` call returns `0`, return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`).
   - Otherwise return `STATUS_SUCCESS` (`0`).

- **Aliasing:** `mcb` must not alias `mcb->Mapping`. Overlapping shifts inside `Mapping` require `memmove` semantics.

---

## 4. `NT-BATCH61-0002` — `0x3904d0` (`FsRtlRemoveBaseMcbEntry`)

### 4.1 ABI & External Calls
- **Prototype (`official`, 3 args):**
  `FsRtlRemoveBaseMcbEntry(mcb: *mut BASE_MCB, vbn: i64, sector_count: i64) -> u8` (`BOOLEAN`: `1` success, `0` OOM when `Flags & 1 == 0`).
- **External calls:** `0x391040` (`FsRtlpInsertBaseMcbEntries`), `0x391300` (`FsRtlpRemoveBaseMcbEntries`), `0x6c3640` (`RtlCopyMemory`, **left-overlapping `memmove`** at `0x390601`).
- **No deallocation or shrink:** Removing entries never frees `Mapping` or reduces `MaximumPairCount`.

### 4.2 Behavioral Contract & Edge Cases
1. **Clear-all fast path:** If `vbn == 0 && mcb.PairCount != 0 && sector_count >= (Mapping[PairCount - 1].NextVbn as i64)`: set `mcb.PairCount = 0` and return `1`.
2. **Loop while `sector_count > 0`:**
   - Binary search `idx` for `vbn as u32` (uses signed 32-bit `idiv` midpoint `(lo + hi) / 2`). If not found, break and return `1`.
   - Let `base = base_vbn(idx) as u64`, `p_next = Mapping[idx].NextVbn as u64`, `p_lbn = Mapping[idx].Lbn`.
   - **If `base == vbn` (starts at pair start):**
     - **Covers entire pair (`(p_next as i64) - 1 < vbn + sector_count`):**
       - Advance `vbn += (p_next - base)`, `sector_count -= (p_next - base)`.
       - If `p_lbn == 0xFFFFFFFF` (already a hole): continue loop.
       - If `idx == PairCount - 1` (last pair): remove 2 pairs (`idx - 1`, `idx`) if `idx > 0 && Mapping[idx - 1].Lbn == 0xFFFFFFFF`, else remove 1 pair (`idx`).
       - Else (interior pair): merge with adjacent holes if present (`prev_hole && next_hole` -> set `Mapping[idx-1].NextVbn = Mapping[idx+1].NextVbn` and `Remove(idx, 2)`; `prev_hole` only -> `Remove(idx, 1)` keeping `idx-1` expanded; `next_hole` only -> `Remove(idx, 1)`; neither -> set `Mapping[idx].Lbn = 0xFFFFFFFF`).
     - **Partial front of pair (`(p_next as i64) - 1 >= vbn + sector_count`):**
       - If `p_lbn == 0xFFFFFFFF`: advance `vbn += sector_count`, `sector_count = 0`, continue.
       - If `idx > 0 && Mapping[idx-1].Lbn == 0xFFFFFFFF` (preceded by hole): add `sector_count as u32` to both `Mapping[idx-1].NextVbn` and `Mapping[idx].Lbn`.
       - Else: call `FsRtlpInsertBaseMcbEntries(mcb, idx, 1)` (on failure return `0`); write `Mapping[idx] = ((vbn + sector_count) as u32, 0xFFFFFFFF)`; add `sector_count as u32` to `Mapping[idx+1].Lbn`.
       - Advance `vbn += sector_count`, `sector_count = 0`.
   - **If `base != vbn` (starts inside pair):**
     - **Covers to end of pair (`(p_next as i64) - 1 < vbn + sector_count`):**
       - Let `removed = (p_next - vbn) as u32`.
       - If `p_lbn != 0xFFFFFFFF`:
         - If `idx == PairCount - 1` or `Mapping[idx+1].Lbn == 0xFFFFFFFF`: set `Mapping[idx].NextVbn = vbn as u32`.
         - Else: call `FsRtlpInsertBaseMcbEntries(mcb, idx + 1, 1)` (on failure return `0`); write `Mapping[idx+1] = (p_next as u32, 0xFFFFFFFF)` and `Mapping[idx].NextVbn = vbn as u32`.
       - Advance `vbn += removed`, `sector_count -= removed`.
     - **Strictly interior split (`(p_next as i64) - 1 >= vbn + sector_count`):**
       - If `p_lbn != 0xFFFFFFFF`:
         - Call `FsRtlpInsertBaseMcbEntries(mcb, idx, 2)` (on failure return `0`).
         - Set `Mapping[idx+2].Lbn` += `((vbn + sector_count) - base) as u32` (wait: exact formula `Mapping[idx+2].Lbn = p_lbn + (end_v - base)`).
         - Write `Mapping[idx] = (vbn as u32, p_lbn)` and `Mapping[idx+1] = ((vbn + sector_count) as u32, 0xFFFFFFFF)`.
       - Advance `vbn += sector_count`, `sector_count = 0`.
3. Return `1`.

### 4.3 Verified Python Test Vectors (`FsRtlAddBaseMcbEntryEx` & `FsRtlRemoveBaseMcbEntry`)

| Step | Operation | Expected Return | Resulting `Mapping` `(NextVbn, Lbn)` (`H = 0xFFFFFFFF`) |
|---:|---|---|---|
| 1 | `AddEx(-1, 0, 1)` | `0xC000000D` | `[]` |
| 2 | `AddEx(0, 0, 0)` | `0xC000000D` | `[]` |
| 3 | `AddEx(10, 100, 5)` | `0x0` | `[(10, H), (15, 100)]` |
| 4 | `AddEx(15, 105, 5)` | `0x0` | `[(10, H), (20, 100)]` *(coalesce right)* |
| 5 | `AddEx(0, 50, 4)` | `0x0` | `[(4, 50), (10, H), (20, 100)]` *(fill hole start)* |
| 6 | `AddEx(6, 56, 4)` | `0x0` | `[(4, 50), (6, H), (10, 56), (20, 100)]` *(fill hole end)* |
| 7 | `AddEx(4, 54, 2)` | `0x0` | `[(10, 50), (20, 100)]` *(fill middle hole, merge both sides)* |
| 8 | `AddEx(10, 999, 2)` | `0xC0000001` | `[(10, 50), (20, 100)]` *(LBN conflict)* |
| 9 | `AddEx(10, 100, 5)` | `0x0` | `[(10, 50), (20, 100)]` *(idempotent duplicate)* |
| 10 | `AddEx(0, 50, 20)` | `0xC0000001` | `[(10, 50), (20, 100)]` *(spans run with LBN mismatch)* |
| 11 | `Remove(2, 3)` | `1` | `[(2, 50), (5, H), (10, 55), (20, 100)]` *(interior split)* |
| 12 | `Remove(15, 10)` | `1` | `[(2, 50), (5, H), (10, 55), (15, 100)]` *(tail trim)* |
| 13 | `Remove(0, 100)` | `1` | `[]` *(clear-all fast path)* |

---

## 5. `NT-BATCH61-0003` — `0x89b0a0` (`RtlGenerate8dot3Name`)

### 5.1 ABI & Data Layout
- **Prototype (`official`, 4 args):**
  `RtlGenerate8dot3Name(name: *const UNICODE_STRING, allow_extended_chars: u8, context: *mut GENERATE_NAME_CONTEXT, name_8dot3: *mut UNICODE_STRING) -> i32` (`NTSTATUS`)
- **`GENERATE_NAME_CONTEXT` (36 bytes = `0x24`, `#[repr(C)]`):**
  | Offset | Type | Field | Notes |
  |---:|---|---|---|
  | `0x00` | `u16` | `Checksum` | Saved 16-bit hash from `0x89bc08`. |
  | `0x02` | `u8` | `ChecksumInserted` | `0` initially; set to `1` once 4 LE hex nibbles are embedded. |
  | `0x03` | `u8` | `NameLength` | UTF-16 code unit count in `NameBuffer` (`0..=8`). Non-zero skips parsing on subsequent collision calls. |
  | `0x04` | `[u16; 8]` | `NameBuffer` | Base name code units (up to 6 populated before `~`). |
  | `0x14` | `u32` | `ExtensionLength` | Code unit count in `ExtensionBuffer` including leading `.` (`0..=4`). |
  | `0x18` | `[u16; 4]` | `ExtensionBuffer` | Leading `.` + up to 3 extension code units. |
  | `0x20` | `u32` | `LastIndexValue` | 1-based collision counter, incremented every call. |

### 5.2 External Calls & Globals
| RVA | Symbol / Role | Notes |
|---|---|---|
| `0x89a2b0` | *(internal)* `RtlpIsUtf8CodePage(check_ansi: u8) -> u8` | Checks silo globals `[+0x408]`/`[+0x448]` == `0xFDE9` (UTF-8), else process code page `[ethread+0xb8]+0x2e0` (`+0x34c` if `0`, `+0x34e` if `1`). Called with `1`. |
| `0x2c0d70` | *(internal)* `PsGetCurrentServerSiloGlobals() -> *const u8` | Reads `has_dbcs = (*(u16*)(g + 0x454) != 0)` and `lead_byte_info = *(u64*)(g + 0x470)`. |
| `0x89bc08` | *(internal)* `RtlpCompute8dot3Checksum(name: *const UNICODE_STRING) -> u16` | Exact algorithm in §5.3. |
| `0x89bd10` | `RtlIsValidOemCharacter` | `(ch: *const u16) -> u8` (only called when `allow_extended_chars != 0` and `ch >= 0x7F`). |
| `0x6c3640` | `RtlCopyMemory` | Copies base, `~digits`, and extension to `name_8dot3->Buffer`. |
| `0x6a9380` | `__security_check_cookie` | Pure `/GS` check (not needed in clean-room Rust/Blood). |
| `0xb49b80` | *(rodata, `PAGE`)* 128-bit illegal ASCII bitmap | `[0xFFFFFFFF, 0xFC009C04, 0x38000000, 0x10000000]` (blocks `0x00..=0x1F`, `"`, `*`, `+`, `,`, `/`, `:`, `;`, `<`, `=`, `>`, `?`, `[`, `\`, `]`, `\|`). |
| `0xfd803f` | *(global byte, `PAGEDATA`)* | Initial value `1`. When non-zero, truncating an extension > 3 chars replaces the 4th code unit (`ExtensionBuffer[3]`) with `'~'` (`0x7E`). |

### 5.3 Exact Checksum Algorithm (`0x89bc08`)
1. Initialize `h: u16 = 0`.
2. For each `u16` code unit `w` in `name.Buffer[0 .. name.Length / 2]`: `h = h.wrapping_mul(0x25).wrapping_add(w)`.
3. Compute `c: i32 = (h as u32).wrapping_mul(0x12B9B0A5) as i32`.
4. `abs_c: u32 = if c < 0 { c.wrapping_neg() as u32 } else { c as u32 }` (no 16-bit `h` produces `c == -2147483648`).
5. Return `((abs_c % 1_000_000_007) & 0xFFFF) as u16`. *(Modulus `0x3B9ACA07 = 1_000_000_007`.)*
6. **Formatting:** Wherever embedded into a short name, the 4 hex nibbles are emitted **least-significant nibble first** (uppercase `'0'..'9'`, `'A'..'F'`).

### 5.4 Behavioral Contract & Quirks
1. **UTF-8 / DBCS gating:** Call `0x89a2b0(1)`. If `0`, call `0x2c0d70()` to get `has_dbcs` and `lead_byte_info`. Enable `use_dbcs_width = (allow_extended_chars != 0 && has_dbcs != 0)`.
2. **Name parsing (only if `context.NameLength == 0`):**
   - **Pass 1 (locate last dot):** Track `leading_dot = (name_len > 0 && name[0] == '.')` and `last_dot: i32 = -1`. For each code unit `w`: skip if `w <= 0x20`, or `w >= 0x7F` (unless `allow_extended_chars != 0 && RtlIsValidOemCharacter(&w)`). If `w == '.'`: skip if `leading_dot`, else record `last_dot = idx + 1` (1-based index after dot). On any other accepted char, clear `leading_dot = false`, map bitmap-illegal ASCII (`w < 0x80` when extended, or `w < 0x7F` otherwise) to `'_'`, and uppercase `'a'..'z'`. After loop, if `last_dot == name_chars`, set `last_dot = -1`.
   - **Pass 2 (base name, up to 6 units/DBCS bytes):** Reset `context.NameLength = 0`. Iterate code units while `idx + 1 < last_dot` (when `last_dot != -1`) and `NameLength < 6`. Apply the same filter, `'_'` replacement, and ASCII uppercase. When `use_dbcs_width`, count DBCS byte width (`2` if `w > 0x7F && lead_byte_info[w * 2 + 1] != 0`, else `1`) and stop if byte width would exceed `6`.
   - **Short-base checksum (`NameLength <= 2`):** Compute `ck = checksum(name)`, save `context.Checksum = ck`, append 4 LE hex nibbles to `NameBuffer`, `NameLength += 4`, set `ChecksumInserted = 1`.
   - **Pass 3 (extension):** If `last_dot == -1`, `ExtensionLength = 0`. Else store `'.'` at `ExtensionBuffer[0]`, `ExtensionLength = 1`, scan from `last_dot` with the same filter/uppercasing up to 4 units (or 4 DBCS bytes when `use_dbcs_width`). If a 5th accepted char exists, stop and — if byte at `nt_base + 0xfd803f != 0` — overwrite `ExtensionBuffer[3]` with `'~'`.
3. **Collision counter & checksum insertion:** Increment `context.LastIndexValue += 1`. If `LastIndexValue > 4 && ChecksumInserted == 0`:
   - `shift = 1` if `allow_extended_chars != 0` and either `NameBuffer[0]` or `NameBuffer[1]` is a DBCS lead byte (`> 0x7F && lead_byte_info[w*2+1] != 0`), else `0`. *(Note: `0x89b669` reads `lead_byte_info` directly when `allow_extended_chars != 0` — callers in UTF-8 mode may have NULL `lead_byte_info`, which is guarded only by the char `> 0x7F` check.)*
   - Compute `ck = checksum(name)`, store `context.Checksum = ck`, write 4 LE hex nibbles into `NameBuffer[2 - shift .. 6 - shift]`, set `NameLength = 6 - shift`, `ChecksumInserted = 1`, `LastIndexValue = 1`.
4. **Build `~<digits>` suffix:** Convert `LastIndexValue` to decimal UTF-16 digits (max 7 digits) preceded by `'~'`. Track `all_nines` (`true` iff every emitted decimal digit is `'9'`).
5. **Write output `name_8dot3`:** Copy `NameLength` units (0 if `NameLength == 0 || NameLength > 12`), then `~<digits>`, then `ExtensionLength` units; set `name_8dot3.Length` to total bytes. *(Caller must supply buffer for at least 12 UTF-16 code units; `MaximumLength` is not checked.)*
   - **Aliasing:** `name.Buffer == name_8dot3.Buffer` is safe because all reads of `name.Buffer` finish before `name_8dot3.Buffer` is written.
6. **All-nines shrink (`QUIRK-8DOT3-0001`):** If `all_nines` is true (e.g., `LastIndexValue == 9, 99, 999, ...`):
   - If `allow_extended_chars == 0`: `context.NameLength -= 1`.
   - Else: recompute `context.NameLength` keeping DBCS byte width `<= 7`.
   - If new `context.NameLength == 0`, return `0xC0000427`. Else return `STATUS_SUCCESS` (`0`).

### 5.5 Verified Python Test Vectors (`RtlGenerate8dot3Name`, Non-Extended ASCII)

| Input `Name` | Initial `LastIndexValue` | Checksum `0x89bc08` (LE nibbles) | Output `Name8dot3` | Returned `LastIndexValue` |
|---|---:|---|---|---:|
| `"longfilename.txt"` | `0` | — | `"LONGFI~1.TXT"` | `1` |
| `"longfilename.txt"` | `3` | — | `"LONGFI~4.TXT"` | `4` |
| `"longfilename.txt"` | `4` | `0xCEE9` (`"9EEC"`) | `"LO9EEC~1.TXT"` | `1` |
| `"ab.txt"` | `0` | `0xB7D8` (`"8D7B"`) | `"AB8D7B~1.TXT"` | `1` |
| `".hiddenfile"` | `0` | — | `"HIDDEN~1"` | `1` |
| `"a+b,c;d.html"` | `0` | — | `"A_B_C_~1.HT~"` | `1` |
| `"trailing."` | `0` | — | `"TRAILI~1"` | `1` |
| `"   .   "` | `0` | `0x28F2` (`"2F82"`) | `"2F82~1."` | `1` |

*(Additional checksum vectors: `"" -> 0x0000`, `"a" -> 0xEE85`, `"A" -> 0x5C14`, `"This is a very long filename.html" -> 0x7B1A`, `"a+b,c;d=[e].longext" -> 0x8B52`.)*

---

## 6. `NT-BATCH61-0004` — `0x78c170` (`RtlAddResourceAttributeAce`)

### 6.1 ABI & External Calls (`argc = 7`, `GT4`)
- **Prototype (`official`, 7 args):**
  `RtlAddResourceAttributeAce(acl: *mut ACL, ace_revision: u32, ace_flags: u32, access_mask: u32, sid: *const SID, attribute_info: *const CLAIM_SECURITY_ATTRIBUTES_INFORMATION, return_length: *mut u32) -> i32`
  - Stack args (`entry_rsp`): `sid` at `+0x28`, `attribute_info` at `+0x30`, `return_length` at `+0x38`.
- **External calls:**
  | RVA | Symbol / Role | Notes |
  |---|---|---|
  | `0x6c3a40` | `memset` *(internal)* | `(dst, fill_byte: u8, len)` — zeroes 256-byte stack scratch buffer and output blob. |
  | `0x6c3640` | `RtlCopyMemory` | Copies name, octet payloads, and final relative blob. |
  | `0x966260` | `RtlValidSid` | `(sid) -> u8` |
  | `0x8d1280` | `RtlValidAcl` | `(acl) -> u8` |
  | `0x9ba780` | `RtlFirstFreeAce` | `(acl, out_ace: *mut *mut u8) -> u8` |
  | `0x84f2c0` | `RtlCopySid` | `(dest_len: u32, dest_sid, src_sid) -> i32` |
  | `0xb800f0` | `ExAllocatePool2` | `(flags: u64 = 0x41, bytes: usize, tag: u32 = 0x62507452 /* 'RtPb' */) -> *mut u8` (only if relative blob > 256 B). |
  | `0xb80870` | `ExFreePoolWithTag` | `(ptr, 0)` (only if heap-allocated). |
  | `0x475680` | *(internal)* `RtlUShortAdd` | `(a: u16, b: u16, out: *mut u16) -> i32` (saturates to `0xFFFF` and returns `0xC0000095` on overflow). |
  | `0x78ca84` | *(internal)* `RtlpValidateClaimAttributeV1` | Validates one 32-byte `CLAIM_SECURITY_ATTRIBUTE_V1`. |
  | `0x78c6dc` | *(internal)* `RtlpSerializeClaimAttributeV1` | Converts `CLAIM_SECURITY_ATTRIBUTE_V1` to relative blob. |
  | `0x43a690` | *(internal)* `RtlStringCchLengthW` | Used by `0x78ca84` with `cchMax = 0xFFFF`. |
  | `0x45772c` | *(internal)* `RtlStringCbLengthW` | Used by `0x78c6dc` with `cbMax = 0xFFFF`. |
  | `0x6a9380` | `__security_check_cookie` | Pure `/GS` check (not needed in clean-room rewrite). |

### 6.2 Exact Validation Order & Return Statuses
1. `return_length == NULL` -> `0xC000000D` (`STATUS_INVALID_PARAMETER`).
2. Zero `*return_length = 0`.
3. `acl == NULL` -> `0xC0000077` (`STATUS_INVALID_ACL`).
4. `!RtlValidSid(sid)` -> `0xC0000078` (`STATUS_INVALID_SID`).
5. `sid` must equal **`S-1-1-0`** (`IdentifierAuthority == {0,0,0,0,0,1}`, `SubAuthorityCount == 1`, `SubAuthority[0] == 0`); else `0xC000000D`.
6. `acl.AclRevision > 4 || ace_revision > 4` -> `0xC0000059` (`STATUS_REVISION_MISMATCH`). Save `new_rev = max(acl.AclRevision, ace_revision as u8)`.
7. `ace_flags & 0xFFFF_FFE0 != 0` -> `0xC000000D`.
8. `access_mask != 0` -> `0xC000000D`.
9. `attribute_info == NULL || Version != 1 || Reserved != 0 || AttributeCount == 0` -> `0xC000000D`.
10. **Validate every entry (`0x78ca84`, stride `0x20`):** `Name != NULL`, `StringCchLengthW(Name, 0xFFFF, &cch)` succeeds with `cch != 0`, `Reserved == 0`, `Flags & ~0x3F == 0`, `ValueCount != 0`, `Values != NULL`, and `ValueType` in:
    - `1` (`INT64`), `2` (`UINT64`): any 8-byte value.
    - `3` (`STRING`): every `pString[j] != NULL`.
    - `5` (`SID`): every `pOctetString[j].pValue != NULL && ValueLength != 0`.
    - `6` (`BOOLEAN`): every `pInt64[j] <= 1` (`0` or `1`).
    - `16` (`0x10`, `OCTET_STRING`): for every entry, `(pValue == NULL) == (ValueLength == 0)` (both zero or both non-zero; non-NULL with zero length is **rejected**!).
    - Any other `ValueType` (notably **`4` = `FQBN` is rejected!**) -> `0xC000000D`.
11. **`QUIRK-SE-0001`:** After validating *all* `AttributeCount` entries, require `AttributeCount == 1`; else `0xC000000D`.
12. Serialize `AttributeV1[0]` into 256-byte stack scratch via `0x78c6dc`. If it returns `0xC0000023` (`STATUS_BUFFER_TOO_SMALL`), allocate `ExAllocatePool2(0x41, blob_sz, 'RtPb')` (if NULL -> `0xC0000017` `STATUS_NO_MEMORY`, **not** `0xC000009A`) and retry. If final status `< 0`, free pool (if allocated) and return status.
13. `!RtlValidAcl(acl)` or `!RtlFirstFreeAce(acl, &free_ace)` -> free pool, return `0xC0000077`.
14. If `blob_sz > 0xFFFF` or `RtlUShortAdd(blob_sz as u16, (4 + sid.SubAuthorityCount) * 4, &ace_size) < 0` -> free pool, return `0xC0000095` (`STATUS_INTEGER_OVERFLOW`).
15. Walk existing ACEs from `acl + 8` for `acl.AceCount`, accumulating `used = 8 + sum(ace.AceSize)` and updating `*return_length` as it goes; set `total = used + ace_size` and `*return_length = total`.
16. If `free_ace == NULL || free_ace + ace_size > acl + acl.AclSize`: set `*return_length = (total + 3) & !3` *(4-byte rounded up on failure only!)*, free pool, return `0xC0000099` (`STATUS_ALLOTTED_SPACE_EXCEEDED`).
17. Write ACE at `free_ace`: `AceType = 0x12`, `AceFlags = ace_flags as u8`, `AceSize = ace_size`, `Mask = 0`, `RtlCopySid(8 + 4 * SubAuthorityCount, free_ace + 8, sid)`, `RtlCopyMemory(free_ace + 0x10 + 4 * SubAuthorityCount, blob, blob_sz)`.
18. `acl.AceCount += 1`, `acl.AclRevision = new_rev`. Free pool if allocated. Return `STATUS_SUCCESS` (`0`).

### 6.3 Verified Relative-Blob & ACE Test Vectors

| Vector | Input Attribute (`V1`) | `blob_sz` | `ace_size` | Expected Bytes (hex, LE) |
|---|---|---:|---:|---|
| TV1 (`UINT64`) | `Name="TEST"`, `Type=2`, `Flags=0`, `Values=[0x123456789ABCDEF0]` | `40` (`0x28`) | `60` (`0x3C`) | `blob`: `140000000200000000000000010000001e00000054004500530054000000f0debc9a785634120000` <br> `ace` (`total_acl=68`): `12003c0000000000010100000000000100000000` + `blob` |
| TV2 (`STRING`) | `Name="K"`, `Type=3`, `Flags=1`, `Values=["a", "bc"]` | `40` (`0x28`) | `60` (`0x3C`) | `blob`: `180000000300000001000000020000001c000000200000004b000000610000006200630000000000` |
| TV3 (`OCTET`, null/0) | `Name="O"`, `Type=16`, `Flags=0`, `Values=[(NULL, 0)]` | `28` (`0x1C`) | `48` (`0x30`) | `blob`: `14000000100000000000000001000000180000004f00000000000000` |
| TV4 (`BOOLEAN`) | `Name="B"`, `Type=6`, `Flags=0`, `Values=[1]` | `32` (`0x20`) | `52` (`0x34`) | `blob`: `1400000006000000000000000100000018000000420000000100000000000000` |
