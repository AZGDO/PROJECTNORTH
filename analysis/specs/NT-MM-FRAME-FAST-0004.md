# NT-MM-FRAME-FAST-0004 — Clean-Room Behavioral Specifications (`0x353f14`, `0x451610`, `0x29e2b0`, `0x2903e0`)

| Field | Value |
|---|---|
| Spec ID | `NT-MM-FRAME-FAST-0004` |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (machine-code inspection + PE `.pdata` / DVRT audit; behavioral contract only — no copied pseudocode or assembly) |
| Dynamic address helpers | `pte_base() = *(u64*)(nt_base + 0xfc54c8)` (`ALMOSTRO`), `pfn_database() = *(u64*)(nt_base + 0x2008a1)` (zero-bias `.text` DVRT `movabs` slot; see `NT-MM-HOT-FAST-0002` / `NT-MM-FRAME-FAST-0003`) |
| DVRT source | `LoadConfig + 0xE0` -> section 36 (`.reloc`), offset `0x66dc`, version `1`, size `0xfe60` |
| Scope | Four `v64` `0x7f(8)` compiled-frame hotspots (`312 B`–`488 B` Blood frames) |
| Existing `nb_fast_*` scan | 52 existing `nb_fast_*` RVA references across `*.blood`, `scripts/*.py`, `crates/**/*.rs` at analysis time |

> [!NOTE]
> Unwind handler `0x5038d4` on `0x29e2b0` is standard `__GSHandlerCheck` (validating stack cookie global `0xe0a740` via `0x6a9380`), not a custom SEH filter. None of the four targets takes more than 4 arguments (`_NB_FAST_ARGC_GT4` is **not** required for any of them).

---

## 1. Summary Matrix & Recommended Implementation Order

| Order | RVA | Likely Role | Section | `.pdata` Chunks | Total Bytes | Blood Frame | `argc` (`>4`?) | Return Type | Base `.reloc` | DVRT Entries | `[entry_rsp+0]` Capture | Direct `E8` Callers | Recommendation |
|---:|---|---|---|---|---:|---:|---|---|---|---|---|---:|---|
| 1 | `0x353f14` | Segment-heap VS internal allocate wrapper | `.text` | 1 | 493 B | 312 B | 4 (no) | `u64` (`void*` or `0`) | 0 | 0 | No | 6 | **Implement first** — cleanest win, zero DVRT, 3 of 6 callees already `nb_fast` |
| 2 | `0x451610` | Page-table walk fill/ensure callback worker | `.text` | 1 | 851 B | 312 B | 3 (no) | `u32` (`0`/`2`/`3`/`5`) | 0 | 2 (`movabs`) | No | 0 (+1 RIP ref `0x3e3b6b`) | **Implement second** — compact, clean DVRT (`pfn_database()`, `pte_base()`); verify `0x22fd40` arity before merge |
| 3 | `0x29e2b0` | PFN list unlink & partition available-page accounting | `.text` | **11** | 2,880 B | 488 B | 2 (no) | `u32` (bitmask bits `0..1`) | 0 | 3 (`1× sym=7`, `2× movabs`) | **Yes** (`[rsp+0xf8]` on ETW trace path only) | 43 | **Implement third** — high caller count (43), biggest frame win (488 B); handle `0x2b3488` caller-RIP note |
| 4 | `0x2903e0` | Recursive page-table walker | `.text` | 1 | 8,504 B | 488 B | 3 (no) | `u32` (`0..5`) | 0 | **57** (`5× sym=7`, `52× movabs`) | **Yes** (`[rsp+0xc8]` at 3 sites) | 2 (1 self-recursion) | **Defer / split** — 8.5 KB, 43 callees, 5 CFG indirect sites, recursive; needs dedicated sub-spec (`needs-clean-room-review`) |

---

## 2. Dynamic Self-Map Address Derivation (Used by `0x2903e0` and `0x451610`)

The kernel image contains **no** non-code DVRT slot for `PXE_BASE`, `PXE_SELFMAP`, `PXE_TOP`, or `PTE_TOP` — `0xfc54c8` (`PTE_BASE`) is the sole non-code DVRT slot for all symbols `>= 0x10000`. All remaining paging self-map constants observed in `0x2903e0` derive deterministically from `pb = pte_base()` and `self_idx = (pb >> 39) & 0x1ff` (for the canonical unrandomized base `0xfffff68000000000`, `self_idx = 0x1ed`):

| Constant (canonical unrandomized) | Formula from `pb = pte_base()` and `self_idx = (pb >> 39) & 0x1ff` | Offset from `pb` | Verified value |
|---|---|---|---|
| `PTE_BASE` | `pb` | `+0x0` | `0xfffff68000000000` |
| `PDE_BASE` | `pb + (self_idx << 30)` | `+0x7b40000000` | `0xfffff6fb40000000` |
| `PPE_BASE` | `pde_base + (self_idx << 21)` | `+0x7b7da00000` | `0xfffff6fb7da00000` |
| `PXE_BASE` | `ppe_base + (self_idx << 12)` | `+0x7b7dbed000` | `0xfffff6fb7dbed000` |
| `PXE_SELFMAP` | `pxe_base + (self_idx << 3)` | `+0x7b7dbedf68` | `0xfffff6fb7dbedf68` |
| `PXE_TOP` | `pxe_base + 0xfff` | `+0x7b7dbedfff` | `0xfffff6fb7dbedfff` |
| `PTE_TOP` | `pb \| 0x7fffffffff` | `+0x7fffffffff` | `0xfffff6ffffffffff` |

For any pointer `va`, the corresponding level-0 PTE address formula used in `0x451610` is `pb + ((va >> 9) & 0x7ffffffff8)`. For any `MMPFN*` pointer `pfn`, the PFN index formula used in both `0x451610` and `0x29e2b0` is `(((pfn - pfn_database()) as i64) >> 4).wrapping_mul(0xaaaaaaaaaaaaaaab_u64 as i64)` (signed arithmetic shift right by 4 followed by wrapping 64-bit multiply by `0xaaaaaaaaaaaaaaab`, i.e. `-0x5555555555555555`, the modular inverse of 3 mod `2^64`, yielding exact division by `sizeof(MMPFN) = 0x30`).

---

## 3. Target 1 — `0x353f14` (Segment-Heap VS Internal Allocate Wrapper)

### 3.1 Metadata, Chunks, Relocations & Callers
- **Chained `.pdata` chunks (1 total, 493 B):** `0x353f14..0x354101` (`.text`, unwind `0x7a804`, `flags=0`, prolog `26 B`, 12 unwind codes, no handler).
- **Base `.reloc` overlaps:** None (0).
- **DVRT entries:** None (0). Neither `MmPteBase` nor `MmPfnDatabase` is referenced.
- **Native frame layout:** `7` callee-saved pushes (`rbp`, `rsi`, `rdi`, `r12..r15`) + `sub rsp, 0x50` + return = `0x90 B`. Spills `rbx`, local `units`, local `slot_idx`, and `Flags` into caller shadow slots `[entry_rsp+0x08..0x20]`. Does **not** capture `[entry_rsp+0x00]`.
- **Direct `E8` callers (6):** `0x2d3e34`, `0x2d3e6d`, `0x353214`, `0x3539fa`, `0x354f69`, `0x355aa0`. All six guard `AllocSize <= 0x20000` (128 KiB) before calling.

### 3.2 Signature & Return Width
`fn(vs_ctx: *mut u8, user_size: u32, alloc_size: u32, flags: u32) -> *mut u8` (`argc = 4`, not `> 4`).
- `rcx`: pointer to `RTLP_HP_VS_CONTEXT` (typically `heap + 0x2c0` or `heap + 0x40`).
- `edx`: `user_size` (exact requested user byte size, used to record dynamic-size trailer when smaller than usable chunk size).
- `r8d`: `alloc_size` (size used to compute VS unit count; caller `0x354f69` passes identical value in `edx` and `r8d`).
- `r9d`: `flags` (bit `1` / mask `0x02` = zero-fill allocated usable region; `0x354f59` ORs `*(u32*)(r14 + 0x14)` into `flags`).
- Return (`rax`): pointer to usable payload (`hdr + 0x10`, or `hdr + 0x20` when page-aligned option applies), or `0` (`NULL`) on allocation failure. Full 64-bit pointer width.

### 3.3 Globals, GS Accesses & Callees

| Kind | RVA / Access | Width | Role |
|---|---|---|---|
| Global (`.data`) | `0xe28342` | `u16` | Heap header encoding key half-word (high 16 bits of VS chunk header key) |
| GS-relative | `gs:[0x188]` -> `KTHREAD + 0x775` | `u8` | Per-thread VS subsegment affinity / slot index |

| Callee RVA | `nb_fast`? | Args Passed | Return Tested in `0x353f14` | Return Width & Semantics |
|---|---|---|---|---|
| `0x35480c` | **Yes** | `(subseg + 0x08, lock_flags: u8, lock_ctx: *mut [u8; 16])` | `test eax, eax` (`je`) | **`u32`** (`0` = contended/failed to acquire immediately -> fallback to exclusive `0x2408f0`; non-zero = acquired) |
| `0x2408f0` | **Yes** | `(subseg + 0x08, lock_flags: u8, lock_ctx: *mut [u8; 16])` | Ignored (void) | Void — exclusive/blocking lock acquire fallback |
| `0x354108` | **Yes** | `(vs_ctx, subseg, units: u32, units << 16: u32, lock_ctx: *mut [u8; 16])` | `test rax, rax` (`je`) | **`u64` pointer** (`*mut VS_CHUNK_HEADER`, or `0` on failure; 5-arg call) |
| `0x34c040` | No | `(lock_flags: u8, lock_ctx: *mut [u8; 16])` | Ignored (void) | Void — release VS subsegment lock |
| `0x6b8930` | No | `(user_ptr: *mut u8, usable_bytes: u32)` | Ignored (void) | Void — zero-fill helper (`RtlZeroMemory` / zero-memset wrapper, 2 args) |
| `0x354fa4` | No | `(vs_ctx, slot_idx: u32)` | Ignored (void) | Void — post-contention subsegment rebalancing / hint update |

> [!IMPORTANT]
> Caller width check: `0x35480c` is tested across **32 bits** (`eax == 0`), and `0x354108` is tested across **64 bits** (`rax == 0`). Do **not** narrow either to `u8`.

### 3.4 Key `RTLP_HP_VS_CONTEXT` / Header Field Offsets

| Struct + Offset | Width | Role |
|---|---|---|
| `vs_ctx + 0x00` | `u16` | Shift-6 offset (in 64 B units) from `vs_ctx` to subsegment slot-index lookup table |
| `vs_ctx + 0x02` | `u8` | Slot-index bitmask (also indicates multi-slot mode when `!= 0`) |
| `vs_ctx + 0x03` | `u8` | Lock-type / IRQL flag byte passed to `0x35480c`, `0x2408f0`, and `0x34c040` |
| `vs_ctx + 0x04` | `u8` | Flags: bit `0` (`0x01`) = extra header/alignment unit mode (adds 1 unit and enables `+0x20` page-aligned return) |
| `vs_ctx + 0x05` | `u8` | Flags: bit `0` (`0x01`) = caller-locked / lock-free bypass (skips `0x35480c`, `0x2408f0`, `0x34c040`) |
| `hdr + 0x02` | `u16` | Encoded chunk size in 16-byte units: decoded via `enc ^ ((hdr as u32) >> 16) ^ *(u16*)(nt_base + 0xe28342)` |
| `hdr + 0x08` | `u32` | Chunk flags dword: bit `8` (`0x100`) set via `bts` when `user_size < usable_bytes` |

### 3.5 Behavioral Contract (Step-by-Step)
1. **Compute unit request (`units`):** If `user_size != alloc_size`, set `adj = alloc_size.wrapping_add(2)`; else `adj = alloc_size`. Compute `units = (adj.wrapping_add(15) >> 4).wrapping_add((*(u8*)(vs_ctx + 0x04) & 1) as u32 + 1)`. Save `units` and compute `encoded_key = units << 16`.
2. **Select subsegment:** Read `thread_slot = *(u8*)(gs:[0x188] + 0x775)`. Compute `slot_idx = thread_slot & *(u8*)(vs_ctx + 0x02)`. Compute `slot_table = vs_ctx + ((*(u16*)(vs_ctx + 0x00) as usize) << 6)`. Read `subseg_idx = *(u16*)(slot_table + 4 * slot_idx)`. Set `subseg = vs_ctx + ((subseg_idx as usize) << 6)`.
3. **Initialize 16-byte lock context:** Zero `lock_ctx: [u8; 16]` on stack and zero an adjacent 8-byte slot (`[entry_rsp - 0x48]`). Set `contended = 0`.
4. **Acquire subsegment lock (unless bypassed):** If `(*(u8*)(vs_ctx + 0x05) & 1) == 0`:
   - Call `0x35480c(subseg + 0x08, *(u8*)(vs_ctx + 0x03), &lock_ctx)`.
   - If the `u32` result is `0`, set `contended = 1` and call `0x2408f0(subseg + 0x08, *(u8*)(vs_ctx + 0x03), &lock_ctx)`.
5. **Allocate chunk:** Call `hdr = 0x354108(vs_ctx, subseg, units, units << 16, &lock_ctx)`. If `hdr == 0`, set `result = 0` and skip to step 8 (note: lock is **not** released via `0x34c040` on `hdr == 0`, matching native behavior — see `QUIRK-HP-VS-0001`).
6. **Release lock (unless bypassed):** If `(*(u8*)(vs_ctx + 0x05) & 1) == 0`, call `0x34c040(*(u8*)(vs_ctx + 0x03), &lock_ctx)`.
7. **Decode usable payload & update optional trailer:**
   - Compute `decoded_units = (*(u16*)(hdr + 0x02) as u32) ^ ((hdr as u32) >> 16) ^ (*(u16*)(nt_base + 0xe28342) as u32)`.
   - Compute `usable = (decoded_units << 4).wrapping_sub(0x10)` and `user_ptr = hdr + 0x10`.
   - If `(*(u8*)(vs_ctx + 0x04) & 1) != 0` and `((hdr + 0x20) & 0xfff) == 0`, shift `user_ptr = hdr + 0x20` and `usable = usable.wrapping_sub(0x10)`.
   - If `(flags & 0x02) != 0`, call `0x6b8930(user_ptr, usable)` (note: zeroes full `usable` bytes, not just `user_size`).
   - If `user_size < usable`: plain non-atomic RMW `bts` on `*(u32*)(hdr + 0x08)` bit `8` (no `lock` prefix). Compute `diff = usable - user_size`. Write `0u8` to `user_ptr + usable - 1`. Read `old_w = *(u16*)(user_ptr + usable - 2)`. If `diff == 1`, write `old_w | 0x8000`; else write `(old_w & 0xe000) | ((diff as u16) & 0x1fff)`.
   - Set `result = user_ptr`.
8. **Post-contention rebalance:** If `contended != 0`, read `mask = *(u8*)(vs_ctx + 0x02)`. Because `(mask as u32) + 1 > 1` holds iff `mask != 0`, if `mask != 0` call `0x354fa4(vs_ctx, slot_idx)`.
9. **Return `result`.**

### 3.6 Synchronization, IRQL & Quirks
- **Synchronization:** Subsegment lock is held across step 5 only (released before zero-fill and trailer write). Header bit-8 `bts` is non-atomic because the chunk is exclusively owned after allocation.
- **`QUIRK-HP-VS-0001`:** When `0x354108` returns `NULL`, `0x353f14` does **not** call `0x34c040` — `0x354108` itself owns releasing the lock on its failure path. Do not add a duplicate unlock on `NULL`.
- **`QUIRK-HP-VS-0002`:** When `flags & 2` is set, the entire `usable` span (rounded up to chunk capacity minus header overhead) is zeroed, not merely `user_size`.
- **`QUIRK-HP-VS-0003`:** `hdr + 0x02` XOR uses `((hdr as u32) >> 16)` (bits `16..31` of the chunk header address, zero-extended to `u32`), not a 64-bit shift.

---

## 4. Target 2 — `0x451610` (Page-Table Walk Fill / Ensure Callback Worker)

### 4.1 Metadata, Chunks, Relocations & Callers
- **Chained `.pdata` chunks (1 total, 851 B):** `0x451610..0x451963` (`.text`, unwind `0xa98a4`, `flags=0`, prolog `23 B`, 12 unwind codes, no handler).
- **Base `.reloc` overlaps:** None (0).
- **DVRT entries (2, both 8-byte `movabs`):**
  - `0x451891` -> `0xffffde0000000000` (`MmPfnDatabase`, zero-bias -> replace with `pfn_database()`).
  - `0x4518f6` -> `0xfffff68000000000` (`PTE_BASE` -> replace with `pte_base()`).
- **Native frame layout:** `7` callee-saved pushes (`rbp`, `rsi`, `rdi`, `r12..r15`) + `sub rsp, 0x60` + return = `0xa0 B`. Spills `rbx` into `[entry_rsp+0x10]`. Does **not** capture `[entry_rsp+0x00]`.
- **Callers:** 0 direct `E8` callers. One RIP-relative function-pointer assignment at `0x3e3b6b` stores `0x451610` into `[rbp + 0x08]` (callback table entry alongside `0x47ede0` at `[rbp + 0x10]`).

### 4.2 Signature & Return Width
`fn(walk_ctx: *mut u8, pte_ptr: *mut u64, level: i32) -> u32` (`argc = 3`, not `> 4`).
- `rcx`: pointer to `MM_WALK_PAGE_TABLES_CONTEXT` (same outer struct layout as `0x2903e0`: `+0x00`, `+0x04`, `+0x09`, `+0xb8`).
- `rdx`: `pte_ptr` (virtual address of the PTE/PDE/PPE/PXE entry at `level`, or alternate base address when bit 14 of `ctx2 + 0x80` is set).
- `r8d`: `level` (`i32`, sign-extended to `i64` for array indexing `[pte_arr + 8 * level]`).
- Return (`eax`, `u32`):
  - `0`: continue / already valid / completed at or below target level / aborted by `0x4f8cd8`.
  - `2`: updated an entry above `target_level` (`level > target_level`) after releasing optional `ctx2 + 0x88` handle.
  - `3`: retryable `STATUS_NO_MEMORY` (`0xc0000017`) under permitted retry conditions.
  - `5`: fatal error (`NTSTATUS` saved to `*(i32*)(ctx2 + 0x90)`).

### 4.3 Globals, GS Accesses & Callees

| Kind | RVA / Access | Width | Role |
|---|---|---|---|
| Global (`.data`) | `0xe302b0` | `u32` | Non-atomic telemetry/sampling counter incremented before optional `0x4d8808` call |
| Global (`ALMOSTRO`) | `0xfc5054` | `u32` | Sampling bitmask tested against incremented `0xe302b0` (triggers `0x4d8808` when `(count & mask) == 0`) |
| Global (`ALMOSTRO`) | `0xfc6ac8` | `u8` | Feature gate (when sign bit `< 0` as `i8`, skips `0xe302b0` / `0x4d8808`) |
| GS-relative | `gs:[0x188]` -> `KTHREAD + 0xc3` | `i8` | Wait/previous-mode or priority/recursion threshold (retry blocked if `>= 0x10`) |

| Callee RVA | `nb_fast`? | Args Passed | Return Tested in `0x451610` | Return Width & Semantics |
|---|---|---|---|---|
| `0x45196c` | No | `(pfn: u64, level: u32)` | `test eax, eax` (`jne`) | **`u32`** (non-zero -> proceed to allocation/update path) |
| `0x4f8cd8` | No | `(walk_ctx, pte_ptr, level: i32)` | `test eax, eax` (`je`) | **`u32`** (non-zero -> return `0` immediately) |
| `0x3f8b70` | No | `(pte_ptr, pte_arr: *mut [u64; 4])` | Ignored (void) | Void — fills 4-entry PTE hierarchy array on stack |
| `0x3652dc` | No | `(ctx2, pte_ptr, alloc_flags: u32, out_buf: *mut [u64; 3])` | `test eax, eax; js` and `cmp eax, 0xc0000017` | **`i32` (`NTSTATUS`)** (`< 0` = error) |
| `0x4d8808` | No | `(pfn_idx: u64, 1: u32)` | Ignored (void) | Void — sampling/debug hook on allocated PFN |
| `0x4519c8` | No | `(walk_ctx, level: u32, pte_ptr, cur_pfn_ptr: u64)` | Ignored (void) | Void — install/commit PTE entry from allocated PFN |
| `0x206d70` | No | `(obj_hdr: u64, pte_ptr)` | Ignored (void) | Void — update tracking object (old/current PTE pointer) |
| `0x2206c0` | No | `(obj_hdr: u64, parent_pte_va: u64)` | Ignored (void) | Void — update tracking object with `pte_base() + ((pte_ptr >> 9) & 0x7ffffffff8)` |
| `0x22e090` | No | `(handle_obj: u64)` | Ignored (void) | Void — release/unlock `ctx2 + 0x88` |
| `0x22fd40` | No | *(see `needs-clean-room-review` below)* | Ignored (void) | `rcx` is **not** reloaded after `0x22e090`; either 0-arg or consumes `0x22e090`'s `rax` return |
| `0x4e7114` | No | `(walk_ctx, pte_ptr, level: i32)` | Ignored (void) | Void — terminal-level (`level == target_level && level > 1`) notification before returning `0` |

### 4.4 Key Context Field Offsets

| Struct + Offset | Width | Role |
|---|---|---|
| `walk_ctx + 0x00` | `u32` | Walk flags: bit `1` (`0x02`) permits retry status `3` on `0xc0000017` |
| `walk_ctx + 0x04` | `u32` | Bits `6..8` (`(val >> 6) & 7`) = `target_level` |
| `walk_ctx + 0x09` | `u8` | Retry attempt counter (must be `< 2` to return `3`) |
| `walk_ctx + 0xb8` | `*mut u8` | Pointer to secondary context `ctx2` |
| `ctx2 + 0x70` | `u64` | Completed page-table step counter (incremented by `step_pages`) |
| `ctx2 + 0x80` | `u32` | Flags: `0x80` = call `0x4f8cd8` pre-check; `0x400` = forbid retry; `0x2000` = pass `0x2000` to `0x3652dc`; `0x4000` = alternate `0x3f8b70` mode |
| `ctx2 + 0x88` | `u64` | Optional deferred resource/handle released via `0x22e090`/`0x22fd40` and cleared to `0` |
| `ctx2 + 0x90` | `i32` | Stored fatal `NTSTATUS` when returning `5` |
| `ctx2 + 0xb0` | `*mut u8` | Optional tracking object `track`: `+0x00` = owner/handle (`u64`), `+0x20` = last `pte_ptr` (`u64`) |

### 4.5 Behavioral Contract (Step-by-Step)
1. **Local init:** Load `ctx2 = *(u64*)(walk_ctx + 0xb8)`. Zero `out_buf: [u64; 3]` (`ptr`, `field8`, `count`) and `pte_arr: [u64; 4]`.
2. **Alternate mode vs direct PTE inspect:**
   - If `(ctx2 + 0x80) & 0x4000 != 0`: call `0x3f8b70(pte_ptr, &pte_arr)`, replace `pte_ptr = pte_arr[level]`, set `saved_pte = 0`, and jump to step 3.
   - Else: read `saved_pte = *pte_ptr`. If `(saved_pte & 0x01) != 0` (Present/Valid):
     - If `(saved_pte & 0x80) != 0` (LargePage), return `0`.
     - Extract `pfn = (saved_pte >> 12) & 0xffffffffff` and call `0x45196c(pfn, level)`.
     - If `0x45196c` returns `0`: if bit `11` (`0x800`) is set OR `(saved_pte & 0x42) != 0`, check `level == target_level` — if unequal return `0`, if equal and `level > 1` call `0x4e7114(walk_ctx, pte_ptr, level)` then return `0`, else return `0`.
     - Otherwise (invalid PTE, or `0x45196c != 0`, or bit `11` clear and `(saved_pte & 0x42) == 0`), fall through to step 3.
3. **Pre-allocation gate:** If `(ctx2 + 0x80) & 0x80 != 0`, call `0x4f8cd8(walk_ctx, pte_ptr, level)`; if non-zero (`u32`), return `0`.
4. **Compute allocation count & call `0x3652dc`:**
   - Default `step_pages = 1`, `alloc_count = (level == 0) ? 3 : 2`.
   - If `level != 0` and `(ctx2 + 0x80) & 0x4000 != 0`, override `step_pages = (level + 1) as i64 as u64` and `alloc_count = 3`.
   - Set `alloc_flags = alloc_count | (((ctx2 + 0x80) & 0x2000 != 0) ? 0x2000 : 0)`.
   - Call `st = 0x3652dc(ctx2, pte_ptr, alloc_flags, &out_buf)`.
5. **Handle `0x3652dc` failure (`(st as i32) < 0`):**
   - If `st == 0xc0000017` AND `(*(u32*)walk_ctx & 0x02) != 0` AND `*(u8*)(walk_ctx + 0x09) < 2` AND `(i8)(*(u8*)(gs:[0x188] + 0xc3)) < 0x10` AND `(*(u32*)(ctx2 + 0x80) & 0x400) == 0`: return `3`.
   - Otherwise store `*(i32*)(ctx2 + 0x90) = st` and return `5`.
6. **Install allocated PFNs downward through `level..`:**
   - Set `slot_ptr = &pte_arr[level]`, `cur_ptr = out_buf[0]`, `rem = out_buf[2]`.
   - Loop:
     - If `cur_ptr != 0`: read `next_ptr = *(u64*)cur_ptr`, decrement `rem` by 1, store back to `out_buf[2]`. (On subsequent iterations, `cur_ptr` becomes `next_ptr`.)
     - If `(i8)(*(u8*)(nt_base + 0xfc6ac8)) >= 0`: increment `c = *(u32*)(nt_base + 0xe302b0).wrapping_add(1)` (non-atomic) and write it back; if `(c & *(u32*)(nt_base + 0xfc5054)) == 0`, compute `pfn_idx` via `pfn_database()` and call `0x4d8808(pfn_idx, 1)`.
     - Call `0x4519c8(walk_ctx, level, pte_ptr, cur_ptr)`.
     - If `track = *(u64*)(ctx2 + 0xb0)` is non-NULL AND `*(u64*)(track + 0x20) != 0` AND `level >= 1`: call `0x206d70(*(u64*)track, pte_ptr)`, call `0x2206c0(*(u64*)track, pte_base() + ((pte_ptr >> 9) & 0x7ffffffff8))`, store `*(u64*)(track + 0x20) = pte_ptr`.
     - If `rem == 0`, exit loop. Else decrement `level -= 1`, `slot_ptr -= 8`, load `pte_ptr = *slot_ptr`, set `cur_ptr = next_ptr`, and repeat.
7. **Post-loop completion:**
   - Add `step_pages` to `*(u64*)(ctx2 + 0x70)`.
   - If `(*(u32*)(ctx2 + 0x80) & 0x4000) != 0`, return `0`.
   - If `level <= target_level`: if `level == target_level && level > 1`, call `0x4e7114(walk_ctx, pte_ptr, level)`; return `0`.
   - Else (`level > target_level`): if `(saved_pte & 0x01) != 0` AND `*(u64*)(ctx2 + 0x88) != 0`, call `0x22e090(*(u64*)(ctx2 + 0x88))`, call `0x22fd40(...)`, and zero `*(u64*)(ctx2 + 0x88) = 0`. Return `2`.

### 4.6 Quirks & Open Flags
- **`needs-clean-room-review` (`0x22fd40`):** At `0x45193e`, `0x22fd40` is called immediately after `0x22e090` with no intervening load into `rcx`. Inspect `0x22fd40` before binding its Blood signature (confirm whether it takes 0 args or consumes `rax` from `0x22e090` — note `rcx` itself is volatile and undefined across `0x22e090`).
- **`QUIRK-MM-WALK-0001`:** `0xe302b0` is updated non-atomically (racy sampling counter by design).

---

## 5. Target 3 — `0x29e2b0` (PFN List Unlink & Partition Available-Page Accounting)

### 5.1 Metadata, Chunks, Relocations & Callers
- **Chained `.pdata` chunks (11 contiguous chunks, 2,880 B total, `.text`):**

| # | Chunk Range | Size (B) | Unwind | Flags | Prolog / Codes | Chain Parent | Handler |
|---:|---|---:|---|---:|---|---|---|
| 0 | `0x29e2b0..0x29e30f` | 95 | `0x676c8` | 3 | `33 / 7` | root | `0x5038d4` (`__GSHandlerCheck`) |
| 1 | `0x29e30f..0x29e327` | 24 | `0x676e4` | 4 | `8 / 2` | `0x29e2b0` | — |
| 2 | `0x29e327..0x29e75a` | 1,075 | `0x676f8` | 4 | `8 / 2` | `0x29e30f` | — |
| 3 | `0x29e75a..0x29e781` | 39 | `0x6770c` | 4 | `0 / 2` | `0x29e30f` | — |
| 4 | `0x29e781..0x29e782` | 1 | `0x67720` | 4 | `0 / 0` | `0x29e2b0` | — |
| 5 | `0x29e782..0x29eb0a` | 904 | `0x67730` | 4 | `0 / 4` | `0x29e2b0` | — |
| 6 | `0x29eb0a..0x29eb24` | 26 | `0x67748` | 4 | `0 / 2` | `0x29e2b0` | — |
| 7 | `0x29eb24..0x29eb48` | 36 | `0x6775c` | 4 | `0 / 4` | `0x29e2b0` | — |
| 8 | `0x29eb48..0x29eb8a` | 66 | `0x67774` | 4 | `0 / 2` | `0x29e2b0` | — |
| 9 | `0x29eb8a..0x29eba4` | 26 | `0x67788` | 4 | `0 / 0` | `0x29e2b0` | — |
| 10 | `0x29eba4..0x29edf0` | 588 | `0x67798` | 4 | `0 / 4` | `0x29e2b0` | — |

- **Base `.reloc` overlaps:** None (0).
- **DVRT entries (3 total, 21 B):**
  - `0x29e339` (5 B, `sym=7`, `orig=0x6c3a40`, `bdd=0xa50`) — `memset` call zeroing the `0x68`-byte local lock context.
  - `0x29e399` (8 B, `movabs`) -> `0xffffde0000000000` (`MmPfnDatabase`, zero-bias -> `pfn_database()`).
  - `0x29eb50` (8 B, `movabs`) -> `0xffffde0000000000` (`MmPfnDatabase`, zero-bias -> `pfn_database()`).
  - `MmPteBase` is **not** referenced.
- **Native frame layout:** `5` pushes (`rbx`, `rsi`, `rdi`, `r12`, `r14`) + `sub rsp, 0xd0` + ret = `0x100 B`. Spills `r13`/`r15` into caller shadow slots `[entry_rsp+0x10]` / `[entry_rsp+0x18]`.
- **`[entry_rsp+0x00]` capture:** **YES**, at `0x29eca2` (`[rsp + 0xf8]`), passed as `rdx` (caller return address) to `0x2b3488` **only** on the spinlock contention-trace path (`(*(u8*)0xfc6b46 & 1) != 0 && *(u32*)0xf0d498 == 0`). Under `.bthnk`, `[entry_rsp]` reflects the thunk return address (cosmetic trace attribution only).
- **Direct `E8` callers (43):** e.g., `0x250aa4`, `0x29a63d`, `0x29d84d`, `0x2b9900`, `0x2dc8c0`, ... Sampled callers inspect `testb $0x3, %al` on the return value.

### 5.2 Signature & Return Width
`fn(pfn: *mut u8, flags: u32) -> u32` (`argc = 2`, not `> 4`).
- `rcx`: `MMPFN*` (stride `0x30`, base `pfn_database()`).
- `edx`: `flags` (`u32`): bit `0` (`0x01`) = caller owns list lock & alternate accounting mode; bit `1` (`0x02`) = alternate lock/zero-flag mode; bit `2` (`0x04`) = skip partition-invalidity bugcheck `0x1a(0x8889)`.
- Return (`eax`, `u32` bitmask, callers inspect bits `0..1`):
  - `0x0`: normal unlink / early return (`loc == 5`, `refcnt != 0 && links == 0`, or bit-53 standby entry).
  - Bit `0` (`0x01`): node/color index `< *(u8*)(partition + 0x3ee4)` on `list_name == 2` path (when internal bit `0x08` is clear).
  - Bit `1` (`0x02`): partition available pages crossed into low-memory threshold (`avail < 0x9f` plus thread/partition flag predicate).

### 5.3 Globals, GS Accesses & Callees

| Kind | RVA / Access | Width | Role |
|---|---|---|---|
| Global (`.data`) | `0xe0a740` | `u64` | `/GS` security cookie (validated by `0x6a9380`) |
| Global (`.data`) | `0xe300c8` | `*const *mut u8` | Array of `MI_PARTITION*` indexed by `(pfn[+0x28] >> 43) & 0x3ff` |
| Global (`.data`) | `0xe3018c` | `u32` | Bitmap-tracking enable flag (equals `1` to set freed bit in `0xe301e8`) |
| Global (`.data`) | `0xe301e8` | `*mut u32` | PFN bitmap base pointer (1 bit per `pfn_idx`) |
| Global (`.data`) | `0xe35c40` | `u64` | Start PFN index of a `0x800`-PFN excluded/special range (`[base, base + 0x800)`) |
| Global (`.data`) | `0xe3cc26` | `u8` | Per-2MB-region override table enable flag |
| Global (`.data`) | `0xe3d280` | `*const u8` | 2-byte-stride table indexed by `pfn_idx >> 9`; non-zero byte sets `priority_or_color = entry - 1` |
| Global (`.data`) | `0xe3d588` | `u64` | Saved diagnostic value passed as bugcheck `0x4e` arg 3 |
| Global (`.data`) | `0xf0d498` | `u32` | Spinlock trace suppression flag (must be `0` to call `0x2b3488`) |
| Global (`ALMOSTRO`) | `0xfc6b46` | `u8` | Bit `0` (`0x01`) enables spinlock trace release path `0x2b3488` |
| GS-relative | `gs:[0x188]` -> `KTHREAD + 0x5a4` | `u32` | Thread flags tested for low-memory bit `0x02` and `(val & 0x0c) == 0x08` |

| Callee RVA | `nb_fast`? | Args Passed | Return Tested in `0x29e2b0` | Return Width & Semantics |
|---|---|---|---|---|
| `0x23e7c0` | No | `(pfn)` | `mov r12d, eax`; `cmp r12d, eax` | **`u32`** — node/color index (used for sublist offset `0xcc0 + 0x58 * idx` and neighbor validation) |
| `0x319358` | No | `(pfn, color_override: u32, 0)` | Dereferenced (`r15`) | **`u64` pointer** — alternate sublist pointer |
| `0x3193e4` | No | `(pfn)` | Dereferenced (`+0x58`, `+0x38`) | **`u64` pointer** — metadata object owning atomic counter `+0x58` and parent `+0x38` |
| `0x324a30` | No | `(pfn, partition, flag: u32)` | Dereferenced (`r15`) | **`u64` pointer** — sublist pointer for `list_name == 3` non-bit-10 path |
| `0x2558a0` | No | `(pfn_idx, -1i64, color_or_9: u32, lock_flag: u32)` | Ignored (void) | Void — decrement page accounting |
| `0x257150` | No | `(pfn, saved_color: u32)` | Ignored (void) | Void — `list_name == 2` unlink hook |
| `0x258840` | No | `(pfn)` | Ignored (void) | Void — alternate large/flagged unlink helper (sets `flink = blink = 0x3fffffffff`) |
| `0x25b050` | No | `(partition, pfn_idx, 3, 2, 0)` | Ignored (void) | Void — 5-arg post-unlink partition notification |
| `0x25b3e0` (`KeSetEvent`) | No | `(partition + 0x420, 0, 0)` | Ignored (void) | Void — signal low-available-pages event |
| `0x293170` | No | `(sublist, pfn, color: u32, 1, &lock_ctx)` | Ignored (void) | Void — 5-arg lock-acquire populating `0x68`-byte `lock_ctx` |
| `0x29ee98` | No | `(pfn)` | Ignored (void) | Void — isolated-range post-unlink hook |
| `0x2b3488` | No | `(sublist + 0x20, caller_rip)` | Ignored (void) | Void — traced spinlock release (`ExReleaseSpinLockExclusiveFromDpcLevel` variant) |
| `0x3023f0` (`ExReleaseSpinLockExclusiveFromDpcLevel`) | No | `(sublist + 0x20)` | Ignored (void) | Void — release sublist spinlock (when `(state & 0x100) == 0` or `lock_ctx[0] == 0`) |
| `0x375c34` | No | `(partition)` | Ignored (void) | Void — available-pages threshold `<= 0x420` callback |
| `0x375cf0` | No | `(partition, 1)` | Ignored (void) | Void — available-pages crossed below `0xa0` callback |
| `0x3761f4` | No | `(partition)` | Ignored (void) | Void — exact watermark hit (`+0x4100` or `+0x4108`) |
| `0x4ded1c` | No | `(pfn, arg: u32)` | Ignored (void) | Void — special unlink (`loc == 5` with `0`, or bit-53 standby with `0` or `0x80`) |
| `0x4fd130` (`KeBugCheckEx`) | No | `(code, p1, p2, p3, p4)` | Noreturn | Bugchecks documented in §5.5 |
| `0x6a9380` | No | `(cookie_xor_rsp)` | Ignored (void) | `__security_check_cookie` (may omit in pure Blood if no stack buffer cookie used) |
| `0x6c3a40` (DVRT `sym=7`) | No | `(&lock_ctx, 0, 0x68)` | Ignored (void) | `memset` zeroing `lock_ctx` |

### 5.4 Internal State Flags & Behavioral Contract
Internal `state: u32` flags (carried in `ebx`):
- `0x01`: available-page decrement (`partition + 0x4900`) and node-count (`+0x1c40`/`+0x3fc0`) path enabled.
- `0x02`: PFN index lies inside `[0xe35c40, 0xe35c40 + 0x800)`.
- `0x04`: flagged `list_name == 2` entry (`color == 9` and byte `pfn+0x23 & 0x08 != 0`) -> delegates unlink to `0x258840`.
- `0x08`: alternate sublist path (`0x319358` / `0x3193e4`) taken; skips `0x2558a0`, `0x293170`, and spinlock release.
- `0x10`: execute `lock dec *(u64*)sublist` (Total count).
- `0x20`: input `flags & 0x01` was set (`state` initialized to `0xa0`).
- `0x40`: input `flags & 0x02` was set (`state` initialized to `0xc0`).
- `0x80`: caller owns lock / suppresses `0x293170` acquire and epilog unlock.
- `0x100`: `0x293170` was called, so epilog must unlock recorded PFNs and `sublist + 0x20`.

Steps:
1. **Partition validity check:** If `(flags & 0x04) == 0`, load `part = *(u64*)(*(u64*)(nt_base + 0xe300c8) + 8 * ((*(u64*)(pfn + 0x28) >> 43) & 0x3ff))`. If `(i8)(*(u32*)(part + 0x04) as u8) < 0`, bugcheck `0x1a(0x8889, pfn, 0, 0)`.
2. **Reference count check:** Initialize `ret_mask = 0`. If `*(u16*)(pfn + 0x20) != 0`:
   - If `(*(u64*)(pfn + 0x18) & 0x3fffffffffffffff) != 0`, bugcheck `0x4e(0x2, pfn_idx, *(u64*)(nt_base + 0xe3d588), *(u16*)(pfn + 0x20) as u64)`.
   - Otherwise return `0`.
3. **Init `lock_ctx` and sublist:** Zero `lock_ctx` (104 bytes). Reload `part`. Read `loc = *(u8*)(pfn + 0x22) & 7`, `sublist = *(u64*)(part + 0x1be0 + 8 * loc)`, `list_name = *(u32*)(sublist + 0x0c)`. Set `override = 9`.
4. **Initial `state` & `loc == 5` check:** `state = (flags & 1 != 0) ? 0xa0 : (flags & 2 != 0) ? 0xc0 : 0`. If `loc == 5`, call `0x4ded1c(pfn, 0)` and return `0`.
5. **Compute `pfn_idx` & `override`:** Compute `pfn_idx` via `pfn_database()`, set `state |= 0x10`. If `pfn_idx >= *(u64*)0xe35c40 && pfn_idx < *(u64*)0xe35c40 + 0x800`, set `state |= 0x02`; else if `*(u8*)0xe3cc26 != 0`, read `e = *(u8*)(*(u64*)0xe3d280 + 2 * (pfn_idx >> 9))` and if `e != 0` set `override = e - 1`. Save `saved_override = override`.
6. **Dispatch on `list_name`:**
   - **`list_name == 2`:**
     - If bit `53` (`0x20000000000000`) of `*(u64*)(pfn + 0x28)` is set: if `(*(u8*)(pfn + 0x23) & 0x10) != 0`, call `0x4ded1c(pfn, (state < 0x80) ? 0 : 0x80)`; zero `*(u64*)pfn`, mask `*(u64*)(pfn + 0x18) &= 0xffffff0000000000`, zero `*(u32*)(pfn + 0x24)`, and return `0`.
     - Else call `node = 0x23e7c0(pfn)` (`u32`), set `state |= 0x01`, set `sublist = part + 0xcc0 + 0x58 * node`.
     - If `(state & 0x02) != 0`: `state &= ~0x12`.
     - Else if `override == 9 && (*(u8*)(pfn + 0x23) & 0x08) != 0`: `state |= 0x04`.
     - Else if `override < 9`: if `(*(u8*)(pfn + 0x23) & 0x08) != 0`, call `sublist = 0x319358(pfn, override, 0)`, `state = (state | 0x08) & ~0x01`; else `state &= ~0x11`.
     - If `(state & 0x01) != 0`: `lock dec` `*(u64*)(part + 0x1c40)` if `(i64)*(u64*)(pfn + 0x28) < 0`, else `*(u64*)(part + 0x3fc0)`.
     - If `(state & 0x80) == 0`: `state |= 0x100`, call `0x293170(sublist, pfn, override, 1, &lock_ctx)`.
     - If `(state & 0x08) == 0`: call `0x2558a0(pfn_idx, -1i64, override, ((state & 0x40) != 0 || lock_ctx[0] != 0) ? 1 : 0)`.
     - If `(state & 0x04) != 0`: call `0x258840(pfn)`, set `flink = blink = 0x3fffffffff`, skip link checks.
     - Else read 40-bit `flink = *(u64*)pfn & 0xffffffffff` and `blink = *(u64*)(pfn + 0x18) & 0xffffffffff`. Validate each (when `!= 0x3fffffffff` and outside `[0xe35c40, +0x800)`): call `c = 0x23e7c0(pfn_of(link))`; if `c != node`, bugcheck `0x1a(0x8886 for flink / 0x8887 for blink, pfn, link_pfn, ((node as u64) << 8) | c as u64)`.
     - If `node < *(u8*)(part + 0x3ee4) as u32` and `(state & 0x08) == 0`, set `ret_mask = 1`.
   - **`list_name == 3`:**
     - `lock dec *(u64*)sublist`. Set `override = 0x80`. `lock dec` `*(u64*)(part + 0x1c40)` if sign bit of `pfn + 0x28` is 1 else `*(u64*)(part + 0x3fc0)`.
     - If `(*(u32*)(pfn + 0x10) & 0x400) != 0`: `sublist = part + 0x58 * (0x40 + (*(u8*)(pfn + 0x24) & 0x0f))`; if `state < 0x80`, call `0x293170(sublist, pfn, saved_override, 1, &lock_ctx)` and `state |= 0x100`; clear low 4 bits of `*(u8*)(pfn + 0x24)`.
     - Else: call `sublist = 0x324a30(pfn, part, (state < 0x80) ? 2 : 0)`; if `state < 0x80`, call `0x293170(sublist, pfn, saved_override, 1, &lock_ctx)` and `state |= 0x100`; `lock dec *(u64*)(part + 0x4ca0)`.
     - Read 40-bit `flink`, `blink`.
   - **Other `list_name`:**
     - `lock dec` `*(u64*)(part + 0x1c40)` if sign bit of `pfn + 0x28` is 1 else `*(u64*)(part + 0x3fc0)`.
     - Set `override = 0x80`. If `state < 0x80`, call `0x293170(sublist, pfn, saved_override, 1, &lock_ctx)` and `state |= 0x100`.
     - Read 40-bit `flink`, `blink`.
7. **Doubly-linked unlink & post-unlink updates:**
   - If `flink != 0x3fffffffff`: `lock cmpxchg` loop updating low 40 bits of `*(u64*)(pfn_of(flink) + 0x18)` to `blink` (preserving upper 24 bits). Else if `(state & 0x04) == 0`, write `*(u64*)(sublist + 0x18) = blink`.
   - If `blink != 0x3fffffffff`: non-atomic update of low 40 bits of `*(u64*)pfn_of(blink)` to `flink` (preserving upper 24 bits). Else if `(state & 0x04) == 0`, write `*(u64*)(sublist + 0x10) = flink`.
   - If `(state & 0x10) != 0`: `lock dec *(u64*)sublist`.
   - If `list_name == 2` and `(state & 0x0a) == 0`: call `0x257150(pfn, override)`; if `(state & 0x04) != 0`, clear `pfn + 0x23` bit `0x08`.
   - If `(state & 0x08) != 0`: call `meta = 0x3193e4(pfn)`, `lock dec *(u32*)(meta + 0x58)`, `parent = *(u64*)(meta + 0x38)`; if `*(u32*)(parent + 0x80) == 8`, `obj = *(u64*)(parent + 0x18)` and `lock dec *(u64*)(obj + 0x4780)`; clear `pfn + 0x23` bit `0x08`.
   - Write `*(u64*)pfn = 0`.
   - If `(state & 0x02) != 0`: `lock cmpxchg` loop clearing low 40 bits of `*(u64*)(pfn + 0x18)`, then call `0x29ee98(pfn)`.
   - Else: non-atomic clear of low 40 bits of `*(u64*)(pfn + 0x18)`. If bit 53 of `pfn + 0x28` is clear and `*(u32*)(nt_base + 0xe3018c) == 1`, atomically set bit `(pfn_idx & 0x1f)` in `*(u64*)(nt_base + 0xe301e8) + 4 * (pfn_idx >> 5)` via `lock or` (the compiler also emits a cold multi-dword run loop at `0x29ecc1..0x29ed6e`, unreachable for bit length 1 and `bit_pos <= 31`).
   - Write `*(u32*)(pfn + 0x24) = 0`.
8. **Unlock:** If `(state & 0x80) == 0`:
   - If `(state & 0x100) != 0` and `lock_ctx[0x00] != 0`: for each pair `(ptr_off, flag_off)` in `[(0x10, 0x18), (0x28, 0x30), (0x40, 0x48), (0x58, 0x60)]` inside `lock_ctx` where `lock_ctx[flag_off] != 0`, execute `lock and *(u64*)(ptr + 0x18), 0x7fffffffffffffff` (release PFN lock bit 63). Then release `sublist + 0x20` **shared**: if `(*(u8*)0xfc6b46 & 0x01) != 0 && *(u32*)0xf0d498 == 0`, call `0x2b3488(sublist + 0x20, caller_rip)`; else execute inlined `lock and *(u32*)(sublist + 0x20), 0xbfffffff; lock dec *(u32*)(sublist + 0x20)`.
   - Else release `sublist + 0x20` **exclusive** via `0x3023f0(sublist + 0x20)`.
9. **Partition notifications & available-pages decrement:**
   - If `saved_override == 9 && (state & 0x02) == 0 && (pfn[+0x28] & 0x20000000000000) == 0`, call `0x25b050(part, pfn_idx, 3, 2, 0)`.
   - If `(state & 0x01) != 0`:
     - `prev = atomic_fetch_sub_i64(part + 0x4900, 1)`; `avail = prev.wrapping_sub(1)`.
     - If `avail == *(u64*)(part + 0x4100)` OR `avail == *(u64*)(part + 0x4108)`, call `0x3761f4(part)`.
     - If `(avail as u64) <= 0x420`: if `*(u64*)(part + 0x44c0) == 0` OR `*(u8*)(*(u64*)(part + 0x44c0) + 0x34) == 0`, call `0x375c34(part)`. If `(avail as u64) < 0xa0 && (prev as u64) >= 0xa0`, call `0x375cf0(part, 1)`, and if `*(u32*)(part + 0x4b4) != 0xffffffff`, call `KeSetEvent(part + 0x420, 0, 0)`.
     - If `(avail as u64) < 0x9f`: read `tflags = *(u32*)(gs:[0x188] + 0x5a4)`. If `(tflags & 0x0c) != 0x08`: read `pflags = *(u32*)(part + 0x04)`.
       - If `(avail as u64) < 0x20 && (pflags & 0x04) != 0`: set `ret_mask |= 2`.
       - Else if `(tflags & 0x02) != 0 && (avail as u64) >= 0x21`: leave `ret_mask` unchanged.
       - Else if `(pflags & 0x10) == 0`: set `ret_mask |= 2`.
10. **Return `ret_mask` (`u32`).**

### 5.5 Bugcheck Codes

| Code | P1 | P2 | P3 | P4 | Condition |
|---|---|---|---|---|---|
| `0x1a` (`MEMORY_MANAGEMENT`) | `0x8889` | `pfn` | `0` | `0` | `(flags & 4) == 0` and `(i8)(*(u32*)(part + 0x04) as u8) < 0` |
| `0x4e` (`PFN_LIST_CORRUPT`) | `0x02` | `pfn_idx` | `*(u64*)0xe3d588` | `*(u16*)(pfn + 0x20)` | `refcnt != 0` and `(pfn[+0x18] & 0x3fffffffffffffff) != 0` |
| `0x1a` (`MEMORY_MANAGEMENT`) | `0x8886` | `pfn` | `flink_pfn` | `(node << 8) \| flink_node` | `list_name == 2` flink node mismatch |
| `0x1a` (`MEMORY_MANAGEMENT`) | `0x8887` | `pfn` | `blink_pfn` | `(node << 8) \| blink_node` | `list_name == 2` blink node mismatch |

### 5.6 Quirks
- **`QUIRK-MM-PFN-0001`:** `avail` checks (`<= 0x420`, `< 0xa0`, `< 0x9f`, `< 0x20`, `< 0x21`) are **unsigned** comparisons — if `part + 0x4900` ever wrapped below 0, all low-threshold branches are bypassed.
- **`QUIRK-MM-PFN-0002`:** Note the branch subtlety at `avail < 0x9f`: when `(tflags & 0x02) != 0 && avail == 0x20`, `avail < 0x21` is true, so it falls into the `(pflags & 0x10) == 0` test (not skipped!).

---

## 6. Target 4 — `0x2903e0` (Recursive Page-Table Walker — **DEFER / SPLIT**)

### 6.1 Metadata, Chunks, Relocations & Callers
- **Chained `.pdata` chunks (1 total, 8,504 B):** `0x2903e0..0x292518` (`.text`, unwind `0x669ec`, `flags=0`, prolog `29 B`, 12 unwind codes, no handler).
- **Base `.reloc` overlaps:** None (0).
- **DVRT entries (57 total, 441 B):**
  - **5× `sym=7` (`0x6b77f0`, `_guard_dispatch_icall`, `bdd=0xa18`):** `0x291fbb` (call at `0x291fba`, return `u32`), `0x292485` (call at `0x292484`), `0x29248f` (call at `0x29248e`, return `u32`), `0x29249b` (call at `0x29249a`), `0x2924c2` (call at `0x2924c1`).
  - **18× `0xfffff68000000000`** (`PTE_BASE` -> `pte_base()`).
  - **14× `0xfffff6fb7dbed000`** (`PXE_BASE` -> derived from `pte_base()` per §2).
  - **8× `0xfffff6fb7dbedf68`** (`PXE_SELFMAP` -> derived from `pte_base()` per §2).
  - **8× `0xfffff6fb7dbedfff`** (`PXE_TOP` -> derived from `pte_base()` per §2).
  - **4× `0xfffff6ffffffffff`** (`PTE_TOP` -> derived from `pte_base()` per §2).
- **Native frame layout:** `8` pushes (`rbx`, `rbp`, `rsi`, `rdi`, `r12..r15`) + `sub rsp, 0x88` + ret = `0xd0 B`.
- **`[entry_rsp+0x00]` capture:** **YES**, read at 3 spinlock-trace release sites (`0x291d38` -> `0x2211f0`, `0x29240e` -> `0x333e14`, `0x29246f` -> `0x2b3488`).
- **Direct `E8` callers (2):** external caller `0x33588e` (passes `level = 3`), and self-recursion `0x2919d1` (passes `level - 1` and derived child PTE pointer).

### 6.2 Signature, Observed Interface & Callee Width Summary
`fn(walk_ctx: *mut u8, first_pte: *mut u64, level: i32) -> u32` (`argc = 3`, not `> 4`).
- `walk_ctx` (`+0x20` = `EPROCESS*`, `+0x48`/`+0x50` = optional lock/tracking pointers, `+0x60 + 8*level` = start PTE array, `+0x80 + 8*level` = end PTE array, `+0xa0` = progress counter, `+0xa8` = saved context, `+0xb0` = callback function pointer, `+0xb8` = callback context).
- Devirtualized callback comparisons inside `0x2903e0`: `0x3fa340` (-> `0x48e830`/`0x4af9e0`), `0x3fa230` (-> `0x49fa30`), `0x474030`, `0x3e0510`, `0x2a6470`, `0x360830`; falls back to `_guard_dispatch_icall` (`0x6b77f0`) otherwise.
- Return (`eax`, `u32` action/status code `0..5`): at epilog `0x291541..0x2915f3`, clears bit `0x20` of `*(u32*)(walk_ctx + 0x04)`, overrides return to `5` under fatal state, and returns `esi`.
- Bugcheck site (`0x292352`): `KeBugCheckEx(0x10, ptr, 0x100, 0, 0)` (`SPIN_LOCK_NOT_OWNED`).
- Special instructions: `cli`, `sti`, `gs:`, `lfence`.
- **Callee `nb_fast` status (3 of 43):** `0x22b530`, `0x22b560`, `0x293910`.
- **Notable tested callee return widths (verified sites):**
  - **`0x22b560`**: `test al, al` (at `0x2921dc`, `0x2924ae`) — **`u8` / `BOOLEAN`**!
  - `0x28fda8` / `0x28ff70` / `0x2f26b0` / `0x292520` / `0x2f3030`: `test eax, eax` or `cmp eax, 4` — **`u32` / `i32`**.
  - `0x2329a0` / `0x2adf44`: `test rax, rax` — **`u64` pointer**.
  - `0x6b77f0` (`0x291fba`, `0x29248e`): `u32` (`mov esi, eax` / `mov ecx, eax`).
  - `0x2903e0` self-call (`0x2919d1`): `u32` (`mov esi, eax`).

### 6.3 Globals Referenced (19 RIP-relative)
- Code-pointer comparisons / fast-path targets (9): `0x2a6470`, `0x360830`, `0x3e0510`, `0x3fa230`, `0x3fa340`, `0x474030`, `0x48e830`, `0x49fa30`, `0x4af9e0`.
- Data / `ALMOSTRO` (10): `0xe2cb80`, `0xe2dd0c`, `0xe38880`, `0xf0d498`, `0xfc5000`, `0xfc52ac`, `0xfc6ac8`, `0xfc6af8`, `0xfc6b44`, `0xfc6b46`.

### 6.4 Deferral / Clean-Room Flag
**`needs-clean-room-review` — DEFER / SPLIT.** At 8,504 B, 57 DVRT entries (including 5 CFG indirect sites), 43 callees, `cli`/`sti`/`lfence`, and recursive self-calls across 4 page-table levels, `0x2903e0` is too large to safely transcribe into a single unsplit Blood routine in this pass. Implementing Targets 1–3 (`0x353f14`, `0x451610`, `0x29e2b0`) recovers `1,112 B` of stack frame bloat across non-recursive hot paths immediately; if `0x2903e0` still dominates `0x7f(8)` stacks afterward, split it into a dedicated spec (`NT-MM-WALK-FAST-0005.md`) decomposing per-level loop, lock/unlock, devirtualized callbacks, and large-page handling, and confirm exact return usage of `sym=7` site `0x2924c1`.
