# NT-MM-FRAME-FAST-0007 — Clean-Room Behavioral Specifications (`0x253df0`, `0x2a09c8`, `0x205c9c`, `0x24c200`, `0x252d10`)

| Field | Value |
|---|---|
| Spec ID | `NT-MM-FRAME-FAST-0007` |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct machine-code + PE `.pdata` / DVRT audit; behavioral contract only — no copied pseudocode or assembly) |
| Dynamic address helpers | `pte_base_b38() = *(u64*)(nt_base + 0xfc54c8)` (`batch38.blood`), `pfn_database_b40() = *(u64*)(nt_base + 0x2008a1)` (`batch40.blood`) |
| DVRT source | `LoadConfig + 0xE0` -> section 36 (`.reloc`), offset `0x66dc`, version `1`, size `0xfe60` |
| Existing Blood callees found | `0x22b530`/`0x22b560`/`0x4f5088`/`0x4f50ec` (`batch20`), `0x2995c0` (`batch22`), `0x293910` (`batch27`), `0x254da0` (`batch38`), `0x24ef9c` (`batch41`), `0x29d980`/`0x2538f0` (`batch44`) |

> [!NOTE]
> **Zero** candidates in this batch have SEH handlers or base `.reloc` overlaps (`0x5038d4` on `0x2a09c8` and `0x24c200` is standard `__GSHandlerCheck`). **None** takes more than 4 arguments (`_NB_FAST_ARGC_GT4` is **not** required). Only **`0x252d10`** captures `[entry_rsp + 0x00]`.

---

## 1. Summary Matrix & Implementation Plan

| Order | RVA | Role | Chunks / Total B | Blood / Native Frame | `argc` | `RETADDR` | Return | DVRT | Callers | `nb_fast` Fit |
|---:|---|---|---:|---|---:|---|---|---|---:|---|
| 1 | `0x2a09c8` | Lock, validate & dequeue PFN from node list | 2 (cold `0x6d72c6`) / 1,152 B | 472 B / 264 B (+208 B) | 1 | No | `u64` (`MMPFN*` / `0` / `2`) | 1 `pfn_database_b40()` + 1 `sym=7` (`0x6c3a40` memset) | 3 (incl. `batch45` `0x2a16f8`) | **Yes — #1 cleanly** (eliminates `.bthnk` from `0x2a16f8`) |
| 2 | `0x253df0` | Kernel-stack / pool VA+PFN allocator (per-CPU + SLIST + fresh) | **8** / 2,535 B | 456 B / 232 B (+224 B) | 1 | No | `i32` (`NTSTATUS`) | **7** (`3× pfn_database_b40()`, `3× pte_base_b38()`, **`1× pte_base_b38() + 8`**) | 10 (incl. `batch45` `0x2bb100`) | **Yes — #2 high leverage** (eliminates `.bthnk` from `0x2bb100`) |
| 3 | `0x205c9c` | Charge, allocate & map backing PFNs into contiguous PTEs | 2 (cold `0x6d3966`) / 1,732 B | 408 B / 200 B (+208 B) | 1 | No | `u32` (`1` ok / `0` fail) | 6 (`3× pfn_database_b40()`, `3× pte_base_b38()`) | 2 (incl. `0x253df0`) | **Yes — #3 pair with `0x253df0`** (reuses 5 existing Blood fns) |
| 4 | `0x24c200` | Multi-node color-hint batch PFN allocator loop | 1 / 1,936 B | 376 B / 168 B (+208 B) | 1 | No | `void` | 1 (`pfn_database_b40()`) | 8 | **Yes — #4 clean** (reuses `batch38` + `batch41`) |
| 5 | `0x252d10` | Unlink/consume PFN & update partition/bitmap/watermarks | 1 / **3,023 B** | 408 B / 216 B (+192 B) | 3 | **Yes** (`[rsp+0xd8]` -> `0x333e14`) | `u32` (flag) | **5** (`2× pfn_database_b40()`, **`2× +0x18`**, **`1× +0x28`**) | 12 (incl. `0x2a09c8`) | **Defer / split** — 3 KB, 18 callees, non-zero DVRT biases `+0x18`/`+0x28`, trace `[entry_rsp+0]` |

Candidates 1–4 recover **`+848 B`** of frame bloat (`+208 + 224 + 208 + 208`) and eliminate `.bthnk` crossings directly out of `batch45` (`0x2bb100 -> 0x253df0 -> 0x205c9c`, `0x2a16f8 -> 0x2a09c8`).

---

## 2. Target 1 — `0x2a09c8` (Lock, Validate & Dequeue PFN from Node List)

### 2.1 Metadata, DVRT & Signature
- **Chunks (2 non-contiguous, 1,152 B, `.text`):** `0x2a09c8..0x2a0e04` (1,084 B, root, `u=0x67860`, `flags=3`, handler `0x5038d4` `__GSHandlerCheck`), cold `0x6d72c6..0x6d730a` (68 B, `flags=4`, chain `0x2a09c8`).
- **DVRT:** `0x2a0a82` (`8 B`, `0xffffde0000000000` -> `pfn_database_b40()`), plus `sym=7` call `0x6c3a40` (inlineable 0x90-byte zeroing of stack `trace_buf`).
- **Signature:** `fn(ctx: *mut u8) -> u64` (`argc = 1`). Returns `MMPFN*`, `0` (empty/contended/retry abort), or sentinel **`2`** (`0x252d10` returned `0` — callers `0x29f5d4` / `0x2a16f8` test `>= 2` / `== 2`!).
- **`ctx` fields read:** `+0x00 partition`, `+0x10 bmap_ptr` (`*(u32*)bmap_ptr = list_type`), `+0x1c desc: u32`, `+0x20 flags: u32`.

### 2.2 Globals & Callees
- **Globals:** `0xe0a740` (`/GS` cookie), `0xe2dd20` (`u64` PFN-index ceiling for bit-54 check), `0xe300c8` (`MI_PARTITION**` table), `0xfc52ac` (`u32` spin-wait mask), `0xfc6af8` (`u32`: bit `6` `0x40` = hypervisor long-spin gate, bit `21` `0x200000` = `0x44705c` hook), `0xfc6d60` (`u32` IRQL trace gate).
- **Callees:** `0x375dc0(part, desc, list_type, pri) -> u64`, `0x252d10(pfn_idx, list, flags | 0x100) -> u32`, `0x2364b0(pfn, old_irql)` (void unlock), `0x301a90` (`ExAcquireSpinLockExclusiveAtDpcLevel`), `0x325730` (`ExTryAcquireSpinLockExclusiveAtDpcLevel -> u32`), `0x3023f0` (`ExReleaseSpinLockExclusiveFromDpcLevel`), `0x2a1ef0(desc) -> u32`, `0x23a6b4(pfn) -> u32`, `0x44705c(&buf, pfn_idx, 3)`, `0x3752f8(part, list_type, desc, &buf)`, `0x44717c(&buf)`, plus `batch20`: `0x22b560() -> u8`, `0x22b530(spins)`, `0x4f50ec(old, new)`, `0x4f5088(old, new)`.

### 2.3 Behavioral Contract
1. Zero 144-byte local `trace_buf`. Load `part = ctx[+0x00]`, `list_type = *(u32*)ctx[+0x10]`, `desc = ctx[+0x1c]`, `flags = ctx[+0x20]`, `pri = (desc >> 18) & 3`.
2. Call `list_base = 0x375dc0(part, desc, list_type, pri)`. Set `list = list_base + 0x58 * (desc & 0xff)`.
3. **Retry loop** (`0x2a0a5c`):
   - Read `pfn_idx = *(u64*)(list + 0x10)`. If `pfn_idx == 0x3fffffffff`, return `0`.
   - `pfn = pfn_database_b40() + pfn_idx * 0x30`.
   - **IRQL / PFN lock bit 63 (`pfn + 0x18`):**
     - If `(flags & 2) != 0`: single `lock bts 63`; if already set, return `0`. Set `old_irql = 0x11` (sentinel: do not lower IRQL).
     - Else if `(flags & 1) != 0`: set `old_irql = 0x11`; acquire bit 63 (spin with `0xfc52ac` / `0x22b560` / `0x22b530` / `pause` if `(flags & 0x440) != 0`, else single try -> return `0`).
     - Else: save `old_irql = cr8 as u8`, raise `cr8 = 2` (call `0x4f50ec(old_irql, 2)` if `0xfc6d60 != 0`). Check `pfn_idx <= *(u64*)0xe2dd20 && (*(u64*)(pfn + 0x28) & (1 << 54)) != 0`; if **false**, lower `cr8 = old_irql` (call `0x4f5088` if `0xfc6d60 != 0`) and **continue** retry loop. Otherwise acquire bit 63 (spin if `flags & 0x440`, else single try -> lower IRQL and return `0`).
   - **Validate ownership:** Check `(*(u8*)(pfn + 0x22) & 7) == list_type` AND `*(u64*)(*(u64*)0xe300c8 + 8 * ((pfn[+0x28] >> 43) & 0x3ff)) == *(u64*)(part + 0x3a88)`. On mismatch: if `(flags & 2) != 0`, `lock and pfn[+0x18], 0x7fffffffffffffff`; else call `0x2364b0(pfn, old_irql)`; **continue** retry loop.
   - **Acquire `list + 0x20` spinlock:** Let `need_wait = ((flags >> 4) | flags) & 0x40 != 0`. If `need_wait`, call `ExAcquireSpinLockExclusiveAtDpcLevel(list + 0x20)`; else call `ExTryAcquireSpinLockExclusiveAtDpcLevel(list + 0x20)` (if `0`, release PFN lock via `lock and` when `flags & 2` or `0x2364b0`, return `0`).
   - **Re-check list head:** If `*(u64*)(list + 0x10) != pfn_idx`, release `list + 0x20`, release PFN lock (`lock and` or `0x2364b0`), **continue** retry loop.
   - **Consume PFN:** Call `ok = 0x252d10(pfn_idx, list, flags | 0x100)`. If `ok == 0`: release `list + 0x20`, release PFN lock (`lock and` if `(flags & 2) != 0`, else `0x2364b0`), return **`2`**.
   - **Release PFN lock:** `lock and *(u64*)(pfn + 0x18), 0x7fffffffffffffff`.
   - **Optional trace (`(flags & 2) == 0 && 0x2a1ef0(desc) != 0 && *(u64*)(list + 0x10) != 0x3fffffffff`):** zero 16 B `trace_buf`, set `*(u32*)trace_buf = 0x81`; if `(*(u32*)0xfc6af8 & 0x200000) != 0 && 0x23a6b4(pfn) != 0`, call `0x44705c(&trace_buf, pfn_idx, 3)`; call `0x3752f8(part, list_type, desc, &trace_buf)`; if `*(u32*)(trace_buf + 4) != 0`, call `0x44717c(&trace_buf)`.
   - Release `list + 0x20`. Lower `cr8 = old_irql` if `old_irql != 0x11` (with `0x4f5088` if `0xfc6d60 != 0`). Return `pfn`.

- **Pure helpers:** `pfn_ptr_from_idx(base: u64, idx: u64) -> u64`, `list_lock_must_spin(flags: u32) -> bool`, `pfn_lock_must_spin(flags: u32) -> bool`.
- **`QUIRK-MM-DEQ-0001`:** `flags & 2` sets `old_irql = 0x11` and skips `0x2364b0` on failure paths (uses bare `lock and` bit-63 clear instead).

---

## 3. Target 2 — `0x253df0` (Kernel-Stack / Pool VA+PFN Allocator)

### 3.1 Metadata, Chained Chunks & DVRT
- **Chunks (8 contiguous, 2,535 B, `.text`):** `0x253df0..0x253ea2` (178 B, root, `u=0x620f8`, `flags=0`), `0x253ea2..0x2540af` (525 B), `0x2540af..0x2540dd` (46 B), `0x2540dd..0x254325` (584 B), `0x254325..0x25434f` (42 B), `0x25434f..0x254759` (1,034 B), `0x254759..0x254761` (8 B), `0x254761..0x2547d7` (118 B). No SEH.
- **DVRT (7 `movabs` slots):**
  - `0x254204`: **`0xfffff68000000008`** -> **`pte_base_b38() + 8`** (non-zero `+8` bias!)
  - `0x25439f`, `0x2544dc`, `0x25450d`: `0xfffff68000000000` -> `pte_base_b38()`
  - `0x25422c`, `0x254595`, `0x25462b`: `0xffffde0000000000` -> `pfn_database_b40()`
- **Signature:** `fn(req: *mut u8) -> i32` (`NTSTATUS`: `0`, `0xc000000d`, `0xc00000d8`, `0xc000009a`).
- **`req` (48 B):** `+0x00 flags: u32`, `+0x04 type_id: u32`, `+0x08 node_id: u32`, `+0x10 thr: u64`, `+0x18 out_top_va: u64`, `+0x20 out_aux_ptr: u64`. (Zeroed at entry.)
- **Callers (10):** `0x2bb2b3` (`batch45`), `0x3ec3ce` (checks signed `eax < 0`), etc.

### 3.2 Globals & Callees
- **Globals:** `0xe300c8` (`MI_PARTITION**`), `0xe35f20` / `0xe35f80` (PTE pool descriptors: `type_id == 5` vs `!= 5`), `0xe35fe4` (`u8` default stack pages), `0xe37640` (`u64` stack-guard cookie key), `0xe38d40` (system partition), `0xfc5000` (`u16` max nodes/flag), `0xfc5080` (`u32` `0x12000`), `0xfc51c0` (`u32` `0x6000`), `0xfc52ac` (`u32` spin mask), `0xfc6af8` (`u32` bit 6 hypervisor wait), `0xfc6b44` (`u8` bit 0 hook gate), `0xfc6d3c` (`u32` alternate size for `flags & 0x20`), `0xfc6d60` (`u32` IRQL trace), `0xfc6f10` (`u64` shadow bitmap base), `0xfceca8` (`u8` shadow enable).
- **GS-relative:** `gs:[0x20]` (`KPRCB`): `+0xc0` -> `u16[+0x8a]` current node ID; `+0x8730 + 8*idx` per-CPU cached stack pointer (`idx = 0` for `type_id == 5`, `1` otherwise).
- **Callees:** `0x205c9c(&ctx) -> u32` (Target 3!), `0x234df0(pool, total_pages) -> u64` (reserve PTEs), `0x2ffe50(pool, pte, total_pages)` (release PTEs), `0x254e68(pte, pfn)`, `0x483984(pte, pages, guard_pages, owner_tag)`, `0x4db078(base_va, pages, slot)`, `0x67d2f4(shadow1, shadow2, pages_u32) -> i32`, `0x6b7280` (`FirstEntrySList`), `0x6b7290` (`ExpInterlockedPopEntrySList`), `0x6b72d0` (`ExpInterlockedPushEntrySList`), `0x4fd130` (`KeBugCheckEx(0x1a, 0x3470, base_va, expected, 0)`), plus `batch20`: `0x22b560`, `0x22b530`, `0x4f50ec`, `0x4f5088`.

### 3.3 Behavioral Contract
1. Load `flags = req[+0x00]`, `type_id = req[+0x04]`, `node_id = req[+0x08]`, `thr = req[+0x10]`. Zero `req[+0x18]` and `req[+0x20]`.
2. If `type_id != 5 && (flags & 0x40) != 0 && (flags & 0x10) == 0`, return `0xc000000d`.
3. Resolve `part`: if `thr == 0`, `nt_base + 0xe38d40`; else `*(u64*)(*(u64*)0xe300c8 + 8 * *(u16*)(*(u64*)(thr + 0x220) + 0x4ae))`.
4. `owner_tag`: if `(flags & 0x10) != 0 && type_id == 5`, `!0x1f_u64`; else if `thr == 0 && type_id == 5`, `!0x0f_u64`; else `thr`.
5. `node = *(u64*)(part + 0x10) + 0xdf80 * (node_id as u64)`.
6. **Compute `(slot, pages, guard_pages, pte_pad)`:**
   - `(flags & 1) != 0`: `slot = 8`, `pages = (if flags & 4 != 0 { *(u32*)0xfc5080 } else { *(u32*)0xfc51c0 }) >> 12`, `guard_pages = *(u32*)0xfc5080 >> 12`, `pte_pad = 1`. If `(flags & 0x40) != 0`, return `0xc00000d8` (jumps straight to fresh alloc step 9 otherwise!).
   - `(flags & 0x20) != 0`: `slot = 2`, `pages = *(u32*)0xfc6d3c >> 12`, `guard_pages = pages`, `pte_pad = 2`.
   - `type_id != 5`: `slot = type_id + 3`, `pages = 1`, `guard_pages = 1`, `pte_pad = 2`.
   - Default (`type_id == 5`): `slot = *(u8*)0xe35fe4 as u32`, `pages = slot`, `guard_pages = slot`, `pte_pad = 1`.
7. **Per-CPU cache fast path** (when `(flags & 0x10) != 0 && part == 0xe38d40 && (type_id == 5 || (flags & 0x40) == 0)`):
   - Set `cache_idx = if type_id == 5 { slot = 1; 0 } else { 1 }` (if `type_id == 5`, also updates `slot = 1`).
   - If `*(u16*)(*(u64*)(gs:[0x20] + 0xc0) + 0x8a) == node_id` and `*(u64*)(gs:[0x20] + 0x8730 + 8 * cache_idx) != 0`:
     - Atomically `xchg` that slot with `0`. If non-zero `ptr`:
       - If `cache_idx == 0`: validate cookie `*(u64*)(ptr - 0x10) == ((ptr - 0xff0) ^ *(u64*)0xe37640)` (bugcheck `0x1a(0x3470, ptr - 0xff0, expected, 0)` on mismatch). Set `top_va = canonical_sign_ext((ptr - 0xff0) & !0xfff) + 0x1000`. Jump to step 10.
       - Else: store `req[+0x20] = ptr`, compute `top_va = (ptr & !0xfff) + 0x2000`, `first_pte = pte_base_b38() + ((top_va >> 9) & 0x7ffffffff8) + 8 - (pte_pad + guard_pages) * 8`. For each `pte` in `[first_pte, first_pte + 8 * guard_pages)`: resolve `pfn`, call `0x254e68(pte, pfn)`, replace bits `[43:1]` of `*(u64*)pfn` with `owner_tag >> 3` (preserving bits `[63:44]` and bit `0`). Jump to step 10.
8. **Node SLIST fast path** (for `try_slot = slot`; if `try_slot == 1` and `(flags & 0x40) == 0` fails, retries once with `try_slot = 0`):
   - `slist = node + 0x30 * (0x13f + try_slot)`. If `FirstEntrySList(slist) != 0` and `ptr = ExpInterlockedPopEntrySList(slist)` is non-zero:
     - If `type_id == 5` (`mode == 0`): validate cookie against `ptr - 0xff0` (bugcheck `0x1a(0x3470, ...)`). Compute `pte = pte_base_b38() + ((ptr >> 9) & 0x7ffffffff8)` and `top_va = va_of_pte(pte) + 0x1000`. If `try_slot != 1`: raise `cr8 = 2` (with `0x4f50ec`), walk downward `guard_pages` PTEs locking each PFN bit 63, replacing bits `[43:1]` of `*(u64*)pfn` with `owner_tag >> 3` (and forcing bit `0` = `1` if `owner_tag != 0`), unlocking bit 63, and lowering IRQL if `< 2`. Jump to step 10.
     - Else: store `req[+0x20] = *(u64*)(ptr + 0x10)`, push `ptr` onto `part + 0x1c0` (`ExpInterlockedPushEntrySList`), compute `top_va = (*(u64*)(ptr + 0x10) & !0xfff) + 0x2000`, call `0x483984(pte_base_b38() + ((top_va >> 9) & 0x7ffffffff8) - (pte_pad + guard_pages) * 8, guard_pages, guard_pages, owner_tag)`. Jump to step 10.
9. **Fresh PTE + backing PFN allocation (`0x254359`):**
   - `total_pages = pte_pad + guard_pages`. `pool = if type_id == 5 { 0xe35f20 } else { 0xe35f80 }`.
   - Call `pte = 0x234df0(pool, total_pages)`. If `0`, return `0xc000009a`.
   - If `type_id == 5 && *(u8*)0xfceca8 != 0 && guard_pages != 0`: verify `va_base = va_of_pte(pte) >= 0xffff800000000000`, no `u64` wrap with `guard_pages << 12`, `total_pages <= *(u16*)0xfc5000`, and call `0x67d2f4(shadow1, shadow2, total_pages)` using `*(u64*)0xfc6f10`; on failure, call `0x2ffe50(pool, pte, total_pages)` and return `0xc000009a`.
   - Compute `map_pte = pte`; if `type_id == 5 && (flags & 5) == 1`, advance `map_pte += 8 * ((*(u32*)0xfc5080 - *(u32*)0xfc51c0) >> 12)`.
   - Populate 72-byte `ctx` (`+0x00 part`, `+0x08 map_pte + 8`, `+0x10 total_pages`, `+0x18 pages`, `+0x20 flags`, `+0x24 cr8`, `+0x28 owner_tag`, `+0x30 node_id`, `+0x34 type_id`, `+0x38 &zero_aux` if `type_id != 5` else `0`). Call **`0x205c9c(&mut ctx)`**. If `0`, call `0x2ffe50(pool, pte, total_pages)` and return `0xc000009a`. Store `req[+0x20] = ctx[+0x40]`.
10. **High-watermark stats & exit (`0x254025`):** If `slot < 8`, update `slist = node + 0x30 * (0x13f + slot)`: `new_cur = max(1, *(i32*)(slist + 0x24) + 1)`; store to `slist + 0x24`; update `*(u32*)(slist + 0x10 + 4 * *(u32*)(slist + 0x20)) = new_cur` if existing `< new_cur` (unsigned) or `< 0` (signed). If `(*(u8*)0xfc6b44 & 1) != 0 && (flags & 8) != 0 && type_id == 5`, call `0x4db078(top_va - (guard_pages << 12), guard_pages, slot)`. Store `req[+0x18] = top_va`, return `0`.

- **Pure helpers:** `va_from_pte(pte: u64, pb: u64) -> u64`, `canonical_next_page(va: u64) -> u64`, `replace_pfn_owner_bits(old: u64, owner_tag: u64) -> u64`, `validate_stack_cookie(ptr_minus_ff0: u64, stored: u64, key: u64) -> bool`.

---

## 4. Target 3 — `0x205c9c` (Charge, Allocate & Map Backing PFNs into Contiguous PTEs)

### 4.1 Metadata, DVRT & Signature
- **Chunks (2 non-contiguous, 1,732 B, `.text`):** `0x205c9c..0x206337` (1,691 B, root, `u=0x5c1c0`, `flags=0`), cold `0x6d3966..0x6d398f` (41 B, `flags=4`, chain `0x205c9c`). No SEH.
- **DVRT (6 `movabs` slots):** `0x205e2d`, `0x205ef2`, `0x20622a` -> `pfn_database_b40()`; `0x20603b`, `0x2060ff`, `0x20616b` -> `pte_base_b38()`.
- **Signature:** `fn(ctx: *mut u8) -> u32` (`argc = 1`, returns `1` on success, `0` on failure).
- **`ctx` fields (72 B, matches `0x253df0` step 9):** `+0x00 part`, `+0x08 first_pte`, `+0x10 pte_stride_pages` (for `0xa5c744`), `+0x18 page_count`, `+0x20 flags`, `+0x24 saved_irql: u8`, `+0x28 owner_tag`, `+0x30 node_id: u32`, `+0x34 type_id: i32`, `+0x38 out_arr: *mut u64`, `+0x40 out_last_va: u64`.

### 4.2 Existing Blood Callees & Key Globals
- **Existing Blood callees (5):** `0x29d980` (`batch44`), `0x293910` (`batch27`), `0x2995c0` (`batch22`), `0x22b530`/`0x22b560` (`batch20`).
- **Globals:** `0x10410` (`.rdata` `0u64`), `0xe2dd00` (`[u32; 4]` color modulus), `0xe37728` (`u64` system-partition allocated-pages atomic sum), `0xe38d40` (system partition), `0xfc52ac`, `0xfc6ac8` (bit `36` = `0x24` triggers `0x2a9aa0`; bit `41` = `0x29` triggers `0xa5c744`!), `0xfc6af8` (bit `6` hypervisor wait), `0xfc8c80` (PRCB table indexed by `thr[+0x24c]`).
- **Key behavior:**
  1. Zero `ctx[+0x40]`. If `page_count == 0`, return `1`.
  2. Resolve PRCB: if `node_id == !0`, `gs:[0x20]`; else `*(u64*)(0xfc8c80 + 8 * *(u32*)(gs:[0x188] + 0x24c))`. Call `0x23a680(*(u32*)(prcb + 0x8754))` (`u8`) to form initial color/desc `(0x380 | (node_id & 0x3f)) << 1 | (bit0)` shifted `<< 8`.
  3. If `out_arr != 0` and `(part[+0x04] & 8) != 0`: enable `0x36565c` alternate alloc (`flags_20000` when `(ctx.flags & 2) == 0`).
  4. Charge commit/resident via **`0x29d980(part, page_count, 0, ctx.flags & 2)`** (`batch44`); if `< 0`, return `0`.
  5. Loop `page_count` times: `lock xadd *(u32*)(prcb + 0x8750), 1`, update color mod `0xe2dd00[cls]`, allocate PFN via `0x36565c` (if alternate mode) or `0x29f1e0(part, desc, (saved_irql == 2) as u32)`. On `!0`: if `(ctx.flags & 2) != 0`, free via `0x23ea6c` + `0x250bb0` chain and return `0`; else call `0x207824(part, 0)` and continue. Link allocated PFNs into a LIFO chain via `*(u64*)pfn`.
  6. Update `0xe37728` (if `part == 0xe38d40`) or `0x23ea6c` (excess count). Build template PTE via `0x253ad0(4)` + `0x338460(first_pte, 0, 0xa0000004 or 0x20000007)` (plus `0x2995c0`/`0x298530` when `out_arr != 0`).
  7. Acquire PFN-database lock (`0x236e54(first_pte)`) and raise/verify IRQL (`0x2f25d4` if `saved_irql == 2`, else `0x293910` `batch27`).
  8. Walk chain filling each PTE slot (`0x24df30` + `0x206340` when `out_arr == 0`, else `0x24ef00` + `0x202dbc` + `0x206400`), flushing TLB batches (`0x2fc240`, `0x2206c0`, `0x206d70`) on page-table crossings (`(pte & 0xfff) == 0`), unlocking PFN bit 63, and writing template PTE + optional `0x2a9aa0` when `0xfc6ac8` bit `36` set.
  9. Finish flush (`0x2fc240`, `0x2206c0`), release lock (`0x2943b0`). If `out_arr != 0`: call `0xa5c744` when `0xfc6ac8` bit `41` set (bugcheck `0x1a(0x51540, va, type_id, st)` on `0xc000000d`, `0xc0000018`, `0xc0000022`, `0xc0000043`) or `0x343308`. Return `1`.

---

## 5. Target 4 — `0x24c200` (Multi-Node Color-Hint Batch PFN Allocator Loop)

- **Chunks (1, 1,936 B, `.text`):** `0x24c200..0x24c990` (unwind `0x61bfc`, `flags=3`, handler `0x5038d4` `__GSHandlerCheck`).
- **DVRT (1 `movabs`):** `0x24c3a6` -> `pfn_database_b40()`.
- **Signature:** `fn(ctx: *mut u8)` (**`void`** — callers `0x243f4d` and `0x24bec0` discard `rax` and read `ctx[+0x58]`/`ctx[+0x68]`).
- **`ctx` fields:** `+0x00 part`, `+0x08 obj`, `+0x1c req_flags: u32` (`& 0xf == 9` -> fast `0x29f1e0` mode), `+0x20 alloc_flags: u32`, `+0x28 cnt_ptr: *mut u32`, `+0x30 desc: u32`, `+0x38 hint_idx: u64`, `+0x48 out_ptr_opt: *mut u64`, `+0x50 target_cnt: u64`, `+0x58 head: *mut u8`, `+0x60 tail: *mut u8`, `+0x68 count: u64`.
- **Globals:** `0x10410` (`0u64`), `0xe0a740` (`/GS` cookie), `0xe2cb80 + 0x1180` (`0xe2dd00` color modulus), `0xe2dc10` (`*const u32` node-order table indexed by `orig_node * num_nodes + iter`), `0xe2dd0c` (`u32` hint wrap mask capped at `0xf`), `0xe2dd18` (`u8` priority-pair bitmask), `0xfc5000` (`u16` node count), `0xfcf080` (`u32` passed to `0x4585f8`).
- **Existing Blood callees:** `0x24ef9c` (`batch41`), `0x254da0` (`batch38`). Other callees: `0x29f1e0`, `0x36565c`, `0x24e660` (note: Task #1 spec), `0x3219a0`, `0x321780`, `0x4675cc`, `0x23a058`, `0x207638`, `0x2032e0`, `0x4f90d4`, `0x204790`, `0x4585f8`, `0x318450`, `0x28e100` (`KeShouldYieldProcessor`), `0x374784`.
- **Key behavior:** Loops over `node_iter = 0..*(u16*)0xfc5000`, rewriting `desc` bits `[14:9]` from `0xe2dc10[orig_node * num_nodes + node_iter]`. Uses `ctx[+0x38]` ring hint (masked by `min(0xf, *(u32*)0xe2dd0c)`) when `!= !0`, else `lock xadd *(u32*)ctx[+0x28], 1` color modulo `0xe2dd00[cls]`. Allocates via `0x29f1e0` (`req_flags & 0xf == 9`) or `0x36565c`. Checks class/priority mismatch (`0x254da0` `batch38` + `0x374784`), clears PFN flags (`0x24e660` + `0x3219a0` if `pfn[+0x10] & 0x3e0`), clears lock/wait bits `0x3800000000000000` via `lock cmpxchg` on `pfn[+0x18]`, pushes onto `ctx` singly-linked list (`head +0x58`, `tail +0x60`, `count +0x68`), batches `0x4f90d4` / `0x204790` / `0x2032e0` flushes, and clears `pfn[+0x24]` (preserving `0x18000000` if bit `40` of `pfn[+0x28]` is set) at exit.
- **Note:** `0x24c7f6` executes `lock orl $0, (%rsp)` (full memory fence before calling `0x4585f8`).

---

## 6. Target 5 — `0x252d10` (**DEFER / SPLIT**)

- **Metadata:** 1 chunk `0x252d10..0x2538df` (**3,023 B**, `.text`, `u=0x62094`, `flags=0`, no SEH). 12 callers (incl. `0x2a0bcf` in `0x2a09c8`).
- **DVRT (5 `movabs` slots — 3 non-zero-bias!):**
  - `0x252d37`, `0x25322a`: `0xffffde0000000000` -> `pfn_database_b40()`
  - `0x252ffe`, `0x25349e`: **`0xffffde0000000018`** -> `pfn_database_b40() + 0x18`
  - `0x253393`: **`0xffffde0000000028`** -> `pfn_database_b40() + 0x28`
- **Signature:** `fn(pfn_idx: u64, list: *mut u8, flags: u32) -> u32` (`argc = 3`).
- **`[entry_rsp + 0x00]` capture:** **YES**, `0xd8(%rsp)` passed to `0x333e14` at `0x25372d` on spinlock-trace path (`0xfc6b46 & 1 && 0xf0d498 == 0`).
- **Recommendation:** **Defer** to a dedicated spec (`NT-MM-FRAME-FAST-0008.md`) — at 3,023 B with 18 callees, 22 call sites, 3 non-zero-bias `pfn_database_b40()` offsets, and trace-path `[entry_rsp+0]`, port Targets 1–4 first and only split `0x252d10` if it remains on a failing `0x7f(8)` stack.
