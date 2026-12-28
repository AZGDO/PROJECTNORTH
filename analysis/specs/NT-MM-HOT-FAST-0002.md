# NT-MM-HOT-FAST-0002 — Clean-room behavioral spec (Shared `v64` `0x7f(8)` frame-eaters, `0x350244`, & `MmPteBase` global)

Target binary: `/tmp/flex-corpus/ntoskrnl.exe` — Windows 11 26H2 `10.0.26100.9457` (`ImageBase: 0x140000000`, `SHA-256: d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`).  
Primary evidence class: `decompiler-derived` (read-only machine-code inspection; clean-room behavioral prose, tables, and state machines only — no copied pseudocode, no assembly dumps, no committed Microsoft artifacts).  
DVRT source: `LoadConfig + 0xE0` -> section `36` (`.reloc`), offset `0x66dc`, version `1`, size `0xfe60`, audited via `scripts/flex_pe_link.py` (`parse_pe_dvrt_bytes`, `parse_pe_dvrt_imm_rvas`) plus full walk of DVRT `sym` `3`, `4`, `5`, `7`, and `>= 0x10000`.

## Summary Matrix

| RVA | Role | Direct `E8` Callers | Sec | Chunks / Total B | `argc` (`>4`?) | Return | Native Frame | Base `.reloc` | DVRT (`bytes` / `imm`) | `[entry_rsp]`? | `preserve_rax`? | LTCG Volatile Pres. |
|---|---|---:|---|---:|---|---|---|---|---|---|---|---|
| `0x254da0` | PFN-to-NUMA-node cached binary search | `89` | `.text` | 1 / `193 B` | `1` (no) | `u32` (`eax`) | `0x40 B` (`sub rsp, 0x38` + ret) | `0` | **`0`** (`0 B` / `0`) | **No** | **No** | None observed (standard MS-x64) |
| `0x350244` | Segment-heap VS subsegment page-span commit/decommit | `2` (`0x34d6c3`, `0x34fcdc`) | `.text` | 1 / `302 B` | **`5`** (`>4`!) | `NTSTATUS` (`eax`) | `0x80 B` (`5×push` + `sub rsp, 0x50` + ret) | `0` | `2× sym=7(0x6b77f0)` (`10 B` / `0`) | **No** | **No** *(entry does NOT read `rax`)* | None observed (standard MS-x64) |
| `0x2455f0` | Pool/VA backing PTE-range commit & rollback | `2` (`0x245246`, `0x6803ca`) | `.text` | 1 / `691 B` | `1` (no) | `NTSTATUS` (`eax`) | `0x50 B` (`5×push` + `sub rsp, 0x20` + ret) | `0` | **`1× movabs PTE_BASE`** @ `0x245629` (`8 B` / `1`) | **No** | **No** | None observed (standard MS-x64) |
| `0x256a30` | Kernel/system VA page-table & SLIST release | `16` | `.text` | **2 / `1,852 B`** *(incl. `0x6d54ae..0x6d54dc`)* | `1` (no) | `void` | `0xd0 B` (`8×push` + `sub rsp, 0x88` + ret) | `0` | `1× sym=7(0x6c3a40)` + **`4× movabs PTE_BASE`** (`37 B` / `4`) | **No** | **No** | None observed (standard MS-x64) |

---

## 0. Authoritative Dynamic `PTE_BASE` (`MmPteBase`) Global Verification

### 0.1 DVRT `sym >= 0x10000` Inventory (Win11 26H2 `10.0.26100.9457`)
| DVRT Symbol | Count | Meaning |
|---|---:|---|
| `0xfffff68000000000` | `1,090` | `PTE_BASE` (`1,089` executable `movabs` slots + **`1` non-code slot**) |
| `0xfffff6fb40000000` | `78` | `PDE_BASE` |
| `0xfffff6fb7da00000` | `6` | `PPE_BASE` |
| `0xfffff6fb7dbed000` | `307` | `PXE_BASE` / self-map entry |
| `0xfffff6fb7dbedf68` / `0xfffff6fb7dbedfff` | `101` / `82` | self-map PXE slot bounds |
| `0xfffff6fb7fffffff` / `0xfffff6ffffffffff` | `17` / `164` | page-table hierarchy end bounds |
| `0xffffde0000000000` | `1,363` | `MmPfnDatabase` |

### 0.2 Authoritative `MmPteBase` Global RVA
- **Primary authoritative global**: **`0xfc54c8`** (section **`ALMOSTRO`**, `u64`, statically `0xfffff68000000000`).
  - It is the **sole non-code DVRT slot** for `sym = 0xfffff68000000000` across the entire `ntoskrnl.exe` image.
  - Also written at boot by `INIT` init routine **`0xc635c3`** (`mov [0xfc54c8], rdi`) alongside mirror **`0xe013a0`** (`.data`, `HalPrivateDispatchTable+0xbd0`, **not** in DVRT).
  - Read directly via RIP-relative `mov reg, [rip + ...]` at `>= 20` runtime sites (e.g., `0x509d11`, `0x509d36`, `0xbe6d4a`, `0xbe6d7c`).
- **Recommendation for `north_ntos_fast`**: expose `pte_base() -> u64` as a volatile/plain `u64` load of **`*(u64*)(nt_base + 0xfc54c8)`** (works both under DVRT relocation before `0xc635c3` and after `0xc635c3` writes the live `PTE_BASE`; do **not** hardcode `0xfffff68000000000`, and prefer `0xfc54c8` over the non-DVRT mirror `0xe013a0` or code-slot `0x24ec65`).

---

## 1. `sub_140254da0` (`0x254da0`) — PFN-to-NUMA-Node Cached Binary Search

### 1.1 `.pdata` & DVRT Audit
- Single chunk `0x254da0..0x254e61` (`193 B`), section `.text`, `unwind=0x621c0`, `flags=0`, `prolog=4`, `ncodes=3`, `freg=0`.
- **Base `.reloc`**: none (`0`). **DVRT**: none (`0 B`, `0 imm`).

### 1.2 Signature, Globals & Callees
- `uint32_t sub_140254da0(uint64_t Pfn)` (`rcx = Pfn`, return `eax = NodeId`; `argc = 1`, `preserve_rax = no`, `[entry_rsp] = no`, frame `0x40 B`).
- **Globals** (all `.data`):
  - `0xe2dc00` (`i32` / `u32`): cached last-hit table index.
  - `0xe2dc04` (`u32` / `i32`): `MaxIndex` (inclusive index of final entry; `0` means 1 entry).
  - `0xe2dc60` (`u64`): pointer to sorted array of 16-byte entries `{ u64 StartPfn (+0x00), u32 NodeId (+0x08), u32 Pad (+0x0c) }`.
- **Callees**: `0x4fd130` (`KeBugCheckEx`) only.
- **Special CPU / sync ops**: none (`0` `gs:`/`cr8`/`cli`/`sti`/`lock`/`int`/`movabs`).

### 1.3 Behavioral Specification
1. Read `cached = (i32)*(u32*)0xe2dc00` (sign-extended to `i64`), `max_idx = *(u32*)0xe2dc04`, `tbl = *(u64*)0xe2dc60`.
2. **Cache fast path**: if `(u32)cached <= max_idx` (unsigned):
   - Let `e = tbl + (i64)cached * 16`.
   - If `Pfn >= e->StartPfn` (unsigned) AND (`(u32)cached == max_idx` OR `Pfn < (e + 16)->StartPfn` (unsigned)): return `e->NodeId`.
3. **Binary search**: set `lo = 0i32`, `hi = (i32)max_idx`.
   - While `(i32)hi >= (i32)lo` (signed):
     - `mid = (i32)(lo.wrapping_add(hi)) >> 1` (arithmetic shift right by 1).
     - `e = tbl + (i64)mid * 16`.
     - If `Pfn < e->StartPfn` (unsigned):
       - If `mid == 0`: call `KeBugCheckEx(0x1a, 0x5180, Pfn, e, 0)`.
       - Else `hi = mid - 1`.
     - Else if `(u32)mid == *(u32*)0xe2dc04` (re-reads `0xe2dc04`) OR `Pfn < (e + 16)->StartPfn` (unsigned):
       - Write `*(u32*)0xe2dc00 = (u32)mid` (plain non-atomic store).
       - Return `e->NodeId`.
     - Else: `lo = mid + 1`.
4. If loop exits (`(i32)hi < (i32)lo`): call `KeBugCheckEx(0x1a, 0x5180, Pfn, 0, 0)`.

### 1.4 Quirks & Notes
- `QUIRK-MM-NODE-0001`: Cache index `0xe2dc00` is read/written non-atomically (benign race on advisory cache). Note mixed comparisons: unsigned `(u32)cached <= max_idx` on fast path, signed `(i32)hi >= (i32)lo` and signed `sar` for `mid` in binary search.

---

## 2. `sub_140350244` (`0x350244`) — Segment-Heap VS Subsegment Page-Span Commit / Decommit

### 2.1 `.pdata` & DVRT Audit
- Single chunk `0x350244..0x350372` (`302 B`), section `.text`, `unwind=0x7a4bc`, `flags=0`, `prolog=18`, `ncodes=10`, `freg=0`.
- **Base `.reloc`**: none (`0`).
- **DVRT**: `10 B` (`0` `movabs` slots) — two `sym=7` (`orig=0x6b77f0`, `bdd=0xa18`, `_guard_dispatch_icall`) call sites at `0x350365` and `0x35036c`.

### 2.2 Signature & Why `custom_abi_livein` Appeared
- **Entry ABI is standard MS-x64** (`5` args -> **must be in `_NB_FAST_ARGC_GT4`!**): `0x350244` does **not** read `rax` on entry (first operation on `rax` is `xor eax, eax` at `0x35025a`). The `custom_abi_livein` tag is attributable to its two internal calls to `0x6b77f0` (`_guard_dispatch_icall`, which takes `fn_ptr` in `rax`).

| Arg | Location | Type / Role |
|---:|---|---|
| `1` | `rcx` | `VsCtx*` (`+0x03` `u8` lock flag, `+0x05` bit `0` = skip lock swap, `+0x08` `SegCtx* ^ VsCtx`, `+0x20` encoded `CommitRoutine`, `+0x28` encoded `DecommitRoutine`, `+0x50` `u64` committed-unit total) |
| `2` | `rdx` | `VsSubseg*` (`+0x10` `u64 CommitBitmap`, `+0x18` `u32` subseg lock) |
| `3` | `r8` | `u64 PageMask` (must be non-zero; `bsf`/`bsr` span defines contiguous range) |
| `4` | `r9d` | `u32 UnitDelta` (added to `VsCtx+0x50` on commit success, subtracted on decommit) |
| `5` | `[rsp+0x20]` | `u32 IsCommit` (`0` = decommit, non-zero = commit) |

- Return: `NTSTATUS` (`eax`). `preserve_rax`: **no**. Captures `[entry_rsp]`: **no**.
- Verified callers: `0x34d6c3` (`IsCommit = 0`), `0x34fcdc` (inside `0x34f250`, `IsCommit = 0`).

### 2.3 Globals, Callees & Ops
- **Globals**: `0xe28340` (`u64` `HeapKey`).
- **Callees**:
  - `0x2408f0`: `(subseg + 0x18, VsCtx->+0x03, &lock_ctx_24b)` — acquires subseg lock (skipped if `VsCtx+0x05 & 1`).
  - `0x34c040`: `(VsCtx->+0x03, &lock_ctx_24b)` — releases subseg lock (skipped if `VsCtx+0x05 & 1`).
  - `0x241820`: `(SegCtx, page_va, span_bytes, 0) -> NTSTATUS` — default `CommitRoutine`.
  - `0x2404c0`: `(SegCtx, page_va, span_bytes, 0)` — default `DecommitRoutine`.
  - `0x6b77f0` (`_guard_dispatch_icall`, `sym=7`): fallback indirect call with `rax = fn_ptr` and `(rcx, rdx, r8, r9)`.
- **Special ops**: `bsf`, `bsr`, `lock add qword`. Zero `gs:`, zero `cr8`, zero `cli`/`sti`, zero `int`.

### 2.4 Behavioral Specification
1. Compute `first = bsf(PageMask)`, `last = bsr(PageMask)`, `count = last - first + 1`.
   - `page_va = VsSubseg + (first << 12)`, `span_bytes = count << 12`.
   - `range_mask = (((1u64 << count) - 1) << first)` (note: **contiguous span `[first..=last]`**, even if `PageMask` is sparse!).
   - Zero-initialize 24-byte `lock_ctx`.
2. If `(VsCtx+0x05 & 1) == 0`: call `0x2408f0(VsSubseg + 0x18, *(u8*)(VsCtx+0x03), &lock_ctx)`.
3. Compute `seg_ctx = *(u64*)(VsCtx+0x08) ^ VsCtx` (NOT XORed with `HeapKey`).
4. **If `IsCommit != 0`**:
   - Decode `fn = *(u64*)(VsCtx+0x20) ^ HeapKey ^ VsCtx`.
   - Call `st = (fn == 0x140241820) ? 0x241820(seg_ctx, page_va, span_bytes, 0) : icall(fn, seg_ctx, page_va, span_bytes, 0)`.
   - If `(i32)st >= 0`: `VsSubseg->CommitBitmap |= range_mask`; `lock add qword [VsCtx+0x50], (u64)UnitDelta`; `res = 0`.
   - Else: `res = st`.
5. **Else (`IsCommit == 0`, decommit)**:
   - Decode `fn = *(u64*)(VsCtx+0x28) ^ HeapKey ^ VsCtx`.
   - Call `(fn == 0x1402404c0) ? 0x2404c0(seg_ctx, page_va, span_bytes, 0) : icall(fn, seg_ctx, page_va, span_bytes, 0)`.
   - `VsSubseg->CommitBitmap &= !range_mask`.
   - `lock add qword [VsCtx+0x50], (i64)(-(i32)UnitDelta)`.
   - `res = 0`.
6. If `(VsCtx+0x05 & 1) == 0`: call `0x34c040(*(u8*)(VsCtx+0x03), &lock_ctx)`.
7. Return `res`.

### 2.5 Quirks & Notes
- `QUIRK-MM-VS-0003`: Note `range_mask` spans `[bsf(PageMask)..=bsr(PageMask)]` (contiguous!), and `VsCtx+0x08` is XORed only with `VsCtx` (not `HeapKey`), whereas `VsCtx+0x20`/`+0x28` are XORed with both `VsCtx` and `HeapKey`.
- `QUIRK-MM-VS-0004`: Needs `call_icall` only for rare non-default `CommitRoutine`/`DecommitRoutine`; otherwise pure Blood. Notice `1u64 << 64` wrap if `count == 64` (`shl` masks count to `63`, so `(1 << 0) - 1 == 0` in x86-64 `shl rbp, cl` — preserve masking semantics if `count == 64` is possible!).

---

## 3. `sub_1402455f0` (`0x2455f0`) — Pool / VA Backing PTE-Range Commit & Rollback

### 3.1 `.pdata` & DVRT Audit
- Single chunk `0x2455f0..0x2458a3` (`691 B`), section `.text`, `unwind=0x616d4`, `flags=0`, `prolog=28`, `ncodes=14`, `freg=0`.
- **Base `.reloc`**: none (`0`).
- **DVRT**: `8 B` (`1` `movabs` slot) — **`0x245629`**: `sym = 0xfffff68000000000` (`PTE_BASE`).

### 3.2 Signature, `PoolCommitCtx` Layout, Globals & Callees
- `NTSTATUS sub_1402455f0(PoolCommitCtx *Ctx)` (`rcx = Ctx`, return `eax`; `argc = 1`, `preserve_rax = no`, `[entry_rsp] = no`, frame `0x50 B`).
- **`PoolCommitCtx` (`0x68 B`)**: `+0x00` `u64 BaseVa`, `+0x08` `u64 PageCount`, `+0x10` sub-struct (released by `0x244e0c`), `+0x30` `u64 CommitCharge`, `+0x40` `u32 PoolKind` (`4`, `5`, `0xe`), `+0x48` `Partition*` (`+0xb8` low nibble = mode, `+0xc0` = array ptr), `+0x50` `u64 EndPte`, `+0x58` `u64 PendingAttach`, `+0x64` `u16 Flags` (bit `0` OOM, bit `1` skip rollback, bit `2` `0x04`, bit `8` `0x100`), `+0x67` `u8 SavedIrql`.
- **Globals**: `0xfc54c8` (`MmPteBase` dynamic substitute for DVRT slot `0x245629`), `0xe38880` (`.data`, ptr for mode `1`), `0xfc6b44` (`ALMOSTRO`, bit `0` ETW gate), `0xe2cb88` (`u64` kind `4` counter), `0xe2cb80` (`u64` kind `4` threshold), `0xe37690` (`u64` kind `5` counter), `0xe2cb90` (`u64` kind `0xe` counter).
- **Callees**: `0x46ac10` (raise IRQL to 2 + lock `Partition`), `0x261790` (post-loop finalize), `0x2458ac` (unlock + restore IRQL), `0x2206c0` (detach/release `Ctx+0x58`), `0x28e100` (`KeShouldYieldProcessor`), `0x244c7c` (try fast commit PTE), `0x22fdf0` (advance/finish PTE page), `0x3e38f4` (slow allocate/retry PTE), `0x334670` (rollback committed pages on OOM), `0x4de5bc` (ETW/telemetry notify), `0x244020` (threshold callback `(0)`), `0x244e0c` (release `Ctx+0x10` sub-struct unless bit `8`).
- **Special ops**: `gs:[0x20]` (`KPRCB+0x8838` -> `+0x144`), `lock xadd qword`. Zero `cr8` directly (done inside callees `0x46ac10`/`0x2458ac`), zero `cli`/`sti`, zero `int`.

### 3.3 Behavioral Specification
1. Compute `start_pte = pte_base() + ((Ctx->BaseVa >> 9) & 0x7ffffffff8)`; set `pte = start_pte`.
2. Call `0x46ac10(Ctx)`.
3. **Commit loop** while `pte <= Ctx->EndPte` (unsigned):
   - If `Ctx->PendingAttach != 0`: call `0x2206c0(Partition, Ctx->PendingAttach)`; set `Ctx->PendingAttach = 0`.
   - If `Ctx->SavedIrql < 2`: check `mode = *(u32*)(Partition+0xb8) & 0xf`. If `mode == 5` or `mode <= 4`:
     - `arr = (mode == 1) ? *(u64*)0xe38880 : *(u64*)(Partition+0xc0)`.
     - `kthread_ctx = *(u64*)(gs:[0x20] + 0x8838)`; `slot = (kthread_ctx != 0) ? *(u32*)(kthread_ctx + 0x144) : 0`.
     - If bit `30` of `*(u32*)(arr + (slot << 6))` is set, yield (unlock `0x2458ac` then re-lock `0x46ac10`).
     - Else if `KeShouldYieldProcessor() != 0`, yield (`0x2458ac` then `0x46ac10`).
   - Else (mode `> 5`): if `KeShouldYieldProcessor() != 0`, yield.
   - Call `ok = 0x244c7c(Ctx, pte)`.
     - If `ok != 0`: call `0x22fdf0(Ctx, pte)`; set `pte = (pte & !0xfffu64) + 0x1000`; continue loop.
     - Else: call `0x2458ac(Ctx)`; call `retry_ok = 0x3e38f4(Ctx, pte)`; call `0x46ac10(Ctx)`. If `retry_ok != 0`, continue loop (retrying same `pte`). Else set `Ctx->Flags |= 1` and break to step 4 (failure).
4. Call `0x261790(Ctx)` then `0x2458ac(Ctx)`.
5. **If `Ctx->Flags & 1` (failure)**:
   - If `(Ctx->Flags & 2) == 0` and `pte != start_pte`:
     - `done_pages = (i64)(pte - start_pte) >> 3`.
     - `flags_arg = ((Ctx->Flags >> 2) & 1) | ((Ctx->Flags & 0x100) ? 2 : 0)`.
     - Call `0x334670(Ctx->BaseVa, done_pages, 0x4000, flags_arg)`.
   - `status = 0xc000009a` (`STATUS_INSUFFICIENT_RESOURCES`); jump to step 8.
6. **If `Ctx->Flags & 1 == 0` (success)**:
   - If `(Ctx->Flags & 0x104) == 0` and `(*(u8*)0xfc6b44 & 1) != 0`: call `0x4de5bc(Ctx->BaseVa, 0, 0xb, Ctx->PageCount)`.
   - Select counter pointer by `Ctx->PoolKind`: `4 -> &0xe2cb88`, `5 -> &0xe37690`, `0xe -> &0xe2cb90`, else `NULL` *(see `QUIRK-MM-BACK-0004`)*.
   - `prev = lock xadd qword [counter], Ctx->CommitCharge`.
   - If `Ctx->PoolKind == 4`: let `total = prev + Ctx->CommitCharge`, `limit = *(u64*)0xe2cb80`; if `total >= limit` OR `(limit - total) < 0x300`, call `0x244020(0)`.
   - `status = 0`.
7. *(Proceed to step 8.)*
8. Call `0x244e0c(Ctx)` and return `status`.

### 3.4 Quirks & Notes
- `QUIRK-MM-BACK-0004`: On `PoolKind` outside `{4, 5, 0xe}`, `0x24589a` sets counter pointer to `0` (`NULL`) and executes `lock xadd [0], rax` (invariant expects only `{4, 5, 0xe}`).

---

## 4. `sub_140256a30` (`0x256a30`) — Kernel / System VA Page-Table & SLIST Release

### 4.1 `.pdata` & DVRT Audit (2 Chained Chunks!)
| Chunk | Range | Size | Unwind RVA | Flags / Chain |
|---:|---|---:|---|---|
| 0 | `0x256a30..0x25713e` | `1,806 B` | `0x62330` | root (`prolog=20`, `ncodes=12`, `freg=0`) |
| 1 | `0x6d54ae..0x6d54dc` | `46 B` | `0x6234c` | chained -> `0x256a30..0x25713e` *(cold tail inside `strncpy` region)* |

Total: **`1,852 B` across `2` chunks** (section `.text`).
- **Base `.reloc`**: none (`0`).
- **DVRT**: `37 B` (`4` `movabs` slots + `1` `sym=7`):
  - `0x256a7e`, `0x256b8d`, `0x256be9`, `0x256d7b` (`8 B` each): `sym = 0xfffff68000000000` (`PTE_BASE` -> replace with `pte_base()` reading `0xfc54c8`).
  - `0x2570c9` (`5 B`): `sym = 7` (`orig=0x6c3a40`, `bdd=0xa50` `memset`).

### 4.2 Signature, `ReleaseReq` Layout, Globals & Callees
- `void sub_140256a30(ReleaseReq *Req)` (`rcx = Req`, return `void`; `argc = 1`, `preserve_rax = no`, `[entry_rsp] = no`, frame `0xd0 B`).
- **`ReleaseReq`**: `+0x00` `u32 Flags` (`0x01` use `0xfc5080>>12`, `0x02` HVL/notify `0x4db078`, `0x04` cache/decrement mode, `0x08` use `0xfc6d3c>>12` for `Type == 5`), `+0x04` `u32 Type` (`5` = 4 KB page-table path vs other), `+0x08` `u32 NodeId` *(written from `0x254da0`)*, `+0x10` `PEPROCESS*` (`NULL` -> default partition `0xe38d40`), `+0x18` `u64 BaseVa`, `+0x28` `u64 OrigValue`.
- **Globals**: `0xfc54c8` (`MmPteBase`), `0xe35fe4` (`u8` default page count for `Type == 5`), `0xfc5080` (`u32` alternate size `>> 12`), `0xfc6d3c` (`u32` `bit 3` size `>> 12`), `0xfc6b44` (bit `0` notify gate), `0xfceca8` (`u8` shadow-bitmap enable), `0xfc6f10` (`u64` shadow-bitmap base), `0xe38d40` (default partition), `0xe300c8` (partition table), `0xe37640` (`u64` SLIST page-table cookie), `0xfc6d60` (`u32` IRQL trace gate), `0xe35f20` / `0xe35f80` (release-log descriptors for `0x2ffe50`).
- **Callees**: `0x254da0` (PFN->node lookup, Section 1), `0x2547e0` (special default-partition check), `0x4db078` (notify `(va, count, 0)`), `0x6c3a40` (`sym=7` `memset` shadow bitmap), `0x31acc0` (page-table validity/release check), `0x6b7290` (`ExpInterlockedPopEntrySList`), `0x6b72d0` (`ExpInterlockedPushEntrySList`), `0x4f50ec` / `0x4f5088` (IRQL trace gates), `0x4844e0`, `0xa69650`, `0x343308`, `0x2ffe50`, `0x4fd130` (`KeBugCheckEx`).
- **Special ops**: `cr8` (raises to `2`, restores saved IRQL). Zero `gs:`, zero `cli`/`sti`, zero `lock`, zero `int`.

### 4.3 Behavioral Summary
1. Compute `pb = pte_base()`, `pte_base_va = pb + ((Req->BaseVa >> 9) & 0x7ffffffff8) - 8` (minus another `8` when `Type != 5`).
2. **If `Type == 5`**:
   - Pick `pages` from `0xfc6d3c >> 12` (if `Flags & 8`, setting `r12d = 2`), else `0xfc5080 >> 12` (if `Flags & 1`), else `*(u8*)0xe35fe4`.
   - Set `r13d = (Flags & 4) ? 3 : 2`.
   - Compute `adj_va = Req->BaseVa - ((pages + 1) << 12)`, `adj_pte = pb + ((adj_va >> 9) & 0x7ffffffff8)`.
   - If `Flags & 2` and `(*(u8*)0xfc6b44 & 1)`: call `0x4db078(adj_va + 0x1000, pages, 0)`.
   - If `*(u8*)0xfceca8 != 0`: verify `va = adj_va + 0x1000` is kernel (`>= 0xffff800000000000`, else bugcheck `0x1f1(2, 1, va, 0)`), 8-byte aligned (else `0x1f1(2, 2, va, 8)`), no overflow `va + (pages << 12)` (else `0x1f1(2, 3, va, bytes)`), then `memset(0xfc6f10 + ((va + 0x800000000000) >> 3), 0, bytes >> 3)` (skipped if `bytes == 0`).
3. **Else (`Type != 5`)**: `pages = 1`, `r12d = Type + 3`, `r13d = (r12d > 5) ? 0 : 2` (if `Flags & 4` and `r12d == 5`, OR `1` into `r13d`), `adj_pte = pb + (((Req->BaseVa - 0x3000) >> 9) & 0x7ffffffff8)`.
4. Resolve `partition`: `0xe38d40` if `Req->Process == NULL`, else `0xe300c8[*(u16*)(*(u64*)(Req->Process+0x220)+0x4ae)]`.
5. Read PTE entry at `pte_ptr - 8` (where `pte_ptr = pb + ((Req->BaseVa >> 9) & 0x7ffffffff8)` if `Type == 5`, else `pte_ptr - 8`). Extract 40-bit `pfn = (entry >> 12) & 0xffffffffff`. Call `Req->NodeId = 0x254da0(pfn)`.
6. Fast path if `(r13d & 1) != 0` and `partition == 0xe38d40` and `0x2547e0(Req, pages) != 0`: decrement `*(u32*)(slot + 0x24)` clamped at `0` (node stride `0x4a8`, entry stride `0x30`, offset `0x13f + (Type==5 ? 1 : r12d)`) and return.
7. Cache-SLIST path if `(r13d & 2) != 0`: decrement per-node (`stride 0xdf80`) counters at `0x13f + r12d` and `0x3bd + 3*r12d` (clamped at `0`). Check cache depth `*(u16*)slist < max(*(u32*)(slist+0x28), max(0, *(i32*)(slist + 0x10 + 4 * *(u32*)(slist+0x20))))`:
   - If below cap and `Type == 5`: reconstruct canonical `page_va = (((pte_base_va << 25) - (pb << 25)) >> 16)`, store cookie `page_va ^ *(u64*)0xe37640` at `+0xfe0`, `r12d` at `+0xff8`. If `r12d == 1`, push `page_va + 0xff0` directly to SLIST (`0x6b72d0`) and return; else raise `cr8 = 2` (+ trace gate `0x4f50ec`), call `0x31acc0(pte_base_va, Flags)`, on nonzero push to SLIST and restore IRQL (`0x4f5088`); on zero fall through to cold chunk `0x6d54ae` (restore IRQL, call `0x343308` and `0x2ffe50`).
   - If below cap and `Type != 5`: pop SLIST node from `partition + 0x1c0` (`0x6b7290`); if empty, call `0x343308` + `0x2ffe50(0xe35f80, ...)`; if `r12d != 5`, call `0xa69650(Type, &val)` (bugcheck `0x1a(0x51542, ...)` if `< 0`); store `val` at `node+0x10`, call `0x4844e0`, push node back to `slist`, mark `*(u8*)(slist+0x2c) = 1` if nonzero, return.
8. Otherwise call `0x343308(partition, adj_pte, pages, Type, Req->OrigValue)` and `0x2ffe50((Type == 5) ? 0xe35f20 : 0xe35f80, adj_pte, count)`.

### 4.4 Quirks & Notes
- `QUIRK-MM-REL-0001`: Contains **4 DVRT `PTE_BASE` `movabs` slots** (`0x256a7e`, `0x256b8d`, `0x256be9`, `0x256d7b`) and **1 `sym=7` (`0x6c3a40`)** plus **cold chunk `0x6d54ae..0x6d54dc`**. Replace all 4 `movabs` slots with `pte_base()` reading `0xfc54c8`.
- `QUIRK-MM-REL-0002`: Note `0x256c80` uses `r12d = 1` when `Type == 5` in step 6, while `0x256d6c` uses `r12d` (`0` or `2`) in step 7.

---

## 5. Recommended Implementation Order
1. **First — expose `pte_base()` (`*(u64*)(nt_base + 0xfc54c8)`)** in `north_ntos_fast` (unblocks `0x245020`, `0x2455f0`, `0x256a30`, `0x2fbe80`).
2. **Second — `0x254da0` (`193 B`, `0` DVRT, `89` callers)**: smallest & hottest pure-Blood win (`104 B` frame eliminated!).
3. **Third — `0x350244` (`302 B`, `2× sym=7`, `5` args)**: unblocks `0x34f250` cleanly (needs `call_icall` only on non-default commit/decommit callback).
4. **Fourth — `0x2455f0` (`691 B`, `1× PTE_BASE`)**: eliminates `200 B` Blood frame in `s2_b01`/`s4_b04`; pair with `0x245020` once `pte_base()` lands.
5. **Fifth — `0x256a30` (`1,852 B`, `2` chunks, `4× PTE_BASE` + `1× sym=7`)**: eliminates `392 B` Blood frame in `s2_b01`/`s4_b04` (largest frame savings in this batch!).

## 6. Provenance & Uncertainties
- Compatibility matrix status: **spec-only (`not yet measured`)** — no Blood/Rust/script files modified in this pass.
- Build-specific offsets (`0xfc54c8`, `0xe2dc00`/`0xe2dc04`/`0xe2dc60`, `0xe2cb80`/`0xe2cb88`/`0xe2cb90`, `0xe37690`, `0xe38880`, `0xe35fe4`, `0xe37640`, `0xfc5080`, `0xfc6d3c`, `0xfc6f10`, `0xfceca8`, `0xfc6d60`, `KPRCB+0x8838`, `Partition+0xb8/+0xc0/+0x1c0`, `node` stride `0xdf80`/`0x4a8`) apply to Win11 26H2 `10.0.26100.9457`; re-verify on other builds.
- Exact sub-contracts of `0x256a30` helper callees (`0x2547e0`, `0x31acc0`, `0x4844e0`, `0xa69650`, `0x343308`, `0x2ffe50`) and `0x2455f0` callees (`0x244c7c`, `0x22fdf0`, `0x3e38f4`, `0x334670`, `0x244e0c`, `0x261790`) should be checked if reimplementing them rather than calling the existing native targets directly.

---

## 7. Addendum — Verified Field Offsets & Callee Signatures (`0x256a30` & `0x245020`)

### 7.1 `0x256a30` Step 6 — Exact `slot` Formula & `0x2547e0`
- `partition` (`rdi`): `&0xe38d40` when `Req->Process == 0`, else `*(u64*)(*(u64*)0xe300c8 + 8 * *(u16*)(*(u64*)(Req->Process + 0x220) + 0x4ae))`.
- `0x2547e0(Req, pages) -> u32`: tested as 32-bit `eax != 0`. (`pages` = `1` if `Type != 5`; else `0xfc6d3c>>12` if `Flags & 8`, `0xfc5080>>12` if `Flags & 1`, else `*(u8*)0xe35fe4`.)
- `r12d` entering step 6: `0` (`Type==5 && !(Flags&8)`), `2` (`Type==5 && (Flags&8)`), or `Type + 3` (`Type != 5`). **Step 6 overwrites `r12d = 1` when `Type == 5`** (step 6 always returns, so step 7 never sees this overwrite).
- Exact `slot` pointer (`partition == &0xe38d40`):
  - `slot = *(u64*)(partition + 0x10) + ((u64)Req->NodeId * 0x4a8 + 0x13f + (i64)r12d) * 0x30` *(equivalently `node_base + (0x13f + (i64)r12d) * 0x30`, since `0x4a8 * 0x30 == 0xdf80`)*.
- Counter update: **plain non-atomic `u32`** saturating decrement at **`*(u32*)(slot + 0x24)`** (subtract `1`; clamp to `0` if signed result `< 0`).

### 7.2 `0x256a30` Step 7 — Exact `slist` / Counter Formulas
- `node_base = *(u64*)(partition + 0x10) + (u64)Req->NodeId * 0xdf80`.
- `r12d` is the original value (`0` / `2` for `Type == 5`, `Type + 3` for `Type != 5`).
- First counter entry: `entry_13f = node_base + (0x13f + (i64)r12d) * 0x30`. **`*(u32*)(entry_13f + 0x24)`** — **plain non-atomic `u32`** saturating decrement (clamps signed `< 0` to `0`).
- `slist` header pointer: **`slist = node_base + (0x3bd + 3 * (i64)r12d) * 0x10`** (= `node_base + 0x3bd0 + (i64)r12d * 0x30`). **`*(u32*)(slist + 0x24)`** — **plain non-atomic `u32`** saturating decrement (clamps signed `< 0` to `0`).
- Depth check: `dyn = max(0, *(i32*)(slist + 0x10 + 4 * *(u32*)(slist + 0x20))) as u32`; `eff_cap = max(*(u32*)(slist + 0x28), dyn)` (unsigned); compared against `*(u16*)(slist + 0x00)` (zero-extended `Depth`). If `Depth >= eff_cap` and `r12d == 1` (`Type == -2`), resets `slist = node_base + 0x3bd0`, `r12d = 0`, and re-checks without re-decrementing.

### 7.3 `0x256a30` Step 7 / Step 8 — Exact Helper Args, `page_va`, Cold Chunk & IRQL Trace
- **`page_va` (`Type == 5`)**: `page_va = (i64)((pte_base_va << 25).wrapping_sub(pb << 25)) >> 16` (arithmetic `sar 16`), where `pte_base_va = pb + ((Req->BaseVa >> 9) & 0x7ffffffff8) - 8`. Writes `*(u64*)(page_va + 0xfe0) = page_va ^ *(u64*)0xe37640`, `*(u32*)(page_va + 0xff8) = r12d`.
- **IRQL trace gates** (guarded by `*(u32*)0xfc6d60 != 0`):
  - On raise (`cr8 = 2`): **`0x4f50ec((u8)saved_irql, 2)`**.
  - On lower (`cr8 = saved_irql`): **`0x4f5088(2, (u8)saved_irql)`** (reads live `cr8`, which is `2`).
- **Exact helper call signatures**:
  - `0x31acc0(pte_base_va, Req->Flags) -> u32`: if `!= 0`, pushes `page_va + 0xff0` via `0x6b72d0(slist, page_va + 0xff0)`, lowers IRQL, returns.
  - **Cold chunk `0x6d54ae..0x6d54dc`** (`0x31acc0 == 0`): calls `0x4f5088(2, saved_irql)` if `0xfc6d60 != 0`, restores `cr8 = saved_irql`, calls `0x343308(partition, adj_pte, pages, Type, Req->OrigValue)`, then jumps to `0x256e56` calling **`0x2ffe50(&0xe35f20, adj_pte, dyn)`**.
  - `0x6b7290(partition + 0x1c0) -> node*` (`ExpInterlockedPopEntrySList`): if `NULL`, calls `0x343308(...)` + `0x2ffe50(&0xe35f80, adj_pte, dyn)` and returns.
  - `0xa69650(Type, &val_qword) -> NTSTATUS` (skipped if `r12d == 5`): if `(i32)st < 0`, `KeBugCheckEx(0x1a, 0x51542, adj_pte, (i64)st, val_qword)`.
  - `0x4844e0(adj_pte + 8, pte_base_va + 8, &out_qword, &out_dword) -> u32` (after writing `*(u64*)(node + 0x10) = val_qword`).
  - `0x6b72d0(slist, node)` (`ExpInterlockedPushEntrySList`): if `0x4844e0` returned `!= 0`, sets `*(u8*)(slist + 0x2c) = 1`.
  - `0x343308(partition, adj_pte, pages, Type, Req->OrigValue)` (**5 args** — needs `call_va5`).
  - `0x2ffe50(desc_ptr, adj_pte, count_u32)`: `desc_ptr = (Type == 5) ? &0xe35f20 : &0xe35f80`; **`count_u32`** is **`dyn`** when arriving from step 7 (`Depth >= eff_cap`), cold chunk `0x6d54ae`, or empty SLIST pop; **`pages + 1`** when `Type == 5` and `(r13d & 2) == 0`; **`3`** when `Type != 5` and `(r13d & 2) == 0`.
  - *(Dead/defensive `r12d == 1` branch on `Type == 5`: `0x6b72d0(slist, page_va + 0xff0)` without raising IRQL.)*

### 7.4 `0x245020` — Exact `PoolCommitCtx` (`0x68 B`) Writes, Commit Dispatch & Shadow Bitmap
`ctx` lives at `[rbp - 0x69 .. rbp - 0x01]`, zeroed via `0x6c3a40(&ctx, 0, 0x68)` before populating:

| Offset | Width | Field | Exact Value Written |
|---:|---:|---|---|
| `+0x00` | `u64` | `BaseVa` | `va` (`*BaseAddressInOut` or `0x3e2a38` return) |
| `+0x08` | `u64` | `PageCount` | `((end_pte - start_pte_off) >> 3) + 1` (signed `sar 3`) |
| `+0x10..+0x3f` | `48 B` | sub-struct / `CommitCharge` | `0` |
| `+0x40` | `u64`/`u32` | `PoolKind` | `4` (qword store), overwritten to `5` (dword store) if `tier_flags & 0x100` |
| `+0x48` | `u64` | `Partition*` | `&0xe384c0`, overwritten to `&0xe38100` if `tier_flags & 0x100` |
| `+0x50` | `u64` | `EndPte` | `pb + (((va + size - 1) >> 9) & 0x7ffffffff8)` |
| `+0x58` | `u64` | `PendingAttach` | `0` |
| `+0x60` | `u32` | `NodeIndex` | `arg9` (`NodeIndex`) |
| `+0x64` | `u16` | `Flags` | `((mm_prot & 0x1f) << 3) \| ((AllocFlags & 0x40000000) ? 0x200 : 0) \| ((tier_flags & 0x100) ? 0x02 : ((AllocFlags & 0x20000000) ? 0x04 : 0))` |
| `+0x66` | `u8` | `EntryIrql` | entry `cr8` |
| `+0x67` | `u8` | `SavedIrql` | `0` (populated by `0x46ac10`) |

- **Exact charge-commit branch** (tested on low byte of `Ctx.Flags` `+0x64`):
  1. `Ctx.Flags & 0x02` (`tier_flags & 0x100`, i.e., `(Protect & 0x60) == 0 && Tier == 0`): `part_obj = *(u64*)(*(u64*)0xe300c8 + 8 * *(u16*)(Partition + 0xae))`; `ok = 0x29dbd0(part_obj, RegionSizeInOut, 1)`; `status = ok ? 0 : 0xc000009a`.
  2. Else `Ctx.Flags & 0x04` (`AllocFlags & 0x20000000`): `status = 0x2440c8(&ctx)`.
  3. Else: `status = 0x243e0c(&ctx)`.
- **`0xfc6f10` shadow bitmap**: `0x245020` does **not** write `0xfc6f10` directly; when `AllocFlags & 0x1000`, `*(u8*)0xfceca8 != 0`, and `size != 0`, it validates `va >= 0xffff800000000000` (else `0xc00000ef`), no wrap on `va + size` (else `0xc0000095`), `NodeIndex + 1 <= *(u16*)0xfc5000` (else `0xc00000f1`), and calls:
  - **`0x67d2f4(start_ptr, end_ptr, 0x8000)`** *(correction: 3rd arg is `ebx = 0x8000`, NOT `Protect`!)*, where:
    - `start_ptr = *(u64*)0xfc6f10 + ((va + 0x800000000000u64) >> 3)`
    - `end_ptr = *(u64*)0xfc6f10 + ((va - ((size - 1) & 7) + 0x800000000006u64 + size) >> 3)`
- **Exact `0x334448` / `0x334404` args**:
  - `0x334448(&va_or_trim, &size_or_trim, 0x8000)` (all 3 sites: failure rollback after `0x245439`, leading alignment trim, trailing alignment trim).
  - `0x334404(&local_va, &local_size, (AllocFlags & 0x2000) ? 0x8000 : 0x4000)` (rollback if `0x67d2f4` returns `< 0` and `va != 0`, or on `0xc00000ef`/`0xc0000095`/`0xc00000f1` when `va != 0`).
