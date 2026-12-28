# NT-MM-BOUNCE-FAST-0001 — Clean-room behavioral spec (Shared `0x7f(8)` native-bounce targets & `0x4245a0`)

Target binary: `/tmp/flex-corpus/ntoskrnl.exe` — Windows 11 26H2 `10.0.26100.9457` (`ImageBase: 0x140000000`, `SHA-256: d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`).  
Primary evidence class: `decompiler-derived` (read-only machine-code inspection; clean-room behavioral prose, tables, and state machines only — no copied pseudocode, no assembly dumps, no committed Microsoft artifacts).  
DVRT source: `LoadConfig + 0xE0` -> section `36` (`.reloc`), offset `0x66dc`, version `1`, size `0xfe60`, audited via `scripts/flex_pe_link.py` (`parse_pe_dvrt_bytes`, `parse_pe_dvrt_imm_rvas`) plus full walk of DVRT `sym` `3`, `4`, `5`, `7`, and `>= 0x10000`.

## Summary Matrix

| RVA | Probable Role | Direct `E8` Callers | Sec | Chunks / Total B | Verified `argc` (flag note) | Return | Native Frame | Base `.reloc` | DVRT (`bytes` / `imm`) | `[entry_rsp]`? | `preserve_rax`? | LTCG Volatile Pres. |
|---|---|---:|---|---:|---|---|---|---|---|---|---|---|
| `0x242cb4` | Segment-heap page-range commit/decommit | `4` | `.text` | 1 / `930 B` | **`7`** *(manifest said `stack_args>8`)* | `NTSTATUS` (`eax`) | `0xe0 B` (`7×push` + `sub rsp, 0xa0` + `0x8` save) | `0` | `2× sym=7` (`10 B` / `0`) | **No** | **No** | None observed (standard MS-x64 ABI) |
| `0x243770` | Segment-heap backend VA alloc / commit / free | `5` | `.text` | 1 / `394 B` | **`6`** *(manifest said `stack_args>8`)* | `NTSTATUS` (`eax`) | `0x90 B` (`push rbp` + `sub rsp, 0x80` + `0x8` save) | `0` | `0` (`0 B` / `0`) | **No** | **No** | None observed (standard MS-x64 ABI) |
| `0x245020` | Kernel pool/VA backing allocator & protect/commit | `7` | `.text` | **5 / `1,370 B`** *(chunk 0 is `83 B`)* | **`9`** *(genuinely `> 8`; slots 6 & 8 unused)* | `NTSTATUS` (`eax`) | `0x100 B` (`7×push` + `sub rsp, 0xc0` + `0x8` save) | `0` | `1× sym=7` + `1× movabs` (`13 B` / `1`) | **No** *(reads saved `arg1`/`arg2` from shadow space)* | **No** | None observed (standard MS-x64 ABI) |
| `0x34f250` | Segment-heap VS chunk resize / split / coalesce & page commit | `1` (`0x35427c`) | `.text` | 1 / `3,866 B` | **`6`** | `u32` (`eax`) | `0xa0 B` (`7×push` + `sub rsp, 0x60` + `0x8` ret) | `0` | `1× sym=7` (`5 B` / `0`) | **No** | **No** | None observed (standard MS-x64 ABI) |
| `0x4245a0` | ACPI fixed PM register write (table-driven `out` / indirect) | `23` | `.text` | 1 / `157 B` | **`5`** | `NTSTATUS` (`eax`) | `0x30 B` (`push rbx` + `sub rsp, 0x20` + `0x8` ret) | `0` | `1× sym=7` (`5 B` / `0`) | **No** | **No** | None observed (standard MS-x64 ABI) |

> **Stack-frame note:** Native frame column counts total displacement from caller `rsp` before `call` (`retaddr` + pushes + `sub rsp`). Note `0x242cb4` (`7` args) and `0x243770` (`6` args) do **not** actually exceed 8 positional arguments; all 4 callers of `0x242cb4` pass only `[rsp+0x20..0x30]`, and all 5 callers of `0x243770` pass only `[rsp+0x20..0x28]`. Only `0x245020` genuinely takes `9` positional slots (reading `[caller_rsp+0x40]`).

---

## 1. `sub_140242cb4` (`0x242cb4`) — Segment-Heap Page-Range Commit / Decommit

### 1.1 `.pdata` & DVRT Audit
- Single chunk `0x242cb4..0x243056` (`930 B`), section `.text`, `unwind=0x61408`, `flags=0`, `prolog=33`, `ncodes=13`, `freg=0`.
- **Base `.reloc`**: none (`0`).
- **DVRT**: `10 B` (`0` `movabs` slots) — two `sym=7` (`orig=0x6c3a40`, `bdd=0xa50`) zero-fill call sites at `0x242df1` and `0x242fa0`.

### 1.2 Signature & Exact Stack-Argument Mapping
Prologue saves 7 GPRs (`0x38 B`), sets `rbp = rsp - 0x0f` = `caller_rsp - 0x4f`. Therefore `[rbp + X] == caller [rsp + (X - 0x4f)]`.

| Arg | Location | `[rbp]` Slot | Type / Role |
|---:|---|---|---|
| `1` | `rcx` | — | `SegCtx*`: segment-heap segment context (`+0x00` `u32` negate-shift/flag? — `r14d = -*(u32*)rcx`, `+0x0d` low 3 bits = mode/level, `+0x14` `i16` offset to commit-counter block, `+0x28` 16-byte alloc/node descriptor, `+0x38` `HeapMgr*`) |
| `2` | `rdx` | — | `u64 BaseVa`: base virtual address of segment range |
| `3` | `r8d` | — | `u32 StartPageOffset`: page index offset into descriptor (used as `rbx`; `StartVa = BaseVa + (StartPageOffset << 12)`, word index `StartPageOffset >> 9`) |
| `4` | `r9d` | `[rbp+0x67]` (home) | `u32 PageCount`: number of 4 KB pages (`ByteSize = PageCount << 12`) |
| `5` | `[rsp+0x20]` | `[rbp+0x6f]` | `i32 DeltaPages`: positive = commit, `<= 0` = decommit (byte `[rbp+0x6f]` is overwritten to `0` and reused as an out-boolean local) |
| `6` | `[rsp+0x28]` | `[rbp+0x77]` | `u32 Flags`: bit `30` (`0x40000000`) = zero-fill committed memory; bit `29` (`0x20000000`) = internal large-page retry marker; value `0x8000` = special 1 MB aligned decommit path |
| `7` | `[rsp+0x30]` | `[rbp+0x7f]` | `u32 AllocFlags`: passed to `0x2432ac`; if `DeltaPages > 0`, `StartPageOffset == 0`, negated `*(u32*)SegCtx < 0x200000`, and `BaseVa > Aligned2MbBase`, bit `0` is ORed in unless bit `1` is already set |

- Return: `NTSTATUS` (`eax`). `preserve_rax`: **no**. Captures `[entry_rsp]`: **no**.
- Verified callers: `0x242042`, `0x34ce29`, `0x34cf38`, `0x356223` (all `.text`, all pass exactly 7 args).

### 1.3 Globals, Callees, and Sync Ops
- **Globals**: `0xe68618` (`.data`, segment-heap VA/manager descriptor table passed as `rcx` to `0x243490`, `0x3567c4`, `0x602890`).
- **Callees**:

| RVA | Export | Role / Args |
|---|---|---|
| `0x243234` | (internal) | `(i64 bytes, HeapMgr* mgr) -> u32 bool`: commit-limit check against `mgr+0x20` (fallback global `0xe28358`); invokes `0x2d1c8c(0x15, ...)` on failure if callback at `+0x08` non-null |
| `0x243490` | (internal) | `(0xe68618, aligned_2mb_va, out_32b_info*)`: populates 32-byte range descriptor (`+0x00` base, `+0x08` tier/type, `+0x0c` node, `+0x10` word-array ptr, `+0x18` = `0x10`) |
| `0x2432ac` | (internal) | `(SegCtx*, u16* state_word, i32 delta, u32 alloc_flags, u64* out_ctx, u8* out_bool) -> NTSTATUS`: atomic 16-bit `lock cmpxchg` update of state word (bits `10..0` count, bit `14` `0x4000` busy lock, bit `15` `0x8000` large-page flag); returns `0xc0000100` (fast/no backend call), `0xc0000101` (4 KB backend op), or `0xc0000102` (2 MB group promotion/decommit) |
| `0x6c3a40` | (internal, DVRT `sym=7`) | `memset(ptr, 0, len)` (×2 call sites: `0x242df0`, `0x242f9f`) |
| `0x243770` | (internal) | `(u64* va_inout, u64* size_inout, u64 zero=0, u32 flags, u32 protect, u8[16]* desc) -> NTSTATUS` (**6 args**; Section 2) |
| `0x334448` | (internal) | `(u64* va_inout, u64* size_inout, u32 flags) -> NTSTATUS`: decommit/free VA range |
| `0x3567c4` | (internal) | `(0xe68618, u64* aligned_1mb_va, u64* size) -> void`: special `Flags == 0x8000` decommit path |
| `0x602890` | (internal) | `(0xe68618, u64 cur_r15_va, u64 cur_size) -> void`: decommit path when descriptor byte `SegCtx+0x29` is in `2..=4` (`StartVa` + `ByteSize` normally, or `StartVa & ~0x1fffff` + `0x200000` after `0xc0000102`) |
| `0x485344` | (internal) | `(SegCtx*, u16* state_word, i32 delta, u32 success_bool, u64* ctx, u8 out_bool) -> void` (**6 args**): releases/finalizes state-word transition |

- **Sync ops**: `lock add qword` at `SegCtx + *(i16*)(SegCtx+0x14)` (commit pages) and `+0x08` (commit count, `+1` if `DeltaPages > 0` else `-1`). Zero `gs:`, zero `cr8`, zero `cli`/`sti`, zero `int`.

### 1.4 State Machine & Behavior
1. Save `zero_fill = arg6 & 0x40000000`; clear bit `30` in `flags`; zero local `ctx` (`u64`) and `out_bool` (`u8`).
2. If `DeltaPages > 0`, call `0x243234((i64)(DeltaPages << 12), *(SegCtx+0x38))`; if `0`, return `0xc000012d` (`STATUS_COMMITMENT_LIMIT`).
3. If `(*(u8*)(SegCtx+0x0d) & 7) >= 1`:
   - Zero 32-byte `info`, call `0x243490(0xe68618, BaseVa & ~0x1fffff, &info)`.
   - Compute `state_word = *(u64*)(info+0x10) + 2 * (StartPageOffset >> 9)`.
   - If `(i32)DeltaPages > 0`, `StartPageOffset == 0`, `(0u32.wrapping_sub(*(u32*)SegCtx)) < 0x200000` (unsigned `r14d`), and `BaseVa > (BaseVa & ~0x1fffff)` (unsigned — equivalent to `StartVa` here since `StartPageOffset == 0`): load `AllocFlags` from `[rbp+0x7f]` and OR bit `0` in unless bit `1` is already set. Otherwise `AllocFlags` is loaded unmodified from `[rbp+0x7f]`.
   Else `state_word = NULL` (and `AllocFlags` is loaded unmodified from `[rbp+0x7f]`).
4. Compute `StartVa = BaseVa + (StartPageOffset << 12)`, `ByteSize = PageCount << 12`; save original `flags` (without bit `30`) for retry; set `cur_va = StartVa`, `cur_size = ByteSize`, `cur_r15 = StartVa`.
5. **Main attempt loop** (re-entered at most once on large-page promotion failure):
   - If `state_word != NULL`: call `st = 0x2432ac(SegCtx, state_word, DeltaPages, AllocFlags, &ctx, &out_bool)`.
     - If `st == 0xc0000100`: `lock add qword [SegCtx + off], (i64)DeltaPages` (**page delta, NOT shifted by 12; `SegCtx + off + 8` is NOT modified on this fast path**); **then** if `zero_fill != 0`, `memset(StartVa, 0, ByteSize)`; return `0`.
     - If `st == 0xc0000102`: switch `cur_r15 = StartVa & ~0x1fffff`, `cur_va = cur_r15`, `cur_size = 0x200000`; set bit `29` (`0x20000000`) in `flags` if `(i32)DeltaPages > 0`, else restore saved `flags` (without bit `29` or bit `30`).
   - **Commit (`(i32)DeltaPages > 0`)**:
     - If `zero_fill != 0` and bit `29` not set: temporarily set bit `30` in `flags`.
     - Copy full 16-byte descriptor verbatim from `SegCtx + 0x28`; compute `protect = ((*(u32*)(*(SegCtx+0x38)+0x14) & 0x40000000) != 0) ? 0x40 : 0x04`.
     - Call `status = 0x243770(&cur_va, &cur_size, 0, flags, protect, &desc)`.
     - If `zero_fill != 0`, `(i32)status >= 0`, and bit `30` was not set in `flags`: `memset(StartVa, 0, ByteSize)`.
   - **Decommit (`(i32)DeltaPages <= 0`, including `DeltaPages == 0`)**:
     - Copy full 16-byte descriptor verbatim from `SegCtx + 0x28`.
     - If `flags == 0x8000`: compute `aligned_va = (cur_va.wrapping_add(0xfffff)) & !0xfffffu64` and `aligned_size = cur_size.wrapping_add(cur_va.wrapping_sub(aligned_va))` (i.e., `cur_size.wrapping_sub(aligned_va.wrapping_sub(cur_va))` — **no underflow guard; wraps mod `2^64`**). Store back to `cur_va`/`cur_size`. **Guard is solely `aligned_size != 0`**: if non-zero, call `0x3567c4(0xe68618, &cur_va, &cur_size)` (including if `aligned_size` wrapped); if `aligned_size == 0`, skip `0x3567c4`. In both cases `status = 0`.
     - Else if `((u8)desc[1]).wrapping_sub(2) <= 2` (`desc[1] in 2..=4`): call `0x602890(0xe68618, cur_r15, cur_size)` (where `cur_r15` is `StartVa` and `cur_size` is `ByteSize`, or `StartVa & ~0x1fffff` and `0x200000` if `st == 0xc0000102`); `status = 0`.
     - Else: call `status = 0x334448(&cur_va, &cur_size, flags)`.
   - If `state_word != NULL`:
     - If bit `14` (`0x4000`) of `*state_word` is set and `(i32)status >= 0` (signed 32-bit check):
       - `cnt_delta = ((i32)DeltaPages > 0) ? 1i64 : -1i64` (**`cmovle` — so `DeltaPages == 0` writes `-1`!**).
       - `lock add qword [SegCtx + off + 8], cnt_delta`, then `lock add qword [SegCtx + off], (i64)DeltaPages` (for `DeltaPages == 0`, adds `0`).
     - `ok_flag = (~(u32)status) >> 31` (`1` if `(i32)status >= 0`, else `0`). Call `0x485344(SegCtx, state_word, DeltaPages, ok_flag, &ctx, out_bool)`.
     - If bit `29` of `flags` is set, `(i32)status < 0`, and `(AllocFlags & 2) == 0`: clear bit `29` in `flags`, set bit `0` in `AllocFlags`, restore `cur_va = StartVa`, `cur_size = ByteSize`, `cur_r15 = StartVa`, and loop back to step 5.
6. Return `status`.

### 1.5 Quirks & Notes
- `QUIRK-MM-SEGH-0001`: `0xc0000100`, `0xc0000101`, `0xc0000102` are internal coordination statuses between `0x2432ac` and `0x242cb4` (exact hex contracts; do not conflate with public `ntstatus.h` text unless cross-checked).
- `QUIRK-MM-SEGH-0002`: `0x242cb4` relies on `0x243770` (6 args), `0x2432ac` (6 args), and `0x485344` (6 args) — all require `call_va6` when ported to pure Blood.
- `QUIRK-MM-SEGH-0003`: Notice `*(i16*)(SegCtx+0x14)` is **signed** relative to `SegCtx`, and `0x242ce1` negates `*(u32*)SegCtx` (`r14d`) as a signed-range limit compared unsigned against `0x200000` at `0x242f0f`.

---

## 2. `sub_140243770` (`0x243770`) — Segment-Heap Backend VA Alloc / Commit / Free

### 2.1 `.pdata` & DVRT Audit
- Single chunk `0x243770..0x2438fa` (`394 B`), section `.text`, `unwind=0x614c0`, `flags=0`, `prolog=30`, `ncodes=12`, `freg=0`.
- **Base `.reloc`**: none (`0`). **DVRT**: none (`0 B`, `0 imm`).

### 2.2 Signature & Exact Stack-Argument Mapping
Prologue pushes `rbp` (`0x08 B`) after `retaddr` (`0x08 B`): `rbp = caller_rsp - 0x10`. Therefore `[rbp + X] == caller [rsp + (X - 0x10)]`.

| Arg | Location | `[rbp]` Slot | Type / Role |
|---:|---|---|---|
| `1` | `rcx` | — | `u64* BaseAddressInOut` |
| `2` | `rdx` | — | `u64* RegionSizeInOut` |
| `3` | `r8` | — | `u64 Alignment` (forwarded to `0x245020` / `0x356b10`) |
| `4` | `r9d` | — | `u32 AllocFlags` (`0x2000` = `MEM_RESERVE` / 1 MB aligned alloc via `0x356b10`; bit `30` `0x40000000` = zero-fill after `0x602814`) |
| `5` | `[rsp+0x20]` | `[rbp+0x30]` | `u32 Protect` (e.g., `0x04` or `0x40`) |
| `6` | `[rsp+0x28]` | `[rbp+0x38]` | `u8[16]* Descriptor`: `[+0x00]` `u64` packed bytes (`byte 1` = tier/type, `byte 2` = flags/subnode, `byte 3` = `node + 1` or `0` for `-1`, `byte 0` bit `3` = extended flag), `[+0x08]` `u64` context ptr |

- Return: `NTSTATUS` (`eax`). `preserve_rax`: **no**. Captures `[entry_rsp]`: **no**.
- Verified callers: `0x242e7f`, `0x35557b`, `0x4b49ba`, `0x6019a4`, `0x6019d8` (all `.text`, all pass 6 args).

### 2.3 Globals, Callees, and Sync Ops
- **Globals**: `0xe68618` (`.data`, passed as `rcx` to `0x356b10` and `0x602814`).
- **Callees**:
  - `0x356b10` (`.text`, internal): `(0xe68618, u64* size_inout, u64 align, UnpackedDesc24* desc) -> u64 va` — receives the **full 24-byte unpacked descriptor** (`+0x00` `i32 node`, `+0x04` `u32 tier`, `+0x08` `u32 arg9`, `+0x0c` `u32 ext_bit`, `+0x10` `u64 ctx_ptr`), NOT just `u32* node` (returns `NULL` -> `0xc000009a` `STATUS_INSUFFICIENT_RESOURCES`).
  - `0x602814` (`.text`, internal): `(0xe68618, u64 base_va, u64 aligned_size, u32 protect) -> NTSTATUS`.
  - `0x6b8930` (`.text`, internal): `memset_zero(void* ptr, u64 size)` (SIMD zero-fill; reads feature flag `0xe28368` bit `1`).
  - `0x245020` (`.text`, internal): **9-arg** backing allocator (Section 3).
- **Special CPU / sync ops**: none (`0` `gs:`/`cr8`/`cli`/`sti`/`lock`/`int`/`movabs`).

### 2.4 Behavioral Specification
1. Unpack `Descriptor` (16 bytes) into local 24-byte struct `unpacked`:
   - `+0x00` (`i32`): `node = (byte[3] == 0) ? -1 : (u32)byte[3] - 1`
   - `+0x04` (`u32`): `tier = (u32)byte[1]`
   - `+0x08` (`u32`): `arg9 = (u32)byte[2]`
   - `+0x0c` (`u32`): `ext_bit = (byte[0] & 0x08) ? 1 : 0`
   - `+0x10` (`u64`): `ctx_ptr = *(u64*)(Descriptor + 0x08)`
   *(Note: `ext_bit` and `ctx_ptr` are not inspected inside `0x243770`; they are forwarded strictly inside `&unpacked` to `0x356b10` on the `AllocFlags == 0x2000` path, and are NOT passed to `0x602814` or `0x245020`.)*
2. Load `raw_size = *RegionSizeInOut`.
3. **Reserve path (`AllocFlags == 0x2000`)**:
   - Compute `rem = raw_size.wrapping_sub(1) & 0xfffff`, `rounded_size = raw_size.wrapping_sub(rem).wrapping_add(0xfffff)` (wrapping mod `2^64`, so **`0 -> 0`**, `1 -> 0x100000`, `0x100000 -> 0x100000`).
   - Call `va = 0x356b10(0xe68618, &rounded_size, Alignment, &unpacked)`.
   - If `va == 0`, return `0xc000009a` (`STATUS_INSUFFICIENT_RESOURCES`).
   - Store `*RegionSizeInOut = rounded_size`, `*BaseAddressInOut = va`, return `0`.
4. **4 KB commit / alloc path (`AllocFlags != 0x2000`)**:
   - Compute `rem = raw_size.wrapping_sub(1) & 0xfff`, `rounded_size = raw_size.wrapping_sub(rem).wrapping_add(0xfff)` (wrapping mod `2^64`, so **`0 -> 0`**, `1 -> 0x1000`, `0x1000 -> 0x1000`).
   - **Sub-path A (`((u8)desc[1]).wrapping_sub(2) <= 2`, i.e. `tier in 2..=4`)**:
     - Call `st = 0x602814(0xe68618, *BaseAddressInOut, rounded_size, Protect)`.
     - If `(i32)st < 0` (signed 32-bit test), return `st`.
     - If `AllocFlags` bit `30` (`0x40000000`) is set, call `0x6b8930(*BaseAddressInOut, rounded_size)`.
     - Store `*RegionSizeInOut = rounded_size`, return `0`.
   - **Sub-path B (all other `tier`)**:
     - Call `st = 0x245020(BaseAddressInOut, &rounded_size, Alignment, AllocFlags, Protect, undef, tier, undef, arg9)` (exact 9 slots: `rcx=BaseAddressInOut`, `rdx=&rounded_size`, `r8=Alignment`, `r9d=AllocFlags`, `[rsp+0x20]=Protect`, `[rsp+0x28]=unset`, `[rsp+0x30]=(u32)desc[1]`, `[rsp+0x38]=unset`, `[rsp+0x40]=(u32)desc[2]`).
     - If `(i32)st < 0` (signed 32-bit test), return `st`.
     - Store `*RegionSizeInOut = rounded_size`, return `0`.

### 2.5 Quirks & Notes
- `QUIRK-MM-SEGH-0004`: Note that `0x243770` **leaves stack slots `[rsp+0x28]` (arg6) and `[rsp+0x38]` (arg8) unset** when calling `0x245020`, matching `0x245020`'s exact unused/overwritten slots.
- **Note on rounding (corrected)**: `raw_size.wrapping_sub(raw_size.wrapping_sub(1) & mask).wrapping_add(mask)` maps **`0 -> 0`** (wrapping unsigned arithmetic: `(0 - 0xfff) + 0xfff == 0`), matching standard `(raw_size + mask) & !mask` for non-wrapping sizes.

---

## 3. `sub_140245020` (`0x245020`) — Kernel Pool / VA Backing Allocator & Protect/Commit

### 3.1 `.pdata` & DVRT Audit (5 Chained Chunks!)
| Chunk | Range | Size | Unwind RVA | Flags / Chain |
|---:|---|---:|---|---|
| 0 | `0x245020..0x245073` | `83 B` | `0x6166c` | root (`prolog=33`, `ncodes=9`, `freg=0`) |
| 1 | `0x245073..0x2454f6` | `1,155 B` | `0x61684` | chained -> `0x245020..0x245073` |
| 2 | `0x2454f6..0x245500` | `10 B` | `0x6169c` | chained -> `0x245020..0x245073` |
| 3 | `0x245500..0x245547` | `71 B` | `0x616ac` | chained -> `0x245020..0x245073` |
| 4 | `0x6d530e..0x6d5341` | `51 B` | `0x616c0` | chained -> `0x245020..0x245073` *(cold tail inside `strncpy` region)* |

Total: **`1,370 B` across `5` chunks** (section `.text`).
- **Base `.reloc`**: none (`0`).
- **DVRT**: `13 B` (`1` `movabs` slot):
  - `0x2450ce` (`5 B`): `sym=7` (`orig=0x6c3a40`, `bdd=0xa50`) — zero-fill of 0x68-byte local struct at `0x2450cd`.
  - **`0x245141` (`8 B`): `sym=0xfffff68000000000` (`movabs rdx, PTE_BASE`!)** — **MUST be relocated dynamically via DVRT / kernel `PTE_BASE`, NOT hardcoded!**
- Fixed non-DVRT `movabs` masks (pure constants): `0x7ffffffff8` (PTE offset mask), `0x800000000000` (user/kernel split), `0x800000000006`, `-0x800000000000` (`0xffff800000000000`).

### 3.2 Signature & Exact Stack-Argument Mapping
Prologue saves `rcx` -> `[entry_rsp+0x08]`, `rdx` -> `[entry_rsp+0x10]`, pushes 7 GPRs (`0x38 B`), sets `rbp = rsp - 0x07` = `caller_rsp - 0x47`. Therefore `[rbp + X] == caller [rsp + (X - 0x47)]`.

| Arg | Location | `[rbp]` Slot | Type / Role |
|---:|---|---|---|
| `1` | `rcx` | `[rbp+0x47]` (home) | `u64* BaseAddressInOut` (read at entry, written back on success) |
| `2` | `rdx` | `[rbp+0x4f]` (home) | `u64* RegionSizeInOut` (read at entry, written back on success) |
| `3` | `r8` | — | `u64 Alignment` (`0` coerced to `1`) |
| `4` | `r9d` | — | `u32 AllocFlags`: `0x2000` (`MEM_RESERVE`), `0x1000` (`MEM_COMMIT`), `0x20000000` (large-page flag; if both `0x20000000` and `0x1000` are set, `Protect` is forced to `3`), `0x40000000` (zero-fill bit passed via bit `30` -> `0x200` in internal desc) |
| `5` | `[rsp+0x20]` | `[rbp+0x67]` | `u32 Protect` (Win32 `PAGE_*`; `bit 5|6` `0x60` selects execute-pool `0x80` vs non-exec `0x40`/`0x100`) |
| `6` | `[rsp+0x28]` | `[rbp+0x6f]` | *unused* (never read in any of the 5 chunks) |
| `7` | `[rsp+0x30]` | `[rbp+0x77]` | `u32 Tier` (0 = default `0x100`/`0x80`, nonzero = `0x40`/`0x80` pool tag/kind; `0x245326` shifts bit 8 -> bit 0 OR `4`) |
| `8` | `[rsp+0x38]` | `[rbp+0x7f]` | *unused on input* (unconditionally overwritten with `*RegionSizeInOut` at `0x24508d`) |
| `9` | `[rsp+0x40]` | `[rbp+0x87]` | `u32 NodeIndex` (`node + 1` checked against `1..=*(u16*)0xfc5000`; fails with `0xc00000f1` `STATUS_INVALID_PARAMETER_3` if `0` or `> max`) |

- Return: `NTSTATUS` (`eax`). `preserve_rax`: **no**. Captures `[entry_rsp]`: **no** (reads saved `rcx`/`rdx` from caller shadow space).
- Verified callers (`7` total): `0x243844`, `0x2b36d9`, `0x2b373d`, `0x357339`, `0x602ac0`, `0x603e9a`, `0x603ef3`.

### 3.3 Globals, Callees, and Sync / Special Ops
- **Globals**:
  - `0xfc5000` (`ALMOSTRO`, `u16`): max NUMA node count check (`node + 1 <= *(u16*)0xfc5000`).
  - `0xe384c0` (`.data`): default system/pool VA partition descriptor (when `tier_flags & 0x100 == 0`).
  - `0xe38100` (`.data`): alternate partition descriptor (when `tier_flags & 0x100 != 0`; `+0xae` `u16` node/partition index).
  - `0xe300c8` (`.data`, `void**`): partition pointer table indexed by `*(u16*)(0xe38100 + 0xae)`.
  - `0xfceca8` (`ALMOSTRO`, `u8`): global feature flag enabling post-commit zero/attribute call `0x67d2f4`.
  - `0xfc6f10` (`ALMOSTRO`, `u64`): base address of bitmap/tracking array indexed by `(va + 0x800000000000) >> 3`.
- **Callees**:
  - `0x6c3a40` (`sym=7`): `memset(&ctx, 0, 0x68)`.
  - `0x3e2a38`: `(0, kind=4|((tier_flags>>8)&1), size, node) -> u64 va` (returns `0` -> `0xc0000017` `STATUS_NO_MEMORY`).
  - `0x245550`: `(u32 protect) -> i32 mm_prot` (table lookup at `0x3b020`/`0x3b030`; valid bitmask `0x1000052` = `{1, 4, 6, 24}`, else `KeBugCheckEx(0x1a, 0x5300, va, size, protect)`).
  - `0x29dbd0`: `(partition_obj, &size, 1) -> u32 bool` (charge commit; `0` -> `0xc000009a`).
  - `0x2440c8` / `0x243e0c`: `(ctx*) -> NTSTATUS` (commit backing for bit `29` large-page / normal commit when `ctx_flags & 2 == 0`).
  - `0x2455f0`: `(ctx*) -> NTSTATUS` (PTE commit/fill; NOTE: `0x2455f0` itself also contains a hardcoded `0xfffff68000000000` `movabs`).
  - `0x334448` / `0x334404`: free/release reserved VA range on failure or alignment trim.
  - `0x67d2f4`: `(u64 start_entry, u64 end_entry, u32 flags = 0x8000) -> NTSTATUS` (NOTE: reads `cr8` and contains `0xfffff68000000000` `movabs`).
  - `0x4fd130` (`KeBugCheckEx`): `(0x1a, 0x5300, va, size, protect)`.
- **Special CPU ops**: `mov rax, cr8` (at `0x245118`, recorded into `ctx+0x66`). Zero `gs:`, zero `cli`/`sti`, zero `lock`, zero `int`.

### 3.4 Behavior Summary
1. Coerce `align = (Alignment == 0) ? 1 : Alignment`. If `(AllocFlags & 0x20001000) == 0x20001000`, force `Tier = 3` (chunk 2 `0x2454f6`).
2. Load `size = *RegionSizeInOut`. If `AllocFlags` bit `13` (`0x2000`) is set, round `size` up to `2 MB` (`0x200000`); if `align > 0x200000`, add `align` (headroom for manual alignment after reserve).
3. Choose `tier_flags`: if `(Protect & 0x60) != 0`, `0x80` (if `Tier != 0`) else `0x40`; else `0x40` (if `Tier != 0`) else `0x100`.
4. Zero `0x68`-byte local `ctx`. Validate `(NodeIndex + 1) != 0` and `(NodeIndex + 1) <= *(u16*)0xfc5000`; else return `0xc00000f1`.
5. **Reserve (`AllocFlags & 0x2000`)**: call `va = 0x3e2a38(0, ((tier_flags>>8)&1)|4, size, NodeIndex)`; if `0`, return `0xc0000017`.
6. **Commit (`AllocFlags & 0x1000`)**: record `cr8`, compute first/last PTE via **DVRT-patched `PTE_BASE`** (`0x245141`) and page count, call `0x245550(Protect)` (bugcheck `0x1a(0x5300, ...)` if invalid), fill partition (`0xe38100` vs `0xe384c0`), charge commit (`0x29dbd0` or `0x2440c8` or `0x243e0c`), call `0x2455f0(&ctx)`. On failure when `AllocFlags & 0x2000`, free reserved VA via `0x334448` (chunk 3 `0x245500`); else zero `va` and round `size` up to `4 KB`.
7. If `AllocFlags & 0x2000` and succeeded: align `va` up to `align`, trim leading and trailing `2 MB`-rounded slack via `0x334448`.
8. If `AllocFlags & 0x1000`, `*(u8*)0xfceca8 != 0`, and `size != 0`: verify `va >= 0xffff800000000000` (else `0xc00000ef`), no wrap on `va + size` (else `0xc0000095`, chunk 4 `0x6d530e`), `node + 1 <= *(u16*)0xfc5000` (else `0xc00000f1`), and call `0x67d2f4`. On error, release `va` via `0x334404` if non-null.
9. Write `*BaseAddressInOut = va`, `*RegionSizeInOut = size`, return `status`.

### 3.5 Quirks & Notes
- `QUIRK-MM-BACK-0001`: **DVRT-patched `PTE_BASE` at `0x245141`** — native bounce works only when DVRT relocates `0x245141`, and any pure-Blood port **must** read `PTE_BASE` dynamically (and verify `0x2455f0` / `0x67d2f4` `PTE_BASE` handling too).
- `QUIRK-MM-BACK-0002`: Chained cold chunk `0x6d530e..0x6d5341` sits far from chunk 0 inside `.text` near `strncpy`.
- `QUIRK-MM-BACK-0003`: When `0x245020` calls `KeBugCheckEx(0x1a, 0x5300, ...)` at `0x245460`, `r8` is not reloaded at `0x24544e` (it retains the current `va` value from `0x2450f6`/`0x24532e`).

---

## 4. `sub_14034f250` (`0x34f250`) — Segment-Heap VS Chunk Resize / Split / Coalesce & Commit

### 4.1 `.pdata` & DVRT Audit
- Single chunk `0x34f250..0x35016a` (`3,866 B`), section `.text`, `unwind=0x7a48c`, `flags=0`, `prolog=20`, `ncodes=12`, `freg=0`.
- **Base `.reloc`**: none (`0`).
- **DVRT**: `5 B` (`0` `movabs` slots) — single `sym=7` (`orig=0x6b77f0`, `bdd=0xa18`, **`_guard_dispatch_icall`**) at **`0x350115`**.

### 4.2 Exact Custom-ABI Callee Identification
- **`0x6b77f0` (`_guard_dispatch_icall`, DVRT `sym=7`, `bdd=0xa18`)** is the **sole custom-ABI callee** of `0x34f250`.
  - Custom ABI: indirect target function pointer is passed in **`rax`** alongside standard MS-x64 `(rcx, rdx, r8, r9)`.
  - At `0x34febb..0x34fee6` / `0x350114`, `0x34f250` decodes `CommitRoutine = *(u64*)(VsCtx+0x20) ^ VsCtx ^ HeapKey` (`0xe28340`).
    - Fast path: if `CommitRoutine == 0x140241820`, calls `0x241820` directly (standard MS-x64: `(SegCtx, page_va, page_size, 0) -> NTSTATUS`).
    - Fallback: calls `0x6b77f0` with `rax = CommitRoutine`, `(rcx, rdx, r8, r9) = (SegCtx, page_va, page_size, 0)`.
- Note: helper `0x350244` (called by `0x34f250` at `0x34fcdc`) has **two** identical `0x6b77f0` sites: `CommitRoutine != 0x140241820` and `DecommitRoutine` (`VsCtx+0x28`) `!= 0x1402404c0`.
- All other callees of `0x34f250` (`0x34e1e0`, `0x34db40`, `0x34f18c`, `0x34c040`, `0x2408f0`, `0x350244`, `0x350378`, `0x241820`) use standard MS-x64 ABI.

### 4.3 Signature & Exact Stack-Argument Mapping
Prologue pushes 7 GPRs (`0x38 B`) + `sub rsp, 0x60` -> `rsp = caller_rsp - 0xa0`. Only **1 caller** exists: `0x35427c` (in `sub_140354108`, already specced in `NT-MM-VS-FAST-0001.md`).

| Arg | Location | Type / Role |
|---:|---|---|
| `1` | `rcx` | `VsCtx*` (`+0x03` `u8` lock-wait flag, `+0x04` bit `0` = split/coalesce alignment mode, `+0x05` bit `0` = lock-free/skip-lock flag, `+0x06` `i16` offset to committed-page counter [else `+0x58`], `+0x08` encoded `SegCtx*`, `+0x20` encoded `CommitRoutine`, `+0x28` encoded `DecommitRoutine`, `+0x50` `u64` committed-unit total, `+0x58` fallback page counter) |
| `2` | `rdx` | `LockCtx*` (`+0x08` subseg-lock state, `+0x10` `RTL_RB_TREE FreeChunkTree` root/encoded bit) |
| `3` | `r8` | `VsSubseg*` (`+0x10` `u64 CommitBitmap`, `+0x18` `u32` subseg lock, `+0x20` `u16` total size in 16 B units, `+0x30` start of chunks) |
| `4` | `r9` | `VsChunk*` (16-byte header; `hdr+0x00` encoded `[u16 prev_size | u16 cur_size | u8 flags | u8 mem_cost | u16 ...]` XORed with `chunk_addr ^ HeapKey`; `hdr+0x08` RB-tree node or page offset) |
| `5` | `[rsp+0x20]` | `u32 ReqUnits` (16-byte allocation units requested; returned unchanged as `eax` on success, or updated if trailing < `0x20 B` fragment is absorbed) |
| `6` | `[rsp+0x28]` | `u64 CallerLockArg` (forwarded to `0x34c040` / `0x2408f0` when releasing/reacquiring subseg/VS lock around commit callbacks) |

- Return: `u32` (`eax` = allocated unit count). `preserve_rax`: **no**. Captures `[entry_rsp]`: **no**.

### 4.4 Globals & Callees
- **Globals**: `0xe28340` (`u64` `HeapKey`; `0xe28342` is the high 16-bit word of the low dword).
- **Callees**:
  - `0x34e1e0` (`RtlRbRemoveNode`): removes `chunk+0x08` from `LockCtx+0x10`.
  - `0x34db40` (`RtlRbInsertNodeEx`): inserts split remainder / coalesced chunk back into `LockCtx+0x10` (handles both plain and XOR-encoded RB links on `byte [tree+0x08] & 1`).
  - `0x34f18c`: `(VsCtx*, VsSubseg*, u32 page_count) -> u32 bool`: checks whether newly committed pages fit within dynamic commit threshold.
  - `0x34c040`: `(u8 flag, CallerLockArg_or_stack_lock*)`: releases VS/subseg push lock.
  - `0x2408f0`: `(u32* lock, u8 flag, u64* out_lock_ctx)`: acquires VS/subseg lock (raises IRQL to `DISPATCH_LEVEL` when `flag != 0`; `cr8`).
  - `0x241820`: `(SegCtx*, u64 page_va, u32 page_size, 0) -> NTSTATUS`: default VS page-commit callback.
  - `0x6b77f0` (`_guard_dispatch_icall`, DVRT `sym=7`): fallback indirect call with `rax = CommitRoutine`.
  - `0x350244`: `(VsCtx*, VsSubseg*, u64 page_mask, u32 page_count, u32 is_commit) -> NTSTATUS` (**5 args**): commits or decommits page bitmap range under lock.
  - `0x350378`: `(VsCtx*, VsSubseg*)`: unlinks fully freed subsegment (note: calls `int 0x29` `FAST_FAIL_CORRUPT_LIST_ENTRY = 3` on corrupt XOR list links!).

### 4.5 Behavior & State Machine Summary
1. Decode `orig_units` from `chunk+0x02 ^ (chunk>>16) ^ HeapKey_w1`. Remove `chunk+0x08` from `LockCtx+0x10` via `RtlRbRemoveNode`.
2. Decrement subseg page-usage counter (`lock add [VsCtx + off + 0x20], delta`, or plain `add [VsCtx+0x58], delta` when `*(i16*)(VsCtx+0x06) == 0`).
3. Compute split remainder `rem = orig_units - ReqUnits`. If `rem != 0` and `(VsCtx+0x04 & 1) != 0`, align split boundary against 4 KB page end: if remaining tail < `0x20 B` (`2` units), fold it into `ReqUnits`; if `0x20..0x3f B` (not `0x20`), shift 1 unit from `rem` into `ReqUnits`.
4. Compute page bitmap mask `need_mask` covering `[chunk_start, chunk_end)` (plus `0x20 B` header when splitting).
5. **If uncommitted pages exist (`(need_mask & ~subseg->CommitBitmap) != 0`)**:
   - Mark `chunk+0x08` bit `9` (`0x200`, in-transition).
   - Release lock (`0x34c040`) unless `VsCtx+0x05 & 1`, acquire subseg lock (`0x2408f0`) unless `VsCtx+0x05 & 1`.
   - Call `CommitRoutine(SegCtx, first_uncommitted_page_va, span_bytes, 0)` (direct `0x241820` fast path, else `0x6b77f0` with `rax = CommitRoutine`).
   - On success: `subseg->CommitBitmap |= span_mask`, `lock add [VsCtx+0x50], popcnt(need_mask)`.
   - Swap locks back; clear bit `9`. On commit failure, restore whole chunk to RB tree (`rem = 0`, `ReqUnits = orig_units`).
6. Rewrite allocated chunk header (`size`, `flags`, `mem_cost`, `prev_size`) XOR-encoded with `chunk_addr ^ HeapKey`.
7. If `rem == 0`: return `ReqUnits`.
8. **Split / coalesce remainder (`rem != 0`)**: write remainder header at `chunk + (ReqUnits << 4)`. If `ReqUnits == 0` (commit failed path), loop coalescing backward (via `prev_size`) and forward (up to 2 neighbors when `VsCtx+0x04 & 1`), removing neighbors from RB tree, updating page counters, and committing/decommitting interior pages via `0x350244` if `0x34f18c` permits.
9. If coalesced remainder equals `subseg->TotalUnits`, call `0x350378(VsCtx, subseg)` and return `ReqUnits`.
10. Otherwise, if `VsCtx+0x04 & 1` and chunk header crosses alignment boundary, emit a `0x20 B` padding/sentinel header, compute free page diff, update page counter, rewrite encoded header, and insert remainder into `LockCtx+0x10` via `RtlRbInsertNodeEx` (plain or XOR-encoded walk). Return `ReqUnits`.

### 4.6 Quirks & Notes
- `QUIRK-MM-VS-0001`: **XOR-encoded chunk headers & RB-tree links** depend on global `HeapKey` (`0xe28340`); note `0x34f250` uses `popcnt`, `bsf`, and `bsr` hardware instructions.
- `QUIRK-MM-VS-0002`: **Pure-Blood porting** requires `call_icall(fn_ptr, a, b, c, d)` (or a tiny native trampoline passing `fn_ptr` in `rax` to `0x6b77f0`) **only** for the rare fallback `CommitRoutine != 0x241820`; `0x241820` itself is standard MS-x64. Also requires `call_va5` for `0x350244`.

---

## 5. `sub_1404245a0` (`0x4245a0`) — ACPI Fixed PM Register Write

### 5.1 `.pdata` & DVRT Audit
- Single chunk `0x4245a0..0x42463d` (`157 B`), section `.text`, `unwind=0x9f818`, `flags=0`, `prolog=6`, `ncodes=6`, `freg=0`.
- **Base `.reloc`**: none (`0`).
- **DVRT**: `5 B` (`0` `movabs` slots) — single `sym=7` (`orig=0x6b77f0`, `bdd=0xa18`, `_guard_dispatch_icall`) at `0x424637`.

### 5.2 Signature & Behavior
- `NTSTATUS sub_1404245a0(int32_t RegIndex, uint32_t Offset, const void *Buffer, uint32_t Length, uint32_t *OutBytesWritten)` (`argc = 5`, `preserve_rax = no`, `[entry_rsp] = no`, native frame `0x30 B`).
- **Global table**: `0xf8f480` (`.data` BSS, stride **`0x30` / 48 bytes** per ACPI fixed register entry):
  - `+0x00` (`u8`): enabled/populated flag (checked by callers before calling `0x4245a0`).
  - `+0x08` (`u64`): base I/O port or MMIO address.
  - `+0x18` (`u32`): register access width in bytes (`1`, `2`, or `4`).
  - `+0x28` (`u64`): write callback pointer.
- **Fast-path helper `0x40bab0`** (`.text`, `HalpAcpiPortWrite`): 1/2/4-byte I/O port write (`out dx, al` / `out dx, ax` / `out dx, eax`) taking `(u16 port, u32 width, const void *buf) -> NTSTATUS` (`0` or `0xc0000001`).
- **Steps**:
  1. Index `entry = &0xf8f480[RegIndex]` (signed `RegIndex` multiplied by `48`).
  2. Read `width = *(u32*)(entry + 0x18)`. If `width > Length` (unsigned), return `0xc0000023` (`STATUS_BUFFER_TOO_SMALL`).
  3. Compute `addr = *(u64*)(entry + 0x08) + (u64)Offset`.
  4. Load `fn = *(u64*)(entry + 0x28)`.
     - If `fn == 0x14040bab0`: inline `out dx, al` (`width == 1`, at `0x4245ee`), `out dx, ax` (`width == 2`, at `0x424621`), or `out dx, eax` (`width == 4`, at `0x424632`) to `dx = (u16)addr`; any other width skips the write.
     - Else: indirect call via `0x6b77f0` (`_guard_dispatch_icall`) with `rax = fn`, `(rcx = addr, edx = width, r8 = Buffer, r9 = &0x40bab0)`.
  5. If `OutBytesWritten != NULL`, write `width` to `*OutBytesWritten`.
  6. Return `0`.

### 5.3 Caller Inventory & Assessment of `rip = flex_nr_0_4245a0+0x58`
- **Confirmed callers (`23` total in `.text` + `PAGELK`)**:
  - `RegIndex = 0` (`PM1a_STS`) / `3` (`PM1b_STS`): e.g. `0x55b6a3`/`0x55b6c6` (clears bit `0x0400`, `RTC_STS`), `0x56aa9d`/`0x56aabc` (clears `0x8000`, `WAK_STS`), `0x546541`/`0x546560` (`HalReturnToFirmware`).
  - `RegIndex = 1` (`PM1a_CNT`) / `4` (`PM1b_CNT`): e.g. `0x56abc9`/`0x56ac1e` (writes sleep/SLP_TYP bits), `0x5465e0`/`0x546639` (`HalReturnToFirmware`).
  - `RegIndex = 8` (`RESET_REG`): `0x5462e8` (`HalReturnToFirmware` writes 1-byte reset value from `0xfc11a0` right before `KeStallExecutionProcessor(500)` and legacy port `0x64 <- 0xfe` reset!).
- **Is `outb` expected or a bug/trap trigger?**
  - **Expected hardware I/O**, **not** a trap/bugcheck instruction.
  - **Offset discrepancy note (explicit uncertainty):** In native `ntoskrnl.exe`, the 1-byte `out dx, al` sits at **`0x4245a0 + 0x4e` (`0x4245ee`)**, followed by `nop` (`+0x4f`), `mov rcx, [rsp+0x50]` (`+0x50`), `test rcx, rcx` (`+0x55`), and `je` (`+0x58`, `0x4245f8`). Native `0x4245a0` cannot trigger `#DF` via a register write or `je` at `+0x58` by itself. Two possibilities explain `rip = flex_nr_0_4245a0+0x58` in `v64` `s2_b03` / `s4_b04`:
    1. `flex_nr_0_4245a0` wrapper/relocation shifted `outb` forward by ~10 bytes relative to native `+0x4e` (so `+0x58` is literally the instruction immediately following `outb`), and QEMU/SMM/interrupt/reset activity or a nearly-exhausted stack latched `#DF` right after `outb`; or
    2. An asynchronous interrupt/SMI/reset arrived immediately after `outb` (and pushed an interrupt frame across the guard page). **Recommend inspecting the `s2_b03`/`s4_b04` caller frame below `0x4245a0` (and verifying `flex_nr_0_4245a0`'s `llvm-objdump`)** to confirm whether `0x5462e8` (`HalReturnToFirmware` reset path) vs. a normal `PM1` write was executing and whether `outb` was simply the last committed instruction before `#DF`.

---

## 6. Recommended Implementation Order & Deferral Notes

1. **First — `0x243770` (`394 B`, 0 DVRT, 6 args):** Smallest bounce target in the `0x242cb4 -> 0x243770 -> 0x245020` chain. Needs only `call_va9` (or native trampoline) for `0x245020` on the non-`0x2000`, non-`tier 2..4` path.
2. 2. **Second — `0x242cb4` (`930 B`, `2× sym=7`, 7 args):** Eliminates the top-level bounce and cuts ~`0xe0 B` frame overhead once `call_va6` is available (for `0x2432ac`, `0x243770`, `0x485344`).
3. **Third — `0x34f250` (`3,866 B`, `1× sym=7`, 6 args):** Only 1 caller (`0x354108`), zero `movabs` DVRT slots, but large — implement together with `0x354108` (`NT-MM-VS-FAST-0001.md`) once `call_icall` (`rax` + 4 args) and `call_va5` (for `0x350244`) exist. **Optional fast-path split**: inline/port the common `CommitRoutine == 0x241820` path first and bounce only `CommitRoutine != 0x241820` through `0x6b77f0`.
4. **Fourth (or defer until DVRT `PTE_BASE` helper exists) — `0x245020` (`1,370 B` across `5` chunks, `1× sym=7` + `1× movabs` `PTE_BASE`, 9 args):** Do **not** port with a hardcoded `0xfffff68000000000`; wait until dynamic `PTE_BASE` lookup is exposed (same blocker as `0x2fbe80`), and verify `0x2455f0`/`0x67d2f4` `PTE_BASE` usage first.
5. **`0x4245a0` (`157 B`, `1× sym=7`, 5 args):** Already `ok` — **no rewrite needed** for bounce reduction; only diagnose the `v64` `s2_b03`/`s4_b04` caller stack below `0x4245a0+0x58` to verify whether `HalReturnToFirmware` (`0x5462e8`) or a normal `PM1` write triggered the trace.

## 7. Provenance & Uncertainties
- Compatibility matrix status: **spec-only (`not yet measured`)** — no Blood/Rust/script files modified in this pass.
- Build-specific offsets (`SegCtx+0x0d/+0x14/+0x28/+0x38`, `VsCtx+0x03..+0x58`, `0xe28340`, `0xe68618`, `0xf8f480`, `0xfc5000`, `0x3b020`/`0x3b030`) apply to Win11 26H2 `10.0.26100.9457`; re-verify on other builds.
- Exact symbolic names of internal status codes `0xc0000100..0xc0000102` and exact sub-contract of `0x2455f0` / `0x243e0c` / `0x2440c8` / `0x67d2f4` were not fully disassembled here and are flagged explicitly before porting `0x245020`.
