# NT-MM-FRAME-FAST-0006 — Clean-Room Behavioral Specifications (`0x2bb100`, `0x2a16f8`, `0x2a1210`, `0x8b8050`, `0x287260`)

| Field | Value |
|---|---|
| Spec ID | `NT-MM-FRAME-FAST-0006` |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct machine-code + PE `.pdata` / DVRT audit; behavioral contract only — no copied pseudocode or assembly) |
| Dynamic address helpers | `pfn_database_b40() = *(u64*)(nt_base + 0x2008a1)` (`batch40.blood`) |
| DVRT source | `LoadConfig + 0xE0` -> section 36 (`.reloc`), offset `0x66dc`, version `1`, size `0xfe60` |
| Existing Blood callees found | `0x2ba550` (`batch44.blood`), `0x256a30` (`batch39.blood`), `0x24ef9c` (`batch41.blood`), `0x285f3c` (`batch35.blood`), `0x4f5088`/`0x4f50ec` (`batch20.blood`) |

---

## 1. Summary Matrix & Implementation Plan

| Order | RVA | Role | Sec / Chunks / Total B | Blood / Native Frame | `argc` | `ARGC_GT4` | `RETADDR` | Return | DVRT | Callers | `nb_fast` Fit |
|---:|---|---|---|---|---:|---|---|---|---|---:|---|
| 1 | `0x2bb100` | Kernel-stack expansion callout allocator, switch wrapper & teardown | `.text` / 4 / 1,237 B | 536 B / 280 B (+256 B) | **5** | **Yes** | No | `i32` (`NTSTATUS`) | 0 | 1 (`0x2baa83` in `batch44`) | **Yes — #1 win** (eliminates `.bthnk` from `0x2ba900`; reuses `batch44` + `batch39`) |
| 2 | `0x2a16f8` | Node/class color-bitmap PFN allocator scan | `.text` / **2** (incl. cold `0x6d730a`) / 750 B | 312 B / 168 B (+144 B) | 4 | No | No | `u64` (`MMPFN*` / `0` / `2`) | 0 | 5 | **Yes — clean win** (zero DVRT, 3 callees) |
| 3 | `0x2a1210` | Higher-class-to-lower-class PFN fallback/split allocator | `.text` / 1 / 1,190 B | 312 B / 120 B (+192 B) | 3 | No | No | `u64` (`MMPFN*` or `0`) | 1 (`pfn_database_b40()`) | 3 | **Yes — clean win** (reuses `batch41` + `batch20`) |
| 4 | `0x287260` | Device-object/VPB mount-and-reference helper | `.text` / 1 / 1,051 B | 264 B / 88 B (+176 B) | 4 | No | **Yes** (trace path only) | `u64` (ptr or `0`) | 0 | 1 (`0x8bb020`, `PAGE`) | **Yes (lower priority)** — trace-path `[entry_rsp+0]`, 1 `PAGE` caller, reuses `batch35` + `batch20` |
| — | `0x8b8050` | Object-attributes capture & user-mode probe | `PAGE` / 1 / 766 B | 360 B / 168 B (+192 B) | **6** | **Yes** | No | `i32` (`NTSTATUS`) | 0 | 11 (`PAGE`) | **REJECT / UNSUITABLE** — **`__C_specific_handler` (`0x4fcee0`, `flags=1`) SEH** + `ExRaiseDatatypeMisalignment` + user-mode probing |

Eligible candidates 1–3 (`0x2bb100`, `0x2a16f8`, `0x2a1210`) recover **`+592 B`** of frame bloat with zero SEH and zero `[entry_rsp+0]` capture (adding `0x287260` brings the total to **`+768 B`**).

---

## 2. Target 1 — `0x2bb100` (Expanded Kernel-Stack Allocator & Callout Wrapper)

### 2.1 Metadata & Chained Chunks
- **Chained `.pdata` chunks (4 contiguous, 1,237 B total, `.text`):**
  - `0x2bb100..0x2bb191` (145 B, root, `u=0x69350`, `flags=0`, prolog `36 B`, 8 codes)
  - `0x2bb191..0x2bb420` (655 B, `u=0x69364`, `flags=4`, chain `0x2bb100`)
  - `0x2bb420..0x2bb472` (82 B, `u=0x69380`, `flags=4`, chain `0x2bb100`)
  - `0x2bb472..0x2bb5d5` (355 B, `u=0x69390`, `flags=4`, chain `0x2bb100`)
- **Base `.reloc`:** 0. **DVRT:** 0. **SEH:** None.
- **Native frame:** `6` pushes (`rbp`, `rbx`, `rdi`, `r12..r14`) + `sub rsp, 0xe8` + ret = `0x118 B` (280 B).
- **Signature (`_NB_FAST_ARGC_GT4` required):** `fn(callout: u64, param: u64, size: u64, flags: u32, extra: *mut u8) -> i32` (`NTSTATUS`, `argc = 5`, `extra` at `[entry_rsp + 0x28]`).
- **Does not capture `[entry_rsp + 0x00]`.**
- **Direct callers (1):** `0x2baa83` inside `0x2ba900` (`batch44.blood`).

### 2.2 Globals, GS/CR8 & Callees
| Kind | RVA / Access | Width / Initial | Role |
|---|---|---|---|
| Global (`ALMOSTRO`) | `0xfc5020` | `u32` (`0x6000`) | Standard kernel stack size |
| Global (`ALMOSTRO`) | `0xfc5080` | `u32` (`0x12000`) | Large kernel stack size |
| Global (`ALMOSTRO`) | `0xfc519c` | `u32` (`0x11800`) | Max large callout stack size (written to `size` when upgrading via `extra`) |
| Global (`ALMOSTRO`) | `0xfc8c80` | `[*const u8; ...]` | Partition pointer table indexed by `*(u32*)(thr + 0x24c)` (deref `+0xc0` -> `u16` at `+0x8a`) |
| Control reg | `cr8` | `u8` | Saved on entry, verified identical on exit (bugcheck `0xc8` on mismatch) |
| GS-relative | `gs:[0x20]` | `*mut KPRCB` | Deferred stack-free SLIST head `+0xa1d0` and DPC `+0xa150` (used when `(flags as i32) < 0`) |
| GS-relative | `gs:[0x188]` | `*mut KTHREAD` | `+0x28`, `+0x38`, `+0x7d` (bit `0` = expanded active, bit `1` = preallocated `extra` active), `+0x24c` (`u32` partition idx) |
| GS-relative | `gs:[0x88e6]` | `u8` | Set to `1` around `0x6af330` and back to `0` when `0x2ba550` returns `kind == 10` |

| Callee RVA | In Blood? | Args | Return Tested | Role |
|---|---|---|---|---|
| `0x253df0` | No | `(&req)` (48 B stack struct) | Ignored (void); writes `req + 0x18` (`new_stack_top`) | Allocate fresh kernel stack |
| `0x217eb0` (`KeWaitForSingleObject`) | No | `(extra + 0x08, 0x19, 0, 0, timeout_ptr)` | `cmp eax, 0x102` (`STATUS_TIMEOUT`) | Wait for preallocated callout slot |
| `0x2635c0` | No | `(extra + 0x08, 1, 4, &prev)` | Ignored (void) | Release preallocated wait object |
| `0x6add90` | No | `()` | `rax` (`u64`) | Current stack pointer |
| `0x2ba550` | **`batch44.blood`** | `(sp, &mut kind, &mut out_low, &mut out_high)` | Ignored; reads `kind == 10` | Classify active stack |
| `0x6af330` | No (**keep native!**) | **`(param, callout, ctrl_ptr, size)`** | `eax` (`i32` saved as return) | Assembly stack-switch trampoline (**note swapped `rcx`/`rdx`!**) |
| `0x256a30` | **`batch39.blood`** | `(&free_req)` (48 B stack struct) | Ignored (void) | Free freshly allocated stack |
| `0x6b72d0` (`ExpInterlockedPushEntrySList`) | No | `(prcb + 0xa1d0, new_stack_top - 0x10)` | Ignored (void) | Deferred stack push (`flags < 0`) |
| `0x211450` (`KeInsertQueueDpc`) | No | `(prcb + 0xa150, 0, 0)` | Ignored (void) | Queue deferred stack-free DPC (`flags < 0`) |
| `0x4fd130` (`KeBugCheckEx`) | No | `(0xc8, 2 \| (saved << 8) \| (cur << 16), callout, param, 0)` | Noreturn | IRQL changed across callout |

### 2.3 Exact `req` / `free_req` (48 B), `KSTACK_CONTROL` (80 B) & `extra` Layouts
- **`req` (48 B, passed to `0x253df0`):** `+0x00` `alloc_flags: u32`, `+0x04` `5u32`, `+0x08` `node_id: u32` (zero-extended `u16`), `+0x10` `thr: u64` (`0` if `flags < 0`), `+0x18` `out_stack_top: u64`, `+0x20..0x2f` zero.
- **`free_req` (48 B, passed to `0x256a30`):** `+0x00` `free_flags: u32` (`large_bit | (flags & 4)`), `+0x04` `5u32`, `+0x08` `0u64`, `+0x10` `thr: u64`, `+0x18` `new_stack_top: u64`, `+0x20..0x2f` zero.
- **`KSTACK_CONTROL` (80 B at `ctrl = new_stack_top - 0x50`):** `+0x00` `new_stack_top`, `+0x08` `new_stack_top - stack_sz + 1` (`stack_sz = 0xfc5080` if `large` else `0xfc5020`), `+0x10` `thr[+0x38]`, `+0x28` `thr[+0x28]`, `+0x30..0x4f` zero.
- **`extra` (preallocated callout-stack pool):** `+0x04` `has_large: u8`, `+0x05` `capacity: u8`, `+0x06` `used: u8`, `+0x07` `flags: u8` (bit `1` = `lock cmpxchg` busy bit), `+0x08` wait object, `+0x40 + 8*i` stack-top pointers.

### 2.4 Behavioral Contract
Internal byte `state` (`dil`): bit `0x01` = large stack; bit `0x02` = `thr[+0x7d]` bit `0` was already set; bit `0x04` = `thr[+0x7d]` bit `1` was already set; bit `0x08` = used preallocated `extra` stack; bit `0x10` = prefer `extra` (`extra != 0 && (saved_irql == 2 || (flags & 8) != 0)`).

1. Save `saved_irql = cr8 as u8`. Set `timeout_ptr = if saved_irql == 2 { &0i64 } else { null }`. Set `state = if extra != 0 && (saved_irql == 2 || (flags & 8) != 0) { 0x10 } else { 0 }`.
2. **Size classification:**
   - If `size > *(u32*)0xfc5020`: set `state |= 0x01`, `free_flags = 1`, `alloc_flags = if extra != 0 && *(u8*)(extra + 4) != 0 { 5 } else { 1 }`.
   - Else: set `flags |= 4`, `size = 0`, `free_flags = 0`, `alloc_flags = 0`.
3. **Acquire `new_stack_top`:**
   - If `(state & 0x10) == 0`: build `alloc_flags`: start with `alloc_flags | (if flags & 2 == 0 { 2 } else { 0 })`; if `flags & 4 != 0`, set `free_flags |= 4` and `alloc_flags |= 0x10`. Read `node_id = *(u16*)(*(u64*)(*(u64*)(nt_base + 0xfc8c80 + 8 * thr[+0x24c]) + 0xc0) + 0x8a)`. Fill `req` (`req.thr = if (flags as i32) < 0 { 0 } else { thr }`, `req.alloc_flags |= if (flags as i32) < 0 { 0x40 } else { 0 }`). Call `0x253df0(&mut req)` and load `new_stack_top = req.out_stack_top`. If non-zero, proceed to step 4. Otherwise fall through into the `extra` acquisition path below.
   - **`extra` acquisition path:** If `extra == 0`, return `0xc0000017`. If `(state & 0x01) != 0 && *(u8*)(extra + 4) == 0`, return `0xc0000017`.
     - Read `t7d = *(u8*)(thr + 0x7d)`. If `(t7d & 2) != 0`, `state |= 4`; else write `t7d | 2`.
     - If `(flags & 0x40000000) != 0`: `lock cmpxchgb` loop setting bit `1` (`0x02`) on `*(u8*)(extra + 7)`. If prior value already had bit `1` set: restore `thr[+0x7d]` bit `1` to `(state >> 1) & 2` and return `0xc0000708`.
     - Else call `wst = KeWaitForSingleObject(extra + 8, 0x19, 0, 0, timeout_ptr)`. If `wst == 0x102`, restore `thr[+0x7d]` bit `1` to `(state >> 1) & 2` and return `0xc0000708`.
     - Read `used = *(u8*)(extra + 6)`. If `used >= *(u8*)(extra + 5)`: call `0x2635c0(extra + 8, 1, 4, &mut prev)` and return `0xc0000017`.
     - Load `new_stack_top = *(u64*)(extra + 0x40 + 8 * used)`, write `*(u8*)(extra + 6) = used + 1`, set `state |= 8`.
     - If `(state & 1) == 0 && *(u8*)(extra + 4) != 0`: set `size = *(u32*)0xfc519c`, `alloc_flags = 5`, `state |= 1`.
4. **Build `KSTACK_CONTROL` & invoke `0x6af330`:**
   - Write `KSTACK_CONTROL` at `ctrl = new_stack_top - 0x50` (per §2.3).
   - Compute `ctrl_arg = ctrl | (if alloc_flags & 1 != 0 { 1 } else { 0 }) | (if (alloc_flags & 5) == 5 { 2 } else { 0 })`.
   - Read `t7d = *(u8*)(thr + 0x7d)`. If `(t7d & 1) != 0`, `state |= 2`; else write `t7d | 1`.
   - Call `0x2ba550(0x6add90(), &mut kind, &mut lo, &mut hi)`.
   - If `kind == 10`: set `*(u8*)gs:[0x88e6] = 1`, call `ret = 0x6af330(param, callout, ctrl_arg, size)`, set `*(u8*)gs:[0x88e6] = 0`.
   - Else: call `ret = 0x6af330(param, callout, ctrl_arg, size)`.
5. **Teardown:**
   - If `(state & 8) != 0`: decrement `*(u8*)(extra + 6)`. If new value is `0` and `(state & 4) == 0`, clear bit `1` (`&= !2`) of `*(u8*)(thr + 0x7d)`. If `(flags & 0x40000000) != 0`, execute `lock and *(u8*)(extra + 7), !2`; else call `0x2635c0(extra + 8, 1, 4, &mut prev)`.
   - Else if `(flags as i32) < 0`: call `ExpInterlockedPushEntrySList(gs:[0x20] + 0xa1d0, new_stack_top - 0x10)` and `KeInsertQueueDpc(gs:[0x20] + 0xa150, 0, 0)`.
   - Else: populate `free_req` (§2.3) and call `0x256a30(&mut free_req)`.
   - If `(state & 2) == 0`: clear bit `0` (`&= !1`) of `*(u8*)(thr + 0x7d)`.
6. **IRQL check & return:** Read `cur_irql = cr8 as u8`. If `cur_irql != saved_irql`, bugcheck `0xc8(2 | ((saved_irql as u64) << 8) | ((cur_irql as u64) << 16), callout, param, 0)`. Return `ret`.

### 2.5 Quirks & Pure Helpers
- **`QUIRK-KE-CSW-0001`:** `0x6af330` receives `(param, callout, ctrl_arg, size)` — `rcx`/`rdx` are **swapped** relative to `0x2bb100`.
- **`QUIRK-KE-CSW-0002`:** `StackLimit` in `KSTACK_CONTROL+0x08` is `new_stack_top - stack_sz + 1` (off-by-one `+1` is exact!).
- **`QUIRK-KE-CSW-0003`:** When `size <= *(u32*)0xfc5020`, `size` passed to `0x6af330` is forced to `0`.
- **`QUIRK-KE-CSW-0004`:** On `extra` failure at step 3 (`used >= capacity`), `0x2bb100` calls `0x2635c0` and returns `0xc0000017` **without** clearing `thr[+0x7d]` bit `1` (exact native behavior).
- **Pure helpers:** `ctrl_arg_bits(ctrl: u64, alloc_flags: u32) -> u64`, `restore_t7d_bit1(t7d: u8, state: u8) -> u8`, `irql_mismatch_p1(saved: u8, cur: u8) -> u64`.

---

## 3. Target 2 — `0x2a16f8` (Node/Class Color-Bitmap PFN Allocator Scan)

### 3.1 Metadata & Chained Chunks
- **Chained `.pdata` chunks (2 non-contiguous, 750 B total, `.text`):**
  - `0x2a16f8..0x2a19c8` (720 B, root, `u=0x678d8`, `flags=0`, prolog `24 B`, 11 codes)
  - `0x6d730a..0x6d7328` (30 B, cold skip-mask loop, `u=0x678f4`, `flags=4`, chain `0x2a16f8`)
- **Base `.reloc`:** 0. **DVRT:** 0. **SEH:** None.
- **Native frame:** `8` pushes (`rbp`, `rbx`, `rsi`, `rdi`, `r12..r15`) + `sub rsp, 0x68` + ret = `0xa8 B` (168 B).
- **Signature:** `fn(partition: *mut u8, desc: u32, flags: u32, arg4: u32) -> u64` (`argc = 4`, returns `MMPFN*`, `0`, or sentinel `2`). Does **not** read `[entry_rsp+0]`.
- **Direct callers (5):** `0x29f75a`, `0x29f7a1`, `0x2a00de`, `0x439a0e`, `0x439a47` (callers check `ret == 2`!).

### 3.2 Globals & Callees
| Kind | RVA | Sec | Value / Role |
|---|---|---|---|
| Table | `0x10418` | `.rdata` | Descriptor when `(flags & 0x10) == 0`; `i32[0] = 1` |
| Table | `0x10670` | `.rdata` | Descriptor when `(flags & 0x10) != 0`; `i32[0] = 0` |
| Global (`ALMOSTRO`) | `0xfc5002` | `ALMOSTRO` | `u16` (`1` at boot; tested as `u8 > 1` for alternate ext-mode) |
| Table | `0xe2dd00` (`0xe2cb80 + 0x1180`) | `.data` | `[u32; 4]` color modulus table (same table as `0x2538f0` and `0x2a1210`) |

| Callee RVA | Args | Return Tested | Role |
|---|---|---|---|
| `0x2a1ef0` | `(desc: u32)` | `test eax, eax` (`u32`) | Predicate gating `0x2a0e90` fast dequeue |
| `0x2a0e90` | `(&mut ctx, 0u32)` | `test rax, rax` (`u64`) | Preferred dequeue (returns `MMPFN*` or `2` or `0`) |
| `0x2a09c8` | `(&mut ctx)` | `test rax, rax` (`u64`) | Standard dequeue (returns `MMPFN*` or `2` or `0`) |

### 3.3 `ctx` Stack Layout (40 B at `[rbp - 0x40]`)
`+0x00 node_ptr: u64`, `+0x08 hint_ptr: u64`, `+0x10 zero: u64`, `+0x18 desc: u32`, `+0x1c flags: u32`, `+0x20 arg4: u32`, `+0x24 zero: u32`.

### 3.4 Behavioral Contract
1. Extract `node_idx = (desc >> 9) & 0x3f`, `cls = (desc >> 16) & 3`, `sub_bit15 = (desc >> 15) & 1`, `flag10 = (flags & 0x10) != 0`, `not_flag10 = (!flag10) as usize`.
2. Compute `node_ptr = *(u64*)(partition + 0x10) + 0xdf80 * node_idx` and `bucket = node_ptr + 0x500 * cls`.
3. **Empty-bucket fast exit:**
   - If `*(u8*)0xfc5002 <= 1`: check `*(u64*)(bucket + 8 * (not_flag10 + 1))`.
   - Else: `ext_raw = (desc >> 8) & 1`, check `*(u64*)(node_ptr + 8 * (not_flag10 + 2 * (0x3b3 + ext_raw)))`.
   - If `0`, return `0`.
4. Populate `ctx` (`node_ptr`, `flags`, `arg4`, `desc`, zeros). Set `d = if flag10 { 0 } else { 1 }` (from `*(i32*)table`), `ext = if *(u8*)0xfc5002 <= 1 { 0 } else { (desc >> 8) & 1 }`, `pri = (desc >> 18) & 3`.
5. Compute `hint_idx = pri + 4 * (ext + 2 * (d + 2 * (sub_bit15 + 10 * cls)))`; load `ctx.hint_ptr = *(u64*)(node_ptr + 0x3e0 + 8 * hint_idx)`.
6. Compute `bmap = bucket + 16 * (d + 2 * (4 + 4 * sub_bit15 + pri))`; bitmap word array is `words = *(u64*)(bmap + 8)`.
7. `color_limit = *(u32*)(nt_base + 0xe2dd00 + 4 * cls)`. `start_color = desc & 0xff`.
8. If `(flags & 0x40) != 0`: build `skip_mask: u64` setting bits `pos = (desc & 0x0f) + 16*k` while `pos < 64 && pos < color_limit` (cold chunk `0x6d730a..0x6d7328`). Else `skip_mask = 0`.
9. **Two-pass scan** (`ctx_arg4_state = arg4`; pass 1: `[start_color, color_limit)`; if `start_color != 0` and still no match, pass 2: `[0, start_color)`):
   - Walk 64-bit chunks `cur = (start & !63)` up to `limit` stepping `+64`:
     - Mask out bits `< (cur_start & 63)`.
     - If `(flags & 0x40) != 0`, clear bits in `skip_mask`.
     - If `(cur ^ limit) & !63 == 0` (same 64-bit word), keep only bits `< (limit & 63)`.
     - While masked word `w != 0`: extract `bit = trailing_zeros(w)`, clear `bit` in `w`, compute `col = (cur & !63) + bit`, `new_color = (col % color_limit) as u8`, update `desc = (desc & !0xff) | new_color`, store `ctx.desc = desc`.
     - If `ctx_arg4_state == 0` and `0x2a1ef0(desc) != 0`: call `r = 0x2a0e90(&mut ctx, 0)`; if `r != 0`, return `r`.
     - Call `r = 0x2a09c8(&mut ctx)`; if `r != 0`, return `r`.
     - Set `ctx_arg4_state = arg4` (reload from saved `arg4`).
10. Return `0`.

### 3.5 Quirks & Pure Helpers
- **`QUIRK-MM-COL-0001`:** `0x2a16f8` returns `0` (not found), `MMPFN*`, or sentinel `2` — preserve full `u64`.
- **`QUIRK-MM-COL-0002`:** Note pass 2 (`start_color != 0`) wraps only when `limit` equals the initial `color_limit` (i.e., only once, never loops infinitely).
- **Pure helpers:** `build_skip_mask_b45(start_nibble: u32, limit: u32) -> u64`, `hint_index_b45(cls: u32, sub15: u32, d: u32, ext: u32, pri: u32) -> usize`, `bmap_offset_b45(d: u32, sub15: u32, pri: u32) -> usize`.

---

## 4. Target 3 — `0x2a1210` (Higher-to-Lower Class PFN Fallback & Split Allocator)

### 4.1 Metadata & Signature
- **Chunks (1, 1,190 B, `.text`):** `0x2a1210..0x2a16b6` (unwind `0x678bc`, `flags=0`, prolog `25 B`, 12 codes). Base `.reloc`: 0. SEH: None.
- **DVRT (1, 8 B `movabs`):** `0x2a149a` -> `0xffffde0000000000` (`MmPfnDatabase`, zero-bias -> **`pfn_database_b40()`**).
- **Native frame:** `7` pushes (`rbp`, `rsi`, `rdi`, `r12..r15`) + `sub rsp, 0x40` + ret = `0x78 B` (120 B). Does **not** read `[entry_rsp+0]`.
- **Signature:** `fn(partition: *mut u8, desc: u32, flags: u32) -> u64` (`argc = 3`, returns `MMPFN*` or `0`).
- **Callers (3):** `0x29f702`, `0x29ff91`, `0x439ab3` (all test `rax != 0`).

### 4.2 Globals, CR8 & Callees
| Kind | RVA | Sec / Value | Role |
|---|---|---|---|
| Table | `0x110b0` | `.rdata` `[0x40000, 0x200, 0x10, 0x1]` | Page-count divisor by class `0..=3` |
| Table | `0xe2dd00` | `.data` `[u32; 4]` | Color modulus by class `0..=3` |
| Global | `0xfc6af8` | `ALMOSTRO` `u32` | Bit `21` (`0x200000`) gates `0x446f7c` / `0x368a68` |
| Global | `0xfc6d60` | `ALMOSTRO` `u32` | IRQL-trace gate (`0x4f50ec` / `0x4f5088`) |

| Callee RVA | In Blood? | Args | Return Tested | Role |
|---|---|---|---|---|
| `0x2a2058` | No | `(node, desc)` | `cmpq %rax, %rcx; jae` (`u64`) | Required threshold count for fallback |
| `0x2a0e6c` | Inlineable! | `(pri: u32)` | `test eax, eax` (`u32`) | Pure: `(pri == 1 || pri == 2) as u32` |
| `0x29f1e0` | No | `(partition, desc, flags)` | `cmpq $-1, %rax` (`u64` PFN idx or `!0`) | Try dequeue at lowered class |
| `0x23a6b4` | No | `(pfn)` | `test eax, eax` (`u32`) | Check if page needs scrub/hook |
| `0x446f7c` | No | `(pfn_idx, orig_cls, 1u32)` | Ignored (void) | Optional trace hook (`0xfc6af8 & 0x200000`) |
| `0x368a68` | No | `(pfn, 0u32)` | Ignored (void) | Optional trace hook (`0xfc6af8 & 0x200000`) |
| `0x439b84` | No | `(node, pfn, split_pfn, orig_cls)` | Ignored (void) | Split larger PFN block down to `orig_cls` |
| `0x2387e0` | No | `(split_pfn)` | Ignored (void) | Finalize split PFN |
| `0x24ef9c` | **`batch41.blood`** | `(pfn, pri, flags_10_or_0)` | Ignored (void) | Relink / adjust PFN priority |
| `0x4f50ec` / `0x4f5088` | **`batch20.blood`** | `(old_irql, new_irql)` | Ignored (void) | IRQL-trace hooks |

### 4.3 Behavioral Contract
1. **Early exits:** If `(flags & 0x4000) != 0`, return `0`. Extract `orig_cls = (desc >> 16) & 3`; if `orig_cls == 0`, return `0`.
2. Compute `node = *(u64*)(partition + 0x10) + 0xdf80 * ((desc >> 9) & 0x3f)`, `pri = (desc >> 18) & 3`, `sub15 = if orig_cls == 3 { 0 } else { (desc >> 15) & 1 }`, `bucket = node + 0x500 * orig_cls`.
3. Call `thresh = 0x2a2058(node, desc)`. If `*(u64*)(bucket + 0x18 + 8 * (pri + 4 * sub15)) >= thresh`, return `0`.
4. **Determine `min_cls` & rewrite `flags`:**
   - If `(flags & 0x8000) != 0`: `min_cls = 3`.
   - Else if `(flags & 0x800) != 0`: `min_cls = 2`.
   - Else: `min_cls = 0`.
   - If `min_cls >= orig_cls` (unsigned), return `0` (so `flags & 0x8000` always returns `0`).
   - `flags = (flags & !0x20) | 0x37604`.
5. **Raise IRQL (unless `(flags & 1) != 0`):** If `(flags & 1) == 0`, set `flags |= 1`, save `old_irql = cr8 as u8`, write `cr8 = 2`; if `*(u32*)0xfc6d60 != 0`, call `0x4f50ec(old_irql, 2)`. Else set `old_irql = 0x11` (sentinel: do not lower on exit).
6. Compute `pri_1_or_2 = (pri == 1 || pri == 2) as u32`. Set `cur_desc = desc`, `cur_cls = orig_cls`, `from_pri1_fb = false`.
7. **Primary downgrade loop (`cur_cls` decremented before each attempt while `cur_cls > min_cls`):**
   - On first entry only, if `orig_cls == 3 && pri_1_or_2 == 0`: clear bit `15` of `cur_desc`.
   - If `pri_1_or_2 == 0 && orig_cls != 3`: **one-shot pri-1 attempt** — set bits `[19:18]` of `cur_desc` to `0b01`, set `flags |= 8`, call `pfn_idx = 0x29f1e0(partition, cur_desc, flags)`. If `pfn_idx != !0`, jump to step 9 with `cur_cls = orig_cls`, `from_pri1_fb = true`, `target_pri = 1`! Otherwise proceed to decrement `cur_cls`.
   - Loop step:
     - `cur_cls -= 1`. Set bits `[17:16]` of `cur_desc` to `cur_cls`.
     - Atomically fetch-add `old_cnt = atomic_fetch_add_u32(node + 0x500 * cur_cls, 1)`.
     - Set low byte of `cur_desc` to `(old_cnt % *(u32*)(nt_base + 0xe2dd00 + 4 * cur_cls)) as u8`.
     - Clear bit `3` (`&= !8`) of `flags`. If `cur_cls == 0 || (cur_cls == 1 && (pri == 1 || pri == 2) == false)` (wait: note when `pri_1_or_2` was bypassed by `0x2a1617`, `r8d` holds `1` so `0x2a0e6c(1)` is `1`), set `flags |= 8`.
     - Call `pfn_idx = 0x29f1e0(partition, cur_desc, flags)`. If `pfn_idx != !0`, jump to step 9 (`from_pri1_fb = false`, `target_pri = pri`).
     - If `cur_cls != min_cls`, repeat loop step.
8. **Optional second pass (`orig_cls == 3 && (cur_desc & 0x8000) == 0`):** restore bits `[17:16]` of `cur_desc` to original `desc`'s bits `[17:16]`, set bit `15` (`0x8000`), reset `cur_cls = orig_cls`, and re-run the loop step (`cur_cls = 2` down to `min_cls`). If still `!0`: lower IRQL if `old_irql < 2` (with `0x4f5088` if `0xfc6d60 != 0`), return `0`.
9. **Found `pfn_idx` — split & account:**
   - `pfn = pfn_database_b40() + pfn_idx * 0x30`.
   - If `0x23a6b4(pfn) != 0 && (*(u32*)0xfc6af8 & 0x200000) != 0`: call `0x446f7c(pfn_idx, cur_cls, 1)` and `0x368a68(pfn, 0)`.
   - `out_pfn = pfn`.
   - Unless `from_pri1_fb`: read `pfn_pri = (*(u32*)(pfn + 0x20) >> 22) & 3`.
     - If `cur_cls == 0 && pfn_pri == 1`: skip `0x24ef9c` and go straight to split below.
     - Else if `cur_cls == 1 && pri_1_or_2 != 0`: if `pfn_pri == 1 || pfn_pri == 2`, skip `0x24ef9c`; else if `pfn_pri != target_pri`, call `0x24ef9c(pfn, 1, 0x10)`.
     - Else (`cur_cls != 0` or `pfn_pri != 1`): if `pfn_pri != target_pri`, call `0x24ef9c(pfn, target_pri, 0x10)`.
     - Compute `step_idx = ((desc as u8) as u64) * 0x110b0[cur_cls + 1] % 0x110b0[cur_cls]`; set `out_pfn = pfn + 0x30 * step_idx`.
     - Call `0x439b84(node, pfn, out_pfn, orig_cls)` and `0x2387e0(out_pfn)`.
   - **Packed 16-bit counter decrement:** `cnt_ptr = node + (if cur_cls < 2 { 0x3b60 } else { 0x3b58 })`. In a `lock cmpxchg` loop (`u64`), decrement bits `[15:0]` by 1 (wrapping inside `[15:0]`, preserving `[63:16]`); if the new bits `[15:0]` equal `0`, add `1` to bits `[31:16]` (wrapping inside `[31:16]`, preserving `[63:32]` and `[15:0]`).
   - If `old_irql < 2`: lower `cr8 = old_irql` (calling `0x4f5088(cr8, old_irql)` first if `*(u32*)0xfc6d60 != 0`).
   - Read `final_pri = (*(u32*)(out_pfn + 0x20) >> 22) & 3`. If `final_pri != target_pri`: call `0x24ef9c(out_pfn, target_pri, if old_irql < 2 { 0 } else { 0x10 })`.
   - Return `out_pfn`.

### 4.4 Quirks & Pure Helpers
- **`QUIRK-MM-SPLIT-0001`:** `flags & 0x8000` sets `min_cls = 3 >= orig_cls` (since `orig_cls` is masked to `0..=3`), so it always returns `0`.
- **`QUIRK-MM-SPLIT-0002`:** The `lock xadd` counter at `node + 0x500 * cur_cls` yields `old_cnt` for color modulo (`old_cnt % color_mod[cur_cls]`).
- **`QUIRK-MM-SPLIT-0003`:** Wait — note `0x2a14c0` / `0x2a158b` extract `(*(u32*)(pfn + 0x20) >> 16) as u8 >> 6`, which equals bits `[23:22]` (2-bit priority `0..=3`).
- **Pure helpers:** `is_pri_1_or_2(pri: u32) -> bool`, `dec_packed_node_counter(cur: u64) -> u64` (test `0x0002 -> 0x0001`, `0x0001 -> 0x00010000`, `0x00ff_0001 -> 0x0100_0000`, `0xffff_0001 -> 0x0000_0000`).

---

## 5. Target 4 — `0x287260` (Device-Object / VPB Mount-and-Reference Helper)

- **Chunks (1, 1,051 B, `.text`):** `0x287260..0x28767b` (unwind `0x66454`, `flags=0`, prolog `28 B`, 14 codes). Base `.reloc`: 0. DVRT: 0. SEH: None.
- **Native frame:** `5` pushes (`rdi`, `r12..r15`) + `sub rsp, 0x30` + ret = `0x58 B` (88 B).
- **Signature:** `fn(file_obj: *mut u8, dev_obj: *mut u8, ctx: *mut u8, status_out: *mut i32) -> *mut u8` (`argc = 4`, returns `vpb` or `0`).
- **`[entry_rsp + 0x00]` capture:** **YES**, read at `0x287361` and `0x287414` (`[rsp + 0x58]`) and passed to `0x2211f0` **only** on the spinlock-trace path (`(*(u8*)0xfc6b46 & 1) != 0 && *(u32*)0xf0d498 == 0`).
- **Direct callers (1):** `0x8bb020` (`PAGE`).
- **Globals:** `0xfc6d60` (`u32` IRQL trace), `0xfc6b46` (`u8` spinlock trace bits `0x21`/`0x01`), `0xf0d498` (`u32` trace suppression).
- **GS-relative queued spinlock slots:** `gs:[0x28] + 0x90` (lock #9, VPB lock), `gs:[0x28] + 0xa0` (lock #10, device-object database lock).
- **Key callees:** `0x28aaa0` (`KeAcquireQueuedSpinLock(9)`), `0x289260` (`KeReleaseQueuedSpinLock(9, old_irql)`), `0x28c570` / `0x26eab0` / `0x2211f0` / `0x2212a0` / `0x221420` (queued spinlock contention/trace helpers), `0xa3a4a0` (`(dev_obj, flag_u8, 0, flag4_u8, &mut out_obj) -> i32`), `0x287690` (`(dev_obj, 0, 0)`), `0x2878e8` (`(dev_obj, 0, old_irql)`), **`0x285f3c` (`batch35.blood`, called on bugcheck paths only!)**, **`0x4f5088`/`0x4f50ec` (`batch20.blood`)**, `KeBugCheckEx(0x18, 0, vpb, 7, refcnt)` and `KeBugCheckEx(0x18, 0, dev_obj, 6, refcnt)`.
- **Behavioral summary:**
  1. Acquire queued spinlock #9 (`gs:[0x28] + 0x90`, raising `cr8` to `2`).
  2. Read `vpb = *(u64*)(dev_obj + 0x38)`.
     - If `vpb != 0 && (*(u16*)(vpb + 0x04) & 1) == 0` (not mounted): release lock #9; compute `d = (*(u16*)ctx == 0 && *(u64*)(file_obj + 0x28) == 0) as u8`, `f4 = ((*(u32*)(file_obj + 0x40) >> 4) & 1) as u8`; call `st = 0xa3a4a0(dev_obj, d, 0, f4, &mut out_obj)`, store `*status_out = st`. If `st < 0 || st == 0x101 || st == 0xc0`, call `0x287690(dev_obj, 0, 0)`, clamp `*status_out = 0xc0000012` if `>= 0`, return `0`. If `out_obj != 0`, return `0`. Else re-acquire lock #9 (`KeAcquireQueuedSpinLock(9)`) and loop back to step 2.
     - If `(*(u16*)(vpb + 0x04) & 2) != 0` (locked): store `*status_out = 0xc0000022`, set `vpb = 0`, release lock #9.
     - Else increment `*(i32*)(vpb + 0x1c)`; if `<= 0`, run diagnostic `0x285f3c` calls and bugcheck `0x18(0, vpb, 7, new_ref)`. Release lock #9.
  3. If `vpb == 0`: acquire queued spinlock #10 (`gs:[0x28] + 0xa0`, raising `cr8` to `2`), decrement `*(i32*)(dev_obj + 0x04)`. If `< 0`, run `0x285f3c` calls and bugcheck `0x18(0, dev_obj, 6, new_ref)`. If `== 0` and `(*(u32*)(*(u64*)(dev_obj + 0x138) + 0x20) & 7) != 0`, call `0x2878e8(dev_obj, 0, old_irql)` and return `0`; else release lock #10.
  4. Return `vpb`.

---

## 6. Target 5 — `0x8b8050` (**REJECT / UNSUITABLE for `nb_fast`**)

- **Section / Size / Unwind:** `PAGE`, 1 chunk `0x8b8050..0x8b834e` (766 B), `u=0x7fab8`, **`flags=1`, `handler=0x4fcee0` (`__C_specific_handler`)**.
- **Argument count:** **`argc = 6`** (`rcx = prev_mode: u8`, `rdx = flag: u8`, `r8 = obj_attrs`, `r9 = out_name`, `[entry_rsp+0x28] = out_captured (0x40 B)`, `[entry_rsp+0x30] = pool_tag: u32`).
- **Reason for rejection:** Uses Windows x64 table-based SEH (`__C_specific_handler`) wrapping `ProbeForRead` (`0x7fffffff0000`) and `ExRaiseDatatypeMisalignment` (`0x8b66f0`) to catch user-mode faults and return the exception `NTSTATUS` (at `0x8b81d9`), freeing captured security descriptor pool on failure (`0xb80870`). **Do not port to `nb_fast_*`** until Blood/flex supports table-based SEH handlers.
