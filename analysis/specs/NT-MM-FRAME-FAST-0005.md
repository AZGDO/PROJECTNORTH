# NT-MM-FRAME-FAST-0005 — Clean-Room Behavioral Specifications (`0x2b87d0`, `0x29d980`, `0x2538f0`, `0x2ba900`, `0x2ba550`, `0x242b48`, `0x2b34bc`)

| Field | Value |
|---|---|
| Spec ID | `NT-MM-FRAME-FAST-0005` |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct machine-code + PE `.pdata` / DVRT audit; behavioral contract only — no copied pseudocode or assembly) |
| Dynamic address helpers | `pfn_database_b40() = *(u64*)(nt_base + 0x2008a1)` (defined in `batch40.blood`), `pte_base_b38() = *(u64*)(nt_base + 0xfc54c8)` (defined in `batch38.blood`; unused by this batch) |
| DVRT source | `LoadConfig + 0xE0` -> section 36 (`.reloc`), offset `0x66dc`, version `1`, size `0xfe60` |
| Existing `nb_fast` callee check | Of all direct callees in these 7 functions, only `0x4f5088` is already defined in `blood/north_ntos_fast/` (`batch20.blood`). |

> [!IMPORTANT]
> Only **`0x2ba900`** takes more than 4 arguments (`argc = 5`, requires `_NB_FAST_ARGC_GT4`). **None** of the 7 functions captures `[entry_rsp + 0x00]` (caller return address) — `_NB_FAST_RETADDR` is **not** needed for any candidate in this batch. None has base `.reloc` overlaps or SEH handlers (`flags` are `0` or `4` chained only).

---

## 1. Summary Matrix & Recommended `batch44.blood` Plan

| # | RVA | Role | Chunks / Total B | Blood / Native Frame | `argc` | `_NB_FAST_ARGC_GT4` | `_NB_FAST_RETADDR` | Return Type | DVRT | Callers | `nb_fast` Fit |
|---:|---|---|---:|---|---:|---|---|---|---|---:|---|
| 1 | `0x2b87d0` | Active stack-limits query + fastfail wrapper | 1 / 63 B | 144 B / 48 B (3.00×) | 2 | No | No | `u8` (always `1` on return) | 0 | 11 | **Yes — trivial win** (96 B saved) |
| 2 | `0x29d980` | Charge commit & resident pages (with system-partition per-CPU cache) | 1 / 248 B | 144 B / 48 B (3.00×) | 4 | No | No | `i32` (`NTSTATUS`) | 0 | 26 | **Yes — clean win** (96 B saved, 26 callers) |
| 3 | `0x2538f0` | PFN run binary search + color/class descriptor packer | 1 / 474 B | 176 B / 64 B (2.75×) | 1 | No | No | `u32` (packed descriptor) | 1 (`pfn_database_b40()`) | 16 | **Yes — clean win** (112 B saved, 16 callers) |
| 4 | `0x2ba900` | Kernel stack expansion eligibility check & callout dispatch | **8** / 617 B | 368 B / 112 B (3.29×) | **5** | **Yes** | No | `i32` (`NTSTATUS`) | 0 | 1 | **Yes (with `ARGC_GT4`)** — 256 B saved |
| 5 | `0x2ba550` | Active kernel stack classifier & bounds check | **11** / 853 B | 160 B / 64 B (2.50×) | 4 | No | No | `u8` (`BOOLEAN`) | 0 | 18 | **Yes — high leverage** (96 B saved; called by `0x2b87d0` and `0x2ba900`) |
| 6 | `0x242b48` | Segment VA allocator + 2-bit range bitmap marker | 1 / 254 B | 72 B / 64 B (1.13×) | 3 | No | No | `u64` (`va` or `0`) | 0 | 2 | **Optional / low priority** — only ~8 B frame win; clean enough to include if desired |
| 7 | `0x2b34bc` | Locked 2-bit bitmap pair updater | 1 / 259 B | *(verify)* / 80 B | 4 (`r8` unused) | No | No | `i32` (`NTSTATUS`) | 0 | 1 (`0x242bdd`) | **Optional / low priority** — 1 caller (`0x242b48`), native frame is already `80 B` |

**Recommended order:** `0x2ba550` -> `0x2b87d0` -> `0x29d980` -> `0x2538f0` -> `0x2ba900` (needs `_NB_FAST_ARGC_GT4`); defer `0x242b48` and `0x2b34bc` unless the measured stack still overflows after the top 5 (`656 B` saved across candidates 1–5).

---

## 2. Target 1 — `0x2b87d0` (Active Stack-Limits Query + Fastfail)

### 2.1 Metadata & Signature
- **Chunks (1, 63 B, `.text`):** `0x2b87d0..0x2b880f` (unwind `0x5c794`, `flags=0`, prolog `10 B`, 6 codes). Base `.reloc`: 0. DVRT: 0.
- **Native frame:** `1` push (`rdi`) + `sub rsp, 0x20` + ret = `0x30 B` (48 B). Spills `rbx` to `[entry_rsp+0x08]`.
- **Signature:** `fn(low_out: *mut u64, high_out: *mut u64) -> u8` (`argc = 2`).
- **Callers (11):** `.text` (`0x2b5182`, `0x2b68ef`, `0x2baec9`, `0x36397a`, `0x3f50d9`, `0x42fed0`, `0x43876c`, `0x48cdc0`), `PAGE` (`0x98cfd9`, `0x98eebb`, ...). Caller `0x2b5182` (`RtlUnwindEx`) tests `al != 0` on return!

### 2.2 Callees & Behavior
| Callee RVA | Args | Return Tested | Role |
|---|---|---|---|
| `0x6add90` | `()` | `rax` (`u64` stack ptr) | Returns `rsp + 8` of the call (caller's current stack pointer) |
| `0x2ba550` | `(stack_ptr, &mut kind_u32, low_out, high_out)` | `test al, al` (`u8`) | Classifies active stack and fills `[low_out, high_out)` |

1. Obtain current stack pointer `sp = 0x6add90()` (Wait: any valid address inside `0x2b87d0`'s frame on the active stack works identically).
2. Allocate a dead local `kind: u32` (native uses shadow slot `[entry_rsp + 0x18]`).
3. Call `ok = 0x2ba550(sp, &mut kind, low_out, high_out)`.
4. If `ok == 0`, execute `int 0x29` with `ecx = 4` (fastfail code `4`).
5. Return `1u8` (Wait: preserves the non-zero `al` from `0x2ba550`, required by callers such as `0x2b5182`).

### 2.3 Quirks & Pure Helpers
- **`QUIRK-KE-STK-0001`:** Although logically a void helper with fastfail, native callers (e.g., `RtlUnwindEx + 0xd2` at `0x2b5182`) test `al != 0` after return. Always return `1u8` on the non-fastfail path.
- **No globals, atomics, GS, or CR8 reads directly.**

---

## 3. Target 2 — `0x29d980` (Charge Commit & Resident Pages)

### 3.1 Metadata & Signature
- **Chunks (1, 248 B, `.text`):** `0x29d980..0x29da78` (unwind `0x67668`, `flags=0`, prolog `20 B`, 10 codes). Base `.reloc`: 0. DVRT: 0.
- **Native frame:** `1` push (`rdi`) + `sub rsp, 0x20` + ret = `0x30 B` (48 B). Spills `rbx`, `rbp`, `rsi` to `[entry_rsp+0x08..0x18]`.
- **Signature:** `fn(partition: *mut u8, pages: u64, arg3: u64, flags: u32) -> i32` (`argc = 4`). Returns `NTSTATUS`: `0` (`STATUS_SUCCESS`), `0xc000012d` (`STATUS_COMMITMENT_LIMIT`), or `0xc000009a` (`STATUS_INSUFFICIENT_RESOURCES`).
- **Callers (26):** sampled callers `0x200f77`, `0x205d9d` test signed `eax < 0`.

### 3.2 Globals, GS Accesses & Callees
| Kind | RVA / Access | Width | Role |
|---|---|---|---|
| Global address (`.data`) | `0xe38d40` | address | System partition object (`partition == nt_base + 0xe38d40` enables per-CPU cache fast path) |
| GS-relative | `gs:[0x20]` -> `KPRCB + 0x8b9c` | `u32` | Per-CPU cached resident-page quota (`0xffffffff` = disabled/sentinel) |

| Callee RVA | Args | Return Tested | Width / Semantics |
|---|---|---|---|
| `0x29dbd0` | `(partition, pages, commit_flags: u32)` | `test eax, eax` (`je`) on normal path; ignored on `flags & 1` path | `u32` (`0` = commit charge failed -> `0xc000012d`) |
| `0x2a0e10` | `(partition, pages, 0xffffffff_u32)` | Ignored (void) | Resident charge / forced accounting when `flags & 1 != 0` |
| `0x2a1d20` | `(partition, pages, arg3)` | `test eax, eax` (`jne`) | `u32` (`0` = resident charge failed -> rollback + `0xc000009a`) |
| `0x301020` | `(partition, pages, commit_flags: u32)` | Ignored (void) | Rollback commit charge on `0x2a1d20` failure |

### 3.3 Behavioral Contract
1. **Flag-bit-0 bypass (`(flags & 0x01) != 0`):** Call `0x29dbd0(partition, pages, 4)` (ignore return), call `0x2a0e10(partition, pages, 0xffffffff)`, return `0`.
2. **Translate `flags` -> `commit_flags`:**
   - Bit `1` (`0x02`) -> `commit_flags` bit `0` (`0x01`).
   - Bit `2` (`0x04`) -> `commit_flags` bit `1` (`0x02`).
   - Bit `3` (`0x08`) -> `commit_flags` bit `4` (`0x10`).
   - All other bits ignored.
3. **Charge commit:** Call `0x29dbd0(partition, pages, commit_flags)`. If `u32` result is `0`, return `0xc000012d`.
4. **System-partition per-CPU cache fast path:** If `partition == nt_base + 0xe38d40`:
   - Read `cur = *(u32*)(gs:[0x20] + 0x8b9c)`.
   - Loop: if `pages > (cur as u64)` (unsigned) OR `cur == 0xffffffff`, break to step 5.
   - Compute `next = cur.wrapping_sub(pages as u32)`.
   - Execute `lock cmpxchg` (`u32`) on `gs:[0x20] + 0x8b9c` replacing `cur` with `next`. On success, return `0`. Otherwise update `cur` to the observed value and repeat.
5. **Slow resident charge + rollback:** Call `0x2a1d20(partition, pages, arg3)`. If `u32` result is non-zero, return `0`. Otherwise call `0x301020(partition, pages, commit_flags)` and return `0xc000009a`.

### 3.4 Quirks & Pure Helpers
- **`QUIRK-MM-CHG-0001`:** `flags & 0x01` ignores the return value of `0x29dbd0(..., 4)` and always returns `0`.
- **`QUIRK-MM-CHG-0002`:** Sentinel `0xffffffff` in `KPRCB + 0x8b9c` disables the per-CPU cache fast path (falls through to `0x2a1d20`), even when `pages <= 0xffffffff`.
- **Pure unit-testable helpers (`blood test`):**
  - `map_charge_flags(flags: u32) -> u32`: test `0 -> 0`, `0x02 -> 0x01`, `0x04 -> 0x02`, `0x08 -> 0x10`, `0x0e -> 0x13`, `0xf0 -> 0`.
  - `try_sub_pcpu_cache(cur: u32, pages: u64) -> Option<u32>`: test `(100, 10) -> Some(90)`, `(100, 100) -> Some(0)`, `(100, 101) -> None`, `(0xffffffff, 1) -> None`, `(100, 0x100000001) -> None`.

---

## 4. Target 3 — `0x2538f0` (PFN Run Lookup & Packed Color/Class Descriptor)

### 4.1 Metadata & Signature
- **Chunks (1, 474 B, `.text`):** `0x2538f0..0x253aca` (unwind `0x620b4`, `flags=0`, prolog `15 B`, 10 codes). Base `.reloc`: 0.
- **DVRT (1, 8 B `movabs`):** `0x25390c` -> `0xffffde0000000000` (`MmPfnDatabase`, zero-bias -> replace with **`pfn_database_b40()`**).
- **Native frame:** `1` push (`rdi`) + `sub rsp, 0x30` + ret = `0x40 B` (64 B). Spills `rbx`, `rsi` to `[entry_rsp+0x08..0x10]`.
- **Signature:** `fn(pfn_idx: u64) -> u32` (`argc = 1`).
- **Callers (16):** e.g., `0x203fa9`, `0x23eed7`, `0x23eeee` (pass returned `u32` as `edx` into `0x3460c0`).

### 4.2 Globals, Tables & Callees
| Kind | RVA | Sec | Width / Initial Value | Role |
|---|---|---|---|---|
| Global | `0xe2dc00` | `.data` | `u32` | Last-hit run-table index cache (non-atomic read/write) |
| Global | `0xe2dc04` | `.data` | `u32` | Max valid run-table index (`len - 1`, inclusive) |
| Global | `0xe2dc60` | `.data` | `*const RunEntry` | Array of 16-byte entries: `+0x00 start_pfn: u64`, `+0x08 node_info: u32` (low 6 bits used), `+0x0c pad: u32`; upper exclusive bound is `entry[i+1].start_pfn` for `i < max_idx` |
| Global | `0xe2dc68` | `.data` | `u64` | Non-zero enables secondary lookup via `0x257ef4(pfn_idx)` |
| Table | `0x110b0` | `.rdata` | `[u64; 4] = [0x40000, 0x200, 0x10, 0x1]` | Page-count divisor by `page_class` (`0..=3`) |
| Table | `0xe2dd00` | `.data` | `[u32; 4]` (boot-initialized; 0 in image) | Color modulus by `page_class` (`0..=3`) |

| Callee RVA | Args | Return Tested | Role |
|---|---|---|---|
| `0x257ef4` | `(pfn_idx: u64)` | Dereferenced `+0x0c` (`u8`) | Secondary range descriptor lookup (only when `*(u64*)0xe2dc68 != 0`) |
| `0x4fd130` (`KeBugCheckEx`) | `(0x1a, 0x5180, pfn_idx, entry_or_0, 0)` | Noreturn | Invalid PFN index not covered by run table |

### 4.3 Behavioral Contract
1. Compute `pfn = pfn_database_b40() + pfn_idx.wrapping_mul(0x30)`.
2. **Cached run lookup:** Load `idx = *(u32*)0xe2dc00` and `max_idx = *(u32*)0xe2dc04`. If `idx <= max_idx` (unsigned): load `e = table + 16 * idx`; if `pfn_idx >= e.start_pfn && (idx == max_idx || pfn_idx < table[idx + 1].start_pfn)`, use `e`.
3. **Binary search fallback:** Set `lo = 0i32`, `hi = max_idx as i32`. While `hi >= lo` (signed):
   - `mid = (lo + hi) >> 1` (arithmetic shift right by 1), `e = table + 16 * mid`.
   - If `pfn_idx < e.start_pfn`: if `mid == 0`, bugcheck `0x1a(0x5180, pfn_idx, e, 0)`; else `hi = mid - 1`.
   - Else if `(mid as u32) == max_idx || pfn_idx < table[mid + 1].start_pfn`: write `*(u32*)0xe2dc00 = mid as u32` (non-atomic plain store) and use `e`.
   - Else `lo = mid + 1`.
   - If loop exits (`hi < lo`), bugcheck `0x1a(0x5180, pfn_idx, 0, 0)`.
4. **Extract node & extension bit:** `node = *(u32*)(e + 0x08) & 0x3f`. If `*(u64*)0xe2dc68 != 0`, call `ext_ent = 0x257ef4(pfn_idx)` and set `ext = (*(u8*)(ext_ent + 0x0c) & 1) as u32`; else `ext = 0`.
5. **Determine `page_class` (`0..=3`):** Default `cls = 3`. If bit `40` (`0x10000000000`) of `*(u64*)(pfn + 0x28)` is set: `sub = (*(u32*)(pfn + 0x24) >> 27) & 3`; `cand = 3 - sub`; if `cand != 3`, `cls = cand`.
6. **Compute color:** `color = ((pfn_idx / divisor_table[cls]) % (color_mod_table[cls] as u64)) as u8` (unsigned 64-bit divisions).
7. **Pack result (`u32`):**
   - `p20_hi2 = ((*(u32*)(pfn + 0x20) >> 16) as u8) & 0xc0` (bits `22..23` of `pfn + 0x20`, left in positions `6..7`).
   - `res = (((((p20_hi2 as u32) | (cls << 4)) << 3) | node) << 1 | ext) << 8 | (color as u32)`.
   - **If `cls != 3 && pfn_idx < 0x100000`:** set bit `15` (`res |= 0x8000`).
   - Return `res`.

| Output Bits | Source |
|---|---|
| `[7:0]` | `color` (8 bits) |
| `[8]` | `ext` (1 bit from `0x257ef4(pfn_idx) + 0x0c`, or `0`) |
| `[14:9]` | `node` (6 bits from `run_entry + 0x08`) |
| `[15]` | `1` iff `cls != 3 && pfn_idx < 0x100000` (sub-4 GiB large/super-page flag) |
| `[17:16]` | `page_class` (`0..=3`) |
| `[19:18]` | bits `[23:22]` of `*(u32*)(pfn + 0x20)` |
| `[31:20]` | `0` |

### 4.4 Quirks & Pure Helpers
- **`QUIRK-MM-RUN-0001`:** `0xe2dc00` is read and written non-atomically (racy hint cache; always re-validated against `start_pfn` and `next.start_pfn`).
- **`QUIRK-MM-RUN-0002`:** Note bit `15` is **not** set for `cls == 3` (4 KiB pages) even when `pfn_idx < 0x100000`.
- **Pure unit-testable helper:** `pack_pfn_desc(p20: u32, cls: u32, node: u32, ext: u32, color: u8, pfn_idx: u64) -> u32` (test bit positions, masking, and `cls == 3` vs `cls != 3` bit `15` behavior at `pfn_idx = 0xfffff` vs `0x100000`).

---

## 5. Target 4 — `0x2ba900` (Kernel Stack Expansion Check & Callout Dispatch)

### 5.1 Metadata & Chained Chunks
- **Chained `.pdata` chunks (8 contiguous, 617 B total, `.text`):**
  `0x2ba900..0x2ba96a` (106 B, root, `u=0x691b8`, `flags=0`), `0x2ba96a..0x2baa1b` (177 B, `u=0x691c8`), `0x2baa1b..0x2baa1c` (1 B, `int3`), `0x2baa1c..0x2baac2` (166 B, `u=0x691f8`), `0x2baac2..0x2baaf0` (46 B, `u=0x69214`), `0x2baaf0..0x2bab0e` (30 B, `u=0x69228`), `0x2bab0e..0x2bab4a` (60 B, `u=0x69244`), `0x2bab4a..0x2bab69` (31 B, `u=0x69258`). All chained chunks have `chain = 0x2ba900`, no handler.
- **Base `.reloc`:** 0. **DVRT:** 0.
- **Native frame:** `5` pushes (`rbx`, `rbp`, `rsi`, `r12`, `r13`) + `sub rsp, 0x40` + ret = `0x70 B` (112 B). Reads `[entry_rsp + 0x28]` (`rsp + 0x90`) -> **5th argument**! Does **not** read `[entry_rsp + 0x00]`.
- **Signature (`_NB_FAST_ARGC_GT4` required):** `fn(callout: u64, param: u64, size: u64, flags: u32, extra: *mut u8) -> i32` (`NTSTATUS`, `argc = 5`).
- **Direct `E8` callers (1):** `0x2bacfe` (checks `eax == 0xc000048b`).

### 5.2 Globals, GS/CR8 & Callees
| Kind | RVA / Access | Width / Initial | Role |
|---|---|---|---|
| Global (`ALMOSTRO`) | `0xfc519c` | `u32` (`0x11800`) | Maximum allowed `size` before `0xc00000f1` |
| Global (`ALMOSTRO`) | `0xfceca8` | `u8` | Non-zero enables doubling `size` when `size <= 0x11800` |
| Global (`ALMOSTRO`) | `0xfc5020` | `u32` (`0x6000`) | Standard kernel stack size |
| GS-relative | `gs:[0x188]` | `*mut KTHREAD` | `+0x28` = stack descriptor pointer (deref `+0x08` masked with `!1` = `low_limit`); `+0x30` = `stack_limit` |
| Control reg | `cr8` | `u8` | Current IRQL (bugcheck if `> 2`) |

| Callee RVA | Args | Return Tested | Width / Semantics |
|---|---|---|---|
| `0x6add90` | `()` | `rax` (`u64`) | Current stack pointer |
| `0x2ba8e0` | `()` | `test al, al` (`u8`) | Interrupt-enable flag (`(eflags >> 9) & 1`) |
| `0x2ba550` | `(sp, &mut kind, &mut out_low, &mut out_high)` | `test al, al` (`u8`) | Stack classifier (Target 5; fastfail `4` if `0`) |
| `0x204590` | `(sp, size)` | `test eax, eax; js` (`i32`) | Attempt inline stack growth (`< 0` falls back to `0x2bb100`) |
| `0x2bb100` | `(callout, param, size, flags, extra)` | Returned directly (`i32`) | 5-arg callout-on-expanded-stack dispatcher |
| `0x4fd130` (`KeBugCheckEx`) | `(0x0a, 2, irql_or_0x0f, 0, 0)` | Noreturn | Interrupts disabled (`0x0f`) or `cr8 > 2` |

### 5.3 Behavioral Contract
1. Zero locals `kind: u32`, `out_low: u64`, `out_high: u64`.
2. If `size > (*(u32*)0xfc519c as u64)`, return `0xc00000f1`.
3. If `*(u8*)0xfceca8 != 0 && size <= 0x11800`: set `size = size.wrapping_mul(2)`. If `(flags as i32) < 0` (bit `31` set) AND `size > (*(u32*)0xfc5020 as u64)`, clamp `size = *(u32*)0xfc5020 as u64`.
4. Validate `extra` vs `flags` bit `30` (`0x40000000`):
   - If `(flags & 0x40000000) != 0`: if `extra == 0` OR `(*(u8*)(extra + 7) & 1) == 0`, return `0xc00000f3`. If `size > (*(u32*)0xfc5020 as u64)`, return `0xc00000f1`.
   - Else if `extra != 0 && (*(u8*)(extra + 7) & 1) != 0`, return `0xc00000f3`.
5. Read `sp = 0x6add90()`, `thr = gs:[0x188]`, `stack_limit = *(u64*)(thr + 0x30)`, `low_limit = *(u64*)(*(u64*)(thr + 0x28) + 0x08) & !1`.
6. Check `0x2ba8e0()`: if `0`, bugcheck `0x0a(2, 0x0f, 0, 0)`.
7. Read `irql = cr8 as u8`:
   - If `irql > 2`: bugcheck `0x0a(2, irql as u64, 0, 0)`.
   - If `irql == 2`:
     - If `(flags & 0x02) != 0`, return `0xc00000f2`.
     - Call `sp2 = 0x6add90()`, `ok = 0x2ba550(sp2, &mut kind, &mut out_low, &mut out_high)`. If `ok == 0`, `int 0x29` (`ecx = 4`).
     - If `kind == 1 || kind == 10`: set `stack_limit = out_low; low_limit = out_low`.
     - Else if `kind == 5`: set `flags |= 0x01`.
   - If `irql < 2`:
     - Load `std_sz = *(u32*)0xfc5020 as u64`. If `size == std_sz || (size == 0x6000 && std_sz >= 0x6000)`, set `flags |= 0x05`.
8. **Space check & dispatch:**
   - If `sp.wrapping_sub(low_limit) < size` OR `(flags & 0x01) != 0`: return `0x2bb100(callout, param, size, flags, extra)`.
   - If `sp.wrapping_sub(stack_limit) < size`:
     - If `(flags & 0xc0000000) != 0`: return `0x2bb100(callout, param, size, flags, extra)`.
     - Call `st = 0x204590(sp, size)`; if `(st as i32) < 0`, return `0x2bb100(callout, param, size, flags, extra)`.
   - Return `0xc000048b`.

### 5.4 Quirks & Pure Helpers
- **`QUIRK-KE-EXP-0001`:** `0x2ba900` requires `_NB_FAST_ARGC_GT4` because `extra` arrives at `[entry_rsp + 0x28]`.
- **`QUIRK-KE-EXP-0002`:** Note the strict asymmetry on `0x204590`: non-negative return means stack is now sufficient, so `0x2ba900` returns `0xc000048b` (telling caller `0x2bacfe` to execute inline without a callout); negative return delegates to `0x2bb100`.
- **`QUIRK-KE-EXP-0003`:** When `irql < 2 && size == std_sz`, `flags |= 0x05` sets **both** bit `0` and bit `2`, forcing `0x2bb100`.
- **Pure helper:** `validate_expand_args(size: u64, flags: u32, extra_nonnull: bool, extra_bit0: bool, max_sz: u32, std_sz: u32, dbl: bool) -> Result<(u64, u32), i32>`.

---

## 6. Target 5 — `0x2ba550` (Active Kernel Stack Classifier & Bounds Check)

### 6.1 Metadata & Chained Chunks
- **Chained `.pdata` chunks (11 contiguous, 853 B total, `.text`):**
  `0x2ba550..0x2ba57f` (47 B, root, `u=0x690b8`, `flags=0`), `0x2ba57f..0x2ba5bd` (62 B, chain `0x2ba550`), `0x2ba5bd..0x2ba660` (163 B, chain `0x2ba57f`), `0x2ba660..0x2ba673` (19 B, chain `0x2ba57f`), `0x2ba673..0x2ba6a5` (50 B, chain `0x2ba550`), `0x2ba6a5..0x2ba701` (92 B, chain `0x2ba550`), `0x2ba701..0x2ba7e3` (226 B, chain `0x2ba550`), `0x2ba7e3..0x2ba7ff` (28 B, chain `0x2ba550`), `0x2ba7ff..0x2ba82e` (47 B, chain `0x2ba550`), `0x2ba82e..0x2ba84a` (28 B, chain `0x2ba550`), `0x2ba84a..0x2ba8a5` (91 B, chain `0x2ba550`). No handler.
- **Base `.reloc`:** 0. **DVRT:** 0.
- **Native frame:** `3` pushes (`rsi`, `rdi`, `r14`) + `sub rsp, 0x20` + ret = `0x40 B` (64 B). Spills `rbp`, `r15`, `rbx` into `[entry_rsp+0x08..0x18]`. Does **not** read `[entry_rsp+0x00]`.
- **Signature:** `fn(stack_ptr: u64, kind_out: *mut u32, low_out: *mut u64, high_out: *mut u64) -> u8` (`argc = 4`).
- **Callers (18):** includes `0x2b87d0` (`0x2b87f3`), `0x2ba900` (`0x2baa40`), `0x2743b6`, etc.

### 6.2 Globals, GS/CR8 & Callees
| Kind | RVA / Access | Width / Initial | Role |
|---|---|---|---|
| Global (`.data`) | `0xf46bac` | `u32` | Low 2 bits (`& 3`) enable early boot fallback (`kind = 0`) when `0xf0fee8 == 0` |
| Global (`.data`) | `0xf0fee8` | `u8` | Stack-info subsystem initialized flag |
| Global (`.data`) | `0xf10450` | `u64` | Special/boot `KPRCB*` matched against `gs:[0x20]` (`kind = 7`) |
| Global (`ALMOSTRO`) | `0xfc5020` | `u32` (`0x6000`) | DPC stack size (`gs:[0x3a20]`) |
| Global (`ALMOSTRO`) | `0xfc505c` | `u32` (`0x6000`) | ISR/secondary stack size (`gs:[0x9158]`) |
| Global (`ALMOSTRO`) | `0xfc5060` | `u32` (`0x6000`) | IST stack size (minus `0x20` for secondary IST range when `0x1201840 != 0`) |
| Global (`ALMOSTRO`) | `0xfc507c` | `u32` (`0x6000`) | Exception/IST stack size (`gs:[0x88e8]`) |
| Global (`CFGRO`) | `0x1201840` | `u8` | Non-zero selects `0x1d0` primary IST size and enables secondary descriptor check |
| GS-relative | `gs:[0x18]` -> `KPCR.Self` -> `+0x08` | `*mut KTSS64` | `+0x34` = `ist_top: u64` (and when `0x1201840 != 0`, `*(u64*)(ist_top + 0x08)` is secondary top!) |
| GS-relative | `gs:[0x20]` | `u64` | `CurrentPrcb` |
| GS-relative | `gs:[0x188]` | `*mut KTHREAD` | `+0x28`, `+0x30` (`low`), `+0x38` (`high`), `+0x7d` (bit `0`), `+0x2db` (`u8`) |
| GS-relative | `gs:[0x1a8]` | `u64` | Compared against `*(u64*)(thr + 0x28)` |
| GS-relative | `gs:[0x3a20]` | `u64` | DPC stack base (`high = val + 0x50`) |
| GS-relative | `gs:[0x88e8]` | `u64` | Exception stack base (`high = val + 0x50`) |
| GS-relative | `gs:[0x9158]` | `u64` | ISR/secondary stack top (`high = val`) |

| Callee RVA | Args | Return Tested | Role |
|---|---|---|---|
| `0x2ba8e0` | `()` | `test al, al` (`u8`) | `(eflags >> 9) & 1` |
| `0x41fe44` | `(2u32, stack_ptr)` | `test eax, eax` (`u32`) | Additional TSS/IST stack check (`kind = 9` if non-zero) |

### 6.3 Exact Classification State Machine
When a row sets "sentinel bounds", it writes `*low_out = 0xffff800000000000` and `*high_out = 0xffffffffffffffff` and returns `1u8`.

1. **Boot fallback:** If `*(u8*)0xf0fee8 == 0 && (*(u32*)0xf46bac & 3) != 0`: write `kind = 0`, sentinel bounds, return `1`.
2. Read `irql = cr8 as u8`.
3. **If `irql >= 2`:**
   - **ISR/secondary stack (`kind = 6`):** `high = gs:[0x9158]`, `low = high - *(u32*)0xfc505c`. If `low <= sp && sp < high`: write `kind = 6, low, high`, return `1`.
   - **Exception stack (`kind = 10`):** `high = gs:[0x88e8] + 0x50`, `low = high - *(u32*)0xfc507c`. If `low <= sp && sp < high`: write `kind = 10, low, high`, return `1`.
   - **DPC stack (`kind = 1`):** `high = gs:[0x3a20] + 0x50`, `low = high - *(u32*)0xfc5020`. If `low <= sp && sp < high`: write `kind = 1, low, high`, return `1`.
   - **Boot/special PRCB (`kind = 7`):** If `gs:[0x20] == *(u64*)0xf10450`: write `kind = 7`, sentinel bounds, return `1`.
4. **Interrupt-disabled exception stack check (when `irql < 2` and `0x2ba8e0() == 0`):**
   - `high = gs:[0x88e8] + 0x50`, `low = high - *(u32*)0xfc507c`. If `low <= sp && sp < high`: write `kind = 10, low, high`, return `1`.
5. **Thread identity check:** Read `thr = gs:[0x188]`. If `*(u64*)(thr + 0x28) != gs:[0x1a8]`: write `kind = 5`, sentinel bounds, return `1`.
6. **IST / alternate stack check (when `0x2ba8e0() == 0` OR `cr8 >= 0x0f`, regardless of whether `irql >= 2`):**
   - Read `tss = *(u64*)(gs:[0x18] + 0x08)`, `ist_top = *(u64*)(tss + 0x34)`, `cfg = *(u8*)0x1201840`, `sz0 = *(u32*)0xfc5060`.
   - `sz = (cfg != 0) ? 0x1d0 : sz0`. If `ist_top.wrapping_sub(sz) <= sp && sp <= ist_top` (**inclusive** upper bound): write `kind = 8`, sentinel bounds, return `1`.
   - If `cfg != 0`: read `ist2_top = *(u64*)(ist_top + 0x08)` (note: dereferences `ist_top + 0x08`, **not** `tss + 0x3c`!); `sz2 = sz0.wrapping_sub(0x20)`. If `ist2_top.wrapping_sub(sz2) <= sp && sp <= ist2_top`: write `kind = 8`, sentinel bounds, return `1`.
   - Call `0x41fe44(2, sp)`; if `u32` result is non-zero: write `kind = 9`, sentinel bounds, return `1`.
7. **Thread stack (`kind = 2`, `3`, or `4`):**
   - If `(*(u8*)(thr + 0x7d) & 1) != 0`: `kind = 2`.
   - Else `kind = (*(u8*)(thr + 0x2db) != 0) ? 4 : 3`.
   - Double-read `low1 = thr[+0x30]`, `low2 = thr[+0x30]`, `high1 = thr[+0x38]`, `high2 = thr[+0x38]`.
   - If `high1 != high2 || low1 > low2 || low2 >= high2`: use `(low1, high1)`; else use `(low2, high1)`.
   - Write `*low_out = low`, `*high_out = high`.
   - Return `1` if `low <= sp && sp < high`, else `0`.

### 6.4 Quirks & Pure Helpers
- **`QUIRK-KE-STK-0002`:** IST range checks (`kind = 8`) use **inclusive** upper bound `sp <= ist_top`, whereas `kind = 1, 2, 3, 4, 6, 10` use half-open `[low, high)`.
- **`QUIRK-KE-STK-0003`:** When `*(u8*)0x1201840 != 0`, the secondary IST top is loaded from `*(u64*)(ist_top + 0x08)` (indirect through `*(u64*)(tss + 0x34)`), not directly from `tss + 0x3c`.
- **Pure helper:** `stabilize_stack_bounds(low1: u64, low2: u64, high1: u64, high2: u64) -> (u64, u64)` and `range_contains_half_open(sp: u64, high: u64, size: u64) -> bool`.

---

## 7. Target 6 — `0x242b48` (Segment VA Allocator + 2-Bit Bitmap Marker — Low Priority)

- **Chunks (1, 254 B, `.text`):** `0x242b48..0x242c46` (unwind `0x613e8`, `flags=0`, prolog `29 B`, 14 codes). Base `.reloc`: 0. DVRT: 0.
- **Native frame:** `3` pushes (`r12`, `r14`, `r15`) + `sub rsp, 0x20` + ret = `0x40 B` (64 B) vs Blood `72 B` (**~8 B difference only — low leverage**).
- **Signature:** `fn(seg_ctx: *mut u8, pages_minus_2: u32, flags: u32) -> u64` (`argc = 3`, returns `va` or `0`). Callers (2): `0x242970`, `0x602e87`.
- **Globals:** `0xe685c8` (`.data`, `u64` base VA), `0xe685d0` (`.data`, bitmap lock descriptor address).
- **Callees:** `0x3561c0(seg_ctx, pages, flags) -> u64`, `0x2b34bc(nt_base + 0xe685d0, idx, /*unused*/, val) -> i32`, `0x470488(seg_ctx, va, pages, 0)` (cleanup on `0x2b34bc < 0`), `0x4f9ab4(sub_obj, va, pages << 12, 0x0c)` (when `(*(u32*)(*(u64*)(seg_ctx + 0x38) + 0x14) as u8 as i8) < 0`).
- **Behavior:**
  1. `alloc_pages = pages_minus_2.wrapping_add(2)`. Call `va = 0x3561c0(seg_ctx, alloc_pages, flags)`; if `0`, return `0`.
  2. `neg_span = 0u32.wrapping_sub(*(u32*)seg_ctx)`. `off = *(i16*)(seg_ctx + 0x16) as i64`.
  3. `lock add *(u64*)(seg_ctx + off), (neg_span >> 12) as u64`.
  4. `lock add *(u64*)(seg_ctx + off + 8), alloc_pages as u64`.
  5. `val = if neg_span == 0x100000 { 1u64 } else { 2u64 }`.
  6. `idx = ((va.wrapping_sub(*(u64*)0xe685c8)) >> 20).wrapping_mul(2)`; `end = idx.wrapping_add(((neg_span >> 20) as u64).wrapping_mul(2))`.
  7. For each `idx` in `idx..end` step `2`: call `st = 0x2b34bc(nt_base + 0xe685d0, idx, 0, val)`; if `(st as i32) < 0`, call `0x470488(seg_ctx, va, alloc_pages, 0)` and return `0`.
  8. If `sub_obj = *(u64*)(seg_ctx + 0x38)` has bit `7` set in `*(u8*)(sub_obj + 0x14)`, call `0x4f9ab4(sub_obj, va, alloc_pages.wrapping_shl(12), 0x0c)`.
  9. Return `va`.
- **Quirk `QUIRK-MM-SEG-0001`:** `0x242bdd` leaves `r8` uninitialized when calling `0x2b34bc`; `0x2b34bc` ignores `r8`. Pass `0`.

---

## 8. Target 7 — `0x2b34bc` (Locked 2-Bit Bitmap Pair Updater — Low Priority)

- **Chunks (1, 259 B, `.text`):** `0x2b34bc..0x2b35bf` (unwind `0x689a4`, `flags=0`, prolog `20 B`, 10 codes). Base `.reloc`: 0. DVRT: 0.
- **Native frame:** `1` push (`rdi`) + `sub rsp, 0x40` + ret = `0x50 B` (80 B). Only **1 caller** (`0x242bdd` inside `0x242b48`).
- **Signature:** `fn(bmap_ctx: *mut u8, bit_idx: u64, _unused: u64, value_2bit: u64) -> i32` (`argc = 4`, `r8` never read).
- **Globals:** `0xfc6d60` (`ALMOSTRO`, `u32` IRQL-trace enable gate).
- **Callees:** `0x34ca94(bmap_ctx, bit_idx, 2)` (when `value_2bit == 0`), `0x2b35c8(bmap_ctx, bit_idx >> 15, &mut lock_token, &mut out_ctx) -> i32`, `0x2b3314(&mut lock_token)`, `0x4f5088(cr8, saved_irql)` (`batch20.blood`, when `0xfc6d60 != 0`), `0x34c210` (`KeLeaveGuardedRegion`).
- **Behavior:**
  1. Zero 16-byte `lock_token` and bytes `[0..9)` of `out_ctx` (`+0x00 saved_irql: u8`, `+0x08 lock_obj: *mut u8`).
  2. If `value_2bit == 0`: call `0x34ca94(bmap_ctx, bit_idx, 2)` and return `0`.
  3. Call `st = 0x2b35c8(bmap_ctx, bit_idx >> 15, &mut lock_token, &mut out_ctx)` (note: `0x2b35c8` shifts `rdx` right by `15` a second time, selecting lock bit `bit_idx >> 30` in `*(u64*)(bmap_ctx + 0x38)`). If `(st as i32) < 0`, return `st`.
  4. On `words = *(u64*)(bmap_ctx + 0x08)`: `word_ptr = words + 8 * (bit_idx >> 6)`, `shift = (bit_idx & 0x3f) as u8`, `clear_mask = !(3u64 << shift)`, `set_val = value_2bit << shift`. `lock cmpxchg` loop replacing those 2 bits with `value_2bit`.
  5. Call `0x2b3314(&mut lock_token)`.
  6. If `*(u8*)(out_ctx.lock_obj + 0x30) != 0`: if `*(u32*)0xfc6d60 != 0`, call `0x4f5088(cr8, out_ctx.saved_irql)`; lower `cr8 = out_ctx.saved_irql as u64`. Else call `0x34c210()` (`KeLeaveGuardedRegion`).
  7. Return `0`.
- **Quirk `QUIRK-MM-BMAP-0001`:** `value_2bit` is shifted left without masking by `& 3`; callers must pass `0..=3` (currently `0`, `1`, or `2`).
- **Pure helper:** `replace_2bit_field(word: u64, bit_idx: u64, val: u64) -> u64`.
