# NT-MM-FRAME-FAST-0009 — Clean-Room Behavioral Specifications (`v81_opt40` `0x7f(8)` Stack Hotspots)

| Field | Value |
|---|---|
| Spec ID | `NT-MM-FRAME-FAST-0009` |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct machine-code + PE `.pdata` / `.reloc` / DVRT audit; behavioral contract only — no copied pseudocode or assembly) |
| Dynamic address helpers | `pte_base_b38() = *(u64*)(nt_base + 0xfc54c8)` (`batch38.blood`), `pfn_database_b40() = *(u64*)(nt_base + 0x2008a1)` (`batch40.blood`) |
| Existing Blood callees found | `0x6b7290` (`batch17`), `0x22b530`/`0x22b560` (`batch20`), `0x2995c0` (`batch22`), `0x2408f0` (`batch27`), `0x2d1e40` (`batch28`), `0x22f800` (`batch40`), `0x29e2b0` (`batch43`) |

> [!NOTE]
> **Zero** functions in this batch have SEH handlers or base `.reloc` overlaps. Only **`0xb800f0`** (`ExAllocatePool2`) requires **`_NB_FAST_RETADDR`**. Four require **`_NB_FAST_ARGC_GT4`**: `0x96d850` (`argc=13`), `0x29a520` (`argc=7`), `0x92b940` (`argc=9`), and `0x8c78c0` (`argc=6`).

---

## 1. Summary Matrix & Recommended Order

| Order | RVA | Export / Role | Sec / Chunks / Size | Frame Delta (×Stack) | `argc` | `GT4` / `RETADDR` | DVRT (`movabs` / `sym=7`) | Callers | Fit |
|---:|---|---|---:|---|---:|---|---|---:|---|
| 1 | `0x6a9380` | `__security_check_cookie` | `.text` / 1 / 30 B | `fear_out` (4×) | 1 | No / No (**`preserve_rax=1`!**) | 0 / 0 | **4,155** | **Keep unhooked / `preserve_rax=1`** (clobbers `rax` otherwise -> `BugCheck 0x60`) |
| 2 | `0xb800f0` | `ExAllocatePool2` | `POOLCODE` / 1 / 270 B | +112 B (3× = +336 B) | 3 | No / **Yes** | 0 / 0 | **3,143** | **Yes — #2** (reuses `batch28`; confirm `POOLCODE` hook) |
| 3 | `0x402e60` | `ExAllocateFromPagedLookasideList` | `.text` / 4 / 349 B | +112 B | 1 | No / No | 0 / 2 | 18 | **Yes — #3** (reuses `batch17`) |
| 4 | `0x36de20` | `KeQueryPerformanceCounter` | `.text` / 6 / 1,501 B | +160 B (2× = +320 B) | 1 | No / No | 0 / 5 | **285** | **Conditional — #4** (same 5 callees & HAL ops as `0x36a260`) |
| 5 | `0x2d7f9c` | Pool-block/list validator & freer | `.text` / 1 / 557 B | +128 B | 3 | No / No | 0 / 0 | 2 | **Yes — #5** (clean, 5 callees, reuses `batch27`) |
| 6 | `0x22fdf0` | PTE range release & share-count drop | `.text` / 1 / 1,000 B | +144 B | 2 | No / No | **4** / 0 | 1 | **Yes — #6** (reuses `batch20`/`22`/`40`, 0-bias DVRT) |
| 7 | `0x29a520` | PFN/prototype fault resolution | `.text` / 4 / 1,356 B | +224 B | **7** | **Yes** / No | 0 / 0 | 1 | **Yes — #7** (reuses `batch43`, largest `.text` single frame) |
| 8 | `0x96d850` | Section/control-area initializer | `PAGE` / 2 / 1,029 B | +224 B | **13** | **Yes** / No | 0 / 0 | 3 | **Yes if `PAGE` ok** (5 callees, 0 DVRT) |
| 9 | `0x92b940` | Code-integrity / signing-level check | `PAGE` / 2 / 369 B | +128 B | **9** | **Yes** / No | 0 / 0 | 2 | **Yes if `PAGE` ok** (3 callees, 0 DVRT) |
| 10 | `0x8c78c0` | `NtOpenFile` | `PAGE` / 1 / 97 B | +96 B | **6** | **Yes** / No | 0 / 0 | 1 | **Low priority** (forwards 16 args to SEH-bearing `0x8c79b8`) |

---

## 2. Target Specs

### 2.1 `0x6a9380` — `__security_check_cookie` (`.text`, 1 chunk `0x6a9380..0x6a939e`, 30 B)
- **Signature:** `fn(cookie: u64)` (`void`, `argc = 1`, **`preserve_rax=1` MANDATORY** — callers hold return value in `rax`/`eax`/`al` across this epilogue check). No DVRT, no relocs, 4,155 direct callers. Do **not** hook with `preserve_rax=0` (triggers `BugCheck 0x60` in `sub_140c191c8` via `0xc738e8`/`0xc24268`).
- **Global:** `0xe0a740` (`u64` stack security cookie). **Tail callee:** `0x53bab0` (`__report_gsfailure(cookie)`).
- **Contract:** Compare `cookie` to `*(u64*)(nt_base + 0xe0a740)`. If equal, rotate `cookie` left by 16 bits and test low 16 bits; if `0`, return. Otherwise (mismatch or non-zero upper 16 bits of original cookie), restore unrotated `cookie` and tail-call `0x53bab0(cookie)` (never returns).
- **Pure helper:** `gs_cookie_ok(cookie: u64, expected: u64) -> bool`.

### 2.2 `0xb800f0` — `ExAllocatePool2` (`POOLCODE`, 1 chunk `0xb800f0..0xb801fe`, 270 B)
- **Signature (`_NB_FAST_RETADDR` required):** `fn(flags: u64, size: u64, tag: u32) -> *mut u8` (`argc = 3`). Captures `[entry_rsp + 0x00]` as `arg8` for `0xbb6aa0`. No DVRT, no relocs, 3,143 direct callers. Confirm loader hooks `POOLCODE` safely (non-paged section).
- **Global:** `0xfc6c10` (`u32`, bit `0x08` enables verifier/hook path `0xbb6aa0`). **GS:** `gs:[0x20]` -> `+0xc0` -> `u16[+0x8a]` (current NUMA node).
- **Callees:** `RtlRaiseStatus` (`0x2b92d0`), `0x2d1e40` (**`batch28.blood`**), `0xb80210(flags, size, tag, node_flags) -> *mut u8`, `0xbb6aa0(0, flags & !1, size, tag, 0, &param_16b, 1, retaddr) -> *mut u8`.
- **Validation & behavior:**
  1. Let `m = (flags & 0x1c0) as u32`. Require `m != 0 && (m & (m - 1)) == 0` (exactly one pool-type bit set), `(flags & 0xfffff000) == 0`, `(flags & 0x10) == 0`, `(flags & 0x800) == 0`, and `tag != 0`. Otherwise fail with `0xc000000d`.
  2. Fail helper: if `(flags & 0x20) != 0`, call `RtlRaiseStatus(status)` (no return); else return `0`.
  3. If `(*(u32*)0xfc6c10 & 0x08) != 0`: if `(flags & 0x200) != 0`, clear bit `9` of `flags` and fall through to step 4; else zero a 16-byte stack struct `param`, set `param[+0x00] = 1` (low byte) and `*(u32*)(param + 0x08) = 0x20`, and return `0xbb6aa0(0, flags & !1, size, tag, 0, &param, 1, retaddr)`.
  4. Compute `node_flags = (*(u16*)(*(u64*)(gs:[0x20] + 0xc0) + 0x8a) as u32) | 0x80000000`. Call `0xb80210(flags, size, tag, node_flags)` if `(flags & 1) != 0`, else `0x2d1e40(flags, size, tag, node_flags)`. If null, fail with `0xc000009a` (step 2); else return pointer.
- **Pure helper:** `pool2_flags_valid(flags: u64, tag: u32) -> bool`.

### 2.3 `0x402e60` — `ExAllocateFromPagedLookasideList` (`.text`, 4 contiguous chunks `0x402e60..0x402fbd`, 349 B)
- **Chunks:** `0x402e60..0x402f64` (260 B, root), `0x402f64..0x402f9c` (56 B), `0x402f9c..0x402fab` (15 B), `0x402fab..0x402fbd` (18 B).
- **DVRT:** Zero `movabs`, 2× `sym=7` (`0x402ecb` call `0x402eca`, `0x402fb4` call `0x402fb3` = memset `0x6c3a40`).
- **Signature:** `fn(list: *mut u8) -> *mut u8` (`argc = 1`, 18 callers).
- **Globals:** `0xfceca8` (`u8` shadow enable), `0xfc6f10` (`u64` shadow bitmap base). Code ptr compared: `0x4764a0` (`SeFreePrivileges`), `0x8a7100`.
- **Callees:** `ExpInterlockedPopEntrySList` (`0x6b7290`, **`batch17.blood`**), `0x8a7100(pool_type, size, tag) -> *mut u8`, `0x6b77f0` (CFG), `0x6c3a40` (memset), `KeBugCheckEx` (`0x4fd130`).
- **Contract:**
  1. Non-atomic `*(u32*)(list + 0x14) += 1` (`TotalAllocates`). Call `ptr = ExpInterlockedPopEntrySList(list)`.
  2. If `ptr != 0`: if `*(u64*)(list + 0x38) == 0x4764a0 && *(u8*)0xfceca8 != 0`: let `sz = (*(u32*)(list + 0x2c) as u64).wrapping_sub(8)` and `base = ptr + 8`. Check `base >= 0xffff800000000000` (else bugcheck `0x1f1(2, 1, base, 0)`), `(base & 7) == 0` (else `0x1f1(2, 2, base, 8)`), `base.wrapping_add(sz) >= base` (else `0x1f1(2, 3, base, sz)`). Let `q = sz >> 3`, `sp = *(u64*)0xfc6f10 + (base.wrapping_add(0x800000000000) >> 3)`. If `q != 0`, `memset(sp, 0, q)` and `sp += q`. If `(sz & 7) != 0`, `*(u8*)sp = (sz & 7) as u8`. Return `ptr`.
  3. If `ptr == 0`: non-atomic `*(u32*)(list + 0x18) += 1` (`AllocateMisses`). Load `a = *(u32*)(list + 0x24)`, `b = *(u32*)(list + 0x2c)`, `c = *(u32*)(list + 0x28)`, `f = *(u64*)(list + 0x30)`. Return `if f == 0x8a7100 { 0x8a7100(a, b, c) } else { call_cfg(f, a, b, c) }`.

### 2.4 `0x36de20` — `KeQueryPerformanceCounter` (`.text`, 6 contiguous chunks `0x36de20..0x36e3fd`, 1,501 B)
- **Chunks:** `0x36de20..0x36de2a` (10 B, root), `..0x36dee1` (183 B), `..0x36def6` (21 B), `..0x36e0ad` (439 B), `..0x36e0ea` (61 B), `..0x36e3fd` (787 B).
- **DVRT:** Zero `movabs`, 5× `sym=7` (`0x36e355`, `0x36e3bf`, `0x36e3cf`, `0x36e3dd`, `0x36e3ed`).
- **Signature:** `fn(freq_out: *mut u64) -> u64` (`argc = 1`, 285 callers; `freq_out` may be null).
- **Globals / `KUSER_SHARED_DATA` / Callees / HAL ops:** Exact same set as `0x36a260` (`NT-MM-FRAME-FAST-0008` §4.2): `0xe11788`, `0xfc3608`, `0xfc3610`, `0xfc3720`, `0xfc6dc8`; `0xfffff78000000294`, `0xfffff780000003b8`; callees `0x212d00`, `0x368690`, `0x368ca0`, `0x36a994`, `0x6b77f0`; HAL ops `rdtscp`, `rdtsc_fenced`, `rdmsr_u64(0x40000020)`, `mulhi_u64`, `lock or [rsp], 0`, `lock cmpxchg u64`, `gs:[0x1a4]`.
- **Contract:** Identical counter-read logic to `NT-MM-FRAME-FAST-0008` §4.3 Paths A/B/C and secondary rescale **without** the `KUSER_SHARED_DATA` seqlock (`+0x340`) or `InterruptTime` bias (`+0x3b0`), plus one detail:
  - In Path B when `primary[+0xe4] != 5`, checks `primary[+0xe0] & 0x10000` for per-CPU `ctx`; in Path B when `primary[+0xe4] == 5` (and `0xfc3720 == 0`), calls `0x212d00(primary)`.
  - Writes `*freq_out = if sec != 0 && sec != primary { target } else { denom }` (only if `freq_out != 0`), and returns scaled `qpc_raw`.
  - **Best paired with `0x36a260`** in one time-helper batch (285 + 15 = 300 call sites sharing one helper!).

### 2.5 `0x2d7f9c` — Pool-Block / Free-List Validator & Liberator (`.text`, 1 chunk `0x2d7f9c..0x2d81c9`, 557 B)
- **Signature:** `fn(pool_ctx: *mut u8, arg2: *mut u8, head: *mut u64)` (`void`, `argc = 3`, 2 callers: `0x2d7c50`, `0x350b54`). Zero DVRT, zero relocs.
- **Global:** `0xe28340` (`u64` heap/pool XOR key). **Fastfail:** `int 0x29` code `3` on corrupt local `LIST_ENTRY`.
- **Callees:** `0x2408f0(arg2 + 8, *(u8*)(pool_ctx + 3), &mut local_lock_ctx)` (**`batch27.blood`**), `0x2d1c8c(err_code, key, block, 0, 0, 0)`, `0x34c040(*(u8*)(pool_ctx + 3), &mut local_lock_ctx)`, `0x34cf50(pool_ctx, arg2, page, block, 0, &mut local_lock_ctx) -> u64`, `0x35136c(pool_ctx, entry)`.
- **Contract:**
  1. Zero 24-byte `local_lock_ctx` (`rsp+0x40..0x57`). Self-link local `LIST_ENTRY` `deferred_list` (`rsp+0x30`).
  2. If `(pool_ctx[+5] & 1) == 0`, call `0x2408f0(arg2 + 8, pool_ctx[+3], &mut local_lock_ctx)`.
  3. While `head != 0`: set `block = head - 0x10`, `next = *(u64*)head`, `hdr = *(u64*)block`, `key = *(u64*)0xe28340`.
     - Check `(high32(hdr ^ key) ^ high32(block)) & 0xff0000`. If non-zero (`0x2d80ee`), skip both sub-chunk hops and compute page offset `off = (((block as u32) ^ *(u32*)(block + 8) ^ (key as u32)) & 0xff) << 12`.
     - If `0`: follow up to 2 backward sub-chunk hops starting at `ptr = block`: extract `u16` at bits `[47:32]` of `(hdr_p ^ key ^ ptr)`; if `0`, set `off = 0` (skipping `*(u32*)(ptr + 8)` XOR) and align `ptr` directly; else set `ptr -= (hop as u64) << 4`, and after hop 1 check `(high32(*(u64*)ptr ^ key) ^ high32(ptr)) & 0xff0000` (if non-zero stop hopping and compute `off` using updated `ptr`). After hop 2 (or early stop), compute `off = (((ptr as u32) ^ *(u32*)(ptr + 8) ^ (key as u32)) & 0xff) << 12`.
     - Compute `page = (ptr - (off as u64)) & !0xfff`.
     - Validate checksum: `((*(u16*)(page + 0x24) ^ *(u16*)(page + 0x20) ^ 0x2bed) & 0x7fff) == 0`. If non-zero, report `0x2d1c8c(0x12, pool_ctx ^ *(u64*)(pool_ctx + 8), block, 0, 0, 0)` and advance `head = next`.
     - Else if `(high32(hdr) ^ high32(key) ^ high32(block)) & 0xff0000 == 0` (original `hdr` and `block`): report `0x2d1c8c(0x08, pool_ctx ^ *(u64*)(pool_ctx + 8), block, 0, 0, 0)` and advance `head = next`.
     - Else call `node = 0x34cf50(pool_ctx, arg2, page, block, 0, &mut local_lock_ctx)`; if non-null, push-tail onto `deferred_list` (verifying `Blink.Flink == &deferred_list`, else `int 0x29` code `3`). Advance `head = next`.
  4. If `(pool_ctx[+5] & 1) == 0`, call `0x34c040(pool_ctx[+3], &mut local_lock_ctx)`.
  5. Drain `deferred_list` (verifying forward/backward links, else `int 0x29` code `3`), calling `0x35136c(pool_ctx, entry)` for each node.

### 2.6 `0x22fdf0` — PTE Range Release & Share-Count Update (`.text`, 1 chunk `0x22fdf0..0x2301d8`, 1,000 B)
- **DVRT (4 zero-bias `movabs`):** `0x22fe55`, `0x23002d` -> `pte_base_b38()`; `0x22ff4a`, `0x230078` -> `pfn_database_b40()`.
- **Signature:** `fn(ctx: *mut u8, start_pte: *mut u64)` (`void`, `argc = 2`, 1 caller `0x24578e`).
- **Globals:** `0xe2dcc0` (`u64` PTE key mask), `0xe38d40` (system partition), `0xfc52ac` (`u32` spin mask), `0xfc6ac8` (`u64` bit `0x24`), `0xfc6af8` (`u32` bit `0x40` hypervisor spin).
- **Callees (15):** Existing Blood: `0x22f800` (**`batch40.blood`**), `0x2995c0` (**`batch22.blood`**), `0x22b560` & `0x22b530` (**`batch20.blood`**). Others: `0x253ad0`, `0x263080`, `0x2a9aa0`, `0x2dc110`, `0x2fc240`, `0x338460`, `0x36483c`, `0x437b30`, `0x49e374`, `0x4ba664`, `KeBugCheckEx` (`0x4fd130`).
- **Contract:**
  1. `end_pte = min((start_pte & !0xfff) + 0xff8, *(u64*)(ctx + 0x50))` (unsigned).
  2. **Special single-PTE branch (`(ctx[+0x64] & 0x04) != 0`):** compute `pte_addr = pte_base_b38() + ((start_pte >> 9) & 0x7ffffffff8)`, load `val = *pte_addr`. Accept immediately if `val == 0x253ad0(0x18, val)` or `val == 0x253ad0(0x10, val)`; else if `0x437b30(val) != 0`, bugcheck `0x1a(0x5304, (((start_pte << 25) - (pte_base_b38() << 25)) as i64) >> 16, val, 0)`; else if `val == 0`, call `0x2fc240(ctx, pte_base_b38() + ((pte_addr >> 9) & 0x7ffffffff8), 1, 0)`. Then `*(u64*)(ctx + 0x30) += 0x200`; `pfn = 0x2dc110(ctx + 0x10)`; `pfn_idx = (pfn - pfn_database_b40()) / 0x30`; call `0x36483c(0xe38d40, pfn_idx, 0x200, 7)`; `new_pte = 0x338460(0, pfn_idx, 0xa4000000 | (((*(u16*)(ctx + 0x64)) >> 3) & 0x1f))`; if `(0xfc6ac8 & (1 << 0x24)) != 0 && (new_pte & 0x20) == 0 && pte_addr >= pte_base_b38() + 0x4000000000`, call `0x2a9aa0(pte_addr, new_pte, 0x80)`; store `*pte_addr = new_pte`; call `0x49e374(0x263080(pte_addr))` and `0x4ba664(start_pte, pfn_idx)`; return.
  3. **Standard range branch:** call `0x22f800(*(u64*)(ctx + 0x48), start_pte, ((end_pte - start_pte) >> 3) + 1, 1)`. Maintain `prev = *(u64*)(ctx + 0x38)` and `linked = 0`. For each `p` in `start_pte..=end_pte` (stride `8`):
     - `v = *p`. If `(v & 0xc01) == 0 && (v & 0x3e0) == 0`: encode `raw = if prev == 0 { 0x7fffffffff } else { (prev - (pte_base_b38() + 0x4000000000)) >> 3 }`, then `link = raw << 25` (**shifted on both `prev == 0` and `prev != 0`**; `0x22ffd0 -> 0x22feb9` executes `0x22fec2: shlq $0x19, %rbx` -> `0xfffffffe00000000` for sentinel!); apply `0xe2dcc0` mask **before** `| 0x3e0` (`if mask != 0 { if link & mask != 0 { link |= 0x10 } else { link |= mask } }`); write `*p = link | 0x3e0`; `prev = p`; `linked += 1`.
     - Else if `(v & 1) == 0 && (v & 0xc00) == 0 && (v & 0x3e0) == 0x3e0`: bugcheck `0x1a(0x5308, p, 0, 0)`.
     - If `linked != 0`: `pfn_idx = (0x2995c0(*(u64*)(ctx + 0x58)) >> 12) & 0xffffffffff`; `pfn = pfn_database_b40() + pfn_idx * 0x30`; acquire bit-63 lock on `pfn + 0x18` (spin with `0xfc52ac`; when `(spins & mask) == 0` and `(*(u32*)0xfc6af8 & 0x40) != 0 && 0x22b560() != 0`, call `0x22b530(spins)`, else `pause` while `< 0`); add `linked` to 10-bit `ShareCount` (at `pfn + 0x00` bits `[41:32]` mask `0xfffffc00ffffffff` if bit 26 of `*(u32*)(pfn + 0x24)` set, else `pfn + 0x10` bits `[25:16]` mask `0xfffffffffc00ffff`, wrapping mod `0x400`); clear bit 63 (`lock and`).
     - Store `*(u64*)(ctx + 0x38) = prev`.

### 2.7 `0x29a520` — PFN / Prototype Resolution (`.text`, 4 chunks `0x29a520..0x29aa6c`, 1,356 B)
- **Chunks:** `0x29a520..0x29a570` (80 B, root), `..0x29a7e5` (629 B), `..0x29a81c` (55 B), `..0x29aa6c` (592 B). Zero DVRT, zero relocs, 1 caller (`0x2997d2`).
- **Signature (`_NB_FAST_ARGC_GT4` required):** `fn(fault_ctx: *mut u8, arg2: u64, lock_ctx: *mut u8, pfn: *mut u8, out_va_pfn: *mut u64, arg6: u64, out_ctx: *mut u64) -> i32` (`argc = 7`: `arg5..arg7` at `entry_rsp + 0x28..0x38`). Note `arg2` is spilled to shadow slot `0x10(%rsp)` and read back when calling `0x4e0234`.
- **Globals:** `0x145d8` (`.rdata` u64 table indexed by `(vad[+0x30] >> 19) & 3`), `0xe2dcc0` (`u64` PTE mask), `0xfc6ac8` (`u64` bits `0x8000` and `0x400`).
- **Callees (13):** `0x29e2b0` (**`batch43.blood`**), `KeSetEvent` (`0x25b3e0`), `KeBugCheckEx` (`0x4fd130`), `0x2329a0`, `0x292e10`, `0x2a48d0`, `0x2a4ff0`, `0x2add40`, `0x2feca0`, `0x31f830`, `0x363ff4`, `0x40f5e4`, `0x4e0234`.
- **Key contract:**
  1. Zero `*out_ctx`, `*out_va_pfn`, and local byte `flag = 0` (`rsp+0xa8`).
  2. If `*(i64*)(pfn + 0x28) >= 0` and `(pfn[+0x08] | 0x8000000000000000) != pfn[+0x28]`: bugcheck `0x1a(0x888a, pfn[+0x08], pfn[+0x28], pfn)`.
  3. Snapshot `va = *(u64*)fault_ctx`. Check bit `((pfn[+0x10] >> 11) if bit 10 set else (pfn[+0x10] >> 3)) & 1`; if set, optionally look up `proto = 0x2329a0(va)` (under `0x292e10(1)`/`0x2add40(1, 0x11)` when `va <= 0x7ffffffeffff && pfn[+0x28] >= 0`), call `0x40f5e4(pfn, proto, 0)` storing into `fault_ctx[+0x78]`; if non-null, release bit-63 lock on `pfn[+0x18]` (plus `0x2feca0(lock_ctx, 0x11)` if non-null) and return `0xc0000434`.
  4. **Parent subsection / signing / COW check (`pfn[+0x28] < 0`, bit `10` of `pfn[+0x10]` set, `((pfn[+0x28] >> 60) & 7) != 3`):** decode `proto_pte = ((if (0xe2dcc0 != 0 && (pfn[+0x10] & 0x10) == 0) { pfn[+0x10] & !0xe2dcc0 } else { pfn[+0x10] }) as i64) >> 16`. Read `subsec = *(u64*)proto_pte`; if bit `5` (`0x20`) of `*(u32*)(subsec + 0x38)` set, follow `ca = *(u64*)((*(u64*)(subsec + 0x60) & !7) + 0x28)`. If `ca != 0 && (ca & !7) > 0x7ffffffffffffff8 && (ca & 3) != 2`: for kernel `va >= 0xffff800000000000`, if `(*(u64*)0xfc6ac8 & 0x8000) != 0 && (pfn[+0x10] & 0x40) != 0`, `vad` (`rdx`) is still `0`, so it always fails `0xc0000428` (unlock `pfn[+0x18]` and `lock_ctx`); for user `va < 0xffff800000000000`, fetch `vad = if *out_ctx != 0 { *out_ctx } else { 0x292e10(1); r = 0x2329a0(va); 0x2add40(1, 0x11); r }`, and fail `0xc0000428` unless `vad != 0 && (vad[+0x30] & 0x70) == 0x20` AND one of: `(vad[+0x30] & 0xf80) == 0x80`, or `((vad[+0x40] & 0x08) != 0 && (ca & 0x04) == 0)`, or `((*(u64*)0xfc6ac8 & 0x400) != 0 && (*(u32*)(proto_pte + 0x20) & (1 << 17)) != 0)`.
  5. Call `st = 0x29e2b0(pfn, 0)` (**`batch43.blood`**); if `(st & 3) != 0`, call `0x363ff4(pfn, 0)`, unlock `pfn[+0x18]`/`lock_ctx`, return `0xc0000434`.
  6. **Prototype / VAD resolution (skipped if bit `53` of `pfn[+0x28]` set):** fast-path `0x4e0234` runs only if `va <= 0x7ffffffeffff`, `*(u16*)(pfn + 0x20) == 0`, (`pfn[+0x28] < 0` with `(pfn[+0x10] & 0x400) == 0 && proc_ext[+0x498] != 0`, or `pfn[+0x28] >= 0 && proc_ext[+0x490] != 0`, where `proc_ext = *(u64*)(*(u64*)(gs:[0x188] + 0xb8) + 0x410)`), `0x2a4ff0(pfn) == 9`, non-null `vad` (looked up via `0x2329a0(va)` under `0x292e10(1)`/`0x2add40(1, 0x11)` if not yet loaded), `*(u64*)(nt_base + 0x145d8 + 8 * ((vad[+0x30] >> 19) & 3)) == 0x10`, and sign match (`pfn[+0x28] < 0` iff `(vad[+0x30] & 0x200000) == 0`). Calls `new_pfn = 0x4e0234(fault_ctx, vad, arg2, arg6, pfn, lock_ctx, &mut flag)`: if `0`, unlocks `pfn[+0x18]` and `lock_ctx`; if `!= pfn`, updates `pfn = *out_va_pfn = new_pfn`. If `flag != 0`, goes to step 7 if `new_pfn != 0` else cleanup. If `flag == 0` and (`new_pfn != 0` or fast-path skipped), calls `new_pfn = 0x2a48d0(fault_ctx, pfn, lock_ctx, out_ctx)`, stores `*out_va_pfn = new_pfn`, and goes to step 7 if non-null. Cleanup: if `cb = *out_ctx` is non-null, calls `KeSetEvent(cb + 0x38, 0, 0)` when `*(i32*)(cb + 0xb0) > 1`, calls `0x31f830(cb)`, zeroes `*out_ctx`, returns `0xc0000434`.
  7. On resolved `pfn`: `*(u64*)(pfn + 0x18) = (*(u64*)(pfn + 0x18) & 0xc000000000000001) | 1`, wrapping-increment `*(u16*)(pfn + 0x20)` (preserving upper 16 bits of dword `+0x20`), update `*(u8*)(pfn + 0x22) = (*(u8*)(pfn + 0x22) & 0xfe) | 0x06`, return `0`.

### 2.8 `0x96d850` — Section / Control-Area Initializer (`PAGE`, 2 chunks `0x96d850..0x96dc15` + `0xb23a3e..0xb23a7e`, 1,029 B)
- **Signature (`_NB_FAST_ARGC_GT4` required):** `fn(ca: *mut u8, arg2: u64, arg3: u64, arg4: u32, alloc_attrs: u32, flags: u32, arg7: u64, prot_idx: u8, arg9: u64, file_obj: u64, flag11: u8, arg12: u32, ext: *mut u8) -> i32` (`argc = 13`, `arg5..arg13` at `entry_rsp + 0x28..0x68`). Zero DVRT, zero relocs, 3 callers (`0x96d235`, `0x96d465`, `0x96d6a6`).
- **Globals:** `0xe38d40` (system partition), `0xfc5000` (`u16` max node/partition bound), `0xfc6ac8` (`u64` bits `0x80000` and `0x8000`). **GS:** `gs:[0x188]` -> `+0xb8` (`EPROCESS`) -> `*(u8*)(+0x170) & 1`.
- **Callees (5):** `0x245550(ca[+0x1c]) -> u32`, `0x25f700(obj, 0x70434d4d)`, `0x4a34a0() -> u32`, `0x4f3a04() -> u32`, `0x9b0dec(ca, 2, ?, 0x70434d4d, &mut out) -> i32`.
- **Contract:** Rejects `(alloc_attrs & 0x7f) != 0` with `0xc000000d`. Copies header fields into `ca` (`+0x08`, `+0x14`, `+0x18`, `+0x1c`, `+0x28`, `+0x30`, `+0x48`, `+0x8c` low 12 bits, `+0x98`, `+0xa0`, `+0xa8`). Validates `flags` bits `0x01`/`0x02`/`0x04`/`0x10` (note `prot_idx <= 0x0e` and bitmask `0x51d0` -> `{4, 6, 7, 8, 12, 14}` when `flags & 0x10 != 0`; `0xc0000911` when `flags & 0x06 == 0x06 && bit 25 of ca[+0x00]`). Handles `alloc_attrs` bits `0x1100000`, `0x100000`, `0x2000000`, `0x40000`, `0x1000000` (with `0x4f3a04` & `0x11000000` -> `ca[+0x1c] == 2` else `0xc0000045`), `0x10000000`, `0x40000000`, and `0x20000` (`0x4a34a0` -> `0xc00000bb` if 0, requires non-null `ext` with `ext[+0] != 0`). Sets `ca[+0x20] = 0x245550(ca[+0x1c])` (returns `0xc0000045` if `-1`). If `ext != 0`, copies `+0x00/+0x04/+0x08` (bounds-checked `<= *(u16*)0xfc5000` else `0xc000000d`) and sets bit `25` of `ca[+0x00]` if `(ext[+0x14] & 1) != 0`.

### 2.9 `0x92b940` — Code-Integrity / Signing-Level Gate (`PAGE`, 2 chunks `0x92b940..0x92ba90` + `0xb1bfd8..0xb1bff9`, 369 B)
- **Signature (`_NB_FAST_ARGC_GT4` required):** `fn(policy_mode: u32, ctx: *mut u8, out_obj: *mut u64, arg4: u32, arg5: u64, arg6: u32, flags: u32, arg8: u8, req_level: u8) -> i32` (`argc = 9`, `arg5..arg9` at `entry_rsp + 0x28..0x48`). Zero DVRT, zero relocs, 2 callers (`0x96fe2c`, `0xb23f64`).
- **Global:** `0xe2d838` (`u32`, set to `1` if `policy_mode == 1` else `2` on negative return from `0x92bb90`). **GS:** `gs:[0x188]` -> `+0xb8` (`EPROCESS`).
- **Callees (3):** `SeCompareSigningLevels` (`0x9ffa30`), `0x92bb90(ctx, out_obj, arg4, arg5, mod_arg6, arg8, req_level) -> i32`, `0x7b98a0(code, proc, ?, level_nibble, ctx + 0x58)`.
- **Contract:** If `policy_mode >= 2`, return `0xc000000d`. If `(flags & 0x06) == 0`, return `0`. Modify `arg6`: set bit `25` if `(flags & 2) == 0`, then set bit `23` if `(flags & 8) != 0`. Call `st = 0x92bb90(...)`. If `st < 0`, store `*(u32*)0xe2d838 = if policy_mode == 1 { 1 } else { 2 }`. Load `lvl = *(u8*)(*out_obj + 0x0f)`. If `(flags & 2) != 0 && st < 0`: if `st == 0xc0000428 && (flags & 9) == 1`, call `0x7b98a0(2, proc, ?, lvl & 0x0f, ctx + 0x58)` and return `st`; else return `st`. If `(flags & 4) != 0`: if `st < 0`, return `0`; if `SeCompareSigningLevels(lvl & 0x0f, req_level) == 0`, call `0x7b98a0(1, proc, ?, lvl & 0x0f, ctx + 0x58)`. Return `st`.
- **Quirk (`QUIRK-CI-SIGN-0001`):** `0x7b98a0` receives `r8` untouched (`arg8` in the `0xc0000428` path, `req_level` in the `flags & 4` path) and `ctx + 0x58` as stack arg 5.

### 2.10 `0x8c78c0` — `NtOpenFile` (`PAGE`, 1 chunk `0x8c78c0..0x8c7921`, 97 B)
- **Signature (`_NB_FAST_ARGC_GT4` required):** `fn(file_handle: *mut u64, access: u32, obj_attr: *mut u8, iosb: *mut u8, share: u32, open_opts: u32) -> i32` (`argc = 6`). Zero DVRT, zero relocs, 1 caller (`0x635ba5`).
- **Callee:** `0x8c79b8` (`IopCreateFile`, 16 args, **`__C_specific_handler` SEH** — rejected in `NT-MM-FRAME-FAST-0008` §5.2).
- **Contract:** Forwards `arg1..arg4`, `share` (`arg7`), `open_opts` (`arg9`), `CreateDisposition = 1` (`arg8`), `Options = 0x20` (`arg15`), and zeros for all other slots (`arg5`, `arg6`, `arg10..arg14`, `arg16`). Low priority (+96 B only, still crosses into native `0x8c79b8`).
