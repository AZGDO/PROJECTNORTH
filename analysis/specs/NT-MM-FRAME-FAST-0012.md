# NT-MM-FRAME-FAST-0012 — Clean-Room Behavioral Specifications (`0x34c040` & `0x31f970` `sub_ctx` Map)

| Field | Value |
|---|---|
| Spec ID | `NT-MM-FRAME-FAST-0012` |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct machine-code + PE `.pdata` / `.reloc` / DVRT audit; behavioral prose, tables, and state transitions only — no copied pseudocode or assembly) |
| Dynamic address helper | `pte_base_b38() = *(u64*)(nt_base + 0xfc54c8)` (`batch38.blood`) |

> [!NOTE]
> Both functions are **SEH-free**, have **zero base `.reloc` overlaps**, do **not** capture `[entry_rsp + 0x00]` (`_NB_FAST_RETADDR` not required), and have **`argc <= 4`** (`_NB_FAST_ARGC_GT4` not required).

---

## 1. `sub_14034c040` (`0x34c040`) — Pool / Cache-Aware Push-Lock & Spinlock Release

### 1.1 Metadata & Dependencies
- **Section / chunks / size:** `.text`, 1 chunk `0x34c040..0x34c1fe`, **446 B** (`flags = 0`, no unwind handler).
- **DVRT / relocs:** None (`0` bytes, `0` `movabs`).
- **Signature:** `fn(mode: u32, lock_ctx: *mut u8) -> void` (`ecx = mode`, `rdx = lock_ctx`; paired with `0x2408f0`).
- **Stack frame:** `3` register saves into shadow space + `push rdi` + `sub rsp, 0x30` (`0x38` B native).
- **Callers / stack delta:** Appears on `v84_opt43` `0x7f(8)` stack at **+256 B** delta; also callee of `0x2d7f9c` (`batch48.blood`) and `0x34f250`.

**`lock_ctx` layout (24 bytes, shared with `0x2408f0` and `0x34cf50`):**

| Offset | Width | Field | Role in `0x34c040` |
|---:|---|---|---|
| `+0x08` | `u64` | `lock_ptr` | Address of push-lock (`mode == 0`) or spinlock (`mode != 0`) |
| `+0x10` | `u8` | `old_irql` | Saved IRQL restored when `mode != 0` |

*(On exit on all non-bugcheck paths, `*(u64*)(lock_ctx + 0x08)` is cleared to `0`.)*

**Globals:**

| RVA | Width | Role |
|---|---|---|
| `0xf0d498` | `u32` | Non-zero bypasses instrumented spinlock release helper `0x333e14` |
| `0xfc6b46` | `u8` | Bit `0` (`0x01`) gates instrumented spinlock release path (`0x333e14`) |
| `0xfc6d60` | `u32` | Non-zero gates IRQL lower-tracking helper `0x4f5088` |

**Callees (6):**

| Target RVA | Name / Role | Signature | Existing Blood? |
|---|---|---|---|
| `0x278ed0` | AutoBoost lock release helper | `(entry_plus_10: u64, thread: u64, lock_ptr: u64, flag: u32, zero: u64) -> void` | Check `batch20`–`batch48` |
| `0x279dd0` | PRCB deferred-interrupt check | `() -> void` | Check prior batches |
| `0x27c9d0` | `ExfTryToWakePushLock` (exported) | `(lock_ptr: u64) -> void` | No |
| `0x333e14` | Instrumented spinlock release | `(lock_ptr: u64, unused_rdx: u64) -> void` *(see quirk below)* | No |
| `0x34c250` | `KiCheckForKernelApcDelivery` (exported) | `() -> void` | No |
| `0x4f5088` | IRQL lower-tracking notify | `(old_cr8: u8, new_irql: u8) -> void` | **`batch20.blood`** |
| `0x4fd130` | `KeBugCheckEx` (exported) | `(0x162, thread, lock_ptr, 0, 0) -> !` | Yes |

### 1.2 Exact Behavioral Contract

1. Load `lock_ptr = *(u64*)(lock_ctx + 0x08)`. Branch on `mode != 0` (`testl %ecx, %ecx`).

#### Path A — `mode != 0` (Spinlock release + IRQL lower)
2. Read `old_irql = *(u8*)(lock_ctx + 0x10)`.
3. Check `(*(u8*)(nt_base + 0xfc6b46) & 0x01) != 0`:
   - If set and `*(u32*)(nt_base + 0xf0d498) == 0`: call `0x333e14(lock_ptr, saved_rdx_shadow)` (note: `0x34c1c4` passes whatever happens to be in `[rsp + 0x38]`, which is uninitialized stack padding inside `0x34c040` unless `0x333e14` ignores `rdx` — verify before porting; if `0x333e14` is called, it handles the lock clear itself and skips step 4).
   - Otherwise: plain non-atomic `*(u32*)lock_ptr = 0` (`movl %edi, (%rsi)`). *(Match x86-64 release store semantics; `movl` on TSO is release.)*
4. If `*(u32*)(nt_base + 0xfc6d60) != 0`: call `0x4f5088(Hal.read_cr8() as u8, old_irql)` (`batch20.blood`).
5. Write `cr8 = old_irql as u64`.
6. Clear `*(u64*)(lock_ctx + 0x08) = 0` and return.

#### Path B — `mode == 0` (Exclusive push-lock release + AutoBoost + critical-region leave)
2. Execute atomic `prev = lock_xadd_u64(lock_ptr, -1i64)` (`lock xaddq %rax, (%rsi)` with `rax = 0xffff_ffff_ffff_ffff`).
3. If `(prev & 0x06) == 0x02` (`EX_PUSH_LOCK_WAITING` set and `EX_PUSH_LOCK_WAKING` clear): call `ExfTryToWakePushLock(lock_ptr)` (`0x27c9d0`).
4. Read `thread = gs:[0x188]`. Execute `cli`.
5. **AutoBoost entry scan:**
   - `ab_base = *(u64*)(thread + 0x470)` (`KTHREAD.AbEntrySummary` / entry table pointer; stride `0x58` bytes, count `*(u8*)(ab_base + 0x0c)`).
   - `masked_lock = lock_ptr & 0x7fff_ffff_ffff_fffc`.
   - For `i` in `0 .. *(u8*)(ab_base + 0x0c)`:
     - `entry = ab_base + i * 0x58`.
     - `raw_ptr = *(u64*)(entry + 0x10)`.
     - If `(raw_ptr & 0x7fff_ffff_ffff_fffc) == masked_lock`:
       - Skip entry and continue if `*(u8*)(entry + 0x1a) == 0` OR `(raw_ptr & 0x01) != 0`.
       - Otherwise (matching active AutoBoost entry): clear `*(u8*)(entry + 0x1a) = 0`, call `0x278ed0(entry + 0x10, thread, lock_ptr, 1u32, 0u64)`, and jump straight to **step 7** (leaving interrupts in whatever state `0x278ed0` leaves them!).
6. **No matching AutoBoost entry:**
   - Test bit `16` (`0x10000`) of `*(u32*)(thread + 0x78)` (`KTHREAD.MiscFlags` / AutoBoost-disabled bit).
   - If bit `16` is **clear**: bugcheck `KeBugCheckEx(0x162, thread, lock_ptr, 0, 0)` (`KERNEL_AUTO_BOOST_INVALID_LOCK_RELEASE`).
   - If bit `16` is **set**: read `prcb = gs:[0x20]`, `flags_ptr = *(u64*)(prcb + 0x8eb8)`. If `flags_ptr != 0`: loop `lock cmpxchg` clearing bit `21` (`0x20_0000`) of `*(u32*)flags_ptr`; if old value had bit `21` set, call `0x279dd0()`. Then execute `sti`.
7. **Critical-region leave & APC check:**
   - Wrapping-add `1` to `*(u16*)(thread + 0x1e6)` (`SpecialApcDisable`).
   - If new `*(u16*)(thread + 0x1e6) == 0`: let `apc_head = thread + 0x98`; if `*(u64*)apc_head != apc_head`, call `KiCheckForKernelApcDelivery()` (`0x34c250`).
8. Clear `*(u64*)(lock_ctx + 0x08) = 0` and return.

### 1.3 Quirks & Pure Unit-Test Helpers
- `QUIRK-EX-LOCKREL-0001`: On `mode != 0` with `0xfc6b46 & 1 && 0xf0d498 == 0`, `0x333e14` receives uninitialized `[rsp + 0x38]` as `rdx` (likely unused by `0x333e14`; confirm if porting `0x333e14`, otherwise call `Hal.call_va2(0x333e14, lock_ptr, 0)`).
- `QUIRK-EX-LOCKREL-0002`: When an AutoBoost entry matches in step 5, `0x34c040` does **not** execute `sti` or clear `KPRCB+0x8eb8` bit `21` itself — `0x278ed0` owns interrupt restoration before step 7.
- **Pure helpers for `blood test`:**
  - `ab_should_wake_pushlock(prev: u64) -> bool`: `(prev & 0x06) == 0x02`.
  - `ab_lock_key(p: u64) -> u64`: `p & 0x7fff_ffff_ffff_fffc`.
  - `ab_entry_matches(raw_ptr: u64, active: u8, lock_ptr: u64) -> bool`: `(raw_ptr & 0x7fff_ffff_ffff_fffc) == (lock_ptr & 0x7fff_ffff_ffff_fffc) && active != 0 && (raw_ptr & 1) == 0`.

---

## 2. `sub_14031f970` (`0x31f970`) — `sub_ctx` Field Map & Precision Notes

*(Supplements `NT-MM-FRAME-FAST-0011` §2.1 — `.text`, 11 contiguous chunks `0x31f970..0x31ffdd`, 1,645 B, `argc = 4`, SEH-free via `__GSHandlerCheck` `0x5038d4`, zero base `.reloc`, 2× zero-bias `pte_base_b38()` at `0x31fa90` and `0x31ff23`.)*

### 2.1 Exact `sub_ctx` Layout (`0x50` bytes passed to `0x24b830`, `0x35d8ac`, `0x320248`)
In native `0x31f970`, `sub_ctx` starts at `rsp + 0x60` (and `rbp = rsp + 0x100`, so `sub_ctx + off` is `rbp + (off - 0xa0)`):

| `sub_ctx` Offset | Width | Init | Written By | Role |
|---:|---|---|---|---|
| `+0x00` | `u32` | `0` | Steps 1–2 | `flags`: `0x01` (`*base==2`), `0x02` (`*base==1`), `0x04` (`base+0x50` bit 14), `0x08` (`base+0x50` bit 18), `0x10` (`base+0x50` bit 14), `0x20` (`*base==5`), `0x40` (`*(*(base+8)+8) > 0x1000`), `0x100` (`(vad+0xb8 & 0x0f) == 0`), `0x40000` (`base+0x38` bit 5) |
| `+0x04` | `u32` | `0` | Prologue | Zeroed padding / reserved field |
| `+0x08` | `u64` | — | Step 3 | `fault_ctx` (`arg1`) |
| `+0x10` | `u64` | — | Step 3 | `orig_va = *(u64*)fault_ctx` (captured before `0x31fff0`) |
| `+0x18` | `u64` | — | Step 4 | `0` on `lock_ctx == 0` path; `pte` (`arg2`) on `lock_ctx != 0` path |
| `+0x20` | `u32` | — | Step 4 | `prot_a` (`prot` on `lock_ctx == 0`, or resolved `prot` initialized to `0x18` on `lock_ctx != 0`) |
| `+0x24` | `u32` | — | Step 4 | `prot_b` (identical copy of `prot_a`) |
| `+0x28` | `u64` | `0` | Prologue | Zeroed reserved field |
| `+0x30` | `i32` | — | Step 3 | Return value of `0x31fff0(fault_ctx, 0, &mut out_vad)` (`batch25`) |
| `+0x34` | `u32` | `0` | Prologue | Zeroed (native stores `u64` 0 at `+0x34`, then overwrites `+0x38`) |
| `+0x38` | `u64` | `0` | Step 2 | `base = proto & !1` (written when `flags & 0x23 != 0` OR `tag != 0 && *base == 4`) |
| `+0x40` | `u64` | — | Step 3 | `out_vad` (`0` or resolved VAD pointer) |
| `+0x48` | `u64` | `0` | Step 2 | `ext_field = *(u64*)(base + 0x30)` (only when `tag != 0 && *base == 4`) |

*(Note: additional local slots outside the `0x50`-byte `sub_ctx` passed to callees: `opt` (`rbp - 0x50`: holds `base` before `0x261fa0` loop, then `if flags & 0x20 != 0 { base } else { 0 }`), `saved_fault_va` (`rbp - 0x38`), `pfn_arr: [u64; 15]` (`rbp - 0x30`), `count: u64` (`rsp + 0x50`), `prot_local: u32` (`rsp + 0x34` / `0x38`), `ext_val: u64` (`rsp + 0x40`), `use_ext: u8` (`rsp + 0x30`).)*

### 2.2 Precision Notes Verified Against Machine Code
- **`0x244c40` (`0x31ff3c`):** takes **1 arg** (`rcx = parent_pte_val`, immediately overwrites `rdx = 0xffffffff`); returns `i32` (non-zero selects `(parent_pte_val >> 5) & 0x1f` over `(pte_val >> 5) & 0x1f` when testing `(prot & 0x18) == 0x10`).
- **`0x4894f4` (`0x31ffbf`):** called as `0x4894f4(orig_va, out_vad, 0, &mut prot_local) -> u64` (`r8` is not loaded before the call in native code, so `r8` is ignored by `0x4894f4`).
- **`0x24a5c0` (`0x31fbe8`):** called as `0x24a5c0(orig_va, &mut prot_local, &mut out_vad) -> u64`; if returned `out_vad != 0`, unlocks via `0x2add40(1, 0x11)`.
- **`0x31f970` `start_pfn_pte` formula (`0x31fcd2..0x31fceb`):** `delta_pages = ((orig_va_cur - sub_ctx.orig_va) >> 12) as u32`; `start_pfn_pte = pte - (delta_pages as u64) * 8`.
- **`0x31fed0..0x31ff03` `0x35d8ac` gate:** runs only when `use_ext != 0 && ext_val != 0 && out_vad != 0 && prot_eff != 0x18 && (prot_eff & !7) != 0x10`; stores return value into `count` before calling `0x320248(&sub_ctx, &mut count)`.
- **`0x31fe58..0x31ffce` `0xc0000017` path:** when `flags & 0x20 != 0 && (base[+0x38] & 0x08) != 0`, unlocks `0x2feca0(lock_ctx, 0x11)` if `lock_ctx != 0`, then returns `0xc0000017`.
- **`0x31fe41` / `0x31fde6`:** if `count >= 16` (`use_large == 1`), calls `0x234248(lock_ctx)` before unlocking `0x2feca0(lock_ctx, 0x11)`, iterates `0x261fa0` reading PFNs directly from advancing `start_pfn_pte`, then calls `0x2da4e0(lock_ctx)` after the loop; always adds `count as u32` to `gs:[0x2e9c]` and restores `*(u64*)fault_ctx = saved_fault_va`.
- **`0x31fe0a..0x31fe13` `flags & 4` early-exit:** tests `q = prot_eff >> 3`: proceeds only if `q == 1 || (q == 3 && (prot_eff & 7) != 0)`; otherwise unlocks `0x2feca0(lock_ctx, 0x11)` and returns `0`.
