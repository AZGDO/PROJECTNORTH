# NT-MM-FRAME-FAST-0014 — Clean-Room Screen & Behavioral Specifications (`v88_opt47` `0x7f(8)` Stack)

| Field | Value |
|---|---|
| Spec ID | `NT-MM-FRAME-FAST-0014` |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct machine-code + PE `.pdata` / `.reloc` / DVRT audit; behavioral prose, tables, and state transitions only — no copied pseudocode or assembly) |

> [!NOTE]
> **ALL 11 candidates are SEH-free** and have **zero base `.reloc` overlaps**; **10 of 11 have zero DVRT** (`0x23e630` has only `1× sym=7` memset `0x6c3a40`).
> Flagged ABI requirements: **`0x2add40`** requires **`_NB_FAST_RETADDR`** (also check `0x34c040`'s `0x38(%rsp)` when `0x333e14` runs!); **`0x278ed0`** (`argc = 5`) and **`0x94f200`** (`argc = 6`) require **`_NB_FAST_ARGC_GT4`**.

---

## 1. Screen Matrix & Recommended Order

| Order | RVA | Export / Role | Sec / Chunks / Size | Native Frame | `argc` | `GT4` / `RETADDR` | DVRT | Callers | Fit |
|---:|---|---|---:|---:|---:|---|---|---:|---|
| 1 | `0x4d7d60` | Thread/current-thread helper wrapper | `.text` / 1 / **36 B** | `0x28` | 1 | No / No | 0 | **29** | **Yes — #1 trivial** |
| 2 | `0x4f3a04` | Cached feature-flag query (`0xfc40f8`) | `.text` / 1 / **50 B** | `0x28` | 0 | No / No | 0 | 7 | **Yes — #2 trivial** |
| 3 | `0x94f200` | `MmLoadSystemImage` (exported shim) | `PAGE` / 1 / **59 B** | `0x48` | **6** | **GT4** / No | 0 | 3 | **Yes — #3 trivial** |
| 4 | `0x46bff4` | One-shot feature-flag init (`0xfc3d30`) | `.text` / 1 / **99 B** | `0x28` | 0 | No / No | 0 | 1 | **Yes — #4 trivial** |
| 5 | `0x2fb8a0` | Per-PRCB scratch/MDL-buffer pop | `.text` / 1 / **190 B** | `0x38` | 0 | No / No | 0 | **68** | **Yes — #5 high-leverage gem** |
| 6 | `0x47433c` | Worker-list / pool top-up (up to 4 items) | `.text` / 2 / **294 B** | `0x28` | 1 | No / No | 0 | 1 | **Yes — #6 clean** |
| 7 | `0x278ed0` | AutoBoost entry release (callee of `batch50` `0x34c040`) | `.text` / 1 / **302 B** | `0x28` | **5** | **GT4** / No | 0 | **33** | **Yes — #7 pair w/ `0x34c040`** |
| 8 | `0x2add40` | Process address-space lock release | `.text` / 1 / **325 B** | `0x28` | 2 | No / **RETADDR** | 0 | **51** | **Yes — #8 high-leverage** (reuses `batch20` `0x4f5088`) |
| 9 | `0x23e630` | PFN bit-`0x20` wait-and-unlock | `.text` / 1 / **380 B** | `0xe8` | 1 | No / No | `1× sym=7` | 4 | **Yes — #9 clean** (reuses `batch20` `0x22b530`/`0x22b560`) |
| 10 | `0x25b050` | Mid-size lock-heavy helper | `.text` / 4 / 814 B | `0x48` | — | — | 0 | **27** | Defer behind #1–#9 (7 `lock` ops) |
| 11 | `0x94e3e8` | `MmLoadSystemImageEx` backend | `PAGE` / 1 / 1,593 B | `0xd8` | — | — | 0 | 7 | Defer (42 callees) |

---

## 2. Line-Level Clean-Room Contracts (Top 9)

### 2.1 `0x4d7d60` (`.text`, 36 B, `argc = 1`, 29 callers, 0 DVRT)
- **Callee:** `0x2089f0(thread: u64, mode: u32)`.
- **Contract:** If `arg1 == 0`, replace with `gs:[0x188]`. Tail-call/return `0x2089f0(arg1, 1u32)`.

### 2.2 `0x4f3a04` (`.text`, 50 B, `argc = 0`, 7 callers, 0 DVRT)
- **Global:** `0xfc40f8` (`u32`, cached feature value). **Callee:** `0x5e23c4(val: u64, mode: u32) -> u32`.
- **Contract:** Load `v = *(u32*)(nt_base + 0xfc40f8)` zero-extended to `u64`. If `(v & 0x10) != 0`, return `(v & 1) as u32`. Else return `0x5e23c4(v, 3u32)`.

### 2.3 `0x94f200` — `MmLoadSystemImage` (`PAGE`, 59 B, `argc = 6` **`_NB_FAST_ARGC_GT4`**, 3 callers, 0 DVRT)
- **Signature:** `fn(name: u64, prefix: u64, loaded_name: u64, flags: u32, image_info: u64, image_base: u64) -> i32` (`image_info` at `entry_rsp + 0x28`, `image_base` at `entry_rsp + 0x30`).
- **Callee:** `0x94e3e8(name, prefix, loaded_name, 0u32, flags, image_info, image_base) -> i32`.
- **Contract:** If `(flags & 0x7fff_fffc) != 0`, return `0xc00000f2` (`STATUS_INVALID_PARAMETER` variant). Else forward to `0x94e3e8` with `arg4 = 0`, `arg5 = flags`, `arg6 = image_info`, `arg7 = image_base`.

### 2.4 `0x46bff4` (`.text`, 99 B, `argc = 0`, 1 caller, 0 DVRT)
- **Globals:** `0xfc3d30` (`u32`), `0x0dc948` (descriptor address). **Callees:** `0x53e1b4(desc: u64, val: u64, mode: u32)`, `0x53e244(val: u64, mode: u32, desc: u64)`.
- **Contract:** Load `v = *(u32*)(nt_base + 0xfc3d30)`. If `(v & 0x10) != 0`, return. Else set `w = (v | 1) as u64`, call `0x53e1b4(nt_base + 0x0dc948, w, 3u32)`, then call `0x53e244(w, 3u32, nt_base + 0x0dc948)`, return.

### 2.5 `0x2fb8a0` (`.text`, 190 B, `argc = 0`, **68 callers**, 0 DVRT)
- **Globals:** `0x100f4c0` (fallback static table base), `0x100f620` (`u32`, set to `1`), `0x1011694` (`u32`, set to `0x200`). **GS:** `gs:[0x20]` (`KPRCB+0x8838`), `gs:[0x188]` (`KTHREAD`).
- **Callee:** `KeBugCheckEx` (`0x4fd130`).
- **Contract:**
  1. Read `prcb = gs:[0x20]`, `slot = *(u64*)(prcb + 0x8838)`.
  2. If `slot == 0`: write `*(u32*)(nt_base + 0x1011694) = 0x200`, `*(u32*)(nt_base + 0x100f620) = 1`, set `slot = nt_base + 0x100f4c0`.
  3. Read `idx = *(u32*)(slot + 0x15c)`. If `idx == *(u32*)(slot + 0x160)`: bugcheck `KeBugCheckEx(0x1a, 0x440, 0, idx as u64, 0)`.
  4. `rec = slot + (idx as u64) * 0x5078`. Store `*(u64*)(rec + 0x51f0) = gs:[0x188]`. Store `*(u32*)(slot + 0x15c) = idx + 1`.
  5. For `k` in `0..2` (`hdr = rec + 0x180 + k * 0x1028`): zero bytes `[0..0x28)` (40 bytes) and set `*(u32*)(hdr + 0x0c) = 0x200`.
  6. Return `rec + 0x180`.

### 2.6 `0x47433c` (`.text`, 2 chunks `0x47433c..0x4743c8` + `0x6f3036..0x6f30d0`, 294 B, `argc = 1`, 1 caller, 0 DVRT)
- **GS:** `gs:[0x188]`. **Fastfail:** `int 0x29` code `3` on corrupt `LIST_ENTRY`.
- **Callees:** `0x474434(ctx, thread)`, `0x4743d0(ctx, thread)`, `0x4796a8(ctx, 0x10u32, 1u32) -> u64`, `KeSetEvent` (`0x25b3e0`).
- **Contract:**
  1. If `*(u32*)(ctx + 0x29c) != 0`, return `0`.
  2. Read `thread = gs:[0x188]`, call `0x474434(ctx, thread)`.
  3. Re-check `*(u32*)(ctx + 0x29c) != 0`; if non-zero, call `0x4743d0(ctx, thread)` and return `0`.
  4. Compute `cap = *(u64*)(ctx + 0x4850) >> 15`; clamp to `[0x14, 0x80]`; store `*(u32*)(ctx + 0x298) = cap as u32`.
  5. Loop `n = 0; while n < 4`: call `item = 0x4796a8(ctx, 0x10, 1)`; if `item == 0` break. Set `*(u32*)(item + 0x28) |= 1`, `*(u64*)(item + 0x38) = ctx`, tail-insert onto `head = ctx + 0x2a8` (if `*(u64*)(*(u64*)(head + 8)) != head`, `fastfail(3)`). Increment `n`.
  6. If `n == 0`: set `st = 0xc000009a` (skip step 7).
  7. Else (`n > 0`): set `st = 0`, store `*(u32*)(ctx + 0x29c) = n`; if `*(u8*)(ctx + 0x2d0) != 0`, clear `*(u8*)(ctx + 0x2d0) = 0` and call `KeSetEvent(ctx + 0x2b8, 0, 0)`.
  8. Call `0x4743d0(ctx, thread)` and return `st`.

### 2.7 `0x278ed0` — AutoBoost Entry Release (`.text`, 302 B, `argc = 5` **`_NB_FAST_ARGC_GT4`**, **33 callers**, 0 DVRT)
- **Signature:** `fn(entry_plus_10: *mut u8, thread: u64, lock_ptr: u64, update_mask: u32, out_boost: *mut u64) -> void` (`out_boost` at `entry_rsp + 0x28`).
- **GS:** `gs:[0x20]` (`KPRCB+0x8eb8`). **CPU:** `cli` / `sti`, `lock cmpxchg` bit `21` (`0x20_0000`).
- **Callees:** `0x279010(entry_plus_10)`, `0x279dd0()`, `0x21a3b0(thread, lock_ptr, boost, 0)`.
- **Contract:** *(Entered with interrupts disabled!)*
  1. If `(*(i64*)entry_plus_10) < 0` (bit 63 set): set `*(u8*)entry_plus_10 |= 0x02`; CAS-clear bit `21` of `*(u32*)(*(u64*)(gs:[0x20] + 0x8eb8))` (calling `0x279dd0()` if previously set); `sti`; call `0x279010(entry_plus_10)`; `cli`.
  2. Save `boost = *(u32*)(entry_plus_10 + 0x50)`. Zero `*(u32*)(entry_plus_10 + 0x50)`, `*(u8*)(entry_plus_10 + 0x09)`, and `*(u64*)entry_plus_10`.
  3. If `update_mask != 0`: `idx = *(u8*)(entry_plus_10 + 0x08) & 0x3f`; `base = entry_plus_10 - (idx as u64) * 0x58`; `*(u16*)(base - 8) |= (if (idx & 31) < 8 { 1u8 << (idx & 7) } else { 0 }) as u16` *(x86 `shlb`: `QUIRK-EX-ABBIT-0001` — shifts `1u8` by `idx & 31`, which equals `1 << idx` for valid slots `0..5` and `0` for `8..31`)*.
  4. CAS-clear bit `21` of `*(u32*)(*(u64*)(gs:[0x20] + 0x8eb8))` (calling `0x279dd0()` if previously set); `sti`.
  5. If `out_boost != 0`: store `*(u64*)out_boost = boost as u64`. Else if `boost != 0`: call `0x21a3b0(thread, lock_ptr, boost as u64, 0)`.

### 2.8 `0x2add40` — Process Address-Space Lock Release (`.text`, 325 B, `argc = 2`, **`_NB_FAST_RETADDR`**, **51 callers**, 0 DVRT)
- **Signature:** `fn(mode: u32, old_irql: u8) -> void` (`mode` bit `0`: keep IRQL / skip lower; bit `1`: exclusive vs shared; `old_irql == 0x11` skips IRQL lower).
- **Globals:** `0xfc6b46` (`u8`, bit `0` = instrumented lock gate), `0xf0d498` (`u32`, non-zero bypasses instrumented helpers), `0xfc6d60` (`u32`, gates `0x4f5088`). **GS:** `gs:[0x188]` -> `+0xb8` (`EPROCESS`) -> `+0x410` (`proc_ext`) -> **`+0x3ec`** (`u32` lock pointer!).
- **Callees:** `0x333e14(lock_ptr, retaddr)` (exclusive release), `0x2b3488(lock_ptr, retaddr)` (shared release), `0x4f5088(old_cr8, old_irql)` (**`batch20.blood`**).
- **Contract:**
  1. `lock_ptr = *(u64*)(*(u64*)(gs:[0x188] + 0xb8) + 0x410) + 0x3ec`. `skip_irql = (mode & 1) != 0 || old_irql == 0x11`. `instr = (*(u8*)(nt_base + 0xfc6b46) & 1) != 0 && *(u32*)(nt_base + 0xf0d498) == 0`.
  2. If `(mode & 2) != 0` (exclusive): if `instr`, call `0x333e14(lock_ptr, retaddr)`; else store `*(u32*)lock_ptr = 0`.
  3. Else (shared): if `instr`, call `0x2b3488(lock_ptr, retaddr)`; else `lock_and_u32(lock_ptr, 0xbfff_ffff)` then `lock_sub_u32(lock_ptr, 1)`.
  4. If `!skip_irql` and not `(instr && (mode & 1) != 0)`: *(note: shared `instr` at `0x2ade5f` jumps to `0x2addb3` to lower IRQL; exclusive `instr` at `0x2ade7b` jumps to `0x2addb3` to lower IRQL!)* if `*(u32*)(nt_base + 0xfc6d60) != 0`, call `0x4f5088(read_cr8() as u8, old_irql)`; write `cr8 = old_irql as u64`.
- *(Note: `0x34c040` in `batch50` also passes `entry_rsp + 0x00` (`retaddr`) to `0x333e14` at `0x34c1c4` — add `_NB_FAST_RETADDR` to `0x34c040` if `0xfc6b46 & 1` is ever active!)*

### 2.9 `0x23e630` — PFN Bit-`0x20` Wait & Unlock (`.text`, 380 B, `argc = 1`, 4 callers, `1× sym=7` memset `0x6c3a40`)
- **Globals:** `0xfc52ac` (`u32` spin mask), `0xfc6af8` (`u32` bit `0x40`). **Fastfail:** `int 0x29` code `3` on corrupt wait list.
- **Callees:** `0x6c3a40` (memset `0x40` B), `0x43dac0(pfn, 1, 0) -> u64`, `0x4388d0(&event)`, `0x2a9880(pfn_parent, 1, 0)`, `0x22b560`/`0x22b530` (**`batch20.blood`**).
- **Contract:**
  1. Allocate a 64-byte-aligned 64-byte local `wait_blk` (zeroed; alignment guaranteed via `[u64; 16]` aligned up to 64 B so bits `[5:0] == 0` when stored shifted `>> 3` into `*(u64*)pfn`).
  2. Compute `pfn_parent = *(u64*)(pfn + 0x08) | 0x8000_0000_0000_0000`.
  3. **Wait loop (`while (*(u8*)(pfn + 0x22) & 0x20) != 0`):**
     - Clear `*(u32*)(wait_blk + 0x10) = 0`. Call `tail = 0x43dac0(pfn, 1, 0)`.
     - If `tail != 0`: verify `*(u64*)(*(u64*)(tail + 8)) == tail` (else `fastfail(3)`), push `wait_blk` onto tail before `tail` (`wait_blk[+0] = tail`, `wait_blk[+8] = old_blink`, `*old_blink = wait_blk`, `tail[+8] = wait_blk`).
     - Else (`tail == 0`): self-link `wait_blk[+0] = wait_blk[+8] = wait_blk`, replace bits `[43:1]` of `*(u64*)pfn` with `(wait_blk >> 3)` (keeping bits `[63:44]` and bit `0` via mask `0xffff_f000_0000_0001`).
     - On both branches: `lock_and_u64(pfn + 0x18, 0x7fff_ffff_ffff_ffff)`, call `0x4388d0(wait_blk)`, then re-acquire bit `63` of `*(u64*)(pfn + 0x18)` with `lock bts` + `pause` / HVL notify (`0xfc52ac`, `0xfc6af8 & 0x40`, `0x22b560`/`0x22b530`).
  4. Set bit `5` (`0x20`) of `*(u8*)(pfn + 0x22)`.
  5. If bit `62` (`0x4000_0000_0000_0000`) of `*(u64*)(pfn + 0x18)` is clear AND `(*(u8*)pfn_parent & 0x20) == 0`: call `0x2a9880(pfn_parent, 1, 0)`.
  6. `lock_and_u64(pfn + 0x18, 0x7fff_ffff_ffff_ffff)`. Return.

---

## 3. Deferred Summary
- **`0x25b050` (`.text`, 4 chunks, 814 B, 27 callers, 0 DVRT, SEH-free):** 7 `lock` ops, 3 callees; defer behind #1–#9.
- **`0x94e3e8` (`PAGE`, 1 chunk, 1,593 B, 7 callers, 0 DVRT, SEH-free):** 42 callees (reuses `batch12`/`batch49`/`rtl_more`); defer behind #1–#9.
