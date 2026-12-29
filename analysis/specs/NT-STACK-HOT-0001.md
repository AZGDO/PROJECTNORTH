# NT-STACK-HOT-0001 — Clean-Room Behavioral Specifications (`v98_opt57` `smp=2` `BugCheck 0x7f(8)` Stack Offenders)

| Field | Value |
|---|---|
| Spec ID | `NT-STACK-HOT-0001` (items `NT-STK-0001`..`NT-STK-0006`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct machine-code + PE `.pdata` / `.reloc` / DVRT audit; behavioral prose, tables, and state transitions only — no copied pseudocode or assembly) |
| Overflow context | `v98_opt57` `smp=2` `BugCheck 0x7f(8)` (24 KiB kernel stack): 43 matched `flex_n*` frames = `20,488 B` vs native `12,824 B` (`+7,664 B`, `+59.8%`) |
| Dynamic address helper | `pte_base_b38() = *(u64*)(nt_base + 0xfc54c8)` (`batch38.blood`) |

> [!NOTE]
> **All 6 offenders are SEH-free** (`0x5038d4` on `0x99a14c`, `0x997b20`, `0x9c7d44`, and `0x75deb4` is standard `__GSHandlerCheck`), have **zero base `.reloc` overlaps**, and **ALL 6 have `argc > 4`** (requiring **`_NB_FAST_ARGC_GT4`** if ported). **`0x644c00`** additionally requires **`_NB_FAST_RETADDR`**.

---

## 1. Summary Matrix & Triage Order

| Spec ID | RVA | Sec / Chunks / Size | Nat / Ours / Delta | `argc` | Flags | DVRT (`sym=7` / `movabs`) | Callers | Callees | Recommendation |
|---|---|---|---:|---:|---|---|---:|---:|---|
| `NT-STK-0004` | `0x644c00` | `.text` / 1 / **467 B** | `200 / 504 / +304 B` | **9** | `GT4`, **`RETADDR`** | 3 / 0 | 0 *(indirect via `.data` `0xe021f0`)* | 7 | **#1 Best fast rewrite** (tiny, 0 `gs`/`cr8`/`lock`, Dif hook `0x35` wrapper for `ZwQueryEaFile`) |
| `NT-STK-0002` | `0x997b20` | `PAGE` / 2 / **1,221 B** | `776 / 1,112 / +336 B` | **12** | `GT4` | 1 / 0 | **6** | 27 | **#2 Feasible medium rewrite** (linear CM hive base-key attach, 0 DVRT `movabs`, +336 B) |
| `NT-STK-0006` | `0x75deb4` | `PAGE` / 1 / **1,344 B** | `248 / 520 / +272 B` | **5** | `GT4` | 0 / 0 | **9** | 18 | **Medium / Defer behind #1–#2** (0 DVRT, 1 chunk, **but** calls `0xab6758` w/ **12 args** + 8× 5-arg `0xac5f38`) |
| `NT-STK-0005` | `0x4d2cbc` | `.text` / 1 / 2,055 B | `264 / 536 / +272 B` | **5** | `GT4` | 0 / **5** (`pte_base`) | 1 | 30 | **Defer** (5 DVRT `pte_base` slots, 30 MM callees, 1 caller) |
| `NT-STK-0001` | `0x99a14c` | `PAGE` / 2 / 3,971 B | `824 / 1,304 / +480 B` | **10** | `GT4` | 1 / 0 | 1 | **43** | **Too complex for fast rewrite** (43 callees, deep CM hive-mount state machine, 1 caller) |
| `NT-STK-0003` | `0x9c7d44` | `PAGE` / 2 / 5,092 B | `456 / 792 / +336 B` | **9** | `GT4` | **6** / 0 | 2 | 20 | **Too complex for fast rewrite** (5.1 KB, 68 RIP-rel GUID/data globals, 6× `sym=7`) |

*(Total delta across the top 2 feasible rewrites `NT-STK-0004` + `NT-STK-0002` = **+640 B**; adding `NT-STK-0006` = **+912 B**.)*

---

## 2. `NT-STK-0004` — `0x644c00` (Dif Hook `0x35` Pre/Post Wrapper for `ZwQueryEaFile`)

- **Evidence class:** `decompiler-derived`. **Section / chunks / size:** `.text`, 1 chunk `0x644c00..0x644dd3`, **467 B**.
- **Native frame:** `0xc8 B` (5 pushes + `sub rsp, 0xa0`; `rbp = entry_rsp - 0x37`). No `/GS` cookie, no `gs:` / `cr8` / `lock` / `cli` / `sti` / `int 0x29`.
- **Dispatch note:** Zero direct `call`/`jmp` callers; referenced by pointer at **`.data` `0xe021f0`** (`DifRegisterPlugin` dispatch table). Verify `.bthnk` hooks `0x644c00` directly so indirect calls through `0xe021f0` land on the fast body.
- **DVRT:** `3× sym=7` (`0x644c3b` = `0x6c3a40` memset; `0x644ced`, `0x644d91` = `0x6b77f0` `_guard_dispatch_icall`). Zero `movabs`, zero base `.reloc`.
- **Signature (`_NB_FAST_ARGC_GT4` + `_NB_FAST_RETADDR`):**
  `fn(file_handle: u64, iosb: u64, buf: u64, length: u32, return_single: u8, ea_list: u64, ea_list_len: u32, ea_index: u64, restart_scan: u8) -> i32`
  *(Stack args `arg5..arg9` at `entry_rsp + 0x28..0x48`; `retaddr` at `entry_rsp + 0x00`.)*
- **Globals:**
  - `0xf03cc0` (Dif hook list lock object)
  - `0xf041a0` (`u8` flag enabling hook list locking)
  - `0xf047b0` (`u32` flags; bit `11` / `0x800` also enables hook list locking)
- **Callees (7):** `0x496c24` (**`batch24.blood`**), `0x4d819c() -> u64`, `0x21fe20(lock) -> u8`, `0x3cb2f0(lock)`, `ZwQueryEaFile` (`0x6ac810`, **9 args**), `0x6c3a40` (memset), `0x6b77f0` (CFG icall).

**`ctx` local frame layout (80 bytes, `0x50`, zero-initialized at entry):**

| Offset | Width | Field |
|---:|---|---|
| `+0x00` | `u64` | Caller `retaddr` (if `hook[+0x0c] & 0x18`) or `0x4d819c()` (if `hook[+0x0c] & 0x04`), else `0` |
| `+0x08` | `u8` | `restart_scan` (`arg9`) |
| `+0x10` | `u64` | `ea_index` (`arg8`) |
| `+0x18` | `u32` | `ea_list_len` (`arg7`) |
| `+0x20` | `u64` | `ea_list` (`arg6`) |
| `+0x28` | `u8` | `return_single` (`arg5`) |
| `+0x2c` | `u32` | `length` (`arg4`) |
| `+0x30` | `u64` | `buf` (`arg3`) |
| `+0x38` | `u64` | `iosb` (`arg2`) |
| `+0x40` | `u64` | `file_handle` (`arg1`) |
| `+0x48` | `i32` | `status` (returned by `ZwQueryEaFile`; readable/mutable by post-callbacks) |

**Exact behavioral contract:**
1. Zero 80-byte local `ctx`. Call `hook_obj = 0x496c24(0x35u32)`.
2. **Pre-hook phase (skip if `hook_obj == 0`):**
   - Read `hflags = *(u32*)(hook_obj + 0x0c)`. If `(hflags & 0x18) != 0`, set `ctx[+0x00] = retaddr`; else if `(hflags & 0x04) != 0`, set `ctx[+0x00] = 0x4d819c()`.
   - Populate `ctx[+0x08..+0x47]` from `arg1..arg9` per the table above.
   - Compute `need_lock = *(u8*)(nt_base + 0xf041a0) != 0 || (*(u32*)(nt_base + 0xf047b0) & 0x800) != 0`.
   - If `need_lock`: call `locked = 0x21fe20(nt_base + 0xf03cc0) != 0`; if `!locked`, skip pre-hook loop.
   - Walk `LIST_ENTRY` at `head = hook_obj + 0x20`: for each `node != head`, let `entry = node - 0x10`; if `entry != 0`, call `*(fn*)(entry + 0x08)(&mut ctx)` via `_guard_dispatch_icall` (`0x6b77f0`).
   - If `locked`, call `0x3cb2f0(nt_base + 0xf03cc0)`.
3. **Target syscall:** call `ctx[+0x48] = ZwQueryEaFile(file_handle, iosb, buf, length, return_single, ea_list, ea_list_len, ea_index, restart_scan)` (`0x6ac810`, 9 args — requires `call_va9` or equivalent!).
4. **Post-hook phase (skip if `hook_obj == 0`):**
   - Re-evaluate `need_lock`; if `need_lock`, call `locked2 = 0x21fe20(nt_base + 0xf03cc0) != 0` and skip loop if `!locked2`.
   - Walk `LIST_ENTRY` at `head = hook_obj + 0x30`: for each `node != head`, let `entry = node - 0x10`; if `entry != 0`, call `*(fn*)(entry + 0x08)(&mut ctx)` via `0x6b77f0`.
   - If `locked2`, call `0x3cb2f0(nt_base + 0xf03cc0)`.
5. Return `ctx[+0x48]` (`i32`).

- **Complexity / parity note:** Only new HAL requirement to check is `call_va9` for `ZwQueryEaFile` (or forwarding directly if already supported). Pure helper: `dif_needs_lock_s04(flag_b: u8, flags_d: u32) -> bool`.

---

## 3. `NT-STK-0002` — `0x997b20` (CM Hive Base-Key Open & Primary-Key Attach)

- **Evidence class:** `decompiler-derived`. **Section / chunks / size:** `PAGE`, 2 chunks (`0x997b20..0x997fb4`, `1,172 B` + `0xb2768a..0xb276bb`, `49 B`), **`1,221 B`**.
- **Native frame:** `0x308 B` (7 pushes + `sub rsp, 0x2d0`; `rbp = entry_rsp - 0x208`), protected by `/GS` cookie (`0xe0a740`, `0x5038d4` `__GSHandlerCheck`).
- **DVRT:** `1× sym=7` (`0x997baa` = `0x6c3a40` memset `0x1d0` B). Zero `movabs`, zero base `.reloc`.
- **Signature (`_NB_FAST_ARGC_GT4`):**
  `fn(hive: u64, obj_name: u64, cm_hive: u64, use_neg1: u8, arg5: u32, is_primary: u8, event: u64, sec_desc: u64, arg9: u64, out_key_node: *mut u64, lock_held: u8, err_ctx: *mut u8) -> i32`
  *(Stack args `arg5..arg12` at `entry_rsp + 0x28..0x60`.)*
- **Globals:** `0xe0a740` (`/GS` cookie), `0xeefb14` (`u32` monotonic counter, `lock xadd +1`), `0xfc6b00` (`CmKeyObjectType*`), `0xfc6b48` (`u32` bit `0x0100_0000` trace/notify gate), `0xfd8008` (`u64` callback gate).
- **Callees (27):** Existing Blood: `ObfDereferenceObject` (`0x2bbbd0`, **`batch21.blood`**), `0x6a9380` & `ExAllocatePool2` (`0xb800f0`, **`batch48.blood`**). Key native: `KeResetEvent` (`0x300f60`), `PsGetCurrentSilo` (`0x40eff0`), `ZwClose` (`0x6a9ff0`), `ObReferenceObjectByHandle` (`0x871450`), `ObOpenObjectByNameEx` (`0x8b6fc0`, **8 args**), `0x3e78a0`, `0x423bd0`, `0x431500`, `0x4495f0` (tag `'CMNb'` `0x624e4d43`), `0x46e5a4` (**5 args**), `0x49eebc`, `0x7e40c8`, `0x7e845c`, `0x8528d0`, `0x85f180`, `0x997930`, `0x997a14`, `0x999940`, `0x999a60`, `0xbc78e0/920/a84/b34`.
- **Behavioral contract (IRQL `PASSIVE_LEVEL`, `PAGE`):**
  1. Zero `0x1d0`-byte local parse context `pctx` (`rbp - 0x40 .. rbp + 0x18f`) and `0x40`-byte `lock_ctx` (`rsp + 0x78` + `rbp + 0x190..0x1bf`); initialize via `0x999940(&mut pctx)` and `0x431500(&mut lock_ctx)`.
  2. **Hive busy bit (`cm_hive + 0xa0`, bit `0x20`):** if clear, set bit `0x20`, save `set_busy = 1`, store `*(u64*)(cm_hive + 0x1048) = gs:[0x188]`.
  3. Call `st = 0x997a14(cm_hive, arg5)`. If `st < 0`: call `0x46e5a4(err_ctx, 0, 0x1e, st, 0x10)` and skip to step 10 (busy-bit clear + `0x999a60`).
  4. Populate `pctx`: `pctx[+0x00] = if is_primary != 0 { 0x843 } else { 0x43 }`; `pctx[+0x30] = cm_hive`; `pctx[+0x28] = if use_neg1 != 0 { 0xffff_ffff } else { *(u32*)(*(u64*)(cm_hive + 0x40) + 0x24) }`; `pctx[+0x50] = arg9`.
  5. Build `OBJECT_ATTRIBUTES` (`Length = 0x30`, `RootDirectory = hive`, `ObjectName = obj_name`, `Attributes = 0x240`, `SecurityDescriptor = sec_desc`, `SecurityQualityOfService = 0`). Call `silo = PsGetCurrentSilo()`, then `st = ObOpenObjectByNameEx(&oa, *CmKeyObjectType, 0, 0, 0x2001f, &pctx, silo, &mut handle)`.
     - On `st < 0`: call `0x46e5a4(err_ctx, 0, 0x1e, st, 0x20)`, copy 80 bytes (`0x50`) from `pctx[+0x180..+0x1cf]` (`rbp + 0x140..0x18f`) into `err_ctx[+0x160..+0x1af]`, skip to step 10.
  6. Reference key object via `ObReferenceObjectByHandle(handle, 0, *CmKeyObjectType, 0, &mut key_obj, 0)` and `ZwClose(handle)`.
  7. Acquire CM locks (`0xbc78e0(&mut lock_ctx2)` where `lock_ctx2` is `rbp + 0x190`, plus `0xbc7b34()` if `lock_held == 0`). Fetch `kname = 0x85f180(*(u64*)(key_obj + 0x08))`; release `0xbc7a84()` if `lock_held == 0`.
  8. If `kname == 0` or `buf = ExAllocatePool2(0x100, kname.Length, 'CMhp')` fails (`0x70684d43`): set `st = 0xc000009a`, optionally re-release `0xbc7b34()` (when `lock_held == 0`), run cold chunk `0xb2768a` (`0x49eebc(cm_hive, key_obj[+8], &mut lock_ctx)`, `0x423bd0(&mut lock_ctx, 0)`, `0xbc7a84()` if `lock_held == 0`), release `0xbc7920(&mut lock_ctx2)`, free `kname` via `0x4495f0(kname, 'CMNb')` if non-null, deref `key_obj`, go to step 10.
  9. Store `buf` at `cm_hive + 0x748`, set `Length = 0`, `MaxLength = kname.Length` at `cm_hive + 0x740/+0x742`, copy name via `0x3e78a0(cm_hive + 0x740, kname)`. Clear `*(u8*)(cm_hive + 0x8d) = 0`. Atomically assign `*(u32*)(cm_hive + 0x68c) = lock_xadd_u32(0xeefb14, 1) + 1`. Call `0xbc7b34()` if `lock_held == 0`. If `is_primary != 0`: call `0x8528d0(key_obj[+8])`, store `*(u64*)(cm_hive + 0xb78) = key_obj[+8]`, and if `event != 0`, call `KeResetEvent(event)` + `0x7e845c(cm_hive, event)`. If `*(u64*)(nt_base + 0xfd8008) != 0`, call `0x997930(key_obj[+8], 0x21u8)`. Release `0xbc7920(&mut lock_ctx2)` (and `0xbc7a84()` if `lock_held == 0`). If `out_key_node != 0`, call `0x8528d0(key_obj[+8])` and store `*out_key_node = key_obj[+8]`. Call `ObfDereferenceObject(key_obj)`. If `is_primary != 0`, set `*(u8*)(cm_hive + 0xb80) = 1`. Free `kname` via `0x4495f0(kname, 'CMNb')`. Set `st = 0`.
  10. If `set_busy != 0`: clear bit `0x20` of `*(u32*)(cm_hive + 0xa0)` and zero `*(u64*)(cm_hive + 0x1048)`. If `st >= 0 && (*(u32*)(nt_base + 0xfc6b48) & 0x0100_0000) != 0`, call `0x7e40c8(cm_hive, hive)`. Call `0x999a60(&mut pctx, lock_held)`. Verify `/GS` cookie, return `st`.

- **Rewrite value:** Saves `+336 B` across `6` callers with zero DVRT `movabs`; note `0x1d0` + `0x30` local buffers need `Hal.buf_ptr` (compact frame without LLVM spill bloat).

---

## 4. `NT-STK-0006` — `0x75deb4` (Po System-State / Shutdown / Diagnostics Handler)

- **Evidence class:** `decompiler-derived`. **Section / chunks / size:** `PAGE`, 1 chunk `0x75deb4..0x75e3f4`, **`1,344 B`**, **9 callers**, **0 DVRT**, **0 relocs**.
- **Native frame:** `0xf8 B` (8 pushes + `sub rsp, 0xb8`; `rbp = entry_rsp - 0x57`), `/GS` cookie (`0xe0a740`, `0x5038d4`).
- **Signature (`_NB_FAST_ARGC_GT4`):** `fn(req: *mut u8, flags: u32, info: *const u8, level: u32, arg5: u32) -> void` (`arg5` at `entry_rsp + 0x28`).
- **Globals (18):** `Po` state globals `0xf05c38`, `0xf0b310` (`u32` transition lock via `xchg`/`lock cmpxchg`), `0xf0b6e0` (`u8` OR-mask), `0xf0b6e1` (`u8`), `0xf0b6e4` (`u32` prev action), `0xf0b6e8` (`i32` max level), `0xf0b6f0`, `0xf0b6f4`, `0xf0b6f8`, `0xf0b700` (pool `'Pdig'` `0x67696450`), `0xf0c064`, `0xf0c0b8`, `0xf0c0c0`/`0xf0c0c8` (`LIST_ENTRY`, `int 0x29` code `3`), `0xf0c760`, `0xf0e128` (QPC stamp), `0xfc6b50` (bit `0x8000` ETW gate), `0xe0a740`.
- **Callees (18):** Existing Blood: `0x6a9380` & `ExAllocatePool2` (`0xb800f0`, **`batch48.blood`**). Native: `0x285518`, `0x2855c4`, `0x2e90f0`, `0x2ee3b0` (**5 args**), `KeQueryPerformanceCounter` (`0x36de20`), `0x3bfd4c`, `0x5d6094`, `0x705150`, `0x9d78dc`, `0x9da758`, `0xa991dc`, `0xaa1208`, `0xaa41c0`, `0xab6758` (**12 args**), `0xac5f38` (**5 args** ×8), `ExFreePoolWithTag` (`0xb80870`).
- **Summary contract:** Optionally emits ETW event (`0x2ee3b0`, tag `0x501802`/`0x1222`) when `0xfc6b50 & 0x8000`. If bit `7` of `*(u8*)(req + 0x04)` is clear, calls `0xaa1208(req, 0)` and jumps straight to final `0xab6758` log (12 args). Otherwise queries `0xa991dc(&mut level, arg5)` and `0x9d78dc(&mut code)` (failing `0xc00000bb` via `0xaa1208` if non-zero), sets bit `1` of `req[+4]`, handles action `6` special cases (`0xf05c38`, `req[+0]` in `{0, 2, 0xf}`, recording QPC in `0xf0e128`), updates power transition flags/masks via 8× `0xac5f38` calls, refreshes global `'Pdig'` diagnostics pool (`ExAllocatePool2(0x100, sz, 'Pdig')` / `0x2e90f0`) unless `req[+4] & 0x100`, acquires `0xf0b310` state (`xchg` for `0x20` / `lock cmpxchg` for `0x10`), calls `0x285518(flags)`, tail-links `*(u64*)(req + 0x08) + 0x20` onto `0xf0c0c0` if `req[+4] & 0x20` (with `fastfail(3)`), and finishes with `0xab6758` (12 args) + `/GS` check.
- **Verdict:** Clean 0-DVRT logic, **defer behind #1–#2** unless `Hal.call_va12` exists (needed for `0xab6758`).

---

## 5. Deferred / Too-Complex Offenders (`NT-STK-0005`, `0001`, `0003`)

### 5.1 `NT-STK-0005` — `0x4d2cbc` (`.text`, 1 chunk, `2,055 B`, `nat=264 B`, `ours=536 B`, `+272 B`, 1 caller)
- **Signature (`_NB_FAST_ARGC_GT4`):** `argc = 5` (`entry_rsp + 0x28` read at `0x4d3497`).
- **DVRT:** **5 zero-bias `pte_base_b38()` `movabs` slots** (`0x4d2d3d`, `0x4d2f8f`, `0x4d30b9`, `0x4d32fd`, `0x4d33d2`). Zero `sym=7`, zero base `.reloc`.
- **Globals / GS:** `0xfc6ac8` (MM feature flags), `gs:[0x188]` (`KTHREAD` -> `EPROCESS` `+0xb8`, `proc + 0x400`).
- **Callees (30):** Existing Blood: `0x2995c0` (`batch22`), `0x293910` (`batch27`), `0x2fb8a0` (`batch52`). Native: 27 MM PTE/TLB/working-set helpers (`0x2206c0`, `0x22e090`, `0x22fd40`, `0x23f0bc`, `0x292dc0`, `0x2943b0`, `0x297a30`, `0x298530`, `0x29aa80`, `0x2a9aa0`, `0x2aa390`, `0x2ab888`, `0x2abbcc`, `0x2abc20`, `0x2da440`, `0x2df9b0`, `0x2e02cc`, `0x2f8710`, `0x338460`, `0x367d8c`, `0x43d890`, `0x465654`, `0x4b2304`, `0x4c85f4`, `0x4d34cc`, `0x4e5cd4`, `0x4f5a4c`).
- **Verdict:** **Defer** — 2 KB, 30 callees, 5 DVRT `pte_base` slots, only 1 caller (`+272 B`).

### 5.2 `NT-STK-0001` — `0x99a14c` (`PAGE`, 2 chunks `0x99a14c..0x99add2` + `0xb2772a..0xb27a27`, **`3,971 B`**, `nat=824 B`, `ours=1,304 B`, **`+480 B`**, 1 caller)
- **Signature (`_NB_FAST_ARGC_GT4`):** `argc = 10` (`entry_rsp + 0x28..0x50` read at `0x260(%rbp)..0x288(%rbp)`, `rbp = entry_rsp - 0x238`).
- **DVRT / special:** `1× sym=7` (`0x99a1da` = `0x6c3a40` memset `0x50` B), `0` `movabs` DVRT (5 non-DVRT `movabs 0x400000000008`), `handler = 0x5038d4` (`__GSHandlerCheck`), `1× gs:`, `1× lock`, `1× int 0x29`.
- **Globals (14):** `0x055833..0x055b95` (5 TraceLogging descriptors), `0xe09f58/968/970`, `0xe0a740` (`/GS`), `0xef58e0/8e8/8f8/900`, `0xef7bc8`.
- **Callees (43):** Existing Blood: `ObfDereferenceObject` (`0x2bbbd0`, `batch21`), `KeInitializeEvent` (`0x413860`, `ke_more`), `0x434600` (`batch23`), `PsGetProcessImageFileName` (`0x453350`, `batch11`), `0x6a9380` (`batch48`). Heavy CM hive-mount dependencies: `ExBlockOnAddressPushLock`, `KeWaitForSingleObject`, `KeSetEvent`, `ObReferenceObjectByHandle`, `ZwClose`, `RtlEqualUnicodeString`, `SeFreePrivileges`, `ExFreePoolWithTag`, `0x429bc0` (TraceLogging), `0x99ae38/aebc/b16c/c404`, `0x9a77c0/7f48/95ec`, `0xa515a8/2efc`, `0xbc78e0/920/a84/c6c/cac/f10`, etc.
- **Verdict:** **Too complex for fast rewrite** — 3.97 KB, 43 callees, 10 args, 1 caller; consider LLVM stack-frame-size shrinking in `flex_pe_link.py` rather than hand-porting.

### 5.3 `NT-STK-0003` — `0x9c7d44` (`PAGE`, 2 chunks `0x9c7d44..0x9c9113` + `0xb2a42a..0xb2a43f`, **`5,092 B`**, `nat=456 B`, `ours=792 B`, `+336 B`, 2 callers)
- **Signature (`_NB_FAST_ARGC_GT4`):** `argc = 9` (`entry_rsp + 0x28..0x48` read at `0xf0(%rbp)..0x110(%rbp)`, `rbp = entry_rsp - 0xc8`).
- **DVRT / special:** `6× sym=7` (`0x9c839a`, `0x9c8560`, `0x9c8600`, `0x9c86b9`, `0x9c8a22`, `0x9c8b46`), `0` `movabs`, `handler = 0x5038d4` (`__GSHandlerCheck`).
- **Globals (68):** Primarily `.rdata` 16-byte GUID constants (`0x0114d0..0x0141d8+`), `/GS` cookie `0xe0a740`.
- **Callees (20):** Existing Blood: `RtlInitUnicodeStringEx` (`0x463050`, `rtl_more`), `wcscmp` (`0x5015c0`, `crt_wcs`), `0x6a9380` (`batch48`), `memcmp` (`0x6c3910`, `crt_str`). Native: `RtlGUIDFromString` (`0x8f1c00`), `ZwClose` (`0x6a9ff0`), `0x8ee250` (reg key open), `0x8ed580`, `0x8e1570` (×8, device property/interface helper), `0x8fcfc4`, `0x9c6d20/df4/f9c`, `0x9c7700/c0c`, `0x9c9840/880`, `0x4544bc`, `0x6b77f0`, `0x918f28`.
- **Verdict:** **Too complex for fast rewrite** — 5.09 KB PnP device-interface/GUID/registry property matrix with 68 RIP-rel globals and 6× `sym=7` slots.

---

## 6. Provenance & Status
- Compatibility matrix status: **spec-only (`not yet measured`)** — read-only analysis; zero Blood/Rust/script files modified.
- Note for implementer: if `NT-STK-0004` (`0x644c00`) is rewritten first, double-check that `flex_pe_link.py` hooks `0x644c00` (reached indirectly through `.data` `0xe021f0`) and supports `Hal.call_va9` for `ZwQueryEaFile` (`0x6ac810`); for `NT-STK-0002` (`0x997b20`), register `argc = 12` in `_NB_FAST_ARGC_GT4` and reuse `batch21`/`batch48`.
