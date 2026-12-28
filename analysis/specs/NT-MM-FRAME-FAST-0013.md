# NT-MM-FRAME-FAST-0013 — Clean-Room Screen & Behavioral Specifications (`v86_opt45` `0x7f(8)` Stack)

| Field | Value |
|---|---|
| Spec ID | `NT-MM-FRAME-FAST-0013` |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct machine-code + PE `.pdata` / `.reloc` / DVRT audit; behavioral prose, tables, and state transitions only — no copied pseudocode or assembly) |
| Dynamic address helper | `pfn_database_b40() = *(u64*)(nt_base + 0x2008a1)` (`batch40.blood`) |

> [!NOTE]
> **6 of 7 candidates are SEH-free**, have **zero base `.reloc` overlaps**, and do **not** capture `[entry_rsp + 0x00]` (`_NB_FAST_RETADDR` not required). Handlers `0x5038d4` (`0x96f4d0`, `0xa3073c`) are standard `__GSHandlerCheck`. **`0x92d374` is rejected** (`0x6a92e4` = `__GSHandlerCheck_SEH`).

---

## 1. Screen Matrix & Recommended Order

| Order | RVA | Role | Sec / Chunks / Size | Delta | `argc` | `GT4` | DVRT (`movabs` / `sym=7`) | Callers | Fit |
|---:|---|---|---:|---:|---:|---|---|---:|---|
| 1 | `0x20867c` | `PsLoadedModuleResource` acquire wrapper | `.text` / 1 / 142 B | +240 B | 1 | No | 0 / 0 | **18** | **Yes — #1 trivial gem** (reuses `batch29` `0x21b3c0`) |
| 2 | `0x452d88` | Section creation retry / signing wrapper | `.text` / 1 / 459 B | +192 B | **13** | **Yes** | 0 / 0 | 2 | **Yes — #2 clean** (reuses `batch21` `0x2ba160`) |
| 3 | `0x96d5e0` | Section creation orchestrator | `PAGE` / 1 / 618 B | +64 B | **13** | **Yes** | 0 / 1 (`0x6c3a40`) | 3 | **Yes — #3 clean** (pair w/ #2 & `batch49` `0x96d850`) |
| 4 | `0xa3073c` | Driver file open / KD-cache / section loader | `PAGE` / 1 / 765 B | +128 B | 4 | No | 0 / 0 | 1 | **Yes — #4 clean** (callee of `batch49` `0xa30454`, calls #2; reuses `batch48`) |
| 5 | `0x96dfa0` | File-backed section setup | `PAGE` / 6 / 1,586 B | +16 B | 1 | No | 0 / 1 (`0x6c3a40`) | 3 | **Low priority** (+16 B only, 23 callees) |
| 6 | `0x96f4d0` | Image / file-section map & validate | `PAGE` / 2 / 2,070 B | +96 B | 2 | No | 1 (zero-bias `pfn_database_b40()` at `0x96fba7`) / 1+ | 1 | **Defer** (24 callees, callee of #5) |
| — | `0x92d374` | Signature / PE verification helper | `PAGE` / 1 / 1,116 B | — | — | — | — | 1 | **REJECT — SEH** (`handler = 0x6a92e4` `__GSHandlerCheck_SEH`) |

---

## 2. Line-Level Clean-Room Specifications (Top 4)

### 2.1 `0x20867c` — `PsLoadedModuleResource` Acquire Wrapper (`.text`, 1 chunk `0x20867c..0x20870a`, 142 B)
- **DVRT / relocs:** None. **Signature:** `fn(exclusive: u32) -> u64` (`argc = 1`, 18 callers).
- **Globals:** `0xef5420` (`PsLoadedModuleResource`), `0xe2d950` (`u64` owner thread), `0xe2d958` (`u32` recursive exclusive depth).
- **Callees (3):** `ExAcquireResourceSharedLite` (`0x21b3c0`, **`batch29.blood`**), `ExAcquireResourceExclusiveLite` (`0x21e620`), `KiCheckForKernelApcDelivery` (`0x34c250`).
- **Contract:**
  1. Read `thread = gs:[0x188]`.
  2. Wrapping-decrement `*(u16*)(thread + 0x1e6)` (`SpecialApcDisable`) by `1`, then wrapping-decrement `*(u16*)(thread + 0x1e4)` (`KernelApcDisable`) by `1`.
  3. If `exclusive == 0`: call `ExAcquireResourceSharedLite(&0xef5420, 1u8)`.
  4. Else (`exclusive != 0`): call `ExAcquireResourceExclusiveLite(&0xef5420, 1u8)`. Read `d = *(u32*)(nt_base + 0xe2d958)`; if `d == 0`, store `*(u64*)(nt_base + 0xe2d950) = thread`; store `*(u32*)(nt_base + 0xe2d958) = d + 1`.
  5. Increment `*(u32*)(thread + 0x5b0)` by `1`.
  6. Wrapping-increment `*(u16*)(thread + 0x1e6)` by `1`; if it reaches `0` and `*(u64*)(thread + 0x98) != thread + 0x98`, call `KiCheckForKernelApcDelivery()`.
  7. Return `thread`.

### 2.2 `0x452d88` — Section Creation Retry & Signing Wrapper (`.text`, 1 chunk `0x452d88..0x452f53`, 459 B)
- **DVRT / relocs:** None. **Signature (`_NB_FAST_ARGC_GT4` required):** `fn(out_sec: *mut u64, unused_arg2: u64, obj_attr_or_arg3: u64, unused_arg4: u64, arg5: u32, alloc_attrs: u32, flags: u32, file_handle: u64, unused_arg9: u64, unused_arg10: u64, arg11: u32, flag_token: u32, req_level: u8) -> i32` (`argc = 13`: `arg5..arg13` at `entry_rsp + 0x28..0x68`).
- **Global:** `0x014d98` (`i64` delay interval constant = **`-5_000_000`**, 500 ms relative).
- **Callees (9):** `0x96d5e0` (#3 below), `KeDelayExecutionThread` (`0x212d50`), `ObfDereferenceObjectWithTag` (`0x2ba160`, **`batch21.blood`**, tag `0x746c6644` `'Dflt'`), `PsReferencePrimaryToken` (`0x9af520`), `SeCompareSigningLevels` (`0x9ffa30`), `0x2ab9d0`, `0x2f0920`, `0x3ca2d0`, `0x4531b4`.
- **Contract:**
  1. Zero `local_sec = 0u64` (stored in shadow slot `entry_rsp + 0x20`). Initialize `signing_level = 0u8`, `token = 0u64`.
  2. If `flag_token != 0`: read `proc = *(u64*)(gs:[0x188] + 0xb8)`, `signing_level = *(u8*)(proc + 0x5f9)`, call `token = PsReferencePrimaryToken(proc)`. If `req_level != 0 && SeCompareSigningLevels(signing_level, req_level) == 0`, update `signing_level = (signing_level & 0x30) | (req_level & 0x0f)`.
  3. **Retry loop:** call `st = 0x96d5e0(&mut local_sec, obj_attr_or_arg3, 0, arg5, alloc_attrs, flags, token, signing_level, file_handle, 0, 0, arg11, 0)`.
     - If `st == 0xc0000054` (`STATUS_FILE_LOCK_CONFLICT`): call `KeDelayExecutionThread(0, 0, nt_base + 0x014d98)` and retry step 3.
  4. If `st < 0`: if `token != 0`, call `ObfDereferenceObjectWithTag(token, 0x746c6644)`. Return `st`.
  5. (`st >= 0`): if `token != 0`, call `ObfDereferenceObjectWithTag(token, 0x746c6644)`. Store `*out_sec = local_sec`. Call `ca = 0x2ab9d0(local_sec)`. If `ca != 0 && *(u64*)(ca + 0x40) != 0`: call `tok = 0x3ca2d0(ca, 0x63536d4d, 0)`, `0x4531b4(tok)`, `0x2f0920(ca + 0x40, tok, 0x63536d4d)`. Return `st`.

### 2.3 `0x96d5e0` — Section Creation Orchestrator (`PAGE`, 1 chunk `0x96d5e0..0x96d84a`, 618 B)
- **DVRT:** `0x96d639` (`sym=7`, `0x6c3a40` memset). Zero relocs.
- **Signature (`_NB_FAST_ARGC_GT4` required):** `fn(out_sec: *mut u64, arg2: u64, arg3: u64, arg4: u32, alloc_attrs: u32, flags: u32, arg7: u64, prot_idx: u8, arg9: u64, file_obj: u64, flag11: u8, arg12: u32, ext: *mut u8) -> i32` (`argc = 13`, identical layout to `batch49` `0x96d850`).
- **Global:** `0xfc6b44` (`u32`, tested with `0x400001`).
- **Callees (9):** `0x96d850` (**`batch49.blood`**), `0x96dfa0` (#5 below), `0x96dc1c`, `0x96ea18`, `0x96c360`, `0x25f700` (tag `0x70434d4d`), `0x7facb8`, `ObfDereferenceObjectWithTag` (`0x2ba160`, **`batch21.blood`**, tag `0x43536d4d`), `0x6c3a40` (memset).
- **Contract:**
  1. Initialize `saved_bit24 = 0u32` and zero local `ca` (`0xc8` bytes).
  2. **Retry loop:** memset `ca` (`0xc8` bytes) to `0`; call `st = 0x96d850(&mut ca, arg2, arg3, arg4, alloc_attrs, flags, arg7, prot_idx, arg9, file_obj, flag11, arg12, ext)`. If `st < 0`, jump to `cleanup`.
  3. OR `saved_bit24` into `*(u32*)(ca + 0x00)`.
  4. If `*(u64*)(ca + 0x28) != 0 || *(u64*)(ca + 0x30) != 0`, call `st = 0x96dfa0(&mut ca)`; else call `st = 0x96ea18(&mut ca)`.
  5. If `st == 0xc0000054 || st == 0xc0000476`: if `ca[+0xb0] != 0`, call `0x25f700(ca[+0xb0], 0x70434d4d)`; set `saved_bit24 = *(u32*)(ca + 0x00) & 0x0100_0000`; loop back to **step 2**.
  6. If `st < 0`, jump to `cleanup`.
  7. Call `st = 0x96dc1c(&mut ca)`; if `st < 0`, jump to `cleanup`.
  8. Read `subsec = *(u64*)(ca + 0x40)`, `sec = *(u64*)(ca + 0x90)`. Atomically load `cur_end = lock_cmpxchg_u64(*(u64*)subsec + 0x18, -1, -1)` (read via `cmpxchg -1 -> -1`).
     - If `((*(u32*)(ca + 0x00) & 0x09) == 0 && (*(u32*)(subsec + 0x38) & 0x8000) != 0)` OR `*(u64*)(sec + 0x30) > cur_end`:
       - Save `old_sz = *(u64*)(sec + 0x30)`, store `*(u64*)(sec + 0x30) = cur_end`, call `st = 0x96c360(sec, &mut old_sz, *(u32*)(ca + 0x00) & 1)`. If `st < 0`, call `ObfDereferenceObjectWithTag(sec, 0x43536d4d)` and jump to `cleanup`.
  9. Store `*out_sec = sec`. If `(*(u32*)(nt_base + 0xfc6b44) & 0x400001) != 0 && *(u64*)(subsec + 0x40) == 0`, call `0x7facb8(sec, 1)`.
  10. **`cleanup`:** if `*(u64*)(ca + 0xb0) != 0`, call `0x25f700(ca[+0xb0], 0x70434d4d)`. Return `st`.

### 2.4 `0xa3073c` — Driver File Open / KD-Cache / Section Loader (`PAGE`, 1 chunk `0xa3073c..0xa30a39`, 765 B)
- **DVRT / relocs:** None. **Handler:** `0x5038d4` (`__GSHandlerCheck`, SEH-free).
- **Signature:** `fn(name: *const UNICODE_STRING, handle_in: u64, flags: u32, out_sec: *mut u64) -> i32` (`argc = 4`, 1 caller = `batch49` `0xa30454`).
- **Globals:** `0x00bed0` (`UNICODE_STRING` prefix), `0xafd870` (`L"_"`), `0xb007a0` (`L"%02x"`), `0xb007b0` (`"MmLoadSystemImage: Pulled %wZ fr..."`), `0xe0a740` (`/GS` cookie), `0xe2d96c` (`u8`, unconditionally set to `1`), `0xf46c40` (`KdDebuggerNotPresent`), `0xf46c78` (`KdDebuggerEnabled`), `0xfc3a00` (`u32`, bit `0x08`).
- **Callees (15):** Existing Blood: `0x6a9380` (`batch48`), `0xb800f0` (`batch48`), `RtlCopyUnicodeString` (`0x40c3b0`, `exports.blood`), `RtlAppendUnicodeToString` (`0x415e40`, `strings_misc.blood`), `RtlAppendUnicodeStringToString` (`0x415f00`, `strings_misc.blood`). Native: `0x452d88` (#2 above), `ZwOpenFile` (`0x6aa470`), `ObCloseHandle` (`0x8bdf90`), `ExFreePoolWithTag` (`0xb80870`), `DbgPrintEx` (`0x2cf760`), `0x415ff0`, `0x4aa0f0`, `0x4dbd84`, `0xa30a8c`, `0xb84618`.
- **Contract:**
  1. Zero `*out_sec`, `local_sec`, `handle_out`, `iosb`, `cached_name`, `extra_name`; set `*(u8*)(nt_base + 0xe2d96c) = 1`.
  2. If `handle_in == 0`:
     - Set `open_name = name`, `pool_buf = 0`.
     - If `KdDebuggerEnabled != 0 && KdDebuggerNotPresent == 0`:
       - If `(*(u32*)(nt_base + 0xfc3a00) & 0x08) != 0`: initialize `cached_name.MaxLen = 0xb0`, call `st = 0x4dbd84(name, &mut extra_name)`; if `st >= 0 && extra_name.Length != 0 && (0xb2 + extra_name.Length) <= 0xffff`, grow `cached_name.MaxLen = 0xb2 + extra_name.Length`, else zero `extra_name.Length`. Allocate `pool_buf = ExAllocatePool2(0x40, cached_name.MaxLen, 0x644b6d4d)` (`'MmKd'`).
       - If `pool_buf != 0`: hash `name` via `0x4aa0f0(name.Buffer, name.Length, &mut digest32)`, copy `0x00bed0` into `cached_name`, append 32 hex byte strings (`0x415ff0(&mut tmp, 6, L"%02x", b)` + `RtlAppendUnicodeToString`), and if `extra_name.Length != 0` append `L"_"` + `extra_name`. Set `open_name = &cached_name`.
       - Call `st = 0xb84618(name, open_name)`. If `st >= 0`, call `DbgPrintEx(0x66, 2, 0xb007b0, name)`; else revert `open_name = name`.
     - Build `OBJECT_ATTRIBUTES` (`Length = 0x30`, `Attributes = 0x240`, `ObjectName = open_name`). Call `st = ZwOpenFile(&mut handle_out, 0x20, &oa, &mut iosb, 5, 0)`. Free `pool_buf` (tag `0`) if non-null. If `st < 0`, return `st`. Set `file_handle = handle_out`.
  3. Build fresh `OBJECT_ATTRIBUTES` (`Length = 0x30`, `Attributes = 0x240`). Compute `alloc_attrs = 0x100000 | (if (flags as i32) < 0 { 0x400000 } else { 0 })`, `flags_s = (flags >> 27) & 8`. Call `st = 0x452d88(&mut local_sec, 0, &oa, 0, 0x10, alloc_attrs, flags_s, file_handle, 0, 0, 0xffffffff, 0, 0)`.
  4. If `handle_out != 0`, call `ObCloseHandle(handle_out, 0)`.
  5. If `st < 0`, call `0xa30a8c(name, 0, 0, st)` and return `st`.
  6. Store `*out_sec = local_sec`, validate `/GS` cookie, return `0`.

---

## 3. Summary of Remaining 3 Targets
- **`0x96dfa0` (`PAGE`, 6 chunks, 1,586 B, `argc = 1`, SEH-free, 1× `sym=7` memset `0x6c3a40`):** Only **+16 B** delta, 23 callees (reuses `batch21` `0x275bf0`/`0x2ba160`, `batch24` `0x219f10`). Globals: `0x012ca8`, `0xe300d0`, `0xfc6b20`. Low priority.
- **`0x96f4d0` (`PAGE`, 2 chunks, 2,070 B, `argc = 2`, SEH-free via `__GSHandlerCheck` `0x5038d4`, 1× zero-bias `pfn_database_b40()` DVRT at `0x96fba7` + `sym=7` memset):** 24 callees (reuses `batch48` `0x6a9380`, `batch49` `0x92b940`). Globals: `0xe0a740`, `0xe2d838`, `0xe38d40`, `0xfc6ac8`. Defer behind #1–#4.
- **`0x92d374` (`PAGE`, 1 chunk, 1,116 B):** **REJECT** (`handler = 0x6a92e4` = `__GSHandlerCheck_SEH`).
