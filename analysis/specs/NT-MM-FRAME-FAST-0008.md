# NT-MM-FRAME-FAST-0008 — Clean-Room Behavioral Specifications (`0x2b2318`, `0xa3a4a0`, `0x36a260`, `0x8b85b0`, `0x8c79b8`)

| Field | Value |
|---|---|
| Spec ID | `NT-MM-FRAME-FAST-0008` |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct machine-code + PE `.pdata` / `.reloc` / DVRT audit; behavioral contract only — no copied pseudocode or assembly) |
| DVRT source | `LoadConfig + 0xE0` -> section 36 (`.reloc`), offset `0x66dc`, RVA `0x143f6dc`, total 71,584 DVRT-covered bytes / 3,207 `movabs` immediates |
| Existing Blood callees found | `0x4f5088` & `0x4f50ec` (`batch20.blood`), `0x275bf0` (`batch21.blood`), `0x219a30` & `0x34abd0` (`batch22.blood`), `0x27aaa0` (`batch27.blood`), `0x21b3c0` (`batch29.blood`), `0x219490` (`batch36.blood`) |

> [!NOTE]
> **Zero** candidates in this batch have base `.reloc` overlaps or DVRT `movabs` slots (`dvrt_imm = []` for all 5). `0x5038d4` on `0xa3a4a0` is standard `__GSHandlerCheck` (not custom SEH); `0x4fcee0` on **`0x8c79b8`** is table-based `__C_specific_handler` SEH (**hard reject**). None of the three recommended candidates captures `[entry_rsp + 0x00]`; only **`0xa3a4a0`** requires **`_NB_FAST_ARGC_GT4`** (`argc = 5`).

---

## 1. Summary Matrix & Implementation Plan

| Order | RVA | Role / Export | Section / Chunks / Total B | Blood / Native Frame | `argc` | `ARGC_GT4` / `RETADDR` | Return | DVRT (`sym=7` CFG) | Callers | `nb_fast` Fit |
|---:|---|---|---|---:|---:|---|---|---|---|---|
| 1 | `0x2b2318` | Internal worker of `IofCompleteRequest` (`0x2b22e0`) | `.text` / 1 / 1,993 B | 360 B / 168 B (+192 B) | 2 | No / No | `void` | 2 (`0x2b24b9`, `0x2b264b`) | 3 | **Yes — #1 cleanly** (non-paged, no SEH, reuses `batch20`) |
| 2 | `0xa3a4a0` | Volume mount loop (`IopMountVolume` role) | `PAGE` / 2 / 1,931 B | 632 B / 328 B (+304 B) | **5** | **Yes** / No | `i32` (`NTSTATUS`) | 0 | 2 | **Yes — #2 if `PAGE` hooks resident** (reuses `batch21`, `batch29`) |
| 3 | `0x36a260` | `KeQueryUnbiasedInterruptTimePrecise` | `.text` / 4 / 1,838 B | 328 B / 152 B (+176 B) | 1 | No / No | `u64` | 5 (`0x36a947`, `0x36a953`, `0x36a960`, `0x36a976`, `0x36a982`) | **15** | **Conditional — #3** (only 5 callees, needs `rdtscp`/`rdtsc_fenced`/`rdmsr_u64`/`mulhi_u64` HAL ops) |
| 4 | `0x8b85b0` | Object-namespace lookup (`ObpLookupObjectName` role) | `PAGE` / 2 / **7,984 B** | 824 B / 424 B (+400 B) | **13** | Yes / No | `i32` (`NTSTATUS`) | 2 (`0x8ba3ed`, `0x8ba4af`) | 4 | **Defer / split** (`58` callees, `max_argc = 13`, `PAGE`, `needs-clean-room-review`) |
| 5 | `0x8c79b8` | File-create wrapper (`IopCreateFile` role) | `PAGE` / 2 / **4,516 B** | 504 B / 200 B (+304 B) | **16** | Yes / No | `i32` (`NTSTATUS`) | 11 | 21 | **Reject / unsuitable** (`__C_specific_handler` `0x4fcee0` table-based SEH) |

Recommended targets 1–3 recover **`+672 B`** of frame bloat (`+192 + 304 + 176`), with `0x2b2318` as the safest immediate win, `0xa3a4a0` offering the largest single-frame saving pending confirmation of `PAGE`-section hook residency, and `0x36a260` offering 15 call sites once CPU timestamp/barrier HAL primitives are exposed.

---

## 2. Target 1 — `0x2b2318` (`IofCompleteRequest` Core Worker)

### 2.1 Metadata, Chunks, DVRT & Signature
- **Chunks (1, `.text`, 1,993 B):** `0x2b2318..0x2b2ae1` (`u=0x6885c`, `flags=0`, `prolog=24`, `ncodes=11`, no unwind handler).
- **Base relocs:** None.
- **DVRT:** Zero `movabs` slots. Two 5-byte `sym=7` CFG dispatch sites (`0x6b77f0`):
  - `0x2b24b9..0x2b24be` (call at `0x2b24b8`): driver `CompletionRoutine(dev_obj_or_0, irp, context) -> i32`.
  - `0x2b264b..0x2b2650` (call at `0x2b264a`): hook callback `hook(&mut irp_local, file_obj, priority_boost as u8) -> u8`.
- **Signature:** `fn(irp: *mut u8, priority_boost: i8)` (`void` return; `argc = 2`; no `_NB_FAST_ARGC_GT4`, no `_NB_FAST_RETADDR`).
- **Dispatch wrapper:** Exported `IofCompleteRequest` (`0x2b22e0`) reads `*(u32*)(nt_base + 0xfc6e14)`: `0` calls `0x2b2318`, `3` calls `0x4a97e8`, any other value calls `0xbb4768`. Direct callers of `0x2b2318`: `0x2b22ee`, `0x4a9888`, `0x4a9980`.

### 2.2 Globals, Function Pointers & Callees
- **Data globals:**
  - `0xf8caf0` (`.data`, `LIST_ENTRY` head): global IRP queue protected by queued spinlock `#0x0b` (IRP link field sits at `irp + 0x20`).
  - `0xfc6d60` (`ALMOSTRO`, `u32`): IRQL-change accounting/trace gate (non-zero triggers `0x4f50ec` / `0x4f5088`).
- **Code-address RIP-relative references:**
  - `0x214750`: IRP completion APC normal/kernel handler (invoked directly at `APC_LEVEL` or passed to `KeInitializeApc`).
  - `0x2aed30`: async paging I/O APC kernel routine.
  - `0x71a4b0`: APC rundown routine.
- **GS-relative / CPU / Atomic ops:**
  - `gs:[0x188]` (`KTHREAD`): compared against `irp[+0x98]`; `*(u8*)(thread + 0x24a)` compared to `1` (prevents inline APC execution).
  - `cr8`: saved before lowering to `APC_LEVEL` (`1`) around inline `0x214750`, restored afterward (with `0x4f50ec`/`0x4f5088` when `0xfc6d60 != 0`).
  - `lock xadd i32 [master_irp + 0x18], -1` for associated IRP reference counting.
  - `int 0x29` (`__fastfail(3)`) at `0x2b2ac6` on corrupted `0xf8caf0` `LIST_ENTRY` links.
- **Direct callees (30 total):**
  - Existing Blood: `0x4f5088(old_irql, new_irql)` (`batch20.blood`), `0x4f50ec(old_irql, new_irql)` (`batch20.blood`).
  - Exported: `MmUnlockPages` (`0x20d310`), `IoFreeMdl` (`0x20d7c0`), `KeAcquireSpinLockRaiseToDpc` (`0x211c70`), `KeSetEvent` (`0x25b3e0`), `KeInsertQueueApc` (`0x263e70`), `KeReleaseQueuedSpinLock` (`0x289260`), `KeAcquireQueuedSpinLock` (`0x28aaa0`), `IoGetRelatedDeviceObject` (`0x2b1e40`), `IofCompleteRequest` (`0x2b22e0`, recursive), `ObfDereferenceObjectWithTag` (`0x2ba160`, tag `0x746c6644` `'Dflt'`), `KeAreAllApcsDisabled` (`0x2ba340`), `IoFreeIrp` (`0x306b80`), `KeReleaseSpinLock` (`0x3878a0`), `KeInitializeApc` (`0x431380`), `KeBugCheckEx` (`0x4fd130`), `ExFreePoolWithTag` (`0xb80870`, tag `0`).
  - Internal: `0x211320(irp)`, `0x214750(apc, &out1, &norm_ctx, &file_obj, &reparse_aux)`, `0x219fb0(irp, file_obj)`, `0x284c28(irp, minor, dev_obj)`, `0x3079c0(irp, -1_i32, 1_u8) -> u64`, `0x307f40(irp, file_obj, boost_u8) -> u8`, `0x32917c(irp, minor, dev_obj)`, `0x3a9924(irp, file_obj, boost_u8)`, `0x40ac34(irp) -> u8`, `0x5971c4() -> u32`, `0x597218() -> u32`, `0x6b77f0` (CFG dispatch).

### 2.3 Key Structure Offsets Referenced

| Struct | Offset | Width | Role |
|---|---:|---|---|
| `IRP` | `+0x00` | `u16` | Object `Type` (must equal `6`) |
| `IRP` | `+0x08` | `u64` | `MdlAddress` head (next link at `mdl + 0x00`, flags byte at `mdl + 0x0a` bit `0x02`) |
| `IRP` | `+0x10` | `u32` | `Flags` (bits tested: `0x02`, `0x08`, `0x40`, `0x400`, `0x800`, `0x2000`, `0x200000`) |
| `IRP` | `+0x18` | `u64` / `i32` | Associated `MasterIrp` pointer (child) or `IrpCount` (`i32`, master) |
| `IRP` | `+0x20` | `LIST_ENTRY` | Entry linked into `0xf8caf0` |
| `IRP` | `+0x30` | `i32` | `IoStatus.Status` (`0x104` reparse check, `< 0` error tracking) |
| `IRP` | `+0x38` | `u64` | `IoStatus.Information` (reparse tag check) |
| `IRP` | `+0x41` | `u8` | `PendingReturned` |
| `IRP` | `+0x42` | `i8` | `StackCount` |
| `IRP` | `+0x43` | `i8` | `CurrentLocation` |
| `IRP` | `+0x44` | `u8` | `Cancel` |
| `IRP` | `+0x46` | `i8` | `ApcEnvironment` (sign-extended to `i32` for `KeInitializeApc`) |
| `IRP` | `+0x48` | `u64` | `UserIosb` (16-byte copy target from `irp + 0x30`) |
| `IRP` | `+0x50` | `u64` | `UserEvent` |
| `IRP` | `+0x78` | `KAPC` | Embedded completion `KAPC` |
| `IRP` | `+0x98` | `u64` | `Tail.Overlay.Thread` (thread lock at `thread + 0x618`) |
| `IRP` | `+0xa0` | `u64` | `Tail.Overlay.AuxiliaryBuffer` (saved on valid reparse, freed with tag `0` otherwise) |
| `IRP` | `+0xb8` | `u64` | `CurrentStackLocation` (`IO_STACK_LOCATION*`, stride `0x48`) |
| `IRP` | `+0xc0` | `u64` | `OriginalFileObject` |
| `IRP` | `+0xd3` | `u8` | Extension flags (bit `0x02` tracks saved error status) |
| `IRP` | `+0xf0` | `i64` / `u32` | Saved first failing `NTSTATUS` (stored sign-extended 64-bit, read low 32 bits) |
| `IO_STACK_LOCATION` | `+0x00`..`+0x03` | `4 × u8` | `MajorFunction` (`0x16` power), `MinorFunction`, `Flags`, `Control` (`0x01`, `0x02`, `0x20`, `0x40`, `0x80`) |
| `IO_STACK_LOCATION` | `+0x08`, `+0x10`, `+0x18`, `+0x30` | `4 × u64` | Cleared after consuming each frame (`+0x20` and `+0x28` preserved) |
| `IO_STACK_LOCATION` | `+0x28` | `u64` | `DeviceObject` |
| `IO_STACK_LOCATION` | `+0x38`, `+0x40` | `2 × u64` | `CompletionRoutine`, `Context` |
| `DEVICE_OBJECT` | `+0x48` | `u32` | `DeviceType` (`8` or `0x14` boosts priority `0 -> 1`) |

### 2.4 Behavioral Contract
1. **Validation:** Initialize locals `reparse_aux = 0`, `deferred_deref_thread = 0`, `saved_minor = 0`. Load signed `stack_count = irp[+0x42]` and `cur_loc = irp[+0x43]`. If `cur_loc > stack_count.wrapping_add(1)` (signed 8-bit compare) or `*(u16*)irp != 6`, call `KeBugCheckEx(0x44, irp, 0x1314, 0, 0)` (no return).
2. **Pre-loop power hook:** Save `orig_sp = irp[+0xb8]`. If `cur_loc <= stack_count` (signed) and `orig_sp[+0x00] == 0x16`, set `is_power_irp = 1` and call `0x32917c(irp, orig_sp[+0x01], orig_sp[+0x28])`; else `is_power_irp = 0`.
3. **Prior failure state:** `saved_err = if (irp[+0xd3] & 0x02) != 0 { *(u32*)(irp + 0xf0) } else { 0 }`.
4. **Advance stack pointer:** Increment `irp[+0x43]` by 1 (`i8`) and `irp[+0xb8]` by `0x48`. Start `sp = orig_sp`.
5. **Stack-location unwind loop** (while `(i8)irp[+0x43] <= (i8)(irp[+0x42].wrapping_add(1))`):
   - Set `irp[+0x41] = sp[+0x03] & 1`.
   - Load `st = *(i32*)(irp + 0x30)`. If `st < 0` and `(st as u32) != saved_err`, set `sp[+0x03] |= 0x02`, `saved_err = st as u32`, `irp[+0xd3] |= 0x02`, and `*(i64*)(irp + 0xf0) = st as i64`.
   - Determine whether to invoke completion routine: true if (`st >= 0 && (sp[+0x03] & 0x40) != 0`), or (`st < 0 && (sp[+0x03] & 0x80) != 0`), or (`irp[+0x44] != 0 && (sp[+0x03] & 0x20) != 0`).
   - **If NOT invoking:** if `irp[+0x41] != 0 && (i8)irp[+0x43] <= (i8)irp[+0x42]`, set `*(u8*)(irp[+0xb8] + 0x03) |= 1`. Clear `sp[+0x01..+0x03]` (`u16`), mask `sp[+0x03] &= 0x02`, zero `sp+0x08`, `sp+0x10`, `sp+0x18`, `sp+0x30`.
   - **If invoking:** capture `saved_minor = sp[+0x01]`. Clear `sp[+0x01..+0x03]` (`u16`), mask `sp[+0x03] &= 0x02`, zero `sp+0x08`, `sp+0x10`, `sp+0x18`, `sp+0x30`. Compute `dev_obj = if (i8)irp[+0x43] == (i8)(irp[+0x42].wrapping_add(1)) { 0 } else { *(u64*)(irp[+0xb8] + 0x28) }`. If `is_power_irp != 0`, call `0x284c28(irp, saved_minor, dev_obj)`. Call CFG target `sp[+0x38](dev_obj, irp, sp[+0x40]) -> i32`; if return equals `0xc0000016` (`STATUS_MORE_PROCESSING_REQUIRED`), jump to step 12 (epilogue). If `is_power_irp != 0`, call `0x32917c(irp, saved_minor, dev_obj)`.
   - Advance `sp += 0x48`, `irp[+0x43] = irp[+0x43].wrapping_add(1)`, `irp[+0xb8] += 0x48`.
6. **Associated IRP path:** If `(irp[+0x10] & 0x08) != 0`: save `master = irp[+0x18]`; walk `irp[+0x08]` MDL chain calling `IoFreeMdl` on each node; call `IoFreeIrp(irp)`; atomically `prev = lock_xadd_i32(master + 0x18, -1)`. If `prev == 1`, call `IofCompleteRequest(master, priority_boost)`. Jump to step 12.
7. **Reparse auxiliary buffer save:** If `*(u32*)(irp + 0x30) == 0x104` and `info = *(u64*)(irp + 0x38) > 2`: let `delta = info.wrapping_sub(0xa0000003)`. If `delta <= 0x16 && ((0x400201u64 >> delta) & 1) != 0` (i.e. `info ∈ {0xa0000003, 0xa000000c, 0xa0000019}`), set `reparse_aux = irp[+0xa0]` and zero `irp[+0xa0]`; otherwise overwrite `*(u32*)(irp + 0x30) = 0xc0000279`.
8. **File-system priority boost:** If `priority_boost == 0 && irp[+0xc0] != 0 && (irp[+0x10] & 0x400) == 0`, call `dev = IoGetRelatedDeviceObject(irp[+0xc0])`; if `*(u32*)(dev + 0x48)` is `8` or `0x14`, set `priority_boost = 1`.
9. **Auxiliary buffer free & hook:** If `irp[+0xa0] != 0`, call `ExFreePoolWithTag(irp[+0xa0], 0)` and zero `irp[+0xa0]`. Call `hook = 0x3079c0(irp, -1_i32, 1_u8)`; if `hook != 0`, call CFG target `hook(&mut irp_local, irp[+0xc0], priority_boost as u8) -> u8`, and if non-zero (low byte), jump to step 12.
10. **Paging / close fast completion (`(irp[+0x10] & 0x402) != 0`):**
    - If `(irp[+0x10] & 0x440) != 0`: copy 16 bytes from `irp + 0x30` to `*(u64*)(irp + 0x48)`. Let `must_free = irp[+0x10] & 0x42`. If `must_free != 0`, call `0x211320(irp)`. Call `KeSetEvent(irp[+0x50], priority_boost as u8, 0)`. If `must_free != 0`, call `IoFreeIrp(irp)`. Jump to step 12.
    - Else: call `0x211320(irp)`, `KeInitializeApc(irp + 0x78, irp[+0x98], irp[+0x46] as i32, 0x2aed30, 0, 0, 0, 0)`, `KeInsertQueueApc(irp + 0x78, 0, 0, priority_boost as u8)`. Jump to step 12.
11. **Standard completion (`(irp[+0x10] & 0x402) == 0`):**
    - Walk `irp[+0x08]` MDL chain: if `(mdl[+0x0a] & 0x02) != 0`, call `MmUnlockPages(mdl)`.
    - If `(irp[+0x10] & 0x2000) != 0`: call `t = 0x597218()`; if `t == 0`, call `ObfDereferenceObjectWithTag(irp[+0x98], 0x746c6644)`; else store `deferred_deref_thread = irp[+0x98]`.
    - If `(irp[+0x10] & 0x800) != 0 && irp[+0x41] == 0`: if `*(u32*)(irp + 0x30) == 0x104` and `reparse_tag_valid(irp[+0x38])`, restore `irp[+0xa0] = reparse_aux`. Jump to step 12.
    - Load `file_obj = irp[+0xc0]`, `thread = irp[+0x98]`.
    - **Bit-21 (`0x200000`) path:** call `f = 0x5971c4()`.
      - If `f == 0`: if `0x40ac34(irp) == 0 && (irp[+0x44] == 0 || (irp[+0x10] & 0x2000) != 0)`, call `0x3a9924(irp, file_obj, priority_boost as u8)` and jump to step 12.
      - If `f != 0` and `(irp[+0x10] & 0x2000) != 0`: if `0x40ac34(irp) == 0`, call `0x3a9924(irp, file_obj, priority_boost as u8)` and **return directly** (bypassing step 12; see `QUIRK-IO-COMP-0001`).
      - If `f != 0` and `(irp[+0x10] & 0x2000) == 0`: if `irp[+0x44] == 0 && KeAreAllApcsDisabled() == 0 && *(u8*)(gs:[0x188] + 0x24a) != 1 && thread == gs:[0x188]`, call `0x3a9924(irp, file_obj, priority_boost as u8)` and return directly.
    - **Bit-13 (`0x2000`) fallback (only when bit 21 is clear):** if `(irp[+0x10] & 0x2000) != 0`, call `done = 0x307f40(irp, file_obj, priority_boost as u8)`; if `done != 0`, jump to step 12.
    - **Thread lock barrier:** if `thread != 0`, acquire and immediately release spinlock at `thread + 0x618` via `KeAcquireSpinLockRaiseToDpc` / `KeReleaseSpinLock`.
    - **Not canceled (`irp[+0x44] == 0`):**
      - If `thread == gs:[0x188] && KeAreAllApcsDisabled() == 0 && *(u8*)(gs:[0x188] + 0x24a) != 1`: save `old_irql = cr8`, set `cr8 = 1` (call `0x4f50ec(old_irql, 1)` if `0xfc6d60 != 0`), zero local `norm_ctx`, call `0x214750(irp + 0x78, &mut out1, &mut norm_ctx, &mut file_obj, &mut reparse_aux)`, call `0x4f5088(cr8, old_irql)` if `0xfc6d60 != 0`, restore `cr8 = old_irql`. Jump to step 12.
      - Else: `KeInitializeApc(irp + 0x78, thread, irp[+0x46] as i32, 0x214750, 0x71a4b0, 0, 0, 0)` and `KeInsertQueueApc(irp + 0x78, file_obj, reparse_aux, priority_boost as u8)`. Jump to step 12.
    - **Canceled (`irp[+0x44] != 0`):**
      - Acquire queued spinlock `#0x0b` (`old_q`). Scan `0xf8caf0` for node `n` with `n - 0x20 == irp`.
      - If found: verify `n.Flink.Blink == n && n.Blink.Flink == n` (else `int 0x29` code `3`); unlink and self-link `n`; call `ObfDereferenceObjectWithTag(thread, 0x746c6644)`; release queued spinlock `#0x0b`; call `0x219fb0(irp, file_obj)`. Jump to step 12.
      - If not found and `thread != 0`: `KeInitializeApc(irp + 0x78, thread, irp[+0x46] as i32, 0x214750, 0x71a4b0, 0, 0, 0)`, `KeInsertQueueApc(irp + 0x78, file_obj, reparse_aux, priority_boost as u8)`, release queued spinlock `#0x0b`. Jump to step 12.
      - If not found and `thread == 0`: release queued spinlock `#0x0b`; call `0x219fb0(irp, file_obj)`. Jump to step 12.
12. **Epilogue:** If `0x597218() != 0 && deferred_deref_thread != 0`, call `ObfDereferenceObjectWithTag(deferred_deref_thread, 0x746c6644)`. Return.

### 2.5 Quirks & Pure Unit-Test Helpers
- **`QUIRK-IO-COMP-0001`:** At `0x2b2873` (`bit 21` set, `0x5971c4() != 0`, `bit 13` set, `0x40ac34(irp) == 0`), control returns directly from `0x2b2878` without entering the epilogue `0x2b2a95` (skipping the `deferred_deref_thread` dereference if `0x597218()` had returned non-zero). Preserve verbatim only if exact parity is required; note whether `0x3a9924` consumes the reference internally (`needs-clean-room-review` if rewriting `0x3a9924`).
- **`QUIRK-IO-COMP-0002`:** The reparse-tag check in step 7 requires `info > 2` before rewriting invalid tags to `0xc0000279`, whereas step 11's bit-11 restore skips `info > 2` (values `<= 2` simply fail the `delta <= 0x16` test and leave `irp[+0xa0]` untouched).
- **Pure helpers for `blood test`:**
  - `is_valid_reparse_tag(info: u64) -> bool` (`0xa0000003`, `0xa000000c`, `0xa0000019`, rejecting `0..=2` and `0xa0000004`, `0xa000001a`).
  - `should_invoke_completion(status: i32, ctrl: u8, canceled: bool) -> bool`.
  - `is_valid_irp_header(irp_type: u16, cur_loc: i8, stack_count: i8) -> bool` (including wraparound `stack_count == 127`).

---

## 3. Target 2 — `0xa3a4a0` (`IopMountVolume` Role, `PAGE`)

### 3.1 Metadata, Chunks, DVRT & Signature
- **Chunks (2 non-contiguous, `PAGE`, 1,931 B):**
  - Primary: `0xa3a4a0..0xa3ab7b` (1,755 B, `u=0xaeea0`, `flags=3`, `prolog=42`, `ncodes=13`, handler `0x5038d4` = `__GSHandlerCheck`).
  - Cold: `0xb3787e..0xb3792e` (176 B, `u=0xaeec8`, `flags=4`, chain root `0xa3a4a0`).
- **Base relocs / DVRT:** None (`0` `movabs`, `0` `sym=7`).
- **Signature (`_NB_FAST_ARGC_GT4` required):** `fn(dev_obj: *mut u8, allow_raw_mount: u8, dev_lock_held: u8, is_alertable: u8, out_ptr: *mut u64) -> i32`. Argument 5 (`out_ptr`) resides at `entry_rsp + 0x28` (`0x70(%rbp)`). Does **not** capture `[entry_rsp + 0x00]`.
- **Direct callers (2):** `0x28756a` (`.text`, non-paged caller) and `0xad4678` (`PAGE`).

> [!WARNING]
> **Section residency:** `0xa3a4a0` lives in the `PAGE` section. Verify the FLEX loader only patches/invokes it while `PAGE` is resident (never paged out at hook time) and preserves the 5-argument `_NB_FAST_ARGC_GT4` trampoline across both `.text` and `PAGE` callers.

### 3.2 Globals & Callees
- **Globals:** `0x1a570` / `0x21258` (`.rdata` ETW descriptors), `0xe0a740` (`/GS` cookie), `0xe6612c` (`i32` active-mount counter updated via `lock incl` / `lock addl -1`), `0xe66130` (`i32` waiter flag; non-zero signals `0xf8cd60`), `0xf8c878` (`u32` mount list generation), `0xf8c8d0` / `0xf8c8e0` / `0xf8c8f0` (FS queue `LIST_ENTRY` heads; device `FS_OBJECT` base is `link - 0x50`), `0xf8c900` (mount gate), `0xf8c9a0` (`ERESOURCE` acquired shared via `0x21b3c0`), `0xf8cd60` (`KEVENT`), `0xf8cf54` (`u8` ETW enable bits `0x01` / `0x02`), `0xfc37e0` (`u32` boot phase; `< 2` enables bugcheck `0xed`).
- **Direct callees (30 total):**
  - Existing Blood: `0x275bf0(thread)` (`batch21.blood`), `0x21b3c0(resource, wait)` (`batch29.blood` — note: check whether direct Blood-to-Blood call is wired).
  - Exported: `FsRtlIsTotalDeviceFailure` (`0x20bf30`), `KeWaitForSingleObject` (`0x217eb0`), `ObfReferenceObject` (`0x219220`), `KeSetEvent` (`0x25b3e0`), `KeLeaveCriticalRegion` (`0x2744b0`), `ExReleaseResourceLite` (`0x276610`), `IofCallDriver` (`0x2b21d0`), `ObfDereferenceObject` (`0x2bbbd0`), `KeResetEvent` (`0x300f60`), `KeInitializeEvent` (`0x413860`), `IoGetActivityIdThread` (`0x446050`), `MmIsThisAnNtAsSystem` (`0x4b5200`), `KeBugCheckEx` (`0x4fd130`), `RtlVolumeDeviceToDosName` (`0x8c2b10`), `IoVolumeDeviceToGuid` (`0x9f4100`), `ExFreePoolWithTag` (`0xb80870`, tag `0`).
  - Internal: `0x21fe20(0xf8c900) -> u8`, `0x287690(fs_dev, 0, 0)`, `0x3cb2f0(0xf8c900)`, `0x4225f0(fs_dev, flag_u8)`, `0x428c70(ignored_rcx, desc_ptr, act_id, &guid, chars_u16, buf)`, `0x43a16c(ignored_rcx, stack_size_u8, 0) -> *mut u8`, `0x479614(dev_obj + 0x118, prev_mode, alertable) -> i32`, `0x498fb8(dev_obj, top_dev, skip_raw_u32, is_last_u8) -> u64`, `0x4a3fe4(dev_obj) -> u16`, `0x597128(ignored_rcx, ignored_rdx, act_id, &guid, chars_u16, buf, status)`, `0x6a9380` (`/GS` cookie check — omit in pure Blood), `0x71b38c(fs_dev)`.

### 3.3 Behavioral Contract
1. **Init & mount gate:** Save `is_as = MmIsThisAnNtAsSystem()`, `thr = gs:[0x188]`, zero local `event` (`0x18` B), `iosb` (`0x10` B), `apc_ctx` (`0x20` B), `guid` (`0x10` B), `dos_name` (`UNICODE_STRING`, `0x10` B), `activity_id = 0`, `wrote_etw = 0`, `lock_acquired_here = 0`. Call `0x21fe20(nt_base + 0xf8c900)`; if `0`, return `0xc0000189`.
2. **Optional telemetry capture:** If `is_as != 0`, capture `activity_id = IoGetActivityIdThread()`, call `IoVolumeDeviceToGuid(dev_obj, &guid)`, and call `RtlVolumeDeviceToDosName(dev_obj, &dos_name)`.
3. **Device lock (`dev_obj + 0x118`):**
   - If `dev_lock_held == 0`: decrement `*(i16*)(thr + 0x1e4)` by 1; call `st = 0x479614(dev_obj + 0x118, *(u8*)(thr + 0x232), is_alertable)`. If `st < 0`, call `KeLeaveCriticalRegion()`, free `dos_name.Buffer` (tag `0`) if non-null, call `0x3cb2f0(0xf8c900)`, return `st`. Set `lock_acquired_here = 1`.
4. **Database resource lock:** Decrement `*(i16*)(thr + 0x1e4)` by 1; call `ExAcquireResourceSharedLite(nt_base + 0xf8c9a0, 1)`.
5. **Pre-mount VPB check:** Call `vf = 0x4a3fe4(dev_obj) -> u16`. If `(vf & 0x09) != 0`, set `status = if (vf & 0x08) != 0 { 0xc00000c0 } else { 0 }` and jump to step 9 (without dereferencing `top_dev`, which has not been referenced yet).
6. **Start ETW event:** If `is_as != 0 && MmIsThisAnNtAsSystem() != 0 && (*(u8*)0xf8cf54 & 0x01) != 0`, call `0x428c70(ignored, nt_base + 0x21258, activity_id, &guid, (dos_name.Length >> 1) as u16, dos_name.Buffer)`. Set `wrote_etw = 1`.
7. **Prepare mount scan:** `KeInitializeEvent(&event, 0, 0)`. Clear bit `0x02` of `*(u32*)(dev_obj + 0x30)`. Set `status = 0xc0000001`. Follow `*(u64*)(d + 0x18)` to find `top_dev`; call `ObfReferenceObject(top_dev)`. Compute `skip_raw = *(u16*)(*(u64*)(dev_obj + 0x38) + 0x04) & 0x10`. Select `list_head` from `*(u32*)(dev_obj + 0x48)`:
   - `7` or `0x24` -> `nt_base + 0xf8c8f0`
   - `2` -> `nt_base + 0xf8c8e0`
   - any other -> `nt_base + 0xf8c8d0`.
8. **File-system driver mount loop** (starting at `link = list_head.Flink`, while `link != list_head`):
   - If `status >= 0`, jump directly to step 9 (do **not** dereference `top_dev`).
   - Save `next = link.Flink`, `is_last = (next == list_head)`.
   - If `allow_raw_mount == 0 && next == list_head && link != list_head.Flink`: dereference `top_dev` and jump to step 9.
   - If `skip_raw != 0 && next == list_head`: `link = next`; continue.
   - `fs_dev = link - 0x50`. Walk `AttachedDevice` (`+0x18`) counting `stack_size` starting at `1` to reach `target_fs_dev`. `KeResetEvent(&event)`. `stack_size += *(u8*)(top_dev + 0x4c)`.
   - Allocate `irp = 0x43a16c(ignored, stack_size, 0)`. If null, set `status = 0xc000009a`, dereference `top_dev`, jump to step 9.
   - Populate `irp`: `Flags (+0x10) = 0x42`, `AssociatedIrp (+0x18) = &apc_ctx`, `UserEvent (+0x50) = &event`, `UserIosb (+0x48) = &iosb`, `Tail.Thread (+0x98) = thr`, `RequestorMode (+0x40) = 0`. Populate next `IO_STACK_LOCATION` (`irp[+0xb8] - 0x48`): `MajorFunction (+0x00) = 0x0d`, `MinorFunction (+0x01) = 0x01`, `Flags (+0x02) = allow_raw_mount`, `Vpb (+0x08) = *(u64*)(dev_obj + 0x38)`, `DeviceObject (+0x10) = top_dev`, `*(u32*)(sp + 0x18) = 0x2c`.
   - Snapshot `gen = *(u32*)0xf8c878`. Call `ObfReferenceObject(target_fs_dev)`, `0x4225f0(fs_dev, 1)`, `lock inc *(u32*)0xe6612c`, `ExReleaseResourceLite(0xf8c9a0)`.
   - Call `call_st = IofCallDriver(target_fs_dev, irp)`. If `call_st == 0x103`, call `KeWaitForSingleObject(&event, 0, 0, 0, 0)`; else set `iosb.Status = call_st`, `iosb.Information = 0`.
   - Re-acquire `ExAcquireResourceSharedLite(0xf8c9a0, 1)`. Atomically `lock add *(i32*)0xe6612c, -1`. If `*(i32*)0xe66130 != 0`, call `KeSetEvent(0xf8cd60, 0, 0)`. Call `ObfDereferenceObject(target_fs_dev)` and `0x287690(fs_dev, 0, 0)`.
   - Load `status = iosb.Status` (`i32`).
   - **Success (`status >= 0`):** `*out_ptr = 0x498fb8(dev_obj, top_dev, skip_raw, is_last)`. Advance `link = next`; continue (exits on top check without dereferencing `top_dev`).
   - **Failure (`status < 0`):**
     - **Hard-stop set** `S = {0xc00000a2, 0xc00000a3, 0xc0000012, 0xc0000013, 0xc0000014, 0x80000016, 0xc00000b5}`: if `status ∈ S` and `iosb.Information == 1`, dereference `top_dev` and jump to step 9.
     - Otherwise, check generation: if `*(u32*)0xf8c878 != gen`, restart scan by setting `link = list_head.Flink` (via local dummy link cell) and `status = 0xc000014f`; continue.
     - Else if `status == 0xc000019c`: call `0x4225f0(fs_dev, 0)`, `ExReleaseResourceLite(0xf8c9a0)`. If `dev_lock_held == 0`, call `KeSetEvent(dev_obj + 0x118, 0, 0)` and set `lock_acquired_here = 0`. Call `0x275bf0(thr)` and `0x71b38c(fs_dev)`. If `dev_lock_held == 0`, call `st2 = 0x479614(dev_obj + 0x118, *(u8*)(thr + 0x232), is_alertable)`; if `st2 < 0`, set `status = st2`, dereference `top_dev`, call `KeLeaveCriticalRegion()`, and jump to step 9b (skipping `ExReleaseResourceLite`); else set `lock_acquired_here = 1`. Decrement `*(i16*)(thr + 0x1e4)` by 1; re-acquire `ExAcquireResourceSharedLite(0xf8c9a0, 1)`. Call `vf = 0x4a3fe4(dev_obj)`: if `(vf & 0x08) != 0`, set `status = 0xc00000c0`, dereference `top_dev`, jump to step 9; if `(vf & 0x01) != 0`, dereference `top_dev`, set `status = 0`, jump to step 9; else restart scan (`link = list_head.Flink`, `status = 0xc000014f`).
     - Else if `status == 0xc000014f`: `link = next`; continue.
     - Else if `FsRtlIsTotalDeviceFailure(status) != 0`: if `allow_raw_mount == 0 || next == list_head`, dereference `top_dev` and jump to step 9; else jump directly to the last entry (`link = list_head.Blink`); continue.
     - Else: `link = next`; continue.
   - If the `while` loop exits because `link == list_head` with `status < 0`, dereference `top_dev`.
9. **Cleanup & boot-volume check:**
   - Release `ExReleaseResourceLite(0xf8c9a0)`.
   - (Step 9b) If `lock_acquired_here != 0`, call `KeSetEvent(dev_obj + 0x118, 0, 0)` and `KeLeaveCriticalRegion()`.
   - Call `0x275bf0(thr)`.
   - If `is_as != 0`: emit completion ETW if `wrote_etw != 0 && MmIsThisAnNtAsSystem() != 0` (`status >= 0 && (0xf8cf54 & 1) != 0` -> `0x428c70(..., 0x1a570, ...)`; `status < 0 && (0xf8cf54 & 2) != 0` -> `0x597128(..., status)`). Free `dos_name.Buffer` (tag `0`) if non-null.
   - If `status < 0 && (*(u32*)(dev_obj + 0x30) & 0x100) != 0 && *(u32*)0xfc37e0 < 2`, call `KeBugCheckEx(0xed, dev_obj, status as i64, 0, 0)` (no return).
   - Call `0x3cb2f0(0xf8c900)`. Return `status`.

### 3.4 Quirks & Pure Helpers
- **`QUIRK-IO-MOUNT-0001`:** `0x428c70`, `0x43a16c`, and `0x597128` leave `rcx` (and for `0x597128`, `rdx`) with whatever prior register value remained — treat those leading registers as unused dummy arguments when calling native targets.
- **`QUIRK-IO-MOUNT-0002`:** On `status >= 0`, `top_dev` is deliberately **not** dereferenced (ownership transfers through `0x498fb8`). On `0xc000019c` with `vf & 0x01`, `top_dev` **is** dereferenced and status becomes `0`.
- **Pure helpers:** `select_fs_queue_rva(dev_type: u32) -> u64`, `is_mount_hard_stop_status(st: i32, info: u64) -> bool`, `should_bugcheck_unmountable(status: i32, dev_flags: u32, boot_phase: u32) -> bool`.

---

## 4. Target 3 — `0x36a260` (`KeQueryUnbiasedInterruptTimePrecise`)

### 4.1 Metadata, Chunks, DVRT & Signature
- **Chunks (4 contiguous, `.text`, 1,838 B):**
  - `0x36a260..0x36a26f` (15 B, root, `u=0x7bbc4`, `flags=0`, `prolog=15`, `ncodes=3`)
  - `0x36a26f..0x36a457` (488 B, `u=0x7bbd0`, `flags=4`, `prolog=78`, `ncodes=16`)
  - `0x36a457..0x36a458` (1 B `int3`, `u=0x7bc00`, `flags=4`)
  - `0x36a458..0x36a98e` (1,334 B, `u=0x7bc10`, `flags=4`, `ncodes=14`)
- **Base relocs:** None.
- **DVRT:** Zero `movabs` slots. Five 5-byte `sym=7` CFG dispatch sites (`0x6b77f0`) in the cold tail:
  - `0x36a947` (`call 0x36a946`), `0x36a953` (`call 0x36a952`), `0x36a960` (`call 0x36a95f`), `0x36a976` (`call 0x36a975`), `0x36a982` (`call 0x36a981`).
- **Signature:** `fn(qpc_out: *mut u64) -> u64` (`argc = 1`; writes raw QPC to `*qpc_out`; returns unbiased interrupt time). Does **not** capture `[entry_rsp + 0x00]`.
- **Direct callers (15):** `0x207607`, `0x207619`, `0x368e38`, `0x368e90`, `0x3693c4`, `0x369be1`, `0x3fa1c9`, `0x3fa1db`, `0x3fa895`, `0x4da630`, `0x6ea6bb`, `0xa26ec8`, `0xa27032`, `0xc67dbc`, `0xc67dfb`.

### 4.2 Globals, `KUSER_SHARED_DATA` Offsets, Callees & HAL Ops
- **Fixed `KUSER_SHARED_DATA` addresses (hardcoded `0xfffff78000000xxx`, not DVRT):**
  - `+0x008` (`u64`): `InterruptTime`
  - `+0x294` (`u8`): `QpcBypassEnabled` (non-zero selects `rdtscp`)
  - `+0x340` (`u64`): seqlock counter (bit `0` = writer active)
  - `+0x350` (`u64`): `BaselineInterruptTimeQpc`
  - `+0x360` (`u64`): `QpcToInterruptTimeMultiplier`
  - `+0x369` (`u8`): `QpcShift`
  - `+0x3b0` (`u64`): `InterruptTimeBias`
  - `+0x3b8` (`u64`): `QpcBias`
- **Data globals (zero-initialized BSS tail until runtime init):**
  - `0xe11788` (`u64`): Hyper-V reference-time callback (compared against `0x347190`; `0` selects `rdmsr 0x40000020`).
  - `0xfc3608` (`u64`): secondary perf-counter descriptor pointer (may be `0` or equal to primary).
  - `0xfc3610` (`u64`): primary perf-counter descriptor pointer (offsets `+0x48` base ctx, `+0x50` per-CPU stride `u32`, `+0x70` read fn, `+0xc0` frequency `u64`, `+0xc8` last hw count `u64`, `+0xd0` bias/base `u64`, `+0xdc` bit width `u32`, `+0xe0` flags `u32` bit `0x10000` = per-CPU ctx, `+0xe4` type `u32` `5` = TSC/10MHz).
  - `0xfc3720` (`u64`): Hyper-V TSC page pointer (multiplier `u64` at `+0x08`).
  - `0xfc6dc8` (`u64`): alternate Hyper-V TSC page pointer (`+0x00` seq `u32`, `+0x08` scale `u64`, `+0x10` offset `u64`).
- **Known code targets compared inline:** `0x347190`, `0x368590`, `0x368ca0`, `0x42fe60`.
- **Direct callees (only 5):** `0x212d00(counter) -> u64`, `0x368690(0x90004, &mut out)`, `0x368ca0(ctx) -> u64`, `0x36a994(val, denom, target) -> u64`, `0x6b77f0` (CFG dispatch).
- **HAL primitives required:** `rdtscp`, `rdtsc_fenced(mode)` (`gs:[0x20]+0x8d`: `2` = `lfence; rdtsc`, `1` = `mfence; rdtsc`, other = bare `rdtsc`), `rdmsr_u64(0x40000020)`, `mulhi_u64(a, b)`, `pause`, full barrier (`lock or [rsp], 0`), `lock cmpxchg u64`, and `gs:[0x1a4]` (`u32` processor number).

### 4.3 Behavioral Contract
1. **Scale helper (`0x36a994(val, denom, target) -> u64`):** If `val == 0 || denom == 0 || denom == target`, return `val`. Otherwise compute `q = val / denom`, `rem = val % denom`, and return `q.wrapping_mul(target).wrapping_add(rem.wrapping_mul(target) / denom)`.
2. **Outer bias retry loop:** Read `bias1 = *(u64*)0xfffff780000003b0`.
3. **Inner seqlock loop:**
   - Spin with `pause` until `seq = *(u64*)0xfffff78000000340` has `(seq & 1) == 0`.
   - Load `primary = *(u64*)0xfc3610`, `base_qpc = *(u64*)0xfffff78000000350`, `int_time = *(u64*)0xfffff78000000008`.
   - **Determine `(qpc_raw, denom)`:**
     - **Path A (`primary[+0xe4] == 5 && *(u64*)0xfc3720 != 0`):** `denom = 10_000_000` (`0x989680`). Compute `ctx = primary[+0x48] + (if (primary[+0xe0] & 0x10000) != 0 { (gs:[0x1a4] as u32).wrapping_mul(primary[+0x50]) as u64 } else { 0 })`. If `primary[+0x70] == 0x42fe60`, read `tsc = rdtscp()` and `qpc_raw = *(u64*)0xfffff780000003b8 + mulhi_u64(*(u64*)(*(u64*)0xfc3720 + 0x08), tsc)`; else `qpc_raw = call_cfg(primary[+0x70], ctx)`.
     - **Path B (`primary[+0xdc] == 0x40`, reached when Path A did not apply):**
       - Context setup: if `primary[+0xe4] == 5` (so `0xfc3720 == 0`), `ctx = 0x212d00(primary)`; else `ctx = primary[+0x48] + per_cpu_offset`.
       - If `primary[+0x70] != 0x368590`: `hv_raw = call_cfg(primary[+0x70], ctx)`.
       - Else read `fn_ptr = *(u64*)0xe11788`: if `0`, `hv_raw = rdmsr_u64(0x40000020)`; else if `!= 0x347190`, `hv_raw = call_cfg(fn_ptr, 0)`; else loop over `hv_page = *(u64*)0xfc6dc8`: read `hv_seq = *(u32*)hv_page`; if `0`, call `0x368690(0x90004, &mut hv_raw)` and break; else read `tsc` via `rdtscp` (if `*(u8*)0xfffff78000000294 != 0`) or `rdtsc_fenced(*(u8*)(gs:[0x20] + 0x8d))`, compute `hv_raw = mulhi_u64(*(u64*)(hv_page + 0x08), tsc) + *(u64*)(hv_page + 0x10)`, retry while `*(u32*)hv_page != hv_seq`.
       - Add bias: `sum = hv_raw + *(u64*)(primary + 0xd0)`. If `primary[+0xe4] == 5`, `denom = 10_000_000` and `qpc_raw = scale(sum, *(u64*)(primary + 0xc0), 10_000_000)`; else `denom = *(u64*)(primary + 0xc0)` and `qpc_raw = sum`.
     - **Path C (`primary[+0xdc] != 0x40`, reached when Path A did not apply):**
       - Loop until stable: read `prev_hw = primary[+0xc8]`, `base_off = primary[+0xd0]`, `ctx = 0x212d00(primary)`, `cur = if primary[+0x70] == 0x368ca0 { 0x368ca0(ctx) } else { call_cfg(primary[+0x70], ctx) }`, issue full memory barrier, retry if `primary[+0xc8] != prev_hw || primary[+0xd0] != base_off`.
       - Let `bits = primary[+0xdc]`, `mask = if bits == 64 { !0u64 } else { (1u64 << (bits & 63)) - 1 }`, `step = if bits == 64 { 0 } else { 1u64 << (bits & 63) }`.
       - If bit `(bits.wrapping_sub(1)) & 63` differs between `cur` and `prev_hw`: let `prev_lo = prev_hw & mask`, `new_hw = ((prev_hw ^ prev_lo) | cur).wrapping_add(if cur < prev_lo { step } else { 0 })`; perform one best-effort `lock cmpxchg` updating `primary[+0xc8]` from `prev_hw` to `new_hw` (no retry); set `cnt = new_hw`. Else set `cnt = (prev_hw & !mask) | cur`.
       - Set `sum = cnt + base_off`. If `primary[+0xe4] == 5`, `denom = 10_000_000` and `qpc_raw = scale(sum, *(u64*)(primary + 0xc0), 10_000_000)`; else `denom = *(u64*)(primary + 0xc0)` and `qpc_raw = sum`.
   - **Secondary counter rescale:** Read `sec = *(u64*)0xfc3608`. If `sec != 0 && sec != primary`, `target = if sec[+0xe4] == 5 { 10_000_000 } else { sec[+0xc0] }`, `qpc_raw = scale(qpc_raw, denom, target)`.
   - Re-read `*(u64*)0xfffff78000000340`; if `!= seq`, `pause` and restart inner loop.
4. **Delta computation:** Store `*qpc_out = qpc_raw`. If `qpc_raw > base_qpc`: let `d = qpc_raw - base_qpc - 1`; if `shift = *(u8*)0xfffff78000000369` is non-zero, `d <<= shift`; `add = mulhi_u64(*(u64*)0xfffff78000000360, d)`; else `add = 0`. Let `res = int_time.wrapping_add(add)`.
5. **Bias check:** Re-read `bias2 = *(u64*)0xfffff780000003b0`; if `bias2 != bias1`, restart step 2. Return `res.wrapping_sub(bias1)`.

### 4.4 Quirks & Pure Unit-Test Helpers
- **`QUIRK-KE-TIME-0001`:** When `qpc_raw == base_qpc + 1`, `d = qpc_raw - base_qpc - 1 = 0`, so `add = 0` (matches native `subq; decq`).
- **`QUIRK-KE-TIME-0002`:** Path C updates `primary[+0xc8]` via a single unretried `lock cmpxchg` when the top bit differs, and returns `new_hw` even if another CPU raced ahead.
- **Pure helpers:** `scale_qpc_ticks(val: u64, denom: u64, target: u64) -> u64` (exact match to `0x36a994`), `extend_rollover_counter(prev_hw: u64, cur: u64, bits: u32) -> (u64, bool)`, `compute_interrupt_delta(qpc_raw: u64, base_qpc: u64, mult: u64, shift: u8) -> u64`.

---

## 5. Deferred & Rejected Candidates (`0x8b85b0`, `0x8c79b8`)

### 5.1 `0x8b85b0` — **DEFER / SPLIT** (`needs-clean-room-review`)
- **Chunks (2, `PAGE`, 7,984 B):** `0x8b85b0..0x8ba4d3` (7,971 B, `u=0x7fb38`, `flags=0`, no handler) + `0xb126f0..0xb126fd` (13 B, `flags=4`).
- **DVRT / Relocs:** Zero base relocs, zero `movabs`, 2× `sym=7` (`0x8ba3ed` call `0x8ba3ec`, `0x8ba4af` call `0x8ba4ae`).
- **Signature:** `max_argc = 13` (4 register + 9 stack args at `entry_rsp + 0x28 .. +0x68` / `rbp + 0xd0 .. +0x110`).
- **Complexity:** `58` distinct callees (including existing Blood fns `0x275bf0`, `0x219a30`, `0x34abd0`, `0x27aaa0`, `0x219490`), 1× `int 0x29` fastfail (`0x8b9ff9`), `PAGE` section, 4 callers (`0x889513`, `0x8b71df`, `0x966b5a`, `0x9a0827`).
- **Verdict:** Too large (`~8 KB`, `58` callees) for a single safe `batch*.blood` pass; defer unless it remains critical after targets 1–3 land, then split cleanly into phase specs.

### 5.2 `0x8c79b8` — **REJECT / UNSUITABLE**
- **Chunks (2, `PAGE`, 4,516 B):** `0x8c79b8..0x8c874f` (3,479 B, `u=0x809e4`, **`flags=1`, handler `0x4fcee0` = `__C_specific_handler`**) + `0xb12b16..0xb12f23` (1,037 B, `flags=4`).
- **DVRT / Relocs:** Zero base relocs, zero `movabs`, **11× `sym=7`** (`0x8c7a99`, `0x8c7d24`, `0x8c821a`, `0x8c82c4`, `0x8c83ab`, `0x8c8461`, `0x8c8585`, `0x8c8682`, `0xb12b69`, `0xb12d00`, `0xb12f0b`).
- **Signature & Exception Behavior:** `max_argc = 16` (4 register + 12 stack args at `entry_rsp + 0x28 .. +0x80` / `rsp + 0xf0 .. +0x148`), `21` callers, `6×` `ExRaiseDatatypeMisalignment` (`0x8b66f0`) + `2×` `RtlRaiseStatus` (`0x2b92d0`).
- **Verdict:** **Hard reject** for `nb_fast_*` until table-based SEH (`__C_specific_handler`) unwinding and exception-raising frames are supported.
