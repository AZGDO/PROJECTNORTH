# NT-OB-EX-MM-FAST-0001 — Clean-Room Pure-Blood Batch-24 Specification (OB/EX/RTL Hot Leaves + Double-Fault Stack-Overflow Frames)

- **Primary evidence class:** `decompiler-derived` / `target-binary-fact` (Win11 26H2 `10.0.26100.9457`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`)
- **Clean-room status:** Behavior-only specification derived from full `.pdata` chunk inspection (zero decompiler pseudocode copied).
- **Purpose:** Replace 7 hot `ntoskrnl.exe` routines (2,011 combined IR refs) plus 3 small frames on the `v55_opt15` `0x7f(8)` double-fault kernel stack chain (`0x2458ac`, `0x244e0c`, `0x35480c`).

## Behavioral Contracts (`10.0.26100.9457`)

### `NT-RTL-0050`: `RtlFreeUnicodeString` (`0x9d1dc0`, exported)
- Inputs: `unicode_string: *mut UNICODE_STRING`. Returns: none (`void`).
- Reads `buf = *(u64*)(unicode_string + 8)`.
- If `buf != 0`: calls `ExFreePool` (`nt_base + 0xB80850`, `buf`) and zeroes the entire 16-byte `UNICODE_STRING` (`*(u64*)(unicode_string) = 0`, `*(u64*)(unicode_string + 8) = 0`).

### `NT-EX-0044`: List Tag Lookup (`0x496c24`, internal)
- Inputs: `tag: u32`. Returns: `u64` (entry base pointer or `0`).
- Starts at `head = nt_base + 0xF03CD0`, `cur = *(u64*)head`.
- While `cur != head`: if `*(u32*)(cur - 8) == tag`, returns `cur - 0x10`; otherwise advances `cur = *(u64*)cur`.
- Returns `0` if not found.

### `NT-EX-0045`: `ExReleaseSpinLockExclusiveFromDpcLevel` (`0x3023f0`, exported)
- Inputs: `lock: *mut u32`. Returns: none (`void`).
- If `(*(u8*)(nt_base + 0xFC6B46) & 1) != 0` and `*(u32*)(nt_base + 0xF0D498) == 0`: calls `nt_base + 0x333E14(lock, retaddr())`.
- Otherwise stores `*(u32*)lock = 0`.

### `NT-OB-0040`: `ObfReferenceObjectWithTag` (`0x219f10`, exported)
- Inputs: `object: u64`, `tag: u32`. Returns: `i64` (new reference count).
- Calls `nt_base + 0x219F80(object - 0x30, 1, tag)`.
- Atomically increments `*(i64*)(object - 0x30)` by `1` (`new_cnt = xadd64 + 1`).
- If `new_cnt <= 1` (signed comparison): calls `KeBugCheckEx` (`nt_base + 0x4FD130`, `0x18`, `0`, `object`, `0x10`, `new_cnt as u64`).
- Returns `new_cnt`.

### `NT-EX-0046`: Exclusive PushLock Acquire with Critical Region (`0x4366a4`, internal)
- Inputs: `lock: u64`. Returns: none (`void`).
- Loads `thread = gs:[0x188]`, decrements `*(u16*)(thread + 0x1E4)` (`KernelApcDisable`).
- Calls `ab_entry = nb_fast_sub_140219a30(lock, 0)`.
- Atomically executes `lock btsq` bit `0` on `*(u64*)lock`; if bit was previously set, calls `nt_base + 0x219490(lock, ab_entry, lock)`.
- If `ab_entry != 0`, stores `*(u8*)(ab_entry + 0x0A) = 1`.
- Stores `*(u64*)(lock + 8) = gs:[0x188]`.

### `NT-EX-0047`: Exclusive PushLock Release (`0x34918c`, internal)
- Inputs: `lock: u64`. Returns: none (`void`).
- If `*(u64*)(lock + 8) != 0`, stores `*(u64*)(lock + 8) = 0`.
- Reads `old = *(u64*)lock`. Computes `next = if (old & ~0xF) <= 0x10 { 0 } else { old - 0x10 }`.
- If `(old & 2) != 0` or `cmpxchg64(lock, old, next) != old`, calls `ExfReleasePushLock` (`nt_base + 0x27A4D0`, `lock`).
- Calls `nb_fast_sub_14034abd0(lock)` and `nb_fast_sub_140275bf0(gs:[0x188])`.

### `NT-EX-0048`: `ExfReleasePushLockShared` (`0x27a040`, exported)
- Inputs: `lock: u64`. Returns: none (`void`).
- Fast path: loops loading `old = *(u64*)lock`. While `(old & 2) == 0`: sets `next = if (old & ~0xF) == 0x10 { 0 } else { old - 0x10 }`; returns when `cmpxchg64(lock, old, next) == old`.
- Slow path (`(old & 2) != 0`):
  - If `(old & 8) != 0` (multiple waiters): starts at `w = old & ~0xF`, follows `*(u64*)(w + 0x18)` until `last = *(u64*)(w + 0x20)` is nonzero; atomically adds `-1` to `*(u32*)(last + 0x30)`. If the new count is `> 0` (signed), returns; otherwise uses `delta = -9`.
  - Else uses `delta = -1`.
  - Loops: computes `step = if (old & 4) == 0 && (old & 2) != 0 { delta + 4 } else { delta }` and `next = old + step`. On successful `cmpxchg64(lock, old, next)`: if `(old & 6) == 2`, calls `nt_base + 0x41DFC0(lock, next)`; returns. Otherwise retries with returned value.

### `NT-MM-0050`: MM Work Context Cleanup & IRQL Restore (`0x2458ac`, internal)
- Inputs: `ctx: u64`. Returns: none (`void`).
- Reads `p = *(u64*)(ctx + 0x58)`. If `p != 0`, calls `nt_base + 0x2206C0(*(u64*)(ctx + 0x48), p)` and stores `*(u64*)(ctx + 0x58) = 0`.
- Calls `nt_base + 0x2943B0(*(u64*)(ctx + 0x48), 0x11)`.
- Reads `old_irql = *(u8*)(ctx + 0x67)`. If `old_irql != 0x11`: if `*(u32*)(nt_base + 0xFC6D60) != 0`, calls `nt_base + 0x4F5088(cr8, old_irql)`; writes `cr8 = old_irql`.

### `NT-MM-0051`: MM Range/MDL Teardown Dispatch (`0x244e0c`, internal)
- Inputs: `obj: u64`. Returns: none (`void`).
- Reads `flags = *(u16*)(obj + 0x64)`.
- If `(flags & 2) != 0`: if `*(u64*)(obj + 0x30) != *(u64*)(obj + 0x08)`, computes `delta = *(u64*)(obj + 0x08) - *(u64*)(obj + 0x30)`, loads `hdr = *(u64*)(obj + 0x48)`, `idx = *(u16*)(hdr + 0xAE) as u64`, `tbl = *(u64*)(nt_base + 0xE300C8)`, and calls `nt_base + 0x301020(*(u64*)(tbl + idx * 8), delta, 0, 0)`.
- Else if `(flags & 4) != 0`: if `*(u64*)(obj + 0x20) != 0`, calls `nt_base + 0x378CB0(obj + 0x10, *(u8*)(obj + 0x66) as u64)`. Then if `*(u64*)(obj + 0x30) != *(u64*)(obj + 0x08)`, calls `nt_base + 0x2DE15C(*(u64*)(obj + 0x08) - *(u64*)(obj + 0x30), 0)`.
- Else if `(flags & 0x100) == 0`: calls `nt_base + 0x244638(obj + 0x10, 0)`.

### `NT-EX-0049`: Try-Acquire Pool Lock (`0x35480c`, internal)
- Inputs: `lock: u64`, `raise_irql: u32`, `ctx: u64`. Returns: `u32` (`1` acquired, `0` failed).
- Stores `*(u64*)(ctx + 8) = lock`.
- If `raise_irql != 0`:
  - Raises `cr8` to `2` (calling `nt_base + 0x4F50EC(old_irql, 2)` if `*(u32*)(nt_base + 0xFC6D60) != 0`), saves `*(u64*)(ctx + 0x10) = old_irql`.
  - Calls `ExTryAcquireSpinLockExclusiveAtDpcLevel` (`nt_base + 0x325730`, `lock`); if nonzero returns `1`.
  - Otherwise calls `nt_base + 0x4F5088(cr8, old_irql)` if `*(u32*)(nt_base + 0xFC6D60) != 0`, restores `cr8 = old_irql`, clears `*(u64*)(ctx + 8) = 0`, returns `0`.
- Else:
  - Decrements `*(u16*)(gs:[0x188] + 0x1E6)` (`SpecialApcDisable`).
  - Calls `ab = nb_fast_sub_140219a30(lock, 0)`.
  - Atomically executes `lock btsq` bit `0` on `*(u64*)lock`. If bit was clear: if `ab != 0`, stores `*(u8*)(ab + 0x0A) = 1`; returns `1`.
  - Otherwise: if `ab != 0`, calls `nt_base + 0x278E10(lock, ab)`; calls `KeLeaveGuardedRegion` (`nt_base + 0x34C210`); clears `*(u64*)(ctx + 8) = 0`; returns `0`.
