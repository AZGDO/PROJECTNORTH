# NT-KE-FAST-0002 — Clean-Room Pure-Blood Batch-20 Specification (Hot Kernel/IRQL/Hypercall Leaves)

- **Primary evidence class:** `official` (Microsoft WDK `wdm.h` / `ntddk.h` contracts where exported) and `decompiler-derived` / `target-binary-fact` (internal Win11 26H2 `10.0.26100.9457` helpers, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`)
- **Clean-room status:** Behavior-only specification. Zero decompiler pseudocode copied.
- **Purpose:** Eliminate `.bthnk` + `Mem` + `local_kf` overhead on the hottest remaining flex-lifted kernel leaves (`0x4f5088`: 960 refs, `0x4f50ec`: 766 refs, `KeLeaveCriticalRegion`: 717 refs, `0x22b530`: 605 refs, `0x22b560`: 605 refs, `KeAcquireSpinLockRaiseToDpc`: 589 refs, and `0x449250` on the `v48_noea` `0x7f` overflow stack at `sp+384`).

## Behavioral Contracts (`10.0.26100.9457`)

### `NT-KE-0022`: Internal Table Lookup (`0x449250`)
- Inputs: `idx: i32`. Returns: `u32`.
- Read base pointer `tbl = *(u64*)(nt_base + 0x00E10470)`.
- Return `*(u32*)(tbl + (i64)idx)` (sign-extended 32-bit byte offset added to `tbl`).
- Frameless leaf (`0 B` stack). Note: verify whether `0x449250` callers pass a byte offset (yes, `movslq %ecx, %rdx; movl (%rdx, %rax), %eax`).

### `NT-KE-0023`: Internal IRQL-Drop Accounting (`0x4f5088`)
- Inputs: `old_irql: u8`, `new_irql: u8`. Returns: none (`void`).
- Fast exit if `(*(u32*)(nt_base + 0x00FC6D60) & 1) == 0`, `old_irql > 15`, `new_irql > 15`, or `old_irql < 2`.
- Read `prcb = gs:[0x20]`, `state = *(u64*)(prcb + 0x8EB8)`.
- Build clear mask `keep = (~((0xFFFF_FFFF_FFFF_FFFFu64 << (new_irql + 1)) & 0xFFFFu64)) as u32` (clears bits `[new_irql + 1 .. 15]`, preserves `[0 .. new_irql]` and `[16 .. 31]`).
- Write `next = *(u32*)(state + 0x14) & keep` back to `*(u32*)(state + 0x14)`.
- If `next == 0`, call `nt_base + 0x00279DD0(prcb)`.

### `NT-KE-0024`: Internal IRQL-Raise Accounting (`0x4f50ec`)
- Inputs: `old_irql: u8`, `new_irql: u8`. Returns: none (`void`).
- Fast exit if `(*(u32*)(nt_base + 0x00FC6D60) & 1) == 0`, `old_irql > 15`, `new_irql < 2`, or `new_irql > 15`.
- Read `prcb = gs:[0x20]`, `state = *(u64*)(prcb + 0x8EB8)`.
- If `old_irql == new_irql`: `bits = 1u32 << new_irql`.
- Else:
  - `lo_hi = (1u64 << (new_irql + 1)) - 1`
  - `above_old = 0xFFFF_FFFF_FFFF_FFFFu64 << (old_irql + 1)`
  - `bits = ((lo_hi & above_old) as u32) & 0xFFFF_FFFCu32` (bits `[max(2, old_irql + 1) .. new_irql]`; `0` if `new_irql < old_irql`).
- Write `*(u32*)(state + 0x14) = *(u32*)(state + 0x14) | bits`.

### `NT-HV-0001`: Internal Hypercall Wrapper (`0x22b530`)
- Inputs: `arg: u32`. Returns: `u64` (hypercall result from `HvlInvokeHypercall`).
- Calls `nt_base + 0x0022F700(0x10008u64, arg.to_u64(), 0u64)` (`HvlInvokeHypercall`).

### `NT-KE-0025`: Internal Processor State Predicate (`0x22b560`)
- Inputs: none. Returns: `u8` (`0` or `1`).
- If `cr8 < 2`: return `1`.
- Read `prcb = gs:[0x20]`; if `*(u64*)(prcb + 0x8EB8) == 0`: return `1`.
- Read `count = *(u32*)(nt_base + 0x00FC6AC0)`.
- For `i` in `0 .. count`:
  - `p = *(u64*)(nt_base + 0x00FC8C80 + i * 8)`.
  - If `(*(u8*)(p + 0x23) & 1) == 0`: continue.
  - `s = *(u64*)(p + 0x8EB8)`; if `s == 0`: return `1`.
  - If `*(u8*)(s + 0x41) == 0`: return `1`.
  - If `*(u8*)(s + 0x40) != 0`: continue.
  - Return `1`.
- Return `0`.

### `NT-KE-0026`: `KeLeaveCriticalRegion` (`0x2744b0`)
- Inputs: none. Returns: none (`void`).
- Read `thread = gs:[0x188]`.
- Increment `*(u16*)(thread + 0x1E4)` (`KernelApcDisable`) with wrapping 16-bit arithmetic (`next = old + 1`).
- If `next == 0`:
  - `head = thread + 0x98` (`ApcState.ApcListHead[KernelMode]`).
  - If `*(u64*)head != head` and `*(u16*)(thread + 0x1E6) == 0` (`SpecialApcDisable == 0`):
    - Call `nt_base + 0x0034C250()` (`KiCheckForKernelApcDelivery`).

### `NT-KE-0027`: `KeAcquireSpinLockRaiseToDpc` (`0x211c70`)
- Inputs: `lock: *KSPIN_LOCK`. Returns: `KIRQL` (`u8`).
- Requires `Hal.write_cr8` and `Hal.atomic_bts_u64` (or `lock cmpxchgq` loop on `0 -> 1`).
- `old = read_cr8() as u8`; `write_cr8(2)`.
- If `*(u32*)(nt_base + 0x00FC6D60) != 0`: call `irql_raise_account(old, 2)` (`0x4f50ec`).
- If `(*(u8*)(nt_base + 0x00FC6B46) & 0x21) != 0` and `*(u32*)(nt_base + 0x00F0D498) == 0`:
  - Call `nt_base + 0x00211CF0(lock)` (instrumented acquire slow path).
- Else:
  - Atomically test-and-set bit 0 of `*(u64*)lock`; if previously set, call `nt_base + 0x00211DC0(lock)` (contention spin wait).
- Return `old`.

## Open Verification
- Implement pure helpers + `@export` entry points in `blood/north_ntos_fast/batch20.blood` (note: `KeAcquireSpinLockRaiseToDpc` depends on confirming `Hal.write_cr8` + `Hal.atomic_bts_u64` wiring in `blood/rt/flex_native_rt.{c,S}` or emitting the other 6 first with zero runtime changes).
- Verify pure unit tests via `blood test north_ntos_fast`, compile `/tmp/pn_fast397` / `398`, relink with `_redirect_internal_nb_fast_ir`, and verify on Win11 26H2 KVM (`WIN11_DESKTOP_READY`, `0` `0x7f`, `0` `0xA`, `0` `0x1C6`).
