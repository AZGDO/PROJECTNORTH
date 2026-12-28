# NT-IO-FAST-0001 — Clean-Room Pure-Blood Batch-18 Specification (Rundown Release & IRP Completion Dispatch)

- **Primary evidence class:** `official` (Microsoft WDK `wdm.h` / `ntddk.h` contracts)
- **Secondary mapping class:** `target-binary-fact` (Win11 26H2 `10.0.26100.9457`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`)
- **Clean-room status:** Behavior-only specification derived from WDK documentation and target-build dispatch metadata. Zero decompiler pseudocode copied.
- **Purpose:** Eliminate `.bthnk` + `Mem` + `local_kf` stack and call-site overhead on hot NT kernel crossings (`ExfReleaseRundownProtection` alone has `1,209` direct call sites in `v44_opt4`; `IofCompleteRequest` sits on the `0x7f` stack-overflow path twice).

## Behavioral Contracts (`10.0.26100.9457`)

### `NT-EX-0010`: `ExfReleaseRundownProtection` (`0x3cb2f0`)
- Input: `ref_ptr: *EX_RUNDOWN_REF` (8-byte value at `+0x00`; bit `0` is `EX_RUNDOWN_ACTIVE`, bits `63..1` are `count << 1` when active bit is `0`, or wait-block pointer when active bit is `1`).
- Fast path: read `old = *ref_ptr & ~1`; attempt single `lock cmpxchgq` from `old` to `old - 2`. If equal, return immediately.
- Slow path: call `ExReleaseRundownProtection(ref_ptr)` (`0x3cb320`).
- Precondition/ordering: `lock cmpxchgq` provides full sequential consistency matching x64 NT contract.

### `NT-EX-0011`: `ExReleaseRundownProtection` (`0x3cb320`)
- Input: `ref_ptr: *EX_RUNDOWN_REF`.
- Loop while `(*ref_ptr & 1) == 0`: attempt `lock cmpxchgq` from `old` to `old - 2`; return on success.
- When `(*ref_ptr & 1) == 1`:
  - `wait_block = old & ~1` (`EX_RUNDOWN_WAIT_BLOCK`: `u64 Count @ +0x00`, `KEVENT WakeEvent @ +0x08`, `u32 Flags @ +0x20`).
  - Atomically add `-1` to `*(u64*)(wait_block + 0x00)` via `lock xaddq`.
  - If previous value was `1`: atomically test-and-clear bit `0` (`lock btrl $0, 0x20(wait_block)`); if bit `0` was previously clear (`CF == 0`), call `KeSetEvent(wait_block + 0x08, 0, 0)` (`0x25b3e0`).

### `NT-EX-0012`: `ExReleaseRundownProtectionCacheAware` (`0x25f680`)
- Input: `ref_ptr: *EX_RUNDOWN_REF_CACHE_AWARE` (`RunRefs @ +0x00`, `Size @ +0x10` u32, `Number @ +0x14` u32).
- Compute per-CPU slot: `slot = RunRefs + ((%gs:0x1A4 % Number) * Size)`.
- Loop:
  - Read `old = *slot`.
  - If `(old & 1) == 0`: attempt `lock cmpxchgq` from `old` to `old - 2`; return on success, else retry.
  - If `old == 1`: redirect `slot = RunRefs` (slot 0 fallback matching target build) and retry.
  - Else (`(old & 1) == 1 && old != 1`): `wait_block = old & ~1`; atomically add `-1` to `*(u64*)wait_block`; if previous value was `1`, call `KeSetEvent(wait_block + 0x08, 0, 0)` (`0x25b3e0`); return.

### `NT-IO-0010`: `IofCompleteRequest` (`0x2b22e0`)
- Inputs: `irp: *IRP`, `priority_boost: i8` (`CCHAR`).
- Read verifier dispatch selector `mode = *(u32*)(nt_base + 0x00fc6e14)`.
- Dispatch:
  - `mode == 0`: call `IopfCompleteRequest(irp, priority_boost)` (`0x2b2318`).
  - `mode == 3`: call verifier path (`0x4a97e8`).
  - otherwise: call verifier path (`0xbb4768`).
- Stack savings: removes `88 B` Blood frame + `136 B` `.bthnk` frame on every IRP completion crossing (recursively saves `~352 B` on the `0x7f` path when paired with zero-`Mem` thunking or direct call).
- Uncertainty: verifier mode values `!= 0` delegate directly to the existing target-build handlers (`0x4a97e8` / `0xbb4768`) without reimplementing verifier logic yet.

## Verification Status (`v46_opt6`)
- Implemented in [batch18.blood](../../blood/north_ntos_fast/batch18.blood); `blood test north_ntos_fast` passes `12/12` and `scripts/test_linker_size.py` passes `64/64` (2 skipped).
- Linked via `scripts/flex_pe_link.py` (`payload.dll = 10,927,616 B`, `-15,360 B` vs `v45_opt5`, `-82,944 B` vs `v44_opt4`); `IofCompleteRequest` frame dropped `(88, 136) -> (0, 88)`, `ExReleaseRundownProtectionCacheAware` `(56, 136) -> (56, 88)`, `ExfReleaseRundownProtection` / `ExReleaseRundownProtection` `(56, 136) -> (0, 88)`.
- Remote Win11 26H2 KVM (`6x` runs): **`3/6` `WIN11_DESKTOP_READY`** (`r1`, `r2`, `r5`, `com2 = 560 B`, `explorer=3076`), `3/6` `0x7f` (`r0`, `r3`, `r4`), `0/6` `0xA` (up from `0/6` Desktop in `v44_opt4`/`v45_opt5`). Remaining work: inline `rundown_ca_slot`, address remaining `0x7f` stack frames for `12/12`, and add differential/stress tests.
