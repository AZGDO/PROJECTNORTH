# NT-KE-FAST-0001 — Clean-Room Pure-Blood Batch-19 Specification (Time, Group Count, IRP Activity ID, Rundown Acquire)

- **Primary evidence class:** `official` (Microsoft WDK `wdm.h` / `ntddk.h` contracts)
- **Secondary mapping class:** `target-binary-fact` (Win11 26H2 `10.0.26100.9457`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`)
- **Clean-room status:** Behavior-only specification derived from WDK documentation and target-build metadata. Zero decompiler pseudocode copied.
- **Purpose:** Eliminate `.bthnk` + `Mem` + `local_kf` overhead on the exact `v48_noea` `0x7f` stack overflow path (`KeQueryUnbiasedInterruptTime` ×2, `IoGetActivityIdIrp` ×2, `KeQueryActiveProcessorCountEx`) and hottest rundown fast path (`ExfAcquireRundownProtection`, `504` direct call sites).

## Behavioral Contracts (`10.0.26100.9457`)

### `NT-KE-0020`: `KeQueryUnbiasedInterruptTime` (`0x43e280`)
- Inputs: none. Returns: `u64` (100-ns unbiased interrupt time ticks).
- Loop over `KUSER_SHARED_DATA` (`0xFFFFF78000000000`):
  - `b1 = volatile load u64 (KUSER_SHARED_DATA + 0x3B0)` (`InterruptTimeBias`)
  - `it = volatile load u64 (KUSER_SHARED_DATA + 0x008)` (`InterruptTime`)
  - `b2 = volatile load u64 (KUSER_SHARED_DATA + 0x3B0)` (`InterruptTimeBias`)
  - Repeat until `b1 == b2`.
- Return `it - b1` (wrapping unsigned 64-bit subtraction).

### `NT-IO-0020`: `IoGetActivityIdIrp` (`0x416bd0`)
- Inputs: `irp: *IRP`, `guid_out: *GUID` (16 bytes). Returns: `NTSTATUS` (`u32`).
- If `(*(u8*)(irp + 0x47) & 0x80) != 0` (negative signed byte), return `STATUS_NOT_FOUND` (`0xC0000225`).
- Read `ext = *(u64*)(irp + 0xC8)`. If `ext == 0` or `(*(u8*)(ext + 0x02) & 0x01) == 0`, return `STATUS_NOT_FOUND`.
- Re-read `ext = *(u64*)(irp + 0xC8)`, copy 16 bytes (`ext + 0x18 .. ext + 0x28`) to `guid_out`, and return `STATUS_SUCCESS` (`0`).

### `NT-KE-0021`: `KeQueryActiveProcessorCountEx` (`0x302b00`)
- Inputs: `group: u16` (`ALL_PROCESSOR_GROUPS = 0xFFFF`). Returns: `u32`.
- If `group == 0xFFFF`: return `*(u32*)(nt_base + 0x00FC6AC0)`.
- If `group < *(u16*)(nt_base + 0x00FC5018)`: read 64-bit active mask at `*(u64*)(nt_base + 0x00FC7168 + group * 8)` and return its population count.
- Otherwise return `0`.

### `NT-EX-0020`: `ExfAcquireRundownProtection` (`0x21fe20`)
- Inputs: `ref_ptr: *EX_RUNDOWN_REF`. Returns: `BOOLEAN` (`u8`, `1` if acquired, `0` if rundown active).
- Loop: read `cur = volatile load u64 ref_ptr`; if `(cur & 1) != 0`, return `0`; attempt `lock cmpxchgq` from `cur` to `cur + 2`; if equal, return `1`, else retry.
- Inlined loop keeps the function completely frameless (`0 B` stack overhead vs `40 B` stock + `.bthnk` frame).

## Open Verification
- Implement in `blood/north_ntos_fast/batch19.blood`, add unit tests in `tests.blood`, verify `blood test north_ntos_fast`, compile `/tmp/pn_fast391`, link `v49_opt9` via `flex_pe_link.py`, and verify via `12x` remote Win11 26H2 KVM boots.
