# NT-RTL-FAST-0001 — Clean-Room Pure-Blood Kernel Leaf Fast-Path Specification

- **Primary evidence class:** `official` (Microsoft WDK / Learn kernel-mode runtime library contracts)
- **Secondary mapping class:** `target-binary-fact` ([ntoskrnl_26100_inventory.json](../evidence/ntoskrnl_26100_inventory.json), Win11 26H2 `10.0.26100.9457`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`)
- **Clean-room status:** Derived exclusively from official WDK documentation and exported RVA metadata. Zero decompiler pseudocode consulted or copied into implementation files.
- **Implementation:** `blood/north_ntos_fast/{core,exports}.blood`
- **ABI contract:** Freestanding MS-x64 Ring-0, zero `Mem` shadow struct, zero stack-local `kframe`, zero `rdmsr`/`rdgsbase`/`rdfsbase`, zero heap, zero SSE/AVX requirement, zero TLS (`gs:[0x58]`).

## Scope & Target RVAs (`10.0.26100.9457`)

| Routine | RVA | `.pdata` size | Contract Summary |
|---|---|---|---|
| `RtlCopyMemory` / `RtlMoveMemory` | `0x6c3640` | 682 B | Overlap-safe copy of `len` bytes from `src` to `dst`; 8-byte word bulk loop + byte tail; backward copy when `dst > src && dst < src + len`. Returns `dst`. |
| `RtlFillMemory` | `0x5eb090` | 25 B | Fills `len` bytes at `dst` with `fill & 0xFF`; broadcasts byte across 64-bit word loop + byte tail. |
| `RtlZeroMemory` | `0x4c0f90` | 20 B | Zeroes `len` bytes at `dst`; 64-bit word loop + byte tail. |
| `RtlCompareMemory` | `0x6b7390` | 122 B | Compares `len` bytes of `src1` and `src2`; returns count of matching leading bytes (`0..=len`). |
| `RtlCompareMemoryUlong` | `0x6b7410` | 36 B | Compares `len & ~3` bytes at `src` against 32-bit `pattern`; returns matching byte count. |
| `KeZeroPages` | `0x6b6d90` | 67 B | Zeroes `byte_count` bytes at `ptr` in 64-byte unrolled 64-bit store chunks (handles 0 and trailing 8-byte chunks cleanly). |
| `ExQueryDepthSList` | `0x43af60` | 5 B | Reads low 16-bit `Depth` field at offset `0` of x64 `SLIST_HEADER`. |
| `RtlInitializeBitMap` | `0x46a880` | 9 B | Writes x64 `RTL_BITMAP`: `SizeOfBitMap` (`u32`) at `+0`, `Buffer` (`u64`) at `+8`. |
| `RtlSetBit` | `0x4476e0` | 26 B | Sets bit `bit_num` inside `RTL_BITMAP.Buffer`. |
| `RtlClearBit` | `0x4426c0` | 26 B | Clears bit `bit_num` inside `RTL_BITMAP.Buffer`. |
| `RtlTestBit` | `0x4222f0` | 28 B | Returns `1` if bit `bit_num` is set, else `0`. |
| `RtlSetBits` | `0x386340` | 10 B | Sets `[start, start + count)` using head/body/tail 32-bit masks (no-op if `count == 0`). |
| `RtlClearBits` | `0x385af0` | 10 B | Clears `[start, start + count)` using head/body/tail 32-bit masks (no-op if `count == 0`). |
| `RtlSetAllBits` | `0x2d8960` | 97 B | Sets all `ceil(SizeOfBitMap / 32)` words to `0xFFFFFFFF`. |
| `RtlClearAllBits` | `0x4502b0` | 44 B | Clears all `ceil(SizeOfBitMap / 32)` words to `0`. |
| `RtlAreBitsSet` | `0x450c30` | 194 B | Returns `1` iff `count > 0`, `start + count <= SizeOfBitMap` (overflow-safe), and every bit in `[start, start + count)` is `1`; else `0`. |
| `RtlAreBitsClear` | `0x451540` | 200 B | Returns `1` iff `count > 0`, `start + count <= SizeOfBitMap` (overflow-safe), and every bit in `[start, start + count)` is `0`; else `0`. |
| `RtlNumberOfSetBits` | `0x4384f0` | 384 B | Returns popcount across `SizeOfBitMap` bits using branchless SWAR 64-bit popcount with tail-word mask when `SizeOfBitMap % 32 != 0`. |
| `RtlNumberOfClearBits` | `0x4384c0` | 27 B | Returns `SizeOfBitMap - RtlNumberOfSetBits(hdr)`. |
| `RtlInitAnsiString` | `0x4700a0` | 62 B | Initializes x64 `ANSI_STRING` (`{u16 Length, u16 MaxLength, u32 pad, u64 Buffer}`); `src == 0` zeroes all fields; caps length at `0xFFFE` (`MaxLength = Length + 1`). |
| `RtlInitUnicodeString` | `0x431490` | 69 B | Initializes x64 `UNICODE_STRING`; `src == 0` zeroes all fields; caps length at `0xFFFC` (`MaxLength = Length + 2`). |
| `RtlCopyUnicodeString` | `0x40c3b0` | 30 B | Copies `min(src.Length, dst.MaxLength)` bytes (or clears `dst.Length` when `src == 0`) and NUL-terminates if space permits. |
| `RtlFindMostSignificantBit` | `0x4502f0` | 17 B | Returns `-1` (`i8`) for `0`, else highest set bit index `0..=63` via 6-step binary search. |
| `RtlFindLeastSignificantBit` | `0x464b40` | 17 B | Returns `-1` (`i8`) for `0`, else lowest set bit index `0..=63` via isolate-LSB + binary search. |
| `RtlFindSetBits` | `0x3f38e0` | 54 B | Finds contiguous run of `count` set bits starting search at `hint` (wrapping once); returns `0xFFFFFFFF` if unavailable. |
| `RtlFindClearBits` | `0x4142a0` | 54 B | Finds contiguous run of `count` clear bits starting search at `hint` (wrapping once); returns `0xFFFFFFFF` if unavailable. |

## Explicit Non-Claims & Open Verification

- Not yet booted live inside Win11 26H2 KVM (`vellum-ubuntu`); verification on this host covers Blood unit tests, `flex_pe_link.py` PE32+ linking and `MiInitNucleus` structural checks, and disassembly/instruction-count measurement.
- `RtlInitAnsiString` / `RtlInitUnicodeString` / `RtlCopyUnicodeString` assume valid readable caller buffers matching the WDK contract (no SEH probing).
- `ExQueryDepthSList` is read-only and matches x64 `SLIST_HEADER.Alignment` low 16 bits.
- `RtlSetBits` / `RtlClearBits` callers must pass valid ranges within `SizeOfBitMap` per WDK contract (bounds-clamped to `SizeOfBitMap` in `exports.blood` only as a defensive guard? Wait: WDK specifies caller supplies valid range; `core.blood` checks word limits on `SizeOfBitMap` when available).
