# NT-RTL-FAST-0001 — Clean-Room Pure-Blood Kernel Leaf Fast-Path Specification

- **Primary evidence class:** `official` (Microsoft WDK / Learn kernel-mode runtime library contracts)
- **Secondary mapping class:** `target-binary-fact` ([ntoskrnl_26100_inventory.json](../evidence/ntoskrnl_26100_inventory.json), Win11 26H2 `10.0.26100.9457`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`)
- **Clean-room status:** Derived exclusively from official WDK documentation and exported RVA metadata. Zero decompiler pseudocode consulted or copied into implementation files.
- **Implementation:** `blood/north_ntos_fast/{core,exports,bitmap_ex,strings_misc,sec_time_ke}.blood`
- **ABI contract:** Freestanding MS-x64 Ring-0, zero `Mem` shadow struct, zero stack-local `kframe`, zero `rdmsr`/`rdgsbase`/`rdfsbase`, zero heap, zero SSE/AVX requirement, zero TLS (`gs:[0x58]`).

## Scope & Target RVAs (`10.0.26100.9457`) — 80 Unique RVAs (81 Named PE Exports + `KeZeroPages`)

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
| `RtlInitializeBitMapEx` | `0x43a680` | 9 B | Writes x64 `RTL_BITMAP_EX`: `SizeOfBitMap` (`u64`) at `+0`, `Buffer` (`u64`) at `+8`. |
| `RtlSetBitEx` | `0x43c400` | 10 B | Sets 64-bit-indexed bit `bit_num` inside `RTL_BITMAP_EX.Buffer`. |
| `RtlClearBitEx` | `0x445fc0` | 10 B | Clears 64-bit-indexed bit `bit_num` inside `RTL_BITMAP_EX.Buffer`. |
| `RtlTestBitEx` | `0x4227b0` | 13 B | Returns `1` if bit `bit_num` is set in `RTL_BITMAP_EX`, else `0`. |
| `RtlSetAllBitsEx` | `0x4ac1f0` | 104 B | Sets all `ceil(SizeOfBitMap / 64)` 64-bit words to all-ones. |
| `RtlClearAllBitsEx` | `0x477140` | 47 B | Clears all `ceil(SizeOfBitMap / 64)` 64-bit words to `0`. |
| `RtlSetBitsEx` | `0x3e44d0` | 10 B | Sets `[start, start + count)` in `RTL_BITMAP_EX` using head/body/tail 64-bit masks. |
| `RtlClearBitsEx` | `0x2ae460` | 10 B | Clears `[start, start + count)` in `RTL_BITMAP_EX` using head/body/tail 64-bit masks. |
| `RtlAreBitsSetEx` | `0x4316d0` | 90 B | Overflow-safe check that `count > 0`, range in bounds, and all bits set in `RTL_BITMAP_EX`. |
| `RtlAreBitsClearEx` | `0x42d1b0` | 82 B | Overflow-safe check that `count > 0`, range in bounds, and all bits clear in `RTL_BITMAP_EX`. |
| `RtlNumberOfSetBitsEx` | `0x4205e0` | 312 B | 64-bit SWAR popcount across `RTL_BITMAP_EX` with tail-qword mask. |
| `RtlNumberOfClearBitsEx` | `0x5e4ea0` | 30 B | `SizeOfBitMap - RtlNumberOfSetBitsEx(hdr)`. |
| `RtlNumberOfSetBitsUlongPtr` | `0x43b2f0` | 7 B | 64-bit population count of a scalar `ULONG_PTR`. |
| `RtlFindFirstRunClear` | `0x4693a0` | 213 B | Finds first clear run starting at 0; writes `*StartingIndex = 0` when none found. |
| `RtlFindNextForwardRunClear` | `0x3dfdc0` | 33 B | Finds next clear run at or after `from_index`; writes `SizeOfBitMap` when none found. |
| `RtlFindNextForwardRunSet` | `0x441c30` | 239 B | Finds next set run at or after `from_index`; writes `SizeOfBitMap` when none found. |
| `RtlFindLongestRunClear` | `0x5e4d80` | 57 B | Scans bitmap for longest contiguous clear run; outputs start index and length. |
| `RtlFindLastBackwardRunClear` | `0x384660` | 216 B | Scans backward from `from_index` inclusive for a clear run; writes `0` when none found. |
| `RtlFindSetBitsAndClear` | `0x4bb9f0` | 984 B | Finds `count` contiguous set bits near `hint` and clears them if found. |
| `RtlFindClearBitsAndSet` | `0x385d90` | 992 B | Finds `count` contiguous clear bits near `hint` and sets them if found. |
| `RtlIsZeroMemory` | `0x4ba390` | 66 B | Returns `1` iff all `len` bytes at `buf` are `0` (8-byte word loop + byte tail). |
| `RtlComputeCrc32` | `0x4696e0` | 15 B | Exact IEEE 802.3 CRC-32 (`0xEDB88320` reflected polynomial, matches `rtl.blood`). |
| `RtlEqualLuid` | `0x78ced0` | 22 B | Compares two 8-byte `LUID` values for equality. |
| `RtlCopyString` | `0x4a0270` | 52 B | Copies `min(src.Length, dst.MaxLength)` bytes without NUL termination; `src == 0` sets `dst.Length = 0`. |
| `RtlAppendStringToString` | `0xa9b130` | 77 B | Appends `src` onto `dst` if it fits in `dst.MaximumLength`, else `STATUS_BUFFER_TOO_SMALL`. |
| `RtlAppendAsciizToString` | `0x78a550` | 109 B | Appends NUL-terminated ASCII string onto `dst` if it fits, else `STATUS_BUFFER_TOO_SMALL`. |
| `RtlAppendUnicodeStringToString` | `0x415f00` | 54 B | Appends `UNICODE_STRING` onto `dst` if it fits and NUL-terminates if space permits. |
| `RtlAppendUnicodeToString` | `0x415e40` | 74 B | Appends NUL-terminated UTF-16 string onto `dst` if it fits and NUL-terminates if space permits. |
| `RtlValidateUnicodeString` | `0x450e20` | 76 B | Validates flags (`0`), even lengths, `Length <= MaxLength <= 0xFFFE`, and non-null buffer rule. |
| `RtlLengthRequiredSid` | `0x9662d0` | 24 B | Returns `8 + 4 * sub_auth_count`. |
| `RtlLengthSid` | `0x45d5f0` | 13 B | Returns `8 + 4 * sid.SubAuthorityCount`. |
| `RtlSubAuthorityCountSid` | `0x4696b0` | 6 B | Returns `sid + 1` (`PUCHAR`). |
| `RtlSubAuthoritySid` | `0x456eb0` | 12 B | Returns `sid + 8 + 4 * idx` (`PULONG`). |
| `RtlValidSid` | `0x966260` | 37 B | Returns `1` iff `sid != 0`, `(Revision & 0x0F) == 1`, and `SubAuthorityCount <= 15`. |
| `RtlEqualSid` | `0x40da70` | 47 B | Compares 8-byte SID header and all `SubAuthorityCount` sub-authority `ULONG`s. |
| `RtlInitializeSid` | `0x9fe1a0` | 37 B | Initializes `Revision = 1`, `SubAuthorityCount`, and 6-byte `IdentifierAuthority`; returns `STATUS_INVALID_PARAMETER` if `> 15`. |
| `RtlCopySid` | `0x84f2c0` | 59 B | Copies `RtlLengthSid(src)` bytes into `dest` if `<= dest_len`, else `STATUS_BUFFER_TOO_SMALL`. |
| `RtlCreateSecurityDescriptor` | `0xa05850` | 32 B | Validates `revision == 1` (`STATUS_UNKNOWN_REVISION`), zeroes 40-byte absolute x64 SD, sets `Revision = 1`. |
| `RtlGetControlSecurityDescriptor` | `0xa699b0` | 29 B | Writes `Revision` (`u32`), returns `STATUS_UNKNOWN_REVISION` if `!= 1`, writes `Control` (`u16`). |
| `RtlSetControlSecurityDescriptor` | `0x78d440` | 62 B | Validates mutable control mask `0x3FC0` and `to_set ⊆ interest` (`STATUS_INVALID_PARAMETER`), checks revision, updates bits. |
| `RtlSetDaclSecurityDescriptor` | `0x9fec90` | 96 B | Checks revision and non-self-relative; sets/clears `SE_DACL_PRESENT`/`SE_DACL_DEFAULTED` and `Dacl` (`+32`). |
| `RtlSetSaclSecurityDescriptor` | `0xa26c10` | 93 B | Checks revision and non-self-relative; sets/clears `SE_SACL_PRESENT`/`SE_SACL_DEFAULTED` and `Sacl` (`+24`). |
| `RtlSetOwnerSecurityDescriptor` | `0x8d52f0` | 73 B | Checks revision and non-self-relative; updates `Owner` (`+8`) and `SE_OWNER_DEFAULTED`. |
| `RtlSetGroupSecurityDescriptor` | `0xa37430` | 73 B | Checks revision and non-self-relative; updates `Group` (`+16`) and `SE_GROUP_DEFAULTED`. |
| `RtlGetDaclSecurityDescriptor` | `0x459550` | 76 B | Reads `present`, `Dacl`, and `defaulted` for both absolute and self-relative x64 SDs. |
| `RtlGetSaclSecurityDescriptor` | `0xa3e080` | 76 B | Reads `present`, `Sacl`, and `defaulted` for both absolute and self-relative x64 SDs. |
| `RtlGetOwnerSecurityDescriptor` | `0xa2e800` | 55 B | Reads `Owner` and `defaulted` for both absolute and self-relative x64 SDs. |
| `RtlGetGroupSecurityDescriptor` | `0xa945d0` | 57 B | Reads `Group` and `defaulted` for both absolute and self-relative x64 SDs. |
| `RtlSecondsSince1970ToTime` | `0x5e4190` | 33 B | Converts `u32` Unix seconds to 100-ns ticks since 1601 (`+ 116_444_736_000_000_000`). |
| `RtlSecondsSince1980ToTime` | `0x5e41c0` | 33 B | Converts `u32` DOS/FAT seconds to 100-ns ticks since 1601 (`+ 119_600_064_000_000_000`). |
| `RtlTimeToSecondsSince1970` | `0x457cf0` | 58 B | Converts 100-ns ticks since 1601 to `u32` Unix seconds; returns `0` if negative, pre-1970, or `> UINT32_MAX`. |
| `RtlTimeToSecondsSince1980` | `0x457cb0` | 58 B | Converts 100-ns ticks since 1601 to `u32` DOS/FAT seconds; returns `0` if negative, pre-1980, or `> UINT32_MAX`. |
| `KeInitializeSpinLock` | `0x45f570` | 6 B | Zeroes `KSPIN_LOCK` (`u64`) at `lock`. |
| `KeInitializeDpc` | `0x45c010` | 26 B | Initializes x64 `KDPC` (`64 B`): `Type = 0x13`, `Importance = 1`, `Number = 0`, `DeferredRoutine` (`+24`), `DeferredContext` (`+32`), clears list/history/args/`DpcData`. |

## Explicit Non-Claims & Open Verification

- `RtlCopyMemory` shares RVA `0x6c3640` with `RtlMoveMemory`, and `RtlInitAnsiString` shares RVA `0x4700a0` with `RtlInitString` (80 unique RVAs covering 81 named Win11 PE exports plus internal `KeZeroPages`).
- Not yet booted live inside Win11 26H2 KVM (`vellum-ubuntu`); verification on this host covers Blood unit tests, host execution of all 80 `@export("nb_fast_*")` routines, `flex_pe_link.py` PE32+ linking, and `MiInitNucleus` structural checks.
- `RtlInit*String`, `RtlCopy*String`, `RtlAppend*String`, SID, and SD routines assume valid readable/writable caller buffers matching the WDK contract (no SEH probing).
- `ExQueryDepthSList` is read-only and matches x64 `SLIST_HEADER.Alignment` low 16 bits.
- `RtlSetBits` / `RtlClearBits` / `RtlSetBitsEx` / `RtlClearBitsEx` callers must supply valid ranges within `SizeOfBitMap` per WDK contract.
- `RtlNtStatusToDosErrorNoTeb` and case-insensitive Unicode comparisons are intentionally excluded from this batch until full documented NTSTATUS/NLS tables are sourced cleanly (avoiding partial approximations).
