# NT-RTL-FAST-0001 — Clean-Room Pure-Blood Kernel Leaf Fast-Path Specification

- **Primary evidence class:** `official` (Microsoft WDK / Learn kernel-mode runtime library contracts)
- **Secondary mapping class:** `target-binary-fact` ([ntoskrnl_26100_inventory.json](../evidence/ntoskrnl_26100_inventory.json), Win11 26H2 `10.0.26100.9457`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`)
- **Clean-room status:** Derived exclusively from official WDK documentation and exported RVA metadata. Zero decompiler pseudocode consulted or copied into implementation files.
- **Implementation:** `blood/north_ntos_fast/{core,exports,bitmap_ex,strings_misc,sec_time_ke,crt_str,crt_wcs,crt_conv,rtl_more,ke_more,batch5,batch6,batch7,batch8,batch9}.blood`
- **ABI contract:** Freestanding MS-x64 Ring-0, zero `Mem` shadow struct, zero stack-local `kframe`, zero `rdmsr`/`rdgsbase`/`rdfsbase`, zero heap, zero SSE/AVX requirement, zero TLS (`gs:[0x58]`).

## Scope & Target RVAs (`10.0.26100.9457`) — 254 Unique RVAs (283 Named PE Exports + `KeZeroPages`)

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

| `ObIsKernelHandle` | `0x4a93b0` | 32 B | Exact x64 `KERNEL_HANDLE_MASK` (`0xFFFF_FFFF_8000_0000`) check excluding `-1`/`-2` (`blood/north_ntos_fast/batch5.blood`). |
| `ObGetFilterVersion` | `0x74ea20` | 7 B | Returns `OB_FLT_REGISTRATION_VERSION` (`0x0100`) (`blood/north_ntos_fast/batch5.blood`). |
| `ExReInitializeRundownProtection` | `0x4740c0` | 7 B | Atomic `xchg` clearing `EX_RUNDOWN_REF` to `0` (`blood/north_ntos_fast/batch5.blood`). |
| `ExAcquireRundownProtection` | `0x3cd600` | 29 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `ExAcquireRundownProtectionEx` | `0x402b20` | 32 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `RtlCopyLuidAndAttributesArray` | `0x9ba440` | 42 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `RtlNumberOfSetBitsInRange` | `0x4c93a0` | 422 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `RtlNumberOfClearBitsInRange` | `0x5e4ed0` | 33 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `RtlFindClosestEncodableLength` | `0x5e67a0` | 164 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `RtlCmDecodeMemIoResource` | `0x4a2f70` | 74 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `RtlCmEncodeMemIoResource` | `0x5e66c0` | 216 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `RtlGetAcesBufferSize` | `0x78c4f0` | 60 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `RtlFindAceByType` | `0x416d40` | 78 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `RtlDeleteAce` | `0xa79a70` | 194 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `RtlValidSecurityDescriptor` | `0x966890` | 299 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `RtlValidRelativeSecurityDescriptor` | `0x881810` | 348 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `RtlLengthSecurityDescriptor` | `0x880ae0` | 205 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `RtlImageDirectoryEntryToData` | `0x3c1b10` | 388 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/batch5.blood`). |
| `_atoi64` | `0x4ff350` | 30 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `_wtoi` | `0x4ffeb0` | 15 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `_wtol` | `0x4ffed0` | 34 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `_strtoui64` | `0x4ff120` | 39 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `wcstoul` | `0x501f70` | 44 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `_itoa` | `0x4ff470` | 41 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `_itoa_s` | `0x5046b0` | 35 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `_ultoa_s` | `0x504700` | 20 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `_i64toa_s` | `0x504680` | 36 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `_ui64toa_s` | `0x5046e0` | 20 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `_itow` | `0x4ff520` | 41 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `_itow_s` | `0x5049b0` | 35 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `_ultow_s` | `0x504a00` | 20 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `_i64tow_s` | `0x504980` | 36 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `_ui64tow_s` | `0x5049e0` | 20 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_conv.blood`). |
| `memchr` | `0x500420` | 144 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `memcmp` | `0x6c3910` | 199 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `memcpy_s` | `0x505810` | 140 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `memmove_s` | `0x5058b0` | 88 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `isdigit` | `0x500150` | 30 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `islower` | `0x500180` | 30 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `isupper` | `0x500210` | 30 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `isprint` | `0x5001b0` | 32 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `isspace` | `0x5001e0` | 30 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `isxdigit` | `0x500240` | 32 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `iswdigit` | `0x5002b0` | 20 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `iswspace` | `0x5002d0` | 20 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `iswalnum` | `0x500270` | 20 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strlen` | `0x6c3ed0` | 168 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strnlen` | `0x501060` | 158 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strcmp` | `0x6c3e00` | 176 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strncmp` | `0x6c3520` | 181 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `_stricmp` | `0x4ff850` | 15 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `_strnicmp` | `0x4ff900` | 15 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strcpy` | `0x6c3d20` | 183 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strcpy_s` | `0x505a80` | 127 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strncpy` | `0x6c4160` | 362 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strncpy_s` | `0x505c10` | 235 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strcat` | `0x6c3c60` | 179 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strcat_s` | `0x5059f0` | 137 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strncat` | `0x6c3fa0` | 413 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strncat_s` | `0x505b10` | 245 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strchr` | `0x500fc0` | 131 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strrchr` | `0x501110` | 324 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strspn` | `0x501260` | 139 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `strstr` | `0x4ff150` | 494 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `_strlwr` | `0x4ff870` | 35 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `_strupr` | `0x4fe9b0` | 71 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `_strrev` | `0x4ff940` | 56 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `_strset` | `0x4ff980` | 17 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `_strset_s` | `0x505360` | 82 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `_strnset` | `0x4ff920` | 25 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `_strnset_s` | `0x5052d0` | 131 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_str.blood`). |
| `wcslen` | `0x501670` | 134 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcsnlen` | `0x501830` | 227 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcscmp` | `0x5015c0` | 54 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcsncmp` | `0x501770` | 46 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `_wcsicmp` | `0x4ffb50` | 77 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `_wcsnicmp` | `0x4ffc90` | 106 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcscpy` | `0x5014f0` | 58 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcscpy_s` | `0x505f80` | 132 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcsncpy` | `0x5017b0` | 120 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcsncpy_s` | `0x506120` | 254 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcscat` | `0x5014b0` | 48 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcscat_s` | `0x505ee0` | 144 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcsncat` | `0x501700` | 100 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcsncat_s` | `0x506010` | 264 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcschr` | `0x501530` | 125 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcsrchr` | `0x501920` | 183 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcsspn` | `0x5019e0` | 95 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcscspn` | `0x501600` | 95 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `wcsstr` | `0x501a50` | 537 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `_wcslwr` | `0x4ffbb0` | 79 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `_wcsupr` | `0x4ffe70` | 43 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `_wcsrev` | `0x4ffdc0` | 65 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `_wcsset_s` | `0x4ffe10` | 87 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `_wcsnset` | `0x4ffd00` | 31 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `_wcsnset_s` | `0x4ffd30` | 138 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/crt_wcs.blood`). |
| `KeInitializeEvent` | `0x413860` | 28 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/ke_more.blood`). |
| `KeInitializeSemaphore` | `0x466500` | 27 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/ke_more.blood`). |
| `KeReadStateEvent` | `0x457670` | 5 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/ke_more.blood`). |
| `KeReadStateTimer` | `0x469330` | 5 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/ke_more.blood`). |
| `RtlInitAnsiStringEx` | `0x4b5a80` | 66 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlInitStringEx` | `0x5e41f0` | 15 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlInitUTF8String` | `0x4700f0` | 15 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlInitUnicodeStringEx` | `0x463050` | 68 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlCopyLuid` | `0xa47b20` | 8 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlEqualWnfChangeStamps` | `0x7905b0` | 7 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlAreAllAccessesGranted` | `0xa22d20` | 9 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlAreAnyAccessesGranted` | `0xa4fa90` | 7 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlMapGenericMask` | `0x9b9560` | 44 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlCrc32` | `0x45a750` | 81 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlCopyMemoryNonTemporal` | `0x6b7440` | 270 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlFillMemoryNonTemporal` | `0x6b7580` | 233 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlCharToInteger` | `0xa6fc70` | 308 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlIntegerToUnicodeString` | `0x8a4740` | 134 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlInt64ToUnicodeString` | `0x881980` | 158 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlCopyBitMap` | `0x46a190` | 521 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlExtractBitMap` | `0x5e4bd0` | 411 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlCopyBitMapEx` | `0x42d4b0` | 84 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlExtractBitMapEx` | `0x4a7fa0` | 190 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlFindNextForwardRunClearCapped` | `0x3dd7f0` | 36 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlFindClearRuns` | `0x3f0bc0` | 744 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlFindNextForwardRunClearEx` | `0x43f6e0` | 249 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlFindNextForwardRunSetEx` | `0x47ce40` | 249 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlFindSetBitsEx` | `0x4113d0` | 45 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlFindClearBitsEx` | `0x402270` | 45 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlFindSetBitsAndClearEx` | `0x2ac5d0` | 962 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlFindClearBitsAndSetEx` | `0x3e4050` | 915 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlCreateAcl` | `0x8d5260` | 32 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlGetAce` | `0x415fa0` | 74 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlFirstFreeAce` | `0x9ba780` | 71 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlImageNtHeaderEx` | `0x42ec90` | 175 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlImageNtHeader` | `0x444de0` | 83 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlTimeToTimeFields` | `0x433c50` | 15 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |
| `RtlTimeFieldsToTime` | `0x434210` | 15 B | Clean-room pure-Blood ISO C / WDK contract (`blood/north_ntos_fast/rtl_more.blood`). |

| `RtlRunOnceInitialize` | `0xadc150` | 6 B | Zeroes `RTL_RUN_ONCE` (`u64`). |
| `RtlUnsignedMultiplyHigh` | `0x423e40` | 11 B | Exact 64×64 -> high-64 unsigned product (`mulhu64`). |
| `RtlPrefetchMemoryNonTemporal` | `0x6b7560` | 14 B | Non-temporal prefetch hint (no-op). |
| `ExRundownCompleted` | `0x4740f0` | 10 B | Marks `EX_RUNDOWN_REF` with `EX_RUNDOWN_ACTIVE` (`1`). |
| `KeSetImportanceDpc` | `0x4a68d0` | 5 B | Stores `KDPC.Importance` at offset `+1`. |
| `RtlNumberGenericTableElements` | `0x485d10` | 5 B | Reads `RTL_GENERIC_TABLE.NumberGenericTableElements` (`+0x24`). |
| `RtlNumberGenericTableElementsAvl` | `0x465c10` | 5 B | Reads `RTL_AVL_TABLE.NumberGenericTableElements` (`+0x2C`). |
| `RtlIsGenericTableEmpty` | `0x450a80` | 9 B | Returns `1` iff `RTL_GENERIC_TABLE.TableRoot == 0`. |
| `RtlIsGenericTableEmptyAvl` | `0x457ca0` | 9 B | Returns `1` iff `RTL_AVL_TABLE.NumberGenericTableElements == 0`. |
| `RtlInitializeRangeList` | `0x789660` | 18 B | Initializes `RTL_RANGE_LIST` (`ListHead`, `Flags`, `Count`, `Stamp`). |
| `RtlFreeNonVolatileToken` | `0x5eb1f0` | 16 B | Returns `STATUS_SUCCESS` when opaque token bit 0 is set, else `STATUS_INVALID_PARAMETER`. |
| `KeGetCurrentIrql` | `0x42c0c0` | 6 B | Reads `CR8` via `hal_flex_read_cr8` (`mov %cr8, %rax; ret`). |
| `KeSignalCallDpcDone` | `0x4a5d50` | 5 B | Atomic `lock decl (%rcx)` barrier decrement. |
| `KeCountSetBitsGroupAffinity` | `0x478430` | 7 B | Returns popcount of `GROUP_AFFINITY.Mask`. |
| `KeQueryTypeEvent` | `0x44bcb0` | 8 B | Returns `DISPATCHER_HEADER.Type & 0x7F`. |
| `ExSizeOfAutoExpandPushLock` | `0x655c50` | 7 B | Returns `16` bytes (`sizeof(EX_AUTO_EXPAND_PUSH_LOCK)`). |
| `FsRtlResetBaseMcb` | `0x4b6720` | 6 B | Zeroes `BASE_MCB.PairCount` (`+4`). |
| `MmQuerySystemSize` | `0x66c1e0` | 7 B | Returns `MmLargeSystem` (`2`). |
| `MmGetMaximumFileSectionSize` | `0x7fa620` | 12 B | Returns `0x0040_0000_0000_0000` (16 PiB). |
| `IoSizeofWorkItem` | `0x474580` | 7 B | Returns `88` (`0x58` bytes). |
| `IoSizeofGenericIrpExtension` | `0x4f9630` | 7 B | Returns `4` bytes. |
| `RtlInitializeGenericTable` | `0x4a4fe0` | 48 B | Initializes x64 `RTL_GENERIC_TABLE` (`+0x28..+0x40` callbacks/context). |
| `RtlInitializeGenericTableAvl` | `0x466530` | 89 B | Zeroes `0x68`-byte `RTL_AVL_TABLE`, sets `BalancedRoot.Parent = tbl`, callbacks/context. |
| `FsRtlAcknowledgeEcp` | `0xa31740` | 6 B | Sets `ECP_FLAG_ACKNOWLEDGED` (`0x08`) at `ecp - 0x18`. |
| `FsRtlPrepareToReuseEcp` | `0xaad450` | 6 B | Clears `ECP_FLAG_ACKNOWLEDGED` (`0x08`) at `ecp - 0x18`. |
| `FsRtlIsEcpAcknowledged` | `0xa27af0` | 10 B | Tests `ECP_FLAG_ACKNOWLEDGED` (`0x08`) at `ecp - 0x18`. |
| `FsRtlIsEcpFromUserMode` | `0xa22d10` | 10 B | Tests `ECP_FLAG_USER_MODE` (`0x10`) at `ecp - 0x18`. |
| `SeSetAccessStateGenericMapping` | `0xa0a780` | 13 B | Copies 16-byte `GENERIC_MAPPING` into `ACCESS_STATE.AuxData->GenericMapping` (`+0x48` -> `+0x08`). |
| `HalExamineMBR` | `0x716ab0` | 5 B | Deprecated stub; writes `*SectorBuffer = NULL` (`prax=1`). |
| `SeCheckForCriticalAceRemoval` | `0x79be00` | 5 B | Writes `*CriticalAceRemoved = FALSE` (`prax=1`). |
| `IoIsFileOriginRemote` | `0x4b0230` | 6 B | Tests `FO_REMOTE_ORIGIN` (`0x01000000`) in `FILE_OBJECT.Flags` (`+0x50`). |
| `PsIsHostSilo` | `0x444db0` | 7 B | Returns `1` iff `Silo == NULL`, else `0`. |
| `FirstEntrySList` | `0x6b7280` | 7 B | Returns `SLIST_HEADER.Region` (`+0x08`) masked by `~0xFULL`. |
| `XIPDispatch` | `0x6598f0` | 6 B | Returns `STATUS_NO_SUCH_DEVICE` (`0xC000000E`). |
| `MmMapUserAddressesToPage` | `0xb61ac0` | 6 B | Returns `STATUS_NOT_SUPPORTED` (`0xC00000BB`). |
| `MmAddVerifierSpecialThunks` / `MmAddVerifierThunks` | `0xb90cc0` | 6 B | Returns `STATUS_NOT_SUPPORTED` (`0xC00000BB`). |
| `IoDriverProxyCreateHotSwappableWorkerThread` (+4 aliases) | `0x4e5a70` | 6 B | Returns `STATUS_NOT_SUPPORTED` (`0xC00000BB`). |
| `ExStopSharingAddressSpaceWithDevice` (+5 aliases) | `0xa88410` | 6 B | Returns `STATUS_NOT_SUPPORTED` (`0xC00000BB`). |
| `CcTestControl` (+3 aliases) | `0x4fc0d0` | 6 B | Returns `STATUS_NOT_IMPLEMENTED` (`0xC0000002`). |
| `NtVdmControl` / `SeAdjustObjectSecurity` | `0x705290` | 6 B | Returns `STATUS_NOT_IMPLEMENTED` (`0xC0000002`). |
| `SeTokenImpersonationLevel` | `0xa51130` | 7 B | Reads `TOKEN.ImpersonationLevel` (`+0xC4`). Target-build offset (`26100.9457`). |
| `SeTokenType` | `0xa74d40` | 7 B | Reads `TOKEN.TokenType` (`+0xC0`). Target-build offset (`26100.9457`). |
| `SeTokenIsRestricted` | `0x43d8d0` | 12 B | Tests bit 4 (`0x10`) of `TOKEN.TokenFlags` (`+0xC8`). Target-build offset (`26100.9457`). |
| `SeTokenIsWriteRestricted` | `0x462a70` | 12 B | Tests bit 3 (`0x08`) of `TOKEN.TokenFlags` (`+0xC8`). Target-build offset (`26100.9457`). |
| `SeQueryAuthenticationIdToken` | `0xa0d910` | 10 B | Copies `TOKEN.AuthenticationId` (`+0x18`, 8 B LUID) to `*out`; returns `STATUS_SUCCESS`. |
| `SeCreateAndRegisterAccessCheckDebugContext` | `0x605730` | 10 B | Writes `*out = NULL`; returns `STATUS_NOT_IMPLEMENTED` (`0xC0000002`). |
| `RtlIsPartialPlaceholder` | `0xa8ab10` | 10 B | Returns `1` iff `(FileAttributes & 0x00440000) != 0`. |
| `RtlIsCloudFilesPlaceholder` | `0x4a0010` | 26 B | Returns `1` iff `FILE_ATTRIBUTE_REPARSE_POINT` (`0x400`) and `(ReparseTag & 0xFFFF0FFF) == 0x9000001A`. |
| `RtlIsServicePackVersionInstalled` | `0x5eb520` | 27 B | Returns `1` iff Win11 `10.0` (`0x0A000000`) and SP byte `0` (`26100.9457`). |
| `RtlIsNtDdiVersionAvailable` | `0x470650` | 24 B | Returns `1` iff SP/sub-version bytes are `0` and `Version <= 0x0A000010` (`26100.9457`; returns `0` for `0x0A000010` itself due to non-zero sub-version byte, matching stock binary). |
| `KeInitializeEnumerationContextFromAffinity` | `0x461f40` | 13 B | Initializes `PROCESSOR_GROUP_ENUMERATION_CONTEXT` (`+0=0`, `+8=mask`, `+0x10=group`; `prax=1`). |
| `KeInitializeEnumerationContextFromGroup` | `0x462340` | 20 B | Same from `GROUP_AFFINITY*` (`+0=mask`, `+8=group`). |
| `KeInitializeThreadedDpc` | `0x4fb9a0` | 25 B | Initializes `KDPC` with `Type=0x1A, Importance=1` (`u32@0 = 0x11A`), routine (`+0x18`), context (`+0x20`), zeroes `+0x10`/`+0x38`. |
| `FsRtlInitializeFileLock` | `0x4af2a0` | 20 B | Stores complete (`+0`), unlock (`+8`), zeroes `+0x10`, `+0x18`, `u32@0x58`. |
| `FsRtlAreThereWaitingFileLocks` | `0x4a2fc0` | 25 B | Returns `1` iff `file_lock != 0`, `LockInformation (+0x18) != 0`, and `*(info + 0x30) != 0`. |
| `IoInitializeMiniCompletionPacket` | `0xaa5bd0` | 20 B | Sets `PacketType=4` (`+0x10`), routine (`+0x38`), context (`+0x40`), `Allocated=0` (`+0x48`; `prax=1`). |
| `RtlInitializeUnicodePrefix` | `0xac9d90` | 17 B | Sets `u32@0 = 0x800`, `NextPrefixTree (+8) = table`, `LastNextEntry (+0x10) = 0`. |
| `RtlSubtreePredecessor` | `0x396f80` | 29 B | Returns rightmost node of left subtree (`+0x08`, then follow `+0x10`). |
| `IoGetAttachedDevice` | `0x3aa920` | 33 B | Walks `DEVICE_OBJECT.AttachedDevice (+0x18)` to top device. |
| `PsGetThreadProcess` / `IoThreadToProcess` | `0x4492b0` | 8 B | Reads `KTHREAD.Process` (`+0x220`). Target-build offset (`26100.9457`). |
| `PsGetProcessId` | `0x440220` | 8 B | Reads `EPROCESS.UniqueProcessId` (`+0x1D0`). Target-build offset (`26100.9457`). |
| `PsGetThreadId` | `0x451f60` | 8 B | Reads `ETHREAD.Cid.UniqueThread` (`+0x510`). Target-build offset (`26100.9457`). |
| `PsGetJobLock` | `0x4d1bb0` | 5 B | Returns `&EJOB.JobLock` (`+0x38`). Target-build offset (`26100.9457`). |
| `PsGetJobUIRestrictionsClass` | `0x4b1300` | 7 B | Reads `EJOB.UIRestrictionsClass` (`+0x220`). Target-build offset (`26100.9457`). |
| `PsGetProcessProtection` | `0x4984f0` | 7 B | Reads `EPROCESS.Protection` (`+0x5FA`). Target-build offset (`26100.9457`). |
| `PsGetProcessActiveThreadCount` | `0x4c2e20` | 7 B | Reads `EPROCESS.ActiveThreads` (`+0x380`). Target-build offset (`26100.9457`). |
| `PsGetProcessPriorityClass` | `0x5e2010` | 7 B | Reads `EPROCESS.PriorityClass` (`+0x347`). Target-build offset (`26100.9457`). |
| `PsSetProcessPriorityClass` | `0x5e2180` | 7 B | Writes `EPROCESS.PriorityClass` (`+0x347`, `prax=1`). Target-build offset (`26100.9457`). |
| `PsGetProcessExitStatus` | `0xa73360` | 7 B | Reads `EPROCESS.ExitStatus` (`+0x554`). Target-build offset (`26100.9457`). |
| `PsGetThreadWin32Thread` | `0x43c240` | 8 B | Reads `KTHREAD.Win32Thread` (`+0x1C8`). Target-build offset (`26100.9457`). |
| `PsGetProcessPeb` | `0x44bda0` | 8 B | Reads `EPROCESS.Peb` (`+0x2E0`). Target-build offset (`26100.9457`). |
| `PsGetProcessServerSilo` | `0x44cb80` | 8 B | Reads `EPROCESS.Job`/silo slot (`+0x5F0`). Target-build offset (`26100.9457`). |
| `PsGetProcessImageFileName` | `0x453350` | 8 B | Returns `&EPROCESS.ImageFileName` (`+0x338`). Target-build offset (`26100.9457`). |
| `PsGetProcessCreateTimeQuadPart` | `0x457680` | 8 B | Reads `EPROCESS.CreateTime` (`+0x1F8`). Target-build offset (`26100.9457`). |
| `PsGetProcessInheritedFromUniqueProcessId` | `0x45d6d0` | 8 B | Reads `EPROCESS.InheritedFromUniqueProcessId` (`+0x2D0`). Target-build offset (`26100.9457`). |
| `PsGetThreadTeb` | `0x45f610` | 8 B | Reads `KTHREAD.Teb` (`+0xF0`). Target-build offset (`26100.9457`). |
| `PsGetProcessWin32Process` | `0x462d40` | 8 B | Reads `EPROCESS.Win32Process` (`+0x298`). Target-build offset (`26100.9457`). |
| `PsGetThreadProcessId` | `0x470640` | 8 B | Reads `ETHREAD.Cid.UniqueProcess` (`+0x508`). Target-build offset (`26100.9457`). |
| `PsGetProcessWin32WindowStation` | `0x475670` | 8 B | Reads `EPROCESS.Win32WindowStation` (`+0x2C8`). Target-build offset (`26100.9457`). |
| `PsSetProcessWindowStation` | `0xa8fa40` | 8 B | Writes `EPROCESS.Win32WindowStation` (`+0x2C8`, `prax=1`). Target-build offset (`26100.9457`). |
| `PsGetProcessJob` | `0x479c70` | 8 B | Reads `EPROCESS.Job` (`+0x2A0`). Target-build offset (`26100.9457`). |
| `PsGetProcessSectionBaseAddress` | `0x48d310` | 8 B | Reads `EPROCESS.SectionBaseAddress` (`+0x2B0`). Target-build offset (`26100.9457`). |
| `PsGetProcessSequenceNumber` | `0x48eee0` | 8 B | Reads `EPROCESS.SequenceNumber` (`+0x678`). Target-build offset (`26100.9457`). |
| `PsGetProcessDebugPort` | `0x494b20` | 8 B | Reads `EPROCESS.DebugPort` (`+0x308`). Target-build offset (`26100.9457`). |
| `IoGetDeviceToVerify` | `0x4c13a0` | 8 B | Reads `ETHREAD.DeviceToVerify` (`+0x558`). Target-build offset (`26100.9457`). |
| `IoSetDeviceToVerify` | `0x4c0df0` | 8 B | Writes `ETHREAD.DeviceToVerify` (`+0x558`, `prax=1`). Target-build offset (`26100.9457`). |
| `PsGetThreadCreateTime` | `0x5e2020` | 8 B | Reads `ETHREAD.CreateTime` (`+0x4C0`). Target-build offset (`26100.9457`). |
| `PsGetProcessDxgProcess` | `0xa0da10` | 8 B | Reads `EPROCESS.DxgProcess` (`+0x6E0`). Target-build offset (`26100.9457`). |
| `PsSetProcessDxgProcess` | `0xa94180` | 8 B | Writes `EPROCESS.DxgProcess` (`+0x6E0`, `prax=1`). Target-build offset (`26100.9457`). |
| `PsGetProcessMachine` | `0xa2bd00` | 8 B | Reads `EPROCESS.Machine` (`u16` at `+0x6EC`). Target-build offset (`26100.9457`). |
| `PsGetProcessSecurityPort` | `0xab3a30` | 8 B | Reads `EPROCESS.SecurityPort` (`+0x348`). Target-build offset (`26100.9457`). |
| `PsIsThreadTerminating` | `0x2bd010` | 9 B | Returns bit 0 of `ETHREAD.CrossThreadFlags` (`+0x5A0`). Target-build offset (`26100.9457`). |
| `IoIsSystemThread` / `PsIsSystemThread` | `0x459050` | 9 B | Returns bit 10 of `KTHREAD.MiscFlags` (`+0x74`). Target-build offset (`26100.9457`). |
| `PoSetDeviceBusyEx` | `0x4c04d0` | 5 B | Atomically increments `u32` busy count at `+0x04` (`prax=1`). |
| `PoEndDeviceBusy` | `0x5d0740` | 5 B | Atomically decrements `u32` active count at `+0x08` (`prax=1`). |
| `PoStartDeviceBusy` | `0x5d0750` | 9 B | Atomically increments `u32` counters at `+0x04` and `+0x08` (`prax=1`). |
| `KeQueryHeteroCpuPolicyThread` | `0x489730` | 6 B | Returns constant `5` (`26100.9457` stub). |
| `KeSetHeteroCpuPolicyThread` | `0x5b87b0` | 6 B | Returns constant `8` (`26100.9457` stub). |
| `KeGetCurrentThread` / `PsGetCurrentThread` | `0x4246b0` | 10 B | Indivisible `%gs:0x188` load (`KPCR.CurrentThread`). |
| `ExGetPreviousMode` / `PsGetCurrentThreadPreviousMode` | `0x44d040` | 16 B | Reads `KTHREAD.PreviousMode` (`+0x232`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `IoGetCurrentProcess` / `PsGetCurrentProcess` | `0x422970` | 17 B | Reads `KTHREAD.ApcState.Process` (`+0xB8`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `PsGetCurrentProcessId` / `PsGetCurrentThreadProcessId` | `0x437b10` | 17 B | Reads `ETHREAD.Cid.UniqueProcess` (`+0x508`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `PsGetCurrentThreadId` | `0x43e310` | 17 B | Reads `ETHREAD.Cid.UniqueThread` (`+0x510`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `PsGetCurrentThreadWin32Thread` | `0x442180` | 17 B | Reads `KTHREAD.Win32Thread` (`+0x1C8`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `PsGetCurrentThreadProcess` | `0x47c4b0` | 17 B | Reads `KTHREAD.Process` (`+0x220`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `PsGetCurrentThreadStackLimit` | `0x48f8f0` | 14 B | Reads `KTHREAD.StackLimit` (`+0x30`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `PsGetCurrentThreadStackBase` | `0x494230` | 14 B | Reads `KTHREAD.StackBase` (`+0x38`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `IoGetInitialStack` | `0xa88420` | 14 B | Reads `KTHREAD.InitialStack` (`+0x28`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `IoGetTopLevelIrp` | `0x42c0a0` | 17 B | Reads `ETHREAD.TopLevelIrp` (`+0x550`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `IoSetTopLevelIrp` | `0x4314e0` | 17 B | Writes `ETHREAD.TopLevelIrp` (`+0x550`, `prax=1`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `IoGetActivityIdThread` | `0x446050` | 17 B | Reads `ETHREAD.ActivityId` (`+0x630`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `IoClearActivityIdThread` | `0x46c540` | 17 B | Writes `ETHREAD.ActivityId` (`+0x630`, `prax=1`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `KeIsExecutingDpc` | `0x432cc0` | 14 B | Returns `%gs:0x3A3C & 0x00010001`. Target-build offset (`26100.9457`). |
| `KeEnterCriticalRegion` | `0x4210b0` | 18 B | Decrements `KTHREAD.KernelApcDisable` (`u16` at `+0x1E4`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `PsDetachSiloFromCurrentThread` | `0x44a760` | 17 B | Writes `ETHREAD.Silo` (`+0x698`, `prax=1`) via `%gs:0x188`. Target-build offset (`26100.9457`). |
| `PsReferenceKernelStack` | `0xab3b30` | 8 B | Atomically increments `ETHREAD.KernelStackReference` (`+0x5EC`, `prax=1`). Target-build offset (`26100.9457`). |
| `CcSetReadAheadGranularity` | `0x47d8b0` | 10 B | Stores `granularity - 1` into `SharedCacheMap (+0x30) -> +0x04`. Target-build offset (`26100.9457`). |
| `PsSetProcessSecurityPort` | `0x7806d0` | 10 B | Writes `EPROCESS.SecurityPort` (`+0x348`); returns `STATUS_SUCCESS`. Target-build offset (`26100.9457`). |
| `PfxInitialize` | `0x78b9c0` | 11 B | Sets `u32@0 = 0x200`, `u64@8 = table` (`prax=1`). |
| `KeSizeOfAffinityEx` | `0x488a00` | 12 B | Returns `8 + (u16)group_count * 8`. |
| `PsIsProcessBeingDebugged` | `0xa6dad0` | 12 B | Returns `1` iff `EPROCESS.DebugPort` (`+0x308`) is non-zero. Target-build offset (`26100.9457`). |
| `IoClearIrpExtraCreateParameter` | `0x597340` | 13 B | If `*(u8*)(irp + 0x10) & 0x80`, zeroes `*(u64*)(irp + 0x70)`. Target-build offset (`26100.9457`). |
| `ExConvertPushLockExclusiveToShared` | `0x4fab10` | 14 B | `lock cmpxchgq` from `0x01` to `0x11` on `EX_PUSH_LOCK`. |
| `PsGetSiloIdentifier` | `0xa83420` | 14 B | Returns `0` for `NULL`, else `u32` at `silo + 0x5BC`. Target-build offset (`26100.9457`). |
| `KeQueryRuntimeThread` | `0x5b8730` | 15 B | Writes `KTHREAD.UserTime` (`+0x2DC`) to `*out`; returns `KTHREAD.KernelTime` (`+0x28C`). Target-build offset (`26100.9457`). |
| `CcGetFileObjectFromBcb` | `0x4bef90` | 16 B | Reads `*(u64*)(*(u64*)(bcb + 0xB0) + 0x60) & ~0xFULL`. Target-build offset (`26100.9457`). |
| `PsGetJobSessionId` | `0x4cc300` | 16 B | Reads `EJOB.SessionId` (`+0x240`), clamping values `> 0xFFFFFFFD` to `0xFFFFFFFF`. Target-build offset (`26100.9457`). |
| `PsGetProcessWow64Process` | `0x42d080` | 17 B | Dereferences `EPROCESS.WoW64Process` (`+0x310`) if non-zero. Target-build offset (`26100.9457`). |
| `PsGetSiloContainerId` | `0xac06d0` | 17 B | Returns `0` for `NULL`, else `silo + 0x5C0`. Target-build offset (`26100.9457`). |
| `IoGetTransactionParameterBlock` | `0x41e210` | 18 B | Dereferences `*(file_object + 0xD0) -> +0x08` if non-zero. Target-build offset (`26100.9457`). |
| `CsanRead8NoCheck` | `0x437410` | 4 B | Reads `u8` at `*ptr` (`size<5`, `target-binary-fact`). |
| `CsanReadNoCheck` | `0x5aeb10` | 3 B | Reads `u32` at `*ptr` (`size<5`, `target-binary-fact`). |
| `CsanRead64NoCheck` | `0x4ca3e0` | 4 B | Reads `u64` at `*ptr` (`size<5`, `target-binary-fact`). |
| `CsanWrite8NoCheck` | `0x5621c0` | 3 B | Writes `u8` to `*ptr` (`size<5`, `prax=1`, `target-binary-fact`). |
| `CsanWrite16NoCheck` | `0x5aeb20` | 4 B | Writes `u16` to `*ptr` (`size<5`, `prax=1`, `target-binary-fact`). |
| `CsanWriteNoCheck` | `0x5aeb30` | 3 B | Writes `u32` to `*ptr` (`size<5`, `prax=1`, `target-binary-fact`). |
| `CsanWrite64NoCheck` | `0x4fce50` | 4 B | Writes `u64` to `*ptr` (`size<5`, `prax=1`, `target-binary-fact`). |
| `HalAdjustResourceList` | `0x490960` | 3 B | Returns `STATUS_SUCCESS` (`0`) (`official` WDK stub / `target-binary-fact`). |
| `HalFlushCommonBuffer` | `0x543780` | 3 B | Returns `TRUE` (`1`) (`official` WDK stub / `target-binary-fact`). |
| `ExCleanupRundownProtectionCacheAware` | `0x4a10c0` | 3 B | No-op return (`prax=1`, `target-binary-fact` `26100.9457`). |
| `FsRtlInitializeOplock` | `0xa68c80` | 3 B | No-op return (`prax=1`, `target-binary-fact` `26100.9457`). |
| `FsRtlSyncVolumes` | `0xa9b6e0` | 3 B | Returns `STATUS_SUCCESS` (`0`) (`target-binary-fact` `26100.9457`). |
| `IoGetDriverProxyFeatures` | `0x5afd00` | 4 B | Writes `0u32` to `*flags_out` (`prax=1`, `target-binary-fact` `26100.9457`). |
| `PsGetSiloMonitorContextSlot` | `0xa74470` | 4 B | Reads `u32` at `monitor + 0x14` (`target-binary-fact` `26100.9457`). |
| `CcIsCacheManagerCallbackNeeded` | `0x44bde0` | 17 B | Returns `1` iff `status == 0xC000A008` (`mid_target`, `target-binary-fact`). |
| `PsSetThreadHardErrorsAreDisabled` | `0x4c4d50` | 22 B | Atomically clears/sets bit `0x10` in `ETHREAD.CrossThreadFlags` (`+0x5A0`, `prax=1`, `mid_target`, `official`/`target-binary-fact` `26100.9457`). |
| `IoSetStartIoAttributes` | `0x597600` | 34 B | Sets bits `0x100`/`0x200` in `DEVICE_OBJECT.DeviceObjectExtension (+0x138) + 0x40` (`prax=1`, `mid_target`, `official`/`target-binary-fact` `26100.9457`). |
| `RtlShiftLeftBitMap` | `0x5e50c0` | 101 B | Shifts `RTL_BITMAP` left by `shift` bits, zero-filling shifted-out positions and tail padding (`mid_target`, `official` WDK). |
| `IoGetRequestorProcess` | `0x40b080` | 46 B | Resolves originating `EPROCESS` from `IRP.Flags (+0x10)`, `IRP+0x58 & ~6`, `IRP.Tail.Overlay.Thread (+0x98)`, `IRP.ApcEnvironment (+0x46)` (`official`/`target-binary-fact` `26100.9457`). |
| `IoIsOperationSynchronous` | `0x42e890` | 50 B | Returns `1`/`0` from `IRP.Flags (+0x10)` bits `{0x02, 0x04, 0x40}` and `IO_STACK_LOCATION.FileObject (+0x30) + 0x50` bit `0x02` (`official`/`target-binary-fact` `26100.9457`). |
| `RtlQueryProcessPlaceholderCompatibilityMode` | `0x7917c0` | 31 B | Reads `PEB+0x7B0` via `%gs:0x188 -> +0xB8 -> +0x2E0`, returning `-3` (`0xFD`) if `PEB` is null (`official`/`target-binary-fact` `26100.9457`). |
| `FsRtlIsTotalDeviceFailure` | `0x20bf30` | 33 B | Returns `1` iff `(status as i32) < 0` and `status` not in `{0xC000003F, 0xC000009C, 0xC0000470}` (`mid_target`, `official`/`target-binary-fact` `26100.9457`). |
| `FsRtlGetNextBaseMcbEntry` | `0x413770` | 126 B | Reads `BASE_MCB` `{PairCount@+0x04, Mapping@+0x10}` `{NextVbn, Lbn}` pairs, returning `FALSE` when `run_index >= PairCount` or writing `Vbn`, `Lbn` (sign-extending `0xFFFFFFFF` hole sentinel to `-1`), and `SectorCount` (`raw_priv`, `official` WDK `ntifs.h`/`target-binary-fact` `26100.9457`). |
| `IoSetThreadHardErrorMode` | `0x467580` | 43 B | Atomically clears/sets bit `0x10` in current `ETHREAD.CrossThreadFlags` (`+0x5A0`) and returns prior enabled boolean (`official` WDK `ntddk.h`/`target-binary-fact` `26100.9457`). |
| `FsRtlGetNextExtraCreateParameter` | `0xa4f700` | 137 B | Walks `ECP_LIST` (`+0x08` head, header size `0x48`, list `+0x08`, GUID `+0x18`, total size `+0x34`), returning `STATUS_NOT_FOUND` (`0xC0000225`) with zeroed outputs at end (`official` WDK `ntifs.h`/`target-binary-fact` `26100.9457`). |
| `FsRtlOplockIsFastIoPossible` | `0x9fd2a0` | 42 B | Returns `1` if `*oplock == 0`, flags@`+0x90` == `1`, or `(flags & 0x40) != 0 && (flags & 0x01F00F00) == 0` (`official` WDK `ntifs.h`/`target-binary-fact` `26100.9457`). |
| `IoRemoveLinkShareAccessEx` | `0x9b52b0` | 131 B | Decrements `SHARE_ACCESS` and optional `LINK_SHARE_ACCESS` counters per `FILE_OBJECT` access bytes (`+0x4A..+0x4F`), skipping when txn flag bit 0 set or all access bytes 0 (`official` WDK `ntifs.h`/`target-binary-fact` `26100.9457`). |
| `RtlInterlockedSetBitRunEx` | `0x431090` | 112 B | Sets `[start_idx, start_idx + count)` in `RTL_BITMAP_EX` (`Buffer@+0x08`), using atomic `lock or` on partial 32-bit words and `0xFFFFFFFF` stores on full words (`official` WDK `wdm.h`/`target-binary-fact` `26100.9457`). |
| `KeGetCurrentProcessorNumberEx` | `0x40e5e0` | — | Reads `KPCR.Prcb` (`+0x20`), optionally populates `PROCESSOR_NUMBER` (`Group@+0xD0`, `Number@+0xD1`, `Reserved=0`), returns `KPRCB.Number` (`u32@+0x24`) (`official` WDK `ntddk.h`/`target-binary-fact` `26100.9457`, `blood/north_ntos_fast/batch16.blood`). |
| `KeAreApcsDisabled` | `0x4628f0` | — | Returns `1` iff current `KTHREAD` (`%gs:0x188`) has non-zero `CombinedApcDisable` (`u32@+0x1E4`), else `0` (`official` WDK `wdm.h`/`target-binary-fact` `26100.9457`, `blood/north_ntos_fast/batch16.blood`). |
| `KeInitializeTimerEx` | `0x456020` | — | Initializes `KTIMER` (`Type = 8 + timer_type`, empty `WaitListHead@+0x08`, `DueTime=0@+0x18`, `Period=0@+0x3C`, `Processor=0@+0x38`) (`official` WDK `wdm.h`/`target-binary-fact` `26100.9457`, `blood/north_ntos_fast/batch16.blood`). |
| `KeInitializeTimer` | `0x45b9d0` | — | Calls `KeInitializeTimerEx(timer, 0)` (`NotificationTimer`) (`official` WDK `wdm.h`/`target-binary-fact` `26100.9457`, `blood/north_ntos_fast/batch16.blood`). |
| `KeInitializeMutex` | `0x483290` | — | Zeroes 56-byte `KMUTEX`, sets `Type = 2`, `SignalState = 1@+0x04`, empty `WaitListHead@+0x08`, `ApcDisable = 1@+0x31` (`official` WDK `wdm.h`/`target-binary-fact` `26100.9457`, `blood/north_ntos_fast/batch16.blood`). |
| `IoGetRequestorProcessId` | `0x415260` | — | Returns `EPROCESS.UniqueProcessId` (`+0x1D0`) of `IoGetRequestorProcess(irp)`, or `0` if null (`official` WDK `ntifs.h`/`target-binary-fact` `26100.9457`, `blood/north_ntos_fast/batch16.blood`). |
| `ExAcquireRundownProtectionCacheAware` | `0x2f6170` | — | Selects per-CPU `EX_RUNDOWN_REF` slot (`%gs:0x1A4 % Number * Size + RunRefs`) and atomically increments active count (`+2`) when rundown bit `0` is clear (`official` WDK `ntddk.h`/`target-binary-fact` `26100.9457`, `blood/north_ntos_fast/batch17.blood`). |
| `ExAcquireRundownProtectionCacheAwareEx` | `0x4181a0` | — | Same per-CPU slot selection, atomically adding `2 * count` when rundown bit `0` is clear (`official` WDK `ntddk.h`/`target-binary-fact` `26100.9457`, `blood/north_ntos_fast/batch17.blood`). |
| `ExpInterlockedPopEntrySList` | `0x6b7290` | — | Lock-free `lock cmpxchg16b` pop on x64 `SLIST_HEADER` (issues `mfence` on empty list, decrements `Depth`, keeps sequence) (`official` WDK `wdm.h`/`target-binary-fact` `26100.9457`, `blood/north_ntos_fast/batch17.blood`). |
| `ExpInterlockedPushEntrySList` | `0x6b72d0` | — | Lock-free `lock cmpxchg16b` push on x64 `SLIST_HEADER` (links `entry.Next = prev`, increments `Depth` and `Sequence` by `+2`) (`official` WDK `wdm.h`/`target-binary-fact` `26100.9457`, `blood/north_ntos_fast/batch17.blood`). |
| `ExpInterlockedFlushSList` | `0x6b7310` | — | Lock-free `lock cmpxchg16b` flush on x64 `SLIST_HEADER` (clears `Depth` and `Next`, keeps sequence, returns old head) (`official` WDK `wdm.h`/`target-binary-fact` `26100.9457`, `blood/north_ntos_fast/batch17.blood`). |

## Explicit Non-Claims & Open Verification

- Aliases sharing covered RVAs (including Batch-12 `PsGetCurrentThread`, `PsGetCurrentThreadPreviousMode`, `PsGetCurrentProcess`, and `PsGetCurrentThreadProcessId`, Batch-11 `IoIsSystemThread`/`PsIsSystemThread` at `0x459050`, Batch-10 `IoThreadToProcess` at `0x4492b0`, Batch-9 stub aliases at `0x4e5a70`, `0x4fc0d0`, `0x705290`, `0xa88410`, and `0xb90cc0`, plus earlier groups at `0x6c3640`, `0x4700a0`, `0x5046b0`, `0x5049b0`, `0x5e41f0`, `0x457670`, `0x45f570`, `0x43af60`, and `0x4c0f90`) give **355 unique RVAs covering 390 named Win11 PE exports plus internal `KeZeroPages`** (383 `blood/north_ntos_fast` entries including test/helper exports, 379 unique linked `nb_fast_*` symbols).
- `batch16` + `batch17` + `batch18` unit tests pass (`12/12` in `blood test north_ntos_fast`; `359` unique RVAs / `394` named Win11 PE exports + `KeZeroPages`, `383` `@export` entries). Latest all-safe+SEH+lvb build `v46_opt6` (`28,686` functions, `payload.dll = 10,927,616 B`, `-82,944 B` vs `v44_opt4`) reached **`3/6` `WIN11_DESKTOP_READY`** (`r1`/`r2`/`r5`, `com2 = 560 B`), `3/6` `0x7f` (`r0`/`r3`/`r4`), `0/6` `0xA` (up from `0/6` Desktop in `v44_opt4`/`v45_opt5`); see [NT-IO-FAST-0001.md](NT-IO-FAST-0001.md). Full `12/12` desktop stability and `< 10 MB` payload size are still open for `v46_opt6`.
- `KeClearEvent`/`KeResetEvent` (`0x300f60`, 184 B dispatcher-locked op), `RtlGetNtProductType` (silo-aware + `ProductTypeIsValid`), `RtlGetSuiteMask` (silo-aware), and `ExIsProcessorFeaturePresent` (calls internal helper) are intentionally deferred until their locking/silo contracts are specced cleanly.
- Verified live on Win11 26H2 (`10.0.26100.9457`) KVM desktop boot (`v82b_lkfsp`, `12/12` `smp=2` `WIN11_DESKTOP_READY`, `132.7–133.8 s`, SHA-256 `bf1fec84bf88a343141dd36ce97dcfed79a5361c2073fee521bd149d7c233cf6`, combined `payload.dll = 9,230,848 B` / `8.80 MiB`, `-205,312 B` vs `v82_sa8`, `-543,232 B` vs `v79_fast`, `769,152 B` under `10 MB`, SHA-256 `10d1ac910c7848e608d430e9c7c22512351c5345e8a8d6286f5a18955317fba4`, `27,893 / 34,745` RVAs = `80.28%`, `2,965 / 3,276` code PE exports = `90.51%` exact by-name, `2,965 / 3,353` total PE exports = `88.43%`, `20,144` `lkf_preserves_arg0` callees, `140,262` deleted `mem->sp` stores, `437,937` `callq`s, `56,390` leaf helpers, `est_saved = 1,612,655 B`). Previous checkpoints: `v82_sa8` (`72c362c`, `12/12` Desktop, `9,436,160 B`, `27,893 / 34,745`, `2,965 / 3,276`); `v81b_epi` (`e83a313`, `12/12` Desktop, `9,348,608 B`, `27,828 / 34,745`, `2,960 / 3,276`); `v80_opt` (`9de781d`, `12/12` Desktop, `9,561,600 B`, `27,828 / 34,745`); `v79_fast` (`12ef476`, `12/12` Desktop, `9,774,080 B`); `v78_fast` (`095e94a`, `12/12` Desktop, `27,823 / 34,745`); `v77_zw` (`8cbf163`, `12/12` Desktop, `27,821 / 34,745`); `v76b_fast` (`65f1a47`, `12/12` Desktop, `27,332 / 34,745`); `pure344` (`3737e753...`, `payload.dll = 49,152 B`). This covers only those implemented clean-room exports + `KeZeroPages` + `Zw*` stubs + `flex`-lifted RVAs, not full `ntoskrnl.exe` parity.
- `RtlInit*String`, `RtlCopy*String`, `RtlAppend*String`, SID, and SD routines assume valid readable/writable caller buffers matching the WDK contract (no SEH probing).
- `ExQueryDepthSList` is read-only and matches x64 `SLIST_HEADER.Alignment` low 16 bits.
- `RtlSetBits` / `RtlClearBits` / `RtlSetBitsEx` / `RtlClearBitsEx` callers must supply valid ranges within `SizeOfBitMap` per WDK contract.
- `RtlNtStatusToDosErrorNoTeb` and case-insensitive Unicode comparisons are intentionally excluded from this batch until full documented NTSTATUS/NLS tables are sourced cleanly (avoiding partial approximations).
