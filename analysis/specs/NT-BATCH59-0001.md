# NT-BATCH59-0001 — Clean-Room Behavioral Specs: CRC-32, NT Compression Chunks, IPv6 Address Parsing, Shifted Bitmap Copy, and DBCS Wildcard Matching

- **Target binary:** Windows 11 26H2 `ntoskrnl.exe` (`10.0.26100.9457`, x86-64)
- **Local corpus path:** `/tmp/flex-corpus/ntoskrnl.exe`
- **SHA-256:** `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`
- **ImageBase:** `0x140000000`
- **Evidence class:** `decompiler-derived` (machine-code inspection of `.pdata`, `.rdata`, and disassembly via `radare2`, cross-checked against `official` WDK/MSDN contracts and verified with Python reference models; no pseudocode copied)
- **Companion map checked:** `/tmp/pn_v112_opt71/payload.map`
- **Clean-room status:** Behavioral specification only; implementers should write Rust solely from this spec, `official` docs, and test vectors.

---

## 1. Executive Summary & Byte Accounting

### 1.1 Specced Clean-Room Rewritable Targets

| Group | Spec IDs | Function(s) | RVAs | Native `.pdata` | `payload.map` | Dependencies / Notes |
|---|---|---|---|---:|---:|---|
| **G1** | `NT-BATCH59-0001`–`0005` | IEEE 802.3 CRC-32 family (`RtlComputeCrc32` thunk/wrapper, core, PCLMULQDQ kernel, 4-zero step) | `0x4696e0`, `0x4696f8`, `0x46971c`, `0x469a24`, `0x469bfc` | `1,310 B` | **`2,971 B`** | **Pure leaf / zero globals** (CPU-feature global `0xe67b08` becomes unnecessary in scalar/table rewrite). `0x469a24` is already a `2,064 B` blood lift! |
| **G2** | `NT-BATCH59-0006`–`0010` | NT Chunk Compression (`RtlCompressChunks`, `RtlDecompressChunks`, `RtlDecompressFragment`, `RtlDescribeChunk`, `RtlReserveChunk`) | `0x78a020`, `0x78a190`, `0x78a3f0`, `0x78a490`, `0x78a4f0` | `1,257 B` | **`1,546 B`** | Pure orchestration / format dispatchers (`RtlCompressBuffer`, `RtlDecompressBuffer`, `RtlCopyMemory`, `memset`). Zero SEH, zero locks. |
| **G3** | `NT-BATCH59-0011`–`0012` | IPv6 String Parsers (`RtlIpv6StringToAddressW`, `RtlIpv6StringToAddressExW`) | `0x47bde0`, `0x47bbb0` | `1,621 B` | **`1,586 B`** | **Zero globals, zero SEH, zero locks** (replaces tiny ASCII `iswctype`/`wcstoul` helpers directly). |
| **G4** | `NT-BATCH59-0013` | Shifted `RTL_BITMAP` copy helper | `0x46a3a0` | `441 B` | **`396 B`** | **Zero globals, zero SEH, zero locks** (calls `RtlCopyMemory` on byte-aligned fast path only). |
| **G5** | `NT-BATCH59-0014` | `FsRtlIsDbcsInExpression` (conditional) | `0x983980` | `1,783 B` | **`1,803 B`** | Pure NFA wildcard matcher (`* < > " ?`), **except** spills active state table to `ExAllocatePool2`/`ExFreePoolWithTag` at `>= 14` states and reads `NlsMbOemCodePageTag`/`NlsOemLeadByteInfo`. |

- **Zero-global / zero-pool / zero-SEH core (G1–G4, 13 functions):** **`4,629 B` native `.pdata` / `6,499 B` `payload.map`**
- **Total including `FsRtlIsDbcsInExpression` (G1–G5, 14 functions):** **`6,412 B` native `.pdata` / `8,302 B` `payload.map`**

### 1.2 Skipped Targets (OS Logic / Locks / SEH / ETW / Non-Algorithmic)

| RVA | Native `.pdata` | `payload.map` | Reason Skipped |
|---|---:|---:|---|
| `0x2c1750` | `4,529 B` | `7,478 B` | OS Security/Authz logic: pool tags `'SeGa'`, `'SeAt'`, `'artx'`; calls `ExFreePoolWithTag` and 17 internal helpers; stack frame `0x580`; `__GSHandlerCheck` (`0x5038d4`). |
| `0x4e8e68` | `2,761 B` | `4,436 B` | OS I/O & Mm logic: calls `ExAcquireFastMutexUnsafe`, `KeAcquireQueuedSpinLock`, `IofCompleteRequest`, `MmDoesFileHaveUserWritableReferences`, `ObfReferenceObjectWithTag`, pool tag `'Dflt'`; handler `0x6a92e4`. |
| `0x46f014` | `2,060 B` | `3,837 B` | OS processor/affinity/ETW logic: calls `EtwEventEnabled`, `KeEnumerateNextProcessor`, `KeFindFirstSetRightAffinityEx`; stack frame `0x9e8`; `__GSHandlerCheck` (`0x5038d4`). |
| `0x463508` | `2,717 B` | `3,424 B` | OS synchronization/exception logic: `__C_specific_handler` (`flags=1`); calls `ExAcquireFastMutex`, `ExAcquireResourceExclusiveLite`, `KeAcquireInStackQueuedSpinLock`, `KeBugCheckEx`. |
| `0x5e9690` | `1,334 B` | `2,594 B` | OS VM/lock/SEH logic: `__C_specific_handler` (`flags=2`); calls `ExAcquireResourceExclusiveLite`, `ExReleaseResourceLite`, `ZwFreeVirtualMemory`. |
| `0x469c24` | `187 B` | `176 B` | ETW event emitter calling `EtwWriteEx` with global provider handle at `0xeff0b8`. |
| `0x469ce8` | `97 B` | `68 B` | ETW `EVENT_DATA_DESCRIPTOR` zero/default initializer paired with `0x469c24`. |
| `0x469d50` | `164 B` | `125 B` | ETW `EVENT_DATA_DESCRIPTOR` field-packer paired with `0x469c24`. |
| `0x469fa8` | `471 B` | `434 B` | Registry/CM hive allocator helper (pool tag `'CM19'`, indirect allocator callback at `[ctx+0x18]`). |
| `0x469480` | `405 B` | `340 B` | Calls `0x46961c` (`gs:`/KPCR access), `0x4f5088`, `0x4f50ec`, retpoline dispatch `0x6b77f0`. |
| `0x46961c` | `128 B` | `15 B` (blood) | Reads `gs:` / KPCR and already replaced by `blood` stub. |
| `0x469030` | `499 B` | `509 B` | Kernel structure validator/initializer referencing 6 globals (`0x441ad0`, `0xe0ec08`, `0xefaa30..0xefaa70`). |
| `0x78a480` | `7 B` | `6 B` | Trivial stub returning `STATUS_UNSUPPORTED_COMPRESSION` (`0xc000025f`). |
| `0x47b950` | `77 B` | `56 B` | `RtlIpv4AddressToStringA` — thin `sprintf_s` wrapper (format string at `0x6c9920`). |
| `0x47c4d0` | `253 B` | `232 B` | `RtlIpv4AddressToStringExA` — `sprintf_s` wrapper with `__GSHandlerCheck`. |

> [!NOTE]
> **Other `Rtl*` observations near `0x47b400..0x47cb00` and `0x789200..0x78c000`:**
> - No `RtlIpv4StringToAddress*` or `RtlIpv6StringToAddressA` functions reside in `0x47b400..0x47cb00`.
> - The format tables used by `RtlDecompressFragment` (`0xb4b1a0`), `RtlDescribeChunk` (`0xb4bd70`), and `RtlReserveChunk` (`0xb4bdc0`) contain only LZNT1 (`format == 2`: `0xa31f70`, `0x794110`, `0x7941f0`) and `0x78a480` (`STATUS_UNSUPPORTED_COMPRESSION`) for formats `3..=8`.

---

## 2. G1 — IEEE 802.3 CRC-32 Family (`0x4696e0`–`0x469bfc`)

*(Evidence: `official` for `RtlComputeCrc32`; `decompiler-derived` for internal split, table verification, and PCLMULQDQ folding constants.)*

All five functions compute standard **reflected IEEE 802.3 CRC-32** (normal polynomial `0x04c11db7`, reflected polynomial `0xedb88320`, verified against all 256 entries of the `.rdata` lookup table at `0x19db0` and the slice-by-4 folding table at `0x34980`, plus bit-exact simulation of the PCLMULQDQ constants).

### `NT-BATCH59-0001` — `RtlComputeCrc32` thunk (`0x4696e0`, `15 B` native, export)
### `NT-BATCH59-0002` — `RtlComputeCrc32` inner wrapper (`0x4696f8`, `27 B` native / `33 B` map)
### `NT-BATCH59-0003` — `RtlCrc32` core (`0x46971c`, `770 B` native / `842 B` map)

- **ABI (`0x4696e0`, `0x4696f8`):** `extern "win64" fn(initial_crc: u32, buffer: *const u8, length: u32) -> u32` (`argc = 3`).
  - `0x4696f8` zero-extends `length` (`u32 -> usize`) and forwards to `0x46971c`.
- **ABI (`0x46971c`):** `extern "win64" fn(initial_crc: u32, buffer: *const u8, length: usize) -> u32` (`argc = 3`).
- **Behavior:**
  1. If `buffer.is_null()`, return `0` (even when `initial_crc != 0`).
  2. Set `state = !initial_crc`.
  3. Update `state` with standard reflected IEEE 802.3 CRC-32 over `buffer[0..length]` (in the native binary, dispatches `length & !0xf` bytes to `0x469a24` when global flag `[0x140e67b08] != 0` and `length >= 64`, then finishes the tail via a 20-byte slice-by-4 loop + `0x469bfc` + byte loop).
  4. Return `!state`.
- **Edge cases:**
  - `buffer == NULL` → `0`.
  - `buffer != NULL && length == 0` → `initial_crc`.
  - Aliasing: read-only input buffer.
  - Note: a single clean-room scalar/slice-by-8 IEEE CRC-32 implementation replaces `0x4696f8`, `0x46971c`, and `0x469a24` without needing `[0x140e67b08]`, `0x19db0`, or `0x34980`.

### `NT-BATCH59-0004` — Raw IEEE CRC-32 PCLMULQDQ kernel (`0x469a24`, `466 B` native / **`2,064 B` map**)

- **ABI:** `extern "win64" fn(buffer: *const u8, length: usize, crc_raw: u32) -> u32` (`argc = 3`).
  - **Argument order differs from `RtlComputeCrc32`!** `rcx = buffer`, `rdx = length`, `r8d = crc_raw`.
- **Preconditions:** `length >= 64` and `length % 16 == 0` (caller `0x46971c` masks `length & !0xf` and checks `length >= 0x40`).
- **Behavior:** Computes the **un-inverted (raw)** IEEE 802.3 CRC-32 state:
  $$\text{return} = \overline{\operatorname{crc32}_{\text{IEEE}}(\text{buffer}[0..\text{length}],\; \overline{\text{crc\_raw}})}$$
  Equivalently, using `RtlComputeCrc32`: `return = !RtlComputeCrc32(!crc_raw, buffer, length)`.
- **Verified PCLMULQDQ constants in `.rdata` (match Intel CRC-32 whitepaper exactly):**
  - `0x1a1b0`: `k1 = 0x154442bd4`, `k2 = 0x1c6e41596` (512-bit 4-lane parallel fold)
  - `0x19da0`: `k3 = 0x1751997d0`, `k4 = 0x0ccaa009e` (4→1 and 128-bit single-lane fold)
  - `0x19d90`: `k5 = 0x163cd6124` (64→32 fold)
  - `0x19d80`: `poly = 0x1db710641`, `mu = 0x1f7011641` (Barrett reduction)
  - `0x19d70`: 32-bit lane mask `0x00000000_ffffffff` (repeated twice)
- **Clean-room win:** Currently bloated to `2,064 B` in `payload.map` via blood lifting; reduces to ~5 lines calling the shared IEEE CRC-32 helper with `!crc_raw` in and `!out` out.

### `NT-BATCH59-0005` — Advance raw CRC-32 by 4 zero bytes (`0x469bfc`, `32 B` native / `32 B` map)

- **ABI:** `extern "win64" fn(crc_raw: u32) -> u32` (`argc = 1`).
- **Behavior:** Performs 4 iterations of reflected IEEE 802.3 CRC-32 byte step with input byte `0x00`:
  ```text
  for _ in 0..4:
      crc_raw = (crc_raw >> 8) ^ CRC32_TABLE[crc_raw & 0xFF]
  return crc_raw
  ```

### Verified Python Test Vectors (G1)

```text
# RtlComputeCrc32 (0x4696e0 / 0x4696f8 / 0x46971c)
(init=0x12345678, buf=None, len=0)                  -> 0x00000000
(init=0x12345678, buf=b"", len=0)                   -> 0x12345678
(init=0x00000000, buf=b"123456789", len=9)          -> 0xcbf43926
(init=0xdeadbeef, buf=b"hello world", len=11)       -> 0x2fc4fcfb
(init=0x00000000, buf=bytes(range(64)), len=64)     -> 0x100ece8c
(init=0x01020304, buf=bytes(range(79)), len=79)     -> 0x6c86f5f8
(init=0xffffffff, buf=b"\xff"*128, len=128)         -> 0x587a512e
(init=0x00000000, buf=bytes(range(255)), len=255)   -> 0xd32f9ba0

# Raw PCLMULQDQ kernel (0x469a24) — bit-exact against PCLMULQDQ simulation & zlib
(buf=b"\x00"*64, len=64, init_raw=0x00000000)       -> 0x00000000
(buf=bytes(range(64)), len=64, init_raw=0xffffffff) -> 0xeff13173
(buf=bytes(range(80)), len=80, init_raw=0x12345678) -> 0xa0678692
(buf=b"\xff"*128, len=128, init_raw=0x00000000)     -> 0xa785aed1
(buf=bytes((i*37+13)&0xff for i in range(144)), len=144, init_raw=0xdeadbeef) -> 0x3d606fca
(buf=bytes((i*73^0x5a)&0xff for i in range(256)), len=256, init_raw=0xffffffff) -> 0x9af55ac0

# crc32_4zeros (0x469bfc)
0x00000000 -> 0x00000000
0x00000001 -> 0xb8bc6765
0x12345678 -> 0x8e2958ce
0xffffffff -> 0xdebb20e3
0xdeadbeef -> 0x3b1ebf03
```

---

## 3. G2 — NT Compression Chunk Helpers (`0x78a020`–`0x78a4f0`)

*(Evidence: `official` for WDK `COMPRESSED_DATA_INFO`, `RtlCompressChunks`, `RtlDecompressChunks`, `RtlDecompressFragment`, `RtlDescribeChunk`, `RtlReserveChunk`; `decompiler-derived` for exact error precedence, tail stitching, and unused parameter behavior.)*

### Shared Layout: `COMPRESSED_DATA_INFO` (`#[repr(C)]`)

| Offset | Type | Field |
|---:|---|---|
| `+0x00` | `u16` | `CompressionFormatAndEngine` |
| `+0x02` | `u8` | `CompressionUnitShift` |
| `+0x03` | `u8` | `ChunkShift` (`chunk_size = 1u32 << ChunkShift`) |
| `+0x04` | `u8` | `ClusterShift` |
| `+0x05` | `u8` | `Reserved` |
| `+0x06` | `u16` | `NumberOfChunks` |
| `+0x08` | `[u32; ...]` | `CompressedChunkSizes` (one entry per chunk) |

### `NT-BATCH59-0006` — `RtlCompressChunks` (`0x78a020`, `351 B` native / `419 B` map, export)

- **ABI (`argc = 7`, stack args beyond `r9`):**
  ```rust
  extern "win64" fn RtlCompressChunks(
      uncompressed_buf: *const u8,        // rcx
      uncompressed_size: u32,             // edx
      compressed_buf: *mut u8,            // r8
      compressed_size: u32,               // r9 (IGNORED — see QUIRK)
      compressed_data_info: *mut CompressedDataInfo, // [rsp+0x28]
      compressed_data_info_len: u32,      // [rsp+0x30] (IGNORED)
      work_space: *mut u8,                // [rsp+0x38]
  ) -> i32 // NTSTATUS
  ```
- **QUIRK-RTL-COMPRESSCHUNKS-01:** `compressed_size` (`r9d`) is overwritten on entry with `budget = uncompressed_size - (uncompressed_size >> 4)` (15/16 of `uncompressed_size`). `compressed_data_info_len` is also not read.
- **Behavior:**
  1. `chunk_size = 1u32 << info.chunk_shift`.
  2. Set `info.number_of_chunks = 0`.
  3. While `rem_uncomp != 0`:
     - `in_len = rem_uncomp.min(chunk_size)`.
     - Call `RtlCompressBuffer(info.compression_format_and_engine, cur_in, in_len, cur_out, budget, chunk_size, &mut final_sz, work_space)`.
     - If status == `0x00000117` (`STATUS_BUFFER_ALL_ZEROS`): `out_len = 0`.
     - Else if status `< 0`:
       - If `budget < chunk_size`: return `0xc0000023` (`STATUS_BUFFER_TOO_SMALL`).
       - Copy `in_len` bytes from `cur_in` to `cur_out`.
       - If `chunk_size > in_len`: zero-fill `cur_out[in_len..chunk_size]`.
       - `out_len = chunk_size`.
     - Else: `out_len = final_sz`.
     - Write `info.compressed_chunk_sizes[idx] = out_len`, increment `idx` and `info.number_of_chunks` (wrapping `u16`).
     - Advance `cur_in += in_len`.
     - If `in_len > rem_uncomp`: return `0xc0000242` (`STATUS_BAD_COMPRESSION_BUFFER`).
     - Advance `budget = budget.wrapping_sub(out_len)`, `cur_out += out_len`, `rem_uncomp -= in_len`.
  4. Return `0` (`STATUS_SUCCESS`).

### `NT-BATCH59-0007` — `RtlDecompressChunks` (`0x78a190`, `594 B` native / `871 B` map, export)

- **ABI (`argc = 7`, stack args beyond `r9`):**
  ```rust
  extern "win64" fn RtlDecompressChunks(
      uncompressed_buf: *mut u8,          // rcx
      uncompressed_size: u32,             // edx
      compressed_buf: *const u8,          // r8
      compressed_size: u32,               // r9
      compressed_tail: *const u8,         // [rsp+0x28]
      compressed_tail_size: u32,          // [rsp+0x30]
      compressed_data_info: *const CompressedDataInfo, // [rsp+0x38]
  ) -> i32 // NTSTATUS
  ```
- **Behavior:**
  1. Compute `end_uncomp = uncompressed_buf.wrapping_add(uncompressed_size as usize)`. If `end_uncomp < uncompressed_buf`, return `0xc000000d` (`STATUS_INVALID_PARAMETER`).
  2. `chunk_size = 1u32 << info.chunk_shift`, `chunks_left = info.number_of_chunks as u32`, `size_idx = 0`.
  3. Loop while `rem_uncomp != 0`:
     - `out_len = rem_uncomp.min(chunk_size)`.
     - `chunk_comp_sz = if chunks_left == 0 { 0 } else { info.compressed_chunk_sizes[size_idx] }`.
     - **Case A — Zero chunk (`chunks_left == 0` or `chunk_comp_sz == 0`):**
       - If `cur_uncomp + out_len > end_uncomp`: return `0xc0000242`.
       - Zero-fill `cur_uncomp[0..out_len]`.
       - If `chunks_left == 0`: keep `chunks_left = 1` and `size_idx -= 1` so the loop epilogue yields `chunks_left = 0` and stays on index `0` (all remaining chunks zero-filled).
     - **Case B — Uncompressed chunk (`chunk_comp_sz == chunk_size`):**
       - If `out_len < comp_rem`: copy `out_len` bytes from `cur_comp` to `cur_uncomp`.
       - Else:
         - If `tail_sz == 0 && out_len > comp_rem`: return `0xc0000242`.
         - Copy `comp_rem` bytes from `cur_comp` to `cur_uncomp`.
         - Copy `out_len - comp_rem` bytes from `compressed_tail` to `cur_uncomp + comp_rem`.
         - Switch stream: `cur_comp = compressed_tail.wrapping_sub(comp_rem as usize)`, `comp_rem = comp_rem.wrapping_add(tail_sz)`, `tail_sz = 0`.
     - **Case C — Compressed chunk (`0 < chunk_comp_sz != chunk_size`):**
       - If `chunk_comp_sz > comp_rem`:
         - If `tail_sz == 0`: return `0xc0000242`.
         - Compute scratch `tmp = uncompressed_buf.wrapping_add(rem_uncomp.wrapping_sub(chunk_size) as usize)` (wrapping arithmetic matches native `sub rbx, rax; add rbx, rbp`).
         - Check `tmp.wrapping_add(comp_rem) >= tmp`, else return `0xc000000d`.
         - Check `tmp >= cur_uncomp && tmp + comp_rem <= end_uncomp`, else return `0xc0000242`.
         - Copy `comp_rem` bytes from `cur_comp` to `tmp`, and `chunk_comp_sz - comp_rem` bytes from `compressed_tail` to `tmp + comp_rem`.
         - Set `src = tmp` (note: stream pointer for epilogue advances from `tmp` and is reset below when `chunk_comp_sz >= comp_rem`).
       - Call `st = RtlDecompressBuffer(info.compression_format_and_engine, cur_uncomp, out_len, src, chunk_comp_sz, &mut final_sz)`.
       - If `st < 0`: return `st`.
       - If `out_len > final_sz`: zero-fill `cur_uncomp[final_sz..out_len]`.
       - If `chunk_comp_sz >= comp_rem`: switch stream: `cur_comp = compressed_tail.wrapping_sub(comp_rem as usize)`, `comp_rem = comp_rem.wrapping_add(tail_sz)`, `tail_sz = 0`.
     - Epilogue:
       - `cur_uncomp += out_len`. If `cur_uncomp > end_uncomp || out_len > rem_uncomp`, return `0xc0000242`.
       - `cur_comp += chunk_comp_sz`, `comp_rem = comp_rem.wrapping_sub(chunk_comp_sz)`, `chunks_left -= 1`, `size_idx += 1`, `rem_uncomp -= out_len`.
  4. Return `0` (`STATUS_SUCCESS`).

### `NT-BATCH59-0008` — `RtlDecompressFragment` (`0x78a3f0`, `134 B` native / `108 B` map, export)
### `NT-BATCH59-0009` — `RtlDescribeChunk` (`0x78a490`, `89 B` native / `74 B` map, export)
### `NT-BATCH59-0010` — `RtlReserveChunk` (`0x78a4f0`, `89 B` native / `74 B` map, export)

All three share identical format-byte validation on `fmt = format & 0x00FF`:
- If `fmt < 2`: return `0xc000000d` (`STATUS_INVALID_PARAMETER`).
- If `fmt > 8`: return `0xc000025f` (`STATUS_UNSUPPORTED_COMPRESSION`).
- For `fmt in 3..=8`: return `0xc000025f` (`STATUS_UNSUPPORTED_COMPRESSION`, table points to `0x78a480`).
- For `fmt == 2` (LZNT1): dispatch to the LZNT1 handler:
  - `RtlDecompressFragment(fmt, uncomp_buf, uncomp_sz, comp_buf, comp_sz, frag_off, final_sz, work_space)` (`argc = 8`) → `0xa31f70(uncomp_buf, uncomp_sz, comp_buf, comp_sz, frag_off, 0, final_sz, work_space)`.
  - `RtlDescribeChunk(fmt, comp_buf, end_of_comp_buf, chunk_buf, chunk_sz)` (`argc = 5`) → `0x794110(comp_buf, end_of_comp_buf, chunk_buf, chunk_sz)`.
  - `RtlReserveChunk(fmt, comp_buf, end_of_comp_buf, chunk_buf, chunk_sz)` (`argc = 5`) → `0x7941f0(comp_buf, end_of_comp_buf, chunk_buf, chunk_sz)`.

---

## 4. G3 — IPv6 Address String Parsers (`0x47bde0`, `0x47bbb0`)

*(Evidence: `official` for WDK `RtlIpv6StringToAddressW` / `RtlIpv6StringToAddressExW`; `decompiler-derived` for exact termination, prefix acceptance, `%scope`, `[...]`, and `:port` base rules.)*

### `NT-BATCH59-0011` — `RtlIpv6StringToAddressW` (`0x47bde0`, `1,068 B` native / `1,112 B` map, export)

- **ABI:**
  ```rust
  extern "win64" fn RtlIpv6StringToAddressW(
      s: *const u16,               // rcx (NUL-terminated UTF-16)
      terminator: *mut *const u16, // rdx (always written on normal exit)
      addr: *mut [u8; 16],         // r8  (network byte order / big-endian)
  ) -> i32 // NTSTATUS
  ```
- **Behavior:**
  1. Parses a maximal IPv6 address prefix from NUL-terminated UTF-16 string `s`:
     - Up to 8 colon-separated hexadecimal 16-bit groups (`1..=4` ASCII hex digits each, leading zeros allowed).
     - At most one `::` zero-compression sequence (may appear at start, middle, or end).
     - Optional trailing embedded IPv4 dotted-quad (`d.d.d.d`, 4 decimal octets, `1..=3` ASCII decimal digits each, value `0..=255`, leading zeros parsed as **base 10**, NOT octal).
     - Stops at the first character that cannot extend the address (`\0`, `%`, `]`, second `::`, 9th group's `:`, etc.) and writes `*terminator` to point to that UTF-16 code unit.
  2. Validation & returns:
     - Single leading `:` (not `::`) → `*terminator = s`, return `0xc000000d`.
     - Empty string → `*terminator = s`, return `0xc000000d`.
     - Hex group `> 4` digits, IPv4 octet `> 3` digits, IPv4 octet `> 255`, incomplete IPv4 (`1..=2` dots), fewer than 8 groups without `::`, or trailing single `:` → return `0xc000000d`.
     - Valid prefix → expands `::` by moving post-`::` words to the end of `[u8; 16]` and zeroing the gap; writes 16 bytes in big-endian network byte order; returns `0` (`STATUS_SUCCESS`).
  3. **Aliasing:** `s` is read-only; `addr` may be partially modified on failure.
  4. **Verified against `0x47bde0`:** internal flag `r11b` is hardcoded `0` (strict 8-group max, no extended mode); character classification uses `0x5023d0` (ASCII `iswdigit` mask `0x04`, `iswxdigit` mask `0x80` for code units `< 0x80`); integer parsing uses `0x501f04` with explicit base `16` (hex) or `10` (IPv4 octets).

### `NT-BATCH59-0012` — `RtlIpv6StringToAddressExW` (`0x47bbb0`, `553 B` native / `474 B` map, export)

- **ABI:**
  ```rust
  extern "win64" fn RtlIpv6StringToAddressExW(
      address_string: *const u16, // rcx
      address: *mut [u8; 16],     // rdx (big-endian)
      scope_id: *mut u32,         // r8  (host byte order)
      port: *mut u16,             // r9  (big-endian / network byte order)
  ) -> i32 // NTSTATUS
  ```
- **Behavior:**
  1. If any of the 4 pointers is `NULL`, return `0xc000000d` (`STATUS_INVALID_PARAMETER`).
  2. If `address_string[0] == '['`, remember `bracketed = true` and advance past `'['`.
  3. Call `RtlIpv6StringToAddressW(cur, &mut term, address)`. If status `< 0`, return `0xc000000d`.
  4. **Optional scope ID:** if `*term == '%'`:
     - Advance past `'%'`.
     - Must start with an ASCII decimal digit (`'0'..='9'`), else return `0xc000000d`.
     - Consume ASCII decimal digits until `'\0'` or `']'`. Any other char (`>= 0x80` or non-digit) or overflow `> u32::MAX` (`0xffffffff`) returns `0xc000000d`.
  5. **Optional closing bracket & port:** if `*term == ']'`:
     - If `!bracketed`, return `0xc000000d`.
     - Clear `bracketed = false`, advance past `']'`.
     - If `*term == ':'`:
       - Advance past `':'`.
       - Default `base = 10`.
       - If `*term == '0'`: advance past `'0'`; if next char is `'x'` or `'X'`, set `base = 16` and advance past it; else set `base = 8`.
       - Parse remaining chars until `'\0'`:
         - Digits `'0'..='9'` with value `< base` (so `'8'`/`'9'` fail in octal!).
         - For `base == 16`, also `'a'..='f'` and `'A'..='F'`.
         - Any other char or overflow `> u16::MAX` (`0xffff`) returns `0xc000000d`.
       - Note: empty port after `:` (`"[::1]:"`), trailing `"0"` (`"[::1]:0"`), or trailing `"0x"` (`"[::1]:0x"`) all succeed with `port = 0`.
  6. Require `*term == '\0'` AND `!bracketed`; otherwise return `0xc000000d`.
  7. Write `*scope_id = scope` (host endian) and `*port = port.to_be()` (`ror si, 8`). Return `0` (`STATUS_SUCCESS`).

### Verified Python Test Vectors (G3)

```text
# RtlIpv6StringToAddressW (all valid vectors verified == ipaddress.IPv6Address.packed)
"::"                                      -> STATUS_SUCCESS, term=2,  addr=00000000000000000000000000000000
"::1"                                     -> STATUS_SUCCESS, term=3,  addr=00000000000000000000000000000001
"fe80::1"                                 -> STATUS_SUCCESS, term=7,  addr=fe800000000000000000000000000001
"2001:db8::1"                             -> STATUS_SUCCESS, term=11, addr=20010db8000000000000000000000001
"2001:0db8:85a3:0000:0000:8a2e:0370:7334" -> STATUS_SUCCESS, term=39, addr=20010db885a3000000008a2e03707334
"::ffff:192.0.2.128"                      -> STATUS_SUCCESS, term=18, addr=00000000000000000000ffffc0000280
"1:2:3:4::"                               -> STATUS_SUCCESS, term=9,  addr=00010002000300040000000000000000
"2001:db8:0:0:1::1"                       -> STATUS_SUCCESS, term=17, addr=20010db8000000000001000000000001
"::192.0.2.1"                             -> STATUS_SUCCESS, term=11, addr=000000000000000000000000c0000201
"fe80::1%12"                              -> STATUS_SUCCESS, term=7,  addr=fe800000000000000000000000000001
"2001:db8::1::2"                          -> STATUS_SUCCESS, term=11, addr=20010db8000000000000000000000001
"1:2:3:4:5:6:7:8:9"                       -> STATUS_SUCCESS, term=15, addr=00010002000300040005000600070008
":1:2:3:4:5:6:7:8"                        -> 0xc000000d,     term=0
"1:2:3:4:5:6:7:89abc"                     -> 0xc000000d,     term=19
"1:2:3:4:5:6:7:"                          -> 0xc000000d,     term=14
"1:2:3:4:5:6:7"                           -> 0xc000000d,     term=13
""                                        -> 0xc000000d,     term=0

# RtlIpv6StringToAddressExW (port_be = bytes stored at *port in memory)
"[2001:db8::1]:443"   -> STATUS_SUCCESS, addr=20010db8000000000000000000000001, scope=0,  port_be=01bb
"[::1]:0x1bb"         -> STATUS_SUCCESS, addr=00000000000000000000000000000001, scope=0,  port_be=01bb
"[::1]:0XFF"          -> STATUS_SUCCESS, addr=00000000000000000000000000000001, scope=0,  port_be=00ff
"[::1]:010"           -> STATUS_SUCCESS, addr=00000000000000000000000000000001, scope=0,  port_be=0008
"[::1]:0"             -> STATUS_SUCCESS, addr=00000000000000000000000000000001, scope=0,  port_be=0000
"[::1]:"              -> STATUS_SUCCESS, addr=00000000000000000000000000000001, scope=0,  port_be=0000
"[::1]:0x"            -> STATUS_SUCCESS, addr=00000000000000000000000000000001, scope=0,  port_be=0000
"fe80::1%12"          -> STATUS_SUCCESS, addr=fe800000000000000000000000000001, scope=12, port_be=0000
"[fe80::1%42]:8080"   -> STATUS_SUCCESS, addr=fe800000000000000000000000000001, scope=42, port_be=1f90
"[::1]:65536"         -> 0xc000000d
"[::1"                -> 0xc000000d
"::1]"                -> 0xc000000d
"fe80::1%"            -> 0xc000000d
"fe80::1%4294967296"  -> 0xc000000d
"[::1]:08"            -> 0xc000000d
```

---

## 5. G4 — Shifted `RTL_BITMAP` Copy Helper (`0x46a3a0`)

*(Evidence: `decompiler-derived` from complete disassembly of `0x46a3a0..0x46a559`.)*

### `NT-BATCH59-0013` — `rtl_copy_bitmap_shifted` (`0x46a3a0`, `441 B` native / `396 B` map)

- **ABI:**
  ```rust
  // RTL_BITMAP has Buffer: *mut u32 at offset +0x08
  extern "win64" fn rtl_copy_bitmap_shifted(
      src: *const RtlBitmap, // rcx (reads Buffer at rcx + 8)
      dst: *mut RtlBitmap,   // rdx (reads Buffer at rdx + 8)
      target_bit: u32,       // r8d (destination start bit offset)
      num_bits: u32,         // r9d (count of bits to copy from src bit 0)
  ) // returns void
  ```
- **Behavior:**
  - Copies `num_bits` bits from `src.Buffer[0..num_bits)` (LSB-first within each `u32` word) into `dst.Buffer[target_bit .. target_bit + num_bits)`, preserving all bits outside that range in `dst.Buffer`.
  - When `target_bit % 8 == 0`: fast-paths via `RtlCopyMemory` for `num_bits / 8` full bytes plus a masked byte update for `num_bits % 8` trailing bits.
  - When `target_bit % 8 != 0`: copies backward (high-to-low `u32` chunks) so overlapping buffers with `dst >= src` behave safely when shifted upward.
  - When `num_bits == 0`: no-op.
- **Dependencies:** Zero globals, zero SEH, zero locks (`RtlCopyMemory` only on byte-aligned path).

### Verified Python Test Vectors (G4)

```text
# src/dst are little-endian u32 word arrays
(src=[0x12345678],           dst=[0xffffffff],                   target_bit=8,  num_bits=16) -> [0xff5678ff]
(src=[0x00000abc],           dst=[0x00000000],                   target_bit=5,  num_bits=12) -> [0x00015780]
(src=[0xdeadbeef, 0x0000ff], dst=[0x00000000, 0x00000000, 0x0],  target_bit=13, num_bits=40) -> [0xb7dde000, 0x001ffbd5, 0x00000000]
(src=[0xffffffff],           dst=[0x12345678],                   target_bit=7,  num_bits=0)  -> [0x12345678]
(src=[0b101],                dst=[0b11111000],                   target_bit=29, num_bits=3)  -> [0xa00000f8]
```

---

## 6. G5 — `FsRtlIsDbcsInExpression` (`0x983980`, Conditional)

*(Evidence: `official` for WDK `FsRtlIsDbcsInExpression` and DOS wildcard rules; `decompiler-derived` for exact pool-spillover threshold, character table verification at `0x13f00`, and early-exit optimization.)*

### `NT-BATCH59-0014` — `FsRtlIsDbcsInExpression` (`0x983980`, `1,783 B` chained `.pdata` / `1,803 B` map, export)

- **ABI:**
  ```rust
  // STRING = { Length: u16, MaximumLength: u16, _pad: u32, Buffer: *mut u8 }
  extern "win64" fn FsRtlIsDbcsInExpression(
      expression: *const AnsiString, // rcx (may contain DOS wildcards)
      name: *const AnsiString,       // rdx (case-sensitive!)
  ) -> u8 // BOOLEAN (0 or 1)
  ```
- **External dependencies (must be wired if rewritten):**
  - `NlsMbOemCodePageTag: u8` and `NlsOemLeadByteInfo: *const u16` (for DBCS lead-byte decoding of bytes `>= 0x80`).
  - `ExAllocatePool2(0x122, (expression.Length as usize) * 8 + 8, 0x64725346 /* 'dSrF' */)` and `ExFreePoolWithTag(ptr, 0)` **only when** active NFA state count reaches `14` (stack buffers hold up to 16 `u16` entries).
  - Wildcard set verified directly from table `0x13f00` bit `0x08` (all 5 ASCII chars): `'*'`, `'?'`, `'<'` (`DOS_STAR`), `'>'` (`DOS_QM`), `'"'` (`DOS_DOT`).
- **Behavior:**
  1. If `name.Length == 0` or `expression.Length == 0`: return `0` (`FALSE`). (Note: even `("*", "")` returns `FALSE`!)
  2. Fast path: if `expression.Length == 1 && expression.Buffer[0] == '*'`: return `1` (`TRUE`).
  3. Fast path: if `expression.Buffer[0] == '*'` and no remaining byte (after skipping DBCS 2-byte characters) is in `{ '*', '?', '<', '>', '"' }`: perform exact suffix length check (character-count aware in DBCS mode) + `memcmp`.
  4. General Thompson NFA simulation over `(expression, name)` with **exact case-sensitive** byte/DBCS-codepoint matching:
     - `'*'`: matches 0 or more characters.
     - `'?'`: matches any single character (1 SBCS byte or 1 DBCS 2-byte char).
     - `'<'` (`DOS_STAR`): matches 0 or more characters up to (and not past) the last `'.'` in `name` (matches through end if no `'.'` follows).
     - `'>'` (`DOS_QM`): matches 1 non-`'.'` character, or 0 characters if at `'.'` or end of `name`.
     - `'"'` (`DOS_DOT`): matches `'.'`, or 0 characters at end of `name`.
  5. Frees the pool buffer (if allocated) before returning `0` or `1`.

### Verified Python Test Vectors (G5, SBCS mode `NlsMbOemCodePageTag == 0`)

```text
(b"*",               b"abc.txt")          -> True
(b"*.txt",           b"foo.txt")          -> True
(b"*.txt",           b"foo.TXT")          -> False  (case-sensitive!)
(b"foo?.bar",        b"foox.bar")         -> True
(b"<.*",             b"a.b.c")            -> True
(b"<",               b"abc")              -> True
(b"a>b",             b"a.b")              -> False
(b"a>b",             b"axb")              -> True
(b'abc"',            b"abc")              -> True
(b'abc"',            b"abc.")             -> True
(b"",                b"a")                -> False
(b"a",               b"")                 -> False
(b"",                b"")                 -> False
(b"a*b*c*d*e*f*g*h", b"a1b2c3d4e5f6g7h")  -> True
```

---

## 7. Open Clean-Room / Verification Items

1. All behavioral rules above are `decompiler-derived` from `ntoskrnl.exe` `10.0.26100.9457` (SHA-256 `d90c69cf...de2f2`) and cross-checked with Python models. Differential black-box verification against live Windows (`RtlComputeCrc32`, `RtlIpv6StringToAddressW`, `RtlIpv6StringToAddressExW`, `RtlCompressChunks`/`RtlDecompressChunks`, `FsRtlIsDbcsInExpression`) is required before claiming 1:1 parity per `AGENTS.md` §10.
2. `RtlIpv6StringToAddressW` (`0x47bde0`) and `RtlIpv6StringToAddressExW` (`0x47bbb0`) leave `*addr` partially written on failure paths; verify whether any driver relies on untouched output buffers on error (`needs-clean-room-review` if so).
3. `FsRtlIsDbcsInExpression` (`0x983980`) should be differential-tested in DBCS mode (e.g., CP932 Shift-JIS) covering 2-byte lead-byte characters containing trail byte `0x2e` (`'.'`) or `0x2a` (`'*'`) before enabling in DBCS locales.
