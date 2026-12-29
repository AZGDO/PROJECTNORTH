# NT-BATCH66-0001 — Clean-Room Behavioral Specifications (MCB Lookup, SID Hash & String-SID Conversion, NTSTATUS→Win32 Table, Audit Parameter Builder, HPFS DBCS Validator, Bitmap Range Popcount, Mem/IO Resource Encode/Decode, Generic Table Insert, Unicode Compare/Prefix, Dynamic Hash Table, Variadic SID Init, Affinity Left-Bit Lookup)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH66-0001` (items `NT-BATCH66-0001`..`NT-BATCH66-0015`, plus 6 co-specced pure/tiny helpers: `0x5e6850`, `0x3983c0`, `0x3f1010`, `0x40ab70`, `0x90d6d4`, `0x962c18`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavior analysis via `x86_64-w64-mingw32-objdump`; `official` noted for WDK-documented prototypes and NTSTATUS contracts; `target-binary-fact` for PE/export/constant-table bytes; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch66`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 15 specced targets (plus all 6 co-specced helpers) have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `total_size = 0xfe60`, 413 parsed `sym=3` sites).
> - **All 15 main targets + all 6 co-specced helpers** have **zero SEH / unwind handlers** (`flags = 0` or `CHAININFO` `flags = 4` only — zero `UNW_FLAG_EHANDLER`, zero `UNW_FLAG_UHANDLER`, zero `/GS` cookies in the top-level functions). *(Internal helper `0x967bc4` called by `0x4c8640` uses a `/GS` stack cookie from `0xe0a740`.)*
> - **Zero targets acquire any lock.**
> - **Includes 2 `safe=0` rescues:** `0x39cf00` (`RtlInitializeSidEx`, manifest reason `stack_args>8`, variadic `va_list`) and `0x452d10` (`KeFindFirstSetLeftAffinityEx`, manifest reason `mid_target`, pure 54-byte leaf).
> - **Notable Win11 26H2 quirk flagged:** `0x4c8640` (`SeConvertStringSidToSid`) contains an apparent inverted sign test on the return status of its numeric `"S-..."` parser helper `0x967bc4` (`QUIRK-SE-0001`; needs black-box verification).

---

## 1. Summary Matrix

### 1.1 Main 15-Function Roster (**4,923 B `.pdata` / 4,815 B manifest native** — 13 `safe=1` + **2 `safe=0` rescues**, 0 SEH, 0 locks)

| Spec ID | RVA | Export Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast618`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH66-0001` | `0x410120` | `FsRtlLookupBaseMcbEntry` | `.text` / 1 ch | 320 B | 319 B | **7 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH66-0002` | `0x3ef070` | `RtlSidHashLookup` | `.text` / 1 ch | 309 B | 308 B | 2 | `1` (`ok`) | `{0}` | `0x6c3910*` (`memcmp`); table `0x11b40` |
| `NT-BATCH66-0003` | `0x4c8640` | `SeConvertStringSidToSid` | `.text` / 1 ch | 347 B | 346 B | 2 | `1` (`ok`) | `{0}` | `0x84f2c0*` (`RtlCopySid`), `0x90d6d4`, `0x962c18`, `0x965f10`, `0x967bc4` |
| `NT-BATCH66-0004` | `0x448fb0` | `RtlNtStatusToDosErrorNoTeb` | `.text` / 5 ch | 301 B | 300 B | 1 | `1` (`ok`) | `{0, 4}` | **None (0 calls)**; tables `0x31560`, `0x32030` |
| `NT-BATCH66-0005` | `0x44de70` | `SeSetAuditParameter` | `.text` / 4 ch | **541 B** | 449 B | 4 | `1` (`ok`) | `{0, 4}` | **None (0 calls, 0 globals)** *(inline switch table `0x44dff8..0x44e047`)* |
| `NT-BATCH66-0006` | `0x715d30` | `FsRtlIsHpfsDbcsLegal` | `PAGE` / 1 ch | **472 B** | 471 B | 4 | `1` (`ok`) | `{0}` | `0x715c50` (`FsRtlDissectDbcs`, batch65); globals `0x13f00`, `0xfd8000`, `0xfd8090` |
| `NT-BATCH66-0007` | `0x5e4f00` | `RtlNumberOfSetBitsInRangeEx` | `.text` / 1 ch | **432 B** | 431 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls)**; tables `0x12d80`, `0x2c7c0`, `0x34170` |
| `NT-BATCH66-0008` | `0x4d6b60` | `RtlIoEncodeMemIoResource` | `.text` / 1 ch | **394 B** | 393 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH66-0009` | `0x398240` | `RtlInsertElementGenericTable` | `.text` / 1 ch | 363 B | 362 B | 4 | `1` (`ok`) | `{0}` | `0x398640*` (`RtlSplay`), `0x6c3640*` (`RtlCopyMemory`), `0xb800f0*` (`ExAllocatePool2`), `0x6b77f0` (CFG icall) |
| `NT-BATCH66-0010` | `0x91eb50` | `RtlCompareUnicodeString` | `PAGE` / 1 ch | 346 B | 345 B | 3 | `1` (`ok`) | `{0}` | `0x2c0d70` (`PsGetCurrentSiloGlobals`, batch63), `0x6b7390*` (`RtlCompareMemory`) |
| `NT-BATCH66-0011` | `0x95d240` | `RtlCompareUnicodeStrings` | `PAGE` / 1 ch | 336 B | 335 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | `0x2c0d70`, `0x6b7390*` |
| `NT-BATCH66-0012` | `0x43c250` | `RtlInsertEntryHashTable` | `.text` / 1 ch | 315 B | 314 B | 4 | `1` (`ok`) | `{0}` | `0x40ab70` (`RtlpLookupEntryHashTable`, co-specced) |
| `NT-BATCH66-0013` | `0x8f4c80` | `RtlPrefixUnicodeString` | `PAGE` / 1 ch | 310 B | 308 B | 3 | `1` (`ok`) | `{0}` | `0x2c0d70`, `0x6c3910*` (`memcmp`) |
| `NT-BATCH66-0014` | `0x39cf00` | `RtlInitializeSidEx` | `.text` / 1 ch | 83 B | 82 B | **3+var (`GT4`)** | **`0` (`stack_args>8`)** | `{0}` | `0x9fe1a0*` (`RtlInitializeSid`) |
| `NT-BATCH66-0015` | `0x452d10` | `KeFindFirstSetLeftAffinityEx` | `.text` / 1 ch | 54 B | 52 B | 1 | **`0` (`mid_target`)** | `{0}` | **None (0 calls)**; global ptr `0xf22ad8` |

### 1.2 Co-Specced Pure / Tiny Helpers (**994 B `.pdata` / 987 B manifest native**, all `safe=1`, 0 SEH)

| RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | Role |
|---|---|---|---:|---:|---:|---|
| `0x5e6850` | `RtlIoDecodeMemIoResource` | `.text` / 1 ch | 153 B | 152 B | 4 | Inverse of `0x4d6b60` (`0` calls, `0` globals) |
| `0x3983c0` | `RtlInsertElementGenericTableFull` | `.text` / 1 ch | 287 B | 286 B | **6 (`GT4`)** | Pre-searched companion to `0x398240` |
| `0x3f1010` | `RtlEnumerateEntryHashTable` | `.text` / 1 ch | 276 B | 274 B | 2 | Forward enumerator for dynamic hash table (`0` calls, `0` globals) |
| `0x40ab70` | `sub_14040ab70` (`RtlpLookupEntryHashTable`) | `.text` / 1 ch | 188 B | 187 B | 3 | Internal hash-bucket lookup helper called by `0x43c250` (`0` calls, `0` globals) |
| `0x90d6d4` | `sub_14090d6d4` (`SepLocalFree`) | `PAGE` / 1 ch | 22 B | 21 B | 1 | Null-safe `ExFreePoolWithTag(p, 0)` wrapper used by `0x4c8640` |
| `0x962c18` | `sub_140962c18` (`SepLocalAlloc`) | `PAGE` / 1 ch | 68 B | 67 B | 1 | Zero-filled `ExAllocatePoolWithTag(PagedPool=1, sz, 'SeSd')` wrapper used by `0x4c8640` |

*Combined batch66 footprint (15 main + 6 co-specced helpers): **5,917 B `.pdata` / 5,802 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch
- `0x410120` (`FsRtlLookupBaseMcbEntry`): **7 args** (3 stack args).
- `0x4d6b60` (`RtlIoEncodeMemIoResource`): **6 args** (2 stack args).
- `0x95d240` (`RtlCompareUnicodeStrings`): **5 args** (1 stack arg: `CaseInSensitive`).
- `0x39cf00` (`RtlInitializeSidEx`): **3 fixed + variadic `u32` subauthority args** (4th+ args passed via Windows x64 `va_list` starting at the `r9` home slot `[entry_rsp+0x20]`, stride 8 bytes).
- `0x3983c0` (`RtlInsertElementGenericTableFull`, co-specced): **6 args** (2 stack args: `NodeOrParent`, `SearchResult`).

---

## 2. Shared Callees & Global RVAs

### 2.1 External / Internal Callees

| RVA | In `pn_fast618` | Signature / Role | Used By |
|---|---|---|---|
| `0x6c3910` | **Yes** (`memcmp`) | `memcmp(a, b, len) -> i32` | `0002`, `0013` |
| `0x84f2c0` | **Yes** (`RtlCopySid`) | `RtlCopySid(dst_len: u32, dst: *mut SID, src: *const SID) -> i32` | `0003` |
| `0x398640` | **Yes** (`RtlSplay`) | `RtlSplay(node: *mut RTL_SPLAY_LINKS) -> *mut RTL_SPLAY_LINKS` | `0009`, `0x3983c0` |
| `0x6c3640` | **Yes** (`RtlCopyMemory`) | `RtlCopyMemory(dst, src, len)` | `0009`, `0x3983c0` |
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags_or_table, bytes, ...)` | `0009`, `0x3983c0` *(see §5.1 devirt note)* |
| `0x6b7390` | **Yes** (`RtlCompareMemory`) | `RtlCompareMemory(src1, src2, len_bytes) -> usize` (returns matching byte prefix length) | `0010`, `0011` |
| `0x9fe1a0` | **Yes** (`RtlInitializeSid`) | `RtlInitializeSid(sid, identifier_authority, sub_authority_count) -> i32` | `0014` |
| `0x2c0d70` | No *(batch63)* | `PsGetCurrentSiloGlobals() -> *const SiloGlobals` (`+0x4b0`: upcase trie ptr) | `0010`, `0011`, `0013` |
| `0x715c50` | No *(batch65)* | `FsRtlDissectDbcs(path, first, remaining)` | `0006` |
| `0x6b77f0` | No *(CFG)* | `_guard_dispatch_icall` (indirect call via `rax`) | `0009`, `0x3983c0` |
| `0xb80870` | No | `ExFreePoolWithTag(ptr, tag)` | `0x90d6d4` |
| `0xb80010` | No | `ExAllocatePoolWithTag(pool_type, bytes, tag)` | `0x962c18` |
| `0x6c3a40` | No | `memset(dst, val, len)` | `0x962c18` |
| `0x965f10` | No *(multi-chunk)* | SDDL 2-char alias table lookup (reads alias table around `0xe0ce40`; calls `0x40da70`, `0x456eb0`, `0x45d5f0`, `0x4696b0`, `0x4ffc90`, `0x6c3640`, `0x962c18`) | `0003` |
| `0x967bc4` | No *(1,306 B, `/GS`)* | Numeric `"S-<rev>-<auth>-<sub...>"` parser (NTSTATUS: `0`, `0xC000000D`, `0xC0000017`, `0xC0000078`, `0xC0000095`) | `0003` |

### 2.2 Global Data RVAs

| RVA | Type / Size | Meaning | Used By |
|---|---|---|---|
| `0x11b40` | `[u8; 256]` | CTZ lookup table: `t[0] = 9`, `t[i] = ctz(i)` for `i in 1..=255` *(Python-verified)* | `0002` |
| `0x12d80` | `[u8; 8]` | Start-of-byte bitmask: `(0xFFu8 << i)` for `i in 0..8` (`FF,FE,FC,F8,F0,E0,C0,80`) | `0007` |
| `0x13f00` | `[u8; 128]` | `FsRtlLegalAnsiCharacterArray` (bit `0x02` = HPFS legal, bit `0x08` = wildcard) | `0006` |
| `0x2c7c0` | `[u8; 9]` | End-of-byte bitmask: `(1u16 << i) - 1` for `i in 0..9` (`00,01,03,07,0F,1F,3F,7F,FF`) | `0007` |
| `0x31560` | `[Range; 344]` | `RtlNtStatusToDosErrorNoTeb` sorted range table (`0x158` × 8 B: `base: u32, count: u8, width: u8, word_offset: u16`) | `0004` |
| `0x32030` | `[u16; 4253]` | `RtlNtStatusToDosErrorNoTeb` value word array (8,506 B; `width == 1` → 1 `u16`, `width == 2` → LE `(lo, hi)` `u32`) | `0004` |
| `0x34170` | `[u8; 256]` | Inverted-byte popcount table: `t[b] = popcount((!b) as u8)` *(Python-verified)* | `0007` |
| `0xf22ad8` | `*const u32` ptr | Pointer to `KiProcessorNumberToIndexMappingTable` (`u32` array indexed by `group * 64 + bit`) | `0015` |
| `0xfd8000` | `u8` | `NlsMbOemCodePageTag` (`0` = SBCS, non-zero = DBCS) | `0006` |
| `0xfd8090` | `*const u16` | `NlsOemLeadByteInfo` (256-entry lead-byte indicator table) | `0006` |
| `0xe0a740` | `u64` | `__security_cookie` (used only by internal helper `0x967bc4`) | `0x967bc4` |

---

## 3. Group 1 — MCB, SID & NTSTATUS Conversion

### 3.1 `NT-BATCH66-0001` — `0x410120` (`FsRtlLookupBaseMcbEntry`)
- **Prototype (`official`, 7 args — `GT4`):**
  `FsRtlLookupBaseMcbEntry(mcb: *const BASE_MCB, vbn: i64, lbn: *mut i64, sector_count_from_lbn: *mut i64, starting_lbn: *mut i64, sector_count_from_starting_lbn: *mut i64, index: *mut u32) -> bool`
- **Relevant `BASE_MCB` layout:**
  - `+0x04`: `pair_count: u32`
  - `+0x10`: `mapping: *const McbPair` where each pair is 8 bytes: `(next_vbn: u32, lbn: u32)`.
  - Run `i` covers VBN range `[prev_next_vbn, next_vbn - 1]`, where `prev_next_vbn = 0` for `i == 0` and `mapping[i - 1].next_vbn` for `i > 0`. `lbn == 0xFFFFFFFF` denotes a hole (`UNASSIGNED_LBN`).
- **Behavior:**
  1. Treat `vbn` as **low 32 bits only** (`v = vbn as u32` — upper 32 bits are ignored; `QUIRK-MCB-0001`).
  2. Binary search `lo = 0i32`, `hi = (pair_count as i32) - 1`. While `lo <= hi`:
     - `mid = (lo + hi) / 2` (signed truncation toward zero).
     - `start_vbn = if mid == 0 { 0 } else { mapping[mid - 1].next_vbn }`.
     - If `v < start_vbn` (unsigned `u32`): `hi = mid - 1`.
     - Else if `v <= mapping[mid].next_vbn.wrapping_sub(1)` (unsigned `u32`): **match at `mid`**.
     - Else: `lo = mid + 1`.
  3. On no match: return `false` (`0`) without touching any out-parameter.
  4. On match at `mid` (let `raw_lbn = mapping[mid].lbn`, `start_vbn = if mid == 0 { 0 } else { mapping[mid - 1].next_vbn }`, `end_vbn = mapping[mid].next_vbn`):
     - If `lbn` non-NULL: write `u64::MAX` if `raw_lbn == 0xFFFFFFFF`, else `v.wrapping_add(raw_lbn.wrapping_sub(start_vbn)) as u64`.
     - If `sector_count_from_lbn` non-NULL: write `end_vbn.wrapping_sub(v) as u64`.
     - If `starting_lbn` non-NULL: write `u64::MAX` if `raw_lbn == 0xFFFFFFFF`, else `raw_lbn as u64`.
     - If `sector_count_from_starting_lbn` non-NULL: write `end_vbn.wrapping_sub(start_vbn) as u64`.
     - If `index` non-NULL: write `mid as u32`.
     - Return `true` (`1`).
- **Python-verified vectors** for `pairs = [(10, 100), (15, 0xFFFFFFFF), (25, 200)]`:
  - `vbn = 0` → `true`, `lbn=100`, `sc=10`, `slbn=100`, `sc_start=10`, `idx=0`
  - `vbn = 9` → `true`, `lbn=109`, `sc=1`, `slbn=100`, `sc_start=10`, `idx=0`
  - `vbn = 10` → `true`, `lbn=0xFFFFFFFFFFFFFFFF`, `sc=5`, `slbn=0xFFFFFFFFFFFFFFFF`, `sc_start=5`, `idx=1`
  - `vbn = 14` → `true`, `lbn=0xFFFFFFFFFFFFFFFF`, `sc=1`, `slbn=0xFFFFFFFFFFFFFFFF`, `sc_start=5`, `idx=1`
  - `vbn = 15` → `true`, `lbn=200`, `sc=10`, `slbn=200`, `sc_start=10`, `idx=2`
  - `vbn = 24` → `true`, `lbn=209`, `sc=1`, `slbn=200`, `sc_start=10`, `idx=2`
  - `vbn = 25` → `false`
  - `pairs = []`, `vbn = 0` → `false`

### 3.2 `NT-BATCH66-0002` — `0x3ef070` (`RtlSidHashLookup`)
- **Prototype (`official`, 2 args):**
  `RtlSidHashLookup(hash_table: *const SID_AND_ATTRIBUTES_HASH, sid: *const SID) -> *mut SID_AND_ATTRIBUTES`
- **Relevant layout:**
  - `SID_AND_ATTRIBUTES_HASH`: `+0x00 SidCount: u32`, `+0x08 SidAttr: *mut SID_AND_ATTRIBUTES` (16 B per entry; `+0x00 Sid: *const SID`), `+0x10 Hash: [u64; 32]` (first 16 `u64`s at `+0x10` indexed by low nibble `0..15`, next 16 `u64`s at `+0x90` indexed by high nibble `0..15`).
- **Behavior:**
  1. If `hash_table == NULL || sid == NULL`: return `NULL`.
  2. Read `sub_count = sid[1]` (`u8`), `header_word = u16::from_le_bytes([sid[0], sid[1]])`, `sid_len = (sub_count as u32) * 4 + 8`.
  3. Compute `hash_byte = sid[4 + (sub_count as usize) * 4]` (for `sub_count == 0`, this is byte 4 of `IdentifierAuthority`; for `sub_count >= 1`, this is the low byte of the last `SubAuthority` `u32`).
  4. `lo = hash_byte & 0x0F`, `hi = hash_byte >> 4`.
  5. `mask = hash_table.Hash[lo] & hash_table.Hash[16 + hi]`.
  6. Iterate over set bits of `mask` byte-by-byte from LSB (`bit_base = 0, 8, ..., 56`), using CTZ table `0x11b40` to extract each bit index `idx = bit_base + ctz[b]` and clearing that bit (`b &= !(1 << ctz[b])`):
     - `entry = &hash_table.SidAttr[idx]`.
     - If `u16_le(entry.Sid[0..2]) == header_word && memcmp(sid, entry.Sid, sid_len) == 0`: return `entry`.
  7. If no match in the 64-entry hash bitmap and `hash_table.SidCount > 0x40`: linearly scan `idx in 0x40..hash_table.SidCount`, checking the same `header_word` + `memcmp` predicate; return first match.
  8. Otherwise return `NULL`.
- **Python-verified hash bytes:**
  - `S-1-5-18` (`len = 12`): `hash_byte = 0x12` (`lo = 2`, `hi = 1`).
  - `S-1-5-32-544` (`len = 16`): `hash_byte = 0x20` (`lo = 0`, `hi = 2`).
  - `S-1-0` (`len = 8`): `hash_byte = 0x00` (`lo = 0`, `hi = 0`).

### 3.3 `NT-BATCH66-0003` — `0x4c8640` (`SeConvertStringSidToSid`)
- **Prototype (2 args):**
  `SeConvertStringSidToSid(string_sid: *const u16, out_sid: *mut *mut SID) -> i32`
- **Co-specced tiny wrappers:**
  - `0x90d6d4` (`SepLocalFree`): `if ptr != NULL { ExFreePoolWithTag(ptr, 0); }`
  - `0x962c18` (`SepLocalAlloc`): `let p = ExAllocatePoolWithTag(1 /* PagedPool */, size, 0x64536553 /* 'SeSd' */); if p != NULL { memset(p, 0, size); } p`
- **Behavior & validation order:**
  1. If `string_sid == NULL || out_sid == NULL`: return `0xC000000D` (`STATUS_INVALID_PARAMETER`).
  2. Call `status = 0x967bc4(string_sid, out_sid, &end_ptr)` (parses `"S-<rev>-<auth>-<sub...>"`, case-insensitive `'S'`/`'s'`).
  3. **`QUIRK-SE-0001` (exact observed branch — inverted sign check in Win11 26H2):**
     - If `status < 0`:
       - Compute `len = wcslen(string_sid)` and `consumed = (end_ptr - string_sid) as usize` (in `u16` code units).
       - If `consumed == len`: return `0x00000000` (`STATUS_SUCCESS`).
       - Else: call `0x90d6d4(*out_sid)`, set `*out_sid = NULL`, return `0xC0000078` (`STATUS_INVALID_SID`).
     - If `status >= 0`:
       - Call `entry = 0x965f10(string_sid, NULL, 0, /* r9 uninitialized/ignored */, 0, &alias_sid)` (SDDL alias table lookup; `alias_sid` out-pointer is the 6th arg at `[rsp+0x30]`).
       - If `entry != NULL && entry.Sid != NULL`:
         - If `wcslen(string_sid) != entry.StringLen`: free `alias_sid` via `0x90d6d4` if non-NULL, return `0xC0000078` (`STATUS_INVALID_SID`).
         - Else allocate `sz = 8 + 4 * entry.Sid.SubAuthorityCount` via `0x962c18`; if `NULL`, free `alias_sid` if non-NULL, return `0xC0000017` (`STATUS_NO_MEMORY`).
         - Copy via `RtlCopySid(sz, *out_sid, entry.Sid)`. If copy fails (`< 0`), free `*out_sid` via `0x90d6d4` and set `*out_sid = NULL`. Free `alias_sid` if non-NULL. Return copy status.
       - Else if `alias_sid != NULL && wcslen(string_sid) == 2`:
         - `*out_sid = alias_sid`; return `0x00000000` (`STATUS_SUCCESS`).
       - Else:
         - Free `alias_sid` via `0x90d6d4` if non-NULL; return `status`.
- **Clean-room note:** `QUIRK-SE-0001` reflects the exact machine-code branch (`jns` to alias path) observed in `10.0.26100.9457`; verify externally visible behavior on Windows 11 26H2 with a black-box test before deciding whether it is an unreached/buggy path or intentional.

### 3.4 `NT-BATCH66-0004` — `0x448fb0` (`RtlNtStatusToDosErrorNoTeb`)
- **Prototype (`official`, 1 arg):**
  `RtlNtStatusToDosErrorNoTeb(status: i32) -> u32`
- **Behavior & exact lookup order:**
  1. If `status == 0`: return `0`.
  2. If `status == 0x00000103` (`STATUS_PENDING`): return `0x3E5` (`997`, `ERROR_IO_PENDING`).
  3. If `(status as u32) & 0x2000_0000 != 0` (customer bit set): return `status as u32` unchanged.
  4. If `(status & 0x00FF_0000) == 0x0007_0000` (`FACILITY_WIN32`) AND `(((status as u32) >> 24) & 0xBF) == 0x80` (top byte is `0x80` or `0xC0`): return `(status as u32) & 0xFFFF`.
  5. Compute `key = if (status as u32) & 0xF000_0000 == 0xD000_0000 { (status as u32) & 0xCFFF_FFFF } else { status as u32 }`.
  6. Binary search the 344 (`0x158`) sorted, disjoint 8-byte entries at RVA `0x31560` (`base: u32, count: u8, width: u8, word_offset: u16`):
     - `lo = 0`, `hi = 0x157`.
     - `mid = (lo + hi) >> 1`.
     - If `key < base`: if `mid == 0` break, else `hi = mid - 1`.
     - Else if `(key.wrapping_sub(base)) < (count as u32)`:
       - `diff = key - base`.
       - If `width == 1`: return `values_u16[word_offset + diff] as u32` from RVA `0x32030`.
       - Else (`width == 2`): `idx = word_offset + diff * 2`; return `(values_u16[idx] as u32) | ((values_u16[idx + 1] as u32) << 16)`.
     - Else: `lo = mid + 1`.
  7. Fallback if not found: if `(key & 0xFFFF_0000) == 0xC001_0000`, return `key & 0xFFFF`; else return `0x13D` (`317`, `ERROR_MR_MID_NOT_FOUND`).
- **Python-verified table facts:** 344 entries (`sorted_disjoint = True`, `widths = {1, 2}`, 163 width-2 ranges, 4,253 `u16` words = 8,506 B at `0x32030`).
- **Python-verified vectors:**
  - `0x00000000` → `0`
  - `0x00000103` (`STATUS_PENDING`) → `997` (`0x3E5`)
  - `0x20000042` (customer bit) → `0x20000042`
  - `0x80070005` / `0xC0070002` (`FACILITY_WIN32`) → `5` / `2`
  - `0xC0000001` → `31` (`0x1F`)
  - `0xC0000005` → `998` (`0x3E6`)
  - `0xC000000D` (`STATUS_INVALID_PARAMETER`) → `87` (`0x57`)
  - `0xC0000017` (`STATUS_NO_MEMORY`) → `8`
  - `0xC0000022` (`STATUS_ACCESS_DENIED`) → `5`
  - `0xC0000034` (`STATUS_OBJECT_NAME_NOT_FOUND`) → `2`
  - `0xC0000078` (`STATUS_INVALID_SID`) → `1337` (`0x539`)
  - `0xC0000106` (`STATUS_NAME_TOO_LONG`) → `206` (`0xCE`)
  - `0xD0000022` (severity `D` masked to `C`) → `5`
  - `0xC0010042` (`0xC001xxxx` fallback) → `66` (`0x42`)
  - `0xC0FFFFFF` (unmapped) → `317` (`0x13D`)
  - `0x001C0001` (width-2 example) → `2031617` (`0x1F0001`)

---

## 4. Group 2 — Audit Parameter Builder, HPFS DBCS Validator, Bitmap Popcount & Mem/IO Resources

### 4.1 `NT-BATCH66-0005` — `0x44de70` (`SeSetAuditParameter`)
- **Prototype (4 args):**
  `SeSetAuditParameter(audit_parameters: *mut SE_ADT_PARAMETER_ARRAY, param_type: u32, index: u32, data: *const c_void) -> i32`
- **Entry layout:** Entry `i` starts at `audit_parameters + 0x18 + (index as usize) * 0x20` (32-byte stride; **not bounds-checked** against `ParameterCount` — `QUIRK-SE-0002`):
  - `+0x00` (`base+0x18`): `Type: u32`
  - `+0x04` (`base+0x1C`): `Length: u32`
  - `+0x08` (`base+0x20`): `Data0: u64` (inline value)
  - `+0x18` (`base+0x30`): `Address: *const c_void`
- **Exact validation order & switch behavior (decoded from jump/index tables at `0x44dff8`/`0x44e024`):**
  1. If `audit_parameters == NULL`: return `0xC000000D` (`STATUS_INVALID_PARAMETER`).
  2. Pre-checks before range check:
     - `param_type == 0x1A` (26): `entry.Data0 = *(u64*)data`, `Length = 8`, `entry.Type = param_type`, return `0`.
     - `param_type == 0x15` (21): `entry.Data0 = *(u32*)data as u64`, `Length = 4`, `entry.Type = param_type`, return `0`.
     - `param_type == 0x22` (34): `entry.Address = data`, `Length = (*(u16*)data as u32) + 0x10`, `entry.Type = param_type`, return `0`.
  3. If `param_type > 0x23` (35): return `0xC000000D` without modifying `entry`.
  4. Dispatch on `param_type` (`0..=35`):

| `param_type` values | Action | `Length` | Return |
|---|---|---|---|
| `0, 6` | Write `entry.Type` and `Length` only (`data` not read) | `0` | `0` |
| `1, 2` *(and `34` above)* | `entry.Address = data` | `*(u16*)data + 0x10` | `0` |
| `3, 10, 27` *(and `21` above)* | `entry.Data0 = *(u32*)data as u64` | `4` | `0` |
| `4` | `entry.Address = data` | `(*(u8*)(data+1) as u32) * 4 + 8` | `0` |
| `5, 12, 14, 15, 18, 22, 35` *(and `26` above)* | `entry.Data0 = *(u64*)data` | `8` | `0` |
| `7, 9, 16, 17, 19, 20` | Do not modify `entry` | — | `0xC0000002` (`STATUS_NOT_IMPLEMENTED`) |
| `8` | `entry.Address = data` | If `data == NULL`: `0`; else `c = *(u32*)data`; `if c == 0 { 8 } else { c * 12 + 8 }` | `0` |
| `11` | `entry.Address = data` | `8` | `0` |
| `13` | `entry.Address = data` | `0x10` | `0` |
| `23, 28` | `entry.Address = data`; `k = *(u16*)data` | `0x1C` if `k == 0x17`; `0x0E` if `k == 0x21`; else `0x10` | `0` |
| `24, 25, 29, 30, 31, 32, 33` *(or `> 35`)* | Do not modify `entry` | — | `0xC000000D` (`STATUS_INVALID_PARAMETER`) |

*(Note: `21`, `26`, `34` appear in the jump table's `0xC000000D` slot as dead entries because step 2 handles them first.)*

### 4.2 `NT-BATCH66-0006` — `0x715d30` (`FsRtlIsHpfsDbcsLegal`)
- **Prototype (`official`, 4 args):**
  `FsRtlIsHpfsDbcsLegal(name: ANSI_STRING, wild_cards_permitted: bool, path_name_permitted: bool, leading_backslash_permitted: bool) -> bool`
  *(Note: on Windows x64 ABI, 16-byte `ANSI_STRING` is passed by pointer in `rcx`!)*
- **Behavior & quirks:**
  1. If `name.Length == 0`: return `false`.
  2. If `wild_cards_permitted`:
     - If `name.Length == 1` and `buf[0] in {b'.', b'"'}`: return `true`.
     - If `name.Length == 2` and `buf[0..2] in {b"..", b"\"\""}`: return `true`.
  3. If `buf[0] == b'\\'`:
     - If `!leading_backslash_permitted`: return `false`.
     - If `name.Length <= 1`: return `true`.
     - **Mutate caller's `ANSI_STRING` in place (`QUIRK-FSRTL-0001`):** `name.Buffer += 1`, `name.Length -= 1`, `name.MaximumLength = name.MaximumLength.wrapping_sub(1)`.
  4. If `path_name_permitted`:
     - Loop: if `remaining.Length == 0` return `true`; if `remaining.Buffer[0] == b'\\'` return `false`.
     - Call `FsRtlDissectDbcs(remaining, &first, &remaining)` (`0x715c50`).
     - Recurse `FsRtlIsHpfsDbcsLegal(first, wild_cards_permitted, false, false)`; if `false` return `false`.
  5. Single-component check (`path_name_permitted == false`):
     - If `name.Length > 0xFF` (255): return `false`.
     - `flag_mask = if wild_cards_permitted { 0x0A } else { 0x02 }`.
     - Loop `i = 0; while i < name.Length`:
       - `c = buf[i]` (also recorded in `last_first_byte`).
       - If `c >= 0x80 && NlsMbOemCodePageTag != 0 && NlsOemLeadByteInfo[c] != 0`:
         - If `i == name.Length - 1` (dangling DBCS lead byte): return `false`.
         - `i += 2` (skip trail byte without updating `last_first_byte`).
       - Else if `c < 0x80 && (FsRtlLegalAnsiCharacterArray[c] & flag_mask) == 0`: return `false`.
       - Else: `i += 1`.
     - Trailing-byte check (`QUIRK-FSRTL-0002`): returns `last_first_byte != b' ' && last_first_byte != b'.' && last_first_byte != b'"'` *(so a valid 2-byte DBCS char at the end checks its lead byte `>= 0x80`, which always passes)*.
- **Python-verified `FsRtlLegalAnsiCharacterArray` (`0x13f00`) HPFS bits:**
  - Wildcard-only (`bit 3` set, `bit 1` clear): `'"'`, `'*'`, `'<'`, `'>'`, `'?'` (`0x22, 0x2A, 0x3C, 0x3E, 0x3F`).
  - Illegal non-control (`>= 0x20`, neither bit set): `'/'` (`0x2F`), `':'` (`0x3A`), `'\\'` (`0x5C`), `'|'` (`0x7C`).

### 4.3 `NT-BATCH66-0007` — `0x5e4f00` (`RtlNumberOfSetBitsInRangeEx`)
- **Prototype (3 args):**
  `RtlNumberOfSetBitsInRangeEx(bitmap: *const RTL_BITMAP_EX, starting_index: u64, length: u64) -> u64`
  *(Layout: `+0x00 SizeOfBitMap: u64`, `+0x08 Buffer: *const u64`.)*
- **Behavior & quirk:**
  1. **Validation (`QUIRK-RTL-0001` — `length == 0` returns `u64::MAX`, NOT `0`):**
     If `starting_index >= bitmap.SizeOfBitMap || bitmap.SizeOfBitMap - starting_index < length || length == 0`: return `u64::MAX` (`0xFFFFFFFFFFFFFFFF`).
  2. `end_index = starting_index + length - 1`.
  3. `start_byte = starting_index >> 3`, `end_byte = end_index >> 3`, `start_bit = starting_index & 7`, `end_bit = end_index & 7`.
  4. Single byte (`start_byte == end_byte`): return `popcount(bytes[start_byte] & start_mask[start_bit] & end_mask[end_bit + 1])`.
  5. 64-bit aligned fast path (`(starting_index | length) & 63 == 0`): sum `popcount_u64` across `length >> 6` consecutive `u64`s starting at `bytes + start_byte`.
  6. General multi-byte path:
     - First partial byte if `start_bit != 0`: add `popcount(bytes[start_byte] & start_mask[start_bit])`, advance byte cursor.
     - Advance byte cursor up to 8-byte alignment while `< end_byte` (summing full-byte popcounts).
     - Sum `popcount_u64` in 8-byte chunks while `cur + 8 <= end_byte`.
     - Sum remaining full bytes while `cur < end_byte`.
     - Add final partial byte: `popcount(bytes[end_byte] & end_mask[end_bit + 1])`.
  *(Implementation note: `ntoskrnl` uses `popcnt_inv[!(b & mask) & 0xFF]` via table `0x34170` for bytes and `popcnt` for `u64`s; both count **set** bits identically.)*
- **Python-verified vectors** for 16-byte bitmap `[0xB2, 0xF0, 0xAA, 0x55, 0xFF, 0x00, 0x01, 0x80, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0]` (`SizeOfBitMap = 128`):
  - `(0, 0)` → `0xFFFFFFFFFFFFFFFF`
  - `(128, 1)` → `0xFFFFFFFFFFFFFFFF`
  - `(120, 9)` → `0xFFFFFFFFFFFFFFFF`
  - `(0, 128)` → `58`
  - `(0, 64)` → `26`
  - `(1, 5)` → `3`
  - `(3, 13)` → `7`
  - `(5, 70)` → `27`
  - `(8, 8)` → `4`
  - `(63, 2)` → `1`

### 4.4 `NT-BATCH66-0008` — `0x4d6b60` (`RtlIoEncodeMemIoResource`) & Co-Specced `0x5e6850` (`RtlIoDecodeMemIoResource`)
- **Prototypes (`official`):**
  - `RtlIoEncodeMemIoResource(desc: *mut IO_RESOURCE_DESCRIPTOR, typ: u8, length: u64, alignment: u64, min_addr: u64, max_addr: u64) -> i32` (**6 args — `GT4`**)
  - `RtlIoDecodeMemIoResource(desc: *const IO_RESOURCE_DESCRIPTOR, alignment: *mut u64, min_addr: *mut u64, max_addr: *mut u64) -> u64` (4 args)
- **Layout:** `desc+0x01 Type: u8`, `+0x04 Flags: u16`, `+0x08 Length: u32`, `+0x0C Alignment: u32`, `+0x10 MinimumAddress: u64`, `+0x18 MaximumAddress: u64`.
- **Encode behavior (`0x4d6b60`):**
  1. Valid `typ` values: `1` (`CmResourceTypePort`), `3` (`CmResourceTypeMemory`), `7` (`CmResourceTypeMemoryLarge`). Otherwise return `0xC000000D` (`STATUS_INVALID_PARAMETER`).
  2. If `typ == 1 && (length > 0xFFFFFFFF || alignment > 0xFFFFFFFF)`: return `0xC000000D`.
  3. Write `desc.MinimumAddress = min_addr`, `desc.MaximumAddress = max_addr`.
  4. If `typ == 1`: write `desc.Type = 1`, `desc.Length = length as u32`, `desc.Alignment = alignment as u32`, return `0`.
  5. Clear large-memory scale bits: `desc.Flags &= 0xF1FF` (bits 9, 10, 11).
  6. If `length <= 0xFFFFFFFF && alignment <= 0xFFFFFFFF`: write `desc.Type = 3`, `desc.Length = length as u32`, `desc.Alignment = alignment as u32`, return `0`.
  7. Try tiers in order `(shift, max_val, flag_bit)`:
     - 40-bit: `(8, 0x0000_00FF_FFFF_FF00, 0x0200)`
     - 48-bit: `(16, 0x0000_FFFF_FFFF_0000, 0x0400)`
     - 64-bit: `(32, 0xFFFF_FFFF_0000_0000, 0x0800)`
     First tier with `length <= max_val`:
     - If `((length >> shift) << shift) != length || alignment > max_val`: return `0xC0000001` (`STATUS_UNSUCCESSFUL`).
     - Double `alignment` (`a = a.wrapping_mul(2)`) until `((a >> shift) << shift) == a`; if doubling overflows (`new_a < old_a`), return `0xC0000001`.
     - Write `desc.Type = 7`, `desc.Flags |= flag_bit`, `desc.Length = (length >> shift) as u32`, `desc.Alignment = (a >> shift) as u32`, return `0`.
  8. If `length > 0xFFFF_FFFF_0000_0000`: return `0xC0000001`.
- **Decode behavior (`0x5e6850`):**
  - If `desc.Type in {1, 3}`: `(len, align) = (desc.Length as u64, desc.Alignment as u64)`.
  - Else if `Flags & 0x0200`: shift both left by `8`.
  - Else if `Flags & 0x0400`: shift both left by `16`.
  - Else if `Flags & 0x0800`: shift both left by `32`.
  - Else: `(len, align) = (0, 0)`.
  - Write optional `*alignment`, `*min_addr`, `*max_addr`; return `len`.
- **Python-verified round-trip vectors:**
  - `(1, 0x100, 0x10, 0x3F8, 0x4F8, flags=0)` → `0`, `(1, 0x0, 0x100, 0x10)` → decode `(0x100, 0x10)`
  - `(1, 0x1_0000_0000, 0x10, ...)` → `0xC000000D`
  - `(2, 0x100, 0x10, ...)` → `0xC000000D`
  - `(3, 0x1000, 0x1000, 0x100000, 0x200000, flags=0x0201)` → `0`, `(3, 0x0001, 0x1000, 0x1000)` → decode `(0x1000, 0x1000)`
  - `(3, 0x1_0000_0100, 0x10, ..., flags=0x0001)` → `0`, `(7, 0x0201, 0x0100_0001, 1)` → decode `(0x1_0000_0100, 0x100)` *(alignment rounded up!)*
  - `(3, 0x1_0000_0001, 0x100, ...)` → `0xC0000001`
  - `(7, 0x200_0000_0000, 0x4000, ..., flags=0x0005)` → `0`, `(7, 0x0405, 0x0200_0000, 1)` → decode `(0x200_0000_0000, 0x10000)`
  - `(7, 0x3_0000_0000_0000, 0x1_0000_0000, ..., flags=0)` → `0`, `(7, 0x0800, 0x0003_0000, 1)` → decode `(0x3_0000_0000_0000, 0x1_0000_0000)`
  - `(7, 0x1_0000_0000_0000_0000, 0x1000, ...)` → `0xC0000001` *(unreachable in u64; covered by `length > 0xFFFF_FFFF_0000_0000`, e.g. `0xFFFF_FFFF_0000_0001`)*

---

## 5. Group 3 — Generic Table, Unicode Compare/Prefix, Dynamic Hash Table & `safe=0` Rescues

### 5.1 `NT-BATCH66-0009` — `0x398240` (`RtlInsertElementGenericTable`) & Co-Specced `0x3983c0` (`RtlInsertElementGenericTableFull`)
- **Prototypes (`official`):**
  - `RtlInsertElementGenericTable(table, buffer, buffer_size: u32, new_element: *mut u8) -> *mut c_void` (4 args)
  - `RtlInsertElementGenericTableFull(table, buffer, buffer_size: u32, new_element: *mut u8, node_or_parent: *mut c_void, search_result: u32) -> *mut c_void` (**6 args — `GT4`**)
- **Relevant `RTL_GENERIC_TABLE` layout:** `+0x00 TableRoot`, `+0x08 InsertOrderList: LIST_ENTRY` (16 B), `+0x24 NumberGenericTableElements: u32`, `+0x28 CompareRoutine`, `+0x30 AllocateRoutine`. Node header is `0x28` (40) bytes: `+0x00 SplayLinks` (Parent, LeftChild, RightChild = 24 B), `+0x18 ListLinks: LIST_ENTRY` (16 B), `+0x28 UserData[...]`.
- **Behavior (`0x398240`):**
  1. Search from `TableRoot` calling `CompareRoutine(table, buffer, &node.UserData)`:
     - `0` (`GenericLessThan`): follow `LeftChild` (`+0x08`); if NULL, `result = 2` (`InsertAsLeft`).
     - `1` (`GenericGreaterThan`): follow `RightChild` (`+0x10`); if NULL, `result = 3` (`InsertAsRight`).
     - Any other (`2`, `GenericEqual`): `result = 1` (`TableFoundNode`), skip allocation and jump to splay.
     - Empty tree: `result = 0` (`TableEmptyTree`).
  2. If `result != 1`:
     - `total = buffer_size.wrapping_add(0x28)`; if `total < buffer_size` (`u32` overflow), set `*new_element = 0` (if non-NULL) and return `NULL`.
     - Call `AllocateRoutine(table, total)` *(note: binary devirtualizes when `AllocateRoutine == 0xb800f0`)*. If `NULL`, set `*new_element = 0` (if non-NULL) and return `NULL`.
     - Initialize splay links as isolated node (`Parent = node`, `Left = NULL`, `Right = NULL`).
     - Append `&node.ListLinks` to tail of `table.InsertOrderList` with integrity check `if head.Blink.Flink != &head { fastfail(3); }`.
     - Increment `table.NumberGenericTableElements`.
     - Link into tree: `0` → `TableRoot = node`; `2` → `parent.Left = node; node.Parent = parent`; else → `parent.Right = node; node.Parent = parent`.
     - Copy `buffer_size` bytes from `buffer` to `&node.UserData`.
  3. Splay `node` via `RtlSplay(node)` (`0x398640*`) and store returned root in `table.TableRoot`.
  4. If `new_element != NULL`: write `(result != 1) as u8`.
  5. Return `&node.UserData`.
- **`0x3983c0` (`RtlInsertElementGenericTableFull`):** Identical to steps 2–5, taking pre-computed `(node_or_parent, search_result)` directly from the caller instead of searching.

### 5.2 `NT-BATCH66-0010` — `0x91eb50` (`RtlCompareUnicodeString`) & `NT-BATCH66-0011` — `0x95d240` (`RtlCompareUnicodeStrings`)
- **Prototypes (`official`):**
  - `RtlCompareUnicodeString(s1: *const UNICODE_STRING, s2: *const UNICODE_STRING, case_insensitive: bool) -> i32` (3 args)
  - `RtlCompareUnicodeStrings(s1: *const u16, s1_len_chars: usize, s2: *const u16, s2_len_chars: usize, case_insensitive: bool) -> i32` (**5 args — `GT4`**)
- **Behavior (shared core):**
  1. Call `silo = PsGetCurrentSiloGlobals()` (`0x2c0d70`); read `upcase_trie = *(silo + 0x4b0)` (may be NULL).
  2. `min_chars = min(len1_chars, len2_chars)`.
  3. If `!case_insensitive`:
     - `matched_bytes = RtlCompareMemory(p1, p2, min_chars * 2)` (`0x6b7390*`).
     - `idx = matched_bytes >> 1`.
     - If `idx < min_chars`: return `(p1[idx] as i32) - (p2[idx] as i32)`.
     - Else: return `(len1_chars as i32).wrapping_sub(len2_chars as i32)`.
  4. If `case_insensitive`:
     - For `i in 0..min_chars`:
       - `c1 = p1[i]`, `c2 = p2[i]`.
       - If `c1 == c2`, continue.
       - Upcase each via `ascii_or_trie_upcase(c, upcase_trie)`:
         - If `0x0061 <= c <= 0x007A`: `c = c - 0x20`.
         - Else if `upcase_trie != NULL && c >= 0x00C0`: `c = c.wrapping_add(trie_delta_8_4_4(upcase_trie, c))`.
       - If `c1 != c2`: return `(c1 as i32) - (c2 as i32)`.
     - Return `(len1_chars as i32).wrapping_sub(len2_chars as i32)`.

### 5.3 `NT-BATCH66-0012` — `0x43c250` (`RtlInsertEntryHashTable`) + Co-Specced `0x40ab70` & `0x3f1010` (`RtlEnumerateEntryHashTable`)
- **Prototypes:**
  - `RtlInsertEntryHashTable(ht: *mut RTL_DYNAMIC_HASH_TABLE, entry: *mut RTL_DYNAMIC_HASH_TABLE_ENTRY, signature: usize, context: *mut RTL_DYNAMIC_HASH_TABLE_CONTEXT) -> bool` (4 args)
  - `RtlpLookupEntryHashTable` (`0x40ab70`): `(ht, ctx, signature)` (3 args)
  - `RtlEnumerateEntryHashTable` (`0x3f1010`): `(ht, enumerator) -> *mut RTL_DYNAMIC_HASH_TABLE_ENTRY` (2 args)
- **Relevant `RTL_DYNAMIC_HASH_TABLE` layout:**
  - `+0x04 Shift: u32`, `+0x08 TableSize: u32`, `+0x0C Pivot: u32`, `+0x10 DivisorMask: u32`, `+0x14 NumEntries: u32`, `+0x18 NonEmptyBuckets: u32`, `+0x20 Directory: *mut c_void`.
- **Hash & bucket indexing (shared by `0x43c250`, `0x40ab70`):**
  1. `s = (signature as u32) >> ht.Shift`.
  2. `lo = s.wrapping_mul(0x41C6_4E6D).wrapping_add(0x3039)`.
  3. `hi = s.wrapping_mul(0x0001_0DCD).wrapping_add(1)`.
  4. `mix = (lo >> 16) | (hi & 0xFFFF_0000)`.
  5. `idx = mix & ht.DivisorMask`; if `idx < ht.Pivot`: `idx = mix & ((ht.DivisorMask << 1) | 1)`.
  6. Bucket pointer:
     - If `ht.TableSize <= 0x80`: `dir = ht.Directory`, `sub = idx`.
     - Else (2-level directory): `v = idx + 0x80`, `msb = 31 - v.leading_zeros()` (`bsr`), `dir = *(ht.Directory + (msb - 7) * 8)`, `sub = v ^ (1 << msb)`.
     - `bucket = (dir as *mut LIST_ENTRY).add(sub)`.
- **Python-verified LCG hash mix vectors:**
  - `(sig=0, shift=0, mask=0x7F, pivot=0)` → `mix = 0x00000000`, `bucket = 0`
  - `(sig=1, shift=0, mask=0x7F, pivot=0)` → `mix = 0x000141C6`, `bucket = 70`
  - `(sig=0x12345678, shift=0, mask=0x7F, pivot=0)` → `mix = 0x92C50B71`, `bucket = 113`
  - `(sig=0x12345678, shift=4, mask=0x7F, pivot=0x20)` → `mix = 0xF92B0FD4`, `bucket = 84`
  - `(sig=0xDEADBEEF, shift=0, mask=0xFF, pivot=0x80)` → `mix = 0xE2C31C01`, `bucket = 1`
- **Python-verified 2-level directory vectors (`TableSize > 0x80`):**
  - `bucket = 0` → `dir = 0, sub = 0`
  - `bucket = 127` → `dir = 0, sub = 127`
  - `bucket = 128` → `dir = 1, sub = 0`
  - `bucket = 255` → `dir = 1, sub = 127`
  - `bucket = 256` → `dir = 1, sub = 128`
  - `bucket = 383` → `dir = 1, sub = 255`
- **Insert (`0x43c250`):**
  1. Set `entry.Signature = signature`; increment `ht.NumEntries`.
  2. If `context == NULL`: compute bucket & walk chain stopping at first entry with `cur.Signature != 0 && cur.Signature >= signature` (keeping entries sorted ascending by `Signature`, skipping sentinel entries with `Signature == 0`); record `(chain_head, prev_link, signature)`.
  3. Else if `context.ChainHead == NULL`: call `0x40ab70(ht, context, signature)`.
  4. If `chain_head.Flink == chain_head`: increment `ht.NonEmptyBuckets`.
  5. Insert `entry` right after `prev_link` with list-integrity check `if prev.Flink.Blink != prev { fastfail(3); }`. Return `true`.
- **Enumerate (`0x3f1010`):** Advances `enumerator` (36+ B: `Link: LIST_ENTRY`, `ChainHead: *mut LIST_ENTRY +0x18`, `BucketIndex: u32 +0x20`) across buckets `BucketIndex..TableSize`, skipping sentinel entries with `Signature == 0`, updating `NonEmptyBuckets` when relocating the enumerator sentinel between buckets, enforcing `fastfail(3)` on list corruption, and returning `NULL` when exhausted.

### 5.4 `NT-BATCH66-0013` — `0x8f4c80` (`RtlPrefixUnicodeString`)
- **Prototype (`official`, 3 args):**
  `RtlPrefixUnicodeString(string1: *const UNICODE_STRING, string2: *const UNICODE_STRING, case_insensitive: bool) -> bool`
- **Behavior:**
  1. Call `silo = PsGetCurrentSiloGlobals()` (`0x2c0d70`); read `upcase_trie = *(silo + 0x4b0)`.
  2. If `string2.Length < string1.Length`: return `false`.
  3. If `!case_insensitive`: return `memcmp(string1.Buffer, string2.Buffer, string1.Length) == 0` (`0x6c3910*`).
  4. If `case_insensitive`: compare `string1.Length / 2` `u16` code units using the same `ascii_or_trie_upcase` rule as §5.2; return `false` on first mismatch, `true` if all match.

### 5.5 `NT-BATCH66-0014` — `0x39cf00` (`RtlInitializeSidEx`) — **`safe=0` Rescue (`stack_args>8`)**
- **Prototype (`official`, variadic — `GT4`):**
  `RtlInitializeSidEx(sid: *mut SID, identifier_authority: *const SID_IDENTIFIER_AUTHORITY, sub_authority_count: u8, ...) -> i32`
- **Behavior:**
  1. Call `status = RtlInitializeSid(sid, identifier_authority, sub_authority_count)` (`0x9fe1a0*`).
  2. If `status < 0`: return `status`.
  3. For `i in 0..(sub_authority_count as usize)`: read next `u32` from the Windows x64 variadic argument slots (starting at `r9` home slot `[entry_rsp + 0x20]`, advancing by 8 bytes per arg) and write it to `sid.SubAuthority[i]` (`sid + 0x08 + i * 4`).
  4. Return `0x00000000` (`STATUS_SUCCESS`).
- **Why `safe=0` in manifest:** Variadic x64 arg spill (`r9` + stack slots) triggered `stack_args>8`. Safe to implement cleanly with explicit variadic/slice ABI handling.

### 5.6 `NT-BATCH66-0015` — `0x452d10` (`KeFindFirstSetLeftAffinityEx`) — **`safe=0` Rescue (`mid_target`)**
- **Prototype (`official`, 1 arg):**
  `KeFindFirstSetLeftAffinityEx(affinity: *const GROUP_AFFINITY_EX) -> u32`
  *(Layout: `+0x00 Count: u16`, `+0x08 Bitmap: [u64; ...]`.)*
- **Behavior:**
  1. Scan `group` downward from `(affinity.Count as i16) - 1` while `group >= 0`.
  2. Read `mask = affinity.Bitmap[group as usize]`.
  3. If `mask != 0`:
     - `bit = 63 - mask.leading_zeros()` (x86 `bsr`).
     - `flat = (group as u32) * 64 + bit`.
     - `table = *(nt_base + 0xf22ad8) as *const u32`.
     - Return `table[flat as usize]`.
  4. If all groups are zero (or `Count == 0`): return `0xFFFFFFFF` (`-1` / `ALL_PROCESSOR_GROUPS` sentinel).
- **Why `safe=0` in manifest:** Internal loop branch target triggered `mid_target`. Pure 54-byte leaf, zero calls, zero locks, zero SEH.

---

## 6. Clean-Room Checklist & Open Verification Items

- [x] Zero copied pseudocode or disassembly; zero ReactOS/Wine/ntoskrnl code.
- [x] SHA-256 recorded (`d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`).
- [x] Zero `.reloc` overlaps, zero DVRT overlaps, zero SEH handlers, zero locks across all 21 RVAs.
- [x] All constant tables verified byte-for-byte against `ntoskrnl.exe` (`0x11b40`, `0x12d80`, `0x13f00`, `0x2c7c0`, `0x31560`, `0x32030`, `0x34170`).
- [x] All deterministic test vectors verified with Python.
- [ ] **Open black-box verification (`QUIRK-SE-0001`):** Run `SeConvertStringSidToSid` on Windows 11 26H2 (`10.0.26100.9457`) with `"S-1-5-18"`, `"S-1-5-18xyz"`, and `"DA"` to confirm externally visible behavior of the inverted `jns` check at `0x4c8682`.
- [ ] **Open quirk list:** `QUIRK-MCB-0001` (`Vbn` upper 32 bits ignored), `QUIRK-SE-0001` (inverted `jns` in `0x4c8640`), `QUIRK-SE-0002` (unchecked `Index` in `0x44de70`), `QUIRK-FSRTL-0001` (caller `ANSI_STRING` mutation on leading `'\\'`), `QUIRK-FSRTL-0002` (trailing DBCS checks lead byte only), `QUIRK-RTL-0001` (`length == 0` returns `u64::MAX` in `0x5e4f00`).
