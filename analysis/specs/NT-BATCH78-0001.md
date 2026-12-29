# NT-BATCH78-0001 — Clean-Room Behavioral Specifications (ALPC Message Attribute Init, OS Version Query, Strong Enumeration Hash Table Init, Symlink Support Query, MDL Page Contents State, ASCIIZ-to-Unicode String Creation, First Group Affinity Lookup, ECP Header Init, Dual-Snapshot Telemetry Merge, ApiSet Contract Name Parser, B+-Tree Sibling Redistributor, Selective x64 CONTEXT Copy/Merge, CONTEXT State Transfer, Token Restricted-SID Subset Check, Default Security Descriptor & Mandatory Label Builder, 128-Bit Access-Mask Classifier, Dual-Tier Adaptive Bucket Selector, 7-Slot Minimum Deadline Selector, Multi-Script Unicode Decimal Digit Decoder & MULTI_SZ Generic-Device ID Filter)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH78-0001` (items `NT-BATCH78-0001`..`NT-BATCH78-0020`, **0** co-specced helpers needed) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `pn_fast815_manifest.tsv` (824 entries) + full-text audit of all 21 prior `analysis/specs/NT-BATCH*.md` files including `NT-BATCH77-0001.md` (0 hits; explicit deferred exclusions `0x39cf00`, `0x4c8640`, `0x4fc6c0`, `0x89a2b0` honored) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes, `POOL_FLAG_*`, `CONTEXT_*`, and `NTSTATUS` contracts; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch78`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 20 functions in `NT-BATCH78-0001` have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `size = 0xfe60`, 416 non-zero-type `sym=3` sites / 414 unique RVAs).
> - **All 20 functions** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`), **zero cold out-of-line chunks**, and **zero export aliases** (1 export each for the 8 exported targets; 0 exports for the 12 internal targets).
> - **All 20 functions are `safe=1` (`reason = ok`, `preserve_rax = 0`).**
> - **Zero targets acquire any spinlock, mutex, or pushlock; zero targets emit `lock`-prefixed instructions, memory `xchg`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` reads, control-register reads/writes, indirect calls/jumps, `int 0x29`, or cache-flush intrinsics (`clwb`/`clflushopt`/`clflush`).**
> - **External callee reuse:** Every external callee across all 20 functions is **already present in `pn_fast815_manifest.tsv`** (12 distinct manifest callees: `0x40ab70`, `0x40da70`, `0x43d8d0`, `0x450130`, `0x462a70`, `0x4b5a80`, `0x4ffb50`, `0x6c3640`, `0x8985f0`, `0x8d1fb0`, `0x8d5260`, `0xb800f0`; **0** unimplemented callees, **0** extra helper functions required).
> - **Milestone math:** 824 (`pn_fast815_manifest.tsv`) + 20 (`batch77`) + 20 (`batch78`) = **864 pure-Blood functions** (crossing 860+).
> - **Notable exclusions during scanning:** rejected `0x4b4c50` (`RtlIsProcessorFeaturePresent`, synthesizes direct `KUSER_SHARED_DATA + 0x274` address `0xFFFFF78000000274`); rejected `0x44bdfc` (synthesizes x64 PTE base `0xFFFFF68000000000`); skipped `0x5ffcc8` (ImageBase-relative DEFLATE lookup tables at `0x36550..0x36aa0`); skipped `0x7a2fc0` (mutates global well-known SID table with internal ImageBase pointers); skipped `0xa3deb8` (mutates 10 global configuration variables).
> - **1 `GT4` (`argc > 4`) function** in this batch: `0xaaeef0` (`FsRtlInitializeExtraCreateParameter`, `argc = 6`).

---

## 1. Summary Matrix

### 1.1 Main 20-Function Roster (**7,004 B `.pdata` / 6,976 B manifest native** — 20 `safe=1`, 8 exports, 12 internal, 0 SEH, 0 locks, 0 `gs:`, **1 `GT4`**)

| Spec ID | RVA | Name (`E` = export) | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast815`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH78-0001` | `0x4500d0` | `AlpcInitializeMessageAttribute` (`E`) | `.text` / 1 ch | **88 B** | 87 B | 4 | `1` (`ok`) | `{0}` | `0x450130*` (`AlpcGetHeaderSize`) |
| `NT-BATCH78-0002` | `0x496ca0` | `PsGetVersion` (`E`) | `.text` / 1 ch | **74 B** | 73 B | 4 | `1` (`ok`) | `{0}` | Globals `0xe0a74c` (`NtBuildNumber`), `0xfc37f0` |
| `NT-BATCH78-0003` | `0x40ab20` | `RtlInitStrongEnumerationHashTable` (`E`) | `.text` / 1 ch | **65 B** | 64 B | 2 | `1` (`ok`) | `{0}` | `0x40ab70*` (`sub_14040ab70`) |
| `NT-BATCH78-0004` | `0x71e3c0` | `IoGetSymlinkSupportInformation` (`E`) | `PAGE` / 1 ch | **64 B** | 62 B | 2 | `1` (`ok`) | `{0}` | Global `0xe66154` |
| `NT-BATCH78-0005` | `0x4524d0` | `MmMdlPageContentsState` (`E`) | `.text` / 1 ch | **63 B** | 61 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH78-0006` | `0x78a5d0` | `RtlCreateUnicodeStringFromAsciiz` (`E`) | `PAGE` / 1 ch | **63 B** | 62 B | 2 | `1` (`ok`) | `{0}` | `0x4b5a80*` (`RtlInitAnsiStringEx`), `0x8985f0*` (`RtlAnsiStringToUnicodeString`) |
| `NT-BATCH78-0007` | `0x462f00` | `KeFirstGroupAffinityEx` (`E`) | `.text` / 1 ch | **62 B** | 60 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH78-0008` | `0xaaeef0` | `FsRtlInitializeExtraCreateParameter` (`E`) | `PAGE` / 1 ch | **57 B** | 56 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH78-0009` | `0x76a2e4` | `sub_14076a2e4` | `PAGE` / 1 ch | **832 B** | 830 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH78-0010` | `0x662160` | `sub_140662160` | `.text` / 1 ch | **767 B** | 766 B | 4 | `1` (`ok`) | `{0}` | `.rdata` constants `0x039e58` (`"API-"`), `0x039e28` (`"EXT-"`) |
| `NT-BATCH78-0011` | `0x27dd88` | `sub_14027dd88` | `.text` / 1 ch | **666 B** | 665 B | 2 | `1` (`ok`) | `{0}` | `0x6c3640*` (`RtlCopyMemory` / `memmove`) |
| `NT-BATCH78-0012` | `0x3f62c0` | `sub_1403f62c0` | `.text` / 1 ch | **571 B** | 570 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH78-0013` | `0x2b4680` | `sub_1402b4680` | `.text` / 1 ch | **560 B** | 558 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH78-0014` | `0xa2c568` | `sub_140a2c568` | `PAGE` / 1 ch | **473 B** | 472 B | 3 | `1` (`ok`) | `{0}` | `0x43d8d0*` (`SeTokenIsRestricted`), `0x462a70*` (`SeTokenIsWriteRestricted`), `0x40da70*` (`RtlEqualSid`) |
| `NT-BATCH78-0015` | `0x9b6870` | `sub_1409b6870` | `PAGE` / 1 ch | **471 B** | 470 B | 4 | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`), `0x8d5260*` (`RtlCreateAcl`), `0x8d1fb0*` (`RtlAddMandatoryAce`); globals `0xfd9b40`, `0xfd9be0`, `0xfd9c28`, `0xfd9c30`, `0xfd9c38`, `0xf04e98` |
| `NT-BATCH78-0016` | `0xa8c368` | `sub_140a8c368` | `PAGE` / 1 ch | **457 B** | 455 B | 2 | `1` (`ok`) | `{0}` | 7 `.rdata` 128-bit masks `0x01be48..0x01bea8`; flag globals `0xfc6b37`, `0xfc6b3c` |
| `NT-BATCH78-0017` | `0x6977b8` | `sub_1406977b8` | `.text` / 1 ch | **430 B** | 429 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH78-0018` | `0x2f0b10` | `sub_1402f0b10` | `.text` / 1 ch | **421 B** | 419 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH78-0019` | `0x503dbc` | `sub_140503dbc` | `.text` / 1 ch | **418 B** | 416 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH78-0020` | `0xa5a1cc` | `sub_140a5a1cc` | `PAGE` / 1 ch | **402 B** | 401 B | 2 | `1` (`ok`) | `{0}` | `0x4ffb50*` (`_wcsicmp`), `0xb800f0*` (`ExAllocatePool2`), `0x6c3640*` (`RtlCopyMemory`); `.rdata` UTF-16LE strings `0x01a8c0`, `0x01a8a8` |

*Combined batch78 footprint (20 main functions, 0 extra helpers): **7,004 B `.pdata` / 6,976 B manifest native** (8 exports: 536 B `.pdata` / 525 B native; 12 internal: 6,468 B `.pdata` / 6,451 B native).*

### 1.2 `GT4` (`argc > 4`) Functions in This Batch (1 total)
1. `NT-BATCH78-0008` — `0xaaeef0` `FsRtlInitializeExtraCreateParameter` (`argc = 6`: `rcx`, `edx`, `r8`, `r9d`, plus 2 stack args: `ecp_type` at `[entry_rsp+0x28]`, `cleanup_callback` at `[entry_rsp+0x30]`).

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Internal Callees (all 12 already in `pn_fast815_manifest.tsv`)

| RVA | In `pn_fast815` | Contract / Notes | Used By |
|---|---|---|---|
| `0x40ab70` | **Yes** (`sub_14040ab70`) | Internal hash-table enumeration context initializer taking `(table: *mut RTL_DYNAMIC_HASH_TABLE, ctx: *mut [u8; 16], hint: u32)`. Populates the 8-byte bucket state at `ctx+0x00`. | `0003` |
| `0x40da70` | **Yes** (`RtlEqualSid`) | `RtlEqualSid(sid1: *const SID, sid2: *const SID) -> u8` (non-zero if equal). | `0014` |
| `0x43d8d0` | **Yes** (`SeTokenIsRestricted`) | `SeTokenIsRestricted(token: *const TOKEN) -> u8` (non-zero if restricted). | `0014` |
| `0x450130` | **Yes** (`AlpcGetHeaderSize`) | `AlpcGetHeaderSize(attr_mask: u32) -> u32`. Returns required ALPC attribute buffer size in bytes for the requested attribute bitmask. | `0001` |
| `0x462a70` | **Yes** (`SeTokenIsWriteRestricted`) | `SeTokenIsWriteRestricted(token: *const TOKEN) -> u8` (non-zero if write-restricted). | `0014` |
| `0x4b5a80` | **Yes** (`RtlInitAnsiStringEx`) | `RtlInitAnsiStringEx(dst: *mut ANSI_STRING, src: *const u8) -> NTSTATUS`. Fails with negative status when `src` exceeds `u16::MAX - 1`. | `0006` |
| `0x4ffb50` | **Yes** (`_wcsicmp`) | `_wcsicmp(s1: *const u16, s2: *const u16) -> i32`. Case-insensitive UTF-16LE string comparison (`0` = equal). | `0020` |
| `0x6c3640` | **Yes** (`RtlCopyMemory`) | `memmove(dst: *mut u8, src: *const u8, count: usize) -> *mut u8`. Overlap-safe copy. | `0011`, `0020` |
| `0x8985f0` | **Yes** (`RtlAnsiStringToUnicodeString`) | `RtlAnsiStringToUnicodeString(dst: *mut UNICODE_STRING, src: *const ANSI_STRING, alloc_buf: u8) -> NTSTATUS`. | `0006` |
| `0x8d1fb0` | **Yes** (`RtlAddMandatoryAce`) | `RtlAddMandatoryAce(acl: *mut ACL, rev: u32, flags: u32, sid: *const SID, ace_type: u8, policy: u32) -> NTSTATUS`. | `0015` |
| `0x8d5260` | **Yes** (`RtlCreateAcl`) | `RtlCreateAcl(acl: *mut ACL, length: u32, revision: u32) -> NTSTATUS`. | `0015` |
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags: u64, size: usize, tag: u32) -> *mut u8`. Used with `POOL_FLAG_PAGED` (`0x100`) and tags `0x65536f49` (`'IoSe'`) in `0015` and `0x57706e50` (`'PnpW'`) in `0020`. | `0015`, `0020` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Initial Value | Type / Meaning | Used By |
|---|---|---|---|---|
| `0xe0a74c` | `.data` | `0xf00065f4` | `u32` — `NtBuildNumber`. Low 16 bits = `26100` (`0x65f4`); top nibble `0xF` = free build (`0xC` = checked build). | `0002` |
| `0xfc37f0` | `.data` | BSS (`0`, 16 B) | `UNICODE_STRING` — `CmCSDVersionString` (copied raw 16 bytes when `CSDVersion` out-pointer is non-NULL). | `0002` |
| `0xe66154` | `.data` | BSS (`0`) | `u32` — Symbolic-link evaluation support bitfield; bits `0..3` correspond to the four `u8` output booleans. | `0004` |
| `0x039e58` | `.rdata` | `41 50 49 2d 00 00 00 00` | `u64` — `0x000000002d495041` (`"API-"` zero-extended to 64 bits). | `0010` |
| `0x039e28` | `.rdata` | `45 58 54 2d 00 00 00 00` | `u64` — `0x000000002d545845` (`"EXT-"` zero-extended to 64 bits). | `0010` |
| `0xfd9c38` | `PAGEDATA` | `0x0000000000000000` | `*const ACL` — `SePublicDefaultDacl` (preset `1`). | `0015` |
| `0xfd9b40` | `PAGEDATA` | `0x0000000000000000` | `*const ACL` — Default DACL pointer for preset `2`. | `0015` |
| `0xfd9c30` | `PAGEDATA` | `0x0000000000000000` | `*const ACL` — Default DACL pointer for preset `3` (also attaches mandatory-label SACL). | `0015` |
| `0xfd9be0` | `PAGEDATA` | `0x0000000000000000` | `*const ACL` — Default DACL pointer for preset `4` (also attaches mandatory-label SACL). | `0015` |
| `0xfd9c28` | `PAGEDATA` | `0x0000000000000000` | `*const ACL` — `SeSystemDefaultDacl` (preset `5`). | `0015` |
| `0xf04e98` | `.data` | BSS (`0`) | `*const SID` — Mandatory-label SID pointer used when constructing SACL for presets `3` and `4` (`sub_auth_count` byte at `+0x01`). | `0015` |
| `0x01be98` | `.rdata` | `lo=0x0000001c00000700`, `hi=0x0` | `[u64; 2]` — Primary group mask (`M1`). | `0016` |
| `0x01be78` | `.rdata` | `lo=0x000419aa0000cec0`, `hi=0x0` | `[u64; 2]` — Mask `M2` (sets output bit `0x0002`). | `0016` |
| `0x01be48` | `.rdata` | `lo=0xfe00000000000000`, `hi=0x21` | `[u64; 2]` — Mask `M3` (sets output bit `0x1000`). | `0016` |
| `0x01bea8` | `.rdata` | `lo=0x0003e00000060000`, `hi=0x0` | `[u64; 2]` — Mask `M4` (sets output bits `0x000c`). | `0016` |
| `0x01be58` | `.rdata` | `lo=0x000001a000060dc0`, `hi=0x0` | `[u64; 2]` — Mask `M5` (sets output bit `0x0008`). | `0016` |
| `0x01be68` | `.rdata` | `lo=0x00000041b0000000`, `hi=0x0` | `[u64; 2]` — Mask `M6` (sets output bit `0x0001`). | `0016` |
| `0x01be88` | `.rdata` | `lo=0x0000000000001000`, `hi=0x0` | `[u64; 2]` — Mask `M7` (sets output bit `0x0010`). | `0016` |
| `0xfc6b37` | `ALMOSTRO` | `0x00` | `u8` — Optional flag gating bit `33` -> output bit `0x0002`. | `0016` |
| `0xfc6b3c` | `ALMOSTRO` | `0x00` | `u8` — Optional flag gating bit `34` -> output bit `0x0002`. | `0016` |
| `0x01a8c0` | `.rdata` | 30 B UTF-16LE | `u16[15]` — `"SWD\\GenericRaw\0"` (`0x1e` bytes). | `0020` |
| `0x01a8a8` | `.rdata` | 24 B UTF-16LE | `u16[12]` — `"SWD\\Generic\0"` (`0x18` bytes). | `0020` |

### 2.3 Verified Status & Constant Values (`official`)

| Constant | Hex | Signed / Decimal | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | `0` | `0001`, `0004`, `0007`, `0014`, `0015`, `0020` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `-1073741811` | `0004`, `0015` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | `-1073741789` | `0001` |
| `STATUS_INVALID_SECURITY_DESCR` | `0xC0000058` | `-1073741736` | `0015` |
| `STATUS_PRIVILEGE_NOT_HELD` | `0xC0000061` | `-1073741727` | `0014` |
| `STATUS_BAD_DESCRIPTOR_FORMAT` | `0xC0000079` | `-1073741703` | `0015` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `-1073741670` | `0015`, `0020` |
| `STATUS_NOT_FOUND` | `0xC0000225` | `-1073741275` | `0007` |
| `POOL_FLAG_PAGED` | `0x00000100` | `256` | `0015`, `0020` |
| `SE_SACL_PRESENT` / `SE_SACL_AUTO_INHERITED`.. | `0x0010` / `0x0020` | `16` / `32` | `0015` (`SECURITY_DESCRIPTOR.Control` flags) |
| `SE_DACL_PRESENT` / `SE_DACL_DEFAULTED` | `0x0004` / `0x0008` | `4` / `8` | `0015` (`SECURITY_DESCRIPTOR.Control` flags) |
| `SYSTEM_MANDATORY_LABEL_ACE_TYPE` | `0x11` | `17` | `0015` |
| `SYSTEM_MANDATORY_LABEL_NO_WRITE_UP` | `0x0001` | `1` | `0015` |
| `ECP_HEADER_SIGNATURE` | `0x48706345` | `'EcpH'` (zero-ext `u64`) | `0008` |
| `MM_MDL_PAGE_CONTENTS_BIT` | `0x4000` | bit `14` of `MDL.MdlFlags` (`u16` at `+0x0a`) | `0005` |

---

## 3. Detailed Behavioral Specifications

### `NT-BATCH78-0001` — `AlpcInitializeMessageAttribute` (`0x4500d0`, `.text`, 88 B, export, `argc = 4`)
- **Primary evidence:** `decompiler-derived`, `official`.
- **Signature:** `(attribute_flags: u32, buffer: *mut ALPC_MESSAGE_ATTRIBUTES, buffer_size: usize, required_buffer_size: *mut usize) -> NTSTATUS`.
- **Behavior:**
  1. Calls `AlpcGetHeaderSize(attribute_flags)` (`0x450130`), zero-extends the returned `u32` to `usize`, and unconditionally writes it to `*required_buffer_size`.
  2. If `required > buffer_size`, returns `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`) without modifying `buffer`.
  3. If `buffer` is non-NULL: writes `buffer.ValidAttributes` (`u32` at `+0x04`) = `0`, and `buffer.AllocatedAttributes` (`u32` at `+0x00`) = `attribute_flags`.
  4. Returns `STATUS_SUCCESS` (`0`).
- **Edge cases:** `buffer == NULL` is valid (size-query mode) when `required <= buffer_size` and returns `STATUS_SUCCESS`. `*required_buffer_size` is always written even when `STATUS_BUFFER_TOO_SMALL` is returned.
- **Test vectors:**
  - `required=0x28, buffer_size=0x20, buffer=non-null` → returns `0xC0000023`, `*required_buffer_size=0x28`, `buffer` untouched.
  - `required=0x28, buffer_size=0x28, buffer=non-null, flags=0x80000000` → returns `0`, `AllocatedAttributes=0x80000000`, `ValidAttributes=0`.
  - `required=0x08, buffer_size=0x100, buffer=NULL` → returns `0`, `*required_buffer_size=0x08`.

---

### `NT-BATCH78-0002` — `PsGetVersion` (`0x496ca0`, `.text`, 74 B, export, `argc = 4`)
- **Primary evidence:** `decompiler-derived`, `official`.
- **Signature:** `(major: *mut u32, minor: *mut u32, build: *mut u32, csd_version: *mut UNICODE_STRING) -> u8` (BOOLEAN).
- **Behavior:**
  1. If `major != NULL`, writes `10` (`0x0a`).
  2. If `minor != NULL`, writes `0`.
  3. If `build != NULL`, reads `u32` at `NtBuildNumber` (`0xe0a74c`), masks to low 16 bits (`& 0xFFFF`), and writes it as `u32`.
  4. If `csd_version != NULL`, copies the 16-byte `UNICODE_STRING` at `0xfc37f0` verbatim (unaligned 16-byte copy) to `*csd_version`.
  5. Re-reads `NtBuildNumber` (`0xe0a74c`); returns `1` (`TRUE`) if `(NtBuildNumber & 0xF0000000) == 0xC0000000` (checked build), else `0` (`FALSE`).
- **Edge cases:** Any subset of the four output pointers may be `NULL`. Does not read `KUSER_SHARED_DATA`.
- **Test vectors:**
  - `NtBuildNumber = 0xF00065F4` (default free build 26100) → `*major=10`, `*minor=0`, `*build=26100`, `*csd_version = [0; 16]`, returns `0`.
  - `NtBuildNumber = 0xC00065F4` (checked build 26100) → same outputs, returns `1`.

---

### `NT-BATCH78-0003` — `RtlInitStrongEnumerationHashTable` (`0x40ab20`, `.text`, 65 B, export, `argc = 2`)
- **Primary evidence:** `decompiler-derived`, `official`.
- **Signature:** `(table: *mut RTL_DYNAMIC_HASH_TABLE, context: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR) -> u8` (BOOLEAN).
- **Behavior:**
  1. Zero-initializes a 16-byte local context struct on the stack.
  2. Calls `sub_14040ab70(table, &local_ctx, 0)` (`0x40ab70`).
  3. Reads the `u64` value written to `local_ctx+0x00` (call it `head`).
  4. Writes the 0x28-byte `context` structure:
     - `+0x00` (`u64`): `head`
     - `+0x08` (`u64`): `0`
     - `+0x10` (`u64`): `0`
     - `+0x18` (`u64`): `head`
     - `+0x20` (`u64`): `0`
  5. Unconditionally returns `1` (`TRUE`).
- **Edge cases:** Mirrors `head` into both `+0x00` (`Entry.Flink` / initial chain head) and `+0x18` (`ChainHead`). Does not inspect any return value from `0x40ab70`.

---

### `NT-BATCH78-0004` — `IoGetSymlinkSupportInformation` (`0x71e3c0`, `PAGE`, 64 B, export, `argc = 2`)
- **Primary evidence:** `decompiler-derived`, `official`.
- **Signature:** `(out_buffer: *mut [u8; 4], buffer_size: u32) -> NTSTATUS`.
- **Behavior:**
  1. Reads `u32` flags from global `0xe66154`.
  2. If `buffer_size < 4`, returns `STATUS_INVALID_PARAMETER` (`0xC000000D`) without touching `out_buffer`.
  3. Writes four `u8` booleans extracted from bits `0..3` of `flags`:
     - `out_buffer[0] = (flags >> 0) & 1`
     - `out_buffer[1] = (flags >> 1) & 1`
     - `out_buffer[2] = (flags >> 2) & 1`
     - `out_buffer[3] = (flags >> 3) & 1`
  4. Returns `STATUS_SUCCESS` (`0`).
- **Quirk (`QUIRK-IO-0078`):** Returns `STATUS_INVALID_PARAMETER` (`0xC000000D`), **not** `STATUS_BUFFER_TOO_SMALL`, when `buffer_size < 4`. Does not zero any bytes beyond index `3` when `buffer_size > 4`.
- **Test vectors:**
  - `buffer_size = 3, flags = 0x0F` → `0xC000000D`.
  - `buffer_size = 4, flags = 0x0A` → `0`, `out_buffer = [0, 1, 0, 1]`.
  - `buffer_size = 8, flags = 0xFF` → `0`, `out_buffer[0..4] = [1, 1, 1, 1]`.

---

### `NT-BATCH78-0005` — `MmMdlPageContentsState` (`0x4524d0`, `.text`, 63 B, export, `argc = 2`)
- **Primary evidence:** `decompiler-derived`, `official`.
- **Signature:** `(mdl: *mut MDL, state: u32) -> u32`.
- **Target field:** `mdl.MdlFlags` (`u16` at offset `+0x0a`). Bit mask is `0x4000` (bit 14).
- **Behavior:**
  - If `state == 2` (query): returns `(mdl.MdlFlags >> 14) & 1` without modifying `mdl.MdlFlags`.
  - If `state == 1` (set): sets bit 14 (`mdl.MdlFlags |= 0x4000`) and returns `1`.
  - Otherwise (any `state != 1` and `state != 2`): clears bit 14 (`mdl.MdlFlags &= 0xBFFF`) and returns `state` verbatim.
- **Quirk (`QUIRK-MM-0078`):** No validation is performed on `state > 2`; any value other than `1` or `2` clears bit 14 and echoes `state` back unchanged.
- **Test vectors (Python-verified):**
  - `(MdlFlags=0x0001, state=2)` → returns `0`, `MdlFlags=0x0001`.
  - `(MdlFlags=0x4001, state=2)` → returns `1`, `MdlFlags=0x4001`.
  - `(MdlFlags=0x0001, state=1)` → returns `1`, `MdlFlags=0x4001`.
  - `(MdlFlags=0x4001, state=0)` → returns `0`, `MdlFlags=0x0001`.
  - `(MdlFlags=0x4001, state=99)` → returns `99`, `MdlFlags=0x0001`.

---

### `NT-BATCH78-0006` — `RtlCreateUnicodeStringFromAsciiz` (`0x78a5d0`, `PAGE`, 63 B, export, `argc = 2`)
- **Primary evidence:** `decompiler-derived`, `official`.
- **Signature:** `(destination: *mut UNICODE_STRING, source_string: *const u8) -> u8` (BOOLEAN).
- **Behavior:**
  1. Zero-initializes a 16-byte local `ANSI_STRING` on the stack.
  2. Calls `RtlInitAnsiStringEx(&ansi_str, source_string)` (`0x4b5a80`).
  3. If the returned `NTSTATUS` is negative (`< 0` signed / bit 31 set), returns `0` (`FALSE`) without touching `destination`.
  4. Calls `RtlAnsiStringToUnicodeString(destination, &ansi_str, 1)` (`0x8985f0`, `AllocateDestinationString = TRUE`).
  5. Returns `1` (`TRUE`) if the returned `NTSTATUS` is non-negative (`>= 0` signed), else `0` (`FALSE`).
- **Edge cases:** Preserves `RtlInitAnsiStringEx` length limit (`<= 65534` bytes). Does not inspect or free `destination` on failure before calling `RtlAnsiStringToUnicodeString`.

---

### `NT-BATCH78-0007` — `KeFirstGroupAffinityEx` (`0x462f00`, `.text`, 62 B, export, `argc = 2`)
- **Primary evidence:** `decompiler-derived`, `official`.
- **Signature:** `(group_affinity: *mut GROUP_AFFINITY, affinity: *const KAFFINITY_EX) -> NTSTATUS`.
- **Struct layouts:**
  - `KAFFINITY_EX`: `Count: u16` at `+0x00`, `Bitmap: [u64; ...]` starting at `+0x08`.
  - `GROUP_AFFINITY` (16 bytes): `Mask: u64` at `+0x00`, `Group: u16` at `+0x08`, `Reserved: [u16; 3]` at `+0x0a..+0x0f`.
- **Behavior:**
  1. Iterates `group` from `0` (inclusive) to `affinity.Count` (exclusive).
  2. At the first `group` where `affinity.Bitmap[group] != 0`:
     - Zeroes all 16 bytes of `*group_affinity`.
     - Sets `group_affinity.Group = group as u16`.
     - Sets `group_affinity.Mask = affinity.Bitmap[group]`.
     - Returns `STATUS_SUCCESS` (`0`).
  3. If no non-zero bitmap entry is found (including when `Count == 0`), returns `STATUS_NOT_FOUND` (`0xC0000225`) without modifying `*group_affinity`.
- **Test vectors (Python-verified):**
  - `Count=0, []` → `0xC0000225`, output untouched.
  - `Count=2, [0, 0]` → `0xC0000225`, output untouched.
  - `Count=3, [0, 0x5, 0xFF]` → `0`, `{ Mask: 0x5, Group: 1, Reserved: [0, 0, 0] }`.

---

### `NT-BATCH78-0008` — `FsRtlInitializeExtraCreateParameter` (`0xaaeef0`, `PAGE`, 57 B, export, **`GT4` `argc = 6`**)
- **Primary evidence:** `decompiler-derived`, `official`.
- **Signature:** `(header: *mut ECP_HEADER, flags: u32, context_size: usize, cleanup_reserved: u32, ecp_type: *const GUID, cleanup_callback: *const u8) -> void`.
  - Stack args: `ecp_type` at `[entry_rsp+0x28]`, `cleanup_callback` at `[entry_rsp+0x30]`.
  - Parameter mapping: `rcx = header`, `edx = flags`, `r8 = context_size` (stored as `u64` at `+0x28`), `r9d = cleanup_reserved` (stored as `u32` at `+0x34`).
- **Behavior (exact 0x48-byte `ECP_HEADER` writes):**

| Offset | Width | Value written |
|---|---|---|
| `+0x00` | `u64` | `0x0000000048706345` (`'EcpH'` zero-extended; clears `+0x04..+0x07`) |
| `+0x08` | `u64` | `0` (`ListEntry.Flink`) |
| `+0x10` | `u64` | `0` (`ListEntry.Blink`) |
| `+0x18` | 16 B | 16-byte copy of `*ecp_type` (`GUID`, unaligned copy) |
| `+0x28` | `u64` | `r8` (stored verbatim) |
| `+0x30` | `u32` | `edx` (stored verbatim) |
| `+0x34` | `u32` | `r9d` (stored verbatim) |
| `+0x38` | `u64` | `cleanup_callback` (`[entry_rsp+0x30]`) |
| `+0x40` | `u64` | `0` |

- **Notes:** No NULL checks, no return value (`void`; `eax` is not deliberately defined). Note that in the WDK `FsRtlInitializeExtraCreateParameter` prototype, `r8` is `CleanupCallback`, `edx` is `Flags`, `r9d` is `Size`, `[+0x28]` is `EcpType`, `[+0x30]` is `ListAllocatedFrom`; implementers must store each register/stack slot at the **exact** offset in the table above rather than re-ordering parameters.

---

### `NT-BATCH78-0009` — `sub_14076a2e4` (`0x76a2e4`, `PAGE`, 832 B, internal, `argc = 2`)
- **Primary evidence:** `decompiler-derived`.
- **Purpose:** Dual-snapshot statistics/telemetry merger. Reads two adjacent `0x178`-byte stat blocks embedded in a single input struct and writes the merged `0x178`-byte block to `out`.
- **Signature:** `(pair: *const u8, out: *mut u8) -> void`.
- **Input base addresses:**
  - Block `A` starts at `pair + 0x08` (`0x178` bytes). The 8-byte header at `pair + 0x00..+0x07` is **ignored**.
  - Block `B` starts at `pair + 0x180` (`0x178` bytes).
  - Output `out` is `0x178` bytes at `rdx`.
- **Fast paths (when either snapshot is inactive):**
  - If `u32(A + 0x00) == 0`: copy all `0x178` bytes verbatim from `B` to `out` and return.
  - Else if `u32(B + 0x00) == 0`: copy all `0x178` bytes verbatim from `A` to `out` and return.
- **Merge path (both `u32(A + 0x00) != 0` and `u32(B + 0x00) != 0`):** Every field uses wrapping two's-complement addition unless stated otherwise. Padding gaps (`+0x04..+0x07`, `+0x8c..+0x8f`, `+0xd4..+0xd7`, `+0x11c..+0x11f`, `+0x15c..+0x15f`) are **not written** on the merge path:

| Relative Offset (in `A`, `B`, `out`) | Count × Width | Operation |
|---|---|---|
| `+0x00` | `1 × u32` | `A + B` |
| `+0x08` | `1 × u64` | `min_u64(A, B)` (unsigned) |
| `+0x10` | `1 × u64` | `max_u64(A, B)` (unsigned) |
| `+0x18` | `1 × u64` | `A + B` |
| `+0x20..+0x43` | `9 × u32` | element-wise `A[i] + B[i]` |
| `+0x44..+0x6f` | `11 × u32` | element-wise `A[i] + B[i]` |
| `+0x70` | `1 × u64` | `A + B` |
| `+0x78..+0x8b` | `5 × u32` | element-wise `A[i] + B[i]` |
| `+0x90..+0xb7` | `5 × u64` | element-wise `A[i] + B[i]` |
| `+0xb8` | `1 × u64` | `A + B` |
| `+0xc0..+0xd3` | `5 × u32` | element-wise `A[i] + B[i]` |
| `+0xd8..+0xff` | `5 × u64` | element-wise `A[i] + B[i]` |
| `+0x100` | `1 × u64` | `A + B` |
| `+0x108..+0x11b` | `5 × u32` | element-wise `A[i] + B[i]` |
| `+0x120..+0x147` | `5 × u64` | element-wise `A[i] + B[i]` |
| `+0x148` | `1 × u64` | `A + B` |
| `+0x150..+0x15b` | `3 × u32` | element-wise `A[i] + B[i]` |
| `+0x160..+0x177` | `3 × u64` | element-wise `A[i] + B[i]` |

- **Edge cases:** When `A.count == 0 && B.count == 0`, copies `B` verbatim (not `A`). `out` must not alias `pair + 0x08` or `pair + 0x180` if caller expects non-overlapping copy semantics (though field-wise loads precede stores per element on the merge path).

---

### `NT-BATCH78-0010` — `sub_140662160` (`0x662160`, `.text`, 767 B, internal, `argc = 4`)
- **Primary evidence:** `decompiler-derived`.
- **Purpose:** Parses an ApiSet virtual contract name (`api-...` or `ext-...`, ANSI or UTF-16LE, case-insensitive prefix) into a `0x22`-byte descriptor (zero-initialized as `0x28` bytes).
- **Signature:** `(name: *const u8, char_len: u16, is_unicode: u8, out: *mut APISET_PARSED_NAME) -> u8` (BOOLEAN).
- **Output struct layout (`0x28` bytes zeroed at entry; populated fields end at `+0x22`):**

| Offset | Width | Field Meaning |
|---|---|---|
| `+0x00` | `u64` | `name` pointer |
| `+0x08` | `u16` | Original `char_len` argument |
| `+0x0a` | `u8` | `is_unicode` flag |
| `+0x0c` | `u32` | `kind`: `1` = unversioned, `2` = `'~'`-tagged suffix, `3` = `'-<u16>'` numeric version |
| `+0x12` | `u16` | `body_end`: index of final `'-'` (`kind=3`), or post-extension length (`kind=1` or `2`) |
| `+0x14` | `u16` | `ext_end`: index where reverse scan terminated (same as `body_end` for `kind=1`, `'~'` index for `kind=2`, penultimate `'-'` index for `kind=3`) |
| `+0x16` | `u16` | `suffix_len` (`kind=2` only): `trimmed_len - tilde_idx - 1` |
| `+0x18` | `u16` | `ver_num` (`kind=3` only): parsed decimal suffix (`0..65535`) |
| `+0x1a` | `u16` | `4` if characters `[4..7)` match `"ms-"` (ASCII case-insensitive) and `ext_end > 7`, else `0` |
| `+0x1c` | `u16` | `6` under the same `"ms-"` condition, else `0` |
| `+0x1e` | `u16` | `rev_start`: index of `'-'` in trailing `"-l<digits>"` token (if found), else `0` |
| `+0x20` | `u16` | `rev_end`: `rev_start + 2` if the **rightmost** digit before `ext_end` is `'1'`, else `rev_start + 1` (if found; else `0`) |

- **Behavior:**
  1. Zero-initializes `0x28` bytes at `out`.
  2. Rejects (`return 0`) if `char_len < 5`.
  3. Validates prefix (case-insensitive via ANDing ASCII letters with `~0x20`):
     - If `is_unicode != 0`: requires `char_len * 2 >= 8` (16-bit wrapped check) and first 8 bytes masked with `0xFFFFFFDFFFDF_FFDF` equal `"API-"` (`0x002D004900500041`) or `"EXT-"` (`0x002D005400580045`).
     - If `is_unicode == 0`: scans NUL-terminated length `slen`; requires `4 <= slen <= 0xFFFF` and first 4 bytes masked with `0xFFDFDFDF` equal `"API-"` (`0x2D495041`) or `"EXT-"` (`0x2D545845`).
     - If prefix fails, returns `0` with `out` still all zeroes.
  4. Stores `out.ptr = name`, `out.char_len = char_len`, `out.is_unicode = is_unicode`. Note: **from this point forward, any failure leaves `+0x00..+0x0a` populated.**
  5. Sets `stride = 2` if `is_unicode != 0` else `1`, `trimmed_len = char_len`, `pos = char_len`, `seen_dot = false`, `seen_dash = false`, `in_num = false`, `first_digit = true`, `mul = 1`, `num = 0`.
  6. Backward scan while `pos > 1`: decrement `pos`, read **low byte** `b = name[pos * stride]`:
     - `'-'`:
       - If `!in_num`: `kind = 1`, `body_end = pos = trimmed_len`, exit loop.
       - Else if `!seen_dash`: `in_num = false`, `ver_num = num as u16`, `num = 0`, `kind = 3`, `body_end = pos`, `seen_dash = true`, `first_digit = true`, continue.
       - Else: exit loop (`ext_end` will be this `pos`).
     - `'~'`:
       - If `seen_dash`: return `0`.
       - `kind = 2`, `body_end = trimmed_len`, `suffix_len = trimmed_len - pos - 1`, exit loop.
     - `'.'`:
       - If `seen_dash || seen_dot`: return `0`.
       - `trimmed_len = pos`, `seen_dot = true`, reset `in_num = false`, `first_digit = true`, continue.
     - `'0'..'9'`:
       - If `first_digit`: `num = b - '0'`, `mul = 10`, `in_num = true`.
       - Else if `in_num`: `num += (b - '0') * mul`; if `num > 0xFFFF`, return `0`; `mul = (mul * 10)` if `mul <= 0xFFFF` else `0x10000`.
       - Clear `first_digit`.
     - Any other byte: `in_num = false`, clear `first_digit`.
  7. If loop ended without `break` (`pos == 1`), return `0`.
  8. Stores `out.ext_end = pos`.
  9. If `pos > 7`: checks `((name[4*stride] - 'M') & 0xDF) == 0 && ((name[5*stride] - 'S') & 0xDF) == 0 && name[6*stride] == '-'`. If true, writes `out+0x1a = 4`, `out+0x1c = 6`.
  10. Scans backward from `cur = pos` while `cur > 4`:
      - On `'0'..'9'`: if first digit seen, records `has_1 = (b == '1')`; sets `seen_digit = true`.
      - On first non-digit: if `seen_digit`, `((b - 'L') & 0xDF) == 0`, and `name[(cur - 1) * stride] == '-'`, writes `out.rev_start = cur - 1` and `out.rev_end = (cur - 1) + (2 if has_1 else 1)`; stops scanning either way.
  11. Returns `1`.
- **Quirk (`QUIRK-APISET-0078`):** When `is_unicode != 0`, backward scanning reads only the **low byte** of each UTF-16LE code unit without checking that the high byte is `0x00`. On ANSI inputs, step 3 checks the NUL-terminated length while step 6 trusts `char_len`. On digit overflow (`> 65535`), `+0x00..+0x0a` remain written in `out`.
- **Test vectors (Python-verified):**

| Input | `u` | `ok` | `kind` | `clen` | `body` | `ext` | `sfx` | `ver` | `ms_s/e` | `rev_s/e` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| `"api-ms-win-core-file-l1-2-0.dll"` | 1 | 1 | 3 | 31 | 25 | 23 | 0 | 0 | 4 / 6 | 20 / 22 |
| `"ext-ms-win-ntuser-l2-1-10"` | 0 | 1 | 3 | 25 | 22 | 20 | 0 | 10 | 4 / 6 | 17 / 18 |
| `"API-foo-bar-l1-1~hash"` | 1 | 1 | 2 | 21 | 21 | 16 | 4 | 0 | 0 / 0 | 0 / 0 |
| `"api-foo-bar"` | 0 | 1 | 1 | 11 | 11 | 11 | 0 | 0 | 0 / 0 | 0 / 0 |
| `"abc-def-l1-1-0"` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 |
| `"api-ms-win-l1-1-65536"` | 0 | 0 | 0 | 21 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 |
| `"api-ms-win-l1-1-65535"` | 1 | 1 | 3 | 21 | 15 | 13 | 0 | 65535 | 4 / 6 | 10 / 12 |
| `"api-"` | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 / 0 | 0 / 0 |

---

### `NT-BATCH78-0011` — `sub_14027dd88` (`0x27dd88`, `.text`, 666 B, internal, `argc = 2`)
- **Primary evidence:** `decompiler-derived`.
- **Purpose:** Rebalances keys/entries between a B+-tree node and one of its immediate siblings using a traversal cursor, returning the sibling node pointer.
- **Signature:** `(node: *mut BTREE_NODE, cursor: *mut BTREE_CURSOR) -> *mut BTREE_NODE`.
- **Struct layouts:**
  - `BTREE_CURSOR`: `path: *mut CURSOR_FRAME` at `+0x00`, `depth: u32` at `+0x18`.
  - `CURSOR_FRAME` (16 bytes): `parent: *mut BTREE_NODE` at `+0x00`, `slot: *mut u8` at `+0x08` (points inside `parent`'s entry array).
  - `BTREE_NODE`: `count: u16` at `+0x00`, `is_leaf: u8` at `+0x03`, `first_child_or_aux: u64` at `+0x08`, `entries` starting at `+0x10` (stride `8` bytes if `is_leaf != 0`, else `16` bytes: `{ key: u32 at +0x00, pad: u32, child: u64 at +0x08 }`).
- **Behavior:**
  1. Loads `frame = cursor.path[cursor.depth - 1]`, `parent = frame.parent`, `slot = frame.slot`, `child = *(u64*)(frame + 0x10)` (the current node pointer at `cursor.path[cursor.depth]`).
  2. Computes node capacity threshold: `cap = 510` if `child.is_leaf != 0` else `255` (`0xFF + (0xFF if is_leaf else 0)`).
  3. Determines sibling and separator key slot in `parent`:
     - Computes `end = parent + (parent.count + 1) * 16`.
     - If `slot != end`: `sibling = *(u64*)(slot + 8)`, `sep_slot = slot`, `left = sibling`, `right = node` (param 1).
     - If `slot == end`: steps back `slot -= 16`; computes `alt = slot - 8` if `slot > parent + 16` else `parent + 8`; reads `sibling = *(u64*)alt`, and sets `left = sibling`, `right = child`, `sep_slot = slot`.
     - In both cases, the return value is `left` (`sibling`).
  4. Reads `right_count = right.count as u32`, `left_count = left.count as u32`, `total = left_count + right_count`.
  5. **Guard check:** If `total < cap || total >= 2 * cap - 1`, returns `sibling` without modifying either node.
  6. Computes `mid = total / 2`. Determines transfer direction:
     - If `left_count > right_count`: `src = left`, `dst = right`, `move_cnt = left_count - mid`, `src_start = mid`, `dst_start = 0` (shifts `dst`'s existing entries right by `move_cnt` via `memmove`).
     - Else: `src = right`, `dst = left`, `move_cnt = mid - left_count`, `src_start = 0`, `dst_start = left_count`.
  7. Entry stride is `stride = 8` if `src.is_leaf != 0` else `16`.
     - **Leaf node (`src.is_leaf != 0`):** If `src == left`, shifts `right`'s existing `right_count * 8` bytes from `right + 0x10` to `right + 0x10 + move_cnt * 8`. Copies `move_cnt * 8` bytes from `src + 0x10 + src_start * 8` to `dst + 0x10 + dst_start * 8` via `memmove` (`0x6c3640`).
     - **Internal node (`src.is_leaf == 0`, requires `move_cnt >= 1`):**
       - Reads `old_sep = *(u32*)sep_slot`.
       - **Case `src == right` (`right → left`, `dst_start = left_count`, `src_start = 0`):**
         1. Writes `{ key: old_sep, child: *(u64*)(right + 0x08) }` into `left + 0x10 + left_count * 16`.
         2. Reads entry `move_cnt - 1` of `right`: `k = *(u32*)(right + 0x10 + (move_cnt - 1) * 16)`, `c = *(u64*)(right + 0x18 + (move_cnt - 1) * 16)`.
         3. Sets `*(u32*)sep_slot = k` and `*(u64*)(right + 0x08) = c`.
         4. Copies `(move_cnt - 1) * 16` bytes from `right + 0x10` to `left + 0x10 + (left_count + 1) * 16` via `memmove`.
       - **Case `src == left` (`left → right`, `dst_start = 0`, `src_start = mid`):**
         1. Shifts `right`'s existing `right_count * 16` bytes from `right + 0x10` to `right + 0x10 + move_cnt * 16` via `memmove`.
         2. Writes `{ key: old_sep, child: *(u64*)(right + 0x08) }` into `right + 0x10 + (move_cnt - 1) * 16`.
         3. Reads entry `mid` of `left`: `k = *(u32*)(left + 0x10 + mid * 16)`, `c = *(u64*)(left + 0x18 + mid * 16)`.
         4. Sets `*(u32*)sep_slot = k` and `*(u64*)(right + 0x08) = c`.
         5. Copies `(move_cnt - 1) * 16` bytes from `left + 0x10 + (mid + 1) * 16` to `right + 0x10` via `memmove`.
  8. Updates counts: `dst.count += move_cnt as u16`, `src.count -= move_cnt as u16`.
  9. If `src == right` (entries moved from `right` to `left`), shifts `right`'s remaining `right.count * stride` bytes down from `right + 0x10 + move_cnt * stride` to `right + 0x10` via `memmove`.
  10. If `right.is_leaf != 0`, updates the parent separator key `*(u32*)sep_slot = *(u32*)(right + 0x10)`.
  11. Returns `sibling`.
- **Edge cases:** Returns `sibling` untouched whenever combined occupancy is below `cap` or at/above `2 * cap - 1` (preventing under-filled or overflow splits). All shifts use overlap-safe `memmove` (`0x6c3640`).

---

### `NT-BATCH78-0012` — `sub_1403f62c0` (`0x3f62c0`, `.text`, 571 B, internal, `argc = 4`)
- **Primary evidence:** `decompiler-derived`, `official`.
- **Purpose:** Selective x64 `CONTEXT` structure copy/merge driven by `ContextFlags`.
- **Signature:** `(enable_copy: u8, dst: *mut CONTEXT, flags: u32, src: *const CONTEXT) -> void`.
- **Behavior:**
  1. Writes `dst.ContextFlags` (`u32` at `+0x00`) = `flags & 0x67FFFFFF`.
  2. If `enable_copy == 0`, returns immediately (leaving only `ContextFlags` updated).
  3. If bit `30` (`0x40000000`, `CONTEXT_UNWOUND_TO_CALL` / preserve bit) is set in `flags`: merges `src.ContextFlags` into `dst.ContextFlags` using mask `0x67FFFFFF`: `dst[+0x00] = (src[+0x00] & ~0x67FFFFFF) | (flags & 0x67FFFFFF)`.
  4. Conditionally copies each field group whenever `(flags & mask) == mask` (all offsets relative to `src`/`dst`):

| `flags` Mask | Standard Meaning | Copied Offset Ranges (total bytes) |
|---|---|---|
| `0x00010001` | `CONTEXT_CONTROL` | `+0xb4..+0xcb` (6 × `u32` = 24 B) |
| `0x00010002` | `CONTEXT_INTEGER` | `+0x9c..+0xb3` (6 × `u32` = 24 B) |
| `0x00010004` | `CONTEXT_SEGMENTS` | `+0x8c..+0x9b` (4 × `u32` = 16 B) |
| `0x00010008` | `CONTEXT_FLOATING_POINT` | `+0x1c..+0x8b` (7 × 16 B = 112 B) |
| `0x00010010` | `CONTEXT_DEBUG_REGISTERS` | `+0x04..+0x1b` (6 × `u32` = 24 B) |
| `0x00010020` | `CONTEXT_EXTENDED_REGISTERS` | `+0xcc..+0x1eb` (18 × 16 B = 288 B) |

- **Note:** This layout uses the **32-bit WOW64/x86 `CONTEXT`** offsets (`+0x00` = `ContextFlags`, `+0x04` = `Dr0`, `+0x1c` = `FloatSave`, `+0x8c` = `SegGs`, `+0x9c` = `Edi`, `+0xb4` = `Ebp`, `+0xcc` = `ExtendedRegisters`), with `CONTEXT_i386` bit `0x00010000`! Notice the 6 `u32`s in `0x10002` copy `+0x9c, +0xa0, +0xa4, +0xac, +0xa8, +0xb0` (same byte coverage `+0x9c..+0xb3`).

---

### `NT-BATCH78-0013` — `sub_1402b4680` (`0x2b4680`, `.text`, 560 B, internal, `argc = 2`)
- **Primary evidence:** `decompiler-derived`, `official`.
- **Purpose:** Transfers architectural state from `src` to `dst` x64 `CONTEXT` structures, guarding `CONTEXT_XSTATE` (`0x100080`) extended area copies.
- **Signature:** `(dst: *mut CONTEXT, src: *const CONTEXT) -> void`.
- **Behavior:**
  1. If `dst == src`: masks `dst.ContextFlags` (`+0x30`) in place with `0x001000CF` and returns immediately.
  2. Saves `old_dst_flags = dst.ContextFlags`, then clears `dst.ContextFlags = 0`.
  3. If `(old_dst_flags & src.ContextFlags & 0x00100080) == 0x00100080` (both have `CONTEXT_XSTATE`):
     - Sets `dst.ContextFlags = 0x00100080`.
     - Reads `dst_off = i32(dst + 0x4e8)` (sign-extended) and `src_off = i32(src + 0x4e8)` (sign-extended).
     - Copies 24 bytes (`16 + 8`) from `src + 0x4d0 + src_off` to `dst + 0x4d0 + dst_off`.
  4. ORs `(src.ContextFlags & 0x0010000F)` into `dst.ContextFlags`.
  5. Copies the following fixed x64 `CONTEXT` ranges verbatim from `src` to `dst`:
     - `+0xf8` (`u64`, `Rip`)
     - `+0x90..+0xb7` (5 × `u64`: `Rbx`, `Rsp`, `Rbp`, `Rsi`, `Rdi`)
     - `+0xd8..+0xff` (4 × `u64`: `R12`, `R13`, `R14`, `R15` — `Rip` already copied at `+0xf8`)
     - `+0x200..+0x29f` (10 × 16 B = 160 B: `Xmm6..Xmm15`)
     - `+0x38` (`u16`, `SegCs`), `+0x42` (`u16`, `SegSs`), `+0x34` (`u32`, `MxCsr`), `+0x44` (`u32`, `EFlags`)
     - `+0x100..+0x19f` (10 × 16 B = 160 B: `FltSave` header + `Xmm0..Xmm5`)
- **Edge cases:** Self-copy (`dst == src`) preserves only flags `0x001000CF` (`CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT | CONTEXT_XSTATE | CONTEXT_AMD64`) and skips all data writes.

---

### `NT-BATCH78-0014` — `sub_140a2c568` (`0xa2c568`, `PAGE`, 473 B, internal, `argc = 3`)
- **Primary evidence:** `decompiler-derived`.
- **Purpose:** Determines whether candidate token `child` is a privilege/capability/restricted-SID subset of reference token `parent`.
- **Signature:** `(child: *const TOKEN, parent: *const TOKEN, out_is_subset: *mut u8) -> NTSTATUS`.
- **Token layout facts (all observed offsets):**

| Offset | Width | Meaning |
|---|---|---|
| `+0x40` | `u64` | `Privileges.Present` or `Enabled` bitmask |
| `+0x48` | `u64` | Second 64-bit privilege bitmask |
| `+0x7c` | `u32` | `UserAndGroupCount` |
| `+0x80` | `u32` | `RestrictedSidCount` |
| `+0x98` | `*const SID_AND_ATTRIBUTES` | `UserAndGroups` array (stride `0x10`: `Sid` at `+0x00`, `Attributes` at `+0x08`) |
| `+0xa0` | `*const SID_AND_ATTRIBUTES` | `RestrictedSids` array (stride `0x10`) |
| `+0xc8` | `u32` | Token flags (bit `11` = `0x800`, bit `12` = `0x1000`) |

- **Validation order & behavior:**
  1. Immediately sets `*out_is_subset = 0`.
  2. If `parent[+0xc8]` has bit `11` set and `child[+0xc8]` does NOT have bit `11` set → return `STATUS_PRIVILEGE_NOT_HELD` (`0xC0000061`).
  3. If `SeTokenIsRestricted(parent)` is true and `SeTokenIsRestricted(child)` is false → return `STATUS_PRIVILEGE_NOT_HELD`.
  4. If `SeTokenIsWriteRestricted(parent)` is true and `SeTokenIsWriteRestricted(child)` is false → return `STATUS_PRIVILEGE_NOT_HELD`.
  5. If `SeTokenIsRestricted(parent)` is true and `child.RestrictedSidCount > parent.RestrictedSidCount` → return `STATUS_PRIVILEGE_NOT_HELD`.
  6. If `(child[+0x48] & ~parent[+0x48]) != 0` or `(child[+0x40] & ~parent[+0x40]) != 0` → return `STATUS_PRIVILEGE_NOT_HELD`.
  7. If `child[+0xc8]` has bit `12` set and `parent[+0xc8]` does NOT have bit `12` set → return `STATUS_PRIVILEGE_NOT_HELD`.
  8. If `SeTokenIsRestricted(parent)` is true: for every SID in `child.RestrictedSids[0..child.RestrictedSidCount]`, verifies an equal SID exists in `parent.RestrictedSids[0..parent.RestrictedSidCount]` using `RtlEqualSid` (`0x40da70`); if any is missing → return `STATUS_PRIVILEGE_NOT_HELD`.
  9. For every group in `parent.UserAndGroups[0..parent.UserAndGroupCount]` where `(group.Attributes & 0x10) != 0` (`SE_GROUP_USE_FOR_DENY_ONLY`): searches `child.UserAndGroups` for an equal SID via `RtlEqualSid`; if found, requires `(child_group.Attributes & 0x10) != 0`, otherwise → return `STATUS_PRIVILEGE_NOT_HELD`.
  10. Sets `*out_is_subset = 1` and returns `STATUS_SUCCESS` (`0`).
- **Quirk (`QUIRK-SE-0078`):** A deny-only SID present in `parent` that is completely **absent** from `child` does NOT fail step 9; failure occurs only if the SID appears in `child` without the `0x10` attribute.

---

### `NT-BATCH78-0015` — `sub_1409b6870` (`0x9b6870`, `PAGE`, 471 B, internal, `argc = 4`)
- **Primary evidence:** `decompiler-derived`, `official`.
- **Purpose:** Initializes a 0x28-byte absolute `SECURITY_DESCRIPTOR` from one of five global default DACL presets, optionally allocating and attaching a paged mandatory-label SACL.
- **Signature:** `(sd: *mut SECURITY_DESCRIPTOR, preset: u32, out_sacl: *mut *mut ACL, out_sec_info: *mut u32) -> NTSTATUS`.
- **Preset table:**

| `preset` | DACL global RVA | Attach Mandatory-Label SACL? |
|---:|---|---|
| `1` | `0xfd9c38` (`SePublicDefaultDacl`) | No |
| `2` | `0xfd9b40` | No |
| `3` | `0xfd9c30` | **Yes** |
| `4` | `0xfd9be0` | **Yes** |
| `5` | `0xfd9c28` (`SeSystemDefaultDacl`) | No |
| Any other | — | Returns `STATUS_INVALID_PARAMETER` (`0xC000000D`) immediately without touching `sd` |

- **Behavior:**
  1. Validates `preset` in `1..=5`; else returns `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. Zeroes all `0x28` bytes of `sd` and sets `sd.Revision = 1` (`u8` at `+0x00`).
  3. If `preset` is `3` or `4`:
     - Loads `sid = *0xf04e98`; computes `acl_len = ((sid[1] as u16) + 6) << 2` (16-bit wrapping).
     - Allocates `acl = ExAllocatePool2(POOL_FLAG_PAGED [0x100], acl_len, 0x65536f49 ['IoSe'])`. If NULL, returns `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`).
     - Calls `RtlCreateAcl(acl, acl_len, 2)` (`0x8d5260`) — **return status is ignored**.
     - Calls `RtlAddMandatoryAce(acl, 2, 0, sid, 0x11, 1)` (`0x8d1fb0`) — **return status is ignored**.
     - Inlined `RtlSetSaclSecurityDescriptor`: if `sd.Revision == 1` and `(sd.Control & 0x8000) == 0` (`!SE_SELF_RELATIVE`), stores `sd.Sacl = acl` (`+0x18`) and updates `sd.Control = (sd.Control & 0xFFDF) | 0x0010` (`SE_SACL_PRESENT`, clears `SE_SACL_DEFAULTED`).
     - Unconditionally stores `*out_sacl = acl`.
  4. Inlined `RtlSetDaclSecurityDescriptor`: checks `sd.Revision == 1` (else returns `STATUS_INVALID_SECURITY_DESCR` `0xC0000058`) and `(sd.Control & 0x8000) == 0` (else returns `STATUS_BAD_DESCRIPTOR_FORMAT` `0xC0000079`). Both checks are unreachable absent concurrent mutation of `sd` since step 2 just zeroed `sd` and set `sd.Revision = 1`. Otherwise sets `sd.Control |= 0x0004` (`SE_DACL_PRESENT`), sets `sd.Dacl = 0` (`+0x20`), and if the preset DACL pointer is non-NULL sets `sd.Dacl = preset_dacl`. Clears `0x0008` (`SE_DACL_DEFAULTED`).
  5. If `out_sec_info != NULL` (also executed on the unreachable `0xC0000058` / `0xC0000079` exits): ORs `0x04` (`DACL_SECURITY_INFORMATION`), and if SACL was attached also ORs `0x10` (`LABEL_SECURITY_INFORMATION`) into `*out_sec_info`.
  6. Returns `STATUS_SUCCESS` (`0`).

---

### `NT-BATCH78-0016` — `sub_140a8c368` (`0xa8c368`, `PAGE`, 457 B, internal, `argc = 2`)
- **Primary evidence:** `decompiler-derived`.
- **Purpose:** Maps a 128-bit input bitmask into summary flag bits OR'd into `*out_flags` (bits are never cleared).
- **Signature:** `(mask128: *const [u64; 2], out_flags: *mut u32) -> void`.
- **Exact mask-to-flag rules (all evaluated independently in order; `lo = mask128[0]`, `hi = mask128[1]`):**

| Test Condition | Action on `*out_flags` |
|---|---|
| `(lo & 0x0000001C00000700) != 0` (`M1`) | Run sub-checks below in order: |
| ↳ `lo & 0x00000100` (bit 8) | `\|= 0x0200` |
| ↳ `lo & 0x00000400` (bit 10) | `\|= 0x0040` |
| ↳ `lo & 0x00000200` (bit 9) | `\|= 0x0020` |
| ↳ `lo & (1 << 35)` | `\|= 0x0082` |
| ↳ `lo & (1 << 34)` | `\|= 0x0100`; and if `*(u8*)0xfc6b3c != 0`, also `\|= 0x0002` |
| ↳ `lo & (1 << 36)` | `\|= 0x0400` |
| `(lo & (1 << 33)) != 0` and `*(u8*)0xfc6b37 != 0` | `\|= 0x0002` |
| `(lo & 0x000419AA0000CEC0) != 0` (`M2`) | `\|= 0x0002` |
| `(lo & 0xFE00000000000000) != 0 \|\| (hi & 0x21) != 0` (`M3`) | `\|= 0x1000` |
| `(lo & 0x0003E00000060000) != 0` (`M4`) | `\|= 0x000C` |
| `(lo & 0x000001A000060DC0) != 0` (`M5`) | `\|= 0x0008` |
| `(lo & 0x00000041B0000000) != 0` (`M6`) | `\|= 0x0001` |
| `(lo & 0x0000000000001000) != 0` (`M7`) | `\|= 0x0010` |

- **Test vectors (Python-verified):**
  - `(0, 0), out=0, flags=(0,0)` → `out=0`.
  - `(1<<34, 0), out=0, flags=(0,0)` → `out=0x100`.
  - `(1<<34, 0), out=0, flags=(0,1)` → `out=0x102`.
  - `(1<<33, 0), out=0, flags=(1,0)` → `out=0x002`.
  - `(0, 0x20), out=0, flags=(0,0)` → `out=0x1000`.
  - `(0x1000, 0), out=0x8000, flags=(0,0)` → `out=0x8010`.

---

### `NT-BATCH78-0017` — `sub_1406977b8` (`0x6977b8`, `.text`, 430 B, internal, `argc = 1`)
- **Primary evidence:** `decompiler-derived`.
- **Purpose:** Dual-tier adaptive bucket window selector over an array of `[u64; 2]` latency/cost samples. Computes optimal (`+0x40`) and active (`+0x48`) bucket counts for the tier selected by `+0x08`.
- **Signature:** `(state: *mut ADAPTIVE_STATE) -> u32` (`1` = updated/ready, `0` = insufficient samples).
- **Struct layout:**
  - `+0x08` (`i32`): `tier` (`0` or `1`).
  - `+0x20` (`u32`): `expected_buckets`.
  - `+0x24` (`u8`): `out_best_tier` (`0` or `1`).
  - `+0x26` (`[u8; 2]`): `done_flags[tier]`.
  - `+0x40` (`[u32; 2]`): `optimal_count[tier]`.
  - `+0x48` (`[u32; 2]`): `active_count[tier]`.
  - `+0x50` (`*const [u64; 2]`): `samples` (stride `16` bytes per bucket; lane `tier` at `+8*tier`).
  - `+0xc0` (`u32`): `bucket_count`.
- **Behavior:**
  1. If `state.done_flags[tier] != 0`, return `1` immediately.
  2. If `bucket_count < 4 && bucket_count != expected_buckets`, return `0`.
  3. Forward scan `i = 0..bucket_count`: finds `min_val` (starting from `u64::MAX`) and `best_idx` (initialized to `0` pointer / `NULL`, updated on strict `<` against `min_val`).
     - If `((best_idx as i32) + 4) > bucket_count` (unsigned compare) and `bucket_count != expected_buckets`, return `0`.
  4. Computes `threshold_hi = min_val + floor(min_val / 10)` (exact `1.1×` via magic multiplier `0xCCCCCCCCCCCCCCCD >> 3` — verified across `[0, 5, 10, 100, 1234567, 1<<60]`).
  5. Backward scan from `i = best_idx - 1` down to `0`: if `samples[i][tier] != 0 && samples[i][tier] < threshold_hi`, sets `best_idx = i` (note: continues scanning all the way to `0`, keeping the smallest qualifying index).
  6. Writes `state.active_count[tier] = best_idx + 1`.
  7. Forward knee scan from `j = 0..active_count`:
     - Reads `base = samples[0][tier]`. If `base == 0`, stops with `knee_idx = best_idx`.
     - Otherwise, for `j = 0..active_count - 1`: computes `avg = base / (j + 1)` and `limit = avg + floor(avg / 7)` (exact `8/7 × avg` via magic multiplier `0x2492492492492493` — verified across `[0, 5, 10, 100, 1234567, 1<<60]`). If `samples[j][tier] > limit`, stops; else updates `knee_idx = j`.
  8. Writes `state.optimal_count[tier] = knee_idx + 1`.
  9. If `bucket_count != expected_buckets`, sets `state.done_flags[tier] = 1`.
  10. Compares `samples[optimal_count[t] - 1][t]` across `t = 0, 1` (skipping tiers where `optimal_count[t] == 0`); writes the winning `t` (strict `<` from `u64::MAX`) to `state.out_best_tier`.
  11. Returns `1`.

---

### `NT-BATCH78-0018` — `sub_1402f0b10` (`0x2f0b10`, `.text`, 421 B, internal, `argc = 2`)
- **Primary evidence:** `decompiler-derived`.
- **Purpose:** Scans 7 fixed timer/deadline slots inside a large structure and returns the index of the eligible slot with the strictly smallest computed deadline.
- **Signature:** `(base_struct: *const u8, allow_flag2: u8) -> u32`.
- **Slot array layout:** Starts at `base_struct + 0x9598`, `7` entries, stride `0x10` bytes (`i = 0..6`):
  - `+0x00` (`u64`): `base_time`
  - `+0x08` (`u32`): `delta`
  - `+0x0c` (`u8`): `flags` (bit `0` = enabled; bit `1` = secondary/deferred)
- **Behavior:**
  1. Initializes `best_idx = 7`, `best_deadline = u64::MAX` (`0xFFFFFFFFFFFFFFFF`).
  2. For `i = 0..6` in ascending order:
     - Skips slot if `(flags & 1) == 0`.
     - If `allow_flag2 == 0`, skips slot if `(flags & 2) != 0`.
     - Computes `deadline = base_time.wrapping_add(delta as u64)`.
     - If `deadline < best_deadline` (strict unsigned `<`): updates `best_deadline = deadline`, `best_idx = i`.
  3. Returns `best_idx` (`0..6` if found, `7` if none eligible or all equal `u64::MAX`).
- **Quirk (`QUIRK-KE-0078`):** Because comparison is strict `<` against initial `u64::MAX`, a sole eligible slot whose `base_time + delta == u64::MAX` is **not** selected and the function returns `7`.
- **Test vectors (Python-verified):**
  - `slots = [(100,50,1),(100,10,3),(100,30,1),(0,0,0),(50,20,1),(10,5,2),(200,0,1)]`, `allow_flag2=0` → `4` (`70`).
  - `slots = [(100,50,1),(10,5,3),(100,30,1),(0,0,0),(50,20,1),(1,1,2),(200,0,1)]`, `allow_flag2=0` → `4` (`70`); `allow_flag2=1` → `1` (`15`).
  - `slots = [(u64::MAX,0,1), (0,0,0)×6]`, `allow_flag2=0` → `7`.

---

### `NT-BATCH78-0019` — `sub_140503dbc` (`0x503dbc`, `.text`, 418 B, internal, `argc = 1`)
- **Primary evidence:** `decompiler-derived`.
- **Purpose:** Converts a UTF-16 code unit belonging to one of 18 Unicode decimal digit blocks into its numeric value `0..9`, or `-1` otherwise.
- **Signature:** `(ch: u16) -> i32`.
- **Exact accepted ranges (18 blocks × 10 code points = 180 code points):**

| Script | Range (inclusive) | Script | Range (inclusive) |
|---|---|---|---|
| ASCII | `0x0030..0x0039` | Telugu | `0x0C66..0x0C6F` |
| Arabic-Indic | `0x0660..0x0669` | Kannada | `0x0CE6..0x0CEF` |
| Extended Arabic-Indic | `0x06F0..0x06F9` | Malayalam | `0x0D66..0x0D6F` |
| Devanagari | `0x0966..0x096F` | Thai | `0x0E50..0x0E59` |
| Bengali | `0x09E6..0x09EF` | Lao | `0x0ED0..0x0ED9` |
| Gurmukhi | `0x0A66..0x0A6F` | Tibetan | `0x0F20..0x0F29` |
| Gujarati | `0x0AE6..0x0AEF` | Myanmar | `0x1040..0x1049` |
| Oriya | `0x0B66..0x0B6F` | Khmer | `0x17E0..0x17E9` |
| Mongolian | `0x1810..0x1819` | Fullwidth | `0xFF10..0xFF19` |

- **Behavior:** If `ch` falls in `[base, base + 9]` for any row above, returns `(ch - base) as i32`; otherwise returns `-1`.
- **Quirk (`QUIRK-CRT-0078`):** **Tamil digits (`0x0BE6..0x0BEF`) are intentionally absent** and return `-1`.
- **Test vectors (Python-verified):** `0x0030 → 0`, `0x0039 → 9`, `0x003A → -1`, `0x0BE6 → -1` (Tamil), `0x0C69 → 3` (Telugu), `0x1819 → 9` (Mongolian), `0x181A → -1`, `0xFF17 → 7`.

---

### `NT-BATCH78-0020` — `sub_140a5a1cc` (`0xa5a1cc`, `PAGE`, 402 B, internal, `argc = 2`)
- **Primary evidence:** `decompiler-derived`.
- **Purpose:** Allocates a normalized copy of a PnP `REG_MULTI_SZ` compatible-ID list, stripping any existing `"SWD\\GenericRaw"` or `"SWD\\Generic"` entries and appending them canonically at the end.
- **Signature:** `(descriptor: *const u8, out_buffer: *mut *mut u16) -> NTSTATUS`.
- **Descriptor fields:** `multi_sz: *const u16` at `+0x20` (may be NULL), `flags: u32` at `+0x40` (bit `3` = `0x08`: when set, omit `"SWD\\GenericRaw"`).
- **Behavior:**
  1. **Measure pass:** If `multi_sz != NULL`, walks NUL-terminated UTF-16LE entries until an empty string (`*p == 0`):
     - For each entry, computes `len_chars = wcslen(entry) + 1`.
     - Compares case-insensitively with `_wcsicmp` (`0x4ffb50`) against `"SWD\\GenericRaw"` (`0x01a8c0`) and `"SWD\\Generic"` (`0x01a8a8`).
     - Sums `len_chars` only for entries matching **neither** string.
  2. Computes allocation size in bytes:
     - `base_bytes = (kept_chars * 2) + (0 if (flags & 0x08) != 0 else 0x1e) + 0x1a`
     - (`0x1e` = 30 B for `"SWD\\GenericRaw\0"`; `0x1a` = 24 B for `"SWD\\Generic\0"` + 2 B final MULTI_SZ NUL terminator.)
  3. Calls `buf = ExAllocatePool2(POOL_FLAG_PAGED [0x100], base_bytes, 0x57706e50 ['PnpW'])`.
  4. If `buf == NULL`: sets `status = STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`), jumps to step 7 (**writes `*out_buffer = NULL`**!).
  5. **Copy pass:** If `multi_sz != NULL`, walks entries again, copying every entry that matches neither `"SWD\\GenericRaw"` nor `"SWD\\Generic"` (via `RtlCopyMemory` / `memmove`, `0x6c3640`) into `buf` sequentially.
  6. **Append pass:**
     - If `(flags & 0x08) == 0`, appends `"SWD\\GenericRaw\0"` (30 bytes) and advances write cursor by 30 bytes.
     - Unconditionally appends `"SWD\\Generic\0"` (24 bytes) followed by an extra `0x0000` (`u16`) MULTI_SZ list terminator.
     - Sets `status = STATUS_SUCCESS` (`0`).
  7. Unconditionally stores `*out_buffer = buf` (`NULL` on OOM) and returns `status`.
- **Edge cases:** When `multi_sz == NULL` and `flags & 0x08 == 0`, allocates `56` bytes (`0x38`) containing `"SWD\\GenericRaw\0SWD\\Generic\0\0"`. When `multi_sz == NULL` and `flags & 0x08 != 0`, allocates `26` bytes (`0x1a`) containing `"SWD\\Generic\0\0"`.

---

## 4. Clean-Room Verification Checklist
- [x] SHA-256 of `/tmp/flex-corpus/ntoskrnl.exe` verified (`d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`).
- [x] All 20 RVAs absent from `/tmp/pn_fast815_manifest.tsv` (824 entries).
- [x] All 20 RVAs absent from all 21 prior `analysis/specs/NT-BATCH*.md` files (including `NT-BATCH77-0001.md` and deferred `0x39cf00`, `0x4c8640`, `0x4fc6c0`, `0x89a2b0`).
- [x] All 20 RVAs verified `safe=1`, `reason=ok`, `preserve_rax=0` in `/tmp/flex_native_ntoskrnl_v84/fear_native_manifest.tsv`.
- [x] All 20 RVAs verified single-chunk, `flags=[0]`, `chained=0`, `has_handler=0`, zero `.reloc` overlaps, zero DVRT overlaps.
- [x] All 12 external callees verified present in `/tmp/pn_fast815_manifest.tsv` (0 extra helpers required).
- [x] All global RVAs, `.rdata` constants, magic multipliers, `NTSTATUS` codes, and test vectors verified by Python.
- [x] Zero copied pseudocode, zero copied disassembly, zero Rust/Blood implementation code.
