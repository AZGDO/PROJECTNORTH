# NT-BATCH67-0001 — Clean-Room Behavioral Specifications (MDL Advance, Generic AVL Insert/Lookup, Range Search, Custom-CP Upcase, Privilege Append, UTF-8/UTF-16 Conversions, XSTATE Supervisor Feature Locate, Weak Hash-Table Enum, Session Properties, GUID Format, Unicode X65599 Hash, NV Memory Flush, Affinity Copy)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH67-0001` (items `NT-BATCH67-0001`..`NT-BATCH67-0015`, plus 8 co-specced pure/tiny helpers: `0x457d5c`, `0x4869d0`, `0xa3d2c0`, `0x3f2160`, `0x9e3ea0`, `0x40cb80`, `0x3f2218`, `0x5e4ba0`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavior analysis via Apple LLVM `objdump`; `official` noted for WDK-documented prototypes and NTSTATUS contracts; `target-binary-fact` for PE/export/constant-string bytes; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch67`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 15 specced targets (plus all 8 co-specced helpers) have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `total_size = 0xfe60`, 420 parsed `sym=3` sites).
> - **All 15 main targets + all 8 co-specced helpers** have **zero SEH / unwind handlers** (`flags = 0` or `CHAININFO` `flags = 4` only — zero `UNW_FLAG_EHANDLER`, zero `UNW_FLAG_UHANDLER`, zero `/GS` cookies).
> - **Zero targets acquire any lock.**
> - **Includes 2 `safe=0` rescues:** `0x4fc6c0` (`RtlFlushNonVolatileMemory`, manifest reason `raw_priv` due to `clwb`/`clflushopt`/`clflush`) and `0x3f4be0` (`KeCopyAffinityEx2`, manifest reason `calls_custom_abi`, pure 112 B `.pdata` / 53 B manifest leaf with zero calls).
> - **Bonus addendum (§6):** Confirms exact `0x965f10` return-struct byte offsets (`+0x0C StringLen: u32`, `+0x10 Sid: *const SID`) and `QUIRK-SE-0001` (`jns` at `0x4c8682`) for deferred `batch66` target `0x4c8640` (`SeConvertStringSidToSid`).

---

## 1. Summary Matrix

### 1.1 Main 15-Function Roster (**4,230 B `.pdata` / 4,152 B manifest native** — 13 `safe=1` + **2 `safe=0` rescues**, 0 SEH, 0 locks)

| Spec ID | RVA | Export Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast633`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH67-0001` | `0x671740` | `MmAdvanceMdl` | `.text` / 1 ch | **433 B** | 432 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls)**; global byte `0xe3745c` |
| `NT-BATCH67-0002` | `0x3f1fd0` | `RtlInsertElementGenericTableFullAvl` | `.text` / 1 ch | **394 B** | 393 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | `0x3f2160`, `0x6c3640*` (`memmove`), `0x6b77f0` (CFG), `0xa38120`, `0xa7eda0`, `0xb80010` |
| `NT-BATCH67-0003` | `0xa3d090` | `RtlFindRange` | `PAGE` / 1 ch | **371 B** | 370 B | **10 (`GT4`)** | `1` (`ok`) | `{0}` | `0xa3d2c0` (`RtlpIsRangeAvailable`, co-specced) |
| `NT-BATCH67-0004` | `0x78abd0` | `RtlUpcaseUnicodeToCustomCPN` | `PAGE` / 1 ch | **347 B** | 346 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | `0x2c0d70` (`PsGetCurrentSiloGlobals`), `0x40cb80` (`RtlpUpcaseUnicodeChar`, co-specced) |
| `NT-BATCH67-0005` | `0x9e3d50` | `SeAppendPrivileges` | `PAGE` / 1 ch | **327 B** | 326 B | 2 | `1` (`ok`) | `{0}` | `0x6c3640*`, `0x9e3ea0` (`SepAppendPrivileges`, co-specced), `0xb800f0*`, `0xb80870` |
| `NT-BATCH67-0006` | `0x7936e0` | `RtlUnicodeStringToUTF8String` | `PAGE` / 1 ch | 288 B | 287 B | 3 | `1` (`ok`) | `{0}` | `0x457d5c` (co-specced), `0x89a340*` (`RtlUnicodeToUTF8N`), `0xb800f0*`, `0xb80850` |
| `NT-BATCH67-0007` | `0x7935d0` | `RtlUTF8StringToUnicodeString` | `PAGE` / 1 ch | 263 B | 262 B | 3 | `1` (`ok`) | `{0}` | `0x4869d0` (co-specced), `0x89a7b0*` (`RtlUTF8ToUnicodeN`), `0xb800f0*`, `0xb80850` |
| `NT-BATCH67-0008` | `0x3ea570` | `RtlLocateSupervisorFeature` | `.text` / 1 ch | 262 B | 261 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls)**; reads `KUSER_SHARED_DATA` (`0xFFFFF78000000000`) |
| `NT-BATCH67-0009` | `0x3f12c0` | `RtlWeaklyEnumerateEntryHashTable` | `.text` / 1 ch | 261 B | 260 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH67-0010` | `0x78cfd0` | `RtlGetSessionProperties` | `PAGE` / 1 ch | 261 B | 260 B | 2 | `1` (`ok`) | `{0}` | `0x2c0d70`, `0x6c3a40` (`memset`) |
| `NT-BATCH67-0011` | `0x3f2730` | `RtlLookupElementGenericTableFullAvl` | `.text` / 1 ch | 260 B | 259 B | 4 | `1` (`ok`) | `{0}` | `0x6b77f0` (CFG), `0x9a1960`, `0x9babf0`, `0xa22050` |
| `NT-BATCH67-0012` | `0x9db7d0` | `RtlStringFromGUIDEx` | `PAGE` / 1 ch | 259 B | 258 B | 3 | `1` (`ok`) | `{0}` | `0xb800f0*`, `0x5045f0` (`swprintf_s`); fmt string `0xb4b6d0` |
| `NT-BATCH67-0013` | `0x980f80` | `RtlHashUnicodeString` | `PAGE` / 5 ch | 266 B | 260 B | 4 | `1` (`ok`) | `{0, 4}` | `0x2c0d70` |
| `NT-BATCH67-0014` | `0x4fc6c0` | `RtlFlushNonVolatileMemory` | `.text` / 1 ch | 126 B | 125 B | 4 | **`0` (`raw_priv`)** | `{0}` | `0x5e4ba0` (co-specced); globals `0xe0c600`, `0xe0c608` |
| `NT-BATCH67-0015` | `0x3f4be0` | `KeCopyAffinityEx2` | `.text` / 1 ch | 112 B | 53 B | 2 | **`0` (`calls_custom_abi`)** | `{0}` | **None (0 calls, 0 globals)** |

### 1.2 Co-Specced Pure / Tiny Helpers (**2,047 B `.pdata` / 2,036 B manifest native**, all `safe=1`, 0 SEH)

| RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | Role |
|---|---|---|---:|---:|---:|---|
| `0x457d5c` | `sub_140457d5c` (`RtlpUnicodeToUTF8Len`) | `.text` / 2 ch | 662 B | 661 B | 3 | Pure UTF-16→UTF-8 byte-length counter (U+FFFD = 3 B on unpaired surrogates; returns `0` or `0x107`) |
| `0x4869d0` | `sub_1404869d0` (`RtlpUTF8ToUnicodeLen`) | `.text` / 2 ch | 700 B | 699 B | 3 | Pure UTF-8→UTF-16 byte-length counter (U+FFFD = 2 B on invalid sequences; returns `0` or `0x107`) |
| `0xa3d2c0` | `sub_140a3d2c0` (`RtlpIsRangeAvailable`) | `PAGE` / 1 ch | 222 B | 221 B | 9 (`GT4`) | Internal conflict checker called by `0xa3d090` (calls `0xa3d3b0` `RtlGetNextRange` + CFG `0x6b77f0`) |
| `0x3f2160` | `sub_1403f2160` (`RtlpAvlRebalance`) | `.text` / 1 ch | 177 B | 176 B | 1 | Single/double AVL rebalance helper called by `0x3f1fd0` (calls `0x3f2218`) |
| `0x9e3ea0` | `sub_1409e3ea0` (`SepAppendPrivileges`) | `PAGE` / 1 ch | 91 B | 90 B | 3 | Internal `PRIVILEGE_SET` append helper called by `0x9e3d50` (calls `0x6c3640*`) |
| `0x40cb80` | `sub_14040cb80` (`RtlpUpcaseUnicodeChar`) | `.text` / 1 ch | 84 B | 81 B | 2 | Pure ASCII/3-level-trie Unicode upcase leaf called by `0x78abd0` (`0` calls) |
| `0x3f2218` | `sub_1403f2218` (`RtlpAvlPromote`) | `.text` / 1 ch | 78 B | 77 B | 1 | Pure single AVL rotation/promote leaf called by `0x3f2160` (`0` calls) |
| `0x5e4ba0` | `RtlDrainNonVolatileFlush` | `.text` / 1 ch | 33 B | 31 B | 1 | Conditional `sfence` leaf called by `0x4fc6c0` (global `0xe67ad0`) |

*Combined batch67 footprint (15 main + 8 co-specced helpers): **6,277 B `.pdata` / 6,188 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch
- `0x3f1fd0` (`RtlInsertElementGenericTableFullAvl`): **6 args** (2 stack args: `NodeOrParent`, `SearchResult`).
- `0xa3d090` (`RtlFindRange`): **10 args** (6 stack args: `Alignment`, `Flags`, `AttributeAvailableMask`, `Context`, `Callback`, `Start`).
- `0x78abd0` (`RtlUpcaseUnicodeToCustomCPN`): **6 args** (2 stack args: `UnicodeString`, `BytesInUnicodeString`).
- `0xa3d2c0` (`RtlpIsRangeAvailable`, co-specced): **9 args** (5 stack args).

---

## 2. Shared Callees, Global RVAs & Verified NTSTATUS Map

### 2.1 External / Internal Callees

| RVA | In `pn_fast633` | Signature / Role | Used By |
|---|---|---|---|
| `0x6c3640` | **Yes** (`memmove`) | `RtlCopyMemory` / `memmove(dst, src, len)` | `0002`, `0005`, `0x9e3ea0` |
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags, bytes, tag) -> *mut c_void` | `0005`, `0006`, `0007`, `0012` |
| `0x89a340` | **Yes** (`RtlUnicodeToUTF8N`) | `RtlUnicodeToUTF8N(dst, dst_max, out_bytes, src, src_bytes) -> i32` | `0006` |
| `0x89a7b0` | **Yes** (`RtlUTF8ToUnicodeN`) | `RtlUTF8ToUnicodeN(dst, dst_max, out_bytes, src, src_bytes) -> i32` | `0007` |
| `0x2c0d70` | No *(batch63)* | `PsGetCurrentSiloGlobals() -> *const SiloGlobals` (`+0x4b0`: upcase trie, `+0x508`: session info) | `0004`, `0010`, `0013` |
| `0x6c3a40` | No | `memset(dst, val, len)` | `0010` |
| `0x5045f0` | No | `swprintf_s(buf, cch_count, fmt, ...)` | `0012` |
| `0xb80010` | No | `ExAllocatePoolWithTag(pool_type, bytes, tag)` *(devirt target)* | `0002` |
| `0xb80870` | No | `ExFreePoolWithTag(ptr, tag)` | `0005` |
| `0xb80850` | No | `ExFreePool(ptr)` | `0006`, `0007` |
| `0x6b77f0` | No *(CFG)* | `_guard_dispatch_icall` (indirect call via `rax`) | `0002`, `0011`, `0xa3d2c0` |
| `0xa3d3b0` | No | `RtlGetNextRange(iterator, range_out, move_forward)` | `0xa3d2c0` |
| `0x5e4ba0` | No *(co-specced)* | `RtlDrainNonVolatileFlush(nv_token)` | `0014` |
| `0xa38120`, `0xa7eda0` | No *(devirt)* | CFG-devirtualized `AllocateRoutine` targets (`0xa38120` uses pool tag `0x706e50..` `'Pnp.'`) | `0002` |
| `0x9a1960`, `0x9babf0`, `0xa22050` | No *(devirt)* | CFG-devirtualized `CompareRoutine` targets | `0011` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Type / Init Value | Meaning | Used By |
|---|---|---|---|
| `0xe3745c` | `u8` (`0x00`, `.data`) | Flag byte set unconditionally to `1` on valid `MmAdvanceMdl` call | `0001` |
| `0xb4b6d0` | UTF-16LE NUL-terminated | `"{%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}"` | `0012` |
| `0xe0c600` | `u32` (`0x01`, `.data`) | NV flush mode: `2` = `clwb`, `3` = `clflushopt`, else `clflush` | `0014` |
| `0xe0c608` | `u64` (`0x40`, `.data`) | NV cache-line flush stride in bytes (default `64`) | `0014` |
| `0xe67ad0` | `u8` (`0x1C`, `.data`) | Non-zero enables `sfence` in `RtlDrainNonVolatileFlush` | `0x5e4ba0` |
| `0xFFFFF780000003EC` | `u32` (`KUSER_SHARED_DATA`) | `XState` control flags (bit `0x2` = compaction enabled) | `0008` |
| `0xFFFFF780000005F0` | `u64` (`KUSER_SHARED_DATA`) | `XState.EnabledSupervisorFeatures` | `0008` |
| `0xFFFFF780000005F8` | `u64` (`KUSER_SHARED_DATA`) | `XState.AlignedFeatures` (64-byte alignment mask) | `0008` |
| `0xFFFFF78000000604` | `[u32; 64]` (`KUSER_SHARED_DATA`) | `XState.Features[i].Size` (4-byte stride indexed by feature ID `i`; e.g., `i = 2` at `0x60C`) | `0008` |

### 2.3 Python-Verified NTSTATUS Constants (cross-checked against `0x31560`/`0x32030`)

| Constant | Hex | Win32 (`RtlNtStatusToDosErrorNoTeb`) |
|---|---|---:|
| `STATUS_SUCCESS` | `0x00000000` | `0` |
| `STATUS_SOME_NOT_MAPPED` | `0x00000107` | `1301` |
| `STATUS_BUFFER_OVERFLOW` | `0x80000005` | `234` |
| `STATUS_UNSUCCESSFUL` | `0xC0000001` | `31` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `87` |
| `STATUS_NO_MEMORY` | `0xC0000017` | `8` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | `122` |
| `STATUS_INVALID_SID` | `0xC0000078` | `1337` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `1450` |
| `STATUS_INVALID_PARAMETER_2` | `0xC00000F0` | `87` |

---

## 3. Group 1 — MDL, Generic AVL Table, Range List, XSTATE & Hash Table

### 3.1 `NT-BATCH67-0001` — `0x671740` (`MmAdvanceMdl`)
- **Prototype (`official`, 2 args):**
  `MmAdvanceMdl(mdl: *mut MDL, number_of_bytes_to_advance: u32) -> i32`
- **Relevant `MDL` layout:**
  - `+0x0A`: `MdlFlags: u16` (bit `0x0001` = `MDL_MAPPED_TO_SYSTEM_VA`, bit `0x0200` = rotated/extra-PTEs sentinel flag)
  - `+0x18`: `MappedSystemVa: u64`
  - `+0x20`: `StartVa: u64`
  - `+0x28`: `ByteCount: u32`
  - `+0x2C`: `ByteOffset: u32`
  - `+0x30`: `PfnArray: [u64; ...]` (high bit `0x8000_0000_0000_0000` marks the rotated-tail sentinel entry)
- **Behavior & exact validation order:**
  1. If `number_of_bytes_to_advance >= mdl.ByteCount` (unsigned `u32`): return `0xC00000F0` (`STATUS_INVALID_PARAMETER_2`) without modifying `mdl` or global `0xe3745c`.
  2. Write `1u8` to global `0xe3745c`.
  3. Compute initial `page_count = ((((mdl.StartVa as u32).wrapping_add(mdl.ByteOffset) & 0xFFF) as u64) + (mdl.ByteCount as u64) + 0xFFF) >> 12`. Set `pages_to_advance = 0u32`.
  4. If `mdl.ByteOffset != 0`:
     - Let `rem = 0x1000 - mdl.ByteOffset`.
     - If `advance < rem`: `ByteCount -= advance`, `ByteOffset += advance`; if `MdlFlags & 1 != 0`, `MappedSystemVa += advance as u64`; return `0`.
     - Else: `StartVa += 0x1000`, `ByteCount -= rem`, `advance -= rem`, `ByteOffset = 0`; if `MdlFlags & 1 != 0`, `MappedSystemVa += rem as u64`; `pages_to_advance = 1`.
  5. If `advance != 0`:
     - `ByteCount -= advance`, `ByteOffset = advance & 0xFFF`, `full_pages = advance >> 12`, `pages_to_advance += full_pages`, `StartVa += (full_pages as u64) << 12`; if `MdlFlags & 1 != 0`, `MappedSystemVa += advance as u64`.
  6. If `pages_to_advance != 0`:
     - If `MdlFlags & 0x200 != 0`: scan forward from `PfnArray[page_count]`, incrementing `page_count` on each entry until encountering one with bit 63 set (`(entry as i64) < 0`); `page_count` is incremented past that sentinel so it equals the total array length including the sentinel.
     - Repeat `pages_to_advance` times (if `page_count != 0`): save `first = PfnArray[0]`; for `i in 0..(page_count - 1)` set `PfnArray[i] = PfnArray[i + 1] & 0x7FFF_FFFF_FFFF_FFFF`; set `PfnArray[page_count - 1] = first | 0x8000_0000_0000_0000`.
     - If `MdlFlags & 0x200 == 0`: set `MdlFlags |= 0x200`.
  7. Return `0x00000000` (`STATUS_SUCCESS`).
- **Python-verified vectors:**
  - `(flags=0x1, mva=0x10000, sva=0x10000, bc=0x200, bo=0, pfns=[0x10], adv=0x200)` → `0xC00000F0`, untouched, `g=0`.
  - `(flags=0x1, mva=0x10000, sva=0x10000, bc=0x200, bo=0, pfns=[0x10], adv=0x201)` → `0xC00000F0`, untouched, `g=0`.
  - `(flags=0x1, mva=0x10100, sva=0x10000, bc=0x1000, bo=0x100, pfns=[0xA,0xB], adv=0x200)` → `0`, `flags=0x1`, `mva=0x10300`, `sva=0x10000`, `bc=0xE00`, `bo=0x300`, `pfns=[0xA,0xB]`, `g=1`.
  - Same with `flags=0x0` → `mva` stays `0x10100`.
  - `(flags=0x1, mva=0x10F00, sva=0x10000, bc=0x2000, bo=0xF00, pfns=[0x10,0x20,0x30], adv=0x200)` → `0`, `flags=0x201`, `mva=0x11100`, `sva=0x11000`, `bc=0x1E00`, `bo=0x100`, `pfns=[0x20,0x30,0x8000000000000010]`, `g=1`.
  - `(flags=0x1, mva=0x20000, sva=0x20000, bc=0x3000, bo=0, pfns=[0x1,0x2,0x3], adv=0x1200)` → `0`, `flags=0x201`, `mva=0x21200`, `sva=0x21000`, `bc=0x1E00`, `bo=0x200`, `pfns=[0x2,0x3,0x8000000000000001]`, `g=1`.
  - `(flags=0x201, mva=0x20000, sva=0x20000, bc=0x2000, bo=0, pfns=[0x2,0x3,0x4,0x8000000000000001], adv=0x1000)` → `0`, `flags=0x201`, `mva=0x21000`, `sva=0x21000`, `bc=0x1000`, `bo=0`, `pfns=[0x3,0x4,0x1,0x8000000000000002]`, `g=1`.
  - `(flags=0x1, mva=0x20000, sva=0x20000, bc=0x2000, bo=0, pfns=[0x1,0x2], adv=0)` → `0`, fields unchanged, `g=1`.

### 3.2 `NT-BATCH67-0002` — `0x3f1fd0` (`RtlInsertElementGenericTableFullAvl`) & Co-Specced `0x3f2160` / `0x3f2218`
- **Prototype (`official`, 6 args — `GT4`):**
  `RtlInsertElementGenericTableFullAvl(table: *mut RTL_AVL_TABLE, buffer: *const c_void, buffer_size: u32, new_element: *mut bool, node_or_parent: *mut c_void, search_result: u32) -> *mut c_void`
- **Relevant layouts:**
  - `RTL_BALANCED_LINKS` (32 B): `+0x00 Parent`, `+0x08 LeftChild`, `+0x10 RightChild`, `+0x18 Balance: i8` (`-1`, `0`, `+1`), `+0x20` element payload.
  - `RTL_AVL_TABLE`: `+0x00 BalancedRoot` (`+0x10 RightChild` = tree root, `+0x18` root sentinel balance byte), `+0x20 RestartKey: *mut c_void`, `+0x28 DeleteCount: u32`, `+0x2C NumberGenericTableElements: u32`, `+0x30 DepthOfTree: u32`, `+0x48 CompareRoutine`, `+0x50 AllocateRoutine`.
  - `search_result`: `0` = `TableEmptyTree`, `1` = `TableFoundNode`, `2` = `TableInsertAsLeft`, `3` = `TableInsertAsRight`.
- **Behavior:**
  1. If `search_result == 1` (`TableFoundNode`): set `node = node_or_parent`; do not allocate, copy, or rebalance; skip to step 6.
  2. Check overflow: `alloc_bytes = buffer_size.wrapping_add(0x20)`; if `alloc_bytes < buffer_size`: set `*new_element = false` (if non-NULL) and return `NULL`.
  3. Allocate `node = AllocateRoutine(table, alloc_bytes)` (direct fast-path compare against `0xa38120`, `0xa7eda0`, `0xb80010`, else CFG `0x6b77f0`). If `NULL`: set `*new_element = false` (if non-NULL) and return `NULL`.
  4. Zero first 32 bytes (`RTL_BALANCED_LINKS`), increment `table.NumberGenericTableElements`.
  5. Link node:
     - If `search_result == 0`: set `table.BalancedRoot.RightChild = node`, `node.Parent = &table.BalancedRoot`, `table.DepthOfTree = 1`.
     - Else: attach `node` as `LeftChild` (`search_result == 2`) or `RightChild` (otherwise) of `parent = node_or_parent`, set `node.Parent = parent`, set `table.BalancedRoot.Balance = -1` (sentinel). Walk upward from `node`/`parent`:
       - Direction `d = if cur == cur_parent.LeftChild { -1i8 } else { +1i8 }`.
       - If `cur_parent.Balance == 0`: set `cur_parent.Balance = d`, advance `cur = cur_parent`, `cur_parent = cur_parent.Parent`, repeat.
       - Else if `cur_parent.Balance == d`: call `0x3f2160(cur_parent)` (`RtlpAvlRebalance`, which calls `0x3f2218` `RtlpAvlPromote` for single LL/RR or double LR/RL rotation).
       - Else (`cur_parent.Balance == -d`): set `cur_parent.Balance = 0`. If `table.BalancedRoot.Balance == 0`, increment `table.DepthOfTree`.
     - Copy `buffer_size` bytes from `buffer` to `node + 0x20` via `memmove` (`0x6c3640*`).
  6. If `new_element != NULL`: write `search_result != 1`.
  7. Zero `table.DeleteCount` and `table.RestartKey`. Return `node + 0x20`.
- **Co-specced helpers:**
  - `0x3f2160` (`RtlpAvlRebalance`, 177 B, `safe=1`): handles LL/RR single rotation (clears both balances, returns `0`), LR/RL double rotation (promotes grandchild twice, updates balances per grandchild sign, returns `0`), and delete-case zero-balance child rotation (sets child balance `-d`, returns `1`).
  - `0x3f2218` (`RtlpAvlPromote`, 78 B, `safe=1`, 0 calls): rotates `node` up over its parent, reparents inner subtree if non-NULL, updates grandparent child link and `node.Parent`.

### 3.3 `NT-BATCH67-0003` — `0xa3d090` (`RtlFindRange`) & Co-Specced `0xa3d2c0`
- **Prototype (`official`, 10 args — `GT4`):**
  `RtlFindRange(range_list: *const RTL_RANGE_LIST, minimum: u64, maximum: u64, length: u64, alignment: u64, flags: u8, attr_available_mask: u8, context: *mut c_void, callback: Option<PRTL_CONFLICT_RANGE_CALLBACK>, start_out: *mut u64) -> i32`
- **Behavior & exact validation order:**
  1. Compute initial aligned candidate from the top downward: `start = (maximum.wrapping_sub(length)).wrapping_add(1)`; `start -= start % alignment` *(unsigned 64-bit `div`; **`QUIRK-RTL-0002`**: executed **before** checking `alignment == 0`, so `alignment == 0` faults `#DE` instead of returning `0xC000000D`)*.
  2. Validate (any failure returns `0xC000000D`, `STATUS_INVALID_PARAMETER`):
     - `minimum > maximum`
     - `(maximum - minimum) < (length - 1)` (unsigned)
     - `minimum.wrapping_add(alignment) < minimum` (overflow check)
     - `start < minimum`
     - `length == 0`
     - `alignment == 0`
  3. Initialize a backward `RTL_RANGE_LIST_ITERATOR` (starting at tail entry `range_list.Blink - 0x28`, handling merged-range wrapper bit `0x01` at `+0x22`). `shared_ok = flags & 1`, `null_conflict_ok = flags & 2`.
  4. Loop while `start >= minimum`:
     - `end = start + (length - 1)`.
     - Call `avail = 0xa3d2c0(&iter, start, end, attr_available_mask, shared_ok, null_conflict_ok, 0 /* backward */, context, callback)` (`RtlpIsRangeAvailable`).
     - If `avail != 0`: write `*start_out = start` and return `0x00000000` (`STATUS_SUCCESS`).
     - Advance candidate below the conflicting range's `Start` (`conf = iter.Current.Start`): compute `next = conf.wrapping_sub(length)`. If `next > conf` (underflow): return `0xC0000001` (`STATUS_UNSUCCESSFUL`). Align `next -= next % alignment`. If `next < minimum`: return `0xC0000001`. Set `start = next` and continue.
- **Python-verified initial alignment vectors:**
  - `(min=0x0, max=0x1000, len=0x100, align=0x100)` → `init_start=0xF00, init_end=0xFFF`.
  - `(min=0x100, max=0x1050, len=0x100, align=0x100)` → `init_start=0xF00, init_end=0xFFF`.
  - `(min=0x1000, max=0x10FF, len=0x100, align=0x200)` → `init_start=0x1000, init_end=0x10FF`.
  - `(min=0x1000, max=0x0FFF, len=0x100, align=0x100)` → `0xC000000D`.
- **Co-specced `0xa3d2c0` (`RtlpIsRangeAvailable`, 222 B, `safe=1`):** walks ranges via `0xa3d3b0` (`RtlGetNextRange`) checking overlap (`range.Start <= end && range.End >= start`), honoring `shared_ok` (entry byte `+0x21` bit `0x01`), `attr_available_mask` (`range.Attributes` at `+0x20`), `null_conflict_ok` (`range.Owner` at `+0x18`), and optional conflict callback (via CFG `0x6b77f0`).

### 3.4 `NT-BATCH67-0008` — `0x3ea570` (`RtlLocateSupervisorFeature`)
- **Prototype (`official`, 3 args):**
  `RtlLocateSupervisorFeature(xstate_header: *const XSTATE_CONFIGURATION_OR_HEADER, feature_id: u32, length_out: *mut u32) -> *const c_void`
  *(`xstate_header`: `+0x00 Mask: u64`, `+0x08 CompactionMask: u64`.)*
- **Behavior (0 calls, reads `KUSER_SHARED_DATA`):**
  1. If `feature_id < 2 || feature_id > 63`: return `NULL`.
  2. `bit = 1u64 << feature_id`.
  3. If `(KUSER_SHARED_DATA[0x5F0] & bit) == 0` (`EnabledSupervisorFeatures`): return `NULL`.
  4. If `(KUSER_SHARED_DATA[0x3EC] & 2) == 0` (compaction not enabled): return `NULL`.
  5. If `(xstate_header.CompactionMask as i64) >= 0` (bit 63 clear, non-compacted format): return `NULL`.
  6. If `((xstate_header.Mask & xstate_header.CompactionMask) & bit) == 0`: return `NULL`.
  7. Initialize `offset = 0x40u32`. For `i in 2..feature_id`:
     - If `(xstate_header.CompactionMask & (1u64 << i)) != 0`:
       - If `(KUSER_SHARED_DATA[0x5F8] & (1u64 << i)) != 0` (`AlignedFeatures`): `offset = (offset + 0x3F) & !0x3F`.
       - `offset += *(u32*)(KUSER_SHARED_DATA + 0x604 + i * 4)`.
  8. If `(KUSER_SHARED_DATA[0x5F8] & bit) != 0`: `offset = (offset + 0x3F) & !0x3F`.
  9. If `length_out != NULL`: `*length_out = *(u32*)(KUSER_SHARED_DATA + 0x604 + feature_id * 4)`.
  10. Return `(xstate_header as *const u8).add(offset as usize)`.
- **Python-verified vectors** (`sizes = {2: 0x100, 11: 0x10, 12: 0x18}`):
  - `feature_id = 1` → `NULL`.
  - `feature_id = 12`, bit 63 clear in `CompactionMask` → `NULL`.
  - `feature_id = 12`, `KUSER_SHARED_DATA[0x3EC] & 2 == 0` → `NULL`.
  - `feature_id = 11` (AVX + CET_U present) → `offset = 320 (0x140)`, `length = 16`.
  - `feature_id = 12` (unaligned) → `offset = 336 (0x150)`, `length = 24`.
  - `feature_id = 12` (`AlignedFeatures` bit 12 set) → `offset = 384 (0x180)`, `length = 24`.
  - `feature_id = 12` (AVX bit 2 absent in `CompactionMask`) → `offset = 80 (0x50)`, `length = 24`.

### 3.5 `NT-BATCH67-0009` — `0x3f12c0` (`RtlWeaklyEnumerateEntryHashTable`)
- **Prototype (`official`, 2 args):**
  `RtlWeaklyEnumerateEntryHashTable(hash_table: *mut RTL_DYNAMIC_HASH_TABLE, enumerator: *mut RTL_DYNAMIC_HASH_TABLE_ENUMERATOR) -> *mut RTL_DYNAMIC_HASH_TABLE_ENTRY`
- **Relevant layouts:** Same as `NT-BATCH66-0012` (`0x43c250` / `0x3f1010`):
  - `hash_table`: `+0x08 TableSize: u32`, `+0x18 NonEmptyBuckets: u32`, `+0x20 Directory: *mut LIST_ENTRY` (1-level if `TableSize <= 0x80`, else 2-level indexed by `msb = bsr(idx + 0x80)`, `dir = Directory[msb - 7]`, `sub = (idx + 0x80) ^ (1 << msb)`).
  - `enumerator`: `+0x00 Link: LIST_ENTRY`, `+0x10 Signature: u64` (sentinel `0`), `+0x18 ChainHead: *mut LIST_ENTRY`, `+0x20 BucketIndex: u32`.
- **Behavior (0 calls, 0 globals):**
  1. Starting at `idx = enumerator.BucketIndex`, loop while `idx < hash_table.TableSize`:
     - On the initial bucket (`idx == enumerator.BucketIndex`): use `chain_head = enumerator.ChainHead`, `cur = enumerator.Link.Flink`.
     - On subsequent buckets: resolve `chain_head = bucket_ptr(hash_table, idx)`, `cur = chain_head.Flink`.
     - Advance `cur` while `cur != chain_head`: if `cur.Signature != 0`, **entry found**; else `cur = cur.Flink`.
     - If no non-sentinel entry found in this bucket, increment `idx` and continue.
  2. If loop exhausts all buckets: return `NULL` (leaving `enumerator` in place).
  3. On match `cur` in bucket `idx` with `chain_head`:
     - Unlink `enumerator.Link` with integrity check (`link.Flink.Blink == link && link.Blink.Flink == link`, else `int 0x29` `FAST_FAIL_CORRUPT_LIST_ENTRY = 3`).
     - If `enumerator.ChainHead != chain_head`: if old `ChainHead` is now empty (`old.Flink == old`), decrement `hash_table.NonEmptyBuckets`; if new `chain_head` was empty (`chain_head.Flink == chain_head`), increment `hash_table.NonEmptyBuckets`.
     - Update `enumerator.BucketIndex = idx`, `enumerator.ChainHead = chain_head`.
     - Insert `enumerator.Link` immediately **after** `cur` (checking `cur.Flink.Blink == cur`, else `fastfail(3)`).
     - Return `cur`.

### 3.6 `NT-BATCH67-0011` — `0x3f2730` (`RtlLookupElementGenericTableFullAvl`)
- **Prototype (`official`, 4 args):**
  `RtlLookupElementGenericTableFullAvl(table: *const RTL_AVL_TABLE, buffer: *const c_void, node_or_parent: *mut *mut RTL_BALANCED_LINKS, search_result: *mut u32) -> *mut c_void`
- **Behavior:**
  1. If `table.NumberGenericTableElements == 0` (`+0x2C`): write `*search_result = 0` (`TableEmptyTree`) and return `NULL`.
  2. Start at `cur = table.BalancedRoot.RightChild` (`+0x10`). Loop:
     - Call `cmp = CompareRoutine(table, buffer, cur + 0x20)` (fast-path direct compares against devirtualized targets `0x9a1960`, `0x9babf0`, `0xa22050`, else CFG `0x6b77f0`).
     - If `cmp == 0` (`GenericLessThan`): if `cur.LeftChild != NULL`, `cur = cur.LeftChild` and continue; else write `*node_or_parent = cur`, `*search_result = 2` (`TableInsertAsLeft`), return `NULL`.
     - Else if `cmp == 1` (`GenericGreaterThan`): if `cur.RightChild != NULL`, `cur = cur.RightChild` and continue; else write `*node_or_parent = cur`, `*search_result = 3` (`TableInsertAsRight`), return `NULL`.
     - Else (`GenericEqual`): write `*node_or_parent = cur`, `*search_result = 1` (`TableFoundNode`), return `cur + 0x20`.

---

## 4. Group 2 — Unicode, Custom Code Page, UTF-8, GUID & String Hashing

### 4.1 `NT-BATCH67-0004` — `0x78abd0` (`RtlUpcaseUnicodeToCustomCPN`) & Co-Specced `0x40cb80`
- **Prototype (`official`, 6 args — `GT4`):**
  `RtlUpcaseUnicodeToCustomCPN(custom_cp: *const CPTABLEINFO, custom_string: *mut u8, max_bytes_custom: u32, bytes_in_custom: *mut u32, unicode_string: *const u16, bytes_in_unicode: u32) -> i32`
- **Relevant `CPTABLEINFO` offsets:** `+0x0C DBCSCodePage: u16`, `+0x20 WideCharTable: *const u16`, `+0x28 MultiByteTable: *const u8 / *const u16`, `+0x38 DBCSOffsets: *const u16`.
- **Co-specced `0x40cb80` (`RtlpUpcaseUnicodeChar`, 84 B, `safe=1`, 0 calls):**
  - If `0x0061 <= ch <= 0x007A`: return `ch - 0x20`.
  - If `upcase_trie == NULL || ch < 0x00C0`: return `ch`.
  - Else 3-level trie delta lookup: `d = trie[ch >> 8]`; `d = trie[d + ((ch >> 4) & 0xF)]`; return `ch.wrapping_add(trie[d + (ch & 0xF)])`.
- **Behavior:**
  1. Fetch `upcase_trie = *(PsGetCurrentSiloGlobals() + 0x4B0)` (`0x2c0d70`).
  2. `u16_count = bytes_in_unicode >> 1`.
  3. **SBCS path (`DBCSCodePage == 0`):**
     - `out_count = min(u16_count, max_bytes_custom)`.
     - If `bytes_in_custom != NULL`: write `out_count`.
     - For each `wc` in first `out_count` UTF-16 code units: `mb = MultiByteTable_u8[wc]`, `roundtrip = WideCharTable[mb]`, `up = 0x40cb80(upcase_trie, roundtrip)`, write `MultiByteTable_u8[up]` to `custom_string[i]`.
     - Return `0x80000005` (`STATUS_BUFFER_OVERFLOW`) if `max_bytes_custom < u16_count`, else `0`.
  4. **DBCS path (`DBCSCodePage != 0`):**
     - Loop while `rem_in > 0 && rem_out > 0`:
       - Read `wc = *src++`; `code = MultiByteTable_u16[wc]`.
       - `lead_off = DBCSOffsets[code >> 8]`; `roundtrip = if lead_off != 0 { DBCSOffsets[lead_off + (code & 0xFF)] } else { WideCharTable[code & 0xFF] }`.
       - `up = 0x40cb80(upcase_trie, roundtrip)`; `out_code = MultiByteTable_u16[up]`.
       - If `(out_code >> 8) != 0`: if `rem_out < 2`, stop (leaving `rem_in > 0`, `rem_out` decremented); else emit `(out_code >> 8) as u8`, `(out_code & 0xFF) as u8`, `rem_out -= 2`.
       - Else: emit `(out_code & 0xFF) as u8`, `rem_out -= 1`.
       - `rem_in -= 1`.
     - If `bytes_in_custom != NULL`: write bytes emitted.
     - Return `0x80000005` (`STATUS_BUFFER_OVERFLOW`) if `rem_out < rem_in` (unsigned borrow flag after loop), else `0`.

### 4.2 `NT-BATCH67-0006` — `0x7936e0` (`RtlUnicodeStringToUTF8String`) & Co-Specced `0x457d5c`
- **Prototype (`official`, 3 args):**
  `RtlUnicodeStringToUTF8String(dest: *mut UTF8_STRING, src: *const UNICODE_STRING, allocate_dest: bool) -> i32`
- **Behavior:**
  1. Call `st = 0x457d5c(src.Buffer, src.Length, &utf8_bytes)` (`RtlpUnicodeToUTF8Len` — counts UTF-8 bytes replacing unpaired surrogates with U+FFFD [3 bytes]; returns `0` or `0x107` `STATUS_SOME_NOT_MAPPED`). If `st < 0`: return `st`. *(Note: `0x107` is non-negative and ignored here.)*
  2. `needed = utf8_bytes + 1` (for NUL terminator). If `needed > 0xFFFF`: return `0xC00000F0` (`STATUS_INVALID_PARAMETER_2`).
  3. If `allocate_dest`:
     - `buf = ExAllocatePool2(0x100, needed, 0x67727453 /* 'Strg' */)`. If `NULL`: return `0xC0000017` (`STATUS_NO_MEMORY`).
     - Set `dest.Buffer = buf`, `dest.MaximumLength = needed as u16`.
  4. Else (`!allocate_dest`):
     - If `needed > dest.MaximumLength as u32`: if `dest.MaximumLength == 0`, return `0x80000005` (`STATUS_BUFFER_OVERFLOW`) immediately; else set `truncated = true`.
  5. Call `st = RtlUnicodeToUTF8N(dest.Buffer, (dest.MaximumLength as u32) - 1, &written, src.Buffer, src.Length as u32)` (`0x89a340*`).
  6. If `st < 0`: if `allocate_dest`, call `ExFreePool(dest.Buffer)` (`0xb80850`), set `dest.Buffer = NULL`, `dest.MaximumLength = 0`; return `st`.
  7. Write `0u8` NUL terminator at `dest.Buffer[written]`, set `dest.Length = written as u16`.
  8. Return `0x80000005` (`STATUS_BUFFER_OVERFLOW`) if `truncated`, else `st`.
- **Python-verified sizing vectors:**
  - `""` → `utf8_bytes = 0`, `needed = 1`.
  - `"Hello"` → `utf8_bytes = 5`, `needed = 6`.
  - `"é"` (U+00E9) → `utf8_bytes = 2`, `needed = 3`.
  - `"中"` (U+4E2D) → `utf8_bytes = 3`, `needed = 4`.
  - `"😀"` (U+1F600, surrogate pair) → `utf8_bytes = 4`, `needed = 5`.

### 4.3 `NT-BATCH67-0007` — `0x7935d0` (`RtlUTF8StringToUnicodeString`) & Co-Specced `0x4869d0`
- **Prototype (`official`, 3 args):**
  `RtlUTF8StringToUnicodeString(dest: *mut UNICODE_STRING, src: *const UTF8_STRING, allocate_dest: bool) -> i32`
- **Behavior:**
  1. Call `st = 0x4869d0(src.Buffer, src.Length, &utf16_bytes)` (`RtlpUTF8ToUnicodeLen` — counts UTF-16 byte length replacing invalid UTF-8 sequences with U+FFFD [2 bytes]; returns `0` or `0x107`). If `st < 0`: return `st`.
  2. `needed = utf16_bytes + 2` (for UTF-16 NUL terminator). If `needed > 0xFFFE`: return `0xC00000F0` (`STATUS_INVALID_PARAMETER_2`).
  3. If `allocate_dest`:
     - `buf = ExAllocatePool2(0x100, needed, 0x67727453 /* 'Strg' */)`. If `NULL`: return `0xC0000017` (`STATUS_NO_MEMORY`).
     - Set `dest.Buffer = buf`, `dest.MaximumLength = needed as u16`.
  4. Else if `needed > dest.MaximumLength as u32`: return `0x80000005` (`STATUS_BUFFER_OVERFLOW`) immediately **without** calling `RtlUTF8ToUnicodeN` (no partial copy).
  5. Call `st = RtlUTF8ToUnicodeN(dest.Buffer, dest.MaximumLength as u32, &written, src.Buffer, src.Length as u32)` (`0x89a7b0*`).
  6. If `st < 0`: if `allocate_dest`, call `ExFreePool(dest.Buffer)`, set `dest.Buffer = NULL`, `dest.MaximumLength = 0`; return `st`.
  7. Set `dest.Length = written as u16`. If `written >= dest.MaximumLength as u32`: return `0x80000005`.
  8. Write `0u16` NUL terminator at `dest.Buffer[written / 2]` and return `0x00000000`.
- **Python-verified sizing vectors:**
  - `""` → `utf16_bytes = 0`, `needed = 2`.
  - `"Hello"` → `utf16_bytes = 10`, `needed = 12`.
  - `"é"` → `utf16_bytes = 2`, `needed = 4`.
  - `"中"` → `utf16_bytes = 2`, `needed = 4`.
  - `"😀"` → `utf16_bytes = 4`, `needed = 6`.

### 4.4 `NT-BATCH67-0012` — `0x9db7d0` (`RtlStringFromGUIDEx`)
- **Prototype (`official`, 3 args):**
  `RtlStringFromGUIDEx(guid: *const GUID, guid_string: *mut UNICODE_STRING, allocate_dest: bool) -> i32`
- **Behavior:**
  1. Required byte size is `0x4E` (78 B = 38 UTF-16 characters + NUL).
  2. If `allocate_dest`:
     - Set `guid_string.MaximumLength = 0x4E`.
     - `buf = ExAllocatePool2(0x100, 0x4E, 0x67727453 /* 'Strg' */)`. If `NULL`: return `0xC0000017` (`STATUS_NO_MEMORY`).
     - Set `guid_string.Buffer = buf`.
  3. Else if `guid_string.MaximumLength < 0x4E`: return `0xC0000023` (`STATUS_BUFFER_TOO_SMALL`).
  4. Set `guid_string.Length = 0x4C` (76 B).
  5. Format `guid` (`Data1: u32, Data2: u16, Data3: u16, Data4: [u8; 8]`) via `swprintf_s(guid_string.Buffer, guid_string.MaximumLength / 2, fmt_0xb4b6d0, ...)` using lowercase format `"{%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}"` (`0xb4b6d0`).
  6. Return `0x00000000` (`STATUS_SUCCESS`) unconditionally (does not check `swprintf_s` return value).
- **Python-verified vector:**
  - `GUID(0x12345678, 0x9ABC, 0xDEF0, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])` → `"{12345678-9abc-def0-1122-334455667788}"`, `Length = 0x4C (76)`, `MaxLength = 0x4E (78)`.

### 4.5 `NT-BATCH67-0013` — `0x980f80` (`RtlHashUnicodeString`)
- **Prototype (`official`, 4 args):**
  `RtlHashUnicodeString(string: *const UNICODE_STRING, case_insensitive: bool, hash_algorithm: u32, hash_value: *mut u32) -> i32`
- **Behavior (5 `.pdata` chunks, `flags = {0, 4}`, no SEH):**
  1. Fetch `upcase_trie = *(PsGetCurrentSiloGlobals() + 0x4B0)` (`0x2c0d70`).
  2. If `string == NULL || hash_value == NULL`: return `0xC000000D` (`STATUS_INVALID_PARAMETER`).
  3. Initialize `*hash_value = 0`.
  4. If `hash_algorithm != 0 && hash_algorithm != 1` (`HASH_STRING_ALGORITHM_DEFAULT` or `HASH_STRING_ALGORITHM_X65599`): return `0xC000000D`. *(Both `0` and `1` select the X65599 hash.)*
  5. Compute `h = 0u32` over `string.Length / 2` UTF-16 code units `ch`:
     - If `case_insensitive`: if `0x0061 <= ch <= 0x007A`, `ch -= 0x20`; else if `upcase_trie != NULL && ch >= 0x00C0`, apply the same 3-level trie delta lookup as `0x40cb80`.
     - `h = h.wrapping_mul(0x0001_003F).wrapping_add(ch as u32)`.
  6. Write `*hash_value = h`; return `0x00000000` (`STATUS_SUCCESS`).
- **Python-verified vectors:**
  - `("", false, 0)` → `status = 0`, `hash = 0x00000000`
  - `("abc", false, 0)` → `status = 0`, `hash = 0x3025F862`
  - `("abc", true, 0)` → `status = 0`, `hash = 0x20440042`
  - `("ABC", false, 1)` → `status = 0`, `hash = 0x20440042`
  - `("NtCreateFile", true, 1)` → `status = 0`, `hash = 0x778A657E`
  - `("System32", false, 0)` → `status = 0`, `hash = 0x672219AE`
  - `("System32", true, 0)` → `status = 0`, `hash = 0x7E10398E`
  - `("a", false, 2)` → `status = 0xC000000D` (`*hash_value` zeroed)

---

## 5. Group 3 — Security Privileges, Session Properties & `safe=0` Rescues

### 5.1 `NT-BATCH67-0005` — `0x9e3d50` (`SeAppendPrivileges`) & Co-Specced `0x9e3ea0`
- **Prototype (`official`, 2 args):**
  `SeAppendPrivileges(access_state: *mut ACCESS_STATE, privileges: *const PRIVILEGE_SET) -> i32`
- **Relevant layouts:**
  - `ACCESS_STATE`: `+0x0B PrivilegesAllocated: u8`, `+0x48 AuxData: *mut AUX_ACCESS_DATA`.
  - `AUX_ACCESS_DATA`: `+0x00 PrivilegesUsed: *mut PRIVILEGE_SET`.
  - `PRIVILEGE_SET`: `+0x00 PrivilegeCount: u32`, `+0x04 Control: u32`, `+0x08 Privilege: [LUID_AND_ATTRIBUTES; ...]` (12 B per entry). Helper `ps_bytes(ps) = if ps == NULL { 0 } else if ps.PrivilegeCount == 0 { 8 } else { 8 + ps.PrivilegeCount * 12 }`.
- **Behavior:**
  1. Load `pp_cur = &(*(access_state.AuxData)).PrivilegesUsed`, `cur = *pp_cur`, `old_cnt = cur.PrivilegeCount`, `add_cnt = privileges.PrivilegeCount`.
  2. **Fast path (`old_cnt.wrapping_add(add_cnt) <= 3`):**
     - Copy `add_cnt * 12` bytes from `&privileges.Privilege[0]` to `(cur as *mut u8).add(ps_bytes(cur))` via `memmove` (`0x6c3640*`).
     - `cur.PrivilegeCount += add_cnt`; return `0x00000000`.
  3. **Slow path (`old_cnt.wrapping_add(add_cnt) > 3`):**
     - `alloc_size = ps_bytes(privileges) + ps_bytes(cur)` (**`QUIRK-SE-0003`**: over-allocates by 8 B when `cur != NULL` because the 8-byte header is counted in both terms; harmless, exact binary behavior).
     - `new_ps = ExAllocatePool2(0x100, alloc_size, 0x72506553 /* 'SePr' */)`. If `NULL`: return `0xC000009A` (`STATUS_INSUFFICIENT_RESOURCES`).
     - Copy `ps_bytes(cur)` bytes from `cur` to `new_ps` via `memmove`.
     - Call `0x9e3ea0(new_ps, /* unused rdx */, privileges)` (`SepAppendPrivileges`: copies `add_cnt * 12` bytes to `new_ps + ps_bytes(new_ps)` and adds `add_cnt` to `new_ps.PrivilegeCount`).
     - If `access_state.PrivilegesAllocated != 0`: call `ExFreePoolWithTag(*pp_cur, 0)` (`0xb80870`).
     - Set `*pp_cur = new_ps`, `access_state.PrivilegesAllocated = 1`; return `0x00000000`.
- **Python-verified `ps_bytes` values:** `count=0 → 8 B`, `count=1 → 20 B`, `count=2 → 32 B`, `count=3 → 44 B`, `count=4 → 56 B`, `count=5 → 68 B`.

### 5.2 `NT-BATCH67-0010` — `0x78cfd0` (`RtlGetSessionProperties`)
- **Prototype (2 args):**
  `RtlGetSessionProperties(session_id: u32, is_active_session: *mut u32) -> i32`
- **Behavior:**
  1. Zero a local `0x270`-byte stack buffer via `memset` (`0x6c3a40`) *(dead/no-op in Win11 26H2 build)*.
  2. If `session_id == 0xFFFF_FFFF || is_active_session == NULL`: return `0xC000000D` (`STATUS_INVALID_PARAMETER`).
  3. Set `*is_active_session = 0`.
  4. Copy the local `0x270`-byte buffer to a second stack slot *(dead/no-op)*.
  5. Call `silo = PsGetCurrentSiloGlobals()` (`0x2c0d70`); read `session_info = *(silo + 0x508)`; read `active_id = *(u32*)(session_info + 0x18)`.
  6. Write `*is_active_session = if active_id == session_id { 1 } else { 0 }`; return `0x00000000`.

### 5.3 `NT-BATCH67-0014` — `0x4fc6c0` (`RtlFlushNonVolatileMemory`) & Co-Specced `0x5e4ba0` — **`safe=0` Rescue (`raw_priv`)**
- **Prototype (`official`, 4 args):**
  `RtlFlushNonVolatileMemory(nv_token: u64, nv_buffer: *const u8, size: usize, flags: u32) -> i32`
- **Behavior:**
  1. If `(nv_token & 1) == 0`: return `0xC000000D` (`STATUS_INVALID_PARAMETER`).
  2. If `(nv_token & 2) == 0`: return `0x00000000` (non-NV memory: no-op).
  3. Read `stride = *(u64*)(nt_base + 0xe0c608)` (default `0x40` = 64 B), `mode = *(u32*)(nt_base + 0xe0c600)` (default `1`).
  4. `cur = (nv_buffer as usize) & stride.wrapping_neg()`, `end = (nv_buffer as usize).wrapping_add(size)`.
  5. While `cur < end` (unsigned): flush cache line at `cur` using `clwb` (`mode == 2`), `clflushopt` (`mode == 3`), or `clflush` (otherwise); advance `cur += stride`.
  6. If `(flags & 1) == 0` (drain requested): call `RtlDrainNonVolatileFlush(nv_token)` (`0x5e4ba0`).
  7. Return `0x00000000`.
- **Co-specced `0x5e4ba0` (`RtlDrainNonVolatileFlush`, 33 B `.pdata` / 31 B nat, `safe=1`):** if `(nv_token & 1) == 0`, return `0xC000000D`; else if `*(u8*)(nt_base + 0xe67ad0) != 0 && (nv_token & 2) != 0`, execute `sfence`; return `0`.
- **Python-verified flush-line vectors (`stride = 64`):**
  - `(token=0, addr=0x1000, len=16, flags=0)` → `0xC000000D`, no lines, no drain.
  - `(token=1, addr=0x1000, len=16, flags=0)` → `0`, no lines, no drain.
  - `(token=3, addr=0x1020, len=0x40, flags=0)` → `0`, lines `[0x1000, 0x1040]`, drain=`true`.
  - `(token=3, addr=0x1020, len=0x40, flags=1)` → `0`, lines `[0x1000, 0x1040]`, drain=`false`.
  - `(token=3, addr=0x1000, len=0, flags=0)` → `0`, no lines, drain=`true`.
- **Why `safe=0` in manifest:** Privileged/cache-maintenance instructions (`clwb`, `clflushopt`, `clflush`) triggered `raw_priv`.

### 5.4 `NT-BATCH67-0015` — `0x3f4be0` (`KeCopyAffinityEx2`) — **`safe=0` Rescue (`calls_custom_abi`)**
- **Prototype (2 args, `void`):**
  `KeCopyAffinityEx2(dst: *mut KAFFINITY_EX, src: *const KAFFINITY_EX)`
  *(`KAFFINITY_EX`: `+0x00 Count: u16`, `+0x02 Size: u16`, `+0x04 Reserved: u32`, `+0x08 Bitmap: [u64; ...]`.)*
- **Behavior (0 calls, 0 globals):**
  1. `copy_count = min(src.Count, dst.Size)` (unsigned `u16`).
  2. Write `dst.Size` back to `dst+0x02`, `dst.Count = copy_count`, `dst.Reserved = 0`.
  3. Copy `copy_count` `u64` entries: `dst.Bitmap[0..copy_count] = src.Bitmap[0..copy_count]`.
  4. Zero remaining entries: `dst.Bitmap[copy_count..dst.Size] = 0`.
- **Python-verified vectors:**
  - `(dst_size=4, src_count=2, src=[0xAA, 0xBB])` → `Count=2, Size=4, Reserved=0, Bitmap=[0xAA, 0xBB, 0, 0]`.
  - `(dst_size=2, src_count=4, src=[0xAA, 0xBB, 0xCC, 0xDD])` → `Count=2, Size=2, Reserved=0, Bitmap=[0xAA, 0xBB]`.
  - `(dst_size=2, src_count=0, src=[])` → `Count=0, Size=2, Reserved=0, Bitmap=[0, 0]`.
- **Why `safe=0` in manifest:** Heuristic false-positive `calls_custom_abi`; function is a pure 112 B `.pdata` / 53 B manifest leaf with zero calls, zero locks, and zero SEH.

---

## 6. Addendum — `batch66` `0x4c8640` (`SeConvertStringSidToSid`) / `0x965f10` Offsets & `QUIRK-SE-0001`

Direct re-verification of `0x4c8640` (`0x4c8675..0x4c875f`) confirms:
- **Exact struct layout of non-NULL `entry` returned in `rax` by `0x965f10`:**
  - `entry + 0x0C` (`u32`): `StringLen` — expected length of `string_sid` in UTF-16 `u16` code units (zero-extended to `u64` and compared against `wcslen(string_sid)` at `0x4c8703..0x4c8706`).
  - `entry + 0x10` (`*const SID`): `Sid` — pointer to the template SID (loaded at `0x4c86ec` for NULL check & `SubAuthorityCount` read, and at `0x4c8740` for `RtlCopySid`).
- **`0x965f10` call arguments from `0x4c8640` (`0x4c86bd..0x4c86d7`):** `arg1 = string_sid`, `arg2 = NULL`, `arg3 = 0`, `arg4` (`r9`) unset/ignored, `arg5` (`[rsp+0x28]`, `u8`) `= 0`, `arg6` (`[rsp+0x30]`) `= &alias_sid` (`*mut *mut SID`).
- **`QUIRK-SE-0001` confirmed (`0x4c8682`):** Helper `0x967bc4` returns `NTSTATUS` (`ebx` initialized to `0`, error returns `0xC0000017`, `0xC0000078`, `0xC0000095`). At `0x4c8682`, `SeConvertStringSidToSid` branches on **`jns`** (`status >= 0`) to the SDDL alias lookup path `0x4c86bd`, and falls through on `status < 0` to the `consumed == wcslen(string_sid)` check (freeing `*out_sid` and returning `0xC0000078` on mismatch). Still requires black-box verification on Windows 11 26H2 (`10.0.26100.9457`).

---

## 7. Clean-Room Checklist & Open Verification Items

- [x] Zero copied pseudocode or disassembly; zero ReactOS/Wine/ntoskrnl code.
- [x] SHA-256 recorded (`d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`).
- [x] Zero `.reloc` overlaps, zero DVRT overlaps, zero SEH handlers, zero locks across all 23 RVAs (15 main + 8 helpers).
- [x] All constant strings/globals verified against `ntoskrnl.exe` (`0xb4b6d0`, `0xe0c600`, `0xe0c608`, `0xe3745c`, `0xe67ad0`).
- [x] All NTSTATUS→Win32 codes verified against `0x31560`/`0x32030`.
- [x] All deterministic test vectors verified with Python (caught and fixed 1-off PFN rotation index in `MmAdvanceMdl` during verification!).
- [x] Addendum confirms `0x965f10` struct offsets (`+0x0C`, `+0x10`) and `QUIRK-SE-0001` for `batch66` `0x4c8640`.
- [ ] **Open quirk list:** `QUIRK-RTL-0002` (`RtlFindRange` executes `div` by `alignment` before checking `alignment == 0`), `QUIRK-SE-0003` (`SeAppendPrivileges` double-counts 8-byte header in slow-path allocation), `QUIRK-SE-0001` (inverted `jns` in `0x4c8640`, still open for black-box test on Win11 26H2).
