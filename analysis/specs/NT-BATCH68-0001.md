# NT-BATCH68-0001 — Clean-Room Behavioral Specifications (BaseMcb Split/Truncate, Unicode String Equality, Hash-Table Lookup/Contract, RangeList Add/Delete/Merge/Invert, SSPI-to-NTSTATUS Map, Correlation Vector Validator, Code-Page Table Init, DBCS Path Dissect, Splay DeleteNoSplay, RB-Tree ReplaceNode)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH68-0001` (items `NT-BATCH68-0001`..`NT-BATCH68-0015`, plus 9 co-specced pure/internal helpers: `0x402ca0`, `0x391040`, `0x4253d0`, `0x396fa8`, `0x5eaffc`, `0x79076c`, `0xabd8c8`, `0x7052e0`, `0xa6e118`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavior analysis via Apple LLVM `objdump`; `official` noted for WDK-documented prototypes and NTSTATUS contracts; `target-binary-fact` for PE/export/constant-data bytes; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch68`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 15 specced targets (plus all 9 co-specced helpers) have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], 420 parsed `sym=3` sites).
> - **All 15 main targets + all 9 co-specced helpers** have **zero SEH / unwind handlers** (`flags = 0` — zero `UNW_FLAG_EHANDLER`, zero `UNW_FLAG_UHANDLER`, zero `CHAININFO`, zero `/GS` cookies).
> - **Zero targets acquire any lock.**
> - **Zero targets use exotic cache-flush intrinsics (`clwb`/`clflushopt`/`clflush`) or `gs:` segment reads.**
> - **All 15 main targets + all 9 co-specced helpers are `safe=1` (`reason = ok`).** Three `safe=0` `special_abi` unwind candidates (`0x2b57b0` `RtlLookupFunctionEntry`, `0x2b66a0` `RtlVirtualUnwind2`, `0x47cdc0` `RtlVirtualUnwind`) were audited and left deferred for a dedicated unwind batch rather than mixed into this pure algorithmic batch.
> - **Two targets have a cold out-of-line chunk outside their primary `.pdata` entry** (audited and incorporated verbatim): `0x4b0ca0` → `0x6f968c` (10 B tail returning `0xC0000133`) and `0xa92e50` → `0xb44f14` (15 B loop-advance chunk).

---

## 1. Summary Matrix

### 1.1 Main 15-Function Roster (**3,783 B `.pdata` / 3,710 B manifest native** — 15 `safe=1`, **0 `safe=0` rescues**, 0 SEH, 0 locks)

| Spec ID | RVA | Export Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast648`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH68-0001` | `0x580eb0` | `FsRtlSplitBaseMcb` | `.text` / 1 ch | **365 B** | 364 B | 3 | `1` (`ok`) | `{0}` | `0x402ca0`, `0x391040` *(both co-specced)* |
| `NT-BATCH68-0002` | `0x9195e0` | `RtlEqualUnicodeString` | `PAGE` / 1 ch | **347 B** | 346 B | 3 | `1` (`ok`) | `{0}` | `0x2c0d70`, `0x6b7390*`, `0x6c3910*` |
| `NT-BATCH68-0003` | `0x425060` | `RtlContractHashTable` | `.text` / 1 ch | **310 B** | 309 B | 1 | `1` (`ok`) | `{0}` | `0x4253d0` *(co-specced)*, `0xb80870` |
| `NT-BATCH68-0004` | `0x402b90` | `FsRtlTruncateBaseMcb` | `.text` / 1 ch | **262 B** | 261 B | 2 | `1` (`ok`) | `{0}` | `0x402ca0`, `0x402e60*`, `0x397b20`, `0x6c3640*`, `0xb80010`, `0xb80870`; globals `0xe11dc0`, `0xe11e40` |
| `NT-BATCH68-0005` | `0x789680` | `RtlMergeRangeLists` | `PAGE` / 1 ch | **259 B** | 258 B | 4 | `1` (`ok`) | `{0}` | `0xa6de80`, `0xa6df20`, `0xa6e050`, `0x7052e0` *(co-specced)* |
| `NT-BATCH68-0006` | `0x4b0ca0` | `RtlMapSecurityErrorToNtStatus` | `.text` / 1 ch (+10 B cold) | **244 B** | 176 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls)**; jump table `0x4b0d4c`, cold tail `0x6f968c` |
| `NT-BATCH68-0007` | `0xa92e50` | `RtlInvertRangeListEx` | `PAGE` / 1 ch (+15 B cold) | **243 B** | 257 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | `0xa92f50` (`RtlAddRange`, `0012`); cold chunk `0xb44f14` |
| `NT-BATCH68-0008` | `0x789560` | `RtlDeleteRange` | `PAGE` / 1 ch | **239 B** | 238 B | 4 | `1` (`ok`) | `{0}` | `0x789ad8`, `0xa6e118` *(co-specced)* |
| `NT-BATCH68-0009` | `0x704b50` | `RtlValidateCorrelationVector` | `PAGE` / 1 ch | **236 B** | 235 B | 1 | `1` (`ok`) | `{0}` | `0xabd8c8`, `0x79076c`, `0x5eaffc` *(all co-specced)*, `0x6c3520*`; const `0xafc450` |
| `NT-BATCH68-0010` | `0x78a980` | `RtlInitCodePageTable` | `PAGE` / 1 ch | **233 B** | 231 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls)**; UTF-8 template `0xfd8720` |
| `NT-BATCH68-0011` | `0x402190` | `RtlLookupEntryHashTable` | `.text` / 1 ch | **217 B** | 216 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH68-0012` | `0xa92f50` | `RtlAddRange` | `PAGE` / 1 ch | **210 B** | 209 B | **7 (`GT4`)** | `1` (`ok`) | `{0}` | `0x402e60*`, `0x7052e0`, `0xa6e118`; lookaside `0xe28240` |
| `NT-BATCH68-0013` | `0x715c50` | `FsRtlDissectDbcs` | `PAGE` / 1 ch | **210 B** | 209 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls)**; globals `0xfd8000`, `0xfd8090` |
| `NT-BATCH68-0014` | `0x395870` | `RtlDeleteNoSplay` | `.text` / 1 ch | **204 B** | 201 B | 2 | `1` (`ok`) | `{0}` | `0x396f80*` (`RtlSubtreePredecessor`), `0x396fa8` *(co-specced)* |
| `NT-BATCH68-0015` | `0x288f70` | `RtlRbReplaceNode` | `.text` / 1 ch | **204 B** | 200 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |

### 1.2 Co-Specced Pure / Internal Helpers (**1,297 B `.pdata` / 1,286 B manifest native**, all `safe=1`, 0 SEH, 0 locks)

| RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | Role |
|---|---|---|---:|---:|---:|---|
| `0x396fa8` | `sub_140396fa8` (`RtlpSwapSplayNodes`) | `.text` / 1 ch | 363 B | 362 B | 2 | Pure 0-call splay-tree node-swap helper called by `0x395870` |
| `0x391040` | `sub_140391040` (`FsRtlpAddMcbSpace`) | `.text` / 1 ch | 320 B | 318 B | 3 | `BASE_MCB` capacity grow + `memmove` shift helper called by `0x580eb0` |
| `0x7052e0` | `sub_1407052e0` (`RtlpAddRangeListEntry`) | `PAGE` / 1 ch | 170 B | 169 B | 3 | Sorted range-list insert/merge dispatch called by `0x789680`, `0xa92f50` |
| `0x402ca0` | `sub_140402ca0` (`FsRtlpFindFirstMcbIndex`) | `.text` / 1 ch | 120 B | 119 B | 3 | Pure 0-call binary search over `BASE_MCB` pairs called by `0x580eb0`, `0x402b90` |
| `0x79076c` | `sub_14079076c` (`RtlpGetCvBaseLen`) | `PAGE` / 1 ch | 107 B | 106 B | 1 | Correlation-vector base64-prefix scanner called by `0x704b50` |
| `0xa6e118` | `sub_140a6e118` (`RtlpFreeRangeEntry`) | `PAGE` / 1 ch | 65 B | 64 B | 1 | Range-entry refcount/lookaside free helper called by `0x789560`, `0xa92f50` |
| `0x5eaffc` | `sub_1405eaffc` (`RtlpValidateCvChars`) | `.text` / 1 ch | 63 B | 62 B | 1 | Bounded NUL-terminator scan for correlation vectors called by `0x704b50` |
| `0x4253d0` | `sub_1404253d0` (`RtlpGetHashTableBucket`) | `.text` / 1 ch | 59 B | 58 B | 2 | Pure 0-call 1-level / 2-level dynamic hash bucket resolver called by `0x425060` |
| `0xabd8c8` | `sub_140abd8c8` (`RtlpValidateCvVersion`) | `PAGE` / 1 ch | 30 B | 28 B | 1 | Pure 0-call CV version-to-max-length map (`1→65`, `2→129`, else `-1`) |

*Combined batch68 footprint (15 main + 9 co-specced helpers): **5,080 B `.pdata` / 4,996 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch
- `0xa92e50` (`RtlInvertRangeListEx`): **5 args** (1 stack arg: `Owner` at caller `[rsp+0x28]`).
- `0xa92f50` (`RtlAddRange`): **7 args** (3 stack args: `Flags` at caller `[rsp+0x28]`, `UserData` at `[rsp+0x30]`, `Owner` at `[rsp+0x38]`).

---

## 2. Shared Callees, Global RVAs & Verified NTSTATUS Map

### 2.1 External / Internal Callees

| RVA | In `pn_fast648` | Signature / Role | Used By |
|---|---|---|---|
| `0x6c3640` | **Yes** (`RtlCopyMemory`) | `memmove(dst, src, len)` | `0004`, `0x391040` |
| `0x6c3910` | **Yes** (`memcmp`) | `memcmp(a, b, len) -> i32` | `0002` |
| `0x6b7390` | **Yes** (`RtlCompareMemory`) | `RtlCompareMemory(src1, src2, len) -> usize` (matching byte prefix count) | `0002` |
| `0x6c3520` | **Yes** (`strncmp`) | `strncmp(a, b, max_len) -> i32` | `0009` |
| `0x402e60` | **Yes** (`ExAllocateFromPagedLookasideList`) | `ExAllocateFromPagedLookasideList(lookaside) -> *mut c_void` | `0004`, `0012` |
| `0x396f80` | **Yes** (`RtlSubtreePredecessor`) | `RtlSubtreePredecessor(links) -> *mut RTL_SPLAY_LINKS` | `0014` |
| `0x2c0d70` | No *(batch63)* | `PsGetCurrentSiloGlobals() -> *const SiloGlobals` (`+0x4b0`: upcase trie) | `0002` |
| `0xb80010` | No | `ExAllocatePoolWithTag(pool_type, bytes, tag) -> *mut c_void` | `0004`, `0x391040` |
| `0xb80870` | No | `ExFreePoolWithTag(ptr, tag)` | `0003`, `0004`, `0x391040`, `0xa6e118` |
| `0x391190` | No | `ExFreeToPagedLookasideList(lookaside, entry)` | `0x391040`, `0xa6e118` |
| `0x397b20` | No | `ExAllocateFromNPagedLookasideList(lookaside) -> *mut c_void` | `0004` |
| `0x396e30` | No | `ExFreeToNPagedLookasideList(lookaside, entry)` | `0x391040` |
| `0x2b92d0` | No | `RtlRaiseStatus(status) -> !` | `0x391040` |
| `0xa6de80` | No | `RtlCopyRangeList(dst, src) -> i32` | `0005` |
| `0xa6df20` | No | `RtlpCopyRangeEntry(src_entry) -> *mut RTL_RANGE_ENTRY` | `0005` |
| `0xa6e050` | No | `RtlFreeRangeList(range_list)` | `0005` |
| `0x78978c` | No | `RtlpMergeRange(list, existing_entry, new_entry, flags) -> i32` | `0x7052e0` |
| `0x789ad8` | No | `RtlpDeleteRangeFromMerged(entry, merged_parent) -> i32` | `0008` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Type / Init Value | Meaning | Used By |
|---|---|---|---|
| `0xe11dc0` | `NPAGED_LOOKASIDE_LIST` | Non-paged 15-pair (`120 B`) `BASE_MCB` mapping lookaside | `0004`, `0x391040` |
| `0xe11e40` | `PAGED_LOOKASIDE_LIST` | Paged 15-pair (`120 B`) `BASE_MCB` mapping lookaside | `0004`, `0x391040` |
| `0xe28240` | `PAGED_LOOKASIDE_LIST` | Paged `RTL_RANGE_ENTRY` lookaside | `0012`, `0xa6e118` |
| `0x4b0d4c` | `[u32; 18]` (RVA table) | Jump table relative to `ImageBase` for `0x80090300..=0x80090311` | `0006` |
| `0xafc450` | `[u8; 11]` (`b"2147483647\0"`) | Upper decimal bound for 10-digit correlation-vector extension segments | `0009` |
| `0xfd8720` | `CPTABLEINFO` (64 B) | Prebuilt UTF-8 table (`CodePage=0xFDE9 [65001]`, `MaximumCharacterSize=4`, `DefaultChar=0x003F`, `UniDefaultChar=0xFFFD`, `TransDefaultChar=0x003F`, `TransUniDefaultChar=0x003F`, remaining 52 B = `0`) | `0010` |
| `0xfd8000` | `u8` (`NlsMbOemCodePageTag`) | Non-zero if OEM code page is DBCS | `0013` |
| `0xfd8090` | `*const [u16; 256]` (`NlsOemLeadByteInfo`) | Non-zero entry at `lead_byte` indicates a 2-byte DBCS character | `0013` |

### 2.3 Verified NTSTATUS Constants (`official` `ntstatus.h` + binary verification)

| Constant | Hex | Used By |
|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | `0005`, `0007`, `0008`, `0009`, `0012` |
| `STATUS_UNSUCCESSFUL` | `0xC0000001` | `0012` |
| `STATUS_INVALID_HANDLE` | `0xC0000008` | `0006` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `0006`, `0009`, `0012` |
| `STATUS_ACCESS_DENIED` | `0xC0000022` | `0006` |
| `STATUS_NO_LOGON_SERVERS` | `0xC000005E` | `0006` |
| `STATUS_NO_SUCH_LOGON_SESSION` | `0xC000005F` | `0006` |
| `STATUS_PRIVILEGE_NOT_HELD` | `0xC0000061` | `0006` |
| `STATUS_LOGON_FAILURE` | `0xC000006D` | `0006` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `0005`, `0006`, `0x391040` |
| `STATUS_NOT_SUPPORTED` | `0xC00000BB` | `0006` |
| `STATUS_BAD_NETWORK_PATH` | `0xC00000BE` | `0006` |
| `STATUS_INTERNAL_ERROR` | `0xC00000E5` | `0006` |
| `STATUS_NO_SUCH_PACKAGE` | `0xC00000FE` | `0006` |
| `STATUS_CANNOT_IMPERSONATE` | `0xC000010D` | `0006` |
| `STATUS_TIME_DIFFERENCE_AT_DC` | `0xC0000133` | `0006` |
| `STATUS_RANGE_NOT_FOUND` | `0xC000028C` | `0008` |

---

## 3. Group 1 — Base MCB Operations (`FsRtlSplitBaseMcb`, `FsRtlTruncateBaseMcb`)

### Shared Data Layout (`BASE_MCB`, `target-binary-fact`)

| Offset | Field | Type | Notes |
|---:|---|---|---|
| `+0x00` | `MaximumPairCount` | `u32` | Capacity in 8-byte `(NextVbn, Lbn)` pairs (`15` = lookaside slot size) |
| `+0x04` | `PairCount` | `u32` | Active pair count |
| `+0x08` | `PoolType` | `u16` | `1` = `PagedPool`, else non-paged pool |
| `+0x0a` | `Flags` | `u16` | Bit `0` (`0x1`): raise `STATUS_INSUFFICIENT_RESOURCES` on allocation failure |
| `+0x10` | `Mapping` | `*mut MappingPair` | Array of `{ NextVbn: u32, Lbn: u32 }` (`Lbn == 0xFFFFFFFF` marks a hole) |

Pool tag for dynamic mapping buffers: `0x6d695346` (`"FSim"`).

### 3.1 `NT-BATCH68-0001` — `0x580eb0` (`FsRtlSplitBaseMcb`)

- **Signature (`official` / ABI):** `fn(mcb: *mut BASE_MCB, vbn: i64, amount: i64) -> bool`
- **Width truncation quirk:** Only the low 32 bits of `vbn` and `amount` are used throughout (`u32` arithmetic with wrapping add).
- **Behavior & ordering:**
  1. Call `FsRtlpFindFirstMcbIndex(mcb, vbn as u32, &mut idx)`. If it returns `false`, return `false` without mutating `mcb`.
  2. Read `entry = mcb.Mapping[idx]`.
     - **Case A (inside a hole, `entry.Lbn == 0xFFFFFFFF`):** jump to step 3 (shift `NextVbn` for `i in idx..PairCount`).
     - **Case B (at start of a mapped run, `start_vbn(idx) == vbn`):**
       - Check predecessor `idx - 1` when `idx > 0`: if `prev.Lbn == 0xFFFFFFFF` **or** `(prev.NextVbn - start_vbn(idx - 1)).wrapping_add(prev.Lbn) == 0`, decrement `idx` by 1 and jump to step 3 (merge expansion into the predecessor hole/wrap-end entry).
       - Otherwise call `FsRtlpAddMcbSpace(mcb, idx, 1)`. If `false`, return `false`.
       - Set `Mapping[idx] = (vbn.wrapping_add(amount), 0xFFFFFFFF)` and advance `idx += 1`, then jump to step 3.
     - **Case C (strictly inside a mapped run):**
       - Call `FsRtlpAddMcbSpace(mcb, idx, 2)`. If `false`, return `false`.
       - Note `old_next, old_lbn = Mapping[idx + 2]` (shifted original run).
       - Set `Mapping[idx] = (vbn, old_lbn)`.
       - Set `Mapping[idx + 1] = (vbn.wrapping_add(amount), 0xFFFFFFFF)`.
       - Compute `left_start = if idx == 0 { 0 } else { Mapping[idx - 1].NextVbn }`, `left_len = vbn.wrapping_sub(left_start)`.
       - Set `Mapping[idx + 2].Lbn = old_lbn.wrapping_add(left_len)`.
       - Advance `idx += 2`, then jump to step 3.
  3. **Shift loop:** For each `i` in `idx..mcb.PairCount`, set `Mapping[i].NextVbn = Mapping[i].NextVbn.wrapping_add(amount)`.
  4. Return `true`.
- **Co-specced helpers:**
  - `0x402ca0` (`FsRtlpFindFirstMcbIndex(mcb, vbn: u32, out_idx: *mut u32) -> bool`): Binary search over `[0, PairCount - 1]` with `mid = (lo + hi) / 2`. Run `mid` covers `[prev_next(mid), Mapping[mid].NextVbn - 1]`. On hit, writes `mid` and returns `true`; on miss, writes `PairCount` and returns `false`.
  - `0x391040` (`FsRtlpAddMcbSpace(mcb, idx: u32, count: u32) -> bool`): If `PairCount + count > MaximumPairCount`, grows capacity to `cap + 0x800` if `cap >= 0x800` else `cap * 2`. Checks `new_cap * 8 <= u32::MAX`, allocates via `ExAllocatePoolWithTag(PoolType, new_cap * 8, 0x6d695346)`. On failure: if `mcb.Flags & 1 != 0`, raises `STATUS_INSUFFICIENT_RESOURCES` via `RtlRaiseStatus`; else returns `false`. On success: `memmove` copies `PairCount * 8` bytes, frees old buffer (to paged/non-paged lookaside if old `MaximumPairCount == 15`, else `ExFreePoolWithTag(old, 0)`), updates `Mapping` and `MaximumPairCount`. If `idx < PairCount`, shifts tail `[idx..PairCount]` right by `count` pairs via `memmove`. Adds `count` to `PairCount` and returns `true`.
- **Python-verified test vectors** (initial `[(10, 100), (15, 0xFFFFFFFF), (25, 200)]`):

| Case | `vbn` | `amount` | Return | Resulting `(NextVbn, Lbn)` pairs |
|---|---:|---:|---|---|
| Middle of run | `5` | `3` | `true` | `[(5, 100), (8, 0xFFFFFFFF), (13, 105), (18, 0xFFFFFFFF), (28, 200)]` |
| Start of run 0 | `0` | `4` | `true` | `[(4, 0xFFFFFFFF), (14, 100), (19, 0xFFFFFFFF), (29, 200)]` |
| Inside hole | `12` | `2` | `true` | `[(10, 100), (17, 0xFFFFFFFF), (27, 200)]` |
| Start of run after hole | `15` | `5` | `true` | `[(10, 100), (20, 0xFFFFFFFF), (30, 200)]` |
| Beyond end | `30` | `2` | `false` | unchanged |

### 3.2 `NT-BATCH68-0004` — `0x402b90` (`FsRtlTruncateBaseMcb`)

- **Signature (`official` / ABI):** `fn(mcb: *mut BASE_MCB, vbn: i64)` (uses low 32 bits of `vbn`)
- **Behavior & ordering:**
  1. If `vbn as u32 == 0`: set `mcb.PairCount = 0`, jump to shrink check (step 4).
  2. If `mcb.PairCount == 0`: jump to shrink check.
  3. Call `FsRtlpFindFirstMcbIndex(mcb, (vbn as u32).wrapping_sub(1), &mut idx)`.
     - If `false`: jump to shrink check.
     - If `Mapping[idx].Lbn == 0xFFFFFFFF`: set `PairCount = idx` (drop trailing hole).
     - Else: set `PairCount = idx + 1`; if `Mapping[idx].NextVbn > (vbn as u32)`, clamp `Mapping[idx].NextVbn = vbn as u32`.
  4. **Shrink check:** If `PairCount < (MaximumPairCount >> 2)` **and** `MaximumPairCount > 15`:
     - `new_cap = max(PairCount * 2, 15)`.
     - If `new_cap == 15`: allocate from `0xe11e40` (paged, `PoolType == 1`) or `0xe11dc0` (non-paged).
     - Else: `ExAllocatePoolWithTag(PoolType, (new_cap as usize) * 8, 0x6d695346)`.
     - If allocation succeeds: `memmove` `PairCount * 8` bytes, `ExFreePoolWithTag(old, 0)` (safe because old `MaximumPairCount > 15`), store new `Mapping` and `MaximumPairCount = new_cap`. If allocation fails, silently leave the larger buffer intact.
- **Python-verified test vectors** (initial `[(10, 100), (15, 0xFFFFFFFF), (25, 200)]`):

| Case | `vbn` | Resulting pairs |
|---|---:|---|
| Truncate to 0 | `0` | `[]` |
| Mid run 0 | `6` | `[(6, 100)]` |
| Inside hole | `13` | `[(10, 100)]` |
| Exact run boundary | `10` | `[(10, 100)]` |
| Beyond end | `99` | `[(10, 100), (15, 0xFFFFFFFF), (25, 200)]` |

---

## 4. Group 2 — Dynamic Hash Table (`RtlLookupEntryHashTable`, `RtlContractHashTable`)

### Shared Data Layout (`RTL_DYNAMIC_HASH_TABLE`, `target-binary-fact`)

| Offset | Field | Type | Notes |
|---:|---|---|---|
| `+0x04` | `Shift` | `u32` | Right-shift applied to signature key before LCG mix |
| `+0x08` | `TableSize` | `u32` | Total bucket count (`0x80` = 128 minimum, 1-level direct array) |
| `+0x0c` | `Pivot` | `u32` | Linear-hashing split pivot |
| `+0x10` | `DivisorMask` | `u32` | `(1 << level) - 1` |
| `+0x18` | `NonEmptyBuckets` | `u32` | Tracked count of non-empty buckets |
| `+0x1c` | `NumEnumerators` | `u32` | Active strong enumerator count (blocks contraction when `> 0`) |
| `+0x20` | `Directory` | `*mut c_void` | When `TableSize <= 0x80`: `*mut LIST_ENTRY` flat array; when `TableSize > 0x80`: `*mut [*mut LIST_ENTRY]` 2-level directory |

Entry layout (`RTL_DYNAMIC_HASH_TABLE_ENTRY`): `+0x00 Linkage: LIST_ENTRY`, `+0x10 Signature: u64`. Context layout (`RTL_DYNAMIC_HASH_TABLE_CONTEXT`): `+0x00 ChainHead: *mut LIST_ENTRY`, `+0x08 PrevLinkage: *mut LIST_ENTRY`, `+0x10 Signature: u64`.

### 4.1 `NT-BATCH68-0011` — `0x402190` (`RtlLookupEntryHashTable`)

- **Signature (`official` / ABI):** `fn(table: *const RTL_DYNAMIC_HASH_TABLE, signature: u64, context: *mut RTL_DYNAMIC_HASH_TABLE_CONTEXT) -> *mut RTL_DYNAMIC_HASH_TABLE_ENTRY`
- **Algorithm (pure 0-call leaf):**
  1. If `context` is null, use a local stack context slot.
  2. **LCG hash mixing** (using low 32 bits `k = signature as u32` shifted right by `table.Shift & 31`):
     - `a = k >> (table.Shift & 31)`
     - `hi = (a.wrapping_mul(0x41c64e6d).wrapping_add(0x3039)) >> 16`
     - `lo = (a.wrapping_mul(0x10dcd).wrapping_add(1)) & 0xFFFF_0000`
     - `mixed = hi | lo`
  3. **Linear-hashing bucket index:**
     - `bucket = mixed & table.DivisorMask`
     - If `bucket < table.Pivot`, recompute `bucket = mixed & ((table.DivisorMask << 1) | 1)`.
  4. **Bucket resolution (`RtlpGetHashTableBucket` logic):**
     - If `table.TableSize <= 0x80`: `head = Directory.add(bucket)`.
     - Else: `x = bucket.wrapping_add(0x80)`, `msb = 31 - x.leading_zeros()` (`bsr`), `first = msb - 7`, `second = x ^ (1 << msb)`, `head = Directory[first].add(second)`.
  5. **Sorted chain walk:** Walk `cur = head.Flink` while `cur != head` and `(cur.Signature == 0 || cur.Signature < signature)` (note: `0` sentinel entries are skipped before comparing against `signature`), tracking `prev`.
  6. Store `context = { ChainHead: head, PrevLinkage: prev, Signature: signature }`.
  7. Let `cand = prev.Flink`. If `cand != head && cand.Signature == signature`, return `cand`; otherwise return null.
- **Python-verified hash & directory test vectors:**

| `signature` (low 32) | `Shift` | `mixed` |
|---|---:|---|
| `0x00000000` | `0` | `0x00000000` |
| `0x00000001` | `0` | `0x000141C6` |
| `0x12345678` | `0` | `0x92C50B71` |
| `0x12345678` | `4` | `0xF92B0FD4` |
| `0xDEADBEEF` | `0` | `0xE2C31C01` |
| `0xFFFFFFFF` | `8` | `0xCCFE2B39` |

2-level directory mapping (`TableSize = 2048`): `idx=0 → dir[0][0]`, `idx=127 → dir[0][127]`, `idx=128 → dir[1][0]`, `idx=255 → dir[1][127]`, `idx=256 → dir[1][128]`, `idx=383 → dir[1][255]`, `idx=384 → dir[2][0]`, `idx=1024 → dir[3][128]`.

### 4.2 `NT-BATCH68-0003` — `0x425060` (`RtlContractHashTable`)

- **Signature (`official` / ABI):** `fn(table: *mut RTL_DYNAMIC_HASH_TABLE) -> bool`
- **Behavior & ordering:**
  1. If `table.TableSize == 0x80` **or** `table.NumEnumerators > 0`, return `false`.
  2. Decrement linear-hash split cursor:
     - If `table.Pivot == 0`: `table.DivisorMask >>= 1`; `table.Pivot = table.DivisorMask`.
     - Else: `table.Pivot -= 1`.
  3. Resolve `src_head = RtlpGetHashTableBucket(table, table.TableSize - 1)` and `dst_head = RtlpGetHashTableBucket(table, table.Pivot)` (helper `0x4253d0`).
  4. Decrement `table.TableSize -= 1`.
  5. If both `src_head` and `dst_head` are non-empty, decrement `table.NonEmptyBuckets -= 1`.
  6. **Sorted merge:** While `src_head` is non-empty, remove head entry `e` (with doubly-linked integrity checks; corrupt list triggers `__fastfail(FAST_FAIL_CORRUPT_LIST_ENTRY = 3)` via `int 0x29`), find sorted insertion point in `dst_head` (advance while `cur != dst_head && cur.Signature < e.Signature`), and insert `e` before `cur` (again verifying `cur.Blink == prev` or `__fastfail(3)`).
  7. **Directory shrink:** Compute `x = table.TableSize.wrapping_add(0x80)`, `msb = 31 - x.leading_zeros()`. If `(1 << msb) == x` (power-of-two boundary crossed):
     - `dir_idx = msb - 7`.
     - Call `ExFreePoolWithTag(Directory[dir_idx], 0)` and null `Directory[dir_idx]`.
     - If `table.TableSize == 0x80`, flatten back to 1-level: `flat = Directory[0]`, free `Directory` with tag `0`, set `table.Directory = flat`.
  8. Return `true`.
- **Co-specced helper:** `0x4253d0` (`RtlpGetHashTableBucket(table, idx) -> *mut LIST_ENTRY`): Same 1-level/2-level bucket math as step 4 of `0x402190`.

---

## 5. Group 3 — Range Lists (`RtlMergeRangeLists`, `RtlInvertRangeListEx`, `RtlDeleteRange`, `RtlAddRange`)

### Shared Data Layout (`RTL_RANGE_LIST` / `RTL_RANGE_ENTRY`, `target-binary-fact`)

`RTL_RANGE_LIST`: `+0x00 ListHead: LIST_ENTRY`, `+0x10 Flags: u32`, `+0x14 Count: u32`, `+0x18 Stamp: u32`.
`RTL_RANGE_ENTRY` (56 B): `+0x00 Start: u64`, `+0x08 End: u64`, `+0x10 UserData / MergedListHead`, `+0x18 Owner: *mut c_void`, `+0x20 Attributes: u8`, `+0x21 Flags: u8` (`0x01` = conflict, `0x02` = merged-member, `0x10` = shared-user-data refcounted), `+0x22 PublicFlags: u16` (bit `0` = merged container), `+0x28 Link: LIST_ENTRY`.

### 5.1 `NT-BATCH68-0012` — `0xa92f50` (`RtlAddRange`) — `GT4` (`argc = 7`)

- **Signature (`official` / ABI):** `fn(range_list: *mut RTL_RANGE_LIST, start: u64, end: u64, attributes: u8, flags: u32, user_data: *mut c_void, owner: *mut c_void) -> NTSTATUS`
- **Validation order & behavior:**
  1. If `end < start`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. Allocate entry from paged lookaside `0xe28240` (`ExAllocateFromPagedLookasideList`). If null, return `STATUS_UNSUCCESSFUL` (`0xC0000001`). *(Quirk: returns `0xC0000001`, not `STATUS_INSUFFICIENT_RESOURCES`.)*
  3. Zero `Flags` (`+0x21`) and `PublicFlags` (`+0x22`); populate `Start`, `End`, `Attributes`, `UserData`, `Owner`.
  4. If `flags & 0x02 != 0`, set `entry.Flags |= 0x01`. If `flags & 0x10 != 0`, set `entry.Flags |= 0x10`.
  5. Call `RtlpAddRangeListEntry(range_list, entry, flags)` (`0x7052e0`).
     - If `< 0`: free `entry` via `RtlpFreeRangeEntry` (`0xa6e118`) and return that status.
     - Else: increment `range_list.Count` and `range_list.Stamp`, return status (`STATUS_SUCCESS` or merge status).
- **Co-specced helpers:**
  - `0x7052e0` (`RtlpAddRangeListEntry(list, entry, flags) -> NTSTATUS`): Clears bit `0x02` of `entry.Flags`. Fast-path tail insert if list is empty or `entry.Start > tail.End` (with doubly-linked integrity check / `__fastfail(3)`). Otherwise walks sorted entries: if `entry.End < cur.Start`, inserts before `cur`; if overlapping (`!(cur.End < entry.Start)`), delegates to `RtlpMergeRange(list, cur, entry, flags)` (`0x78978c`).
  - `0xa6e118` (`RtlpFreeRangeEntry(entry)`): If non-merged (`PublicFlags & 1 == 0`) and `entry.Flags & 0x10 != 0`, decrements `*(u32*)entry.UserData`; if it hits `0`, frees `UserData` via `ExFreePoolWithTag(ptr, 0)`. Always returns `entry` to paged lookaside `0xe28240`.

### 5.2 `NT-BATCH68-0005` — `0x789680` (`RtlMergeRangeLists`)

- **Signature (`official` / ABI):** `fn(merged: *mut RTL_RANGE_LIST, list1: *mut RTL_RANGE_LIST, list2: *mut RTL_RANGE_LIST, flags: u32) -> NTSTATUS`
- **Behavior & ordering:**
  1. Call `RtlCopyRangeList(merged, list1)` (`0xa6de80`). If `< 0`, call `RtlFreeRangeList(merged)` and return that status.
  2. Walk each top-level entry `e` in `list2`:
     - If `e` is a merged container (`e.PublicFlags & 1 != 0`), iterate its inner sub-entries `sub`: copy via `RtlpCopyRangeEntry(sub)` (`0xa6df20`); if null, free `merged` and return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`). Insert into `merged` via `RtlpAddRangeListEntry(merged, copy, flags | (if sub.Flags & 2 != 0 { 1 } else { 0 }))`. *(Note: inner-loop status is stored and loop continues to next sub-entry.)*
     - Else: copy `e` via `RtlpCopyRangeEntry(e)`; if null, free `merged` and return `STATUS_INSUFFICIENT_RESOURCES`. Insert via `RtlpAddRangeListEntry`; if `< 0`, free `merged` and return that status.
  3. On success, add `list2.Count` to both `merged.Count` and `merged.Stamp`; return `STATUS_SUCCESS` (`0`).

### 5.3 `NT-BATCH68-0007` — `0xa92e50` (`RtlInvertRangeListEx`) — `GT4` (`argc = 5`)

- **Signature (`official` / ABI):** `fn(inverted: *mut RTL_RANGE_LIST, src: *mut RTL_RANGE_LIST, attributes: u8, user_data: *mut c_void, owner: *mut c_void) -> NTSTATUS`
- **Behavior & cold-chunk quirk:**
  1. If `src.Count == 0`, return `RtlAddRange(inverted, 0, u64::MAX, attributes, 0, user_data, owner)`.
  2. Initialize `cur_start = 0u64`, iterate entries `e` in `src.ListHead`:
     - If `e.Start > cur_start`: call `RtlAddRange(inverted, cur_start, e.Start - 1, attributes, 0, user_data, owner)`; if `< 0`, return immediately.
     - Cold chunk `0xb44f14`: advance `cur_start = e.End.wrapping_add(1)` and move to next entry.
  3. **Wrap-safe tail check (`0xa92ed8`):** Add trailing `[cur_start, u64::MAX]` **only if** `cur_start > cur_start.wrapping_sub(1)`. *(When the last entry ended at `u64::MAX`, `cur_start` wrapped to `0`, `0 <= u64::MAX`, so no spurious full-range entry is emitted!)*
  4. Return the trailing `RtlAddRange` status if negative, else `STATUS_SUCCESS`.
- **Python-verified test vectors:**

| Input sorted ranges | Inverted output |
|---|---|
| `[]` | `[(0x0, 0xFFFFFFFFFFFFFFFF)]` |
| `[(0x100, 0x1FF)]` | `[(0x0, 0xFF), (0x200, 0xFFFFFFFFFFFFFFFF)]` |
| `[(0x0, 0xFF)]` | `[(0x100, 0xFFFFFFFFFFFFFFFF)]` |
| `[(0xFFFFFFFFFFFFF000, 0xFFFFFFFFFFFFFFFF)]` | `[(0x0, 0xFFFFFFFFFFFFEFFF)]` |
| `[(0x0, 0xFFFFFFFFFFFFFFFF)]` | `[]` |
| `[(0x10, 0x1F), (0x40, 0x4F)]` | `[(0x0, 0xF), (0x20, 0x3F), (0x50, 0xFFFFFFFFFFFFFFFF)]` |
| `[(0x10, 0x1F), (0x20, 0x2F)]` | `[(0x0, 0xF), (0x30, 0xFFFFFFFFFFFFFFFF)]` |

### 5.4 `NT-BATCH68-0008` — `0x789560` (`RtlDeleteRange`)

- **Signature (`official` / ABI):** `fn(range_list: *mut RTL_RANGE_LIST, start: u64, end: u64, owner: *mut c_void) -> NTSTATUS`
- **Behavior & ordering:**
  1. Default result is `STATUS_RANGE_NOT_FOUND` (`0xC000028C`).
  2. Walk sorted entries `cur` in `range_list.ListHead`. If `end < cur.Start`, stop early and return `0xC000028C`.
  3. **Merged entry (`cur.PublicFlags & 1 != 0`):** if `start >= cur.Start && end <= cur.End`, scan inner list for exact match `(sub.Start == start && sub.End == end && sub.Owner == owner)`. On match, call `RtlpDeleteRangeFromMerged(sub, cur)` (`0x789ad8`); if `< 0`, return that status without mutating counters; else decrement `Count`, increment `Stamp`, return `0`.
  4. **Simple entry:** if exact match `(cur.Start == start && cur.End == end && cur.Owner == owner)`, unlink `cur.Link` (with doubly-linked integrity checks; corrupt list triggers `__fastfail(3)` via `int 0x29`), call `RtlpFreeRangeEntry(cur)` (`0xa6e118`), decrement `Count`, increment `Stamp`, return `STATUS_SUCCESS`.

---

## 6. Group 4 — Strings, Status Map, Code Page, DBCS Path & Tree Leaves

### 6.1 `NT-BATCH68-0002` — `0x9195e0` (`RtlEqualUnicodeString`)

- **Signature (`official` / ABI):** `fn(s1: *const UNICODE_STRING, s2: *const UNICODE_STRING, case_insensitive: bool) -> bool`
- **Behavior & ordering:**
  1. Fetch silo upcase trie pointer: `upcase = (*PsGetCurrentSiloGlobals()).upcase_table` (`+0x4b0`).
  2. Compare `s1.Length != s2.Length` → return `false`.
  3. If `!case_insensitive`: return `memcmp(s1.Buffer, s2.Buffer, len) == 0`.
  4. If `case_insensitive`:
     - Call `matched = RtlCompareMemory(s1.Buffer, s2.Buffer, len)`.
     - If `matched == len`, return `true`.
     - Align `off = matched & !1` (even byte offset).
     - **QUIRK-RTL-0001:** If `len` is odd and the first mismatch is at the last byte, aligning down to `off = matched & !1` reads a full 16-bit code unit at `off`.
     - While `off < len`: load `c1, c2: u16`. If `c1 == c2`, advance `off += 2`. Else upcase each:
       - `0x61..=0x7A`: subtract `0x20`.
       - Else if `upcase != null && c >= 0xC0`: 3-level trie delta `c = c.wrapping_add(upcase[upcase[upcase[c >> 8] + ((c >> 4) & 0xF)] + (c & 0xF)])`.
       - If upcased `c1 != c2`, return `false`.
     - Return `true`.

### 6.2 `NT-BATCH68-0006` — `0x4b0ca0` (`RtlMapSecurityErrorToNtStatus`)

- **Signature (`official` / ABI):** `fn(security_error: i32) -> NTSTATUS` (pure 0-call leaf; cold tail at `0x6f968c`)
- **Signed comparison boundary:** Input `err` is compared **signed** against `0x80090316` (`-0x7FF6FCEA`):
  - If `(err as i32) > (0x80090316u32 as i32)`:
    - `0x80090324` → `0xC0000133` (`STATUS_TIME_DIFFERENCE_AT_DC`, cold `0x6f968c`)
    - `0x80090331` → `0xC00000BB` (`STATUS_NOT_SUPPORTED`)
    - `0x8009035D` → `0xC000000D` (`STATUS_INVALID_PARAMETER`)
    - else → identity (return `err`)
  - If `err == 0x80090316` → `0xC00000FE` (`STATUS_NO_SUCH_PACKAGE`)
  - Else compute unsigned index `idx = (err as u32).wrapping_sub(0x80090300)`. If `idx > 0x11`, return `err` unchanged; else return from jump table `0x4b0d4c`:

| `SEC_E_*` Input | NTSTATUS Output | Name |
|---|---|---|
| `0x80090300` | `0xC000009A` | `STATUS_INSUFFICIENT_RESOURCES` |
| `0x80090301` | `0xC0000008` | `STATUS_INVALID_HANDLE` |
| `0x80090302` | `0xC00000BB` | `STATUS_NOT_SUPPORTED` |
| `0x80090303` | `0xC00000BE` | `STATUS_BAD_NETWORK_PATH` |
| `0x80090304` | `0xC00000E5` | `STATUS_INTERNAL_ERROR` |
| `0x80090305` | `0xC00000FE` | `STATUS_NO_SUCH_PACKAGE` |
| `0x80090306` | `0xC0000061` | `STATUS_PRIVILEGE_NOT_HELD` |
| `0x80090307` | `0xC00000FE` | `STATUS_NO_SUCH_PACKAGE` |
| `0x80090308` | `0xC000000D` | `STATUS_INVALID_PARAMETER` |
| `0x80090309` | `0xC000000D` | `STATUS_INVALID_PARAMETER` |
| `0x8009030A` | `0xC00000BB` | `STATUS_NOT_SUPPORTED` |
| `0x8009030B` | `0xC000010D` | `STATUS_CANNOT_IMPERSONATE` |
| `0x8009030C` | `0xC000006D` | `STATUS_LOGON_FAILURE` |
| `0x8009030D` | `0xC000005F` | `STATUS_NO_SUCH_LOGON_SESSION` |
| `0x8009030E` | `0xC000005F` | `STATUS_NO_SUCH_LOGON_SESSION` |
| `0x8009030F` | `0xC0000022` | `STATUS_ACCESS_DENIED` |
| `0x80090310` | `0xC0000022` | `STATUS_ACCESS_DENIED` |
| `0x80090311` | `0xC000005E` | `STATUS_NO_LOGON_SERVERS` |
| `0x80090316` | `0xC00000FE` | `STATUS_NO_SUCH_PACKAGE` |
| `0x80090324` | `0xC0000133` | `STATUS_TIME_DIFFERENCE_AT_DC` |
| `0x80090331` | `0xC00000BB` | `STATUS_NOT_SUPPORTED` |
| `0x8009035D` | `0xC000000D` | `STATUS_INVALID_PARAMETER` |

Python-verified passthrough boundaries: `0x00000000 → 0x00000000`, `0x7FFFFFFF → 0x7FFFFFFF`, `0x80000000 → 0x80000000`, `0x800902FF → 0x800902FF`, `0x80090312 → 0x80090312`, `0x8009035E → 0x8009035E`, `0xFFFFFFFF → 0xFFFFFFFF`.

### 6.3 `NT-BATCH68-0009` — `0x704b50` (`RtlValidateCorrelationVector`)

- **Signature (`official` / ABI):** `fn(cv: *const CORRELATION_VECTOR) -> NTSTATUS`
- **Layout:** `+0x00 Version: u8`, `+0x01 Value: [u8; ...]` (NUL-terminated ASCII).
- **Co-specced helpers:**
  - `0xabd8c8` (`RtlpValidateCvVersion`): `1 → 0x41 (65)`, `2 → 0x81 (129)`, else `-1`.
  - `0x79076c` (`RtlpGetCvBaseLen`): Scans `cv.Value[0..max_len]` stopping at NUL or first byte **not** in `[A-Za-z0-9+/]` (verified 64-bit bitmap `0xFFFFFFC07FF1` anchored at `'+'` `0x2B` plus `'a'..='z'`). Returns index of last valid base char, or `-1` if empty/immediately invalid.
  - `0x5eaffc` (`RtlpValidateCvChars`): Scans `cv.Value[0..max_len]` for first NUL byte; returns its index or `-1` if none exists within `max_len`.
- **Validation order:**
  1. If `cv` is null → `STATUS_INVALID_PARAMETER`.
  2. `max_len = RtlpValidateCvVersion(cv)`; if `< 0` → `STATUS_INVALID_PARAMETER`.
  3. `base_last = RtlpGetCvBaseLen(cv)`.
  4. `nul_idx = RtlpValidateCvChars(cv)`; if `< 0` → `STATUS_INVALID_PARAMETER`.
  5. Version length check: if `Version == 1`, require `base_last == 15` (16-char base); if `Version == 2`, require `base_last == 21` (22-char base).
  6. Require `cv.Value[base_last + 1] == b'.'`.
  7. Starting at `pos = base_last + 1`, while `pos < nul_idx`:
     - Require `cv.Value[pos] == b'.'`, advance `pos += 1`.
     - Scan consecutive ASCII digits `'0'..='9'`; count `dlen`.
     - Require `1 <= dlen <= 10`.
     - If `dlen == 10`, require `strncmp(&cv.Value[dstart], b"2147483647", 10) <= 0` (`0xafc450`).
  8. Return `STATUS_SUCCESS`.
- **Python-verified test vectors:**

| Case | Result |
|---|---|
| v1 `ABCDEFGHIJKLMNOP.0\0` | `0x00000000` |
| v1 `0123456789+/abcd.0.2147483647\0` | `0x00000000` |
| v1 `ABCDEFGHIJKLMNOP.2147483648\0` | `0xC000000D` |
| v1 `ABCDEFGHIJKLMNO.0\0` (15-char base) | `0xC000000D` |
| v1 `ABCDEFGH-JKLMNOP.0\0` (disallowed `'-'`) | `0xC000000D` |
| v1 `ABCDEFGHIJKLMNOP\0` (missing dot) | `0xC000000D` |
| v1 `ABCDEFGHIJKLMNOP.0.\0` (trailing dot) | `0xC000000D` |
| v1 `ABCDEFGHIJKLMNOP.00000000001\0` (11 digits) | `0xC000000D` |
| v1 no NUL in 65 bytes | `0xC000000D` |
| v1 `ABCDEFGHIJKLMNOPQ.0\0` (17-char base) | `0xC000000D` |
| v2 `ABCDEFGHIJKLMNOPQRSTUV.0\0` | `0x00000000` |
| v2 `ABCDEFGHIJKLMNOP.0\0` (16-char base) | `0xC000000D` |
| v2 `ABCDEFGHIJKLMNOPQRSTUV.1.2147483648\0` | `0xC000000D` |
| v3 `ABCDEFGHIJKLMNOP.0\0` (bad version) | `0xC000000D` |

### 6.4 `NT-BATCH68-0010` — `0x78a980` (`RtlInitCodePageTable`)

- **Signature (`official` / ABI):** `fn(table_base: *const u16, code_page_table: *mut CPTABLEINFO)` (pure 0-call leaf)
- **Behavior:**
  1. If `table_base` is null **or** `table_base[1] == 0xFDE9` (`65001`, UTF-8): copy the 64-byte UTF-8 template at `0xfd8720` into `code_page_table` and return.
  2. Otherwise copy header fields (`u16` offsets `+0x04..+0x0c` → `+0x02..+0x0a`, 8 B at `+0x0e`, 4 B at `+0x16`), compute:
     - `header_words = table_base[0]`
     - `mb_table = table_base.add(header_words as usize + 1)` → `code_page_table.MultiByteTable` (`+0x20`)
     - `oem_base = mb_table.add(0x100)` (`+0x200` bytes); `dbcs_flag = oem_base[0] != 0`
     - `code_page_table.DBCSCodePage = if dbcs_flag { 1 } else { 0 }` (`+0x0c`)
     - `code_page_table.DBCSOffsets = if dbcs_flag { oem_base.add(0x102) } else { null }` (`+0x38`)
     - `mb_table_words = table_base[header_words as usize]`
     - `code_page_table.WideCharTable = table_base.add(header_words as usize + 1 + mb_table_words as usize)` (`+0x28`)
     - `code_page_table.CodePage = table_base[1]` (`+0x00`).

### 6.5 `NT-BATCH68-0013` — `0x715c50` (`FsRtlDissectDbcs`)

- **Signature (`official` / ABI):** `fn(path: ANSI_STRING, first_part: *mut ANSI_STRING, remaining_part: *mut ANSI_STRING)` (pure 0-call leaf; note ABI passes pointers to `ANSI_STRING` in `rcx`, `rdx`, `r8`)
- **Behavior:**
  1. Zero both `first_part` and `remaining_part` (Length = 0, MaximumLength = 0, Buffer = null).
  2. If `path.Length == 0`, return.
  3. `lead_slash = if path.Buffer[0] == b'\\' { 1 } else { 0 }`; `i = lead_slash`.
  4. While `i < path.Length`:
     - If `path.Buffer[i] == b'\\'`, break.
     - If `path.Buffer[i] >= 0x80 && NlsMbOemCodePageTag != 0 && NlsOemLeadByteInfo[c] != 0`, increment `i += 1` (skip DBCS trail byte).
     - Increment `i += 1`.
  5. **QUIRK-FSRTL-0001 (dangling DBCS lead byte):** `first_len = (i as u16).wrapping_sub(lead_slash)`. If a DBCS lead byte is the very last byte of `path`, step 4 increments `i` to `path.Length + 1`, so `first_part.Length` becomes `path.Length + 1 - lead_slash` (1 byte past the input buffer end)!
  6. Set `first_part = { Length: first_len, MaximumLength: first_len, Buffer: path.Buffer.add(lead_slash) }`.
  7. If `i < path.Length`, set `rem_len = (path.Length - i - 1) as u16` and `remaining_part = { Length: rem_len, MaximumLength: rem_len, Buffer: path.Buffer.add(i + 1) }`.
- **Python-verified test vectors:**

| Input | `first_part` | `remaining_part` | Notes |
|---|---|---|---|
| `""` | `""` (0) | `""` (0) | empty early-out |
| `"\\"` | `""` (0) | `""` (0) | root slash |
| `"foo"` | `"foo"` (3) | `""` (0) | no backslash |
| `"\\foo\\bar\\baz"` | `"foo"` (3) | `"bar\\baz"` (7) | leading slash stripped |
| `"foo\\bar"` | `"foo"` (3) | `"bar"` (3) | relative path |
| `"\\\\server\\share"` | `""` (0) | `"server\\share"` (12) | double slash |
| `"\\foo\\"` | `"foo"` (3) | `""` (0) | trailing slash |
| `[0x82, '\\', 'a', '\\', 'b']` (`0x82` lead) | `[0x82, '\\', 'a']` (3) | `"b"` (1) | `'\\'` as trail byte skipped |
| `['a', 0x82]` (`0x82` lead) | len = **`3`** (raw `idx = 3`) | `""` (0) | `QUIRK-FSRTL-0001` |

### 6.6 `NT-BATCH68-0014` — `0x395870` (`RtlDeleteNoSplay`)

- **Signature (`official` / ABI):** `fn(links: *mut RTL_SPLAY_LINKS, root: *mut *mut RTL_SPLAY_LINKS)`
- **Layout:** `+0x00 Parent: *mut RTL_SPLAY_LINKS` (root satisfies `Parent == self`), `+0x08 LeftChild`, `+0x10 RightChild`.
- **Behavior:**
  1. If both `LeftChild` and `RightChild` are non-null: find `pred = RtlSubtreePredecessor(links)` (`0x396f80`); if `links` is root (`links.Parent == links`), update `*root = pred`; call `RtlpSwapSplayNodes(pred, links)` (`0x396fa8`). Now `links` has at most one child.
  2. Let `child = links.LeftChild` if non-null else `links.RightChild`.
  3. If `links` is root: if `child` non-null, set `child.Parent = child`; write `*root = child`.
  4. Else replace `links` pointer in `links.Parent` (offset `+0x08` if left child, `+0x10` if right child) with `child`; if `child` non-null, set `child.Parent = links.Parent`.
- **Co-specced helper:** `0x396fa8` (`RtlpSwapSplayNodes(a, b)`): Pure 0-call swap handling all 4 parent/child topologies (either node is root, `a` is parent of `b`, `b` is parent of `a`, or disjoint), updating parent child slots, swapping `LeftChild`/`RightChild` pointers (re-pointing self-references if adjacent), and updating all non-null children's `Parent` pointers.

### 6.7 `NT-BATCH68-0015` — `0x288f70` (`RtlRbReplaceNode`)

- **Signature (`official` / ABI):** `fn(tree: *mut RTL_RB_TREE, old_node: *mut RTL_BALANCED_NODE, new_node: *mut RTL_BALANCED_NODE)` (pure 0-call leaf)
- **Layout:** `RTL_RB_TREE`: `+0x00 Root`, `+0x08 Min` (bit `0` of `Min` = `Encoded` flag: encoded pointers use `ptr ^ tree_addr` with `0` encoded as `NULL` / `Min` sentinel `1`). `RTL_BALANCED_NODE` (24 B): `+0x00 Left`, `+0x08 Right`, `+0x10 ParentValue` (low 2 bits = balance/color flags, upper bits = parent pointer).
- **Behavior:**
  1. Copy all 24 bytes of `*old_node` to `*new_node`.
  2. **Left child (`new_node.Left`):** if non-null, rewrite its `ParentValue = (child.ParentValue & 3) | (new_node as usize)`. Else check `tree.Min`: decode `min_ptr` (plain if `Encoded == 0`, else `if raw == 1 { null } else { raw ^ ((tree as usize) | 1) }`); if `min_ptr == old_node`, set `tree.Min` to `new_node` (re-encoded with `((tree as usize) ^ (new_node as usize)) | 1` when `Encoded != 0`).
  3. **Right child (`new_node.Right`):** if non-null, rewrite its `ParentValue = (child.ParentValue & 3) | (new_node as usize)`.
  4. **Parent link (`parent = new_node.ParentValue & !3`):**
     - If `parent == null`: update `tree.Root` to `new_node` (encoded as `(tree as usize) ^ (new_node as usize)` when `Encoded != 0`, or `0` if null).
     - Else if `parent.Left == old_node`, set `parent.Left = new_node`; else set `parent.Right = new_node`.

---

## 7. Quirks & Edge-Case Register

| ID | Affected Target(s) | Behavior |
|---|---|---|
| `QUIRK-RTL-0001` | `0x9195e0` (`RtlEqualUnicodeString`) | Case-insensitive path aligns `RtlCompareMemory` mismatch offset down to `matched & !1` and compares a full `u16` even if `Length` is odd. |
| `QUIRK-FSRTL-0001` | `0x715c50` (`FsRtlDissectDbcs`) | If a DBCS path ends in a dangling lead byte (`>= 0x80` with `NlsOemLeadByteInfo[c] != 0`), skipping the trail byte pushes `idx` to `Length + 1`, so `first_part.Length` exceeds input length by 1. |
| `QUIRK-RTL-0002` | `0xa92f50` (`RtlAddRange`) | Lookaside allocation failure returns `STATUS_UNSUCCESSFUL` (`0xC0000001`) rather than `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`). |
| `QUIRK-RTL-0003` | `0xa92e50` (`RtlInvertRangeListEx`) | Uses `cur_start > cur_start.wrapping_sub(1)` at loop end so an input ending at `u64::MAX` (`cur_start` wraps to `0`) produces no spurious trailing range. |
| `QUIRK-RTL-0004` | `0x4b0ca0` (`RtlMapSecurityErrorToNtStatus`) | Performs a **signed** compare against `0x80090316` before switching to unsigned range subtraction `err.wrapping_sub(0x80090300) <= 0x11`. |
