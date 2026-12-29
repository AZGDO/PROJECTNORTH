# NT-BATCH71-0001 — Clean-Room Behavioral Specifications (ECP Allocation/Removal, DBCS Path Dissection, Unload-Safe Completion Setup, Splay Delete, MDL Cache Query, ANSI Prefix Match, Affinity Subset Test, Placeholder Info Check, Processor Enumeration, AVL Indexed Lookup, Elevated RID Check, Link Share Access Update, RemoveLock Init, AppContainer SID Classification)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH71-0001` (items `NT-BATCH71-0001`..`NT-BATCH71-0015`, plus 2 newly co-specced pure leaf helpers: `0x3ed780`, `0x3ed968`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavior analysis via `/usr/bin/objdump`; `official` noted for WDK-documented prototypes and NTSTATUS contracts; `target-binary-fact` for PE/export/constant-table bytes; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch71`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 15 main targets, both cold chunks (`0x6f63a8..0x6f643f`, `0xb3eb96..0xb3eba1`), and both co-specced pure leaf helpers (`0x3ed780`, `0x3ed968`) have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], 421 parsed `sym=3` sites).
> - **All 15 main targets + both helpers** have **zero SEH / exception / termination handlers** (primary entries have `flags = 0`; the two out-of-line cold chunks have `flags = 4` [`UNW_FLAG_CHAININFO`] chaining back to their primary `flags = 0` entry).
> - **All 15 main targets are `safe=1` (`reason = ok`).** Co-specced helper `0x3ed968` is `safe=1` (`ok`); co-specced helper `0x3ed780` carries a manifest false-positive `safe=0` (`tail_to_raw_priv`, truncated `nat = 31` vs `.pdata = 65`) despite being a 0-call, 0-jump-out, 0-privileged pure pointer-chasing leaf.
> - **Zero targets acquire any spinlock, mutex, or pushlock; zero targets emit `lock`-prefixed instructions, `gs:` segment reads, or cache-flush intrinsics (`clwb`/`clflushopt`/`clflush`).**
> - **Two main targets have cold out-of-line chunks outside their primary `.pdata` entry** (audited and incorporated):
>   - `0x498600` (`RtlGetElementGenericTableAvl`) → `0x6f63a8..0x6f643f` (151 B, `UNW_FLAG_CHAININFO`, 4-way AVL walk dispatching to `0x3ed780`/`0x3ed968`).
>   - `0xa762e0` (`RtlGetAppContainerSidType`) → `0xb3eb96..0xb3eba1` (11 B, `UNW_FLAG_CHAININFO`, writes `*AppContainerSidType = 3` and jumps back to return `STATUS_NOT_APPCONTAINER`).
> - **Zero export aliases** among the 15 main targets.
> - **Why 0 main-roster `safe=0` rescues in this batch:** All 136 remaining zero-SEH non-`Zw*` `safe=0` exports in `fear_native_manifest.tsv` are `import_thunk` (`Nt*`/`Tm*`), `special_abi` (context/unwind/bugcheck/process-attach/setjmp/chkstk), `raw_priv` (`ExTimedWaitForUnblockPushLock`, `RtlFlushNonVolatileMemory`), `xmm_abi_livein` CRT (`sqrt`, `sqrtf`, `_finite`), `stack_args>8` varargs/audit (`DbgPrint*`, `s*printf*`, `s*scanf*`, `WmiTraceMessage`, `SeOpenObjectAuditAlarmForNonObObject`, `RtlInitializeSidEx`), `calls_custom_abi` (`DbgLoadImageSymbols`, `DbgCommandString`, `DbgPrompt`), `tail_to_raw_priv`, or `size<5`.

---

## 1. Summary Matrix

### 1.1 Main 15-Function Roster (**2,260 B `.pdata` [+162 B cold = 2,422 B total code] / 2,401 B manifest native** — 15 `safe=1`, **0 `safe=0` rescues**, 0 SEH, 0 locks, 0 `gs:`)

| Spec ID | RVA | Export Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast709`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH71-0001` | `0xa0daa0` | `FsRtlAllocateExtraCreateParameter` | `PAGE` / 1 ch | **218 B** | 217 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`) |
| `NT-BATCH71-0002` | `0x715c50` | `FsRtlDissectDbcs` | `PAGE` / 1 ch | **210 B** | 209 B | 3 | `1` (`ok`) | `{0}` | **0 calls**; globals `0xfd8000`, `0xfd8090` |
| `NT-BATCH71-0003` | `0x443060` | `IoSetCompletionRoutineEx` | `.text` / 1 ch | **191 B** | 190 B | **7 (`GT4`)** | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`); fn ptr `0x3ab130` |
| `NT-BATCH71-0004` | `0x396d10` | `RtlDelete` | `.text` / 1 ch | **157 B** | 155 B | 1 | `1` (`ok`) | `{0}` | `0x396f80*`, `0x396fa8*`, `0x398640*` *(all in `pn_fast709`)* |
| `NT-BATCH71-0005` | `0x430910` | `MmAreMdlPagesCached` | `.text` / 1 ch | **151 B** | 149 B | 1 | `1` (`ok`) | `{0}` | **0 calls**; global `0xe2dd20` + PFN DB base `0xffffde0000000000` |
| `NT-BATCH71-0006` | `0x89bc70` | `RtlPrefixString` | `PAGE` / 1 ch | **150 B** | 149 B | 3 | `1` (`ok`) | `{0}` | `0x6c3910*` (`memcmp`), `0x899e80*` (`RtlUpperChar`) |
| `NT-BATCH71-0007` | `0x9b9d10` | `FsRtlRemoveExtraCreateParameter` | `PAGE` / 1 ch | **145 B** | 144 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)**; `__fastfail(3)` on corrupt list |
| `NT-BATCH71-0008` | `0x3bba00` | `KeIsSubsetAffinityEx` | `.text` / 1 ch | **140 B** | 139 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH71-0009` | `0x791730` | `RtlIsPartialPlaceholderFileInfo` | `PAGE` / 1 ch | **133 B** | 131 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH71-0010` | `0x41db00` | `KeEnumerateNextProcessor` | `.text` / 1 ch | **132 B** | 130 B | 2 | `1` (`ok`) | `{0}` | **0 calls**; global `0xf22ad8` |
| `NT-BATCH71-0011` | `0x498600` | `RtlGetElementGenericTableAvl` | `.text` / 1 ch (+151 B cold) | **130 B** | 280 B | 2 | `1` (`ok`) | `{0}` / `{4}` | `0x3ed780`, `0x3ed968` *(both co-specced pure leaves)* |
| `NT-BATCH71-0012` | `0x9d43c0` | `RtlIsElevatedRid` | `PAGE` / 1 ch | **127 B** | 125 B | 1 | `1` (`ok`) | `{0}` | `0x456eb0*`, `0x4696b0*`; const table `0x2c9d0` |
| `NT-BATCH71-0013` | `0xa13400` | `IoUpdateLinkShareAccessEx` | `PAGE` / 1 ch | **127 B** | 125 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH71-0014` | `0x4cb030` | `IoInitializeRemoveLockEx` | `.text` / 1 ch | **126 B** | 125 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | **0 calls**; global `0xfc6ae0` |
| `NT-BATCH71-0015` | `0xa762e0` | `RtlGetAppContainerSidType` | `PAGE` / 1 ch (+11 B cold) | **123 B** | 133 B | 2 | `1` (`ok`) | `{0}` / `{4}` | `0x4696b0*`, `0x6b7390*`; const `0x1a9d8` |

### 1.2 Co-Specced Pure Leaf Helpers (**136 B `.pdata` / 100 B manifest native**, 0 SEH, 0 locks, 0 calls, 0 globals)

| RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Role |
|---|---|---|---:|---:|---:|---|---|---|
| `0x3ed780` | `sub_1403ed780` (`RtlpAvlRealSuccessor`) | `.text` / 1 ch | 65 B | 31 B *(truncated)* | 1 | `0` (`tail_to_raw_priv` — false positive) | `{0}` | Pure 0-call in-order successor on `RTL_BALANCED_LINKS`; called by `0011` cold |
| `0x3ed968` | `sub_1403ed968` (`RtlpAvlRealPredecessor`) | `.text` / 1 ch | 71 B | 69 B | 1 | `1` (`ok`) | `{0}` | Pure 0-call in-order predecessor on `RTL_BALANCED_LINKS`; called by `0011` cold |

*Combined batch71 footprint (15 main + 2 newly co-specced helpers): **2,396 B `.pdata` (+162 B cold = 2,558 B total code) / 2,501 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch
- `0xa0daa0` (`FsRtlAllocateExtraCreateParameter`): **6 args** (`PoolTag` at caller `[rsp+0x28]`, `EcpContext` at `[rsp+0x30]`).
- `0x443060` (`IoSetCompletionRoutineEx`): **7 args** (`InvokeOnSuccess` at caller `[rsp+0x28]`, `InvokeOnError` at `[rsp+0x30]`, `InvokeOnCancel` at `[rsp+0x38]`).
- `0x4cb030` (`IoInitializeRemoveLockEx`): **5 args** (`RemlockSize` at caller `[rsp+0x28]`).

---

## 2. Shared Callees, Global RVAs & Verified NTSTATUS Map

### 2.1 External / Internal Callees

| RVA | In `pn_fast709` | Signature / Role | Used By |
|---|---|---|---|
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags: u64, size: usize, tag: u32) -> *mut u8` (zero-initialized pool) | `0001`, `0003` |
| `0x396f80` | **Yes** (`RtlSubtreePredecessor`) | `RtlSubtreePredecessor(links: *mut SplayLinks) -> *mut SplayLinks` | `0004` |
| `0x396fa8` | **Yes** (`sub_140396fa8`) | `RtlpSwapSplayLinks(a: *mut SplayLinks, b: *mut SplayLinks)` (swaps two nodes' tree positions) | `0004` |
| `0x398640` | **Yes** (`RtlSplay`) | `RtlSplay(links: *mut SplayLinks) -> *mut SplayLinks` | `0004` |
| `0x6c3910` | **Yes** (`memcmp`) | `memcmp(a: *const u8, b: *const u8, len: usize) -> i32` | `0006` |
| `0x899e80` | **Yes** (`RtlUpperChar`) | `RtlUpperChar(ch: u8) -> u8` | `0006` |
| `0x456eb0` | **Yes** (`RtlSubAuthoritySid`) | `RtlSubAuthoritySid(sid: *const Sid, sub_idx: u32) -> *const u32` | `0012` |
| `0x4696b0` | **Yes** (`RtlSubAuthorityCountSid`) | `RtlSubAuthorityCountSid(sid: *const Sid) -> *const u8` | `0012`, `0015` |
| `0x6b7390` | **Yes** (`RtlCompareMemory`) | `RtlCompareMemory(src1: *const u8, src2: *const u8, len: usize) -> usize` | `0015` |
| `0x3ed780` | No *(co-specced here)* | `RtlpAvlRealSuccessor(node: *const BalancedLinks) -> *mut BalancedLinks` | `0011` (cold) |
| `0x3ed968` | No *(co-specced here)* | `RtlpAvlRealPredecessor(node: *const BalancedLinks) -> *mut BalancedLinks` | `0011` (cold) |

*Note:* Every single callee of the 15 main targets is either already in `pn_fast709` or one of the 2 pure 0-call helpers co-specced in this document.

### 2.2 Global Data / Code-Pointer RVAs (`target-binary-fact`)

| RVA | Section | Type / Value | Meaning | Used By |
|---|---|---|---|---|
| `0xfd8000` | `PAGEDATA` | `u8` (file byte `0x00`) | `NlsMbOemCodePageTag` (non-zero when active OEM code page is DBCS) | `0002` |
| `0xfd8090` | `PAGEDATA` | `*const u16` (file ptr `0x140fd8a00`) | `NlsOemLeadByteInfo` (256-entry `u16` lead-byte lookup table indexed by byte value) | `0002` |
| `0x3ab130` | `.text` | code pointer | `IopUnloadSafeCompletion` wrapper installed into next IRP stack location; checks wrapper flags at `+0x18` (error) / `+0x19` (success) | `0003` |
| `0xe2dd20` | `.data` | `u64` (runtime-init) | `MmHighestPhysicalPageNumber` (upper inclusive bound checked before indexing PFN DB) | `0005` |
| `0xf22ad8` | `.data` | `*const u32` (runtime-init) | `KiProcessorNumberToIndexMappingTable` (maps `((group << 6) + bit)` to `PROCESSOR_NUMBER` packed `u32`) | `0010` |
| `0x2c9d0` | `.rdata` | `[u32; 19]` | Elevated RID table: `[512, 516, 521, 498, 517, 518, 519, 520, 544, 547, 548, 549, 550, 551, 553, 554, 556, 569, 114]` (`0x200, 0x204, 0x209, 0x1f2, 0x205, 0x206, 0x207, 0x208, 0x220, 0x223, 0x224, 0x225, 0x226, 0x227, 0x229, 0x22a, 0x22c, 0x239, 0x72`) | `0012` |
| `0xfc6ae0` | `ALMOSTRO` | `u32` (runtime-init) | Unresolved-name runtime scale factor multiplied by `MaxLockedMinutes * 600_000_000` (`0x23c34600`) to compute checked `MaxLockedTicks` *(needs-symbol-verification before naming)* | `0014` |
| `0x1a9d8` | `.rdata` | `[u8; 6]` | `SECURITY_APP_PACKAGE_AUTHORITY` = `[0x00, 0x00, 0x00, 0x00, 0x00, 0x0f]` | `0015` |

### 2.3 Verified NTSTATUS Constants (`official` `ntstatus.h` + binary verification)

| Constant | Hex | Used By |
|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | `0001`, `0003`, `0007`, `0009`, `0010`, `0015` |
| `STATUS_INVALID_INFO_CLASS` | `0xC0000003` | `0009` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `0003` |
| `STATUS_INTEGER_OVERFLOW` | `0xC0000095` | `0001` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `0001`, `0003` |
| `STATUS_NOT_SUPPORTED` | `0xC00000BB` | `0009` |
| `STATUS_NOT_FOUND` | `0xC0000225` | `0007`, `0010` |
| `STATUS_NOT_APPCONTAINER` | `0xC000A200` | `0015` |

---

## 3. Extra Create Parameter (ECP) & Path Dissection Specifications

### 3.1 `NT-BATCH71-0001` — `0xa0daa0` (`FsRtlAllocateExtraCreateParameter`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 6 args — `GT4`):**
  ```c
  NTSTATUS FsRtlAllocateExtraCreateParameter(
      LPCGUID                               EcpType,         // arg1 (rcx)
      ULONG                                 SizeOfContext,   // arg2 (edx)
      FSRTL_ALLOCATE_ECP_FLAGS              Flags,           // arg3 (r8d)
      PFSRTL_EXTRA_CREATE_PARAMETER_CLEANUP_CALLBACK CleanupCallback, // arg4 (r9)
      ULONG                                 PoolTag,         // arg5 ([rsp+0x28])
      PVOID                                *EcpContext       // arg6 ([rsp+0x30])
  );
  ```
- **Header layout (`ECP_HEADER`, size `0x48` bytes preceding returned `*EcpContext`):**
  | Offset | Size | Field | Initial Value |
  |---|---:|---|---|
  | `+0x00` | 4 | `Signature` | `0x48706345` (`"EcpH"` ASCII LE) |
  | `+0x04` | 4 | `Spare` | `0` |
  | `+0x08` | 16 | `ListEntry` (`Flink`, `Blink`) | `{ 0, 0 }` |
  | `+0x18` | 16 | `Type` (`GUID`) | 16-byte unaligned copy from `*EcpType` |
  | `+0x28` | 8 | `CleanupCallback` | `CleanupCallback` |
  | `+0x30` | 4 | `Flags` | `0x02 \| (0x40 if (arg3 & 0x02) != 0 else 0)` |
  | `+0x34` | 4 | `Size` | `SizeOfContext.wrapping_add(0x48)` (32-bit total size including header) |
  | `+0x38` | 8 | `List` / reserved | `0` |
  | `+0x40` | 8 | `Context` / reserved | `0` |
- **Validation order & behavior:**
  1. **Unconditionally** write `*EcpContext = NULL` before any validation.
  2. Compute `total_size = SizeOfContext.wrapping_add(0x48)` (32-bit unsigned).
  3. If `total_size < 0x48` (i.e., `SizeOfContext > 0xFFFF_FFB7`), return `STATUS_INTEGER_OVERFLOW` (`0xC0000095`).
  4. Map `Flags`:
     - If `(Flags & 0x02) != 0` (`FSRTL_ALLOCATE_ECP_FLAG_NONPAGED_POOL`): `ecp_flags = 0x42`, `pool_flags = 0x40` (`POOL_FLAG_NON_PAGED`).
     - Else: `ecp_flags = 0x02`, `pool_flags = 0x100` (`POOL_FLAG_PAGED`).
     - If `(Flags & 0x01) != 0` (`FSRTL_ALLOCATE_ECP_FLAG_CHARGE_QUOTA`): `pool_flags |= 0x01` (`POOL_FLAG_USE_QUOTA`).
     - All other bits of `Flags` are ignored.
  5. Call `ExAllocatePool2(pool_flags, total_size as u64, PoolTag)` (`0xb800f0*`).
  6. If allocation returns `NULL`, return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`).
  7. Populate the `0x48`-byte header per the table above (the caller context bytes at `+0x48..+total_size` remain zeroed from `ExAllocatePool2`).
  8. Write `*EcpContext = base + 0x48` and return `STATUS_SUCCESS` (`0x00000000`).
- **Python-verified test vectors:**

  | `SizeOfContext` | `Flags` | Pool Succeeds | Return Status | `pool_flags` | `total_size` | `header.Flags` |
  |---|---|---|---:|---:|---:|---:|
  | `0x10` | `0` | Yes | `0x00000000` | `0x100` | `0x58` | `0x02` |
  | `0x20` | `1` | Yes | `0x00000000` | `0x101` | `0x68` | `0x02` |
  | `0x20` | `2` | Yes | `0x00000000` | `0x040` | `0x68` | `0x42` |
  | `0x20` | `3` | Yes | `0x00000000` | `0x041` | `0x68` | `0x42` |
  | `0x20` | `4` | Yes | `0x00000000` | `0x100` | `0x68` | `0x02` |
  | `0xFFFFFFB7` | `0` | Yes | `0x00000000` | `0x100` | `0xFFFFFFFF` | `0x02` |
  | `0xFFFFFFB8` | `0` | Yes | `0xC0000095` | *(not called)* | — | — |
  | `0xFFFFFFFF` | `2` | Yes | `0xC0000095` | *(not called)* | — | — |
  | `0x10` | `0` | No | `0xC000009A` | `0x100` | `0x58` | — |

---

### 3.2 `NT-BATCH71-0002` — `0x715c50` (`FsRtlDissectDbcs`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 3 args):**
  ```c
  VOID FsRtlDissectDbcs(
      ANSI_STRING  Path,          // arg1 (rcx = &Path on x64 by-value >8B)
      PANSI_STRING FirstName,     // arg2 (rdx)
      PANSI_STRING RemainingName  // arg3 (r8)
  );
  ```
- **`ANSI_STRING` layout:** `+0x00: u16 Length`, `+0x02: u16 MaximumLength`, `+0x08: *mut u8 Buffer`.
- **Algorithm & state transitions:**
  1. Zero both output headers (`Length = 0`, `MaximumLength = 0`, `Buffer = NULL`).
  2. Read `len = Path.Length` (`u16` zero-extended to `u32`). If `len == 0`, return immediately.
  3. Read `buf = Path.Buffer` and `first_byte = buf[0]`.
  4. Set `starts_backslash = (first_byte == 0x5C)` (`'\\'`). Set `i = if starts_backslash { 1 } else { 0 }`.
  5. While `i < len`:
     - Read `c = buf[i]` (zero-extended `u8`).
     - If `c == 0x5C` (`'\\'`), break.
     - If `c >= 0x80` AND `*(u8*)0xfd8000 != 0` (`NlsMbOemCodePageTag`) AND `(*(const u16**)0xfd8090)[c] != 0` (`NlsOemLeadByteInfo[c]`): advance `i += 1` to skip the trailing byte (even if it is `'\\'` or past end of buffer!).
     - Advance `i += 1`.
  6. Compute `first_off = if starts_backslash { 1 } else { 0 }` and `first_len = (i as u16).wrapping_sub(first_off as u16)`.
  7. Write `FirstName = { Length: first_len, MaximumLength: first_len, Buffer: buf + first_off }`.
  8. If `i < len` (stopped on a separator `'\\'`):
     - Compute `rem_len = (len as u16).wrapping_sub(i as u16).wrapping_sub(1)`.
     - Write `RemainingName = { Length: rem_len, MaximumLength: rem_len, Buffer: buf + i + 1 }`.
- **Quirk — `QUIRK-FSRTL-DBCS-DANGLING-LEAD`:** When `NlsMbOemCodePageTag != 0` and the final byte of `Path` is a DBCS lead byte (`c >= 0x80 && NlsOemLeadByteInfo[c] != 0`), step 5 increments `i` by 2 without checking `i + 1 < len`, so `FirstName.Length` **overshoots `Path.Length` by 1** (e.g., input `"\x81"` produces `FirstName.Length = 2`). Must preserve for exact parity.
- **Python-verified test vectors** (with `lead[0x81] = 1`):

  | Case | `Path` | `mb_tag` | `FirstName` (`len, max, off, slice`) | `RemainingName` (`len, max, off, slice`) |
  |---|---|---:|---|---|
  | empty | `b""` | 0 | `(0, 0, NULL)` | `(0, 0, NULL)` |
  | root | `b"\\"` | 0 | `(0, 0, 1, b"")` | `(0, 0, NULL)` |
  | single | `b"foo"` | 0 | `(3, 3, 0, b"foo")` | `(0, 0, NULL)` |
  | leading_bs | `b"\\foo"` | 0 | `(3, 3, 1, b"foo")` | `(0, 0, NULL)` |
  | two_part | `b"\\foo\\bar\\baz"` | 0 | `(3, 3, 1, b"foo")` | `(7, 7, 5, b"bar\\baz")` |
  | no_lead_bs | `b"foo\\bar"` | 0 | `(3, 3, 0, b"foo")` | `(3, 3, 4, b"bar")` |
  | trailing_bs | `b"\\foo\\"` | 0 | `(3, 3, 1, b"foo")` | `(0, 0, 5, b"")` |
  | double_bs | `b"\\\\server\\share"` | 0 | `(0, 0, 1, b"")` | `(12, 12, 2, b"server\\share")` |
  | dbcs_trail_bs | `b"\\a\x81\\b\\c"` | 1 | `(4, 4, 1, b"a\x81\\b")` | `(1, 1, 6, b"c")` |
  | dbcs_sbcs_off | `b"\\a\x81\\b\\c"` | 0 | `(2, 2, 1, b"a\x81")` | `(3, 3, 4, b"b\\c")` |
  | dbcs_dangling_lead | `b"\x81"` | 1 | **`(2, 2, 0)`** *(overshoot quirk)* | `(0, 0, NULL)` |
  | dbcs_dangling_bs | `b"\\\x81"` | 1 | **`(2, 2, 1)`** *(overshoot quirk)* | `(0, 0, NULL)` |

---

### 3.3 `NT-BATCH71-0007` — `0x9b9d10` (`FsRtlRemoveExtraCreateParameter`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 4 args):**
  ```c
  NTSTATUS FsRtlRemoveExtraCreateParameter(
      PECP_LIST EcpList,              // arg1 (rcx)
      LPCGUID   EcpType,              // arg2 (rdx)
      PVOID    *EcpContext,           // arg3 (r8)
      ULONG    *EcpContextSize        // arg4 (r9, optional/nullable)
  );
  ```
- **Struct offsets used** (exact match with `NT-BATCH71-0001` where `entry == ecp_header + 0x08`):
  - `EcpList + 0x08`: doubly-linked `LIST_ENTRY` head (`ListHead`).
  - `entry + 0x00`: `Flink`, `entry + 0x08`: `Blink`.
  - `entry + 0x10`: `Type` (`GUID`, 16 B).
  - `entry + 0x28`: `Flags` (`u32`).
  - `entry + 0x2C`: `Size` (`u32`, total size including `0x48`-byte header).
  - `entry + 0x40`: `EcpContext` user payload pointer.
- **Validation order & behavior:**
  1. Unconditionally set `*EcpContext = NULL`. (Does **not** touch `*EcpContextSize` on miss — unlike `FsRtlFindExtraCreateParameter`.)
  2. Walk `cur = ListHead.Flink` while `cur != &ListHead`:
     - Compare 16-byte GUID at `cur + 0x10` against `*EcpType` as two `u64` words (low 8 bytes first, then high 8 bytes).
     - If matched:
       a. Set `ECP_FLAG_ACCESSED` (`0x04`): `*(u32*)(cur + 0x28) |= 0x04`.
       b. Safe doubly-linked unlink integrity check: verify `cur.Flink.Blink == cur` AND `cur.Blink.Flink == cur`; if either fails, trigger `__fastfail(3)` (`FAST_FAIL_CORRUPT_LIST_ENTRY`, `int 0x29` with `ecx = 3`).
       c. Unlink: `cur.Blink.Flink = cur.Flink; cur.Flink.Blink = cur.Blink`.
       d. Clear `cur.Flink = NULL; cur.Blink = NULL`.
       e. Write `*EcpContext = cur + 0x40`.
       f. If `EcpContextSize != NULL`: write `*EcpContextSize = (*(u32*)(cur + 0x2C)).wrapping_sub(0x48)`.
       g. Return `STATUS_SUCCESS` (`0x00000000`).
     - Else advance `cur = cur.Flink`.
  3. If end of list reached without match: return `STATUS_NOT_FOUND` (`0xC0000225`). (`*EcpContext` remains `NULL`; `*EcpContextSize` untouched.)
- **Deterministic test vectors:**
  - Empty list (`Flink == &ListHead`): `*EcpContext = NULL`, returns `0xC0000225`.
  - Match with `Size = 0x68`, `EcpContextSize != NULL`: sets `Flags |= 0x04`, unlinks & zeroes `Flink/Blink`, sets `*EcpContext = entry + 0x40`, sets `*EcpContextSize = 0x20`, returns `0x00000000`.
  - Match with `EcpContextSize == NULL`: unlinks & sets `*EcpContext`, returns `0x00000000`.
  - Match with same low `u64` but different high `u64`: skipped; returns `0xC0000225` if no other entry matches.
  - Corrupt `Blink->Flink != cur` on matched node: `Flags |= 0x04` happens **before** `__fastfail(3)` (`FAST_FAIL_CORRUPT_LIST_ENTRY`).

---

## 4. I/O Manager Specifications

### 4.1 `NT-BATCH71-0003` — `0x443060` (`IoSetCompletionRoutineEx`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 7 args — `GT4`):**
  ```c
  NTSTATUS IoSetCompletionRoutineEx(
      PDEVICE_OBJECT         DeviceObject,      // arg1 (rcx)
      PIRP                   Irp,               // arg2 (rdx)
      PIO_COMPLETION_ROUTINE CompletionRoutine, // arg3 (r8)
      PVOID                  Context,           // arg4 (r9)
      BOOLEAN                InvokeOnSuccess,   // arg5 ([rsp+0x28])
      BOOLEAN                InvokeOnError,     // arg6 ([rsp+0x30])
      BOOLEAN                InvokeOnCancel     // arg7 ([rsp+0x38])
  );
  ```
- **Wrapper context layout (`0x20` bytes allocated from non-paged pool, tag `0x73556f49` = `"IoUs"`):**
  | Offset | Size | Field |
  |---|---:|---|
  | `+0x00` | 8 | `DeviceObject` |
  | `+0x08` | 8 | `Context` |
  | `+0x10` | 8 | `CompletionRoutine` |
  | `+0x18` | 1 | `InvokeOnError` *(note: error is FIRST, before success!)* |
  | `+0x19` | 1 | `InvokeOnSuccess` |
  | `+0x1A` | 1 | `InvokeOnCancel` |
  | `+0x1B` | 5 | zeroed padding (from `ExAllocatePool2`) |
- **Validation order & behavior:**
  1. Check the three boolean flags (byte-tested `!= 0`) in order: `InvokeOnError`, then `InvokeOnCancel`, then `InvokeOnSuccess`. If **all three** are `0`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`) without allocating.
  2. Call `ExAllocatePool2(0x40 /* POOL_FLAG_NON_PAGED */, 0x20, 0x73556f49)` (`0xb800f0*`).
  3. If allocation returns `NULL`, return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`).
  4. Populate the `0x20`-byte wrapper context per the table above.
  5. Read `cur_stack = *(const u8**)(Irp + 0xB8)` (`Tail.Overlay.CurrentStackLocation`; the next stack location is `cur_stack - 0x48`):
     - `*(u64*)(cur_stack - 0x08) = wrapper_ctx` (`next_stack->Context`).
     - `*(u64*)(cur_stack - 0x10) = 0x1403ab130` (`next_stack->CompletionRoutine`, `IopUnloadSafeCompletion`).
     - `*(u8*)(cur_stack - 0x45) = 0xE0` (`next_stack->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL`).
  6. Return `STATUS_SUCCESS` (`0x00000000`).
- **Quirk — `QUIRK-IO-SETCMPEX-ALWAYS-E0`:** `next_stack->Control` is **always** overwritten to `0xE0` (all three invoke bits set), never masked to the caller's booleans, so the wrapper always runs on completion to free the `0x20`-byte context.
- **Deterministic test vectors:**
  - `(0, 0, 0)` flags → `0xC000000D`, pool not called, IRP untouched.
  - `(1, 0, 0)` flags, pool succeeds → `0x00000000`, `ctx[0x18..0x1b] = [0, 1, 0]`, `next_stack->Control = 0xE0`.
  - `(0, 1, 0)` flags, pool succeeds → `0x00000000`, `ctx[0x18..0x1b] = [1, 0, 0]`, `next_stack->Control = 0xE0`.
  - `(0, 0, 1)` flags, pool fails → `0xC000009A`, IRP untouched.

---

### 4.2 `NT-BATCH71-0013` — `0xa13400` (`IoUpdateLinkShareAccessEx`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 4 args):**
  ```c
  VOID IoUpdateLinkShareAccessEx(
      PFILE_OBJECT       FileObject,      // arg1 (rcx)
      PSHARE_ACCESS      ShareAccess,     // arg2 (rdx)
      PLINK_SHARE_ACCESS LinkShareAccess, // arg3 (r8, nullable)
      ULONG              IoShareAccessFlags // arg4 (r9b tested)
  );
  ```
- **Struct offsets:**
  - `FileObject`: `+0x4A` `ReadAccess (u8)`, `+0x4B` `WriteAccess (u8)`, `+0x4C` `DeleteAccess (u8)`, `+0x4D` `SharedRead (u8)`, `+0x4E` `SharedWrite (u8)`, `+0x4F` `SharedDelete (u8)`, `+0xD0` `FileObjectExtension (*const u32, nullable)`.
  - `ShareAccess`: `+0x00` `OpenCount`, `+0x04` `Readers`, `+0x08` `Writers`, `+0x0C` `Deleters`, `+0x10` `SharedRead`, `+0x14` `SharedWrite`, `+0x18` `SharedDelete` (all `u32`).
  - `LinkShareAccess`: `+0x00` `OpenCount`, `+0x04` `Deleters`, `+0x08` `SharedDelete` (all `u32`).
- **Behavior:**
  1. Compute `skip = (FileObject->FileObjectExtension != NULL) && ((*(u32*)FileObject->FileObjectExtension & 0x01) != 0)`.
  2. If `ReadAccess == 0 && WriteAccess == 0 && DeleteAccess == 0`, return immediately (no-op).
  3. If `skip`, return immediately (no-op).
  4. Increment `ShareAccess->OpenCount` by 1 and add each zero-extended byte access/share flag to its corresponding `u32` counter (`Readers += ReadAccess`, `Writers += WriteAccess`, `SharedRead += SharedRead`, `SharedWrite += SharedWrite`, `Deleters += DeleteAccess`, `SharedDelete += SharedDelete`).
  5. If `LinkShareAccess != NULL`:
     - `LinkShareAccess->OpenCount += 1`.
     - If `(IoShareAccessFlags as u8 & 0x80) == 0` (bit 7 clear, i.e., `IO_SHARE_ACCESS_NO_WRITE_PERMISSION` not set): `LinkShareAccess->Deleters += DeleteAccess`.
     - `LinkShareAccess->SharedDelete += SharedDelete`.
- **Python-verified test vectors** (initial counters all 0):

  | Case | `ext_flag0` | `(R,W,D,SR,SW,SD)` | `flags` | `ShareAccess` out `(O,R,W,D,SR,SW,SD)` | `LinkShareAccess` out `(O,D,SD)` |
  |---|---|---|---|---|---|
  | all_rwd_zero | `None` | `(0,0,0,1,1,1)` | `0x00` | `(0,0,0,0,0,0,0)` | `(0,0,0)` |
  | ext_bit0_set | `1` | `(1,0,0,1,0,0)` | `0x00` | `(0,0,0,0,0,0,0)` | `(0,0,0)` |
  | normal_lsa | `0` | `(1,1,1,1,0,1)` | `0x00` | `(1,1,1,1,1,0,1)` | `(1,1,1)` |
  | flag_0x80 | `None` | `(0,0,1,0,0,1)` | `0x80` | `(1,0,0,1,0,0,1)` | `(1,0,1)` |
  | null_lsa | `None` | `(1,1,0,0,1,0)` | `0x00` | `(1,1,0,0,0,1,0)` | *(NULL)* |

---

### 4.3 `NT-BATCH71-0014` — `0x4cb030` (`IoInitializeRemoveLockEx`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 5 args — `GT4`):**
  ```c
  VOID IoInitializeRemoveLockEx(
      PIO_REMOVE_LOCK Lock,             // arg1 (rcx)
      ULONG           AllocateTag,      // arg2 (edx)
      ULONG           MaxLockedMinutes, // arg3 (r8d)
      ULONG           HighWatermark,    // arg4 (r9d)
      ULONG           RemlockSize       // arg5 ([rsp+0x28])
  );
  ```
- **Behavior:**
  1. If `Lock == NULL`, return immediately (no-op).
  2. If `RemlockSize != 0x20 && RemlockSize != 0x78`, return immediately (no-op).
  3. If `RemlockSize == 0x78` (checked/debug layout), initialize extended fields:
     - `*(u32*)(Lock + 0x20) = 0x434F4C52` (`"RLOC"` ASCII LE).
     - `*(u32*)(Lock + 0x24) = HighWatermark`.
     - `*(u64*)(Lock + 0x28) = ((*(u32*)0xfc6ae0 as u64).wrapping_mul(MaxLockedMinutes as u64)).wrapping_mul(0x23C3_4600)` (`600_000_000`).
     - `*(u32*)(Lock + 0x30) = if AllocateTag != 0 { AllocateTag } else { 0x72706E50 /* "Pnpr" */ }`.
     - `*(u64*)(Lock + 0x48) = 0`.
     - `*(u32*)(Lock + 0x50) = 0`.
     - `*(u64*)(Lock + 0x70) = 0`.
  4. For both `RemlockSize == 0x20` and `0x78`, initialize common header (`+0x00..+0x1F`):
     - `*(u8*)(Lock + 0x00) = 0` (`Removed = FALSE`).
     - `*(u32*)(Lock + 0x04) = 1` (`IoCount = 1`).
     - `*(u16*)(Lock + 0x08) = 0x0001` (`RemoveEvent.Header.Type = 1` [SynchronizationEvent], byte `+0x09 = 0`).
     - `*(u8*)(Lock + 0x0A) = 0x06` (`RemoveEvent.Header.Size = 6`).
     - `*(u32*)(Lock + 0x0C) = 0` (`RemoveEvent.Header.SignalState = 0`).
     - `*(u64*)(Lock + 0x10) = Lock + 0x10` (`WaitListHead.Flink` self-link).
     - `*(u64*)(Lock + 0x18) = Lock + 0x10` (`WaitListHead.Blink` self-link).
- **Quirk:** Bytes `+0x01..+0x03`, `+0x0B`, `+0x34..+0x47`, `+0x54..+0x6F` are **not** zeroed; invalid `RemlockSize` values silently no-op.
- **Python-verified `MaxLockedTicks` vectors:**

  | `*(u32*)0xfc6ae0` | `MaxLockedMinutes` | `*(u64*)(Lock + 0x28)` |
  |---:|---:|---:|
  | `0` | `1` | `0x0000000000000000` |
  | `1` | `1` | `0x0000000023C34600` |
  | `1` | `5` | `0x00000000B2D05E00` |
  | `156250` | `1` | `0x00005543DF729C00` |
  | `0xFFFFFFFF` | `2` | `0x47868BFFB8797400` *(wrapping 64-bit)* |

---

## 5. Data-Structure, Memory & File-Info Specifications

### 5.1 `NT-BATCH71-0004` — `0x396d10` (`RtlDelete`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 1 arg):** `PRTL_SPLAY_LINKS RtlDelete(PRTL_SPLAY_LINKS Links);`
- **`RTL_SPLAY_LINKS` offsets:** `+0x00: Parent`, `+0x08: LeftChild`, `+0x10: RightChild`.
- **Algorithm:**
  1. If `Links->LeftChild != NULL && Links->RightChild != NULL`:
     - `pred = RtlSubtreePredecessor(Links)` (`0x396f80*`).
     - `RtlpSwapSplayLinks(pred, Links)` (`0x396fa8*`).
     *(After swapping with its predecessor, `Links` has no right child.)*
  2. Read `child = Links->LeftChild`. If `child == NULL`, read `child = Links->RightChild`.
  3. **If `child != NULL`:**
     - Read `parent = Links->Parent`.
     - If `parent == Links` (deleting root): set `child->Parent = child` and return `child` *(no splay)*.
     - Else: replace the matching child slot on `parent` (`LeftChild` if `parent->LeftChild == Links`, else `RightChild`) with `child`, set `child->Parent = parent`, and return `RtlSplay(parent)` (`0x398640*`).
  4. **Else (`Links` is a leaf — both children `NULL`):**
     - Read `parent = Links->Parent`.
     - If `parent == Links` (sole node in tree): return `NULL`.
     - Else: set the matching child slot on `parent` (`LeftChild` if `parent->LeftChild == Links`, else `RightChild`) to `NULL`, and return `RtlSplay(parent)` (`0x398640*`).
- **Deterministic test vectors:**
  - Sole root (`P=R, L=0, R=0`): returns `NULL`.
  - Root with 1 child (`L=C` or `R=C`): sets `C.P = C`, returns `C` (no `RtlSplay`).
  - Non-root leaf (`P.L == N`): sets `P.L = NULL`, returns `RtlSplay(P)`.
  - Non-root 1-child (`P.R == N, N.R = C`): sets `P.R = C`, `C.P = P`, returns `RtlSplay(P)`.
  - 2-child node: swaps with `RtlSubtreePredecessor(N)` first, then unlinks from its new position and splays its new parent.

---

### 5.2 `NT-BATCH71-0005` — `0x430910` (`MmAreMdlPagesCached`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for x64 PFN DB base).
- **Prototype (`official`, 1 arg):** `BOOLEAN MmAreMdlPagesCached(PMDL MemoryDescriptorList);`
- **MDL offsets:** `+0x20: StartVa (u32 low read)`, `+0x28: ByteCount (u32)`, `+0x2C: ByteOffset (u32)`, `+0x30: PfnArray[u64]`.
- **Target-binary-fact PFN database stride & offsets:**
  - `MMPFN` stride = `0x30` bytes (computed as `pfn * 6 * 8`).
  - Base virtual address = `0xFFFF_DE00_0000_0000` (reads `u32` at `+0x20` and `u64` at `+0x28`).
- **Algorithm:**
  1. Compute `page_off = (ByteOffset.wrapping_add(StartVa_low)) & 0xFFF`.
  2. Compute `page_count = ((ByteCount as u64) + 0xFFF + (page_off as u64)) >> 12`.
  3. Set `i = 0`. Execute a **bottom-tested `do { ... } while i < page_count`** loop:
     a. Read `pfn = PfnArray[i]`.
     b. If `pfn > *(u64*)0xe2dd20` (`MmHighestPhysicalPageNumber`), return `0`.
     c. Read `q28 = *(u64*)(PFN_BASE + pfn * 0x30 + 0x28)`. If `(q28 & (1u64 << 54)) == 0`, return `0`.
     d. Read `d20 = *(u32*)(PFN_BASE + pfn * 0x30 + 0x20)`. If `((d20 >> 16) & 0xC0) != 0x40`, return `0`.
     e. `i += 1`.
  4. Return `1`.
- **Quirk — `QUIRK-MM-MDL-CACHED-BOTTEST`:** Because the loop is bottom-tested with no entry guard, `ByteCount == 0` with `page_off == 0` (`page_count == 0`) **still inspects `PfnArray[0]`** and returns `0` if `PfnArray[0]` fails any check.
- **Python-verified test vectors** (`highest_pfn = 10`; PFN 1/2 pass both checks, PFN 3 has bit 54 clear, PFNs 4/5/6 have cache bits `00`/`10`/`11`):

  | Case | `(ByteOffset, StartVa_low, ByteCount)` | `PfnArray` | Expected Return |
  |---|---|---|---:|
  | zero_bytes_fail_quirk | `(0, 0, 0)` | `[999]` | **`0`** *(bottom-tested loop)* |
  | zero_bytes_pass_quirk | `(0, 0, 0)` | `[1]` | `1` |
  | single_cached | `(0, 0, 0x1000)` | `[1]` | `1` |
  | cross_page_cached | `(0x800, 0, 0x1000)` | `[1, 2]` | `1` |
  | cross_page_va_off | `(0x400, 0x400, 0x1000)` | `[1, 2]` | `1` |
  | pfn_above_max | `(0, 0, 0x1000)` | `[11]` | `0` |
  | bit54_clear | `(0, 0, 0x1000)` | `[3]` | `0` |
  | cache_attr_00 / 10 / 11 | `(0, 0, 0x1000)` | `[4]` / `[5]` / `[6]` | `0` / `0` / `0` |
  | second_fails | `(0, 0, 0x2000)` | `[1, 5]` | `0` |

---

### 5.3 `NT-BATCH71-0006` — `0x89bc70` (`RtlPrefixString`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 3 args):**
  ```c
  BOOLEAN RtlPrefixString(
      const STRING *String1,        // arg1 (rcx, candidate prefix)
      const STRING *String2,        // arg2 (rdx, target string)
      BOOLEAN       CaseInSensitive // arg3 (r8b)
  );
  ```
- **Behavior:**
  1. Read `len1 = String1->Length` (`u16`), `buf1 = String1->Buffer`, `buf2 = String2->Buffer`.
  2. If `String2->Length < len1`, return `0`.
  3. If `CaseInSensitive == 0`: return `1` if `memcmp(buf1, buf2, len1 as usize) == 0` (`0x6c3910*`), else `0`.
  4. If `CaseInSensitive != 0`: for each index `i` in `0..len1`:
     - If `buf1[i] == buf2[i]`, continue.
     - Compute `u2 = RtlUpperChar(buf2[i])` (`0x899e80*`), then `u1 = RtlUpperChar(buf1[i])` (`0x899e80*`).
     - If `u1 != u2`, return `0`.
  5. Return `1`.
- **Python-verified test vectors:**

  | `String1` | `String2` | `CaseInSensitive` | Return |
  |---|---|---:|---:|
  | `""` | `""` | 0 | `1` |
  | `""` | `"abc"` | 1 | `1` |
  | `"abcd"` | `"abc"` | 1 | `0` |
  | `"ab"` | `"abc"` | 0 | `1` |
  | `"ab"` | `"ABc"` | 0 | `0` |
  | `"ab"` | `"ABc"` | 1 | `1` |
  | `"AbC"` | `"aBcDe"` | 1 | `1` |
  | `"abx"` | `"abc"` | 1 | `0` |

---

### 5.4 `NT-BATCH71-0009` — `0x791730` (`RtlIsPartialPlaceholderFileInfo`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 3 args):**
  ```c
  NTSTATUS RtlIsPartialPlaceholderFileInfo(
      LPCVOID               FileInformation,      // arg1 (rcx)
      FILE_INFORMATION_CLASS FileInformationClass, // arg2 (edx, signed i32)
      PBOOLEAN              IsPartialPlaceholder  // arg3 (r8)
  );
  ```
- **Exact `FileInformationClass` dispatch (Win11 26H2 `10.0.26100.9457`):**
  | `FileInformationClass` (dec / hex) | `FileAttributes` offset |
  |---|---:|
  | `2` (`0x02`), `3` (`0x03`), `37` (`0x25`), `38` (`0x26`), `60` (`0x3C`), `63` (`0x3F`), `68` (`0x44`), `70` (`0x46`), `77` (`0x4D`), `78` (`0x4E`), `79` (`0x4F`), `80` (`0x50`), `81` (`0x51`) | `+0x38` |
  | `35` (`0x23`, `FileAttributeTagInformation`) | `+0x00` |
  | Any other signed value `< 84` (`0x54`) | Returns `STATUS_NOT_SUPPORTED` (`0xC00000BB`), `*IsPartialPlaceholder` untouched |
  | Any signed value `>= 84` (`0x54`) | Returns `STATUS_INVALID_INFO_CLASS` (`0xC0000003`), `*IsPartialPlaceholder` untouched |
- **Attribute test:** For valid classes, read `attrs = *(u32*)(FileInformation + offset)`. Write `*IsPartialPlaceholder = ((attrs & 0x0044_0000) != 0) as u8` (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN`). Return `STATUS_SUCCESS` (`0x00000000`).
- **Python-verified boundary test vectors:**
  - Class `-1` → `0xC00000BB`; Class `INT_MIN` (`0x80000000`) → `0xC00000BB`; Class `1` → `0xC00000BB`.
  - Class `82` (`0x52`) → `0xC00000BB`; Class `83` (`0x53`) → `0xC00000BB`; Class `84` (`0x54`) → `0xC0000003`.
  - Class `35` (`0x23`), `*(u32*)(info+0x00) = 0x0004_0000` → `*out = 1`, `0x00000000`.
  - Class `68` (`0x44`), `*(u32*)(info+0x38) = 0x0040_0000` → `*out = 1`, `0x00000000`.
  - Class `81` (`0x51`), `*(u32*)(info+0x38) = 0x0000_0080` → `*out = 0`, `0x00000000`.

---

### 5.5 `NT-BATCH71-0011` — `0x498600` (`RtlGetElementGenericTableAvl`) + Helpers `0x3ed780` & `0x3ed968`

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 2 args):**
  ```c
  PVOID RtlGetElementGenericTableAvl(
      PRTL_AVL_TABLE Table, // arg1 (rcx)
      ULONG          I      // arg2 (edx)
  );
  ```
- **`RTL_AVL_TABLE` offsets:** `+0x10: BalancedRoot.RightChild` (tree root pointer), `+0x20: RestartKey` (cached node pointer), `+0x28: WhichOrderedElement` (`u32`, 0-based index of cached node), `+0x2C: NumberGenericTableElements` (`u32`).
- **`RTL_BALANCED_LINKS` offsets:** `+0x00: Parent`, `+0x08: LeftChild`, `+0x10: RightChild`; user payload at `+0x20`.
- **Algorithm (hot path `0x498600..0x498681` + cold path `0x6f63a8..0x6f643e`):**
  1. If `I == 0xFFFF_FFFF` OR `I.wrapping_add(1) > Table->NumberGenericTableElements`, return `NULL`.
  2. Read `node = Table->RestartKey`, `cur = Table->WhichOrderedElement`.
  3. If `node == NULL`: start at `node = Table->BalancedRoot.RightChild`, walk `LeftChild` while non-NULL to find the minimum node, set `cur = 0`, and write `Table->RestartKey = node; Table->WhichOrderedElement = 0`.
  4. If `I == cur`: return `node + 0x20`.
  5. **If `I < cur` (cold):**
     - If `I < (cur >> 1)`: find minimum node (from `Table->BalancedRoot.RightChild`, follow `LeftChild` while non-NULL) and step `node = RtlpAvlRealSuccessor(node)` (`0x3ed780`) `I` times.
     - Else: step `node = RtlpAvlRealPredecessor(node)` (`0x3ed968`) `cur - I` times.
  6. **Else (`I > cur`, cold):**
     - Let `dist_cur = I - cur`, `dist_max = NumberGenericTableElements - I`.
     - If `dist_cur <= dist_max` (unsigned `<=`): step `node = RtlpAvlRealSuccessor(node)` (`0x3ed780`) `dist_cur` times.
     - Else: find maximum node (from `Table->BalancedRoot.RightChild`, follow `RightChild` while non-NULL) and step `node = RtlpAvlRealPredecessor(node)` (`0x3ed968`) `dist_max - 1` times.
  7. Update cache: `Table->RestartKey = node; Table->WhichOrderedElement = I`.
  8. Return `node + 0x20`.
- **Co-specced pure leaf helpers:**
  - **`0x3ed780` (`RtlpAvlRealSuccessor(node)`):** If `node->RightChild != NULL`, return the leftmost descendant of `node->RightChild`. Otherwise walk `cur = node; parent = node->Parent` while `parent->RightChild == cur` (`cur = parent; parent = parent->Parent`); return `parent` if `parent->LeftChild == cur`, else `NULL`.
  - **`0x3ed968` (`RtlpAvlRealPredecessor(node)`):** If `node->LeftChild != NULL`, return the rightmost descendant of `node->LeftChild`. Otherwise walk `cur = node; parent = node->Parent` while `parent->LeftChild == cur` (`cur = parent; parent = parent->Parent`); if `parent->RightChild != cur`, return `NULL`; if `parent->Parent == parent` (root sentinel), return `NULL`; else return `parent`.
- **Python-verified traversal-plan vectors:**

  | `N` | `cur` | `I` | Chosen Plan |
  |---:|---:|---:|---|
  | `0` | `0` | `0` | `NULL` |
  | `5` | `0` | `0xFFFFFFFF` | `NULL` |
  | `5` | `0` | `5` | `NULL` |
  | `5` | `3` | `3` | `HIT_CURRENT` |
  | `10` | `8` | `2` | `MIN_SUCC(2)` |
  | `10` | `8` | `3` | `MIN_SUCC(3)` |
  | `10` | `8` | `4` | `CUR_PRED(4)` |
  | `10` | `8` | `6` | `CUR_PRED(2)` |
  | `10` | `2` | `4` | `CUR_SUCC(2)` |
  | `10` | `2` | `6` | `CUR_SUCC(4)` |
  | `10` | `2` | `7` | `MAX_PRED(2)` |
  | `10` | `2` | `9` | `MAX_PRED(0)` |

---

## 6. Processor Affinity & Security SID Specifications

### 6.1 `NT-BATCH71-0008` — `0x3bba00` (`KeIsSubsetAffinityEx`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 2 args):**
  ```c
  BOOLEAN KeIsSubsetAffinityEx(
      PKAFFINITY_EX Affinity1, // arg1 (rcx, candidate subset)
      PKAFFINITY_EX Affinity2  // arg2 (rdx, candidate superset)
  );
  ```
- **`KAFFINITY_EX` offsets:** `+0x00: Count (u16)`, `+0x08: Bitmap[u64]`.
- **Behavior:**
  1. Let `n1 = Affinity1->Count`, `n2 = Affinity2->Count`, `min_n = min(n1, n2)`, `max_n = max(n1, n2)`.
  2. For each group `i` in `0..min_n`:
     - If `(Affinity2->Bitmap[i] & Affinity1->Bitmap[i]) != Affinity1->Bitmap[i]`, return `0`.
  3. If `n1 >= n2` (`Affinity1` has trailing groups):
     - For each group `i` in `min_n..max_n`:
       - If `Affinity1->Bitmap[i] != 0`, return `0`.
  4. Return `1`.
- **Python-verified test vectors:**

  | `Affinity1.Bitmap` | `Affinity2.Bitmap` | Return |
  |---|---|---:|
  | `[]` | `[]` | `1` |
  | `[0]` | `[0]` | `1` |
  | `[0b0101]` | `[0b1111]` | `1` |
  | `[0b1111]` | `[0b0101]` | `0` |
  | `[0b0011, 0]` | `[0b1111]` | `1` |
  | `[0b0011, 1]` | `[0b1111]` | `0` |
  | `[0b0011]` | `[0b0011, 0x80]` | `1` |
  | `[0, 0, 0]` | `[0]` | `1` |

---

### 6.2 `NT-BATCH71-0010` — `0x41db00` (`KeEnumerateNextProcessor`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype).
- **Prototype (`official`, 2 args):**
  ```c
  NTSTATUS KeEnumerateNextProcessor(
      PPROCESSOR_NUMBER      ProcNumber, // arg1 (rcx)
      PPROCESSOR_ENUM_ENTRY  EnumEntry   // arg2 (rdx)
  );
  ```
- **`PROCESSOR_ENUM_ENTRY` offsets:** `+0x00: Affinity (*const KAFFINITY_EX, nullable)`, `+0x08: State (u64)`, `+0x10: Number (u16, current group)`.
- **Behavior:**
  1. *(Dead store to caller shadow slot `[rsp+0x10] = 0` — unobservable.)*
  2. Determine `limit`:
     - If `EnumEntry->Affinity != NULL`: `limit = EnumEntry->Affinity->Count` (`u16`).
     - Else: `limit = (EnumEntry->Number as u32) + 1` *(single-group mode quirk)*.
  3. Loop:
     - Read `state = EnumEntry->State`, `group = EnumEntry->Number`.
     - If `state != 0`:
       a. `bit = state.trailing_zeros() as u8` (`bsf`).
       b. `EnumEntry->State = state & !(1u64 << bit)` (`btr`).
       c. `linear = ((group as u32) << 6) + (bit as u32)`.
       d. `table = *(const u32**)0xf22ad8` (`KiProcessorNumberToIndexMappingTable`).
       e. `*ProcNumber = table[linear]` (packed 32-bit `PROCESSOR_NUMBER`).
       f. Return `STATUS_SUCCESS` (`0x00000000`).
     - Else (`state == 0`):
       a. `group = group.wrapping_add(1)`; `EnumEntry->Number = group`.
       b. If `(group as u32) >= limit`, return `STATUS_NOT_FOUND` (`0xC0000225`).
       c. `EnumEntry->State = EnumEntry->Affinity->Bitmap[group as usize]`.
- **Quirk — `QUIRK-KE-ENUMPROC-NULL-AFF`:** When `EnumEntry->Affinity == NULL`, the routine still enumerates bits from the pre-seeded `EnumEntry->State` using `EnumEntry->Number` as the group, then increments `EnumEntry->Number` by 1 and returns `STATUS_NOT_FOUND` without dereferencing `Affinity`.
- **Python-verified test vectors** (mock map `table[i] = 1000 + i`):
  - Multi-group `Affinity = [0b1010, 0b0001]`, initial `(State = 0b1010, Number = 0)`:
    1. `(0x00000000, 1001, State=0b1000, Number=0)`
    2. `(0x00000000, 1003, State=0b0000, Number=0)`
    3. `(0x00000000, 1064, State=0b0000, Number=1)`
    4. `(0xC0000225, untouched, State=0b0000, Number=2)`
  - `Affinity = NULL`, initial `(State = 0b0100, Number = 1)`: returns `(0x00000000, 1066, State=0, Number=1)`.
  - `Affinity = NULL`, initial `(State = 0, Number = 1)`: returns `(0xC0000225, untouched, State=0, Number=2)`.

---

### 6.3 `NT-BATCH71-0012` — `0x9d43c0` (`RtlIsElevatedRid`)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for the 19-entry RID table at `0x2c9d0`).
- **Prototype (1 arg):** `BOOLEAN RtlIsElevatedRid(PSID_AND_ATTRIBUTES SidAndAttributes);`
- **Validation order & behavior:**
  1. If `SidAndAttributes == NULL`, return `0`.
  2. Read `attrs = *(u32*)(SidAndAttributes + 0x08)`. If `(attrs & 0x30) != 0` (`SE_GROUP_USE_FOR_DENY_ONLY | SE_GROUP_INTEGRITY`), return `0`.
  3. Read `sid = *(const Sid**)(SidAndAttributes + 0x00)`. Call `count = *RtlSubAuthorityCountSid(sid)` (`0x4696b0*`). If `count < 1`, return `0`.
  4. Call `sub0 = *RtlSubAuthoritySid(sid, 0)` (`0x456eb0*`). If `sub0.wrapping_sub(0x50) <= 0x1F` (i.e., `0x50 <= sub0 <= 0x6F`, inclusive `80..=111`), return `0`.
  5. Call `rid = *RtlSubAuthoritySid(sid, (count as u32) - 1)` (`0x456eb0*`).
  6. Linear scan the 19 `u32` values at RVA `0x2c9d0`:
     `[512, 516, 521, 498, 517, 518, 519, 520, 544, 547, 548, 549, 550, 551, 553, 554, 556, 569, 114]`.
     Return `1` if matched, else `0`.
- **Python-verified test vectors:**

  | Case | `attrs` | `SubAuthorities` | Return |
  |---|---:|---|---:|
  | null pointer | — | — | `0` |
  | deny_only | `0x10` | `[32, 544]` | `0` |
  | integrity | `0x20` | `[32, 544]` | `0` |
  | empty_subs | `0x00` | `[]` | `0` |
  | sub0_0x4f_ok | `0x00` | `[0x4F, 544]` | `1` |
  | sub0_0x50_excl | `0x00` | `[0x50, 544]` | `0` |
  | sub0_0x6f_excl | `0x00` | `[0x6F, 544]` | `0` |
  | sub0_0x70_ok | `0x00` | `[0x70, 544]` | `1` |
  | domain_admins | `0x00` | `[21, 1, 2, 3, 512]` | `1` |
  | rid_114_elev | `0x00` | `[21, 114]` | `1` |
  | rid_545_users | `0x00` | `[32, 545]` | `0` |

---

### 6.4 `NT-BATCH71-0015` — `0xa762e0` (`RtlGetAppContainerSidType`)

- **Evidence class:** `decompiler-derived` (`official` WDK prototype; `target-binary-fact` for authority bytes at `0x1a9d8`).
- **Prototype (`official`, 2 args):**
  ```c
  NTSTATUS RtlGetAppContainerSidType(
      PSID                    AppContainerSid,     // arg1 (rcx)
      PAPPCONTAINER_SID_TYPE  AppContainerSidType  // arg2 (rdx)
  );
  ```
- **Validation order & behavior (hot `0xa762e0..0xa7635a` + cold `0xb3eb96..0xb3eba0`):**
  1. Check `Sid->SubAuthorityCount (byte +0x01) >= 2`.
  2. Check `Sid->Revision (byte +0x00) == 1`.
  3. Check `RtlCompareMemory(Sid + 0x02, &0x1a9d8, 6) == 6` (`0x6b7390*`, `SECURITY_APP_PACKAGE_AUTHORITY = [0, 0, 0, 0, 0, 15]`).
  4. Check `Sid->SubAuthority[0] (u32 +0x08) == 2`.
  5. If any of checks 1–4 fail: write `*AppContainerSidType = 0` (`InvalidAppContainerSidType`) and return `STATUS_NOT_APPCONTAINER` (`0xC000A200`).
  6. Call `count = *RtlSubAuthorityCountSid(Sid)` (`0x4696b0*`):
     - If `count == 8`: write `*AppContainerSidType = 2` (`ParentAppContainerSidType`), return `STATUS_SUCCESS` (`0x00000000`).
     - If `count == 12`: write `*AppContainerSidType = 1` (`ChildAppContainerSidType`), return `STATUS_SUCCESS` (`0x00000000`).
     - Else (cold `0xb3eb96`): write `*AppContainerSidType = 3` (`NotAppContainerSidType`), return `STATUS_NOT_APPCONTAINER` (`0xC000A200`).
- **Python-verified test vectors:**

  | Case | `(Revision, Count, Authority, SubAuth[0])` | `*AppContainerSidType` | Return Status |
  |---|---|---:|---:|
  | count_1 | `(1, 1, [0,0,0,0,0,15], 2)` | `0` | `0xC000A200` |
  | bad_rev | `(2, 8, [0,0,0,0,0,15], 2)` | `0` | `0xC000A200` |
  | bad_auth | `(1, 8, [0,0,0,0,0,5], 2)` | `0` | `0xC000A200` |
  | bad_sub0 | `(1, 8, [0,0,0,0,0,15], 3)` | `0` | `0xC000A200` |
  | parent_8 | `(1, 8, [0,0,0,0,0,15], 2)` | `2` | `0x00000000` |
  | child_12 | `(1, 12, [0,0,0,0,0,15], 2)` | `1` | `0x00000000` |
  | other_count_10 | `(1, 10, [0,0,0,0,0,15], 2)` | `3` | `0xC000A200` |

---

## 7. Known Gaps & Clean-Room Notes

- `0xfc6ae0` (`IoInitializeRemoveLockEx`): verified as a runtime-initialized `u32` in `ALMOSTRO` multiplied by `MaxLockedMinutes * 600_000_000` (wrapping `u64`). Its symbolic name is intentionally left unresolved pending cross-reference verification in `INIT`; behavioral parity only requires reading `*(u32*)0xfc6ae0`.
- `0x3ed780` (`RtlpAvlRealSuccessor`): marked `safe=0` (`tail_to_raw_priv`, `nat = 31`) in `fear_native_manifest.tsv` due to a truncated heuristic boundary ending at `0x3ed79f`; full `.pdata` range `0x3ed780..0x3ed7c0` is a 0-call, 0-jump-out, 0-privileged pure leaf.
- Zero copied pseudocode, disassembly, ReactOS/Wine code, or copyrighted binary artifacts are included in this specification.
