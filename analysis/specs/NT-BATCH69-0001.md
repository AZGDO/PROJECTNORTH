# NT-BATCH69-0001 — Clean-Room Behavioral Specifications (I/O Function Access & Link Share Access, Hardware Config Tree Walk, NLS Valid OEM Char / MB Size / String Compare / UpperChar, Affinity Intersection, Splay Generic Table Lookup/Delete, Integer Atom, SID Array Copy, Unicode Prefix Iteration, Interlocked Bit-Run Clear Ex, Quota Buffer Validation, SID Bloom Hash)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH69-0001` (items `NT-BATCH69-0001`..`NT-BATCH69-0015`, plus 7 co-specced pure/internal/exported leaf helpers: `0xa0e3d8`, `0xa3114c`, `0x3baefc`, `0x396d10`, `0x3973a0`, `0x899e80`, `0x89a2b0`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavior analysis via Apple LLVM `objdump`; `official` noted for WDK-documented prototypes and NTSTATUS contracts; `target-binary-fact` for PE/export/constant-table bytes; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch69`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 15 main targets (plus both cold chunks and all 7 co-specced helpers) have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], 414 parsed `sym=3` sites).
> - **All 15 main targets** have **zero SEH / unwind handlers** (`flags = 0` — zero `UNW_FLAG_EHANDLER`, zero `UNW_FLAG_UHANDLER`, zero `CHAININFO`, zero `/GS` cookies) and are `safe=1` (`reason = ok`).
> - **6 of 7 co-specced helpers** have `flags = 0` (`safe=1`, `ok`). **One helper (`0x89a2b0`, `RtlpIsUtf8Process`)** carries `UNW_FLAG_EHANDLER` (`flags = 1`, `__C_specific_handler` `0x4fcee0`, 1 scope covering `0x89a2e0..0x89a329`, filter `1`, target `0x89a329`) solely to swallow faults when probing `KTHREAD->ApcState.Process->Peb` code-page fields and returning `false`; it also reads `gs:[0x188]`.
> - **Zero main targets acquire any spinlock or mutex.** (`0x89bd10` and `0x899860` emit a `lock or [rsp], 0` read-acquire fence before reading silo globals; `0x42ed90` uses lock-prefixed `and` on individual partial 32-bit bitmap words only.)
> - **Zero targets use exotic cache-flush intrinsics (`clwb`/`clflushopt`/`clflush`).**
> - **Zero main targets use `gs:` segment reads directly** (only helper `0x89a2b0` reads `gs:[0x188]`).
> - **Two main targets have a cold out-of-line chunk outside their primary `.pdata` entry** (audited and incorporated verbatim):
>   - `0xa0e230` (`IoCheckFunctionAccess`) → `0xb30588..0xb305ab` (35 B: cases 7/8 mask checks + `STATUS_INVALID_DEVICE_REQUEST` tail)
>   - `0x98db20` (`RtlGetIntegerAtom`) → `0xb25c82..0xb25c93` (17 B: optional `*Atom` store tail for integer-atom fast path)
> - **Why 0 `safe=0` rescues in this batch:** Auditing the remaining zero-SEH `safe=0` exports confirmed they are either `special_abi` context/unwind/process-attach/bugcheck routines (`RtlRestoreContext`, `RtlCaptureContext`, `RtlWalkFrameChain`, `RtlLookupFunctionEntry`, `RtlVirtualUnwind2`, `RtlVirtualUnwind`, `KeSaveStateForHibernate`, `KeBugCheckEx`, `KeAttachProcess`, `KeDetachProcess`, `KeStackAttachProcess`, `KeUnstackDetachProcess`, `KeSaveExtendedProcessorState`, `KeRestoreExtendedProcessorState`, `KeFlushCurrentTbImmediately`, `KeBugCheck`, `ExRaiseStatus`), `raw_priv` pushlock wait (`ExTimedWaitForUnblockPushLock`), or `stack_args>8` audit alarm (`SeOpenObjectAuditAlarmForNonObObject`), or already specced (`RtlInitializeSidEx` batch66, `RtlFlushNonVolatileMemory` batch67).

---

## 1. Summary Matrix

### 1.1 Main 15-Function Roster (**3,316 B `.pdata` [+52 B cold] / 3,348 B manifest native** — 15 `safe=1`, **0 `safe=0` rescues**, 0 SEH, 0 locks)

| Spec ID | RVA | Export Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast672`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH69-0001` | `0xa0e230` | `IoCheckFunctionAccess` | `PAGE` / 1 ch (+35 B cold) | **418 B** | 452 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | `0xa0e3d8`, `0xa3114c` *(both co-specced)*; tables `0xb4bf40`, `0xb4ce90`, `0xb4b150`, `0xb4b100`; cold `0xb30588` |
| `NT-BATCH69-0002` | `0x9b5680` | `IoSetLinkShareAccess` | `PAGE` / 1 ch | **313 B** | 312 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH69-0003` | `0xc374e0` | `KeFindConfigurationNextEntry` | `INIT` / 1 ch | **260 B** | 259 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | Self-recursive only (`0xc374e0`), 0 globals |
| `NT-BATCH69-0004` | `0x89bd10` | `RtlIsValidOemCharacter` | `PAGE` / 1 ch | **243 B** | 242 B | 1 | `1` (`ok`) | `{0}` | `0x89a2b0` *(co-specced)*, `0x2c0d70`, `0x40cb80*` |
| `NT-BATCH69-0005` | `0x899860` | `RtlUnicodeToMultiByteSize` | `PAGE` / 1 ch | **204 B** | 201 B | 3 | `1` (`ok`) | `{0}` | `0x89a2b0` *(co-specced)*, `0x2c0d70`, `0x89a340*` |
| `NT-BATCH69-0006` | `0x3ba010` | `KeAndAffinityEx2` | `.text` / 1 ch | **194 B** | 193 B | 3 | `1` (`ok`) | `{0}` | `0x3baefc` *(co-specced)*, 0 globals |
| `NT-BATCH69-0007` | `0x3984f0` | `RtlLookupElementGenericTableFull` | `.text` / 1 ch | **194 B** | 193 B | 4 | `1` (`ok`) | `{0}` | `0x398640*` (`RtlSplay`), `0x6b77f0` (`_guard_dispatch_icall`) |
| `NT-BATCH69-0008` | `0x3957a0` | `RtlDeleteElementGenericTable` | `.text` / 1 ch | **192 B** | 191 B | 2 | `1` (`ok`) | `{0}` | `0x396d10` *(co-specced)*, `0xb80870`, `0x6b77f0` |
| `NT-BATCH69-0009` | `0x89afd0` | `RtlCompareString` | `PAGE` / 1 ch | **191 B** | 190 B | 3 | `1` (`ok`) | `{0}` | `0x899e80` *(co-specced)*, `0x6b7390*` (`RtlCompareMemory`) |
| `NT-BATCH69-0010` | `0x98db20` | `RtlGetIntegerAtom` | `PAGE` / 1 ch (+17 B cold) | **191 B** | 206 B | 2 | `1` (`ok`) | `{0}` | `0x98dbf0` (`RtlUnicodeStringToInteger`, batch64); cold `0xb25c82` |
| `NT-BATCH69-0011` | `0x9ba370` | `RtlCopySidAndAttributesArray` | `PAGE` / 1 ch | **190 B** | 189 B | **7 (`GT4`)** | `1` (`ok`) | `{0}` | `0x6c3640*` (`RtlCopyMemory`) |
| `NT-BATCH69-0012` | `0xa61f90` | `RtlNextUnicodePrefix` | `PAGE` / 1 ch | **188 B** | 187 B | 2 | `1` (`ok`) | `{0}` | `0x3973a0` *(co-specced)*, 0 globals |
| `NT-BATCH69-0013` | `0x42ed90` | `RtlInterlockedClearBitRunEx` | `.text` / 1 ch | **184 B** | 182 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)**; lock-prefixed partial dword ops |
| `NT-BATCH69-0014` | `0x71c840` | `IoCheckQuotaBufferValidity` | `PAGE` / 1 ch | **178 B** | 177 B | 3 | `1` (`ok`) | `{0}` | `0x966260*` (`RtlValidSid`), `0x45d5f0*` (`RtlLengthSid`) |
| `NT-BATCH69-0015` | `0x41e7e0` | `RtlSidHashInitialize` | `.text` / 1 ch | **176 B** | 174 B | 3 | `1` (`ok`) | `{0}` | `0x6c3a40` (`memset`), 0 globals |

### 1.2 Co-Specced Pure / Internal / Leaf Helpers (**675 B `.pdata` / 664 B manifest native**, all `safe=1`)

| RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | Unwind | Role |
|---|---|---|---:|---:|---:|---|---|
| `0x396d10` | `RtlDelete` *(exported)* | `.text` / 1 ch | 157 B | 155 B | 1 | `{0}` | Splay-tree node delete with splay-parent rebalance; called by `0008` |
| `0x89a2b0` | `sub_14089a2b0` (`RtlpIsUtf8Process`) | `PAGE` / 1 ch | 137 B | 136 B | 1 | `{1}` (`EHANDLER`) | Silo/PEB UTF-8 code-page (`65001`) detector; called by `0004`, `0005`, `0x899e80` |
| `0xa3114c` | `sub_140a3114c` (`IopMapKeyAccessRights`) | `PAGE` / 1 ch | 131 B | 129 B | 2 | `{0}` | Pure 0-call bit-mapper for `IoCheckFunctionAccess` case `21` |
| `0xa0e3d8` | `sub_140a0e3d8` (`IopMapFileAccessRights`) | `PAGE` / 1 ch | 92 B | 91 B | 2 | `{0}` | Pure 0-call bit-mapper for `IoCheckFunctionAccess` case `20` |
| `0x3baefc` | `sub_1403baefc` (`KepIntersectsAffinityEx`) | `.text` / 1 ch | 63 B | 61 B | 2 | `{0}` | Pure 0-call intersection test for `KeAndAffinityEx2` when `Result == NULL` |
| `0x3973a0` | `RtlRealSuccessor` *(exported)* | `.text` / 1 ch | 59 B | 57 B | 1 | `{0}` | Pure 0-call splay-tree in-order successor; called by `0012` |
| `0x899e80` | `RtlUpperChar` *(exported)* | `PAGE` / 1 ch | 36 B | 35 B | 1 | `{0}` | ASCII `'a'..='z'` uppercase helper (after calling `0x89a2b0(0)`); called by `0009` |

*Combined batch69 footprint (15 main + 7 co-specced helpers): **3,991 B `.pdata` (+52 B cold = 4,043 B total code) / 4,012 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch
- `0xa0e230` (`IoCheckFunctionAccess`): **6 args** (`Arg5` = `[rsp+0x28]`, `Arg6` = `[rsp+0x30]` at caller entry).
- `0x9b5680` (`IoSetLinkShareAccess`): **6 args** (`LinkShareAccess` = `[rsp+0x28]`, `Flags` = `[rsp+0x30]` at caller entry).
- `0xc374e0` (`KeFindConfigurationNextEntry`): **5 args** (`NextEntry` = `[rsp+0x28]` at caller entry).
- `0x9ba370` (`RtlCopySidAndAttributesArray`): **7 args** (`SidArea` = `[rsp+0x28]`, `RemainingSidArea` = `[rsp+0x30]`, `RemainingSidAreaLength` = `[rsp+0x38]` at caller entry).

---

## 2. Shared Callees, Global RVAs & Verified NTSTATUS Map

### 2.1 External / Internal Callees

| RVA | In `pn_fast672` | Signature / Role | Used By |
|---|---|---|---|
| `0x398640` | **Yes** (`RtlSplay`) | `RtlSplay(links: *mut RTL_SPLAY_LINKS) -> *mut RTL_SPLAY_LINKS` | `0007`, `0x396d10` |
| `0x396f80` | **Yes** (`RtlSubtreePredecessor`) | `RtlSubtreePredecessor(links) -> *mut RTL_SPLAY_LINKS` | `0x396d10` |
| `0x396fa8` | **Yes** (`sub_140396fa8`) | `RtlpSwapSplayNodes(a, b)` *(co-specced in batch68)* | `0x396d10` |
| `0x6b7390` | **Yes** (`RtlCompareMemory`) | `RtlCompareMemory(src1, src2, len) -> usize` (matching byte prefix count) | `0009` |
| `0x6c3640` | **Yes** (`RtlCopyMemory`) | `memmove(dst, src, len)` | `0011` |
| `0x966260` | **Yes** (`RtlValidSid`) | `RtlValidSid(sid) -> u8` | `0014` |
| `0x45d5f0` | **Yes** (`RtlLengthSid`) | `RtlLengthSid(sid) -> u32` | `0014` |
| `0x40cb80` | **Yes** (`sub_14040cb80`) | `RtlpUpcaseUnicodeChar(table: *const UpcaseTrie, ch: u16) -> u16` | `0004` |
| `0x89a340` | **Yes** (`RtlUnicodeToUTF8N`) | `RtlUnicodeToUTF8N(out, out_max, out_len, src, src_bytes) -> i32` | `0005` |
| `0x2c0d70` | No *(batch63)* | `PsGetCurrentSiloGlobals() -> *const SiloGlobals` | `0004`, `0005`, `0x89a2b0` |
| `0x98dbf0` | No *(batch64)* | `RtlUnicodeStringToInteger(s, base, out) -> i32` | `0010` |
| `0x6c3a40` | No | `memset(dst, val, len) -> *mut u8` | `0015` |
| `0xb80870` | No | `ExFreePoolWithTag(ptr, tag)` *(note: called with 2 args `rcx=table, rdx=node` when matching `table->FreeRoutine == ExFreePoolWithTag`)* | `0008` |
| `0x6b77f0` | No | `_guard_dispatch_icall` (CFG indirect call dispatcher for `table->CompareRoutine` / `table->FreeRoutine`) | `0007`, `0008` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Type / Size | Meaning | Used By |
|---|---|---|---|---|
| `0xb4bf40` | `PAGE` | `[u32; 85]` | `IopQueryOperationAccess` (indices `0..=84`, sentinels `0xFFFFFFFF` at indices `52` and `84`) | `0001` (case 6) |
| `0xb4ce90` | `PAGE` | `[u32; 85]` | `IopSetOperationAccess` (indices `0..=84`, sentinels `0xFFFFFFFF` at indices `52` and `84`) | `0001` (case 5) |
| `0xb4b150` | `PAGE` | `[u32; 17]` | `IopQueryFsOperationAccess` (indices `0..=16`, sentinel `0xFFFFFFFF` at index `16`) | `0001` (case 10) |
| `0xb4b100` | `PAGE` | `[u32; 17]` | `IopSetFsOperationAccess` (indices `0..=16`, sentinel `0xFFFFFFFF` at index `16`) | `0001` (case 11) |

### 2.3 Verified NTSTATUS Constants (`official` `ntstatus.h` + binary verification)

| Constant | Hex | Used By |
|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | `0001`, `0005`, `0011`, `0014`, `0015` |
| `STATUS_DATATYPE_MISALIGNMENT` | `0x80000002` | `0014` |
| `STATUS_EA_LIST_INCONSISTENT` | `0x80000014` | `0014` *(quirk: returned for `QuotaLength > 0x7FFFFFFF`)* |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `0015` |
| `STATUS_INVALID_DEVICE_REQUEST` | `0xC0000010` | `0001` |
| `STATUS_ACCESS_DENIED` | `0xC0000022` | `0001` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | `0011` |
| `STATUS_QUOTA_LIST_INCONSISTENT` | `0xC0000266` | `0014` |

---

## 3. I/O Access & Share-Access Specifications

### 3.1 `NT-BATCH69-0001` — `0xa0e230` (`IoCheckFunctionAccess`, + cold `0xb30588..0xb305ab`)

- **Prototype (`official`, 6 args):**
  ```c
  NTSTATUS IoCheckFunctionAccess(
      ACCESS_MASK GrantedAccess,       // rcx (u32)
      UCHAR       MajorFunction,       // dl  (u8)
      UCHAR       MinorFunction,       // r8b (u8, unused in 26100.9457)
      ULONG       IoControlCode,       // r9d (u32)
      PVOID       Arg5,                // [rsp+0x28] -> *const i32 (FileInformationClass / access bits)
      PVOID       Arg6                 // [rsp+0x30] -> *const i32 (FsInformationClass)
  );
  ```
- **Evidence class:** `decompiler-derived` + `target-binary-fact` (tables at `0xb4bf40`, `0xb4ce90`, `0xb4b150`, `0xb4b100`).
- **Behavior (exact dispatch on `major = MajorFunction as u32`):**

| `MajorFunction` | Condition / Required Mask | Returns on Pass | Returns on Fail |
|---|---|---|---|
| `0`, `2` (`CREATE`, `CLOSE`) | Always allowed | `STATUS_SUCCESS` (`0`) | — |
| `3`, `12` (`READ`, `DIRECTORY_CONTROL`) | `(GrantedAccess & 0x00000001) != 0` | `0` | `STATUS_ACCESS_DENIED` (`0xC0000022`) |
| `4` (`WRITE`) | `(GrantedAccess & 0x00000006) != 0` *(either bit 1 or bit 2 suffices)* | `0` | `0xC0000022` |
| `5` (`SET_INFORMATION`) | `idx = *(i32*)Arg5`; `req = IopSetOperationAccess[idx]`; passes if `req == 0 \|\| (req & !GrantedAccess) == 0` | `0` | `0xC0000022` |
| `6` (`QUERY_INFORMATION`) | `idx = *(i32*)Arg5`; `req = IopQueryOperationAccess[idx]`; passes if `req == 0 \|\| (req & !GrantedAccess) == 0` | `0` | `0xC0000022` |
| `7` (`QUERY_EA`) *(cold `0xb30591`)* | `(GrantedAccess & 0x00000008) != 0` | `0` | `0xC0000022` |
| `8` (`SET_EA`) *(cold `0xb30588`)* | `(GrantedAccess & 0x00000010) != 0` | `0` | `0xC0000022` |
| `9` (`FLUSH_BUFFERS`) | `(GrantedAccess & 0x00000002) != 0` | `0` | `0xC0000022` |
| `10` (`QUERY_VOLUME_INFORMATION`) | `idx = *(i32*)Arg6`; `req = IopQueryFsOperationAccess[idx]`; passes if `(req & !GrantedAccess) == 0` | `0` | `0xC0000022` |
| `11` (`SET_VOLUME_INFORMATION`) | `idx = *(i32*)Arg6`; `req = IopSetFsOperationAccess[idx]`; passes if `(req & !GrantedAccess) == 0` | `0` | `0xC0000022` |
| `13`, `14`, `15` (`FSCTL`, `IOCTL`, `INTERNAL_IOCTL`) | `req = (IoControlCode >> 14) & 3`; passes if `req == 0 \|\| (GrantedAccess & req) != 0` | `0` | `0xC0000022` |
| `17` (`LOCK_CONTROL`) | `(GrantedAccess & 0x00000003) != 0` *(either bit 0 or bit 1 suffices)* | `0` | `0xC0000022` |
| `20` (`QUERY_SECURITY`) | `req = IopMapFileAccessRights(*(u32*)Arg5)` (`0xa0e3d8`); passes if `(req & !GrantedAccess) == 0` | `0` | `0xC0000022` |
| `21` (`SET_SECURITY`) | `req = IopMapKeyAccessRights(*(u32*)Arg5)` (`0xa3114c`); passes if `(req & !GrantedAccess) == 0` | `0` | `0xC0000022` |
| All others (`1`, `16`, `18`, `19`, `>= 22`) *(cold `0xb305a0`)* | Unsupported | — | `STATUS_INVALID_DEVICE_REQUEST` (`0xC0000010`) |

- **Non-zero constant-table entries (`target-binary-fact`, all unlisted entries in range are `0x00000000`):**
  - `IopQueryOperationAccess` (`0xb4bf40`, length `85`, indices `0..=84`):
    `4: 0x100`, `10: 0x10000`, `13: 0x10000`, `19: 0x2`, `20: 0x2`, `23: 0x100`, `25: 0x100`, `31: 0x2`, `36: 0x2`, `39: 0x2`, `40: 0x10000`, `52: 0xFFFFFFFF`, `64: 0x10000`, `65: 0x10000`, `67: 0x100`, `76: 0x100`, `84: 0xFFFFFFFF`.
  - `IopSetOperationAccess` (`0xb4ce90`, length `85`, indices `0..=84`):
    `4: 0x80`, `15: 0x8`, `18: 0x80`, `23: 0x80`, `24: 0x80`, `25: 0x80`, `34: 0x80`, `35: 0x80`, `41: 0x80`, `42: 0x80`, `43: 0x1`, `44: 0x1`, `45: 0x80`, `47: 0x80`, `51: 0x80`, `52: 0xFFFFFFFF`, `67: 0x80`, `68: 0x80`, `70: 0x88`, `74: 0x80`, `76: 0x80`, `77: 0x80`, `82: 0x80`, `84: 0xFFFFFFFF`.
  - `IopQueryFsOperationAccess` (`0xb4b150`, length `17`, indices `0..=16`):
    `6: 0x1`, `10: 0x80`, `16: 0xFFFFFFFF`.
  - `IopSetFsOperationAccess` (`0xb4b100`, length `17`, indices `0..=16`):
    `2: 0x2`, `6: 0x2`, `8: 0x2`, `10: 0x100`, `16: 0xFFFFFFFF`.
- **Quirks:**
  - `QUIRK-IO-0001`: Both `IopQueryOperationAccess` and `IopSetOperationAccess` contain **two** `0xFFFFFFFF` sentinels (index `52` and index `84`), with valid non-zero classes at indices `64, 65, 67, 68, 70, 74, 76, 77, 82`. There is no bounds check on `*(i32*)Arg5` or `*(i32*)Arg6` (`movsxd`).
  - `QUIRK-IO-0002`: `MinorFunction` is completely ignored in Win11 `26100.9457`.
  - `QUIRK-IO-0003`: Cases `13..=15` use **OR** semantics (`(GrantedAccess & req) != 0`), so `FILE_READ_DATA` alone satisfies `METHOD`/`FILE_READ_ACCESS | FILE_WRITE_ACCESS` (`0x3`). Cases `4` and `17` likewise use OR semantics.

#### Co-Specced Helper `0xa0e3d8` (`IopMapFileAccessRights`, 92 B, 0 calls)
Signature: `(src: u32, out: *mut u32) -> ()`. Initializes `*out = 0`, then sets bits:
- If `src & 0x00010000 != 0`: `*out |= 0x01020000`.
- If `src & 0x000001F7 != 0` (i.e., any of `0x17`, `0x20`, `0x40`, `0x80`, `0x100`): `*out |= 0x00020000`.
- If `src & 0x00000008 != 0`: `*out |= 0x01000000`.

#### Co-Specced Helper `0xa3114c` (`IopMapKeyAccessRights`, 131 B, 0 calls)
Signature: `(src: u32, out: *mut u32) -> ()`. Initializes `*out = 0`, then sets bits:
- If `src & 0x00010000 != 0`: `*out |= 0x010C0000`.
- If `src & 0x00000013 != 0`: `*out |= 0x00080000`.
- If `src & 0x000001A4 != 0` (i.e., any of `0x04`, `0x20`, `0x80`, `0x100`): `*out |= 0x00040000`.
- If `src & 0x00000048 != 0` (i.e., either `0x40` or `0x08`): `*out |= 0x01000000`.
- If `(src & 0x000001F8 != 0) && (src & 0x50000000 != 0)`: `*out |= 0x01000000`.
- `QUIRK-IO-0004`: Bit 8 (`0x100`) maps to **`0x00040000` (`WRITE_DAC`)**, NOT `0x01000000` (`ACCESS_SYSTEM_SECURITY`), because `r8d` is not reloaded to `0x01000000` until after the `bt ecx, 8` branch.

- **Python-verified test vectors (`IoCheckFunctionAccess`):**

| `GrantedAccess` | `Major` | `IoCtl` | `*Arg5` | `*Arg6` | Expected `NTSTATUS` |
|---:|---:|---:|---:|---:|---:|
| `0x00000000` | `0` | `0` | `0` | `0` | `0x00000000` |
| `0x00000000` | `3` | `0` | `0` | `0` | `0xC0000022` |
| `0x00000001` | `3` | `0` | `0` | `0` | `0x00000000` |
| `0x00000001` | `4` | `0` | `0` | `0` | `0xC0000022` |
| `0x00000002` | `4` | `0` | `0` | `0` | `0x00000000` |
| `0x00000008` | `5` | `0` | `70` (`0x46`) | `0` | `0xC0000022` |
| `0x00000088` | `5` | `0` | `70` (`0x46`) | `0` | `0x00000000` |
| `0x00000000` | `5` | `0` | `52` (`0x34`) | `0` | `0xC0000022` |
| `0xFFFFFFFF` | `5` | `0` | `52` (`0x34`) | `0` | `0x00000000` |
| `0x00010000` | `6` | `0` | `64` (`0x40`) | `0` | `0x00000000` |
| `0x00000008` | `7` | `0` | `0` | `0` | `0x00000000` |
| `0x00000010` | `8` | `0` | `0` | `0` | `0x00000000` |
| `0x00000002` | `9` | `0` | `0` | `0` | `0x00000000` |
| `0x00000000` | `10` | `0` | `0` | `10` | `0xC0000022` |
| `0x00000100` | `11` | `0` | `0` | `10` | `0x00000000` |
| `0x00000001` | `13` | `0x0000C000` | `0` | `0` | `0x00000000` |
| `0x00000000` | `17` | `0` | `0` | `0` | `0xC0000022` |
| `0x00020000` | `20` | `0` | `0x00000001` | `0` | `0x00000000` |
| `0x01020000` | `20` | `0` | `0x00010000` | `0` | `0x00000000` |
| `0x00040000` | `21` | `0` | `0x00000100` | `0` | `0x00000000` |
| `0x01000000` | `21` | `0` | `0x00000100` | `0` | `0xC0000022` |
| `0x01040000` | `21` | `0` | `0x40000100` | `0` | `0x00000000` |
| `0x01080000` | `21` | `0` | `0x50000010` | `0` | `0x00000000` |
| `0x00000000` | `1` / `16` / `18` / `19` / `22` | `0` | `0` | `0` | `0xC0000010` |

---

### 3.2 `NT-BATCH69-0002` — `0x9b5680` (`IoSetLinkShareAccess`, 0 calls, 0 globals)

- **Prototype (`official`, 6 args):**
  ```c
  VOID IoSetLinkShareAccess(
      ACCESS_MASK        DesiredAccess,    // rcx (u32)
      ULONG              DesiredShareAccess,// edx (u32)
      PFILE_OBJECT       FileObject,       // r8
      PSHARE_ACCESS      ShareAccess,      // r9 (7 x u32 = 28 B)
      PLINK_SHARE_ACCESS LinkShareAccess,  // [rsp+0x28] (optional, 3 x u32 = 12 B)
      ULONG              IoShareAccessFlags// [rsp+0x30]
  );
  ```
- **Struct offsets used:**
  - `FILE_OBJECT`: `+0x4A` (`ReadAccess: u8`), `+0x4B` (`WriteAccess: u8`), `+0x4C` (`DeleteAccess: u8`), `+0x4D` (`SharedRead: u8`), `+0x4E` (`SharedWrite: u8`), `+0x4F` (`SharedDelete: u8`), `+0xD0` (`FileObjectExtension: *const u32`, bit 0 of `*(u32*)ext` marks `ignore_share_access` / `bl`).
  - `SHARE_ACCESS`: `+0x00 OpenCount`, `+0x04 Readers`, `+0x08 Writers`, `+0x0C Deleters`, `+0x10 SharedRead`, `+0x14 SharedWrite`, `+0x18 SharedDelete` (all `u32`).
  - `LINK_SHARE_ACCESS`: `+0x00 OpenCount`, `+0x04 Deleters`, `+0x08 SharedDelete` (all `u32`).
- **Exact behavior:**
  1. Compute access flags and unconditionally write `FileObject`:
     - `ra = (DesiredAccess & 0x00000021) != 0` → `FileObject+0x4A`
     - `wa = (DesiredAccess & 0x00000006) != 0` → `FileObject+0x4B`
     - `da = (DesiredAccess & 0x00010000) != 0` → `FileObject+0x4C`
  2. Read `ext = *(u64*)(FileObject + 0xD0)`. Set `ignore = (ext != 0) && ((*(u32*)ext & 1) != 0)`.
  3. If `ra == 0 && wa == 0 && da == 0`:
     - Zero all **28 bytes** of `ShareAccess` (`+0x00..+0x1C`). Do **not** touch `FileObject+0x4D..0x4F` or `LinkShareAccess`. Return.
  4. Otherwise (at least one of `ra`/`wa`/`da` is non-zero):
     - `sr = DesiredShareAccess & 1` → `FileObject+0x4D`
     - `sw = (DesiredShareAccess >> 1) & 1` → `FileObject+0x4E`
     - `sd = (DesiredShareAccess >> 2) & 1` → `FileObject+0x4F`
     - If `(IoShareAccessFlags & 0x80000000) != 0 && sr == 0`: force `FileObject+0x4D = 1` *(sign bit = `IO_FORCE_ACCESS_CHECK`-style read-share override)*.
     - If `ignore`:
       - Zero bytes `+0x00..+0x18` (**only 24 bytes!**) of `ShareAccess`.
     - Else:
       - `ShareAccess.OpenCount = 1`, and copy each of `FileObject+0x4A..+0x4F` (zero-extended `u8 -> u32`) into `ShareAccess+0x04..+0x18`.
     - If `LinkShareAccess != NULL && !ignore`:
       - `LinkShareAccess.OpenCount += 1`
       - If `(IoShareAccessFlags & 0x00000080) == 0` (`test dl, dl; jns`): `LinkShareAccess.Deleters += FileObject.DeleteAccess`
       - `LinkShareAccess.SharedDelete += FileObject.SharedDelete`
- **Quirks:**
  - `QUIRK-IO-0005`: When `ignore != 0`, `ShareAccess+0x18` (`SharedDelete`) is **not zeroed** (only the first 24 bytes `+0x00..+0x18` are cleared at `0x9b5798`).
  - `QUIRK-IO-0006`: `IoShareAccessFlags` checks **bit 31** (`0x80000000`) to force `FileObject.SharedRead = 1`, and **bit 7** (`0x00000080`, `test dl, dl; js`) to suppress incrementing `LinkShareAccess.Deleters`.
- **Python-verified test vectors (`IoSetLinkShareAccess`):**

| `Desired` | `Share` | `ignore` | `Flags` | `FileObject[0x4A..0x4F]` | `ShareAccess[0..6]` | `LinkShareAccess` (init `[10,1,2]`) |
|---:|---:|---:|---:|---|---|---|
| `0x00000000` | `7` | `0` | `0` | `(0,0,0, unchanged)` | `[0,0,0,0,0,0,0]` | `[10,1,2]` (untouched) |
| `0x00000001` | `5` | `0` | `0` | `(1,0,0, 1,0,1)` | `[1,1,0,0,1,0,1]` | `[11,1,3]` |
| `0x00010002` | `4` | `0` | `0x80000000` | `(0,1,1, 1,0,1)` | `[1,0,1,1,1,0,1]` | `[11,2,3]` |
| `0x00010002` | `4` | `0` | `0x00000080` | `(0,1,1, 0,0,1)` | `[1,0,1,1,0,0,1]` | `[11,1,3]` |
| `0x00010020` | `7` | `1` | `0` | `(1,0,1, 1,1,1)` | `[0,0,0,0,0,0, prev[6]]` | `[10,1,2]` (untouched) |

---

### 3.3 `NT-BATCH69-0014` — `0x71c840` (`IoCheckQuotaBufferValidity`)

- **Prototype (`official`, 3 args):**
  `IoCheckQuotaBufferValidity(quota_buffer: *const FILE_QUOTA_INFORMATION, quota_length: u32, error_offset: *mut u32) -> i32`
- **Relevant `FILE_QUOTA_INFORMATION` offsets:** `+0x00 NextEntryOffset: u32`, `+0x04 SidLength: u32`, `+0x28 Sid: SID`.
- **Exact validation order:**
  1. If `quota_length > 0x7FFFFFFF`: set `*error_offset = 0`, return `STATUS_EA_LIST_INCONSISTENT` (`0x80000014`).
  2. If `(quota_buffer as usize & 7) != 0`: set `*error_offset = 0`, return `STATUS_DATATYPE_MISALIGNMENT` (`0x80000002`).
  3. Set `cur = quota_buffer`, `rem = quota_length`. Loop:
     - If `rem < 0x34` (52 B): goto error.
     - Call `RtlValidSid(cur + 0x28)` (`0x966260`). If `0`: goto error.
     - `sid_len = RtlLengthSid(cur + 0x28)` (`0x45d5f0`).
     - `need = sid_len.wrapping_add(0x28)` (`u32`).
     - If `rem < need`: goto error.
     - If `*(u32*)(cur + 0x04) != sid_len`: goto error.
     - `next = *(u32*)(cur + 0x00)`.
     - If `next == 0`: return `STATUS_SUCCESS` (`0`). (`*error_offset` is **not** written on success.)
     - If `need > next` or `(next & 7) != 0` or `(next as i32) < 0` or `rem < next`: goto error.
     - `rem -= next; cur += next as usize;` continue.
  4. Error exit: `*error_offset = (cur as usize - quota_buffer as usize) as u32`; return `STATUS_QUOTA_LIST_INCONSISTENT` (`0xC0000266`).
- **Quirks:**
  - `QUIRK-IO-0007`: `quota_length > 0x7FFFFFFF` returns `STATUS_EA_LIST_INCONSISTENT` (`0x80000014`) rather than `STATUS_QUOTA_LIST_INCONSISTENT` or `STATUS_INVALID_PARAMETER`.
  - `QUIRK-IO-0008`: Both the buffer base pointer and every non-zero `NextEntryOffset` require **8-byte** alignment (`& 7`), stricter than WDK prose saying `ULONG`-aligned.
  - `QUIRK-IO-0009`: Minimum remaining size check is `0x34` (52 B), rejecting a 0-subauthority SID (`8 B`) in a `0x30`-byte final buffer.
- **Python-verified test vectors (`IoCheckQuotaBufferValidity`):**

| `align` | `quota_length` | Entries `(off, next, SidLength, valid_len)` | Expected Status | `*error_offset` |
|---:|---:|---|---:|---:|
| `0` | `0x80000000` | — | `0x80000014` | `0` |
| `4` | `0x40` | — | `0x80000002` | `0` |
| `0` | `0x33` | — | `0xC0000266` | `0` |
| `0` | `0x30` | `[(0, 0, 8, 8)]` | `0xC0000266` | `0` |
| `0` | `0x34` | `[(0, 0, 12, 12)]` | `0x00000000` | *(untouched)* |
| `0` | `0x40` | `[(0, 0, 12, None)]` | `0xC0000266` | `0` |
| `0` | `0x40` | `[(0, 0, 16, 12)]` | `0xC0000266` | `0` |
| `0` | `0x80` | `[(0, 0x36, 12, 12)]` | `0xC0000266` | `0` |
| `0` | `0x70` | `[(0, 0x38, 12, 12), (0x38, 0, 16, 16)]` | `0x00000000` | *(untouched)* |
| `0` | `0x70` | `[(0, 0x38, 12, 12), (0x38, 0, 16, 12)]` | `0xC0000266` | `0x38` |

---

## 4. Kernel Configuration Tree & Affinity Specifications

### 4.1 `NT-BATCH69-0003` — `0xc374e0` (`KeFindConfigurationNextEntry`, self-recursive, 0 globals)

- **Prototype (`official`, 5 args):**
  ```c
  PCONFIGURATION_COMPONENT_DATA KeFindConfigurationNextEntry(
      PCONFIGURATION_COMPONENT_DATA Child,       // rcx
      CONFIGURATION_CLASS           Class,       // edx (u32)
      CONFIGURATION_TYPE            Type,        // r8d (u32)
      PULONG                        Key,         // r9  (optional *const u32)
      PCONFIGURATION_COMPONENT_DATA *Resume      // [rsp+0x28] (*mut *mut node)
  );
  ```
- **Node layout offsets (`CONFIGURATION_COMPONENT_DATA`):**
  `+0x08 Sibling`, `+0x10 Child`, `+0x18 ComponentEntry.Class (u32)`, `+0x1C ComponentEntry.Type (u32)`, `+0x28 ComponentEntry.Key (u32)`.
- **Exact DFS pre-order traversal:**
  1. `target_key = if Key != NULL { *Key } else { 0 }`.
  2. Outer loop while `entry = Child != NULL`:
     - **Visit `entry`:**
       - If `*Resume != NULL`: if `entry == *Resume`, clear `*Resume = NULL`. (Continue without matching `entry`.)
       - Else if `entry.Class == Class && entry.Type == Type && (if Key != NULL { entry.Key } else { 0 }) == target_key`: return `entry`.
     - **Inner loop** `sub = entry.Child` while `sub != NULL`:
       - **Visit `sub`** with the exact same `*Resume` / `(Class, Type, Key)` rule; return `sub` if matched.
       - If `sub.Sibling != NULL`: recursively call `found = KeFindConfigurationNextEntry(sub.Sibling, Class, Type, Key, Resume)`; if `found != NULL`, return `found`.
       - `sub = sub.Child`.
     - `Child = entry.Sibling`.
  3. Return `NULL`.
- **Quirks:**
  - `QUIRK-KE-0001`: Matches are **only** evaluated once `*Resume` has been observed and cleared to `NULL` (so the resume node itself is skipped, and all subsequent nodes in DFS order are eligible). Note `*Resume` is dereferenced unconditionally (never checked for `NULL`).
  - `QUIRK-KE-0002`: When `Key == NULL`, the key comparison is masked to `0 == 0` (matches any `ComponentEntry.Key`).

---

### 4.2 `NT-BATCH69-0006` — `0x3ba010` (`KeAndAffinityEx2`, 0 globals)

- **Prototype (`official`, 3 args):**
  `KeAndAffinityEx2(a: *const KAFFINITY_EX, b: *const KAFFINITY_EX, result: *mut KAFFINITY_EX) -> u32` (`1` if intersection non-empty, `0` if empty).
- **`KAFFINITY_EX` layout:** `+0x00 Count: u16`, `+0x02 Size: u16`, `+0x04 Reserved: u32`, `+0x08 Bitmap: [u64; Size]`.
- **Exact behavior:**
  1. If `result == NULL`: tail-call `KepIntersectsAffinityEx(a, b)` (`0x3baefc`).
  2. Read `cap = result->Size`. Compute `count = min(a->Count, b->Count)`. Store `result->Count = count`.
  3. If `count > cap`: clamp `count = cap` and store `result->Count = cap`.
  4. `nonzero = 0`. For `i in 0..count`:
     - `m = a->Bitmap[i] & b->Bitmap[i]`.
     - `result->Bitmap[i] = m`.
     - If `m != 0`: `nonzero = 1`.
  5. Store `result->Reserved = 0`.
  6. For `i in count..cap`: store `result->Bitmap[i] = 0`.
  7. Return `nonzero`.
- **Quirk (`QUIRK-KE-0003`):** When `min(a->Count, b->Count) > result->Size`, `result->Count` is clamped to `result->Size` and higher groups beyond `result->Size` are **not** tested for non-empty intersection (the return value reflects only groups `0..min(a->Count, b->Count, result->Size)`).

#### Co-Specced Helper `0x3baefc` (`KepIntersectsAffinityEx`, 63 B, 0 calls)
- `count = min(a->Count, b->Count)`. For `i in 0..count`: if `(a->Bitmap[i] & b->Bitmap[i]) != 0`, return `1`. Return `0`.

- **Python-verified test vectors (`KeAndAffinityEx2`):**

| `a.Bitmap` | `b.Bitmap` | `result.Size` | Return | `result.Count` | `result.Bitmap` |
|---|---|---:|---:|---:|---|
| `[0x0F, 0xF0]` | `[0x01, 0x00]` | `2` | `1` | `2` | `[0x01, 0x00]` |
| `[0x0F, 0xF0]` | `[0x10, 0x0F]` | `2` | `0` | `2` | `[0x00, 0x00]` |
| `[0x0F, 0xF0, 0xAA]` | `[0x0F, 0x00, 0x55]` | `2` | `1` | `2` | `[0x0F, 0x00]` |
| `[0x00, 0xF0]` | `[0x00, 0x10]` | `NULL` | `1` | — | — |
| `[0x00, 0x0F]` | `[0x01, 0xF0]` | `NULL` | `0` | — | — |
| `[0xFF]` | `[0x01, 0x02]` | `4` | `1` | `1` | `[0x01, 0x00, 0x00, 0x00]` |

---

## 5. NLS Character, Sizing & String Compare Specifications

### 5.1 Co-Specced Helper `0x89a2b0` (`RtlpIsUtf8Process`, 137 B, `UNW_FLAG_EHANDLER`)
- Signature: `(is_oem: u8) -> u8` (`0` or `1`).
- Calls `silo = PsGetCurrentSiloGlobals()` (`0x2c0d70`), issues read-acquire fence (`lock or [rsp], 0`).
- If `*(u16*)(silo + 0x408) == 0xFDE9` (ANSI code page == `65001`) **or** `*(u16*)(silo + 0x448) == 0xFDE9` (OEM code page == `65001`): return `1`.
- Otherwise, under SEH scope `0x89a2e0..0x89a329` (filter `1`, returns `0` on fault):
  - Read `thread = gs:[0x188]`, `proc = *(u64*)(thread + 0xB8)` (`ApcState.Process`), `peb = *(u64*)(proc + 0x2E0)`.
  - If `peb == NULL`: return `0`.
  - If `is_oem == 0`: return `(*(u16*)(peb + 0x34C) == 0xFDE9) as u8`.
  - Else: return `(*(u16*)(peb + 0x34E) == 0xFDE9) as u8`.
- **Quirk (`QUIRK-NLS-0001`):** Note that if **either** silo-global code page (`ANSI` or `OEM`) is `65001`, it returns `1` regardless of `is_oem`; `is_oem` only selects between `PEB+0x34C` and `PEB+0x34E` on the fallback path.

### 5.2 `NT-BATCH69-0004` — `0x89bd10` (`RtlIsValidOemCharacter`)

- **Prototype (`official`, 1 arg):** `RtlIsValidOemCharacter(ch: *mut u16) -> u8` (`BOOLEAN`).
- **Behavior:**
  1. `is_utf8 = RtlpIsUtf8Process(1)` (`0x89a2b0`).
  2. Read-acquire fence (`lock or [rsp], 0`), then `silo = PsGetCurrentSiloGlobals()` (`0x2c0d70`). `upcase = *(u64*)(silo + 0x4B0)`.
  3. **UTF-8 path (`is_utf8 == 1`):**
     - `w = *ch`. If `w > 0x007F`: return `0`.
     - `*ch = RtlpUpcaseUnicodeChar(upcase, w)` (`0x40cb80`). Return `1`.
  4. **Non-UTF-8 path (`is_utf8 != 1`):** Load OEM table fields from `silo`: `mb_table = +0x480`, `oem_to_uni = +0x468`, `uni_to_oem = +0x470`, `lead_offsets = +0x4A0`, `oem_default = *(u16*)(+0x44C)`, `is_dbcs = *(u16*)(+0x454)`.
     - `w = *ch`.
     - If `is_dbcs == 0` (**SBCS**):
       - `b = *(u8*)(uni_to_oem + w)`.
       - `u = *(u16*)(oem_to_uni + 2 * b)`.
       - `up = RtlpUpcaseUnicodeChar(upcase, u)`.
       - `b2 = *(i8*)(uni_to_oem + up) as u16` *(sign-extended quirk!)*
       - If `b2 == oem_default`: return `0`.
       - Else: `*ch = up`; return `1`.
     - Else (**DBCS**):
       - `oem_c = *(u16*)(uni_to_oem + 2 * w)`.
       - `lead = *(u16*)(lead_offsets + 2 * (oem_c >> 8))`.
       - `u = if lead == 0 { *(u16*)(oem_to_uni + 2 * (oem_c & 0xFF)) } else { *(u16*)(mb_table + 2 * ((oem_c & 0xFF) + lead)) }`.
       - `up = RtlpUpcaseUnicodeChar(upcase, u)`.
       - If `*(u16*)(uni_to_oem + 2 * up) == oem_default`: return `0`.
       - Else: `*ch = up`; return `1`.
- **Quirk (`QUIRK-NLS-0002`):** In the SBCS branch, the round-trip byte is **sign-extended** (`movsx eax, byte ptr [r9 + r10]`) before comparing against `u16 oem_default`, so any round-trip byte `>= 0x80` compares as `0xFF80..=0xFFFF`!

### 5.3 `NT-BATCH69-0005` — `0x899860` (`RtlUnicodeToMultiByteSize`)

- **Prototype (`official`, 3 args):**
  `RtlUnicodeToMultiByteSize(bytes_in_mb: *mut u32, unicode_str: *const u16, bytes_in_unicode: u32) -> i32`
- **Behavior:**
  1. `is_utf8 = RtlpIsUtf8Process(0)` (`0x89a2b0`).
  2. **UTF-8 path (`is_utf8 != 0`):**
     - If `bytes_in_unicode == 0`: `*bytes_in_mb = 0`; return `STATUS_SUCCESS`.
     - Call `RtlUnicodeToUTF8N(NULL, 0, bytes_in_mb, unicode_str, bytes_in_unicode)` (`0x89a340`). Ignore return status and return `STATUS_SUCCESS` (`0`).
  3. **Non-UTF-8 path (`is_utf8 == 0`):**
     - Read-acquire fence (`lock or [rsp], 0`), then `silo = PsGetCurrentSiloGlobals()`.
     - `wchar_count = bytes_in_unicode >> 1` *(odd trailing byte silently truncated)*.
     - If `*(u16*)(silo + 0x414) == 0` (**SBCS** ANSI code page): `*bytes_in_mb = wchar_count`; return `STATUS_SUCCESS`.
     - Else (**DBCS** ANSI code page): `tbl = *(u64*)(silo + 0x430)` (`UnicodeToMbTable`); `total = 0`; for each `ch` in `unicode_str[0..wchar_count]`: `entry = *(u16*)(tbl + 2 * ch)`; `total += if (entry >> 8) != 0 { 2 } else { 1 }`. Store `*bytes_in_mb = total`; return `STATUS_SUCCESS`.

### 5.4 `NT-BATCH69-0009` — `0x89afd0` (`RtlCompareString`) & Co-Specced `0x899e80` (`RtlUpperChar`)

- **Prototype (`official`, 3 args):**
  `RtlCompareString(s1: *const STRING, s2: *const STRING, case_insensitive: u8) -> i32`
- **`STRING` layout:** `+0x00 Length: u16`, `+0x02 MaximumLength: u16`, `+0x08 Buffer: *const u8`.
- **Behavior:**
  1. `len1 = s1->Length as u32`, `len2 = s2->Length as u32`, `min_len = min(len1, len2)`.
  2. If `case_insensitive == 0`:
     - `matched = RtlCompareMemory(s1->Buffer, s2->Buffer, min_len)` (`0x6b7390`).
     - If `matched < min_len`: return `(s1->Buffer[matched] as i32) - (s2->Buffer[matched] as i32)` *(unsigned byte difference)*.
     - Else: return `(len1 as i32) - (len2 as i32)`.
  3. If `case_insensitive != 0`:
     - For `i in 0..min_len`:
       - `c1 = s1->Buffer[i]`, `c2 = s2->Buffer[i]`.
       - If `c1 == c2`: continue.
       - `u1 = RtlUpperChar(c1)` (`0x899e80`), `u2 = RtlUpperChar(c2)`.
       - If `u1 != u2`: return `(u1 as i32) - (u2 as i32)`.
     - Return `(len1 as i32) - (len2 as i32)`.

#### Co-Specced Helper `0x899e80` (`RtlUpperChar`, 36 B, exported)
- Calls `RtlpIsUtf8Process(0)` (`0x89a2b0`) and **discards the result**.
- If `0x61 <= ch <= 0x7A` (`'a'..='z'`): return `ch ^ 0x20` (`'A'..='Z'`).
- Else: return `ch` (zero-extended `u8 -> u32`).
- **Quirk (`QUIRK-NLS-0003`):** In Win11 `26100.9457`, `RtlUpperChar` only folds ASCII `'a'..='z'` (non-ASCII bytes like `0xE4` are returned unchanged even in non-UTF-8 locales), yet still invokes `RtlpIsUtf8Process(0)` on every differing byte.

- **Python-verified test vectors (`RtlCompareString`):**

| `s1` | `s2` | `case_insensitive` | Expected Return |
|---|---|---:|---:|
| `b"abc"` | `b"ABC"` | `1` | `0` |
| `b"abc"` | `b"ABC"` | `0` | `32` |
| `b"ab"` | `b"abc"` | `1` | `-1` |
| `b"abc"` | `b"ab"` | `0` | `1` |
| `b"\xe4"` | `b"\xc4"` | `1` | `32` *(ASCII-only quirk)* |
| `b"abz"` | `b"abA"` | `1` | `25` |

---

## 6. Splay Generic Table, Unicode Prefix & Integer Atom Specifications

### 6.1 `NT-BATCH69-0007` — `0x3984f0` (`RtlLookupElementGenericTableFull`)

- **Prototype (`official`, 4 args):**
  `RtlLookupElementGenericTableFull(table: *mut RTL_GENERIC_TABLE, buffer: *const u8, node_or_parent: *mut *mut c_void, search_result: *mut u32) -> *mut u8`
- **Relevant layouts:**
  - `RTL_GENERIC_TABLE`: `+0x00 TableRoot`, `+0x28 CompareRoutine(table, key, node_user_data) -> u32` (`0 = LessThan`, `1 = GreaterThan`, `2 = Equal`).
  - `TABLE_ENTRY_HEADER` (`0x28` B before user data): `+0x00 Parent`, `+0x08 LeftChild`, `+0x10 RightChild`, `+0x28 UserData...`.
- **`TABLE_SEARCH_RESULT` enum values:** `0 = TableEmptyTree`, `1 = TableFoundNode`, `2 = TableInsertAsLeft`, `3 = TableInsertAsRight`.
- **Behavior:**
  1. `cur = table->TableRoot`. If `cur == NULL`: `*search_result = 0`; return `NULL` (`*node_or_parent` untouched).
  2. Loop:
     - `cmp = CompareRoutine(table, buffer, cur + 0x28)` (via CFG `0x6b77f0`).
     - If `cmp == 0` (`GenericLessThan`):
       - If `cur->LeftChild != NULL`: `cur = cur->LeftChild`; continue.
       - `*node_or_parent = cur`; `*search_result = 2`; return `NULL`.
     - Else if `cmp == 1` (`GenericGreaterThan`):
       - If `cur->RightChild != NULL`: `cur = cur->RightChild`; continue.
       - `*node_or_parent = cur`; `*search_result = 3`; return `NULL`.
     - Else (any value other than `0` or `1`, i.e., `GenericEqual`):
       - `*node_or_parent = cur`; `*search_result = 1`.
       - `table->TableRoot = RtlSplay(*node_or_parent)` (`0x398640`).
       - Return `*node_or_parent + 0x28`.

### 6.2 `NT-BATCH69-0008` — `0x3957a0` (`RtlDeleteElementGenericTable`) & Co-Specced `0x396d10` (`RtlDelete`)

- **Prototype (`official`, 2 args):**
  `RtlDeleteElementGenericTable(table: *mut RTL_GENERIC_TABLE, buffer: *const u8) -> u8` (`BOOLEAN`)
- **Additional `RTL_GENERIC_TABLE` offsets:** `+0x08 InsertOrderList`, `+0x18 OrderedPointer`, `+0x20 WhichOrderedElement`, `+0x24 NumberGenericTableElements`, `+0x38 FreeRoutine(table, node)`.
- **Additional `TABLE_ENTRY_HEADER` offset:** `+0x18 ListEntry` (`Flink: +0x18`, `Blink: +0x20`).
- **Behavior:**
  1. Walk `cur = table->TableRoot` using `CompareRoutine(table, buffer, cur + 0x28)` (via CFG `0x6b77f0`): `0` → `cur = cur->LeftChild`, `1` → `cur = cur->RightChild`, else match.
  2. If `cur == NULL`: return `0` (`FALSE`).
  3. `table->TableRoot = RtlDelete(cur)` (`0x396d10`).
  4. Unlink `entry = cur + 0x18` from `InsertOrderList`:
     - Verify `entry.Flink->Blink == entry && entry.Blink->Flink == entry`; if violated, execute `__fastfail(FAST_FAIL_CORRUPT_LIST_ENTRY)` (`ecx = 3; int 0x29`).
     - Standard doubly-linked unlink (`blink->Flink = flink; flink->Blink = blink`).
  5. `table->NumberGenericTableElements -= 1`.
  6. `table->WhichOrderedElement = 0`.
  7. `table->OrderedPointer = &table->InsertOrderList` (`table + 0x08`).
  8. Call `table->FreeRoutine(table, cur)` (direct call to `ExFreePoolWithTag` `0xb80870` when `FreeRoutine == 0xb80870`, else via CFG `0x6b77f0`).
  9. Return `1` (`TRUE`).

#### Co-Specced Helper `0x396d10` (`RtlDelete`, 157 B, exported)
- Signature: `RtlDelete(links: *mut RTL_SPLAY_LINKS) -> *mut RTL_SPLAY_LINKS` (new root, or `NULL` if tree becomes empty).
- If `links->LeftChild != NULL && links->RightChild != NULL`:
  - `pred = RtlSubtreePredecessor(links)` (`0x396f80`).
  - `RtlpSwapSplayNodes(pred, links)` (`0x396fa8`). *(Now `links` has no right child.)*
- If `child = links->LeftChild != NULL` or `child = links->RightChild != NULL` (at most one child exists):
  - If `links->Parent == links` (was root): `child->Parent = child`; return `child`.
  - Else attach `child` to `links->Parent`'s left or right slot matching `links`, set `child->Parent = links->Parent`, return `RtlSplay(links->Parent)`.
- Else (leaf node):
  - If `links->Parent == links` (was sole node): return `NULL`.
  - Else clear `links->Parent`'s slot pointing to `links`, return `RtlSplay(links->Parent)`.
- **Note:** For a leaf root node (`links->Parent == links`), `rax` holds `0` from the preceding `RightChild` load (`links->RightChild == NULL`), so `RtlDelete` returns `NULL` cleanly.

### 6.3 `NT-BATCH69-0010` — `0x98db20` (`RtlGetIntegerAtom`, + cold `0xb25c82..0xb25c93`)

- **Prototype (`official`, 2 args):**
  `RtlGetIntegerAtom(name: *const u16, atom: *mut u16) -> u8` (`BOOLEAN`)
- **Exact behavior:**
  1. **Integer-atom path** (`(name as usize & !0xFFFF) == 0`):
     - `v = name as u16`.
     - If `v >= 0xC000`: return `0` (`FALSE`).
     - *(Cold `0xb25c82`)*: if `atom != NULL`: `*atom = if v == 0 { 0xC000 } else { v }`.
     - Return `1` (`TRUE`).
  2. **String path** (`(name as usize) >= 0x10000`):
     - If `*name != '#' (0x0023)`: return `0`.
     - Advance `p = name + 1`. Scan UTF-16 code units until NUL (`0x0000`):
       - If any unit is outside `'0'..='9'` (`0x0030..=0x0039`): return `0`.
     - Build `UNICODE_STRING { Length: byte_len as u16, MaximumLength: byte_len as u16, Buffer: name + 1 }`.
     - Call `status = RtlUnicodeStringToInteger(&us, 10, &val)` (`0x98dbf0`).
     - If `status < 0`: return `0`. *(Note: empty `"#"` gives `Length = 0`, for which `RtlUnicodeStringToInteger` returns `STATUS_INVALID_PARAMETER = 0xC000000D` per `NT-BATCH64-0008`!)*
     - If `atom != NULL`: `*atom = if val >= 1 && val <= 0xC000 { val as u16 } else { 0xC000 }`.
     - Return `1` (`TRUE`).
- **Quirk (`QUIRK-RTL-0002`):** Both `MAKEINTATOM(0)` and numeric strings parsing to `0` (`"#0"`) or `> 0xC000` (`"#49153"`, `"#65537"`) succeed and write **`0xC000` (`MAXINTATOM`)**. Empty `"#"` returns **`0` (`FALSE`)**. Integer values `0xC000..=0xFFFF` return **`0` (`FALSE`)**.
- **Python-verified test vectors (`RtlGetIntegerAtom`):**

| Input | Return | `*atom` |
|---|---:|---:|
| `0x0000` | `1` | `0xC000` (`49152`) |
| `0x0001` | `1` | `0x0001` (`1`) |
| `0xBFFF` | `1` | `0xBFFF` (`49151`) |
| `0xC000` | `0` | *(untouched)* |
| `0xFFFF` | `0` | *(untouched)* |
| `u"#1"` | `1` | `0x0001` (`1`) |
| `u"#49152"` | `1` | `0xC000` (`49152`) |
| `u"#49153"` | `1` | `0xC000` (`49152`) |
| `u"#0"` | `1` | `0xC000` (`49152`) |
| `u"#"` | `0` | *(untouched)* |
| `u"#12a"` | `0` | *(untouched)* |
| `u"foo"` | `0` | *(untouched)* |
| `u"#65537"` | `1` | `0xC000` (`49152`) |

### 6.4 `NT-BATCH69-0012` — `0xa61f90` (`RtlNextUnicodePrefix`) & Co-Specced `0x3973a0` (`RtlRealSuccessor`)

- **Prototype (`official`, 2 args):**
  `RtlNextUnicodePrefix(prefix_table: *mut UNICODE_PREFIX_TABLE, restart: u8) -> *mut UNICODE_PREFIX_TABLE_ENTRY`
- **Relevant layouts:**
  - `UNICODE_PREFIX_TABLE`: `+0x08 NextPrefixTree: *mut entry`, `+0x10 LastNextEntry: *mut entry`.
  - `UNICODE_PREFIX_TABLE_ENTRY`: `+0x00 NodeTypeCode: u16` (`0x0800 = RTL_NTC_UNICODE_PREFIX_TABLE`, `0x0803 = RTL_NTC_UNICODE_PREFIX_ROOT`), `+0x02 NameLength: i16`, `+0x08 NextPrefixTree: *mut entry`, `+0x10 CaseMatch: *mut entry`, `+0x18 Links: RTL_SPLAY_LINKS` (`+0x18 Parent`, `+0x20 LeftChild`, `+0x28 RightChild`).
- **Behavior:**
  1. **Continue case** (`restart == 0 && prefix_table->LastNextEntry != NULL`):
     - `last = prefix_table->LastNextEntry`.
     - `cur = last->CaseMatch`.
     - If `cur->NodeTypeCode == 0x0803`: store `prefix_table->LastNextEntry = cur`; return `cur`.
     - Call `succ = RtlRealSuccessor(&cur->Links)` (`0x3973a0`).
     - If `succ != NULL`: `entry = succ - 0x18`; store `prefix_table->LastNextEntry = entry`; return `entry`.
     - Else walk `p = &last->Links` up via `Parent` until `p->Parent == p` (root of splay tree).
     - `root_entry = p - 0x18`; `next_tree = root_entry->NextPrefixTree` (i.e. `*(u64*)(p - 0x10)`).
     - If `next_tree->NameLength <= 0`: return `NULL` (does **not** clear `LastNextEntry`).
     - Descend left from `next_tree` via `LeftChild` (`+0x20`) to leftmost node, subtract `0x18`, store in `prefix_table->LastNextEntry`, and return it.
  2. **Restart case** (`restart != 0 || prefix_table->LastNextEntry == NULL`):
     - `next_tree = prefix_table->NextPrefixTree`.
     - If `next_tree->NodeTypeCode == 0x0800`: return `NULL`.
     - Descend left from `next_tree` via `LeftChild` (`+0x20`) to leftmost node, subtract `0x18`, store in `prefix_table->LastNextEntry`, and return it.

#### Co-Specced Helper `0x3973a0` (`RtlRealSuccessor`, 59 B, exported, 0 calls)
- Signature: `RtlRealSuccessor(links: *const RTL_SPLAY_LINKS) -> *mut RTL_SPLAY_LINKS`
- If `links->RightChild != NULL`: return leftmost descendant of `links->RightChild`.
- Else walk up `while cur->Parent->RightChild == cur { cur = cur->Parent; }`.
- If `cur->Parent->LeftChild == cur`: return `cur->Parent`.
- Else: return `NULL`.

---

## 7. SID, Atomic Bitmap & Quota Specifications

### 7.1 `NT-BATCH69-0011` — `0x9ba370` (`RtlCopySidAndAttributesArray`)

- **Prototype (`official`, 7 args):**
  ```c
  NTSTATUS RtlCopySidAndAttributesArray(
      ULONG                 ArrayLength,             // ecx
      PSID_AND_ATTRIBUTES   SourceSidAndAttributes,  // rdx (16 B per elem: +0x00 Sid, +0x08 Attributes)
      ULONG                 TargetSidAreaLength,     // r8d
      PSID_AND_ATTRIBUTES   TargetSidAndAttributes,  // r9
      PSID                  TargetSidArea,           // [rsp+0x28]
      PSID                  *RemainingTargetSidArea, // [rsp+0x30]
      PULONG                RemainingTargetSidAreaLength // [rsp+0x38]
  );
  ```
- **Behavior:**
  1. `rem = TargetSidAreaLength`, `dst = TargetSidArea`.
  2. For `i in 0..ArrayLength`:
     - `sid = SourceSidAndAttributes[i].Sid`.
     - `sid_len = 4 * (sid->SubAuthorityCount as u32) + 8`.
     - If `sid_len > rem`: return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`) **immediately** *(earlier entries already written; out-params `RemainingTargetSidArea` and `RemainingTargetSidAreaLength` are NOT written on error)*.
     - `TargetSidAndAttributes[i].Sid = dst`.
     - `rem -= sid_len`.
     - `TargetSidAndAttributes[i].Attributes = SourceSidAndAttributes[i].Attributes`.
     - Re-reads `sid = SourceSidAndAttributes[i].Sid` and `actual_len = 4 * (sid->SubAuthorityCount as u32) + 8`; if `actual_len <= sid_len`, calls `memmove(dst, sid, actual_len)` (`0x6c3640`).
     - `dst += sid_len`.
  3. `*RemainingTargetSidArea = dst`.
  4. `*RemainingTargetSidAreaLength = rem`.
  5. Return `STATUS_SUCCESS` (`0`).
- **Quirk (`QUIRK-SE-0001`):** Performs a TOCTOU-hardening double-read of `SubAuthorityCount` before calling `memmove`, skipping the copy (but still advancing `dst`) if `SubAuthorityCount` grew concurrently.
- **Python-verified test vectors (`RtlCopySidAndAttributesArray`):**

| Source `[(sub_count, attrs)]` | `TargetSidAreaLength` | Status | Out `[(off, len, attrs)]` | `end_off` | `rem` |
|---|---:|---:|---|---:|---:|
| `[]` | `16` | `0x00000000` | `[]` | `0` | `16` |
| `[(1, 0x07), (2, 0x10)]` | `28` | `0x00000000` | `[(0, 12, 0x07), (12, 16, 0x10)]` | `28` | `0` |
| `[(1, 0x07), (2, 0x10)]` | `27` | `0xC0000023` | `[(0, 12, 0x07)]` *(partial)* | *(not written)* | *(not written)* |
| `[(0, 0x00)]` | `8` | `0x00000000` | `[(0, 8, 0x00)]` | `8` | `0` |
| `[(15, 0x01)]` | `68` | `0x00000000` | `[(0, 68, 0x01)]` | `68` | `0` |

### 7.2 `NT-BATCH69-0013` — `0x42ed90` (`RtlInterlockedClearBitRunEx`, 0 calls, 0 globals)

- **Prototype (`official`, 3 args):**
  `RtlInterlockedClearBitRunEx(bitmap: *mut RTL_BITMAP_EX, starting_index: u64, number_to_clear: u64)`
- **`RTL_BITMAP_EX` layout:** `+0x00 SizeOfBitMap: u64`, `+0x08 Buffer: *mut u32`.
- **Behavior:**
  1. `word_ptr = bitmap->Buffer + (starting_index >> 5)` (pointer to `u32`).
  2. `bit_off = starting_index & 31`, `rem = number_to_clear`.
  3. **Single-word fast path** (`bit_off + rem <= 32`):
     - If `rem == 32`: store `*word_ptr = 0` (plain 32-bit write, no `lock`).
     - Else: `mask = !(((1u32 << rem) - 1) << bit_off)`; `lock and *word_ptr, mask`. *(Note: when `rem == 0`, `mask = 0xFFFFFFFF`, still issues `lock and`.)*
     - Return.
  4. **Multi-word path** (`bit_off + rem > 32`):
     - If `bit_off != 0`:
       - `take = 32 - bit_off`.
       - `mask = !(((1u32 << take) - 1) << bit_off)`; `lock and *word_ptr, mask`.
       - `word_ptr += 1; rem -= take`.
     - If `rem >= 32`:
       - `full_words = rem >> 5`; `rem -= full_words * 32`.
       - Loop `full_words` times: `*word_ptr = 0` (plain 32-bit write, no `lock`); `word_ptr += 1`.
     - If `rem > 0`:
       - `mask = 0xFFFFFFFFu32 << rem`; `lock and *word_ptr, mask`.
- **Quirk (`QUIRK-RTL-0003`):** Whole-dword clears use plain `mov [word_ptr], 0` (atomic naturally on aligned `u32`), while partial-dword clears use `lock and [word_ptr], mask`. When `number_to_clear == 0`, the single-word branch still performs a `lock and [word_ptr], 0xFFFFFFFF` write (observable for fault/cache-line side effects).
- **Python-verified test vectors (initial `[0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF]`):**

| `starting_index` | `number_to_clear` | Result `[w0, w1, w2]` |
|---:|---:|---|
| `0` | `0` | `[0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF]` |
| `4` | `8` | `[0xFFFFF00F, 0xFFFFFFFF, 0xFFFFFFFF]` |
| `0` | `32` | `[0x00000000, 0xFFFFFFFF, 0xFFFFFFFF]` |
| `28` | `8` | `[0x0FFFFFFF, 0xFFFFFFF0, 0xFFFFFFFF]` |
| `32` | `35` | `[0xFFFFFFFF, 0x00000000, 0xFFFFFFF8]` |
| `24` | `44` | `[0x00FFFFFF, 0x00000000, 0xFFFFFFF0]` |

### 7.3 `NT-BATCH69-0015` — `0x41e7e0` (`RtlSidHashInitialize`, 0 globals)

- **Prototype (`official`, 3 args):**
  `RtlSidHashInitialize(sid_attr: *const SID_AND_ATTRIBUTES, sid_count: u32, sid_hash: *mut SID_HASH) -> i32`
- **`SID_HASH` layout (`0x110` = 272 bytes):**
  `+0x00 SidCount: u32`, `+0x08 SidAttr: *const SID_AND_ATTRIBUTES`, `+0x10 Hash: [u64; 32]` (first 16 entries `+0x10..+0x90` indexed by low nibble; next 16 entries `+0x90..+0x110` indexed by high nibble).
- **Exact behavior:**
  1. If `sid_hash == NULL`: return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. `memset(sid_hash, 0, 0x110)` (`0x6c3a40`).
  3. If `sid_attr == NULL || sid_count == 0`: return `STATUS_SUCCESS` (`0`). *(Note: `SidCount` and `SidAttr` stay `0`/`NULL`!)*
  4. `sid_hash->SidCount = sid_count`, `sid_hash->SidAttr = sid_attr`.
  5. `limit = min(sid_count, 64)`. `bit = 1u64`.
  6. For `i in 0..limit`:
     - `sid = sid_attr[i].Sid`.
     - `sc = *(u8*)(sid + 1)` (`SubAuthorityCount`).
     - `b = *(u8*)(sid + 4 * sc + 4)` (LSB of last subauthority; for `sc == 0`, reads `IdentifierAuthority[2]`).
     - `sid_hash->Hash[b & 0x0F] |= bit`.
     - `sid_hash->Hash[16 + (b >> 4)] |= bit`.
     - `bit = bit.rotate_left(1)`.
  7. Return `STATUS_SUCCESS` (`0`).
- **Quirk (`QUIRK-SE-0002`):** Only the first `64` SIDs are indexed into the Bloom filter bitmasks, while `sid_hash->SidCount` records the full unclamped `sid_count`. For `SubAuthorityCount == 0`, the hash byte is read from offset `+4` (`IdentifierAuthority[2]`).
- **Python-verified test vector (`[S-1-5-18, S-1-5-32-544, S-1-1]`):**
  - `S-1-5-18`: `sc=1`, `sid[8] = 0x12` → `Hash[2] |= 1`, `Hash[16+1] |= 1`.
  - `S-1-5-32-544`: `sc=2`, `sid[12] = 0x20` → `Hash[0] |= 2`, `Hash[16+2] |= 2`.
  - `S-1-1`: `sc=0`, `sid[4] = 0x00` → `Hash[0] |= 4`, `Hash[16+0] |= 4`.
  - Non-zero entries: low (`Hash[0..16]`): `[(0, 0x6), (2, 0x1)]`; high (`Hash[16..32]`): `[(0, 0x4), (1, 0x1), (2, 0x2)]`.
