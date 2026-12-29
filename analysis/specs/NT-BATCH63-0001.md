# NT-BATCH63-0001 — Clean-Room Behavioral Specifications (NLS String/Codepage Conversion Cluster, Absolute↔Self-Relative SD Converters, `RtlAddAccessFilterAce`, `RtlAddAccessAllowedAceEx`)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH63-0001` (items `NT-BATCH63-0001`..`NT-BATCH63-0014`, plus skipped `0x5e6a40` and deferred cluster items) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavior analysis; `official` noted for WDK-documented prototypes and NTSTATUS contracts; prose, tables, state transitions, and verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch63`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 14 specced functions (15 code chunks including `RtlSelfRelativeToAbsoluteSD` cold chunk `0xb44f74..0xb45057` and `RtlpAbsoluteToSelfRelativeSD` `0xa227a4..0xa229df`) plus skipped `0x5e6a40` have **0 base `.reloc` overlaps** and **0 DVRT overlaps** across all 13 DVRT blocks (614 parsed sites; `LoadConfig` size `0x148`, `dvrt_off = 0x66dc`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `total_size = 0xfe60`).
> - `0x78be50` (`RtlAddAccessFilterAce`) uses unwind handler `0x5038d4` (`__GSHandlerCheck` — stack-cookie check only, no SEH).
> - The 5 `*StringTo*String` functions (`0x8985f0`, `0x899940`, `0x89ac20`, `0x89be10`, `0xac6180`) carry `UNW_FLAG_UHANDLER` (`flags = 2`, `__C_specific_handler` `0x4fcee0`) solely for a `__finally` block that calls `ExFreePool` (`0xb80850`) and clears `Buffer = NULL`, `MaximumLength = 0` when `AllocateDestinationString != 0` and conversion fails (`status < 0` or abnormal unwind). Clean-room implementations express this as ordinary error-path cleanup with **zero SEH**.
> - `lock or dword ptr [rsp], 0` instructions in the NLS cluster are read-acquire compiler memory barriers before reading silo globals — **not locks**. Zero specced targets acquire any lock.
> - Internal helper `0x89a2b0` (called via `Hal.call_va` by the NLS functions, as already used by `batch62`'s `RtlIsNameLegalDOS8Dot3`) has `flags = 1` to guard its user-mode PEB codepage dereference; callers themselves have no SEH.

---

## 1. Summary Matrix (Specced vs. Skipped/Deferred)

### 1.1 Specced (14 Functions — Zero Locks, Zero Real SEH)

| Spec ID | RVA | Name | Section / Chunks | `.pdata` Size | Caller Pay / Nat | `argc` | Flags | Unwind / `/GS` | Key External / Internal Callees | Verdict |
|---|---|---|---|---:|---|---:|---|---|---|---|
| `NT-BATCH63-0001` | `0x8985f0` | `RtlAnsiStringToUnicodeString` | `PAGE` / 1 ch | **693 B** | 841 B / 692 B | **3** | none | `UHANDLER` free-only (`0xb0554b`) | `0x89a2b0`, `0x2c0d70`, `0x43c650`, `0x89a7b0`, `0xb80850` | **Clean — Rewrite** |
| `NT-BATCH63-0002` | `0x899940` | `RtlUnicodeStringToAnsiString` | `PAGE` / 1 ch | **796 B** | — | **3** | none | `UHANDLER` free-only (`0xb055a0`) | `0x89a2b0`, `0x2c0d70`, `0x89a340`, `0xb800f0`, `0xb80850` | **Clean — Rewrite** |
| `NT-BATCH63-0003` | `0x89ac20` | `RtlUpcaseUnicodeStringToCountedOemString` | `PAGE` / 1 ch | **532 B** | 750 B / 531 B | **3** | none | `UHANDLER` free-only (`0xb055ec`) | `0x89a2b0`, `0x2c0d70`, `0x448cd0`, `0x37a180`, `0x420db0`, `0x2c0444`, `0x899480`, `0x89a340`, `0xb80850` | **Clean — Rewrite** |
| `NT-BATCH63-0004` | `0x89be10` | `RtlOemStringToUnicodeString` | `PAGE` / 1 ch | **231 B** | — | **3** | none | `UHANDLER` free-only (`0xb056c4`) | `0x899310`, `0x43c650`, `0x89ba80`, `0xb80850` | **Clean — Rewrite** |
| `NT-BATCH63-0005` | `0xac6180` | `RtlUnicodeStringToOemString` | `PAGE` / 1 ch | **225 B** | — | **3** | none | `UHANDLER` free-only (`0xb0af40`) | `0x899860`, `0x448cd0`, `0x89ba00`, `0xb80850` | **Clean — Rewrite** |
| `NT-BATCH63-0006` | `0xa93230` | `RtlSelfRelativeToAbsoluteSD` | `PAGE` / 2 ch *(cold `0xb44f74..0xb45057`)* | **585 B** | 589 B / 584 B | **11** | **`GT4`** | None (`flags=0`) | `0x6c3640` (`memmove`) | **Clean — Rewrite** |
| `NT-BATCH63-0007` | `0xa22780` | `RtlAbsoluteToSelfRelativeSD` *(+ helper `0xa227a4`)* | `PAGE` / 1 ch + 1 ch | **29 B + 571 B** | — | **3** | none | None (`flags=0`) | `0x6c3a40` (`memset`), `0x6c3640` (`memmove`) | **Clean — Rewrite** |
| `NT-BATCH63-0008` | `0x78be50` | `RtlAddAccessFilterAce` | `PAGE` / 1 ch | **504 B** | 588 B / 503 B | **8** | **`GT4`** | `/GS` (`0x5038d4`) | `0x8d1280`, `0x966260`, `0x3a2fc0`, `0x9ba780`, `0x84f2c0`, `0x6c3640`, `0x6a9380` | **Clean — Rewrite** |
| `NT-BATCH63-0009` | `0x964520` | `RtlAddAccessAllowedAceEx` | `PAGE` / 1 ch | **338 B** | — | **5** | **`GT4`** | None (`flags=0`) | `0x966260`, `0x8d1280`, `0x84f2c0` | **Clean — Rewrite** |
| `NT-BATCH63-0010` | `0x899c70` | `RtlMultiByteToUnicodeN` | `PAGE` / 1 ch | **384 B** | — | **5** | **`GT4`** | None (`flags=0`) | `0x89a2b0`, `0x2c0d70`, `0x89a7b0` | **Clean — Rewrite** |
| `NT-BATCH63-0011` | `0x899f70` | `RtlUnicodeToMultiByteN` | `PAGE` / 1 ch | **341 B** | — | **5** | **`GT4`** | None (`flags=0`) | `0x89a2b0`, `0x2c0d70`, `0x89a340` | **Clean — Rewrite** |
| `NT-BATCH63-0012` | `0x89a0d0` | `RtlAnsiCharToUnicodeChar` | `PAGE` / 1 ch | **461 B** | — | **1** | none | None (`flags=0`) | `0x89a2b0`, `0x2c0d70`, `0x89a7b0` | **Clean — Rewrite** |
| `NT-BATCH63-0013` | `0x89a630` | `RtlCustomCPToUnicodeN` | `PAGE` / 6 ch | **367 B** | — | **6** | **`GT4`** | None (`flags=0`) | `0x89a7b0` | **Clean — Rewrite** |
| `NT-BATCH63-0014` | `0x89ae40` | `RtlUnicodeToCustomCPN` | `PAGE` / 5 ch | **338 B** | — | **6** | **`GT4`** | None (`flags=0`) | `0x89a340` | **Clean — Rewrite** |

*(1 B delta between caller-reported native sizes and `.pdata` `end - begin` reflects inclusive end-byte accounting.)*

### 1.2 Skipped / Deferred (1 Requested + 4 Scan Hits)

| RVA | Name | Section | `.pdata` Size | `argc` | Handler / Unwind | Reason Skipped / Deferred |
|---|---|---|---:|---:|---|---|
| `0x5e6a40` | `RtlCompareExchangePropertyStore` | `.text` | **550 B** *(586 B pay / 549 B nat)* | 4 | `flags=0` | **HIGH_LEVEL spinlock + global mutable array:** Calls `0x5e6f94` (raises `cr8` to `0xF` / `HIGH_LEVEL` and calls `ExAcquireSpinLockExclusiveAtDpcLevel` `0x301a90` on global lock `0xe67ae4`), searches/grows/sorts global property-store array (`0xf05238`, count `0xf05230`, cap `0xf05240`) with `bsearch` (`0x4fff00`) and `qsort` (`0x5004c0`), allocates/frees with tag `'RPrp'`, and releases via `0x5e704c` (`ExReleaseSpinLockExclusiveFromDpcLevel` `0x3023f0` + restore `cr8`). |
| `0x898480` | `RtlLargeIntegerToChar` | `PAGE` | 358 B | 4 | `flags=3`, `__GSHandlerCheck_SEH` (`0x6a92e4`) | **Real SEH:** `__try / __except(1)` around `memmove` + NUL terminator at `[0x89851c..0x898535)`. |
| `0x8a47d0` | `RtlIntegerToChar` | `PAGE` | 316 B | 4 | `flags=3`, `__GSHandlerCheck_SEH` (`0x6a92e4`) | **Real SEH:** `__try / __except(1)` around `memmove` + NUL terminator at `[0x8a4873..0x8a488c)`. |
| `0x964900` | `RtlIntegerToUnicode` | `PAGE` | 371 B | 4 | `flags=3`, `__GSHandlerCheck_SEH` (`0x6a92e4`) | **Real SEH:** `__try / __except(1)` around `memmove` + NUL terminator at `[0x96498d..0x9649ab)`. |
| `0x964370` | `RtlFormatCurrentUserKeyPath` | `PAGE` | 330 B | 1 | `/GS` (`0x5038d4`) | **Syscall dependency:** Invokes `ZwQueryInformationToken` (`0x6aa230`, handle `-6`, `TokenUser`, 0x58-byte stack buffer), formats `\REGISTRY\USER\<SID>` (literal at `0xaf5020`) via `RtlConvertSidToUnicodeString` (`0x964680`). Clean otherwise if a syscall-backed batch wants it. |

---

## 2. Adjacent Catalog (Not Specced in This Batch)

| RVA | Size | Chunks | Section | Export | Notes |
|---|---:|---:|---|---|---|
| `0x89b8f0` | 264 B | 1 | `PAGE` | `RtlUnicodeStringToCountedOemString` | Same template as `0x89ac20` using `0x899860` + `0x448cd0` + `0x89ba00` + `0x899480`; `UHANDLER` free-only (`0xb05635`). |
| `0xa88300` | 257 B | 1 | `PAGE` | `RtlUpcaseUnicodeStringToOemString` | Same template as `0xac6180` using `0x899860` + `0x448cd0` + `0x8993c0` + `0x899480`; `UHANDLER` free-only (`0xb0aa1c`). |
| `0x789470` | 225 B | 1 | `PAGE` | `RtlUpcaseUnicodeStringToAnsiString` | Same template as `0xac6180` using `0x899860` + `0x448cd0` + `0x899eb0`; `UHANDLER` free-only (`0xb0b6da`). |
| `0x78bbc0` | 410 B | 1 | `PAGE` | `RtlSelfRelativeToAbsoluteSD2` | In-place SD conversion sibling. |
| `0x8d1400` | 456 B | 1 | `PAGE` | `RtlAddAce` | General ACE insertion sibling. |
| `0x8d1fb0` | 444 B | 1 | `PAGE` | `RtlAddMandatoryAce` | Mandatory-label ACE sibling. |
| `0x8d2460` | 370 B | 1 | `PAGE` | `RtlAddProcessTrustLabelAce` | Process-trust-label ACE sibling. |
| `0x98dbf0` | 454 B | 1 | `PAGE` | `RtlUnicodeStringToInteger` | String-to-integer parser sibling. |
| `0xa05850` | 32 B | 1 | `PAGE` | `RtlCreateSecurityDescriptor` | Already in `pn_fast576_manifest.tsv`. |

---

## 3. Shared Data Layouts & Internal Helper RVAs

### 3.1 Counted String Structures (`official`, 16 bytes, `#[repr(C)]`)
Both `UNICODE_STRING` and `STRING` / `ANSI_STRING` / `OEM_STRING`:
| Offset | Type | Field |
|---:|---|---|
| `0x00` | `u16` | `Length` (bytes, excluding optional NUL terminator) |
| `0x02` | `u16` | `MaximumLength` (capacity in bytes) |
| `0x08` | `*mut u8` / `*mut u16` | `Buffer` |

### 3.2 `CPTABLEINFO` (64 bytes, `#[repr(C)]`) & Silo NLS Globals
`CPTABLEINFO` is embedded in host silo globals (`nt_base + 0xfcf940`, returned by `0x2c0d70` when not in a server silo) and statically instantiated for UTF-8 at `nt_base + 0xfd8720` (`CodePage = 65001`, `MaxCharSize = 4`, `DefaultChar = '?'`, `UniDefaultChar = 0xFFFD`, `TransDefaultChar = '?'`, `TransUniDefaultChar = '?'`, `DBCSCodePage = 0`):

| `CPTABLEINFO` Offset | Type | Field |
|---:|---|---|
| `0x00` | `u16` | `CodePage` (`0xFDE9` = 65001 = UTF-8) |
| `0x02` | `u16` | `MaximumCharacterSize` |
| `0x04` | `u16` | `DefaultChar` |
| `0x06` | `u16` | `UniDefaultChar` |
| `0x08` | `u16` | `TransDefaultChar` |
| `0x0A` | `u16` | `TransUniDefaultChar` |
| `0x0C` | `u16` | `DBCSCodePage` (`0` = SBCS; non-zero = DBCS) |
| `0x0E` | `[u8; 12]` | `LeadByte` |
| `0x20` | `*const u16` | `MultiByteTable` (256-entry SBCS MB → UTF-16 table) |
| `0x28` | `*const u8` / `*const u16` | `WideCharTable` (65536-entry UTF-16 → MB; `u8` for SBCS, `u16` for DBCS where high byte = lead, 0 = SBCS) |
| `0x38` | `*const u16` | `DBCSOffsets` (first 256 `u16` entries: `0` = single-byte, nonzero = table base offset such that `table[off + trail]` yields UTF-16 code unit) |

Key offsets in silo globals struct returned by `0x2c0d70`:
- `+0x408`: `AnsiCodePage: CPTABLEINFO` (`+0x414` = `DBCSCodePage`, `+0x428` = `MultiByteTable`, `+0x430` = `WideCharTable`, `+0x440` = `DBCSOffsets`)
- `+0x448`: `OemCodePage: CPTABLEINFO` (`+0x44C` = `DefaultChar`, `+0x450` = `TransUniDefaultChar`, `+0x454` = `DBCSCodePage`, `+0x468` = `MultiByteTable`, `+0x470` = `WideCharTable`)
- `+0x498`: `*const u16` ANSI lead-byte offset table (used for DBCS sizing in `0x8985f0`, `0x89a0d0`, `0x420db0`)
- `+0x4A0`: `*const u16` OEM lead-byte offset table (used in `0x899480`)
- `+0x4B0`: `*const u16` 3-level `(8, 4, 4)` Unicode upcase delta table for code points `>= 0x00C0` (used in `0x37a180`, `0x420db0`, `0x2c0444`)

### 3.3 Security Descriptor, ACL, and SID Layouts (`official`, `#[repr(C)]`)
- **`SECURITY_DESCRIPTOR` (absolute, 40 bytes = `0x28`):**
  `+0x00 Revision: u8`, `+0x01 Sbz1: u8`, `+0x02 Control: u16`, `+0x08 Owner: *mut SID`, `+0x10 Group: *mut SID`, `+0x18 Sacl: *mut ACL`, `+0x20 Dacl: *mut ACL`.
- **`SECURITY_DESCRIPTOR_RELATIVE` (self-relative, 20 bytes = `0x14`):**
  `+0x00 Revision: u8`, `+0x01 Sbz1: u8`, `+0x02 Control: u16`, `+0x04 Owner: u32`, `+0x08 Group: u32`, `+0x0C Sacl: u32`, `+0x10 Dacl: u32`.
  - Control flags: `SE_DACL_PRESENT = 0x0004`, `SE_SACL_PRESENT = 0x0010`, `SE_SELF_RELATIVE = 0x8000`.
- **`SID`:** `+0x00 Revision: u8` (`1`), `+0x01 SubAuthorityCount: u8` (`<= 15`), `+0x02 IdentifierAuthority: [u8; 6]` (big-endian), `+0x08 SubAuthority: [u32; SubAuthorityCount]`. Byte length = `8 + 4 * SubAuthorityCount`.
- **`ACL`:** `+0x00 AclRevision: u8` (`2..=4`), `+0x01 Sbz1: u8`, `+0x02 AclSize: u16`, `+0x04 AceCount: u16`, `+0x06 Sbz2: u16`.
- **`ACE_HEADER` + mask:** `+0x00 AceType: u8`, `+0x01 AceFlags: u8`, `+0x02 AceSize: u16`, `+0x04 Mask: u32`, `+0x08 SidStart: SID`.

### 3.4 Shared External / Internal Callees (for `Hal.call_va*`)

| RVA | Role / Signature | Used By |
|---|---|---|
| `0x2c0d70` | `PsGetCurrentSiloGlobals() -> *const SiloGlobals` *(host: `nt_base + 0xfcf940`)* | `0001`, `0002`, `0003`, `0010`, `0011`, `0012` |
| `0x89a2b0` | `PsIsCurrentThreadInUtf8(is_oem: u8) -> u8` *(checks silo ACP/OEMCP == `0xFDE9`, else process active codepage via `__try`)* | `0001`, `0002`, `0003`, `0010`, `0011`, `0012` |
| `0x43c650` | `RtlpAllocateUnicodeStringBuffer(alloc: u8, bytes: u32, out_buf: *mut *mut u16, out_max: *mut u16) -> i32` *(if `alloc != 0`, allocates `ExAllocatePool2(0x100, bytes, 'Strg')`, writes `*out_buf` and `*out_max = bytes as u16` [or `0` on OOM returning `0xC0000017`]; else requires `bytes <= *out_max && *out_buf != NULL`, else `0x80000005`)* | `0001`, `0004` |
| `0x448cd0` | `RtlpAllocateAnsiStringBuffer(alloc: u8, bytes: u32, out_buf: *mut *mut u8, out_max: *mut u16) -> i32` *(identical to `0x43c650`, tag `'Strg'` = `0x67727453`)* | `0003`, `0005` |
| `0x89a7b0` | `RtlUTF8ToUnicodeN(out: *mut u16, out_bytes: u32, written: *mut u32, src: *const u8, src_bytes: u32) -> i32` | `0001`, `0010`, `0012`, `0013` |
| `0x89a340` | `RtlUnicodeToUTF8N(out: *mut u8, out_bytes: u32, written: *mut u32, src: *const u16, src_bytes: u32) -> i32` | `0002`, `0003`, `0011`, `0014` |
| `0x899310` | `RtlMultiByteToUnicodeSize(out_bytes: *mut u32, src: *const u8, src_bytes: u32) -> i32` | `0004` |
| `0x899860` | `RtlUnicodeToMultiByteSize(out_bytes: *mut u32, src: *const u16, src_bytes: u32) -> i32` | `0005` |
| `0x89ba80` | `RtlOemToUnicodeN(out: *mut u16, out_bytes: u32, written: *mut u32, src: *const u8, src_bytes: u32) -> i32` | `0004` |
| `0x89ba00` | `RtlUnicodeToOemN(out: *mut u8, out_bytes: u32, written: *mut u32, src: *const u16, src_bytes: u32) -> i32` | `0005` |
| `0x37a180` | `RtlpUpcaseUnicodeToOemDbcs(out: *mut u8, out_bytes: u32, written: *mut u32, src: *const u16, src_chars: u32, oem_u2mb: *const u8, oem_mb2u: *const u16) -> i32` *(SBCS path — uses `silo + 0x4b0` upcase table)* | `0003` |
| `0x420db0` | `RtlpUpcaseUnicodeToOemDbcsTable(out: *mut u8, out_bytes: u32, written: *mut u32, src: *const u16, src_chars: u32) -> i32` *(DBCS path)* | `0003` |
| `0x2c0444` | `RtlpUpcaseUnicodeToUtf8N(out: *mut u8, out_bytes: u32, written: *mut u32, src: *const u16, src_chars: u32) -> i32` *(UTF-8 path, upcases in 64-wchar chunks keeping surrogate pairs intact)* | `0003` |
| `0x899480` | `RtlpCheckOemUnmappable(oem: *const OEM_STRING, uni: *const UNICODE_STRING) -> u8` *(returns `1` for UTF-8 or if no `OemDefaultChar` came from a non-`TransUniDefaultChar` UTF-16 code unit; else `0`)* | `0003` |
| `0xb800f0` | `ExAllocatePool2(flags: u64, bytes: usize, tag: u32) -> *mut u8` (`flags = 0x100`, `tag = 0x67727453` `'Strg'`) | `0002` |
| `0xb80850` | `ExFreePool(ptr: *mut u8)` | `0001`–`0005` |
| `0x6c3640` | `memmove(dst, src, len)` | `0006`, `0007`, `0008` |
| `0x6c3a40` | `memset(dst, val, len)` | `0007` |
| `0x8d1280` | `RtlValidAcl(acl: *const ACL) -> u8` | `0008`, `0009` |
| `0x966260` | `RtlValidSid(sid: *const SID) -> u8` | `0008`, `0009` |
| `0x3a2fc0` | `RtlpIsValidTrustFilterSid(sid: *const SID) -> u8` *(checks `Rev=1`, `SubAuthCount=2`, `Auth=19` [`S-1-19`], and `SubAuth[0] != 0 || SubAuth[1] == 0`)* | `0008` |
| `0x9ba780` | `RtlFirstFreeAce(acl: *const ACL, out_ace: *mut *mut u8) -> u8` | `0008` |
| `0x84f2c0` | `RtlCopySid(dst_len: u32, dst: *mut u8, src: *const SID) -> i32` | `0008`, `0009` |
| `0x6a9380` | `__security_check_cookie(cookie: usize)` | `0008` |

---

## 4. NLS String & Codepage Conversion Family

### 4.1 `NT-BATCH63-0001` — `0x8985f0` (`RtlAnsiStringToUnicodeString`)
- **Prototype (`official`, 3 args):**
  `RtlAnsiStringToUnicodeString(dst: *mut UNICODE_STRING, src: *const ANSI_STRING, alloc_dst: u8) -> i32`
- **Aliasing:** Reads `src->Length`/`src->Buffer` before allocation, and re-reads them after allocation; callers must not alias `dst->Buffer` with `src->Buffer` when `alloc_dst == 0` across multi-byte expansion.
- **Exact behavior:**
  1. Compute required UTF-16 byte length `req` (excluding NUL):
     - If `PsIsCurrentThreadInUtf8(0) != 0`: if `src->Length == 0`, `req = 0`; else call `RtlUTF8ToUnicodeN(NULL, 0, &req, src->Buffer, src->Length)` (return status ignored).
     - Else fetch `silo = PsGetCurrentSiloGlobals()`. If `silo->Ansi.DBCSCodePage == 0` (SBCS): `req = (src->Length as u32) * 2`. Else walk `src->Buffer` using lead-byte table `silo->0x498`: each single-byte or 2-byte lead+trail pair adds `2` (a dangling lead byte at end also adds `2`).
  2. `need = req + 2`. If `need > 0xFFFE`, return `STATUS_NAME_TOO_LONG` (`0xC00000F0`).
  3. Call `0x43c650(alloc_dst, need, &dst->Buffer, &dst->MaximumLength)`. If status `< 0` (`0xC0000017` on OOM or `0x80000005` if `!alloc_dst && (need > dst->MaximumLength || dst->Buffer == NULL)`), return that status immediately without modifying `dst->Length`.
  4. Re-read `src_len = src->Length`, `src_buf = src->Buffer`, `dst_cap = dst->MaximumLength`, `dst_buf = dst->Buffer`. Convert using `CPTABLEINFO = if in_utf8 { 0xfd8720 } else { &silo->Ansi }` (identical algorithm to `NT-BATCH63-0010`, ignoring `RtlUTF8ToUnicodeN`'s return status; if `src_len == 0` on UTF-8 path, `written = 0`).
  5. Write `dst->Length = written as u16`, write NUL terminator `*(u16*)(dst_buf + written) = 0`, return `STATUS_SUCCESS` (`0`).
- **Note:** Because `0x43c650` guarantees `dst->MaximumLength >= need`, conversion cannot truncate on normal inputs; the `UHANDLER` free-only block is unreachable unless a fault occurs during step 4 (in which case it frees `dst->Buffer` if `alloc_dst != 0` and zeroes `Buffer` and `MaximumLength`).

### 4.2 `NT-BATCH63-0002` — `0x899940` (`RtlUnicodeStringToAnsiString`)
- **Prototype (`official`, 3 args):**
  `RtlUnicodeStringToAnsiString(dst: *mut ANSI_STRING, src: *const UNICODE_STRING, alloc_dst: u8) -> i32`
- **Aliasing:** Caller must not overlap `dst->Buffer` with `src->Buffer` on DBCS/UTF-8 paths.
- **Exact behavior:**
  1. Compute required MB byte length `req` (excluding NUL): `chars = src->Length >> 1`.
     - If `PsIsCurrentThreadInUtf8(0) != 0`: if `chars == 0`, `req = 0`; else call `RtlUnicodeToUTF8N(NULL, 0, &req, src->Buffer, src->Length)`.
     - Else fetch `silo = PsGetCurrentSiloGlobals()`. If `silo->Ansi.DBCSCodePage == 0`: `req = chars`. Else sum `if (silo->Ansi.WideCharTable[ch] >> 8) != 0 { 2 } else { 1 }` over all `chars`.
  2. `need = req + 1`. If `need > 0xFFFF`, return `STATUS_NAME_TOO_LONG` (`0xC00000F0`).
  3. **Allocation / overflow check:**
     - If `alloc_dst != 0`: call `ExAllocatePool2(0x100, need, 'Strg')`. Write `dst->Buffer = ptr`. **QUIRK (`QUIRK-NLS-0001`):** On OOM (`ptr == NULL`), leaves `dst->MaximumLength` **unchanged** (unlike `0x43c650`/`0x448cd0` which clear it to `0`) and returns `STATUS_NO_MEMORY` (`0xC0000017`). On success, set `dst->MaximumLength = need as u16`.
     - Else (`alloc_dst == 0`): if `need > dst->MaximumLength`:
       - If `dst->MaximumLength == 0`, return `STATUS_BUFFER_OVERFLOW` (`0x80000005`) immediately without touching `dst->Buffer` or `dst->Length`.
       - Else set `overflow = true` and **continue with truncated conversion**.
  4. Convert into `cap = dst->MaximumLength - 1` bytes using `if in_utf8 { 0xfd8720 } else { &silo->Ansi }` (identical algorithm to `NT-BATCH63-0011`; if UTF-8 and `src->Length == 0`, `written = 0`; ignores `RtlUnicodeToUTF8N` return status).
  5. Write NUL byte `dst->Buffer[written] = 0`, write `dst->Length = written as u16`.
  6. Return `STATUS_BUFFER_OVERFLOW` (`0x80000005`) if `overflow`, else `STATUS_SUCCESS` (`0`).

### 4.3 `NT-BATCH63-0003` — `0x89ac20` (`RtlUpcaseUnicodeStringToCountedOemString`)
- **Prototype (`official`, 3 args):**
  `RtlUpcaseUnicodeStringToCountedOemString(dst: *mut OEM_STRING, src: *const UNICODE_STRING, alloc_dst: u8) -> i32`
- **No NUL terminator** is written (counted string).
- **Exact behavior:**
  1. Compute `req` (bytes, NO `+ 1`): `chars = src->Length >> 1`.
     - If `PsIsCurrentThreadInUtf8(0) != 0`: if `chars == 0`, `req = 0`; else call `RtlUnicodeToUTF8N(NULL, 0, &req, src->Buffer, src->Length)`.
     - **QUIRK (`QUIRK-NLS-0002`):** Else fetch `silo = PsGetCurrentSiloGlobals()` and compute `req` using **`silo->Ansi` (`+0x414`, `+0x430`)**, NOT `silo->Oem`! (Matches Windows' inlined `RtlUnicodeToMultiByteSize` call prior to OEM conversion.)
  2. If `req == 0`: write `dst->Length = 0`, `dst->MaximumLength = 0`, `dst->Buffer = NULL` (even when `alloc_dst == 0`!) and return `STATUS_SUCCESS` (`0`).
  3. If `req > 0xFFFF`, return `STATUS_NAME_TOO_LONG` (`0xC00000F0`).
  4. Call `0x448cd0(alloc_dst, req, &dst->Buffer, &dst->MaximumLength)`. If status `< 0`, return it.
  5. Convert with uppercasing using `oem_mode = PsIsCurrentThreadInUtf8(1)`:
     - If UTF-8 (`oem_mode != 0`): call `0x2c0444(dst->Buffer, dst->MaximumLength, &written, src->Buffer, src->Length >> 1)`.
     - Else if `silo->Oem.DBCSCodePage != 0`: call `0x420db0(dst->Buffer, dst->MaximumLength, &written, src->Buffer, src->Length >> 1)`.
     - Else (SBCS): call `0x37a180(dst->Buffer, dst->MaximumLength, &written, src->Buffer, src->Length >> 1, silo->Oem.WideCharTable, silo->Oem.MultiByteTable)`.
  6. If conversion status `>= 0`: write `dst->Length = written as u16`, call `0x899480(dst, src)`. If `0x899480` returns `0`, set `status = STATUS_UNMAPPABLE_CHARACTER` (`0xC0000162`).
  7. If `status < 0` and `alloc_dst != 0`: call `ExFreePool(dst->Buffer)`, set `dst->Buffer = NULL`, `dst->MaximumLength = 0`.
  8. Return `status`.

### 4.4 `NT-BATCH63-0004` — `0x89be10` (`RtlOemStringToUnicodeString`)
- **Prototype (`official`, 3 args):**
  `RtlOemStringToUnicodeString(dst: *mut UNICODE_STRING, src: *const OEM_STRING, alloc_dst: u8) -> i32`
- **Exact behavior:**
  1. Call `RtlMultiByteToUnicodeSize(&bytes, src->Buffer, src->Length)` (`0x899310`).
  2. `need = bytes + 2`. If `need > 0xFFFE`, return `STATUS_NAME_TOO_LONG` (`0xC00000F0`).
  3. Call `0x43c650(alloc_dst, need, &dst->Buffer, &dst->MaximumLength)`. If status `< 0`, return it.
  4. Call `RtlOemToUnicodeN(dst->Buffer, dst->MaximumLength, &written, src->Buffer, src->Length)` (`0x89ba80`).
  5. If status `>= 0`: write NUL `*(u16*)(dst->Buffer + written) = 0`, write `dst->Length = written as u16`, set `status = 0`.
  6. If `status < 0` and `alloc_dst != 0`: free `dst->Buffer` (`0xb80850`), clear `Buffer = NULL`, `MaximumLength = 0`.
  7. Return `status`.

### 4.5 `NT-BATCH63-0005` — `0xac6180` (`RtlUnicodeStringToOemString`)
- **Prototype (`official`, 3 args):**
  `RtlUnicodeStringToOemString(dst: *mut OEM_STRING, src: *const UNICODE_STRING, alloc_dst: u8) -> i32`
- **Exact behavior:**
  1. Call `RtlUnicodeToMultiByteSize(&bytes, src->Buffer, src->Length)` (`0x899860`).
  2. `need = bytes + 1`. If `need > 0xFFFF`, return `STATUS_NAME_TOO_LONG` (`0xC00000F0`).
  3. Call `0x448cd0(alloc_dst, need, &dst->Buffer, &dst->MaximumLength)`. If status `< 0`, return it.
  4. Call `RtlUnicodeToOemN(dst->Buffer, dst->MaximumLength, &written, src->Buffer, src->Length)` (`0x89ba00`).
  5. If status `>= 0`: write NUL `dst->Buffer[written] = 0`, write `dst->Length = written as u16`, set `status = 0`.
  6. If `status < 0` and `alloc_dst != 0`: free `dst->Buffer` (`0xb80850`), clear `Buffer = NULL`, `MaximumLength = 0`.
  7. Return `status`.

### 4.6 `NT-BATCH63-0010` — `0x899c70` (`RtlMultiByteToUnicodeN`) & `NT-BATCH63-0013` — `0x89a630` (`RtlCustomCPToUnicodeN`)
- **Prototypes (`official`):**
  - `RtlMultiByteToUnicodeN(uni: *mut u16, max_uni_bytes: u32, written: *mut u32, mb: *const u8, mb_bytes: u32) -> i32` (**5 args, `GT4`**)
  - `RtlCustomCPToUnicodeN(cp: *const CPTABLEINFO, uni: *mut u16, max_uni_bytes: u32, written: *mut u32, mb: *const u8, mb_bytes: u32) -> i32` (**6 args, `GT4`**)
- **Codepage selection:** `0x899c70` picks `0xfd8720` if `PsIsCurrentThreadInUtf8(0) != 0`, else `&silo->Ansi`. `0x89a630` uses caller-supplied `cp`.
- **Exact behavior:**
  1. **UTF-8 path (`cp == NULL || cp->CodePage == 0xFDE9`):**
     - If `mb_bytes == 0`: write `0` to `written` (if non-NULL) and return `STATUS_SUCCESS` (`0`).
     - Else call `RtlUTF8ToUnicodeN(uni, max_uni_bytes, written_or_scratch, mb, mb_bytes)`.
     - **Status difference:** `0x899c70` returns `RtlUTF8ToUnicodeN`'s status **verbatim**. `0x89a630` maps `0xC0000023` (`STATUS_BUFFER_TOO_SMALL`) to `STATUS_BUFFER_OVERFLOW` (`0x80000005`) and every other status to `0`.
  2. **SBCS path (`cp->DBCSCodePage == 0`):**
     - `u_cap = max_uni_bytes >> 1`; `count = min(u_cap, mb_bytes)`.
     - If `written != NULL`, store `count * 2`.
     - For `i in 0..count`: `uni[i] = cp->MultiByteTable[mb[i]]`.
     - **Status difference:** `0x899c70` always returns `0`. `0x89a630` returns `0x80000005` if `u_cap < mb_bytes`, else `0`.
  3. **DBCS path (`cp->DBCSCodePage != 0`):**
     - `u_rem = max_uni_bytes >> 1`, `mb_rem = mb_bytes`.
     - While `u_rem > 0 && mb_rem > 0`: read lead byte `b = *mb`, decrement `u_rem` and `mb_rem`. Look up `off = cp->DBCSOffsets[b]`.
       - If `off == 0`: write `cp->MultiByteTable[b]`, advance `uni += 1`, `mb += 1`.
       - Else if `mb_rem == 0` (**dangling lead-byte quirk**): write `0x0000`, advance `uni += 1`, break!
       - Else: read trail byte `t = mb[1]`, decrement `mb_rem`, write `cp->DBCSOffsets[off + t]`, advance `uni += 1`, `mb += 2`.
     - If `written != NULL`, store byte delta written.
     - **Status difference:** `0x899c70` always returns `0`. `0x89a630` returns `0x80000005` if `u_rem < mb_rem` (raw slot comparison after loop exit, **`QUIRK-NLS-0003`**), else `0`.

### 4.7 `NT-BATCH63-0011` — `0x899f70` (`RtlUnicodeToMultiByteN`) & `NT-BATCH63-0014` — `0x89ae40` (`RtlUnicodeToCustomCPN`)
- **Prototypes (`official`):**
  - `RtlUnicodeToMultiByteN(mb: *mut u8, max_mb_bytes: u32, written: *mut u32, uni: *const u16, uni_bytes: u32) -> i32` (**5 args, `GT4`**)
  - `RtlUnicodeToCustomCPN(cp: *const CPTABLEINFO, mb: *mut u8, max_mb_bytes: u32, written: *mut u32, uni: *const u16, uni_bytes: u32) -> i32` (**6 args, `GT4`**)
- **Exact behavior:**
  1. **UTF-8 path (`cp == NULL || cp->CodePage == 0xFDE9`):**
     - If `uni_bytes == 0`: write `0` to `written` (if non-NULL) and return `0`.
     - Else call `RtlUnicodeToUTF8N(mb, max_mb_bytes, written_or_scratch, uni, uni_bytes)`.
     - **Status difference:** `0x899f70` returns status verbatim; `0x89ae40` maps `0xC0000023` → `0x80000005`, else `0`.
  2. **SBCS path (`cp->DBCSCodePage == 0`):**
     - `u_len = uni_bytes >> 1`; `count = min(max_mb_bytes, u_len)`.
     - If `written != NULL`, store `count`.
     - For `i in 0..count`: `mb[i] = (cp->WideCharTable as *const u8)[uni[i]]`.
     - **Status difference:** `0x899f70` always returns `0`; `0x89ae40` returns `0x80000005` if `u_len > max_mb_bytes`, else `0`.
  3. **DBCS path (`cp->DBCSCodePage != 0`):**
     - `u_rem = uni_bytes >> 1`, `mb_rem = max_mb_bytes`.
     - While `u_rem > 0 && mb_rem > 0`: load `w = cp->WideCharTable[ch]`; `hi = (w >> 8) as u8`.
       - If `hi != 0`: if `mb_rem < 2`, decrement `mb_rem` (to `0`) and break! Else write `hi`, advance `mb += 1`, decrement `mb_rem`.
       - Write `w as u8`, advance `mb += 1`, decrement `mb_rem` and `u_rem`.
     - If `written != NULL`, store byte count written.
     - **Status difference:** `0x899f70` always returns `0`; `0x89ae40` returns `0x80000005` if `mb_rem < u_rem` (note: if the loop stopped on a 2-byte char with 1 byte left, `mb_rem` was decremented to `0` while `u_rem >= 1`, so `0 < u_rem` triggers `0x80000005`), else `0`.

### 4.8 `NT-BATCH63-0012` — `0x89a0d0` (`RtlAnsiCharToUnicodeChar`)
- **Prototype (`official`, 1 arg):**
  `RtlAnsiCharToUnicodeChar(src: *mut *const u8) -> u16`
- **Behavior:**
  1. Initializes output `ch = 0x0020` (ASCII space `' '`).
  2. Determines byte count `n` to consume from `p = *src`:
     - If `PsIsCurrentThreadInUtf8(0) != 0`:
       - `b0 < 0xC0` → `1`; `b0 < 0xE0` → `2`; `b0 < 0xF0` → `3`; `b0 < 0xF8` → `4`; `b0 >= 0xF8` → `1`.
     - Else if `silo->AnsiLeadByte[p[0]] != 0` (`silo + 0x498`): `n = 2`.
     - Else: `n = 1`.
  3. Converts `n` bytes into 1-`WCHAR` buffer initialized to `0x0020`:
     - UTF-8: calls `RtlUTF8ToUnicodeN(&ch, 2, &scratch, p, n)`.
     - SBCS: `ch = cp->MultiByteTable[p[0]]`.
     - DBCS: decodes lead+trail (if `n == 1` and lead byte is nonzero, writes `0x0000`!).
  4. Advances `*src = p + n` unconditionally and returns `ch`.

---

## 5. Security Descriptor Conversion Family

### 5.1 `NT-BATCH63-0006` — `0xa93230` (`RtlSelfRelativeToAbsoluteSD`)
- **Prototype (`official`, 11 args, `GT4`):**
  `RtlSelfRelativeToAbsoluteSD(self_rel: *const SD_RELATIVE, abs_sd: *mut SD, abs_sd_sz: *mut u32, dacl: *mut u8, dacl_sz: *mut u32, sacl: *mut u8, sacl_sz: *mut u32, owner: *mut u8, owner_sz: *mut u32, group: *mut u8, group_sz: *mut u32) -> i32`
- **Stack args at entry:** `[+0x28] dacl_sz`, `[+0x30] sacl`, `[+0x38] sacl_sz`, `[+0x40] owner`, `[+0x48] owner_sz`, `[+0x50] group`, `[+0x58] group_sz`.
- **Exact behavior:**
  1. If `(self_rel->Control & SE_SELF_RELATIVE) == 0`, return `STATUS_BAD_DESCRIPTOR_FORMAT` (`0xC00000E7`).
  2. Resolve component pointers & 4-byte-aligned sizes:
     - `owner_ptr = if self_rel->Owner != 0 { self_rel + self_rel->Owner } else { NULL }`; `need_owner = align4(8 + 4 * owner_ptr->SubAuthorityCount)` (else `0`).
     - `group_ptr = if self_rel->Group != 0 { self_rel + self_rel->Group } else { NULL }`; `need_group = align4(8 + 4 * group_ptr->SubAuthorityCount)` (else `0`).
     - `dacl_ptr = if (Control & 0x04) != 0 && self_rel->Dacl != 0 { self_rel + self_rel->Dacl } else { NULL }`; `need_dacl = align4(dacl_ptr->AclSize)` (else `0`).
     - `sacl_ptr = if (Control & 0x10) != 0 && self_rel->Sacl != 0 { self_rel + self_rel->Sacl } else { NULL }`; `need_sacl = align4(sacl_ptr->AclSize)` (else `0`).
  3. If `abs_sd == NULL || *abs_sd_sz < 0x28 || *owner_sz < need_owner || *dacl_sz < need_dacl || *sacl_sz < need_sacl || *group_sz < need_group`:
     - Write ALL 5 required sizes: `*abs_sd_sz = 0x28`, `*owner_sz = need_owner`, `*group_sz = need_group`, `*dacl_sz = need_dacl`, `*sacl_sz = need_sacl`.
     - Return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
  4. Copy header (20 bytes) from `self_rel` to `abs_sd` via `memmove` (`0x6c3640`), clear `SE_SELF_RELATIVE` (`abs_sd->Control &= 0x7FFF`), zero all 4 pointers (`Owner`, `Group`, `Sacl`, `Dacl`).
  5. For each non-NULL component (`Owner`, `Group`, `Sacl`, `Dacl`), `memmove` the **unaligned** byte length (`8 + 4 * SubAuthorityCount` for SIDs, `AclSize` for ACLs) to the corresponding output buffer and store its pointer in `abs_sd`.
  6. Does **not** modify `*abs_sd_sz`..`*group_sz` on success. Returns `STATUS_SUCCESS` (`0`).

### 5.2 `NT-BATCH63-0007` — `0xa22780` (`RtlAbsoluteToSelfRelativeSD`, + helper `0xa227a4`)
- **Prototype (`official`, 3 args):**
  `RtlAbsoluteToSelfRelativeSD(abs_sd: *const SD, self_rel: *mut SD_RELATIVE, buf_len: *mut u32) -> i32`
- **Exact behavior:**
  1. Wrapper `0xa22780`: if `(abs_sd->Control & SE_SELF_RELATIVE) != 0`, return `STATUS_BAD_DESCRIPTOR_FORMAT` (`0xC00000E7`). Else call `0xa227a4`.
  2. Internal body `0xa227a4` computes 4-byte-aligned sizes for `Owner`, `Dacl` (only if `Control & 0x04`), `Group`, `Sacl` (only if `Control & 0x10`); `total = 20 + owner_sz + group_sz + sacl_sz + dacl_sz`.
     *(Note: `0xa227a4` retains dead-for-wrapper branches that also handle a self-relative input.)*
  3. If `total > *buf_len`: write `*buf_len = total` and return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`) (even when `self_rel == NULL`).
  4. If `self_rel == NULL`: return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  5. Zero `total` bytes of `self_rel` (`memset` `0x6c3a40`), copy first 4 bytes (`Revision`, `Sbz1`, `Control`).
  6. **Canonical packing order** starting at offset `20` (`0x14`):
     **`SACL` (`+0x0C`) → `DACL` (`+0x10`) → `Owner` (`+0x04`) → `Group` (`+0x08`)**.
     Each present component is copied via `memmove` (`0x6c3640`) using its 4-byte-aligned size, and its byte offset from `self_rel` is stored at the header offset above (absent components remain `0`).
  7. Set `self_rel->Control |= 0x8000` (`SE_SELF_RELATIVE`). Does **not** modify `*buf_len` on success. Returns `STATUS_SUCCESS` (`0`).

---

## 6. ACL / ACE Insertion Family

### 6.1 `NT-BATCH63-0008` — `0x78be50` (`RtlAddAccessFilterAce`)
- **Prototype (`official`, 8 args, `GT4`):**
  `RtlAddAccessFilterAce(acl: *mut ACL, ace_rev: u32, ace_flags: u32, sid: *const SID, ace_type: u8, access_mask: u32, attr_data: *const u8, attr_data_len: u16) -> i32`
- **Stack args at entry:** `[+0x28] ace_type`, `[+0x30] access_mask`, `[+0x38] attr_data`, `[+0x40] attr_data_len`.
- **Exact validation order (must match):**
  1. `acl == NULL || RtlValidAcl(acl) == 0` → `STATUS_INVALID_ACL` (`0xC0000077`).
  2. `attr_data == NULL` → `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  3. `attr_data_len.wrapping_sub(6) > 0xFFF8` (i.e., valid range is **`6..=0xFFFE`**, rejecting `0..=5` and `0xFFFF`) → `0xC000000D`.
  4. First 4 bytes of `attr_data` != `0x78747261` (`"artx"`) → `0xC000000D`.
  5. `ace_type != 0x15` (`SYSTEM_ACCESS_FILTER_ACE_TYPE`) → `0xC000000D`.
  6. `RtlValidSid(sid) == 0` → `STATUS_INVALID_SID` (`0xC0000078`).
  7. SID constraint:
     - If `(ace_flags & 0x40) != 0` (`TRUST_PROTECTED_FILTER_ACE_FLAG`): call `0x3a2fc0(sid)` — requires `Revision == 1`, `SubAuthorityCount == 2`, `IdentifierAuthority == {0,0,0,0,0,19}` (`S-1-19-*`), and `(SubAuthority[0] != 0 || SubAuthority[1] == 0)`. Else → `0xC000000D`.
     - Else: SID must be exactly **`S-1-1-0`** (`Everyone`: `IdentifierAuthority == {0,0,0,0,0,1}`, `SubAuthorityCount == 1`, `SubAuthority[0] == 0`). Else → `0xC000000D`.
  8. `acl->AclRevision > 4 || ace_rev > 4` → `STATUS_REVISION_MISMATCH` (`0xC0000059`). Compute `new_rev = max(acl->AclRevision, ace_rev as u8)`.
  9. `(ace_flags & 0xFFFFFFA0) != 0` (only bits **`0x5F`** allowed; rejects `0x20` and `0x80+`) → `0xC000000D`.
  10. `(access_mask & 0xFF000000) != 0` (rejects generic/high mask bits 24..31) → `0xC000000D`.
  11. `RtlFirstFreeAce(acl, &free) == 0` → `STATUS_INVALID_ACL` (`0xC0000077`).
  12. `aligned_attr = (attr_data_len + 3) & !3`; `ace_size = aligned_attr.wrapping_add(4 * (sid->SubAuthorityCount + 4))`.
      - If `ace_size < aligned_attr` → `STATUS_INTEGER_OVERFLOW` (`0xC0000095`).
      - If `ace_size > 0xFFFF` → `0xC000000D`.
  13. `free == NULL || free + ace_size > acl + acl->AclSize` → `STATUS_ALLOTTED_SPACE_EXCEEDED` (`0xC0000099`).
- **Mutation:** Writes `{ AceType: 0x15, AceFlags: ace_flags as u8, AceSize: ace_size as u16, Mask: access_mask }`, copies SID via `RtlCopySid(4 * n + 8, free + 8, sid)`, copies `attr_data_len` bytes via `memmove(free + 4 * (n + 4), attr_data, attr_data_len)` (does **not** zero trailing 0..3 padding bytes), increments `acl->AceCount`, sets `acl->AclRevision = new_rev`, returns `STATUS_SUCCESS` (`0`).

### 6.2 `NT-BATCH63-0009` — `0x964520` (`RtlAddAccessAllowedAceEx`)
- **Prototype (`official`, 5 args, `GT4`):**
  `RtlAddAccessAllowedAceEx(acl: *mut ACL, ace_rev: u32, ace_flags: u32, access_mask: u32, sid: *const SID) -> i32`
- **Stack arg at entry:** `[+0x28] sid`.
- **Exact validation order (differs from `0x78be50`!):**
  1. `RtlValidSid(sid) == 0` → `STATUS_INVALID_SID` (`0xC0000078`). *(No NULL check on `acl`.)*
  2. `ace_rev > 4 || acl->AclRevision > 4` → `STATUS_REVISION_MISMATCH` (`0xC0000059`). Compute `new_rev = max(acl->AclRevision, ace_rev as u8)`.
  3. `(ace_flags & 0xFFFFFFC0) != 0` (allows bits **`0x3F`**: `0x1F | 0x20`; rejects `0x40+`) → `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  4. `RtlValidAcl(acl) == 0` → `STATUS_INVALID_ACL` (`0xC0000077`).
  5. Inlined `RtlFirstFreeAce`: walks `acl->AceCount` ACEs; if any pointer `>= acl + acl->AclSize` → `STATUS_INVALID_ACL` (`0xC0000077`).
  6. `ace_size = ((sid->SubAuthorityCount as u16) + 4) << 2`. If `free == NULL || free + ace_size > acl + acl->AclSize` → `STATUS_ALLOTTED_SPACE_EXCEEDED` (`0xC0000099`).
- **Mutation:** Writes `{ AceType: 0x00, AceFlags: ace_flags as u8, AceSize: ace_size, Mask: access_mask }`, calls `RtlCopySid(4 * n + 8, free + 8, sid)`, increments `acl->AceCount`, sets `acl->AclRevision = new_rev`, returns `STATUS_SUCCESS` (`0`).

---

## 7. Verified Test Vectors (Executed in Python)

Synthetic codepage tables used for deterministic verification:
- **SBCS (`CP1252`-like):** ASCII identity, `0x80` ↔ `U+20AC` (`€`), unmapped → `0x3F` (`'?'`).
- **DBCS (`CP932`-like):** lead `0x81` (`0x40` → `U+3000`, `0x41` → `U+3001`), lead `0x82` (`0x60` → `U+FF21`), reverse `U+3000` → `0x8140`, `U+3001` → `0x8141`, `U+FF21` → `0x8260`.

| Function | Inputs | Expected Output / Bytes | Written / Sizes | `NTSTATUS` |
|---|---|---|---|---|
| `RtlCustomCPToUnicodeN` (SBCS) | `max=10`, `b"Hi\x80!"` | `48006900ac202100` | `8` | `0x00000000` |
| `RtlCustomCPToUnicodeN` (SBCS trunc) | `max=4`, `b"ABCD"` | `41004200` | `4` | `0x80000005` *(vs `0x0` in `MultiByteToUnicodeN`)* |
| `RtlCustomCPToUnicodeN` (DBCS) | `max=16`, `b"A\x81\x40B\x82\x60"` | `41000030420021ff` | `8` | `0x00000000` |
| `RtlCustomCPToUnicodeN` (DBCS dangling lead) | `max=16`, `b"A\x81"` | `41000000` | `4` | `0x00000000` |
| `RtlUnicodeToCustomCPN` (SBCS) | `max=8`, `"Hi\u20ac!"` | `48698021` | `4` | `0x00000000` |
| `RtlUnicodeToCustomCPN` (DBCS 1 B left) | `max=3`, `"\u3000\u3001"` | `8140` | `2` | `0x80000005` *(vs `0x0` in `UnicodeToMultiByteN`)* |
| `RtlAnsiCharToUnicodeChar` (DBCS) | `b"\x81\x40X"` | `0x3000` | `*src += 2` | — |
| `RtlAnsiCharToUnicodeChar` (DBCS no trail) | `b"\x81"` | `0x0000` | `*src += 2` | — |
| `RtlAnsiCharToUnicodeChar` (UTF-8) | `b"\xe2\x82\xac"` | `0x20AC` | `*src += 3` | — |
| `RtlAnsiStringToUnicodeString` (exact fit) | `b"NT"`, `max=6`, `alloc=0` | `4e0054000000` | `Length=4, Max=6` | `0x00000000` |
| `RtlAnsiStringToUnicodeString` (overflow) | `b"NT"`, `max=4`, `alloc=0` | *(untouched)* | `Length=0, Max=4` | `0x80000005` |
| `RtlUnicodeStringToAnsiString` (trunc) | `"ABCD"`, `max=3`, `alloc=0` | `b"AB\x00"` | `Length=2, Max=3` | `0x80000005` |
| `RtlUnicodeStringToAnsiString` (zero cap) | `"ABCD"`, `max=0`, `alloc=0` | *(untouched)* | `Length=0, Max=0` | `0x80000005` |
| `RtlAbsoluteToSelfRelativeSD` | `ctrl=0x0004`, `Owner=S-1-5-18` (12 B), `Group=S-1-5-32-544` (16 B), `DACL` (28 B), `buf_len=256` | `len=76`, hdr `01000480300000003c0000000000000014000000` (`Owner@48, Group@60, Sacl@0, Dacl@20`) | `buf_len` unchanged | `0x00000000` |
| `RtlAbsoluteToSelfRelativeSD` (too small) | same, `buf_len=40` | *(untouched)* | `*buf_len=76` | `0xC0000023` |
| `RtlAbsoluteToSelfRelativeSD` (already SR) | `ctrl=0x8004` | *(untouched)* | — | `0xC00000E7` |
| `RtlSelfRelativeToAbsoluteSD` (size probe) | 76-byte SR above, `abs_sd=NULL` | *(untouched)* | `(0x28, 28, 0, 12, 16)` | `0xC0000023` |
| `RtlAddAccessFilterAce` (World) | empty rev-2 64-B ACL, `flags=0x00`, `S-1-1-0`, `mask=1`, `b"artx\x01\x00"` | `15001c00010000000101000000000001000000006172747801000000` *(last 2 B = unzeroed pad)* | `rev=2, cnt=1, ace_size=28` | `0x00000000` |
| `RtlAddAccessFilterAce` (Trust) | `flags=0x40`, `S-1-19-4096-1024`, `mask=2`, `b"artx\x01\x00"` | `AceType=0x15, Flags=0x40, AceSize=32` | `rev=2, cnt=1` | `0x00000000` |
| `RtlAddAccessFilterAce` (bad trust SID) | `flags=0x40`, `S-1-19-0-1` | *(untouched)* | — | `0xC000000D` |
| `RtlAddAccessFilterAce` (high mask bit) | `mask=0x80000000` | *(untouched)* | — | `0xC000000D` |
| `RtlAddAccessFilterAce` (short attr) | `b"artx\x01"` (5 B) | *(untouched)* | — | `0xC000000D` |
| `RtlAddAccessAllowedAceEx` | empty rev-2 64-B ACL, `ace_rev=4`, `flags=0x23`, `mask=0x80000000`, `S-1-1-0` | `0023140000000080010100000000000100000000` | `rev=4, cnt=1, ace_size=20` | `0x00000000` |
| `RtlAddAccessAllowedAceEx` (bad flag) | `flags=0x40` | *(untouched)* | — | `0xC000000D` |
