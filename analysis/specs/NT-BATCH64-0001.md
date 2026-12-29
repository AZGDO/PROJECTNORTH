# NT-BATCH64-0001 — Clean-Room Behavioral Specifications (NLS Upcase/Counted Wrappers, SD2 & ACE Siblings, `RtlUnicodeStringToInteger`, Pure `RTL_AVL_NODE` Trees, `RtlNormalizeSecurityDescriptor`, `RtlFindUnicodePrefix`, `RtlGenerateClass5Guid`, `RtlGetProductInfo`)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH64-0001` (items `NT-BATCH64-0001`..`NT-BATCH64-0014`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavior analysis via `x86_64-w64-mingw32-objdump`; `official` noted for WDK-documented prototypes and NTSTATUS contracts; prose, tables, state transitions, and verified Python test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch64`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 14 targets (including `RtlUnicodeStringToInteger` cold chunk `0xb25c94..0xb25cda`, `RtlAvlInsertNodeEx`'s 5 chained chunks `0x27c390..0x27c6f4`, and the 3 `__finally` handlers `0xb05635`, `0xb0aa1c`, `0xb0b6da`) have **0 base `.reloc` overlaps** and **0 DVRT overlaps** across all 13 DVRT blocks (612 parsed sites; `LoadConfig` size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `total_size = 0xfe60`).
> - `0x89b8f0`, `0xa88300`, `0x789470` carry `UNW_FLAG_UHANDLER` (`flags = 2`, `__C_specific_handler` `0x4fcee0`) solely for free-only `__finally` blocks calling `ExFreePool` (`0xb80850`) on error/abnormal unwind — identical to `batch63`. Clean-room code uses ordinary error-path cleanup with **zero SEH**.
> - `0x8d1fb0`, `0xac8c10`, `0x5eb340` use `0x5038d4` (`__GSHandlerCheck` — stack-cookie check only, **no SEH**).
> - `0x98dbf0` (`RtlUnicodeStringToInteger`) carries `UNW_FLAG_EHANDLER` (`flags = 1`, `__C_specific_handler` `0x4fcee0`) wrapping **only a 5-byte region `[0x98dcc1..0x98dcc6)`** containing the final `*Value = result` store (`handler = 1`, `target = 0x98dcc6`). All parsing logic is pure, zero-lock, zero-global; **rescued & specced** with the narrow fault-return note documented in §5.
> - **Zero targets acquire any lock.** (`lock or [rsp], 0` inside called NLS helpers `0x8993c0`/`0x899eb0` are read-acquire barriers before reading silo globals.)

---

## 1. Summary Matrix (14 Targets)

| Spec ID | RVA | Name | Section / Chunks | `.pdata` Size | Caller Nat | `argc` | Flags | Unwind / `/GS` | Key External / Internal Callees (`Hal.call_va*`) | Verdict |
|---|---|---|---|---:|---:|---:|---|---|---|---|
| `NT-BATCH64-0001` | `0x89b8f0` | `RtlUnicodeStringToCountedOemString` | `PAGE` / 1 ch | **264 B** | 263 B | **3** | none | `UHANDLER` free-only (`0xb05635`) | `0x899860`, `0x448cd0`, `0x89ba00`, `0x899480`, `0xb80850` | **Clean — Rewrite** |
| `NT-BATCH64-0002` | `0xa88300` | `RtlUpcaseUnicodeStringToOemString` | `PAGE` / 1 ch | **257 B** | 256 B | **3** | none | `UHANDLER` free-only (`0xb0aa1c`) | `0x899860`, `0x448cd0`, `0x8993c0`, `0x899480`, `0xb80850` | **Clean — Rewrite** |
| `NT-BATCH64-0003` | `0x789470` | `RtlUpcaseUnicodeStringToAnsiString` | `PAGE` / 1 ch | **225 B** | 224 B | **3** | none | `UHANDLER` free-only (`0xb0b6da`) | `0x899860`, `0x448cd0`, `0x899eb0`, `0xb80850` | **Clean — Rewrite** |
| `NT-BATCH64-0004` | `0x78bbc0` | `RtlSelfRelativeToAbsoluteSD2` | `PAGE` / 1 ch | **410 B** | 409 B | **2** | none | None (`flags=0`) | `0xa2a070`, `0x6c3640` | **Clean — Rewrite** |
| `NT-BATCH64-0005` | `0x8d1400` | `RtlAddAce` | `PAGE` / 1 ch | **456 B** | 447 B | **5** | **`GT4`** | None (`flags=0`) | `0x8d1280` | **Clean — Rewrite** |
| `NT-BATCH64-0006` | `0x8d1fb0` | `RtlAddMandatoryAce` | `PAGE` / 1 ch | **444 B** | 443 B | **6** | **`GT4`** | `/GS` (`0x5038d4`) | `0x8d1280`, `0x6c3640`, `0x6a9380` | **Clean — Rewrite** |
| `NT-BATCH64-0007` | `0x8d2460` | `RtlAddProcessTrustLabelAce` | `PAGE` / 1 ch | **370 B** | 369 B | **6** | **`GT4`** | None (`flags=0`) | `0x8d1280`, `0x966260`, `0x3a2fc0`, `0x6c3640` | **Clean — Rewrite** |
| `NT-BATCH64-0008` | `0x98dbf0` | `RtlUnicodeStringToInteger` | `PAGE` / 2 ch *(cold `0xb25c94..0xb25cda`)* | **524 B** *(454+70)* | 487 B | **3** | none | 5-byte `__try` on `*Value` write | None (zero calls, zero globals) | **Rescued — Rewrite** *(note §5)* |
| `NT-BATCH64-0009` | `0x27c390` | `RtlAvlInsertNodeEx` | `.text` / 5 ch | **868 B** | 866 B | **4** | none | None (`flags=0`) | None (zero calls, zero globals) | **Clean — Rewrite (pure)** |
| `NT-BATCH64-0010` | `0x2ad370` | `RtlAvlRemoveNode` | `.text` / 1 ch | **1,016 B** | 1,015 B | **2** | none | None (`flags=0`) | `0x2ad994` *(inlineable helper)* | **Clean — Rewrite (pure)** |
| `NT-BATCH64-0011` | `0x4bd5a0` | `RtlNormalizeSecurityDescriptor` | `.text` / 1 ch | **671 B** | 670 B | **5** | **`GT4`** | None (`flags=0`) | `0x8833b0`, `0x880bc0`, `0x9662d0`, `0xb800f0`, `0xb80870`, `0x6c3640` | **Clean — Rewrite** |
| `NT-BATCH64-0012` | `0x9966d0` | `RtlFindUnicodePrefix` | `PAGE` / 1 ch | **705 B** | 704 B | **3** | none | None (`flags=0`) | `0x9969a0`, `0x2c0d70`, `0x398640`, `0x9969e0` | **Clean — Rewrite** |
| `NT-BATCH64-0013` | `0xac8c10` | `RtlGenerateClass5Guid` | `PAGE` / 1 ch | **522 B** | 521 B | **4** | none | `/GS` (`0x5038d4`) | CNG SHA-1 (`0xac377c`, `0xa5d974`, `0x90d050`, `0x90cf84`, `0x90ce88`, `0x90cffc`, `0x604f74`), `0xb800f0`, `0xb80870`, `0x6a9380` *(replaceable with pure SHA-1!)* | **Clean — Rewrite (pure SHA-1)** |
| `NT-BATCH64-0014` | `0x5eb340` | `RtlGetProductInfo` | `.text` / 1 ch | **466 B** | 465 B | **5** | **`GT4`** | `/GS` (`0x5038d4`) | `0x5eb300`, `0x6aca10` (`ZwQueryLicenseValue`), `0x6a9380` | **Clean w/ Syscall** *(defer if pure-only)* |

*(1 B delta between caller-reported native sizes and `.pdata` `end - begin` reflects inclusive end-byte accounting; `RtlAddAce` differs by 9 B due to trailing padding/alignment; `RtlUnicodeStringToInteger` adds the 70 B cold chunk at `0xb25c94..0xb25cda`.)*

**Verdict breakdown:** **14 specced**, **0 hard-skipped** (1 conditional note: `0x5eb340` calls `ZwQueryLicenseValue` `0x6aca10` twice; `0x98dbf0` has a trivial 5-byte `__try/__except(1)` solely on the `*Value` store).

---

## 2. Shared External / Internal Callees (for `Hal.call_va*`)

Callees already cataloged in [`NT-BATCH63-0001.md`](NT-BATCH63-0001.md) §3.4 are marked `(batch63)`:

| RVA | Signature / Role | Used By |
|---|---|---|
| `0x2c0d70` | `PsGetCurrentSiloGlobals() -> *const SiloGlobals` *(batch63; host `nt_base + 0xfcf940`; `+0x4B0` = 3-level `(8,4,4)` upcase delta table)* | `0012` (and transitively `0002`, `0003`) |
| `0x448cd0` | `RtlpAllocateAnsiStringBuffer(alloc: u8, bytes: u32, out_buf: *mut *mut u8, out_max: *mut u16) -> i32` *(batch63; tag `'Strg'` = `0x67727453`)* | `0001`, `0002`, `0003` |
| `0x899860` | `RtlUnicodeToMultiByteSize(out_bytes: *mut u32, src: *const u16, src_bytes: u32) -> i32` *(batch63)* | `0001`, `0002`, `0003` |
| `0x89ba00` | `RtlUnicodeToOemN(out: *mut u8, out_bytes: u32, written: *mut u32, src: *const u16, src_bytes: u32) -> i32` *(batch63)* | `0001` |
| `0x8993c0` | `RtlUpcaseUnicodeToOemN(out: *mut u8, out_bytes: u32, written: *mut u32, src: *const u16, src_bytes: u32) -> i32` *(NEW: dispatches `0x89a2b0(1)` → `0x2c0444`, else DBCS `0x420db0`, else SBCS `0x37a180` using `silo->Oem`)* | `0002` |
| `0x899eb0` | `RtlUpcaseUnicodeToMultiByteN(out: *mut u8, out_bytes: u32, written: *mut u32, src: *const u16, src_bytes: u32) -> i32` *(NEW: dispatches `0x89a2b0(0)` → `0x2c0444`, else DBCS `0x420db0`, else SBCS `0x37a180` using `silo->Ansi`)* | `0003` |
| `0x899480` | `RtlpCheckOemUnmappable(oem: *const OEM_STRING, uni: *const UNICODE_STRING) -> u8` *(batch63)* | `0001`, `0002` |
| `0xb80850` | `ExFreePool(ptr: *mut u8)` *(batch63)* | `0001`, `0002`, `0003` |
| `0xb800f0` | `ExAllocatePool2(flags: u64, bytes: usize, tag: u32) -> *mut u8` *(batch63; `flags = 0x100`; `'SeSd'` = `0x64536553`, `'Guid'` = `0x64697547`)* | `0011`, `0013` |
| `0xb80870` | `ExFreePoolWithTag(ptr: *mut u8, tag: u32)` *(called with `tag = 0`)* | `0011`, `0013` |
| `0x6c3640` | `memmove(dst, src, len)` *(batch63)* | `0004`, `0006`, `0007`, `0011` |
| `0x6c3910` | `memcmp(a, b, len) -> i32` *(used inside `0x880bc0`)* | `0011` (helper) |
| `0x6c3a40` | `memset(dst, val, len)` *(used inside `0x880bc0`)* | `0011` (helper) |
| `0x8d1280` | `RtlValidAcl(acl: *const ACL) -> u8` *(batch63)* | `0005`, `0006`, `0007` |
| `0x966260` | `RtlValidSid(sid: *const SID) -> u8` *(batch63; checks `sid > 0x7FFF_FFFF_0000`, `(Rev & 0xF) == 1`, `SubAuthCount <= 15`)* | `0007` *(inlined in `0006`)* |
| `0x9662d0` | `RtlLengthRequiredSid(sub_auth_count: u32) -> u32` (`8 + 4 * n`) | `0011` |
| `0x3a2fc0` | `RtlpIsValidTrustFilterSid(sid: *const SID) -> u8` *(batch63; `Rev=1, SubAuthCount=2, Auth=19 [S-1-19], SubAuth[0] != 0 || SubAuth[1] == 0`)* | `0007` |
| `0xa2a070` | `RtlpQuerySDComponents(sd, &owner, &owner_sz, &group, &group_sz, &dacl, &dacl_sz, &sacl, &sacl_sz)` *(9 args; aligns sizes up to 4 B)* | `0004` |
| `0x2ad994` | `RtlpAvlDoubleRotateHelper` *(internal helper called by `RtlAvlRemoveNode`)* | `0010` |
| `0x8833b0` | `SeValidSecurityDescriptor(len: u32, sd: *const SD_REL) -> u8` | `0011` |
| `0x880bc0` | `RtlpNormalizeAcl(dst: *mut ACL, src: *const ACL, map: *const GENERIC_MAPPING) -> u8` *(`map = NULL` here)* | `0011` |
| `0x9969a0` | `RtlpUnicodePrefixNameCount(s: *const UNICODE_STRING) -> u16` | `0012` |
| `0x9969e0` | `RtlpCompareUnicodePrefix(prefix: *const UNICODE_STRING, name: *const UNICODE_STRING, ci_index: u32) -> u32` | `0012` |
| `0x398640` | `RtlSplay(links: *mut RTL_SPLAY_LINKS) -> *mut RTL_SPLAY_LINKS` | `0012` |
| `0x5eb300` | `RtlpCompareVersion4Tuple(a: *const [u32; 4], b: *const [u32; 4]) -> i32` | `0014` |
| `0x6aca10` | `ZwQueryLicenseValue(name: *const UNICODE_STRING, type_out: *mut u32, buf: *mut u8, buf_len: u32, ret_len: *mut u32) -> i32` | `0014` |
| `0x6a9380` | `__security_check_cookie(cookie: usize)` *(batch63)* | `0006`, `0013`, `0014` |
| `0xac377c`, `0xa5d974`, `0x90d050`, `0x90cf84`, `0x90ce88`, `0x90cffc`, `0x604f74` | Kernel CNG/BCrypt SHA-1 lifecycle (`OpenAlgorithmProvider`, `GetProperty`, `CreateHash`, `HashData`, `FinishHash`, `DestroyHash`, `CloseAlgorithmProvider`) — **avoidable in clean-room by implementing SHA-1 directly** | `0013` |

---

## 3. Group 1 — NLS String Wrappers (Reuses `batch63` Helpers)

### 3.1 `NT-BATCH64-0001` — `0x89b8f0` (`RtlUnicodeStringToCountedOemString`)
- **Prototype (`official`, 3 args):**
  `RtlUnicodeStringToCountedOemString(dst: *mut OEM_STRING, src: *const UNICODE_STRING, alloc_dst: u8) -> i32`
- **No NUL terminator** written (counted string).
- **Aliasing:** Caller must not alias `dst->Buffer` with `src->Buffer` on DBCS/UTF-8 paths.
- **Exact behavior:**
  1. Call `RtlUnicodeToMultiByteSize(&bytes, src->Buffer, src->Length)` (`0x899860`).
  2. **Empty fast path:** if `bytes == 0`: write `dst->Length = 0`, `dst->MaximumLength = 0`, `dst->Buffer = NULL` (even when `alloc_dst == 0`!) and return `STATUS_SUCCESS` (`0`).
  3. If `bytes > 0xFFFF`, return `STATUS_NAME_TOO_LONG` (`0xC00000F0`).
  4. Call `RtlpAllocateAnsiStringBuffer(alloc_dst, bytes, &dst->Buffer, &dst->MaximumLength)` (`0x448cd0`). If status `< 0`, return it without modifying `dst->Length`.
  5. Call `RtlUnicodeToOemN(dst->Buffer, dst->MaximumLength, &written, src->Buffer, src->Length)` (`0x89ba00`).
  6. If status `>= 0`: write `dst->Length = written as u16`; call `RtlpCheckOemUnmappable(dst, src)` (`0x899480`); if it returns `0`, set `status = STATUS_UNMAPPABLE_CHARACTER` (`0xC0000162`).
  7. If `status < 0` and `alloc_dst != 0`: call `ExFreePool(dst->Buffer)` (`0xb80850`), clear `dst->Buffer = NULL`, `dst->MaximumLength = 0`.
  8. Return `status`.
- **Note:** Mirrors `NT-BATCH63-0003` (`RtlUpcaseUnicodeStringToCountedOemString`), including `QUIRK-NLS-0002` (sizing via `RtlUnicodeToMultiByteSize`, which uses ANSI codepage when not UTF-8).

### 3.2 `NT-BATCH64-0002` — `0xa88300` (`RtlUpcaseUnicodeStringToOemString`)
- **Prototype (`official`, 3 args):**
  `RtlUpcaseUnicodeStringToOemString(dst: *mut OEM_STRING, src: *const UNICODE_STRING, alloc_dst: u8) -> i32`
- **Exact behavior:**
  1. Call `RtlUnicodeToMultiByteSize(&bytes, src->Buffer, src->Length)` (`0x899860`).
  2. `need = bytes + 1`. If `need > 0xFFFF`, return `STATUS_NAME_TOO_LONG` (`0xC00000F0`). *(No `bytes == 0` early return — allocates 1 byte for NUL.)*
  3. Call `0x448cd0(alloc_dst, need, &dst->Buffer, &dst->MaximumLength)`. If status `< 0`, return it.
  4. Call `RtlUpcaseUnicodeToOemN(dst->Buffer, dst->MaximumLength, &written, src->Buffer, src->Length)` (`0x8993c0`).
  5. If status `>= 0`: write `dst->Length = written as u16`, write NUL byte `dst->Buffer[written] = 0`; call `0x899480(dst, src)`; if `0`, set `status = STATUS_UNMAPPABLE_CHARACTER` (`0xC0000162`).
  6. If `status < 0` and `alloc_dst != 0`: free `dst->Buffer` (`0xb80850`), clear `Buffer = NULL`, `MaximumLength = 0`.
  7. Return `status`.
- **Note:** Also inherits `QUIRK-NLS-0002` (sizing via `0x899860`). Unlike `0x89b8f0`, writes a trailing NUL byte and checks unmappable characters **after** setting `dst->Length` and NUL.

### 3.3 `NT-BATCH64-0003` — `0x789470` (`RtlUpcaseUnicodeStringToAnsiString`)
- **Prototype (`official`, 3 args):**
  `RtlUpcaseUnicodeStringToAnsiString(dst: *mut ANSI_STRING, src: *const UNICODE_STRING, alloc_dst: u8) -> i32`
- **Exact behavior:**
  1. Call `RtlUnicodeToMultiByteSize(&bytes, src->Buffer, src->Length)` (`0x899860`).
  2. `need = bytes + 1`. If `need > 0xFFFF`, return `STATUS_NAME_TOO_LONG` (`0xC00000F0`).
  3. Call `0x448cd0(alloc_dst, need, &dst->Buffer, &dst->MaximumLength)`. If status `< 0`, return it.
  4. Call `RtlUpcaseUnicodeToMultiByteN(dst->Buffer, dst->MaximumLength, &written, src->Buffer, src->Length)` (`0x899eb0`).
  5. If status `>= 0`: write NUL byte `dst->Buffer[written] = 0`, write `dst->Length = written as u16`, set `status = 0`. *(Does **NOT** call `0x899480` — never returns `STATUS_UNMAPPABLE_CHARACTER`.)*
  6. If `status < 0` and `alloc_dst != 0`: free `dst->Buffer` (`0xb80850`), clear `Buffer = NULL`, `MaximumLength = 0`.
  7. Return `status`.

---

## 4. Group 2 — SD & ACE Siblings (Reuses `batch63` Helpers)

### 4.1 `NT-BATCH64-0004` — `0x78bbc0` (`RtlSelfRelativeToAbsoluteSD2`)
- **Prototype (`official`, 2 args):**
  `RtlSelfRelativeToAbsoluteSD2(sd: *mut u8, buf_len: *mut u32) -> i32`
- **In-place** conversion of a self-relative `SECURITY_DESCRIPTOR_RELATIVE` (20 B header) into an absolute `SECURITY_DESCRIPTOR` (40 B header) inside the same buffer `sd`.
- **Exact validation order:**
  1. `sd == NULL` → `STATUS_INVALID_PARAMETER_1` (`0xC00000EF`).
  2. `buf_len == NULL` → `STATUS_INVALID_PARAMETER_2` (`0xC00000F0`).
  3. `orig_len = *buf_len`. If `orig_len < 0x14` (20) → `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  4. If `(sd->Control & 0x8000) == 0` (`SE_SELF_RELATIVE` not set) → `STATUS_BAD_DESCRIPTOR_FORMAT` (`0xC00000E7`).
- **Size computation (via helper `0xa2a070`):**
  1. Resolve component pointers & 4-byte-aligned sizes:
     - `owner`: if `sd->Owner != 0` → `(sd + sd->Owner, align4(8 + 4 * SubAuthCount))`, else `(NULL, 0)`.
     - `group`: if `sd->Group != 0` → `(sd + sd->Group, align4(8 + 4 * SubAuthCount))`, else `(NULL, 0)`.
     - `dacl`: if `(Control & 0x04) != 0 && sd->Dacl != 0` → `(sd + sd->Dacl, align4(AclSize))`, else `(NULL, 0)`.
     - `sacl`: if `(Control & 0x10) != 0 && sd->Sacl != 0` → `(sd + sd->Sacl, align4(AclSize))`, else `(NULL, 0)`.
  2. **High-water mark (`QUIRK-SD2-0001`):** Computes `end` by comparing *start addresses* in exact order:
     - `end = if owner > group { owner + owner_sz } else { group + group_sz }`
     - `if end <= dacl { end = dacl + dacl_sz }`
     - `if end <= sacl { end = sacl + sacl_sz }`
     *(When all four pointers are NULL, `end = 0`.)*
  3. Required size: `req = if end == 0 { 0x28 } else { ((end - sd - 0x0D) & !7) + 0x28 }` *(equivalently: `0x28 + align8(payload_len)` where `payload_len = end - (sd + 0x14)`).*
  4. If `req > orig_len`: write `*buf_len = req` and return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
- **In-place rewrite (on success):**
  1. If `end != 0`: `memmove(sd + 0x28, sd + 0x14, req - 0x28)` (`0x6c3640`; handles overlap).
  2. Clear `SE_SELF_RELATIVE`: `sd->Control &= 0x7FFF`.
  3. Write absolute 64-bit pointers (`ptr + 0x14` if non-NULL, else `0`) to `+0x08 Owner`, `+0x10 Group`, `+0x18 Sacl`, `+0x20 Dacl`.
  4. Does **not** modify `*buf_len` on success. Return `STATUS_SUCCESS` (`0`).

### 4.2 `NT-BATCH64-0005` — `0x8d1400` (`RtlAddAce`)
- **Prototype (`official`, 5 args, `GT4`):**
  `RtlAddAce(acl: *mut ACL, ace_rev: u32, start_ace_idx: u32, ace_list: *const u8, ace_list_len: u32) -> i32`
- **Stack arg at entry:** `[+0x28] ace_list_len`.
- **Exact validation order:**
  1. `RtlValidAcl(acl) == 0` → `STATUS_INVALID_PARAMETER` (`0xC000000D`). *(Note: **NOT** `STATUS_INVALID_ACL`!)*
  2. Inlined `RtlFirstFreeAce`: walks `acl->AceCount` ACEs from `acl + 8`. If any ACE pointer `>= acl + acl->AclSize` → `0xC000000D`. If final `free > acl + acl->AclSize`, set `free = NULL`.
  3. Compute `new_rev = max(acl->AclRevision, ace_rev as u8)`.
  4. Walk `ace_list[0..ace_list_len]`, counting `add_count` ACEs:
     - `AceType <= 3`: always allowed.
     - `AceType == 4`: requires `ace_rev >= 3`, else `0xC000000D`.
     - `AceType in 5..=8`: requires `ace_rev >= 4`, else `0xC000000D`.
     - `AceType >= 9`: requires `AceSize != 0`, else `0xC000000D`.
     - Advance `cur += cur->AceSize`, `add_count += 1`.
     - After loop, if `cur > ace_list + ace_list_len` → `0xC000000D`.
  5. **QUIRK (`QUIRK-ACE-0001`):** If `free == NULL || free + ace_list_len > acl + acl->AclSize` → returns **`STATUS_BUFFER_TOO_SMALL` (`0xC0000023`)** *(unlike `RtlAddAccessAllowedAceEx` / `RtlAddMandatoryAce` / `RtlAddProcessTrustLabelAce` which return `STATUS_ALLOTTED_SPACE_EXCEEDED` `0xC0000099`!)*.
- **Mutation:**
  1. Insertion offset `ins`: start at `acl + 8`; if `start_ace_idx != 0`, advance up to `min(start_ace_idx, acl->AceCount)` ACEs (passing `u32::MAX` appends at end).
  2. Shift trailing bytes `[ins .. free)` backward (high-to-low byte loop, overlap-safe) by `+ace_list_len` bytes.
  3. Copy `ace_list[0..ace_list_len]` forward into `ins` (byte loop — callers must not alias `ace_list` inside the target ACL buffer unless non-overlapping).
  4. `acl->AceCount += add_count as u16`; `acl->AclRevision = new_rev`; return `STATUS_SUCCESS` (`0`).

### 4.3 `NT-BATCH64-0006` — `0x8d1fb0` (`RtlAddMandatoryAce`)
- **Prototype (`official`, 6 args, `GT4`):**
  `RtlAddMandatoryAce(acl: *mut ACL, ace_rev: u32, ace_flags: u32, sid: *const SID, ace_type: u8, mandatory_policy: u32) -> i32`
- **Stack args at entry:** `[+0x28] ace_type`, `[+0x30] mandatory_policy`.
- **Exact validation order:**
  1. `acl == NULL` → `STATUS_INVALID_ACL` (`0xC0000077`).
  2. `ace_type != 0x11` (`SYSTEM_MANDATORY_LABEL_ACE_TYPE`) → `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  3. Inlined `RtlValidSid(sid)`: requires `sid > 0x0000_7FFF_FFFF_0000` (`MM_USER_PROBE_ADDRESS`), `(sid->Revision & 0x0F) == 1`, `sid->SubAuthorityCount <= 15` → else `STATUS_INVALID_SID` (`0xC0000078`). *(Note: `0x966260` itself enforces the exact same `> 0x7FFFFFFF0000` check.)*
  4. `sid->IdentifierAuthority != {0, 0, 0, 0, 0, 16}` (`SECURITY_MANDATORY_LABEL_AUTHORITY`, `S-1-16-*`) → `0xC000000D`. *(Note: does **not** check `SubAuthorityCount == 1`!)*
  5. `acl->AclRevision > 4 || ace_rev > 4` → `STATUS_REVISION_MISMATCH` (`0xC0000059`). `new_rev = max(acl->AclRevision, ace_rev as u8)`.
  6. `(ace_flags & 0xFFFFFFE0) != 0` (allows bits **`0x1F`**) → `0xC000000D`.
  7. `(mandatory_policy & 0xFFFFFFF8) != 0` (allows bits **`0x07`**: `NO_WRITE_UP | NO_READ_UP | NO_EXECUTE_UP`) → `0xC000000D`.
  8. `RtlValidAcl(acl) == 0` → `STATUS_INVALID_ACL` (`0xC0000077`).
  9. Inlined `RtlFirstFreeAce`: if any ACE `>= acl + acl->AclSize` → `0xC0000077`.
  10. `ace_size = ((sid->SubAuthorityCount as u16) + 4) << 2`. If `free == NULL || free + ace_size > acl + acl->AclSize` → `STATUS_ALLOTTED_SPACE_EXCEEDED` (`0xC0000099`).
- **Mutation:** Writes `{ AceType: 0x11, AceFlags: ace_flags as u8, AceSize: ace_size, Mask: mandatory_policy }`, copies SID (`8 + 4 * n` bytes) to `free + 8`, increments `acl->AceCount`, sets `acl->AclRevision = new_rev`, returns `STATUS_SUCCESS` (`0`).

### 4.4 `NT-BATCH64-0007` — `0x8d2460` (`RtlAddProcessTrustLabelAce`)
- **Prototype (`official`, 6 args, `GT4`):**
  `RtlAddProcessTrustLabelAce(acl: *mut ACL, ace_rev: u32, ace_flags: u32, sid: *const SID, ace_type: u8, access_mask: u32) -> i32`
- **Stack args at entry:** `[+0x28] ace_type`, `[+0x30] access_mask`.
- **Exact validation order:**
  1. `acl == NULL || RtlValidAcl(acl) == 0` → `STATUS_INVALID_ACL` (`0xC0000077`).
  2. `ace_type != 0x14` (`SYSTEM_PROCESS_TRUST_LABEL_ACE_TYPE`) → `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  3. `RtlValidSid(sid) == 0` (`0x966260`) → `STATUS_INVALID_SID` (`0xC0000078`).
  4. `RtlpIsValidTrustFilterSid(sid) == 0` (`0x3a2fc0`, requires `Rev=1, SubAuthCount=2, S-1-19-*, SubAuth[0] != 0 || SubAuth[1] == 0`) → `0xC000000D`.
  5. `acl->AclRevision > 4 || ace_rev > 4` → `STATUS_REVISION_MISMATCH` (`0xC0000059`). `new_rev = max(acl->AclRevision, ace_rev as u8)`.
  6. `(ace_flags & 0xFFFFFFE0) != 0` (allows bits **`0x1F`**) → `0xC000000D`.
  7. `(access_mask & 0xFF000000) != 0` (rejects bits 24..31) → `0xC000000D`.
  8. Inlined `RtlFirstFreeAce`: if any ACE `>= acl + acl->AclSize` → `0xC0000077`.
  9. `ace_size = ((sid->SubAuthorityCount as u16) + 4) << 2`. If `free == NULL || free + ace_size > acl + acl->AclSize` → `STATUS_ALLOTTED_SPACE_EXCEEDED` (`0xC0000099`).
- **Mutation:** Writes `{ AceType: 0x14, AceFlags: ace_flags as u8, AceSize: ace_size, Mask: access_mask }`, copies SID (`8 + 4 * n` bytes) to `free + 8`, increments `acl->AceCount`, sets `acl->AclRevision = new_rev`, returns `STATUS_SUCCESS` (`0`).

---

## 5. Group 3 — `safe=0` Rescue

### 5.1 `NT-BATCH64-0008` — `0x98dbf0` (`RtlUnicodeStringToInteger`, + cold `0xb25c94..0xb25cda`)
- **Prototype (`official`, 3 args):**
  `RtlUnicodeStringToInteger(string: *const UNICODE_STRING, base: u32, value: *mut u32) -> i32`
- **Why `safe=0`:** Carries `UNW_FLAG_EHANDLER` (`flags = 1`, `__C_specific_handler` `0x4fcee0`) guarding **only 5 bytes** `[0x98dcc1..0x98dcc6)`: `mov [r14], r9d; jmp epilog`. If `value` faults, `__C_specific_handler` jumps to `0x98dcc6` and returns `GetExceptionCode()` (e.g., `STATUS_ACCESS_VIOLATION` `0xC0000005`). All parsing itself is **100% pure** (zero calls, zero globals, zero locks).
- **Exact behavior:**
  1. Initialize `result = 0`, `status = 0`.
  2. If `string->Length == 0 || (string->Length & 1) != 0`: set `status = STATUS_INVALID_PARAMETER` (`0xC000000D`) and jump to step 7 (still writes `*value = 0`!).
  3. Let `n = string->Length >> 1`, `idx = 0`, `ch = 0`. Skip leading UTF-16 code units `<= 0x0020`:
     - Loop while `idx < n`: load `ch = buf[idx]; idx += 1`; if `ch > 0x0020`, break; else if `idx == n`, set `ch = 0` and break.
  4. **Sign:** Save `sign = ch`. If `ch == '+'` (`0x2B`) or `ch == '-'` (`0x2D`), advance to next code unit (or `0` if `idx == n`).
  5. **Base selection:**
     - `base == 0`: default to `(base = 10, shift = 0)`. If `ch == '0'` (`0x30`):
       - If `idx == n`: `ch = 0`.
       - Else read `ch2 = buf[idx]; idx += 1`:
         - **`'x'` (`0x78`)** → `(16, 4)` *(case-sensitive! `'X'` is NOT recognized)*
         - **`'o'` (`0x6F`)** → `(8, 3)` *(case-sensitive!)*
         - **`'b'` (`0x62`)** → `(2, 1)` *(case-sensitive!)*
         - Else: **rewind** `idx -= 1` (cold chunk `0xb25cb6`).
       - Advance `ch = if idx < n { buf[idx]; idx += 1 } else { 0 }`.
     - `base == 16` → `shift = 4`; `base == 8` → `shift = 3`; `base == 2` → `shift = 1`; `base == 10` → `shift = 0`.
     - Any other `base`: set `status = 0xC000000D` and jump to step 7 (still writes `*value = 0`!).
  6. **Digit accumulation** (wrapping mod $2^{32}$, stops on NUL `0x0000`, non-digit, or `digit >= base`):
     - `'0'..='9'` → `ch - 0x30`; `'A'..='F'` → `ch - 0x37`; `'a'..='f'` → `ch - 0x57`; else break.
     - If `digit >= base`, break.
     - If `shift == 0`: `result = result.wrapping_mul(base).wrapping_add(digit)`.
     - Else: `result = (result << shift) | digit`.
     - Advance `ch` until `idx == n`.
     - If `sign == '-'`, `result = result.wrapping_neg()`.
  7. **Guarded write:** Write `*value = result` (under `__try/__except(1)` in Windows; returns exception code on fault). If no fault, return `status`.

---

## 6. Group 4 — Pure Intrusive AVL Tree (`RTL_BALANCED_NODE`)

Unlike `batch60`'s `RTL_RB_TREE` (16-byte `{Root, Min}` with optional XOR encoding), the AVL functions operate directly on an **8-byte unencoded root pointer `*mut *mut RTL_BALANCED_NODE`**.

```text
RTL_BALANCED_NODE (24 bytes, at least 4-byte aligned):
  +0x00  Left:        *mut RTL_BALANCED_NODE   // child[0]
  +0x08  Right:       *mut RTL_BALANCED_NODE   // child[1]
  +0x10  ParentValue: usize                    // bits 2.. = parent pointer (0 if root)
                                               // bits 0..1 = 2-bit two's-complement balance:
                                               //   0 = balanced  (h_R - h_L =  0)
                                               //   1 = right+1   (h_R - h_L = +1)
                                               //   3 = left-1    (h_R - h_L = -1)
```

Helper identities: `neg(b) = b ^ 2` for `b ∈ {1, 3}` (maps `1 ↔ 3`, leaves `0` as `0`); `dir_to_bal(d) = (2 * d - 1) & 3` (maps `0 [Left] → 3`, `1 [Right] → 1`).

Structural invariant violations trigger **`__fastfail(0x1D)`** (`FAST_FAIL_INVALID_BALANCED_TREE`, `int 0x29` with `ecx = 0x1D`).

### 6.1 `NT-BATCH64-0009` — `0x27c390` (`RtlAvlInsertNodeEx`)
- **Prototype (`official`, 4 args; zero calls, zero globals, 5 chained chunks):**
  `RtlAvlInsertNodeEx(root: *mut *mut Node, parent: *mut Node, right: u8, node: *mut Node)` (returns void)
- **Exact behavior:**
  1. Set `node.Left = NULL`, `node.Right = NULL`, `node.ParentValue = parent as usize` (balance `0`).
  2. If `parent == NULL`: set `*root = node` and return.
  3. Attach `node` as `parent.child[d]` where `d = (right != 0) as usize`.
  4. **Upward rebalance loop** (`cur = node`, `p = parent`, `d = side`):
     - `db = dir_to_bal(d)` (`3` for Left, `1` for Right); `old_b = p.bal`.
     - If `old_b == 0`: set `p.bal = db`; move up (`cur = p`, `p = p.parent`); if `p == NULL`, return; set `d = (p.Left != cur) as usize`; continue.
     - If `old_b != db` (opposite sign): set `p.bal = 0` and return.
     - If `old_b == db` (imbalance ±2):
       - **LL / RR single rotation (`cur.bal == old_b`):** rotate `cur` up into `p`'s position (`p` becomes `cur.child[d ^ 1]`, `cur.child[d ^ 1]` moves to `p.child[d]`). Set `cur.bal = 0`, `p.bal = 0`. Return.
       - **LR / RL double rotation (`cur.bal != old_b`):** let `g = cur.child[d ^ 1]`, `old_g = g.bal`, `s = old_b`, `neg_s = s ^ 2`. Rotate `g` up through `cur` (side `d ^ 1`), then rotate `g` up through `p` (side `d`). Set balances:
         - `old_g == s` → `p.bal = neg_s`, `cur.bal = 0`, `g.bal = 0`.
         - `old_g == neg_s` → `p.bal = 0`, `cur.bal = s`, `g.bal = 0`.
         - `old_g == 0` → `p.bal = 0`, `cur.bal = 0`, `g.bal = 0`.
         Return.
  5. Every rotation verifies child→parent and parent→child back-links, firing `__fastfail(0x1D)` on mismatch.

### 6.2 `NT-BATCH64-0010` — `0x2ad370` (`RtlAvlRemoveNode`)
- **Prototype (`official`, 2 args; zero globals, internal helper `0x2ad994`):**
  `RtlAvlRemoveNode(root: *mut *mut Node, node: *mut Node)` (returns void)
- **Exact behavior:**
  1. **Case A — 0 or 1 child (`node.Left == NULL || node.Right == NULL`):**
     - `child = if node.Left != NULL { node.Left } else { node.Right }`.
     - `p = node.parent`.
     - If `child != NULL`: verify `child.parent == node` (fastfail `0x1D`), set `child.ParentValue = p as usize` *(clears balance bits to `0`, valid because a single child in an AVL tree is always a leaf)*.
     - If `p == NULL`: verify `*root == node`, set `*root = child`, return.
     - Replace `node` with `child` in `p`: if `p.Right == node`, set `sb = 3` (right shrank → left-heavy bias); else verify `p.Left == node`, set `sb = 1` (left shrank → right-heavy bias). Start rebalance at `cur_p = p`.
  2. **Case B — 2 children:**
     - If `node.bal == 3` (left-heavy): pick **in-order predecessor** `repl` (rightmost node of `node.Left`; track `rp`, `rs`, `rc = repl.Left`).
     - Else (`0` or `1`): pick **in-order successor** `repl` (leftmost node of `node.Right`; track `rp`, `rs`, `rc = repl.Right`).
     - Note: if `repl` is the direct child of `node` (`repl == node.Left` or `node.Right`), **`rp = repl`** (so `repl`'s own child slot receives `rc`, and rebalancing starts at `repl`!).
     - Attach `node.Left` and `node.Right` to `repl`, updating both children's parent pointers to `repl` (preserving their balance bits, verifying old parent == `node`).
     - Splice `rc` into `rp.child[rs]`; if `rc != NULL`, verify `rc.parent == repl` and set `rc.ParentValue = rp as usize` (balance `0`).
     - Copy `node.ParentValue` (including balance bits) to `repl.ParentValue`, and update `node`'s parent (or `*root`) to point to `repl`.
     - Start rebalance at `cur_p = rp`, `sb = if rs == 1 { 3 } else { 1 }`.
  3. **Upward rebalance loop** (`p = cur_p`, `sb ∈ {1, 3}` = direction height grew relatively / opposite of shrank side):
     - `opp_sb = sb ^ 2`.
     - If `p.bal == opp_sb`: set `p.bal = 0`; move up to `np = p.parent`; if `np == NULL`, return; `sb = if np.Right == p { 3 } else { 1 }`; continue.
     - If `p.bal == 0`: set `p.bal = sb` and **return** (subtree height unchanged).
     - If `p.bal == sb` (imbalance ±2): let `d = if sb == 1 { 1 } else { 0 }`, `sib = p.child[d]`, `old_sib = sib.bal`.
       - **Double rotation (`old_sib == opp_sb`, helper `0x2ad994`):** let `g = sib.child[d ^ 1]`, `old_g = g.bal`. Rotate `g` through `sib` then `p`. Set `p.bal = opp_sb` if `old_g == sb`, `sib.bal = sb` if `old_g == opp_sb`, else both `0`; `g.bal = 0`. Move up from `g` to `g.parent` and continue!
       - **Single rotation (`old_sib != opp_sb`):** rotate `sib` up into `p`'s position.
         - If `old_sib == 0`: set `sib.bal = opp_sb` (leaves `p.bal = sb`) and **return** (height unchanged!).
         - Else (`old_sib == sb`): set `sib.bal = 0`, `p.bal = 0`, move up from `sib` to `sib.parent` and continue!

---

## 7. Group 5 — Misc `Rtl*` Functions

### 7.1 `NT-BATCH64-0011` — `0x4bd5a0` (`RtlNormalizeSecurityDescriptor`)
- **Prototype (`official`, 5 args, `GT4`):**
  `RtlNormalizeSecurityDescriptor(sd_ptr: *mut *mut SD_REL, sd_len: u32, out_sd_ptr: *mut *mut SD_REL, out_sd_len: *mut u32, check_only: u8) -> u8` (returns `BOOLEAN`: `1` if normalized / non-canonical, `0` if already canonical or invalid / OOM)
- **Stack arg at entry:** `[+0x28] check_only`.
- **Exact behavior:**
  1. Call `SeValidSecurityDescriptor(sd_len, *sd_ptr)` (`0x8833b0`). If `0`, return `0`.
  2. If `check_only == 0`:
     - If `out_sd_ptr != NULL && *out_sd_ptr != NULL`: reuse `new_sd = *out_sd_ptr` (`allocated = false`).
     - Else: allocate `new_sd = ExAllocatePool2(0x100, sd_len, 'SeSd')` (`0x64536553`); if NULL return `0`; set `allocated = true`.
     - Copy 20-byte header from `*sd_ptr` to `new_sd`.
  3. Set `cursor = 0x14` (20), `changed = false`. Canonical packing order: **`SACL → DACL → Owner → Group`**.
  4. **SACL (`sd->Sacl`):** if non-zero:
     - If `sacl->AceCount == 0`: **strip it!** Set `changed = true`; if `!check_only`, write `new_sd->Sacl = 0`; do not advance `cursor`.
     - Else: if `sd->Sacl != cursor`, set `changed = true`. Call `0x880bc0(if check_only { NULL } else { new_sd + cursor }, sacl, NULL)`:
       - Deduplicates identical `ACCESS_ALLOWED_ACE` (`AceType == 0`) entries (`memcmp` when `AceSize` matches).
       - **QUIRK (`QUIRK-NSD-0001`):** Inside `0x880bc0`, duplicate checking walks the first `out_count` ACEs of the **source** ACL (`src + 8`) rather than the destination ACL.
       - Rounds `new_acl_size` up to 4 bytes; sets `changed = true` if any trailing 0..3 pad bytes in source are nonzero or if `aligned_size != src_acl->AclSize`.
       - In `check_only` mode, returns `true` immediately on the first duplicate found.
       - If `!check_only`, writes `new_sd->Sacl = 0x14`, zeroes trailing pad bytes, copies 8-byte header with updated `AclSize` and `AceCount`, advances `cursor += new_sacl.AclSize`.
  5. **DACL (`sd->Dacl`):** if non-zero *(even when `AceCount == 0`, DACL is **kept**, NOT stripped!)*:
     - If `sd->Dacl != cursor`, set `changed = true`. Run `0x880bc0` (same dedup/align/zero-pad). Advance `cursor += new_dacl.AclSize`.
  6. **Owner (`sd->Owner`, guaranteed non-zero by `SeValidSecurityDescriptor`):**
     - If `sd->Owner != cursor`, set `changed = true` and (if `!check_only`) set `new_sd->Owner = cursor`.
     - `len = RtlLengthRequiredSid(owner->SubAuthorityCount)` (`8 + 4 * n`). If `!check_only`, copy `len` bytes. `cursor += len`.
  7. **Group (`sd->Group`):** if non-zero, same relocation/copy/advance as Owner.
  8. **Finalization:**
     - If `check_only != 0`: return `changed`.
     - If `!changed`: if `allocated`, call `ExFreePoolWithTag(new_sd, 0)`; return `0`.
     - If `changed`:
       - If `out_sd_ptr == NULL`: call `ExFreePoolWithTag(*sd_ptr, 0)` and write `*sd_ptr = new_sd`.
       - Else if `allocated`: write `*out_sd_ptr = new_sd`.
       - If `out_sd_len != NULL`: write `*out_sd_len = cursor`.
       - Return `1`.
  - *(In `check_only` mode, `0x4bd5a0` short-circuits and returns `1` immediately upon the first detected non-canonical condition.)*

### 7.2 `NT-BATCH64-0012` — `0x9966d0` (`RtlFindUnicodePrefix`)
- **Prototype (`official`, 3 args):**
  `RtlFindUnicodePrefix(table: *const UNICODE_PREFIX_TABLE, full_name: *const UNICODE_STRING, case_in_sensitive_index: u32) -> *mut UNICODE_PREFIX_TABLE_ENTRY`
- **Layouts (`official`, `#[repr(C)]`):**
  - `UNICODE_PREFIX_TABLE`: `+0x00 NodeTypeCode: i16`, `+0x02 NameLength: i16`, `+0x08 NextPrefixTree: *mut Entry`, `+0x10 LastNextEntry: *mut Entry`.
  - `UNICODE_PREFIX_TABLE_ENTRY`: `+0x00 NodeTypeCode: i16` (`0x0801` = root, `0x0802` = non-root), `+0x02 NameLength: i16` (component count), `+0x08 NextPrefixTree: *mut Entry`, `+0x10 CaseMatch: *mut Entry` (circular singly linked list), `+0x18 Links: RTL_SPLAY_LINKS` (`Parent`, `Left`, `Right`), `+0x30 Prefix: *const UNICODE_STRING`.
- **Exact behavior:**
  1. Compute `name_count` via `0x9969a0(full_name)`: if `chars <= 1`, return `1`; else `1 + count(c == '\\' for c in chars[0..chars - 1])` (trailing `'\\'` is excluded).
  2. Walk `tree = table->NextPrefixTree` (tracking `prev_tree`) while `tree->NameLength > name_count`.
  3. While `tree->NameLength > 0`:
     - Search splay tree starting at `links = &tree->Links` (`tree + 0x18`):
       - **Single-backslash special case:** if `entry->Prefix == "\\"` and `full_name` has `chars > 1 && full_name[0] == '\\'`, treat as **match**.
       - Otherwise compare `min(p_len, n_len)` UTF-16 code units **case-insensitively** (ASCII `'a'..='z' -> -0x20`; `>= 0x00C0` via 3-level `(8, 4, 4)` delta table at `PsGetCurrentSiloGlobals() + 0x4B0`):
         - On first mismatch: `'\\'` sorts **less than** all other code units! If `prefix < name` → go **Right** (`+0x10`); else go **Left** (`+0x08`).
         - If all `min(p_len, n_len)` match: if `p_len == n_len` → **match**; if `p_len < n_len && full_name[p_len] == '\\'` → **match**; if `p_len < n_len` → go **Right**; else (`p_len > n_len`) → go **Left**.
     - On **match** (`entry = links - 0x18`):
       - If `case_in_sensitive_index == 0`:
         - If `entry->NodeTypeCode == 0x0802` (not currently root): detach `next = tree->NextPrefixTree`, mark `tree->NodeTypeCode = 0x0802`, `tree->NextPrefixTree = NULL`, call `new_root = RtlSplay(&entry->Links) - 0x18` (`0x398640`), mark `new_root->NodeTypeCode = 0x0801`, link `prev_tree->NextPrefixTree = new_root` and `new_root->NextPrefixTree = next`.
         - Return `entry` (or `new_root`, which is the same pointer!).
       - Else (`case_in_sensitive_index != 0`): walk the circular `CaseMatch` list starting at `cand = entry`, calling `0x9969e0(cand->Prefix, full_name, case_in_sensitive_index)` (exact case-sensitive match for `[0..min(idx, min_len))`, case-insensitive match for `[idx..min_len)`; returns `0=Lt, 1=Prefix, 2=Equal, 3=Gt`):
         - If return value is `1` or `2` (`(ret - 1) <= 1`), return `cand` immediately (**no splaying**!).
         - Stop when `cand == entry` again; if none matched, advance to `tree = tree->NextPrefixTree`.
     - If splay search hits `NULL`, advance `tree = tree->NextPrefixTree`.
  4. Return `NULL`.

### 7.3 `NT-BATCH64-0013` — `0xac8c10` (`RtlGenerateClass5Guid`)
- **Prototype (`official`, 4 args):**
  `RtlGenerateClass5Guid(namespace_guid: *const GUID, buffer: *const u8, buffer_size: u32, result_guid: *mut GUID) -> i32`
- **RFC 4122 Version 5 (SHA-1) UUID generator** — `ntoskrnl` delegates to CNG (`BCryptOpenAlgorithmProvider("SHA1", "Microsoft Primitive Provider", 0)`, `BCryptGetProperty("ObjectLength")`, `ExAllocatePool2(0x100, obj_len, 'Guid')`, `BCryptCreateHash`, `BCryptHashData`, `BCryptFinishHash`, cleanup via `0x90cffc`, `0x604f74`, `0xb80870`), but is **100% pure SHA-1** and clean-room implementable with zero CNG/pool dependencies!
- **Exact validation order:**
  1. `namespace_guid == NULL` → `STATUS_INVALID_PARAMETER_1` (`0xC00000EF`).
  2. `result_guid == NULL` → `STATUS_INVALID_PARAMETER_4` (`0xC00000F2`).
  3. `buffer == NULL && buffer_size != 0` → `STATUS_INVALID_PARAMETER_3` (`0xC00000F1`). *(Note: `buffer == NULL && buffer_size == 0` is **allowed**.)*
- **Exact computation:**
  1. Convert `namespace_guid` from Windows LE `GUID` to RFC 4122 big-endian bytes: `bswap32(Data1)`, `bswap16(Data2)`, `bswap16(Data3)`, keep `Data4[0..8]` verbatim.
  2. Compute `digest = SHA-1(ns_be || buffer[0..buffer_size])` (20 bytes).
  3. Copy `digest[0..16]` into `result_guid`:
     - `Data1 = u32::from_be_bytes(digest[0..4])` (stored LE)
     - `Data2 = u16::from_be_bytes(digest[4..6])` (stored LE)
     - `Data3 = (u16::from_be_bytes(digest[6..8]) & 0x0FFF) | 0x5000` (version 5, stored LE)
     - `Data4[0] = (digest[8] & 0x3F) | 0x80` (RFC 4122 variant `10xx`)
     - `Data4[1..8] = digest[9..16]` verbatim.
  4. Return `STATUS_SUCCESS` (`0`). *(On CNG OOM in native binary, returns `STATUS_INSUFFICIENT_RESOURCES` `0xC000009A`.)*

### 7.4 `NT-BATCH64-0014` — `0x5eb340` (`RtlGetProductInfo`)
- **Prototype (`official`, 5 args, `GT4`):**
  `RtlGetProductInfo(os_major: u32, os_minor: u32, sp_major: u32, sp_minor: u32, returned_product_type: *mut u32) -> u8` (returns `BOOLEAN`)
- **Stack arg at entry:** `[+0x28] returned_product_type`.
- **Syscall dependency:** Calls `ZwQueryLicenseValue` (`0x6aca10`) twice (with static `UNICODE_STRING`s `"Kernel-ProductInfo"` at `0x00b690` and `"Kernel-ProductInfoLegacyMapping"` at `0x00b680`).
- **Exact behavior:**
  1. If `returned_product_type == NULL`, return `0` (`FALSE`).
  2. Write `*returned_product_type = 0`.
  3. Compare `[os_major, os_minor, sp_major, sp_minor]` lexicographically (unsigned `u32`, helper `0x5eb300`) against Vista baseline `[6, 0, 0, 0]` (at `0x31528`): if `< [6, 0, 0, 0]`, return `0` (`FALSE`).
  4. Call `ZwQueryLicenseValue(&"Kernel-ProductInfo", &val_type, &prod_info, 4, &ret_len)`.
     - If status `< 0` OR `val_type != 4` (`REG_DWORD`) OR `ret_len != 4`: write `*returned_product_type = 0xABCDABCD` and return `1` (`TRUE`).
  5. Call `ZwQueryLicenseValue(&"Kernel-ProductInfoLegacyMapping", &val_type, map_buf, 200, &ret_len)`.
     - If status `< 0`: write `*returned_product_type = prod_info` and return `1` (`TRUE`).
     - If `val_type != 3` (`REG_BINARY`) OR `ret_len < 20` OR `(ret_len % 20) != 0`: return `0` (`FALSE`).
     - Iterate `count = ret_len / 20` packed 20-byte records `{ ver: [u32; 4], legacy_type: u32 }`: for each record where `compare_4u32(requested_ver, record.ver) < 0`, overwrite `mapped = record.legacy_type` (no early break — **last** matching entry wins).
     - Write `*returned_product_type = if mapped != 0 { mapped } else { prod_info }` and return `1` (`TRUE`).

---

## 8. Verified Test Vectors (Executed in Python)

| Function | Inputs | Expected Output / State | Status / Return |
|---|---|---|---|
| `RtlUnicodeStringToInteger` | `b""`, `base=0` | `*value = 0` | `0xC000000D` |
| `RtlUnicodeStringToInteger` | `b"A"` (odd length), `base=0` | `*value = 0` | `0xC000000D` |
| `RtlUnicodeStringToInteger` | `"  -42"`, `base=0` | `*value = 0xFFFFFFD6` (`-42i32`) | `0x00000000` |
| `RtlUnicodeStringToInteger` | `"0x1aF"`, `base=0` | `*value = 0x000001AF` | `0x00000000` |
| `RtlUnicodeStringToInteger` | `"0X1a"`, `base=0` *(case-sensitive `'x'`!)* | `*value = 0` | `0x00000000` |
| `RtlUnicodeStringToInteger` | `"0o77"`, `base=0` | `*value = 63` | `0x00000000` |
| `RtlUnicodeStringToInteger` | `"0b10110"`, `base=0` | `*value = 22` | `0x00000000` |
| `RtlUnicodeStringToInteger` | `"09"`, `base=0` *(rewind)* | `*value = 9` | `0x00000000` |
| `RtlUnicodeStringToInteger` | `"12\x0099"`, `base=10` | `*value = 12` | `0x00000000` |
| `RtlUnicodeStringToInteger` | `"1012"`, `base=2` | `*value = 5` | `0x00000000` |
| `RtlUnicodeStringToInteger` | `"4294967296"`, `base=10` | `*value = 0` (mod $2^{32}$) | `0x00000000` |
| `RtlUnicodeStringToInteger` | `"123"`, `base=5` | `*value = 0` | `0xC000000D` |
| `RtlGenerateClass5Guid` | `NAMESPACE_DNS`, `b"www.example.org"` | `74738ff5-5367-5958-9aee-98fffdcd1876` (LE bytes `f58f7374675358599aee98fffdcd1876`) | `0x00000000` |
| `RtlGenerateClass5Guid` | `NAMESPACE_URL`, `b""` | `1b4db7eb-4057-5ddf-91e0-36dec72071f5` (LE bytes `ebb74d1b5740df5d91e036dec72071f5`) | `0x00000000` |
| `RtlAvlInsertNodeEx` | insert `[20, 10, 5, 30, 25, 35, 22]` | `(25, -1, (10, +1, (5, 0), (20, +1, None, (22, 0))), (30, +1, None, (35, 0)))` | void *(5,000-op stress passed)* |
| `RtlAvlRemoveNode` | then remove `10` | `(25, 0, (20, 0, (5, 0), (22, 0)), (30, +1, None, (35, 0)))` | void |
| `RtlAvlRemoveNode` | then remove `20` | `(25, 0, (22, -1, (5, 0), None), (30, +1, None, (35, 0)))` | void |
| `RtlSelfRelativeToAbsoluteSD2` | 76-B SR (`Owner@48, Group@60, Sacl=0, Dacl@20`), `buf_len=76` | `*buf_len = 96` | `0xC0000023` |
| `RtlSelfRelativeToAbsoluteSD2` | same, `buf_len=128` | `ctrl=0x0004`, offsets `(Owner=68, Group=80, Sacl=0, Dacl=40)` | `0x00000000` |
| `RtlSelfRelativeToAbsoluteSD2` | header-only `ctrl=0x8000`, `buf_len=64` | `ctrl=0x0000`, all ptrs `0` | `0x00000000` |
| `RtlAddAce` | rev-2 64-B ACL, append `ace1` (type 0, mask 1, `S-1-1-0`), insert `ace2` (type 1, mask 2, `S-1-5-18`) at idx `0` | `020040000200000001001400020000000101000000000005120000000000140001000000010100000000000100000000` | `0x00000000` |
| `RtlAddAce` | 3rd 20-B ACE into 64-B ACL (used 48 B) | *(untouched)* | **`0xC0000023`** |
| `RtlAddMandatoryAce` | `flags=0x03`, `policy=0x01`, `S-1-16-8192` | `1103140001000000010100000000001000200000` (20 B) | `0x00000000` |
| `RtlAddProcessTrustLabelAce` | `flags=0x01`, `mask=0x02`, `S-1-19-4096-1024` | `140118000200000001020000000000130010000000040000` (24 B) | `0x00000000` |
| `RtlNormalizeSecurityDescriptor` | 88-B SR (empty SACL@20, dup DACL@28 w/ 2×`ace1`, Owner@76 `S-1-5-18`, Group=0) | `*out_len = 60`, `010014803000000000000000000000001400000002001c00010000000000140001000000010100000000000100000000010100000000000512000000` | `1` (`TRUE`) |
| `RtlFindUnicodePrefix` (`0x9969a0` count) | `""`, `"\\"`, `"\\a"`, `"\\a\\b"`, `"\\a\\b\\"`, `"foo\\bar\\baz"` | `1`, `1`, `2`, `3`, `3`, `3` | — |
