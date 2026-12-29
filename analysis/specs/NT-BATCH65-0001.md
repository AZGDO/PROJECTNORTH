# NT-BATCH65-0001 — Clean-Room Behavioral Specifications (SD/ACL/ACE Validation & SID Replacement, FAT DBCS & Reparse/Path Validators, System Global Data, Atomic Bitmap Run, Splay & Unicode Prefix Trees, Altitude Compare, `RtlDuplicateUnicodeString`)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH65-0001` (items `NT-BATCH65-0001`..`NT-BATCH65-0015`, plus co-specced pure helpers `0x715c50`, `0x9e5960`, `0x396d10`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavior analysis via `x86_64-w64-mingw32-objdump`; `official` noted for WDK-documented prototypes and NTSTATUS contracts; `target-binary-fact` for PE/export/table bytes; prose, tables, state transitions, and verified Python test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch65`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 15 specced targets (plus co-specced helpers `0x715c50`, `0x9e5960`, `0x396d10`) have **0 base `.reloc` overlaps** and **0 DVRT overlaps** (`LoadConfig` size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `total_size = 0xfe60`, 1,341 sub-blocks / 204 parsed sites for symbol types 1–5; note symbol type 7 function-override tail is skipped by the quick parser).
> - **14 of 15 targets** have **zero unwind handlers** (`flags = 0`, zero SEH, zero `/GS`).
> - **`0x918db0` (`RtlDuplicateUnicodeString`)** carries `UNW_FLAG_UHANDLER` (`flags = 2`, `__C_specific_handler` `0x4fcee0`) solely for a **free-only `__finally`** at `0xb06650` that calls `ExFreePool` (`0xb80850`) on abnormal unwind if the allocated pool buffer is non-NULL. Clean-room code uses ordinary error-path cleanup with **zero SEH**.
> - **Zero targets acquire any lock.** (`lock bts` / `lock btr` in `0x43a710` ID `14` and `lock cmpxchg` / `lock and` in `0x367a20` are lock-free atomic bit operations on caller/shared data — not synchronization primitives.)
> - **Key unblocking impact:** `RtlValidAcl` (`0x8d1280`), `SeValidSecurityDescriptor` (`0x8833b0`), and `RtlSplay` (`0x398640`) eliminate three major callee dependencies referenced by `batch63` and `batch64` specs (`RtlNormalizeSecurityDescriptor`, `RtlFindUnicodePrefix`, `RtlAddAce`, `RtlAddMandatoryAce`, `RtlAddProcessTrustLabelAce`, `RtlAddAccessFilterAce`).

---

## 1. Summary Matrix

### 1.1 Specced Targets (15 Functions — **7,874 B `.pdata` / 7,852 B manifest native**, all `safe=1`, 0 real SEH, 0 locks)

| Spec ID | RVA | Export Name | Section / Chunks | `.pdata` Size | Manifest Nat | `argc` | Flags | Unwind | Key Callees (`Hal.call_va*`) / Globals | Verdict |
|---|---|---|---|---:|---:|---:|---|---|---|---|
| `NT-BATCH65-0001` | `0x78d130` | `RtlReplaceSidInSd` | `PAGE` / 1 ch | **774 B** | 773 B | **4** | none | None (`flags=0`) | `0x4696b0*`, `0xa2e800*`, `0xa945d0*`, `0x459550*`, `0xa3e080*`, `0x45d5f0*`, `0x6c3910*`, `0x6c3640*` *(all 8 in `pn_fast603`!)* | **Clean — Rewrite** |
| `NT-BATCH65-0002` | `0x9e5700` | `FsRtlIsFatDbcsLegal` | `PAGE` / 2 ch *(cold `0xb2c2fa..0xb2c391`)* | **740 B** | 739 B | **4** | none | None (`flags=0`) | `0x715c50` (`FsRtlDissectDbcs`), `0x9e5960` (`FsRtlDoesDbcsContainWildCards`); globals `0x13f00`, `0xfd8000`, `0xfd8090` | **Clean — Rewrite** |
| `NT-BATCH65-0003` | `0x45f620` | `RtlGetSystemGlobalData` | `.text` / 2 ch *(cold `0x6f0e22..0x6f1094`)* | **708 B** | 707 B | **3** | none | None (`flags=0`) | `0x43af00` (`PsIsCurrentThreadInServerSilo`), `0x2c0d70` (`PsGetCurrentSiloGlobals`); `KUSER_SHARED_DATA` (`0xFFFFF78000000000`) | **Clean — Rewrite** |
| `NT-BATCH65-0004` | `0x43a710` | `RtlSetSystemGlobalData` | `.text` / 2 ch *(cold `0x6ee180..0x6ee1a0`)* | **510 B** | 509 B | **3** | none | None (`flags=0`) | `0x43af00`, `0x2c0d70`; global ptr `[nt_base + 0xfc5008]` | **Clean — Rewrite** |
| `NT-BATCH65-0005` | `0x367a20` | `RtlInterlockedSetClearRun` | `.text` / 2 ch *(cold `0x6e06e6..0x6e07b9`)* | **573 B** | 572 B | **3** | none | None (`flags=0`) | **None (0 calls, 0 globals)** | **Clean — Rewrite (pure)** |
| `NT-BATCH65-0006` | `0x448b00` | `FsRtlValidateReparsePointBuffer` | `.text` / 2 ch *(cold `0x6ef612..0x6ef687`)* | **569 B** | 565 B | **2** | none | None (`flags=0`) | **None (0 calls, 0 globals)** | **Clean — Rewrite (pure)** |
| `NT-BATCH65-0007` | `0x8833b0` | `SeValidSecurityDescriptor` | `PAGE` / 1 ch | **553 B** | 552 B | **2** | none | None (`flags=0`) | `0x8d1280` (`RtlValidAcl`), `0x4f39cc` *(internal check; global `0xfc4160`)* | **Clean — Rewrite** |
| `NT-BATCH65-0008` | `0x9e73b0` | `FsRtlRemoveDotsFromPath` | `PAGE` / 1 ch | **536 B** | 535 B | **3** | none | None (`flags=0`) | **None (0 calls, 0 globals)** | **Clean — Rewrite (pure)** |
| `NT-BATCH65-0009` | `0x398640` | `RtlSplay` | `.text` / 1 ch | **528 B** | 524 B | **1** | none | None (`flags=0`) | **None (0 calls, 0 globals)** | **Clean — Rewrite (pure)** |
| `NT-BATCH65-0010` | `0x45d720` | `RtlCompareAltitudes` | `.text` / 2 ch *(cold `0x6f0cea..0x6f0cf6`)* | **518 B** | 517 B | **2** | none | None (`flags=0`) | **None (0 calls, 0 globals)** | **Clean — Rewrite (pure)** |
| `NT-BATCH65-0011` | `0xa49a30` | `RtlRemoveUnicodePrefix` | `PAGE` / 2 ch *(cold `0xb39362..0xb39407`)* | **405 B** | 404 B | **2** | none | None (`flags=0`) | `0x396d10` (`RtlDelete`) | **Clean — Rewrite (pure)** |
| `NT-BATCH65-0012` | `0x8d1280` | `RtlValidAcl` | `PAGE` / 2 ch *(cold `0xb1361e..0xb1362c`)* | **388 B** | 387 B | **1** | none | None (`flags=0`) | `0x78cb90`, `0x9a18c0`, `0x9a16d8` → `0x9a1748` → `0x45772c`, `0x78ca24` *(all pure, 0 globals)* | **Clean — Rewrite (pure)** |
| `NT-BATCH65-0013` | `0x996550` | `RtlInsertUnicodePrefix` | `PAGE` / 1 ch | **372 B** | 371 B | **3** | none | None (`flags=0`) | `0x398640` (`RtlSplay`), `0x9969a0`, `0x9969e0` *(batch64 helpers)* | **Clean — Rewrite** |
| `NT-BATCH65-0014` | `0x918db0` | `RtlDuplicateUnicodeString` | `PAGE` / 1 ch | **368 B** | 367 B | **3** | none | `UHANDLER` free-only (`0xb06650`) | `0x450e20*` (`RtlValidateUnicodeString`), `0xb800f0*` (`ExAllocatePool2`), `0x6c3640*` (`memmove`), `0xb80850` (`ExFreePool`) | **Clean — Rewrite** |
| `NT-BATCH65-0015` | `0x8d2300` | `RtlAddAccessAllowedAce` | `PAGE` / 8 ch | **332 B** | 330 B | **4** | none | None (`flags=0`) | `0x8d1280` (`RtlValidAcl`), `0x6c3640*` (`memmove`) | **Clean — Rewrite** |

### 1.2 Co-Specced Pure Leaf Helpers (**457 B `.pdata`**, also not in `pn_fast603`)

| RVA | Name | `.pdata` Size | `safe` | Role |
|---|---|---:|---:|---|
| `0x715c50` | `FsRtlDissectDbcs` | 210 B | 1 | DBCS-aware `'\\'` component splitter used by `0x9e5700` |
| `0x9e5960` | `FsRtlDoesDbcsContainWildCards` | 90 B | 1 | DBCS-aware wildcard scanner used by `0x9e5700` |
| `0x396d10` | `RtlDelete` | 157 B | 1 | Splay-tree node delete used by `0xa49a30` (calls `0x396f80*`, `0x396fa8`, `0x398640`) |

*(Combined `.pdata` including co-specced helpers: **8,331 B**. `safe=0` rescues in this batch: **0** — see §1.3 for why the largest remaining `safe=0` items carry real SEH, `special_abi`, `calls_chkstk`, or already live in `NT-BATCH64-0001.md`.)*

### 1.3 Requested / Scanned Candidates Skipped or Deferred

| RVA | Name | `.pdata` Size | `safe` | Reason Skipped / Deferred |
|---|---|---:|---:|---|
| `0x78be50` | `RtlAddAccessFilterAce` | 504 B | 1 | **Already done** in `pn_fast603_manifest.tsv` (and specced in `NT-BATCH63-0001.md`). |
| `0x98dbf0` | `RtlUnicodeStringToInteger` | 524 B | **0** | **Already specced** in `NT-BATCH64-0001.md` §5 (`NT-BATCH64-0008`, 5-byte `__try` on `*Value` write). Not re-specced here. |
| `0x43d140` | `RtlAddAtomToAtomTableEx` | 627 B | 1 | **Real SEH:** `UNW_FLAG_EHANDLER` (`flags=1`, `__C_specific_handler` `0x4fcee0`) wraps virtually the entire body `[0x43d18a..0x43d379)` with `handler = 1`; calls 6 internal atom-table/locking helpers (`0x43d3bc`, `0x881488`, `0x99fbb0`, `0x9b2ef0`, `0x9b2f6c`, `0xa42a0c`). |
| `0x8504f0` | `SeQuerySecurityDescriptorInfo` | 1,156 B | 1 | **Real SEH:** `UNW_FLAG_EHANDLER` (`flags=1`, `__C_specific_handler` `0x4fcee0`) wraps virtually the entire body `[0x850525..0x85095c)` with `handler = 1`; delegates core logic to `0x850980`. |
| `0x78b1b0` | `RtlLoadString` | 595 B | 1 | **Real SEH + `/GS`:** `flags=3`, `__GSHandlerCheck_SEH` (`0x6a92e4`); calls `LdrResSearchResource` (`0x989d40`) plus 3 internal loader helpers (`0x4c6498`, `0x94f98c`, `0x9504cc`). |
| `0x39ebd0` | `RtlCheckTokenMembershipEx` | 872 B | 1 | **Heavy kernel/syscall graph:** 16 callees including `SeAccessCheckWithHint` (`0x3a0aa0`), `ZwDuplicateToken` (`0x6aa650`), `ZwClose` (`0x6a9ff0`), `ObReferenceObjectByHandle` (`0x871450`), `SeCaptureSubjectContext` (`0x873e10`), `SeReleaseSubjectContext` (`0x873d00`). |
| `0x499b50` | `RtlCheckTokenCapability` | 963 B | 1 | **Heavy kernel/syscall graph:** 19 callees including `SeQueryInformationToken` (`0x84ced0`), `ZwQueryInformationToken` (`0x6aa230`), `ZwDuplicateToken` (`0x6aa650`), `SeAccessCheckWithHint` (`0x3a0aa0`). |
| `0x98d560` / `0x9b2b70` | `RtlLookupAtomInAtomTable` / `RtlQueryAtomInAtomTable` | 1,466 B / 878 B | 1 | **Real SEH + pushlock:** `flags=1`/`3` plus `ExfUnblockPushLock` / `ExfTryToWakePushLock`. |
| `0x410120` | `FsRtlLookupBaseMcbEntry` | 320 B | 1 | **Deferred bonus pure leaf** (0 calls, 0 rips, `flags=0`, binary search over `LARGE_MCB` pairs). Good seed for `batch66`. |
| `0x3ef070` | `RtlSidHashLookup` | 309 B | 1 | **Deferred bonus pure leaf** (`flags=0`, only `memcmp*`, uses 256-byte CTZ table at `0x11b40`). Good seed for `batch66`. |
| `0x4c8640` / `0x448fb0` | `SeConvertStringSidToSid` / `RtlNtStatusToDosErrorNoTeb` | 347 B / 301 B | 1 | **Deferred bonus (`flags=0`)** — good candidates for `batch66`. |

---

## 2. Shared External / Internal Callees (for `Hal.call_va*`)

Entries marked `*` are **already present in `/tmp/pn_fast603_manifest.tsv`**.

| RVA | Signature / Role | Used By |
|---|---|---|
| `0x4696b0*` | `RtlSubAuthorityCountSid(sid: *const SID) -> *mut u8` | `0001` |
| `0xa2e800*` | `RtlGetOwnerSecurityDescriptor(sd, out_owner, out_defaulted) -> i32` | `0001` |
| `0xa945d0*` | `RtlGetGroupSecurityDescriptor(sd, out_group, out_defaulted) -> i32` | `0001` |
| `0x459550*` | `RtlGetDaclSecurityDescriptor(sd, out_present, out_dacl, out_defaulted) -> i32` | `0001` |
| `0xa3e080*` | `RtlGetSaclSecurityDescriptor(sd, out_present, out_sacl, out_defaulted) -> i32` | `0001` |
| `0x45d5f0*` | `RtlLengthSid(sid: *const SID) -> u32` | `0001` |
| `0x6c3910*` | `memcmp(a, b, len) -> i32` | `0001` |
| `0x6c3640*` | `memmove(dst, src, len)` | `0001`, `0014`, `0015` |
| `0x450e20*` | `RtlValidateUnicodeString(flags: u32, s: *const UNICODE_STRING) -> i32` | `0014` |
| `0xb800f0*` | `ExAllocatePool2(flags: u64, bytes: usize, tag: u32) -> *mut u8` (`0x100`, `'Strg' = 0x67727453`) | `0014` |
| `0xb80850` | `ExFreePool(ptr: *mut u8)` *(batch63)* | `0014` (abnormal unwind only) |
| `0x2c0d70` | `PsGetCurrentSiloGlobals() -> *const SiloGlobals` *(batch63; `+0x508` = `silo->SharedData`)* | `0003`, `0004` |
| `0x43af00` | `PsIsCurrentThreadInServerSilo() -> u8` | `0003`, `0004` |
| `0x4f39cc` | `SeIsSdLengthCheckRequired() -> u8` *(reads global `u32` at `0xfc4160`; if bit 4 set returns `val & 1`, else calls `0x60758c(val, 3)`)* | `0007` |
| `0x78cb90` | `RtlpValidCompoundAce(ace: *const ACE) -> u8` *(AceType 4)* | `0012` |
| `0x9a18c0` | `RtlpValidObjectAce(ace: *const ACE) -> u8` *(AceType 5,6,7,8,11,12,15,16)* | `0012` |
| `0x9a16d8` | `RtlpValidResourceAttributeAce(ace: *const ACE) -> u8` *(AceType 18; calls `0x9a1748` → `0x45772c`)* | `0012` |
| `0x78ca24` | `RtlpValidTrustConstraintAce(ace: *const ACE) -> u8` *(AceType 21)* | `0012` |
| `0x9969a0` | `RtlpUnicodePrefixNameCount(s: *const UNICODE_STRING) -> u16` *(batch64)* | `0013` |
| `0x9969e0` | `RtlpCompareUnicodePrefix(prefix, name, ci_index) -> u32` *(batch64)* | `0013` |
| `0x396f80*` | `RtlSubtreePredecessor(node: *mut RTL_SPLAY_LINKS) -> *mut RTL_SPLAY_LINKS` | `0x396d10` |
| `0x396fa8` | `RtlpSwapSplayLinks(a, b)` *(internal helper for `RtlDelete`)* | `0x396d10` |

### Key Global RVAs
- `0x13f00`: `FsRtlLegalAnsiCharacterArray` (128-byte ASCII attribute table; see §4.1).
- `0xfd8000`: `NlsMbOemCodePageTag: u8` (`0` = SBCS, non-zero = DBCS).
- `0xfd8090`: `NlsOemLeadByteInfo: *const u16` (256-entry table indexed by byte value; non-zero = DBCS lead byte).
- `0xfc5008`: Writable `KUSER_SHARED_DATA` mapping pointer (`*mut KUSER_SHARED_DATA`) used by `RtlSetSystemGlobalData`.
- `0xfc4160`: `u32` feature/flighting cache read by `0x4f39cc`.
- `0x11b40`: 256-byte CTZ lookup table (used by deferred `RtlSidHashLookup`; verified `t[i] == ctz(i)` for `1..=255`, `t[0] == 9`).

---

## 3. Group 1 — Security Descriptor, ACL, ACE & SID Validation / Replacement

### 3.1 `NT-BATCH65-0001` — `0x78d130` (`RtlReplaceSidInSd`)
- **Prototype (`official`, 4 args):**
  `RtlReplaceSidInSd(sd: *mut SECURITY_DESCRIPTOR, old_sid: *const SID, new_sid: *const SID, num_changes: *mut u32) -> i32`
- **All 8 callees are already in `pn_fast603_manifest.tsv`.**
- **Helper rule — SID match & in-place overwrite (`QUIRK-SD-0001`, domain-prefix match):**
  - Let `sub_count = *RtlSubAuthorityCountSid(old_sid)` (`old_sid[1]`), `sub_bytes = (sub_count as u32) * 4`.
  - Candidate `cand` matches `old_sid` iff:
    1. `cand.Revision == old_sid.Revision`, AND
    2. `cand.SubAuthorityCount == old_sid.SubAuthorityCount` **OR** `cand.SubAuthorityCount == old_sid.SubAuthorityCount + 1`, AND
    3. `cand.IdentifierAuthority[0..6] == old_sid.IdentifierAuthority[0..6]` (compared as 4-byte `+0x02` then 2-byte `+0x06`), AND
    4. `memcmp(&cand.SubAuthority[0], &old_sid.SubAuthority[0], sub_bytes) == 0`.
  - On match: `memmove(&cand.SubAuthority[0], &new_sid.SubAuthority[0], sub_bytes)` (overwrites **only** `sub_bytes`, preserving any trailing RID when `cand.SubAuthorityCount == old_sid.SubAuthorityCount + 1`!) and increment `*num_changes`.
  - *(Note: assumes `new_sid` has at least `sub_count` sub-authorities; never checks or modifies `cand.SubAuthorityCount` or `cand.IdentifierAuthority`.)*
- **Exact behavior & order:**
  1. Immediately zero `*num_changes = 0`.
  2. Query Owner via `RtlGetOwnerSecurityDescriptor(sd, &sid, &defaulted)` (`0xa2e800`). If status `< 0`, return status. If `sid != NULL`, run match & overwrite.
  3. Query Group via `RtlGetGroupSecurityDescriptor(sd, &sid, &defaulted)` (`0xa945d0`). If status `< 0`, return status. If `sid != NULL`, run match & overwrite.
  4. Query DACL via `RtlGetDaclSecurityDescriptor(sd, &present, &acl, &defaulted)` (`0x459550`). If status `< 0`, return status. If `present != 0 && acl != NULL`, walk `acl.AceCount` ACEs starting at `acl + 8`:
     - If `ace.AceType <= 3`: `cand = ace + 8`.
     - Else if `ace.AceType == 4` (`ACCESS_ALLOWED_COMPOUND_ACE`): `cand = ace + 12 + RtlLengthSid(ace + 12)` *(replaces the **second** SID, after the server SID at `+0x0C`)*.
     - Else: skip this ACE.
     - Run match & overwrite on `cand`; advance `ace += ace.AceSize`.
  5. Query SACL via `RtlGetSaclSecurityDescriptor(sd, &present, &acl, &defaulted)` (`0xa3e080`). If status `< 0`, return status. If `present != 0 && acl != NULL`, run the exact same ACE loop as step 4.
  6. Return `STATUS_SUCCESS` (`0`).

### 3.2 `NT-BATCH65-0007` — `0x8833b0` (`SeValidSecurityDescriptor`)
- **Prototype (`official`, 2 args):**
  `SeValidSecurityDescriptor(len: u32, sd: *const SD_REL) -> u8` (`BOOLEAN`: `1` = valid, `0` = invalid)
- **Validates a self-relative `SECURITY_DESCRIPTOR_RELATIVE` (`len` bytes).**
- **Exact validation order (returns `0` on first failure):**
  1. `len < 0x14` (20) → `0`.
  2. `sd.Revision != 1` → `0`.
  3. `(sd.Control as i16) >= 0` (i.e., `SE_SELF_RELATIVE = 0x8000` is **not** set) → `0`.
  4. **Owner (`sd.Owner`, REQUIRED non-zero):**
     - `owner_off == 0`, OR `(owner_off & 3) != 0`, OR `owner_off > len`, OR `len - owner_off < 12` → `0`.
     - `owner.Revision != 1`, OR `owner.SubAuthorityCount > 15`, OR `len - owner_off < 8 + 4 * owner.SubAuthorityCount` → `0`.
  5. **Group (`sd.Group`, optional):**
     - If `group_off != 0`: same alignment, bounds, `min 12 B`, `Revision == 1`, `SubAuthCount <= 15`, and `8 + 4 * n` checks.
  6. **DACL (`sd.Dacl`, optional):**
     - If `dacl_off != 0`: must be 4-byte aligned, `dacl_off <= len`, `len - dacl_off >= 8`, `len - dacl_off >= dacl.AclSize`, and `RtlValidAcl(dacl) != 0` (`0x8d1280`).
  7. **SACL (`sd.Sacl`, optional):**
     - If `sacl_off != 0`: same alignment, bounds, `>= 8`, `>= sacl.AclSize`, and `RtlValidAcl(sacl) != 0` checks.
  8. **Total packed size check (gated by `0x4f39cc()`):**
     - If `0x4f39cc() != 0`: compute `total = 0x14 + align4(owner_len) + align4(group_len) + align4(dacl_len) + align4(sacl_len)` (checking `u32` wraparound after each addition — wrap → `0`). If `total > len` → `0`.
     - *(Note: only checks `total <= len`, does **not** verify non-overlap between component ranges!)*
  9. Return `1`.

### 3.3 `NT-BATCH65-0012` — `0x8d1280` (`RtlValidAcl`)
- **Prototype (`official`, 1 arg):**
  `RtlValidAcl(acl: *const ACL) -> u8` (`BOOLEAN`)
- **Exact validation order:**
  1. `acl.AclRevision` must be in `2..=4`.
  2. `acl + 2` must be 2-byte aligned (equivalently `acl` is 2-byte aligned).
  3. `acl.AclSize >= 8`.
  4. Walk `i = 0..acl.AceCount` starting at `ace = acl + 8`, `acl_end = acl + acl.AclSize`:
     - `ace + 4 > acl_end` → `0`.
     - `ace + 2` must be 2-byte aligned.
     - `ace + ace.AceSize > acl_end` → `0`.
     - Dispatch by `t = ace.AceType`:
       - **Standard SID ACE** (`t <= 20` and bit `t` set in `0x1A660F`, i.e. `t ∈ {0, 1, 2, 3, 9, 10, 13, 14, 17, 19, 20}`):
         - `ace.AceSize` must be 4-byte aligned, `>= 16`.
         - `ace[8]` (`Sid.Revision`) must be `1`.
         - `ace[9]` (`Sid.SubAuthorityCount`) must be `<= 15`.
         - `ace.AceSize >= 16 + 4 * SubAuthorityCount`.
       - **Compound ACE (`t == 4`):** requires `acl.AclRevision >= 3` and helper `0x78cb90(ace) != 0`:
         - 4-byte aligned `AceSize >= 24`, `CompoundAceType` (`u16` at `+0x08`) `== 1`, valid Server SID at `+0x0C` (`Rev == 1`, `n1 <= 15`, `AceSize >= 24 + (8 + 4 * n1)`), and valid Client SID immediately following at `+0x0C + (8 + 4 * n1)` (`Rev == 1`, `n2 <= 15`, `AceSize >= 20 + 4 * n1 + 4 * n2`).
       - **Object ACE** (`t <= 16` and bit `t` set in `0x199E0`, i.e. `t ∈ {5, 6, 7, 8, 11, 12, 15, 16}`): requires `acl.AclRevision >= 4` and helper `0x9a18c0(ace) != 0`:
         - 4-byte aligned `AceSize >= 12`.
         - `flags = u32 at +0x08`; `guid_bytes = (if flags & 1 != 0 { 16 } else { 0 }) + (if flags & 2 != 0 { 16 } else { 0 })`.
         - `AceSize >= 24 + guid_bytes`.
         - SID starts at `12 + guid_bytes`; check `Rev == 1`, `n <= 15`, `AceSize >= guid_bytes + 20 + 4 * n`.
       - **System Resource Attribute ACE (`t == 18`):** helper `0x9a16d8(ace) != 0`:
         - 4-byte aligned `AceSize >= 16`; SID at `+0x08` (`Rev == 1`, `n <= 15`, `sid_len = 8 + 4 * n`); requires `AceSize >= sid_len + 28`.
         - Remainder at `attr = ace + 8 + sid_len` (`rem = AceSize - 8 - sid_len`) passed to `0x9a1748` validating `CLAIM_SECURITY_ATTRIBUTE_RELATIVE_V1`: `rem >= 20`, `Reserved == 0` (`u16@+6`), `(Flags & 0xFFC0) == 0`, `ValueCount != 0`, `NameOffset < rem` with `rem - NameOffset >= 4` and a UTF-16 NUL terminator inside `attr[NameOffset..rem]` (Wait: exact asm `0x9a17a9..0x9a17b3` returns `0` if NUL not found or `rem - NameOffset < 2`), `rem - 16 >= 4 * ValueCount`, and each offset entry validated by `ValueType` (`1`=INT64, `2`=UINT64: `>= 8 B`; `3`=STRING: `>= 2 B` + `0x45772c`; `5`=FQBN: `>= 4 B` length-prefixed; `6`=BOOLEAN: `>= 8 B` value `<= 1`; `16`=OCTET_STRING: `>= 4 B` length-prefixed; any other type → `0`).
       - **Trust Constraint / Process Trust Attribute ACE (`t == 21`):** helper `0x78ca24(ace) != 0`:
         - 4-byte aligned `AceSize >= 16`; SID at `+0x08` (`Rev == 1`, `n <= 15`); `rem = AceSize - 8 - (8 + 4 * n) >= 6`; first `u32` of payload equals `0x78747261` (`"artx"`).
       - **Any other ACE type:** requires `ace.AceSize >= 4` (cold chunk `0xb1361e..0xb1362c`).
     - Advance `ace += ace.AceSize`.
  5. Return `1`.

### 3.4 `NT-BATCH65-0015` — `0x8d2300` (`RtlAddAccessAllowedAce`)
- **Prototype (`official`, 4 args):**
  `RtlAddAccessAllowedAce(acl: *mut ACL, ace_rev: u32, access_mask: u32, sid: *const SID) -> i32`
- **Exact validation order & behavior:**
  1. Inline `RtlValidSid(sid)` check: `sid > 0x7FFF_FFFF_0000`, `(sid.Revision & 0x0F) == 1`, `sid.SubAuthorityCount <= 15` → else `STATUS_INVALID_SID` (`0xC0000078`).
  2. If `ace_rev > 4` → `STATUS_REVISION_MISMATCH` (`0xC0000059`).
  3. `orig_rev = acl.AclRevision`. If `orig_rev > 4` → `STATUS_REVISION_MISMATCH` (`0xC0000059`).
  4. `new_rev = max(orig_rev, ace_rev as u8)`.
  5. Call `RtlValidAcl(acl)` (`0x8d1280`). If `0` → `STATUS_INVALID_ACL` (`0xC0000077`).
  6. Walk `i = 0..acl.AceCount` starting at `cursor = acl + 8`, `acl_end = acl + acl.AclSize`:
     - If `cursor >= acl_end` → `STATUS_INVALID_ACL` (`0xC0000077`).
     - `cursor += cursor.AceSize`.
  7. After loop: if `cursor > acl_end`, treat `cursor = NULL`.
  8. `ace_size = ((sid.SubAuthorityCount as u16) + 4) * 4` (`= 8 + (8 + 4 * n)`).
  9. If `cursor == NULL` OR `cursor + ace_size > acl_end` → `STATUS_ALLOTTED_SPACE_EXCEEDED` (`0xC0000099`).
  10. Write ACE header: `AceType = 0` (`ACCESS_ALLOWED_ACE_TYPE`), `AceFlags = 0`, `AceSize = ace_size`, `Mask = access_mask`.
  11. `memmove(cursor + 8, sid, 8 + 4 * sid.SubAuthorityCount)` (`0x6c3640`).
  12. `acl.AceCount += 1`; `acl.AclRevision = new_rev`.
  13. Return `STATUS_SUCCESS` (`0`).

---

## 4. Group 2 — FAT DBCS, Reparse Point & Path Validators

### 4.1 `NT-BATCH65-0002` — `0x9e5700` (`FsRtlIsFatDbcsLegal`) *(+ helpers `0x715c50`, `0x9e5960`)*
- **Prototype (`official`, 4 args):**
  `FsRtlIsFatDbcsLegal(dbcs_name: *mut ANSI_STRING, wild_cards_permissible: u8, path_name_permissible: u8, leading_backslash_permissible: u8) -> u8` (`BOOLEAN`)
  *(Note: parameter 3 is `PathNamePermissible` — actually controls whether **multiple backslash-separated path components** are dissected; parameter 2 is `WildCardsPermissible`; wait, check exact order in asm: `dl` = `wild_cards_permissible`, `r8b` = `path_name_permissible`, `r9b` = `leading_backslash_permissible`.)*
- **Exact `FsRtlLegalAnsiCharacterArray` (`0x13f00`, 128 B, `target-binary-fact`):**
  - Bit `0x01` (`FSRTL_FAT_LEGAL`): **clear** for control chars `0x00..=0x1F` and ASCII `'"*+,/:;<=>?[\]|'` (`0x22, 0x2A, 0x2B, 0x2C, 0x2F, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x5B, 0x5C, 0x5D, 0x7C`).
  - Bit `0x08` (`FSRTL_WILD_CHARACTER`): **set** for `'"*<>?'` (`0x22, 0x2A, 0x3C, 0x3E, 0x3F`).
  - Specifically: `table['.'] = 0x07`, `table['"'] = 0x18`, `table[' '] = 0x17`, `table['\\'] = 0x00`.
- **Co-specced helper `0x715c50` (`FsRtlDissectDbcs(name, first_part, remaining_part)`):**
  - Zeroes both output `ANSI_STRING` structs. If `name.Length == 0`, returns.
  - Skips one leading `'\\'` if present (`start = 1`, else `0`). Scans for next `'\\'`, stepping +2 when `byte >= 0x80 && NlsMbOemCodePageTag != 0 && NlsOemLeadByteInfo[byte] != 0`, else +1.
  - Sets `first_part` to `name[start..pos]` (`MaximumLength = Length`). If `pos < name.Length`, sets `remaining_part` to `name[pos+1..name.Length]` (`MaximumLength = Length`).
- **Co-specced helper `0x9e5960` (`FsRtlDoesDbcsContainWildCards(name) -> u8`):**
  - Scans `i = 0..name.Length`. If `b >= 0x80 && NlsMbOemCodePageTag != 0 && NlsOemLeadByteInfo[b] != 0`, skips the 2-byte DBCS char (`i += 2`). Else if `b < 0x80 && (table[b] & 0x08) != 0`, returns `1`. If end reached, returns `0`.
- **Exact behavior of `FsRtlIsFatDbcsLegal`:**
  1. If `name.Length == 0` → `0`.
  2. If `wild_cards_permissible != 0`:
     - If `name` is `"."`, `".."`, `"\""`, or `"\"\""` → `1`.
  3. If `name[0] == '\\'`:
     - If `leading_backslash_permissible == 0` → `0`.
     - If `name.Length <= 1` → `1`.
     - **`QUIRK-FAT-0001` (in-place mutation!):** Increments `name.Buffer += 1`, decrements `name.Length -= 1`, and decrements `name.MaximumLength -= 1` directly in the caller's struct.
  4. If `path_name_permissible != 0` (cold loop `0xb2c311..0xb2c37a`):
     - Loop while `rem.Length != 0`:
       - If `rem[0] == '\\'` → `0` (rejects empty component / `"\\\\"`).
       - Call `FsRtlDissectDbcs(&rem, &first, &rem)`.
       - Recurse `FsRtlIsFatDbcsLegal(&first, wild_cards_permissible, 0, 0)`. If `0` → return `0`.
     - Return `1`.
  5. **Wildcard fast path:** If `wild_cards_permissible != 0 && FsRtlDoesDbcsContainWildCards(name) != 0`:
     - Every byte (skipping 2-byte DBCS pairs when `NlsMbOemCodePageTag != 0`) must either be `>= 0x80` or have `(table[b] & 0x09) != 0`. (Length > 12 is **allowed** in this path!)
  6. **Strict 8.3 component validation:**
     - If `name.Length > 12` → `0`.
     - Scan `i = 0..name.Length` tracking `seen_dot = false` and `last_byte`:
       - If DBCS lead byte (`b >= 0x80 && NlsMbOemCodePageTag != 0 && NlsOemLeadByteInfo[b] != 0`):
         - If `!seen_dot && i >= 7` → `0` (2-byte char won't fit in 8-byte stem).
         - If `i == name.Length - 1` → `0` (dangling lead byte).
         - Advance `i += 2` (skipping trail byte check) and continue.
       - Else if `b < 0x80`: mask = `0x09` if `wild_cards_permissible != 0` else `0x01`. If `(table[b] & mask) == 0` → `0`.
       - If `b == '.' || b == '"'`:
         - If `i == 0 || seen_dot || (name.Length - i - 1) > 3 || name[i - 1] == ' '` → `0`.
         - Set `seen_dot = true`.
       - If `i >= 8 && !seen_dot` → `0`.
     - After loop: if `last_byte` is `' '`, `'.'`, or `'"'` → `0`.
     - Return `1`.

### 4.2 `NT-BATCH65-0006` — `0x448b00` (`FsRtlValidateReparsePointBuffer`)
- **Prototype (`official`, 2 args; 0 calls, 0 globals):**
  `FsRtlValidateReparsePointBuffer(buffer_length: u32, reparse_buffer: *const u8) -> i32`
- **Exact validation order:**
  1. `buffer_length < 8 || buffer_length > 0x4000` (`MAXIMUM_REPARSE_DATA_BUFFER_SIZE`) → `STATUS_IO_REPARSE_DATA_INVALID` (`0xC0000278`).
  2. Read `tag = u32@[+0x00]`, `data_len = u16@[+0x04]`.
  3. **Tag checks** (any failure → `STATUS_IO_REPARSE_TAG_INVALID` `0xC0000276`):
     - `(tag & 0x0FFF0000) != 0` (reserved bits).
     - `tag <= 2` (`IO_REPARSE_TAG_RESERVED_ZERO`, `ONE`, `TWO`).
     - `(tag & 0xC0000000) == 0x40000000` (bit 30 set, bit 31 clear).
     - `tag == 0xA0000019` (explicitly reserved tag).
     - `(tag & 0x30000000) == 0x30000000` (both bits 28 and 29 set).
  4. **Header-size match:** `is_ms = (tag & 0x80000000) != 0`.
     - If `data_len + 8 == buffer_length`: if `!is_ms` → `0xC0000278`.
     - Else if `data_len + 24 == buffer_length`:
       - If `is_ms`: if `tag` is `0xA0000003` or `0xA000000C` → `0xC0000278`; else return `STATUS_SUCCESS` (`0`).
       - Else (non-Microsoft GUID tag): verify 16-byte GUID at `[+0x08..+0x18]` is **not all zero** (cold chunk `0x6ef612..0x6ef687`); if all zero → `0xC0000278`; else return `STATUS_SUCCESS` (`0`).
     - Else → `0xC0000278`.
  5. **Microsoft Mount Point (`tag == 0xA0000003`):**
     - `data_len < 8` → `0xC0000278`.
     - Read `sub_off@[+8], sub_len@[+10], prt_off@[+12], prt_len@[+14]` (`u16` each).
     - Overflow checks (fail → `STATUS_INTEGER_OVERFLOW` `0xC0000095`):
       - `u16` sum `s = sub_len.wrapping_add(prt_len) < sub_len`
       - `u32` sum `need = (s as u32).wrapping_add(12) < 12`
       - `u16` sum `exp_prt_off = sub_len.wrapping_add(2) < sub_len`
     - Require `sub_off == 0`, `prt_off == exp_prt_off`, and `data_len == need`; else `0xC0000278`. Return `0`.
  6. **Microsoft Symbolic Link (`tag == 0xA000000C`):**
     - `data_len < 12` → `0xC0000278`.
     - Read `sub_off@[+8], sub_len@[+10], prt_off@[+12], prt_len@[+14]` (`u16` each).
     - Overflow checks (fail → `0xC0000095`): `u16` `s1 = sub_off + sub_len`, `s2 = prt_off + prt_len`, `u32` `end1 = s1 + 20`, `end2 = s2 + 20`.
     - Require `buffer_length >= end2`, `buffer_length >= end1`, `sub_len != 0`, `prt_len != 0`, and all four values (`sub_len`, `prt_len`, `sub_off`, `prt_off`) **even** (`& 1 == 0`); else `0xC0000278`. Return `0`.
  7. Any other valid Microsoft tag → `STATUS_SUCCESS` (`0`).

### 4.3 `NT-BATCH65-0008` — `0x9e73b0` (`FsRtlRemoveDotsFromPath`)
- **Prototype (`official`, 3 args; 0 calls, 0 globals):**
  `FsRtlRemoveDotsFromPath(path: *mut u16, path_length: u16, new_length: *mut u16) -> i32`
  *(In-place UTF-16 normalization; `path_length` and `*new_length` are in **bytes**; `n = path_length >> 1` code units.)*
- **Exact behavior:**
  1. **Leading escape checks** (fail → `STATUS_IO_REPARSE_DATA_INVALID` `0xC0000278`, `*new_length` untouched):
     - `n == 3 && path[0..3] == "\\.."`.
     - `n == 2 && path[0..2] == ".."`.
     - `n > 2 && path[0..3] == "..\\"`.
  2. Scan with read index `i = 0`, write index `w = 0`:
     - If `i > 0 && i < n - 1 && path[i] == '\\' && path[i + 1] == '\\'`: collapse duplicate backslash (`i += 1`, continue). *(Leading `"\\\\"` at `i == 0` is **preserved**!)*
     - Else if `path[i] == '.'`:
       - **Trailing `'.'` (`i == n - 1`):** if `i > 0 && path[i - 1] == '\\'`: if `w > 1` decrement `w -= 1`; `i += 1`; continue.
       - **`".\\"` (`i < n - 1 && path[i + 1] == '\\'`):** if `i > 0 && path[i - 1] == '\\'`: `i += 2`; continue.
       - **`".."` (`i < n - 1 && path[i + 1] == '.'`):** if `i > 0 && path[i - 1] == '\\' && (i == n - 2 || path[i + 2] == '\\')`:
         - `w -= 2`; while `w > 0 && path[w] != '\\'` decrement `w -= 1`.
         - If `w < 0 || path[w] != '\\'` → return `0xC0000278`.
         - If `w == 0 && i == n - 2` → set `w = 1` (keep root `'\\'`).
         - `i += 2`; continue.
       - Otherwise copy `'.'` literally: `path[w] = '.'; w += 1; i += 1`.
     - Else copy literally: `path[w] = path[i]; w += 1; i += 1`.
  3. Write `*new_length = (w as u16) * 2`.
  4. Zero remaining UTF-16 tail `path[w..n]` (`rep stosw` with `0`).
  5. Return `STATUS_SUCCESS` (`0`).

### 4.4 `NT-BATCH65-0010` — `0x45d720` (`RtlCompareAltitudes`)
- **Prototype (`official`, 2 args; 0 calls, 0 globals):**
  `RtlCompareAltitudes(altitude1: *const UNICODE_STRING, altitude2: *const UNICODE_STRING) -> i32` (`-1`, `0`, or `+1`)
- **Exact behavior (raw UTF-16 comparison, no digit validation):**
  1. `len1 = altitude1.Length >> 1`, `len2 = altitude2.Length >> 1`.
  2. Find first `'.'` (`0x002E`) in each string → `int_end1`, `int_end2` (or `len1`, `len2` if absent).
  3. Advance start pointers past leading `'0'` (`0x0030`) within each integer part.
  4. Compare remaining integer lengths: shorter → `-1`, longer → `+1`.
  5. If equal length, compare integer UTF-16 code units left-to-right: first mismatch returns `-1` if `c1 < c2`, else `+1`.
  6. Compute fractional spans starting at `int_end + 1` (length `0` if `int_end >= len`). Strip trailing `'0'` (`0x0030`) from each fractional part (stopping before the `'.'`).
  7. Compare stripped fractional UTF-16 code units left-to-right: first mismatch returns `-1` if `c1 < c2`, else `+1`.
  8. If one stripped fractional part is shorter: `-1` if `frac_len1 < frac_len2`, `+1` if `frac_len1 > frac_len2`, else `0`.

---

## 5. Group 3 — System Global Data (`KUSER_SHARED_DATA` / Silo Shared Data)

### 5.1 `NT-BATCH65-0003` — `0x45f620` (`RtlGetSystemGlobalData`) & `NT-BATCH65-0004` — `0x43a710` (`RtlSetSystemGlobalData`)
- **Prototypes (`official`, 3 args each):**
  - `RtlGetSystemGlobalData(data_id: u32, buffer: *mut u8, size: u32) -> i32`
  - `RtlSetSystemGlobalData(data_id: u32, buffer: *const u8, size: u32) -> i32`
- **Base pointers:**
  - Read base: `KUSER_SHARED_DATA` (`0xFFFFF780_0000_0000`).
  - Write base: `*(nt_base + 0xfc5008)` (writable kernel alias mapping).
  - Silo base (checked **only** where marked below): if `PsIsCurrentThreadInServerSilo()` (`0x43af00`) returns non-zero, `silo_data = *(PsGetCurrentSiloGlobals() + 0x508)`.
- **Error codes:**
  - Unknown `data_id` → `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  - `size != expected_size` → `STATUS_INFO_LENGTH_MISMATCH` (`0xC0000206`).
- **Complete ID Matrix (verified against both switch tables):**

| `data_id` | Size | Get Offset (`0x45f620`) | Set Offset (`0x43a710`) | Notes / Quirks |
|---:|---:|---|---|---|
| `1` | 8 B | `KUSD + 0x250` | `WRITE + 0x250` | Direct `u64` copy |
| `2` | 8 B | `KUSD + 0x008` (`KSYSTEM_TIME`) | *`0xC000000D` (Get-only)* | Wait-free seqlock loop: read `High1@+4`, `Low@+0`, `High2@+8`; retry until `High1 == High2` |
| `3` | 8 B | `silo + 0x250` else `KUSD + 0x020` | *`0xC000000D` (Get-only)* | Silo-aware; wait-free seqlock loop (`+0/+4/+8`) |
| `4` | 2 B | `KUSD + 0x02C` | `WRITE + 0x02C` | `u16` |
| `5` | 2 B | `KUSD + 0x02E` | `WRITE + 0x02E` | `u16` |
| `6` | 4 B | `silo + 0x248` else `KUSD + 0x240` | `silo + 0x248` else `WRITE + 0x240` | Silo-aware `u32` |
| `7` | 4 B | `KUSD + 0x26C` | *`0xC000000D` (Get-only)* | `u32` (`NtMajorVersion`) |
| `8` | 4 B | `KUSD + 0x270` | *`0xC000000D` (Get-only)* | `u32` (`NtMinorVersion`) |
| `9` | 8 B | `KUSD + 0x2C8` | *`0xC000000D` (Get-only)* | `u64` |
| `10` | 1 B | `KUSD + 0x2D4` | `WRITE + 0x2D4` | `u8` (`KdDebuggerEnabled`) |
| `11` | 2 B | `KUSD + 0x2D6` | *`0xC000000D` (Get-only)* | `u16` |
| `12` | 1 B | `KUSD + 0x2EC` | *`0xC000000D` (Get-only)* | `u8` |
| `13` | 4 B | `KUSD + 0x2E4` | `WRITE + 0x2E4` | `u32` |
| `14` | 4 B | `KUSD + 0x2F0` | **Atomic bit op on `WRITE + 0x2F0`** | If `val & (1<<30) != 0`: `lock bts [base+0x2F0], val & !(1<<30)` (takes priority if both bits 30 and 31 set). Else if `val & (1<<31) != 0`: `lock btr [base+0x2F0], val & !(1<<31)`. Else return **`0xC0000206`**! |
| `15` | 2 B | *`0xC000000D` (Set-only!)* | `WRITE + 0x030` | **Asymmetric quirk (`QUIRK-SGD-0001`):** writable-only ID |
| `16` | 1 B | `KUSD + 0x3C6` | `WRITE + 0x3C6` | `u8` |
| `17` | 2 B | `KUSD + 0x3C6` | `WRITE + 0x3C6` | `u16` (overlapping same base offset as ID `16`) |
| `18` | 8 B | `KUSD + 0x3B8` | `WRITE + 0x3B8` | `u64` |

---

## 6. Group 4 — Atomic Bitmap Run, Splay & Unicode Prefix Trees, Duplicate String

### 6.1 `NT-BATCH65-0005` — `0x367a20` (`RtlInterlockedSetClearRun`)
- **Prototype (`official`, 3 args; 0 calls, 0 globals):**
  `RtlInterlockedSetClearRun(bitmap: *mut RTL_BITMAP, starting_index: u32, number_to_set: u32) -> u8` (`BOOLEAN`)
- **`RTL_BITMAP` (`official`, 16 B):** `+0x00 SizeOfBitMap: u32` (not bounds-checked here), `+0x08 Buffer: *mut u32`.
- **Exact behavior:**
  1. Let `bit_off = starting_index & 31`, `word_idx = starting_index >> 5`, `rem = number_to_set`.
  2. **Single-word path (`bit_off + number_to_set <= 32`):**
     - `mask = if number_to_set == 32 { 0xFFFF_FFFF } else { ((1u32 << number_to_set) - 1) << bit_off }` *(note: `number_to_set == 0` yields `mask = 0` and returns `1`!)*.
     - CAS loop: load `old = Buffer[word_idx]`. If `(old & mask) != 0` return `0`. Else `cmpxchg(Buffer[word_idx], old, old | mask)`; on success return `1`.
  3. **Multi-word path (`bit_off + number_to_set > 32`):**
     - If `bit_off != 0`: `first_bits = 32 - bit_off`; `mask = ((1u32 << first_bits) - 1) << bit_off`; CAS loop setting those bits (if any already set, return `0` immediately with nothing modified); `rem -= first_bits`; `word_idx += 1`.
     - While `rem >= 32`: `cmpxchg(Buffer[word_idx], 0, 0xFFFF_FFFF)`. If it fails, **rollback** all `number_to_set - rem` previously set bits starting at `starting_index` and return `0`. Advance `word_idx += 1`, `rem -= 32`.
     - If `rem > 0`: `mask = (1u32 << rem) - 1`; CAS loop setting those bits; if any already set, **rollback** all `number_to_set - rem` previously set bits and return `0`.
     - Return `1`.
  4. **Rollback detail (`0x6e06e6..0x6e07b4`):** Clears leading partial word with `lock and`, full intermediate words with plain non-atomic store `0`, and trailing partial word with `lock and` *(preserves exact semantics on contention; callers own exclusivity over bits they already acquired)*.

### 6.2 `NT-BATCH65-0009` — `0x398640` (`RtlSplay`)
- **Prototype (`official`, 1 arg; 0 calls, 0 globals):**
  `RtlSplay(links: *mut RTL_SPLAY_LINKS) -> *mut RTL_SPLAY_LINKS`
- **`RTL_SPLAY_LINKS` (`official`, 24 B):** `+0x00 Parent: *mut Link` (root satisfies `Parent == self`), `+0x08 LeftChild: *mut Link`, `+0x10 RightChild: *mut Link`.
- **Exact behavior:** Standard bottom-up Sleator–Tarjan splay loop while `links.Parent != links`:
  - **Zig** (`parent.Parent == parent`): single rotation (left or right) promoting `links` to root (`links.Parent = links`).
  - **Zig-zig** (LL or RR): rotate `parent` up through `grandparent`, then `links` up through `parent`.
  - **Zig-zag** (LR or RL): rotate `links` up through `parent`, then `links` up through `grandparent`.
  - Updates `great_grandparent` child link (or sets `links.Parent = links` if `grandparent` was root) and every non-NULL reparented subtree's `Parent` pointer. Returns `links`.

### 6.3 `NT-BATCH65-0011` — `0xa49a30` (`RtlRemoveUnicodePrefix`) *(+ helper `0x396d10` `RtlDelete`)*
- **Prototype (`official`, 2 args):**
  `RtlRemoveUnicodePrefix(table: *mut UNICODE_PREFIX_TABLE, entry: *mut UNICODE_PREFIX_TABLE_ENTRY)` (returns void)
- **Layout:** Same `UNICODE_PREFIX_TABLE` / `UNICODE_PREFIX_TABLE_ENTRY` as `NT-BATCH64-0012` (`NodeTypeCode` values: `0x0801` = splay root, `0x0802` = splay non-root, `0x0803` = secondary `CaseMatch` node).
- **Exact behavior:**
  1. Clear cache: `table.LastNextEntry = NULL`.
  2. **Case `0x0803` (secondary `CaseMatch` node):** unlink `entry` from circular singly-linked `CaseMatch` list (find predecessor `prev` where `prev.CaseMatch == entry`, set `prev.CaseMatch = entry.CaseMatch`) and return.
  3. **Case `0x0801` / `0x0802` with non-trivial `CaseMatch` list (`entry.CaseMatch != entry`):**
     - Promote `repl = entry.CaseMatch` into `entry`'s exact position: unlink `entry` from `CaseMatch` ring, copy `NodeTypeCode`, `NextPrefixTree`, and `Links` (`Parent`, `Left`, `Right`) from `entry` to `repl`.
     - If `entry` was its own splay root (`entry.Links.Parent == &entry.Links`), set `repl.Links.Parent = &repl.Links` and walk the `NextPrefixTree` chain from `entry.NextPrefixTree` to find `prev` whose `NextPrefixTree == entry`, updating `prev.NextPrefixTree = repl`.
     - Otherwise update `entry.Links.Parent`'s matching child pointer (`Left` or `Right`) to `&repl.Links`.
     - Update non-NULL `repl.Links.Left.Parent` and `repl.Links.Right.Parent` to `&repl.Links`. Return.
  4. **Case `0x0801` / `0x0802` solo (`entry.CaseMatch == entry`):**
     - Walk up `Links.Parent` to find current splay tree root entry `root = root_link - 0x18`.
     - Call `new_root_link = RtlDelete(&entry.Links)` (`0x396d10`).
     - If `new_root_link == NULL` (tree is now empty): find `prev` in `NextPrefixTree` chain pointing to `root` and set `prev.NextPrefixTree = root.NextPrefixTree`.
     - Else if `new_root_link != &root.Links`: let `new_root = new_root_link - 0x18`; find `prev` pointing to `root`, set `new_root.NodeTypeCode = 0x0801`, `prev.NextPrefixTree = new_root`, `new_root.NextPrefixTree = root.NextPrefixTree`, `root.NextPrefixTree = NULL`, `root.NodeTypeCode = 0x0802`.
  5. **Any other `NodeTypeCode`:** no-op, return.

### 6.4 `NT-BATCH65-0013` — `0x996550` (`RtlInsertUnicodePrefix`)
- **Prototype (`official`, 3 args):**
  `RtlInsertUnicodePrefix(table: *mut UNICODE_PREFIX_TABLE, prefix: *const UNICODE_STRING, entry: *mut UNICODE_PREFIX_TABLE_ENTRY) -> u8` (`BOOLEAN`: `1` = inserted, `0` = exact case-sensitive duplicate)
- **Exact behavior:**
  1. `name_count = 0x9969a0(prefix)`. Store `entry.NameLength = name_count`, `entry.Prefix = prefix`, `entry.Links = { Parent: &entry.Links, Left: NULL, Right: NULL }`.
  2. Walk `prev = table`, `tree = table.NextPrefixTree` while `tree.NameLength > name_count`.
  3. **If `tree.NameLength < name_count` (no splay tree for this component count yet):**
     - Insert `entry` as a new singleton root between `prev` and `tree`: `prev.NextPrefixTree = entry`, `entry.NextPrefixTree = tree`, `entry.NodeTypeCode = 0x0801`, `entry.CaseMatch = entry`; return `1`.
  4. **If `tree.NameLength == name_count`:** descend splay tree starting at `cur = tree`, calling `cmp = 0x9969e0(cur.Prefix, prefix, 0)`:
     - **`cmp == 2` (case-insensitive equal):** walk circular `CaseMatch` ring starting at `cand = cur` calling `0x9969e0(cand.Prefix, prefix, u32::MAX)` (full case-sensitive compare). If any returns `2` → return **`0`** (duplicate!). Otherwise splice `entry` right after `cur` (`entry.CaseMatch = cur.CaseMatch`, `cur.CaseMatch = entry`, `entry.NodeTypeCode = 0x0803`, `entry.NextPrefixTree = NULL`) and go to step 5.
     - **`cmp == 3` (`cur > prefix`):** if `cur.Links.Left != NULL` descend left; else attach `entry` as `cur.Links.Left`, set `entry.Links.Parent = &cur.Links`, `entry.NodeTypeCode = 0x0802`, `entry.CaseMatch = entry`, `entry.NextPrefixTree = NULL`, go to step 5.
     - **Else (`cmp == 0` or `1`):** if `cur.Links.Right != NULL` descend right; else attach `entry` as `cur.Links.Right`, set `entry.Links.Parent = &cur.Links`, `entry.NodeTypeCode = 0x0802`, `entry.CaseMatch = entry`, `entry.NextPrefixTree = NULL`, go to step 5.
  5. **Splay inserted/matched node (`entry`):** save `next = tree.NextPrefixTree`, clear `tree.NextPrefixTree = NULL`, set `tree.NodeTypeCode = 0x0802`, call `new_root = RtlSplay(&entry.Links) - 0x18` (`0x398640`), set `new_root.NodeTypeCode = 0x0801`, `prev.NextPrefixTree = new_root`, `new_root.NextPrefixTree = next`. Return `1`.

### 6.5 `NT-BATCH65-0014` — `0x918db0` (`RtlDuplicateUnicodeString`)
- **Prototype (`official`, 3 args):**
  `RtlDuplicateUnicodeString(flags: u32, src: *const UNICODE_STRING, dst: *mut UNICODE_STRING) -> i32`
- **Flag bits:** `0x01` = `RTL_DUPLICATE_UNICODE_STRING_NULL_TERMINATE`, `0x02` = `RTL_DUPLICATE_UNICODE_STRING_ALLOCATE_NULL_STRING` (requires `0x01`!).
- **Exact validation order:**
  1. `(flags & !0x03) != 0` → `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. `dst == NULL` → `0xC000000D`.
  3. `(flags & 0x02) != 0 && (flags & 0x01) == 0` → `0xC000000D`.
  4. Call `RtlValidateUnicodeString(0, src)` (`0x450e20`). If `< 0`, return status.
  5. `src_len = if src != NULL { src.Length } else { 0 }`.
  6. If `(flags & 0x01) != 0`:
     - If `src_len == 0xFFFE` → `STATUS_NAME_TOO_LONG` (`0xC0000106`).
     - `alloc_len = src_len + 2`.
  7. Else `alloc_len = src_len`.
  8. **Empty result fast path:** if `(flags & 0x02) == 0 && src_len == 0`: write `dst = { Length: 0, MaximumLength: 0, Buffer: NULL }` and return `STATUS_SUCCESS` (`0`).
  9. *(If `alloc_len == 0`, skip allocation, write `dst = { Length: 0, MaximumLength: 0, Buffer: NULL }`, return `0`.)*
  10. Allocate `buf = ExAllocatePool2(0x100, alloc_len, 'Strg')` (`0xb800f0`). If NULL → `STATUS_NO_MEMORY` (`0xC0000017`).
  11. If `src_len != 0`: `memmove(buf, src.Buffer, src_len)` (`0x6c3640`).
  12. If `(flags & 0x01) != 0`: write NUL `u16` at `buf[src_len / 2] = 0`.
  13. Write `dst = { Length: src_len, MaximumLength: alloc_len, Buffer: buf }` and return `STATUS_SUCCESS` (`0`).
  - *(Note: native `UNW_FLAG_UHANDLER` `0xb06650` only frees `buf` via `0xb80850` if a copy fault unwinds before `dst` is populated.)*

---

## 7. Verified Test Vectors (Executed in Python)

| Function | Inputs | Expected Output / State | Return / Status |
|---|---|---|---|
| `RtlCompareAltitudes` | `"370000"`, `"370000"` | — | `0` |
| `RtlCompareAltitudes` | `"0370000"`, `"370000"` | — | `0` |
| `RtlCompareAltitudes` | `"370000.100"`, `"370000.1"` | — | `0` |
| `RtlCompareAltitudes` | `"370000.00"`, `"370000"` | — | `0` |
| `RtlCompareAltitudes` | `"370000."`, `"370000"` | — | `0` |
| `RtlCompareAltitudes` | `"99"`, `"100"` | — | `-1` |
| `RtlCompareAltitudes` | `"100.1"`, `"100.09"` | — | `+1` |
| `RtlCompareAltitudes` | `"100.1"`, `"100.12"` | — | `-1` |
| `RtlCompareAltitudes` | `"000"`, `""` | — | `0` |
| `FsRtlRemoveDotsFromPath` | `"\\a\\b\\..\\c"` | `"\\a\\c"`, `*new_len = 8` | `0x00000000` |
| `FsRtlRemoveDotsFromPath` | `"\\a\\.\\b"` | `"\\a\\b"`, `*new_len = 8` | `0x00000000` |
| `FsRtlRemoveDotsFromPath` | `"\\a\\\\b\\\\c"` | `"\\a\\b\\c"`, `*new_len = 12` | `0x00000000` |
| `FsRtlRemoveDotsFromPath` | `"\\a\\.."` | `"\\"`, `*new_len = 2` | `0x00000000` |
| `FsRtlRemoveDotsFromPath` | `"\\."` | `"\\"`, `*new_len = 2` | `0x00000000` |
| `FsRtlRemoveDotsFromPath` | `"\\.."`, `".."`, `"..\\a"`, `"\\a\\..\\..\\b"` | *(escape)* | `0xC0000278` |
| `FsRtlRemoveDotsFromPath` | `"\\\\a\\b"` *(leading `\\` preserved)* | `"\\\\a\\b"`, `*new_len = 8` | `0x00000000` |
| `FsRtlRemoveDotsFromPath` | `"foo\\bar\\.\\baz\\.."` | `"foo\\bar"`, `*new_len = 14` | `0x00000000` |
| `FsRtlValidateReparsePointBuffer` | 7-byte buffer | — | `0xC0000278` |
| `FsRtlValidateReparsePointBuffer` | `tag=2`, `tag=0xA0000019`, `tag=0xB0000003` | — | `0xC0000276` |
| `FsRtlValidateReparsePointBuffer` | 36-B mount point (`tag=0xA0000003, dlen=28, sub_off=0, sub_len=12, prt_off=14, prt_len=4`) | — | `0x00000000` |
| `FsRtlValidateReparsePointBuffer` | same w/ `sub_off=2` | — | `0xC0000278` |
| `FsRtlValidateReparsePointBuffer` | mount point `sub_len=0xFFFE, prt_len=4` | — | `0xC0000095` |
| `FsRtlValidateReparsePointBuffer` | 32-B symlink (`tag=0xA000000C, dlen=24, sub_off=0, sub_len=10, prt_off=10, prt_len=2`) | — | `0x00000000` |
| `FsRtlValidateReparsePointBuffer` | symlink w/ `sub_off=1` or `prt_len=0` | — | `0xC0000278` |
| `FsRtlValidateReparsePointBuffer` | GUID tag `0x00000010`, non-zero GUID | — | `0x00000000` |
| `FsRtlValidateReparsePointBuffer` | GUID tag `0x00000010`, all-zero GUID | — | `0xC0000278` |
| `FsRtlValidateReparsePointBuffer` | WOF tag `0x80000017`, `dlen=0` (8 B or 24 B) | — | `0x00000000` |
| `FsRtlIsFatDbcsLegal` (SBCS) | `""`, `false,false,false` | — | `0` |
| `FsRtlIsFatDbcsLegal` (SBCS) | `"12345678.123"`, `false,false,false` | — | `1` |
| `FsRtlIsFatDbcsLegal` (SBCS) | `"123456789.1"`, `"FOO.1234"`, `"FOO .TXT"`, `"FOO.TXT "`, `".FOO"`, `"A:B"` | — | `0` |
| `FsRtlIsFatDbcsLegal` (SBCS) | `"FOO*.TXT"`, `"FOO\"TXT"` (`wild=true` / `wild=false`) | — | `1` / `0` |
| `FsRtlIsFatDbcsLegal` (SBCS) | `"."`, `".."` (`wild=true` / `wild=false`) | — | `1` / `0` |
| `FsRtlIsFatDbcsLegal` (SBCS) | `"\\DIR\\FILE.EXT"`, `false,true,true` *(mutates `Buffer+1, Len-1`)* | — | `1` |
| `FsRtlIsFatDbcsLegal` (SBCS) | `"\\DIR\\\\FILE.EXT"`, `false,true,true` | — | `0` |
| `RtlInterlockedSetClearRun` | `[0, 0, 0]`, `start=28, count=40` | `[0xf0000000, 0xffffffff, 0xf]` | `1` |
| `RtlInterlockedSetClearRun` | `[0, 0, 0x8]`, `start=28, count=40` *(rollback)* | `[0x0, 0x0, 0x8]` | `0` |
| `RtlInterlockedSetClearRun` | `[0x1, 0, 0]`, `start=4, count=28` | `[0xfffffff1, 0, 0]` | `1` |
| `RtlInterlockedSetClearRun` | `[0x10, 0, 0]`, `start=0, count=32` | `[0x10, 0, 0]` | `0` |
| `RtlInterlockedSetClearRun` | `[0xFFFFFFFF]`, `start=0, count=0` | `[0xFFFFFFFF]` | `1` |
| `RtlSplay` | left chain `4->3->2->1`, splay `1` | root=`1`, right chain `1->2->3->4`, in-order `[1,2,3,4]` | `1` |
| `RtlAddAccessAllowedAce` | rev-2 32-B ACL, `ace_rev=2`, `mask=0x001200A9`, `S-1-1-0` | `020020000100000000001400a900120001010000000000010000000000000000` | `0x00000000` |
| `RtlReplaceSidInSd` | `old=0103000000000005150000000100000002000000` (`S-1-5-21-1-2`), `new=0103000000000005150000000900000008000000` (`S-1-5-21-9-8`), `target=0104000000000005150000000100000002000000f4010000` (`S-1-5-21-1-2-500`) | `0104000000000005150000000900000008000000f4010000` (RID `500` preserved!), `*num_changes += 1` | `0x00000000` |
