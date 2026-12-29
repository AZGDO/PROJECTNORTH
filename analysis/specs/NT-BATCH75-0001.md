# NT-BATCH75-0001 — Clean-Room Behavioral Specifications (CRT Secure Path Split/Make, WHEA Error Source Query, Secure Boot Policy Query & Rule Match, Extended Context Copy, Telemetry Accumulator, AVL Chunk Bitmap Merge, Constant-Time 4-Way Table Select, Deflate `gen_bitlen`, RB-Tree Byte-Refcount Scan, ASCII Comparison Evaluator [`.text` & `PAGE`], Object-ACE Append, DST Cutover Resolver, PE `.pdata` Range Search, Timezone Bias Adjust, Binary-Search Table Lookup)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH75-0001` (items `NT-BATCH75-0001`..`NT-BATCH75-0020`, plus 3 co-specced pure leaf helpers `H1` `0x7a0854` [`213 B`], `H2` `0x7a0538` [`118 B`], `H3` `0x834a20` [`30 B`]) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `pn_fast771_manifest.tsv` (780 entries) + full-text audit of all prior `analysis/specs/NT-BATCH*.md` and `*.md`/`*.toml` (only a non-spec parenthetical note in `NT-SYMCRYPT-CLUSTER-0002.md:241` mentions `0x53ac08` and `0x53e2a0` as zero-callee non-crypto functions) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK/CRT-documented prototypes, `POOL_FLAG_*`, `errno_t`, and `NTSTATUS` contracts; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch75`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 20 main targets and all 3 co-specced helpers (`0x7a0854`, `0x7a0538`, `0x834a20`) have **0 base `.reloc` overlaps** (out of 12,851 reloc entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, size `0x148`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `size = 0xfe60`, 416 non-zero-type `sym=3` sites / 414 unique RVAs).
> - **All 20 main targets + 3 helpers** have **zero SEH / exception / termination handlers** (`flags = [0]`), **zero cold out-of-line chunks**, and **zero export aliases** (1 export each for the 6 exported targets; 0 exports for the 14 internal targets and 3 helpers).
> - **All 20 main targets + 3 helpers are `safe=1` (`reason = ok`, `preserve_rax = 0`).**
> - **Zero targets acquire any spinlock, mutex, or pushlock; zero targets emit `lock`-prefixed instructions, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` absolute reads (including negative `movabs` encodings such as `-0x87ffffffc28`), control-register reads/writes, indirect calls, `int 0x29`, or cache-flush intrinsics (`clwb`/`clflushopt`/`clflush`).**
> - **Notable exclusions during scanning:** skipped `0x3e8fc0` (reads `KUSER_SHARED_DATA` at `0xFFFFF780000003D8` via signed `movabs`), `0x64b2d0` (emits `int 0x29` `__fastfail(3)` on corrupt list link), and `0x500da0`/`0x500ec0` (`sqrt`/`sqrtf`, call CRT matherr helpers outside `pn_fast771`).
> - **Why 0 `safe=0` rescues in this batch:** After excluding `pn_fast771_manifest.tsv` and prior specs, the remaining exported zero-SEH `safe=0` functions `>= 200 B` are all genuinely `special_abi`/`raw_priv`/`stack_args>8`/`xmm_abi_livein` (calling CRT matherr or reading `KUSER_SHARED_DATA`, e.g. `ExTimedWaitForUnblockPushLock`).
> - **8 `GT4` (`argc > 4`) functions** in this batch: `0x505550` (`_wsplitpath_s`, 9), `0x505030` (`_splitpath_s`, 9), `0x5053c0` (`_wmakepath_s`, 6), `0x504ca0` (`_makepath_s`, 6), `0x7a0460` (`SeQuerySecureBootPolicyValue`, 6), `0x78c534` (`sub_14078c534`, 8), `0x5edce0` (`sub_1405edce0`, 5), and `0x6a2cc4` (`sub_1406a2cc4`, 6).

---

## 1. Summary Matrix

### 1.1 Main 20-Function Roster (**9,230 B `.pdata` / 9,210 B manifest native** — 20 `safe=1`, **0 `safe=0` rescues**, 0 SEH, 0 locks, 0 `gs:`, **8 `GT4`**)

| Spec ID | RVA | Name (`E` = export) | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast771`) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH75-0001` | `0x505550` | `_wsplitpath_s` (`E`) | `.text` / 1 ch | **687 B** | 686 B | **9 (`GT4`)** | `1` (`ok`) | `{0}` | `0x506120*` (`wcsncpy_s`), `0x4a10c0*` (no-op `ret 0`) |
| `NT-BATCH75-0002` | `0x505030` | `_splitpath_s` (`E`) | `.text` / 1 ch | **654 B** | 653 B | **9 (`GT4`)** | `1` (`ok`) | `{0}` | `0x505c10*` (`strncpy_s`), `0x4a10c0*` (no-op `ret 0`) |
| `NT-BATCH75-0003` | `0x5053c0` | `_wmakepath_s` (`E`) | `.text` / 1 ch | **381 B** | 380 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | `0x4a10c0*` (no-op `ret 0`) |
| `NT-BATCH75-0004` | `0x504ca0` | `_makepath_s` (`E`) | `.text` / 1 ch | **334 B** | 333 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | `0x4a10c0*` (no-op `ret 0`) |
| `NT-BATCH75-0005` | `0x7d5210` | `WheaGetErrorSourceInfo` (`E`) | `PAGE` / 1 ch | **267 B** | 266 B | 4 | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`); globals `0xeeefcc`, `0xeeefd8` |
| `NT-BATCH75-0006` | `0x7a0460` | `SeQuerySecureBootPolicyValue` (`E`) | `PAGE` / 1 ch | **209 B** | 208 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | `0x7a0854` (`H1`), `0x6c3640*` (`memmove`); globals `0xe67d88`, `0xe67dc8` |
| `NT-BATCH75-0007` | `0x5e72b8` | `sub_1405e72b8` | `.text` / 1 ch | **786 B** | 785 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH75-0008` | `0x200444` | `sub_140200444` | `.text` / 1 ch | **683 B** | 682 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH75-0009` | `0x68e970` | `sub_14068e970` | `.text` / 1 ch | **636 B** | 635 B | 3 | `1` (`ok`) | `{0}` | `0x2ad370*` (`RtlAvlRemoveNode`), `0x27c390*` (`RtlAvlInsertNodeEx`), `0x5e4e30*` (`RtlMergeBitMapsEx`) |
| `NT-BATCH75-0010` | `0x53ac08` | `sub_14053ac08` | `.text` / 1 ch | **600 B** | 599 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH75-0011` | `0x600148` | `sub_140600148` | `.text` / 1 ch | **539 B** | 538 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH75-0012` | `0x64a8f4` | `sub_14064a8f4` | `.text` / 1 ch | **518 B** | 517 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH75-0013` | `0x712ee0` | `sub_140712ee0` | `PAGE` / 1 ch | **468 B** | 467 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH75-0014` | `0x53e2a0` | `sub_14053e2a0` | `.text` / 1 ch | **468 B** | 467 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** *(opcode-identical to `0x712ee0`)* |
| `NT-BATCH75-0015` | `0x78c534` | `sub_14078c534` | `PAGE` / 1 ch | **417 B** | 416 B | **8 (`GT4`)** | `1` (`ok`) | `{0}` | `0x966260*` (`RtlValidSid`), `0x8d1280*` (`RtlValidAcl`), `0x9ba780*` (`RtlFirstFreeAce`), `0x84f2c0*` (`RtlCopySid`) |
| `NT-BATCH75-0016` | `0x789d50` | `sub_140789d50` | `PAGE` / 1 ch | **407 B** | 406 B | 3 | `1` (`ok`) | `{0}` | `0x433c50*` (`RtlTimeToTimeFields`), `0x434210*` (`RtlTimeFieldsToTime`) |
| `NT-BATCH75-0017` | `0x7a0afc` | `sub_1407a0afc` | `PAGE` / 1 ch | **336 B** | 335 B | 3 | `1` (`ok`) | `{0}` | `0x6c3910*` (`memcmp`); global `0xe67dc8` |
| `NT-BATCH75-0018` | `0x5edce0` | `sub_1405edce0` | `.text` / 1 ch | **318 B** | 317 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | `0x3c1b10*` (`RtlImageDirectoryEntryToData`) |
| `NT-BATCH75-0019` | `0x8369c0` | `sub_1408369c0` | `PAGE` / 1 ch | **267 B** | 266 B | 3 | `1` (`ok`) | `{0}` | `0x434210*` (`RtlTimeFieldsToTime`) |
| `NT-BATCH75-0020` | `0x6a2cc4` | `sub_1406a2cc4` | `.text` / 1 ch | **255 B** | 254 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | `0x500010*` (`bsearch_s`), `0x834a20` (`H3`); global `0xfd8098` |

### 1.2 Co-Specced Pure Leaf Helpers (**361 B `.pdata` / 357 B manifest native**)

| Helper ID | RVA | Manifest Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Callees (`*` = in `pn_fast771`) / Used By |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH75-H1` | `0x7a0854` | `sub_1407a0854` | `PAGE` / 1 ch | **213 B** | 212 B | 2 | `1` (`ok`) | `{0}` | `0x7a0538` (`H2`); globals `0xe67d88`, `0xe67dc0`, `0xe67dc8`; used by `0006` |
| `NT-BATCH75-H2` | `0x7a0538` | `sub_1407a0538` | `PAGE` / 1 ch | **118 B** | 116 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)**; used by `H1` |
| `NT-BATCH75-H3` | `0x834a20` | `sub_140834a20` | `PAGE` / 1 ch | **30 B** | 29 B | 3 | `1` (`ok`) | `{0}` | `0x6c3910*` (`memcmp`); used by `0020` |

*Combined batch75 footprint (20 main functions + 3 co-specced helpers): **9,591 B `.pdata` / 9,567 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch (8 total)
1. `NT-BATCH75-0001` — `0x505550` `_wsplitpath_s` (`argc = 9`: `rcx, rdx, r8, r9` + 5 stack args at `[rsp+0x28..0x48]`)
2. `NT-BATCH75-0002` — `0x505030` `_splitpath_s` (`argc = 9`: `rcx, rdx, r8, r9` + 5 stack args at `[rsp+0x28..0x48]`)
3. `NT-BATCH75-0003` — `0x5053c0` `_wmakepath_s` (`argc = 6`: `rcx, rdx, r8, r9` + 2 stack args at `[rsp+0x28..0x30]`)
4. `NT-BATCH75-0004` — `0x504ca0` `_makepath_s` (`argc = 6`: `rcx, rdx, r8, r9` + 2 stack args at `[rsp+0x28..0x30]`)
5. `NT-BATCH75-0006` — `0x7a0460` `SeQuerySecureBootPolicyValue` (`argc = 6`: `rcx, rdx, r8d, r9` + 2 stack args at `[rsp+0x28..0x30]`)
6. `NT-BATCH75-0015` — `0x78c534` `sub_14078c534` (`argc = 8`: `rcx, edx, r8d, r9d` + 4 stack args at `[rsp+0x28..0x40]`)
7. `NT-BATCH75-0018` — `0x5edce0` `sub_1405edce0` (`argc = 5`: `rcx, rdx, r8, r9d` + 1 stack arg at `[rsp+0x28]`)
8. `NT-BATCH75-0020` — `0x6a2cc4` `sub_1406a2cc4` (`argc = 6`: `ecx, rdx, r8d, r9` + 2 stack args at `[rsp+0x28..0x30]`)

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Internal Callees (17 already in `pn_fast771` + 3 co-specced helpers)

| RVA | In `pn_fast771` | Contract / Notes | Used By |
|---|---|---|---|
| `0x4a10c0` | **Yes** (`ExCleanupRundownProtectionCacheAware` label) | **4-byte no-op (`ret 0`)** — COMDAT-folded CRT `_invalid_parameter_noinfo` stub inside `ntoskrnl.exe`. Safe to invoke or omit. | `0001`, `0002`, `0003`, `0004` |
| `0x505c10` | **Yes** (`strncpy_s`) | `strncpy_s(dst, dst_count, src, count) -> errno_t`. Copies up to `count` ASCII bytes and NUL-terminates. | `0002` |
| `0x506120` | **Yes** (`wcsncpy_s`) | `wcsncpy_s(dst, dst_count, src, count) -> errno_t`. Copies up to `count` UTF-16 code units and NUL-terminates. | `0001` |
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags: u64, size: usize, tag: u32) -> *mut u8`. Used with `0x100` (`POOL_FLAG_PAGED`). | `0005` |
| `0x6c3640` | **Yes** (`RtlCopyMemory` / `memmove`) | `memmove(dst, src, count) -> *mut u8`. | `0006` |
| `0x6c3910` | **Yes** (`memcmp`) | `memcmp(a, b, count) -> i32`. Unsigned byte-wise lexicographical compare. | `0017`, `H3` |
| `0x500010` | **Yes** (`bsearch_s`) | `bsearch_s(key, base, num, width, cmp, ctx) -> *mut u8`. | `0020` |
| `0x2ad370` | **Yes** (`RtlAvlRemoveNode`) | `RtlAvlRemoveNode(tree, node)`. Removes node from intrusive AVL tree. | `0009` |
| `0x27c390` | **Yes** (`RtlAvlInsertNodeEx`) | `RtlAvlInsertNodeEx(tree, parent, right: u8, node)`. Inserts node into intrusive AVL tree. | `0009` |
| `0x5e4e30` | **Yes** (`RtlMergeBitMapsEx`) | `RtlMergeBitMapsEx(dst_bitmap, src_bitmap)`. Bitwise ORs `src_bitmap` into `dst_bitmap`. | `0009` |
| `0x966260` | **Yes** (`RtlValidSid`) | `RtlValidSid(sid) -> u8`. | `0015` |
| `0x8d1280` | **Yes** (`RtlValidAcl`) | `RtlValidAcl(acl) -> u8`. | `0015` |
| `0x9ba780` | **Yes** (`RtlFirstFreeAce`) | `RtlFirstFreeAce(acl, out_ace) -> u8`. | `0015` |
| `0x84f2c0` | **Yes** (`RtlCopySid`) | `RtlCopySid(dst_len, dst, src) -> NTSTATUS`. | `0015` |
| `0x433c50` | **Yes** (`RtlTimeToTimeFields`) | `RtlTimeToTimeFields(time, fields)`. | `0016` |
| `0x434210` | **Yes** (`RtlTimeFieldsToTime`) | `RtlTimeFieldsToTime(fields, out_time) -> u8`. | `0016`, `0019` |
| `0x3c1b10` | **Yes** (`RtlImageDirectoryEntryToData`) | `RtlImageDirectoryEntryToData(base, mapped_as_image, dir_entry, out_size) -> *const u8`. | `0018` |
| `0x7a0854` | **Co-specced (`H1`)** | Secure Boot policy descriptor table lookup. | `0006` |
| `0x7a0538` | **Co-specced (`H2`)** | ASCII case-insensitive `UNICODE_STRING` equality comparator. | `H1` |
| `0x834a20` | **Co-specced (`H3`)** | `bsearch_s` comparator thunk: forwards `(ctx=len, a, b)` to `memcmp(a, b, len)`. | `0020` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Type / Meaning | Used By |
|---|---|---|---|
| `0xe67d88` | `.data` | `*const SECUREBOOT_POLICY_HEADER` — Non-NULL when Secure Boot policy is loaded; `u16` entry count at `+0x26`. | `0006`, `H1` |
| `0xe67dc0` | `.data` | `*const SECUREBOOT_POLICY_ENTRY` — Array of 16-byte policy descriptors. | `H1` |
| `0xe67dc8` | `.data` | `*const u8` — Base pointer to Secure Boot policy string/value blob. | `0006`, `0017`, `H1` |
| `0xeeefcc` | `.data` | `u32` — `WheapErrorSourceCount` (upper bound on list traversal). | `0005` |
| `0xeeefd8` | `.data` | `LIST_ENTRY` — `WheapErrorSourceTable` doubly-linked list head. | `0005` |
| `0xfd8098` | `.data` | `*const TABLE_DIRECTORY` — Non-NULL directory containing `(u32 byte_len, *const u8 array)` pairs at `+0x50/+0x58`, `+0x60/+0x68`, `+0x70/+0x78`, `+0x80/+0x88`, `+0x90/+0x98`. | `0020` |

### 2.3 Verified Status & Error Constants (`official`)

| Constant | Hex | Decimal / Signed | Used By |
|---|---|---|---|
| `0` (`STATUS_SUCCESS` / CRT success) | `0x00000000` | `0` | `0001`..`0006`, `0015`, `0017` |
| `EINVAL` (CRT) | `0x00000016` | `22` | `0001`..`0004` |
| `ERANGE` (CRT) | `0x00000022` | `34` | `0001`..`0004` |
| `STATUS_SECUREBOOT_NOT_ENABLED` | `0x80430006` | `-2143092730` | `0006` |
| `STATUS_NOT_IMPLEMENTED` | `0xC0000002` | `-1073741822` | `0006` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `-1073741811` | `0015` |
| `STATUS_NO_MEMORY` | `0xC0000017` | `-1073741801` | `0005` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | `-1073741789` | `0006` |
| `STATUS_OBJECT_NAME_NOT_FOUND` | `0xC0000034` | `-1073741772` | `0006` |
| `STATUS_REVISION_MISMATCH` | `0xC0000059` | `-1073741735` | `0015` |
| `STATUS_INVALID_ACL` | `0xC0000077` | `-1073741705` | `0015` |
| `STATUS_INVALID_SID` | `0xC0000078` | `-1073741704` | `0015` |
| `STATUS_ALLOTTED_SPACE_EXCEEDED` | `0xC0000099` | `-1073741671` | `0015` |
| `STATUS_SECUREBOOT_POLICY_VIOLATION` | `0xC0430002` | `-1069350910` | `0017` |
| `STATUS_SECUREBOOT_INVALID_POLICY` | `0xC0430003` | `-1069350909` | `0017` |

---

## 3. Exported CRT Path, WHEA & Secure Boot Specifications

### 3.1 `NT-BATCH75-0001` (`0x505550`, `_wsplitpath_s`) & `NT-BATCH75-0002` (`0x505030`, `_splitpath_s`)

- **Evidence class:** `decompiler-derived` (`official` CRT secure-path contract).
- **Prototypes (`argc = 9`, `GT4`):**
  - `_splitpath_s(path: *const u8, drive: *mut u8, drive_count: usize, dir: *mut u8, dir_count: usize, fname: *mut u8, fname_count: usize, ext: *mut u8, ext_count: usize) -> i32`
  - `_wsplitpath_s`: identical algorithm with 2-byte UTF-16 code units (`u16`).
- **Validation order (sets `invalid = 1`):**
  1. `path == NULL` -> invalid.
  2. `(drive == NULL) != (drive_count == 0)` -> invalid.
  3. `(dir == NULL) != (dir_count == 0)` -> invalid.
  4. `(fname == NULL) != (fname_count == 0)` -> invalid.
  5. `(ext == NULL) != (ext_count == 0)` -> invalid.
  - On invalid: clears first element of every `(ptr != NULL && count > 0)` output buffer to `0`, calls no-op `0x4a10c0`, returns `EINVAL` (`0x16`).
- **Behavior:**
  1. **Drive prefix:** Starts `p = path`. Advances `p` by at most 1 element if `*p != 0`. If `*p == ':'`:
     - If `drive != NULL`: if `drive_count < 3` -> `ERANGE` path; else calls `strncpy_s`/`wcsncpy_s(drive, drive_count, path, 2)`.
     - Advances `path = p + 1`.
     - Otherwise, if `drive != NULL`, writes `drive[0] = 0`.
  2. **Directory/extension scan:** Single pass over remaining `path` until NUL, recording `last_slash_after = q + 1` on `'/'` (`0x2F`) or `'\\'` (`0x5C`), and `dot = q` on `'.'` (`0x2E`).
  3. **Directory:** If `last_slash_after != NULL`: `len = last_slash_after - path`. If `dir != NULL`: if `dir_count <= len` -> `ERANGE`; else copies `len` elements via `strncpy_s`/`wcsncpy_s`. Advances `path = last_slash_after`. Else if `dir != NULL`, writes `dir[0] = 0`.
  4. **Filename & extension:** If `dot != NULL && dot >= path`:
     - `fname_len = dot - path`; if `fname != NULL`: if `fname_count <= fname_len` -> `ERANGE`; else copies `fname_len`.
     - `ext_len = end - dot`; if `ext != NULL`: if `ext_count <= ext_len` -> `ERANGE`; else copies `ext_len`.
     Else:
     - `fname_len = end - path`; if `fname != NULL`: if `fname_count <= fname_len` -> `ERANGE`; else copies `fname_len`.
     - If `ext != NULL`, writes `ext[0] = 0`.
  5. **On `ERANGE`:** Clears first element of every `(ptr != NULL && count > 0)` output buffer to `0` and returns `ERANGE` (`0x22`).
- **Quirk (`QUIRK-CRT-0075-01`):** A dot appearing in a directory segment with no dot in the filename is ignored (`dot < path_after_dir`). On `ERANGE` (`0x22`), neither function invokes the no-op invalid-parameter stub `0x4a10c0` (only `EINVAL` invokes it). A lone leading colon `":a.b"` is NOT treated as a drive prefix because the 1-element lookahead advances past `':'` to `'a'`.
- **Deterministic test vectors (Python-verified; applies identically to narrow and wide):**
  | Case | Input `path` | Buffer `(d, dir, f, e)` counts | Return | Outputs `(drive, dir, fname, ext)` |
  |---|---|---|---|---|
  | T1 | `NULL` | `(4, 8, 8, 8)` | `0x16` | `("", "", "", "")` |
  | T2 | `"C:\\a"` | `(0, 0, 0, 0)` with `drive != NULL` | `0x16` | unchanged |
  | T3 | `"C:\\dir\\sub\\file.ext"` | `(3, 16, 16, 8)` | `0x00` | `("C:", "\\dir\\sub\\", "file", ".ext")` |
  | T4 | `"d:/a.b/c"` | `(3, 8, 8, 8)` | `0x00` | `("d:", "/a.b/", "c", "")` |
  | T5 | `"foo.bar.baz"` | `(0, 0, 12, 8)` | `0x00` | `(None, None, "foo.bar", ".baz")` |
  | T6 | `"C:\\x.y"` | `(2, 8, 8, 8)` | `0x22` | `("", "", "", "")` |
  | T7 | `"a.txt"` | `(0, 0, 8, 4)` | `0x22` | `(None, None, "", "")` |
  | T8 | `""` | `(3, 3, 3, 3)` | `0x00` | `("", "", "", "")` |
  | T9 | `":a.b"` | `(3, 3, 3, 3)` | `0x00` | `("", "", ":a", ".b")` |

### 3.2 `NT-BATCH75-0003` (`0x5053c0`, `_wmakepath_s`) & `NT-BATCH75-0004` (`0x504ca0`, `_makepath_s`)

- **Evidence class:** `decompiler-derived` (`official` CRT contract).
- **Prototypes (`argc = 6`, `GT4`):**
  - `_makepath_s(path: *mut u8, size: usize, drive: *const u8, dir: *const u8, fname: *const u8, ext: *const u8) -> i32`
  - `_wmakepath_s`: identical algorithm with 2-byte UTF-16 code units.
- **Validation & behavior:**
  1. If `path == NULL || size == 0`: calls no-op `0x4a10c0`, returns `EINVAL` (`0x16`) without writing `path`.
  2. Maintains element count `n = 0`:
     - `drive`: if `drive != NULL && drive[0] != 0`, sets `n = 2`; if `size <= n` -> overflow; writes `drive[0]`, `':'`.
     - `dir`: if `dir != NULL && dir[0] != 0`, copies elements checking `++n < size` before each; if last copied element is neither `'/'` nor `'\\'`, appends `'\\'` checking `++n < size`.
     - `fname`: if `fname != NULL && fname[0] != 0`, copies elements checking `++n < size`.
     - `ext`: if `ext != NULL`: if `ext[0] != 0 && ext[0] != '.'`, writes `'.'` checking `++n < size`; then copies elements while non-NUL checking `++n < size`.
  3. Checks `n + 1 <= size`; writes trailing NUL, returns `0`.
  4. On overflow: writes `path[0] = 0`, calls no-op `0x4a10c0`, returns `ERANGE` (`0x22`).
- **Quirk (`QUIRK-CRT-0075-03`):** Multi-character `drive` strings only emit `drive[0]` followed by `':'` (ignoring `drive[1..]`).
- **Deterministic test vectors (Python-verified):**
  | Case | `size` | `(drive, dir, fname, ext)` | Return | Output |
  |---|---:|---|---|---|
  | T1 | `0` | `("C", "dir", "f", "txt")` | `0x16` | untouched |
  | T2 | `32` | `("C", "foo\\bar", "baz", "txt")` | `0x00` | `"C:foo\\bar\\baz.txt"` |
  | T3 | `32` | `("D:", "a/b/", "c", ".bin")` | `0x00` | `"D:a/b/c.bin"` |
  | T4 | `32` | `("EFG", NULL, "file", NULL)` | `0x00` | `"E:file"` |
  | T5 | `2` | `("C", NULL, NULL, NULL)` | `0x22` | `""` |
  | T6 | `3` | `("C", NULL, NULL, NULL)` | `0x00` | `"C:"` |
  | T7 | `16` | `(NULL, "d", "f", "")` | `0x00` | `"d\\f"` |
  | T8 | `16` | `(NULL, NULL, "f", ".")` | `0x00` | `"f."` |
  | T9 | `8` | `("C", "a", "bc", "d")` | `0x22` | `""` |
  | T10 | `9` | `("C", "a", "bc", "d")` | `0x00` | `"C:a\\bc.d"` |

### 3.3 `NT-BATCH75-0005` — `0x7d5210` (`WheaGetErrorSourceInfo`)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for globals `0xeeefcc`, `0xeeefd8`).
- **Prototype (`argc = 4`):** `NTSTATUS WheaGetErrorSourceInfo(u32 ErrorSourceType, u32 *OutCount, WHEA_ERROR_SOURCE_INFO **OutArray, u32 PoolTag)`.
- **Globals & list entry offsets:**
  - `0xeeefcc`: `u32 WheapErrorSourceCount`; `0xeeefd8`: `LIST_ENTRY WheapErrorSourceTable`.
  - Node fields: `+0x00` `LIST_ENTRY.Flink`, `+0x18` `u32 ErrorSourceId`, `+0x28` `u32 Type`, `+0x7C` `u32 State`.
  - Output record (8 bytes): `+0x00` `u32 ErrorSourceId`, `+0x04` `u32 State`.
- **Behavior:**
  1. Immediately writes `*OutCount = 0`.
  2. Pass 1: if `count != 0 && head.Flink != &head`, walks nodes up to `count` iterations while `node != &head`, counting nodes with `node.Type == ErrorSourceType` into `matched`.
  3. If `matched > 0`: allocates `8 * matched` bytes via `ExAllocatePool2(0x100 /* POOL_FLAG_PAGED */, 8 * matched, PoolTag)`.
     - If `NULL`: sets `status = STATUS_NO_MEMORY` (`0xC0000017`) and skips Pass 2.
     - Else Pass 2: walks list while `node != &head && iter < count && out_idx < matched`, writing `{ Id, State }` for each matching node.
  4. Always writes `*OutCount = matched` and `*OutArray = arr` (`NULL` if `matched == 0` or alloc failed); returns `status` (`0` or `0xC0000017`).
- **Quirk (`QUIRK-WHEA-0075-05`):** When allocation fails (`STATUS_NO_MEMORY`), `*OutCount` is still overwritten with `matched` (non-zero) while `*OutArray` is set to `NULL`. When `matched == 0`, returns `STATUS_SUCCESS` (`0`) with `*OutArray = NULL` without calling `ExAllocatePool2`.

### 3.4 `NT-BATCH75-0006` — `0x7a0460` (`SeQuerySecureBootPolicyValue`) + Helpers `H1` (`0x7a0854`) & `H2` (`0x7a0538`)

- **Evidence class:** `decompiler-derived` (`official` `NTSTATUS` constants; `target-binary-fact` for globals `0xe67d88`, `0xe67dc0`, `0xe67dc8`).
- **Prototype (`argc = 6`, `GT4`):** `NTSTATUS SeQuerySecureBootPolicyValue(PCUNICODE_STRING Publisher, PCUNICODE_STRING ValueName, u32 ExpectedType, void *Buffer, u32 BufferSize, u32 *ReturnLength)`.
- **Helper `NT-BATCH75-H2` (`0x7a0538`, 118 B, pure leaf):**
  - `u8 EqualUnicodeStringAsciiCI(PCUNICODE_STRING a, PCUNICODE_STRING b)`:
    1. If `a->Length != b->Length`: return `0`.
    2. While remaining bytes `>= 8`: compare 8-byte chunks for exact equality; if unequal, drop to the 2-byte loop at the current position.
    3. For each remaining `u16` code unit `(ca, cb)`: if `ca != cb`, fold ASCII `'a'..'z'` (`0x61..0x7A`) to `'A'..'Z'` (`-0x20`) on both and return `0` if still unequal.
    4. Return `1`.
  - Verified vectors: `("abc","ABC") -> 1`, `("12345678","12345678") -> 1`, `("abcdEFGHx","ABCDEFGHX") -> 1`, `("ab","abc") -> 0`, `("é","É") -> 0`, `("","") -> 1`.
- **Helper `NT-BATCH75-H1` (`0x7a0854`, 213 B):**
  - `const u8 *FindPolicyEntry(PCUNICODE_STRING Publisher, PCUNICODE_STRING ValueName)`:
    1. Reads `hdr = *(0xe67d88)`, `count = *(u16*)(hdr + 0x26)`, `arr = *(0xe67dc0)`, `blob = *(0xe67dc8)`.
    2. Scans `count` 16-byte descriptors in order: requires `*(u32*)(e + 0x00) == 0x81000000`, `H2(Publisher, ustr(blob + *(u32*)(e + 0x04))) == 1`, and `H2(ValueName, ustr(blob + *(u32*)(e + 0x08))) == 1`, where `ustr(p)` has `Length = *(u16*)p`, `MaximumLength = Length + 2`, `Buffer = p + 2`.
    3. Returns matching descriptor pointer or `NULL`.
- **Main function (`0x7a0460`) behavior:**
  1. If `*(0xe67d88) == 0`: return `STATUS_SECUREBOOT_NOT_ENABLED` (`0x80430006`).
  2. `entry = H1(Publisher, ValueName)`. If `entry == NULL`: return `STATUS_OBJECT_NAME_NOT_FOUND` (`0xC0000034`).
  3. `val = blob + *(u32*)(entry + 0x0C)`; `raw_type = *(u16*)val`. If `ExpectedType != raw_type`: return `STATUS_OBJECT_NAME_NOT_FOUND` (`0xC0000034`).
  4. Switch on `raw_type & 0x1F`:
     - `0` or `10`: `len = *(u16*)(val + 2)`, `src = val + 4`.
     - `2`: `len = 4`, `src = val + 2`.
     - `4`: `len = *(u16*)(val + 6) << 2`, `src = val + 8`.
     - `5`: `len = 8`, `src = val + 2`.
     - any other: return `STATUS_NOT_IMPLEMENTED` (`0xC0000002`).
  5. Writes `*ReturnLength = len`.
  6. If `Buffer != NULL`: if `BufferSize < len`, return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`); else `memmove(Buffer, src, len)`.
  7. Return `STATUS_SUCCESS` (`0`).

### 3.5 `NT-BATCH75-0017` — `0x7a0afc` (`sub_1407a0afc`, Secure Boot Policy Rule Matcher)

- **Evidence class:** `decompiler-derived` (`official` `NTSTATUS`; `target-binary-fact` for global `0xe67dc8`).
- **Prototype (`argc = 3`):** `NTSTATUS MatchSecureBootRule(const u8 *RuleEntry, const u8 *Data, u32 DataLen)`.
- **Behavior:**
  1. `val = *(0xe67dc8) + *(u32*)(RuleEntry + 0x08)`, `vtype = *(u16*)val & 0x1F`.
  2. If `vtype == 8`: return `0` if `*(u16*)(val + 2) != 0` else `STATUS_SECUREBOOT_POLICY_VIOLATION` (`0xC0430002`).
  3. Switch on `RuleEntry[7] & 0x0F`:
     - `6` (boolean): requires `vtype == 1` and `DataLen` in `{1, 2}`; returns `0` iff `(*(u16*)(val + 2) != 0) == (Data[0] != 0)`, else `0xC0430002`.
     - `5` (64-bit integer): requires `DataLen == 8`, reads `v = *(u64*)Data`.
       - `vtype == 5`: `v == *(u64*)(val + 2)`.
       - `vtype == 6`: `lo <= v <= hi` (at `val + 0x0A`, `val + 0x12`), or fallback `v == *(u64*)(val + 2)`.
       - `vtype == 7`: `v` matches any of `*(u16*)(val + 0x0A)` qwords at `val + 0x0C`, or fallback `v == *(u64*)(val + 2)`.
       - other `vtype`: returns `STATUS_SECUREBOOT_INVALID_POLICY` (`0xC0430003`).
     - `2` (UTF-16 string): requires `vtype == 0` and `(DataLen & 1) == 0`. Strips trailing `u16 == 0` code units from `DataLen`. Requires trimmed length `== *(u16*)(val + 2)` and `memcmp(Data, val + 4, trimmed_len) == 0`, else `0xC0430002`.
     - any other rule kind: returns `STATUS_SUCCESS` (`0`).
- **Quirk (`QUIRK-SE-0075-17`):** For `vtype == 6` (range) and `vtype == 7` (list), a miss falls back to equality against `*(u64*)(val + 2)`. Unknown rule kinds (not `2`, `5`, `6`) silently return `0`.
- **Deterministic test vectors (Python-verified):**
  | Case | Inputs | Return |
  |---|---|---|
  | T1 `vtype=8` nonzero | `rk=5, vt=8, flag=1` | `0x00000000` |
  | T2 `vtype=8` zero | `rk=5, vt=8, flag=0` | `0xC0430002` |
  | T3 bool match (2B) | `rk=6, vt=1, rule=5, data=[2,0]` | `0x00000000` |
  | T4 bool bad len (3B) | `rk=6, vt=1, rule=1, data=[1,0,0]` | `0xC0430002` |
  | T5 u64 range hit | `rk=5, vt=6, fb=99, [10,20], v=15` | `0x00000000` |
  | T6 u64 range fallback hit | `rk=5, vt=6, fb=99, [10,20], v=99` | `0x00000000` |
  | T7 u64 range miss | `rk=5, vt=6, fb=99, [10,20], v=21` | `0xC0430002` |
  | T8 u64 list hit | `rk=5, vt=7, fb=0, [7,13], v=13` | `0x00000000` |
  | T9 u64 bad `vtype=9` | `rk=5, vt=9, data_len=8` | `0xC0430003` |
  | T10 UTF-16 trim NUL | `rk=2, vt=0, "ok", "ok\0\0"` | `0x00000000` |
  | T11 UTF-16 odd len | `rk=2, vt=0, "a", 3 bytes` | `0xC0430002` |
  | T12 unknown `rk=3` | `rk=3, vt=0` | `0x00000000` |

---

## 4. Pure Algorithmic Internal `.text` / `PAGE` Specifications

### 4.1 `NT-BATCH75-0007` — `0x5e72b8` (`sub_1405e72b8`, Selective Extended Context Copier)

- **Evidence class:** `decompiler-derived`.
- **Prototype (`argc = 4`, pure leaf):** `void CopyContextCore(u8 CopyData, u8 *Dst, u32 Flags, const u8 *Src)`.
- **Behavior:**
  1. Writes `*(u32*)(Dst + 0) = Flags & 0x67FFFFFF`.
  2. If `CopyData == 0`: returns immediately.
  3. If `(Flags & 0x40000000) != 0`: merges flags keeping `Dst`'s bits outside `0x67FFFFFF`: `*(u32*)(Dst) = ((*(u32*)Dst ^ Flags) & 0x67FFFFFF) ^ *(u32*)Dst`.
  4. Selective field copies (each checks bit `0x400000` plus the section bit):
     - `(Flags & 0x400001) == 0x400001`: copies `u32` at `+0x04` and 32 bytes at `+0xF0..0x10F`.
     - `(Flags & 0x400002) == 0x400002`: copies 144 bytes at `+0x08..0x97` and 80 bytes at `+0xA0..0xEF`.
     - `(Flags & 0x400010) == 0x400010`: copies 8 bytes at `+0x98..0x9F`.
     - Computes `eff = (Flags | 0x4000C0)` if `(Flags & 0x400004) == 0x400004`, else `Flags`.
     - `(eff & 0x400040) == 0x400040`: copies 256 bytes at `+0x110..0x20F` and 8 bytes at `+0x310..0x317`.
     - `(eff & 0x400080) == 0x400080`: copies 256 bytes at `+0x210..0x30F`.
     - `(eff & 0x400008) == 0x400008`: copies 120 bytes at `+0x318..0x38F`.
- **Deterministic test vectors (Python-verified):**
  | `CopyData` | `Dst.Flags` | `Flags` | Final `Dst.Flags` | Regions Copied |
  |---:|---:|---:|---:|---|
  | `0` | `0xAAAAAAAA` | `0xFFFFFFFF` | `0x67FFFFFF` | *(none)* |
  | `1` | `0x80000000` | `0x40400001` | `0xC0400001` | `CTRL(+0x04, +0xF0..0x10F)` |
  | `1` | `0x98000000` | `0x40400004` | `0xD8400004` | `BLK_40` + `BLK_80` |
  | `1` | `0x00000000` | `0x00400002` | `0x00400002` | `INT(+0x08..0x97, +0xA0..0xEF)` |
  | `1` | `0x00000000` | `0x00400010` | `0x00400010` | `+0x98..0x9F` |
  | `1` | `0x00000000` | `0x00400008` | `0x00400008` | `+0x318..0x38F` |
  | `1` | `0x00000000` | `0x00000001` | `0x00000001` | *(none — `0x400000` unset)* |

### 4.2 `NT-BATCH75-0008` — `0x200444` (`sub_140200444`, Telemetry / Histogram Accumulator)

- **Evidence class:** `decompiler-derived`.
- **Prototype (`argc = 1`, pure leaf):** `void AccumulateStats(u8 *Stats)`.
- **Behavior (all values are little-endian `u64`, wrapping modulo `2^64`):**
  1. Scalar updates: `+0x4E0 += +0x10`; `+0x4E8 = max(+0x4E8, +0x18)`; `+0x4F0 += +0x20`; `+0x4F8 = +0x28`; `+0x500 = +0x30`; `+0x508 += +0x38`; `+0x510 += +0x40`; `+0x518 = max(+0x518, +0x48)`; `+0x520 += +0x50`; `+0x528 += +0x58`; `+0x530 = max(+0x530, +0x60)`.
  2. 10-element sum loop: for `i` in `0..10`, `*(+0x538 + 8*i) += *(+0x68 + 8*i)`.
  3. Additional scalars: `+0x5A8 = max(+0x5A8, +0xD8)`; `+0x5B0 = max(+0x5B0, +0xE0)`; `+0x738 += +0x268`; `+0x740 += +0x270`; `+0x748 += +0x278`.
  4. Weighted average at `+0x5A0` (`w_old = +0x590`, `w_new = +0xC0`, `new_val = +0xD0`, `w_sum = w_old + w_new`):
     - If `w_sum == 0`: `+0x5A0 = max(+0x5A0, new_val)`.
     - Else: `+0x5A0 = (w_old * old_avg + w_new * new_val) / w_sum` (unsigned 64-bit truncating multiply/add/div).
  5. Trailing scalars: `+0x598 += +0xC8`; `+0x588 += +0xB8`; `+0x590 += +0xC0`; `+0x750 = max(+0x750, +0x280)`; `+0x758 = max(+0x758, +0x288)`; `+0x8E0 += +0x410`; `+0x8E8 = max(+0x8E8, +0x418)`.
  6. 12-iteration histogram merge: for `i` in `0..12` and each destination base `B` in `{0x5B8, 0x618, 0x678, 0x6D8, 0x760, 0x7C0, 0x820, 0x880, 0x8F0, 0x950}`, `*(B + 8*i) += *(B - 0x4D0 + 8*i)`.
- **Deterministic test vector (Python-verified):**
  - Input: `+0x10=7, +0x4E0=11, +0x18=99, +0x4E8=42, +0x28=555, +0x4F8=111, +0x590=3, +0x5A0=100, +0xC0=5, +0xD0=200, +0x538=10, +0x68=20, +0x9A8=9, +0x4D8=4` -> Output: `+0x4E0=18, +0x4E8=99, +0x4F8=555, +0x5A0=162, +0x590=8, +0x538=30, +0x9A8=13`.
  - Zero-weight case: `+0x590=0, +0xC0=0, +0x5A0=10, +0xD0=25` -> `+0x5A0=25`.

### 4.3 `NT-BATCH75-0009` — `0x68e970` (`sub_14068e970`, AVL Chunk Bitmap Merger)

- **Evidence class:** `decompiler-derived`.
- **Prototype (`argc = 3`):** `u8 MergeChunkBitmaps(u8 *Container, u8 *SrcNode, u8 *FreeTree)`.
- **Node layout:** `+0x00` `Left`, `+0x08` `Right`, `+0x18` `u64 Key` (low 62 bits `0x3FFF_FFFF_FFFF_FFFF` = base offset; bit 62 = attribute flag; bit 63 = all-ones flag), `+0x20` `u64 SizeOfBitMap`, `+0x28` `*mut u64 Buffer`. `Container + 0x18` is the root of the destination AVL tree.
- **Behavior:**
  1. If `SrcNode->SizeOfBitMap == 0`: return `0`.
  2. Iterates in chunks of `chunk_bits = 0x40000` (`0x8000` buffer bytes per chunk), starting at `base = SrcNode->Key & 0x3FFF_FFFF_FFFF_FFFF`, `remaining = SrcNode->SizeOfBitMap`, `merged_any = 0`.
  3. Searches destination AVL tree (`Container + 0x18`) for a node whose `[key, key + size)` contains `base` (recording last parent and side `right` for insertion).
  4. If found (`dst`): proceeds to step 5.
     Else if `FreeTree != NULL` and non-empty: removes the **leftmost** (minimum) node from `FreeTree` via `RtlAvlRemoveNode`, writes `dst->Key = base`, inserts it into `Container + 0x18` via `RtlAvlInsertNodeEx`, then proceeds to step 5.
     Else: inserts `SrcNode` itself via `RtlAvlInsertNodeEx` and skips step 5.
  5. Merges the `0x40000`-bit slice into `dst + 0x20` via `RtlMergeBitMapsEx`. Clears bit 62 of `dst->Key` unless both `SrcNode->Key` and `dst->Key` have bit 62 set. Checks whether all `dst->SizeOfBitMap` bits are now `1`; if so, sets bit 63 (`0x8000_0000_0000_0000`) of `dst->Key`. Sets `merged_any = 1`.
  6. Advances `base = (base + 0x40000) & 0x3FFF_FFFF_FFFF_FFFF` (preserving top 2 bits of the running key), `buf += 0x8000`, `remaining -= 0x40000`. Loops while `remaining != 0`.
  7. Returns `merged_any`.
- **Quirk (`QUIRK-RTL-0075-09`):** `remaining` is decremented by `0x40000` and compared against `0` (`!= 0`), so `SrcNode->SizeOfBitMap` must be a multiple of `0x40000`.

### 4.4 `NT-BATCH75-0010` — `0x53ac08` (`sub_14053ac08`, Constant-Time 4-Way Grouped Table Select)

- **Evidence class:** `decompiler-derived`.
- **Prototype (`argc = 3`, pure leaf):** `void ConstantTimeSelect(const CT_TABLE *Table, u32 Index, u8 *Out)`.
- **Table layout:** `+0x08` `u32 NumEntries`, `+0x0C` `u32 EntryBytes` (multiple of `32`), `+0x10` `*const u8 Data`. Entries are stored in interleaved groups of 4: within each 32-byte block `b` (`0..EntryBytes/32`), slots `[g*blocks+b][0..3]` hold the `b`-th 32-byte chunk of entries `4*g + 0..3`.
- **Behavior:**
  1. Computes `blocks = EntryBytes >> 5` (must be `>= 1`).
  2. Group 0 (`0..3`): builds 64-bit all-ones/all-zeros masks via `~(-((Index ^ j) as i64) >> 32)` for `j = 0..3`; **overwrites** `Out[0..EntryBytes]` with the bitwise OR of each masked 32-byte chunk.
  3. If `NumEntries >= 8`: iterates `d = 6, 10, 14, ...` while `d + 2 <= NumEntries`, selecting indices `{d-2, d-1, d, d+1}` and **ORing** into `Out`.
- **Quirk (`QUIRK-SYM-0075-10`):** Trailing entries when `NumEntries % 4 != 0` (e.g., `NumEntries = 5, 6, 7` or `9, 10, 11`) are never visited by the `d + 2 <= NumEntries` loop; selecting them yields all zeros.
- **Deterministic test vectors (Python-verified, 1 block = 32 B/entry, table entries = `1..32`):**
  - `NumEntries = 8`: `idx=0 -> [1,2,3,4]`, `idx=3 -> [13,14,15,16]`, `idx=4 -> [17,18,19,20]`, `idx=7 -> [29,30,31,32]`, `idx=8 -> [0,0,0,0]`.
  - `NumEntries = 7`: `idx=5 -> [0,0,0,0]`.

### 4.5 `NT-BATCH75-0011` — `0x600148` (`sub_140600148`, Deflate Huffman Bit-Length Generator `gen_bitlen`)

- **Evidence class:** `decompiler-derived`.
- **Prototype (`argc = 2`, pure leaf):** `void GenBitLen(DEFLATE_STATE *s, TREE_DESC *desc)`.
- **Key offsets:**
  - `desc`: `+0x00` `dyn_tree` (4-byte `{u16 Freq, u16 DadOrLen}` entries), `+0x08` `i32 max_code`, `+0x10` `stat_desc` (`+0x00` `static_tree`, `+0x08` `extra_bits`, `+0x10` `i32 extra_base`, `+0x18` `i32 max_length`).
  - `s`: `+0xBD8` `u16 bl_count[16]`, `+0xBF8` `i32 heap[573]`, `+0x14F0` `i32 heap_max`, `+0x174C` `u32 opt_len`, `+0x1750` `u32 static_len`.
- **Behavior:**
  1. Zeroes `bl_count[0..16]` and sets `dyn_tree[heap[heap_max]].Len = 0`.
  2. Walks `h` from `heap_max + 1` to `572` (inclusive): sets `bits = dyn_tree[dyn_tree[n].Dad].Len + 1`, clamping to `max_length` (incrementing `overflow` when clamped). If `n <= max_code`: increments `bl_count[bits]`, adds `extra_bits[n - extra_base]` (if `n >= extra_base`) to `bits`, adds `Freq * (bits + xbits)` to `opt_len`, and (if `static_tree != NULL`) adds `Freq * (static_tree[n].Len + xbits)` to `static_len`.
  3. If `overflow != 0`: rebalances `bl_count` by repeatedly decrementing the highest non-zero bucket `< max_length`, adding `2` to `bits + 1`, decrementing `bl_count[max_length]`, and subtracting `2` from `overflow` while `overflow > 0`. Then reassigns lengths top-down from `max_length` down to `1` over `heap` backwards, updating `opt_len += (bits - old_len) * Freq` for changed leaves (`m <= max_code`).
- **Deterministic test vectors (Python-verified):**
  - T1 (no overflow, `freqs=[5,2,1,3,8], dads=[4,3,3,4,0], max_code=2, max_len=15`): `lens=[1,2,2], bl_count=[0,1,2,0], opt_len=11`.
  - T2 (tight fit, same tree, `max_len=2`): `lens=[1,2,2], bl_count=[0,1,2,0], opt_len=11`.
  - T3 (overflow=2, `freqs=[8,4,2,1,3,7,15], dads=[6,5,4,4,5,6,0], max_code=3, max_len=2`): `lens=[2,2,2,2], bl_count=[0,0,4,0], opt_len=30`.

### 4.6 `NT-BATCH75-0012` — `0x64a8f4` (`sub_14064a8f4`, RB-Tree Byte-Refcount Range Scan)

- **Evidence class:** `decompiler-derived`.
- **Prototype (`argc = 4`, pure leaf):** `u64 ScanRefcountRange(RBTREE_CTX *Ctx, u64 Start, u64 End, u32 Mode)`.
- **Layout:** `Ctx + 0x28` is `RTL_RB_TREE` (supports encoded/XOR links when bit 0 of `+0x30` is set), `Ctx + 0x38` is a cached last-hit node hint. Each node holds `+0x18` `u64 RangeStart`, `+0x20` `u64 RangeEnd` (inclusive), `+0x28` `u8 Counts[RangeEnd - RangeStart + 1]`.
- **Modes:** `0`: byte `== 0` (also treats unmapped gaps as matching, returning the first unmapped index!); `1`: byte `>= 1`; `2`: byte `== 1`; `3`: byte `> 1`; `>= 4`: byte `== 0xFF`.
- **Behavior:** Checks hint node first; otherwise descends RB-tree (handling encoded child pointers) to find the node containing `Start` or its successor. Scans bytes across intersecting nodes in `[Start, End]`. On hit, updates `Ctx + 0x38 = node` and returns `RangeStart + offset`. On miss (or unmapped gap for `Mode != 0`), returns `0xFFFFFFFFFFFFFFFF`.
- **Deterministic test vectors (Python-verified, nodes `(10..13,[1,2,1,0])` and `(16..18,[0,0xFF,1])`):**
  - `T1 (5..20, mode=0)` -> `5` (gap)
  - `T2 (10..20, mode=0)` -> `13`
  - `T3 (10..20, mode=1)` -> `10`
  - `T4 (11..20, mode=2)` -> `12`
  - `T5 (10..20, mode=3)` -> `11`
  - `T6 (10..20, mode=4)` -> `17`
  - `T7 (10..16, mode=4)` -> `0xFFFFFFFFFFFFFFFF`

### 4.7 `NT-BATCH75-0013` (`0x712ee0`, `PAGE`) & `NT-BATCH75-0014` (`0x53e2a0`, `.text`) — ASCII Comparison Operator Evaluator

- **Evidence class:** `decompiler-derived`.
- **Prototype (`argc = 3`, pure leaf; both functions are opcode-identical):** `u8 EvalCompareOp(const char *Op, u32 Lhs, u32 Rhs)`.
- **Behavior (unsigned 32-bit comparisons; exact NUL-terminated ASCII match):**
  - `"="`, `"=="` -> `Lhs == Rhs`
  - `"!="`, `"<>"`, `"=!"` -> `Lhs != Rhs`
  - `"<"` -> `Lhs < Rhs`
  - `"<="`, `"=<"` -> `Lhs <= Rhs`
  - `">"` -> `Lhs > Rhs`
  - `">="`, `"=>"` -> `Lhs >= Rhs`
  - `"*"` -> `1`
  - anything else -> `0`
- **Deterministic test vectors (Python-verified):** `("=",5,5)->1`, `("==",5,6)->0`, `("!=",1,2)->1`, `("<>",3,3)->0`, `("=!",3,4)->1`, `("<",0,0xFFFFFFFF)->1`, `("<=",5,5)->1`, `("=<",6,5)->0`, `(">",0xFFFFFFFF,0)->1`, `(">=",5,5)->1`, `("=>",4,5)->0`, `("*",99,100)->1`, `("===",5,5)->0`, `("",5,5)->0`, `("**",1,1)->0`.

### 4.8 `NT-BATCH75-0015` — `0x78c534` (`sub_14078c534`, `RtlpAddObjectAce`)

- **Evidence class:** `decompiler-derived` (`official` `NTSTATUS` constants).
- **Prototype (`argc = 8`, `GT4`):** `NTSTATUS AddObjectAce(ACL *Acl, u32 AceRevision, u32 AceFlags, u32 AccessMask, const GUID *ObjectType, const GUID *InheritedObjectType, PSID Sid, u8 AceType)`.
- **Exact validation order:**
  1. `RtlValidSid(Sid)`: if `0`, return `STATUS_INVALID_SID` (`0xC0000078`).
  2. If `Acl->AclRevision > 4 || AceRevision != 4`: return `STATUS_REVISION_MISMATCH` (`0xC0000059`).
  3. `new_rev = max(Acl->AclRevision, AceRevision as u8)`.
  4. High-bit flag check: `hi = AceFlags & 0xFFFFFFE0`; if `hi != 0` and NOT (`AceType == 7 && (hi & 0xFFFFFF3F) == 0`): return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  5. `RtlValidAcl(Acl)` and `RtlFirstFreeAce(Acl, &free_ace)`: if either returns `0`, return `STATUS_INVALID_ACL` (`0xC0000077`).
  6. Compute `sid_len = 8 + 4 * Sid->SubAuthorityCount`, `obj_flags = (ObjectType ? 1 : 0) | (InheritedObjectType ? 2 : 0)`, `ace_size = 12 + (ObjectType ? 16 : 0) + (InheritedObjectType ? 16 : 0) + sid_len`.
  7. If `free_ace == NULL || free_ace + ace_size > (u8*)Acl + Acl->AclSize`: return `STATUS_ALLOTTED_SPACE_EXCEEDED` (`0xC0000099`).
  8. Write header (`AceType`, `AceFlags`, `AceSize`, `Mask`, `Flags`), optional 16-byte GUIDs, copy `Sid` via `RtlCopySid(sid_len, dst, Sid)`, increment `Acl->AceCount`, set `Acl->AclRevision = new_rev`, return `0`.
- **Deterministic test vectors (Python-verified):**
  | Case | Inputs `(acl_rev, acl_sz, ace_cnt, ace_rev, flags, obj, inh, sub_cnt, type, free_off)` | Return | `(new_rev, ace_cnt', ace_sz, obj_flags)` |
  |---|---|---|---|
  | T1 basic | `(2, 128, 0, 4, 0x01, N, N, 2, 5, 8)` | `0x00000000` | `(4, 1, 28, 0)` |
  | T2 both GUIDs | `(2, 128, 1, 4, 0x00, Y, Y, 1, 5, 40)` | `0x00000000` | `(4, 2, 56, 3)` |
  | T3 audit flags | `(2, 128, 0, 4, 0xC0, N, N, 1, 7, 8)` | `0x00000000` | `(4, 1, 24, 0)` |
  | T4 bad flags | `(2, 128, 0, 4, 0x40, N, N, 1, 5, 8)` | `0xC000000D` | — |
  | T5 rev mismatch | `(2, 128, 0, 2, 0x00, N, N, 1, 5, 8)` | `0xC0000059` | — |
  | T6 acl rev>4 | `(5, 128, 0, 4, 0x00, N, N, 1, 5, 8)` | `0xC0000059` | — |
  | T7 no space | `(2, 32, 0, 4, 0x00, N, N, 2, 5, 8)` | `0xC0000099` | — |

### 4.9 `NT-BATCH75-0016` — `0x789d50` (`sub_140789d50`, DST Cutover Time Resolver)

- **Evidence class:** `decompiler-derived`.
- **Prototype (`argc = 3`):** `u8 CutoverTimeToSystemTime(const TIME_FIELDS *Cutover, i64 *OutTime, const i64 *CurrentTime)`.
- **Behavior:**
  1. Converts `CurrentTime` to `cur_tf` via `RtlTimeToTimeFields`.
  2. If `Cutover->Year != 0`: directly calls `RtlTimeFieldsToTime(Cutover, OutTime)` and returns its `u8` result.
  3. Else requires `1 <= Cutover->Day <= 5` (returns `0` otherwise).
  4. Builds `tmp_tf` with `Year = cur_tf.Year`, `Month..Milliseconds = Cutover`, `Day = 1`; calls `RtlTimeFieldsToTime` then `RtlTimeToTimeFields` to obtain weekday `d1_dow` (`0 = Sun..6 = Sat`).
  5. Computes first occurrence of `target_dow = Cutover->Weekday`: `day = (target_dow - d1_dow) + (8 if d1_dow > target_dow else 1)`.
  6. Loops `week = 1..Cutover->Day`: adds `7` to `day` and validates with `RtlTimeFieldsToTime` -> `RtlTimeToTimeFields`, keeping the last valid `day` if advancing overflows the month (so `week = 5` selects the *last* occurrence of `target_dow` in that month).
  7. Final `RtlTimeFieldsToTime` writes `*OutTime` and returns `1` (or `0` on failure).
- **Deterministic test vectors (Python-verified, `cur_year = 2026`):** `(0, 3, 2, Sun) -> 2026-03-08`, `(0, 11, 1, Sun) -> 2026-11-01`, `(0, 11, 5, Sun) -> 2026-11-29`, `(0, 2, 5, Sun) -> 2026-02-22`, `(0, 3, 0, Sun) -> 0`, `(0, 3, 6, Sun) -> 0`.

### 4.10 `NT-BATCH75-0018` — `0x5edce0` (`sub_1405edce0`, PE `.pdata` Range Binary Search)

- **Evidence class:** `decompiler-derived`.
- **Prototype (`argc = 5`, `GT4`):** `const RUNTIME_FUNCTION *LookupExceptionRange(const u8 *ImageBase, const u8 *Base, const u8 *Addr, u32 Size, u32 *OutCount)`.
- **Behavior:**
  1. Calls `RtlImageDirectoryEntryToData(ImageBase, 1, 3 /* IMAGE_DIRECTORY_ENTRY_EXCEPTION */, &dir_size)`.
  2. Returns `NULL` if table is `NULL`, `dir_size == 0`, or `dir_size % 12 != 0`.
  3. Computes `target_start = Addr - Base`, `target_end = target_start + Size`.
  4. Binary searches `dir_size / 12` 12-byte `RUNTIME_FUNCTION { u32 Begin, End, Unwind }` entries:
     - If `target_end <= e.Begin`: `hi = mid - 1`.
     - Else if `target_start >= e.End`: `lo = mid + 1`.
     - Else requires `target_start <= e.Begin && target_end >= e.End` (returns `NULL` if strictly inside an entry!).
  5. Walks backward while `prev.Begin >= target_start` to find first entry, then forward while `next.Begin <= target_end` (inclusive!) to count entries. Writes `*OutCount = count` and returns pointer to the first entry.
- **Quirk (`QUIRK-RTL-0075-18`):** Forward counting uses `next.Begin <= target_end` (inclusive), so an adjacent entry starting exactly at `target_end` is included in `*OutCount`.
- **Deterministic test vectors (Python-verified, entries `[(0x100,0x150), (0x150,0x200), (0x200,0x280), (0x300,0x350)]`):**
  - `(0x100, 0x50) -> (idx=0, count=2)`
  - `(0x100, 0x100) -> (idx=0, count=3)`
  - `(0x120, 0x20) -> NULL`
  - `(0x280, 0x80) -> NULL`
  - `(0x150, 0x130) -> (idx=1, count=2)`

### 4.11 `NT-BATCH75-0019` — `0x8369c0` (`sub_1408369c0`, Timezone Bias Minute Adjuster)

- **Evidence class:** `decompiler-derived`.
- **Prototype (`argc = 3`):** `u8 ApplyTimezoneBiasMinutes(i64 *TimeInOut, i16 BiasMinutes, u8 SkipFlag)`.
- **Behavior:**
  1. If `SkipFlag != 0 || BiasMinutes == 0`: return `1` (leaving `*TimeInOut` unchanged).
  2. Takes `abs_bias = abs(BiasMinutes)` (note: `i16::MIN` `-32768` stays `-32768` via `movsx r8d, cx`!).
  3. Converts `abs_bias` into `TIME_FIELDS { Year=1601, Month=1, Day=1, Hour=abs_bias/60, Minute=abs_bias%60, 0, 0, 0 }`; if `Hour >= 24`, sets `Day = 1 + Hour/24`, `Hour = Hour % 24`.
  4. Calls `RtlTimeFieldsToTime(&tf, &delta)`; if `0`, returns `0`.
  5. If `BiasMinutes > 0`, `*TimeInOut += delta`; else `*TimeInOut -= delta`. Returns `1`.
- **Quirk (`QUIRK-RTL-0075-19`):** Uses `movsx r8d, cx` after 32-bit negate, so `BiasMinutes == -32768` (`0x8000`) sign-extends back to `-32768` instead of `+32768`.
- **Deterministic test vectors (Python-verified, `ft = 1_000_000_000_000`):**
  - `(bias=0, skip=0) -> (1, 1000000000000)`
  - `(bias=300, skip=1) -> (1, 1000000000000)`
  - `(bias=300, skip=0) -> (1, 1180000000000)` (+5h)
  - `(bias=-480, skip=0) -> (1, 712000000000)` (-8h)
  - `(bias=1500, skip=0) -> (1, 1900000000000)` (+25h)

### 4.12 `NT-BATCH75-0020` — `0x6a2cc4` (`sub_1406a2cc4`, Binary-Search Code Table Lookup) + Helper `H3` (`0x834a20`)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for global `0xfd8098`).
- **Prototype (`argc = 6`, `GT4`):** `u8 LookupCodeEntry(u32 TableId, const u8 *Key, u32 KeyLen, u64 *OutVal, u8 *OutFlag, u32 *OutLow28)`.
- **Helper `NT-BATCH75-H3` (`0x834a20`, 30 B, pure leaf):** `i32 CmpThunk(void *CtxLen, const void *A, const void *B)` -> returns `memcmp(A, B, CtxLen as usize)`.
- **Behavior:**
  1. Loads `dir = *(0xfd8098)`. If `dir == NULL`: return `0`.
  2. Maps `TableId` to `(count_off, ptr_off)`: `0x8003 -> (0x50, 0x58)`, `0x8004 -> (0x60, 0x68)`, `0x800C -> (0x70, 0x78)`, `0x800D -> (0x80, 0x88)`, `0x800E -> (0x90, 0x98)`. Any other `TableId`: return `0`.
  3. Reads `total_bytes = *(u32*)(dir + count_off)`. If `total_bytes == 0`: return `0`.
  4. Entry stride `width = KeyLen + 12`. Element count `num = total_bytes / width`.
  5. Calls `hit = bsearch_s(Key, *(dir + ptr_off), num, width, H3, KeyLen)`. If `hit == NULL`: return `0`.
  6. Reads `packed = *(u32*)(hit + KeyLen + 8)`.
     - If `OutVal != NULL`: `*OutVal = *(u64*)(hit + KeyLen)`.
     - If `OutFlag != NULL`: `*OutFlag = (packed >> 31) as u8`.
     - If `OutLow28 != NULL`: `*OutLow28 = packed & 0x0FFFFFFF`.
  7. Returns `1`.
- **Deterministic test vectors (Python-verified):**
  - Table ID mapping: `0x8003->0x50, 0x8004->0x60, 0x800B->0, 0x800C->0x70, 0x800D->0x80, 0x800E->0x90, 0x800F->0`.
  - Unpacking: `0x00000005 -> (flag=0, low28=0x0000005)`, `0x80000012 -> (flag=1, low28=0x0000012)`, `0x8FFFFFFF -> (flag=1, low28=0xFFFFFFF)`, `0xF0000001 -> (flag=1, low28=0x0000001)`.

---

## 5. Clean-Room Verification Checklist

- [x] Zero `.blood` implementation code written (spec only).
- [x] Zero copied pseudocode, disassembly, or ReactOS/Wine/ntoskrnl source code.
- [x] All 20 main targets + 3 helpers excluded from `pn_fast771_manifest.tsv` (780 entries) and all prior `analysis/specs/NT-BATCH*.md` specs.
- [x] All 20 main targets + 3 helpers verified: 0 `.reloc` overlaps, 0 DVRT overlaps, `flags = [0]`, 0 cold chunks, 0 export aliases, `safe = 1 (ok)`, `preserve_rax = 0`, 0 locks, 0 `gs:`/`fs:`, 0 `KUSER_SHARED_DATA` reads (including negative `movabs`), 0 `int 0x29`, 0 `clwb`/`clflushopt`/`clflush`, 0 indirect calls.
- [x] All 17 external callees verified present in `pn_fast771_manifest.tsv` (including `0x4a10c0`, verified to be a 4-byte `ret 0` no-op).
- [x] All 3 newly co-specced pure leaf helpers (`0x7a0854`, `0x7a0538`, `0x834a20`) verified clean and `safe = 1 (ok)`.
- [x] All `NTSTATUS` and CRT `errno_t` constants verified against `ntoskrnl.exe` and official Microsoft definitions (`0x80430006` = `STATUS_SECUREBOOT_NOT_ENABLED`, `0xC0430002` = `STATUS_SECUREBOOT_POLICY_VIOLATION`, `0xC0430003` = `STATUS_SECUREBOOT_INVALID_POLICY`).
- [x] All deterministic test vectors computed and cross-checked with Python reference models.
- [x] No temp files left in `/tmp`.
