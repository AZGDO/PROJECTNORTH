# NT-BATCH82-0001 — Clean-Room Behavioral Specifications (FsRtl File-Lock & Oplock Queries, HAL IDT-to-IRQL Conversion, UTF-16 Hex GUID Parser, 440-Byte Counter Snapshot Delta & Classifier, Balanced-Tree Range Gap Finder w/ Boundary Alignment, Telemetry Timestamp-Scaled Struct Copier, NUMA Minimum-Distance Affinity Selector, x86 Emulator SUB/CMP/SBB ALU & EFLAGS Updater, SMT-Aware Next-CPU Group Selector, Overflow-Safe Aligned List Size Calculator, Two-Pass TLV Entry Appender, ACE Access-Entry Comparator, Silo Default Environment Block Builder, PnP Enumerator Power-Level Classifier, MMPFN Doubly-Linked-List Integrity Validator, Unicode Path Component Counter, Processor QoS/Freq Cap Reporter & Tagged Int/UTF-16 Key Comparator)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH82-0001` (items `NT-BATCH82-0001`..`NT-BATCH82-0020`, plus **6** co-specced pure leaf helpers `NT-BATCH82-H01`..`NT-BATCH82-H06`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `/tmp/pn_fast895_manifest.tsv` (904 entries) + full-text audit of all 25 prior `analysis/specs/NT-BATCH*.md` files including `NT-BATCH81-0001.md` (0 hits across all 26 RVAs; explicit deferred exclusions `0x39cf00`, `0x4c8640`, `0x4fc6c0`, `0x89a2b0` honored) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes, `POOL_FLAG_*`, `E_NOTIMPL`, and `NTSTATUS` contracts; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch82`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 26 functions (20 main + 6 helpers) in `NT-BATCH82-0001` have **0 base `.reloc` overlaps** and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `ver = 1`, 416 non-zero-type `sym=3` sites / 414 unique RVAs).
> - **All 26 functions** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`), **zero cold out-of-line chunks** (every main function satisfies `nat == pdata - 1`; helpers have 1–3 trailing alignment padding bytes), and **zero export aliases** (1 export each for the 4 exported targets; 0 exports for the 16 internal targets and 6 helpers).
> - **All 26 functions are `safe=1` (`reason = ok`, `preserve_rax = 0`)** in `/tmp/flex_native_ntoskrnl_v84/fear_native_manifest.tsv`.
> - **Zero targets acquire any spinlock, mutex, pushlock, or rundown protection; zero targets emit `lock`-prefixed instructions, memory `xchg`/`cmpxchg`/`xadd`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` reads, control-register reads/writes, indirect calls/jumps, `int 0x29`, CRT `matherr`, or cache-flush intrinsics.**
> - **External callee reuse:** Every external callee across all 26 functions is **already present in `/tmp/pn_fast895_manifest.tsv`** (7 distinct manifest callees: `0x40da70`, `0x431490`, `0x4ffb50`, `0x4ffc90`, `0x501770`, `0x6c3640`, `0xb800f0`; **0** unimplemented callees; all 6 co-specced helpers are zero-call pure leaf routines).
> - **Milestone math:** 904 (`pn_fast895_manifest.tsv`) + 20 (`batch81`) + 20 (`batch82` main) = **944 pure-Blood functions (`944+`)** (950 counting the 6 co-specced pure leaf helpers).
> - **Notable exclusions during scanning:** rejected `KeIsAttachedProcess` (`0x43b0a0`), `PsIsCurrentThreadPrefetching` (`0x450ef0`), and `KeEnterGuardedRegion` (`0x424650`) (`gs:[0x188]` reads); rejected `sub_140504a1c`/`0x504b60`/`0x50471c` (call `ExCleanupRundownProtectionCacheAware`); rejected `ExfAcquirePushLockExclusive` (`0x45d700`) and `PsAcquireProcessExitSynchronization` (`0x8c2310`) (synchronization/rundown); rejected `sub_140502144`/`0x501ce4`/`0x4fec00`/`0x4feec8` (CRT classification internals); rejected `sub_1407e18ac`/`0x83b0e4`/`0x738894`/`0x72e198` (call `ExFreePoolWithTag`).
> - **4 `GT4` (`argc > 4`) functions** in this batch: `0xa31a58` (`argc = 7`), `0x3426b4` (`argc = 8`), `0x4498a8` (`argc = 6`), and `0xa0b51c` (`argc = 8`).

---

## 1. Summary Matrix

### 1.1 Main 20-Function Roster (**7,305 B `.pdata` / 7,285 B manifest native** — 20 `safe=1`, 4 exports, 16 internal, 0 SEH, 0 locks, 0 `gs:`, **4 `GT4`**)

| Spec ID | RVA | Name (`E` = export) | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast895`, `H` = helper) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH82-0001` | `0x5812c0` | `FsRtlAreThereCurrentOrInProgressFileLocks` (`E`) | `.text` / 1 ch | **36 B** | 35 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH82-0002` | `0x581860` | `FsRtlCurrentOplock` (`E`) | `.text` / 1 ch | **35 B** | 34 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH82-0003` | `0x714340` | `FsRtlCurrentOplockH` (`E`) | `PAGE` / 1 ch | **35 B** | 34 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH82-0004` | `0x706b30` | `HalConvertDeviceIdtToIrql` (`E`) | `PAGE` / 1 ch | **31 B** | 30 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH82-0005` | `0x9ecf98` | `sub_1409ecf98` | `PAGE` / 1 ch | **1,084 B** | 1,083 B | 2 | `1` (`ok`) | `{0}` | `0x9ed3dc` (`H01`) |
| `NT-BATCH82-0006` | `0x987e9c` | `sub_140987e9c` | `PAGE` / 1 ch | **666 B** | 665 B | 4 | `1` (`ok`) | `{0}` | `0x44f7ec` (`H02`) |
| `NT-BATCH82-0007` | `0xa31a58` | `sub_140a31a58` | `PAGE` / 1 ch | **545 B** | 544 B | **7 (`GT4`)** | `1` (`ok`) | `{0}` | `0x462308` (`H03`) |
| `NT-BATCH82-0008` | `0xac6ab0` | `sub_140ac6ab0` | `PAGE` / 1 ch | **518 B** | 517 B | 2 | `1` (`ok`) | `{0}` | `0x4269dc` (`H04`) |
| `NT-BATCH82-0009` | `0x3426b4` | `sub_1403426b4` | `.text` / 1 ch | **503 B** | 502 B | **8 (`GT4`)** | `1` (`ok`) | `{0}` | `0x341fa0` (`H05`); globals `0xe0b828`, `0xf22ad8`, `0xfc5038`, `0xfc6ac6`, `0xfc6b80`, `0xfc6c08` |
| `NT-BATCH82-0010` | `0x472800` | `sub_140472800` | `.text` / 1 ch | **439 B** | 438 B | 2 | `1` (`ok`) | `{0}` | `0x473b3c` (`H06`); `.rdata` `0x1a400` |
| `NT-BATCH82-0011` | `0x3bcb04` | `sub_1403bcb04` | `.text` / 1 ch | **395 B** | 394 B | 4 | `1` (`ok`) | `{0}` | globals `0xf22ad8`, `0xfc5018`, `0xfc5088`, `0xfc8860` |
| `NT-BATCH82-0012` | `0x3a20b0` | `sub_1403a20b0` | `.text` / 1 ch | **388 B** | 387 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH82-0013` | `0x6fd818` | `sub_1406fd818` | `PAGE` / 1 ch | **364 B** | 363 B | 2 | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`) |
| `NT-BATCH82-0014` | `0x703ee4` | `sub_140703ee4` | `PAGE` / 1 ch | **341 B** | 340 B | 2 | `1` (`ok`) | `{0}` | `0x40da70*` (`RtlEqualSid`); `PAGE` tables `0xb49358`, `0xb49628` |
| `NT-BATCH82-0015` | `0x77e178` | `sub_14077e178` | `PAGE` / 1 ch | **339 B** | 338 B | 1 | `1` (`ok`) | `{0}` | `0x6c3640*` (`RtlCopyMemory`), `0xb800f0*` (`ExAllocatePool2`); `PAGE` ptrs `0xb49ba8`, `0xb49bb8`, `0xb49bc8`, `0xb49bd8` |
| `NT-BATCH82-0016` | `0xa89b14` | `sub_140a89b14` | `PAGE` / 1 ch | **334 B** | 333 B | 2 | `1` (`ok`) | `{0}` | `0x4ffb50*` (`_wcsicmp`), `0x4ffc90*` (`_wcsnicmp`); `PAGE` literals `0xaf6c60`..`0xaf6cb0` |
| `NT-BATCH82-0017` | `0x45aeac` | `sub_14045aeac` | `.text` / 1 ch | **320 B** | 319 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH82-0018` | `0x91c4b0` | `sub_14091c4b0` | `PAGE` / 1 ch | **317 B** | 316 B | 1 | `1` (`ok`) | `{0}` | `0x431490*` (`RtlInitUnicodeString`) |
| `NT-BATCH82-0019` | `0x4498a8` | `sub_1404498a8` | `.text` / 1 ch | **310 B** | 309 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH82-0020` | `0xa0b51c` | `sub_140a0b51c` | `PAGE` / 1 ch | **305 B** | 304 B | **8 (`GT4`)** | `1` (`ok`) | `{0}` | `0x501770*` (`wcsncmp`) |

### 1.2 Co-Specced Pure Leaf Helpers (**392 B `.pdata` / 382 B manifest native** — 6 `safe=1`, 0 calls, 0 SEH, 0 locks, 0 `gs:`)

| Spec ID | RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Caller / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH82-H01` | `0x9ed3dc` | `sub_1409ed3dc` | `PAGE` / 1 ch | **136 B** | 135 B | 4 | `1` (`ok`) | `{0}` | Used by `0005` (`0x9ecf98`); 0 globals |
| `NT-BATCH82-H02` | `0x44f7ec` | `sub_14044f7ec` | `.text` / 1 ch | **58 B** | 57 B | 3 | `1` (`ok`) | `{0}` | Used by `0006` (`0x987e9c`); 0 globals |
| `NT-BATCH82-H03` | `0x462308` | `sub_140462308` | `.text` / 1 ch | **44 B** | 42 B | 4 | `1` (`ok`) | `{0}` | Used by `0007` (`0xa31a58`); 0 globals |
| `NT-BATCH82-H04` | `0x4269dc` | `sub_1404269dc` | `.text` / 1 ch | **93 B** | 92 B | 2 | `1` (`ok`) | `{0}` | Used by `0008` (`0xac6ab0`); global `0xfc6c20` |
| `NT-BATCH82-H05` | `0x341fa0` | `sub_140341fa0` | `.text` / 1 ch | **29 B** | 27 B | 1 | `1` (`ok`) | `{0}` | Used by `0009` (`0x3426b4`); globals `0xfc6ac0`, `0xfc8c80` |
| `NT-BATCH82-H06` | `0x473b3c` | `sub_140473b3c` | `.text` / 1 ch | **32 B** | 29 B | 2 | `1` (`ok`) | `{0}` | Used by `0010` (`0x472800`); 0 globals |

*Combined batch82 footprint (26 functions = 20 main + 6 helpers): **7,697 B `.pdata` / 7,667 B manifest native** (4 exports: 137 B `.pdata` / 133 B native; 16 internal: 7,168 B `.pdata` / 7,152 B native; 6 helpers: 392 B `.pdata` / 382 B native).*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch (4 total)
1. `NT-BATCH82-0007` — `0xa31a58` `sub_140a31a58` (**`argc = 7`**; frame depth `0x48` bytes below `entry_rsp` from 5 pushes `rdi, r12..r15` + `sub rsp, 0x20`):
   - `rcx = root_ptr`, `rdx = size_bytes`, `r8 = align_bytes`, `r9 = boundary_bytes`.
   - Stack args: `low_addr` at `[rsp+0x70]` (`entry_rsp+0x28`), `high_addr` at `[rsp+0x78]` (`entry_rsp+0x30`), `out_addr` at `[rsp+0x80]` (`entry_rsp+0x38`).
2. `NT-BATCH82-0009` — `0x3426b4` `sub_1403426b4` (**`argc = 8`**; frame depth `0x68` bytes below `entry_rsp` from 7 pushes `rbp, rsi, rdi, r12..r15` + `sub rsp, 0x30`):
   - `rcx = mask: u64`, `dx = group: u16`, `r8 = out_min_dist: *mut u8`, `r9b = attr_flag: u8`.
   - Stack args: `alt_attr: u8` at `[rsp+0x90]` (`entry_rsp+0x28`), `thresh_a: u32` at `[rsp+0x98]` (`entry_rsp+0x30`), `thresh_b: u32` at `[rsp+0xa0]` (`entry_rsp+0x38`), `thresh_c: u32` at `[rsp+0xa8]` (`entry_rsp+0x40`).
   - *(Note: `[rsp+0x70]..[rsp+0x88]` resolve to home-space spills `entry_rsp+0x08..+0x20`, not extra arguments.)*
3. `NT-BATCH82-0019` — `0x4498a8` `sub_1404498a8` (**`argc = 6`**; frame depth `0x00` bytes below `entry_rsp` — saves `rbx, rsi, rdi` in home space `[rsp+0x08..0x18]`):
   - `rcx = ctx`, `rdx = out_a: *mut u32`, `r8 = out_b: *mut u32`, `r9 = out_c: *mut u32`.
   - Stack args: `out_d: *mut u32` at `[rsp+0x28]` (`entry_rsp+0x28`), `out_e: *mut u32` at `[rsp+0x30]` (`entry_rsp+0x30`).
4. `NT-BATCH82-0020` — `0xa0b51c` `sub_140a0b51c` (**`argc = 8`**; frame depth `0x28` bytes below `entry_rsp` from 1 push `rdi` + `sub rsp, 0x20`):
   - `ecx = total_len: u32`, `rdx = unused`, `r8 = container_base: *const u8`, `r9 = key_or_ptr: u64`.
   - Stack args: `base_buf: *const u8` at `[rsp+0x50]` (`entry_rsp+0x28`), `entry_ptr: *const u32` at `[rsp+0x58]` (`entry_rsp+0x30`), `flags: u32` at `[rsp+0x60]` (`entry_rsp+0x38`), `out_cmp: *mut i32` at `[rsp+0x68]` (`entry_rsp+0x40`).

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Manifest Callees (all 7 already in `/tmp/pn_fast895_manifest.tsv`)

| RVA | In `pn_fast895` | Contract / Notes | Used By |
|---|---|---|---|
| `0x40da70` | **Yes** (`RtlEqualSid`) | `RtlEqualSid(sid1, sid2) -> u8` (non-zero if equal). | `0014` |
| `0x431490` | **Yes** (`RtlInitUnicodeString`) | `RtlInitUnicodeString(dst: *mut UNICODE_STRING, src: *const u16)`. Invoked with `src = NULL` on a dead stack local in `0018`. | `0018` |
| `0x4ffb50` | **Yes** (`_wcsicmp`) | Case-insensitive NUL-terminated UTF-16LE string compare; returns `0` when equal. | `0016` |
| `0x4ffc90` | **Yes** (`_wcsnicmp`) | Case-insensitive bounded UTF-16LE string compare (`n` code units); returns `0` when equal. | `0016` |
| `0x501770` | **Yes** (`wcsncmp`) | Case-sensitive bounded UTF-16LE string compare (`n` code units); returns signed ordering (`<0`, `0`, `>0`). | `0020` |
| `0x6c3640` | **Yes** (`RtlCopyMemory`) | `memmove(dst, src, count) -> dst`. Overlap-safe copy. | `0015` |
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags: u64, size: usize, tag: u32) -> *mut u8`. Used with `POOL_FLAG_PAGED` (`0x100`) and tags `'SLS '` (`0x20534C53`, `0013`) and `'PsSl'` (`0x6C537350`, `0015`). | `0013`, `0015` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Initial Value | Type / Meaning | Used By |
|---|---|---|---|---|
| `0x01a400` | `.rdata` | `[0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4]` | `[u8; 16]` — 4-bit nibble popcount table used to compute x86 parity flag `PF`. | `0010` |
| `0xaf6c60` | `PAGE` | UTF-16LE `"PCMCIA\\\0"` (16 B) | `[u16; 8]` — PnP enumerator prefix literal. | `0016` |
| `0xaf6c70` | `PAGE` | UTF-16LE `"PCI\\\0"` (10 B + padding) | `[u16; 5]` — PnP enumerator prefix literal. | `0016` |
| `0xaf6c80` | `PAGE` | UTF-16LE `"PCMCIA\0"` (14 B + padding) | `[u16; 7]` — PnP service name literal. | `0016` |
| `0xaf6c90` | `PAGE` | UTF-16LE `"USB\\\0"` (10 B + padding) | `[u16; 5]` — PnP enumerator prefix literal. | `0016` |
| `0xaf6ca0` | `PAGE` | UTF-16LE `"1394\\\0"` (12 B + padding) | `[u16; 6]` — PnP enumerator prefix literal. | `0016` |
| `0xaf6cb0` | `PAGE` | UTF-16LE `"SBP2\\\0"` (12 B + padding) | `[u16; 6]` — PnP enumerator prefix literal. | `0016` |
| `0xb49358` | `PAGE` | `[0, 1, 2, 3, 0, 0, 1, 2, 3]` (0-padded to 16 B) | `[u8; 9]` — ACE-type equivalence class lookup table (indices `0..=8`). | `0014` |
| `0xb49628` | `PAGE` | `[0, 0, 1, 1, 0, 0, 0, 1, 1]` (0-padded to 12 B) | `[u8; 9]` — ACE object-flag check enable table (indices `0..=8`). | `0014` |
| `0xb49ba8` | `PAGE` | Pointer -> RVA `0xb53408` (`PAGE`, UTF-16LE `"SystemDrive="`, 24 B) | `*const u16` — Environment variable prefix literal. | `0015` |
| `0xb49bb8` | `PAGE` | Pointer -> RVA `0xb534a0` (`PAGE`, UTF-16LE `"SystemRoot="`, 22 B) | `*const u16` — Environment variable prefix literal. | `0015` |
| `0xb49bc8` | `PAGE` | Pointer -> RVA `0xb53520` (`PAGE`, UTF-16LE `"\\System32"`, 18 B) | `*const u16` — Path suffix literal. | `0015` |
| `0xb49bd8` | `PAGE` | Pointer -> RVA `0xb53428` (`PAGE`, UTF-16LE `"Path="`, 10 B) | `*const u16` — Environment variable prefix literal. | `0015` |
| `0xe0b828` | `.data` | `0x00000001` | `u32` — Row stride multiplier for the distance matrix at `0xfc6c08`. | `0009` |
| `0xf22ad8` | `.data` | BSS (`0`, runtime-init) | `*const u32` — Processor-index table mapping `(group << 6) | bit` to global index (`u32`). | `0009`, `0011` |
| `0xfc5018` | `ALMOSTRO` | `0x0001` | `u16` — Active processor group count upper bound. | `0011` |
| `0xfc5038` | `ALMOSTRO` | `0x00000004` | `u32` — Topology/distance-mode enable flag (`== 0` forces fallback mode). | `0009` |
| `0xfc5088` | `ALMOSTRO` | `0x0000002F` | `u32` — Bitmask controlling preference-array filtering (bit `2` = `0x4`). | `0011` |
| `0xfc6ac0` | `ALMOSTRO` | `0x00000000` | `u32` — Upper-bound element count for node pointer array `0xfc8c80`. | `H05` |
| `0xfc6ac6` | `ALMOSTRO` | `0x00` | `u8` — When non-zero, read distance matrix via `0xfc6c08`; else read descriptor offsets `+0x8a09`/`+0x8a0a`. | `0009` |
| `0xfc6b80` | `ALMOSTRO` | `0x00000000` | `u32` — Mode selector (`3`: always alt; `6`: alt if `thresh_c > 0`; else: alt if `thresh_b < thresh_a`). | `0009` |
| `0xfc6c08` | `ALMOSTRO` | `0x0000000000000000` | `*const u8` — Node/processor distance matrix base pointer (indexed at `4 * (idx * stride + attr) + 0x18/0x19`). | `0009` |
| `0xfc6c20` | `ALMOSTRO` | `0x0000000000000000` | `u64` — Denominator frequency used by `H04` (`0x4269dc`) to scale ticks to microseconds. | `H04` |
| `0xfc8860` | `ALMOSTRO` | BSS (`0`, runtime-init) | `[GroupDesc; ...]` (32 B stride: `+0x00` active mask, `+0x10` SMT/secondary mask, `+0x18` excluded mask). | `0011` |
| `0xfc8c80` | `ALMOSTRO` | BSS (`0`, runtime-init) | `[*const u8; ...]` — Array of node/processor descriptor pointers indexed by `u32` index. | `H05` |

### 2.3 Verified Status & Constant Values (`official` / `target-binary-fact`)

| Constant | Hex | Meaning / Signed Value | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | `0` | `0005`, `0007`, `0012`, `0013`, `0015`, `0020` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `-1073741811` | `0005`, `0012`, `0013`, `0020` |
| `STATUS_NO_MEMORY` | `0xC0000017` | `-1073741801` | `0007`, `0013` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | `-1073741789` | `0013` |
| `STATUS_DATA_ERROR` | `0xC000003E` | `-1073741762` | `0013` |
| `STATUS_INVALID_IMAGE_FORMAT` | `0xC000007B` | `-1073741701` | `0020` |
| `STATUS_INTEGER_OVERFLOW` | `0xC0000095` | `-1073741675` | `0012`, `0013` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `-1073741670` | `0015` |
| `E_NOTIMPL` | `0x80004001` | Payload sentinel written in TLV entries | `0013` |
| `POOL_FLAG_PAGED` | `0x00000100` | `256` | `0013`, `0015` |
| `POOL_TAG_SLS` | `0x20534C53` | `'SLS '` | `0013` |
| `POOL_TAG_PSSL` | `0x6C537350` | `'PsSl'` | `0015` |
| `MMPFN_DATABASE_BASE` | `0xFFFFDE0000000000` | `-0x220000000000` (Win11 x64 PFN database VA base) | `0017` |
| `INV3_MOD_2_64` | `0xAAAAAAAAAAAAAAAB` | Multiplicative inverse of `3` mod `2^64` (`sizeof(MMPFN) = 0x30 = 3 * 16`) | `0017` |

---

## 3. Detailed Behavioral Specifications — Main 20 Functions

### `NT-BATCH82-0001` — `FsRtlAreThereCurrentOrInProgressFileLocks` (`0x5812c0`, `.text`, 36 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK export; `target-binary-fact` for `FILE_LOCK` offsets).
- **Signature:** `fn(file_lock: *const u8) -> u8` (`argc = 1`: `rcx`; returns `0` = `FALSE` or `1` = `TRUE`).
- **Behavior:**
  1. Read `lock_info = *(const *const u8*)(file_lock + 0x18)`.
  2. If `lock_info != NULL` and (`*(const u64*)(lock_info + 0x20) != 0` or `*(const u64*)(lock_info + 0x28) != 0`), return `1`.
  3. If `*(const u32*)(file_lock + 0x58) != 0` (in-progress lock count), return `1`.
  4. Otherwise return `0`.
- **Edge cases:** No NULL check on `file_lock`.

---

### `NT-BATCH82-0002` — `FsRtlCurrentOplock` (`0x581860`, `.text`, 35 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK export; `target-binary-fact` for `NONOPAQUE_OPLOCK` state offset and bitmask).
- **Signature:** `fn(oplock: *const *const u8) -> u8` (`argc = 1`: `rcx`; returns `0` or `1`).
- **Behavior:**
  1. Load `inner = *oplock`.
  2. If `inner == NULL`, return `0`.
  3. Read `state = *(const u32*)(inner + 0x90)`.
  4. Return `1` iff `(state & 0x701E) != 0`; otherwise return `0`.

---

### `NT-BATCH82-0003` — `FsRtlCurrentOplockH` (`0x714340`, `PAGE`, 35 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` WDK export; `target-binary-fact` for `NONOPAQUE_OPLOCK` state offset and bitmask).
- **Signature:** `fn(oplock: *const *const u8) -> u8` (`argc = 1`: `rcx`; returns `0` or `1`).
- **Behavior:**
  1. Load `inner = *oplock`.
  2. If `inner == NULL`, return `0`.
  3. Read `state = *(const u32*)(inner + 0x90)`.
  4. Return `1` iff `(state & 0x2000) != 0`; otherwise return `0`.

---

### `NT-BATCH82-0004` — `HalConvertDeviceIdtToIrql` (`0x706b30`, `PAGE`, 31 B `.pdata`)
- **Evidence class:** `decompiler-derived` (`official` HAL export contract).
- **Signature:** `fn(vector: u32) -> u8` (`argc = 1`: `ecx`).
- **Behavior:**
  1. If `vector >= 0x100`, return `3`.
  2. Compute `level = (vector as u8) >> 4`.
  3. Clamp `level` into the closed interval `[3, 12]` (`if level < 3 { 3 } else if level > 12 { 12 } else { level }`) and return it.
- **Python-verified test vectors:**
  | `vector` | `0x00` | `0x2f` | `0x30` | `0x3f` | `0x40` | `0x7a` | `0xc0` | `0xcf` | `0xd0` | `0xff` | `0x100` | `0x140` |
  |---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
  | Return | `3` | `3` | `3` | `3` | `4` | `7` | `12` | `12` | `12` | `12` | `3` | `3` |

---

### `NT-BATCH82-0005` — `sub_1409ecf98` (`0x9ecf98`, `PAGE`, 1,084 B `.pdata`) — Unbraced UTF-16LE Hex GUID Parser
- **Evidence class:** `decompiler-derived` (helper `H01` `0x9ed3dc`, 0 globals).
- **Signature:** `fn(src: *const u16, out_guid: *mut Guid) -> NTSTATUS` (`argc = 2`: `rcx`, `rdx`).
- **Format:** Exact 36 UTF-16LE code units (`72` bytes), **no braces**: `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` (accepts ASCII `'0'..'9'`, `'A'..'F'`, `'a'..'f'`).
- **Behavior:**
  1. Call `H01(src, &out_guid.data1, 8, '-' as u16)`. If it returns `0`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. Parse `data2: u16` (4 hex digits at byte offset `+0x12`), requiring `'-'` at `+0x1a`; write `out_guid + 0x04`.
  3. Parse `data3: u16` (4 hex digits at byte offset `+0x1c`), requiring `'-'` at `+0x24`; write `out_guid + 0x06`.
  4. Parse `data4[0]: u8` (2 hex digits at `+0x26`, no delimiter check); write `out_guid + 0x08`.
  5. Parse `data4[1]: u8` (2 hex digits at `+0x2a`), requiring `'-'` at `+0x2e`; write `out_guid + 0x09`.
  6. Parse `data4[2..8]` (six 2-hex-digit bytes at byte offsets `+0x30`, `+0x34`, `+0x38`, `+0x3c`, `+0x40`, `+0x44`, no delimiter checks); write `out_guid + 0x0a..+0x0f`.
  7. Any non-hex digit or missing `'-'` immediately returns `STATUS_INVALID_PARAMETER` (`0xC000000D`) **leaving earlier fields already written to `out_guid`**.
  8. On success return `STATUS_SUCCESS` (`0`).
- **Python-verified test vector:**
  - Input `u"550e8400-e29b-41d4-a716-446655440000"` -> `STATUS_SUCCESS`, `data1 = 0x550e8400`, `data2 = 0xe29b`, `data3 = 0x41d4`, `data4 = [0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00]`.

---

### `NT-BATCH82-0006` — `sub_140987e9c` (`0x987e9c`, `PAGE`, 666 B `.pdata`) — 440-Byte (`0x1b8`) Counter Snapshot Delta & Activity Classifier
- **Evidence class:** `decompiler-derived` (helper `H02` `0x44f7ec`, 0 globals).
- **Signature:** `fn(prev: *const u8, curr: *const u8, out_delta: *mut u8, out_idle: *mut u32)` (`argc = 4`: `rcx`, `rdx`, `r8`, `r9`).
- **Behavior:**
  1. **Scalar `u64` wrapping deltas (`curr - prev` -> `out_delta`):** offsets `+0x40`, `+0x48`, `+0x50`, `+0x58`, `+0x60`, `+0x1b0`.
  2. **31-bit masked delta-pair updates via `H02(out_delta + off, prev + off, curr + off)`:**
     - 3 consecutive 8-byte slots at `+0x68`, `+0x70`, `+0x78`.
     - 5 consecutive 8-byte slots at `+0x180`, `+0x188`, `+0x190`, `+0x198`, `+0x1a0`.
  3. **Scalar `u32` wrapping deltas (`curr - prev` -> `out_delta`):** offsets `+0x80`, `+0x84`, `+0x88`, `+0x1a8`, `+0x1ac`.
  4. **Raw 112-byte copy:** copy `curr + 0x110..+0x180` directly to `out_delta + 0x110..+0x180`.
  5. **Array `u64` deltas with sum accumulator `sum = 0`:** for `i` in `0..4`:
     - `d0 = curr[0x00 + 8*i] - prev[0x00 + 8*i]`; write `out_delta[0x00 + 8*i] = d0`; `sum += d0`.
     - `d1 = curr[0x90 + 8*i] - prev[0x90 + 8*i]`; write `out_delta[0x90 + 8*i] = d1`; `sum += d1`.
     - `d2 = curr[0xd0 + 8*i] - prev[0xd0 + 8*i]`; write `out_delta[0xd0 + 8*i] = d2` *(note: `d2` is **not** added to `sum`!)*.
  6. **Idle classification (`*out_idle = 1` iff ALL of the following are `0`; else `0`):**
     - `sum == 0`;
     - `u64` fields at `out_delta` offsets `+0x40`, `+0x48`, `+0x50`, `+0x1b0` are all `0`;
     - `u32` fields masked with `0x7FFFFFFF` at `out_delta` offsets `+0x6c`, `+0x74`, `+0x7c`, `+0x184`, `+0x18c`, `+0x194`, `+0x19c`, `+0x1a4` are all `0`;
     - `u32` fields at `out_delta` offsets `+0x80`, `+0x84`, `+0x88` are all `0`.
- **Edge cases / quirks:** `QUIRK-SNAP-0001`: `d2` (`+0xd0..+0xef`) is intentionally excluded from `sum`, and `u64` `+0x58`, `+0x60` and `u32` `+0x1a8`, `+0x1ac` are intentionally excluded from the idle check.

---

### `NT-BATCH82-0007` — `sub_140a31a58` (`0xa31a58`, `PAGE`, 545 B `.pdata`, **`GT4`: `argc = 7`**) — Balanced-Tree Address-Space Gap Finder w/ Boundary-Avoidance Alignment
- **Evidence class:** `decompiler-derived` (helper `H03` `0x462308`, 0 globals).
- **Signature:** `fn(root_ptr: *const *const Node, size_bytes: u64, align_bytes: u64, boundary_bytes: u64, low_addr: u64, high_addr: u64, out_addr: *mut u64) -> NTSTATUS` (`argc = 7`).
- **Node layout (`RTL_BALANCED_NODE` + compressed 40-bit VPN range):**
  - `+0x00`: `left: *const Node`, `+0x08`: `right: *const Node`, `+0x10`: `parent_tagged: usize` (pointer = `parent_tagged & !3`).
  - `start_vpn = (u32[node+0x18] as u64) | ((u8[node+0x20] as u64) << 32)`.
  - `end_vpn = (u32[node+0x1c] as u64) | ((u8[node+0x21] as u64) << 32)`.
- **Behavior:**
  1. Convert byte arguments to pages (`>> 12`): `pages = (size_bytes + 0xFFF) >> 12`, `align = align_bytes >> 12`, `boundary = boundary_bytes >> 12`, `low_vpn = low_addr >> 12`, `high_vpn = high_addr >> 12`.
  2. Set `mask = !(align.wrapping_sub(1))`; round `cand = (low_vpn + align - 1) & mask`.
  3. If `boundary != 0`, set `cand = H03(cand, pages, boundary, 0)`.
  4. If `cand > high_vpn` or `pages > high_vpn - cand + 1`, return `STATUS_NO_MEMORY` (`0xC0000017`).
  5. If `*root_ptr == NULL`, write `*out_addr = cand << 12` and return `STATUS_SUCCESS` (`0`).
  6. Find leftmost node `cur`. If `cur.start_vpn > cand` and `pages <= cur.start_vpn - cand`, write `*out_addr = cand << 12` and return `STATUS_SUCCESS`.
  7. In-order walk `(prev = cur, cur = successor(cur))`:
     - Compute `gap_start = prev.end_vpn + align`.
     - If `cur != NULL`:
       - If `(gap_start - 1) & mask < cand`: if `cur.start_vpn <= cand`, advance and continue; else `next = cand`.
       - Else `next = gap_start & mask`.
       - If `boundary != 0`, `next = H03(next, pages, boundary, 0)`.
       - If `next > high_vpn`, return `STATUS_NO_MEMORY`.
       - If `cur.start_vpn > next` and `pages <= cur.start_vpn - next` and `pages <= high_vpn - next + 1`: write `*out_addr = next << 12` and return `STATUS_SUCCESS`.
       - Otherwise advance `prev = cur` and continue.
     - If `cur == NULL` (tail gap after rightmost node):
       - `final_cand = max(gap_start & mask, cand)`.
       - If `boundary != 0`, `final_cand = H03(final_cand, pages, boundary, 0)`.
       - If `final_cand <= high_vpn` and `pages <= high_vpn - final_cand + 1`: write `*out_addr = final_cand << 12` and return `STATUS_SUCCESS`.
       - Else return `STATUS_NO_MEMORY` (`0xC0000017`).

---

### `NT-BATCH82-0008` — `sub_140ac6ab0` (`0xac6ab0`, `PAGE`, 518 B `.pdata`) — Telemetry Timestamp-Scaled Struct Copier
- **Evidence class:** `decompiler-derived` (helper `H04` `0x4269dc`, 0 direct globals).
- **Signature:** `fn(src: *const u8, dst: *mut u8)` (`argc = 2`: `rcx`, `rdx`).
- **Behavior:** Let `scale(x) = H04(x, 1_000_000)` (`0xF4240`). Copy/scale every field as follows:
  | `src` offset | `dst` offset | Size | Transform |
  |---|---|---:|---|
  | `+0x00` | `+0x00` | 4 B | raw copy |
  | `+0x08..+0x20` | `+0x08..+0x20` | 3 × 8 B | `scale(u64)` each |
  | `+0x20..+0x70` | `+0x20..+0x70` | 80 B | raw copy (note `src +0x70..+0x78` skipped) |
  | `+0x78` | `+0x70` | 8 B | `scale(u64)` |
  | `+0x80..+0x94` | `+0x78..+0x8c` | 20 B | raw copy (note `src +0x94..+0x98` skipped) |
  | `+0x98..+0xc0` | `+0x90..+0xb8` | 5 × 8 B | `scale(u64)` each |
  | `+0xc0` | `+0xb8` | 8 B | `scale(u64)` |
  | `+0xc8..+0xdc` | `+0xc0..+0xd4` | 20 B | raw copy |
  | `+0xe0..+0x108` | `+0xd8..+0x100` | 5 × 8 B | `scale(u64)` each |
  | `+0x108` | `+0x100` | 8 B | `scale(u64)` |
  | `+0x110..+0x124` | `+0x108..+0x11c` | 20 B | raw copy |
  | `+0x128..+0x150` | `+0x120..+0x148` | 5 × 8 B | `scale(u64)` each |
  | `+0x150` | `+0x148` | 8 B | `scale(u64)` |
  | `+0x158..+0x164` | `+0x150..+0x15c` | 12 B | raw copy |
  | `+0x168..+0x180` | `+0x160..+0x178` | 3 × 8 B | `scale(u64)` each |
  *(Notice `dst` is 8 bytes more compact than `src` starting at `+0x70` due to the skipped `src +0x70..+0x78` field.)*

---

### `NT-BATCH82-0009` — `sub_1403426b4` (`0x3426b4`, `.text`, 503 B `.pdata`, **`GT4`: `argc = 8`**) — NUMA / Processor-Group Distance Affinity Selector
- **Evidence class:** `decompiler-derived` (helper `H05` `0x341fa0`, globals `0xe0b828`, `0xf22ad8`, `0xfc5038`, `0xfc6ac6`, `0xfc6b80`, `0xfc6c08`).
- **Signature:** `fn(mask: u64, group: u16, out_best_dist: *mut u8, attr_flag: u8, alt_attr: u8, thresh_a: u32, thresh_b: u32, thresh_c: u32) -> u64` (`argc = 8`).
- **Behavior:**
  1. Compute `use_alt_dir: bool`:
     - If `u32[0xfc6b80] == 3`: `true`.
     - Else if `u32[0xfc6b80] == 6`: `thresh_c > 0`.
     - Else: `thresh_b < thresh_a`.
  2. Set `mode_hi = use_alt_dir || (u32[0xfc5038] == 0)`.
  3. Set `attr = if u8[0xfc6ac6] == 0 { 0 } else if mode_hi { attr_flag } else { alt_attr }`.
  4. Initialize `best_dist: u8 = 0`, `result_mask: u64 = 0`.
  5. Helper `metric(idx, node_ptr)`:
     - If `u8[0xfc6ac6] != 0`: read `u8` at `ptr[0xfc6c08] + 4 * (idx * u32[0xe0b828] + attr) + (if mode_hi { 0x19 } else { 0x18 })`.
     - Else: read `u8` at `node_ptr + (if mode_hi { 0x8a09 } else { 0x8a0a })`.
  6. **Pass 1 (find maximum metric across nodes in `mask`):** Iterate remaining bits `rem = mask` while `rem != 0`:
     - `bit = bsf(rem) & 0x3f`; `idx = ptr[0xf22ad8][(group << 6) + bit]`; `node = H05(idx)`.
     - Update `best_dist = max(best_dist, metric(idx, node))`.
     - Clear node's group mask: `rem &= !u64[node + 0xc8]`.
  7. **Pass 2 (collect OR of masks for all nodes achieving `best_dist`):** Iterate `rem = mask` while `rem != 0`:
     - Same `idx`, `node` lookup.
     - If `metric(idx, node) == best_dist`, `result_mask |= u64[node + 0xc8]`.
     - `rem &= !u64[node + 0xc8]`.
  8. Write `*out_best_dist = best_dist` and return `result_mask`.
- **Note:** Requires every set bit in `mask` to map to a non-NULL `node` from `H05`.

---

### `NT-BATCH82-0010` — `sub_140472800` (`0x472800`, `.text`, 439 B `.pdata`) — x86 Emulator `SUB`/`CMP`/`SBB` ALU & EFLAGS Updater
- **Evidence class:** `decompiler-derived` (helper `H06` `0x473b3c`, `.rdata` parity table `0x1a400`).
- **Signature:** `fn(ctx: *mut EmuCtx, borrow_in: u32)` (`argc = 2`: `rcx`, `edx`).
- **Referenced `EmuCtx` offsets:** `+0x10` `eflags: u32`, `+0x58` `dst_ptr: *mut u8`, `+0x68` `dst_val: u32`, `+0x6c` `src_val: u32`, `+0x78` `size_mode: u32` (`0` = 8-bit, `3` = 32-bit, else = 16-bit), `+0x7c` `opcode: u32`.
- **Behavior:**
  1. Select width (`bits = 8` if `size_mode == 0`, `32` if `size_mode == 3`, else `16`); let `msb = bits - 1`, `mask = (1u64 << bits) - 1`.
  2. `d = dst_val & mask`, `s = src_val & mask`, `b = borrow_in & mask`.
  3. Compute `t = (d - b) & mask`, `cf = 1` iff `(t < s) || (d < b)`, `res = (t - s) & mask`.
  4. If `opcode != 0x0D` and `opcode != 0x57`, call `H06(ctx, res)` to write `res` to `*dst_ptr`.
  5. Update `eflags`:
     - If `opcode != 0x1F`: set bit `0` (`CF`) to `cf`.
     - Set bit `2` (`PF`) to `!(PARITY[(res >> 4) & 0xF] + PARITY[res & 0xF]) & 1` using `.rdata` `0x1a400` (`[0,1,1,2,1,2,2,3,1,2,2,3,2,3,3,4]`).
     - Set bit `4` (`AF`) to `(((d & 0xF) - (s & 0xF) - (borrow_in & 0xF)) >> 4) & 1`.
     - If `opcode != 0x57`: set bit `6` (`ZF`) to `if res == 0 { 1 } else { 0 }`.
     - Set bit `7` (`SF`) to `(res >> msb) & 1`.
     - Set bit `11` (`OF`) to `(((s ^ d ^ res) >> msb) ^ cf) & 1`.
  6. Write updated `eflags` back to `ctx + 0x10`.
- **Python-verified test vectors:**
  | `dst` | `src` | `borrow` | `mode` | `opcode` | `res` | `eflags` (from `0`) |
  |---:|---:|---:|---:|---:|---:|---:|
  | `0x05` | `0x05` | `0` | `0` | `0x29` | `0x00` | `0x044` (`ZF\|PF`) |
  | `0x00` | `0x01` | `0` | `0` | `0x29` | `0xFF` | `0x095` (`SF\|AF\|PF\|CF`) |
  | `0x80` | `0x01` | `0` | `0` | `0x29` | `0x7F` | `0x810` (`OF\|AF`) |
  | `0x1000` | `0x0001` | `1` | `1` | `0x19` | `0xFFE` | `0x010` (`AF`) |
  | `0x00000000` | `0xFFFFFFFF` | `0` | `3` | `0x39` | `0x00000001` | `0x011` (`AF\|CF`) |

---

### `NT-BATCH82-0011` — `sub_1403bcb04` (`0x3bcb04`, `.text`, 395 B `.pdata`) — SMT-Aware Next Logical Processor Selector
- **Evidence class:** `decompiler-derived` (globals `0xf22ad8`, `0xfc5018`, `0xfc5088`, `0xfc8860`).
- **Signature:** `fn(target_aff: *const GroupAffinity, cursor_bit: *mut u16, pref_masks: *const u64, pref_count: u32) -> u16` (`argc = 4`: `rcx`, `rdx`, `r8`, `r9d`).
- **Behavior:**
  1. Read `mask = u64[target_aff + 0x00]`, `group = u16[target_aff + 0x08]`.
  2. Look up `desc = 0xfc8860 + 32 * group` (`active = u64[desc+0x00]`, `smt_first = u64[desc+0x10]`, `excluded = u64[desc+0x18]`).
  3. If `(mask & !excluded) != 0`, replace `mask &= !excluded`.
  4. If `pref_masks != NULL && (u32[0xfc5088] & 0x4) != 0`: find the first `i < pref_count` where `(mask & pref_masks[i]) != 0`; if found, replace `mask &= pref_masks[i]`.
  5. Compute starting bit `bit = *cursor_bit & 0x3f`; `bit_mask = 1u64 << bit`. If `(active & bit_mask) == 0`, advance `bit = (bit + bsf(active.rotate_right(bit))) & 0x3f` and update `bit_mask = 1u64 << bit`. *(Precondition: `active != 0`.)*
  6. **SMT-sibling-tier round-robin selection** (state `visited = !active`, `tier_mask = smt_first`):
     - Compute `tier = !visited & tier_mask` (initially `active & smt_first`). While `(tier & bit_mask) == 0`, advance to the next sibling tier: `visited |= tier_mask`, `tier_mask = tier_mask.wrapping_shl(1)` (`tier_mask + tier_mask`), `tier = !visited & tier_mask`.
     - Compute `above_mask = !((bit_mask - 1) | bit_mask)` (bits strictly above `bit_mask`). Set `cands = tier & above_mask`.
     - While `(mask & cands) == 0`:
       - Let `next_visited = visited | tier_mask`.
       - If `(active & !next_visited) != 0` (higher active sibling tiers remain): set `visited = next_visited` and `tier_mask = tier_mask.wrapping_shl(1)`.
       - Else (wrap back to tier 0): set `visited = !active` and `tier_mask = smt_first`.
       - Set `cands = !visited & tier_mask` *(full tier from bit 0; `above_mask` is not re-applied)*.
     - Priority order: remaining bits **above `bit_mask` in the current tier** -> full **higher sibling tiers** (while unvisited `active` bits remain) -> wrap to full **tier 0 (`active & smt_first`)**.
  7. Select `chosen_bit = bsf(cands & mask) as u8`; write `*cursor_bit = chosen_bit as u16`.
  8. If `group == 0 && chosen_bit == 0`, return `0`.
  9. If `group >= u16[0xfc5018]` or `chosen_bit >= 64`, return `0xFFFF`.
  10. Load `idx = ptr[0xf22ad8][(group << 6) + chosen_bit]`; return `if idx == 0 { 0xFFFF } else { idx as u16 }`.

---

### `NT-BATCH82-0012` — `sub_1403a20b0` (`0x3a20b0`, `.text`, 388 B `.pdata`) — Overflow-Safe Aligned Record-List Size Calculator
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(record: *const u8, out_size: *mut u64) -> NTSTATUS` (`argc = 2`: `rcx`, `rdx`).
- **Referenced layout:** `kind = u16[record + 0x30]`, `count = u32[record + 0x3c]`, `list_head = record + 0x48` (circular doubly-linked `LIST_ENTRY`).
- **Behavior:**
  1. Read `base = *out_size`. Align up to 8 bytes: `aligned = (base.wrapping_add(7)) & !7`; if `aligned < base`, return `STATUS_INTEGER_OVERFLOW` (`0xC0000095`).
  2. Dispatch on `kind`:
     - `1`, `2`, `6`: `total = aligned + count * 8` (no list walk).
     - `3`: `total = aligned + count * 16`, then for each node in `list_head`, add `u16[node + 0x28]`.
     - `5`: `total = aligned + count * 24`, then for each node in `list_head`, add `u16[node + 0x30]`.
     - `7`, `18` (`0x12`): `total = aligned + count * 16`, then for each node in `list_head`, add `u32[node + 0x30]`.
     - Any other `kind`: return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  3. Every multiplication (64-bit `mul` high word `!= 0`) and addition (`new < old`) overflow check returns `STATUS_INTEGER_OVERFLOW` (`0xC0000095`) without modifying `*out_size`.
  4. On success write `*out_size = total` and return `STATUS_SUCCESS` (`0`).

---

### `NT-BATCH82-0013` — `sub_1406fd818` (`0x6fd818`, `PAGE`, 364 B `.pdata`) — Two-Pass TLV Entry Appender (`'SLS '`)
- **Evidence class:** `decompiler-derived` (callee `0xb800f0*` `ExAllocatePool2`, 0 globals).
- **Signature:** `fn(_unused: u64, desc: *mut TlvDesc) -> NTSTATUS` (`argc = 2`: `rcx` unused, `rdx`).
- **`TlvDesc` layout (16 B):** `+0x00` `count: u32`, `+0x04` `capacity: u32`, `+0x08` `ptr: *mut u8`.
- **TLV Entry layout:** `+0x00` `len: u32`, `+0x04` `payload: [u8; len]`.
- **Behavior:**
  1. If `desc == NULL`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. **Pass 1 (`append_notimpl`):**
     - If `desc.ptr == NULL`: compute `new_cap = desc.capacity.wrapping_add(8)`. If `new_cap < desc.capacity`, set `desc.capacity = 0xFFFFFFFF` and return `STATUS_INTEGER_OVERFLOW` (`0xC0000095`); else set `desc.capacity = new_cap`, `desc.count += 1`.
     - Else: walk `desc.count` entries advancing by `u32[cur] + 4` (with 32-bit and pointer overflow checks -> `STATUS_INTEGER_OVERFLOW`). If `cur + 8 > desc.ptr + desc.capacity`, return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`). Write `u32[cur] = 4`, `u32[cur + 4] = 0x80004001` (`E_NOTIMPL`), and increment `desc.count`.
  3. **Allocation:** If `desc.capacity == 0`, return `STATUS_DATA_ERROR` (`0xC000003E`). Call `ExAllocatePool2(0x100, desc.capacity as usize, 0x20534C53)` (`POOL_FLAG_PAGED`, tag `'SLS '`). If `NULL`, return `STATUS_NO_MEMORY` (`0xC0000017`). Store `desc.ptr = new_buf`, `desc.count = 0`.
  4. **Pass 2:** Execute the exact same `append_notimpl` logic on the freshly allocated buffer and return its status (`STATUS_SUCCESS`, `STATUS_INTEGER_OVERFLOW`, or `STATUS_BUFFER_TOO_SMALL`).
- **Edge cases / quirks:** `QUIRK-TLV-0001`: Passing a non-NULL `desc.ptr` appends `(4, 0x80004001)` to the old buffer, allocates a new buffer (without freeing the old one), resets `count = 0`, and appends `(4, 0x80004001)` again.

---

### `NT-BATCH82-0014` — `sub_140703ee4` (`0x703ee4`, `PAGE`, 341 B `.pdata`) — ACE / Access-Entry Equality Comparator
- **Evidence class:** `decompiler-derived` (callee `0x40da70*` `RtlEqualSid`, `PAGE` tables `0xb49358`, `0xb49628`).
- **Signature:** `fn(ace_a: *const u8, ace_b: *const u8) -> u8` (`argc = 2`: `rcx`, `rdx`; returns `1` if equal, `0` otherwise).
- **Behavior:**
  1. Read `type_a = u8[ace_a]`, `type_b = u8[ace_b]`. Compare equivalence classes via `PAGE` table `0xb49358`: if `CLASS[type_a] != CLASS[type_b]`, return `0`.
  2. If `OBJECT_FLAG[type_b] != 0` (from `PAGE` table `0xb49628`), require the top 2 bits of `ace_a[1]` and `ace_b[1]` (`0xC0`) to match; else return `0`.
  3. **Unconditionally** (even when `OBJECT_FLAG[type_b] == 0`), for each ACE (`ace_a`, `ace_b`), read `obj_flags = u32[ace + 0x08]`:
     - Optional `object_type_guid`: at `ace + 0x0c` if `(obj_flags & 1) != 0`, else `NULL`.
     - Optional `inherited_guid`: immediately after `object_type_guid` (`+0x1c` if bit 0 set, else `+0x0c`) if `(obj_flags & 2) != 0`, else `NULL`.
     - `sid_ptr`: at `ace + 0x0c + 0x10 * (obj_flags & 1) + 0x10 * ((obj_flags >> 1) & 1)`.
  4. Compare `inherited_guid` presence and 16-byte equality (using four `u32` compares); return `0` on mismatch.
  5. Compare `object_type_guid` presence and 16-byte equality; return `0` on mismatch.
  6. Call `RtlEqualSid(sid_b, sid_a)` and return `1` iff non-zero.

---

### `NT-BATCH82-0015` — `sub_14077e178` (`0x77e178`, `PAGE`, 339 B `.pdata`) — Silo Default Environment Block Builder
- **Evidence class:** `decompiler-derived` (callees `0x6c3640*` `RtlCopyMemory`, `0xb800f0*` `ExAllocatePool2`; `PAGE` string pointers `0xb49ba8`, `0xb49bb8`, `0xb49bc8`, `0xb49bd8`).
- **Signature:** `fn(silo_ctx: *mut u8) -> NTSTATUS` (`argc = 1`: `rcx`).
- **Behavior:**
  1. Copy `UNICODE_STRING` (`16` bytes) from `silo_ctx + 0x4d0` (`system_root`) to `silo_ctx + 0x3c8`.
  2. Compute `byte_len: u16 = (system_root.Length.wrapping_add(0x2a)).wrapping_mul(2)` and `max_len: u16 = byte_len.wrapping_add(2)`.
  3. Store `byte_len` at `silo_ctx + 0x3d8` and `max_len` at `silo_ctx + 0x3da`.
  4. Allocate `buf = ExAllocatePool2(0x100, max_len as usize, 0x6C537350)` (`POOL_FLAG_PAGED`, tag `'PsSl'`). Store `buf` at `silo_ctx + 0x3e0`. If `NULL`, return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`).
  5. Serialize UTF-16LE multi-string sequentially:
     - `"Path="` (10 B from `*0xb49bd8`) + `system_root.Buffer` (`system_root.Length` B) + `"\\System32"` (18 B from `*0xb49bc8`) + `\0` (`u16` `0`);
     - `"SystemDrive="` (24 B from `*0xb49ba8`) + first 4 B (2 UTF-16 code units, e.g. `"C:"`) of `system_root.Buffer` + `\0` (`u16` `0`);
     - `"SystemRoot="` (22 B from `*0xb49bb8`) + `system_root.Buffer` (`system_root.Length` B) + `\0\0` (`u32` `0`, double terminator).
  6. Return `STATUS_SUCCESS` (`0`).

---

### `NT-BATCH82-0016` — `sub_140a89b14` (`0xa89b14`, `PAGE`, 334 B `.pdata`) — PnP Enumerator Power-Level Classifier
- **Evidence class:** `decompiler-derived` (callees `0x4ffb50*` `_wcsicmp`, `0x4ffc90*` `_wcsnicmp`; `PAGE` literals `0xaf6c60`..`0xaf6cb0`).
- **Signature:** `fn(dev_node: *const u8, out_level: *mut u32) -> ()` (`argc = 2`: `rcx`, `rdx`).
- **Referenced layout:** `dev_node + 0x10` `pdo: *const u8` (`+0x38` `service: UNICODE_STRING`, `+0x1d2` `stack_size_or_cap: u8`); `dev_node + 0x28` `instance_path: UNICODE_STRING`; `dev_node + 0x2d0` `ext: *const u8` (`+0x10` `flags: u8`).
- **Behavior (sets `*out_level` to `5` or `4`):**
  1. If `instance_path.Length > 8` and `_wcsnicmp(buf, "USB\\", 4) == 0` -> write `5`, return.
  2. If `instance_path.Length > 10` and (`_wcsnicmp(buf, "1394\\", 5) == 0` or `_wcsnicmp(buf, "SBP2\\", 5) == 0`) -> write `5`, return.
  3. If `instance_path.Length > 14` and `_wcsnicmp(buf, "PCMCIA\\", 7) == 0` -> write `5`, return.
  4. If `instance_path.Length > 8` and `_wcsnicmp(buf, "PCI\\", 4) == 0` and `pdo.service.Length == 12` and `_wcsicmp(pdo.service.Buffer, "PCMCIA") == 0` -> write `5`, return.
  5. If `dev_node.ext != NULL` and `(dev_node.ext.flags & 0x04) != 0` -> write `5`, return.
  6. Otherwise, if `u8[pdo + 0x1d2] >= 5` write `5`, else write `4`.

---

### `NT-BATCH82-0017` — `sub_14045aeac` (`0x45aeac`, `.text`, 320 B `.pdata`) — MMPFN Active Doubly-Linked List Integrity Validator
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(head_pfn: *const u8, count: u64, partition_opt: *const u8) -> u8` (`argc = 3`: `rcx`, `rdx`, `r8`; returns `1` if valid, `0` if corrupt).
- **Behavior:**
  1. Compute `pfn_idx = (((head_pfn as usize).wrapping_sub(0xFFFFDE0000000000)) >> 4).wrapping_mul(0xAAAAAAAAAAAAAAAB)` (`(head - base) / 0x30`).
  2. Read `first_link = u64[head_pfn + 0x08] | 0x8000000000000000`.
  3. Determine `slot_idx`:
     - If `partition_opt != NULL`: load `tbl_base = u64[partition_opt + 0x08]`, `cap = u32[partition_opt + 0x2c]`, `bias = u32[partition_opt + 0x34] & 0x3FFFFFFF`. Require `tbl_base <= first_link < tbl_base - 8*bias + 8*cap` (else return `0`). `slot_idx = (first_link - tbl_base) >> 3`.
     - Else: `slot_idx = (first_link >> 3) & 0x1FF`.
  4. Verify alignment consistency: `(slot_idx & (count - 1)) == (pfn_idx & (count - 1))`; else return `0`.
  5. Read `expected_tag = u64[head_pfn + 0x28] & 0xFFFFFFFFFF` (low 40 bits).
  6. Bidirectional meet-in-the-middle walk across `count` 48-byte (`0x30`) entries (`fwd = head_pfn + 8`, `bwd = head_pfn + 0x30*(count-1)`, `fwd_link = first_link`, `bwd_link = first_link + 8*(count-1)`):
     - While `(fwd - 8) < bwd`:
       - Verify `(u64[fwd + 0x20] & 0xFFFFFFFFFF) == expected_tag` and `(u64[bwd + 0x28] & 0xFFFFFFFFFF) == expected_tag`.
       - Verify `(u64[fwd] | 0x8000000000000000) == fwd_link` and `(u64[bwd + 0x08] | 0x8000000000000000) == bwd_link`.
       - Advance `fwd += 0x30`, `bwd -= 0x30`, `fwd_link += 8`, `bwd_link -= 8`.
  7. Return `1` if all checks pass, else `0`.

---

### `NT-BATCH82-0018` — `sub_14091c4b0` (`0x91c4b0`, `PAGE`, 317 B `.pdata`) — Unicode Backslash-Delimited Path Component Counter
- **Evidence class:** `decompiler-derived` (callee `0x431490*` `RtlInitUnicodeString`, 0 globals).
- **Signature:** `fn(path: *const UNICODE_STRING) -> u16` (`argc = 1`: `rcx`).
- **Behavior:**
  1. Call `RtlInitUnicodeString(&dead_local, NULL)` (side-effect-free on callers; preserved for exact trace parity).
  2. Skip all leading `'\\'` (`0x005C`) UTF-16 code units while `2 * idx < path.Length`.
  3. Scan non-`'\\'` units counting byte span; skip trailing `'\\'` run.
  4. If the first segment had zero length, return `0`.
  5. Repeat: increment `count: u16`, skip any `'\\'` run, scan next non-`'\\'` segment, skip trailing `'\\'` run, continuing while segment byte length `!= 0`.
  6. Return `count` zero-extended to `u32`.
- **Edge cases:** `""` -> `0`; `"\\"` / `"\\\\\\"` -> `0`; `"a"` -> `1`; `"\\a\\"` -> `1`; `"\\a\\\\b\\c\\"` -> `3`.

---

### `NT-BATCH82-0019` — `sub_1404498a8` (`0x4498a8`, `.text`, 310 B `.pdata`, **`GT4`: `argc = 6`**) — Processor QoS / Frequency Cap Reporter
- **Evidence class:** `decompiler-derived` (0 calls, 0 globals).
- **Signature:** `fn(ctx: *const u8, out_a: *mut u32, out_b: *mut u32, out_c: *mut u32, out_d: *mut u32, out_e: *mut u32)` (`argc = 6`).
- **Behavior:**
  1. Load `p0 = ptr[ctx + 0x89b0]`, `p1 = ptr[ctx + 0x89b8]`.
  2. If `p0 != NULL && p1 != NULL`:
     - `cap = min(u32[p1 + 0x50], u32[p0 + 0x210])`.
     - If `out_a != NULL`: `*out_a = u32[p1 + 0x54]`.
     - If `out_b != NULL`: `*out_b = ((u32[p0 + 0x1c0] * u32[p0 + 0x210]) as u64 * 0x51eb851f >> 37) as u32` (exact integer division by `100` for products `< 42,949,673`).
     - If `out_d != NULL`: `*out_d = if cap < u32[p0 + 0x1c8] { 2 } else { 1 }`.
     - If `out_e != NULL`: `f = u32[p1 + 0x20]`; if `u32[p1 + 0x1c] < 100`, `f |= 4`; `*out_e = f`.
  3. Else (fallback when either `p0` or `p1` is `NULL`):
     - If `out_a != NULL`: `*out_a = u32[ctx + 0x44]`.
     - If `out_b != NULL`: `*out_b = u32[ctx + 0x44]`.
     - If `out_d != NULL`: `*out_d = 0`.
     - If `out_e != NULL`: `*out_e = 0`.
  4. If `out_c != NULL`:
     - Re-load `p0 = ptr[ctx + 0x89b0]`, `p1 = ptr[ctx + 0x89b8]`.
     - If `p0 == NULL || p1 == NULL`: `*out_c = 100`.
     - Else: `raw = if u8[p1 + 0x70] != 0 { u32[p1 + 0x84] } else { u32[p1 + 0x50] }`; `*out_c = min(raw, u32[p0 + 0x210])`.

---

### `NT-BATCH82-0020` — `sub_140a0b51c` (`0xa0b51c`, `PAGE`, 305 B `.pdata`, **`GT4`: `argc = 8`**) — Tagged Integer / UTF-16 String Key Comparator
- **Evidence class:** `decompiler-derived` (callee `0x501770*` `wcsncmp`, 0 globals).
- **Signature:** `fn(total_len: u32, _unused: u64, container_base: *const u8, key: u64, base_buf: *const u8, entry_ptr: *const u32, flags: u32, out_cmp: *mut i32) -> NTSTATUS` (`argc = 8`).
- **Behavior:**
  1. If `base_buf == NULL || entry_ptr == NULL`, return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. Read `entry = *entry_ptr`, `strict = (flags & 0x1000) != 0`, `key_is_str = (key & !0xFFFF) != 0`, `entry_is_str = (entry & 0x80000000) != 0`.
  3. **Int vs Int (`!key_is_str && !entry_is_str`):**
     - If `strict && (entry & !0xFFFF) != 0`, return `STATUS_INVALID_IMAGE_FORMAT` (`0xC000007B`).
     - Write `*out_cmp = (key as u32).wrapping_sub(entry) as i32`; return `STATUS_SUCCESS`.
  4. **Int vs String (`!key_is_str && entry_is_str`):**
     - If `strict && (entry & !0xFFFF) == 0`, return `STATUS_INVALID_IMAGE_FORMAT`.
     - Write `*out_cmp = 1`; return `STATUS_SUCCESS`.
  5. **String vs Int (`key_is_str && !entry_is_str`):**
     - Write `*out_cmp = -1`; return `STATUS_SUCCESS`.
  6. **String vs String (`key_is_str && entry_is_str`):**
     - `off = entry & 0x7FFFFFFF`; `str_hdr = base_buf + off` (`len_chars = u16[str_hdr]`, `chars = str_hdr + 2`).
     - If `strict`: validate `str_hdr >= base_buf`, `str_hdr + 4 >= base_buf`, `str_hdr + 4 <= container_base + (total_len & !3)`, and `base_buf + off + 2 * (len_chars + 2)` does not overflow and is `<= container_base + (total_len & !3)` (else return `STATUS_INVALID_IMAGE_FORMAT`).
     - If `(chars as usize & !0xFFFF) == 0`, return `STATUS_INVALID_IMAGE_FORMAT`.
     - `cmp = wcsncmp(key as *const u16, chars as *const u16, len_chars as usize)`.
     - If `cmp == 0` and `wcslen(key as *const u16) != len_chars as usize`, set `cmp = 1`.
     - Write `*out_cmp = cmp`; return `STATUS_SUCCESS`.

---

## 4. Detailed Behavioral Specifications — 6 Pure Leaf Helpers

### `NT-BATCH82-H01` — `sub_1409ed3dc` (`0x9ed3dc`, `PAGE`, 136 B `.pdata`) — UTF-16LE Hex Parser w/ Optional Delimiter
- **Signature:** `fn(src: *const u16, out_val: *mut u32, count: u32, sep: u16) -> u8` (`argc = 4`).
- **Behavior:** Parse `count` ASCII hex code units (`'0'..'9'`, `'A'..'F'`, `'a'..'f'`), shifting `acc = (acc << 4) + nibble`. On any invalid character return `0` without writing `*out_val`. After `count` digits, write `*out_val = acc`; if `sep == 0` return `1`, else return `if src[count] == sep { 1 } else { 0 }`.

### `NT-BATCH82-H02` — `sub_14044f7ec` (`0x44f7ec`, `.text`, 58 B `.pdata`) — 31-Bit Masked Delta Pair Update
- **Signature:** `fn(out_pair: *mut u32, prev_pair: *const u32, curr_pair: *const u32)` (`argc = 3`).
- **Behavior:**
  1. Zero the entire 8-byte output pair (`out_pair[0] = 0; out_pair[1] = 0`).
  2. `hi_c = curr_pair[1] & 0x7FFFFFFF`, `hi_p = prev_pair[1] & 0x7FFFFFFF`. If `hi_c > hi_p`, write `out_pair[1] = (curr_pair[1].wrapping_sub(hi_p)) & 0x7FFFFFFF` *(remains `0` otherwise)*.
  3. Write `out_pair[0] = max(prev_pair[0], curr_pair[0])`.
- **Python-verified vectors:** `(10, 0x80000005) -> (25, 0x80000009)` gives `(25, 4)`; `(30, 0x80000005) -> (25, 0x00000003)` gives `(30, 0)`.

### `NT-BATCH82-H03` — `sub_140462308` (`0x462308`, `.text`, 44 B `.pdata`) — Boundary-Avoidance Alignment Helper
- **Signature:** `fn(addr: u64, size: u64, boundary: u64, align_down: u32) -> u64` (`argc = 4`).
- **Behavior:** Let `mask = !(boundary.wrapping_sub(1))`, `end_b = addr.wrapping_add(size).wrapping_sub(1) & mask`, `start_b = addr & mask`. If `end_b == start_b`, return `addr`. Else if `align_down != 0`, return `end_b.wrapping_sub(size)`. Else return `end_b`.
- **Python-verified vectors:** `(0x10, 4, 0x100, 0) -> 0x10`; `(0xFE, 4, 0x100, 0) -> 0x100`; `(0xFE, 4, 0x100, 1) -> 0xFC`; `(0x150, 0x100, 0x100, 0) -> 0x200`; `(0x150, 0x100, 0x100, 1) -> 0x100`.

### `NT-BATCH82-H04` — `sub_1404269dc` (`0x4269dc`, `.text`, 93 B `.pdata`) — Overflow-Safe `u64` Frequency Scaling (`muldiv64`)
- **Signature:** `fn(val: u64, num: u64) -> u64` (`argc = 2`; reads global `denom = u64[0xfc6c20]`).
- **Behavior:**
  1. If `val == 0 || denom == 0 || denom == num`, return `val`.
  2. Compute 128-bit product `val * num`. If high 64 bits `== 0`, return `(val * num) / denom`.
  3. Else compute `q = val / denom`, `r = val - q * denom`, and return `q.wrapping_mul(num).wrapping_add(r.wrapping_mul(num) / denom)`.
- **Python-verified vectors:** `(0, 1e6, 1e7) -> 0`; `(5e6, 1e6, 0) -> 5e6`; `(12345678, 1e6, 1e7) -> 1234567`; `(10^14, 1e6, 3579545) -> 27936511484001`; `(2^63, 1e6, 1e7) -> 922337203685477580`.

### `NT-BATCH82-H05` — `sub_140341fa0` (`0x341fa0`, `.text`, 29 B `.pdata`) — Bounds-Checked Node Pointer Table Lookup
- **Signature:** `fn(index: u32) -> *const u8` (`argc = 1`: `ecx`; reads globals `0xfc6ac0` and `0xfc8c80`).
- **Behavior:** Load `limit = u32[0xfc6ac0]`. If `index >= limit`, return `NULL`. Else return `(*const u8)[0xfc8c80][index]`.

### `NT-BATCH82-H06` — `sub_140473b3c` (`0x473b3c`, `.text`, 32 B `.pdata`) — Width-Dispatched Emulator Store Helper
- **Signature:** `fn(ctx: *const u8, val: u32)` (`argc = 2`: `rcx`, `edx`).
- **Behavior:** Load `size_mode = u32[ctx + 0x78]` and `dst = ptr[ctx + 0x58]`. If `size_mode == 0`, store `val as u8`; else if `size_mode == 1`, store `val as u16`; else store `val as u32`.
