# NT-BATCH83-0001 — Clean-Room Behavioral Specifications (Po Wake & Thermal Request Queries, 16-Bit NE/LE Executable Classifier & DOSCALLS Scanner, 2-Bit Node-Link Graph Validators, Access-Check ACE Match & Propagation, Filtered Intrusive-List Best-Entry Selector, Error-Record Section Validator, RFC 4648 Base64 Decoder, Case-Insensitive ASCII-to-UTF-16 Hash Lookup, CRC-32C/CRC-64 Bit-Serial Appender, Timer Load-Weighted Utilization Estimator, LZ Window State Initializer, Serialized Record-Table Size Calculator, Page-Fixup Relocation Applier, Dirty-Page Hysteresis Controller, Residency Duration Histogram Updater, Metadata Cross-Reference Validator, 4096-Byte Reverse Unrolled Comparator, 16-Byte LCG Key Hasher, Bitmap XOR-Accumulator & Range Allocator, Topology Flag Reconciler, x86-64 Present/Non-Present PTE Builders & PFN Run-Length Coalescer)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH83-0001` (items `NT-BATCH83-0001`..`NT-BATCH83-0025`, plus **2** co-specced pure leaf helpers `NT-BATCH83-H01`..`NT-BATCH83-H02`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `/tmp/pn_fast915_manifest.tsv` (924 entries) + full-text audit of all 26 prior `analysis/specs/NT-BATCH*.md` files including `NT-BATCH82-0001.md` (0 hits across all 27 RVAs; explicit deferred exclusions `0x39cf00`, `0x4c8640`, `0x4fc6c0`, `0x89a2b0` honored) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes and `[MS-ERREF]` `NTSTATUS` definitions; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch83`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 27 functions (25 main + 2 helpers) in `NT-BATCH83-0001` have **0 base `.reloc` overlaps** and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `ver = 1`, 416 non-zero-type `sym=3` sites / 414 unique RVAs).
> - **All 27 functions** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`), **zero cold out-of-line chunks** (all 27 satisfy `nat == pdata - 1`, single trailing `0xcc` padding byte), and **zero export aliases** (1 export each for the 2 exported targets; 0 exports for the 23 internal targets and 2 helpers).
> - **All 27 functions are `safe=1` (`reason = ok`, `preserve_rax = 0`)** in `/tmp/flex_native_ntoskrnl_v84/fear_native_manifest.tsv`.
> - **Zero targets acquire any spinlock, mutex, pushlock, or rundown protection; zero targets emit `lock`-prefixed instructions, memory `xchg`/`cmpxchg`/`xadd`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` (`0xFFFFF780...`) reads, control-register reads/writes, indirect calls/jumps, `int 0x29`, CRT `matherr`, deliberate `ProbeForRead` faults, image-base-relative RVA tables, or cache-flush intrinsics.**
> - **External callee reuse:** Every external callee across all 27 functions is **already present in `/tmp/pn_fast915_manifest.tsv`** (5 distinct manifest callees: `0x385af0`, `0x3f38e0`, `0x6a5818`, `0x6c3910`, `0x83b340` — **0** unimplemented callees; both co-specced helpers are zero-call pure leaf routines).
> - **Milestone math:** 950 (current baseline) + 25 (`batch83` main) = **975 pure-Blood functions (`975+`)** (977 counting the 2 co-specced pure leaf helpers).
> - **Notable exclusions during scanning:** rejected `RtlQueryElevationFlags` (`0xa64cd0`), `KeGetXSaveFeatureFlags` (`0x5e5820`), `RtlGetEnabledExtendedAndSupervisorFeatures` (`0x5e57a0`), and `PsGetProcessStartKey` (`0x459160`) (direct `KUSER_SHARED_DATA` reads); rejected `MmGetVirtualForPhysical` (`0x6726f0`) (hardcoded PFN database base VA); rejected `sub_1404f00dc` (`0x4f00dc`) (deliberate `0x7fffffff0000` fault probe); rejected `sub_1405ffcc8` (`0x5ffcc8`), `sub_14082e118` (`0x82e118`), and `sub_1403e19e4` (`0x3e19e4`) (image-base-relative RVA tables); skipped `sub_1405efe34` (`0x5efe34`) and `sub_14073cd54` (`0x73cd54`) (prior batch exclusion/callee notes in `NT-BATCH76-0001.md`).
> - **4 main + 1 helper `GT4` (`argc > 4`) functions** in this batch: `0x79e9e0` (`argc = 11`), `0x5483a0` (`argc = 5`), `0x6a56a0` (`argc = 6`), `0x5ec998` (`argc = 8`), and helper `0x79e934` (`argc = 6`).

---

## 1. Summary Matrix

### 1.1 Main 25-Function Roster (**6,975 B `.pdata` / 6,950 B manifest native** — 25 `safe=1`, 2 exports, 23 internal, 0 SEH, 0 locks, 0 `gs:`, **4 `GT4`**)

| Spec ID | RVA | Name (`E` = export) | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast915`, `H` = helper) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH83-0001` | `0x4ad5e0` | `PoGetSystemWake` (`E`) | `.text` / 1 ch | **37 B** | 36 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0002` | `0x703c60` | `PoGetThermalRequestSupport` (`E`) | `PAGE` / 1 ch | **36 B** | 35 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0003` | `0x970d88` | `sub_140970d88` | `PAGE` / 1 ch | **563 B** | 562 B | 3 | `1` (`ok`) | `{0}` | `0x6c3910*` (`memcmp`), `0x7fa9c0` (`H01`); globals `0xb00940`, `0xb00950`, `0xe2d838` |
| `NT-BATCH83-0004` | `0x83db64` | `sub_14083db64` | `PAGE` / 1 ch | **548 B** | 547 B | 2 | `1` (`ok`) | `{0}` | `0x83b340*` (`sub_14083b340`) |
| `NT-BATCH83-0005` | `0x79e9e0` | `sub_14079e9e0` | `PAGE` / 1 ch | **346 B** | 345 B | **11 (`GT4`)** | `1` (`ok`) | `{0}` | `0x79e934` (`H02`) |
| `NT-BATCH83-0006` | `0x5483a0` | `sub_1405483a0` | `.text` / 1 ch | **314 B** | 313 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | globals `0xfc3760`, `0xfc377c` |
| `NT-BATCH83-0007` | `0x83dd90` | `sub_14083dd90` | `PAGE` / 1 ch | **306 B** | 305 B | 2 | `1` (`ok`) | `{0}` | `0x83b340*` (`sub_14083b340`) |
| `NT-BATCH83-0008` | `0x4b990c` | `sub_1404b990c` | `.text` / 1 ch | **294 B** | 293 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0009` | `0x834fec` | `sub_140834fec` | `PAGE` / 1 ch | **291 B** | 290 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0010` | `0x65fb48` | `sub_14065fb48` | `.text` / 1 ch | **285 B** | 284 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0011` | `0x7962f4` | `sub_1407962f4` | `PAGE` / 1 ch | **285 B** | 284 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0012` | `0x5c4ed4` | `sub_1405c4ed4` | `.text` / 1 ch | **284 B** | 283 B | 1 | `1` (`ok`) | `{0}` | globals `0xfc6ae0`, `0xfc8c80` |
| `NT-BATCH83-0013` | `0x6a56a0` | `sub_1406a56a0` | `.text` / 1 ch | **284 B** | 283 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | `0x6a5818*` (`sub_1406a5818`) |
| `NT-BATCH83-0014` | `0x662a6c` | `sub_140662a6c` | `.text` / 1 ch | **280 B** | 279 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0015` | `0x5ec998` | `sub_1405ec998` | `.text` / 1 ch | **279 B** | 278 B | **8 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0016` | `0x57b57c` | `sub_14057b57c` | `.text` / 1 ch | **278 B** | 277 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0017` | `0x600544` | `sub_140600544` | `.text` / 1 ch | **276 B** | 275 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0018` | `0x660b18` | `sub_140660b18` | `.text` / 1 ch | **265 B** | 264 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0019` | `0x3190c0` | `sub_1403190c0` | `.text` / 1 ch | **252 B** | 251 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0020` | `0x7afaf8` | `sub_1407afaf8` | `PAGE` / 1 ch | **249 B** | 248 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0021` | `0x7aa830` | `sub_1407aa830` | `PAGE` / 1 ch | **249 B** | 248 B | 3 | `1` (`ok`) | `{0}` | `0x3f38e0*` (`RtlFindSetBits`), `0x385af0*` (`RtlClearBits`) |
| `NT-BATCH83-0022` | `0x5bbfd8` | `sub_1405bbfd8` | `.text` / 1 ch | **247 B** | 246 B | 0 | `1` (`ok`) | `{0}` | globals `0xf21130`, `0xf21150`, `0xfc5000`, `0xfcf6c0` |
| `NT-BATCH83-0023` | `0x575460` | `sub_140575460` | `.text` / 1 ch | **246 B** | 245 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0024` | `0x5752e0` | `sub_1405752e0` | `.text` / 1 ch | **241 B** | 240 B | 4 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH83-0025` | `0x447084` | `sub_140447084` | `.text` / 1 ch | **240 B** | 239 B | 3 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |

### 1.2 Co-Specced Pure Leaf Helpers (**326 B `.pdata` / 324 B manifest native** — 2 `safe=1`, 0 calls, 0 SEH, 0 locks, 0 `gs:`, **1 `GT4`**)

| Spec ID | RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Caller / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH83-H01` | `0x7fa9c0` | `sub_1407fa9c0` | `PAGE` / 1 ch | **163 B** | 162 B | 2 | `1` (`ok`) | `{0}` | Used by `0003` (`0x970d88`); 0 globals |
| `NT-BATCH83-H02` | `0x79e934` | `sub_14079e934` | `PAGE` / 1 ch | **163 B** | 162 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | Used by `0005` (`0x79e9e0`); 0 globals |

*Combined batch83 footprint (27 functions = 25 main + 2 helpers): **7,301 B `.pdata` / 7,274 B manifest native** (2 exports: 73 B `.pdata` / 71 B native; 23 internal: 6,902 B `.pdata` / 6,879 B native; 2 helpers: 326 B `.pdata` / 324 B native).*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch (4 main + 1 helper = 5 total)
1. `NT-BATCH83-0005` — `0x79e9e0` `sub_14079e9e0` (**`argc = 11`**; frame depth `0x38` bytes below `entry_rsp` from 1 push `rdi` + `sub rsp, 0x30`):
   - `cl = mask_flags: u8`, `edx = desired_access: u32`, `r8d = ace_mask: u32`, `r9 = entries: *mut Entry48`.
   - Stack args: `entry_count: u32` at `[rsp+0x60]` (`entry_rsp+0x28`), `propagate: u8` at `[rsp+0x68]` (`entry_rsp+0x30`), `idx: u32` at `[rsp+0x70]` (`entry_rsp+0x38`), `state_arr: *const i32` at `[rsp+0x78]` (`entry_rsp+0x40`), `extra_mask_arr: *const u32` at `[rsp+0x80]` (`entry_rsp+0x48`), `out_allow_hit: *mut u8` at `[rsp+0x88]` (`entry_rsp+0x50`), `out_deny_hit: *mut u8` at `[rsp+0x90]` (`entry_rsp+0x58`).
2. `NT-BATCH83-0006` — `0x5483a0` `sub_1405483a0` (**`argc = 5`**; frame depth `0x20` bytes below `entry_rsp` from 4 pushes `r12..r15`):
   - `ecx = filter_id: u32`, `edx = req_mask: u32`, `r8d = excl_mask: u32`, `r9d = any_mask: u32`.
   - Stack arg: `flags: u32` at `[rsp+0x48]` (`entry_rsp+0x28`).
3. `NT-BATCH83-0013` — `0x6a56a0` `sub_1406a56a0` (**`argc = 6`**; frame depth `0x28` bytes below `entry_rsp` from 1 push `rdi` + `sub rsp, 0x20`):
   - `rcx = ctx: *mut WindowCtx`, `rdx = src_buf: *const u8`, `r8d = src_len: i32`, `r9d = expected_out_len: i32`.
   - Stack args: `dst_buf: *mut u8` at `[rsp+0x50]` (`entry_rsp+0x28`), `dst_len: i32` at `[rsp+0x58]` (`entry_rsp+0x30`).
4. `NT-BATCH83-0015` — `0x5ec998` `sub_1405ec998` (**`argc = 8`**; frame depth `0x08` bytes below `entry_rsp` from 1 push `r14`; `r8`, `r9`, `arg5`, `arg6` unused):
   - `rcx = image_base: *mut u8`, `rdx = fixup_table: *const FixupTableHeader`, `r8 = unused`, `r9 = unused`.
   - Stack args: `arg5 = unused` (`entry_rsp+0x28`), `arg6 = unused` (`entry_rsp+0x30`), `old_base: u64` at `[rsp+0x40]` (`entry_rsp+0x38`), `new_base: u64` at `[rsp+0x48]` (`entry_rsp+0x40`).
5. `NT-BATCH83-H02` — `0x79e934` `sub_14079e934` (**`argc = 6`**; frame depth `0x00` bytes below `entry_rsp` — saves `rbx, rbp, rsi, rdi` in home space `[rsp+0x08..0x20]`):
   - `rcx = entries: *mut Entry48`, `edx = count: u32`, `r8 = state_arr: *const i32`, `r9d = start_idx: u32`.
   - Stack args: `out_a: *mut u8` at `[rsp+0x28]` (`entry_rsp+0x28`), `out_b: *mut u8` at `[rsp+0x30]` (`entry_rsp+0x30`).

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Manifest Callees (all 5 already in `/tmp/pn_fast915_manifest.tsv`)

| RVA | In `pn_fast915` | Contract / Notes | Used By |
|---|---|---|---|
| `0x385af0` | **Yes** (`RtlClearBits`) | `RtlClearBits(header: *mut RTL_BITMAP, start: u32, count: u32)`. Clears `count` contiguous bits starting at `start`. | `0021` |
| `0x3f38e0` | **Yes** (`RtlFindSetBits`) | `RtlFindSetBits(header: *const RTL_BITMAP, count: u32, hint: u32) -> u32`. Returns starting index or `0xFFFFFFFF` if none found. | `0021` |
| `0x6a5818` | **Yes** (`sub_1406a5818`) | `sub_1406a5818(ctx: *mut WindowCtx)`. Advances compression/decompression window using bounds initialized by `0013`. | `0013` |
| `0x6c3910` | **Yes** (`memcmp`) | `memcmp(a: *const u8, b: *const u8, len: usize) -> i32`. Returns `0` when all `len` bytes match. | `0003` |
| `0x83b340` | **Yes** (`sub_14083b340`) | `sub_14083b340(graph: *const NodeGraph, mode: u32, key: i16, out_index: *mut i16) -> i32` (`NTSTATUS`). Resolves a link slot target key (`node.slot_targets[s]`); returns `>= 0` on success. | `0004`, `0007` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Storage / Initial Value | Type / Meaning | Used By |
|---|---|---|---|---|
| `0xb00940` | `PAGE` | File-backed: ASCII `"1-2-3 Preloader\0"` (16 B) | `[u8; 16]` — Lotus 1-2-3 preloader signature literal (first 15 bytes compared). | `0003` |
| `0xb00950` | `PAGE` | File-backed: ASCII `"Copyright (C) Rational Systems, Inc.\0"` (37 B) | `[u8; 37]` — Rational Systems DOS/4G extender signature literal (first 36 bytes compared). | `0003` |
| `0xe2d838` | `.data` | BSS (`0`, runtime-init) | `u32` — Last NE/LE rejection reason code (`0x3c`..`0x45`, i.e., `60`..`69`). | `0003` |
| `0xf21130` | `.data` | BSS (`0`, runtime-init) | `u16` — Secondary entry count for table at `0xf21150`. | `0022` |
| `0xf21150` | `.data` | BSS (`0`, runtime-init) | `*mut Entry24` — Secondary descriptor array (stride `0x18`; `+0x02: u16 group_idx`, `+0x05: u8 flags`). | `0022` |
| `0xfc3760` | `.data` | BSS (`0`, runtime-init) | `LIST_ENTRY` — Doubly-linked list head of candidate nodes (sentinel address `0x140fc3760`). | `0006` |
| `0xfc377c` | `.data` | BSS (`0`, runtime-init) | `u32` — Enable flag / count; `0` causes immediate `NULL` return. | `0006` |
| `0xfc5000` | `ALMOSTRO` | File-backed: `0x0001` | `u16` — Primary group/node count in table `0xfcf6c0`. | `0022` |
| `0xfc6ae0` | `ALMOSTRO` | File-backed: `0x00000000` | `u32` — Time/quantum scale factor (100ns units; runtime-initialized). | `0012` |
| `0xfc8c80` | `ALMOSTRO` | BSS (`0`, runtime-init) | `[*const NodeDesc; ...]` — Node descriptor pointer table indexed by `u32` slot at `[ctx+0x60]`. | `0012` |
| `0xfcf6c0` | `CACHEALI` | File-backed: `0x0000000000000000` | `[*mut GroupDesc; ...]` — Group descriptor pointer array (`+0x0a: u8 flags`, bit `1` = mask `0x02`). | `0022` |

### 2.3 Verified Status & Constant Values (`official` `[MS-ERREF]` / `target-binary-fact`)

| Constant | Hex Value | Official Meaning | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | Operation completed successfully. | `0004`, `0007`, `0009`, `0011`, `0015`, `0018`, `0020`, `0021` |
| `STATUS_UNSUCCESSFUL` | `0xC0000001` | Graph node has fewer than 1 valid active link (or invalid link target flagged). | `0004`, `0007` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | Output buffer overflow (Base64), unsupported checksum selector, or `NULL` key/out pointer. | `0009`, `0011`, `0020` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | Destination buffer lacks 4 bytes (CRC-32C) or 8 bytes (CRC-64) after 8-byte alignment. | `0011` |
| `STATUS_INVALID_IMAGE_FORMAT` | `0xC000007B` | Malformed fixup header, overflow, unaligned block, or page offset `>= 0x1000`. | `0015` |
| `STATUS_DISK_FULL` | `0xC000007F` | Fewer than `needed` set bits remain across the XOR-accumulated bitmap. | `0021` |
| `STATUS_NOT_SUPPORTED` | `0xC00000BB` | Unsupported fixup table version (`!= 1`). | `0015` |
| `STATUS_INTERNAL_DB_CORRUPTION` | `0xC00000E4` | Cross-reference table index or offset/length bounds check failed. | `0018` |
| `STATUS_INVALID_IMAGE_NE_FORMAT` | `0xC000011B` | NE image rejected as OS/2 / unknown / 1-2-3 Preloader mismatch. | `0003` |
| `STATUS_INVALID_IMAGE_PROTECT` | `0xC0000130` | Protected-mode 16-bit/DOS-extender/LE/non-NE image format rejected. | `0003` |
| `STATUS_INVALID_IMAGE_WIN_16` | `0xC0000131` | NE image classified as 16-bit Windows executable. | `0003` |

---

## 3. Detailed Behavioral Specifications — Main 25 Functions

### `NT-BATCH83-0001` — `PoGetSystemWake` (`0x4ad5e0`, `.text`, 37 B `.pdata`)
- **Evidence:** `official` (WDK `PoGetSystemWake(PIRP Irp) -> BOOLEAN`) / `decompiler-derived`.
- **Signature:** `PoGetSystemWake(irp: *const u8) -> u8` (`0` or non-zero byte).
- **Behavior:**
  1. Sign-extend the 8-bit `CurrentLocation` field at `irp + 0x42` (`i8`) to 64 bits.
  2. Locate the current stack entry pointer at `stack = *(irp + 0xc8 + 0x48 * current_location)` (table base `irp + 0xc8`, entry stride `0x48` = 72 bytes).
  3. Read `major_fn = *(u8*)(stack + 0xb8)`. If `major_fn != 0`, return `0`.
  4. Otherwise return `*(u8*)(stack + 0xf0)`.
- **Edge cases:** No `NULL` check on `irp` or `stack`; `current_location` is sign-extended (`movsx`), preserving negative values faithfully.
- **Test vectors:**
  - `current_location = 0`, `*(irp+0xc8) = s`, `s[0xb8] = 0`, `s[0xf0] = 1` -> `1`.
  - Same with `s[0xb8] = 2` -> `0`.
  - `current_location = 1`, `*(irp+0x110) = s`, `s[0xb8] = 0`, `s[0xf0] = 0x05` -> `0x05` (exact byte returned, not normalized to `1`).

### `NT-BATCH83-0002` — `PoGetThermalRequestSupport` (`0x703c60`, `PAGE`, 36 B `.pdata`)
- **Evidence:** `official` (WDK `PoGetThermalRequestSupport(PVOID ThermalRequest, PO_THERMAL_REQUEST_TYPE Type) -> BOOLEAN`) / `decompiler-derived`.
- **Signature:** `PoGetThermalRequestSupport(req: *const u8, req_type: u32) -> u8`.
- **Behavior:**
  1. Read `ops = *(const u8**)(req + 0x20)`.
  2. If `req_type == 0`: return `1` if `*(u64*)(ops + 0x88) != 0`, else `0`.
  3. If `req_type == 1`: return `1` if `*(u64*)(ops + 0x80) != 0`, else `0`.
  4. For any other `req_type`: return `0`.
- **Test vectors:**
  - `req_type = 0`, `ops[0x88] = 0x1000`, `ops[0x80] = 0` -> `1`.
  - `req_type = 1`, `ops[0x88] = 0x1000`, `ops[0x80] = 0` -> `0`.
  - `req_type = 2`, both non-zero -> `0`.

### `NT-BATCH83-0003` — `sub_140970d88` (`0x970d88`, `PAGE`, 563 B `.pdata`) — 16-Bit NE/LE Executable Classifier
- **Evidence:** `decompiler-derived`; `official` (`[MS-ERREF]` statuses); `target-binary-fact` (globals `0xb00940`, `0xb00950`, `0xe2d838`).
- **Signature:** `sub_140970d88(ext_hdr: *const u8, mz_hdr: *const u8, ext_hdr_len: usize) -> i32` (`NTSTATUS`).
- **Side effect:** Always stores a diagnostic reason code (`0x3c`..`0x45`) into global `u32` at `0xe2d838` before returning.
- **Classification order (exact):**
  1. Read `sig = *(u16*)(ext_hdr + 0x00)`.
  2. **Non-NE (`sig != 0x454e`, `"NE"`):**
     - If `sig == 0x454c` (`"LE"`): store `0x44` to `0xe2d838`, return `STATUS_INVALID_IMAGE_PROTECT` (`0xC0000130`).
     - Otherwise: store `0x45` to `0xe2d838`, return `STATUS_INVALID_IMAGE_PROTECT` (`0xC0000130`).
  3. **NE signature (`sig == 0x454e`):**
     - Call `H01` (`0x7fa9c0`, `ext_hdr`, `ext_hdr_len`) to check for `"DOSCALLS"` in the NE module reference table.
     - Read `target_os = *(u8*)(ext_hdr + 0x36)`.
     - If `H01` returns `0` **and** (`target_os == 2` **or** (`target_os == 0` and `(((*(u16*)(ext_hdr + 0x3e) & 0xff00) - 0x0200) & 0xfeff) == 0`, i.e., high byte of `ne_expver` is `0x02` or `0x03`)):
       - Store `0x3c` to `0xe2d838`, return `STATUS_INVALID_IMAGE_WIN_16` (`0xC0000131`).
     - If `target_os == 5` **or** `*(u16*)(ext_hdr + 0x04) == *(u16*)(ext_hdr + 0x2a)` (`ne_enttab == ne_imptab`):
       - Store `0x3d` to `0xe2d838`, return `STATUS_INVALID_IMAGE_PROTECT` (`0xC0000130`).
     - If `target_os == 1` **and** 6 bytes at `mz_hdr + 0x200` equal ASCII `"16STUB"` (`0x54533631`, `0x4255`):
       - Store `0x3e` to `0xe2d838`, return `STATUS_INVALID_IMAGE_PROTECT` (`0xC0000130`).
     - Compute `hdr_off = (*(u16*)(mz_hdr + 0x08)) << 4` (MZ paragraph header size in bytes).
     - If `hdr_off <= 0xfc6` and 24 bytes at `mz_hdr + hdr_off + 0x18` equal `"Phar Lap Software, Inc.\0"` (three little-endian `u64` comparisons: `0x70614c2072616850`, `0x72617774666f5320`, `0x002e636e49202c65`):
       - Read `tag = *(u16*)(mz_hdr + hdr_off + 0x38)`. If `tag` is `0x4b50` (`"PK"`), `0x4f50` (`"PO"`), or `0x5650` (`"PV"`):
         - Store `0x3f` to `0xe2d838`, return `STATUS_INVALID_IMAGE_PROTECT` (`0xC0000130`).
     - If `hdr_off + 0x32 <= 0x1000`: read `sub_off = *(u16*)(mz_hdr + hdr_off + 0x30)`. If `hdr_off + sub_off <= 0xfdc` and `memcmp(mz_hdr + hdr_off + sub_off, "Copyright (C) Rational Systems, Inc.", 0x24) == 0`:
       - Store `0x40` to `0xe2d838`, return `STATUS_INVALID_IMAGE_PROTECT` (`0xC0000130`).
     - Read `ne_nrestab = *(u32*)(ext_hdr + 0x2c)` and `e_lfanew = *(u32*)(mz_hdr + 0x3c)`.
     - If `ne_nrestab <= e_lfanew`:
       - Store `0x41` to `0xe2d838`, return `STATUS_INVALID_IMAGE_NE_FORMAT` (`0xC000011B`).
     - Compute `delta = (i64)(i32)(ne_nrestab - e_lfanew)` (32-bit unsigned difference sign-extended to 64 bits). If `delta + 0x10 > delta` (no unsigned overflow) and `delta + 0x10 < ext_hdr_len` and `memcmp(ext_hdr + delta + 1, "1-2-3 Preloader", 0x0f) == 0`:
       - Store `0x42` to `0xe2d838`, return `STATUS_INVALID_IMAGE_PROTECT` (`0xC0000130`).
     - Otherwise: store `0x43` to `0xe2d838`, return `STATUS_INVALID_IMAGE_NE_FORMAT` (`0xC000011B`).
- **Quirk (`QUIRK-NE-01`):** `ne_nrestab - e_lfanew` is evaluated in 32-bit unsigned arithmetic and then **sign-extended** to 64 bits before checking `delta + 0x10 > delta && delta + 0x10 < ext_hdr_len`, so differences `>= 0x80000000` wrap negative and safely fail the unsigned `< ext_hdr_len` check.
- **Test vectors:**
  - `sig = 0x454c` -> `STATUS_INVALID_IMAGE_PROTECT`, `[0xe2d838] = 0x44`.
  - `sig = 0x5a4d` -> `STATUS_INVALID_IMAGE_PROTECT`, `[0xe2d838] = 0x45`.
  - `sig = 0x454e`, `target_os = 2`, `cmod = 0` -> `STATUS_INVALID_IMAGE_WIN_16`, `[0xe2d838] = 0x3c`.
  - `sig = 0x454e`, `target_os = 0`, `ne_expver = 0x0300`, `cmod = 0` -> `STATUS_INVALID_IMAGE_WIN_16`, `[0xe2d838] = 0x3c`.
  - `sig = 0x454e`, `target_os = 5` -> `STATUS_INVALID_IMAGE_PROTECT`, `[0xe2d838] = 0x3d`.
  - `sig = 0x454e`, `target_os = 1`, `mz_hdr+0x200 = "16STUB"` -> `STATUS_INVALID_IMAGE_PROTECT`, `[0xe2d838] = 0x3e`.

### `NT-BATCH83-0004` — `sub_14083db64` (`0x83db64`, `PAGE`, 548 B `.pdata`) — 2-Bit Packed Node-Link Graph Resolver (4 Slots)
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_14083db64(ctx: *mut GraphCtx, node_idx: i32) -> i32` (`NTSTATUS`).
- **Structure layout:**
  - `GraphCtx+0x18`: `*const NodeGraph` (`+0x06: u16 node_count`, `+0x10: *mut Node28 nodes`).
  - `Node28` (stride `0x1c` = 28 bytes): `+0x00: u16 flags` (`0x0004` = invalid/poisoned, `0x1000` = error-marked, `(flags & 0x1820) == 0x0820` = active/valid), `+0x04: u16 fwd_link`, `+0x06: i16 alt_link`, `+0x08: u16 slot_states` (4 packed 2-bit fields, slot `s` at bits `2s..2s+1`), `+0x0c: [i16; 4] slot_targets`.
- **Behavior:**
  1. Let `node = &nodes[node_idx]`, `valid_count = 0`.
  2. Loop `s = 0..4` (`bit_shift = 2 * s`):
     - Re-read `states = node.slot_states`; extract `st = (states >> bit_shift) & 3`.
     - `st == 0`: skip slot.
     - `st == 2` (direct index): let `t = node.slot_targets[s]` (`i16`).
       - If `t < 0 || t >= graph.node_count || t == node_idx`: clear 2-bit field in `node.slot_states`, set `node.slot_targets[s] = 0`.
       - Else let `tn = &nodes[t]`:
         - If `tn.flags & 0x0004 != 0`: **abort loop immediately**, set `node.flags |= 0x1000`, return `STATUS_UNSUCCESSFUL` (`0xC0000001`).
         - Else if `(tn.flags & 0x1820) == 0x0820`: `valid_count += 1`.
         - Else if `tn.fwd_link != 0`: replace 2-bit field with `1` (keep state 1), set `node.slot_targets[s] = tn.fwd_link`.
         - Else if `tn.alt_link > 0`: replace 2-bit field with `3`, set `node.slot_targets[s] = tn.alt_link`.
         - Else: clear 2-bit field to `0`, set `node.slot_targets[s] = 0`.
     - `st == 1` or `st == 3` (indirect resolve): initialize `resolved: i16 = -1`, call `sub_14083b340(graph, st, node.slot_targets[s], &resolved)` (`arg3` sign-extended to 64-bit).
       - If call returns `< 0`, or `resolved < 0`, or `resolved >= graph.node_count`, or `resolved == node_idx`: clear 2-bit field to `0`.
       - Else let `tn = &nodes[resolved]`:
         - If `(tn.flags & 0x0004) != 0` or `(tn.flags & 0x1820) != 0x0820`: clear 2-bit field to `0`.
         - Else: set 2-bit field to `2`, set `node.slot_targets[s] = resolved`, `valid_count += 1`.
  3. After loop: if `valid_count >= 1`, return `STATUS_SUCCESS` (`0`). Else set `node.flags |= 0x1000` and return `STATUS_UNSUCCESSFUL` (`0xC0000001`).
- **Quirk (`QUIRK-GRAPH-01`):** For `st == 2`, when `tn.fwd_link != 0`, the routine clears the 2-bit slot mask and sets the low bit (`1 << shift`, i.e., state `01` = `1`). For `st == 1/3`, a poisoned target (`flags & 4`) clears the slot instead of immediately aborting the node.
- **Test vectors:**
  - Node with 4 slots all `0` -> sets `node.flags |= 0x1000`, returns `STATUS_UNSUCCESSFUL`.
  - Node with slot 0 state `2` pointing to active valid node `(flags = 0x0820)` -> `valid_count = 1`, returns `STATUS_SUCCESS`.
  - Node with slot 0 state `2` pointing to poisoned node `(flags = 0x0004)` -> aborts immediately, sets `node.flags |= 0x1000`, returns `STATUS_UNSUCCESSFUL`.

### `NT-BATCH83-0005` — `sub_14079e9e0` (`0x79e9e0`, `PAGE`, 346 B `.pdata`, **`GT4`: `argc = 11`**) — Access-Check ACE Match & Propagation
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_14079e9e0(mask_flags: u8, desired_access: u32, ace_mask: u32, entries: *mut Entry48, entry_count: u32, propagate: u8, idx: u32, state_arr: *const i32, extra_mask_arr: *const u32, out_allow_hit: *mut u8, out_deny_hit: *mut u8)` (`void`).
- **Stack frame:** `push rdi; sub rsp, 0x30` (depth `0x38`); stack args at `[rsp+0x60..0x90]` (`entry_rsp+0x28..0x58`).
- **Entry48 layout (stride `0x30` = 48 bytes):** `+0x00: u16 level`, `+0x02: u16 hit_flags` (always read/updated with **16-bit `u16`** OR semantics in both `0x79e9e0` and `0x79e934`).
- **Behavior:**
  1. Compute `inherit_flag: u8 = 0`: if bit 25 (`0x02000000`, `MAXIMUM_ALLOWED` / special flag) is set in `ace_mask`:
     - `inherit_flag = 0x40` if `state_arr[idx] >= 0`, else `0x80`.
  2. Compute `effective_mask = ace_mask | extra_mask_arr[idx]`.
  3. **If `(desired_access & effective_mask) != 0`:**
     - If `(mask_flags & 0x40) != 0` **and** `state_arr[idx] >= 0`:
       - `*out_allow_hit = 1` (**written unconditionally, even when `entry_count == 0`**).
       - If `entry_count != 0`: `entries[idx].hit_flags |= 1` (`u16` at `+0x02`); if `propagate != 0`, call `H02(entries, entry_count, state_arr, idx, out_allow_hit, out_deny_hit)`.
     - Else if `(mask_flags & 0x80) != 0` **and** `state_arr[idx] < 0`:
       - `*out_deny_hit = 1` (**written unconditionally, even when `entry_count == 0`**).
       - If `entry_count != 0`: `entries[idx].hit_flags |= 2` (`u16` at `+0x02`); if `propagate != 0`, call `H02(entries, entry_count, state_arr, idx, out_deny_hit, out_allow_hit)` (note reversed output pointers!).
  4. **Else (`(desired_access & effective_mask) == 0`):**
     - If `(mask_flags & inherit_flag) != 0`:
       - If `inherit_flag == 0x80`: `*out_deny_hit = 1` (**unconditional, even when `entry_count == 0`**); if `entry_count != 0`, `entries[idx].hit_flags |= 2` (`u16` at `+0x02`).
       - Else: `*out_allow_hit = 1` (**unconditional, even when `entry_count == 0`**); if `entry_count != 0`, `entries[idx].hit_flags |= 1` (`u16` at `+0x02`).
     - Note: `H02` is **not** called in the `else` branch.
- **Note:** `entry_count` (`arg5`, `[rsp+0x60]`) serves double duty: `0` disables updating `hit_flags` and skips `H02` (while still writing `*out_allow_hit`/`*out_deny_hit = 1`); non-zero enables updating `hit_flags` and supplies the `count` bound to `H02`.

### `NT-BATCH83-0006` — `sub_1405483a0` (`0x5483a0`, `.text`, 314 B `.pdata`, **`GT4`: `argc = 5`**) — Filtered Intrusive-List Best-Entry Selector
- **Evidence:** `decompiler-derived`; `target-binary-fact` (globals `0xfc3760`, `0xfc377c`).
- **Signature:** `sub_1405483a0(filter_id: u32, req_mask: u32, excl_mask: u32, any_mask: u32, flags: u32) -> *mut ListNode`.
- **Stack frame:** `push r12..r15` (depth `0x20`); stack arg `flags` at `[rsp+0x48]` (`entry_rsp+0x28`).
- **Node layout:** `+0x00: *mut ListNode flink`, `+0xb8: u32 state_flags` (bit `0` = `0x01`, bit `2` = `0x04`, bit `8` = `0x100`), `+0xc0: u64 score`, `+0xe0: u32 attr_mask`, `+0xe4: u32 id`.
- **Behavior:**
  1. If `*(u32*)0xfc377c == 0`, return `NULL`.
  2. Walk forward from `*(ListNode**)0xfc3760` until pointer equals sentinel `&0xfc3760`. Keep `best = NULL`.
  3. Skip a node if **any** of the following hold:
     - `(flags & 0x04) != 0` and `(node.state_flags & 0x100) != 0`;
     - `(node.state_flags & 0x01) != 0`;
     - `(flags & 0x01) == 0` and `(node.state_flags & 0x04) != 0`;
     - `filter_id != 0` and `node.id != filter_id`;
     - `(node.attr_mask & req_mask) != req_mask`;
     - `(node.attr_mask & excl_mask) != 0`;
     - `any_mask != 0` and `(node.attr_mask & any_mask) == 0`.
  4. Selection rule:
     - If `best == NULL`: `best = node`.
     - Else if `(flags & 0x02) != 0`: replace `best = node` iff `node.score < best.score` (strict unsigned `<`).
     - Else: replace `best = node` iff `node.score > best.score` (strict unsigned `>`).
  5. After loop: if `(flags & 0x04) != 0` and `best != NULL`, set bit 8 (`best.state_flags |= 0x100`).
  6. Return `best`.

### `NT-BATCH83-0007` — `sub_14083dd90` (`0x83dd90`, `PAGE`, 306 B `.pdata`) — 2-Bit Node-Link Revalidator & Repair
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_14083dd90(ctx: *mut GraphCtx, node_idx: i32) -> i32` (`NTSTATUS`).
- **Behavior:** Uses the same `GraphCtx` and `Node28` layouts as `NT-BATCH83-0004`.
  1. Let `node = &nodes[node_idx]`, `valid_count = 0`.
  2. Loop `s = 0..4` (`bit_shift = 2 * s`):
     - Re-read `states = node.slot_states`; extract `st = (states >> bit_shift) & 3`.
     - `st == 0`: skip.
     - `st == 2`: if `node.slot_targets[s] == node_idx` (self-loop), clear the 2-bit field to `0`; else `valid_count += 1`.
     - `st == 1` or `st == 3`: initialize `resolved: i16 = -1`, call `sub_14083b340(graph, st, node.slot_targets[s], &resolved)` (`arg3` sign-extended to `i32` in the low 32 bits, zero-extended to 64 bits).
       - If call returns `< 0`: increment `valid_count += 1` (preserve unresolved slot as-is).
       - Else if `0 <= resolved < graph.node_count` and `resolved != node_idx`:
         - Increment `valid_count += 1`.
         - If `(nodes[resolved].flags & 0x0001) != 0`: update 2-bit field to `2` and set `node.slot_targets[s] = resolved`.
  3. After loop: if `valid_count >= 1`, return `STATUS_SUCCESS` (`0`); else set `node.flags |= 0x1000` and return `STATUS_UNSUCCESSFUL` (`0xC0000001`).

### `NT-BATCH83-0008` — `sub_1404b990c` (`0x4b990c`, `.text`, 294 B `.pdata`) — Tagged Error-Record Section Validator
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_1404b990c(rec: *const u8, offset: u32, out_aligned_size: *mut u32) -> u32` (returns section type `1..20` or `0` on failure).
- **Behavior:**
  1. Always initialize `*out_aligned_size = 0`.
  2. Read `total_len = *(u32*)(rec + 0x00)`. If `total_len == 0`, return `0`.
  3. Require `offset >= 0x48` and `(u64)offset < (u64)total_len - 4` (if `total_len < 4`, note wrapping `(u64)(total_len - 4)` under 32-bit `lea rax, [r11 - 4]` — exact behavior when `total_len >= 4`: `offset < total_len - 4`).
  4. Read `tag = *(u32*)(rec + offset)`. Let `sig = tag & 0xff000000`, `size_lo = tag & 0xffff`.
  5. **If `sig == 0x90000000`:** section type = `15`, raw size = `size_lo`, minimum required size = `8`.
  6. **Else if `sig == 0xc0000000`:** section type = `(tag >> 16) & 0xff`. Require minimum size by type:
     - Types `1`, `2`: require `(u64)offset < total_len - 8`; raw size = `*(u16*)(rec + offset + 4)`, min = `0x20` (32).
     - Types `3`, `4`: require `(u64)offset < total_len - 8`; raw size = `*(u16*)(rec + offset + 4)`, min = `0x18` (24).
     - Types `10`, `11`, `20`: raw size = `size_lo`, min = `0x30` (48).
     - Types `13`, `18`, `19`: raw size = `size_lo`, min = `0x50` (80).
     - Types `16`, `17`: require `(u64)offset < total_len - 8`; raw size = `*(u16*)(rec + offset + 4)`, min = `0x10` (16).
     - All other types: return `0`.
  7. **Else:** return `0`.
  8. If `raw_size < min_size`, return `0`.
  9. Round up: `aligned = (raw_size + 7) & !7`.
  10. Require `aligned < total_len` and `(u32)(aligned + offset) <= total_len`.
  11. Store `*out_aligned_size = aligned` and return section type.
- **Test vectors:**
  - `total_len = 0x100`, `offset = 0x48`, `tag = 0x90000009` -> returns `15`, `*out_aligned_size = 16`.
  - `total_len = 0x100`, `offset = 0x44`, `tag = 0x90000009` -> returns `0`, `*out_aligned_size = 0`.
  - `total_len = 0x100`, `offset = 0x48`, `tag = 0xc00a002f` (type 10, size 47 < 48) -> returns `0`.
  - `total_len = 0x100`, `offset = 0x48`, `tag = 0xc00a0031` (type 10, size 49 >= 48) -> returns `10`, `*out_aligned_size = 56`.

### `NT-BATCH83-0009` — `sub_140834fec` (`0x834fec`, `PAGE`, 291 B `.pdata`) — RFC 4648 Base64 Decoder
- **Evidence:** `decompiler-derived`; `official` (`NTSTATUS`).
- **Signature:** `sub_140834fec(src: *const u8, src_len: u32, dst: *mut u8, in_out_len: *mut u32) -> i32` (`NTSTATUS`).
- **Behavior:**
  1. Let `end = src + src_len`, `written = 0`, `overflow = false`.
  2. While `src < end` and `*src != 0`:
     - Read up to 4 valid Base64 characters (`A-Z` -> `0..25`, `a-z` -> `26..51`, `0-9` -> `52..61`, `+` -> `62`, `/` -> `63`), accumulating into 24-bit `acc = (acc << 6) | val` and `bits += 6`.
     - Any non-Base64 byte (including `=`, whitespace, **and `0x00` inside an incomplete quantum!**) advances `src` by 1 and is skipped without incrementing the valid-character count.
     - Let `nbytes = bits >> 3` (`0`, `1`, `2`, or `3`).
     - If `!overflow` and `written + nbytes > *in_out_len`, set `overflow = true`.
     - Left-align `acc <<= (24 - bits)`.
     - For each of `nbytes`: increment `written += 1`; if `!overflow`, write `(acc >> 16) as u8` to `*dst++`; shift `acc <<= 8`.
  3. Store `*in_out_len = written` (total decoded byte count even on overflow).
  4. Return `STATUS_INVALID_PARAMETER` (`0xC000000D`) if `overflow`, else `STATUS_SUCCESS` (`0`).
- **Quirk (`QUIRK-B64-01`):** NUL termination (`*src == 0`) is checked **only** at the top of each 4-character quantum, not inside the inner character loop. If a NUL byte appears mid-quantum followed by more Base64 characters within `src_len`, the NUL is skipped like padding.
- **Test vectors (Python-verified):**
  - `"TWFu"`, `max_out = 32` -> `STATUS_SUCCESS`, `out = b"Man"`, `len = 3`.
  - `"TWE="`, `max_out = 32` -> `STATUS_SUCCESS`, `out = b"Ma"`, `len = 2`.
  - `"TQ=="`, `max_out = 32` -> `STATUS_SUCCESS`, `out = b"M"`, `len = 1`.
  - `"aGVsbG8gd29ybGQ="`, `max_out = 32` -> `STATUS_SUCCESS`, `out = b"hello world"`, `len = 11`.
  - `"AA\x00TWFu"`, `max_out = 32` -> `STATUS_SUCCESS`, `out = b"\x00\x04\xd6\x16"`, `len = 4` (demonstrates `QUIRK-B64-01`).
  - `"TWFu"`, `max_out = 2` -> `STATUS_INVALID_PARAMETER`, `*in_out_len = 3` (no bytes written).

### `NT-BATCH83-0010` — `sub_14065fb48` (`0x65fb48`, `.text`, 285 B `.pdata`) — Case-Insensitive ASCII-to-UTF-16 Hash-Table Binary Search
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_14065fb48(table: *const HashTableHdr, query_ascii: *const u8, query_len: u16) -> *const Entry24`.
- **Table layout:**
  - `HashTableHdr`: `+0x0c: i32 hash_count`, `+0x10: u32 entries_off`, `+0x14: u32 hashes_off`, `+0x18: u32 hash_mul`.
  - `HashBucket` (stride `8` bytes at `table + hashes_off`): `+0x00: u32 hash`, `+0x04: u32 entry_idx`.
  - `Entry24` (stride `0x18` = 24 bytes at `table + entries_off`): `+0x04: u32 name_off` (UTF-16LE bytes relative to `table`), `+0x0c: u32 name_byte_len` (char count = `name_byte_len >> 1`).
- **Behavior:**
  1. Compute `h: u32 = 0`. For each byte `b` in `query_ascii[0..query_len]`:
     - If `0x41 <= b <= 0x5a`, lowercase `b += 0x20`.
     - Sign-extend `b` (`i8` -> `i32`) and update `h = h.wrapping_mul(table.hash_mul).wrapping_add(b as i32 as u32)`.
  2. Binary-search `hashes[0..table.hash_count - 1]` (signed `lo`/`hi`, `mid = (lo + hi) >> 1` arithmetic shift) for exact unsigned `u32` match against `h`.
  3. If not found, return `NULL`.
  4. Compute `entry = table + entries_off + entry_idx * 24`.
  5. Compare `query_ascii[0..query_len]` against the **low byte** of each UTF-16LE code unit in `entry.name[0..(entry.name_byte_len >> 1)]` (ASCII-lowercasing both bytes if `0x41..=0x5a`).
  6. If both lengths are exhausted with all bytes equal, return `entry`; otherwise return `NULL`.
- **Quirk (`QUIRK-HASH-01`):** Only the low byte of each UTF-16LE code unit is read (single-byte load at stride 2); high bytes are ignored.
- **Test vectors (Python-verified):**
  - `hash_mul = 31`, `"NtOpenFile"` -> `h = 0x0884ce8c`.
  - `hash_mul = 31`, `"ntopenfile"` -> `h = 0x0884ce8c`.
  - `hash_mul = 31`, `""` -> `h = 0x00000000`.

### `NT-BATCH83-0011` — `sub_1407962f4` (`0x7962f4`, `PAGE`, 285 B `.pdata`) — CRC-32C / CRC-64 Bit-Serial Appender
- **Evidence:** `decompiler-derived`; `official` (`NTSTATUS`).
- **Signature:** `sub_1407962f4(hdr: *const u16, src_span: *const ByteSpan, dst: *mut BitCursor) -> i32` (`NTSTATUS`).
- **Layouts:**
  - `ByteSpan` (16 B): `+0x00: *const u8 data`, `+0x0c: u32 len`.
  - `BitCursor` (16 B): `+0x00: *mut u8 buf`, `+0x08: u32 bit_pos`, `+0x0c: u32 bit_cap`.
- **Behavior:**
  1. Align `dst.bit_pos` up to the next multiple of 8 bits (if `bit_pos & 7 != 0`, set `bit_pos = (bit_pos & !7) + 8` and write back to `dst.bit_pos` **before** checking capacity).
  2. Read selector `mode = (*hdr >> 14) & 1`.
  3. **If `mode == 1` (CRC-32C / Castagnoli):**
     - Require `bit_pos + 32 <= dst.bit_cap`, else return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
     - Compute reflected CRC-32C over `src_span.data[0..src_span.len]` with init `0xFFFFFFFF`, polynomial `0x82F63B78`, final XOR `0xFFFFFFFF`.
     - Write `u32` (little-endian) at `dst.buf + (bit_pos >> 3)` and advance `dst.bit_pos = bit_pos + 32`.
  4. **If `mode == 0` (CRC-64 / NVME):**
     - Require `bit_pos + 64 <= dst.bit_cap`, else return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
     - Compute reflected CRC-64 over `src_span.data[0..src_span.len]` with init `0xFFFFFFFFFFFFFFFF`, polynomial `0x9A6C9329AC4BC9B5` (`-0x65936cd653b4364b` in signed 64-bit), final XOR `0xFFFFFFFFFFFFFFFF`.
     - Write `u64` (little-endian) at `dst.buf + (bit_pos >> 3)` and advance `dst.bit_pos = bit_pos + 64`.
  5. Return `STATUS_SUCCESS` (`0`).
- **Test vectors (Python-verified):**
  - CRC-32C (`mode = 1`): `""` -> `0x00000000`, `"123456789"` -> `0xe3069283`, `"abc"` -> `0x364b3fb7`.
  - CRC-64 (`mode = 0`): `""` -> `0x0000000000000000`, `"123456789"` -> `0xae8b14860a799888`, `"abc"` -> `0x05e5cabb3fc1faeb`.

### `NT-BATCH83-0012` — `sub_1405c4ed4` (`0x5c4ed4`, `.text`, 284 B `.pdata`) — Timer Load-Weighted Utilization Estimator
- **Evidence:** `decompiler-derived`; `target-binary-fact` (globals `0xfc6ae0`, `0xfc8c80`).
- **Signature:** `sub_1405c4ed4(ctx: *const u8) -> u32`.
- **Behavior:**
  1. Read `slot = *(u32*)(ctx + 0x60)`, look up `node = *(NodeDesc**)(0xfc8c80 + 8 * slot)`.
  2. If `(u32)(*(u32*)(node + 0x83ec) - *(u32*)(ctx + 0xe8)) > 1`, return `0`.
  3. Let `prod = (*(u32*)(node + 0x83a8)).wrapping_mul(*(u32*)0xfc6ae0)` (32-bit unsigned).
  4. Compute `q = floor(prod / 10)` (via fixed-point reciprocal multiplication).
  5. Compute:
     - `r11 = q >> 2` (64-bit)
     - `r9  = q >> 9` (64-bit)
     - `r10 = ((u64)(*(u32*)(node + 0x44)) * q * 3) >> 2` (64-bit)
     - `rax = r10 >> 3`
  6. Read 4 `u64` counters from `ctx`: `f0 = [ctx+0xf0]`, `f8 = [ctx+0xf8]`, `p100 = [ctx+0x100]`, `p108 = [ctx+0x108]`.
  7. If `f8 < r9 && f0 < rax && p108 < r9 && p100 < rax`, return `0`.
  8. Compute bit-scan shifts `s10 = 63 - bsr(r10)` and `s11 = 63 - bsr(r11)`. *(Note: caller must guarantee `r10 != 0 && r11 != 0`; `bsr(0)` is architecturally undefined.)*
  9. Sum four clamped normalized terms (wrapping `u32`):
     - `((min(p108, r11) << s11) >> 36)`
     - `+ ((min(p100, r10) << s10) >> 36)`
     - `+ ((min(f0, r10) << s10) >> 34)`
     - `+ ((min(f8, r11) << s11) >> 34)`
  10. Return the 32-bit sum.
- **Test vectors (Python-verified):**
  - `diff = 2` -> `0`.
  - All 4 counters `= 1` with `q = 1562500`, `h44 = 1000` -> `0`.
  - All 4 counters `= 10^12` (all clamped) -> `1732421875` (note: maximum clamped value depends only on `r10` and `r11` mantissa bits).

### `NT-BATCH83-0013` — `sub_1406a56a0` (`0x6a56a0`, `.text`, 284 B `.pdata`, **`GT4`: `argc = 6`**) — LZ Window State Initializer & Driver
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_1406a56a0(ctx: *mut WindowCtx, src_buf: *const u8, src_len: i32, expected_out_len: i32, dst_buf: *mut u8, dst_len: i32) -> i32`.
- **Stack frame:** `push rdi; sub rsp, 0x20` (depth `0x28`); stack args at `[rsp+0x50]` (`dst_buf`) and `[rsp+0x58]` (`dst_len`).
- **Validation order:**
  1. If `ctx == NULL` or `*(u32*)(ctx + 0x68) != 0x35dec0de`: return `-1`.
  2. If `dst_len == src_len`: return `expected_out_len`.
  3. If `dst_len > src_len || dst_len < 0 || src_len <= 8 || dst_len < 8`: return `-1`.
  4. If `src_len > 0x10000 || expected_out_len <= 0`: return `expected_out_len`.
- **Window setup & execution:**
  1. `ctx.src_end = src_buf + src_len` (`+0x00`).
  2. `ctx.src_start = src_buf` (`+0x08`).
  3. `ctx.out_end = src_buf + expected_out_len` (`+0x18`).
  4. `ctx.src_safe_end = (expected_out_len > 0x108) ? (ctx.out_end - 0x108) : src_buf` (`+0x10`).
  5. `dst_end = dst_buf + dst_len`; `ctx.dst_end = dst_end` (`+0x28`).
  6. `ctx.dst_limit_m1 = dst_end - 1` (`+0x40`); `ctx.dst_limit_m3 = dst_end - 3` (`+0x48`); `ctx.dst_limit_m1_dup = dst_end - 1` (`+0x50`).
  7. **Quirk (`QUIRK-LZ-01`):** Reads the **prior** `old_dst_start = ctx.dst_start` (`+0x30`) to compute `ctx.dst_safe_end = ((dst_end - old_dst_start) > 0xe8) ? (dst_end - 0xe8) : old_dst_start` (`+0x38`) **before** overwriting `ctx.dst_start = dst_buf` (`+0x30`).
  8. Clear `ctx.status_a = 0` (`+0x60`) and `ctx.status_b = 0` (`+0x64`), then call `sub_1406a5818(ctx)`.
  9. If `ctx.status_a == 0` or `ctx.out_cur > ctx.out_end` (`+0x20 > +0x18`): return `-1`.
  10. If `ctx.out_end == ctx.src_end` and `ctx.status_b == 0`: return `-1`.
  11. Otherwise return `expected_out_len`.

### `NT-BATCH83-0014` — `sub_140662a6c` (`0x662a6c`, `.text`, 280 B `.pdata`) — Serialized Record-Table Size Calculator
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_140662a6c(ctx: *mut SizeCtx) -> u32`.
- **Behavior:**
  1. Read `tbl = *(const u8**)(ctx + 0x08)`.
  2. `f4 = *(u32*)(tbl + 0x1c)`; store `*(u32*)(ctx + 0xf4) = f4`.
  3. `f0 = (*(u32*)(ctx + 0xe8) + *(u32*)(tbl + 0x28) + 3) & !3` (4-byte aligned); store `*(u32*)(ctx + 0xf0) = f0`.
  4. Compute and store 5 `(count: u16, extra: u8, base: u32)` section sizes:
     - `f8 = (*(u8*)(tbl+0x34) + 8) * *(u16*)(tbl+0x30) + *(u32*)(ctx+0xa8)` -> `ctx+0xf8`.
     - `fc = (*(u8*)(tbl+0x40) + 8) * *(u16*)(tbl+0x3c) + *(u32*)(ctx+0xb4)` -> `ctx+0xfc`.
     - `100 = (*(u8*)(tbl+0x4c) + 8) * *(u16*)(tbl+0x48) + *(u32*)(ctx+0xc0)` -> `ctx+0x100`.
     - `104 = (*(u8*)(tbl+0x58) + 8) * *(u16*)(tbl+0x54) + *(u32*)(ctx+0xd8)` -> `ctx+0x104`.
     - `108 = (*(u8*)(tbl+0x64) + 8) * *(u16*)(tbl+0x60) + *(u32*)(ctx+0xcc)` -> `ctx+0x108`.
     *(Note the swapped `ctx` offsets `0xd8` before `0xcc` for `0x104` vs `0x108`!)*
  5. `10c = *(u32*)(tbl+0x6c) + *(u32*)(ctx+0xe4)` -> `ctx+0x10c`.
  6. `hdr_sz = (*(u8*)(ctx+0x10) != 0) ? 0x98 : 0x7c` (`0x7c + 0x1c`).
  7. Return wrapping 32-bit sum `hdr_sz + f4 + f0 + f8 + fc + 100 + 104 + 108 + 10c`.

### `NT-BATCH83-0015` — `sub_1405ec998` (`0x5ec998`, `.text`, 279 B `.pdata`, **`GT4`: `argc = 8`**) — Page-Fixup Relocation Block Applier
- **Evidence:** `decompiler-derived`; `official` (`NTSTATUS`).
- **Signature:** `sub_1405ec998(image_base: *mut u8, table: *const FixupTableHeader, _u3: u64, _u4: u64, _u5: u64, _u6: u64, old_base: u64, new_base: u64) -> i32` (`NTSTATUS`).
- **Stack frame:** `push r14` (depth `0x08`); `old_base` at `[rsp+0x40]` (`entry_rsp+0x38`), `new_base` at `[rsp+0x48]` (`entry_rsp+0x40`).
- **Behavior:**
  1. If `*(u32*)(table + 0x00) != 1`: return `STATUS_NOT_SUPPORTED` (`0xC00000BB`).
  2. Let `start = table + 8`, `end = start + *(u32*)(table + 0x04)`. If `end < start`, return `STATUS_INVALID_IMAGE_FORMAT` (`0xC000007B`).
  3. Scan variable-length sections (`+0x00: u64 base_key`, `+0x08: u32 body_len`, `next = cur + 12 + body_len`):
     - Require `cur >= start`, `next <= end`, `next >= cur`, else return `STATUS_INVALID_IMAGE_FORMAT`.
     - Stop scanning when `base_key == old_base`; if none matches before `end`, return `STATUS_SUCCESS` (`0`).
  4. Let `delta = new_base.wrapping_sub(old_base)`. Walk relocation blocks inside `[cur + 12, next)`:
     - Block header (8 bytes): `+0x00: u32 page_rva`, `+0x04: u32 block_size`.
     - Require `block_size >= 10`, `(block_size & 1) == 0`, `blk > cur`, `blk + block_size <= next`, `blk + block_size >= blk`, else return `STATUS_INVALID_IMAGE_FORMAT`.
     - `entry_count = (block_size - 8) / 2`.
     - For `i = 0..entry_count`: read `off = *(u16*)(blk + 8 + 2*i)`.
       - If `off == 0 && i != 0`: break out of this block (padding sentinel; `off == 0` at `i == 0` **is** applied!).
       - If `off >= 0x1000`: return `STATUS_INVALID_IMAGE_FORMAT`.
       - Add `delta` (wrapping 64-bit) to `*(u64*)(image_base + page_rva + off)`.
  5. Return `STATUS_SUCCESS` (`0`).

### `NT-BATCH83-0016` — `sub_14057b57c` (`0x57b57c`, `.text`, 278 B `.pdata`) — Dirty-Page Rate Hysteresis Controller
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_14057b57c(mgr: *const u8, state: *mut u8) -> u32` (returns `1` = hold, `2` = step up, `3` = step down).
- **Behavior:**
  1. Read `cur = *(u32*)(mgr + 0x3d0)`, `arr = *(Bucket8**)(mgr + 0x470)`, `idx = *(u32*)(state + 0x98)`.
  2. `prev = arr[idx].last_count`; `delta = (prev >= cur) ? (prev - cur) : 0`. Store `arr[idx].last_count = cur`.
  3. Re-read `idx` and `arr`. `prev_delta = (idx == 0) ? 0 : arr[idx - 1].last_delta`. Store `arr[idx].last_delta = delta`.
  4. If `delta == 0`, return `1`.
  5. Read `streak = *(i32*)(state + 0xc8)`.
     - If `delta >= prev_delta`: if `streak < 0`, `streak = 0`; `streak += 1`.
     - Else (`delta < prev_delta`): if `streak > 0`, `streak = 0`; `streak -= 1`.
     - Store `*(i32*)(state + 0xc8) = streak`.
  6. If `streak == 3`: reset `streak = 0`; if `idx < *(u32*)(mgr + 0x360)`, initialize `arr[idx + 1] = (cur, 0)`; return `2`.
  7. If `streak == -3`: reset `streak = 0`; if `idx != 0`, initialize `arr[idx - 1] = (cur, 0)`; return `3`.
  8. Otherwise return `1`.

### `NT-BATCH83-0017` — `sub_140600544` (`0x600544`, `.text`, 276 B `.pdata`) — State-Residency Duration Histogram Updater
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_140600544(hist: *mut u8, seq: *mut u8, count: i32)` (`void`).
- **Behavior:**
  1. Read initial `cur = *(u16*)(seq + 0x02)`. Initialize `prev_state = -1i32`, `run = 0i32`.
  2. Always write sentinel `*(u16*)(seq + 4 * count + 6) = 0xFFFF`.
  3. If `count < 0`, return immediately.
  4. Initial thresholds: if `cur == 0`, `(short_thr, long_thr) = (3, 138)`; else `(4, 7)`.
  5. Loop `i = 0..count` (`count + 1` iterations, reading `next = *(u16*)(seq + 4*i + 6)` each step):
     - `run += 1`; `state = cur`; `prev_copy = cur`; `cur = next`.
     - If `run < long_thr && state == cur`: continue to next iteration without flushing.
     - Otherwise flush run into `hist`:
       - If `run < short_thr`: `*(u16*)(hist + 0xaf4 + 4*state) += run as u16`.
       - Else if `state != 0`: if `prev_state != -1`, `*(u16*)(hist + 0xaf4 + 4*state) += 1`; always `*(u16*)(hist + 0xb34) += 1`.
       - Else (`state == 0`): if `run <= 10`, `*(u16*)(hist + 0xb38) += 1`; else `*(u16*)(hist + 0xb3c) += 1`.
     - Reset `run = 0`, `prev_state = prev_copy`.
     - Update thresholds: if `cur == 0` -> `(3, 138)`; else if `state == cur` -> `(3, 6)`; else -> `(4, 7)`.

### `NT-BATCH83-0018` — `sub_140660b18` (`0x660b18`, `.text`, 265 B `.pdata`) — Metadata Table Cross-Reference Validator
- **Evidence:** `decompiler-derived`; `official` (`NTSTATUS`).
- **Signature:** `sub_140660b18(base: *const u8) -> i32` (`NTSTATUS`).
- **Behavior:** Using table header fields (`+0x12: u16 hdr_bias`, `+0x28: u32 data_size`, table descriptors `(off: u32, count: u16, stride: u8)` at `(+0x2c/+0x30/+0x34)` = T0, `(+0x38/+0x3c/+0x40)` = T1, `(+0x44/+0x48/+0x4c)` = T2, `(+0x5c/+0x60/+0x64)` = T3):
  - Entry address formula: `entry(tbl, i) = base + tbl.off + i * tbl.stride - hdr_bias`.
  1. For each `i = 0..T0.count`: if `*(u8*)(e + 0x0a) & 2 != 0`:
     - Read `idx3 = *(u16*)(e + 0x04)`. Require `idx3 < T3.count`.
     - Read `off = *(u32*)(entry(T3, idx3) + 0x04)` and `wlen = *(u16*)(entry(T3, idx3) + 0x08)`.
     - Require `off <= data_size`, and check `end = off.wrapping_add(2 * wlen)`.
     - **Quirk (`QUIRK-META-01`):** If `end < off` (32-bit wrap!), the routine immediately **returns `STATUS_SUCCESS` (`0`)** without checking remaining entries!
     - Otherwise require `end <= data_size`; if any check fails, return `STATUS_INTERNAL_DB_CORRUPTION` (`0xC00000E4`).
  2. For each `i = 0..T1.count`: require `*(u16*)(entry(T1, i) + 0x04) < T0.count`.
  3. For each `i = 0..T2.count`: require `*(u16*)(entry(T2, i) + 0x04) < T0.count`.
  4. Return `STATUS_SUCCESS` (`0`), or `STATUS_INTERNAL_DB_CORRUPTION` (`0xC00000E4`) on failure.

### `NT-BATCH83-0019` — `sub_1403190c0` (`0x3190c0`, `.text`, 252 B `.pdata`) — 4,096-Byte Reverse Unrolled Equality Comparator
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_1403190c0(a: *const u64, b: *const u64) -> u8` (`1` if equal, `0` if any byte differs).
- **Behavior:** Compares 512 `u64` words (4,096 bytes, `a[0..512]` vs `b[0..512]`) in reverse groups of 8 qwords (starting at indices `504..511` down to `0..7`). Accumulates `diff |= a[k] ^ b[k]` across each 8-qword block and exits early if `diff != 0`. Returns `1` iff `diff == 0` across all 512 qwords.
- **Test vectors:** Identical 4 KiB pages -> `1`; single-bit flip at offset `0` -> `0`; single-bit flip at offset `4095` -> `0`.

### `NT-BATCH83-0020` — `sub_1407afaf8` (`0x7afaf8`, `PAGE`, 249 B `.pdata`) — 16-Byte LCG-Based Key Hasher
- **Evidence:** `decompiler-derived`; `official` (`NTSTATUS`).
- **Signature:** `sub_1407afaf8(key16: *const u8, out_hash: *mut u32) -> i32` (`NTSTATUS`).
- **Behavior:**
  1. If `key16 == NULL` or `out_hash == NULL`: return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. Define `mix_field(c: u32) -> u32 = (((0x3039u32.wrapping_sub(c.wrapping_mul(0x1778d6cd))) >> 16) | ((c.wrapping_mul(0x131915d3).wrapping_add(1)) & 0xffff0000))`.
  3. Initialize `acc = mix_field(u16_le(key16, 4)) + mix_field(u16_le(key16, 6)) + u32_le(key16, 0)` (all wrapping `u32`).
  4. For each byte `b` in `key16[8..16]`: `acc = acc.wrapping_add(mix_field(b as u32))`.
  5. Compute `raw = ((acc.wrapping_mul(0x41c64e6d).wrapping_add(0x3039)) >> 16) | ((acc.wrapping_mul(0x10dcd).wrapping_add(1)) & 0xffff0000)`.
  6. Store `*out_hash = raw % 0x7fffffff` (computed via exact magic multiply by `3`) and return `STATUS_SUCCESS` (`0`).
- **Test vectors (Python-verified; magic reduction matches `% 0x7fffffff` for all boundary values):**
  - `00000000000000000000000000000000` -> `raw = 0x00000000`, `*out_hash = 0x00000000`.
  - `000102030405060708090a0b0c0d0e0f` -> `raw = 0xb933855b`, `*out_hash = 0x3933855c`.
  - `ffffffffffffffffffffffffffffffff` -> `raw = 0x9e7416fa`, `*out_hash = 0x1e7416fb`.
  - `01010101010101010101010101010101` -> `raw = 0x5d9b05b5`, `*out_hash = 0x5d9b05b5`.

### `NT-BATCH83-0021` — `sub_1407aa830` (`0x7aa830`, `PAGE`, 249 B `.pdata`) — Bitmap XOR-Accumulator & Bit-Range Allocator
- **Evidence:** `decompiler-derived`; `official` (`NTSTATUS`).
- **Signature:** `sub_1407aa830(ctx: *const u8, count: u32, target: *mut RTL_BITMAP) -> i32` (`NTSTATUS`).
- **Behavior:**
  1. Read `bit_size = *(u32*)(ctx + 0x08)`, `word_count = (bit_size + 31) >> 5`.
  2. Create a local `RTL_BITMAP` copy `{ SizeOfBitMap = bit_size, Buffer = target.Buffer }`.
  3. Walk 16 `RTL_BITMAP` slots of stride `0x18` starting at `ctx + 0xa8` (ending at `ctx + 0x228`). For each slot `!= target` whose `Buffer != NULL`: XOR its `word_count` `u32` words into `target.Buffer`.
  4. Call `start = RtlFindSetBits(&local_bm, count, 0)`.
     - If `start != 0xFFFFFFFF`: call `RtlClearBits(&local_bm, 0, start)`, set `clear_from = start + count`.
     - Else: fallback loop finding `count` individual set bits starting from `hint = 0`:
       - For `i = 0..count`: call `pos = RtlFindSetBits(&local_bm, 1, hint)`. If `(i32)pos < (i32)hint`, return `STATUS_DISK_FULL` (`0xC000007F`). Set `hint = pos + 1`.
       - Set `clear_from = hint`.
  5. Call `RtlClearBits(&local_bm, clear_from, bit_size - clear_from)` and return `STATUS_SUCCESS` (`0`).

### `NT-BATCH83-0022` — `sub_1405bbfd8` (`0x5bbfd8`, `.text`, 247 B `.pdata`) — Topology Group/Node Bit-2 Consistency Reconciler
- **Evidence:** `decompiler-derived`; `target-binary-fact` (globals `0xf21130`, `0xf21150`, `0xfc5000`, `0xfcf6c0`).
- **Signature:** `sub_1405bbfd8()` (`void`).
- **Behavior:**
  1. **Pass 1:** For each group `g = 0..*(u16*)0xfc5000`:
     - Let `grp = *(GroupDesc**)(0xfcf6c0 + 8*g)`.
     - Count entries in `*(Entry24**)0xf21150[0..*(u16*)0xf21130]` matching `entry.group_idx == g` (`total`) and those also having `(entry.flags & 1) != 0` (`active`).
     - If `total == active`: set `grp.flags |= 0x02`; else clear `grp.flags &= !0x02`.
  2. **Pass 2:** For each entry in `*(Entry24**)0xf21150[0..*(u16*)0xf21130]`:
     - If `(entry.flags & 1) != 0` and `(*(GroupDesc**)(0xfcf6c0 + 8*entry.group_idx)).flags & 0x02 == 0`: clear `entry.flags &= !0x01`.

### `NT-BATCH83-0023` — `sub_140575460` (`0x575460`, `.text`, 246 B `.pdata`) — x86-64 Present Contiguous/Repeated PFN PTE Builder
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_140575460(ptes: *mut u64, va: u64, flags: u32, count: u32) -> u32`.
- **Behavior:**
  1. `pfn = va >> 12`. `step = 0` if `(flags & 3) == 0` (repeat same PFN), else `1` (increment PFN per slot).
  2. Loop `i = 0..count`:
     - Read `old = ptes[i]`.
     - If `old != 0 && ((old >> 12) & 0xFFFFFFFFFF) != pfn`: stop and return `i`.
     - Preserve bits `0..8, 52..60, 63` (`keep = old & 0x9ff00000000001ff`).
     - Build `new_pte = keep | ((pfn << 12) & 0xffffffffff000) | (((flags & 1) as u64) << 61) | (if (flags & 2) != 0 { 1u64 << 62 } else { 0 }) | 1`.
     - Store `ptes[i] = new_pte`; `pfn += step`.
  3. Return `count`.
- **Test vectors (Python-verified):**
  - `old = 0, pfn = 0x12345, flags = 0` -> `0x0000000012345001`.
  - `old = 0, pfn = 0x12345, flags = 1` -> `0x2000000012345001`.
  - `old = 0, pfn = 0x12345, flags = 3` -> `0x6000000012345001`.

### `NT-BATCH83-0024` — `sub_1405752e0` (`0x5752e0`, `.text`, 241 B `.pdata`) — x86-64 Non-Present Contiguous/Repeated PFN Entry Builder
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_1405752e0(ptes: *mut u64, va: u64, flags: u32, count: u32) -> u32`.
- **Behavior:** Sibling of `NT-BATCH83-0023`.
  1. Same `pfn`, `step`, and existing non-zero PFN match guard.
  2. Preserve bits `2..11, 52..63` (`keep = old & 0xfff0000000000ffc`).
  3. Build `new_pte = keep | ((pfn << 12) & 0xffffffffff000) | (flags & 3)`.
  4. Store `ptes[i] = new_pte`; `pfn += step`.
  5. Return count written.
- **Test vectors (Python-verified):**
  - `old = 0, pfn = 0x12345, flags = 0` -> `0x0000000012345000`.
  - `old = 0, pfn = 0x12345, flags = 1` -> `0x0000000012345001`.
  - `old = 0, pfn = 0x12345, flags = 3` -> `0x0000000012345003`.

### `NT-BATCH83-0025` — `sub_140447084` (`0x447084`, `.text`, 240 B `.pdata`) — PFN Run-Length Coalescing Appender
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_140447084(list: *mut PfnRunList, pfn: u64, op: u32) -> u8` (`1` if list is now full, `0` otherwise).
- **Layout:** `+0x00: u32 capacity_bytes` (max entries = `capacity_bytes >> 3`), `+0x04: u32 count`, `+0x10: [u64; ...] entries`.
- **Entry encoding:** bits `12..63` = base PFN; bits `0..9` = `run_len_minus_1` (`0..1023`); bits `10..11` = tag (`00` for `op == 3`, `01` for `op == 1`, `10` for other, `0x00f` low nibble for `op == 2`).
- **Behavior:**
  1. If `op == 3` and `count > 0`:
     - Read `prev = entries[count - 1]`.
     - If `(prev & 0xc00) == 0` and `(prev & 0x3ff) < 0x3ff`:
       - `new_len = (prev & 0x3ff) + 1`, `base = prev >> 12`.
       - If `pfn == base + new_len`: update `entries[count - 1] = (prev & !0x3ff) | new_len`, return `0`.
       - If `pfn == base - 1`: update `entries[count - 1] = (pfn << 12) | new_len`, return `0`.
  2. Otherwise append a new entry:
     - `val = pfn << 12`.
     - `op == 3`: keep `val`.
     - `op == 2`: `val |= 0xf`.
     - `op == 1`: `val |= 1 << 10`.
     - Any other `op`: `val |= 1 << 11`.
     - Store `entries[count] = val`, increment `count`.
  3. Return `1` iff `count == (capacity_bytes >> 3)`, else `0`.
- **Test vectors (Python-verified):**
  - Append `op = 3, pfn = 0x10` (`cap = 32`) -> `(0, [0x10000])`.
  - Coalesce forward `pfn = 0x11` -> `(0, [0x10001])`.
  - Coalesce backward `pfn = 0x0f` -> `(0, [0x0f001])`.
  - Append `op = 2, pfn = 0x20` (`cap = 16`, 1 prior entry) -> `(1, [0x10000, 0x2000f])`.
  - Append `op = 1, pfn = 0x20` -> `(0, [0x20400])`.
  - Append `op = 0, pfn = 0x20` -> `(0, [0x20800])`.

---

## 4. Detailed Behavioral Specifications — 2 Pure Leaf Helpers

### `NT-BATCH83-H01` — `sub_1407fa9c0` (`0x7fa9c0`, `PAGE`, 163 B `.pdata`) — NE Module Reference `"DOSCALLS"` Scanner
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_1407fa9c0(ne_hdr: *const u8, hdr_len: usize) -> u32` (`1` if found, `0` otherwise).
- **Used by:** `NT-BATCH83-0003` (`0x970d88`).
- **Behavior:**
  1. Read `cmod = *(u16*)(ne_hdr + 0x1e)`. If `cmod == 0`, return `0`.
  2. Read `modtab = *(u16*)(ne_hdr + 0x28)`. Require `modtab + 2 * cmod <= hdr_len`, else return `0`.
  3. Read `imptab = *(u16*)(ne_hdr + 0x2a)`.
  4. For each index `i = 0..cmod`:
     - Read `name_off = imptab + *(u16*)(ne_hdr + modtab + 2 * i)` (`u32`).
     - Require `name_off < hdr_len`, else return `0`.
     - Read Pascal string length `slen = *(u8*)(ne_hdr + name_off)`. If `slen == 0` or `name_off + slen >= hdr_len`, return `0`.
     - If `slen == 8` and `*(u64*)(ne_hdr + name_off + 1) == 0x534c4c4143534f44` (`"DOSCALLS"`), return `1`.
  5. Return `0`.

### `NT-BATCH83-H02` — `sub_14079e934` (`0x79e934`, `PAGE`, 163 B `.pdata`, **`GT4`: `argc = 6`**) — Hierarchical Entry Hit-Flag Propagator
- **Evidence:** `decompiler-derived`.
- **Signature:** `sub_14079e934(entries: *mut Entry48, count: u32, state_arr: *const i32, start_idx: u32, out_a: *mut u8, out_b: *mut u8)` (`void`).
- **Stack frame:** Home-space saves only (`depth = 0x00`); `out_a` at `[rsp+0x28]`, `out_b` at `[rsp+0x30]`.
- **Used by:** `NT-BATCH83-0005` (`0x79e9e0`).
- **Behavior:**
  1. Read `start_neg = (state_arr[start_idx] < 0)` and `start_level = entries[start_idx].level` (`u16` at `+0x00`).
  2. For `j = start_idx + 1 .. count`:
     - If `entries[j].level <= start_level`: stop loop immediately (left subtree/scope).
     - Read `s = state_arr[j]`.
     - If `!start_neg` and `s < 0`: set `*out_b = 1`, set `entries[j].hit_flags |= 2` (`u16` at `+0x02`).
     - Else if `start_neg` and `s >= 0`: set `*out_a = 1`, set `entries[j].hit_flags |= 1` (`u16` at `+0x02`).
