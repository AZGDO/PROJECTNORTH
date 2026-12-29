# NT-BATCH84-0001 — Clean-Room Behavioral Specifications (NUMA Node Swap Optimizer, Processor-Group Affinity Selector, Topology Descriptor Serializer, Firmware Range-Table Validator, Two-Level Bitmap Occupancy Scanner, Dual-Bitmap Clear-Run Allocator, Frequency-Step Threshold Selectors, Telemetry Bucket Rollup, PFN/Cluster Bitmap Range Clearer, KD Target Wildcard Matcher, ASCC Header Validator, Interval Splay-Tree Overlap Checker, 32-Byte Descriptor Builder, Range Intersection & Alignment Selector, Multi-NUL Unicode Encoder, Unaligned Bitstream Copier, 32-Bit-Chunked Bitmap Run Finder, Virtual Range Page-Array Expander, Red-Black Tree Priority Updater, Contiguous Bitmap Run Setter, Descriptor Entry Remapper, x86 RCR Shift-Through-Carry Emulator, LZ 3-Byte Hash Match Finder, and Overlapping RLE Match Copier)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH84-0001` (items `NT-BATCH84-0001`..`NT-BATCH84-0025`, plus **11** co-specced pure leaf helpers `NT-BATCH84-H01`..`NT-BATCH84-H11`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `/tmp/pn_fast941_manifest.tsv` (950 entries) + full-text audit of all 27 prior `analysis/specs/NT-BATCH*.md` files including `NT-BATCH83-0001.md` (0 hits across all 36 RVAs; explicit deferred exclusions `0x39cf00`, `0x4c8640`, `0x4fc6c0`, `0x89a2b0` honored) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes and `[MS-ERREF]` `NTSTATUS` definitions; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch84`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 36 functions (25 main + 11 helpers) in `NT-BATCH84-0001` have **0 base `.reloc` overlaps** and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, `dvrt_off = 0x66dc` in `.reloc` section index `36` at `LoadConfig+0xe0`, `ver = 1`, 415 non-zero-type `sym=3` sites / 413 unique RVAs).
> - **All 36 functions** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`), **zero cold out-of-line chunks** (all 36 satisfy `nat == pdata - 1`, single trailing `0xcc` padding byte), and **zero exports** (0 export aliases; all 36 are internal kernel routines).
> - **All 36 functions are `safe=1` (`reason = ok`, `preserve_rax = 0`)** in `/tmp/flex_native_ntoskrnl_v84/fear_native_manifest.tsv`.
> - **Zero targets acquire any spinlock, mutex, pushlock, or rundown protection; zero targets emit `lock`-prefixed instructions, memory `xchg`/`cmpxchg`/`xadd`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` (`0xFFFFF780...`) reads, control-register reads/writes, indirect calls/jumps, `int 0x29`, CRT `matherr`, deliberate `ProbeForRead` faults, image-base-relative RVA tables, or cache-flush intrinsics.**
> - **External callee reuse:** Every external callee across all 36 functions is **already present in `/tmp/pn_fast941_manifest.tsv`** (13 distinct manifest callees: `0x2ae460`, `0x341fa0`, `0x34db40`, `0x34e1e0`, `0x385af0`, `0x386340`, `0x398640`, `0x409a00`, `0x4269dc`, `0x473b3c`, `0x501770`, `0x6c3640`, `0xb800f0` — **0** unimplemented callees; all 11 co-specced helpers are zero-call pure leaf routines).
> - **Milestone math:** 950 (`pn_fast941` baseline) + 25 (`batch83` main) + 25 (`batch84` main) = **`1,000` pure-Blood main functions (`1,000+` milestone crossed)** (`1,013` including the 2 `batch83` + 11 `batch84` co-specced pure leaf helpers).
> - **High-leverage size total:** **`12,017 B .pdata` / `11,992 B` manifest native** (main 25) + **`970 B .pdata` / `959 B` manifest native** (11 helpers) = **`12,987 B .pdata` / `12,951 B` manifest native** (**1.78×** larger than `batch83`'s `7,301 B`).
> - **Notable exclusions during scanning:** skipped `0x4503b0` (1,053 B, listed in `NT-BATCH70-0001.md` decompression dispatch table); skipped `0x426144` (569 B, acquires/releases spinlock via `0x211c70`/`0x3878a0`); skipped `0x502144`/`0x501ce4`/`0x4fec00`/`0x4feec8`/`0x504a1c`/`0x504b60`/`0x50471c`/`0x504850` (CRT classification / prior `batch82` exclusions); skipped `0xb66b70` (450 B, `PAGELK`, references `.text` `0x6b1b90` and `KVASCODE` `0xbca2c0`); skipped `0x5ffcc8`, `0x5efe34`, `0x433fb0`, `0x3e19e4`, `0x44bdfc`, `0x4342c8`, `0xa3deb8`, `0x417a50`, `0x82e118`, `0x3e8fc0`, `0x73cd54`, `0x2a8ab8`, `0x7a2fc0`, `0x377c30` (prior `NT-BATCH*.md` exclusions).
> - **Section distribution:** Main 25 = 14 `.text`, 5 `PAGE`, 3 `INIT`, 2 `PAGELK`, 1 `PAGEKD`. Helpers 11 = 7 `.text`, 4 `PAGE`.
> - **8 main + 1 helper `GT4` (`argc > 4`) functions** in this batch: `0x3b7824` (`argc = 6`), `0xc20db0` (`argc = 8`), `0x4f11b0` (`argc = 10`), `0x4184e4` (`argc = 10`), `0x2ae25c` (`argc = 6`), `0x44dcd4` (`argc = 11`), `0x794688` (`argc = 5`), `0xb5e694` (`argc = 5`), and helper `0x4186f0` (`argc = 5`).

---

## 1. Summary Matrix

### 1.1 Main 25-Function Roster (**12,017 B `.pdata` / 11,992 B manifest native** — 25 `safe=1`, 0 exports, 0 SEH, 0 locks, 0 `gs:`, **8 `GT4`**)

| Spec ID | RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Key Callees (`*` = in `pn_fast941`, `H` = helper) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH84-0001` | `0xc39048` | `sub_140c39048` | `INIT` / 1 ch | **1009 B** | 1008 B | 4 | `1` (`ok`) | `{0}` | globals `0xf21130`, `0xfc5000`, `0xfc50a8` |
| `NT-BATCH84-0002` | `0x3b7824` | `sub_1403b7824` | `.text` / 1 ch | **724 B** | 723 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | `0x341fa0*`, `0x3b821c` (`H01`); globals `0xe2dc10`, `0xfc5000`, `0xfcf6c0` |
| `NT-BATCH84-0003` | `0xa06984` | `sub_140a06984` | `PAGE` / 1 ch | **673 B** | 672 B | 4 | `1` (`ok`) | `{0}` | `0x452d4c` (`H02`); globals `0xf22ad8`, `0xfc5000`, `0xfc6ac0`, `0xfc8c80`, `0xfcf6c0` |
| `NT-BATCH84-0004` | `0xc20db0` | `sub_140c20db0` | `INIT` / 1 ch | **647 B** | 646 B | **8 (`GT4`)** | `1` (`ok`) | `{0}` | global `0xf8fc90` |
| `NT-BATCH84-0005` | `0xc5ec20` | `sub_140c5ec20` | `INIT` / 1 ch | **567 B** | 566 B | 1 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH84-0006` | `0x675e74` | `sub_140675e74` | `.text` / 1 ch | **551 B** | 550 B | 2 | `1` (`ok`) | `{0}` | `0x2ae460*` (`RtlClearBitsEx`); globals `0xe301d0`, `0xe301f0` |
| `NT-BATCH84-0007` | `0x4f11b0` | `sub_1404f11b0` | `.text` / 1 ch | **531 B** | 530 B | **10 (`GT4`)** | `1` (`ok`) | `{0}` | `0x4186f0` (`H03`) |
| `NT-BATCH84-0008` | `0x425f34` | `sub_140425f34` | `.text` / 1 ch | **521 B** | 520 B | 3 | `1` (`ok`) | `{0}` | `0x33ac38` (`H04`), `0x4269dc*` |
| `NT-BATCH84-0009` | `0x4184e4` | `sub_1404184e4` | `.text` / 1 ch | **516 B** | 515 B | **10 (`GT4`)** | `1` (`ok`) | `{0}` | `0x4186f0` (`H03`) |
| `NT-BATCH84-0010` | `0x2ae25c` | `sub_1402ae25c` | `.text` / 1 ch | **495 B** | 494 B | **6 (`GT4`)** | `1` (`ok`) | `{0}` | `0x2ae460*` (`RtlClearBitsEx`), `0x9d5be0` (`H05`) |
| `NT-BATCH84-0011` | `0xb83580` | `sub_140b83580` | `PAGEKD` / 1 ch | **488 B** | 487 B | 2 | `1` (`ok`) | `{0}` | `0x501770*` (`wcsncmp`); global `0xfc0fd8` |
| `NT-BATCH84-0012` | `0x8cca5c` | `sub_1408cca5c` | `PAGE` / 1 ch | **487 B** | 486 B | 3 | `1` (`ok`) | `{0}` | `0x8cc1e0` (`H06`) |
| `NT-BATCH84-0013` | `0x397e88` | `sub_140397e88` | `.text` / 1 ch | **459 B** | 458 B | 2 | `1` (`ok`) | `{0}` | `0x398640*` (`RtlSplay`), `0x4fbe5c` (`H07`) |
| `NT-BATCH84-0014` | `0x44dcd4` | `sub_14044dcd4` | `.text` / 1 ch | **395 B** | 394 B | **11 (`GT4`)** | `1` (`ok`) | `{0}` | `0x4fbea4` (`H08`) |
| `NT-BATCH84-0015` | `0x70e3a0` | `sub_14070e3a0` | `PAGE` / 1 ch | **380 B** | 379 B | 2 | `1` (`ok`) | `{0}` | `0xac8e20` (`H09`) |
| `NT-BATCH84-0016` | `0x45a368` | `sub_14045a368` | `.text` / 1 ch | **370 B** | 369 B | 3 | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`), `0xaaed10` (`H10`) |
| `NT-BATCH84-0017` | `0x794688` | `sub_140794688` | `PAGE` / 1 ch | **369 B** | 368 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | `0x6c3640*` (`memmove`); global `0x34850` |
| `NT-BATCH84-0018` | `0x408e1c` | `sub_140408e1c` | `.text` / 1 ch | **366 B** | 365 B | 4 | `1` (`ok`) | `{0}` | `0x409a00*` |
| `NT-BATCH84-0019` | `0x926c70` | `sub_140926c70` | `PAGE` / 1 ch | **363 B** | 362 B | 4 | `1` (`ok`) | `{0}` | `0xb800f0*` (`ExAllocatePool2`) |
| `NT-BATCH84-0020` | `0x408c78` | `sub_140408c78` | `.text` / 1 ch | **355 B** | 354 B | 3 | `1` (`ok`) | `{0}` | `0x34db40*` (`RtlRbInsertNodeEx`), `0x34e1e0*` (`RtlRbRemoveNode`) |
| `NT-BATCH84-0021` | `0x4803cc` | `sub_1404803cc` | `.text` / 1 ch | **354 B** | 353 B | 3 | `1` (`ok`) | `{0}` | `0x385af0*` (`RtlClearBits`), `0x386340*` (`RtlSetBits`) |
| `NT-BATCH84-0022` | `0xb5e694` | `sub_140b5e694` | `PAGELK` / 1 ch | **354 B** | 353 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH84-0023` | `0x5770b0` | `sub_1405770b0` | `.text` / 1 ch | **352 B** | 351 B | 1 | `1` (`ok`) | `{0}` | `0x473b3c*`; global `0x1a400` |
| `NT-BATCH84-0024` | `0xb73d30` | `sub_140b73d30` | `PAGELK` / 1 ch | **346 B** | 345 B | 2 | `1` (`ok`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH84-0025` | `0x5f0bf0` | `sub_1405f0bf0` | `.text` / 1 ch | **345 B** | 344 B | 3 | `1` (`ok`) | `{0}` | `0x5f0bac` (`H11`) |

### 1.2 Co-Specced Pure Leaf Helpers (**970 B `.pdata` / 959 B manifest native** — 11 `safe=1`, 0 calls, 0 SEH, 0 locks, 0 `gs:`, **1 `GT4`**)

| Spec ID | RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (reason) | Unwind | Caller(s) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH84-H01` | `0x3b821c` | `sub_1403b821c` | `.text` / 1 ch | **82 B** | 81 B | 3 | `1` (`ok`) | `{0}` | Used by `0002` (`0x3b7824`); global `0xf22ad8` |
| `NT-BATCH84-H02` | `0x452d4c` | `sub_140452d4c` | `.text` / 1 ch | **9 B** | 8 B | 2 | `1` (`ok`) | `{0}` | Used by `0003` (`0xa06984`); 0 globals |
| `NT-BATCH84-H03` | `0x4186f0` | `sub_1404186f0` | `.text` / 1 ch | **139 B** | 138 B | **5 (`GT4`)** | `1` (`ok`) | `{0}` | Used by `0007` (`0x4f11b0`), `0009` (`0x4184e4`); globals `0xe0b824`, `0xfc6dc0` |
| `NT-BATCH84-H04` | `0x33ac38` | `sub_14033ac38` | `.text` / 1 ch | **201 B** | 200 B | 1 | `1` (`ok`) | `{0}` | Used by `0008` (`0x425f34`); global `0xfc5740` |
| `NT-BATCH84-H05` | `0x9d5be0` | `sub_1409d5be0` | `PAGE` / 1 ch | **21 B** | 20 B | 2 | `1` (`ok`) | `{0}` | Used by `0010` (`0x2ae25c`); global `0xe2f3c8` |
| `NT-BATCH84-H06` | `0x8cc1e0` | `sub_1408cc1e0` | `PAGE` / 1 ch | **32 B** | 31 B | 1 | `1` (`ok`) | `{0}` | Used by `0012` (`0x8cca5c`); 0 globals |
| `NT-BATCH84-H07` | `0x4fbe5c` | `sub_1404fbe5c` | `.text` / 1 ch | **63 B** | 62 B | 3 | `1` (`ok`) | `{0}` | Used by `0013` (`0x397e88`); 0 globals |
| `NT-BATCH84-H08` | `0x4fbea4` | `sub_1404fbea4` | `.text` / 1 ch | **101 B** | 100 B | 3 | `1` (`ok`) | `{0}` | Used by `0014` (`0x44dcd4`); 0 globals |
| `NT-BATCH84-H09` | `0xac8e20` | `sub_140ac8e20` | `PAGE` / 1 ch | **237 B** | 236 B | 2 | `1` (`ok`) | `{0}` | Used by `0015` (`0x70e3a0`); 0 globals |
| `NT-BATCH84-H10` | `0xaaed10` | `sub_140aaed10` | `PAGE` / 1 ch | **23 B** | 22 B | 1 | `1` (`ok`) | `{0}` | Used by `0016` (`0x45a368`); global `0x1e0c0` |
| `NT-BATCH84-H11` | `0x5f0bac` | `sub_1405f0bac` | `.text` / 1 ch | **62 B** | 61 B | 3 | `1` (`ok`) | `{0}` | Used by `0025` (`0x5f0bf0`); 0 globals |

*Combined `batch84` footprint (36 functions = 25 main + 11 helpers): **12,987 B `.pdata` / 12,951 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch (8 main + 1 helper = 9 total)

1. `NT-BATCH84-0002` — `0x3b7824` `sub_1403b7824` (**`argc = 6`**; frame depth `0xa8` = 8 pushes + `sub rsp, 0x68`):
   - `rcx = affinity: *const GroupAffinity`, `dx = start_proc: u16`, `r8d = target_count: u32`, `r9 = seed: u64`.
   - Stack args: `out_mask: *mut u64` at `[rsp+0xd0]` (`entry_rsp+0x28`), `out_range: *mut RangePair8` at `[rsp+0xd8]` (`entry_rsp+0x30`).
2. `NT-BATCH84-0004` — `0xc20db0` `sub_140c20db0` (**`argc = 8`**; frame depth `0x48` = 7 pushes + `sub rsp, 0x10`):
   - `rcx = out_count_a: *mut u32`, `edx = max_a: u32`, `r8 = out_count_b: *mut u32`, `r9d = max_b: u32`.
   - Stack args: `out_header_plus1: *mut u32` at `[rsp+0x70]` (`entry_rsp+0x28`), `keys_a: *mut u32` at `[rsp+0x78]` (`entry_rsp+0x30`), `vals_b: *mut u32` at `[rsp+0x80]` (`entry_rsp+0x38`), `out_flat: *mut u32` at `[rsp+0x88]` (`entry_rsp+0x40`).
3. `NT-BATCH84-0007` — `0x4f11b0` `sub_1404f11b0` (**`argc = 10`**; frame depth `0x88` = 8 pushes + `sub rsp, 0x48`):
   - `ecx = mode_unused: u32`, `rdx = unused`, `r8 = base: u64`, `r9 = step_vals: *const u32`.
   - Stack args: `floors: *const u64` at `[rsp+0xb0]` (`entry_rsp+0x28`, nullable), `weights: *const u32` at `[rsp+0xb8]` (`entry_rsp+0x30`), `target: u64` at `[rsp+0xc0]` (`entry_rsp+0x38`), `cur_idx: u32` at `[rsp+0xc8]` (`entry_rsp+0x40`), `count: u32` at `[rsp+0xd0]` (`entry_rsp+0x48`), `out_idx: *mut u32` at `[rsp+0xd8]` (`entry_rsp+0x50`).
   - *(Also saves `rcx..r9` in home space `[rsp+0x90..0xa8]`, read internally as `table_idx = ecx`, `cfg = rdx`, `base = r8`, `step_vals = r9`.)*
4. `NT-BATCH84-0009` — `0x4184e4` `sub_1404184e4` (**`argc = 10`**; frame depth `0x88` = 8 pushes + `sub rsp, 0x48`):
   - Identical ABI and stack offsets to `NT-BATCH84-0007` (`0x4f11b0`), using `rbp` for the table byte pointer instead of `rax`.
5. `NT-BATCH84-0010` — `0x2ae25c` `sub_1402ae25c` (**`argc = 6`**; frame depth `0x48` = 5 pushes + `sub rsp, 0x20`):
   - `rcx = state: *mut ClusterBitmapState`, `rdx = start_pfn: u64`, `r8 = end_pfn: u64`, `r9 = hi_desc: *const SpanDesc` (nullable).
   - Stack args: `lo_desc: *const SpanDesc` at `[rsp+0x70]` (`entry_rsp+0x28`, nullable), `out_cleared: *mut u32` at `[rsp+0x78]` (`entry_rsp+0x30`).
6. `NT-BATCH84-0014` — `0x44dcd4` `sub_14044dcd4` (**`argc = 11`**; frame depth `0x28` = 1 push `rbx` + `sub rsp, 0x20`):
   - `rcx = ctx: *const DescCtx`, `rdx = addr_val: u64`, `r8b = has_addr: u8`, `r9b = flag_b: u8`.
   - Stack args: `flag_c: u8` at `[rsp+0x50]` (`entry_rsp+0x28`), `tag_u16: u16` at `[rsp+0x58]` (`entry_rsp+0x30`), `has_pfn: u32` at `[rsp+0x60]` (`entry_rsp+0x38`), `pfn: u64` at `[rsp+0x68]` (`entry_rsp+0x40`), `override_w2: *const u64` at `[rsp+0x70]` (`entry_rsp+0x48`, nullable), `aux_desc: *const AuxDesc` at `[rsp+0x78]` (`entry_rsp+0x50`), `out: *mut Desc32` at `[rsp+0x80]` (`entry_rsp+0x58`).
7. `NT-BATCH84-0017` — `0x794688` `sub_140794688` (**`argc = 5`**; frame depth `0x48` = 5 pushes + `sub rsp, 0x20`):
   - `rcx = dst: *mut u8`, `edx = dst_bit_off: u32`, `r8 = src: *const u8`, `r9d = src_bit_off: u32`.
   - Stack arg: `bit_count: u64` at `[rsp+0x70]` (`entry_rsp+0x28`).
8. `NT-BATCH84-0022` — `0xb5e694` `sub_140b5e694` (**`argc = 5`**; frame depth `0x10` = 2 pushes `r14, r15`):
   - `rcx = table: *mut RemapTable`, `edx = match_val: u32`, `r8d = repl_val: u32`, `r9 = old_spec: *const RemapSpec`.
   - Stack arg: `new_spec: *const RemapSpec` at `[rsp+0x38]` (`entry_rsp+0x28`).
9. `NT-BATCH84-H03` — `0x4186f0` `sub_1404186f0` (**`argc = 5`**; frame depth `0x00` — saves `rbx, rdi` in home space):
   - `rcx = base: u64`, `rdx = val: u64`, `r8 = floor: u64`, `r9d = pct: u32` (low byte/u32 multiplied).
   - Stack arg: `table_idx: u32` at `[rsp+0x28]` (`entry_rsp+0x28`).

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Manifest Callees (all 13 already in `/tmp/pn_fast941_manifest.tsv`)

| RVA | In `pn_fast941` | Contract / Notes | Used By |
|---|---|---|---|
| `0x2ae460` | **Yes** (`RtlClearBitsEx`) | `RtlClearBitsEx(hdr: *mut BitmapEx, start: u64, count: u64)`. Clears `count` bits starting at 64-bit `start` (`size: u64` at `+0x00`, `buf: *mut u64` at `+0x08`). | `0006`, `0010` |
| `0x341fa0` | **Yes** (`sub_140341fa0`) | `sub_140341fa0(idx: u32) -> *const NodeDesc`. Returns `g_node_ptrs[idx]` if `idx < g_node_count`, else `NULL`. | `0002` |
| `0x34db40` | **Yes** (`RtlRbInsertNodeEx`) | `RtlRbInsertNodeEx(tree: *mut RTL_RB_TREE, parent: *mut RTL_BALANCED_NODE, right: u8, node: *mut RTL_BALANCED_NODE)`. | `0020` |
| `0x34e1e0` | **Yes** (`RtlRbRemoveNode`) | `RtlRbRemoveNode(tree: *mut RTL_RB_TREE, node: *mut RTL_BALANCED_NODE)`. | `0020` |
| `0x385af0` | **Yes** (`RtlClearBits`) | `RtlClearBits(hdr: *mut RTL_BITMAP, start: u32, count: u32)`. | `0021` |
| `0x386340` | **Yes** (`RtlSetBits`) | `RtlSetBits(hdr: *mut RTL_BITMAP, start: u32, count: u32)`. | `0021` |
| `0x398640` | **Yes** (`RtlSplay`) | `RtlSplay(links: *mut RTL_SPLAY_LINKS) -> *mut RTL_SPLAY_LINKS`. | `0013` |
| `0x409a00` | **Yes** (`sub_140409a00`) | `sub_140409a00(ctx: *const RunCtx, start_bit: u32, max_run: u32, min_len: u32, out_start: *mut u32) -> u32`. Finds next run in 32-bit chunked bitmap; returns run length (`0` if none). | `0018` |
| `0x4269dc` | **Yes** (`sub_1404269dc`) | `sub_1404269dc(val: u64, scale: u64) -> u64`. Computes `muldiv(val, scale, g_scale_div)` using 128-bit product when `g_scale_div` is non-zero and `!= scale`; returns `val` otherwise. | `0008` |
| `0x473b3c` | **Yes** (`sub_140473b3c`) | `sub_140473b3c(ctx: *mut EmuCtx, val: u32)`. Stores `val` as `u8` (`width==0`), `u16` (`width==1`), or `u32` (other) at `*[ctx+0x58]` (`width: u32` at `[ctx+0x78]`). | `0023` |
| `0x501770` | **Yes** (`wcsncmp`) | `wcsncmp(a: *const u16, b: *const u16, n: usize) -> i32`. | `0011` |
| `0x6c3640` | **Yes** (`RtlCopyMemory` / `memmove`) | Overlap-safe byte copy `(dst, src, len)`. | `0017` |
| `0xb800f0` | **Yes** (`ExAllocatePool2`) | `ExAllocatePool2(flags: u64, bytes: usize, tag: u32) -> *mut u8`. Used with `POOL_FLAG_PAGED = 0x100`. | `0016`, `0019` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Storage / Initial Value | Type / Meaning | Used By |
|---|---|---|---|---|
| `0x001a400` | `.rdata` | File-backed: `[0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4]` | `[u8; 16]` — 4-bit nibble popcount table (first 16 bytes inspected; used for low-byte even-parity computation). | `0023` |
| `0x001e0c0` | `.rdata` | File-backed: `2d 00 00 00 ...` | `[u16; 2]` — UTF-16LE literal `"-\0"` (4 bytes). | `H10` |
| `0x0034850` | `.rdata` | File-backed: `[0, 1, 3, 7, 0xf, 0x1f, 0x3f, 0x7f, 0xff]` | `[u32; 9]` — Low-bit masks `(1 << n) - 1` for `n = 0..=8`. | `0017` |
| `0x0e0b824` | `.data` | File-backed: `0x01` (4-byte word `0x00000001`) | `u8` — Entry count for table pointed to by `0xfc6dc0`. | `H03` |
| `0x0e2dc10` | `.data` | BSS (`0`, runtime-init) | `*const u32` — Flattened `group_count * group_count` node-distance/order lookup array. | `0002` |
| `0x0e2f3c8` | `.data` | BSS (`0`, runtime-init) | `u64` — Base pointer subtracted from `[ctx+0x08]` to compute cluster index delta. | `H05` |
| `0x0e301d0` | `.data` | BSS (`0`, runtime-init) | `[BitmapEx; 2]` — Array of two 16-byte 64-bit-granularity bitmap headers (`size: u64`, `buf: *mut u64`). | `0006` |
| `0x0e301f0` | `.data` | BSS (`0`, runtime-init) | `u32` — Enable flag for bitmap slot `0` (note: read at fixed address `0xf0` on both loop iterations!). | `0006` |
| `0x0f21130` | `.data` | BSS (`0`, runtime-init) | `u16` — Number of entries in the node array passed to `0001`. | `0001` |
| `0x0f22ad8` | `.data` | BSS (`0`, runtime-init) | `*const u32` — Map from `(group << 6) | bit` to global processor index. | `0003`, `H01` |
| `0x0f8fc90` | `.data` | BSS (`0`, runtime-init) | `*const TableHeader` — Pointer to variable-length firmware range table (`+0x04: u32 total_len`, `+0x24: u32 data_off`, `+0x28: u32 expected_span`, `+0x2c: u32 version_or_max`). | `0004` |
| `0x0fc0fd8` | `.data` | BSS (`0`, runtime-init) | `*const TargetDesc` — Active target descriptor matched against input candidate in `0011`. | `0011` |
| `0x0fc5000` | `ALMOSTRO` | File-backed: `0x0001` | `u16` — Primary group/node count. | `0001`, `0002`, `0003` |
| `0x0fc50a8` | `ALMOSTRO` | File-backed: `0x140fc7298` | `*const u32` — Group-by-group distance matrix (`row * g_group_count + col`). | `0001` |
| `0x0fc5740` | `ALMOSTRO` | File-backed: 26 × 24 B (`[0..0, u64::MAX]`, runtime-init) | `[BucketThreshold24; 26]` — Upper-bound `u64` at `+0x00` of each 24-byte entry. | `H04` |
| `0x0fc6ac0` | `ALMOSTRO` | File-backed: `0` | `u32` — Count of node descriptor pointers in `0xfc8c80`. | `0003` |
| `0x0fc6dc0` | `ALMOSTRO` | File-backed: `NULL` | `*const u32` — Optional Q16.16 scaling-factor table indexed by `table_idx`. | `H03` |
| `0x0fc8c80` | `ALMOSTRO` | BSS (`0`, runtime-init) | `[*const NodeDesc; ...]` — Node descriptor pointer table. | `0003` |
| `0x0fcf6c0` | `CACHEALI` | File-backed: `NULL` | `[*const GroupDesc; ...]` — Group descriptor pointer array. | `0002`, `0003` |

### 2.3 Verified Status & Constant Values (`official` `[MS-ERREF]` / `target-binary-fact`)

| Constant | Hex Value | Official Meaning | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | Operation completed successfully. | `0016`, `0019`, `0022` |
| `STATUS_INFO_LENGTH_MISMATCH` | `0xC0000004` | Output buffer too small for serialized 32-byte topology records (continues counting total required bytes). | `0003` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | Computed UTF-16 byte allocation exceeds `0xFFFF`. | `0016` |
| `STATUS_NO_MEMORY` | `0xC0000017` | `ExAllocatePool2` returned `NULL` in multi-NUL encoder. | `0016` |
| `STATUS_INTEGER_OVERFLOW` | `0xC0000095` | 32-bit byte-size calculation overflowed. | `0016`, `0019` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `ExAllocatePool2` returned `NULL` in range-list expander. | `0019` |
| `POOL_FLAG_PAGED` | `0x00000100` | Paged pool allocation flag passed to `ExAllocatePool2`. | `0016`, `0019` |
| Pool tag `'SeAk'` | `0x6B416553` | Security allocation tag used by `0016`. | `0016` |
| Pool tag `'PfRL'` | `0x4C526650` | Prefetch range-list tag used by `0019`. | `0019` |

---

## 3. Clean-Room Behavioral Specifications (Main Functions)

### `NT-BATCH84-0001` — `0xc39048` (`sub_140c39048`, `INIT`, 1009 B `.pdata`, `argc = 4`)
- **Purpose:** Greedy pairwise swap optimizer that reassigns group IDs across an array of node descriptor pointers to minimize average cross-group distance cost (up to 10 outer passes or until a pass produces no swap).
- **Signature:** `fn(nodes: *const *mut Node8, unused_dx: u16, weights: *mut u32, group_sizes: *const u16)`
- **Relevant node layout (`Node8`):** `+0x02: u16 matrix_idx`, `+0x04: u8 cost`, `+0x05: u8 flags` (bit `0x01` = eligible), `+0x06: u16 group_id`.
- **Behavior:**
  1. Read `n = g_entry_count` (`u16` at `0xf21130`), `dim = g_group_count` (`u16` at `0xfc5000`), `dist = g_dist_matrix` (`*const u32` at `0xfc50a8`).
  2. Repeat up to `10` passes (`pass = 0..10`), stopping early after any pass with `swapped == 0`:
     - For `i = 0..n`: skip if `(nodes[i].flags & 1) == 0`.
     - Track `best_j = 0xFFFF`, `best_gain = 0`.
     - For `j = 0..n`: skip if `(nodes[j].flags & 1) == 0`, `j == i`, or `g_i == g_j` (where `g_i = nodes[i].group_id`, `g_j = nodes[j].group_id`).
     - Compute `diff = |cost_j - cost_i|` (`u32`), `hi_g = (cost_j >= cost_i) ? g_i : g_j`. If `weights[hi_g] < diff`, skip this pair.
     - Compute current intra-group mean distance sum:
       - `cur = sum_{k != i, eligible, group==g_i} (dist[idx_i * dim + idx_k] / (group_sizes[g_i] - 1)) + sum_{k != j, eligible, group==g_j} (dist[idx_j * dim + idx_k] / (group_sizes[g_j] - 1))` (unsigned 32-bit truncating division).
     - Compute swapped intra-group mean distance sum:
       - `nxt = sum_{k != j, eligible, group==g_i} (dist[idx_j * dim + idx_k] / (group_sizes[g_i] - 1)) + sum_{k != i, eligible, group==g_j} (dist[idx_i * dim + idx_k] / (group_sizes[g_j] - 1))`.
     - Note `QUIRK-BATCH84-0001`: in the third inner loop (`nxt` first term), the exclusion check compares `k == i` (`[rsp+0x04]`, saved outer index `si`) rather than `k == j`. Preserve exact comparison order for parity.
     - If `nxt < cur` and `(cur - nxt) > best_gain`, update `best_gain = cur - nxt`, `best_j = j`.
     - After scanning all `j`, if `best_j != 0xFFFF`: set `swapped = 1`, swap `nodes[i].group_id` and `nodes[best_j].group_id`, and update `weights[old_g_i] = weights[old_g_i] + cost_i - cost_j` and `weights[old_g_j] = weights[old_g_j] + cost_j - cost_i`.
- **Edge cases:** `n == 0` exits immediately. Integer division assumes `group_sizes[g] >= 2` for every eligible pair's groups.

### `NT-BATCH84-0002` — `0x3b7824` (`sub_1403b7824`, `.text`, 724 B `.pdata`, `argc = 6` **`GT4`**)
- **Purpose:** Selects a subset of `target_count` active processors within a single `GROUP_AFFINITY` mask following node-distance order, returning both the selected bitmask and a packed 8-byte range descriptor.
- **Signature:** `fn(aff: *const GroupAffinity, start_proc: u16, target_count: u32, seed: u64, out_mask: *mut u64, out_range: *mut RangePair8)`
- **Layouts:**
  - `GroupAffinity`: `+0x00: u64 mask`, `+0x08: u16 group`.
  - `RangePair8`: `+0x00: u32 low_field`, `+0x04: u32 high_field` (bitfields packed into bits `[31:18]`, low 18 bits preserved in `+0x04` minus 1).
- **Behavior:**
  1. If `aff.mask == 0`: write `*out_mask = 0`, write `*out_range` qword `0`, then set `out_range[+0x04] = (old_low18 | 0x20040000) - 1`, and return.
  2. Resolve starting node `start_desc = sub_140341fa0(start_proc)`, `home_node = *(start_desc + 0xc0)`, `home_id = home_node.u16[+0x8a]`.
  3. Loop across candidate node IDs starting at `home_id` (`step = 0..g_group_count`, subsequent IDs fetched from `g_order_table[step + g_group_count * home_id]` at `0xe2dc10`). If `step` exhausts `g_group_count`, fall back to `node_id = -1`:
     - If `selected_so_far != 0` at `-1`, finalize.
     - Otherwise set `include_flag = 1` and restart scan from `home_id` ignoring `group_desc.flags & 1`.
  4. For each candidate `group_desc = g_group_array[node_id]` (`0xfcf6c0`):
     - Skip if `include_flag == 0 && (group_desc.u8[+0x0a] & 1) != 0`.
     - Load `sub = group_desc.ptrs[+0x20 + 8 * aff.group]`. Skip if `NULL`.
     - Intersect `avail = sub.u64[+0x80] & aff.mask`. Skip if `0`.
     - If `node_id != home_id`, pick initial processor via `H01(node_id, seed, avail)`. Otherwise start with `start_proc`.
     - Repeatedly consume processor sets using `sub_140341fa0(proc)` reading `[desc+0x8e70]` (falling back to `[desc+0xc8]` if zero), masking against remaining `sub.u64[+0xa8]` and `avail`, accumulating `popcnt` bits into `selected_mask`, and advancing via `H01(sub.u16[+0x88], seed, rem)` until `count >= need` or `rem == 0`.
     - Update running `selected_mask |= node_mask`, `total_count += node_count`, `peak_count` (updated to `total_count + last_step_idx` when `node_mask != 0`). Stop when `total_count >= target_count`.
  5. If `selected_mask != aff.mask`, set `limit_field = total_count`.
  6. Write `*out_mask = selected_mask`, zero `*out_range`, write `out_range[+0x00] = (peak_count > 2 ? peak_count : 0) << 18`, and update `out_range[+0x04] = ((old_val & 0x3FFFF) | ((limit_field + 1) << 18)) - 1`.

### `NT-BATCH84-0003` — `0xa06984` (`sub_140a06984`, `PAGE`, 673 B `.pdata`, `argc = 4`)
- **Purpose:** Serializes NUMA/topology descriptor records of 32 bytes each into a caller-supplied buffer for a given processor group, reporting total required bytes even on overflow.
- **Signature:** `fn(group: u16, out_buf: *mut u8, buf_len: u32, out_len: *mut u32) -> i32` (`NTSTATUS`)
- **Behavior:**
  1. Initialize `status = STATUS_SUCCESS (0)`, `written = 0`.
  2. For each node `i = 0..g_node_count` (`0xfc6ac0`): load `node = g_node_ptrs[i]` (`0xfc8c80`). Skip if `node.u8[+0xd0] != group`.
     - **Record type `3` (primary slot):** read `mask = node.u64[+0x8c18 + 8 * group]`; if non-zero, let `proc_idx = g_proc_map[(group << 6) | bsr(mask)]` (`0xf22ad8`). If `proc_idx == node.u32[+0x24]`, add `32` to `written`; if `written <= buf_len`, write `{ mask, type=3, 0, 0, 0 }` (32 B), else set `status = STATUS_INFO_LENGTH_MISMATCH (0xC0000004)`.
     - **Record type `0` (secondary slot):** read `mask = node.u64[+0x8e60]`; if non-zero and its `bsr`-mapped processor index equals `node.u32[+0x24]`, add `32`; if fits, write `{ mask, type=0, flag=(node.u64[+0xc8] != mask) as u8, 0... }`, else set `status = STATUS_INFO_LENGTH_MISMATCH`.
     - **Record type `2` (per-domain array):** for `j = 0..node.u32[+0x8b94]`, inspect entry at `node + 0x108 * j`: if `group < entry.u16[+0xaf00]`, read `mask = entry.u64[+0xaf08 + 8 * group]`. If its `bsr`-mapped index matches `node.u32[+0x24]`, add `32`; if fits, write `{ mask, type=2, 0, copy_12B_from(node + 0x8b58 + 12*j), 0 }`, else set `status = STATUS_INFO_LENGTH_MISMATCH`.
  3. **Record type `1` (group summary):** for `k = 0..g_group_count` (`0xfc5000`), call `sub = H02(g_group_array[k], group)`. If `sub != NULL && sub.u64[+0x80] != 0`, add `32`; if fits, write `{ sub.u64[+0x80], type=1, k, 0, 0 }`, else set `status = STATUS_INFO_LENGTH_MISMATCH`.
  4. Always store `*out_len = written` and return `status`.

### `NT-BATCH84-0004` — `0xc20db0` (`sub_140c20db0`, `INIT`, 647 B `.pdata`, `argc = 8` **`GT4`**)
- **Purpose:** Validates and flattens a variable-length range table pointed to by global `0xf8fc90`, verifying entry bounds, total span, capacity limits, and complete coverage of a requested ID set.
- **Signature:** `fn(out_cnt_a: *mut u32, max_a: u32, out_cnt_b: *mut u32, max_b: u32, out_hdr_plus1: *mut u32, keys_a: *mut u32, vals_b: *mut u32, out_flat: *mut u32)`
- **Table header (`*0xf8fc90`):** `+0x04: u32 total_len`, `+0x24: u32 entries_off`, `+0x28: u32 expected_span`, `+0x2c: u32 hdr_val`.
- **Entry layout (variable stride, byte length `len = entry.u8[+0x01]`):** `+0x02: u32 start`, `+0x06: u32 end_inclusive`, `+0x0a: u32 count`.
- **Validation pass (returns early without modifying outputs on any failure):**
  1. Require `total_len >= 0x38`, `total_len >= entries_off`, `entries_off >= 0x38`.
  2. If `out_hdr_plus1 != NULL`, require `(hdr_val + 1) >= *out_hdr_plus1`.
  3. Require `(expected_span + 1) <= max_a` and `*out_cnt_a <= max_a`.
  4. If `max_b != 0`, require `*out_cnt_b <= max_b`.
  5. Walk entries from `entries_off` while `pos + 2 <= total_len`, `len >= 2`, and `pos + len <= total_len`:
     - Require `end >= start`, `span = (end - start + 1) <= max_a`, `total_span += span <= max_a`.
     - Require `count <= 0x800` (and `<= max_b` if `max_b != 0`).
     - Require `total_items += count * span <= 0x800` (and `<= max_b` if `max_b != 0`).
     - For each `id` in `start..=end`, if `id` is found at index `idx` in `keys_a[0..*out_cnt_a]`, set bit `idx` of a 64-bit `seen_mask` and require `vals_b[idx] <= count`.
  6. Require `seen_mask == (1u64 << *out_cnt_a) - 1` and `total_span == expected_span`.
- **Commit pass:** Walk the validated entries again; for each `id` in `start..=end`, look up or append `id` in `keys_a`, compute `delta = count - prev_val` (where `prev_val = 0` for new keys), update `vals_b[idx] = count`, advance `*out_cnt_b += delta`, and if `out_flat != NULL && delta != 0`, fill `out_flat[old_cnt_b..old_cnt_b + delta]` with `id`. Finally, if `out_hdr_plus1 != NULL`, write `*out_hdr_plus1 = hdr_val + 1`.
- **Edge case:** `seen_mask` is 64 bits wide (`*out_cnt_a <= 63` assumed by caller).

### `NT-BATCH84-0005` — `0xc5ec20` (`sub_140c5ec20`, `INIT`, 567 B `.pdata`, `argc = 1`)
- **Purpose:** Scans a 64-bit-word bitmap embedded in a control struct to locate runs of clear bits (`0`) bounded by set bits (`1`); if any corresponding 16-qword bucket in the pointer array contains a non-`NULL` entry, sets flag bit `0x02` at `[ctx+0x24]` and stops.
- **Signature:** `fn(ctx: *mut ScanCtx)`
- **Layout (`ScanCtx`):** `+0x08: *const *const u8 buckets` (stride `128 B` = 16 pointers per index), `+0x10: u32 bit_count`, `+0x18: u64 bitmap_ptr` (bit `2` indicates a 32-bit-aligned base shifted back by 4 bytes with a `+32` bit offset), `+0x24: u32 flags`.
- **Behavior:**
  1. Adjust `base_ptr = bitmap_ptr - (bitmap_ptr & 4)` and `bit_bias = (bitmap_ptr & 4) ? 32 : 0`.
  2. Starting at `idx = 0`, repeatedly:
     - Find first **clear** (`0`) bit at or after `idx` (wrapping to `0..=idx` once if not found, stopping if none exists).
     - Find first **set** (`1`) bit at or after `clear_idx + 1` (wrapping once; clamping to `bit_count` if none).
     - For each bucket `b` in `clear_idx..set_idx`, check all 16 `u64` slots at `buckets + b * 128`. If any slot is non-`NULL`, set `ctx.flags |= 0x02` and return immediately.
     - Continue from `idx = set_idx` while `idx < bit_count`.

### `NT-BATCH84-0006` — `0x675e74` (`sub_140675e74`, `.text`, 551 B `.pdata`, `argc = 2`)
- **Purpose:** Clears set-bit runs intersecting `[start, start + count)` across the two global 64-bit-granularity bitmaps at `0xe301d0` using `RtlClearBitsEx` (`0x2ae460`).
- **Signature:** `fn(start: u64, count: u64)`
- **Behavior:**
  1. Loop twice (`slot = 0, 1`) over `bm = &g_bitmaps[slot]` (`0xe301d0`, stride `0x10`).
  2. Check `g_bitmap_enabled` (`0xe301f0`): if `0`, skip to the next slot. (`QUIRK-BATCH84-0002`: both iterations test the same `u32` at `0xe301f0` rather than a per-slot field.)
  3. Set `cur = start`, `rem = count`. While `rem != 0`:
     - Find the first **set** (`1`) bit in `bm` at or after `cur` (wrapping to `0..=cur` once).
     - If not found, or `found < cur`, or `found >= cur + rem`, break to the next slot.
     - Find the length `run_len` of the contiguous set-bit run starting at `found` (capped at `bm.size - found`).
     - Clamp `to_clear = min(run_len, rem)`, call `RtlClearBitsEx(bm, found, to_clear)`, advance `cur += to_clear`, and decrement `rem -= to_clear`.

### `NT-BATCH84-0007` — `0x4f11b0` (`sub_1404f11b0`, `.text`, 531 B `.pdata`, `argc = 10` **`GT4`**)
- **Purpose:** Adjusts a discrete frequency/performance-step index upward and downward to match a target demand using threshold helper `H03` (`0x4186f0`).
- **Signature:** `fn(table_idx: u32, cfg: *const u8, base: u64, step_vals: *const u32, floors: *const u64, weights: *const u32, target: u64, cur_idx: u32, count: u32, out_idx: *mut u32) -> u32`
- **Return codes:** `0` = unchanged, `1` = stepped down, `2` = stepped up.
- **Table offsets inside `cfg`:** base offset `base_off = (table_idx != 0) ? 0x40 : 0`. Upward threshold bytes at `cfg + base_off + 0x133 + min(idx, 0x3f)`; downward threshold bytes at `cfg + base_off + 0x0b3 + min(idx, 0x3f)`.
- **Behavior:**
  1. Compute residual `rem = target - sum(weights[0..cur_idx])` (wrapping 64-bit subtraction).
  2. **Step-up phase:** while `idx < count`, compute `floor = floors ? floors[idx] : 0`. If `H03(base, step_vals[idx], floor, up_pct, table_idx) == 0` OR `H03(base, rem, 0, up_pct_arg, table_idx) == 0`, stop. *(Note: the exact second check passes `r8 = 0` and preserves `r9d = up_pct`.)* Otherwise subtract `weights[idx]` from `rem` and increment `idx`.
  3. If `idx > cur_idx`, write `*out_idx = idx` and return `2`.
  4. **Step-down phase:** starting from `save = idx`, while `idx > 0`: decrement `idx`, add `weights[idx]` back to `rem`, check both `H03` conditions with the downward threshold byte `cfg[base_off + 0x0b3 + min(idx, 0x3f)]`. If both return non-zero, loop continues; otherwise stop keeping `save`.
  5. Write `*out_idx = save`. Return `1` if `save < cur_idx`, else `0`.

### `NT-BATCH84-0008` — `0x425f34` (`sub_140425f34`, `.text`, 521 B `.pdata`, `argc = 3`)
- **Purpose:** Flushes pending sample state via `H04` (`0x33ac38`), then converts per-entry telemetry structs (stride `0x3f8`) into compact output records (stride `0x1a0`) with `1,000,000`-scaled durations via `0x4269dc`.
- **Signature:** `fn(ctx: *mut TelemetryCtx, out: *mut u8, out_total_scaled: *mut u64)`
- **Behavior:**
  1. Call `H04(ctx)` to fold any active pending duration into its histogram bucket.
  2. Load `src = ctx.u64[+0x08]`. Copy header fields `[+0x00..+0x18]` (`u32` at `+0x00,+0x04,+0x08,+0x0c`, `u64` at `+0x10`) to `out`; read `entry_count = src.u32[+0x00]` and `acc = src.u64[+0x18]`.
  3. For each entry `i = 0..entry_count` (`src_e = src + 0x378 + 0x3f8 * i`, `dst_e = out + 0x20 + 0x1a0 * i`):
     - `dst_e.u32[+0x00] = src_e[-0x340] + src_e[-0x344] + src_e[-0x348]` (sum of 3 `u32` counts).
     - Copy `src_e[-0x344]` -> `dst_e[+0x04]`, `src_e[-0x348]` -> `dst_e[+0x14]`, `src_e[-0x33c]` -> `dst_e[+0x08]`.
     - Accumulate `acc += src_e.u64[-0x350]`.
     - Scale `src_e.u64[-0x350]` -> `dst_e.u64[-0x08]`, `src_e.u64[-0x338]` -> `dst_e.u32[+0x0c]`, `src_e.u64[-0x330]` -> `dst_e.u32[+0x10]` via `sub_1404269dc(val, 1_000_000)`.
     - For `b = 0..16` (src stride `0x20` starting at `src_e - 0x208`, dst stride `0x18` starting at `dst_e + 0x24`): scale 3 `u64`s (`-0x10`, `-0x08`, `0x00`) by `1_000_000` into `dst` (`u64` at `-0x0c`, `u32` at `-0x04`, `u32` at `0x00`) and copy `u32` at `src+0x08` to `dst-0x14`.
     - For `s = 0..4` (stride `0x20` starting at `src_e - 0x290`): if `src_s.u32[+0x10] != 0`, add it to `dst_e.u32[+0x28]`, add `scale(src_s.u64[-0x08])` to `dst_e.u64[+0x18]`, update `dst_e.u32[+0x20] = min(cur, scale(src_s.u64[0x00]))`, and `dst_e.u32[+0x24] = max(cur, scale(src_s.u64[+0x08]))`.
     - Add 6 `u32` counters at `src_e + 0x20 * m` (`m = 0..6`) into `dst_e.u32[+0x08]`.
  4. If `out_total_scaled != NULL`, write `*out_total_scaled = sub_1404269dc(acc, 1_000_000)`.

### `NT-BATCH84-0009` — `0x4184e4` (`sub_1404184e4`, `.text`, 516 B `.pdata`, `argc = 10` **`GT4`**)
- **Purpose:** Companion frequency/performance-step selector with identical signature, threshold tables, return codes (`0`/`1`/`2`), and behavior to `NT-BATCH84-0007` (`0x4f11b0`).
- **Signature:** Same 10-argument ABI as `NT-BATCH84-0007`. Both call `H03` (`0x4186f0`).

### `NT-BATCH84-0010` — `0x2ae25c` (`sub_1402ae25c`, `.text`, 495 B `.pdata`, `argc = 6` **`GT4`**)
- **Purpose:** Clears the intersected subrange `[start_pfn, end_pfn]` within a cluster bitmap (using `RtlClearBitsEx` and cluster base helper `H05`), then updates high/low watermarks at `[state+0x10]` and `[state+0x20]`.
- **Signature:** `fn(state: *mut ClusterBitmapState, start_pfn: u64, end_pfn: u64, hi_desc: *const SpanDesc, lo_desc: *const SpanDesc, out_cleared: *mut u32)`
- **Behavior:**
  1. Compute `base_full = H05(state, 0)`, `base = base_full >> 16`.
  2. If `start_pfn == 0 && base == 0`, clamp `start_pfn = 1`.
  3. Require `start_pfn <= end_pfn`, `end_pfn >= base`, and `start_pfn < state.size + base`; otherwise return immediately.
  4. Clamp `cl_start = max(start_pfn, base)` and `cl_end = min(end_pfn, state.size + base - 1)`; track `partial = (start_pfn < base) || (end_pfn >= state.size + base)`.
  5. Convert to relative offsets `rel_start = cl_start - base`, `rel_end = end_pfn - base`, `rel_limit = state.u64[+0x40] - base`.
  6. If `*out_cleared == 0`, call `RtlClearBitsEx(state, rel_start, (cl_end - cl_start + 1))`, and if `!partial`, set `*out_cleared = 1`.
  7. Update `state.u64[+0x10]` (low-mark) if `old_low > rel_start` (clamping against `rel_limit` when both `old_low` and `state.u64[+0x20]` are `>= rel_limit`).
  8. Compute upper bound `hi` from `hi_desc` (`((hi_desc.u8[+0x21] << 32 | hi_desc.u32[+0x1c]) << 12 | 0xFFF) + 0xFFFF >> 16`, subtracting `base`, with fallback `1` when `base_full < 0x10000`). Apply watermark clamp against `rel_end`, `lo_desc` (4-bit shifted span from `+0x18/+0x20`), `state.u64[+0x20]`, and `state.u64[+0x18]`; if valid, update `state.u64[+0x20] = hi`.

### `NT-BATCH84-0011` — `0xb83580` (`sub_140b83580`, `PAGEKD`, 488 B `.pdata`, `argc = 2`)
- **Purpose:** Compares the global active target descriptor (`*0xfc0fd8`) against a candidate descriptor, supporting transport-type matching and wildcard values (`0xFF` for `u8`, `0xFFFF` for `u16`, `0xFFFFFFFF` for `u32`).
- **Signature:** `fn(unused_rcx: usize, cand: *const TargetDesc) -> bool` (`al` = `0` or `1`)
- **Layout (`TargetDesc`):** `+0x00: u32 ip0`, `+0x04: u32 ip1`, `+0x0e: u8 b0`, `+0x0f: u8 b1`, `+0xcc: u16 w0`, `+0xce: u16 w1`, `+0xdc: u32 kind`, `+0xe0: *const u16 name`, `+0xe8: u32 name_len`.
- **Behavior:**
  1. Load `cur = *0xfc0fd8`. Determine effective kind `eff`: if `cur.kind == 2`, `eff = 2`; else if `cand.kind == 2`, `eff = cur.kind`; else require `cur.kind == cand.kind` (return `false` if unequal) and set `eff = cur.kind`.
  2. If `eff == 0 || eff == 2` (`(eff & ~2) == 0`): wildcard-match `b0` (`0xFF`), `b1` (`0xFF`), `ip0` (`0xFFFFFFFF`), `ip1` (`0xFFFFFFFF`). If all four match, return `true`.
  3. If `cur.kind == 1 || cand.kind == 2`: wildcard-match `w0` (`0xFFFF`), `w1` (`0xFFFF`). If both match, match `name`: if either `name_len == 0xFFFFFFFF`, return `true`; else if `cur.name_len == cand.name_len && wcsncmp(cur.name, cand.name, cur.name_len) == 0`, return `true`.
  4. If `cand.kind == 3 && cur.kind == 3`: wildcard-match `w0` (`0xFFFF`) and `w1` (`0xFFFF`) and return result.
  5. Otherwise return `false`.

### `NT-BATCH84-0012` — `0x8cca5c` (`sub_1408cca5c`, `PAGE`, 487 B `.pdata`, `argc = 3`)
- **Purpose:** Validates an `"ASCC"` binary container header, its version, table bounds, 8-byte alignments, embedded UTF-16LE name (via `H06`), and entry-count sum check, outputting a specific diagnostic error code on failure.
- **Signature:** `fn(buf: *const u8, buf_len: u32, out_err: *mut u32) -> bool`
- **Validation order & exact `*out_err` codes:**

| Step | Condition Required | Error Code if Failed |
|---|---|---:|
| 1 | `buf_len >= 0xD0` | `0x0A` (10) |
| 2 | `(buf as usize & 7) == 0` | `0x0F` (15) |
| 3 | `buf.u32[+0x00] == 0x1F` and `buf.u32[+0x04] == 0x43435341` (`"ASCC"`) | `0x14` (20) |
| 4 | `buf_len <= 0x10000000` (256 MiB) | `0x17` (23) |
| 5 | `buf.u32[+0x4C] <= 1` (format/version) | `0x19` (25) |
| 6 | `sec2_cnt = buf.u32[+0x64] <= 0x84000` and `sec1_cnt = buf.u32[+0x54] <= 0x100000` | `0x1E` (30) |
| 7 | `buf.u32[+0x08] == buf_len` | `0x23` (35) |
| 8 | `H06(buf + 0x0C) == true` (non-empty UTF-16LE name, see `QUIRK-BATCH84-0003`) | `0x25` (37) |
| 9 | `p1 = buf + buf.u32[+0x50]` is 8-byte aligned | `0x26` (38) |
| 10 | `buf <= p1 < buf + buf_len` | `0x28` (40) |
| 11 | `p1_end = p1 + sec1_cnt * 16 - 1` satisfies `buf <= p1_end < buf + buf_len` | `0x32` (50) |
| 12 | Sum of 10 `u32`s at `buf + 0x70..0x98` is `>= buf.u32[+0x58]` | `0x78` (120) |
| 13 | If `sec2_cnt == 0`: succeed (`*out_err = 0`, return `true`) | — |
| 14 | `p2 = buf + buf.u32[+0x60]` is 8-byte aligned | `0x41` (65) |
| 15 | `buf <= p2 < buf + buf_len` | `0x50` (80) |
| 16 | `p2_end = p2 + sec2_cnt * 24 - 1` satisfies `buf <= p2_end < buf + buf_len` | `0x5A` (90) |

- On success, sets `*out_err = 0` and returns `true`; on failure, sets `*out_err = code` and returns `false`.

### `NT-BATCH84-0013` — `0x397e88` (`sub_140397e88`, `.text`, 459 B `.pdata`, `argc = 2`)
- **Purpose:** Checks whether a candidate interval node can be inserted without overlapping existing intervals in two splay trees rooted at `[tree+0x08]` (keyed via offset `-0x18`) and `[tree+0x10]` (plain nodes), splaying the last visited node via `RtlSplay` (`0x398640`) and delegating flagged sub-range checks to `H07` (`0x4fbe5c`).
- **Signature:** `fn(tree: *mut DualSplayTree, node: *const IntervalNode) -> bool`
- **Behavior:**
  1. **Tree A (`[tree+0x08]`):** if non-`NULL`, descend comparing `node.u64[+0x00]` (low) and `node.u64[+0x28]` (high) against each visited node's interval (`[entry+0x10]` / `[target+0x08]`), tracking last visited link. If a match is found and `entry.u8[+0x08] != 0`, call `H07(entry, node, &node.u64[+0x28])` to locate any overlapping sibling; if conflict found and `(node.u64[+0x08] != 0 || conflict.u64[+0x10] != 0)`, return `false`. Otherwise splay last visited link and store new root at `[tree+0x08]`.
  2. **Tree B (`[tree+0x10]`):** if non-`NULL`, descend comparing `node.u64[+0x00]`/`node.u64[+0x28]` against each node's `[+0x40]`/`[+0x18]` (skipping exact empty sentinels where `[+0x20]==0`). If an overlap is found and `(node.u64[+0x08] != 0 || hit.u64[+0x20] != 0)`, return `false`. Otherwise splay last visited link and store new root at `[tree+0x10]`.
  3. Return `true` when no disallowed overlap exists.

### `NT-BATCH84-0014` — `0x44dcd4` (`sub_14044dcd4`, `.text`, 395 B `.pdata`, `argc = 11` **`GT4`**)
- **Purpose:** Constructs a 32-byte (`4 × u64`) packed descriptor struct (`out`) from scalar attributes, optional PFN, and either an explicit `w2` override or `H08` (`0x4fbea4`).
- **Signature:** `fn(ctx: *const DescCtx, addr_val: u64, has_addr: u8, flag_b: u8, flag_c: u8, tag_u16: u16, has_pfn: u32, pfn: u64, override_w2: *const u64, aux_desc: *const AuxDesc, out: *mut Desc32)`
- **Exact bitfield assembly (Python-verified):**
  1. Zero all 32 bytes (`w0 = w1 = w2 = w3 = 0`).
  2. If `has_addr != 0`:
     - If `flag_c != 0`: `w1 = 0x00000001_00000000`.
     - `w0 = (w0 & 0xE1FFFFFF_FFFFFFFF) | 0x01800000_00000000`.
     - `w0 ^= (addr_val << 58) & 0x1C000000_00000000`.
     - Set `u16` at `out+0x0a` to `(addr_val >> 3) & 0xFFFF`.
     - `w1 ^= ((addr_val << 24) ^ w1) & 0xFFFFF800_00000000`.
     - If `flag_b != 0`: `w0 |= 0x00400000_00000000`.
  3. Set `u16` at `out+0x08` to `tag_u16`.
  4. If `has_pfn != 0`: `w0 = (w0 & 0xFFF00000_000009FF) | 0x800 | ((pfn << 12) & 0x000FFFFF_FFFFF000)`.
  5. If `override_w2 != NULL`: `w2 = *override_w2`; else call `H08(ctx, aux_desc, out)` which writes `w2`.
  6. Finalize constants: `w0 |= 0x60000000_00000003`, `w1 = (w1 & ~0x00000200_00000000) | 0x00000100_00000000`, `w2 |= 0xC3000000_00000000`. Write `(w0, w1, w2)` back (`w3` stays `0`).

### `NT-BATCH84-0015` — `0x70e3a0` (`sub_14070e3a0`, `PAGE`, 380 B `.pdata`, `argc = 2`)
- **Purpose:** Selects the lowest-ranked candidate range descriptor using `H09` (`0xac8e20`), intersects it with its assigned bucket range, aligns `[lo, hi]` to the entry's granularity/alignment constraints, and writes the updated selection back into `req`.
- **Signature:** `fn(table: *const RangeTable, req: *mut RangeReq) -> bool`
- **Layouts:**
  - `RangeTable`: `+0x38: u16 bucket_count`, `+0x40: *const RangePair16 buckets` (`lo: u64`, `hi: u64`).
  - `RangeReq`: `+0x10: u64 out_lo`, `+0x18: u64 out_hi`, `+0x28: *const Candidate64 selected`, `+0x30: u32 cand_count`, `+0x38: *mut Candidate64 cands`.
  - `Candidate64` (stride `0x40`): `+0x00: u64 lo`, `+0x08: u64 hi`, `+0x10: u64 length`, `+0x18: u64 align`, `+0x20: i32 rank` (updated by `H09`).
- **Behavior:**
  1. Loop: if `req.selected != NULL`, re-evaluate it via `H09(table, req.selected)`. Otherwise clear `rank = 0` on every candidate and evaluate each via `H09`.
  2. Pick `best` = candidate with minimum signed `i32` `rank`. If `best.rank == 0x7FFFFFFF`, return `false`.
  3. Compute `lo = best.lo`, `hi = best.hi`. If `best.rank` is not `0x7FFFFFFD` or `0x7FFFFFFE`, map `b_idx = (rank > 0) ? (rank - 1) : (~rank)` and intersect: `lo = max(lo, bucket.lo)`, `hi = min(hi, bucket.hi)`.
  4. If `best.length != 0`: round `aligned_lo = ((lo - 1 + align) / align) * align`. If `hi - aligned_lo < best.length - 1`, store `req.selected = best` and retry loop. Otherwise compute `aligned_hi = ((hi + 1 - length) / align) * align` — specifically `r11 = length - (hi + 1 - length) % align; aligned_hi = (r11 - 1) + (hi + 1 - length)`.
  5. If `(aligned_lo, aligned_hi, best)` matches `(req.out_lo, req.out_hi, req.selected)`, retry loop; else store all three and return `true`.

### `NT-BATCH84-0016` — `0x45a368` (`sub_14045a368`, `.text`, 370 B `.pdata`, `argc = 3`)
- **Purpose:** Converts a multi-NUL `UNICODE_STRING` into a newly allocated paged-pool UTF-16LE buffer where every embedded `0x0000` word is replaced by `"\r\n\t\t"` (`0x000d, 0x000a, 0x0009, 0x0009`), storing the result in a 16-byte output descriptor.
- **Signature:** `fn(src: *const UNICODE_STRING, out_desc: *mut OutStr16, out_alloc: *mut u8) -> i32` (`NTSTATUS`)
- **Layouts:** `OutStr16`: `+0x00: *mut u16 buf`, `+0x08: u32 byte_len`, `+0x0c: u32 reserved (0)`.
- **Behavior:**
  1. If `src == NULL || src.Buffer == NULL`: if `out_desc != NULL`, call `H10(out_desc)` (sets `buf = L"-"`, `byte_len = 4`, `reserved = 0`). Return `STATUS_SUCCESS`.
  2. `cch = src.Length >> 1`. Compute `out_cch = 1 + sum_{i=0..cch} (src[i] == 0 ? 4 : 1)` checking 32-bit unsigned overflow (`STATUS_INTEGER_OVERFLOW = 0xC0000095`).
  3. `QUIRK-BATCH84-0004`: if `(out_cch - 1) > cch` (i.e., at least one interior `0x0000` word was encountered), set `prepend = 1` and add `4` more UTF-16 chars to `out_cch` (overflow-checked).
  4. Compute `bytes = (out_cch as u64) * 2`. If `bytes > 0xFFFFFFFF`, return `STATUS_INTEGER_OVERFLOW`. If `bytes > 0xFFFF`, return `STATUS_INVALID_PARAMETER (0xC000000D)`.
  5. Allocate `buf = ExAllocatePool2(0x100, bytes, 'SeAk')`. If `NULL`, return `STATUS_NO_MEMORY (0xC0000017)`.
  6. Set `*out_alloc = 1`. If `prepend`, emit `0x000d, 0x000a, 0x0009, 0x0009`. Copy each word of `src[0..cch]`, expanding `0x0000` to `0x000d, 0x000a, 0x0009, 0x0009` (overflow-checked cursor). Write trailing `0x0000`.
  7. Write `out_desc = { buf, bytes as u32, 0 }` and return `STATUS_SUCCESS`.

### `NT-BATCH84-0017` — `0x794688` (`sub_140794688`, `PAGE`, 369 B `.pdata`, `argc = 5` **`GT4`**)
- **Purpose:** Copies `bit_count` bits (LSB-first within each byte) from bit offset `src_bit_off` in `src` to bit offset `dst_bit_off` in `dst`, preserving untouched bits in partial leading/trailing bytes and using `memmove` (`0x6c3640`) for byte-aligned bulk copies.
- **Signature:** `fn(dst: *mut u8, dst_bit_off: u32, src: *const u8, src_bit_off: u32, bit_count: u64)`
- **Behavior:**
  1. If `bit_count == 0`, return immediately.
  2. If `dst_bit_off != 0`: copy `lead = min(8 - dst_bit_off, bit_count)` bits from `src` (spanning 1 or 2 source bytes depending on `src_bit_off`) into `dst[0]` using mask table `0x0034850[lead]`; advance `dst`, update `src`/`src_bit_off`, reset `dst_bit_off = 0`, and subtract `lead` from `bit_count`.
  3. For `full_bytes = bit_count >> 3`: if `src_bit_off == 0`, call `memmove(dst, src, full_bytes)`; otherwise loop combining `(src[i] >> src_bit_off) | (src[i+1] << (8 - src_bit_off))` into `dst[i]`.
  4. For `tail = bit_count & 7`: if `tail > 0`, merge the remaining `tail` bits into the low `tail` bits of `*dst` using mask `0x0034850[tail]`, preserving upper bits.

### `NT-BATCH84-0018` — `0x408e1c` (`sub_140408e1c`, `.text`, 366 B `.pdata`, `argc = 4`)
- **Purpose:** Searches a 32-bit-chunked bitmap for a run of at least `min_len` bits starting from `*out_pos`, returning the best run length found (capped at `min_len`) and writing its start bit to `*out_pos`.
- **Signature:** `fn(ctx: *const OuterCtx, out_pos: *mut u32, min_len: u32, flags: u32) -> u32`
- **Behavior:**
  1. Build local `RunCtx { val = ctx.u32[+0x00], pad = 0, ptr = ctx.u64[+0x50].u64[+0x20] }`.
  2. Call `sub_140409a00(&run_ctx, *out_pos, 0xFFFFFFFF, min_len, &found_pos)` repeatedly.
  3. Track `best_len` and `best_pos`. Whenever a returned run satisfies `len >= best_len`, refine within the single 32-bit word (`ctx.u64[+0x50].u64[+0x10][word_idx]`) using `min(min_len, 32)` to find the best aligned sub-run.
  4. If bit `7` of `flags` (`(flags as i8) < 0`, exact-length mode) is set and `best_len < min_len`, force `best_len = 0` and `best_pos = 0`.
  5. Write `*out_pos = best_pos` and return `best_len`.

### `NT-BATCH84-0019` — `0x926c70` (`sub_140926c70`, `PAGE`, 363 B `.pdata`, `argc = 4`)
- **Purpose:** Expands a descriptor array of `(base_va: u64, len: u32)` virtual address ranges into a flat paged-pool array of 4 KiB page addresses.
- **Signature:** `fn(proc_ctx: *const *const u8, range_list: *const RangeList, allow_flag1: u8, out_ptr: *mut *mut FlatPageList) -> i32` (`NTSTATUS`)
- **Layouts:**
  - `RangeList`: `+0x00: u32 flags` (bit `0x01` = single-slot mode when `allow_flag1 == 0`), `+0x10: u32 count`, `+0x18: *const VaRange16 ranges` (`base: u64`, `len: u32`, pad `u32`).
  - `FlatPageList`: `+0x00: u64 reserved`, `+0x08: u32 count`, `+0x0c: u32 flags`, `+0x10: [u64; count] pages`.
- **Behavior:**
  1. **Special mode:** if `(range_list.flags & 1) != 0 && allow_flag1 == 0`, allocate 24 bytes via `ExAllocatePool2(0x100, 24, 'PfRL')`; return `STATUS_INSUFFICIENT_RESOURCES (0xC000009A)` if `NULL`. Initialize `{ reserved=0, count=1, flags=0, pages[0]=0 }`, write `*out_ptr`, return `STATUS_SUCCESS`.
  2. **Normal mode:** sum `total_slots = sum_{i=0..count} (2 + (ranges[i].len >> 12))` (note conservative `+2` per range). Compute `alloc_bytes = (total_slots as u64) * 8 + 16`. If `alloc_bytes > 0xFFFFFFFF`, return `STATUS_INTEGER_OVERFLOW (0xC0000095)`.
  3. Allocate via `ExAllocatePool2(0x100, alloc_bytes as u32, 'PfRL')`; return `STATUS_INSUFFICIENT_RESOURCES` if `NULL`. Zero header bytes `[+0x00..+0x10]`; if `(range_list.flags & 1) != 0`, set `flags = 1`.
  4. For each range, round `cur = (proc_ctx[0].u8[+0x50] & 2) ? (base & ~0xFFF) : base`; append `cur` while `cur < base + len`, stepping `cur += 0x1000` and incrementing `out.count`.
  5. Write `*out_ptr = out` and return `STATUS_SUCCESS`.

### `NT-BATCH84-0020` — `0x408c78` (`sub_140408c78`, `.text`, 355 B `.pdata`, `argc = 3`)
- **Purpose:** Re-positions a node in an embedded red-black tree at `[ctx+0x70]` when its priority `(u32[+0x34], u32[+0x30])` violates ordering relative to its predecessor or successor.
- **Signature:** `fn(ctx: *mut TreeCtx, node: *mut RbNode, is_increase: u32)`
- **Behavior:**
  1. Find neighbor `nbr`: if `is_increase != 0`, find in-order **successor**; else find in-order **predecessor** (using parent links masked with `-4` to strip red/black bits; return immediately if no predecessor exists).
  2. Check violation: if `is_increase != 0`, return unless `nbr.u32[+0x34] <= node.u32[+0x34]`. If `is_increase == 0`, return unless `nbr.u32[+0x34] >= node.u32[+0x34]`.
  3. Call `RtlRbRemoveNode(&ctx.tree, node)`.
  4. Walk from tree root (handling encoded XOR-parent links when `tree.u8[+0x08] & 1 != 0`) comparing `(node.u32[+0x34], node.u32[+0x30])` against each node to find `(parent, right_child_flag)`.
  5. Call `RtlRbInsertNodeEx(&ctx.tree, parent, right_child_flag, node)`.

### `NT-BATCH84-0021` — `0x4803cc` (`sub_1404803cc`, `.text`, 354 B `.pdata`, `argc = 3`)
- **Purpose:** Marks bit `target_bit` set, then greedily fills clear-bit runs strictly below `target_bit` up to `need_count` total bits using `RtlSetBits` (`0x386340`) and `RtlClearBits` (`0x385af0`), clears `target_bit` back to `0`, and returns the count of bits actually filled.
- **Signature:** `fn(hdr: *mut RTL_BITMAP, target_bit: u32, need_count: u32) -> u32`
- **Behavior:**
  1. Call `RtlSetBits(hdr, target_bit, 1)`.
  2. Set `filled = 0`, `cursor = 0`. While `cursor < target_bit` and `cursor < hdr.SizeOfBitMap` and `filled < need_count`:
     - Scan 32-bit words of `hdr.Buffer` for the next clear-bit run `[run_start, run_end)`.
     - If no clear bit exists, `run_len == 0`, or `run_start >= target_bit`, stop.
     - Set `chunk = min(run_len, need_count - filled)`. Call `RtlSetBits(hdr, run_start, chunk)`.
     - Advance `filled += chunk`, `cursor = run_start + chunk`.
  3. Call `RtlClearBits(hdr, target_bit, 1)` and return `filled`.

### `NT-BATCH84-0022` — `0xb5e694` (`sub_140b5e694`, `PAGELK`, 354 B `.pdata`, `argc = 5` **`GT4`**)
- **Purpose:** Walks a descriptor table array updating entries of kind `4` (value replace), `5` (bitmask clear/set), and `6` (two-state masked swap with auxiliary saved-state slot) in place.
- **Signature:** `fn(tbl: *mut RemapTable, match_val: u32, repl_val: u32, old_spec: *const RemapSpec, new_spec: *const RemapSpec) -> u32` (always returns `0`)
- **Layouts:**
  - `RemapTable`: `+0x14: i32 start_idx`, `+0x18: i32 end_idx`, `+0x28: *mut Entry56 entries` (stride `0x38`), `+0x30: *mut Aux16 aux` (stride `0x10`).
  - `Entry56`: `+0x18: u32 kind`, `+0x20: u32 field_a`, `+0x24: u32 field_b`.
  - `Aux16`: `+0x02: u8 saved_active`, `+0x04: u32 saved_a`, `+0x08: u32 saved_mask`.
  - `RemapSpec`: `+0x00: u32 kind`, `+0x08: u32 val_a`, `+0x0c: u32 val_b`.
- **Behavior:** For each `i` in `0..(tbl.end_idx - tbl.start_idx)` (no-op if `<= 0`):
  - **Kind `4`:** if `entry.field_a == match_val`, set `entry.field_a = repl_val`.
  - **Kind `5` (when `old_spec.kind == 5`):** if `(entry.field_a & old_spec.val_a) != 0`, clear `old_spec.val_a` bits from `entry.field_a`; if `new_spec.kind == 5`, also OR `new_spec.val_a` bits into `entry.field_a`.
  - **Kind `6` (when `old_spec.kind == 6`):**
    - If `aux.saved_active == 0`: require `entry.field_a == old_spec.val_a`. If `new_spec.val_a == old_spec.val_a`, replace `old_spec.val_b` mask bits in `entry.field_b` with `new_spec.val_b`. Else save `(saved_a = entry.field_a, saved_mask = entry.field_b & ~old_spec.val_b, saved_active = (saved_mask != 0))` and overwrite `(field_a, field_b) = (new_spec.val_a, new_spec.val_b)`.
    - If `aux.saved_active != 0`: if `aux.saved_a == old_spec.val_a && (aux.saved_mask & old_spec.val_b) != 0`, OR `new_spec.val_b` into `entry.field_b`, clear `old_spec.val_b` from `aux.saved_mask`, and clear `aux.saved_active = 0` when `aux.saved_mask == 0`.
  - Always returns `0`.

### `NT-BATCH84-0023` — `0x5770b0` (`sub_1405770b0`, `.text`, 352 B `.pdata`, `argc = 1`)
- **Purpose:** Emulates an x86 16-bit or 32-bit `RCR` (rotate right through carry) instruction on `EmuCtx`, updating `EFLAGS` (`CF`, `PF`, `ZF`, `SF`, `OF`) and committing the result through `sub_140473b3c`.
- **Signature:** `fn(ctx: *mut EmuCtx)`
- **Layout (`EmuCtx`):** `+0x10: u32 eflags`, `+0x68: u32 operand`, `+0x6c: u32 cf_in` (in bit 0), `+0x78: u32 width_mode` (`3` = 32-bit, else 16-bit), `+0x90: u8 count`.
- **Behavior:**
  1. If `count == 0`, skip flag updates and write `operand` via `sub_140473b3c(ctx, operand)`.
  2. **32-bit (`width_mode == 3`):**
     - If `count == 1`: set `OF` (bit 11) to `((operand >> 20) ^ (cf_in << 11)) & 0x800`.
     - `cf_out = (operand >> (count - 1)) & 1`.
     - `res = ((cf_in << (32 - count)) | (operand >> count)) as u32`.
     - `sf = (res >> 31) & 1`.
  3. **16-bit (`width_mode != 3`):**
     - If `count == 1`: set `OF` to `((operand >> 4) ^ (cf_in << 11)) & 0x800`.
     - Else if `count > 16`: `count -= 16`, `operand = cf_in as u16`, `cf_in = 0`.
     - `cf_out = (operand >> (count - 1)) & 1`.
     - `res = ((cf_in << (16 - count)) | (operand >> count)) as u16`.
     - `sf = (res >> 15) & 1`.
  4. Using nibble popcount table `0x001a400`: `pf = (~(pop[res & 0xF] + pop[(res >> 4) & 0xF]) & 1) << 2`, `zf = (res == 0) ? 0x40 : 0`. Update `eflags = (eflags & ~0xC5) | cf_out | pf | zf | (sf << 7)`.
  5. Write `sub_140473b3c(ctx, res)`.

### `NT-BATCH84-0024` — `0xb73d30` (`sub_140b73d30`, `PAGELK`, 346 B `.pdata`, `argc = 2`)
- **Purpose:** Performs a 2-way hashed 3-byte LZ match lookup, updates the bucket's 2-slot history (newest at `slot1`, previous shifted to `slot0`), records the winning match pointer at `[state+0x18]`, and returns the match length (`0` if none).
- **Signature:** `fn(cur: *const u8, state: *mut LzState) -> u32`
- **Layout (`LzState`):** `+0x00: *const u8 window_start`, `+0x08: *const u8 input_end`, `+0x10: u32 max_len`, `+0x18: *const u8 out_match_ptr`, `+0x20: [SlotPair16; 4096]` (`slot0` at `+0x08`, `slot1` at `+0x00` shifted by `+0x20`).
- **Behavior:**
  1. Hash the 3 bytes `(b0, b1, b2) = (cur[0], cur[1], cur[2])`: `h = ((((((b0 << 4) ^ b1) << 4) ^ b2) * 0xFFFF9E5F) as i32 >> 4) & 0xFFF` (32-bit wrapping signed multiply by `-24993`).
  2. Read `prev0 = table[h].slot0` (`+0x28 + 16*h`), `prev1 = table[h].slot1` (`+0x20 + 16*h`).
  3. Measure longest matching prefix `len1` at `prev1` (if `window_start <= prev1 < cur` and first 3 bytes match and `max_len > 3`, extend up to `min(max_len, input_end - cur)`).
  4. Measure longest matching prefix `len0` at `prev0` (only if `prev1 < window_start` or `len1 < 3`, wait: specifically if `prev0 >= window_start && prev0 < cur` and 3 bytes match and `max_len > 3`, set base `len0 = 3` and extend only if `max_len > 3`).
  5. Shift bucket: `table[h].slot0 = prev1`, `table[h].slot1 = cur`.
  6. If `len1 >= len0`, store `state.out_match_ptr = prev1` and return `len1`; else store `state.out_match_ptr = prev0` and return `len0`.

### `NT-BATCH84-0025` — `0x5f0bf0` (`sub_1405f0bf0`, `.text`, 345 B `.pdata`, `argc = 3`)
- **Purpose:** Copies `len` bytes from `dst - dist` to `dst` supporting overlapping LZ match distances, with vectorized 1-, 2-, 4-, and 8-byte repeating pattern fast paths and doubling fallback via `H11` (`0x5f0bac`).
- **Signature:** `fn(dst: *mut u8, dist: u32, len: u32) -> *mut u8` (returns `dst + len`)
- **Behavior:**
  1. Compute `lead = ((len - 1) & 0xF) + 1`.
  2. **`dist == 1`:** broadcast byte `dst[-1]` across 16 bytes; write `lead` bytes (16-byte unaligned store — caller guarantees slack) and remaining `len - lead` bytes in 16-byte chunks.
  3. **`dist == 2`:** broadcast 16-bit word `dst[-2]` across 16 bytes; write `lead` bytes and remaining 16-byte chunks.
  4. **`dist == 4`:** broadcast 32-bit dword `dst[-4]` across 16 bytes; write `lead` bytes and remaining 16-byte chunks.
  5. **`dist == 8`:** broadcast 64-bit qword `dst[-8]` across 16 bytes; write `lead` bytes and remaining 16-byte chunks.
  6. **General (`dist` not in `{1, 2, 4, 8}`):** while `dist < len && dist < 16`, copy 16 bytes from `dst - dist` to `dst`, advance `dst += dist`, `len -= dist`, double `dist *= 2`. Then finish via `H11(dst, dst - dist, len)`.

---

## 4. Co-Specced Pure Leaf Helpers (`NT-BATCH84-H01`..`NT-BATCH84-H11`)

| ID / RVA | `.pdata` | `argc` | Contract |
|---|---:|---:|---|
| `H01` `0x3b821c` | 82 B | 3 | `fn(group: u32, seed: u64, mask: u64) -> u32`. Picks the `k = seed % popcnt(mask)`-th set bit index `b` in `mask` (via iterated `bsf` + shift) and returns `g_proc_map[(group << 6) | b]` (`0xf22ad8`). Assumes `mask != 0`. |
| `H02` `0x452d4c` | 9 B | 2 | `fn(group_desc: *const GroupDesc, idx: u32) -> *const SubDesc`. Returns `group_desc.u64[+0x20 + 8 * idx]`. |
| `H03` `0x4186f0` | 139 B | **5 (`GT4`)** | `fn(base: u64, val: u64, floor: u64, pct: u32, table_idx: u32) -> u32`. Reads `scale = (g_scale_tbl != NULL && table_idx < g_scale_cnt) ? g_scale_tbl[table_idx] : 0x10000` (`0xfc6dc0`, `0xe0b824`). Computes `rhs = ((scale * pct * 10000) >> 16) * base` and `lhs = max(base * val, floor) * 100`. Returns `1` iff `lhs >= rhs && base != 0`, else `0`. |
| `H04` `0x33ac38` | 201 B | 1 | `fn(ctx: *mut TelemetryCtx)`. If `ctx.hdr.u8[+0x05] != 0`: pops `dur = ctx.u64[+0x10]` (zeroing it), adds to `ctx.u64[+0x18]` and slot `e = ctx.slots[hdr.u32[+0x1c]]` (stride `0x3f8`, `+0x28`), increments error counter (`+0x30` if `hdr.u8[+0x40] != 0`, `+0x34` if `hdr.i32[+0x3c] < 0`), else increments `+0x38`, finds first bucket `b < 26` with `dur < g_bucket_max[b]` (`0xfc5740`, stride `0x18`), updates bucket sum/min/max/count (or overflow counter `+0x3c`), and updates overall min/max (`+0x40/+0x48`). Always clears `hdr.u32[+0x3c] = 0`, `hdr.u8[+0x40] = 0`, `hdr.u8[+0x05] = 0`. |
| `H05` `0x9d5be0` | 21 B | 2 | `fn(state: *const ClusterBitmapState, off: u64) -> u64`. Returns `(off + 8 * (state.u64[+0x08] - g_base_off)) << 16` (`0xe2f3c8`). |
| `H06` `0x8cc1e0` | 32 B | 1 | `fn(name: *const u16) -> bool`. Scans index `i = 29` down to `0` while `name[i] == 0`. Returns `i > 0` (`QUIRK-BATCH84-0003`: a single non-zero character at `name[0]` with `name[1..30] == 0` returns `false`!). |
| `H07` `0x4fbe5c` | 63 B | 3 | `fn(head: *const *const Entry, lo_ptr: *const u64, hi_ptr: *const u64) -> *const Entry`. Walks singly-linked list via `+0x00`, returning the first entry overlapping `[*lo_ptr, *hi_ptr]` (matching `[+0x30]` and `[+0x08]`, checking `[+0x10]` if `[+0x08] == 0`), or `NULL`. |
| `H08` `0x4fbea4` | 101 B | 3 | `fn(ctx: *const DescCtx, aux: *const AuxDesc, out: *mut Desc32)`. If `ctx.u32[+0xb0] == 0`, writes `out.w2 = 0x10000000_00000020`. Else computes `bsf = ctz(aux.u32[+0x14]) & 0xF`, `low = 0x20000000_00000001 \| (bsf << 1)`, and writes `out.w2 = (((aux.u64[+0x00] & 0x000FFFFF_FFFFFFC0) \| 0x04000000_00000000) & ~0x3F) \| low`. |
| `H09` `0xac8e20` | 237 B | 2 | `fn(table: *const RangeTable, cand: *mut Candidate64)`. Scans `table.buckets` (`lo/hi` 16 B) starting from index `0` (if `rank == 0`) or `\|rank\|` (if non-zero; returns `0x7FFFFFFF` if `rank` is `0x7FFFFFFD`/`0x7FFFFFFE` or `cand.u32[+0x24] & 2 != 0`). Finds first bucket whose overlap length with `[cand.lo, cand.hi]` is `>= cand.length`; writes `+(idx+1)` (or `-(idx+1)` if `*(cand.u64[+0x28]) & 1 != 0`). If none found, writes `0x7FFFFFFE` (flag clear) or `0x7FFFFFFD` (flag set). |
| `H10` `0xaaed10` | 23 B | 1 | `fn(out_desc: *mut OutStr16)`. Writes `{ buf = 0x14001e0c0 ("-\0"), byte_len = 4, reserved = 0 }`. |
| `H11` `0x5f0bac` | 62 B | 3 | `fn(dst: *mut u8, src: *const u8, len: u32) -> *mut u8`. Copies `lead = ((len - 1) & 0xF) + 1` bytes via 16-byte unaligned load/store, then copies remaining `(len - 1) >> 4` 16-byte chunks sequentially; returns `dst + len`. |

---

## 5. Quirks & Python-Verified Test Vectors

### 5.1 Documented Quirks
- **`QUIRK-BATCH84-0001` (`0xc39048`):** In the third inner cost loop, the exclusion check compares `k == i` (`[rsp+0x04]`) rather than `k == j`. Preserve for exact parity.
- **`QUIRK-BATCH84-0002` (`0x675e74`):** Both loop iterations over `0xe301d0` (`stride = 0x10`) test the single fixed `u32` enable flag at `0xe301f0`.
- **`QUIRK-BATCH84-0003` (`0x8cc1e0` / `0x8cca5c`):** The non-empty UTF-16LE name check requires the highest non-zero code unit index in `[0..29]` to be strictly `> 0`; a 1-character string at index `0` is rejected with error `0x25` (37).
- **`QUIRK-BATCH84-0004` (`0x45a368`):** When at least one embedded `0x0000` word exists in `src` (detected via `(out_cch - 1) > cch`), an extra leading `"\r\n\t\t"` (4 UTF-16 words) is prepended to the output buffer before `src[0]`.

### 5.2 Python-Verified Test Vectors

| Spec ID | Inputs | Expected Output |
|---|---|---|
| `NT-BATCH84-H06` (`0x8cc1e0`) | `b"A\x00" + b"\x00"*58` | `false` (`idx == 0`, not `> 0`) |
| `NT-BATCH84-H06` (`0x8cc1e0`) | `b"AB" + b"C\x00" + b"\x00"*56` | `true` (`idx == 1`) |
| `NT-BATCH84-0023` (`0x5770b0`) | `op=0x80000001, cf_in=1, width=3, cnt=1, eflags=0` | `res=0xC0000000, eflags=0x0085` (`CF=1, PF=1, SF=1, OF=0`) |
| `NT-BATCH84-0023` (`0x5770b0`) | `op=0x00000001, cf_in=1, width=3, cnt=1, eflags=0` | `res=0x80000000, eflags=0x0885` (`CF=1, PF=1, SF=1, OF=1`) |
| `NT-BATCH84-0023` (`0x5770b0`) | `op=0x0001, cf_in=1, width=1, cnt=1, eflags=0` | `res=0x8000, eflags=0x0885` (`CF=1, PF=1, SF=1, OF=1`) |
| `NT-BATCH84-0024` (`0xb73d30`) | `hash3(0x00, 0x00, 0x00)` | `0x000` |
| `NT-BATCH84-0024` (`0xb73d30`) | `hash3('a', 'b', 'c')` | `0xABD` |
| `NT-BATCH84-0024` (`0xb73d30`) | `hash3(0xFF, 0xFF, 0xFF)` | `0x579` |
| `NT-BATCH84-0014` (`0x44dcd4`) | `ctx_b0=0, has_addr=0, tag=0x1234, has_pfn=0, ovr=NULL` | `(0x6000000000000003, 0x0000010000001234, 0xD300000000000020, 0)` |
| `NT-BATCH84-0014` (`0x44dcd4`) | `ctx_b0=1, addr=0x123456, has_addr=1, b=1, c=1, tag=0xAB, has_pfn=1, pfn=0x1234, ovr=NULL, aux=(0x50000, 0x10)` | `(0x79C0000001234803, 0x00001101468A00AB, 0xE700000000050009, 0)` |
| `NT-BATCH84-0017` (`0x794688`) | `dst=0xFFFF, dst_bit=3, src=0x05, src_bit=0, nbits=3` | `0xEFFF` |
| `NT-BATCH84-0017` (`0x794688`) | `dst=0x000000, dst_bit=5, src=0xABCD, src_bit=2, nbits=11` | `40 6d 00` |
| `NT-BATCH84-H03` (`0x4186f0`) | `(base=100, val=9999, floor=0, pct=100, table=NULL)` | `0` |
| `NT-BATCH84-H03` (`0x4186f0`) | `(base=100, val=10000, floor=0, pct=100, table=NULL)` | `1` |
| `NT-BATCH84-H03` (`0x4186f0`) | `(base=100, val=5000, floor=0, pct=50, table=NULL)` | `1` |
| `NT-BATCH84-H03` (`0x4186f0`) | `(base=0, val=10000, floor=10^9, pct=100, table=NULL)` | `0` |
| `NT-BATCH84-0016` (`0x45a368`) | `['A', 'B']` | `['A', 'B', 0]` |
| `NT-BATCH84-0016` (`0x45a368`) | `['A', 0, 'B']` | `[0x0d, 0x0a, 0x09, 0x09, 'A', 0x0d, 0x0a, 0x09, 0x09, 'B', 0]` |
| `NT-BATCH84-0025` (`0x5f0bf0`) | `buf=b"ABCD"+b"\0"*6, pos=4, dist=1, len=6` | `b"ABCDDDDDDD"` |
| `NT-BATCH84-0025` (`0x5f0bf0`) | `buf=b"ABCD"+b"\0"*6, pos=4, dist=2, len=6` | `b"ABCDCDCDCD"` |
| `NT-BATCH84-0025` (`0x5f0bf0`) | `buf=b"ABCD"+b"\0"*6, pos=4, dist=3, len=6` | `b"ABCDBCDBCD"` |
| `NT-BATCH84-0025` (`0x5f0bf0`) | `buf=b"ABCD"+b"\0"*6, pos=4, dist=4, len=6` | `b"ABCDABCDAB"` |
| `NT-BATCH84-0025` (`0x5f0bf0`) | `buf=b"ABCDE"+b"\0"*8, pos=5, dist=5, len=8` | `b"ABCDEABCDEABC"` |
