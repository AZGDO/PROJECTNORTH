# NT-BATCH87-0001 — Clean-Room Behavioral Specifications (LZ/Huffman Block Decompressor, ApiSet/Namespace v6/v7 Container & Redirect Compilers, Security Capability Matrix Query, PnP Device Interface Registration Validator, Per-Node Non-Paged Header Pool Allocator, Multi-Group Bitmap Histogram Accumulator, Processor-Group Epoch Updater, Contiguous Zero-Run Bitmap Sweeper, 512-Byte Sector Structure Size Estimator, Flat-Buffer List Marshaler, Security Token Context Serializer, IDN/Email Label Syntax Validator, Boot NUMA 512-PFN Allocator, SDDL ACE-Count Parser, OpenType `hmtx` Glyph Advance/LSB Reader, Huffman Extra-Bits Table Decoder, DVRT Relocation-Bitmap Scanner, Aligned Container Offset Validator, GUID-Keyed Descriptor Compactor, PnP Device Interface Info Initializer, 1-bpp Bitmap RGBA Downscaler, PnP Resource-List Containment Checker, Processor-Affinity Group Remapper, Sorted Top-K Entry Selector, Device Record Deep Comparator, Working-Set Bounds Clamper, Tiered Capacity Threshold Checker, Cache-Manager Pool Allocator, and Static List/Event Initializer)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH87-0001` (items `NT-BATCH87-0001`..`NT-BATCH87-0030`, plus **39** co-specced helpers `NT-BATCH87-H01`..`NT-BATCH87-H39`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `/tmp/pn_fast1048_manifest.tsv` (1,048 entries) + `NT-BATCH86-0001.md` (64 entries) + all prior `analysis/specs/NT-*.md` / `NT-*.toml` files (**0 overlaps** across all 30 main functions and all 39 helpers) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes, pool flags, SDDL ACE prefixes, and `[MS-ERREF]` `NTSTATUS` definitions; `target-binary-fact` for PE/export/table/global-data/GUID metadata; prose, tables, formulas, and Python-verified test vectors only — zero copied pseudocode, disassembly, or implementation code) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch87`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All **69 functions** (30 main + 39 helpers) in `NT-BATCH87-0001` have **0 base `.reloc` overlaps** and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, `dvrt_off = 0x66dc` in `.reloc` section index `36`, `ver = 1`, 415 non-zero-type `sym=3` sites / 413 unique RVAs).
> - **All 69 functions** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`) and **zero exports** (all 69 are internal kernel routines).
> - **All 30 main functions** satisfy `nat == pdata - 1` (single chunk, single trailing `0xcc` padding byte). Among the 39 helpers, 27 satisfy `nat == pdata - 1` and 12 have trailing alignment padding (`2..4 B` difference, documented in Section 1.2).
> - **All 69 functions are `safe=1` (`reason = ok`)** in `/tmp/flex_native_ntoskrnl_v84/fear_native_manifest.tsv` (`preserve_rax = 2` on helper `H39` `0xc606f8`; `0` on the remaining 68).
> - **Zero targets acquire any spinlock, mutex, pushlock, or rundown protection; zero targets emit `lock`-prefixed instructions, memory `xchg`/`cmpxchg`/`xadd`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` (`0xFFFFF780...`, signed or unsigned `movabs`) reads, control-register reads/writes, indirect calls/jumps, `int 0x29`, reachable `int3` (14 mains and 18 helpers contain unreachable single-byte MSVC inter-block `0xcc` padding strictly after `ret` with zero incoming branch targets), CRT `matherr`, deliberate faults, image-base-relative RVA tables, unbased table reads, or cache-flush intrinsics.**
> - **External callee reuse:** Every external callee across all 69 functions is **already present in `/tmp/pn_fast1048_manifest.tsv` (21 callees) or `NT-BATCH86-0001.md` (13 callees)** — **0 unimplemented external callees**.
> - **High-leverage size total:** **`16,279 B .pdata` / `16,249 B` manifest native** (main 30) + **`4,305 B .pdata` / `4,250 B` manifest native** (39 helpers) = **`20,584 B .pdata` / `20,499 B` manifest native**.
> - **Notable exclusions during scanning:**
>   - `0x453b1c` (1,380 B, `.text`): **excluded** because it computes `lea rcx, [rip - ...]` (`__ImageBase`) to index image-base-relative constant tables at `0x110b0` and `0x13760`.
>   - `0x692398` (370 B, `.text`): **excluded** because it calls `ExAcquireSpinLockExclusive` (`0x3012a0`).
>   - `0xc5e9a0` (382 B, `INIT`): **excluded** because it reads x64 self-map page tables via hardcoded `PTE_BASE` (`-0x98000000000` = `0xFFFFF68000000000`) and `PXE_SELF_MAP` (`-0x90482412098` = `0xFFFFF6FB7DBEDF68`).
>   - `0xc5b11c` (598 B, `INIT`): **skipped** due to high global fanout (54 globals + 3 helpers) in favor of tighter self-contained routines.
>   - `0x46d600` (551 B, `.text`) and `0x5f0a44` (353 B, `.text`): **skipped** due to helper bloat (6 helpers / 1,112 B and 6 helpers / 691 B respectively).
>   - Note on `0xc60ff0` (`NT-BATCH87-0014`): reads `u16` node count at `0xfc5000` (`ALMOSTRO`), NOT `KUSER_SHARED_DATA` (bytes `0xfc500c..0f` merely sit adjacent in the same read-almost section).
> - **Section distribution:** Main 30 = `16 .text`, `11 PAGE`, `1 PAGELK`, `2 INIT`. Helpers 39 = `29 .text`, `9 PAGE`, `1 INIT`.
> - **`GT4` (`argc > 4`) functions:** **9 main** (`0x5592b0`, `0x26bc18`, `0x595be8`, `0x9b9da8`, `0x6a6f58`, `0x8d7ee8`, `0x47e424`, `0x483b38`, `0x47fcd4`) + **3 helpers** (`0x26c3b0`, `0x593ee0`, `0x6a7144`) = **12 `GT4` total**.

---

## 1. Summary Matrix

### 1.1 Main 30-Function Roster (**16,279 B `.pdata` / 16,249 B manifest native** — 30 `safe=1`, 0 exports, 0 SEH, 0 locks, 0 `gs:`, 0 `KUSER_SHARED_DATA`, **9 `GT4`**)

| Spec ID | RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (`prax`) | Unwind | Key Callees (`*` = `pn_fast1048`, `b86` = `NT-BATCH86`, `H` = helper) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH87-0001` | `0x796418` | `sub_140796418` | `PAGE` / 1 ch | **1842 B** | 1841 B | 3 | `1` (`0`) | `{0}` | `0x797e24`(b86), `0x798c1c`(b86), `0x798c70`(b86), `H33` |
| `NT-BATCH87-0002` | `0x6617f4` | `sub_1406617f4` | `.text` / 1 ch | **1736 B** | 1735 B | 2 | `1` (`0`) | `{0}` | `0x65fb48*`, `0x662160*`, `0x6625b8`(b86), `0x662834`(b86), `0x6638a4`(b86), `H25..H28` |
| `NT-BATCH87-0003` | `0x5592b0` | `sub_1405592b0` | `.text` / 1 ch | **1432 B** | 1431 B | **8 (`GT4`)** | `1` (`0`) | `{0}` | `0x6c3a40*`, `H17..H21`; global `0xf8fc60` |
| `NT-BATCH87-0004` | `0x66322c` | `sub_14066322c` | `.text` / 1 ch | **1243 B** | 1242 B | 2 | `1` (`0`) | `{0}` | `0x4ba9c8`(b86), `0x662160*`, `0x662468*`, `0x6625b8`(b86), `0x662834`(b86), `H25..H28` |
| `NT-BATCH87-0005` | `0x8dad50` | `sub_1408dad50` | `PAGE` / 1 ch | **804 B** | 803 B | 1 | `1` (`0`) | `{0}` | `0x8833b0*`, `H34`, `H35` (`pad@8dadfb`) |
| `NT-BATCH87-0006` | `0xb63dfc` | `sub_140b63dfc` | `PAGELK` / 1 ch | **551 B** | 550 B | 0 (`1` un.) | `1` (`0`) | `{0}` | `0x6c3a40*`, `0xb800f0*`, `H13`; global `0xf22b38` |
| `NT-BATCH87-0007` | `0x26bc18` | `sub_14026bc18` | `.text` / 1 ch | **468 B** | 467 B | **7 (`GT4`)** | `1` (`0`) | `{0}` | `0x6c3a40*`, `H01`, `H02`, `H04`, `H05`; globals `0xf22994`, `0xfc5460` (`pad@26bd04`) |
| `NT-BATCH87-0008` | `0x3bd358` | `sub_1403bd358` | `.text` / 1 ch | **448 B** | 447 B | 1 | `1` (`0`) | `{0}` | `0x3b7824*`, `H03`; globals `0xfc5018`, `0xfc5088`, `0xfc6b28` (`pad@3bd3b9`) |
| `NT-BATCH87-0009` | `0x595be8` | `sub_140595be8` | `.text` / 1 ch | **418 B** | 417 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | `H22` (`pad@595c4f`) |
| `NT-BATCH87-0010` | `0x526844` | `sub_140526844` | `.text` / 1 ch | **393 B** | 392 B | 1 | `1` (`0`) | `{0}` | `H15` |
| `NT-BATCH87-0011` | `0xa26608` | `sub_140a26608` | `PAGE` / 1 ch | **384 B** | 383 B | 3 | `1` (`0`) | `{0}` | `0x284db4`(b86), `0x6c3a40*`, `0xa26790`(b86) |
| `NT-BATCH87-0012` | `0x9b9da8` | `sub_1409b9da8` | `PAGE` / 1 ch | **383 B** | 382 B | **7 (`GT4`)** | `1` (`0`) | `{0}` | `0x456eb0*`, `0x4696b0*`, `0x6c3640*`, `0x9ba370*`, `H06`, `H08`, `H09` |
| `NT-BATCH87-0013` | `0x7909b8` | `sub_1407909b8` | `PAGE` / 1 ch | **379 B** | 378 B | 4 | `1` (`0`) | `{0}` | `0x5ebc24`(b86), `H23` (`pad@790a85`) |
| `NT-BATCH87-0014` | `0xc60ff0` | `sub_140c60ff0` | `INIT` / 1 ch | **373 B** | 372 B | 2 | `1` (`0`) | `{0}` | `H39`; globals `0xfc5000`, `0x10093d0` (`pad@c61063`) |
| `NT-BATCH87-0015` | `0x965c90` | `sub_140965c90` | `PAGE` / 1 ch | **365 B** | 364 B | 3 | `1` (`0`) | `{0}` | `H36` (`pad@965d25`) |
| `NT-BATCH87-0016` | `0x69f2d0` | `sub_14069f2d0` | `.text` / 1 ch | **365 B** | 364 B | 4 | `1` (`0`) | `{0}` | `0x470b8c`(b86), `H14` |
| `NT-BATCH87-0017` | `0x798690` | `sub_140798690` | `PAGE` / 1 ch | **361 B** | 360 B | 3 | `1` (`0`) | `{0}` | `0x798c70`(b86) |
| `NT-BATCH87-0018` | `0x6a6f58` | `sub_1406a6f58` | `.text` / 1 ch | **355 B** | 354 B | **14 (`GT4`)** | `1` (`0`) | `{0}` | `0x385d90*`, `0x6a6f0c`(b86), `H29` (sparse: `arg9..13` unused) |
| `NT-BATCH87-0019` | `0x5ef8e8` | `sub_1405ef8e8` | `.text` / 1 ch | **350 B** | 349 B | 2 | `1` (`0`) | `{0}` | `H07` |
| `NT-BATCH87-0020` | `0x4850f8` | `sub_1404850f8` | `.text` / 1 ch | **349 B** | 348 B | 2 | `1` (`0`) | `{0}` | `0x6c3640*`, `0x6c3a40*`; globals `0x1a718`, `0x1a720` (`pad@485211`) |
| `NT-BATCH87-0021` | `0x8d7ee8` | `sub_1408d7ee8` | `PAGE` / 1 ch | **347 B** | 346 B | **13 (`GT4`)** | `1` (`0`) | `{0}` | `0x219f10*`, `0x6c3640*`, `0x6c3a40*`; globals `0x15098`, `0x150a8` (`pad@8d8016`) |
| `NT-BATCH87-0022` | `0x47e424` | `sub_14047e424` | `.text` / 1 ch | **343 B** | 342 B | **5 (`GT4`)** | `1` (`0`) | `{0}` | `H10`, `H11` (`pad@47e486`) |
| `NT-BATCH87-0023` | `0xaa9f50` | `sub_140aa9f50` | `PAGE` / 1 ch | **337 B** | 336 B | 3 | `1` (`0`) | `{0}` | `H38` |
| `NT-BATCH87-0024` | `0x3ff2d4` | `sub_1403ff2d4` | `.text` / 1 ch | **337 B** | 336 B | 3 | `1` (`0`) | `{0}` | `0x6c3a40*`; globals `0xf22ad8`, `0xfcd2a0` (`pad@3ff40b`) |
| `NT-BATCH87-0025` | `0x483b38` | `sub_140483b38` | `.text` / 1 ch | **322 B** | 321 B | **5 (`GT4`)** | `1` (`0`) | `{0}` | `0x6c3640*` (`rep stosq`, `pad@483bcd`) |
| `NT-BATCH87-0026` | `0xab2608` | `sub_140ab2608` | `PAGE` / 1 ch | **321 B** | 320 B | 2 | `1` (`0`) | `{0}` | `0x4ffb50*`, `0x6c3910*`, `H30` |
| `NT-BATCH87-0027` | `0x47fcd4` | `sub_14047fcd4` | `.text` / 1 ch | **321 B** | 320 B | **5 (`GT4`)** | `1` (`0`) | `{0}` | **None (0 calls, 0 globals)** (`movabs 0x7fffffff0`, `pad@47fd56`) |
| `NT-BATCH87-0028` | `0x376420` | `sub_140376420` | `.text` / 1 ch | **321 B** | 320 B | 3 | `1` (`0`) | `{0}` | `H12` |
| `NT-BATCH87-0029` | `0x9253c8` | `sub_1409253c8` | `PAGE` / 1 ch | **316 B** | 315 B | 1 | `1` (`0`) | `{0}` | `0x6c3a40*`, `0xb800f0*` (`movabs 0x200000000`, `pad@9254fc`) |
| `NT-BATCH87-0030` | `0xc30df4` | `sub_140c30df4` | `INIT` / 1 ch | **315 B** | 314 B | 0 | `1` (`0`) | `{0}` | **None (0 calls)**; 37 `.data`/`PAGEDATA` globals (`0xf8c3a0..0xf8c488`, `0xfd9f98..0xfda7b0`) |

### 1.2 Co-Specced Helpers (**4,305 B `.pdata` / 4,250 B manifest native** — 39 `safe=1`, 0 SEH, 0 locks, 0 `gs:`, **3 `GT4`**)

| Spec ID | RVA | Sec | `.pdata` | Nat | `argc` | `prax` | Caller(s) / Internal Callees / Globals |
|---|---|---|---:|---:|---:|---:|---|
| `NT-BATCH87-H01` | `0x26c3b0` | `.text` | 198 B | 197 B | **6 (`GT4`)** | 0 | `0007` (0 calls) (`pad@26c455`) |
| `NT-BATCH87-H02` | `0x26c600` | `.text` | 92 B | 91 B | 2 | 0 | `0007` (0 calls) (`pad@26c640`) |
| `NT-BATCH87-H03` | `0x3be258` | `.text` | 19 B | 17 B | 2 | 0 | `0008` (0 calls) (`pad@3be266`) |
| `NT-BATCH87-H04` | `0x41b0d0` | `.text` | 54 B | 53 B | 4 | 0 | `0007`; `H05` (`pad@41b0fc`) |
| `NT-BATCH87-H05` | `0x41b3f0` | `.text` | 92 B | 91 B | 2 | 0 | `0007`, `H04` (0 calls) (`pad@41b430`) |
| `NT-BATCH87-H06` | `0x421130` | `.text` | 57 B | 55 B | 2 | 0 | `0012`; global `0xf04de0` (`pad@421155`) |
| `NT-BATCH87-H07` | `0x4415f0` | `.text` | 41 B | 39 B | 3 | 0 | `0019` (0 calls) (`pad@44160a`) |
| `NT-BATCH87-H08` | `0x44f448` | `.text` | 92 B | 91 B | 1 | 0 | `0012`; `0x9d43c0*` (`movabs 0x1120160684`) |
| `NT-BATCH87-H09` | `0x47a004` | `.text` | 35 B | 33 B | 1 | 0 | `0012` (0 calls) (`pad@47a019`) |
| `NT-BATCH87-H10` | `0x47e584` | `.text` | 228 B | 227 B | 3 | 0 | `0022` (0 calls) |
| `NT-BATCH87-H11` | `0x47ed58` | `.text` | 88 B | 87 B | 2 | 0 | `0022` (0 calls) |
| `NT-BATCH87-H12` | `0x4af74c` | `.text` | 110 B | 107 B | 1 | 0 | `0028` (0 calls) (`pad@4af7ae, 4af7b2`) |
| `NT-BATCH87-H13` | `0x4f87f4` | `.text` | 8 B | 7 B | 0 | 0 | `0006`; global `0xfc53e0` |
| `NT-BATCH87-H14` | `0x4f93e0` | `.text` | 46 B | 45 B | 3 | 0 | `0016`; `0x470b8c`(b86) |
| `NT-BATCH87-H15` | `0x5257f4` | `.text` | 15 B | 14 B | 1 | 0 | `0010`; `H16` |
| `NT-BATCH87-H16` | `0x535a44` | `.text` | 22 B | 20 B | 1 | 0 | `H15` (0 calls) (`pad@535a55`) |
| `NT-BATCH87-H17` | `0x559220` | `.text` | 58 B | 56 B | 3 | 0 | `0003`; global `0xf8fc78` (`pad@559239`) |
| `NT-BATCH87-H18` | `0x559260` | `.text` | 60 B | 58 B | 2 | 0 | `0003`; global `0xf8fc78` (`pad@559294`) |
| `NT-BATCH87-H19` | `0x559a5c` | `.text` | 72 B | 71 B | 3 | 0 | `0003` (0 calls) |
| `NT-BATCH87-H20` | `0x559aac` | `.text` | 79 B | 78 B | 3 | 0 | `0003` (0 calls) |
| `NT-BATCH87-H21` | `0x559b04` | `.text` | 100 B | 99 B | 2 | 0 | `0003` (0 calls) |
| `NT-BATCH87-H22` | `0x593ee0` | `.text` | 219 B | 218 B | **5 (`GT4`)** | 0 | `0009`; `0x2ae460*`, `0x3e44d0*` |
| `NT-BATCH87-H23` | `0x5eb544` | `.text` | 42 B | 40 B | 2 | 0 | `0013` (0 calls) (`pad@5eb569`) |
| `NT-BATCH87-H24` | `0x6626a8` | `.text` | 218 B | 217 B | 3 | 0 | `H28` (0 calls) |
| `NT-BATCH87-H25` | `0x662c78` | `.text` | 78 B | 77 B | 3 | 0 | `0002`, `0004`; `0x6638a4`(b86) |
| `NT-BATCH87-H26` | `0x662ccc` | `.text` | 76 B | 75 B | 2 | 0 | `0002`, `0004`; `0x6638a4`(b86) |
| `NT-BATCH87-H27` | `0x662d20` | `.text` | 241 B | 240 B | 3 | 0 | `0002`, `0004`; `0x6638a4`(b86), `0x6c3640*` |
| `NT-BATCH87-H28` | `0x662e18` | `.text` | 161 B | 160 B | 3 | 0 | `0002`, `0004`; `0x6638a4`(b86), `H24` |
| `NT-BATCH87-H29` | `0x6a7144` | `.text` | 130 B | 126 B | **5 (`GT4`)** | 0 | `0018` (0 calls) (`pad@6a71a2, 6a71b9, 6a71be`) |
| `NT-BATCH87-H30` | `0x73ca4c` | `PAGE` | 139 B | 138 B | 3 | 0 | `0026`; `0x95d240*`, `H37` |
| `NT-BATCH87-H31` | `0x79886c` | `PAGE` | 143 B | 142 B | 2 | 0 | `H33` (0 calls) |
| `NT-BATCH87-H32` | `0x798904` | `PAGE` | 172 B | 171 B | 3 | 0 | `H33`; `0x6c3640*`, `0x798c1c`(b86) |
| `NT-BATCH87-H33` | `0x798bc4` | `PAGE` | 82 B | 81 B | 3 | 0 | `0001`; `H31`, `H32` |
| `NT-BATCH87-H34` | `0x8db964` | `PAGE` | 142 B | 139 B | 2 | 0 | `0005` (0 calls) (`pad@8db9de, 8db9e5`) |
| `NT-BATCH87-H35` | `0x8f7304` | `PAGE` | 91 B | 90 B | 2 | 0 | `0005`; `0x8f7368`(b86) |
| `NT-BATCH87-H36` | `0x965b00` | `PAGE` | 379 B | 377 B | 1 | 0 | `0015`; `0x4ffc90*`; globals `0x12c14..0x12c44` (`pad@965c04, 965c4a`) |
| `NT-BATCH87-H37` | `0xa59ee0` | `PAGE` | 173 B | 172 B | 3 | 0 | `H30` (0 calls) (`pad@a59f70`) |
| `NT-BATCH87-H38` | `0xaaa0a8` | `PAGE` | 224 B | 223 B | 2 | 0 | `0023`; `0x4a2f70*` (`pad@aaa159`) |
| `NT-BATCH87-H39` | `0xc606f8` | `INIT` | 29 B | 28 B | 1 | 2 | `0014` (0 calls) |

*Combined `batch87` footprint (69 functions = 30 main + 39 helpers): **20,584 B `.pdata` / 20,499 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch (9 main + 3 helpers = 12 total)

**Main `GT4` (9):**
1. `NT-BATCH87-0003` — `0x5592b0` (**`argc = 8`**, frame `0xa8`, `rbp = entry_rsp - 0x28`):
   - `ecx = version: u32`, `edx = id_a: u32`, `r8d = id_b: u32`, `r9d = filter_kind: u32`.
   - Stack args (`entry_rsp+0x28..0x40`): `arg5 = filter_mode: u32` (`[rbp+0x50]`), `arg6 = out_buf: *mut u8` (`[rbp+0x58]`), `arg7 = out_buf_len: u32` (`[rbp+0x60]`), `arg8 = out_req_len: *mut u32` (`[rbp+0x68]`).
2. `NT-BATCH87-0007` — `0x26bc18` (**`argc = 7`**, frame `0x98`):
   - `rcx = ctx: *const Ctx`, `rdx = buckets: *const u64`, `r8 = active_mask: u64`, `r9 = mode_mask: u64`.
   - Stack args (`entry_rsp+0x28..0x38`): `arg5 = weights: *const u8` (`[rsp+0xc0]`), `arg6 = out_hist: *mut [u64; 64]` (`[rsp+0xc8]`), `arg7 = out_total: *mut u64` (`[rsp+0xd0]`).
3. `NT-BATCH87-0009` — `0x595be8` (**`argc = 6`**, frame `0x58`):
   - `rcx = ctx: *const Ctx`, `rdx = bitmap: *const RTL_BITMAP64`, `r8 = rem_budget: *mut u64`, `r9 = start_bit: u64`.
   - Stack args (`entry_rsp+0x28..0x30`): `arg5 = bit_count: u64` (`[rsp+0x80]`), `arg6 = op_flags: u32` (`[rsp+0x88]`).
4. `NT-BATCH87-0012` — `0x9b9da8` (**`argc = 7`**, frame `0x68`):
   - `rcx = token: *const TokenCtx`, `rdx = out_buf: *mut TokenSnap`, `r8 = unused`, `r9d = group_sid_bytes: u32`.
   - Stack args (`entry_rsp+0x28..0x38`): `arg5 = skip_bytes: u32` (`[rsp+0x90]`), `arg6 = primary_sid_bytes: u32` (`[rsp+0x98]`), `arg7 = user_sid_bytes: u32` (`[rsp+0xa0]`).
5. `NT-BATCH87-0018` — `0x6a6f58` (**`argc = 14`**, sparse — `arg9..arg13` unused, frame `0x58`):
   - `rcx = image_base: u64`, `rdx = dvrt_dir: *const DvrtDir`, `r8 = block: *const u8`, `r9 = unused`.
   - Stack args: `arg5` unused (`[rsp+0x80]`), `arg6 = target_base: u64` (`[rsp+0x88]`), `arg7 = slot_table: *const u64` (`[rsp+0x90]`), `arg8 = bitmap: *mut RTL_BITMAP` (`[rsp+0x98]`), `arg14 = out_hit: *mut u8` (`[rsp+0xc8]`, `entry_rsp + 0x70`).
6. `NT-BATCH87-0021` — `0x8d7ee8` (**`argc = 13`**, frame `0x38`):
   - `rcx = out_buf: *mut u8`, `edx = buf_len: u32`, `r8 = pdo: *mut DeviceObj`, `r9d = flag_bit4: u32`.
   - Stack args (`entry_rsp+0x28..0x68`): `arg5 = flag_bit2: u32` (`[rsp+0x60]`), `arg6 = use_alt_guid: u32` (`[rsp+0x68]`), `arg7 = flag_bit8: u32` (`[rsp+0x70]`), `arg8 = field_10: u32` (`[rsp+0x78]`), `arg9 = field_14: u32` (`[rsp+0x80]`), `arg10 = field_18: u64` (`[rsp+0x88]`), `arg11 = field_90: u64` (`[rsp+0x90]`), `arg12 = field_30: u64` (`[rsp+0x98]`), `arg13 = field_38: u64` (`[rsp+0xa0]`).
7. `NT-BATCH87-0022` — `0x47e424` (**`argc = 5`**, frame `0x58`):
   - `rcx = src_bmp: *const SrcBitmap`, `rdx = dst_bmp: *mut DstBitmap`, `r8d = scale_x: u32`, `r9d = scale_y: u32`.
   - Stack arg (`entry_rsp+0x28`): `arg5 = colors: *const ColorPair` (`[rsp+0x80]`).
8. `NT-BATCH87-0025` — `0x483b38` (**`argc = 5`**, frame `0x58`):
   - `rcx = table: *const EntryTable`, `rdx = out_ptrs: *mut *const u16`, `r8d = capacity: u32`, `r9d = max_key: u32`.
   - Stack arg (`entry_rsp+0x28`): `arg5 = class_mask: u32` (`[rsp+0x80]`).
9. `NT-BATCH87-0027` — `0x47fcd4` (**`argc = 5`**, frame `0x18`):
   - `rcx = proc: *const WsCtx`, `rdx = min_ws: *mut u64`, `r8 = max_ws: *mut u64`, `r9d = priv_flags: u32`.
   - Stack arg (`entry_rsp+0x28`): `arg5 = ws_flags: u32` (`[rsp+0x40]`).

**Helper `GT4` (3):**
1. `H01` `0x26c3b0` (**`argc = 6`**, frame `0x28`): `(ctx, mask, group_idx, row_idx, sub_idx: u32, out_triple: *mut [u64; 3])` (`[rsp+0x50..0x58]`).
2. `H22` `0x593ee0` (**`argc = 5`**, frame `0x48`): `(ctx, bitmap, start_bit, bit_count, op_flags: u32)` (`[rsp+0x70]`).
3. `H29` `0x6a7144` (**`argc = 5`**, leaf): `(site_ptr, expected_2b, unused1, unused2, image_base: u64)` (`[rsp+0x28]`).

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Manifest Callees (21 in `/tmp/pn_fast1048_manifest.tsv` + 13 in `NT-BATCH86-0001.md`)

| RVA | Manifest / Spec Name | Contract / Notes | Used By |
|---|---|---|---|
| `0x219f10` | `ObfReferenceObjectWithTag` | `(obj, tag='PnPV')`. | `0021` |
| `0x284db4` | `NT-BATCH86-H01` | Bounded UTF-16LE copy `(dst, dst_bytes, src, max_bytes) -> NTSTATUS`. | `0011` |
| `0x2ae460` | `RtlClearBitsEx` | `(bitmap, start, count)`. | `H22` |
| `0x385d90` | `RtlFindClearBitsAndSet` | `(bitmap, count=1, hint) -> u32`. | `0018` |
| `0x3b7824` | `NT-BATCH84-0002` | `(aff: *const GroupAffinity, start_proc: u16, target_count: u32, seed: u64, out_mask: *mut u64, out_range: *mut RangePair8) -> ()`. | `0008` |
| `0x3e44d0` | `RtlSetBitsEx` | `(bitmap, start, count)`. | `H22` |
| `0x456eb0` | `RtlSubAuthoritySid` | `(sid, idx) -> *mut u32`. | `0012` |
| `0x4696b0` | `RtlSubAuthorityCountSid` | `(sid) -> *mut u8`. | `0012` |
| `0x470b8c` | `NT-BATCH86-H08` | Bounds-checked buffer read `(reader, off, len, dst) -> NTSTATUS`. | `0016`, `H14` |
| `0x4a2f70` | `RtlCmDecodeMemIoResource` | `(res, out_start: *mut u64) -> u64`. | `H38` |
| `0x4ba9c8` | `NT-BATCH86-H11` | ApiSet namespace binary search. | `0004` |
| `0x4ffb50` | `_wcsicmp` | `(a, b) -> i32`. | `0026` |
| `0x4ffc90` | `_wcsnicmp` | `(a, b, count=2) -> i32`. | `H36` |
| `0x5ebc24` | `NT-BATCH86-H15` | Allowed ASCII label char predicate. | `0013` |
| `0x65fb48` | `sub_14065fb48` | `(ctx, name_ptr, cch) -> *const Entry`. | `0002` |
| `0x662160` | `sub_140662160` | `(ptr, cch, flag, out_desc) -> bool`. | `0002`, `0004` |
| `0x662468` | `sub_140662468` | `(ptr, cch, flag, out_desc) -> bool`. | `0004` |
| `0x6625b8` | `NT-BATCH86-H25` | Case-insensitive ASCII polynomial hash. | `0002`, `0004` |
| `0x662834` | `NT-BATCH86-H26` | Hash-table lookup returning `u16` index or `0xFFFF`. | `0002`, `0004` |
| `0x6638a4` | `NT-BATCH86-0009` | Sorted pool table inserter. | `0002`, `H25..H28` |
| `0x6a6f0c` | `NT-BATCH86-H27` | Returns DVRT record stride (`2` or `2 + dir.u32[0x18]`). | `0018` |
| `0x6c3640` | `RtlCopyMemory` / `memmove` | Overlap-safe `(dst, src, len)`. | `0012`, `0020`, `0021`, `0025`, `H27`, `H32` |
| `0x6c3910` | `memcmp` | `(a, b, len) -> i32`. | `0026` |
| `0x6c3a40` | `memset` | `(dst, val, len) -> *mut u8`. | `0003`, `0006`, `0007`, `0011`, `0020`, `0021`, `0024`, `0029` |
| `0x797e24` | `NT-BATCH86-0001` | Huffman code-length header & table decoder. | `0001` |
| `0x798c1c` | `NT-BATCH86-H28` | Advance chunked stream reader to next `{ptr, len}`. | `0001`, `H32` |
| `0x798c70` | `NT-BATCH86-H29` | Copy `len` bytes from chunked stream reader. | `0001`, `0017` |
| `0x8833b0` | `SeValidSecurityDescriptor` | `(len, sd) -> bool`. | `0005` |
| `0x8f7368` | `NT-BATCH86-0011` | `DEVPROPTYPE` property value validator. | `H35` |
| `0x95d240` | `RtlCompareUnicodeStrings` | `(a, a_cch, b, b_cch, case_insensitive) -> i32`. | `H30` |
| `0x9ba370` | `RtlCopySidAndAttributesArray` | `(cnt, src, dst_len, dst, rem_buf, out_next, out_rem)`. | `0012` |
| `0x9d43c0` | `RtlIsElevatedRid` | `(sid_and_attr) -> bool`. | `H08` |
| `0xa26790` | `NT-BATCH86-0015` | Linked-list flat-buffer item marshaler. | `0011` |
| `0xb800f0` | `ExAllocatePool2` | `(flags, bytes, tag) -> *mut u8`. | `0006`, `0029` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Storage / Initial Value | Type / Meaning | Used By |
|---|---|---|---|---|
| `0x0012c14..0x0012c44` | `.rdata` | `L"XA"`, `L"XD"`, `L"RA"`, `L"FL"`, `L"SP"`, `L"ZA"`, `L"XU"` (UTF-16LE, 8-byte stride) | 7 SDDL conditional/callback/attribute ACE prefix tokens matched with `_wcsnicmp(..., 2)`. | `H36` |
| `0x0015098` | `.rdata` | `{cb3a400e-46f0-11d0-b08f-00609713053f}` | Primary PnP GUID stored at `out[+0x78]` when `arg6 == 0`. | `0021` |
| `0x00150a8` | `.rdata` | `{cb3a400f-46f0-11d0-b08f-00609713053f}` | Alternate PnP GUID stored at `out[+0x78]` when `arg6 != 0`. | `0021` |
| `0x001a718` | `.rdata` | `{e71254e9-c1b9-4940-ab76-909703a4320f}` | Target GUID removed during `0020` descriptor compaction (`0x1a720` = high 8 bytes). | `0020` |
| `0x0f04de0` | `.data` | BSS | Fallback `u64` SID pointer with default length `0x60` returned by `H06`. | `H06` |
| `0x0f22994` | `.data` | BSS | `u8` mode selector (`3` -> `H05` max-weight; `0, 1, 2, >= 4` -> `H02` min-weight). | `0007` |
| `0x0f22ad8` | `.data` | BSS | `*const u32` — global CPU index to `(group, bit)` lookup index table. | `0024` |
| `0x0f22b38` | `.data` | BSS | `*mut u8` — base pointer of `'HeKe'` header pool allocated by `0006`. | `0006` |
| `0x0f8c3a0..0x0f8c488` | `.data` | BSS | Four `0x40`-byte event/wait objects (`0xf8c3a0`, `0xf8c3e0`, `0xf8c420`, `0xf8c460`) initialized by `0030`. | `0030` |
| `0x0f8fc60` | `.data` | BSS | `*const MatrixRoot` — global capability/compatibility matrix descriptor. | `0003` |
| `0x0f8fc78` | `.data` | BSS | `*const IdMapTable` — ID mapping table (`+0x18: *const u32`, `+0x20: *const u32`, `+0x38: u32 count`). | `H17`, `H18` |
| `0x0fc5000` | `ALMOSTRO` | `u16 = 1` | Active NUMA node count (`0014` wraps node index modulo this value). | `0014` |
| `0x0fc5018` | `ALMOSTRO` | `u16 = 1` | Active processor group count (`0008` loops `0..g_fc5018`). | `0008` |
| `0x0fc5088` | `ALMOSTRO` | `u32 = 47 (0x2f)` | Feature flags word (bit `0x20` enables `0008`). | `0008` |
| `0x0fc53e0` | `ALMOSTRO` | `u32 = 1` | Node/partition count returned by `H13`. | `H13` |
| `0x0fc5460` | `ALMOSTRO` | `[u32; 14]` = `[3, 2, 3, 2, 4, 4, 4, 4, 3, 2, 4, 4, 4, 4]` | Per-`(row, sub)` weight/tier parameter indexed by `0007`. | `0007` |
| `0x0fc6b28` | `ALMOSTRO` | `u32 = 0` | Max epoch/generation cap clamped by `0008`. | `0008` |
| `0x0fcd2a0` | `ALMOSTRO` | BSS | `[u8; 2]` per-index `(dst_group, dst_bit)` pair array for `0024`. | `0024` |
| `0x0fd9f98..0x0fda7b0` | `PAGEDATA` | BSS | Two `LIST_ENTRY` heads (`0xfd9f98`, `0xfd9fc8`) + 13-element `LIST_ENTRY` array at `0xfda7b0`. | `0030` |
| `0x10093d0` | `INITDATA` | BSS | Array of `0x38`-byte per-node boot allocator descriptors indexed by `0014`. | `0014` |

### 2.3 Verified Status Constants & Pool Tags (`official` `[MS-ERREF]` / `target-binary-fact`)

| Constant | Hex Value | Meaning | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` / `ERROR_SUCCESS` | `0x00000000` | Success. | Most functions |
| `ERROR_INVALID_PARAMETER` | `0x00000057` | Invalid SDDL ACE field count or unexpected text. | `0015` |
| `ERROR_INVALID_ACL` | `0x00000538` | Unbalanced parens or `< 5` semicolon-delimited fields in ACE. | `0015` |
| `STATUS_WAIT_2` (adjusted warning) | `0x40000002` | Working-set bounds were clamped under `flags & 1`. | `0027` |
| `STATUS_BUFFER_OVERFLOW` | `0x80000005` | Output buffer overflow. | `0011`, `H27` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | Validation / alignment / null-pointer failure. | `0003`, `0005`, `0011`, `0019`, `H28`, `H34`, `H35`, `H37` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | Caller-supplied output buffer too small / budget exhausted. | `0003`, `0009`, `0011` |
| `STATUS_OBJECT_NAME_INVALID` | `0xC0000033` | Descriptor parse failed. | `0002`, `0004` |
| `STATUS_OBJECT_NAME_COLLISION` | `0xC0000035` | Duplicate namespace/host entry detected. | `0002`, `0004` |
| `STATUS_UNABLE_TO_FREE_VM` | `0xC000004C` | Working-set bounds invalid and clamping not permitted. | `0027` |
| `STATUS_INVALID_IMAGE_FORMAT` | `0xC000007B` | Invalid relocation site/trampoline in `0018`. | `0018` |
| `STATUS_INTEGER_OVERFLOW` | `0xC0000095` | Arithmetic overflow. | `0003`, `0011`, `0019`, `H07`, `H34`, `H37` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `ExAllocatePool2` returned `NULL`. | `0006`, `0029` |
| `STATUS_INTERNAL_ERROR` | `0xC00000E5` | Global matrix pointer `g_f8fc60` is `NULL`. | `0003` |
| `STATUS_NOT_FOUND` | `0xC0000225` | ID not found in `g_f8fc78` or matrix row/col. | `0003`, `H17..H20` |
| `STATUS_REVISION_MISMATCH` / hash mismatch | `0xC0000229` | Existing bucket hash differs from computed hash. | `0002`, `0004` |
| `STATUS_BAD_COMPRESSION_BUFFER` | `0xC0000242` | Truncated or invalid LZ/Huffman stream. | `0001`, `0017` |
| `STATUS_INVALID_HW_PROFILE` / bad kind | `0xC0000260` | Unrecognized entry type (`> 5`). | `0003` |
| `0xC014000F` | `0xC014000F` | Reverse ID lookup failed in `H18` during emission. | `0003` |
| Pool tags | `'HeKe'`, `'CcPh'`, `'CcPM'`, `'CcPW'`, `'PnPV'` | `0x6548654B`, `0x68506343`, `0x4D506343`, `0x57506343`, `0x56706e50`. | `0006`, `0021`, `0029` |

---

## 3. Clean-Room Behavioral Specifications (Main Functions)

### `NT-BATCH87-0001` — `0x796418` (`sub_140796418`, `PAGE`, 1842 B `.pdata`, `argc = 3`)
- **Purpose:** Full Huffman/LZ77 block decompressor driving `NT-BATCH86-0001` (`0x797e24`) and chunked reader/writer helpers (`H28`, `H29`, `H33`).
- **Signature:** `fn(work: *mut LzWork, bs: *mut BitReader, dst: *mut ChunkWriter) -> NTSTATUS`
- **Behavior:**
  1. Read `hdr: u16 = *work.u64[+0x00]`; extract `log_win = hdr & 0x1F`, `bias = (hdr >> 5) & 7`. `BitReader` layout (matching `NT-BATCH86-0001`): `+0x00: u64 bits_rem`, `+0x08: u64 bit_buf`, `+0x10: u32 avail_bits`, `+0x18: ChunkReader` (passed to `0x798c70` with `len = 4`). `ChunkWriter` (`dst`): `+0x00: *mut u8 cur_ptr`, `+0x08: *const u8 end_ptr`.
  2. Compute `lit_syms = (log_win + 0x14) << 4` and call `0x797e24(work, lit_syms, _unused, _unused, bs, work + 0x1258, _unused_out_len, &mut lit_table)` (`arg7` is unused/overwritten inside `0x797e24`).
  3. Compute `dist_cnt = (1 << log_win) - bias - 0xF6`, `b = bsr(dist_cnt)`, `dist_syms = (b + (dist_cnt is not pow2)) + 0xE8`; call `0x797e24(work, dist_syms, _unused, _unused, bs, work + 0x5258, _unused_out_len, &mut dist_table)`. Propagate negative status immediately.
  4. Loop while `bs.bits_rem > 0`: decode a literal/match symbol via two-level lookup (12-bit primary index, 6-bit secondary walk while sign bit set). Consume `entry & 0xF` bits; `sym = entry >> 4`.
     - If `sym < 0x100`: emit literal byte `sym as u8` to `dst` (refilling chunk via `0x798c1c` if full, else return `0xC0000242`).
     - If `(sym & 0xF) == 0xF` (`sym >= 0x100`): decode `len_sym` (`u8 = entry >> 4`) from second table `dist_table` (`work + 0x5258`); if `len_sym > 0xE8`, read `k = len_sym - 0xE8` extra bits and set `match_len = (1 << k) + extra + bias + 0xF6`; else set `match_len = bias + 0x0F + len_sym`.
     - Otherwise: `match_len = bias + (sym & 0xF)`.
     - Decode distance: if `sym < 0x140`, select recent slot `(sym - 0x100) / 16` from 4-slot LRU cache (`work.u32[+0x08..+0x14]`); else validate `sym < lit_syms`, treat `sym <= 0x14F` as `dist = 1`, or read `k = (sym - 0x140) / 16` extra bits giving `dist = (1 << k) + extra`. Promote `dist` to slot 0 (shifting LRU slots). Reject `dist == 0` with `0xC0000242`.
     - Copy `match_len` bytes from `dist` back via `H33` (`0x798bc4`), doubling chunk length `dist` while `rem > dist`. Return `0xC0000242` on short copy.

### `NT-BATCH87-0002` — `0x6617f4` (`sub_1406617f4`, `.text`, 1736 B `.pdata`, `argc = 2`)
- **Purpose:** Compiles an ApiSet/namespace container (v6/v7) into indexed hash tables (`namespace`, `host`, `value`) inside `dst`.
- **Signature:** `fn(src: *const NsInput, dst: *mut NsBuilder) -> NTSTATUS`
- **Behavior:**
  1. If `src.u16[+0x10] != 0`, build `KeyStruct` (`base = src + src.u32[+0x08]`, `name_cch = src.u16[+0x10]`, `is_utf16 = 0`, `alt_len = src.u16[+0x10]`), look up primary header bucket (`pool + 0x50`) via `NT-BATCH86-H26` (`0x662834`); return `0xC0000035` if already present, else insert via `H26` (`0x662ccc`).
  2. For each of `src.u16[+0x12]` namespace entries (stride `20 B` at `src + src.u32[+0x0C]`; entry: `+0x00 u32 name_off`, `+0x04 u32 children_off`, `+0x08 u16 name_cch`, `+0x0A u16 child_count`, `+0x0C u32 meta`, `+0x11 u8 flags`): parse via `0x662160` (rejecting failure or `kind` outside `2..=3` with `0xC0000033`), hash via `NT-BATCH86-H25`, look up/insert namespace (`pool + 0x2C`, `H25` `0x662c78`, checking hash equality else `0xC0000229`), then hash and look up/insert the v2/v3 entry (`pool + 0x38` via `NT-BATCH86-0009` using `dst.u16[+0xB8]` for `kind == 2`, `pool + 0x44` via `H28` `0x662e18` for `kind == 3`).
  3. Skip entry if duplicate flag (`bit 0`: `v2_rec.u8[+0x06]` or `ext_rec.u8[+0x0A]`) already set. For `kind == 2`, copy `entry.u32[+0x0C]` to `v2_rec.u32[+0x08]`; for `kind == 3`, if `entry.u8[+0x11] & 4`, set `ext_rec.u8[+0x0A] |= 4`. Optional lookup via `0x65fb48(dst.ptr[+0x28], key.base, key.alt_len)` when `dst.u8[+0x10] != 0 && kind == 3`.
  4. For each of `entry.u16[+0x0A]` child entries (stride `16 B` at `src + entry.u32[+0x04]`; child: `+0x00 u32 val_off`, `+0x08 u16 val_cch`, `+0x0A u16 has_host`), look up/insert value string (`pool + 0x5C`) via `H27` (`0x662d20`), allocate a 16-byte host record (`pool + pool.u32[+0x68] - pool.u16[+0x12] + (dst.u32[+0x9C] >> 4) * pool.u16[+0x72]`, advancing `dst.u32[+0x9C] += 0x10`) when `child.u16[+0x0A] != 0`, mark `bit 1` on `ns_rec.u8[+0x0A]`, store `val_idx` at `ns_rec.u16[+0x04]` (and `host_idx`/`host_count++` at `+0x06`/`+0x08`), and update backref item (`dst.ptr[+0x28] + match.u32[+0x10]`): `u32[+0x0C] = pool.u32[+0x24] + val_rec.u32[+0x04]`, `u32[+0x10] = val_rec.u16[+0x08] * 2`. See Section 6 for full `PoolHeader` / `BucketHeader` / record layouts.

### `NT-BATCH87-0003` — `0x5592b0` (`sub_1405592b0`, `.text`, 1432 B `.pdata`, `argc = 8` **`GT4`**)
- **Purpose:** Queries the global matrix `g_f8fc60` and emits matching 32-byte records into a caller-supplied buffer.
- **Signature:** `fn(version: u32, id_a: u32, id_b: u32, filter_kind: u32, filter_mode: u32, out_buf: *mut u8, out_buf_len: u32, out_req_len: *mut u32) -> NTSTATUS`
- **Behavior:**
  1. Require `g_f8fc60 != NULL` (`0xC00000E5`), `version == 1` (`0xC000000D`), `out_req_len != NULL` (`0xC000000D`), and `(out_buf != NULL || out_buf_len == 0)` (`0xC000000D`).
  2. Resolve `id_a` and `id_b`: `0xFFFFFFFF` is wildcard; `> 0xFFFF` returns `0xC0000225`; otherwise map via `H17` (`0x559220`).
  3. **Pass 1 (count):** Starting at `blocks = root + root.u32[+0x10]`, walk `root.u32[+0x04]` matrix blocks (stride `block.u32[+0x00]`). Keep blocks where `(filter_kind == 4 || filter_kind == block.u32[+0x04]) && H21(block, filter_mode)`. Count cells matching `(id_a, id_b)` via `H19`/`H20`, doubling the count when `block.u8[+0x09] in {0, 3}`.
  4. Compute `req_bytes = count * 32 + 8` (checked `u32`, else `0xC0000095`). If `out_buf_len < req_bytes`, write `*out_req_len = req_bytes` and return `0xC0000023`.
  5. **Pass 2 (emit):** Zero `out_buf[0..out_buf_len]`, write `count` at `out_buf.u32[+0x00]`, and emit 32-byte records starting at `out_buf + 0x08` (`+0x00 u32 row_ext_id`, `+0x04 u32 col_ext_id`, `+0x08 u32 block_kind`, `+0x0C u32 sub_a`, `+0x10 u8 flags_bits01`, `+0x11 u8 block.u8[+0x0A]`, `+0x12..+0x17 pad`, `+0x18 u64 cell_u16 * block.u64[+0x18]`). Block type `0..=5` maps to `(sub_a[], repeats)`: `0->([0,2],2)`, `1->([0],1)`, `2->([2],1)`, `3->([1,3],2)`, `4->([1],1)`, `5->([3],1)`, `>5->0xC0000260`. Cells are row-major `u16` at `block + 0x20 + 4*(row_count + col_count)`. Translate row/col IDs back via `H18` (`0x559260`, failure -> `0xC014000F`). *(Note `QUIRK-BATCH87-0007`: in Pass 2 when `id_a != -1 && id_b == -1`, the kernel calls `H20` instead of `H19`.)* On any error, zero `out_buf` before returning. On success, store `*out_req_len = req_bytes` and return `0`.

### `NT-BATCH87-0004` — `0x66322c` (`sub_14066322c`, `.text`, 1243 B `.pdata`, `argc = 2`)
- **Purpose:** Companion to `0002` that compiles redirect/extension entries (`src.u32[+0x0C]` items at `src + src.u32[+0x10]`, stride `24 B`) into the same `NsBuilder` hash tables (see Section 6 for full layouts).
- **Signature:** `fn(src: *const RedirInput, dst: *mut NsBuilder) -> NTSTATUS`
- **Behavior:**
  1. For each redirect entry (`+0x00 u32 flags`, `+0x04 u32 str_off`, `+0x08 u32 str_bytes`, `+0x10 u32 children_off`, `+0x14 u32 child_count`; `cch = str_bytes >> 1`): if `flags & 4`, parse via `0x662468` and ensure absent in primary table (`pool + 0x50`, else `0xC0000035`) before inserting via `H26` (`0x662ccc`).
  2. Otherwise treat as value entry (`pool + 0x5C`, `H27` `0x662d20`), then iterate its `entry.u32[+0x14]` child descriptors at `src + entry.u32[+0x10]` (stride `20 B`: `+0x04 u32 link_host`, `+0x0C u32 name_off`, `+0x10 u32 name_bytes`; `cch = name_bytes >> 1`; parsed via `0x662160`, requiring `kind == 3`).
  3. Look up/insert namespace (`pool + 0x2C`, `H25` `0x662c78`) and extension entry (`pool + 0x44`, `H28` `0x662e18`), checking hash consistency (`0xC0000229`). Skip if `ext_rec.u8[+0x0A] & 1`. Prepend a 16-byte host chain node (`dst.u32[+0x9C]`, stride `0x10`) when `child.u32[+0x04] != 0`, set `bit 1` on `ns_rec.u8[+0x0A]`, set `ns_rec.u16[+0x04] = val_idx`, and update backref item via `NT-BATCH86-H11` (`0x4ba9c8`) when `dst.u8[+0x10] != 0`.

### `NT-BATCH87-0005` — `0x8dad50` (`sub_1408dad50`, `PAGE`, 804 B `.pdata`, `argc = 1`)
- **Purpose:** Validates a PnP device interface registration descriptor before forwarding its property array to `NT-BATCH86-0011` via `H35`.
- **Signature:** `fn(desc: *const RegDesc) -> NTSTATUS`
- **Behavior:**
  1. Return `0xC000000D` if `desc == NULL`, or any of the three required UTF-16LE strings (`[+0x08]`, `[+0x00]`, `[+0x10]`) is `NULL` or empty.
  2. Enforce `len([+0x08]) <= 0xC7`; every code unit in `[+0x00]` and `[+0x10]` must be in `0x21..=0x7F` excluding `',' (0x2C)` and `'\\' (0x5C)`; enforce `len([+0x00]) + len([+0x10]) + 5 <= 0xC7`.
  3. Require `(desc.u32[+0x40] & ~0xF) == 0`.
  4. Validate two optional multi-SZ buffers (`(len [+0x18], ptr [+0x20])` and `(len [+0x28], ptr [+0x30])`): length `<= 0x3FF`, non-zero iff pointer non-null, validated by `H34` (`0x8db964`), and all inner characters in `0x21..=0x7F` excluding `','`.
  5. Optional strings `[+0x48]`, `[+0x50]` must each have `len <= 0x7FFE`. Optional security descriptor `(len [+0x58], ptr [+0x60])` must pair null/zero and pass `SeValidSecurityDescriptor` (`0x8833b0`).
  6. If `flags & 0x8`, at least one of `[+0x20]` or `[+0x30]` must be non-null. Optional property array `(cnt [+0x68], ptr [+0x70])` must pair null/zero, then delegates to `H35` (`0x8f7304`).

### `NT-BATCH87-0006` — `0xb63dfc` (`sub_140b63dfc`, `PAGELK`, 551 B `.pdata`, `argc = 0` (`1` unused))
- **Purpose:** Allocates and initializes the per-node/partition `'HeKe'` header pool stored in global `g_f22b38`.
- **Signature:** `fn(unused: usize) -> NTSTATUS`
- **Behavior:** Read `n = H13()` (`g_fc53e0`, currently `1`). Allocate `n * 0x3FF0 + 0x20` bytes from non-paged pool (`POOL_FLAG_NON_PAGED = 0x40`, tag `'HeKe' = 0x6548654B`); return `0xC000009A` on `NULL`. For each `0x3FF0`-byte block, initialize 62 (`7 * 2 * 4 + 6`) `0x108`-byte sub-records with `header = 0x200001`, `state = 0`, and 256 zeroed payload bytes via `memset`. Write `n` to `base.u32[+0x1C]`, store `base` into `g_f22b38`, and return `0`.

### `NT-BATCH87-0007` — `0x26bc18` (`sub_14026bc18`, `.text`, 468 B `.pdata`, `argc = 7` **`GT4`**)
- **Purpose:** Accumulates a 64-bucket `u64` histogram across `7 × 2 × ctx.u8[+0xB9]` bitmask cells weighted by `buckets[idx]`.
- **Signature:** `fn(ctx: *const HistCtx, buckets: *const u64, active_mask: u64, mode_mask: u64, weights: *const u8, out_hist: *mut [u64; 64], out_total: *mut u64) -> ()`
- **Behavior:** Zero `out_hist[0..0x200]` via `memset` and set `*out_total = 0`. Iterate `row in 0..7`, `sub in 0..2`, `grp in 0..ctx.u8[+0xB9]`. Skip zero `val = buckets[(2*row + sub)*8 + grp]`. Query `H01(ctx, active_mask, grp, row, sub, &triple)` with `mode = g_fc5460[2*row + sub]`. If `triple[2] & mode_mask`, select weight-filtered mask via **`H05` (max-weight) when `g_f22994 == 3`, else `H02` (min-weight) for all other values (`0, 1, 2, >= 4`)**; else `mask = 0`. Intersect with `triple[0]`; if zero, fall back to `H04(ctx, triple[1] & mask, mode, grp)`. For each set bit `i` in resulting `mask`, add `val` to `out_hist[i]` and `*out_total`.

### `NT-BATCH87-0008` — `0x3bd358` (`sub_1403bd358`, `.text`, 448 B `.pdata`, `argc = 1`)
- **Purpose:** Updates a processor-group epoch counter and active-mask deltas when feature flag `g_fc5088 & 0x20` is set and bit 0 of `state.u32[+0x0C]` is clear.
- **Signature:** `fn(obj: *mut EpochObj) -> ()`
- **Behavior:** Load `state = obj.ptr[+0xB8]`. Increment the upper 14 bits of `state.u32[+0x00]` (`+= 0x40000`, preserving low 18 bits `0x3FFFF`), clamping epoch `state.u32[+0x00] >> 18` to `g_fc6b28` (filling low 18 bits with `0x3FFFF` when clamped). If `H03(&state[+0x04], &state[+0x00])` returns true, exit. Otherwise initialize `lo = 0`, `hi = 0x2003FFFF` and iterate `grp in 0..g_fc5018`: read `old_mask = (grp < state.u16[+0xD0]) ? state.u64[+0xD8 + 8*grp] : 0`, build `aff = GroupAffinity { mask: tbl.u64[+0x08 + 8*grp] (or 0 if grp >= tbl.u16[0]), group: grp }` where `tbl = obj.ptr[+0x50]`, and call `NT-BATCH84-0002` (`0x3b7824(&aff, state.u16[+0x50 + 2*grp], state.u32[+0x00] >> 18, (obj as u64) >> 12, &mut out_mask, &mut out_range)`). Update `lo = max(lo, out_range.lo)`, `hi = min(hi, out_range.hi)` (unsigned). If `out_mask != old_mask`, store `out_mask` at `state.u64[+0xD8 + 8*grp]` and `bsf(out_mask ^ old_mask)` at `state.u16[+0x10 + 2*grp]`. After the loop, store `(lo, hi)` as `u64` at `state.u64[+0x04]`.

### `NT-BATCH87-0009` — `0x595be8` (`sub_140595be8`, `.text`, 418 B `.pdata`, `argc = 6` **`GT4`**)
- **Purpose:** Finds contiguous clear-bit runs inside `[start_bit, start_bit + bit_count)` and applies `H22` (`0x593ee0`) bounded by `*rem_budget`.
- **Signature:** `fn(ctx: *const BitCtx, bitmap: *const RTL_BITMAP64, rem_budget: *mut u64, start_bit: u64, bit_count: u64, op_flags: u32) -> NTSTATUS`
- **Behavior:** If `rem_budget == NULL`, call `H22(ctx, bitmap, start_bit, bit_count, op_flags)` directly and return `0`. Otherwise compute `end = start_bit + bit_count` (if `end <= start_bit`, return `0`). Repeatedly scan `qword` words in `bitmap.buf` using `bsf` to locate the next clear-bit run `[run_start, run_end)`. If `run_len > *rem_budget`, call `H22` for `*rem_budget`, zero `*rem_budget`, and return `0xC0000023`. Else call `H22` for `run_len`, subtract `run_len` from `*rem_budget`, and continue until `run_end >= end`.

### `NT-BATCH87-0010` — `0x526844` (`sub_140526844`, `.text`, 393 B `.pdata`, `argc = 1`)
- **Purpose:** Estimates total 64-byte-aligned structure size from sector-rounded record counts and `H15`/`H16` sub-table sizing.
- **Signature:** `fn(desc: *const SizeDesc) -> u32`
- **Behavior:** Sum `align512_blocks(desc.u32[+0x20 + 4*i]) << 6` over `i in 0..desc.u32[+0x1C]`. Compute `base = (desc.u32[+0x30] << 7) + 0x80 + (desc.u32[+0x30] << 7) + max((u32[+0x30] << 8) + 0x40, u32[+0x30] << 5)`. Let `t = max(base, (u32[+0x14] + 1) << 6, u32[+0x14] * 0x1180 + 0x40, (u32[+0x14] << 8) + 0x40)`. Return `sum + t + 3 * H15(u32[+0x14]) + H15(u32[+0x30]) + (align512_blocks(u32[+0x10]) << 6)`.

### `NT-BATCH87-0011` — `0xa26608` (`sub_140a26608`, `PAGE`, 384 B `.pdata`, `argc = 3`)
- **Purpose:** Outer serializer marshaling a doubly-linked list into a flat version-1 descriptor buffer (caller of `NT-BATCH86-0015` and `NT-BATCH86-H01`).
- **Signature:** `fn(list_hdr: *const ListHeader, out_buf: *mut u8, out_len: usize) -> NTSTATUS`
- **Behavior:** Reject null/zero/wrapping `(out_buf, out_len)` with `0xC000000D`. Zero `out_buf`. Require `out_len >= 16` (`0xC0000023`). Compute `count * 32` (overflow -> `0xC0000095`); require `16 + count * 32 <= out_len` (`0x80000005`). Write `version = 1`, `count`, and `items_ptr = out_buf + 16`. Walk list nodes, aligning each UTF-16 string cursor to 2 bytes, copying `u16[+0x20] + 2` bytes via `NT-BATCH86-H01`, and marshaling trailing payload via `NT-BATCH86-0015`. On error, zero first 16 bytes when `out_len >= 16`.

### `NT-BATCH87-0012` — `0x9b9da8` (`sub_1409b9da8`, `PAGE`, 383 B `.pdata`, `argc = 7` **`GT4`**)
- **Purpose:** Serializes a security-token snapshot (flags, elevation, RID, primary SID, user SID, and group SID array) into a flat buffer.
- **Signature:** `fn(token: *const TokenCtx, out_snap: *mut TokenSnap, unused: u64, group_sid_bytes: u32, skip_bytes: u32, primary_sid_bytes: u32, user_sid_bytes: u32) -> ()`
- **Behavior:** Copy `u32[+0xC0]`, `H08(token)` (elevated flag), `H09(token)` (level `1/2/3`), `u32[+0xC4]`, `u64[+0x18]`, `u32[+0x78]`, and optional `token.ptr[+0x438].u32[+0x28]`. Call `H06(token, &sid_and_attr)` (reads 16-byte `SID_AND_ATTRIBUTES` array at **`token.ptr[+0x98]`**) and store its last sub-authority (or `0` if sub-authority count is `0`) at `out_snap.u32[+0x10]`. Copy user SID (`token.ptr[+0x98]`, count `1`) via `RtlCopySidAndAttributesArray` (`0x9ba370`) into `out_snap + 0x18` / payload `+0x50`; copy optional primary SID (`token.ptr[+0x450]`) via `memmove` when `primary_sid_bytes > 0` (storing pointer at `out_snap + 0x28`); and copy `token.u32[+0x7C]` group SIDs (`token.ptr[+0x98]`) via `0x9ba370` (trailing bytes start at `groups_ptr + skip_bytes`, length `group_sid_bytes - skip_bytes`). Record group count (`+0x40`), `group_sid_bytes` (`+0x44`), and group array pointer (`+0x48`).

### `NT-BATCH87-0013` — `0x7909b8` (`sub_1407909b8`, `PAGE`, 379 B `.pdata`, `argc = 4`)
- **Purpose:** Validates ASCII IDN domain or email-address label syntax (companion to `NT-BATCH86-0002` `RtlIdnToUnicode`).
- **Signature:** `fn(s: *const u16, cch: i32, is_email: u8, strict_hyphen: u8) -> bool`
- **Behavior:** If `is_email != 0`, locate last `'@'` boundary via `H23` (`0x5eb544`). Reject empty strings (`cch <= 0`) or code units `>= 0x7F` (return `false`). Delimiter is `'@'` when `is_email != 0` (clearing `is_email` upon crossing the last `'@'`) and `'.'` otherwise. For domain labels: reject empty labels, label byte length `> 0x80` (64 code units inclusive of delimiter gap), total domain length `> 256` (or `255` without trailing dot), control chars `< 0x20`, and (when `strict_hyphen != 0`) leading/trailing `'-'` or disallowed chars per `NT-BATCH86-H15` (`0x5ebc24`). Return `true` if valid.

### `NT-BATCH87-0014` — `0xc60ff0` (`sub_140c60ff0`, `INIT`, 373 B `.pdata`, `argc = 2`)
- **Purpose:** Allocates a single PFN (`is_large == 0`) or 512-PFN aligned block (`is_large != 0`) from the per-NUMA-node boot allocator array `g_10093d0` (stride `0x38`).
- **Signature:** `fn(node_idx: u32, is_large: u32) -> u64`
- **Behavior:** Check `g_10093d0[node_idx]` and its cached fallback pointer `[+0x30]` for an available cursor (`!= -1`). If exhausted, scan up to 2 passes wrapping around `g_fc5000` nodes to find a peer with `[+0x28] != NULL` and an active cursor, caching it in `[+0x30]`. Return `u64::MAX` (`-1`) if none found. When `is_large != 0`, pop 512 PFNs from `[+0x18]` (invalidating to `-1` when `< 0x200` remain above base `[+0x00]`). When `is_large == 0`, decrement `[+0x10]` down to 512-alignment or base, replenishing from `[+0x18]` when needed. Always call `H39` (`0xc606f8`) before returning the allocated PFN (or `-1`).

### `NT-BATCH87-0015` — `0x965c90` (`sub_140965c90`, `PAGE`, 365 B `.pdata`, `argc = 3`)
- **Purpose:** Counts ACE entries in a UTF-16LE SDDL ACL string, distinguishing standard `;`-delimited ACEs from conditional/attribute ACEs detected by `H36`.
- **Signature:** `fn(start: *const u16, end: *const u16, out_count: *mut u32) -> u32`
- **Behavior:** Zero `*out_count`. Call `H36(start)` (`0x965b00`). If `H36` returns `0` (no `XA`/`XD`/`RA`/`FL`/`SP`/`ZA`/`XU` ACE prefix): count `';'` characters and track whether any char other than `'('` and `';'` appeared. Require `semis % 5 == 0` (else return `0x57` `ERROR_INVALID_PARAMETER`); if `semis == 0` and non-delimiter chars appeared, return `0x57`; else set `*out_count = semis / 5` and return `0`. If `H36` returns `1`: skip spaces, require opening `'('` (else `0x57`), scan tracking quote toggle (`'"'`), parenthesis depth (nested `(` ignored inside quotes), and `';'`. On closing `')'` at depth `1`, require `semis >= 5`, reset `semis = 0`, and increment `*out_count`. Return `0` at end if depth is `0`, else zero `*out_count` and return `0x538` (`ERROR_INVALID_ACL`).

### `NT-BATCH87-0016` — `0x69f2d0` (`sub_14069f2d0`, `.text`, 365 B `.pdata`, `argc = 4`)
- **Purpose:** Reads an OpenType/TrueType `hmtx` glyph advance width and left side bearing (LSB), updating metric cursor arrays.
- **Signature:** `fn(font: *const FontCtx, glyph_idx: u32, metrics: *mut GlyphMetrics, out_adv: *mut i32) -> NTSTATUS`
- **Behavior:** Let `num_hmetrics = font.u16[+0x58]`, `hmtx_off = font.u32[+0x44]`, `reader = font.ptr[+0x10].ptr[+0x10]`. If `glyph_idx < num_hmetrics`, read 4 bytes at `hmtx_off + 4 * glyph_idx` via `NT-BATCH86-H08`, byte-swapping `adv = be16(w0)` and `lsb = be16(w1) as i16` (if `adv == 0`, re-read `adv` from entry `num_hmetrics - 1`). Otherwise read `adv` from `num_hmetrics - 1` and read signed `lsb` via `H14` (`0x4f93e0`) at `hmtx_off + 4 * num_hmetrics + 2 * (glyph_idx - num_hmetrics)`. Clamp negative `lsb` to `0`. Set `adv = max(adv, metrics.i32[+0x0A] - metrics.i32[+0x12] + lsb)`, store `*out_adv = adv`, let `lsb_adj = metrics.i32[+0x12] - lsb` and **`base_y = (font.i16[+0x52] as i32) + (font.i16[+0x54] as i32)`** (computed from `font`, NOT `metrics`), append `[lsb_adj, lsb_adj + adv]` to `metrics.ptr[+0x32]` and `[base_y, base_y]` to `metrics.ptr[+0x3A]` at `metrics.u16[+0x18]`, and advance `metrics.u16[+0x18]` by `2`.

### `NT-BATCH87-0017` — `0x798690` (`sub_140798690`, `PAGE`, 361 B `.pdata`, `argc = 3`)
- **Purpose:** Decodes 4 packed extra-bit base values from a `BitReader` into `out[0..4]`.
- **Signature:** `fn(hdr: *const u16, out: *mut [u32; 4], bs: *mut BitReader) -> NTSTATUS`
- **Behavior:** Zero `out[0..16]`. Repeat 4 times: read 5 bits `k` (refilling via `NT-BATCH86-H29` `0x798c70`). Reject `< 5` available bits or `k > (*hdr & 0x1F)` with `0xC0000242`. If `k == 0`, store `1`; else read `k` extra bits `v` (short read -> `0xC0000242`) and store `(1 << k) + v`. Return `0`.

### `NT-BATCH87-0018` — `0x6a6f58` (`sub_1406a6f58`, `.text`, 355 B `.pdata`, `argc = 14` **`GT4`**, sparse `arg9..13` unused)
- **Purpose:** Scans a DVRT relocation block for fixup type `0x1C000` (skipping entries with bit 31 set), records matched trampoline slots in `bitmap`, and sets `*out_hit = 1` if any slot aligns with `...111b`.
- **Signature:** `fn(image_base: u64, dvrt_dir: *const DvrtDir, block: *const u8, unused4: u64, unused5: u64, target_base: u64, slot_table: *const u64, bitmap: *mut RTL_BITMAP, ..., out_hit: *mut u8) -> NTSTATUS`
- **Behavior:** Zero `*out_hit`. Compute `stride_u32 = NT-BATCH86-H27(dvrt_dir)` (`2` if `dir.u32[+0x00] < 3`, else `2 + dir.u32[+0x18]`; byte stride = `stride_u32 * 4`). Walk blocks with a **4-byte `u32` header `hdr`** while `block != NULL && hdr != 0`; advance `block += 4`, decode `count = hdr & 0xFFF`, `is_target = ((hdr & 0xFC000) == 0x1C000) && ((hdr >> 31) == 0)`. Non-target blocks skip `count * stride_u32 * 4` bytes. For each target entry (`+0x00 u32 entry_rva`, optional `+0x08` `expected_2b` when `stride_u32 != 2`), call `H29(image_base + entry_rva, stride_u32 == 2 ? NULL : entry + 8, ..., target_base)`. Return `0xC000007B` on `-1`; set `*out_hit = 1` on `-2` when `(addr & 7) == 7`; otherwise if `slot_table != NULL`, set bit `idx` directly in `bitmap.Buffer` (`bitmap.ptr[+0x08]`). After the loop, if `slot_table != NULL`, scan set bits via `RtlFindClearBitsAndSet(bitmap, 1, hint)` (starting at `0`) and set `*out_hit = 1` if any non-zero `slot_table.u32[8 * idx]` satisfies `((slot + image_base) & 7) == 7`.

### `NT-BATCH87-0019` — `0x5ef8e8` (`sub_1405ef8e8`, `.text`, 350 B `.pdata`, `argc = 2`)
- **Purpose:** Validates alignment, bounds, and index integrity of a two-array indexed container header.
- **Signature:** `fn(hdr: *const ContainerHdr, total_len: usize) -> NTSTATUS`
- **Behavior:** If `hdr == NULL`, return `0` when `total_len == 0` else `0xC000000D`. Require `hdr` 8-byte aligned (`0xC000000D`). Resolve `arr_a = hdr + hdr.u64[+0x08]` and `arr_b = hdr + hdr.u64[+0x10]`; if non-null, require `< hdr + total_len` and 4-byte aligned. Using `H07` (`0x4415f0`), verify `hdr.u16[0] * 16 + hdr.u32[+0x04] * 4 + 0x20` neither overflows (`0xC0000095`) nor exceeds `total_len` (`0xC000000D`). Verify sentinel `arr_a[cnt_a].u16[+0x04] == cnt_b`, every `arr_b[i].u16[0] < cnt_a`, and every `arr_a[j].u16[+0x04] <= cnt_b`.

### `NT-BATCH87-0020` — `0x4850f8` (`sub_1404850f8`, `.text`, 349 B `.pdata`, `argc = 2`)
- **Purpose:** Removes entries matching GUID `{e71254e9-c1b9-4940-ab76-909703a4320f}` (`0x1a718`) from a `0x48`-byte descriptor array at `buf + 0x80` and optionally compacts trailing payload regions.
- **Signature:** `fn(flags: u32, buf: *mut u8) -> ()`
- **Behavior:** If `flags & 2`, scan `buf.u16[+0x0A]` entries at `buf + 0x80` (stride `0x48`: **`+0x00 u32 offset`, `+0x04 u32 size`, `+0x10 GUID` (16 B)**), deleting GUID matches via `memmove` and updating `buf.u16[+0x0A]`. If `flags & 1`, recompute compacted payload base `off = 0x80 + count * 0x48`, shifting each region forward via `memmove` when `off < entry.offset` and updating `entry.u32[+0x00] = off`; otherwise start `off = entries[0].u32[+0x00]` and advance by each `entry.u32[+0x04]`. Zero trailing unused bytes `buf[off .. buf.u32[+0x14]]` via `memset`, and when `flags & 1` update `buf.u32[+0x14] = off`.

### `NT-BATCH87-0021` — `0x8d7ee8` (`sub_1408d7ee8`, `PAGE`, 347 B `.pdata`, `argc = 13` **`GT4`**)
- **Purpose:** Populates a PnP device-interface notification/info buffer, referencing `pdo` with tag `'PnPV'` (`0x56706e50`) and copying its instance Unicode string.
- **Signature:** `fn(out: *mut u8, out_len: u32, pdo: *mut DeviceObj, flag4: u32, flag2: u32, alt_guid: u32, flag8: u32, f10: u32, f14: u32, f18: u64, f90: u64, f30: u64, f38: u64) -> ()`
- **Behavior:** Call `ObfReferenceObjectWithTag(pdo, 'PnPV')`. If `pdo != NULL`, fetch `ext = *(pdo.ptr[+0x138] + 0x28)` (inline `UNICODE_STRING` at `ext + 0x28`: `Length: u16` at **`ext + 0x28`**, `Buffer: *const u16` at **`ext + 0x30`**) and `cch = ext.u16[+0x28] >> 1`. Zero `out[0..out_len]`, populate scalar/pointer fields (`+0x10`, `+0x14`, `+0x18`, `+0x30`, `+0x38`, `+0x40 = 1`, `+0x88 = 1`, `+0x90`, `+0x9C = 2*cch + 0x52`, `+0xA0 = pdo`), copy GUID `0x150a8` (if `alt_guid != 0`) or `0x15098` into `out[+0x78]`, OR flag bits `0x2`/`0x4`/`0x8` into `out.u32[+0x98]`, copy `2*cch` string bytes from `ext.ptr[+0x30]` to `out[+0xA8]`, and NUL-terminate at `out + 0xA8 + 2*cch`.

### `NT-BATCH87-0022` — `0x47e424` (`sub_14047e424`, `.text`, 343 B `.pdata`, `argc = 5` **`GT4`**)
- **Purpose:** Box-filters (downscales) a 1-bpp MSB-first monochrome bitmap by factor `(scale_x, scale_y)` into a 32-bpp BGRA bitmap blending `(colors.bg, colors.fg)`.
- **Signature:** `fn(src: *const SrcBitmap, dst: *mut DstBitmap, scale_x: u32, scale_y: u32, colors: *const ColorPair) -> ()`
- **Behavior:** Bitmap header layout for both `SrcBitmap` and `DstBitmap`: **`+0x00 u32 height`, `+0x04 u32 width`, `+0x08 u32 bpp` (`24`/`32`), `+0x10 u32 flags`, `+0x18 *mut u8 bits_ptr`**. `ColorPair`: `+0x00 u32 bg`, `+0x04 u32 fg`. Fill `dst` with `colors.bg` via `H11` (`0x47ed58`). For `y in 0..dst.height`, `x in 0..(src.width / scale_y)` *(note: `0022` divides `src.u32[+0x04]` by `scale_y` and writes `dst.bits_ptr + (y * dst.width + x) * 4`)*, count set bits in the `(scale_x × scale_y)` tile starting at `bit_idx = (y * scale_y + dy) * src.width + x * scale_x` (byte `bit_idx >> 3`, mask `0x80 >> (bit_idx & 7)`). Compute `alpha = (set_bits * 255) / (scale_x * scale_y)`, blend via `H10(colors.bg, colors.fg, alpha)`, and write `(b, g, r, 0xFF)` to `dst`.

### `NT-BATCH87-0023` — `0xaa9f50` (`sub_140aa9f50`, `PAGE`, 337 B `.pdata`, `argc = 3`)
- **Purpose:** Checks assigned `CM_RESOURCE_LIST` (`dev_node.ptr[+0x220]`) descriptors against a candidate single-list `CM_RESOURCE_LIST` (`req.u32[+0x00] == 1`).
- **Signature:** `fn(dev_node: *const DeviceNode, req: *const IoResourceReq, out_partial: *mut u32) -> bool`
- **Behavior:** Zero `*out_partial`. Return `false` if `req.u32[+0x00] != 1` or `dev_node.ptr[+0x220] == NULL` or `assigned.u32[+0x00] == 0`. Walk `assigned` (`+0x00 u32 list_count`, full lists starting at `+0x04`, each full list has `u32 desc_count` at `+0x0C` and descriptors at `+0x10`) and `req` (`u32 desc_count` at `+0x10`, descriptors at `+0x14`). Each `CM_PARTIAL_RESOURCE_DESCRIPTOR` has base stride **`20 B` (`0x14`)**: `+0x00 u8 Type`, `+0x01 u8 ShareDisposition`, `+0x02 u16 Flags`; `Type == 5` adds `desc.u32[+0x04]` bytes (`0x14 + extra`). Skip assigned descriptors with `Type == 0`, `Type == 5`, or `Type >= 8`. For `Type in {1, 2, 3, 4, 6, 7}`, compare against every matching-type descriptor in `req` using `H38` (`0xaaa0a8`). If at least one `req` descriptor matched `Type` yet none contained it, set `*out_partial = 1` and return `false`. If **no** `req` descriptor had that `Type`, return **`true`** immediately. If the loop completes with every checked descriptor contained, return **`false`** (`*out_partial = 0`).

### `NT-BATCH87-0024` — `0x3ff2d4` (`sub_1403ff2d4`, `.text`, 337 B `.pdata`, `argc = 3`)
- **Purpose:** Remaps a source `KAFFINITY_EX` mask into a destination `KAFFINITY_EX` using global index table `g_f22ad8` and `(group, bit)` pair table `g_fcd2a0`.
- **Signature:** `fn(src: *const AffinityEx, dst: *mut AffinityEx, max_bytes: u32) -> i32`
- **Behavior:** If `src == NULL`, write `dst.u64[0] = 1`, `dst.u64[+0x08] = 0`, return `0`. Otherwise iterate every set bit across `src.u16[0]` groups (`bsf`/`btr`). For each logical index `(grp << 6) + bit`, look up `idx = g_f22ad8[logical]`, `(dgrp, dbit) = g_fcd2a0[idx]`. Grow `dst`'s group count (checking `(dgrp + 1) * 8 <= max_bytes`, else return `-1`, zeroing newly exposed slots via `memset`) and set bit `dbit` in `dst.u64[+0x10 + 8*dgrp]`. Ensure at least 1 group; write active-group mask `((1u64 << n_grps) - 1)` (or `!0` for `n_grps == 64`) at `dst.u64[+0x08]`, and return `n_grps * 8`.

### `NT-BATCH87-0025` — `0x483b38` (`sub_140483b38`, `.text`, 322 B `.pdata`, `argc = 5` **`GT4`**)
- **Purpose:** Selects up to `capacity` pointers to the smallest-key (`word & 0x1FFF`) entries matching `class_mask` and `<= max_key` from `table`.
- **Signature:** `fn(table: *const EntryTable, out_ptrs: *mut *const u16, capacity: u32, max_key: u32, class_mask: u32) -> u32`
- **Behavior:** Fill `out_ptrs[0..capacity]` with pointer to a local sentinel `u16 = 0x1FFF` via `rep stosq` (skipped if `out_ptrs > out_ptrs.wrapping_add(capacity * 8)`). For each `i in 0..table.u32[+0x314]`, read `entry = table.ptr[+0x578][i]` (`*const u16` pointer at **`table + 0x578`**), compute `key = entry & 0x1FFF` (skip `0` or `> max_key`), compute `cls = (table.u8[+0x308] != 0) ? 0 : (entry >> 13)`. Require `(class_mask & (1 << cls)) != 0` and `i != table.u32[+0x658 + 16*cls]`. Insertion-sort `&entry` into `out_ptrs` via `memmove`; once full, tighten `max_key = (*out_ptrs[capacity - 1] & 0x1FFF) - 1`. Return count of inserted entries.

### `NT-BATCH87-0026` — `0xab2608` (`sub_140ab2608`, `PAGE`, 321 B `.pdata`, `argc = 2`)
- **Purpose:** Deep inequality comparator between two device/driver identity descriptors (`returns true if different`).
- **Signature:** `fn(a: *const IdDescA, b: *const IdDescB) -> bool`
- **Behavior:** Compare in order: `u32` (`a+0x40` vs `b+0x40`), optional 16-byte GUID (`a+0x28` vs `b+0x38`), required `_wcsicmp` (`a->+0x70->+0x08` vs `b+0x08`), optional `_wcsicmp` (`a+0x30` vs `b+0x48`), optional `_wcsicmp` (`a+0x38` vs `b+0x50`), byte-length + `memcmp` (`a+0xA0/0x98` vs `b+0x58/0x60`), and two optional case-insensitive Unicode string pairs via `H30` (`0x73ca4c`: `a+0x18` vs `b+0x20`, `a+0x20` vs `b+0x30`). Return `false` if all match, `true` on first mismatch.

### `NT-BATCH87-0027` — `0x47fcd4` (`sub_14047fcd4`, `.text`, 321 B `.pdata`, `argc = 5` **`GT4`**)
- **Purpose:** Validates and optionally clamps requested working-set `(min_ws, max_ws)` bounds against ceiling `0x7FFFFFFF0`, floor `0x14` (or `ctx.ptr[+0x10].u64[+0x20]`), and privilege/flag rules.
- **Signature:** `fn(ctx: *const WsCtx, min_ws: *mut u64, max_ws: *mut u64, priv_flags: u32, ws_flags: u32) -> NTSTATUS`
- **Behavior:** If `*min_ws > *max_ws`: require `ws_flags & 1` (else `0xC000004C`), clamp `*max_ws = *min_ws`, set `status = 0x40000002`. Clamp both bounds to `0x7FFFFFFF0` and `min_ws >= 0x14` (`status = 0x40000002` on adjustment). Check `max_ws > floor + 6` (else if `ws_flags & 1`, set `max_ws = floor + 7`, `status = 0x40000002`, else `0xC000004C`). Apply secondary gap check (`max_ws > min_ws + 6` and minimum `0x1000` when `(ctx.u8[+0xB8] & 0xF) >= 1`) under the flag predicate (`priv_flags & 4`, sign bit of `ctx.u8[+0xB8]` without `priv_flags & 8`, `priv_flags & 1`, or bit 6 of `ctx.u8[+0xB8]` without `priv_flags & 2`). Write updated `*min_ws`, `*max_ws` and return `status`.

### `NT-BATCH87-0028` — `0x376420` (`sub_140376420`, `.text`, 321 B `.pdata`, `argc = 3`)
- **Purpose:** Returns `true` if available headroom or aggregated tier capacity meets or exceeds `threshold`.
- **Signature:** `fn(ctx: *const CapCtx, skip_diff: u32, threshold: u64) -> bool`
- **Behavior:** If `skip_diff == 0`, compute saturating difference `max(ctx.u64[+0x4BC0] - ctx.u64[+0x4CA0], 0)`; if `>= threshold`, return `true`. Otherwise iterate `i in 0..ctx.u32[+0x4858]` over tier pointers `entry = ctx.ptr[+0x4860 + 8*i]` (`TierEntry`: `+0x00 u32 floor`, `+0x04 u32 limit`, `+0x0C u32 amount`, `+0xAC u16 flags`). Bucket `k = flags & 0xF` supplies `bucket_cap = ctx.u64[(0x30 + k) * 0x58]` (`ctx + 0x1080 + 0x58 * k`).
  - If `flags & 0x40`: skip if `ctx.u32[+0x4C4] != 0 || H12(ctx) != 0`; else let `clamped = min((ctx.u64[+0x41C8] + 0x3FFFF) & !0x3FFFF, ctx.u32[+0x4BC] as u64)`, `amt = amount.wrapping_add(if clamped > floor { clamped - floor } else { 0 })` (`u32`), capped by `ctx.u64[+0x1000] + bucket_cap`.
  - Else: `amt = amount as u64`, capped by `bucket_cap` when `flags & 0x10`.
  - Add `amt` to running sum and return `true` as soon as sum `>= threshold`, else `false`.

### `NT-BATCH87-0029` — `0x9253c8` (`sub_1409253c8`, `PAGE`, 316 B `.pdata`, `argc = 1`)
- **Purpose:** Allocates four Cache Manager pool buffers (`'CcPh'`, `'CcPh'`, `'CcPM'`, `'CcPW'`) for `ctx`.
- **Signature:** `fn(ctx: *mut CcInitCtx) -> NTSTATUS`
- **Behavior:** Let `cfg = ctx.ptr[0]`, `n = cfg.u32[+0x58]`, `m = cfg.u32[+0x78] + n`.
  1. Allocate `n * 0x44` bytes paged pool (`0x100`, `'CcPh'`); store `ctx[+0x38] = p`, `ctx[+0x40] = p + n * 0x38`, `ctx[+0x48] = p + n * 0x40`, run the pre-zero loop (`QUIRK-BATCH87-0001`), then call `memset(p, 0, n * 0x44)`.
  2. Allocate `m * 0x18` bytes paged pool (`'CcPh'`), zero via `memset`, store `ctx[+0x70]` and `ctx.u32[+0x7C] = m`.
  3. Allocate `0x1810` bytes paged pool (`'CcPM'`) -> `ctx[+0x50]`.
  4. Allocate `0x600` bytes non-paged pool (`0x40`, `'CcPW'`) -> `ctx[+0x58]`. Return `0` on success, `0xC000009A` on any `NULL` allocation.

### `NT-BATCH87-0030` — `0xc30df4` (`sub_140c30df4`, `INIT`, 315 B `.pdata`, `argc = 0`)
- **Purpose:** One-time `INIT` routine initializing 15 global `LIST_ENTRY` heads and 4 dispatcher/event structs.
- **Signature:** `fn() -> ()`
- **Behavior:** Self-link 13 `LIST_ENTRY` heads at `0xfda7b0..0xfda87F` (stride `0x10`), plus `0xfd9fc8` and `0xfd9f98`. Initialize 4 `0x40`-byte structs at `0xf8c3a0`, `0xf8c3e0`, `0xf8c420`, `0xf8c460`: `u32[+0x00] = 1`, `u64[+0x08] = 0`, `u32[+0x10] = 0`, `u16[+0x18] = 1`, `u8[+0x1A] = 6`, `u32[+0x1C] = 0`, and self-linked `LIST_ENTRY` at `+0x20`.

---

## 4. Co-Specced Helpers (`NT-BATCH87-H01`..`NT-BATCH87-H39`)

| ID / RVA | `.pdata` | `argc` | Contract |
|---|---:|---:|---|
| `H01` `0x26c3b0` | 198 B | **6 (`GT4`)** | Indexes `ctx.ptr[+0xC0]` by `idx = (2*row + sub)*ctx.u8[+0xB9] + grp` with **stride `24 B`** (`[u64; 3]` at `+0x00, +0x08, +0x10`). Computes `c2=t2, c1=t1&c2, c0=t0&c1`, masks by `active_mask`; if `m2==0` fills `[ctx.u64[+0x80]&mask; 3]` and returns `1`, else propagates non-zero fallback (`m1==0 -> [m2,m2,m2]`, `m0==0 -> [m1,m1,m2]`) and returns `0`. |
| `H02` `0x26c600` | 92 B | 2 | Returns bitmask of all set bits in `mask: u64` achieving the **minimum** byte value in `weights[0..64]`. |
| `H03` `0x3be258` | 19 B | 2 | Returns `true` iff `range.u32[0] <= *val <= range.u32[1]`. |
| `H04` `0x41b0d0` | 54 B | 4 | Selects 64-byte weight table at `(ctx.ptr[+0xD0] if mode in {3,4} else ctx.ptr[+0xC8]) + grp*64`, then calls `H05`. |
| `H05` `0x41b3f0` | 92 B | 2 | Returns bitmask of all set bits in `mask: u64` achieving the **maximum** byte value in `weights[0..64]`. |
| `H06` `0x421130` | 57 B | 2 | Indexes 16-byte `SID_AND_ATTRIBUTES` array at `token.ptr[+0x98]` by `token.u32[+0xD0]`, copying 12 B (`+0x00 u64 ptr`, `+0x08 u32 attrs/len`); falls back to `{g_f04de0, 0x60}` if index is `-1` or entry address is `NULL`. |
| `H07` `0x4415f0` | 41 B | 3 | Checked `u64` multiply `(a, b, out) -> NTSTATUS` (`0` or `0xC0000095`, writes `!0` on overflow). |
| `H08` `0x44f448` | 92 B | 1 | Returns `true` if `token.u64[+0x40] & 0x1120160684 != 0` or any of `token.u32[+0x7C]` group SIDs passes `RtlIsElevatedRid` (`0x9d43c0`). |
| `H09` `0x47a004` | 35 B | 1 | Maps `token.ptr[+0xD8].u32[+0x28]` flags to `3` (`& 4`), `2` (`& 2`), else `1`. |
| `H10` `0x47e584` | 228 B | 3 | Per-channel RGB alpha blend `(dst_rgb, src_rgb, alpha_u8) -> rgb` using exact magic multiply `0x80808081 >> 39` (truncating `/ 255`). |
| `H11` `0x47ed58` | 88 B | 2 | Fills `h * w` pixels of `dst` (`+0x00 h`, `+0x04 w`, `+0x08 bpp` `24`/`32`, `+0x18 bits_ptr`) with `color` and clears flag bit `0x10` at `dst.u32[+0x10]`. |
| `H12` `0x4af74c` | 110 B | 1 | If `ctx.i32[+0x4B4] == -1`, returns `0`. Loads `entry = ctx.ptr[+0x4860 + 8*idx]`; requires `entry.u32[+0x0C] == 0` and `entry.u32[+0x00] >= entry.u32[+0x04]`. Computes `clamped = min((ctx.u64[+0x41C8] + 0x3FFFF) & !0x3FFFF, ctx.u32[+0x4BC] as u64)`; returns `1` if `clamped <= entry.u32[+0x04]`, else `ctx.u32[+0x4D0] != 0`. |
| `H13` `0x4f87f4` | 8 B | 0 | Returns `g_fc53e0: u32` (`1`). |
| `H14` `0x4f93e0` | 46 B | 3 | Reads 2 bytes via `NT-BATCH86-H08` (`0x470b8c`) and byte-swaps big-endian `u16` to host order. |
| `H15` `0x5257f4` | 15 B | 1 | Wrapper forwarding `n` to `H16`. |
| `H16` `0x535a44` | 22 B | 1 | Returns `(n << 6) + 0x20` for `1 <= n <= 0x800`, else `0`. |
| `H17` `0x559220` | 58 B | 3 | Maps `u16` ID to `(table.ptr[+0x18][id], optional table.ptr[+0x20][id])` via `g_f8fc78`; else `0xC0000225`. |
| `H18` `0x559260` | 60 B | 2 | Reverse-scans `g_f8fc78` `[+0x18]` array for `val: u32`, returning `u16` index; else `0xC0000225`. |
| `H19` `0x559a5c` | 72 B | 3 | Searches `block.u32[+0x20..]` (`count = block.u32[+0x0C]`) for `id`, outputting index; else `0xC0000225`. |
| `H20` `0x559aac` | 79 B | 3 | Searches `block.u32[+0x20 + 4*cnt_a..]` (`count = block.u32[+0x10]`) for `id`, outputting index; else `0xC0000225`. |
| `H21` `0x559b04` | 100 B | 2 | Mode-to-type compatibility predicate: `mode 6->true; 4->t<=2; 5->t in 3..=5; 0->t<2; 1->t in {3,4}; 2->t in {0,2}; 3->t in {1,3}; else false`. |
| `H22` `0x593ee0` | 219 B | **5 (`GT4`)** | Calls `RtlSetBitsEx(bitmap, start_bit, bit_count)`. If `ctx != NULL && (op_flags & 0xFF0) != 0`: `stride = (((ctx.u64[+0x30] + 7) >> 3) + 7) & !7`, `limit = ctx.u64[+0x20] - 0x2000`, `bits = (op_flags >> 4) & 0xFF`, `off = 0x38`. While `bits != 0`: `off += stride`; break if `off + stride > limit`; `sec_buf = ctx + off`. If `bits & 1` (`0x010<<i`) -> `RtlSetBitsEx`; else if `bits & 0x10` (`0x100<<i`) -> `RtlClearBitsEx` and `bits &= !0x10`; `bits >>= 1`. |
| `H23` `0x5eb544` | 42 B | 2 | Scans UTF-16LE slice backwards for `'@'`; returns `idx + 1` if found, else `cch`. |
| `H24` `0x6626a8` | 218 B | 3 | Parses `"-<digits>-<digits>"` suffix (1-byte or 2-byte stride from `desc.u8[+0x0A]`) into two `u8` values; returns `bool` (`false` if trailing segment empty). |
| `H25` `0x662c78` | 78 B | 3 | Allocates next namespace slot (`dst.u16[+0xAC]`), calls `NT-BATCH86-0009` on `pool + 0x2C` (`key2_flags = 1`), increments `pool.u16[+0x30]`. |
| `H26` `0x662ccc` | 76 B | 2 | Allocates next primary slot (`dst.u16[+0xDC]`), calls `NT-BATCH86-0009` on `pool + 0x50` (`key2_flags = (pool.u8[+0x59] >> 1) & 1`), increments `pool.u16[+0x54]`. |
| `H27` `0x662d20` | 241 B | 3 | Allocates next value slot (`dst.u16[+0xD0]`), inserts via `NT-BATCH86-0009` on `pool + 0x5C` (`key2_flags = (pool.u8[+0x65] >> 1) & 1`), copies UTF-16 bytes (`cch * 2`) to `pool + pool.u32[+0x24] - pool.u16[+0x12] + dst.u32[+0x58]` (cap `dst.u32[+0xF0]`, else `0x80000005`), stores `(+0x04 u32 off, +0x08 u16 cch)`, increments `pool.u16[+0x60]`. |
| `H28` `0x662e18` | 161 B | 3 | Allocates next extension slot (`dst.u16[+0xC4]`), inserts via `NT-BATCH86-0009` on `pool + 0x44` (`key2_flags = 0`), parses version suffix into `(+0x08 u8, +0x09 u8)` via `H24` (`0xC000000D` on failure), increments `pool.u16[+0x48]`. |
| `H29` `0x6a7144` | 130 B | **5 (`GT4`)** | Decodes `0xEB 0xF9` + `0xE9 rel32` hotpatch trampoline target relative to `image_base`; returns slot index (`QUIRK-BATCH87-0002`), `-1` (invalid), or `-2` (2-byte match). |
| `H30` `0x73ca4c` | 139 B | 3 | Measures both NUL-terminated UTF-16LE strings via `H37`; if lengths match, compares via `RtlCompareUnicodeStrings` (`0x95d240`). |
| `H31` `0x79886c` | 143 B | 2 | Rewinds chunked stream reader by `dist: u32` bytes across prior `{base, len}` chunks; returns `bool`. |
| `H32` `0x798904` | 172 B | 3 | Copies `len` bytes from chunked reader `src` to chunked writer `dst` via `memmove` and `0x798c1c`; returns bytes copied. |
| `H33` `0x798bc4` | 82 B | 3 | Clones `dst` reader state, rewinds copy by `dist` via `H31`, and streams `len` bytes via `H32`. |
| `H34` `0x8db964` | 142 B | 2 | Validates NUL-terminated UTF-16LE multi-SZ buffer within `max_cch` (`0`, `0xC000000D`, or `0xC0000095`). |
| `H35` `0x8f7304` | 91 B | 2 | Loops `count` `0x30`-byte property descriptors, requiring `u32[+0x14] == 0` and `NT-BATCH86-0011 >= 0`; else `0xC000000D`. |
| `H36` `0x965b00` | 379 B | 1 | Scans UTF-16LE string for any of the 7 SDDL prefixes (`0x12c14..0x12c44`) preceded by `'('` (ignoring spaces) and followed by `';'` (ignoring spaces). |
| `H37` `0xa59ee0` | 173 B | 3 | Bounded `wcsnlen` for multi-SZ/UTF-16LE string returning length including terminator (`0`, `0xC000000D`, or `0xC0000095`). |
| `H38` `0xaaa0a8` | 224 B | 2 | Tests whether resource `a` is contained within resource `b` (matching `ShareDisposition` `+0x01` and `Flags` `+0x02`): types `1,3,7` via `RtlCmDecodeMemIoResource` (`start..=start+len-1`), type `2` (`u32[+0x08]` equality), type `4` (`u32[+0x04]` equality), type `6` (`u32[+0x04]..=u32[+0x04]+u32[+0x08]-1`). |
| `H39` `0xc606f8` | 29 B | 1 | When `node.u64[+0x10] == -1`, clears bit `0x1E` and sets bit `0x1F` in `node.ptr[+0x28].u32[+0x18]`. |

---

## 5. Quirks & Python-Verified Test Vectors

### 5.1 Documented Quirks
- **`QUIRK-BATCH87-0001` (`0x9253c8`):** Dead pre-`memset` initialization loop sets `or [rcx + 0x18], 0x200000000` across `count` `0x38`-byte records at `ctx.ptr[+0x38]`, then immediately calls `memset(p, 0, count * 0x44)` which overwrites the entire allocation including every bit just set.
- **`QUIRK-BATCH87-0002` (`0x6a7144`):** Trampoline slot encoding `((diff >> 13) << 9) + ((diff >> 3) & 0x1FF)` masks out bit 12 (`0x1000`), so odd and even 4 KB pages alias (e.g., `diff = 0x1000` yields slot `0x0`, matching `diff = 0x0`).
- **`QUIRK-BATCH87-0003` (`0x47fcd4`):** Working-set bounds validator enforces asymmetric floor `0x14` (or `ctx.ptr[+0x10].u64[+0x20]`) and returns `0x40000002` whenever any bound is silently adjusted under `ws_flags & 1`, versus `0xC000004C` when clamping is disallowed.
- **`QUIRK-BATCH87-0004` (`0x6a6f58`, `0x8d7ee8`):** High/sparse stack arity — `0x6a6f58` skips `arg9..arg13` and reads `out_hit: *mut u8` from `entry_rsp + 0x70` (`arg14`); `0x8d7ee8` takes 13 contiguous arguments (`arg5..arg13` at `entry_rsp + 0x28..0x68`).
- **`QUIRK-BATCH87-0005` (`0x47e584`):** Channel alpha blend uses magic-multiply division by `255` (`mul 0x80808081 >> 39`) separately on `src * alpha` and `dst * (255 - alpha)` without rounding bias.
- **`QUIRK-BATCH87-0006` (MSVC inter-block `0xcc` padding):** 14 main functions (`0005`, `0007`, `0008`, `0009`, `0013`, `0014`, `0015`, `0020`, `0021`, `0022`, `0024`, `0025`, `0027`, `0029`) and 18 helpers contain single-byte `0xcc` (`int3`) alignment padding strictly after an unconditional `ret` with zero incoming branch references (verified programmatically).
- **`QUIRK-BATCH87-0007` (`0x5592b0` Pass 2 search helper mismatch):** When `id_a != 0xFFFFFFFF && id_b == 0xFFFFFFFF`, Pass 1 searches row IDs via `H19` (`0x559a5c`), whereas Pass 2 (`0x55965a`) searches column IDs via `H20` (`0x559aac`).

### 5.2 Python-Verified Test Vectors

| Spec ID | Inputs | Expected Output |
|---|---|---|
| `NT-BATCH87-0001` (`0x796418`) | `hdr = 0x0010` / `0x002C` | `(log_win, bias, dist_cnt, dist_syms, lit_syms) = (16, 0, 65290, 248, 576)` / `(12, 1, 3849, 244, 512)` |
| `NT-BATCH87-0010` (`0x526844`) | `align512_x64([0, 1, 512, 513, 1024])` | `[0, 64, 64, 128, 128]` |
| `NT-BATCH87-H02` (`0x26c600`) | `mask=0x1F, w=[3,1,2,1,4,...]` | `0x0A` (bits 1 and 3) |
| `NT-BATCH87-H05` (`0x41b3f0`) | `mask=0x1F, w=[3,1,2,1,4,...]` | `0x10` (bit 4) |
| `NT-BATCH87-H07` (`0x4415f0`) | `(10, 16)` / `(1<<32, 1<<32)` | `(0, 160)` / `(0xC0000095, 0xFFFFFFFFFFFFFFFF)` |
| `NT-BATCH87-H09` (`0x47a004`) | `flags = [0, 1, 2, 4, 6]` | `[1, 1, 2, 3, 3]` |
| `NT-BATCH87-H10` (`0x47e584`) | `(0x000000, 0xFFFFFF, {0, 128, 255})` | `[0x000000, 0x808080, 0xFFFFFF]` |
| `NT-BATCH87-H10` (`0x47e584`) | `(0x102030, 0x804020, 64)` | `0x2B272B` |
| `NT-BATCH87-H16` (`0x535a44`) | `n = [0, 1, 4, 2048, 2049]` | `[0, 96, 288, 131104, 0]` |
| `NT-BATCH87-H23` (`0x5eb544`) | `["user@host", "a@b@c", "plain"]` | `[5, 4, 5]` |
| `NT-BATCH87-H24` (`0x6626a8`) | `["-10-0", "-6-2", "--3", "-1-"]` | `[(10, 0), (6, 2), (0, 3), False]` |
| `NT-BATCH87-H29` (`0x6a7144`) | `diff = [0x0, 0x8, 0xFF8, 0x1000, 0x2000]` | `[0x0, 0x1, 0x1FF, 0x0, 0x200]` |
| `NT-BATCH87-0020` global `0x1a718` | 16-byte GUID | `{e71254e9-c1b9-4940-ab76-909703a4320f}` |
| `NT-BATCH87-0021` globals `0x15098/0x150a8` | 16-byte GUIDs | `{cb3a400e-46f0-11d0-b08f-00609713053f}` / `{cb3a400f-46f0-11d0-b08f-00609713053f}` |
| `NT-BATCH87-H36` table `0x12c14..0x12c44` | 7 UTF-16LE tokens | `XA`, `XD`, `RA`, `FL`, `SP`, `ZA`, `XU` |

---

## 6. Verified Internal Struct Layout Addendum (`target-binary-fact`)

All offsets below were spot-checked directly against Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`).

### 6.1 `0002` / `0004` / `H25..H28` (`NsInput`, `RedirInput`, `NsBuilder`, `PoolHeader`)

| Struct | Offset | Type / Size | Field / Formula |
|---|---:|---|---|
| `NsInput` (`0002`) | `+0x08` | `u32` | Primary header string byte offset (relative to `src`) |
| `NsInput` (`0002`) | `+0x0C` | `u32` | Namespace entry array byte offset (stride `20 B`) |
| `NsInput` (`0002`) | `+0x10` | `u16` | Primary header string `cch` (`is_utf16 = 0` in `KeyStruct`) |
| `NsInput` (`0002`) | `+0x12` | `u16` | Namespace entry count |
| `NsEntry` (`20 B`) | `+0x00` / `+0x04` / `+0x08` / `+0x0A` / `+0x0C` / `+0x11` | `u32` / `u32` / `u16` / `u16` / `u32` / `u8` | `name_off`, `children_off` (stride `16 B`), `name_cch`, `child_count`, `meta` (`kind==2`), `flags` (`& 4` -> `ext_rec+0x0A |= 4`) |
| `NsChild` (`16 B`) | `+0x00` / `+0x08` / `+0x0A` | `u32` / `u16` / `u16` | `val_off`, `val_cch` (`is_utf16 = 1`), `has_host` (`!= 0` creates host rec) |
| `RedirInput` (`0004`) | `+0x0C` / `+0x10` | `u32` / `u32` | `entry_count`, `entries_off` (stride `24 B`) |
| `RedirEntry` (`24 B`) | `+0x00` / `+0x04` / `+0x08` / `+0x10` / `+0x14` | `u32` × 5 | `flags` (`& 4` = primary), `str_off`, `str_bytes` (`cch = >> 1`), `children_off` (stride `20 B`), `child_count` |
| `RedirChild` (`20 B`) | `+0x04` / `+0x0C` / `+0x10` | `u32` × 3 | `link_host`, `name_off`, `name_bytes` (`cch = >> 1`) |
| `NsBuilder` | `+0x10` | `u8` | `has_backref` flag |
| `NsBuilder` | `+0x20` / `+0x28` | `*mut PoolHeader` / `*mut u8` | `pool`, `backref_base` |
| `NsBuilder` | `+0x58` / `+0x9C` / `+0xF0` | `u32` × 3 | `str_cursor` (bytes), `host_cursor` (bytes, `+= 0x10`, `idx = >> 4`), `str_capacity` (bytes) |
| `NsBuilder` | `+0xAC` / `+0xB8` / `+0xC4` / `+0xD0` / `+0xDC` | `u16` × 5 | Next slot indices: `ns` (`H25`), `v2` (`0002`), `ext` (`H28`), `val` (`H27`), `primary` (`H26`) |
| `PoolHeader` | `+0x02` / `+0x12` / `+0x24` | `u8` / `u16` / `u32` | `hash_flags` (`& 8` skip_ranges, `& 0x10` skip_prefix), `base_adj` (subtracted from table offsets), `str_pool_off` |
| `PoolHeader` buckets (`12 B` each) | `+0x2C` / `+0x38` / `+0x44` / `+0x50` / `+0x5C` | `BucketHeader` | `ns`, `v2`, `ext`, `primary`, `val` (`+0x00 u32 recs_off`, `+0x04 u16 count`, `+0x08 u8 rec_size`, `+0x09 u8 flags`, `+0x0B u8 hash_mult`; addr = `pool + recs_off - base_adj + idx * rec_size`) |
| `PoolHeader` host array | `+0x68` / `+0x72` | `u32` / `u16` | `host_arr_off`, `host_stride` (addr = `pool + host_arr_off - base_adj + idx * host_stride`) |
| `ns_rec` / `v2_rec` / `ext_rec` / `val_rec` / `host_rec` | per-bucket | various | `ns_rec`: `+0x00 h2`, `+0x04 u16 val_idx`, `+0x06 u16 host_head`, `+0x08 u16 host_cnt`, `+0x0A u8 flags`; `v2_rec`: `+0x00 h2`, `+0x04 u16 ns_idx`, `+0x06 u8 flags`, `+0x08 u32 meta`; `ext_rec`: `+0x00 h2`, `+0x04 u16 ns_idx`, `+0x08 u8 maj`, `+0x09 u8 min`, `+0x0A u8 flags`; `val_rec`: `+0x00 h2`, `+0x04 u32 str_off`, `+0x08 u16 str_cch`; `host_rec` (`16 B`): `+0x00 u16 next`, `+0x04 u32 val_off`, `+0x08 u32 ns_val_off`, `+0x0C u16 val_cch`, `+0x0E u16 ns_val_cch` |

### 6.2 `0003` (`MatrixRoot`, `MatrixBlock`, `OutRec`)

| Struct | Offset | Type | Field |
|---|---:|---|---|
| `MatrixRoot` | `+0x04` / `+0x10` | `u32` / `u32` | `block_count`, `first_block_off` (relative to `root`) |
| `MatrixBlock` | `+0x00` / `+0x04` / `+0x08` / `+0x09` / `+0x0A` / `+0x0C` / `+0x10` / `+0x18` | `u32`/`u32`/`u8`/`u8`/`u8`/`u32`/`u32`/`u64` | `block_size`, `block_kind`, `flags`, `block_type`, `tag`, `row_count`, `col_count`, `cell_scale` |
| `MatrixBlock` arrays | `+0x20` / `+0x20+4*R` / `+0x20+4*(R+C)` | `u32[R]` / `u32[C]` / `u16[R*C]` | `row_ids`, `col_ids`, row-major `cells` |
| `OutBuf` / `OutRec` (`32 B` at `out_buf + 0x08`) | `hdr+0x00`; rec `+0x00` / `+0x04` / `+0x08` / `+0x0C` / `+0x10` / `+0x11` / `+0x18` | `u32`; `u32`/`u32`/`u32`/`u32`/`u8`/`u8`/`u64` | `count`; `row_ext_id`, `col_ext_id`, `block_kind`, `sub_a`, `flags_b01`, `tag`, `scaled_cell` |

### 6.3 Summary of Other Spot-Checked Offsets

| Item | Verified Layout / Formula |
|---|---|
| `0001` (`0x796418`) | `LzWork`: `+0x00 *const u16 hdr_ptr`, `+0x08..+0x17 [u32;4] lru`, `+0x1258` lit table buf, `+0x5258` dist table buf. `BitReader`: `+0x00 u64 bits_rem`, `+0x08 u64 bit_buf`, `+0x10 u32 avail_bits`, `+0x18 ChunkReader`. `arg7` (`out_len`) of `0x797e24` is unused (overwritten inside callee). |
| `0007` / `H01` / `H04` | `ctx.ptr[+0xC0]` triple stride **`24 B`** (`[u64; 3]` at `+0x00, +0x08, +0x10`), index `(2*row + sub)*ctx.u8[+0xB9] + grp`. `g_f22994 == 3` -> `H05` (max), all others (`0,1,2,>=4`) -> `H02` (min). |
| `0008` (`0x3bd358`) | `EpochObj`: `+0x50 *const GroupMaskTable` (`+0x00 u16 cnt`, `+0x08+8*g u64 mask`), `+0xB8 *mut EpochState`. `EpochState`: `+0x00 u32 epoch_word`, `+0x04 RangePair8`, `+0x0C u32 flags`, `+0x10+2*g u16 bsf`, `+0x50+2*g u16 start_proc`, `+0xD0 u16 cached_cnt`, `+0xD8+8*g u64 mask`. |
| `0012` / `H06` / `H08` | `TokenCtx.ptr[+0x98]` = `SID_AND_ATTRIBUTES` array (`16 B` stride); `H06` copies `12 B` (`+0x00 u64`, `+0x08 u32`). |
| `0016` (`0x69f2d0`) | `base_y = (font.i16[+0x52] as i32) + (font.i16[+0x54] as i32)` (from `font`, NOT `metrics+0x0E`). `GlyphMetrics`: `+0x0A i32 x_max`, `+0x12 i32 x_min`, `+0x18 u16 cursor`, `+0x32 *mut i32 x_out`, `+0x3A *mut i32 y_out`. |
| `0018` / `H29` | Block header `4 B` (`u32`). `stride_u32 = H27(dir)` (`stride_u32 * 4` bytes). Entry: `+0x00 u32 entry_rva`, `+0x08` optional `expected_2b` when `stride_u32 != 2`. `slot_table` stride `8 B` (low `u32` checked). |
| `0020` (`0x4850f8`) | Header: `+0x0A u16 count`, `+0x14 u32 total_size`, `+0x80` array. Entry (`0x48 B`): `+0x00 u32 offset`, `+0x04 u32 size`, `+0x10 GUID (16 B)`. |
| `0021` (`0x8d7ee8`) | `ext = *(pdo.ptr[+0x138] + 0x28)`; inline `UNICODE_STRING` at `ext + 0x28` (`+0x28 u16 Length`, `+0x30 *const u16 Buffer`). |
| `0022` / `H11` | `SrcBitmap` / `DstBitmap`: **`+0x00 u32 height`, `+0x04 u32 width`**, `+0x08 u32 bpp`, `+0x10 u32 flags`, `+0x18 *mut u8 bits_ptr`. |
| `0023` / `H38` | `CM_PARTIAL_RESOURCE_DESCRIPTOR` base stride `20 B` (`0x14`; `Type == 5` adds `u32[+0x04]`): `+0x00 u8 Type`, `+0x01 u8 ShareDisposition`, `+0x02 u16 Flags`. Returns `true` if an assigned type has no match in `req`, `false` + `*out_partial=1` if type matched but not contained, `false` + `*out_partial=0` if all matched/empty/invalid. |
| `0025` (`0x483b38`) | `EntryTable`: `+0x308 u8 flat_class`, `+0x314 u32 count`, **`+0x578 *const u16 entries_ptr`**, `+0x658 + 16*cls u32 skip_idx`. |
| `0028` / `H12` | `CapCtx`: `+0x4B4 i32 sentinel_idx`, `+0x4BC u32 cap_limit`, `+0x4C4 u32 skip_flag64`, `+0x4D0 u32 allow_over_limit`, `+0x1000 u64 bonus_cap`, `+0x1080 + 0x58*k u64 bucket_cap`, `+0x41C8 u64 raw_align_val`, `+0x4858 u32 tier_count`, `+0x4860 *const TierEntry[]`, `+0x4BC0 u64 avail_hi`, `+0x4CA0 u64 avail_lo`. `TierEntry`: `+0x00 u32 floor`, `+0x04 u32 limit`, `+0x0C u32 amount`, `+0xAC u16 flags`. |
| `H22` (`0x593ee0`) | `BitCtx`: `+0x20 u64 ctx_size` (limit `ctx_size - 0x2000`), `+0x30 u64 bit_size` (`stride = (((bit_size+7)>>3)+7)&!7`). Secondary bitmap `i` at `ctx + 0x38 + (i+1)*stride`. `op_flags`: `0x010..0x080` SET `i=0..3`; `0x100..0x800` CLEAR `i=0..3` (else-if, clearing `0x10` in shifted mask). |
