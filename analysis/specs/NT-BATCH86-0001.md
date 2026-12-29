# NT-BATCH86-0001 — Clean-Room Behavioral Specifications (Huffman/LZ Bitstream Header & Table Decoder, Punycode/IDN-to-Unicode Label Decoder, zlib `inflate_fast` Loop, Binary Container/Policy Validator, 4 KB Page Record/Delta Packetizer, Security Token Snapshot & SID-Hash Bucket Builder, zlib `fill_window` Sliding-Window Refiller, Xpress/LZ77-Huffman Block Encoder, Sorted Pool Table Inserter, MDL/DMA Contiguous-Physical-Span Calculator, `DEVPROPTYPE` Property Value Validator, Namespace Entry Accounting Walkers, Telemetry/Counter Bucket Merger, PE LoadConfig/CHPE/DVRT Header Validator, Linked-List Flat-Buffer Marshaler, ApiSet v6/v7 Namespace Map Validator, OpenType/TrueType SFNT Boot-Font Parser, Bit-Stream Buffer Copier, Loaded-Module Crash-Window Extractor, `%XXXX` UTF-16LE Percent-Unescaper, x86 Jump/Call Patch-Slot Encoder, CHPE/ARM64X Dynamic-Value-Relocation Entry Validator, SCSI `&Ven_`/`&Prod_` Hardware-ID Extractor, and Paged-Pool SID-Array Blob Builder)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH86-0001` (items `NT-BATCH86-0001`..`NT-BATCH86-0025`, plus **39** co-specced helpers `NT-BATCH86-H01`..`NT-BATCH86-H39`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `/tmp/pn_fast1004_manifest.tsv` (1,013 entries) + `NT-BATCH85-0001.md` (35 entries) + all prior `analysis/specs/NT-*.md` files (**0 overlaps** across all 25 main functions and all 39 helpers) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes, `DEVPROP_TYPE_*` sizes, RFC 3492 Punycode rules, and `[MS-ERREF]` `NTSTATUS` definitions; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, formulas, and Python-verified test vectors only — zero copied pseudocode, disassembly, or implementation code) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch86`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All **64 functions** (25 main + 39 helpers) in `NT-BATCH86-0001` have **0 base `.reloc` overlaps** and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, `dvrt_off = 0x66dc` in `.reloc` section index `36`, `ver = 1`, 415 non-zero-type `sym=3` sites / 413 unique RVAs).
> - **All 64 functions** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`) and **zero exports** (all 64 are internal kernel routines).
> - **All 25 main functions** satisfy `nat == pdata - 1` (single chunk, single trailing `0xcc` padding byte). Among the 39 helpers, 24 satisfy `nat == pdata - 1` and 15 have trailing alignment padding (`2..11 B` difference, documented in Section 1.2).
> - **All 64 functions are `safe=1` (`reason = ok`)** in `/tmp/flex_native_ntoskrnl_v84/fear_native_manifest.tsv` (`preserve_rax = 2` on `0x5f39c0` and helper `0x5eb5e4`; `0` on the remaining 62).
> - **Zero targets acquire any spinlock, mutex, pushlock, or rundown protection; zero targets emit `lock`-prefixed instructions, memory `xchg`/`cmpxchg`/`xadd`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` (`0xFFFFF780...`) reads, control-register reads/writes, indirect calls/jumps, `int 0x29`, CRT `matherr`, deliberate faults, image-base-relative RVA tables, or cache-flush intrinsics.**
> - **External callee reuse:** Every external callee across all 64 functions is **already present in `/tmp/pn_fast1004_manifest.tsv` (25 callees) or `NT-BATCH85-0001.md` (`0x6c3a40` `memset`, `NT-BATCH85-H01`)** — **0 unimplemented external callees**.
> - **High-leverage size total:** **`18,290 B .pdata` / `18,265 B` manifest native** (main 25) + **`4,191 B .pdata` / `4,118 B` manifest native** (39 helpers) = **`22,481 B .pdata` / `22,383 B` manifest native** (**1.45×** larger than `batch85`'s `15,540 B`).
> - **Notable exclusions during scanning:**
>   - `0x419030` (1,454 B, `.text`): **excluded** after manual review because it contains an unbased table read `[8*rax + 0x8]` (apparent inlined null-base `KAFFINITY_EX` access in a branch).
>   - `0x3f5db4` (701 B, `.text`): **excluded** because signed `movabs` literals (`-0x87ffffffa10`, `-0x87ffffffc28`, `-0x87ffffffc14`, `-0x87ffffffa08`, `-0x87ffffff9fc`, `-0x87ffffffc10`, `-0x87ffffffc0c`) decode to `KUSER_SHARED_DATA` (`0xFFFFF780000003EC..0x604`).
>   - `0x714c4c` (732 B, `PAGE`): **excluded** because helper `0x432ce0` reads `KUSER_SHARED_DATA.InterruptTime` (`0xFFFFF78000000008`) and `0xFFFFF780000003B0`.
>   - `0x2285d0` (1,021 B, `.text`): **excluded** because helper `0x38c230` reads `KUSER_SHARED_DATA.TickCountLow` (`0xFFFFF78000000320`).
>   - `0x666b9c` (446 B, `.text`): **excluded** because `argc = 11` (7 stack args, `> 8`) and embeds a large `0x4F0`-byte constant table (`0x3a160`, `0x3a5e0`).
>   - `0x5ffcc8`, `0x3e19e4`, `0x5efe34`, `0x73cd54`, `0x3e8fc0`, `0x7a2fc0`, `0xada598`, `0x4503b0`, `0x78c6dc`, `0xa227a4`, `0x45772c`: **skipped** due to prior `NT-*.md` declarations/exclusions.
> - **Section distribution:** Main 25 = 14 `.text`, 10 `PAGE`, 1 `INIT`. Helpers 39 = 27 `.text`, 10 `PAGE`, 1 `PAGELK`, 1 `INIT`.
> - **`GT4` (`argc > 4`) functions:** **10 main** (`0x797e24`, `0x790b3c`, `0x44b8b4`, `0x2832e0`, `0x6638a4`, `0x382b6c`, `0xa26790`, `0x44b61c`, `0x83e4a0`, `0x79f0c4`) + **6 helpers** (`0x44b7e4`, `0x60d300`, `0x6625b8`, `0x798cf4`, `0x83dff4`, `0xc7dfc8`) = **16 `GT4` total**.

---

## 1. Summary Matrix

### 1.1 Main 25-Function Roster (**18,290 B `.pdata` / 18,265 B manifest native** — 25 `safe=1`, 0 exports, 0 SEH, 0 locks, 0 `gs:`, 0 `KUSER_SHARED_DATA`, **10 `GT4`**)

| Spec ID | RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (`prax`) | Unwind | Key Callees (`*` = `pn_fast1004`/`b85`, `H` = helper) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH86-0001` | `0x797e24` | `sub_140797e24` | `PAGE` / 1 ch | **1932 B** | 1931 B | **8 (`GT4`)** | `1` (`0`) | `{0}` | `0x6c3a40*`, `0x795650*`, `H29`, `H30` |
| `NT-BATCH86-0002` | `0x790b3c` | `sub_140790b3c` | `PAGE` / 1 ch | **1536 B** | 1535 B | **8 (`GT4`)** | `1` (`0`) | `{0}` | `0x4ffc90*`, `H13`, `H14`, `H15`, `H16`; globals `0x31538`, `0x31548` |
| `NT-BATCH86-0003` | `0x5fe91c` | `sub_1405fe91c` | `.text` / 1 ch | **1264 B** | 1263 B | 2 | `1` (`0`) | `{0}` | `0x5f0bac*`, `H19`, `H21`; globals `0x6ca2b0`, `0x6ca330`, `0x6ca350` |
| `NT-BATCH86-0004` | `0x9241f0` | `sub_1409241f0` | `PAGE` / 1 ch | **928 B** | 927 B | 2 | `1` (`0`) | `{0}` | `0x924624*`, `H36`, `H37` |
| `NT-BATCH86-0005` | `0x44b8b4` | `sub_14044b8b4` | `.text` / 1 ch | **915 B** | 914 B | **9 (`GT4`)** | `1` (`0`) | `{0}` | `0x6c3640*`, `0x6c3a40*`, `H04`, `H05`, `H06` |
| `NT-BATCH86-0006` | `0x3a0610` | `sub_1403a0610` | `.text` / 1 ch | **887 B** | 886 B | 2 | `1` (`0`) | `{0}` | `0x6c3a40*` |
| `NT-BATCH86-0007` | `0x5f39c0` | `sub_1405f39c0` | `.text` / 1 ch | **866 B** | 865 B | 1 | `1` (`2`) | `{0}` | `0x6c3640*`, `0x6c3a40*`, `H17`, `H18`; global `0xe67b08` |
| `NT-BATCH86-0008` | `0x2832e0` | `sub_1402832e0` | `.text` / 1 ch | **801 B** | 800 B | **5 (`GT4`)** | `1` (`0`) | `{0}` | **None (0 calls, 0 globals)** |
| `NT-BATCH86-0009` | `0x6638a4` | `sub_1406638a4` | `.text` / 1 ch | **769 B** | 768 B | **5 (`GT4`)** | `1` (`0`) | `{0}` | `0x663710*`, `0x6c3640*`, `0x6c3a40*`, `H25` |
| `NT-BATCH86-0010` | `0x382b6c` | `sub_140382b6c` | `.text` / 1 ch | **714 B** | 713 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | `H02`; global `0xfc0ee0` |
| `NT-BATCH86-0011` | `0x8f7368` | `sub_1408f7368` | `PAGE` / 1 ch | **671 B** | 670 B | 3 | `1` (`0`) | `{0}` | `0x880ae0*`, `0x881810*`, `H07`, `H09` |
| `NT-BATCH86-0012` | `0x661584` | `sub_140661584` | `.text` / 1 ch | **615 B** | 614 B | 2 | `1` (`0`) | `{0}` | `0x662160*`, `H26` |
| `NT-BATCH86-0013` | `0x41e898` | `sub_14041e898` | `.text` / 1 ch | **587 B** | 586 B | 2 | `1` (`0`) | `{0}` | `H03` |
| `NT-BATCH86-0014` | `0x83e1f4` | `sub_14083e1f4` | `PAGE` / 1 ch | **573 B** | 572 B | 2 | `1` (`0`) | `{0}` | `0x3c1b10*`, `0x42ec90*`, `H34`, `H35` |
| `NT-BATCH86-0015` | `0xa26790` | `sub_140a26790` | `PAGE` / 1 ch | **553 B** | 552 B | **5 (`GT4`)** | `1` (`0`) | `{0}` | `0x6c3640*`, `H01` |
| `NT-BATCH86-0016` | `0x65f92c` | `sub_14065f92c` | `.text` / 1 ch | **532 B** | 531 B | 2 | `1` (`0`) | `{0}` | `0x660c28*`, `H11`, `H24` |
| `NT-BATCH86-0017` | `0xc7f1fc` | `sub_140c7f1fc` | `INIT` / 1 ch | **527 B** | 526 B | 1 | `1` (`0`) | `{0}` | `H08`, `H39`; globals `0xef0240..0xef0278` |
| `NT-BATCH86-0018` | `0x7989b8` | `sub_1407989b8` | `PAGE` / 1 ch | **517 B** | 516 B | 3 | `1` (`0`) | `{0}` | `0x794688*`, `H28` |
| `NT-BATCH86-0019` | `0x593be4` | `sub_140593be4` | `.text` / 1 ch | **498 B** | 497 B | 3 | `1` (`0`) | `{0}` | `0x42ec90*`, `0x6c3640*`, `H10`, `H12`; global `0xef5410` |
| `NT-BATCH86-0020` | `0xa16b00` | `sub_140a16b00` | `PAGE` / 1 ch | **491 B** | 490 B | 3 | `1` (`0`) | `{0}` | `0x90d6d4*`, `0x962c18*`, `H31`, `H32` |
| `NT-BATCH86-0021` | `0x663040` | `sub_140663040` | `.text` / 1 ch | **486 B** | 485 B | 2 | `1` (`0`) | `{0}` | `0x662160*`, `H26` |
| `NT-BATCH86-0022` | `0x44b61c` | `sub_14044b61c` | `.text` / 1 ch | **450 B** | 449 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | `H06` |
| `NT-BATCH86-0023` | `0x83e4a0` | `sub_14083e4a0` | `PAGE` / 1 ch | **433 B** | 432 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | `H27`, `H33` |
| `NT-BATCH86-0024` | `0x60cdd0` | `sub_14060cdd0` | `.text` / 1 ch | **392 B** | 391 B | 3 | `1` (`0`) | `{0}` | `0x501530*`, `0x501a50*`, `H22`, `H23`; globals `0x6c83e0`, `0x6ca710`, `0x6ca720` |
| `NT-BATCH86-0025` | `0x79f0c4` | `sub_14079f0c4` | `PAGE` / 1 ch | **353 B** | 352 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | `0x6c3a40*`, `0x84f2c0*`, `0xb800f0*` |

### 1.2 Co-Specced Helpers (**4,191 B `.pdata` / 4,118 B manifest native** — 39 `safe=1`, 0 SEH, 0 locks, 0 `gs:`, **6 `GT4`**)

| Spec ID | RVA | Sec | `.pdata` | Nat | `argc` | `prax` | Caller(s) / Internal Callees / Globals |
|---|---|---|---:|---:|---:|---:|---|
| `NT-BATCH86-H01` | `0x284db4` | `.text` | 113 B | 111 B | 4 | 0 | `0015` (0 calls) |
| `NT-BATCH86-H02` | `0x37fd60` | `.text` | 44 B | 42 B | 1 | 0 | `0010`; global `0xe0a778` |
| `NT-BATCH86-H03` | `0x41ec20` | `.text` | 70 B | 68 B | 2 | 0 | `0013` (0 calls) |
| `NT-BATCH86-H04` | `0x44b7e4` | `.text` | 199 B | 198 B | **5 (`GT4`)** | 0 | `0005`; `0x6c3640*`, `H05` |
| `NT-BATCH86-H05` | `0x44bc50` | `.text` | 43 B | 40 B | 1 | 0 | `0005`, `H04` (0 calls) |
| `NT-BATCH86-H06` | `0x44bc84` | `.text` | 27 B | 25 B | 1 | 0 | `0005`, `0022` (0 calls) |
| `NT-BATCH86-H07` | `0x46774c` | `.text` | 192 B | 186 B | 1 | 0 | `0011` (0 calls) |
| `NT-BATCH86-H08` | `0x470b8c` | `.text` | 44 B | 43 B | 4 | 0 | `0017`, `H39`; `0x6c3640*` |
| `NT-BATCH86-H09` | `0x47d73c` | `.text` | 34 B | 32 B | 1 | 0 | `0011` (0 calls) |
| `NT-BATCH86-H10` | `0x48335c` | `.text` | 32 B | 31 B | 3 | 0 | `0019` (0 calls) |
| `NT-BATCH86-H11` | `0x4ba9c8` | `.text` | 252 B | 251 B | 3 | 0 | `0016`; `0x95d240*` |
| `NT-BATCH86-H12` | `0x4e7214` | `.text` | 43 B | 41 B | 2 | 0 | `0019` (0 calls) |
| `NT-BATCH86-H13` | `0x5eb574` | `.text` | 53 B | 51 B | 3 | 0 | `0002` (0 calls) |
| `NT-BATCH86-H14` | `0x5eb5e4` | `.text` | 32 B | 31 B | 3 | 2 | `0002` (0 calls) |
| `NT-BATCH86-H15` | `0x5ebc24` | `.text` | 54 B | 51 B | 1 | 0 | `0002` (0 calls) |
| `NT-BATCH86-H16` | `0x5ebc60` | `.text` | 115 B | 114 B | 3 | 0 | `0002` (0 calls) |
| `NT-BATCH86-H17` | `0x5f402c` | `.text` | 124 B | 123 B | 3 | 0 | `0007`; `0x5fee14*`, `0x6c3640*` |
| `NT-BATCH86-H18` | `0x5f40b0` | `.text` | 102 B | 101 B | 1 | 0 | `0007` (0 calls) |
| `NT-BATCH86-H19` | `0x5fe75c` | `.text` | 40 B | 39 B | 3 | 0 | `0003`; `0x5f0bac*`, `H20` |
| `NT-BATCH86-H20` | `0x5fe78c` | `.text` | 329 B | 328 B | 3 | 0 | `H19`; `0x5f0bac*`, `H21` |
| `NT-BATCH86-H21` | `0x5fe8dc` | `.text` | 55 B | 54 B | 3 | 0 | `0003`, `H20` (0 calls) |
| `NT-BATCH86-H22` | `0x60d2b4` | `.text` | 68 B | 67 B | 4 | 0 | `0024`; `H23` |
| `NT-BATCH86-H23` | `0x60d300` | `.text` | 83 B | 82 B | **5 (`GT4`)** | 0 | `0024`, `H22` (0 calls) |
| `NT-BATCH86-H24` | `0x660d88` | `.text` | 68 B | 67 B | 2 | 0 | `0016`; `0x660b18*`, `0x660dd4*` |
| `NT-BATCH86-H25` | `0x6625b8` | `.text` | 232 B | 231 B | **5 (`GT4`)** | 0 | `0009`, `H26` (0 calls) |
| `NT-BATCH86-H26` | `0x662834` | `.text` | 278 B | 277 B | 4 | 0 | `0012`, `0021`; `0x662024*`, `H25` |
| `NT-BATCH86-H27` | `0x6a6f0c` | `.text` | 15 B | 14 B | 1 | 0 | `0023` (0 calls) |
| `NT-BATCH86-H28` | `0x798c1c` | `PAGE` | 76 B | 74 B | 1 | 0 | `0018`, `H29` (0 calls) |
| `NT-BATCH86-H29` | `0x798c70` | `PAGE` | 124 B | 123 B | 3 | 0 | `0001`; `0x6c3640*`, `H28` |
| `NT-BATCH86-H30` | `0x798cf4` | `PAGE` | 122 B | 121 B | **5 (`GT4`)** | 0 | `0001` (0 calls) |
| `NT-BATCH86-H31` | `0x7a3acc` | `PAGE` | 50 B | 48 B | 2 | 0 | `0020` (0 calls) |
| `NT-BATCH86-H32` | `0x7a3d74` | `PAGE` | 64 B | 63 B | 1 | 0 | `0020`; `0x500270*`; global `0x38000` |
| `NT-BATCH86-H33` | `0x83dff4` | `PAGE` | 111 B | 110 B | **5 (`GT4`)** | 0 | `0023`; `H38` |
| `NT-BATCH86-H34` | `0x83e154` | `PAGE` | 48 B | 43 B | 2 | 0 | `0014` (0 calls) |
| `NT-BATCH86-H35` | `0x83e438` | `PAGE` | 38 B | 35 B | 1 | 0 | `0014` (0 calls) |
| `NT-BATCH86-H36` | `0x924598` | `PAGE` | 132 B | 121 B | 3 | 0 | `0004` (0 calls) |
| `NT-BATCH86-H37` | `0x925964` | `PAGE` | 287 B | 286 B | 4 | 0 | `0004` (0 calls) |
| `NT-BATCH86-H38` | `0xb73884` | `PAGELK` | 147 B | 146 B | 4 | 0 | `H33` (0 calls) |
| `NT-BATCH86-H39` | `0xc7dfc8` | `INIT` | 251 B | 250 B | **5 (`GT4`)** | 0 | `0017`; `H08` |

*Combined `batch86` footprint (64 functions = 25 main + 39 helpers): **22,481 B `.pdata` / 22,383 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch (10 main + 6 helpers = 16 total)

**Main `GT4` (10):**
1. `NT-BATCH86-0001` — `0x797e24` (**`argc = 8`**, frame `0x98`, `rbp = entry_rsp - 0x38`):
   - `rcx = work: *mut HuffDecodeWork`, `edx = sym_count: u32`, `r8d = unused`, `r9d = unused`.
   - Stack args (`entry_rsp+0x28..0x40`): `arg5 = bs: *mut BitReader` (`[rbp+0x60]`), `arg6 = out_buf: *mut u8` (`[rbp+0x68]`), `arg7 = out_len: u32` (`[rbp+0x70]`), `arg8 = out_table: *mut *const i16` (`[rbp+0x78]`).
2. `NT-BATCH86-0002` — `0x790b3c` (**`argc = 8`**, frame `0x98`):
   - `rcx = src: *const u16`, `edx = src_len: i32`, `r8 = dst: *mut u16`, `r9 = dst_len: *mut i32`.
   - Stack args (`entry_rsp+0x28..0x40`): `arg5 = strict_mode: u8` (`[rsp+0xc0]`), `arg6 = check_hyphens: u8` (`[rsp+0xc8]`), `arg7 = out_is_ascii: *mut u8` (`[rsp+0xd0]`), `arg8 = out_last_dot: *mut *mut u16` (`[rsp+0xd8]`).
3. `NT-BATCH86-0005` — `0x44b8b4` (**`argc = 9`**, frame `0xb8`, `rbp = entry_rsp - 0x38`):
   - `ecx = total_span: u32`, `edx = base_words: u32`, `r8 = s3: *const StreamHdr`, `r9 = s4: *const StreamHdr`.
   - Stack args (`entry_rsp+0x28..0x48`): `arg5 = s5: *const StreamHdr` (`[rbp+0x60]`), `arg6 = out_buf: *mut u8` (`[rbp+0x68]`), `arg7 = out_buf_len: u32` (`[rbp+0x70]`), `arg8 = out_ptrs: *mut *mut u8` (`[rbp+0x78]`), `arg9 = out_ptrs_len: u32` (`[rbp+0x80]`).
4. `NT-BATCH86-0008` — `0x2832e0` (**`argc = 5`**, frame `0x20`):
   - `rcx = ctx: *const XpressCtx`, `rdx = src: *const u8`, `r8 = src_end: *const u8`, `r9 = dst: *mut u8`.
   - Stack arg (`entry_rsp+0x28`): `arg5 = emit_eob: u32` (`[rsp+0x48]`).
5. `NT-BATCH86-0009` — `0x6638a4` (**`argc = 5`**, frame `0x78`):
   - `rcx = pool: *const PoolHeader`, `rdx = bucket: *const BucketHeader`, `r8w = expected_count: u16`, `r9 = key_ctx: *const KeyCtx`.
   - Stack arg (`entry_rsp+0x28`): `arg5 = key2_flags: u8` (`[rsp+0xa0]`).
6. `NT-BATCH86-0010` — `0x382b6c` (**`argc = 6`**, frame `0x68`):
   - `rcx = adapter: *const DmaAdapter`, `rdx = mdl: *const Mdl`, `r8 = sg_ctx: *const SgCtx`, `r9 = va: u64`.
   - Stack args (`entry_rsp+0x28..0x30`): `arg5 = strict_align: u8` (`[rsp+0x90]`), `arg6 = max_len: u32` (`[rsp+0x98]`).
7. `NT-BATCH86-0015` — `0xa26790` (**`argc = 5`**, frame `0x48`):
   - `rcx = list_hdr: *const ListHeader`, `rdx = out_desc: *mut OutDesc`, `r8 = out_buf: *mut u8`, `r9 = out_len: usize`.
   - Stack arg (`entry_rsp+0x28`): `arg5 = out_written: *mut usize` (`[rsp+0x70]`).
8. `NT-BATCH86-0022` — `0x44b61c` (**`argc = 6`**, frame `0x28`):
   - `ecx = site_rva: u32`, `rdx = target_desc: *const TargetDesc`, `r8 = ctx: *const PatchCtx`, `r9 = rec: *const u16`.
   - Stack args (`entry_rsp+0x28..0x30`): `arg5 = is_branch_patch: u32` (`[rsp+0x50]`), `arg6 = out_slot: *mut PatchSlot` (`[rsp+0x58]`).
9. `NT-BATCH86-0023` — `0x83e4a0` (**`argc = 6`**, frame `0x68`):
   - `rcx = dir: *const DvrtHeader`, `rdx = entry: *const DvrtBlock`, `r8d = limit_a: u32`, `r9d = limit_b: u32`.
   - Stack args (`entry_rsp+0x28..0x30`): `arg5 = scratch_rva: *mut u32` (`[rsp+0x90]`), `arg6 = machine: u16` (`[rsp+0x98]`).
10. `NT-BATCH86-0025` — `0x79f0c4` (**`argc = 6`**, frame `0x58`):
    - `rcx = out_blob: *mut *mut SidArrayBlob`, `rdx = primary_sid_ptr: *const *const SID`, `r8d = extra_count: u32`, `r9 = extra_sids: *const SidAndAttr`.
    - Stack args (`entry_rsp+0x28..0x30`): `arg5 = extra_bytes: u32` (`[rsp+0x80]`), `arg6 = skip_idx: u32` (`[rsp+0x88]`).

**Helper `GT4` (6):**
1. `H04` `0x44b7e4` (**`argc = 5`**): `(dst, kind, src, src_len, out_written: *mut u32)` (`[rsp+0x70]`, frame `0x48`).
2. `H23` `0x60d300` (**`argc = 5`**): `(dst, dst_cch, unused, src, max_copy_cch)` (`[rsp+0x28]`, leaf).
3. `H25` `0x6625b8` (**`argc = 5`**): `(key, use_alt_len, skip_ranges, skip_prefix, mult: u8)` (`[rsp+0x28]`, leaf).
4. `H30` `0x798cf4` (**`argc = 5`**): `(lens, out_order, sym_count, min_len, max_len)` (`[rsp+0x28]`, leaf).
5. `H33` `0x83dff4` (**`argc = 5`**): `(flags, disp, machine, out_start_page, out_end_page)` (`[rsp+0x60]`, frame `0x38`).
6. `H39` `0xc7dfc8` (**`argc = 5`**): `(reader, base_off, tag_be_swapped, out_off, out_len)` (`[rbp+0x40]`, `rbp = entry_rsp - 0x18`).

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Manifest Callees (25 in `/tmp/pn_fast1004_manifest.tsv` + 1 in `NT-BATCH85-0001.md`)

| RVA | Manifest Name | Contract / Notes | Used By |
|---|---|---|---|
| `0x3c1b10` | `RtlImageDirectoryEntryToData` | `(base, mapped, dir_idx, out_sz) -> *const u8`. | `0014` |
| `0x42ec90` | `RtlImageNtHeaderEx` | `(flags=1, base, max_sz=0, out_hdr) -> NTSTATUS`. | `0014`, `0019` |
| `0x4ffc90` | `_wcsnicmp` | `(a, b, count) -> i32`. Called with `count = 4`. | `0002` |
| `0x500270` | `iswalnum` | `(wc: u16) -> i32`. | `H32` |
| `0x501530` | `wcschr` | `(s, ch) -> *const u16`. | `0024` |
| `0x501a50` | `wcsstr` | `(haystack, needle) -> *const u16`. | `0024` |
| `0x5f0bac` | `sub_1405f0bac` | `(dst, src, len) -> *mut u8`. Unrolled LZ77 match copy returning `dst + len`. | `0003`, `H19`, `H20` |
| `0x5fee14` | `sub_1405fee14` | `(adler_or_crc: u32, buf: *const u8, len: u32) -> u32`. Checksum update. | `H17` |
| `0x660b18` | `sub_140660b18` | `(hdr: *const u8) -> NTSTATUS`. Secondary namespace v7 validation. | `H24` |
| `0x660c28` | `sub_140660c28` | `(base: *const u8, buf_size: u32) -> NTSTATUS` (`argc = 2`, `NT-BATCH81-0011`). Alternate namespace v7 validation. | `0016` |
| `0x660dd4` | `sub_140660dd4` | `(hdr: *const u8, buf_len: u32) -> NTSTATUS` (`argc = 2`, `NT-BATCH76-0018`). Primary namespace v7 header validation. | `H24` |
| `0x662024` | `sub_140662024` | `(pool, bucket, h1, h2, out_idx: *mut u16) -> u8`. Hash-table index lookup. | `H26` |
| `0x662160` | `sub_140662160` | `(ptr, cch, flag, out_desc) -> u8`. Descriptor parser helper. | `0012`, `0021` |
| `0x663710` | `sub_140663710` | `(pool, bucket, target_h1, out_insert_pos: *mut u16, out_first: *mut u16, out_count: *mut u16) -> NTSTATUS` (`argc = 6`, `NT-BATCH77-0019`). Bucket range lookup. | `0009` |
| `0x6c3640` | `RtlCopyMemory` / `memmove` | Overlap-safe `(dst, src, len)`. | `0005`, `0007`, `0009`, `0015`, `0019`, `H04`, `H08`, `H17`, `H29` |
| `0x6c3a40` | `memset` (`NT-BATCH85-H01`) | `(dst, val, len) -> *mut u8`. | `0001`, `0005`, `0006`, `0007`, `0009`, `0025` |
| `0x794688` | `sub_140794688` | `(dst_byte, dst_bit, src_byte, src_bit, bit_count)`. Bit-aligned copy. | `0018` |
| `0x795650` | `sub_140795650` | `(lengths, _unused2, sorted_syms, num_syms, root_bits, shift_bits, subtables, _unused8, table) -> *mut u16` (`argc = 9`, `NT-BATCH76-0012`). Builds two-level Huffman lookup table. | `0001` |
| `0x84f2c0` | `RtlCopySid` | `(dst_len, dst, src) -> NTSTATUS`. | `0025` |
| `0x880ae0` | `RtlLengthSecurityDescriptor` | `(sd) -> u32`. | `0011` |
| `0x881810` | `RtlValidRelativeSecurityDescriptor` | `(sd, len, required_info=0) -> u8`. | `0011` |
| `0x90d6d4` | `sub_14090d6d4` | `(ptr: *mut u8)`. Frees buffer allocated by `0x962c18`. | `0020` |
| `0x924624` | `sub_140924624` | `(hdr: *const u8, total_size: u32, out_bounds: *mut Bounds60) -> u32` (`argc = 3`, `NT-BATCH77-0009`). Computes section offset bounds (zeros `0x3C` = 60 B, up to `+0x38`). | `0004` |
| `0x95d240` | `RtlCompareUnicodeStrings` | `(a, a_cch, b, b_cch, case_insensitive: u8) -> i32`. | `H11` |
| `0x962c18` | `sub_140962c18` | `(bytes: usize) -> *mut u8`. Allocator paired with `0x90d6d4`. | `0020` |
| `0xb800f0` | `ExAllocatePool2` | `(flags: u64, bytes: usize, tag: u32) -> *mut u8`. | `0025` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Storage / Initial Value | Type / Meaning | Used By |
|---|---|---|---|---|
| `0x0031538` | `.rdata` | `L"xl--"` (UTF-16LE) | Strict-mode ACE label prefix (`count = 4`). | `0002` |
| `0x0031548` | `.rdata` | `L"xn--"` (UTF-16LE) | Standard IDN ACE label prefix (`count = 4`). | `0002` |
| `0x0038000` | `.rdata` | `[u16; 21]` = `0x23, 0x24, 0x27, 0x2A, 0x2B, 0x2D, 0x2E, 0x2F, 0x3A, 0x3B, 0x3F, 0x40, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60, 0x7B, 0x7D, 0x7E` | Allowed non-alphanumeric ASCII punctuation set excluded by `H32`. | `H32` |
| `0x06c83e0` | `.text` | `L" "` (UTF-16LE) | Separator appended after `&Ven_` value. | `0024` |
| `0x06ca2b0` | `.text` | `b"invalid distance too far back\0"` | Diagnostic error string stored at `state.u64[+0x20]`. | `0003` |
| `0x06ca330` | `.text` | `b"invalid literal/length code\0"` | Diagnostic error string stored at `state.u64[+0x20]`. | `0003` |
| `0x06ca350` | `.text` | `b"invalid distance code\0"` | Diagnostic error string stored at `state.u64[+0x20]`. | `0003` |
| `0x06ca710` | `.text` | `L"&Prod_"` (UTF-16LE) | Product identifier tag searched via `wcsstr`. | `0024` |
| `0x06ca720` | `.text` | `L"&Ven_"` (UTF-16LE) | Vendor identifier tag searched via `wcsstr`. | `0024` |
| `0x0e0a778` | `.data` | `u32 = 1` (file-backed) | Default DMA alignment granularity returned by `H02`. | `H02` |
| `0x0e67b08` | `.data` | BSS (`0`, runtime-init) | `u32` — SSE4.2 `crc32` hash enable flag for `0007`. | `0007` |
| `0x0ef0240` | `.data` | BSS (`0`, runtime-init) | `LIST_ENTRY.Flink` initialized to self by `0017`. | `0017` |
| `0x0ef0248` | `.data` | BSS (`0`, runtime-init) | `LIST_ENTRY.Blink` initialized to self by `0017`. | `0017` |
| `0x0ef0270` | `.data` | BSS (`0`, runtime-init) | `u32` — initialized to `100` (`0x64`) by `0017`. | `0017` |
| `0x0ef0274` | `.data` | BSS (`0`, runtime-init) | `u32` — initialized to `0` by `0017`. | `0017` |
| `0x0ef0278` | `.data` | BSS (`0`, runtime-init) | `u8` — one-time init guard set to `1` by `0017`. | `0017` |
| `0x0ef5410` | `.data` | BSS (`0`, runtime-init) | `LIST_ENTRY` — `PsLoadedModuleList` head. | `0019` |
| `0x0fc0ee0` | `.data` | BSS (`0`, runtime-init) | `u8` — DMA strict-address override flag. | `0010` |

### 2.3 Verified Status & Error Constants (`official` `[MS-ERREF]` / `target-binary-fact`)

| Constant | Hex Value | Meaning | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` / `ERROR_SUCCESS` | `0x00000000` | Success. | `0001`, `0002`, `0004`, `0005`, `0009`, `0011`, `0012`, `0015`, `0016`, `0017`, `0020`, `0021`, `0024`, `0025`, `H01`, `H08`, `H10`, `H24`, `H39` |
| `ERROR_NOT_ENOUGH_MEMORY` | `0x00000008` | Allocation returned `NULL`. | `0020` |
| `ERROR_INVALID_PARAMETER` | `0x00000057` | Null pointer or zero length. | `0020` |
| `ERROR_INVALID_ACL` | `0x00000538` | Invalid `%XXXX` escape or odd byte length. | `0020` |
| `STATUS_BUFFER_OVERFLOW` | `0x80000005` | Output buffer too small / pointer arithmetic wrap. | `0015`, `H01` |
| `E_INVALIDARG` | `0x80070057` | Invalid character count (`0` or `> 0x7FFFFFFE`). | `H22` |
| `STRSAFE_E_INSUFFICIENT_BUFFER` | `0x8007007A` | Truncated copy in `H23`. | `H23` |
| `STATUS_NOT_IMPLEMENTED` | `0xC0000002` | Reserved Huffman coding mode `1`. | `0001` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | Validation failure. | `0011`, `0025`, `H01`, `H08`, `H24` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | Caller-supplied output buffer too small. | `0005`, `0024` |
| `STATUS_OBJECT_NAME_INVALID` | `0xC0000033` | Descriptor parse failed. | `0012`, `0021` |
| `STATUS_INTEGER_OVERFLOW` | `0xC0000095` | Arithmetic overflow or underflow. | `0016`, `H10` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `ExAllocatePool2` returned `NULL`. | `0025` |
| `STATUS_NOT_SUPPORTED` | `0xC00000BB` | Unsupported container/SFNT version (`<= 4` / `!= 0x10000`). | `0016`, `H39` |
| `STATUS_DUPLICATE_NAME` | `0xC00000BD` | Duplicate entry key in bucket. | `0009` |
| `STATUS_FILE_CORRUPT_ERROR` / format error | `0xC00000E4` | Invalid offset/length in namespace map. | `0016` |
| `STATUS_INTERNAL_ERROR` | `0xC00000E5` | Count mismatch or bucket sort-order invariant violation. | `0009` |
| `STATUS_NOT_FOUND` | `0xC0000225` | Requested SFNT table tag not found. | `H39` |
| `STATUS_BAD_COMPRESSION_BUFFER` | `0xC0000242` | Truncated or malformed bitstream/code-length table. | `0001` |
| `STATUS_INVALID_IDN_NORMALIZATION` | `0xC0000716` | Malformed IDN label or Punycode overflow. | `0002` |
| `0xC000A000` | `0xC000A000` | Missing `&Ven_` or `&Prod_` tag. | `0024` |
| Pool flag `POOL_FLAG_PAGED` / tag `'SeSv'` | `0x0100` / `0x76536553` | Paged pool allocation for SID array blob. | `0025` |

---

## 3. Clean-Room Behavioral Specifications (Main Functions)

### `NT-BATCH86-0001` — `0x797e24` (`sub_140797e24`, `PAGE`, 1932 B `.pdata`, `argc = 8` **`GT4`**)
- **Purpose:** Decodes a compressed Huffman code-length header and constructs a two-level lookup table via `sub_140795650` (`0x795650`), supporting flat uniform mode (`mode == 0`) and delta/RLE-encoded variable-length mode (`mode == 2`).
- **Signature:** `fn(work: *mut HuffWork, sym_count: u32, unused1: u32, unused2: u32, bs: *mut BitReader, out_buf: *mut u8, out_len: u32, out_tbl: *mut *const i16) -> NTSTATUS`
- **BitReader layout:** `+0x00: u64 bits_rem`, `+0x08: u64 bit_buf`, `+0x10: u32 avail_bits`, `+0x18: ChunkReader` (passed to `H29` to refill 4 bytes at a time).
- **Behavior:**
  1. Read 2 bits into `mode` (if `< 2` bits available, return `0xC0000242`). Zero `work[+0x18..+0x2d8]` (`0x2c0` B) via `memset` (`0x6c3a40`).
  2. If `mode == 1`: return `STATUS_NOT_IMPLEMENTED (0xC0000002)`. If `mode > 2`: return `0xC0000242`.
  3. **Mode `0` (uniform code lengths):** Let `b = bsr(sym_count)`. Let `low_cnt = (1u32 << (b + 1)) - sym_count`. Fill `work[0x18 .. 0x18 + low_cnt]` with `b` and `work[0x18 + low_cnt .. 0x18 + sym_count]` with `b + 1`. Set `min_len = b`, `max_len = b + 1`.
  4. **Mode `2` (RLE/Huffman-encoded lengths):**
     - Decode 33 (`0x21`) meta-symbol lengths (`0..=8`): each is a 1-bit flag; `0` repeats previous length (initial `4`), `1` reads a 3-bit value `v` (if `v >= prev`, increment `v`; reject `v > 8` with `0xC0000242`).
     - Order meta-symbols via `H30` (`0x798cf4`) and build a `root_bits=8, shift_bits=4` Huffman decoder via `sub_140795650(lengths, _unused2, sorted_syms, num_syms, 8, 4, work + 0x9258, _unused8, work + 0x858)` (`0x795650`, 9 ABI arg slots; `[rsp+0x38]` `_unused8` skipped). Zero `work[0x18..0x2d8]`.
     - Loop while `idx < out_len`: peek 8 bits (refilling from `H29`) and walk the signed `i16` table (`bit 15` = subtable link, low 4 bits = consume bits, `val >> 4` = code):
       - `0..=27`: literal length `code`; track `last_nonzero`, `min_len`, `max_len`.
       - `28`: emit zeros up to next 16-symbol boundary (capped at `out_len`).
       - `29`: read 2-bit base `v`; set `n = v + 5`. If `v == 3`, repeatedly read 3-bit extension `e` and add `e` to `n` while `e == 7`. Reject if `idx + n > out_len`; zero-fill `n` bytes via `memset`.
       - `30`: repeat `last_nonzero`.
       - `31`: copy `work[0x18 + idx - 16]` (require `idx >= 16` and non-zero).
       - `32`: copy `work[0x18 + idx - 16] + 1` (require `idx >= 16` and result in `1..=27`); update `last_nonzero`, `min_len`, `max_len`.
  5. Order final symbols via `H30` (`0x798cf4`), build final table via `sub_140795650(lengths, _unused2, sorted_syms, num_syms, 12, 6, work + 0x9258, _unused8, out_buf)` (`0x795650`, returns `*mut u16`), store into `*out_tbl`, and return `0`.

### `NT-BATCH86-0002` — `0x790b3c` (`sub_140790b3c`, `PAGE`, 1536 B `.pdata`, `argc = 8` **`GT4`**)
- **Purpose:** Converts an IDN (ACE/Punycode) UTF-16LE domain name string to Unicode label by label per RFC 3492, validating label lengths, ASCII character rules, and hyphen placement.
- **Signature:** `fn(src: *const u16, src_len: i32, dst: *mut u16, dst_len: *mut i32, strict_mode: u8, check_hyphens: u8, out_all_unicode: *mut u8, out_last_dot: *mut *mut u16) -> NTSTATUS`
- **Behavior:**
  1. Read `cap = *dst_len`; zero `*dst_len = 0`; set `*out_all_unicode = 1`. Reject `src_len <= 0` with `0xC0000716`.
  2. Set `*out_last_dot = dst - 1` (u16 pointer). Iterate labels split by `H13` (`0x5eb574`, `'.'` forward or `'@'` backward when `strict_mode != 0`).
  3. When `strict_mode == 0`: if `check_hyphens != 0`, reject labels starting or ending with `'-'` (`0x2D`). Reject label length `> 63` code units (`0x7E` bytes).
  4. If label length `>= 4` and `_wcsnicmp(label, prefix, 4) == 0` where `prefix` is `L"xl--"` (`0x31538`, `strict_mode != 0`) or `L"xn--"` (`0x31548`, `strict_mode == 0`):
     - Set `*out_all_unicode = 0`. Advance past the 4-char prefix. Find last `'-'` within label; reject if `'-'` is the last char of the label.
     - Copy basic ASCII prefix chars before last `'-'` (validating via `H15` when `check_hyphens != 0 && strict_mode == 0`, rejecting control/DEL `< 0x20` or `== 0x7F` and `>= 0x80`, lowercasing `'A'..'Z'` when `strict_mode == 0`).
     - Decode remaining base-36 Punycode delta stream (`0..9 -> 26..35`, `a..z/A..Z -> 0..25`, `base=36, tmin=1, tmax=26, initial_bias=72, initial_n=0x80, max_int=0x07FFFFFF`), adapting bias via `H16` (`0x5ebc60`), rejecting surrogates (`0xD800..=0xDFFF`) and out-of-range code points (`< 0x80` or `> 0x10FFFF`), and inserting BMP or UTF-16 surrogate pairs via `H14` (`0x5eb5e4`).
  5. Otherwise copy ASCII label characters directly with the same character checks.
  6. Require non-empty output, verify total length `<= 255` (or `256` with trailing `'.'`), write `*dst_len = written_chars`, and return `0` (any error returns `0xC0000716`).

### `NT-BATCH86-0003` — `0x5fe91c` (`sub_1405fe91c`, `.text`, 1264 B `.pdata`, `argc = 2`)
- **Purpose:** Fast inner decode loop for DEFLATE/zlib bitstreams (`inflate_fast`), decoding literal/length and distance Huffman symbols directly from a 64-bit bit accumulator and copying matches from output history or sliding window.
- **Signature:** `fn(strm: *mut ZStream, start_avail_out: u32)`
- **Struct layouts:**
  - `ZStream` (`rcx`): `+0x00 next_in: *const u8`, `+0x08 avail_in: u32`, `+0x10 next_out: *mut u8`, `+0x18 avail_out: u32`, `+0x20 msg: *const u8`, `+0x28 state: *mut InflateState`.
  - `InflateState` (`strm.u64[+0x28]`): `+0x08 mode: u32` (`0x3F3F` EOB, `0x3F51` error), `+0x34 wsize: u32`, `+0x38 whave: u32`, `+0x3C wnext: u32` (local copy becomes `wsize` if `wnext == 0 && whave >= wsize`), `+0x40 window: *const u8`, `+0x48 hold: u32`, `+0x4C bits: u32`, `+0x60 lencode: *const Code4`, `+0x68 distcode: *const Code4`, `+0x70 lenbits: u32`, `+0x74 distbits: u32`, `+0x2360 sane: u32`.
  - `Code4` (`4` B): `+0x00 op: u8`, `+0x01 bits: u8`, `+0x02 val: u16`.
- **Behavior:** Reads `state`, `beg = next_out - (start_avail_out - avail_out)`, `last = next_in + (avail_in - 14)`, `end = next_out + (avail_out - 0x103)`, `lmask = (1 << lenbits) - 1`, and `dmask = (1 << distbits) - 1`. While `in_ptr < last` and `out_ptr < end`:
  - Refills `hold` from `next_in` (`u64 << bits`, `next_in += 7 - (bits >> 3)`, `bits |= 56`).
  - Inside each iteration, peels up to 2 direct literal fast-paths (`op == 0`) before entering the general decode dispatch.
  - For `lcode`: `op == 0` emits literal; `op & 0x10` starts length+distance match; `op & 0x40` yields EOB (`op & 0x20 -> state.u32[+0x08] = 0x3F3F`) or invalid literal/length (`0x6ca330 -> 0x3F51`); otherwise follows subtable link (`(op & 0x50) == 0`). For `dcode`: `op & 0x10` decodes distance; `op & 0x40` yields invalid distance (`0x6ca350 -> 0x3F51`); otherwise follows subtable link.
  - Rejects `dist > whave` (`0x6ca2b0 -> 0x3F51`) when `state.u32[+0x2360] != 0`.
  - Copies window wrap-around segments via `sub_1405f0bac` (`0x5f0bac`) or inline power-of-2 copies, and overlapping back-references via `H19` (`0x5fe75c`) / `H21` (`0x5fe8dc`).
  - On exit, adjusts `next_in -= bits >> 3`, `bits &= 7`, `hold &= (1 << bits) - 1`, and writes updated `next_in`, `avail_in`, `next_out`, `avail_out`, `hold`, and `bits` back to `strm` and `state`.

### `NT-BATCH86-0004` — `0x9241f0` (`sub_1409241f0`, `PAGE`, 928 B `.pdata`, `argc = 2`)
- **Purpose:** Validates a version-`0x0D` binary policy/image descriptor buffer, verifying header bounds, section alignments, UTF-16LE NUL-terminated names (`H36`), and page-aligned descriptor arrays (`H37`), returning a distinct diagnostic code per check failure.
- **Signature:** `fn(buf: *const u8, len: u32) -> u32`
- **Validation sequence (returns `0` on success):**
  1. `len < 0x80` -> `0x03E8`; `hdr.u32[0] != 0x0D` -> `0x05DC`; `len != hdr.u32[4]` -> `0x07D0`; `buf + len < buf` -> `0x09C4`.
  2. `hdr.u16[0x1C] >= 8` -> `0x0BB8`; `hdr.u16[0x1E] >= 8` -> `0x0C80`; `(hdr.u8[0x50] & 0xC0) != 0` -> `0x0D48`; `hdr.u8[0x51] >= 6` -> `0x0E10`.
  3. Call `sub_140924624(buf, len, &mut bounds)` (`0x924624`, 3 args; `bounds` is `Bounds60` = `0x3C` B zeroed up to `+0x38`; non-zero return propagates verbatim).
  4. Validate primary table at `hdr.u32[0x20]` (`count = hdr.u32[0x08]`, `stride = 40`, 8-byte aligned end) inside `bounds[0x00..0x04]` (`0x30D4`).
  5. For each of `count` entries: validate name length `1..=0x7FFE` (`0x2710`/`0x2904`), non-zero offset (`0x29FE`), bounds inside `bounds[0x30..0x34]` (`0x2AF8`), NUL terminator (`0x2EE0`); validate child count `= u32[+0x0C] >> 1` (`1..=bounds[0x14]`, `0x32C8`/`0x36B0`) and child array (`stride = 48`, 8-byte aligned) inside `bounds[0x0C..0x10]` (`0x3A98`); for each child validate optional string via `H36` (`0x924598`) and descriptor array via `H37` (`0x925964`, `align = (child.u32[0] & 1) ? 0x200 : 0x1000`).
  6. Validate trailing array at `hdr.u32[0x38]` (`count = hdr.u32[0x14]`, `stride = 40`, 8-byte aligned) inside `bounds[0x1C..0x20]` (`0x9C40`); validate each entry's descriptor via `H37` (`align = 0x1000`).

### `NT-BATCH86-0005` — `0x44b8b4` (`sub_14044b8b4`, `.text`, 915 B `.pdata`, `argc = 9` **`GT4`**)
- **Purpose:** Splits up to three typed metadata record streams (kinds `3`, `4`, `5`) into 4,096-byte page packets with 12-byte headers, populating an output page-pointer table.
- **Signature:** `fn(total_span: u32, base_words: u32, s3: *const StreamHdr, s4: *const StreamHdr, s5: *const StreamHdr, out_buf: *mut u8, out_buf_len: u32, out_ptrs: *mut *mut u8, out_ptrs_len: u32) -> NTSTATUS`
- **Framing & header layouts:**
  - **Input `StreamHdr`** (`12` B header, may be `NULL`): `+0x00..+0x07` unused, `+0x08 payload_size: u32`, `+0x0C` inline chunk sequence (ends at `hdr + 0x0C + payload_size`).
  - **Per-page chunk header** (`8` B): `+0x00 page_off: u32`, `+0x04 chunk_total_size: u32` (includes 8-byte header; payload starts at `chunk + 8`, length `chunk_total_size - 8`).
  - **Output page packet header** (`12` B): `+0x00 len3: u16`, `+0x02 len4: u16`, `+0x04 len5: u16`, `+0x06 overflow_kind: u16`, `+0x08 overflow_entry: [u8; H05(overflow_kind)]` (`4` B for kind `3`, `2` B for kinds `4`/`5` — copied from the offending entry when `overflow_kind != 0`, NOT `u32 reserved`), `+0x0C` packed records `[kind3: len3 B][kind4: len4 B][kind5: len5 B]`.
- **Behavior:** Let `pages = total_span >> 12`. Require `out_buf_len >= (pages * 3 + base_words) * 4` and `out_ptrs_len >= pages * 8`, else return `STATUS_BUFFER_TOO_SMALL (0xC0000023)`. Zero both output buffers via `memset`. For each page offset `off = 0, 0x1000, ...` `< total_span`: pull matching-offset chunk headers from `s3`, `s4`, `s5`; copy their payloads into the current page via `H04` (`0x44b7e4`) / `H05` (`0x44bc50`); skip the page (leaving `out_ptrs[off >> 12] = NULL` and not advancing `out_buf`) if `carried_overflow == 0 && len3 == 0 && len4 == 0 && len5 == 0`. Validate entry bounds: kind `3` `(u32[p] & 0xFFF) + 0x0C > 0x1000`, kind `4` `H06(p) + (u16[p] & 0xFFF) > 0x1000`, kind `5` `(u16[p] & 0xFFF) + 0x06 > 0x1000`. Store page pointer into `out_ptrs[off >> 12]`. **Carried-overflow quirk:** when an entry overflows `0x1000`, `(overflow_kind, bad_entry_ptr)` is latched *after* recording the current page's pointer and written into the **next** page packet header (`+0x06`/`+0x08`); if the last page overflows, the latched overflow is dropped on loop exit. Returns `0`.

### `NT-BATCH86-0006` — `0x3a0610` (`sub_1403a0610`, `.text`, 887 B `.pdata`, `argc = 2`)
- **Purpose:** Initializes a `0x5C8`-byte security-access evaluation snapshot from token/subject state, building bitmaps for privileges (`2..=36`) and 16-bucket SID-hash tables (low/high nibbles of last sub-authority byte) for up to 64 entries across three SID lists.
- **Signature:** `fn(src: *const AccessSrc, out: *mut AccessSnapshot)`
- **Behavior:** Zero `out` (`0x5C8` B) via `memset`. Copy `u64[+0x18]`, `u32[+0x20]` (`-> out+0xC0`, and if `== 2`, copy `u32[+0x24] -> out+0xC4`). Scan privilege array at `src.u64[+0x10]` (`count = u32[0]`, `stride = 12`): for each LUID `2 <= id <= 36`, set bit `id` in `out.u64[+0x40]` (present), `out.u64[+0x48]` (attr bit `0x02`), and `out.u64[+0x50]` (attr bit `0x01`). For each of the three `SID_AND_ATTRIBUTES` arrays (`src+0x00 -> out+0xE8`, `src+0x08 -> out+0x1F8`, `src+0x40 -> out+0x328`), zero `0x110` B, record count and pointer, and for the first `min(count, 64)` SIDs extract `last_byte = sid[4 * sub_cnt + 4]` and OR `1u64 << i` into `buckets_lo[last_byte & 0xF]` (`+0x10`) and `buckets_hi[last_byte >> 4]` (`+0x90`). Copy optional pointers `src+0x38 -> out+0x310`, `src+0x48 -> out+0x450`, `src+0x50 -> out+0x308`, `src.u32[+0x2C] -> out+0xC8`, `src.u32[+0x28] -> out+0xD4`, and record the first index in list 0 having `attr & 0x40 != 0` at `out.i32[+0xD0]` (default `-1`).

### `NT-BATCH86-0007` — `0x5f39c0` (`sub_1405f39c0`, `.text`, 866 B `.pdata`, `argc = 1`, `preserve_rax = 2`)
- **Purpose:** Refills the DEFLATE sliding window (`fill_window`), sliding old history down and re-basing hash chains (`H18`) when near the window end, reading fresh input (`H17`), inserting pending bytes into the rolling or CRC32 hash table (`0xe67b08 != 0`), and zero-padding up to `0x102` lookahead guard bytes.
- **Signature:** `fn(s: *mut DeflateState)`
- **Behavior:** Loop while `lookahead < 0x106 && strm.avail_in != 0`: if `strstart >= 2 * w_size - 0x106`, move `w_size - more` bytes down via `memmove`, decrement `match_start`/`block_start`/`strstart` by `w_size`, clamp `insert`, rebase hash/head tables with saturating unsigned subtraction via `H18` (`0x5f40b0`), and add `w_size` to `more`. Pull up to `more` bytes via `H17` (`0x5f402c`). Insert `insert` pending positions into `head`/`prev` (using hardware `crc32` when `g_e67b08 != 0`, else rolling shift-xor hash). Finally, if `high_water < win_size`, zero-fill up to `0x102` guard bytes past `strstart + lookahead` via `memset` and advance `high_water`.

### `NT-BATCH86-0008` — `0x2832e0` (`sub_1402832e0`, `.text`, 801 B `.pdata`, `argc = 5` **`GT4`**)
- **Purpose:** Encodes an Xpress/LZ77 token stream into a Huffman-compressed output block with MSB-first 16-bit bit packing, copying the 256-byte bit-length table (`ctx + 0x7A20`) to `dst[0..0x100]` and emitting an optional end-of-block symbol.
- **Signature:** `fn(ctx: *const XpressCtx, tokens: *const u8, tokens_end: *const u8, dst: *mut u8, emit_eob: u32) -> *mut u8`
- **Behavior:** Copy 256 bytes from `ctx + 0x7A20` to `dst[0..256]`. Maintain a 16-bit word queue (`slot0 = dst+0x100`, `slot1 = dst+0x102`, `write = dst+0x104`, `rem_bits = 16`, `bit_acc = 0`). Read 32-bit flag words (shifted left each token; sentinel bit marks 32-token reload). For flag `0` (literal): emit `(len, code)` from `ctx.u16[4*sym]` / `ctx.u16[4*sym+2]`. For flag `1` (match): read token byte `b`, emit `(len, code)` from `ctx+0x400+4*b`; if `(b & 0x0F) == 0x0F`, copy 1-byte extra length (if `0xFF`, copy 2-byte length; if `0`, copy 4-byte length); then emit `b >> 4` low bits of the following `u16` distance word. At `tokens_end`, if `emit_eob != 0`, emit symbol `ctx+0x400`; flush remaining bits with left-shift padding, write trailing zero `u16`, and return updated `write`.

### `NT-BATCH86-0009` — `0x6638a4` (`sub_1406638a4`, `.text`, 769 B `.pdata`, `argc = 5` **`GT4`**)
- **Purpose:** Inserts a new key/value entry into a hash-sorted descriptor pool bucket, checking for duplicate keys (`0xC00000BD`), shifting bucket entries via `memmove`, verifying monotonic hash ordering (`0xC00000E5`), and zero-initializing the new record slot.
- **Signature:** `fn(pool: *const PoolHdr, bucket: *const BucketHdr, expected_count: u16, key_ctx: *const KeyCtx, key2_flags: u8) -> NTSTATUS`
- **Behavior:** Reject `expected_count != bucket.u16[+0x04]` with `0xC00000E5`. Compute `h1` and `h2` via `H25` (`0x6625b8`, masked to `u8` when `bucket.u8[+0x09] & 4 != 0`). Query insertion range via `sub_140663710(pool, bucket, h1, &mut insert_pos, &mut start, &mut run_len)` (`0x663710`, 6 args); propagate `< 0`. Scan `run_len` entries at `start` for hash collision `entry.u32[0] == h2`; if found return `STATUS_DUPLICATE_NAME (0xC00000BD)`. Shift tail entries up by 8 bytes, write `{h1, new_idx}` at `insert_pos`, shift leading entries down by 8 bytes if needed, verify ascending `h1` order across all `expected_count + 1` entries (`0xC00000E5` on violation), zero the new record of size `bucket.u8[+0x08]` via `memset`, write `h2` into its first `u32`, and return `0`.

### `NT-BATCH86-0010` — `0x382b6c` (`sub_140382b6c`, `.text`, 714 B `.pdata`, `argc = 6` **`GT4`**)
- **Purpose:** Computes the maximum physically contiguous byte span available for a DMA transfer starting at virtual address `va` within an `MDL`, respecting physical-address ceiling (`adapter.u64[+0x90]`), 1 MB boundary crossing, scatter-gather alignment (`H02`), and 64 KB/16-page span limits.
- **Signature:** `fn(adapter: *const DmaAdapter, mdl: *const Mdl, sg_ctx: *const SgCtx, va: u64, strict_align: u8, max_len: u32) -> u32`
- **Behavior:** Determine `max_pfn = adapter.u64[+0x90] >> 12`, `pfn_idx = (va - mdl.u64[+0x20]) >> 12`, `page_off = va & 0xFFF`, `span = 0x1000 - page_off`. Check alignment via `H02` (`0x37fd60`) when `strict_align == 0 && adapter.u8[+0x1BD] == 0`. Advance across consecutive PFNs (`next_pfn == prev_pfn + 1`) while within `max_len`, below `max_pfn` (unless `g_fc0ee0 == 0` and `adapter.u32[+0x208] == 3`), within the same 1 MB window (`(a ^ b) & ~0xFFFFF == 0`), and when `adapter.u8[+0x99] != 1`, within the same 16-PFN window (`(a ^ b) & ~0xF == 0`). If `span == 0` and `adapter.u8[+0x1BA] != 0`, fall back to scanning `sg_ctx.u64[+0x38]` linked list with the same contiguity rules. Clamp result to `max_len` (page-aligned when required).

### `NT-BATCH86-0011` — `0x8f7368` (`sub_1408f7368`, `PAGE`, 671 B `.pdata`, `argc = 3`)
- **Purpose:** Validates a `DEVPROP_TYPE_*` property value buffer against its declared type, modifiers (`0x1000` = `ARRAY`, `0x2000` = `LIST`), fixed element size (`H07`), and structural constraints (strings, multi-sz, booleans, non-negative `u64`/`FILETIME`, and relative security descriptors).
- **Signature:** `fn(buf: *const u8, len: u32, prop_type: u32) -> NTSTATUS`
- **Behavior:** Reject `(prop_type & 0xFFFF0000) != 0` or `base = (prop_type & 0xFFF) > 0x19` with `0xC000000D`. Query `elem_sz = H07(base)` (`0x46774c`).
  - If `elem_sz != 0`:
    - `mod == 0x1000` (array): reject `base in {0, 1}` or `!H09(prop_type)`; require `len >= elem_sz && len % elem_sz == 0`.
    - `mod == 0x2000` (list): require `base in {0x12, 0x14}`.
    - `mod == 0x0000`: if `H09(prop_type)`, require `len == elem_sz`.
    - Any other modifier -> `0xC000000D`.
  - Type-specific validation: `0, 1` require `len == 0`; `0x10` (`FILETIME`) requires non-null `buf` and all `len / 8` `i64` entries `>= 0`; `0x11` (`BOOLEAN`) requires non-null `buf` and every byte in `{0x00, 0xFF}`; `0x12, 0x14, 0x05` require non-null `buf`, `len >= 2`, NUL-terminated UTF-16LE string (`<= 0xFFFE` B per element) ending exactly at `len` (or double-NUL for `0x2000`); `0x13` (`SECURITY_DESCRIPTOR`) requires `RtlValidRelativeSecurityDescriptor(buf, len, 0) != 0` and `RtlLengthSecurityDescriptor(buf) == len`. Returns `0` or `0xC000000D`.

### `NT-BATCH86-0012` — `0x661584` (`sub_140661584`, `.text`, 615 B `.pdata`, `argc = 2`)
- **Purpose:** Accumulates pool entry counts and byte-size estimates by walking a source namespace descriptor's section table (`count = src.u16[+0x12]`), probing existing records via `H26` (`0x662834`), and marking newly encountered sub-entries.
- **Signature:** `fn(src: *const SrcTable, acc: *mut SizeAcc) -> NTSTATUS`
- **Shared pool / accumulator layouts (`0012` & `0021`):**
  - `PoolHdr` (`acc.u64[+0x08]`): `+0x12 base_bias: u16` (**subtracted** in record lookup: `rec = pool + table_off + idx * entry_stride - base_bias`), `+0x38` kind-2 `TableDesc` (`+0x38 off: u32, +0x3C cnt: u16, +0x40 stride: u8`; rec flag `u8[+0x06] & 1`), `+0x44` kind-3 `TableDesc` (`+0x44 off: u32, +0x48 cnt: u16, +0x4C stride: u8`; rec flag `u8[+0x0A] & 1`), `+0x5C` namespace `TableDesc` (`+0x5C off: u32, +0x60 cnt: u16, +0x64 stride: u8`), `+0x65 flags: u8` (`(flags >> 1) & 1` passed as `H26` `r9b` when probing `+0x5C`).
  - `SizeAcc`: `+0x08 pool: *const PoolHdr`, `+0xA4/+0xA8` (`u16/u32`, +1/+20 total new kind-2/3), `+0xB0/+0xB4` (k2, +1/+20), `+0xBC/+0xC0` (k3, +1/+20), `+0xC8/+0xCC` (ns, +1/+20), `+0xD4/+0xD8` (aux/flag-4, +1/+12), `+0xE0/+0xE4` (sub/value, +1/+16), `+0xE8` (`u32`, +2×`cch` ns UTF-16LE bytes).
- **`SrcTable` layout:** hdr `{+0x0C entries_off: u32, +0x10 opt_len: u16, +0x12 entry_count: u16}`; entry (`20` B): `{+0x00 name_off: u32, +0x04 children_off: u32, +0x08 name_cch: u16, +0x0A child_count: u16}`; child (`16` B): `{+0x00 ns_name_off: u32, +0x08 ns_name_cch: u16, +0x0A has_val: u16, +0x0C flags: u16}`.
- **Behavior:** If `src.u16[+0x10] > 0`, add `1` to `acc.u16[+0xD4]` and `12` to `acc.u32[+0xD8]`. For each entry `i` in `0..src.u16[+0x12]` (`stride = 20`): parse via `sub_140662160(src + name_off, name_cch, r8b = 0, &mut key)` (`0x662160`; failure returns `0xC0000033`). Require `key.u32[+0x0C]` in `{2, 3}` (else `0xC0000033`). Probe `pool` via `H26` at `+0x38` (kind `2`, rec flag `u8[+0x06] & 1`, accounting `+0xB0/+0xB4/+0xA4/+0xA8` with `+20` B) or `+0x44` (kind `3`, rec flag `u8[+0x0A] & 1`, accounting `+0xBC/+0xC0/+0xA4/+0xA8`). If absent or flag clear, iterate child descriptors (`u16[+0x0A]`, `stride = 16`), build `KeyStruct` (`+0x00 = src + ns_name_off`, `+0x08 = +0x12 = ns_name_cch`, `+0x0A = 1`), probe `+0x5C` via `H26`, accumulate `+0xC8/+0xCC/+0xE8` (setting `child.u16[+0x0C] |= 1`) and `+0xE0/+0xE4` (`+16` B) when `child.u16[+0x0A] != 0`. Returns `0`.

### `NT-BATCH86-0013` — `0x41e898` (`sub_14041e898`, `.text`, 587 B `.pdata`, `argc = 2`)
- **Purpose:** Merges a `0x1B8`-byte telemetry/statistics accumulator `src` into `dst` using plain `u64` adds, bit-31-preserving `u32` adds, unsigned `max`, saturating `u32` adds, and 14 sliding-window bitmask merges (`H03`).
- **Signature:** `fn(dst: *mut StatsBlock, src: *const StatsBlock)`
- **Behavior:**
  - `u64` adds at offsets `0x40, 0x48, 0x50, 0x58, 0x60, 0x1B0`.
  - 3 pairs starting at `0x6C` (`stride = 8`) and 5 pairs starting at `0x184` (`stride = 8`): add `src` to `dst` while preserving bit 31 of `dst`, and set `dst[off-4] = max(dst[off-4], src[off-4])`.
  - Saturating `u32` adds (`min(dst + src, 0xFFFFFFFF)`) at offsets `0x80, 0x84, 0x88, 0x1A8, 0x1AC`.
  - 14 sliding-window `{u32 pos, u32 mask}` merges at `0x110..0x180` via `H03` (`0x41ec20`).
  - 4 outer × 2 inner `u64` adds across parallel arrays at offsets `0x00, 0x90, 0xD0` (`stride = 8`).

### `NT-BATCH86-0014` — `0x83e1f4` (`sub_14083e1f4`, `PAGE`, 573 B `.pdata`, `argc = 2`)
- **Purpose:** Validates and returns the PE `DynamicValueRelocationTable` (`DVRT`) header from a mapped image's `IMAGE_LOAD_CONFIG_DIRECTORY` (`x86`, `x64`, or `ARM64`), checking table version, sizes, non-null guard flags, and architecture compatibility (`H34`, `H35`).
- **Signature:** `fn(image_base: *const u8, out_arch_tag: *mut u32) -> *const DvrtHeader`
- **Behavior:** Fetch NT header via `RtlImageNtHeaderEx(1, image_base, 0, &nt)` and directory entry `10` (`LOAD_CONFIG`) via `RtlImageDirectoryEntryToData(image_base, 1, 10, &lc_sz)`. For `Machine = 0x14C`, require `lc_sz >= 0x98` and read `dvrt_rva = lc.u32[+0x94]`; for `0x8664`/`0xAA64`, require `lc_sz >= 0xF4`, read `dvrt_rva = lc.u32[+0xF0]`, and require `lc.u64[+0xC8] == 0`. Validate `dvrt_rva` inside `SizeOfImage`, `version in 1..=4` (minimum header sizes `0x14, 0x18, 0x1C, 0x24`), `size >= min_hdr`, `count != 0`, `table_off + count * 4 <= size`, and `count == 1`. Extract entry `0` via `H34` (`0x83e154`), validate its machine mask via `H35` (`0x83e438`, matching `0` or `Machine`). Optionally write `*out_arch_tag` (`1` = x86, `2` = x64, `4` = ARM64) and return `dvrt_ptr` (else `NULL`).

### `NT-BATCH86-0015` — `0xa26790` (`sub_140a26790`, `PAGE`, 553 B `.pdata`, `argc = 5` **`GT4`**)
- **Purpose:** Marshals a linked list attached to `list_hdr + 0x48` into an 8-byte-aligned flat caller buffer according to `list_hdr.u16[+0x30]`, returning total bytes written.
- **Signature:** `fn(list_hdr: *const ListHeader, out_desc: *mut OutDesc, out_buf: *mut u8, out_len: usize, out_written: *mut usize) -> NTSTATUS`
- **Behavior:** Check `out_buf + out_len >= out_buf` (else `0x80000005`). Zero `*out_written = 0`. Align `base = (out_buf + 7) & !7`, set `out_desc.u64[+0x18] = base`, `count = list_hdr.u32[+0x3C]`:
  - `1, 2, 6`: flat array of `u64` values (`node.u64[+0x28]`).
  - `3`: array of `count` string pointers followed by NUL-terminated UTF-16LE strings copied via `H01` (`0x284db4`).
  - `4`: array of `count` `{u64 key, *const u16 val}` pairs (`node+0x28`, `node+0x38`, byte len `node.u16[+0x30]`) copied via `H01`.
  - `5, 16`: array of `count` `{*const u8 ptr, u32 len}` 16-byte descriptors (`node+0x28`, `node.u32[+0x30]`) copied via `memmove`.
  - Any other kind returns `0xC000000D`. Buffer overflow returns `0x80000005`. On success writes `*out_written = end - out_buf` and returns `0`.

### `NT-BATCH86-0016` — `0x65f92c` (`sub_14065f92c`, `.text`, 532 B `.pdata`, `argc = 2`)
- **Purpose:** Validates an ApiSet schema map buffer (supporting versions `6` and `7`, rejecting `<= 4` with `0xC00000BB`), checking namespace offsets, host-array bounds, binary-search lookups (`H11`), and integer-overflow invariants.
- **Signature:** `fn(map: *const ApiSetHeader, buf_len: u32) -> NTSTATUS`
- **Behavior:** Dispatch version `7` (or `6` with `u32[+0x10] > 8 && u8[+0x1C] == 7`): if `u8[+0x02] & 2 != 0` call `sub_140660c28(map, buf_len)` (`0x660c28`, 2 args), else call `H24(map, buf_len)` (`0x660d88`, 2 args). Reject versions `<= 4` with `0xC00000BB`. Otherwise require `buf_len >= 0x1C`, `hdr.u32[+0x04] <= buf_len`, `hdr_end = 0x1C + count * 24 <= hdr.size` (no `u32` overflow -> `0xC0000095`). For each namespace entry (`stride = 24`): verify name/hash lengths `<= 0xFFFF`, offsets `== 0` or `>= hdr_end`, ends `<= hdr.size`; verify `H11(map, map + name_off, name_len >> 1) == entry` (`0xC00000E4` on mismatch); verify each host entry (`stride = 20`) name and value offset/length bounds. Finally verify hash table at `hdr.u32[+0x14]` (`count * 8` B) fits within `hdr.size`. Returns `0`, `0xC0000095`, or `0xC00000E4`.

### `NT-BATCH86-0017` — `0xc7f1fc` (`sub_140c7f1fc`, `INIT`, 527 B `.pdata`, `argc = 1`)
- **Purpose:** Parses big-endian OpenType/TrueType SFNT font tables (`'head'`, `'glyf'`, `'loca'`, `'hmtx'`, `'hhea'`) from a boot-font reader (`H39`, `H08`), populating byte-swapped metrics on `font_ctx` and performing one-time initialization of global list `0xef0240`.
- **Signature:** `fn(font_ctx: *mut FontCtx) -> NTSTATUS`
- **Behavior:** Read `base_off = font_ctx.u32[+0x2C]` and `reader = font_ctx.u64[+0x10].u64[+0x10]`. Locate `'head'` (`0x68656164` -> `+0x40`), `'glyf'` (`0x676c7966` -> `+0x3C`), `'loca'` (`0x6c6f6361` -> `+0x48`), and `'hmtx'` (`0x686d7478` -> `+0x44`) via `H39` (`0xc7dfc8`). Read 54 bytes of `'head'` via `H08` (`0x470b8c`), big-endian swap `u16[+0x32]` (`-> +0x4C`) and `u16[+0x12]` (`-> +0x78`). Locate `'hhea'` (`0x68686561`), read 36 bytes via `H08`, store byte-swapped metrics (`+0x4E`, `+0x50`, `+0x52`, `+0x54`, `+0x56`, `+0x58`), set `font_ctx.u32[+0x60] = 0x60`. If `g_ef0278 == 0`, initialize self-linked `LIST_ENTRY` at `0xef0240`, set `0xef0274 = 0`, `0xef0270 = 100`, `0xef0278 = 1`. Propagates any negative `NTSTATUS`.

### `NT-BATCH86-0018` — `0x7989b8` (`sub_1407989b8`, `PAGE`, 517 B `.pdata`, `argc = 3`)
- **Purpose:** Copies up to `max_bits` bits from a buffered bit-reader (draining its 64-bit accumulator first, then streaming directly across input chunk boundaries via `H28`) into a chunked output bit-stream using `sub_140794688` (`0x794688`), returning total bits transferred.
- **Signature:** `fn(dst: *mut ChunkWriter, src: *mut BitReader, max_bits: u32) -> u32`
- **Behavior:** Clamp `target = min(max_bits, src.u64[+0x00])`. Phase 1 drains `src.u32[+0x10]` accumulator bits into `dst` across output chunks (`H28` `0x798c1c`), shifting `src.u64[+0x08]`. Phase 2 streams raw bytes directly from `src.ChunkReader` (`+0x18`) into `dst`, refilling both via `H28`. If ending mid-byte (`out_bit & 7 != 0`), reloads the partial trailing byte back into `src.u64[+0x08]`/`src.u32[+0x10]`. Decrements `src.u64[+0x00]` by `copied` and returns `copied`.

### `NT-BATCH86-0019` — `0x593be4` (`sub_140593be4`, `.text`, 498 B `.pdata`, `argc = 3`)
- **Purpose:** Extracts a small non-discardable machine-code window centered around `ctx.u64[+0xF8]` (`Rip`) from the loaded module list (`PsLoadedModuleList` `0xef5410`) into a crash/telemetry capture buffer.
- **Signature:** `fn(ctx: *const CONTEXT, base_off: u32, out: *mut CaptureBuf) -> u32`
- **Behavior:** Align `aligned = (base_off + 7) & !7`. Reserve header space via `H12` (`0x4e7214`, cap `0x3FFFC`, initial size `0x1010`); require `> 0x10` remaining. Walk `PsLoadedModuleList` to find module containing `Rip`, parse NT header via `RtlImageNtHeaderEx(1, base, 0, &nt)`, find containing PE section, and reject if `Characteristics & IMAGE_SCN_MEM_DISCARDABLE (0x02000000)`. Center window `[start, start + len]` around `Rip`, clamp end to section limit via `H10` (`0x48335c`). Set bit 11 in `out.u32[+0x1038]`, write `{start, data_off, len}` at `out + aligned`, copy code bytes via `memmove`, and return new end offset.

### `NT-BATCH86-0020` — `0xa16b00` (`sub_140a16b00`, `PAGE`, 491 B `.pdata`, `argc = 3`)
- **Purpose:** Decodes a UTF-16LE string containing `%XXXX` 4-hex-digit escape sequences into a newly allocated buffer (`sub_140962c18`), validating each decoded code unit against `H32` (`0x7a3d74`).
- **Signature:** `fn(src: *const u16, byte_len: u32, out_ptr: *mut *mut u16) -> u32`
- **Behavior:** Reject null pointers or `byte_len == 0` with `0x57` (`ERROR_INVALID_PARAMETER`). Reject odd `byte_len` with `0x538`. Allocate `byte_len + 2` bytes via `sub_140962c18` (NULL -> `0x08`). Walk `src[0..byte_len/2]`: on `'%'` (`0x25`), require 4 remaining units, parse 4 hex nibbles via `H31` (`0x7a3acc`), combine `(n0<<12)|(n1<<8)|(n2<<4)|n3`, and validate via `H32` (`0x7a3d74`). On failure free via `sub_14090d6d4` and return `0x538`. On success store `*out_ptr = dst` and return `0`.

### `NT-BATCH86-0021` — `0x663040` (`sub_140663040`, `.text`, 486 B `.pdata`, `argc = 2`)
- **Purpose:** Companion size-accounting walker to `NT-BATCH86-0012` (`0x661584`): iterates all namespace records (`src.u32[+0x0C]`, `stride = 24`) and their children (`stride = 20`), probing `acc.u64[+0x08]` via `H26` (`0x662834`) to tally new entries and string-byte overhead.
- **Signature:** `fn(src: *const NamespaceMap, acc: *mut SizeAcc) -> NTSTATUS`
- **`NamespaceMap` layout (uses shared `PoolHdr`/`SizeAcc` from `0012`):** hdr `{+0x0C ns_count: u32, +0x10 ns_off: u32}`; ns entry (`24` B): `{+0x00 flags: u32, +0x04 name_off: u32, +0x08 name_len_bytes: u32, +0x10 values_off: u32, +0x14 value_count: u32}`; value entry (`20` B): `{+0x04 alias_len: u32, +0x0C target_off: u32, +0x10 target_len_bytes: u32}`.
- **Behavior:** For each namespace `i` in `0..src.u32[+0x0C]`: if `flags & 4 != 0`, add `(1, 12)` to `acc+0xD4/+0xD8` and continue; else build `KeyStruct` (`+0x00 = src + name_off`, `+0x08 = +0x12 = name_len_bytes >> 1`, `+0x0A = 1`), probe `+0x5C` via `H26` (if absent, add `(1, 20, 2 * cch)` to `acc+0xC8/+0xCC/+0xE8`). Then iterate value entries (`u32[+0x14]`), parse via `sub_140662160(src + target_off, target_len_bytes >> 1, r8b = 1, &mut key)` (`0x662160`; failure returns `0xC0000033`), probe `+0x44` via `H26` (using `- pool.u16[+0x12]` bias). If absent (`0xFFFF`), tally `+0xBC/+0xC0/+0xA4/+0xA8` (`+20` B); if absent **or** `rec.u8[+0x0A] & 1 == 0`, add `(1, 16)` to `acc+0xE0/+0xE4` when `child.u32[+0x04] != 0`. Returns `0`.

### `NT-BATCH86-0022` — `0x44b61c` (`sub_14044b61c`, `.text`, 450 B `.pdata`, `argc = 6` **`GT4`**)
- **Purpose:** Encodes an x86-64 branch/call/NOP patch sequence and overwrite bitmask (`(1 << len) - 1` using `H06`) for a `DVRT`/import-optimization relocation record (`{u16 flags}`).
- **Signature:** `fn(site_rva: u32, target: *const TargetDesc, ctx: *const PatchCtx, rec: *const u16, is_branch: u32, out_slot: *mut PatchSlot)`
- **Behavior:** Zero `out_slot[0..14]`. Fill payload bytes `[+0x02..+0x0E]` with `0x90` (if `rec & 0x1000 != 0`) or `0xCC`. If `is_branch != 0`: when `rec & 0x4000 != 0`, compute `disp = (target.i32[+0x30] + ctx.u32[+0x40/+0x44]) - (site_rva + 5)` and emit `0xE8 | (~(rec >> 12) & 1)` (`call`/`jmp rel32`). If `is_branch == 0`: optionally emit `0x48` REX.W prefix (`rec & 0x2000`), `0xFF`, then either `0x25`/`0x15 + disp32` (`rec & 0x4000`, RIP-relative `jmp`/`call [rip+disp]`) or `0xE0`/`0xD0` (`jmp`/`call rax`, plus `0F 1F 00` NOP when `rec & 0x1000`). Compute patch length via `H06` (`0x44bc84`) and store mask `(1u16 << len) - 1` at `out_slot.u16[0]`.

### `NT-BATCH86-0023` — `0x83e4a0` (`sub_14083e4a0`, `PAGE`, 433 B `.pdata`, `argc = 6` **`GT4`**)
- **Purpose:** Validates all records within a single PE `DVRT` dynamic-relocation block for `x86` (`0x14C`, `ptr_sz = 4`), `x64` (`0x8664`, `ptr_sz = 8`), or `ARM64` (`0xAA64`, `ptr_sz = 8`), returning `1` if valid or `0` on any malformed entry.
- **Signature:** `fn(dir: *const DvrtHeader, block: *const DvrtBlock, limit_a: u32, limit_b: u32, scratch: *mut u32, machine: u16) -> bool`
- **Behavior:** Determine `ptr_sz` (`4` or `8`; reject unknown machine). Zero `*scratch = 0`. Start at `dir + block.u32[+0x18]`, end at `dir + dir.u32[+0x04]`, compute record stride `H27(dir)` (`0x6a6f0c`). Walk null-terminated fixup sub-blocks (`hdr = u32[p]`): reject reserved bits `hdr & 0x3FF03000 != 0` or bit `30`; enforce `(hdr & 0xFC000) == 0x1C000` when bit `31 == 0`; iterate `count = hdr & 0xFFF` entries verifying `disp + ptr_sz <= limit` (bit `14`), no `0x5C000` without bit `31`, page-span validity via `H33` (`0x83dff4`, bit `15`), and `u32[+4] != 0xFFFFFFFF` for `0x78000`. Returns `true` upon reading `hdr == 0`.

### `NT-BATCH86-0024` — `0x60cdd0` (`sub_14060cdd0`, `.text`, 392 B `.pdata`, `argc = 3`)
- **Purpose:** Extracts the `&Ven_<vendor>&` and `&Prod_<product>&` fields from a UTF-16LE SCSI/StorPort hardware identifier string into `out`, separating them with a space (`0x6c83e0`) and converting underscores (`'_'`) to spaces (`' '`).
- **Signature:** `fn(hw_id: *const u16, out: *mut u16, out_bytes: u32) -> NTSTATUS`
- **Behavior:** Search `L"&Ven_"` (`0x6ca720`) via `wcsstr` (missing -> `0xC000A000`); find closing `'&'` via `wcschr`. Copy vendor substring via `H22` (`0x60d2b4`), append `L" "` (`0x6c83e0`) via `H23` (`0x60d300`). Search `L"&Prod_"` (`0x6ca710`) via `wcsstr` (missing -> `0xC000A000`); find closing `'&'` via `wcschr`; copy product substring via `H22`. Replace every `'_'` (`0x5F`) in `out` with `' '` (`0x20`). String-safe failures map to `STATUS_BUFFER_TOO_SMALL (0xC0000023)`. Returns `0`.

### `NT-BATCH86-0025` — `0x79f0c4` (`sub_14079f0c4`, `PAGE`, 353 B `.pdata`, `argc = 6` **`GT4`**)
- **Purpose:** Allocates and packs a contiguous paged-pool SID-array blob (`tag = 'SeSv'`, header `{u32 total_size, u32 pad, u64 version=1, u32 count}`) containing a primary SID followed by `extra_count` SIDs (optionally omitting index `skip_idx`).
- **Signature:** `fn(out: *mut *mut SidArrayBlob, primary: *const *const SID, extra_count: u32, extra_sids: *const SidAndAttr, extra_bytes: u32, skip_idx: u32) -> NTSTATUS`
- **Behavior:** Reject `out == NULL` with `0xC000000D`. Set `*out = NULL`. If `skip_idx < extra_count`, subtract `8 + 4 * extra_sids[skip_idx].Sid.SubAuthorityCount` from `extra_bytes` and decrement count. Compute `total = (align8(extra_bytes) + align4(8 + 4 * primary.SubAuthorityCount) + 0x18 + 3) & !3`. Allocate via `ExAllocatePool2(0x100, total, 'SeSv')` (NULL -> `0xC000009A`). Zero via `memset`, write header (`total`, `1`, `count`), copy primary and non-skipped extra SIDs via `RtlCopySid` aligned to 4 bytes, write `*out`, and return `0`.

---

## 4. Co-Specced Helpers (`NT-BATCH86-H01`..`NT-BATCH86-H39`)

| ID / RVA | `.pdata` | `argc` | Contract |
|---|---:|---:|---|
| `H01` `0x284db4` | 113 B | 4 | Bounded UTF-16LE copy `(dst, dst_bytes, src, max_bytes) -> NTSTATUS` (`0`, `0x80000005`, `0xC000000D`). |
| `H02` `0x37fd60` | 44 B | 1 | Returns DMA alignment granularity: `1` if `adapter.u32[+0x9C] == 2` or `adapter.u8[+0x1BD] != 0`, else `g_e0a778` (`1`). |
| `H03` `0x41ec20` | 70 B | 2 | Merges `{u32 pos, u32 mask}` sliding-window bitmask into `*dst` (`shift-or` if `\|Δpos\| < 32`). |
| `H04` `0x44b7e4` | 199 B | **5 (`GT4`)** | Copies typed stream entries (`kind 3,4,5`) using `H05` sizes; stops at zero-count terminator for kind `3`. |
| `H05` `0x44bc50` | 43 B | 1 | Returns entry byte size: `kind 3, 8 -> 4`; `4, 5 -> 2`; else `-1`. |
| `H06` `0x44bc84` | 27 B | 1 | Returns patch byte length for `rec = *u16`: if `rec & 0x4000 != 0` return `((rec \| 0xC000) & 0xFFFF) >> 13`, else `5`. |
| `H07` `0x46774c` | 192 B | 1 | Returns fixed byte size of `DEVPROP_TYPE_*` (`t & 0xFFF`): `0,1->0`; `2,3,17,19->1`; `4,5,18,20,25->2`; `6,7,10,22,23,24->4`; `8,9,11,14,15,16->8`; `12,13->16`; `21->20`; else `0`. |
| `H08` `0x470b8c` | 44 B | 4 | Bounds-checked buffer read `(reader, off: u32, len: u32, dst) -> NTSTATUS` (`0` or `0xC000000D`). `BufferReader` (>=12 B): `{+0x00 base: *const u8, +0x08 len: u32}`. **Wrap quirk:** check is 32-bit wrapping `off.wrapping_add(len) <= reader.len` with no overflow trap. |
| `H09` `0x47d73c` | 34 B | 1 | Returns `0` for variable-size `DEVPROP_TYPE_*` (`0x12, 0x13, 0x14, 0x19`), else `1`. |
| `H10` `0x48335c` | 32 B | 3 | Checked `u64` subtraction `(a, b, out) -> NTSTATUS` (`0` or `0xC0000095`, sets `*out = !0` on underflow). |
| `H11` `0x4ba9c8` | 252 B | 3 | ApiSet namespace binary search using ASCII-lowercased polynomial hash `h = h * map.u32[+0x18] + c` and `RtlCompareUnicodeStrings` (`0x95d240`). |
| `H12` `0x4e7214` | 43 B | 2 | Checks `cur + *size < 0x3FFFC`; on overflow clamps `*size = max(0x3FFFC - cur, 0)` and returns `0`. |
| `H13` `0x5eb574` | 53 B | 3 | Finds next `'.'` forward (or previous `'@'` backward when `strict != 0`) within UTF-16LE slice `[start, end)`. |
| `H14` `0x5eb5e4` | 32 B | 3 | Inserts a UTF-16 code unit `ch` at `pos`, shifting `[pos..*end]` right by 2 bytes and incrementing `*end`. |
| `H15` `0x5ebc24` | 54 B | 1 | Validates allowed ASCII label char using 46-bit mask `0x3FFFFFF01FFB` shifted from `0x2D` plus `'a'..'z'` and `> 0x7F`. |
| `H16` `0x5ebc60` | 115 B | 3 | RFC 3492 Punycode `adapt(delta, numpoints, firsttime) -> i32`. |
| `H17` `0x5f402c` | 124 B | 3 | Reads up to `max_bytes` from `ZStream` via `memmove` and updates checksum (`0x5fee14`) when `state.u32[+0x2C] == 1`. |
| `H18` `0x5f40b0` | 102 B | 1 | SSE2 `psubusw` saturating subtraction of `w_size` across DEFLATE `head` and `prev` `u16` tables. |
| `H19` `0x5fe75c` | 40 B | 3 | LZ77 match copy dispatcher: calls `H20` if `dist < len && dist < 16`, else `sub_1405f0bac`. |
| `H20` `0x5fe78c` | 329 B | 3 | SSE2 16-byte pattern-broadcast copy for short overlapping distances `1, 2, 4, 8`; else `H21` + `0x5f0bac`. |
| `H21` `0x5fe8dc` | 55 B | 3 | Doubles overlapping match distance via `movups`/`movdqu` until `dist >= rem || dist >= 16`. |
| `H22` `0x60d2b4` | 68 B | 4 | `StringCbCopyNExW` wrapper validating `cch in 1..=0x7FFFFFFE` (`0x80070057`) and calling `H23`. |
| `H23` `0x60d300` | 83 B | **5 (`GT4`)** | Bounded UTF-16LE copy kernel returning `0` or `0x8007007A` (`STRSAFE_E_INSUFFICIENT_BUFFER`). |
| `H24` `0x660d88` | 68 B | 2 | Namespace v7 entry validation dispatcher `(map: *const u8, buf_len: u32) -> NTSTATUS`: passes `edx` unchanged to `0x660dd4(hdr, buf_len)` (even after adding `0x1C` to `rcx` for v6-wrapped v7) then calls `0x660b18(hdr)` (`argc = 1`). |
| `H25` `0x6625b8` | 232 B | **5 (`GT4`)** | Case-insensitive ASCII polynomial hash `(key, use_alt_len: u8, skip_ranges: u8, skip_prefix: u8, mult: u8) -> u32`: `h = h.wrapping_mul(mult as u32).wrapping_add(tolower(b) as u32)` over low byte of each step. `KeyStruct` (`0x28` B): `+0x00 base_ptr: *const u8`, `+0x08 name_cch: u16` (unread by `H25`), `+0x0A is_utf16: u8` (`0` => stride `1` & prefix skip `4`; `!=0` => stride `2` & prefix skip `8`), `+0x0C kind: u32` (used by `0012`), `+0x10 start_off: u16` (byte offset), `+0x12 len: u16` (`dl==0`), `+0x14 alt_len: u16` (`dl!=0`), `+0x1A/+0x1C` `excl1_start/end: u16` (inclusive, active if `start!=0`), `+0x1E/+0x20` `excl2_start/end: u16`. |
| `H26` `0x662834` | 278 B | 4 | Computes `(h1, h2)` via `H25` and probes `sub_140662024`; returns matched `u16` index or `0xFFFF`. |
| `H27` `0x6a6f0c` | 15 B | 1 | Returns `DVRT` record stride: `dir.u32[0] < 3 ? 2 : 2 + dir.u32[0x18]`. |
| `H28` `0x798c1c` | 76 B | 1 | Advances a `ChunkReader` (`0x30` B: `+0x00 cur_ptr: *const u8`, `+0x08 cur_end: *const u8`, `+0x10 consumed_bytes: u64`, `+0x18 chunk_idx: u64`, `+0x20 chunks: *const ChunkDesc`, `+0x28 chunk_count: u64`) across `ChunkDesc` (`0x10` B: `{+0x00 ptr: *const u8, +0x08 len: u64}`). Returns `1` immediately if `cur_ptr != cur_end`; else advances `consumed_bytes += chunks[idx].len`, `idx += 1`, loads `cur_ptr = ptr`, `cur_end = ptr + len` (or `0` if exhausted). |
| `H29` `0x798c70` | 124 B | 3 | Copies `len` bytes from a chunked stream reader (`H28`) via `memmove`, returning bytes read. |
| `H30` `0x798cf4` | 122 B | **5 (`GT4`)** | Emits symbol indices grouped by descending code length `max_len..=min_len` (highest index first). |
| `H31` `0x7a3acc` | 50 B | 2 | Parses a single UTF-16LE hex digit (`0-9, A-F, a-f`) into `*out_nibble`, returning `bool`. |
| `H32` `0x7a3d74` | 64 B | 1 | Returns `true` (`1`) if `wc >= 0x7F`, or `< 0x7F` and neither `iswalnum` (`0x500270`) nor in the 21-char table at `0x38000` (identifies characters allowed to be `%XXXX`-encoded). |
| `H33` `0x83dff4` | 111 B | **5 (`GT4`)** | Validates a DVRT fixup `(flags, disp, machine)` using `H38`, writing start/end page indices. |
| `H34` `0x83e154` | 48 B | 2 | Bounds-checks and returns `dir + dir_off_table[idx]` (min 32 bytes) or `NULL`. |
| `H35` `0x83e438` | 38 B | 1 | Maps entry flag bits (`0x04 -> 0x14C`, `0x10 -> 0x8664`, `0x08 -> 0xAA64`, else `0`). |
| `H36` `0x924598` | 132 B | 3 | Validates a NUL-terminated UTF-16LE string descriptor in `bounds[0x30..0x34]`; returns `0` or `0x2710..0x2EE0`. |
| `H37` `0x925964` | 287 B | 4 | Validates a monotonically ordered, aligned `{u64 va, u32 len, u32 pad}` region array; returns `0` or `0x4E20..0x6590`. |
| `H38` `0xb73884` | 147 B | 4 | Maps `(flags & 0xFC000, machine)` to `(signed_bias, width)` for `H33`. |
| `H39` `0xc7dfc8` | 251 B | **5 (`GT4`)** | Searches big-endian SFNT directory (`version == 0x10000`) for `tag`, outputting `(off, len)`; else `0xC00000BB` / `0xC0000225`. |

---

## 5. Quirks & Python-Verified Test Vectors

### 5.1 Documented Quirks
- **`QUIRK-BATCH86-0001` (`0x797e24`):** Mode `2` meta-symbol `29` encodes zero-runs with a 2-bit base (`n = v + 5`), extending with 3-bit chunks `e` added to `n` while `e == 7` when `v == 3` (entered unconditionally via `mov edx, 7; cmp edx, 7`).
- **`QUIRK-BATCH86-0002` (`0x7a3d74`):** Returns `true` (`1`) when a decoded `%XXXX` code unit is *accepted* by `0xa16b00` (`wc >= 0x7F`, or `< 0x7F` and neither `iswalnum` nor in the 21-char forbidden punctuation table at `0x38000`); returns `false` (`0`) for characters in `iswalnum` or `0x38000` (which `0xa16b00` rejects with `0x538`).
- **`QUIRK-BATCH86-0003` (`0x46774c`):** `DEVPROP_TYPE_DEVPROPKEY (0x15)` returns `20` (`0x14`, `sizeof(DEVPROPKEY)`), NOT `2`, via direct jump to the epilogue after loading `0x14` for the switch comparison.
- **`QUIRK-BATCH86-0004` (`0x5ebc60`):** Punycode bias adaptation uses exact signed magic multiply `0x5D9F7391 >> 8` (exact division by `700`) for `firsttime != 0` and unsigned magic multiply `0xD41D41D5` (exact division by `35`) inside the `delta > 455` loop.

### 5.2 Python-Verified Test Vectors

| Spec ID | Inputs | Expected Output |
|---|---|---|
| `NT-BATCH86-H16` (`0x5ebc60`) | `adapt(0, 1, True)` | `0` |
| `NT-BATCH86-H16` (`0x5ebc60`) | `adapt(128, 2, True)` | `0` |
| `NT-BATCH86-H16` (`0x5ebc60`) | `adapt(1000, 3, False)` | `48` |
| `NT-BATCH86-H16` (`0x5ebc60`) | `adapt(10000, 5, True)` | `10` |
| `NT-BATCH86-H31` (`0x7a3acc`) | `'0','9','A','F','a','f','G'` | `[0, 9, 10, 15, 10, 15, None]` |
| `NT-BATCH86-H03` (`0x41ec20`) | `merge((10, 0b101), (8, 0b1))` | `(10, 5)` |
| `NT-BATCH86-H03` (`0x41ec20`) | `merge((8, 0b101), (10, 0b1))` | `(10, 21)` |
| `NT-BATCH86-H07` (`0x46774c`) | `t = 0x00, 0x03, 0x05, 0x07, 0x09, 0x0D, 0x12, 0x15, 0x18, 0x1A` | `[0, 1, 2, 4, 8, 16, 2, 20, 4, 0]` |
| `NT-BATCH86-H06` (`0x44bc84`) | `rec = 0x0000, 0x4000, 0x6000` | `[5, 6, 7]` |
| `NT-BATCH86-H25` (`0x6625b8`) | `hash("Api-Ms-Win", 37)` / `hash("api-ms-win", 37)` | `0xE0E43146` / `0xE0E43146` |
| `NT-BATCH86-H25` (`0x6625b8`) | `hash("KERNEL32", 31)` | `0x12B9375C` |
| `NT-BATCH86-H33` (`0x83dff4`) | `span(rva=0x1004, disp=-6, align=8)` / `span(0x1004, 0, 8)` | `(0, 1)` / `(1, 1)` |
| `NT-BATCH86-H32` table `0x38000` | 21 `u16` entries | `0x23..0x7E` (`# $ ' * + - . / : ; ? @ [ \ ] ^ _ ` + `` ` `` + ` { } ~`) |
