# NT-BATCH85-0001 — Clean-Room Behavioral Specifications (Default System ACL/SD Initializer, Canonical Huffman Length-Limited Code Builder, 168-Byte Self-Relative Descriptor Serializer, REG_MULTI_SZ Appender/Deduplicator, INF/Config Tokenizer, Bounded Wide-String Copier, ACPI Table Presence Selector, Boot-Hive Cell Reader, Hyper-V/Synthetic Descriptor Dispatcher, Registry & Hardware-Type UNICODE_STRING Table Initializer, SMBIOS String Sanitizer, Node-to-Group Initial Allocator, Unicode Normalization Table Initializer, Boot Mitigation Flag Initializer, Processor Power/Telemetry Registration, 96-Byte Register Snapshot Extractor, Threshold Clamp Configurator, Logical-Processor Topology Mapper, Trace Header Blob Builder, Version-6 Descriptor Parser, Early-Boot Export Resolver, Unicode Normalization Cluster Reducer, ASN.1/TPM Packet Encoder, x86 SHLD Emulator, and SMT Core-Width Uniformity Updater)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH85-0001` (items `NT-BATCH85-0001`..`NT-BATCH85-0025`, plus **10** co-specced helpers `NT-BATCH85-H01`..`NT-BATCH85-H10`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `/tmp/pn_fast968_manifest.tsv` (977 entries) + all 28 prior `analysis/specs/NT-BATCH*.md` files including all 36 functions of `NT-BATCH84-0001.md` + explicit deferred exclusions `0x39cf00`, `0x4c8640`, `0x4fc6c0`, `0x89a2b0` (0 hits across all 25 main functions and helpers `H02`..`H10`; `H01` `0x6c3a40` is `memset`, previously referenced as an external callee in `NT-BATCH55..69` and absent from `pn_fast968_manifest.tsv`, co-specced here as a pure leaf helper) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented prototypes and `[MS-ERREF]` `NTSTATUS` definitions; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, state transitions, and Python-verified test vectors only — zero copied pseudocode, disassembly, or implementation code) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch85`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 35 functions (25 main + 10 helpers) in `NT-BATCH85-0001` have **0 base `.reloc` overlaps** and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, `dvrt_off = 0x66dc` in `.reloc` section index `36` at `LoadConfig+0xe0` (`u32`) / `+0xe4` (`u16`), `ver = 1`, 415 non-zero-type `sym=3` sites / 413 unique RVAs).
> - **All 35 functions** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`) and **zero exports** (all 35 are internal kernel routines).
> - **All 25 main functions and helpers `H02`..`H10`** satisfy `nat == pdata - 1` (single chunk, single trailing `0xcc` padding byte). Helper `H01` (`0x6c3a40`, `memset`) has `pdata = 263 B`, `nat = 236 B` (trailing alignment padding plus conditional jump to sibling ERMS entry `0x6c3b80`).
> - **All 35 functions are `safe=1` (`reason = ok`)** in `/tmp/flex_native_ntoskrnl_v84/fear_native_manifest.tsv` (`preserve_rax = 2` noted on `0xc26488`, `0x7b178c`, `0xc36750`; `0` on the remaining 32).
> - **Zero targets acquire any spinlock, mutex, pushlock, or rundown protection; zero targets emit `lock`-prefixed instructions, memory `xchg`/`cmpxchg`/`xadd`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` (`0xFFFFF780...`) reads, control-register reads/writes, indirect calls/jumps, `int 0x29`, CRT `matherr`, deliberate `ProbeForRead` faults, image-base-relative RVA tables, or cache-flush intrinsics.**
> - **External callee reuse:** Every external callee across all 35 functions is **already present in `/tmp/pn_fast968_manifest.tsv`** (29 distinct manifest callees listed in Section 2.1; **0** unimplemented external callees).
> - **High-leverage size total:** **`14,071 B .pdata` / `14,046 B` manifest native** (main 25) + **`1,469 B .pdata` / `1,433 B` manifest native** (10 helpers) = **`15,540 B .pdata` / `15,479 B` manifest native** (**1.20×** larger than `batch84`'s `12,987 B`).
> - **Notable exclusions during scanning:**
>   - `0xc3fe80` (609 B, `INIT`): initially selected, **excluded after line-by-line review** because it reads `KUSER_SHARED_DATA.InterruptTime` (`0xFFFFF78000000008` encoded as negative `movabs`). Replaced with `0x4c3624` (316 B, `.text`).
>   - `0x68bb2c` (696 B, `.text`): **excluded** because it calls `ExAcquireSpinLockExclusive` (`0x3012a0`).
>   - `0xc45c84` (8,736 B, `INIT`): **excluded** because it calls `RtlDeriveCapabilitySidsFromName` (`0x4754d0`), which emits `int 0x29`.
>   - `0x5f411c` (10,050 B, `.text`): **excluded** because it calls `0x5f6864` (31,704 B, `safe=0` `large_var_bank`).
>   - `0x5f0d50` (4,244 B, `.text`): **excluded** because it depends on `batch84` functions not yet in `pn_fast968_manifest.tsv` (`0x5f0bac`, `0x5f0bf0`) and calls `0x5ff134` -> `__report_gsfailure` (`KeBugCheckEx`).
>   - `0x5f3550` (1,128 B, `.text`): **excluded** pending `batch84`/decompression cluster dependencies.
> - **Section distribution:** Main 25 = 9 `.text`, 9 `INIT`, 7 `PAGE`. Helpers 10 = 6 `.text`, 3 `PAGE`, 1 `INIT`.
> - **5 main + 1 helper `GT4` (`argc > 4`) functions** in this batch: `0x7958f4` (`argc = 5`), `0x666760` (`argc = 5`), `0xc38e68` (`argc = 6`), `0xc6b698` (`argc = 5`), `0x524c30` (`argc = 7`), and helper `0x7b1704` (`argc = 6`).

---

## 1. Summary Matrix

### 1.1 Main 25-Function Roster (**14,071 B `.pdata` / 14,046 B manifest native** — 25 `safe=1`, 0 exports, 0 SEH, 0 locks, 0 `gs:`, 0 `KUSER_SHARED_DATA`, **5 `GT4`**)

| Spec ID | RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (`prax`) | Unwind | Key Callees (`*` = in `pn_fast968`, `H` = helper) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH85-0001` | `0xc4532c` | `sub_140c4532c` | `INIT` / 1 ch | **2203 B** | 2202 B | 0 | `1` (`0`) | `{0}` | `0x8d1fb0*`, `0x8d2300*`, `0x8d5260*`, `0x8d52f0*`, `0x9fec90*`, `0xa05850*`, `0xa26c10*`, `0xa37430*`, `0xb800f0*`; 42 Se/SD globals |
| `NT-BATCH85-0002` | `0x7958f4` | `sub_1407958f4` | `PAGE` / 1 ch | **1097 B** | 1096 B | **5 (`GT4`)** | `1` (`0`) | `{0}` | `0x6c3a40` (`H01`); global `0x0034880` |
| `NT-BATCH85-0003` | `0x83d358` | `sub_14083d358` | `PAGE` / 1 ch | **926 B** | 925 B | 3 | `1` (`0`) | `{0}` | `0x6c3640*`, `0x6c3a40` (`H01`) |
| `NT-BATCH85-0004` | `0x731288` | `sub_140731288` | `PAGE` / 1 ch | **684 B** | 683 B | 4 | `1` (`0`) | `{0}` | `0x4c5490` (`H02`), `0x4ce204` (`H03`), `0x6c3640*`, `0x9d1dc0*`, `0xb800f0*` |
| `NT-BATCH85-0005` | `0xc26488` | `sub_140c26488` | `INIT` / 1 ch | **678 B** | 677 B | 3 | `1` (`2`) | `{0}` | `0x5001e0*`, `0x500fc0*`, `0x505c10*`, `0xb800f0*`; globals `0xc7f988`, `0xc7f98e` |
| `NT-BATCH85-0006` | `0x5a4900` | `sub_1405a4900` | `.text` / 1 ch | **609 B** | 608 B | 4 | `1` (`0`) | `{0}` | `0x6c3a40` (`H01`); global `0x6c5cc0` |
| `NT-BATCH85-0007` | `0x53c0ec` | `sub_14053c0ec` | `.text` / 1 ch | **606 B** | 605 B | 0 | `1` (`0`) | `{0}` | `0x5483a0*`; globals `0x00071f0`, `0xe03b00`, `0xfc1510`, `0xfc1511`, `0xfc3738` |
| `NT-BATCH85-0008` | `0xc5adf0` | `sub_140c5adf0` | `INIT` / 1 ch | **583 B** | 582 B | 4 | `1` (`0`) | `{0}` | `0x6c3640*`, `0x85d200*`, `0x85d250*`, `0x85e4e0*`, `0x8651c0*`; globals `0x100d5d0`, `0x100d65c`, `0x100d6ac` |
| `NT-BATCH85-0009` | `0x666760` | `sub_140666760` | `.text` / 1 ch | **571 B** | 570 B | **5 (`GT4`)** | `1` (`0`) | `{0}` | `0x666fa4` (`H04`) |
| `NT-BATCH85-0010` | `0xc586a8` | `sub_140c586a8` | `INIT` / 1 ch | **570 B** | 569 B | 0 | `1` (`0`) | `{0}` | `0x431490*`; 26 named `UNICODE_STRING`s + 42-entry array `0xfdabf0` from `0xb4b7f0` |
| `NT-BATCH85-0011` | `0x7b178c` | `sub_1407b178c` | `PAGE` / 1 ch | **507 B** | 506 B | 2 | `1` (`2`) | `{0}` | `0x7b1680` (`H05`), `0x7b1704` (`H06`) |
| `NT-BATCH85-0012` | `0xc38e68` | `sub_140c38e68` | `INIT` / 1 ch | **472 B** | 471 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | **None (0 calls)**; globals `0xf21130`, `0xfc5044` |
| `NT-BATCH85-0013` | `0x7923fc` | `sub_1407923fc` | `PAGE` / 1 ch | **443 B** | 442 B | 4 | `1` (`0`) | `{0}` | `0x6c3a40` (`H01`) |
| `NT-BATCH85-0014` | `0xc66130` | `sub_140c66130` | `INIT` / 1 ch | **381 B** | 380 B | 1 | `1` (`0`) | `{0}` | `0x4ff150*`; 11 globals incl. `0xc7be80`, `0xfc6ac8` |
| `NT-BATCH85-0015` | `0x771800` | `sub_140771800` | `PAGE` / 1 ch | **368 B** | 367 B | 2 | `1` (`0`) | `{0}` | `0x27b960*`, `0x341fa0*`; 7 globals incl. `0xfc6e50` |
| `NT-BATCH85-0016` | `0xa37ba8` | `sub_140a37ba8` | `PAGE` / 1 ch | **366 B** | 365 B | 3 | `1` (`0`) | `{0}` | `0x6c3a40` (`H01`) |
| `NT-BATCH85-0017` | `0xc362b8` | `sub_140c362b8` | `INIT` / 1 ch | **354 B** | 353 B | 0 | `1` (`0`) | `{0}` | `0xc36750` (`H07`); 8 globals `0xfc5024..0xfc53d4` |
| `NT-BATCH85-0018` | `0x5bbc30` | `sub_1405bbc30` | `.text` / 1 ch | **349 B** | 348 B | 3 | `1` (`0`) | `{0}` | `0x302b00*`, `0x5bc0d8` (`H08`); globals `0xf22ad0`, `0xf22ad8`, `0xfc6b32` |
| `NT-BATCH85-0019` | `0x5a24a0` | `sub_1405a24a0` | `.text` / 1 ch | **349 B** | 348 B | 3 | `1` (`0`) | `{0}` | `0x6c3640*`, `0x6c3a40` (`H01`); globals `0xe661c4..0xe66210` |
| `NT-BATCH85-0020` | `0xc6b698` | `sub_140c6b698` | `INIT` / 1 ch | **339 B** | 338 B | **5 (`GT4`)** | `1` (`0`) | `{0}` | `0x6c3a40` (`H01`) |
| `NT-BATCH85-0021` | `0xc49f80` | `sub_140c49f80` | `INIT` / 1 ch | **336 B** | 335 B | 2 | `1` (`0`) | `{0}` | `0x3c1b10*`; global `0xef5410` (`PsLoadedModuleList`) |
| `NT-BATCH85-0022` | `0x5ec640` | `sub_1405ec640` | `.text` / 1 ch | **324 B** | 323 B | 1 | `1` (`0`) | `{0}` | `0x5ec370` (`H09`), `0x79197c*`, `0x791bc0` (`H10`) |
| `NT-BATCH85-0023` | `0x524c30` | `sub_140524c30` | `.text` / 1 ch | **320 B** | 319 B | **7 (`GT4`)** | `1` (`0`) | `{0}` | `0x6c3640*`, `0x6c3a40` (`H01`) |
| `NT-BATCH85-0024` | `0x576e80` | `sub_140576e80` | `.text` / 1 ch | **320 B** | 319 B | 1 | `1` (`0`) | `{0}` | `0x473b3c*`; global `0x001a400` |
| `NT-BATCH85-0025` | `0x4c3624` | `sub_1404c3624` | `.text` / 1 ch | **316 B** | 315 B | 1 | `1` (`0`) | `{0}` | `0x341fa0*`, `0x41db00*`; globals `0xe0b5c0..0xfc50fc` |

### 1.2 Co-Specced Helpers (**1,469 B `.pdata` / 1,433 B manifest native** — 10 `safe=1`, 0 SEH, 0 locks, 0 `gs:`, **1 `GT4`**)

| Spec ID | RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (`prax`) | Unwind | Caller(s) / Callees / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH85-H01` | `0x6c3a40` | `memset` (`sub_1406c3a40`) | `.text` / leaf | **263 B** | 236 B | 3 | `1` (`0`) | `{0}` | Used by `0002`, `0003`, `0006`, `0013`, `0016`, `0019`, `0020`, `0023`; global `0xe0a6c0` (optional ERMS path `0x6c3b80`) |
| `NT-BATCH85-H02` | `0x4c5490` | `sub_1404c5490` | `.text` / 1 ch | **203 B** | 202 B | 2 | `1` (`0`) | `{0}` | Used by `0004` (`0x731288`); callees `0x501670*`, `0x9195e0*` |
| `NT-BATCH85-H03` | `0x4ce204` | `sub_1404ce204` | `.text` / 1 ch | **104 B** | 103 B | 2 | `1` (`0`) | `{0}` | Used by `0004` (`0x731288`); callees `0x6c3640*`, `0xb800f0*` |
| `NT-BATCH85-H04` | `0x666fa4` | `sub_140666fa4` | `.text` / 1 ch | **75 B** | 74 B | 1 | `1` (`0`) | `{0}` | Used by `0009` (`0x666760`); 0 calls, 0 globals |
| `NT-BATCH85-H05` | `0x7b1680` | `sub_1407b1680` | `PAGE` / 1 ch | **126 B** | 125 B | 3 | `1` (`0`) | `{0}` | Used by `0011` (`0x7b178c`); callee `0x500fc0*` |
| `NT-BATCH85-H06` | `0x7b1704` | `sub_1407b1704` | `PAGE` / 1 ch | **129 B** | 128 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | Used by `0011` (`0x7b178c`); 0 calls, 0 globals |
| `NT-BATCH85-H07` | `0xc36750` | `sub_140c36750` | `INIT` / 1 ch | **266 B** | 265 B | 0 | `1` (`2`) | `{0}` | Used by `0017` (`0xc362b8`); globals `0xfc5024..0xfc7010` |
| `NT-BATCH85-H08` | `0x5bc0d8` | `sub_1405bc0d8` | `.text` / 1 ch | **167 B** | 166 B | 4 | `1` (`0`) | `{0}` | Used by `0018` (`0x5bbc30`); globals `0xf21128`, `0xf21130`, `0xf21150` |
| `NT-BATCH85-H09` | `0x5ec370` | `sub_1405ec370` | `.text` / 1 ch | **81 B** | 80 B | 2 | `1` (`0`) | `{0}` | Used by `0022` (`0x5ec640`); 0 calls, 0 globals |
| `NT-BATCH85-H10` | `0x791bc0` | `sub_140791bc0` | `PAGE` / 1 ch | **55 B** | 54 B | 4 | `1` (`0`) | `{0}` | Used by `0022` (`0x5ec640`); 0 calls, 0 globals |

*Combined `batch85` footprint (35 functions = 25 main + 10 helpers): **15,540 B `.pdata` / 15,479 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch (5 main + 1 helper = 6 total)

1. `NT-BATCH85-0002` — `0x7958f4` `sub_1407958f4` (**`argc = 5`**; frame depth `0x48` = 5 pushes `rdi,r12,r13,r14,r15` + `sub rsp, 0x20`):
   - `rcx = work: *mut HuffWork` (`0x97e0` B), `rdx = freqs: *const u32`, `r8d = num_syms: u32`, `r9d = max_bits: u32`.
   - Stack arg: `out_codes: *mut u32` at `[rsp+0x70]` (`entry_rsp+0x28`).
2. `NT-BATCH85-0009` — `0x666760` `sub_140666760` (**`argc = 5`**; frame depth `0x48` = 3 pushes `rdi,r14,r15` + `sub rsp, 0x30`):
   - `rcx = ctx: *const SynthCtx`, `rdx = pkt: *const SynthPacket`, `r8d = info_class: u32` (`1..=6`), `r9d = buf_len: u32`.
   - Stack arg: `out: *mut SynthInfo` at `[rsp+0x70]` (`entry_rsp+0x28`).
3. `NT-BATCH85-0012` — `0xc38e68` `sub_140c38e68` (**`argc = 6`**; frame depth `0x28` = 5 pushes `rdi,r12,r13,r14,r15`):
   - `rcx = nodes: *const *mut Node8`, `dx = unused`, `r8w = direct_limit: u16`, `r9b = allow_evict: u8`.
   - Stack args: `weights: *mut u32` at `[rsp+0x50]` (`entry_rsp+0x28`), `group_counts: *mut u16` at `[rsp+0x58]` (`entry_rsp+0x30`).
4. `NT-BATCH85-0020` — `0xc6b698` `sub_140c6b698` (**`argc = 5`**; frame depth `0x48` = 5 pushes `rdi,r12,r13,r14,r15` + `sub rsp, 0x20`):
   - `rcx = hdr: *const DescHeader`, `rdx = out_info: *mut DescInfo90` (`0x90` B), `r8 = out_payload_ptr: *mut *const u8`, `r9 = out_is_mode0: *mut u8` (saved at home space `[rsp+0x68]`).
   - Stack arg: `out_aux_ptr: *mut *const u8` at `[rsp+0x70]` (`entry_rsp+0x28`).
5. `NT-BATCH85-0023` — `0x524c30` `sub_140524c30` (**`argc = 7`**; frame depth `0x58` = 7 pushes `rbp,rsi,rdi,r12,r13,r14,r15` + `sub rsp, 0x20`):
   - `rcx = body_src: *const u8` (saved at home space `[rsp+0x60]`), `rdx = body_len: usize`, `r8 = opt_src: *const u8` (nullable, saved at home space `[rsp+0x70]`), `r9 = opt_len: usize`.
   - Stack args: `mode_flags: u32` at `[rsp+0x80]` (`entry_rsp+0x28`), `out_buf: *mut u8` at `[rsp+0x88]` (`entry_rsp+0x30`), `out_buf_len: usize` at `[rsp+0x90]` (`entry_rsp+0x38`).
6. `NT-BATCH85-H06` — `0x7b1704` `sub_1407b1704` (**`argc = 6`**; frame depth `0x00` — leaf saving `rbx, rdi` in home space):
   - `cl = table_type: u8`, `edx = target_index: u32`, `r8 = out_table: *mut *const u8`, `r9 = out_len: *mut u32`.
   - Stack args: `buf: *const u8` at `[rsp+0x28]` (`entry_rsp+0x28`), `buf_len: u32` at `[rsp+0x30]` (`entry_rsp+0x30`).

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Manifest Callees (all 29 already in `/tmp/pn_fast968_manifest.tsv`)

| RVA | Manifest Name | Contract / Notes | Used By |
|---|---|---|---|
| `0x27b960` | `KeQueryMaximumProcessorCountEx` | `(group: u16) -> u32`. Called with `ALL_PROCESSOR_GROUPS` (`0xFFFF`). | `0015` |
| `0x302b00` | `KeQueryActiveProcessorCountEx` | `(group: u16) -> u32`. Called with group `0`. | `0018` |
| `0x341fa0` | `sub_140341fa0` | `(idx: u32) -> *const PrcbDesc`. Returns `g_prcb_table[idx]` (or `NULL`). | `0015`, `0025` |
| `0x3c1b10` | `RtlImageDirectoryEntryToData` | `(base: *const u8, mapped: u8, dir_entry: u16, out_size: *mut u32) -> *const u8`. Called with `(base, 1, 0, &sz)`. | `0021` |
| `0x41db00` | `KeEnumerateNextProcessor` | `(out_idx: *mut u32, iter: *mut ProcIter) -> NTSTATUS`. Returns `0` while yielding processors. | `0025` |
| `0x431490` | `RtlInitUnicodeString` | `(dst: *mut UNICODE_STRING, src: *const u16)`. | `0010` |
| `0x473b3c` | `sub_140473b3c` | `(ctx: *mut EmuCtx, val: u32)`. Stores `val` as `u8`/`u16`/`u32` according to `ctx.u32[+0x78]`. | `0024` |
| `0x4ff150` | `strstr` | `(haystack: *const u8, needle: *const u8) -> *const u8`. | `0014` |
| `0x5001e0` | `isspace` | `(ch: i32) -> i32`. | `0005` |
| `0x500fc0` | `strchr` | `(s: *const u8, ch: i32) -> *const u8`. | `0005`, `H05` |
| `0x501670` | `wcslen` | `(s: *const u16) -> usize`. | `H02` |
| `0x505c10` | `strncpy_s` | `(dst: *mut u8, dst_sz: usize, src: *const u8, count: usize) -> errno_t`. | `0005` |
| `0x5483a0` | `sub_1405483a0` | `(table_type: u32, dev_id: u32, mask: u32, flags: u32, extra: u32) -> *const AcpiEntry`. | `0007` |
| `0x6c3640` | `RtlCopyMemory` / `memmove` | Overlap-safe `(dst, src, len)`. | `0003`, `0004`, `0008`, `0019`, `0023`, `H03` |
| `0x79197c` | `sub_14079197c` | `(tables: *const NormTables, cp1: u32, cp2: u32) -> u32`. Looks up canonical composition of `(cp1, cp2)`; returns `0` if none. | `0022` |
| `0x85d200` | `sub_14085d200` | `(hive: *mut Hive, cell: u32, out_hcell: *mut u64) -> *const u8` (flat-hive cell map). | `0008` |
| `0x85d250` | `sub_14085d250` | `(hive: *mut Hive, cell: u32, out_hcell: *mut u64) -> *const u8` (paged-hive cell map). | `0008` |
| `0x85e4e0` | `sub_14085e4e0` | `(hive: *mut Hive, hcell: *mut u64)` (paged-hive cell release). | `0008` |
| `0x8651c0` | `sub_1408651c0` | `(hive: *mut Hive, hcell: *mut u64)` (flat-hive cell release). | `0008` |
| `0x8d1fb0` | `RtlAddMandatoryAce` | `(acl, rev=2, ace_flags=0, sid, ace_type=0x11, policy=2) -> NTSTATUS`. | `0001` |
| `0x8d2300` | `RtlAddAccessAllowedAce` | `(acl, rev, access, sid) -> NTSTATUS`. | `0001` |
| `0x8d5260` | `RtlCreateAcl` | `(acl, len, rev) -> NTSTATUS`. | `0001` |
| `0x8d52f0` | `RtlSetOwnerSecurityDescriptor` | `(sd, owner, defaulted) -> NTSTATUS`. | `0001` |
| `0x9195e0` | `RtlEqualUnicodeString` | `(a, b, case_insensitive: u8) -> u8`. | `H02` |
| `0x9d1dc0` | `RtlFreeUnicodeString` | `(us: *mut UNICODE_STRING)`. (Manifest alias `RtlFreeAnsiString` / `nb_fast_RtlFreeUnicodeString`.) | `0004` |
| `0x9fec90` | `RtlSetDaclSecurityDescriptor` | `(sd, present: u8, dacl, defaulted: u8) -> NTSTATUS`. | `0001` |
| `0xa05850` | `RtlCreateSecurityDescriptor` | `(sd, rev) -> NTSTATUS`. | `0001` |
| `0xa26c10` | `RtlSetSaclSecurityDescriptor` | `(sd, present: u8, sacl, defaulted: u8) -> NTSTATUS`. | `0001` |
| `0xa37430` | `RtlSetGroupSecurityDescriptor` | `(sd, group, defaulted: u8) -> NTSTATUS`. | `0001` |
| `0xb800f0` | `ExAllocatePool2` | `(flags: u64, bytes: usize, tag: u32) -> *mut u8`. | `0001`, `0004`, `0005`, `H03` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Storage / Initial Value | Type / Meaning | Used By |
|---|---|---|---|---|
| `0x00071f0` | `.rdata` | File-backed: `0x0000000140b5aa60` | Sentinel table/callback pointer compared against `0x0e03b00`. | `0007` |
| `0x001a400` | `.rdata` | File-backed: `[0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4]` | `[u8; 16]` — 4-bit nibble popcount lookup table for `PF`. | `0024` |
| `0x0034880` | `.rdata` | File-backed: `[0x00, 0x80, 0x40, 0xC0, 0x20, 0xA0, ..., 0xF0]` | `[u8; 256]` — exact 8-bit bit-reversal table (`bitrev8(i)`). | `0002` |
| `0x06c5cc0` | `.text` | File-backed: `00 00` | `u16` — empty UTF-16LE NUL literal `L""`. | `0006` |
| `0x0b4b7f0` | `.rdata` / `PAGE` | File-backed: array of 42 `u64` VAs | `[*const u16; 42]` — `ARC`/`CONFIGURATION_TYPE` names (`"System"` .. `"Undefined"`). | `0010` |
| `0x0b55040..0x0b55ad8` | `.rdata` / `PAGE` | File-backed UTF-16LE literals | 26 registry path/key/value literals (enumerated in `NT-BATCH85-0010`). | `0010` |
| `0x0c7be80` | `INIT` | File-backed: `b"NOACCESSBITREPLACEMENT\0"` | `[u8; 23]` — boot option substring checked via `strstr`. | `0014` |
| `0x0c7f988` | `INIT` | File-backed: `b"[]=,\t \"\n\x0c\x0b\r\0"` | `[u8; 12]` — unquoted token delimiter set. | `0005` |
| `0x0c7f98e` | `INIT` | File-backed: `b"\"\n\x0c\x0b\r\0"` | `[u8; 6]` — quoted string terminator set (suffix of `0xc7f988`). | `0005` |
| `0x0e01302` | `.data` | BSS (`0`, runtime-init) | `u8` — shift width (`count - 1`). | `0014` |
| `0x0e01303` | `.data` | BSS (`0`, runtime-init) | `u8` — mode tag set to `4` when `0xef0218 > 0`. | `0014` |
| `0x0e03b00` | `.data` | File-backed: `0x00000001400071f0` | Function/descriptor pointer compared against sentinel `0x00071f0`. | `0007` |
| `0x0e0a6c0` | `.data` | File-backed: `0x00000002` | `u32` — CPU feature flags for `memset` ERMS fast path (`bit 1`). | `H01` |
| `0x0e0b5c0` | `.data` | Runtime-init | `KAFFINITY_EX` / processor-set base pointer passed to `0x41db00`. | `0025` |
| `0x0e0b5c8` | `.data` | Runtime-init | `u64` — second qword of processor-set iterator header. | `0025` |
| `0x0e0bba8` | `.data` | File-backed: `0xffffffff` | `u32` — last applied SMT/thread-width mode (early-exit if unchanged). | `0025` |
| `0x0e2dc09` | `.data` | BSS (`0`, runtime-init) | `i8` — policy byte derived from `0xfc6ac8` bits `[27:26]` (`0`, `1`, or `-1`). | `0014` |
| `0x0e2dcc0` | `.data` | BSS (`0`, runtime-init) | `u64` — bitmask `1u64 << (g_ef0218 - 1)`. | `0014` |
| `0x0e2eec4` | `.data` | BSS (`0`, runtime-init) | `u16` — feature word set to `0x0000`, `0x0001`, or `0x0100`. | `0014` |
| `0x0e661c4` | `.data` | BSS (`0`, runtime-init) | `u8` — enable flag for blob header serializer (`0019`). | `0019` |
| `0x0e661dc` | `.data` | BSS (`0`, runtime-init) | `u32` — byte length of secondary blob (`0xe661e0`). | `0019` |
| `0x0e661e0` | `.data` | BSS (`0`, runtime-init) | `*const u8` — secondary blob pointer. | `0019` |
| `0x0e661e8` | `.data` | BSS (`0`, runtime-init) | `*const u8` — primary blob pointer. | `0019` |
| `0x0e661f0` | `.data` | BSS (`0`, runtime-init) | `u32` — byte length of primary blob (`0xe661e8`). | `0019` |
| `0x0e661f4` | `.data` | BSS (`0`, runtime-init) | `u32` — copied to `out[+0x28]`. | `0019` |
| `0x0e66208` | `.data` | BSS (`0`, runtime-init) | `u32` — copied to `out[+0x20]`. | `0019` |
| `0x0e6620c` | `.data` | BSS (`0`, runtime-init) | `u32` — copied to `out[+0x24]`. | `0019` |
| `0x0e66210` | `.data` | BSS (`0`, runtime-init) | `u32` — minimum buffer size / copied to `out[+0x0c]`. | `0019` |
| `0x0e66920` | `.data` | BSS (`0`, runtime-init) | `u32` — policy selector (`1` sets bit 25; `2` clears bits 26..27). | `0014` |
| `0x0e67b58`, `0x0e67b60`, `0x0e67b68`, `0x0e67ce8`, `0x0f04de8`, `0x0fd9a68`, `0x0fd9b18`, `0x0fd9b48`, `0x0fd9ba0`, `0x0fd9ca8` | `.data` / `PAGEDATA` | Runtime-init | `*const SID` — 10 well-known SID pointers used to build default ACLs/SDs in `0001`. | `0001` |
| `0x0fd9b40`, `0x0fd9b50`, `0x0fd9be0`, `0x0fd9c10`, `0x0fd9c18`, `0x0fd9c28`, `0x0fd9c30`, `0x0fd9c38`, `0x0fd9cd0`, `0x0fd9e68` | `PAGEDATA` | File-backed `0` | `*mut ACL` — 10 allocated default ACL pointers populated by `0001`. | `0001` |
| `0x0fd9aa8`, `0x0fd9cd8`, `0x0fd9ce0`, `0x0fd9ce8`, `0x0fd9d40`, `0x0fd9e70`, `0x0fd9f38`, `0x0fd9f40`, `0x0fd9f58`, `0x0fd9f60`, `0x0fd9f68` | `PAGEDATA` | File-backed `0` | `*mut SECURITY_DESCRIPTOR` — 11 pointers aimed at static 40-byte buffers `0xfda5f0..0xfda780` (`stride = 0x28`). | `0001` |
| `0x0ef0218` | `.data` | BSS (`0`, runtime-init) | `i32` — count threshold (`> 0` activates `0xe01302`, `0xe01303`, `0xe2dcc0`). | `0014` |
| `0x0ef5410` | `.data` | BSS (`0`, runtime-init) | `LIST_ENTRY` — `PsLoadedModuleList` head. | `0021` |
| `0x0f079e0` | `.data` | BSS (`0`, runtime-init) | `u8` — uniform SMT count flag across enumerated processors. | `0025` |
| `0x0f079f0` | `.data` | BSS (`0`, runtime-init) | `u32` — number of `0x510`-byte entries in array at `0xf079f8`. | `0025` |
| `0x0f079f8` | `.data` | BSS (`0`, runtime-init) | `*mut u8` — array of `0x510`-byte node records (`+0x0a: u16` dividend, `+0x49e: u16` result). | `0025` |
| `0x0f07a00` | `.data` | BSS (`0`, runtime-init) | `u16` — computed uniform per-core logical count (default `1`). | `0025` |
| `0x0f07a02` | `.data` | BSS (`0`, runtime-init) | `u8` — set to `1` when `mode == 1` and uniform flag remains `1`. | `0025` |
| `0x0f0a830` | `.data` | BSS (`0`, runtime-init) | `u64` — registered callback/pointer slot `reg.u64[+0x28]`. | `0015` |
| `0x0f0a838` | `.data` | BSS (`0`, runtime-init) | `u64` — registered callback/pointer slot `reg.u64[+0x30]`. | `0015` |
| `0x0f0a848` | `.data` | BSS (`0`, runtime-init) | `u64` — registered value slot `reg.u64[+0x00]`. | `0015` |
| `0x0f21128` | `.data` | BSS (`0`, runtime-init) | `*const u64` — per-entry metadata array indexed by matched node index. | `H08` |
| `0x0f21130` | `.data` | BSS (`0`, runtime-init) | `u16` — number of entries in node array (shared with `NT-BATCH84-0001`). | `0012`, `H08` |
| `0x0f21150` | `.data` | BSS (`0`, runtime-init) | `*const Node24` — array of 24-byte (`0x18`) topology entries (`+0x05: u8 flags`, `+0x06: u16 group`, `+0x10: u64 mask`). | `H08` |
| `0x0f22994` | `.data` | BSS (`0`, runtime-init) | `u8` — receives low byte of `mode` on update. | `0025` |
| `0x0f22ad0` | `.data` | BSS (`0`, runtime-init) | `*mut u32` — inverse map `proc_idx -> (group << 6) | bit`. | `0018` |
| `0x0f22ad8` | `.data` | BSS (`0`, runtime-init) | `*mut u32` — forward map `(group << 6) | bit -> proc_idx` (shared with `batch84`). | `0018` |
| `0x0fc1510` | `.data` | BSS (`0`, runtime-init) | `u8` — secondary platform enable flag. | `0007` |
| `0x0fc1511` | `.data` | BSS (`0`, runtime-init) | `u8` — primary platform enable flag. | `0007` |
| `0x0fc3738` | `.data` | BSS (`0`, runtime-init) | `u8` — bypass/override flag. | `0007` |
| `0x0fc5003` | `ALMOSTRO` | File-backed: `0x01` (dword `0x64010000`) | `u8` — required to equal `1` for registration in `0015`. | `0015` |
| `0x0fc5024` | `ALMOSTRO` | File-backed: `0xffffffff` | `u32` — high threshold (`-1` = auto). | `0017`, `H07` |
| `0x0fc5028` | `ALMOSTRO` | File-backed: `0xffffffff` | `u32` — low threshold (`-1` = auto). | `0017`, `H07` |
| `0x0fc502c` | `ALMOSTRO` | File-backed: `0x0001d4c0` (120,000) | `u32` — high ceiling (`1..=0x7cf` clamped to `2000`). | `0017`, `H07` |
| `0x0fc5030` | `ALMOSTRO` | File-backed: `0x00004e20` (20,000) | `u32` — low ceiling (`1..=0x13` clamped to `20`). | `0017`, `H07` |
| `0x0fc503c` | `ALMOSTRO` | File-backed: `0x00004e20` (20,000) | `u32` — low clamp bound (`[20, g_fc5030]`). | `0017`, `H07` |
| `0x0fc5040` | `ALMOSTRO` | File-backed: `0x0001d4c0` (120,000) | `u32` — high clamp bound (`[2000, g_fc502c]`). | `0017`, `H07` |
| `0x0fc5044` | `ALMOSTRO` | File-backed: `0x00000040` (64) | `u32` — initial capacity assigned to all 32 groups in `0012`. | `0012` |
| `0x0fc5048` | `ALMOSTRO` | File-backed: `0xffffffff` | `u32` — buffer/window size derived in `0017` / `H07`. | `0017`, `H07` |
| `0x0fc50fc` | `ALMOSTRO` | File-backed: `0x00000008` (8) | `u32` — divisor used in `0025` (clamped `>= 1`). | `0025` |
| `0x0fc53d4` | `ALMOSTRO` | File-backed: `0` | `u32` — receives `g_fc5048 >> 3`. | `0017` |
| `0x0fc6ac8` | `ALMOSTRO` | File-backed: `0` | `u64` — mitigation/policy flag word. | `0014` |
| `0x0fc6ad4` | `ALMOSTRO` | File-backed: `0` | `u8` — feature enabled flag checked by `0015`. | `0015` |
| `0x0fc6b32` | `ALMOSTRO` | File-backed: `0` | `u8` — flat-numbering override flag. | `0018` |
| `0x0fc6b70` | `ALMOSTRO` | File-backed: `0` | `u64` — hardware capability flagsword (`bits 21, 24, 46`). | `0014` |
| `0x0fc6c6c` | `ALMOSTRO` | File-backed: `0` | `u32` — receives `reg.u32[+0x18]`. | `0015` |
| `0x0fc6e50` | `ALMOSTRO` | File-backed: `0` | `u64` — registered primary handle/pointer `reg.u64[+0x08]`. | `0015` |
| `0x0fc6e98` | `ALMOSTRO` | File-backed: `0` | `u32` — low 2 bits copied into `0xfc6ac8` bits `[22:21]`. | `0014` |
| `0x0fc7010` | `ALMOSTRO` | BSS (`0`, runtime-init) | `u32` — target interval input for `H07`. | `H07` |
| `0x0fd9bf8..0x0fda538` | `PAGEDATA` | File-backed `0` | 26 named `UNICODE_STRING` globals initialized by `0010`. | `0010` |
| `0x0fdabf0` | `PAGEDATA` | BSS (`0`, runtime-init) | `[UNICODE_STRING; 42]` — initialized by `0010`. | `0010` |
| `0x100d5d0` | `INITDATA` | BSS (`0`, runtime-init) | `Hive` — boot registry hive object passed to `0x85d200/0x85d250/0x85e4e0/0x8651c0`. | `0008` |
| `0x100d65c` | `INITDATA` | BSS (`0`, runtime-init) | `u8` — hive flags (bit `0x01` = flat hive). | `0008` |
| `0x100d6ac` | `INITDATA` | BSS (`0`, runtime-init) | `u32` — hive version (`< 4` forces single-cell copy). | `0008` |

### 2.3 Verified Status & Constant Values (`official` `[MS-ERREF]` / `target-binary-fact`)

| Constant | Hex Value | Official Meaning | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | Operation completed successfully. | `0003`, `0004`, `0006`, `0009`, `0013`, `0015`, `0019`, `0020`, `H04`, `H05`, `H06`, `H08` |
| `STATUS_PENDING` | `0x00000103` | Returned by `H04` when `(hdr & 0x3F) == 0`. | `H04` |
| `STATUS_BUFFER_OVERFLOW` | `0x80000005` | Output string/multi-sz exceeds `0xFFFE` bytes or buffer capacity. | `0004`, `0006` |
| `STATUS_UNSUCCESSFUL` | `0xC0000001` | Returned by `H04` for unrecognized state values. | `H04` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | Null pointer, alignment/length invariant violation, or invalid flag/class. | `0003`, `0004`, `0006`, `0009`, `0015`, `0019`, `0020` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | Caller-supplied buffer smaller than required size. | `0003`, `0009`, `H04` |
| `STATUS_OBJECT_NAME_NOT_FOUND` | `0xC0000034` | Requested SMBIOS table or string index not present. | `H05`, `H06` |
| `STATUS_FILE_INVALID` | `0xC0000098` | Normalization table offset/span check failed. | `0013` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `ExAllocatePool2` returned `NULL`. | `0004` |
| `STATUS_NOT_SUPPORTED` | `0xC00000BB` | Unsupported `info_class` or mismatched sub-type `0x43`. | `0009` |
| `STATUS_CONFLICTING_ADDRESSES` | `0xC00000D0` | Registration slots `0xfc6e50`, `0xf0a830`, or `0xf0a838` already populated. | `0015` |
| `STATUS_NOT_FOUND` | `0xC0000225` | No matching topology entry found in `H08`. | `H08` |
| Error `0x800E` | `0x0000800E` | Packet encoder validation failure (bad flags, length overflow, or buffer too small). | `0023` |
| Pool flag `POOL_FLAG_PAGED` | `0x00000100` | Paged pool allocation (`0004`, `0005`, `H03`). | `0004`, `0005`, `H03` |
| Pool flag `0x120` | `0x00000120` | Pool flag passed by `0001` for default system ACLs. | `0001` |
| Pool tags | `'SeAc'`, `'Strg'`, `'CMpi'` | `0x63416553` (`0001`), `0x67727453` (`0004`/`H03`), `0x69704d43` (`0005`). | `0001`, `0004`, `0005`, `H03` |

---

## 3. Clean-Room Behavioral Specifications (Main Functions)

### `NT-BATCH85-0001` — `0xc4532c` (`sub_140c4532c`, `INIT`, 2203 B `.pdata`, `argc = 0`)
- **Purpose:** Allocates and initializes the 10 default system ACLs (9 DACLs + 1 mandatory-label SACL) and builds 11 `SECURITY_DESCRIPTOR` structures pointing into static 40-byte buffers (`0xfda5f0..0xfda780`).
- **Signature:** `fn()`
- **SID length helper:** `sc(global_rva) = (*(u8*)(*(u64*)global_rva + 1))` (the `SubAuthorityCount` byte).
- **Pool allocation:** All 10 ACLs are allocated via `ExAllocatePool2(0x120, byte_size, 0x63416553)` (`'SeAc'`) and initialized with `RtlCreateAcl(acl, byte_size, ACL_REVISION=2)`.
- **ACL size formulas & ACE contents (in exact call order):**
  - Base sizes:
    - `sz_2 = 0x30 + 4 * (sc(0xe67b60) + sc(0xfd9a68))`
    - `sz_3 = sz_2 + 0x14 + 4 * sc(0xe67b58)`
    - `sz_4 = sz_3 + 0x14 + 4 * sc(0xfd9b18)`
    - `sz_6 = 0x58 + 4 * (sc(0xfd9b48) + sc(0xe67b58) + sc(0xe67b60) + sc(0xfd9a68))`
    - `sz_8 = 0x44 + 4 * (sc(0xe67ce8) + sc(0xe67b60) + sc(0xfd9a68))`
    - `sz_9 = sz_8 + 4 * (sc(0xe67b68) + sc(0xfd9ca8) + sc(0xfd9b48) + sc(0xfd9ba0) + sc(0xfd9b18) + 25)`
    - `sz_sacl = 0x1c + 4 * sc(0xf04de8)`
  - | ACL Ptr Global | Size | ACEs Added (`AccessMask`, `SID global`) |
    |---|---|---|
    | `0xfd9c38` | `sz_3` | Allow `(0x20000000, 0xe67b58)`, `(0x10000000, 0xe67b60)`, `(0x10000000, 0xfd9a68)` |
    | `0xfd9b40` | `sz_4` | Allow `(0x20000000, 0xe67b58)`, `(0x10000000, 0xe67b60)`, `(0x10000000, 0xfd9a68)`, `(0x20000000, 0xfd9b18)` |
    | `0xfd9c30` | `sz_3` | Allow `(0xE0000000, 0xe67b58)`, `(0x10000000, 0xe67b60)`, `(0x10000000, 0xfd9a68)` |
    | `0xfd9be0` | `sz_4` | Allow `(0xE0000000, 0xe67b58)`, `(0x10000000, 0xe67b60)`, `(0x10000000, 0xfd9a68)`, `(0xA0000000, 0xfd9b18)` |
    | `0xfd9c28` | `sz_2` | Allow `(0x10000000, 0xe67b60)`, `(0xA0020000, 0xfd9a68)` |
    | `0xfd9c10` | `sz_6` | Allow `(0x20000000, 0xe67b58)`, `(0x10000000, 0xe67b60)`, `(0x10000000, 0xfd9a68)`, `(0x10000000, 0xfd9b48)` |
    | `0xfd9c18` | `sz_4` | Allow `(0x00020000, 0xe67b58)`, `(0x001F0000, 0xe67b60)`, `(0x001F0000, 0xfd9a68)`, `(0x00020000, 0xfd9b18)` |
    | `0xfd9cd0` | `sz_8` | Allow `(0x001FFFFF, 0xe67b60)`, `(0x001FFFFF, 0xfd9a68)`, `(0x00000000, 0xe67ce8)` |
    | `0xfd9b50` | `sz_9` | Allow `(0x001FFFFF, 0xe67b60)`, `(0x001FFFFF, 0xfd9a68)`, `(0x00000000, 0xe67ce8)`, `(0x001FFFFF, 0xfd9b48)`, `(0x001FFFFF, 0xfd9ba0)`, `(0x001FFFFF, 0xfd9b18)`, `(0x001FFFFF, 0xfd9ca8)`, `(0x001200A9, 0xe67b68)` |
    | `0xfd9e68` | `sz_sacl` | Mandatory `(rev=2, ace_flags=0x00, sid=0xf04de8, ace_type=0x11, policy=0x02)` |
- **Security descriptors initialized** (`RtlCreateSecurityDescriptor(buf, REVISION=1)`):
  - `0xfd9d40 -> 0xfda5f0`: DACL `0xfd9c38`
  - `0xfd9aa8 -> 0xfda618`: DACL `0xfd9b40`
  - `0xfd9f40 -> 0xfda668`: DACL `0xfd9c30`
  - `0xfd9f38 -> 0xfda640`: DACL `0xfd9be0`
  - `0xfd9f58 -> 0xfda6b8`: DACL `0xfd9c28`
  - `0xfd9f60 -> 0xfda6e0`: DACL `0xfd9c10`
  - `0xfd9e70 -> 0xfda690`: DACL `0xfd9c18`
  - `0xfd9ce0 -> 0xfda758`: DACL `0xfd9cd0`, Owner `0xe67b60`, Group `0xe67b60`
  - `0xfd9ce8 -> 0xfda780`: DACL `0xfd9b50`, Owner `0xe67b60`, Group `0xe67b60`
  - `0xfd9f68 -> 0xfda708`: (empty SD, no DACL/SACL/Owner/Group set)
  - `0xfd9cd8 -> 0xfda730`: SACL `0xfd9e68`, Owner `0xe67b60`, Group `0xe67b60`
- **All `SetDacl`/`SetSacl`/`SetOwner`/`SetGroup` calls pass `defaulted = 0` (`present = 1` for DACL/SACL).**

### `NT-BATCH85-0002` — `0x7958f4` (`sub_1407958f4`, `PAGE`, 1097 B `.pdata`, `argc = 5` **`GT4`**)
- **Purpose:** Builds a length-limited canonical Huffman code table from symbol frequencies using a 3-pass LSD radix sort, two-queue tree construction, iterative frequency halving when depth exceeds `max_bits`, total encoded bit-length calculation, and bit-reversed canonical code packing.
- **Signature:** `fn(work: *mut HuffWork, freqs: *const u32, num_syms: u32, max_bits: u32, out_codes: *mut u32) -> u32`
- **Workspace layout (`HuffWork`, `0x97e0` bytes, zeroed via `H01` `memset`):**
  - `+0x0000`: node array (stride `0x18`: `+0x00: u32 weight`, `+0x08: *mut Node left / u32 depth`, `+0x10: u16 sym / *mut Node right`). Active leaves occupy slots `0..k`; internal nodes are appended starting at slot `k`.
  - `+0x8418`: `u16` histogram / prefix-sum bucket 0 (257 entries), reused as DFS parent stack (`+0x8418`, stride 16 B) and depth stack (`+0x8420`).
  - `+0x861a`: bucket 1 (257 entries); `+0x881c`: bucket 2 (257 entries).
  - `+0x8a1e`, `+0x8f9e`: `u16` radix-sort scratch index arrays.
  - `+0x9520`: `[u8; num_syms]` — resulting code bit lengths.
- **Behavior:**
  1. Zero `0x97e0` bytes of `work` via `H01(work, 0, 0x97e0)`.
  2. Collect all symbols `i` in `0..num_syms` with `freqs[i] != 0` into leaf nodes `0..k`, counting byte histograms for bytes `0`, `1`, and `2` of `freqs[i]`.
  3. **Zero active symbols (`k == 0`):** return `0`.
  4. **Single active symbol (`k == 1`, `QUIRK-BATCH85-0001`):** store `out_codes[sym] = 1` (literal `1`, representing length 1, code 0) and return `freqs[sym]`.
  5. Compute exclusive/inclusive prefix sums for the 3 byte histograms and perform a stable 3-pass LSD radix sort (bytes 0, 1, 2) placing sorted active leaves in `nodes[0..k]` by ascending frequency. *(Frequencies must be `< 2^24` for full sort order; upper byte `[31:24]` is ignored.)*
  6. **Build & enforce `max_bits`:**
     - Using the sorted leaf queue `[0..k)` and growing internal-node queue `[k..end)`, repeatedly merge the two minimum-weight heads into a new internal node at `end++`. Ties prefer the leaf queue over the internal queue (`internal.weight < leaf.weight` picks internal, else leaf).
     - Iteratively walk the tree from root to record each leaf's depth in `work[0x9520 + sym]` and also store leaf depths in `leaf.u32[+0x08]`.
     - Read `max_len = nodes[0].u32[+0x08]` (depth of smallest-frequency leaf). If `max_len > max_bits`: replace each leaf weight `w` with `(w + 1) >> 1`, zero `left/right` (`+0x08`), and repeat step 6 without re-sorting.
  7. Compute `min_len = nodes[k - 1].u32[+0x08]` and `total_bits = sum(lengths[i] * freqs[i])` (`u32` wrapping).
  8. Assign canonical codes in increasing length order `L = min_len..=max_len`, scanning `i = 0..num_syms`: for each symbol with `lengths[i] == L`, bit-reverse the low `L` bits of running `code` using the 256-byte bit-reversal table at `0x0034880`, store `out_codes[i] = (rev_code << 5) | (L & 0x1F)`, and increment `code`. After each length `L`, shift `code <<= 1`.
  9. Return `total_bits`.

### `NT-BATCH85-0003` — `0x83d358` (`sub_14083d358`, `PAGE`, 926 B `.pdata`, `argc = 3`)
- **Purpose:** Computes the size of or serializes a `0xA8`-byte (168-byte) header plus up to 7 optional variable-length trailing buffers into a single contiguous, 8-byte-aligned self-relative block (magic/version `0x400`).
- **Signature:** `fn(src: *const SelfRelSrc, dst: *mut u8, dst_len: *mut u32) -> NTSTATUS`
- **Validation order:**
  1. Require `src != NULL` and `dst_len != NULL`; else return `STATUS_INVALID_PARAMETER (0xC000000D)`.
  2. If `*dst_len != 0`, require `dst != NULL`; else `0xC000000D`. If `*dst_len == 0`, require `dst == NULL`; else `0xC000000D`.
  3. Start `need = 0xA8`. For each of the 7 optional sub-buffers below, if present (non-NULL pointer; for inline descriptors also non-zero length), add its `u32` length with unsigned overflow check (returning `0xC000000D` on carry) and align up `(need + 7) & ~7`:
     - Ptr at `src+0x18` (length at `*ptr`)
     - Ptr at `src+0x20` (length at `*ptr`)
     - Ptr at `src+0x28` (length at `*ptr`)
     - Ptr at `src+0x38` (length at `*ptr`)
     - Inline `{ ptr: src+0x80, len: src+0x94 }`
     - Inline `{ ptr: src+0x98, len: src+0xa0 }`
     - Inline `{ ptr: src+0x88, len: src+0x90 }`
  4. If `*dst_len == 0` (query mode): write `*dst_len = need`, return `STATUS_SUCCESS (0)`.
  5. If `*dst_len < need`: write `*dst_len = need`, return `STATUS_BUFFER_TOO_SMALL (0xC0000023)`.
- **Serialization pass:**
  1. Zero `*dst_len` bytes of `dst` via `H01` (`memset`).
  2. Copy `0xA8` bytes from `src` to `dst`.
  3. Copy each present sub-buffer sequentially at 8-byte-aligned offset `off` (starting at `0xA8`) via `memmove` (`0x6c3640`), replacing the corresponding pointer field in `dst` with relative offset `off` (and clearing embedded link pointers: `+0x10 = 0` for slot `0x18`; `+0x10 = 0, +0x18 = 0` for slot `0x20`; `+0x08 = 0` for slot `0x28`).
  4. Clear `dst` qword fields at `+0x30, +0x40, +0x50, +0x58, +0x60, +0x68` to `0`, write `dst.u32[+0x00] = 0x400`, store `*dst_len = need`, and return `STATUS_SUCCESS (0)`.

### `NT-BATCH85-0004` — `0x731288` (`sub_140731288`, `PAGE`, 684 B `.pdata`, `argc = 4`)
- **Purpose:** Initializes or appends strings to a double-NUL-terminated `REG_MULTI_SZ` stored in a `UNICODE_STRING`, optionally deduplicating entries case-insensitively via `H02` (`0x4c5490`).
- **Signature:** `fn(target: *mut UNICODE_STRING, single: *const UNICODE_STRING, multi: *const UNICODE_STRING, allow_dups: u8) -> NTSTATUS`
- **Behavior:**
  1. **When `target.Buffer == NULL`:**
     - If `single != NULL`: require `single.Length + 4 <= 0xFFFE` (else `STATUS_BUFFER_OVERFLOW`, `0x80000005`). Allocate `single.Length + 4` bytes via `ExAllocatePool2(0x100, sz, 'Strg')` (else `STATUS_INSUFFICIENT_RESOURCES`, `0xC000009A`). Copy `single.Length` bytes if non-zero and append a NUL terminator (`+2`), then append the final list NUL terminator (`+2`). Set `target.MaximumLength = target.Length`.
     - Else if `multi != NULL`: deep-copy `multi` into `target` via `H03` (`0x4ce204`); return `0xC000009A` if `H03` returns `false`.
     - Else return `STATUS_INVALID_PARAMETER (0xC000000D)`.
  2. **When `target.Buffer != NULL`:**
     - Compute `base_len = max(target.Length, 2)`.
     - If `single != NULL`: `total = base_len + single.Length + 2`.
     - Else if `multi != NULL`: `total = base_len + multi.Length - (target.Length != 0 ? 2 : 0)`.
     - Else return `STATUS_INVALID_PARAMETER (0xC000000D)`.
     - If `total > 0xFFFE`: return `STATUS_BUFFER_OVERFLOW (0x80000005)`.
     - Allocate `new_buf = ExAllocatePool2(0x100, total, 'Strg')` (else `0xC000009A`).
     - If `target.Length > 2`: copy existing bytes via `memmove` and set write offset `pos = target.Length - 2`; else `pos = 0`.
     - If `single != NULL`: if `allow_dups != 0` or `H02(target.Buffer, single.Buffer) == NULL`, copy `single` and append NUL (`+2`).
     - Else (`multi != NULL`): if `allow_dups != 0`, copy `multi.Buffer` (`multi.Length` bytes) and advance `pos += multi.Length - 2`; else iterate each NUL-terminated element of `multi.Buffer`, skipping any element matched by `H02(target.Buffer, elem)`, copying unique elements (including their NUL).
     - Append final trailing NUL (`pos += 2`), free old `target` via `RtlFreeUnicodeString` (`0x9d1dc0`), install `(pos, pos, new_buf)` into `target`, and return `STATUS_SUCCESS (0)`.

### `NT-BATCH85-0005` — `0xc26488` (`sub_140c26488`, `INIT`, 678 B `.pdata`, `argc = 3`)
- **Purpose:** Lexical tokenizer for INI/INF-style configuration buffers supporting `#`/`;` comments, `^Z` (`0x1A`) EOF, single-character punctuation tokens, backslash line continuations, double-quoted strings (NUL-terminated in place), and heap-allocated unquoted tokens.
- **Signature:** `fn(cursor: *mut *mut u8, end: *const u8, out_tok: *mut Token24)`
- **Token layout (`Token24`):** `+0x00: u32 kind`, `+0x08: *mut u8 text`, `+0x10: u8 allocated`.
- **Token kinds:** `0` = EOF (at `end` or `0x1A`), `1` = newline (`\n`), `2` = `]`, `3` = `,`, `4` = string/identifier, `5` = `[`, `6` = `=`, `7` = syntax error (unterminated quote, unexpected `\` EOF, or empty token), `8` = allocation failure/overflow.
- **Behavior:**
  1. Clear `out_tok.text = NULL`, `out_tok.allocated = 0`.
  2. Loop from `p = *cursor`: skip horizontal whitespace (`isspace(*p)` except `\n`). If at `end`, emit kind `0`. If `*p` is `#` or `;`, skip until `\n` or `end`. If at `end` or `*p == 0x1A`, emit kind `0`.
  3. Dispatch `*p`: `\n` -> kind `1`; `]` -> kind `2`; `[` -> kind `5`; `=` -> kind `6`; `,` -> kind `3` (advancing `p` by 1).
  4. `"` (quoted string): scan forward until matching any byte in `0xc7f98e` (`"\"\n\x0c\x0b\r"`) or `end`. If stopped on `"`, overwrite `"` with `\0`, emit kind `4` with `text = start + 1`, `allocated = 0`, `*cursor = stop + 1`. Otherwise emit kind `7` (`*cursor = stop`).
  5. `\` (line continuation): skip whitespace (stopping at `\n`); if `#`/`;`, skip to `\n`. If at `\n`, advance `*cursor = nl + 1` and restart loop from step 2. If at `end`, emit kind `7`. Otherwise fall through to unquoted token.
  6. Unquoted token: scan forward until any byte in `0xc7f988` (`"[]=,\t \"\n\x0c\x0b\r"`) or `end`. If length is `0`, emit kind `7` (`*cursor = stop + 1`). If `len + 1` overflows `u32` or `ExAllocatePool2(0x100, len + 1, 'CMpi')` returns `NULL`, emit kind `8`. Otherwise copy via `strncpy_s`, append `\0`, emit kind `4`, `text = buf`, `allocated = 1`, `*cursor = p`.

### `NT-BATCH85-0006` — `0x5a4900` (`sub_1405a4900`, `.text`, 609 B `.pdata`, `argc = 4`)
- **Purpose:** Safe bounded copy of a NUL-terminated UTF-16LE string into a `UNICODE_STRING` buffer with `STRSAFE_FILL_ON_FAILURE` / `STRSAFE_IGNORE_NULLS` / `STRSAFE_NO_TRUNCATION` flag semantics.
- **Signature:** `fn(dst: *mut UNICODE_STRING, src: *const u16, out_rem: *mut UNICODE_STRING, flags: u32) -> NTSTATUS`
- **Validation order:**
  1. If `dst == NULL` and `(flags & 0x100) == 0`: caller faults (matches `STRSAFE_IGNORE_NULLS` omission). If `dst != NULL`: require `Length` even, `MaximumLength` even, `Length <= MaximumLength <= 0xFFFE`, and if `Buffer == NULL` then `Length == 0 && MaximumLength == 0`; else return `STATUS_INVALID_PARAMETER (0xC000000D)`.
  2. If `(flags & 0x100) != 0 && src == NULL`: substitute empty string `0x6c5cc0` (`L""`).
  3. If `(flags & 0xFFFFE000) != 0`: set status `0xC000000D`.
  4. Else copy up to `min(dst.MaximumLength / 2, 0x7FFF)` non-NUL `u16` units from `src` to `dst.Buffer`. If source did not terminate within the limit, set status `STATUS_BUFFER_OVERFLOW (0x80000005)`. On success with `(flags & 0x200) != 0`, fill remaining destination words with byte `flags as u8` via `H01` (`memset`).
  5. On failure with `(flags & 0x1C00) != 0` and non-zero destination capacity: apply fill (`0x400`: `memset` with `flags as u8`), `0x800` (set remaining to full capacity, `written = 0`), or `0x1000` (reset remaining to full buffer, `written = 0`).
  6. Update `dst.Length = written * 2` if `dst != NULL`. If `out_rem != NULL` and (`status >= 0` or `status == 0x80000005`), populate `out_rem = { 0, rem_cch * 2, rem_ptr }`. Return `status`.

### `NT-BATCH85-0007` — `0x53c0ec` (`sub_14053c0ec`, `.text`, 606 B `.pdata`, `argc = 0`)
- **Purpose:** Evaluates an ordered table of ACPI/HAL device descriptors via `sub_1405483a0` gated by platform flags `0xfc1510`, `0xfc1511`, `0xfc3738`, and sentinel pointer `0xe03b00 != 0x00071f0`, returning the first matching entry whose `u32[+0xE0]` has bits `0x50` set and bit `0x20` set (`NULL` otherwise).
- **Signature:** `fn() -> *const AcpiEntry`
- **Probe sequence (stops at first match; entries 5..9 additionally require `entry.u64[+0xC0] >= 0x7D0`):**
  1. If `0xfc1511 != 0 && 0xfc1510 != 0 && 0xfc3738 == 0`: probe `(0xB, 0x220, 0, 0x50, 0)`.
  2. If `0xfc3738 == 0`: probe `(0x8, 0x60, 0x6000, 0xF00, 0)`.
  3. Always: probe `(0xB, 0x220, 0, 0x50, 0)`.
  4. If `0xfc3738 == 0 && 0xfc1511 == 0 && g_e03b00 != 0x00071f0`: probe `(0, 0x21, 0x6000, 0xF00, 0)`.
  5. Always: probe `(3, 0x160, 0, 0, 0)`, `(3, 0x30, 0, 0x100, 0)`, `(3, 0x60, 0, 0xF00, 0)`, `(3, 0x30, 0, 0xF00, 0)`.
  6. Always (requiring `entry.u64[+0xC0] >= 0x7D0`): probe `(0, 0x8060, 0x6000, 0xF00, 0)`, `(0, 0x8030, 0x6000, 0xF00, 0)`, `(0, 0x260, 0xE000, 0, 0)`, `(0, 0x60, 0xE000, 0xF00, 0)`, `(0, 0x30, 0xE000, 0xF00, 0)`.
- **Match acceptance rule:** If `entry != NULL` and `(entry.u32[+0xE0] & 0x50) != 0` and `(entry.u32[+0xE0] & 0x20) != 0`, return `entry`; else return `NULL`.

### `NT-BATCH85-0008` — `0xc5adf0` (`sub_140c5adf0`, `INIT`, 583 B `.pdata`, `argc = 4`)
- **Purpose:** Reads a registry value's data payload from the boot hive at `0x100d5d0` (handling inline small values, direct cells, and big-data `db` fragmented cells of `0x3FD8`-byte chunks).
- **Signature:** `fn(unused: *const u8, val_node: *const CmKeyValue, out_buf: *mut u8, max_len: u32) -> bool`
- **Behavior:**
  1. Read `raw_len = val_node.u32[+0x04]`. If the inline bit (`0x80000000`) is set, copy `max_len` bytes from `val_node + 0x08` into `out_buf` via `memmove` and return `true`.
  2. Otherwise, choose cell map/release pair based on `g_hive_flags (0x100d65c) & 1` (`flat`: `0x85d200`/`0x8651c0`, `paged`: `0x85d250`/`0x85e4e0`).
  3. **Big-data path** (`g_hive_version (0x100d6ac) >= 4` and `0x3FD9 <= raw_len <= 0x7FFFFFFF`): map header cell `val_node.u32[+0x08]`, map its chunk-list cell `hdr.u32[+0x04]`, copy up to `min(raw_len, max_len)` bytes across `hdr.u16[+0x02]` chunks of at most `0x3FD8` bytes each, release every mapped cell in reverse order, and return `false` if any map returned `NULL`.
  4. **Single-cell path:** map `val_node.u32[+0x08]`; if non-NULL, copy `max_len` bytes into `out_buf`, release cell, and return `true`; else return `false`.

### `NT-BATCH85-0009` — `0x666760` (`sub_140666760`, `.text`, 571 B `.pdata`, `argc = 5` **`GT4`**)
- **Purpose:** Parses a synthetic/Hyper-V descriptor packet into `SynthInfo` according to `info_class` (`1..=6`), validating packet header bytes via `H04` (`0x666fa4`).
- **Signature:** `fn(ctx: *const SynthCtx, pkt: *const SynthPacket, info_class: u32, buf_len: u32, out: *mut SynthInfo) -> NTSTATUS`
- **Class table:**
  - `1`: Validate `pkt` via `H04`. If `NT_SUCCESS` or `STATUS_BUFFER_TOO_SMALL (0xC0000023)`, recursively invoke self for classes `2..=6`, returning the `H04` status.
  - `2`: Require `ctx.u8[+0x07] == 0x42` (else `0xC000000D`). Call `H04`; on success or `0xC0000023`, store `out.u32[+0x00] = pkt.u32[+0x04]` and return `STATUS_SUCCESS`.
  - `3`: If `out.u32[+0x18] != 0 && out.u64[+0x10] == 0`, return `0xC000000D`. If `buf_len < 0x400`, store `out.u32[+0x18] = 0x400` and return `STATUS_BUFFER_TOO_SMALL (0xC0000023)`. Require `ctx.u8[+0x07] == 0x43` (else `STATUS_NOT_SUPPORTED`, `0xC00000BB`). Copy `0x400` bytes from `*(ctx + 0x28) + 0x120` to `out.u64[+0x10]`, set `out.u32[+0x18] = 0x400`, return `0`.
  - `4`: Require `ctx.u8[+0x07]` in `{0x01, 0x04..=0x43, 0x45..=0xFF}` (else `0xC000000D`). Call `H04`; copy `pkt.u32[+0x20]` to `out.u32[+0x04]`.
  - `5`: Require `(ctx.u8[+0x07] & 0xFD) != 0` (else `0xC000000D`). Call `H04`; copy `pkt.u8[+0x1C]` to `out.u8[+0x08]`.
  - `6`: Require `ctx.u8[+0x07] == 0x01` or `(ctx.u8[+0x07] & 0xFC) != 0` (else `0xC000000D`). Call `H04`; copy `pkt.u32[+0x18]` to `out.u32[+0x0C]`.
  - Any other `info_class`: return `STATUS_NOT_SUPPORTED (0xC00000BB)`.

### `NT-BATCH85-0010` — `0xc586a8` (`sub_140c586a8`, `INIT`, 570 B `.pdata`, `argc = 0`)
- **Purpose:** Calls `RtlInitUnicodeString` (`0x431490`) to populate 26 named registry-path global `UNICODE_STRING` structures and the 42-entry `UNICODE_STRING` array at `0xfdabf0` from `0xb4b7f0`.
- **Signature:** `fn()`
- **Named pairs (destination RVA <- UTF-16LE literal RVA):**
  `0xfd9f88 <- 0xb55748` (`\\REGISTRY`), `0xfd9dd0 <- 0xb55878` (`\\REGISTRY\\MACHINE`), `0xfda3b8 <- 0xb55840` (`...\\HARDWARE`), `0xfda3c8 <- 0xb557f0` (`...\\HARDWARE\\DESCRIPTION`), `0xfd9de0 <- 0xb55790` (`...\\DESCRIPTION\\SYSTEM`), `0xfda368 <- 0xb55560` (`...\\DEVICEMAP`), `0xfda018 <- 0xb55510` (`...\\RESOURCEMAP`), `0xfda538 <- 0xb554c0` (`...\\OWNERMAP`), `0xfda0c8 <- 0xb55488` (`...\\MACHINE\\SYSTEM`), `0xfd9ef0 <- 0xb556f0` (`...\\CURRENTCONTROLSET`), `0xfda358 <- 0xb55ab8` (`\\REGISTRY\\USER`), `0xfda3a8 <- 0xb55a98` (`\\REGISTRY\\WC`), `0xfda398 <- 0xb55a80` (`\\REGISTRY\\A`), `0xfda0a8 <- 0xb55a70` (`SYSTEM`), `0xfda518 <- 0xb55690` (`...\\ENUM`), `0xfda528 <- 0xb55620` (`...\\ENUM\\ROOT`), `0xfd9d20 <- 0xb555b0` (`...\\SERVICES`), `0xfda4f8 <- 0xb551f0` (`...\\HARDWARE PROFILES\\CURRENT`), `0xfda508 <- 0xb55170` (`...\\CONTROL\\CLASS`), `0xfda098 <- 0xb550f0` (`...\\CONTROL\\SAFEBOOT`), `0xfd9fa8 <- 0xb55040` (`...\\CONTROL\\SESSION MANAGER\\MEMORY MANAGEMENT`), `0xfda0b8 <- 0xb55410` (`...\\CONTROL\\BOOTLOG`), `0xfda3d8 <- 0xb55390` (`...\\SERVICES\\EVENTLOG`), `0xfd9bf8 <- 0xb55a00` (`SymbolicLinkValue`), `0xfda378 <- 0xb55ad8` (`CONTROLSET001\\SERVICES\\MPSSVC`), `0xfda388 <- 0xb559e8` (`Registry`).
- **42-entry array (`0xfdabf0[0..42]` from pointer array `0xb4b7f0`):** `"System"`, `"CentralProcessor"`, `"FloatingPointProcessor"`, `"PrimaryICache"`, `"PrimaryDCache"`, `"SecondaryICache"`, `"SecondaryDCache"`, `"SecondaryCache"`, `"EisaAdapter"`, `"TcAdapter"`, `"ScsiAdapter"`, `"DtiAdapter"`, `"MultifunctionAdapter"`, `"DiskController"`, `"TapeController"`, `"CdRomController"`, `"WormController"`, `"SerialController"`, `"NetworkController"`, `"DisplayController"`, `"ParallelController"`, `"PointerController"`, `"KeyboardController"`, `"AudioController"`, `"OtherController"`, `"DiskPeripheral"`, `"FloppyDiskPeripheral"`, `"TapePeripheral"`, `"ModemPeripheral"`, `"MonitorPeripheral"`, `"PrinterPeripheral"`, `"PointerPeripheral"`, `"KeyboardPeripheral"`, `"TerminalPeripheral"`, `"OtherPeripheral"`, `"LinePeripheral"`, `"NetworkPeripheral"`, `"SystemMemory"`, `"DockingInformation"`, `"RealModeIrqRoutingTable"`, `"RealModePCIEnumeration"`, `"Undefined"`.

### `NT-BATCH85-0011` — `0x7b178c` (`sub_1407b178c`, `PAGE`, 507 B `.pdata`, `argc = 2`)
- **Purpose:** Walks raw SMBIOS tables for types `0` (BIOS), `1` (System), `2` (Baseboard), and `4` (Processor), sanitizing specific string-index fields in place with `'_'` characters via `H06` (`0x7b1704`) and `H05` (`0x7b1680`).
- **Signature:** `fn(buf: *mut u8, buf_len: u32)`
- **Behavior:** If `buf == NULL || buf_len == 0`, return immediately. Enumerate tables sequentially by type using `H06(type, idx, &tbl, &tbl_len, buf, buf_len)` until `H06` returns negative:
  - Type `0` (at most `idx = 0`): sanitize string indices at offsets `0x04` (if `hdr_len > 4`) and `0x05` (if `hdr_len > 5`).
  - Type `1` (at most `idx = 0`): sanitize offsets `0x04` (`>4`), `0x05` (`>5`), and `0x1A` (`>0x1A`) **else** `0x19` (`>0x19`).
  - Type `2` (all instances): sanitize offsets `0x04` (`>4`) and `0x05` (`>5`).
  - Type `4` (all instances): sanitize offsets `0x07` (`>7`) and `0x10` (`>0x10`).

### `NT-BATCH85-0012` — `0xc38e68` (`sub_140c38e68`, `INIT`, 472 B `.pdata`, `argc = 6` **`GT4`**)
- **Purpose:** Initial greedy node-to-group placement routine (companion immediately preceding `NT-BATCH84-0001` `0xc39048`).
- **Signature:** `fn(nodes: *const *mut Node8, unused_dx: u16, direct_limit: u16, allow_evict: u8, weights: *mut u32, group_counts: *mut u16) -> bool`
- **Node layout (`Node8`):** `+0x00: u16 prio`, `+0x04: u8 cost`, `+0x05: u8 flags` (`0x01` = assigned, `0x04` = required), `+0x06: u16 group_id`.
- **Behavior:**
  1. Initialize `weights[0..32] = g_fc5044` (`0x40`), `group_counts[0..32] = 0`. Reset every node `0..g_entry_count (0xf21130)` to `group_id = 0xFFFF`, `flags &= ~1`.
  2. For each node `i = 0..g_entry_count` with `(flags & 4) != 0`:
     - If `i < direct_limit`: assign directly to group `i`, set `flags |= 1`, `group_counts[i]++`, `weights[i] -= cost`.
     - Else scan `g = 0..direct_limit` with `weights[g] >= cost` choosing the group with smallest `group_counts[g]` (strict `<` tie-break). If found, assign to that group.
     - Else if `allow_evict == 0`, return `false`.
     - Else if `node.prio == 0`, unassign the most recent assigned node scanning backwards from `i` (returning its count and weight).
  3. Return `true`.

### `NT-BATCH85-0013` — `0x7923fc` (`sub_1407923fc`, `PAGE`, 443 B `.pdata`, `argc = 4`)
- **Purpose:** Validates and unpacks a binary Unicode normalization table (`norm*.nls` format) into a `0x78`-byte `NormTables` descriptor.
- **Signature:** `fn(flags: u32, raw: *const u8, byte_len: usize, out: *mut NormTables) -> NTSTATUS`
- **Behavior:**
  1. Zero `0x78` bytes of `out` via `H01` (`memset`).
  2. Let `wc_len = byte_len >> 1`. Validate all 8 `u16` word offsets at `raw + 0x34, 0x36, 0x38, 0x3A, 0x3C, 0x3E, 0x40, 0x42` are `<= wc_len` and `(w38 - w36) == 0x1100`; else return `STATUS_FILE_INVALID (0xC0000098)`.
  3. Populate `out`: `+0x08 = raw`, `+0x10 = byte_len`, `+0x00 = w28`, `+0x18 = w2a`, `+0x1c = w2c`, `+0x20 = raw + 2*w36`, `+0x28 = raw + 2*w38`, `+0x30 = raw + 2*w34`, `+0x38 = w2e`, `+0x40 = raw + 2*w3a`, `+0x48 = raw + 2*w3c`, `+0x50 = raw + 2*w3e`, `+0x58 = w30`. If `w30 == 0`: set `out.u8[+0x70] = 1`, `+0x60 = NULL`, `+0x68 = NULL`; else set `+0x70 = 0`, `+0x60 = raw + 2*w40`, `+0x68 = raw + 2*w42`.
  4. Initialize `out[0x72..0x77]` to `0xFF`, scan the monotonically non-decreasing byte sequence starting at `out+0x30`, recording first index of bytes `0xD8` (`+0x72`), `0xDC` (`+0x73`), `0xDD` (`+0x74`), `0xE6` (`+0x75`), and `0xE7` (`+0x76`) until a byte decreases.
  5. Set `out.u8[+0x71] = (~(flags >> 8)) & 1` and return `STATUS_SUCCESS (0)`.

### `NT-BATCH85-0014` — `0xc66130` (`sub_140c66130`, `INIT`, 381 B `.pdata`, `argc = 1`)
- **Purpose:** Initializes global policy word `0xfc6ac8` and companion bytes from loader block options and preset globals.
- **Signature:** `fn(loader_block: *const LoaderBlock)`
- **Behavior:**
  1. Insert low 2 bits of `0xfc6e98` into `0xfc6ac8` bits `[22:21]`. Update `0xe2eec4` (`0` -> `1`, `1` -> `0`, `2` -> `0x100`, `3` -> `1`). If `0xef0218 > 0`, set `0xe01303 = 4`, `0xe2dcc0 = 1u64 << (n - 1)`, `0xe01302 = n - 1`.
  2. Clear bit 26 and set bit 27 of `0xfc6ac8`. Apply `0xe66920` (`1` -> set bit 25; `2` -> clear bits 26..27).
  3. If `strstr(loader_block.u64[+0xD8], "NOACCESSBITREPLACEMENT") != NULL`, clear bits 26..27 of `0xfc6ac8`.
  4. Store `0xe2dc09 = match(bits[27:26]) { 0 => 0, 1 => 1, 2 => -1, _ => 0 }`.
  5. Copy `0xfc6b70` capability bits: bit 21 -> bit 8 (else bit 24 -> bit 9); bit 46 -> bit 24. Store updated `0xfc6ac8`.

### `NT-BATCH85-0015` — `0x771800` (`sub_140771800`, `PAGE`, 368 B `.pdata`, `argc = 2`)
- **Purpose:** Registers a global processor-telemetry callback/table descriptor once per boot, tagging matching processor records.
- **Signature:** `fn(unused: u64, reg: *const RegDesc) -> NTSTATUS`
- **Validation order:**
  1. If `reg == NULL`, return `STATUS_SUCCESS (0)` (no-op).
  2. Require `0xfc6ad4 != 0`, `0xfc5003 == 1`, and non-NULL `reg+0x20`, `+0x08`, `+0x28`, `+0x30`; else `0xC000000D`.
  3. Require `0xfc6e50 == 0`, `0xf0a830 == 0`, `0xf0a838 == 0`; else `STATUS_CONFLICTING_ADDRESSES (0xC00000D0)`.
  4. Require `reg.u32[+0x10] <= KeQueryMaximumProcessorCountEx(0xFFFF)`; else `0xC000000D`.
- **Commit:** For each `i = 0..reg.u32[+0x10]`, locate processor `p` via `sub_140341fa0(p)` where `prcb.u32[+0xD4] == reg.u32_arr[+0x20][i]`; if found, write `prcb.u16[+0x8A4E] = i` and `prcb.u16[+0x8A4A] = (i * reg.u16[+0x14]) as u16`. Publish `0xfc6e50 = reg+0x08`, `0xf0a848 = reg+0x00`, `0xf0a830 = reg+0x28`, `0xf0a838 = reg+0x30`, `0xfc6c6c = reg+0x18`. Return `STATUS_SUCCESS (0)`.

### `NT-BATCH85-0016` — `0xa37ba8` (`sub_140a37ba8`, `PAGE`, 366 B `.pdata`, `argc = 3`)
- **Purpose:** Extracts selected 32-bit zero-extended or 64-bit register fields from a trap/context frame into a zeroed `0x60`-byte output buffer.
- **Signature:** `fn(out: *mut u64, flags: u32, frame: *const u8) -> u32`
- **Behavior:** Zero `0x60` bytes of `out` via `H01` (`memset`), set `mask = 0`:
  - If `(flags & 0x10001) == 0x10001`: `mask |= 1`; copy `u32` (zero-extended) from `frame+0xB8 -> out+0x00`, `+0xC4 -> +0x08`, `+0xB4 -> +0x18`.
  - If `(flags & 0x10002) == 0x10002`: `mask |= 2`; copy `u32` from `+0xB0 -> +0x20`, `+0xAC -> +0x28`, `+0xA8 -> +0x30`, `+0xA4 -> +0x38`, `+0xA0 -> +0x40`, `+0x9C -> +0x48`; zero `out+0x50..0x60`.
  - If `(flags & 0x100001) == 0x100001`: `mask |= 1`; copy `u64` from `+0xF8 -> +0x00`, `+0x98 -> +0x08`; zero `out+0x10`.
  - If `(flags & 0x100002) == 0x100002`: `mask |= 2`; copy `u64` from `+0xA0 -> +0x18`, `+0x78 -> +0x20`, `+0x80 -> +0x28`, `+0x88 -> +0x30`, `+0x90 -> +0x38`, `+0xA8 -> +0x40`, `+0xB0 -> +0x48`, `+0xB8 -> +0x50`, `+0xC0 -> +0x58`.
  - Return `mask` (`u16` zero-extended).

### `NT-BATCH85-0017` — `0xc362b8` (`sub_140c362b8`, `INIT`, 354 B `.pdata`, `argc = 0`)
- **Purpose:** Clamps and normalizes the global threshold configuration block (`0xfc5024..0xfc5048`), invokes `H07` (`0xc36750`) to derive auto-computed values, and publishes `0xfc53d4 = 0xfc5048 >> 3`.
- **Signature:** `fn()`
- **Behavior:**
  1. If `1 <= g_fc502c <= 1999`, clamp to `2000` (`0x7D0`). If `1 <= g_fc5030 <= 19`, clamp to `20` (`0x14`).
  2. If `g_fc503c != 0`, clamp to `[20, g_fc5030]` (ignoring upper bound if `0`).
  3. If `g_fc5040 != 0`, clamp to `[2000, g_fc502c]` (ignoring upper bound if `0`).
  4. If `1 <= g_fc5028 <= 0xFFFFFFFD`, cap at `g_fc503c` (or `g_fc5030` if `0`). Same for `g_fc5024` against `g_fc5040`/`g_fc502c`.
  5. Call `H07()` (`0xc36750`).
  6. Normalize remaining `-1` sentinels: `0xfc5028`, `0xfc5024` -> `0`. For `0xfc5048`: if `-1`, set `0x41000` if `(0xfc5028 | 0xfc5024) != 0`, else `0`; else if `1 <= val <= 0x1FFF`, clamp to `0x2000`. Write `0xfc53d4 = 0xfc5048 >> 3`.

### `NT-BATCH85-0018` — `0x5bbc30` (`sub_1405bbc30`, `.text`, 349 B `.pdata`, `argc = 3`)
- **Purpose:** Assigns group/number/bit fields and bidirectional lookup tables (`0xf22ad0`, `0xf22ad8`) for a logical processor, then ORs its mask into the matched node's 7×2 affinity matrix.
- **Signature:** `fn(prcb: *mut PrcbDesc, proc_num: *const ProcNumber, is_smt_only: u32)`
- **Behavior:**
  1. Call `H08(proc_num, NULL, NULL, &node_ptr)` (`0x5bc0d8`); store `prcb.u64[+0xC0] = node_ptr`.
  2. Copy `group = proc_num.u8[+0x00] -> prcb.u8[+0xD0]`, `num = proc_num.u8[+0x02] -> prcb.u8[+0xD1]`, `mask = 1u64 << num -> prcb.u64[+0xC8]`.
  3. Set `prcb.u8[+0x04]`: if `0xfc6b32 != 0`, clamp `prcb.u32[+0x24]` to `0xFF`; else if `group == 0`, use `num`; else `num % KeQueryActiveProcessorCountEx(0)`.
  4. Write `idx = prcb.u32[+0x24]`, `key = (group << 6) | num`: `g_f22ad0[idx] = key`, `g_f22ad8[key] = idx`.
  5. For `r = 0..7`, `c = 0..2`, `k = 0..node.u8[+0xB9]`: let `slot = node.u64[+0xC0] + 24 * (((c + 2*r) * node.u8[+0xB9]) + k)`. Always OR `mask` into `slot[+0x10]`; if `is_smt_only == 0`, also OR `mask` into `slot[+0x00]` and `slot[+0x08]`.

### `NT-BATCH85-0019` — `0x5a24a0` (`sub_1405a24a0`, `.text`, 349 B `.pdata`, `argc = 3`)
- **Purpose:** Serializes a trace/dump header (`0x1058` bytes) followed by two global blobs (`0xe661e8`/`0xe661f0` and `0xe661e0`/`0xe661dc`) into a caller buffer.
- **Signature:** `fn(src: *const u8, dst: *mut u8, dst_len: u32) -> NTSTATUS`
- **Behavior:** Require `0xe661c4 != 0`, `dst_len >= 0xe66210`, and `dst_len >= 0x1058 + g_e661f0 + g_e661dc`; else return `STATUS_INVALID_PARAMETER (0xC000000D)`. Zero `dst[0..dst_len]` via `H01` (`memset`). Set `dst.u32[+0x08] = 1`, `+0x0C = g_e66210`, copy fields from `src` (`+0x00, +0x04, +0x30, +0x38, +0xF98`), round `src.u64[+0xFA0] + dst_len` up to 4 KiB into `dst.u64[+0xFA0]`, copy `src.u32[+0x1050] | 0x100` to `dst.u32[+0x1050]`, zero `dst+0x40..0x60`. Copy blob 1 at offset `0x1058` (recording `+0x14 = 0x1058`, `+0x10 = len1`), blob 2 at offset `0x1058 + len1` (recording `+0x1C`, `+0x18`), and copy globals `0xe66208 -> +0x20`, `0xe6620c -> +0x24`, `0xe661f4 -> +0x28`. Return `STATUS_SUCCESS (0)`.

### `NT-BATCH85-0020` — `0xc6b698` (`sub_140c6b698`, `INIT`, 339 B `.pdata`, `argc = 5` **`GT4`**)
- **Purpose:** Validates a version-6 descriptor block and populates a `0x90`-byte `DescInfo90` output record along with payload/aux pointers and empty-mode flag.
- **Signature:** `fn(hdr: *const DescHeader, out_info: *mut DescInfo90, out_payload: *mut *const u8, out_is_empty: *mut u8, out_aux: *mut *const u8) -> NTSTATUS`
- **Validation order (any failure returns `STATUS_INVALID_PARAMETER`, `0xC000000D`):**
  1. Require all 4 pointer args `hdr`, `out_info`, `out_payload`, `out_aux` non-NULL.
  2. Require `hdr.u32[+0x04] == 6`, `hdr.u32[+0x24] == 6`, `hdr.u32[+0x0C] >= 0x5C`, `hdr.u32[+0x0C] >= hdr.u32[+0x44] + 0x38` (32-bit add), `hdr.u32[+0x3C] == 0`, `hdr.u32[+0x4C] == 5`, `hdr.u32[+0x58] == 5`.
  3. Let `body = hdr + 0x5C`, `data = body + 0x10`.
     - If `body.u32[+0x00] == 0 && data.u32[+0x00] == 3`: zero `out_info` (`0x90` B), set `*out_payload = NULL`, `is_empty = 1`.
     - Else require `body.u32[+0x00] == 6` and `body.u32[+0x20] == 0`: zero `out_info` (`0x90` B), write `out_info.u32[+0x18] = hdr.u32[+0x00]`. If `body.u32[+0x24] == 1`, write `out_info.u64[+0x08] = data.u64[+0x00]`; else if `body.u32[+0x24] == 0`, write `out_info.u32[+0x00] = 1` and copy 16 bytes `data[0..16] -> out_info+0x30`; else fail `0xC000000D`. Set `*out_payload = body + 0x28`, `is_empty = 0`.
  4. Write `*out_aux = body + body.u32[+0x08]`, `*out_is_empty = is_empty`, return `STATUS_SUCCESS (0)`.

### `NT-BATCH85-0021` — `0xc49f80` (`sub_140c49f80`, `INIT`, 336 B `.pdata`, `argc = 2`)
- **Purpose:** Resolves an ASCII export name across the first 2 loaded modules in `PsLoadedModuleList` (`0xef5410`) via binary search over `IMAGE_EXPORT_DIRECTORY.AddressOfNames`, reporting whether another export shares the same target RVA.
- **Signature:** `fn(export_name: *const u8, out_is_alias: *mut u32) -> *const u8`
- **Behavior:** Zero `*out_is_alias = 0`. Walk up to 2 entries from `PsLoadedModuleList.Flink`. For each module `base = entry.u64[+0x30]`, fetch export directory via `RtlImageDirectoryEntryToData(base, 1, 0, &sz)`. Binary-search `AddressOfNames[0..NumberOfNames]` using byte-wise unsigned ASCII compare (`strcmp`). On match at ordinal `ord = NameOrdinals[mid] < NumberOfFunctions`: read `target_rva = Functions[ord]`, scan all `i = 0..NumberOfFunctions` (`i != ord`) for `Functions[i] == target_rva` to set `*out_is_alias = 1` or `0`, and return `base + target_rva`. Return `NULL` if not found.

### `NT-BATCH85-0022` — `0x5ec640` (`sub_1405ec640`, `.text`, 324 B `.pdata`, `argc = 1`)
- **Purpose:** Performs canonical Unicode composition over a UTF-16 buffer slice inside a normalization state machine, decoding surrogate pairs (`H09`), classifying CCC and quick-check flags (`H10`), composing pairs via `0x79197c`, and compacting consumed code units in place.
- **Signature:** `fn(ctx: *mut NormCtx)`
- **Behavior:** Exit immediately if `ctx.u8[+0x5D] != 0x40` or `ctx.u64[+0x50] == ctx.u64[+0x28]`. Starting at `cur = ctx.u64[+0x50]`, track `prev_ccc = 0`:
  1. Decode code point `cp` at `&cur` via `H09` (`0x5ec370`). Query `(ccc, qc) = H10(ctx.u64[+0x70], cp)`.
  2. If `ccc != 0 && prev_ccc != 0 && qc == 0xC0`: call `comp = sub_14079197c(tables, ctx.u32[+0x58], cp)`. If `comp != 0`: requery `(ccc2, qc2) = H10(tables, comp)`, overwrite `*(ctx.u64[+0x50] - 2) = comp as u16`, update `ctx[+0x58, +0x5C, +0x5D]`, decrement `ctx.u64[+0x28]` by 2, adjust cursor `ctx.u64[+0x40]` if equal to old end, shift remaining UTF-16 words left by 1 word, and stop if `qc2 != 0x40`.
  3. Otherwise set `prev_ccc = ccc`, advance `cur += 2`, and continue while `cur != ctx.u64[+0x28]`.

### `NT-BATCH85-0023` — `0x524c30` (`sub_140524c30`, `.text`, 320 B `.pdata`, `argc = 7` **`GT4`**)
- **Purpose:** Encodes a variable-length framed packet with header `0x0100`, optional `0x30`-tagged extension TLV (`mode_flags == 0`), `0x04`-tagged length prefix, and trailing payload copy.
- **Signature:** `fn(body_src: *const u8, body_len: usize, opt_src: *const u8, opt_len: usize, mode_flags: u32, out_buf: *mut u8, out_buf_len: usize) -> u32`
- **Validation order (any failure returns `0x800E`):**
  1. Require `(mode_flags & ~1) == 0` and `body_len < out_buf_len`.
  2. When `mode_flags == 0`: if `opt_src != NULL`, `eff_len = body_len + 2 + (opt_len != 0 ? 4 + opt_len : 0)`; else require `opt_len == 0` and `eff_len = body_len + 2`. Require `eff_len <= 0x80`. When `mode_flags == 1`: `eff_len = body_len`.
  3. Require `eff_len + 11 <= out_buf_len`.
- **Encoding:** Let `pad = out_buf_len - eff_len - 3`. Write `out_buf.u16[0] = 0x0100`, fill `out_buf[2..2+pad]` with `0xFF` via `H01` (`memset`), write `out_buf[2+pad] = 0x00`. If `mode_flags == 0`: optionally emit `[0x30, eff_len-2, 0x30, opt_len, opt_src[0..opt_len]]` when `opt_src != NULL && opt_len != 0`, then emit `[0x04, body_len as u8]`. Copy `body_src[0..body_len]` at the tail and return `0`.

### `NT-BATCH85-0024` — `0x576e80` (`sub_140576e80`, `.text`, 320 B `.pdata`, `argc = 1`)
- **Purpose:** Emulates an x86 16-bit or 32-bit `SHLD` (double-precision shift left) instruction on `EmuCtx` (exact sibling of `NT-BATCH84-0023` `0x5770b0`), updating `EFLAGS` (`CF`, `PF`, `ZF`, `SF`, `OF`) and committing the result through `sub_140473b3c` (`0x473b3c`).
- **Signature:** `fn(ctx: *mut EmuCtx)`
- **Layout (`EmuCtx`):** `+0x10: u32 eflags`, `+0x68: u32 dst_op`, `+0x6C: u32 src_fill`, `+0x78: u32 width_mode` (`3` = 32-bit, else 16-bit), `+0x90: u8 count`.
- **Behavior:**
  1. If `count == 0`, skip flag updates and call `sub_140473b3c(ctx, dst_op)`.
  2. **32-bit (`width_mode == 3`):**
     - If `count == 1`: set `OF` (bit 11) to `(((dst_op >> 1) ^ dst_op) >> 19) & 0x800` (i.e. `bit31 ^ bit30` of `dst_op`).
     - `shift = 32 - count`. `cf_out = (dst_op >> shift) & 1`. `res = ((src_fill >> shift) | (dst_op << count)) as u32`. `sf = (res >> 31) & 1`.
  3. **16-bit (`width_mode != 3`):**
     - If `count == 1`: set `OF` to `(((dst_op >> 1) ^ dst_op) >> 3) & 0x800` (i.e. `bit15 ^ bit14` of `dst_op`).
     - Else if `count > 16`: `count -= 16`, `dst_op = src_fill as u16`, `src_fill = 0`.
     - `shift = 16 - count`. `cf_out = (dst_op >> shift) & 1`. `res = ((src_fill >> shift) | (dst_op << count)) as u16`. `sf = (res >> 15) & 1`.
  4. Using nibble popcount table `0x001a400`: `pf = (~(pop[res & 0xF] + pop[(res >> 4) & 0xF]) & 1) << 2`, `zf = (res == 0) ? 0x40 : 0`. Update `eflags = (eflags & ~0xC5) | cf_out | pf | zf | (sf << 7)`.
  5. Call `sub_140473b3c(ctx, res)`.

### `NT-BATCH85-0025` — `0x4c3624` (`sub_1404c3624`, `.text`, 316 B `.pdata`, `argc = 1`)
- **Purpose:** Detects whether all active processors share a uniform SMT thread count (`popcnt([prcb+0x8e60])`) when `mode < 2`, updates per-node minimum thread-width entries in `0xf079f8`, and caches the applied mode in `0xe0bba8`.
- **Signature:** `fn(mode: u8)`
- **Behavior:**
  1. If `g_e0bba8 == mode`, return immediately.
  2. Set `0xf07a02 = 0`, `0xf07a00 = 1`, `is_uniform = (mode < 2) as u8`, store `0xf079e0 = is_uniform`.
  3. If `is_uniform != 0`: enumerate all processors via `KeEnumerateNextProcessor` (`0x41db00`) using template `(0xe0b5c0, 0xe0b5c8, 0)`; read `cnt = popcnt(sub_140341fa0(idx).u64[+0x8E60])`. On first processor record `uniform_cnt = cnt`; on mismatch clear `0xf079e0 = 0`. If still uniform after enumeration, store `0xf07a00 = uniform_cnt` and `0xf07a02 = (mode == 1) as u8`.
  4. For each of `0xf079f0` entries at `0xf079f8` (`stride = 0x510`): compute `val = max(entry.u16[+0x0A] / max(0xfc50fc, 1), 0xf07a00)` and store to `entry.u16[+0x49E]`.
  5. Write `0xe0bba8 = mode`, `0xf22994 = mode`.

---

## 4. Co-Specced Helpers (`NT-BATCH85-H01`..`NT-BATCH85-H10`)

| ID / RVA | `.pdata` | `argc` | Contract |
|---|---:|---:|---|
| `H01` `0x6c3a40` | 263 B | 3 | `memset(dst: *mut u8, val: i32, len: usize) -> *mut u8`. Fills `len` bytes with `val as u8`, returning `dst`. (Binary uses SIMD branches `<4`, `<16`, `<64`, `>=64` and ERMS `rep stosb` tail `0x6c3b80` when `0xe0a6c0 & 2 != 0 && len >= 0x320`.) |
| `H02` `0x4c5490` | 203 B | 2 | `fn(multi_sz: *const u16, needle: *const u16) -> *const u16`. Walks NUL-terminated UTF-16LE entries of `multi_sz` (ending at double-NUL), comparing each case-insensitively with `needle` via `wcslen` (`0x501670`) and `RtlEqualUnicodeString` (`0x9195e0`, lengths capped at `0xFFFC`). Returns pointer to matched entry or `NULL`. |
| `H03` `0x4ce204` | 104 B | 2 | `fn(dst: *mut UNICODE_STRING, src: *const UNICODE_STRING) -> bool`. If `src.Buffer != NULL`, allocates `src.MaximumLength` bytes via `ExAllocatePool2(0x100, max_len, 'Strg')` (returning `false` on `NULL`) and copies `max_len` bytes via `memmove`; else sets `dst.Buffer = NULL`. Copies `Length` and `MaximumLength`, returns `true`. |
| `H04` `0x666fa4` | 75 B | 1 | `fn(pkt: *const u8) -> NTSTATUS`. Maps `pkt[0] & 0x3F`: `0 -> 0x103 (STATUS_PENDING)`, `1 -> 0`, `10 -> (pkt[1] == 0x19 ? 0xC0000023 : 0xC0000001)`, `11 -> 0xC0000023`, other -> `0xC0000001`. |
| `H05` `0x7b1680` | 126 B | 3 | `fn(tbl: *mut u8, str_idx: u32, tbl_len: u32) -> NTSTATUS`. If `str_idx == 0`, return `0`. Walks `str_idx - 1` NUL-terminated ASCII strings past `tbl + tbl[1]` using `strchr(p, 0)` (returning `0xC0000034` if hitting `tbl + tbl_len` or double-NUL). Overwrites every byte of the target string with `'_'` (`0x5F`) until `\0` or end of table; returns `0`. |
| `H06` `0x7b1704` | 129 B | **6 (`GT4`)** | `fn(table_type: u8, target_idx: u32, out_tbl: *mut *const u8, out_len: *mut u32, buf: *const u8, buf_len: u32) -> NTSTATUS`. Walks SMBIOS structures in `buf[0..buf_len]` (header `hdr_len = p[1]`, followed by string section ending in `\0\0`). Returns the `target_idx`-th structure whose `p[0] == table_type` (writing `*out_tbl = p`, `*out_len = end_minus_start + 2`), else `STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034)`. |
| `H07` `0xc36750` | 266 B | 0 | `fn()`. Early-exits if any of `0xfc7010`, `0xfc502c`, `0xfc5030` is `0`, `0xfc5030 >= 0xfc502c`, or either `0xfc5028`/`0xfc5024` != `0xFFFFFFFF`. Clamps `t = clamp_min(0xfc7010, 1000)` (if `t > g_fc502c`, picks `10000` if `g_fc502c > 10000` else `1000`). Computes `hi = max(g_fc502c - t, 1000) -> 0xfc5024`, `lo = min((hi * g_fc5030) / g_fc502c, 0xFFFFFFFF) -> 0xfc5028` (zeroed if `g_fc5030 - lo > t`), clamps against `0xfc503c`/`0xfc5040` if non-zero, and if `0xfc5048 == -1`, sets `0xfc5048 = (t / 1000) * 0x6800` (using exact reciprocal multiply `0x10624DD3 >> 38`). |
| `H08` `0x5bc0d8` | 167 B | 4 | `fn(proc_num: *const ProcNumber, out_idx: *mut u16, out_node: *mut *const Node24, out_meta: *mut u64) -> NTSTATUS`. Scans `0..g_f21130` over 24-byte entries at `0xf21150`: returns first entry with `(flags & 1) != 0 && group == proc_num.u16[0] && (mask & (1u64 << proc_num.u8[2])) != 0`, writing optional outputs (`out_meta` from `g_f21128[i]`) and returning `0`; else `STATUS_NOT_FOUND (0xC0000225)`. |
| `H09` `0x5ec370` | 81 B | 2 | `fn(unused: u64, ptr_ref: *mut *const u16) -> u32`. Reads `w = **ptr_ref`. If `0xD800 <= w <= 0xDBFF` (high surrogate), advances `*ptr_ref += 2` and returns `((w - 0xD7F7) << 10) + next_w`. If `0xDC00 <= w <= 0xDFFF` (low surrogate), steps `*ptr_ref -= 2` and returns `w + ((prev_w - 0xD7F7) << 10)`. Else returns `w`. |
| `H10` `0x791bc0` | 55 B | 4 | `fn(tables: *const NormTables, cp: i32, out_ccc: *mut u8, out_qc: *mut u8)`. Two-level 128-entry trie lookup: `l1 = tables.u64[+0x20][cp >> 7]`, `v = tables.u64[+0x28][(l1 << 7) + (cp & 0x7F) - 0x80]`. Writes `*out_ccc = v & 0x3F`, `*out_qc = v & 0xC0`. |

---

## 5. Quirks & Python-Verified Test Vectors

### 5.1 Documented Quirks
- **`QUIRK-BATCH85-0001` (`0x7958f4`):** Single-symbol Huffman input (`k == 1`) stores literal `1` in `out_codes[sym]` (rather than `(0 << 5) | 1 = 1` — numerically identical) and returns `freqs[sym]`. Also, the 3-pass LSD radix sort inspects only bytes `[23:0]`; callers must guarantee all frequencies are `< 2^24`.
- **`QUIRK-BATCH85-0002` (`0x5a4900`):** Passing `dst == NULL` without `STRSAFE_IGNORE_NULLS (0x100)` dereferences `dst` directly (no null check on that branch).
- **`QUIRK-BATCH85-0003` (`0x7b178c`):** For SMBIOS Type 1, offsets `0x1A` and `0x19` are mutually exclusive (`0x19` is only sanitized when `hdr_len == 0x1A`, i.e., `<= 0x1A` and `> 0x19`).
- **`QUIRK-BATCH85-0004` (`0x576e80`):** Unlike `NT-BATCH84-0023` (`0x5770b0`, `SHRD`), `0x576e80` implements `SHLD` (double-precision shift left) where `src_fill` at `+0x6C` supplies incoming bits from its MSB side (`src_fill >> (width - count)`).

### 5.2 Python-Verified Test Vectors

| Spec ID | Inputs | Expected Output |
|---|---|---|
| `NT-BATCH85-0002` (`0x7958f4`) | `freqs=[0, 0], max_bits=15` | `total_bits=0, codes=[0, 0]` |
| `NT-BATCH85-0002` (`0x7958f4`) | `freqs=[5, 0], max_bits=15` | `total_bits=5, codes=[1, 0]` |
| `NT-BATCH85-0002` (`0x7958f4`) | `freqs=[1, 2, 4, 8], max_bits=15` | `total_bits=25, lengths=[3, 3, 2, 1], codes=[99, 227, 34, 1]` |
| `NT-BATCH85-0002` (`0x7958f4`) | `freqs=[1, 1, 1, 1], max_bits=15` | `total_bits=8, lengths=[2, 2, 2, 2], codes=[2, 66, 34, 98]` |
| `NT-BATCH85-0002` (`0x7958f4`) | `freqs=[1, 2, 4, 8], max_bits=2` | `total_bits=30, lengths=[2, 2, 2, 2], codes=[2, 66, 34, 98]` |
| `NT-BATCH85-0024` (`0x576e80`) | `op=0x80000001, src=0x80000000, width=3, cnt=1, eflags=0` | `res=0x00000003, eflags=0x0805` (`CF=1, PF=1, OF=1`) |
| `NT-BATCH85-0024` (`0x576e80`) | `op=0x12345678, src=0xFEDCBA98, width=3, cnt=8, eflags=0` | `res=0x345678FE, eflags=0x0000` |
| `NT-BATCH85-0024` (`0x576e80`) | `op=0x8001, src=0xC000, width=1, cnt=1, eflags=0` | `res=0x0003, eflags=0x0805` (`CF=1, PF=1, OF=1`) |
| `NT-BATCH85-0024` (`0x576e80`) | `op=0x1234, src=0xABCD, width=1, cnt=20, eflags=0` | `res=0xBCD0, eflags=0x0080` (`SF=1`) |
| `NT-BATCH85-H09` (`0x5ec370`) | `units=[0x0041], idx=0` | `cp=0x000041, new_idx=0` |
| `NT-BATCH85-H09` (`0x5ec370`) | `units=[0xD83D, 0xDE00], idx=0` | `cp=0x01F600, new_idx=1` |
| `NT-BATCH85-H09` (`0x5ec370`) | `units=[0xD83D, 0xDE00], idx=1` | `cp=0x01F600, new_idx=0` |
| `NT-BATCH85-H07` (`0xc36750`) | `t=1000` (`(t * 0x10624DD3) >> 38 * 0x6800`) | `26624` (`0x6800`) |
| `NT-BATCH85-H07` (`0xc36750`) | `t=10000` (`(t * 0x10624DD3) >> 38 * 0x6800`) | `266240` (`0x41000`) |
| `NT-BATCH85-0002` table `0x0034880` | `bitrev8[0x01]`, `bitrev8[0x80]`, `bitrev8[0x0F]` | `0x80`, `0x01`, `0xF0` (verified all 256 entries) |
| `NT-BATCH85-0024` table `0x001a400` | `pop[0..16]` | `[0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4]` |
