# NT-BATCH88-0001 — Clean-Room Behavioral Specifications (LZNT1 Single-Chunk Decompressor, Relative-to-Absolute `CLAIM_SECURITY_ATTRIBUTE_V1` Deserializer, Unicode Normalization Quick-Check, Zlib `deflate_stored` & `deflateInit2_` Setup, `RtlStringCbCopyExW`, MM Working-Set Trim/Aging & Per-Node Pool Layout Calculators, NUMA Node Work-Item Selector, SymCrypt/CNG EC/RSA/BigInt Scratch-Size Estimators & SHA-512 Finalizer & Multi-Digit Add, 58-Case Capability Switch Predicate, Case-Insensitive Interned Wide-String Pool, Loaded-Module Blame Matcher, Telemetry Profile Snapshot Scaler, Compression Header Bitfield Decoder, Binary Container TLV Validator, Per-NUMA-Node Bit-Flag Marker, Boot/ACPI Multi-String Field Extractor, HAL Interrupt Line/GSIV Lookup, Coalescing Ring-Buffer Trace Logger, RunOnce/Table Initializer, Shadow-PTE Attribute Builder, and Revocation Table Policy Evaluator)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH88-0001` (items `NT-BATCH88-0001`..`NT-BATCH88-0030`, plus **48** co-specced helpers `NT-BATCH88-H01`..`NT-BATCH88-H48`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `/tmp/pn_fast1112_manifest.tsv` (1,112 entries) + `NT-BATCH87-0001.md` (69 entries) + all prior `analysis/specs/NT-*.md` / `NT-*.toml` spec definitions (**0 overlaps** across all 30 main functions and all 48 helpers) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented `RtlStringCbCopyExW` / `CLAIM_SECURITY_ATTRIBUTE_V1` / FIPS 180-4 SHA-512 IV / `[MS-ERREF]` `NTSTATUS` contracts; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, formulas, and Python-verified test vectors only — zero copied pseudocode, disassembly, or implementation code) |
| Clean-room status | Spec complete & spot-check verified (`analysis/corpus/wave1/batch88_spotcheck.md`); ready for clean-room reimplementation (`batch88`) |

> [!NOTE]
> **Relocation, DVRT, unwind & split-chunk audit:** All **78 functions** (30 main + 48 helpers) in `NT-BATCH88-0001` have **0 base `.reloc` overlaps** and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, `dvrt_off = 0x66dc` in `.reloc` section index `36`, `ver = 1`, 415 non-zero-type `sym=3` sites / 413 unique RVAs).
> - **All 78 functions** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`) and **zero exports** (all 78 are internal kernel routines).
> - **Strict chunk-boundary audit:** All 78 functions satisfy `nat <= pdata` and terminate strictly with `ret`/`jmp` prior to `end` (no fallthrough into adjacent split chunks). Among the 30 mains, 26 satisfy `nat == pdata - 1`, `0001` has `nat == pdata` (`0x6b7d70`, no trailing `0xcc`), and 3 have `2..3 B` alignment padding. Among the 48 helpers, 35 satisfy `nat == pdata - 1` and 13 have `2..3 B` alignment padding (Section 1.2).
> - **All 78 functions are `safe=1` (`reason = ok`)** in `/tmp/flex_native_ntoskrnl_v84/fear_native_manifest.tsv` (`preserve_rax = 2` on `0024` `0x3cd6dc` and helper `H18` `0x51ed20`; `0` on the remaining 76).
> - **Zero targets acquire any spinlock, mutex, pushlock, or rundown protection; zero targets emit `lock`-prefixed instructions, memory `xchg`/`cmpxchg`/`xadd`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` (`0xFFFFF780...`, signed or unsigned `movabs`) reads, `PTE_BASE`/self-map (`0xFFFFF680...`/`0xFFFFF6FB...`) reads, control/debug-register reads/writes, indirect calls/jumps, `int 0x29`, reachable `int3` (13 mains and 20 helpers contain unreachable MSVC inter-block `0xcc` padding strictly after `ret`/`jmp` with zero incoming branch targets), or image-base-relative RVA tables.**
> - **Code-pointer check:** Zero functions store arbitrary kernel code pointers; `0005` (`0x4544bc`) references the empty UTF-16LE literal `L""` (`0x6c5cc0`), and `0011` (`0x5f0a44`) stores only MSVC ICF-folded trivial stubs `0x490960` (`return 0`) and `0x4a10c0` (`noop`).
> - **External callee reuse:** Every external callee across all 78 functions is **already present in `/tmp/pn_fast1112_manifest.tsv` (15 callees) or `NT-BATCH87-0001.md` (2 callees)** — **0 unimplemented external callees**. All 17 external callee signatures and `argc` counts were cross-checked against both prior `NT-*.md` specs and the binary.
> - **High-leverage size total:** **`15,920 B .pdata` / `15,886 B` manifest native** (main 30) + **`4,373 B .pdata` / `4,310 B` manifest native** (48 helpers) = **`20,293 B .pdata` / `20,196 B` manifest native**.
> - **Notable exclusions during scanning:**
>   - `0x70c530` (871 B, `PAGE`) and `0xacab40` (398 B, `PAGE`): **excluded** because they populate dispatch structs with 34 and 3 raw `.text`/`PAGE` function pointers respectively.
>   - `0x489324` (301 B, `.text`): **excluded** because it references `.text` callback `0x445fa0` and helper `0x489458` takes 5 `.text` function pointers (`0x6b0850..0x6b17c0`) whose bodies read `gs:[0x9158]`.
>   - `0x2b2e24` (301 B, `.text`): **excluded** because helper `0x4468c0` (`pdata = 63`, `nat = 191`) is a split-chunk entry that falls through into `0x4468ff`, which acquires `ExAcquireSpinLockShared` (`0x3068f0`).
>   - `0x326490` (307 B, `.text`) and `0x4584c4` (302 B, `.text`): **skipped** pending review of hardcoded `movabs` base `-0x220000000000` (`0xFFFFDE0000000000`).
>   - `0x78c6dc` (831 B, `PAGE`): **skipped** because it was already described as `RtlpSerializeClaimAttributeV1` in `NT-BATCH61-0001.md`.
>   - `0x68bb2c`, `0x426144`, `0x2e24e4`, `0x3b4404`, `0x692398`: **excluded** (acquire/release spinlocks).
>   - `0x4503b0`, `0x5efe34`, `0x73cd54`, `0xc5b11c`, `0xa227a4`, `0xb66b70`, `0x7a2fc0`, `0x666b9c`, `0xa3deb8`, `0x377c30`, `0xada598`, `0x502144`, `0x501ce4`, `0x4fec00`, `0x4feec8`, `0x504a1c`, `0x504b60`, `0x50471c`, `0x504850`: **skipped** due to prior `NT-BATCH*.md` exclusions/notes.
>   - Note on `0x6b7d70` (`NT-BATCH88-0001`): `NT-BATCH62-0001.md` skipped async `LZNT1DecompressFragment` (`0xa31f70`) and explicitly suggested pure synchronous leaf `0x6b7d70` (2,918 B) as the clean alternative; it is included here as `NT-BATCH88-0001`.
>   - Note on `0x4a10c0`: mislabeled `ExCleanupRundownProtectionCacheAware` / `__misaligned_access` in older manifests; in this build it is MSVC ICF-folded `ret 0` (no-op). `0x490960` (mislabeled `PsGetHostSilo`) is `xor eax, eax; ret` (constant zero).
> - **Section distribution:** Main 30 = `21 .text`, `8 PAGE`, `1 INIT`. Helpers 48 = `42 .text`, `6 PAGE`.
> - **`GT4` (`argc > 4`) functions:** **5 main** (`0x6b7d70`, `0x4544bc`, `0x7c6f6c`, `0xc3052c`, `0x3cd6dc`) + **4 helpers** (`0x42e5e0`, `0x49cac0`, `0x791b34`, `0x791c6c`) = **9 `GT4` total**.

---

## 1. Summary Matrix

### 1.1 Main 30-Function Roster (**15,920 B `.pdata` / 15,886 B manifest native** — 30 `safe=1`, 0 exports, 0 SEH, 0 locks, 0 `gs:`, 0 `KUSER_SHARED_DATA`, **5 `GT4`**)

| Spec ID | RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (`prax`) | Unwind | Key Callees (`*` = `fast1112`, `b87` = `NT-BATCH87`, `H` = helper) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH88-0001` | `0x6b7d70` | `sub_1406b7d70` | `.text` / 1 ch | **2918 B** | 2918 B | **5 (`GT4`)** | `1` (`0`) | `{0}` | **None (0 calls)**; `.rdata` `0x1f000`, `0x1f044` |
| `NT-BATCH88-0002` | `0x4bc13c` | `sub_1404bc13c` | `.text` / 1 ch | **1383 B** | 1382 B | 4 | `1` (`0`) | `{0}` | `0x6c3640*`, `0x6c3a40*`, `H11` |
| `NT-BATCH88-0003` | `0x791f20` | `sub_140791f20` | `PAGE` / 1 ch | **1238 B** | 1237 B | 4 | `1` (`0`) | `{0}` | `0x79197c*`, `H28`, `H43`, `H44`, `H46` (`pad@7923ee`) |
| `NT-BATCH88-0004` | `0x5f3550` | `sub_1405f3550` | `.text` / 1 ch | **1128 B** | 1127 B | 2 | `1` (`0`) | `{0}` | `0x5f402c*`, `0x6c3640*`, `H34`, `H36` |
| `NT-BATCH88-0005` | `0x4544bc` | `sub_1404544bc` | `.text` / 1 ch | **568 B** | 567 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | `0x6c3a40*`, `H09`; `.text` `L""` `0x6c5cc0` (`pad@454611`) |
| `NT-BATCH88-0006` | `0x3d2078` | `sub_1403d2078` | `.text` / 1 ch | **563 B** | 562 B | 3 | `1` (`0`) | `{0}` | `H03`; global `0xe300c8` (`pad@3d2110`) |
| `NT-BATCH88-0007` | `0x46d600` | `sub_14046d600` | `.text` / 1 ch | **551 B** | 550 B | 3 | `1` (`0`) | `{0}` | `0021`, `H12`, `H13`; globals `0xe2dc18`, `0xe2dc38`, `0xef4f70/74/78` |
| `NT-BATCH88-0008` | `0x9040a4` | `sub_1409040a4` | `PAGE` / 1 ch | **513 B** | 512 B | 3 | `1` (`0`) | `{0}` | `H02`; global `0xfc5000` (`pad@9041ec`) |
| `NT-BATCH88-0009` | `0x5242e4` | `sub_1405242e4` | `.text` / 1 ch | **496 B** | 495 B | 2 | `1` (`0`) | `{0}` | `0x5257f4`(b87), `H21`, `H22`, `H23` |
| `NT-BATCH88-0010` | `0x539910` | `sub_140539910` | `.text` / 1 ch | **378 B** | 377 B | 1 | `1` (`0`) | `{0}` | `0x5257f4`(b87), `H20`, `H21`, `H23`, `H24` |
| `NT-BATCH88-0011` | `0x5f0a44` | `sub_1405f0a44` | `.text` / 1 ch | **353 B** | 352 B | 4 | `1` (`0`) | `{0}` | `H30`, `H31`; stubs `0x490960`, `0x4a10c0`; global `0xe67b08` |
| `NT-BATCH88-0012` | `0x538a30` | `sub_140538a30` | `.text` / 1 ch | **348 B** | 347 B | 1 | `1` (`0`) | `{0}` | `0x5257f4`(b87), `H20`, `H21`, `H23`, `H24` |
| `NT-BATCH88-0013` | `0x72d2b4` | `sub_14072d2b4` | `PAGE` / 1 ch | **334 B** | 332 B | 2 | `1` (`0`) | `{0}` | **None (0 calls, 0 globals)** (`pad@72d303, 72d401`) |
| `NT-BATCH88-0014` | `0x40fd60` | `sub_14040fd60` | `.text` / 1 ch | **330 B** | 327 B | 2 | `1` (`0`) | `{0}` | **None (0 calls)**; global `0xe300c8` (`pad@40fe21, 40fe9b, 40fea9`) |
| `NT-BATCH88-0015` | `0x83bc40` | `sub_14083bc40` | `PAGE` / 1 ch | **315 B** | 314 B | 4 | `1` (`0`) | `{0}` | `0x4415f0`(b87), `0x4ffb50*`, `0x6c3640*` |
| `NT-BATCH88-0016` | `0x4f6644` | `sub_1404f6644` | `.text` / 1 ch | **315 B** | 314 B | 1 | `1` (`0`) | `{0}` | `H17`; globals `0xe35fe5`, `0xe38930`, `0xef5410/18`, `0xfc51fc` |
| `NT-BATCH88-0017` | `0x4265e8` | `sub_1404265e8` | `.text` / 1 ch | **315 B** | 314 B | 2 | `1` (`0`) | `{0}` | `0x4269dc*` (`pad@426640`) |
| `NT-BATCH88-0018` | `0x798d74` | `sub_140798d74` | `PAGE` / 1 ch | **314 B** | 311 B | 2 | `1` (`0`) | `{0}` | **None (0 calls, 0 globals)** (`pad@798e4b, 798ea6, 798ead`) |
| `NT-BATCH88-0019` | `0x7c6f6c` | `sub_1407c6f6c` | `PAGE` / 1 ch | **312 B** | 311 B | **5 (`GT4`)** | `1` (`0`) | `{0}` | `0x6c3a40*` |
| `NT-BATCH88-0020` | `0x6932d0` | `sub_1406932d0` | `.text` / 1 ch | **312 B** | 311 B | 1 | `1` (`0`) | `{0}` | `H10`; global `0xfc5000` |
| `NT-BATCH88-0021` | `0x48b3ec` | `sub_14048b3ec` | `.text` / 1 ch | **311 B** | 310 B | 2 | `1` (`0`) | `{0}` | `H14`; globals `0xe2dc18`, `0xe2dc38` (also called by `0007`, `pad@48b481`) |
| `NT-BATCH88-0022` | `0xc3052c` | `sub_140c3052c` | `INIT` / 1 ch | **309 B** | 308 B | **5 (`GT4`)** | `1` (`0`) | `{0}` | `0x500fc0*`, `0x8985f0*`; `.rdata` `0x27b88` (`" \t\r"`) |
| `NT-BATCH88-0023` | `0x33dce0` | `sub_14033dce0` | `.text` / 1 ch | **304 B** | 303 B | 3 | `1` (`0`) | `{0}` | `H04`, `H05`, `H16`; `.rdata` `0x10b70`, globals `0xf8fcb4..0xf8fcf0` (`pad@33dd7e`) |
| `NT-BATCH88-0024` | `0x3cd6dc` | `sub_1403cd6dc` | `.text` / 1 ch | **302 B** | 301 B | **6 (`GT4`)** | `1` (**`2`**) | `{0}` | `H08`; globals `0xef4f84`, `0xef4f88` (`pad@3cd716`) |
| `NT-BATCH88-0025` | `0x5ef5f0` | `sub_1405ef5f0` | `.text` / 1 ch | **298 B** | 297 B | 2 | `1` (`0`) | `{0}` | `0x6c3a40*`, `0xadc150*`, `H40`; globals `0xe28340`, `0xf04fe0..0xf04ff8` |
| `NT-BATCH88-0026` | `0x7faf1c` | `sub_1407faf1c` | `PAGE` / 1 ch | **296 B** | 295 B | 2 | `1` (`0`) | `{0}` | `H41`, `H42`; globals `0xe2dd00/0c`, `0xe2ffe0`, `0xfc5000/02` |
| `NT-BATCH88-0027` | `0x445494` | `sub_140445494` | `.text` / 1 ch | **288 B** | 287 B | 3 | `1` (`0`) | `{0}` | `0x2995c0*`, `H01`, `H06`; global `0xe2dcc0` (`pad@445532`) |
| `NT-BATCH88-0028` | `0x528610` | `sub_140528610` | `.text` / 1 ch | **287 B** | 286 B | 2 | `1` (`0`) | `{0}` | `0x5270f4*`, `H19`; `.rdata` `0x20490..0x204c0` (SHA-512 IV) |
| `NT-BATCH88-0029` | `0x834d98` | `sub_140834d98` | `PAGE` / 1 ch | **275 B** | 274 B | 3 | `1` (`0`) | `{0}` | `0x6a2cc4*`, `H48` |
| `NT-BATCH88-0030` | `0x52ceec` | `sub_14052ceec` | `.text` / 1 ch | **266 B** | 265 B | 3 | `1` (`0`) | `{0}` | `0x535fe0*`, `H19` |

### 1.2 Co-Specced Helpers (**4,373 B `.pdata` / 4,310 B manifest native** — 48 `safe=1`, 0 SEH, 0 locks, 0 `gs:`, **4 `GT4`**)

| Spec ID | RVA | Sec | `.pdata` | Nat | `argc` | `prax` | Caller(s) / Internal Callees / External / Globals |
|---|---|---|---:|---:|---:|---:|---|
| `NT-BATCH88-H01` | `0x2a6300` | `.text` | 31 B | 29 B | 1 | 0 | `0027`; global `0xe2dcc0` (`pad@2a6319, 2a631e`) |
| `NT-BATCH88-H02` | `0x2ab9d0` | `.text` | 42 B | 39 B | 1 | 0 | `0008` (0 calls) (`pad@2ab9e6, 2ab9f0, 2ab9f9`) |
| `NT-BATCH88-H03` | `0x320210` | `.text` | 49 B | 47 B | 1 | 0 | `0006`; global `0xe300c8` (`pad@32023c, 320240`) |
| `NT-BATCH88-H04` | `0x33cd6c` | `.text` | 130 B | 129 B | 2 | 0 | `0023`; global `0xfc2f30` (`pad@33cddc`) |
| `NT-BATCH88-H05` | `0x33cdf4` | `.text` | 39 B | 37 B | 1 | 0 | `0023`; global `0xfc2f30` (`pad@33ce16, 33ce1a`) |
| `NT-BATCH88-H06` | `0x371a08` | `.text` | 35 B | 34 B | 1 | 0 | `0027`; global `0xe2dcc0` (`pad@371a25`) |
| `NT-BATCH88-H07` | `0x3cc294` | `.text` | 50 B | 48 B | 1 | 0 | `H13`; globals `0xe2dc18`, `0xe2dc38` (`pad@3cc2bc, 3cc2c5`) |
| `NT-BATCH88-H08` | `0x3cf5ac` | `.text` | 114 B | 112 B | 2 | 0 | `0024` (0 calls) (`pad@3cf609, 3cf60d`) |
| `NT-BATCH88-H09` | `0x42e5e0` | `.text` | 185 B | 184 B | **6 (`GT4`)** | 0 | `0005`; `0x6c3a40*` (`pad@42e67b`) |
| `NT-BATCH88-H10` | `0x439340` | `.text` | 51 B | 50 B | 1 | 0 | `0020` (0 calls) (`pad@43934d`) |
| `NT-BATCH88-H11` | `0x45772c` | `.text` | 111 B | 110 B | 3 | 0 | `0002` (0 calls; `RtlStringCbLengthW`, `pad@45777c`) |
| `NT-BATCH88-H12` | `0x47a4a4` | `.text` | 114 B | 113 B | 1 | 0 | `0007` (0 calls) |
| `NT-BATCH88-H13` | `0x48b52c` | `.text` | 180 B | 179 B | 2 | 0 | `0007`; `H07`, `H14`, `H15` (`pad@48b5be`) |
| `NT-BATCH88-H14` | `0x48b5e8` | `.text` | 206 B | 205 B | 1 | 0 | `0021`, `H13`; globals `0xf22ad8`, `0xfc8c80` (`pad@48b674`) |
| `NT-BATCH88-H15` | `0x48b6bc` | `.text` | 251 B | 250 B | 2 | 0 | `H13`; globals `0xf22ad8`, `0xfc8c80` (`pad@48b7b0`) |
| `NT-BATCH88-H16` | `0x49cac0` | `.text` | 70 B | 69 B | **5 (`GT4`)** | 0 | `0023`; globals `0xf8fcb4..0xf8fcf0` |
| `NT-BATCH88-H17` | `0x4a4168` | `.text` | 29 B | 27 B | 2 | 0 | `0016` (0 calls) (`pad@4a4180, 4a4184`) |
| `NT-BATCH88-H18` | `0x51ed20` | `.text` | 177 B | 174 B | 2 | **2** | `H19` (`SymCryptWipeAsm` scalar/SSE2 zeroer) |
| `NT-BATCH88-H19` | `0x51f3e4` | `.text` | 15 B | 14 B | 2 | 0 | `0028`, `0030`; `H18` (`SymCryptWipe` wrapper) |
| `NT-BATCH88-H20` | `0x523c2c` | `.text` | 24 B | 23 B | 1 | 0 | `0010`, `0012`; `H21` |
| `NT-BATCH88-H21` | `0x524f1c` | `.text` | 15 B | 14 B | 1 | 0 | `0009`, `0010`, `0012`, `H20`; `H26` |
| `NT-BATCH88-H22` | `0x525824` | `.text` | 15 B | 14 B | 1 | 0 | `0009`; `H25` |
| `NT-BATCH88-H23` | `0x52c9a4` | `.text` | 20 B | 18 B | 2 | 0 | `0009`, `0010`, `0012` (0 calls) (`pad@52c9b3, 52c9b7`) |
| `NT-BATCH88-H24` | `0x52c9c0` | `.text` | 29 B | 28 B | 1 | 0 | `0010`, `0012` (0 calls) |
| `NT-BATCH88-H25` | `0x5351f8` | `.text` | 42 B | 41 B | 1 | 0 | `H22`; `H27` |
| `NT-BATCH88-H26` | `0x53537c` | `.text` | 40 B | 38 B | 1 | 0 | `H21` (0 calls) (`pad@535386, 5353a3`) |
| `NT-BATCH88-H27` | `0x535a28` | `.text` | 22 B | 20 B | 1 | 0 | `H25` (0 calls) (`pad@535a39, 535a3d`) |
| `NT-BATCH88-H28` | `0x5ec184` | `.text` | 62 B | 61 B | 2 | 0 | `0003`; `H29` |
| `NT-BATCH88-H29` | `0x5ec230` | `.text` | 48 B | 46 B | 1 | 0 | `H28` (0 calls) (`pad@5ec25b, 5ec25f`) |
| `NT-BATCH88-H30` | `0x5f0a28` | `.text` | 20 B | 19 B | 1 | 0 | `0011` (0 calls) |
| `NT-BATCH88-H31` | `0x5f23cc` | `.text` | 47 B | 46 B | 1 | 0 | `0011`; `H32`, `H35` |
| `NT-BATCH88-H32` | `0x5f2404` | `.text` | 234 B | 233 B | 1 | 0 | `H31`; `0x5fee14*`, `H33`, `H39`; `.rdata` `0xb700/20/40` |
| `NT-BATCH88-H33` | `0x5f24f4` | `.text` | 84 B | 82 B | 1 | 0 | `H32` (0 calls) (`pad@5f2540, 5f2547`) |
| `NT-BATCH88-H34` | `0x5f3d28` | `.text` | 117 B | 116 B | 1 | 0 | `0004`; `0x6c3640*`, `H37` |
| `NT-BATCH88-H35` | `0x5f3da4` | `.text` | 193 B | 192 B | 1 | 0 | `H31`; `0x6c3a40*`; `.rdata` `0x9360` |
| `NT-BATCH88-H36` | `0x5ff890` | `.text` | 264 B | 263 B | 4 | 0 | `0004`; `0x6c3640*`, `H38` |
| `NT-BATCH88-H37` | `0x5ff9a0` | `.text` | 119 B | 118 B | 1 | 0 | `H34` (0 calls) |
| `NT-BATCH88-H38` | `0x5ffa20` | `.text` | 88 B | 87 B | 1 | 0 | `H36` (0 calls) |
| `NT-BATCH88-H39` | `0x60040c` | `.text` | 113 B | 112 B | 1 | 0 | `H32` (0 calls) |
| `NT-BATCH88-H40` | `0x603d94` | `.text` | 56 B | 55 B | 2 | 0 | `0025`; `0x6c3a40*` |
| `NT-BATCH88-H41` | `0x672a38` | `.text` | 23 B | 22 B | 0 | 0 | `0026`; globals `0xe2dd00`, `0xfc5000` |
| `NT-BATCH88-H42` | `0x6839c0` | `.text` | 17 B | 16 B | 0 | 0 | `0026`; global `0xfc5000` |
| `NT-BATCH88-H43` | `0x791ae8` | `PAGE` | 70 B | 69 B | 4 | 0 | `0003`; `0x79197c*`, `H45` |
| `NT-BATCH88-H44` | `0x791b34` | `PAGE` | 131 B | 130 B | **5 (`GT4`)** | 0 | `0003`; `0x79197c*`, `H45`, `H47` |
| `NT-BATCH88-H45` | `0x791c00` | `PAGE` | 101 B | 100 B | 2 | 0 | `H43`, `H44` (0 calls) |
| `NT-BATCH88-H46` | `0x791c6c` | `PAGE` | 210 B | 209 B | **6 (`GT4`)** | 0 | `0003` (0 calls) |
| `NT-BATCH88-H47` | `0x791e10` | `PAGE` | 108 B | 107 B | 2 | 0 | `H44` (0 calls) |
| `NT-BATCH88-H48` | `0x834a44` | `PAGE` | 182 B | 181 B | 2 | 0 | `0029`; `0x6c3910*`; global `0xfd8098` |

*Combined `batch88` footprint (78 functions = 30 main + 48 helpers): **20,293 B `.pdata` / 20,196 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch (5 main + 4 helpers = 9 total)

**Main `GT4` (5):**
1. `NT-BATCH88-0001` — `0x6b7d70` (**`argc = 5`**, pushes `0x28`, `sub = 0`):
   - `rcx = uncomp_start: *mut u8`, `rdx = uncomp_end: *mut u8`, `r8 = comp_cur: *const u8`, `r9 = comp_end: *const u8`.
   - Stack arg (`entry_rsp+0x28` = `[rsp+0x50]`): `arg5 = out_uncomp_sz: *mut u32`.
2. `NT-BATCH88-0005` — `0x4544bc` (**`argc = 6`**, pushes `0x28`, `sub = 0x40`, frame `0x68`):
   - `rcx = dst: *mut u16`, `rdx = dst_bytes: usize`, `r8 = src: *const u16`, `r9 = out_dst_end: *mut *mut u16`.
   - Stack args (`entry_rsp+0x28..0x30` = `[rsp+0x90..0x98]`): `arg5 = out_rem_bytes: *mut usize`, `arg6 = flags: u32`.
3. `NT-BATCH88-0019` — `0x7c6f6c` (**`argc = 5`**, push `0x08`, `sub = 0x20`, frame `0x28`):
   - `rcx = pkg: *const PkgHdr`, `dl = validate: u8`, `r8 = out_entries: *mut PkgOutEntry`, `r9d = max_entries: u32`.
   - Stack arg (`entry_rsp+0x28` = `[rsp+0x50]`): `arg5 = out_count: *mut u32`.
4. `NT-BATCH88-0022` — `0xc3052c` (**`argc = 5`**, push `0x08`, `sub = 0x30`, frame `0x38`):
   - `rcx = rec: *const SmbiosHdr`, `dl = target_idx: u8`, `r8 = buf_start: *const u8`, `r9d = buf_len: u32`.
   - Stack arg (`entry_rsp+0x28` = `[rsp+0x60]`): `arg5 = out_ustr: *mut UNICODE_STRING`.
5. `NT-BATCH88-0024` — `0x3cd6dc` (**`argc = 6`**, push `0x08`, `sub = 0x20`, frame `0x28`, `preserve_rax = 2`):
   - `rcx = ctx: *const TraceCtx`, `edx = kind_hi2: u32`, `r8 = val_a: u64`, `r9 = val_b: u64`.
   - Stack args (`entry_rsp+0x28..0x30` = `[rsp+0x50..0x58]`): `arg5 = tag_u16: u16`, `arg6 = subtype_lo4: u8`.

**Helper `GT4` (4):**
1. `H09` `0x42e5e0` (**`argc = 6`**, frame `0x38`): `(dst, dst_bytes, unused_r8, out_end, out_rem_cch: *mut usize, flags: u32)` (`[rsp+0x60..0x68]`).
2. `H16` `0x49cac0` (**`argc = 5`**, leaf): `(ctrl_opt, code, subcode, file_str, line: u32)` (`[rsp+0x28]`).
3. `H44` `0x791b34` (**`argc = 5`**, frame `0x28`): `(tables, out_c12, out_c1, cp1, cp2: u32)` (`[rsp+0x50]`).
4. `H46` `0x791c6c` (**`argc = 6`**, leaf): `(tables, cur_ptr, io_prev_ptr, io_prev_cp, out_ccc: *mut u8, out_flags: *mut u8)` (`[rsp+0x28..0x30]`).

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Manifest Callees (15 in `/tmp/pn_fast1112_manifest.tsv` + 2 in `NT-BATCH87-0001.md`)

All signatures and `argc` counts verified against both prior `NT-*.md` specs and the binary:

| RVA | Manifest / Spec Name | Verified `argc` & Exact Contract | Used By |
|---|---|---|---|
| `0x2995c0` | `NT-MM-0050` (`sub_1402995c0`) | `argc = 1`: `(pte_ptr: *const u64) -> u64`. Reads PTE with shadow Accessed/Dirty merge. | `0027` |
| `0x4269dc` | `NT-BATCH82-H04` (`sub_1404269dc`) | `argc = 2`: `(val: u64, scale: u64) -> u64`. Overflow-safe `muldiv64(val, scale, g_fc6c20)` (returns `val` if divisor `0` or `== scale`). | `0017` |
| `0x4415f0` | `NT-BATCH87-H07` | `argc = 3`: `(a: u64, b: u64, out: *mut u64) -> NTSTATUS`. Checked `u64` multiply (`0xC0000095` on overflow). | `0015` |
| `0x4ffb50` | `_wcsicmp` | `argc = 2`: `(a: *const u16, b: *const u16) -> i32`. | `0015` |
| `0x500fc0` | `strchr` | `argc = 2`: `(s: *const u8, ch: i32) -> *const u8`. | `0022` |
| `0x5257f4` | `NT-BATCH87-H15` | `argc = 1`: `(n: u32) -> u32`. Forwards to `0x535a44`: `if 1 <= n <= 0x800 { (n << 6) + 0x20 } else { 0 }`. | `0009`, `0010`, `0012` |
| `0x5270f4` | `NT-SYMCRYPT-CLUSTER-0001 #7` | `argc = 4`: `(h: *mut [u64; 8], data: *const u8, len: usize, out_rem: *mut usize)`. SHA-512 block compression. | `0028` |
| `0x535fe0` | `sub_140535fe0` | `argc = 4`: `(a: *const u64, b: *const u64, dst: *mut u64, digits: u32) -> u64`. Adds `2 * digits` 32-byte blocks (`8 * digits` `u64` limbs), returning carry (`0`/`1`). | `0030` |
| `0x5f402c` | `NT-BATCH86-H17` | `argc = 3`: `(strm: *mut ZStream, buf: *mut u8, size: u32) -> u32`. Zlib `read_buf` (copies `min(avail_in, size)`, updates Adler-32 when `state.wrap == 1`). | `0004` |
| `0x5fee14` | `NT-BATCH81-0005` | `argc = 3`: `(adler: u32, buf: *const u8, len: u32) -> u32`. Zlib `adler32` (checks `len == 1` before `buf == NULL`). | `H32` |
| `0x6a2cc4` | `NT-BATCH75-0020` | **`argc = 6` (`GT4`)**: `(table_id: u32, key: *const u8, key_len: u32, out_val: *mut u64, out_flag: *mut u8, out_low28: *mut u32) -> u8`. Binary-search code table lookup via `g_fd8098`. | `0029` |
| `0x6c3640` | `RtlCopyMemory` / `memmove` | `argc = 3`: `(dst: *mut u8, src: *const u8, len: usize) -> *mut u8`. Overlap-safe copy. | `0002`, `0004`, `0015`, `H34`, `H36` |
| `0x6c3910` | `memcmp` | `argc = 3`: `(a: *const u8, b: *const u8, len: usize) -> i32`. | `H48` |
| `0x6c3a40` | `memset` | `argc = 3`: `(dst: *mut u8, val: i32, len: usize) -> *mut u8`. | `0002`, `0005`, `0019`, `0025`, `H09`, `H35`, `H40` |
| `0x79197c` | `NT-BATCH81-0008` | `argc = 3`: `(tables: *const NormTables, cp1: u32, cp2: u32) -> u32`. Unicode canonical composition lookup; `0` if none. | `0003`, `H43`, `H44` |
| `0x8985f0` | `RtlAnsiStringToUnicodeString` | `argc = 3`: `(dst: *mut UNICODE_STRING, src: *const ANSI_STRING, alloc: u8) -> NTSTATUS`. | `0022` |
| `0xadc150` | `RtlRunOnceInitialize` | `argc = 1`: `(run_once: *mut u64)`. | `0025` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Initial Value / Layout | Type / Meaning | Used By |
|---|---|---|---|---|
| `0x0009360` | `.rdata` | 10 entries, 16 B stride: `{good: u16, max_lazy: u16, nice: u16, max_chain: u16, func: u64}` = `[0:(0,0,0,0), 1:(4,4,8,4), 2:(4,5,16,8), 3:(4,6,32,32), 4:(4,4,16,16), 5:(8,16,32,32), 6:(8,16,128,128), 7:(8,32,128,256), 8:(32,128,258,1024), 9:(32,258,258,4096)]` | Zlib `configuration_table[10]`: `H35` maps `+0x00 -> +0x104` (`good_length`), `+0x02 -> +0xf8` (`max_lazy`), `+0x04 -> +0x108` (`nice_length`), `+0x06 -> +0xf4` (`max_chain`). | `H35` |
| `0x000b700` | `.rdata` | 32-byte `static_tree_desc` (`static_l_desc`, `elems = 0x11e`, `max_length = 0xf`, `extra_base = 0x101`) | Stored as opaque pointer at `s[+0xba0]`. | `H32` |
| `0x000b720` | `.rdata` | 32-byte `static_tree_desc` (`static_bl_desc`, `elems = 0x13`, `max_length = 0x7`) | Stored as opaque pointer at `s[+0xbd0]`. | `H32` |
| `0x000b740` | `.rdata` | 32-byte `static_tree_desc` (`static_d_desc`, `elems = 0x1e`, `max_length = 0xf`) | Stored as opaque pointer at `s[+0xbb8]`. | `H32` |
| `0x0010b70` | `.rdata` | `"minkernel\\hals\\lib\\interrupts\\common\\connect.c"` (NUL-terminated ASCII) | Diagnostic source-file string recorded by `0023` / `H16`. | `0023` |
| `0x001f000` | `.rdata` | `[u32; 17]` = `[0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x800, 0x400, 0x200, 0x100, 0x80, 0x40, 0x20, 0x10, 0, 0, 0, 0]` | LZNT1 format-width output threshold table (indexed by `format` `13..4`). | `0001` |
| `0x001f044` | `.rdata` | `[u32; 17]` = `[0, 1, 3, 7, 0xf, 0x1f, 0x3f, 0x7f, 0xff, 0x1ff, 0x3ff, 0x7ff, 0xfff, 0x1fff, 0x3fff, 0x7fff, 0xffff]` | LZNT1 match-length bitmask table (`(1 << format) - 1`). | `0001` |
| `0x0020490..0x00204c0` | `.rdata` | `[u64; 8]` = `[0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]` | Standard FIPS 180-4 SHA-512 initial hash vector `H0..H7` (reloads `state+0xa0..+0xd8`). | `0028` |
| `0x0027b88` | `.rdata` | `" \t\r"` (NUL-terminated ASCII) | Leading/trailing trim delimiter set for `0022`. | `0022` |
| `0x0490960` | `.text` | `xor eax, eax; ret` | ICF-folded constant-zero stub stored at `strm[+0x30]` (`zalloc`). | `0011` |
| `0x04a10c0` | `.text` | `ret 0` | ICF-folded no-op stub stored at `strm[+0x38]` (`zfree`). | `0011` |
| `0x06c5cc0` | `.text` | `00 00` (`L""`) | Empty UTF-16LE string fallback when `STRSAFE_IGNORE_NULLS` (`0x100`) and `src == NULL`. | `0005` |
| `0x0e28340` | `.data` | BSS | Address stored at `ctx[+0x00]` by `0025`. | `0025` |
| `0x0e2dc18` | `.data` | BSS | Static fallback partition/node descriptor struct (`+0x08: u32 count`). | `0007`, `0021`, `H07` |
| `0x0e2dc38` | `.data` | BSS | `*const u8` — base of `0x180`-byte-stride partition table (`entry[+0x178]` -> node descriptor). | `0007`, `0021`, `H07` |
| `0x0e2dcc0` | `.data` | BSS | `u64` — PTE protection/feature mask applied by `0027`, `H01`, `H06`. | `0027`, `H01`, `H06` |
| `0x0e2dd00` | `.data` | BSS | `[u32; 4]` — per-list counts (element 0 used by `H41`; all 4 summed by `0026`). | `0026`, `H41` |
| `0x0e2dd0c` | `.data` | BSS | `u32` — per-node slot multiplier read by `0026`. | `0026` |
| `0x0e2ffe0` | `.data` | BSS | `u32` — lazily cached weighted sum computed by `0026`. | `0026` |
| `0x0e300c8` | `.data` | BSS | `*const *const Partition` — array of partition pointers indexed by `u16` partition ID. | `0006`, `0014`, `H03` |
| `0x0e35fe5` | `.data` | BSS | `u8` — early-exit disable flag checked by `0016` (non-zero -> return `NULL`). | `0016` |
| `0x0e38930` | `.data` | BSS | `[LIST_ENTRY; 16]` — 16 hash buckets of tracked records (`+0x18: u64 weight`, `+0x40: u32 flags`, `+0x50/+0x58: u64 addr0/addr1`). | `0016` |
| `0x0e67b08` | `.data` | BSS | `u32` — SSE4.2/CRC32 hash enable flag (`0011` sets `s[+0x1768] = 1` **only** if non-zero; leaves `+0x1768` untouched if `0`). | `0011` |
| `0x0ef4f70/74/78` | `.data` | BSS | Three `u32` diagnostic counters incremented by `0007` (tier 1 / tier 2 / fallback selection). | `0007` |
| `0x0ef4f84/88` | `.data` | BSS | Two `u32` diagnostic counters incremented by `0024` (coalesced / appended). | `0024` |
| `0x0ef5410/18` | `.data` | BSS | `PsLoadedModuleList` (`Flink` at `0xef5410`, `Blink` at `0xef5418`). | `0016` |
| `0x0f04fe0..0x0f04ff8` | `.data` | BSS | Header (`+0x00: u32=0`, `+0x04: u32=0x800`, `+0x08: *mut u64=&arr`, `+0x10: u64=0`) + 64-`u64` array at `0xf04ff8` filled with `0xf04fe1`. | `0025` |
| `0x0f22ad8` | `.data` | BSS | `*const u32` — global logical-CPU-to-PRCB-index table. | `H14`, `H15` |
| `0x0f8fcb4..0x0f8fcf0` | `.data` | BSS | HAL last-error state: `0xf8fcb4 (u32 code)`, `0xf8fcbc (u32 subcode)`, `0xf8fce0 (*const Ctrl)`, `0xf8fce8 (u32 line)`, `0xf8fcf0 (*const cstr file)`. | `0023`, `H16` |
| `0x0fc2f30` | `.data` | BSS | `LIST_ENTRY` head of registered interrupt controllers (`+0x100: u32 id`, `+0x108: LIST_ENTRY lines`). | `H04`, `H05` |
| `0x0fc5000` | `ALMOSTRO` | `u16 = 1` | Active NUMA node count. | `0008`, `0020`, `0026`, `H41`, `H42` |
| `0x0fc5002` | `ALMOSTRO` | `u8 = 1` | Active NUMA color/stripe factor. | `0026` |
| `0x0fc51fc` | `ALMOSTRO` | `u32 = 0` | Feature enable word (bit `0` enables `0016`). | `0016` |
| `0x0fc8c80` | `ALMOSTRO` | BSS | `[*const Prcb; ...]` — global PRCB pointer array (`+0x08: cur_thread`, `+0x18: idle_thread`, `+0xc8: u64 mask_c8`, `+0x8e60: u64 mask_8e60`). | `H14`, `H15` |
| `0x0fd8098` | `PAGEDATA` | `u64 = 0` | `*const PolicyDir` (`+0xa0: u32 enabled`, `+0xa8: *const u8 pool_base`). | `H48` |

### 2.3 Verified Status Constants (`official` `[MS-ERREF]` / `target-binary-fact`)

| Constant | Hex Value | Meaning | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` | `0x00000000` | Success. | Most functions |
| `STATUS_BUFFER_OVERFLOW` | `0x80000005` | Truncated output string in `RtlStringCbCopyExW`. | `0005` |
| `STATUS_NOT_IMPLEMENTED` | `0xC0000002` | Unsupported header mode bits `[5:4] != 0`. | `0018` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | Null pointer, alignment, size, or bounds validation failure. | `0002`, `0003`, `0005`, `0008`, `0023`, `H11` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | Caller-supplied output buffer or entry array too small. | `0002`, `0019` |
| `STATUS_CRC_ERROR` / corrupt | `0xC000003E` | Malformed TLV entry bounds/alignment in `0019`. | `0019` |
| `STATUS_INVALID_ACE_CONDITION` / bad rel | `0xC0000077` | Truncated or invalid relative attribute buffer (`0002`). | `0002` |
| `STATUS_INTEGER_OVERFLOW` | `0xC0000095` | 32-bit size/offset arithmetic overflow. | `0002` |
| `STATUS_NOT_FOUND` | `0xC0000225` | String/controller/line not found. | `0022`, `0023` |
| `STATUS_BAD_COMPRESSION_BUFFER` | `0xC0000242` | Truncated/corrupt LZNT1 chunk or compression header. | `0001`, `0018` |
| `STATUS_IMAGE_CERT_REVOKED` | `0xC0000603` | Revocation policy check failed in `0029`. | `0029` |
| `STATUS_INVALID_UNICODE_CHARACTER` / non-norm | `0xC0000717` | Malformed/disallowed code unit during normalization check. | `0003` |

---

## 3. Clean-Room Behavioral Specifications (Main Functions)

### `NT-BATCH88-0001` — `0x6b7d70` (`sub_1406b7d70`, `.text`, 2918 B `.pdata`, **`argc = 5` `GT4`**)
- **Purpose:** Pure synchronous leaf single-chunk LZNT1 decompressor (recommended clean alternative to async `LZNT1DecompressFragment` `0xa31f70` in `NT-BATCH62-0001.md`).
- **Signature:** `fn(uncomp_start: *mut u8, uncomp_end: *mut u8, comp_cur: *const u8, comp_end: *const u8, out_uncomp_sz: *mut u32) -> NTSTATUS`
- **State:** `di = uncomp_start`, `si = comp_cur`, `format: u32 = 13`, `thresh = uncomp_start`. Tables `THRESH = 0x1f000 ([u32; 17])`, `MASK = 0x1f044 ([u32; 17])`.
- **Behavior:**
  1. **Unrolled fast loop** while `si < comp_end - 17` and `di < uncomp_end - 8`: read `flags: u8 = *si`. For each bit `b = 0..7`:
     - If `(flags & (1 << b)) == 0`: copy literal byte `si[1 + b]` to `di[b]`.
     - Else (back-reference match):
       - While `di + b > thresh`: `format -= 1; thresh = uncomp_start + THRESH[format]`.
       - Read little-endian `tag: u16` at `si + 1 + b` (note: in the unrolled loop `si` advances by `+1` on each match so `si + 1 + b` is the exact next byte).
       - `len = (tag & MASK[format]) + 3`, `disp = (tag >> format) + 1`, `src = (di + b) - disp`.
       - If `src < uncomp_start`: return `0xC0000242`.
       - If `(di + b) + len >= uncomp_end - 8`: exit to **tail path** (with `si` positioned right before the match tag).
       - Perform byte-by-byte forward copy of `len` bytes from `src` to `di + b` (overlapping `disp < len` behaves as RLE repeat!).
     - After bit 7, advance `si += 9` and `di += 8`.
  2. **Checked tail path** (handles final partial flag group and final output bytes): for `b = 0..7`:
     - If `si + 1 + b == comp_end` or `di == uncomp_end`: goto success.
     - If `si + 1 + b > comp_end` or `di > uncomp_end`: return `0xC0000242`.
     - Literal: copy 1 byte, `di += 1`.
     - Match: require `si + 3 + b <= comp_end` (else `0xC0000242`); update `format`/`thresh` while `di > thresh`; decode `tag: u16`, `len`, `disp`, `src = di - disp`; require `src >= uncomp_start` and `di + len <= uncomp_end` (else `0xC0000242`); byte-by-byte forward copy `len` bytes, advance `di += len`, `si += 1`.
  3. **Success:** `*out_uncomp_sz = (di - uncomp_start) as u32`; return `0`.
- **Quirk:** Initial `format = 13` with `thresh = uncomp_start` means the very first match at `di == 0` is impossible (`disp >= 1`), and at `di >= 1`, `format` immediately steps `13 -> 12` (`thresh = start + 0x10`); crossing `16, 32, 64, 128, 256, 512, 1024, 2048` steps `format` down to `11..4` (`THRESH[4] = 0xFFFF`).

### `NT-BATCH88-0002` — `0x4bc13c` (`sub_1404bc13c`, `.text`, 1383 B `.pdata`, `argc = 4`)
- **Purpose:** Validates and deserializes a `CLAIM_SECURITY_ATTRIBUTE_RELATIVE_V1` blob into a flat caller-supplied buffer formatted as an absolute `CLAIM_SECURITY_ATTRIBUTE_V1`.
- **Signature:** `fn(rel: *const ClaimAttrRelV1, rel_len: u32, out_buf: *mut u8, out_len: *mut u32) -> NTSTATUS`
- **Input layout (`ClaimAttrRelV1`, `>= 0x14` bytes):** `+0x00: name_off: u32`, `+0x04: value_type: u16`, `+0x06: reserved: u16`, `+0x08: flags: u32`, `+0x0c: value_count: u32`, `+0x10: offsets[value_count]: u32`.
- **Output layout (`ClaimAttrV1`, `0x28`-byte header):** `+0x00: name_len: u16` (excl. NUL), `+0x02: name_max_len: u16` (incl. NUL), `+0x08: name_buf: *mut u16` (`out_buf + 0x28`), `+0x10: value_type: u16`, `+0x12: reserved: u16`, `+0x14: flags: u32`, `+0x18: value_count: u32`, `+0x20: values_ptr: *mut u8`.
- **Behavior:**
  1. If `rel == NULL || out_buf == NULL || out_len == NULL`: return `0xC000000D`.
  2. If `rel_len < 0x14 || value_count == 0 || name_off > rel_len || rel_len - name_off < 4`: return `0xC0000077`.
  3. Scan up to `(rel_len - name_off) / 2` UTF-16 code units at `rel + name_off` for NUL; if none found, return `0xC000000D`. Let `name_cb_incl = 2 * name_cch + 2`.
  4. Require `checked_mul(value_count, 4) <= u32::MAX` (`0xC0000095`) and `rel_len - 0x10 >= 4 * value_count` (`0xC0000077`).
  5. Initialize `req = checked_add(align4(name_cb_incl), 0x28)`. Compute value array + payload size by `value_type`:
     - `1` (`INT64`), `2` (`UINT64`), `6` (`BOOLEAN`): `req += 8 * value_count`; verify each `offsets[i] <= rel_len && rel_len - offsets[i] >= 8`.
     - `3` (`STRING`): `req += 16 * value_count`; for each `i`, verify `offsets[i] <= rel_len && rel_len - offsets[i] >= 2`, call `H11` (`0x45772c`) to measure UTF-16 length (excl. NUL), add `align4(len + 2)`.
     - `5` (`FQBN` — treated as octet-string length-prefixed here) or `16` (`OCTET_STRING`): `req += 16 * value_count`; for each `i`, verify `offsets[i] <= rel_len && rel_len - offsets[i] >= 4`, read `len: u32 = *(rel + offsets[i])`, verify `rel_len - (offsets[i] + 4) >= len`, add `align4(len)`.
     - Any other `value_type`: skip value validation during sizing (returns `0xC0000077` in step 7 if buffer is large enough).
     - Any arithmetic overflow returns `0xC0000095`; any bounds failure returns `0xC0000077`.
  6. Store `orig = *out_len; *out_len = req`. If `orig < req`: return `0xC0000023`.
  7. Zero `out_buf[0..req]` via `memset`. Copy header fields and UTF-16 name to `out_buf + 0x28`. Set `values_ptr = out_buf + align4(0x28 + name_cb_incl)`. Populate:
     - `1, 2, 6`: copy `value_count` `u64`s.
     - `3`: write `UNICODE_STRING` array (`16 B` stride: `{len: u16, max: u16, ptr: *mut u16}`) + 4-byte-aligned copied UTF-16 strings (incl. NUL).
     - `5, 16`: write `{ptr: *mut u8, len: u32}` array (`16 B` stride; `ptr = NULL` when `len == 0`) + 4-byte-aligned copied bytes.
     - Otherwise: return `0xC0000077`.
  8. Return `0`.

### `NT-BATCH88-0003` — `0x791f20` (`sub_140791f20`, `PAGE`, 1238 B `.pdata`, `argc = 4`)
- **Purpose:** Unicode normalization quick-check / `IsNormalizedString` state machine supporting Hangul Jamo composition, surrogate pairs, canonical combining class (CCC) ordering, and canonical composition exclusion checks.
- **Signature:** `fn(tables: *const NormTables, src: *const u16, cch: i32, out_is_norm: *mut u8) -> NTSTATUS`
- **Struct `NormTables`:** `+0x00: form_id: u32` (`0x0d` / `0x10d` enable special Hangul filler `0x115F..0x1160`), `+0x1c: fast_ascii_limit: i32`, `+0x20: page_index: *const u8`, `+0x28: props_table: *const u8` (128-byte pages, indexed by `(page << 7) + (cp & 0x7f) - 0x80`), `+0x38: hash_mod: i32`, `+0x40: hash_buckets: *const u16`, `+0x48: hash_chains: *const u16`, `+0x50: class_values: *const u16`, `+0x70: reject_precomposed_hangul: u8` (`1` in NFD/NFKD mode: immediately rejects precomposed Hangul `0xac00..=0xd7a3` with `*out_is_norm = 0`), `+0x71: allow_disallowed_fb: u8`, `+0x72..+0x76: u8 special_ccc[5]`.
- **Behavior:**
  1. If `src == NULL`: return `0xC000000D`. If `cch <= 0` (signed `i32`): write `*out_is_norm = 1` and return `0`.
  2. Walk UTF-16 units `src[0..cch]` maintaining `prev_ptr`, `prev_cp`, `prev_ccc`, `prev_flags` (`bits [7:6]`), and secondary starter state `(prev2_cp, prev2_ccc, prev2_flags, cached_c1, cached_c12)`:
     - **Fast-path state preservation (load-bearing for `H46`):** The three initial fast-path checks — `(cp as i32) < tables.i32[+0x1c]`, `page_index[cp >> 7] == 0`, and initial `page_byte == 0xfb && tables.u8[+0x71] != 0` — advance `src += 1; cch -= 1` **without modifying** `prev_ptr`, `prev_cp`, `prev_ccc`, or `prev_flags`. Leaving `prev_ptr` behind the current cursor signals `H46` (`prev_ptr != cur_ptr - 1`) to decode the preceding UTF-16 code point backward (e.g., an ASCII starter composable with a following mark). Only re-dispatched `page_byte == 0`, `prop == 0`, and re-dispatched allowed `0xfb` reset `prev_flags = 0, prev_ccc = 0, prev_cp = cp, prev_ptr = cur_ptr`.
     - Special page bytes: `0xfb` (disallowed `0xC0000717` unless `tables.u8[+0x71] != 0`), `0xfc` (`0xC0000717`), `0xfd` (`*out_is_norm = 0; return 0`).
     - High surrogate (`0xfe`): requires `cch > 1`, consumes next `u16` `lo`, requires `((lo + 0x2400) as u16) <= 0x3ff` (`0xdc00..=0xdfff`, else `0xC0000717`), forms scalar `cp = ((hi.wrapping_add(0xffff2809)) << 10) + lo`, looks up `page_index[(cp as i32) >> 7]`, and re-dispatches.
     - Hangul (`0xff`):
       - For `cp >= 0xd7a4`: ranges `0xd7b0..=0xd7c6` and `0xd7cb..=0xd7fb` re-dispatch as `0x00`; unassigned gaps (`0xd7a4..=0xd7af`, `0xd7c7..=0xd7ca`, `0xd7fc..=0xd7ff`) re-dispatch as `0xfb`.
       - For `0xac00 <= cp <= 0xd7a3`: if `tables.u8[+0x70] == 1` (`reject_precomposed_hangul`), immediately write `*out_is_norm = 0` and return `0`; else if `cch > 1 && H28(cp, next) != 0`, write `*out_is_norm = 0` and return `0`; else re-dispatch as `0x00`.
       - For `cp < 0xac00`: if `cch > 1 && H28(cp, next) != 0`, write `*out_is_norm = 0` and return `0`; then if `((form_id - 0xd) & !0x100) == 0 && (cp - 0x115f) <= 1`, re-dispatch as `0xfb`; else re-dispatch as `0x00`.
     - Otherwise read `prop = props_table[(page << 7) + (cp & 0x7f) - 0x80]`. If `prop == 0`, reset `prev_flags = 0, prev_ccc = 0, prev_cp = cp, prev_ptr = cur_ptr`. If `prop == 0xff`, valid only if `cp == 0 && cch <= 1` (else `0xC0000717`). Otherwise split `flags = prop & 0xc0`, `ccc = prop & 0x3f`:
       - If `ccc == 0` or `ccc == 0x3f`: handle quick-check NO (`flags == 0x80` -> `*out_is_norm = 0`) or MAYBE (`flags == 0xc0` -> decode prev via `H46` if needed and check `0x79197c`), then record `prev` / `prev2`.
       - For combining marks (`0 < ccc < 0x3f`): if `(flags & 0x80) == 0`, skip `H46` and CCC ordering completely, zero `cached_c1 = 0`, and record the unit as both `prev2` and `prev`. Otherwise (`(flags & 0x80) != 0`), walk backward via `H46` (`0x791c6c`) when `prev_ptr != cur_ptr - 1`, check canonical ordering (`prev_ccc > ccc` -> `*out_is_norm = 0`), and check composition pairs via `0x79197c`, `H43`, and `H44`.
  3. On clean completion: `*out_is_norm = 1`; return `0`.

### `NT-BATCH88-0004` — `0x5f3550` (`sub_1405f3550`, `.text`, 1128 B `.pdata`, `argc = 2`)
- **Purpose:** Zlib 1.2.12+ direct-output `deflate_stored()` uncompressed-block compressor (100% offset-compatible with `NT-BATCH86-0001.md`).
- **Signature:** `fn(s: *mut DeflateState, flush: i32) -> i32` (`0`=`need_more`, `1`=`block_done`, `2`=`finish_started`, `3`=`finish_done`)
- **Struct `DeflateState` (Win64 LLP64):** `+0x00: strm: *mut ZStream`, `+0x08: status: u32`, `+0x10: pending_buf: *mut u8`, `+0x18: pending_buf_size: u32`, `+0x20: pending_out: *mut u8`, `+0x28: pending: u32`, `+0x2c: wrap: i32`, `+0x94: w_size: u32`, `+0xa0: window: *mut u8`, `+0xa8: window_size: u32`, `+0xd4: block_start: i32` (signed; sign-extended via `isize` when indexing `window`), `+0xe4: strstart: u32`, `+0x1754: matches: u32` (reused as window-slide counter capped at `2`), `+0x1758: insert: u32`, `+0x175c: bi_buf: u16`, `+0x1760: bi_valid: i32` (signed), `+0x1764: high_water: u32`.
- **Struct `ZStream` (Win64 LLP64):** `+0x00: next_in: *const u8`, `+0x08: avail_in: u32`, `+0x0c: total_in: u32`, `+0x10: next_out: *mut u8`, `+0x18: avail_out: u32`, `+0x1c: total_out: u32`, `+0x20: msg: *const u8`, `+0x28: state: *mut DeflateState`, `+0x30: zalloc: usize`, `+0x38: zfree: usize`, `+0x48: data_type: u32`, `+0x4c: adler: u32`.
- **Behavior:** Exact zlib 1.2.12+ direct-output `deflate_stored`:
  1. Computes outer-loop threshold `min_block = min(pending_buf_size.wrapping_sub(5), w_size)` and saves initial `used = strm.avail_in`.
  2. Direct-output `do..while (last == 0)` loop: computes `max_hdr = (s.bi_valid + 42) >> 3` (signed arithmetic shift); breaks if `strm.avail_out < max_hdr`; caps `len <= min(65535, left + avail_in, avail_out - max_hdr)`; breaks if `len < min_block` and `((len == 0 && flush != 4) || flush == 0 || len != left + avail_in)`; sets `last = (flush == 4 && len == left + avail_in) as i32`; calls `H36(s, NULL, 0, last)`, patches 4-byte `LEN`/`NLEN` into `pending_buf[pending-4..pending]`, calls `H34(strm)`, copies buffered `window + (block_start as isize)` slice and reads remaining directly into `strm.next_out` via `0x5f402c` (`read_buf`).
  3. Updates sliding window and `matches` (capped at `2`), `insert`, `block_start`, `high_water` for `used = orig_avail_in - strm.avail_in` consumed bytes.
  4. If `last != 0`, returns `3` (`finish_done`). If `(flush & !4) != 0 && strm.avail_in == 0 && s.strstart == (s.block_start as u32)`, returns `1` (`block_done`).
  5. Slides window if `strm.avail_in > window_size - strstart && s.block_start >= (s.w_size as i32)` (signed), fills window via `0x5f402c`, updates `insert`/`high_water`, then in final `pending_buf` stage computes `have = min(pending_buf_size - ((s.bi_valid + 42) >> 3), 0xffff)` and `min_blk = min(have, w_size)`, optionally emitting via `H36` + `H34` and returning `2` (`finish_started`) if `last != 0`, else `0` (`need_more`).

### `NT-BATCH88-0005` — `0x4544bc` (`sub_1404544bc`, `.text`, 568 B `.pdata`, **`argc = 6` `GT4`**)
- **Purpose:** Clean-room `RtlStringCbCopyExW` bounded UTF-16LE string copy with `STRSAFE_*` flags.
- **Signature:** `fn(dst: *mut u16, dst_bytes: usize, src: *const u16, out_dst_end: *mut *mut u16, out_rem_bytes: *mut usize, flags: u32) -> NTSTATUS`
- **Behavior:**
  1. `cch_dst = dst_bytes / 2`. If `flags & 0x100` (`STRSAFE_IGNORE_NULLS`): reject `dst == NULL && cch_dst != 0`, or `cch_dst > 0x7fffffff`, with `0xC000000D`. Else require `1 <= cch_dst <= 0x7fffffff` (`0xC000000D`). On validation failure write NUL at `*dst` if `cch_dst != 0` and return `0xC000000D`.
  2. If `flags & 0x100` and `src == NULL`, substitute `L""` (`0x6c5cc0`).
  3. Reject unknown flag bits `(flags & 0xFFFFE000) != 0` with `0xC000000D` (zeroing `*dst` if `cch_dst != 0`).
  4. If `cch_dst == 0`: if `*src != 0`, return `0xC000000D` if `dst == NULL` else `0x80000005` (`STATUS_BUFFER_OVERFLOW`).
  5. Copy up to `cch_dst` UTF-16 units stopping at NUL; NUL-terminate (overwriting last slot on truncation, setting `0x80000005`).
  6. If `flags & 0x200` (`STRSAFE_FILL_BEHIND_NULL`) and not truncated and remaining bytes `> 2`: `memset(dst_end + 1, flags as u8, rem_bytes - 2)`.
  7. On failure or `0x80000005` with `(flags & 0x1C00) != 0 && dst_bytes != 0`: delegate to `H09` (`0x42e5e0`).
  8. Store `*out_dst_end` and `*out_rem_bytes` (preserving odd trailing byte `dst_bytes & 1`) when non-null.

### `NT-BATCH88-0006` — `0x3d2078` (`sub_1403d2078`, `.text`, 563 B `.pdata`, `argc = 3`)
- **Purpose:** Memory-manager working-set trim target calculator computing how many pages to trim from a working set under an aging/pressure context.
- **Signature:** `fn(trim_ctx: *const TrimCtx, ws: *const MmWsl, unused_arg3: u32) -> u64` (`arg3` is overwritten by `ws.u32[+0xb8]` without being read).
- **Key offsets:** `TrimCtx`: `+0x00: mode_flags (mode = byte & 0x7f)`, `+0x01: min_age_idx (< 8)`, `+0x03: priority`, `+0x48: age_limit`, `+0x50: target_pages`, `+0x58: denom`, `+0x60: trimmed_pages`, `+0x68: total_pages`. `MmWsl`: `-0x400: owner`, `-0x20c: u8 owner_flags`, `+0x10: *const {+0x20: ws_min}`, `+0x28: age_hist[8]: u64`, `+0x70: ws_max`, `+0x90: ws_size`, `+0xae: u16 part_id`, `+0xb8: flags (u32; byte 2 at +0xba is b2)`.
- **Behavior:**
  1. Resolve `part = g_e300c8[ws.part_id]`. Return `0` if `trimmed_pages == target_pages`.
  2. Early `part[+0x4900]` gate: if `part.u64[+0x4900] >= trim_ctx.u64[+0x48]`, require `trim_ctx.u8[+0x03] >= 3` AND `mode == 0`, else return `0`.
  3. Return `0` if `ws_size <= ws_min`, `min_age_idx >= 8`, or `hist = sum(ws.u64[+0x28 + 8*i], i = min_age_idx..8) == 0`.
  4. Available-page calculation (with negative offsets on `ws`):
     - When `(ws.u8[+0xb8] & 0x0f) == 0 && (ws.u8[+0xb8] & 0x80) != 0 && ws_size <= ws_max`: return `0`.
     - When `(ws.u8[+0xb8] & 0x0f) == 0 && (ws.u8[+0xb8] & 0x80) == 0 && (ws.u8[-0x20c] & 0x40) != 0`: keep `avail = ws_size` and skip both `ws_max` subtraction and `H03` suppression.
     - Otherwise: set `avail = ws_size.saturating_sub(ws_max)`; then if `(ws.u8[+0xb8] & 0x0f) == 0 && H03(ws - 0x400) != 0 && part.u32[+0x6b0] != 0 && (mode < 4 || part.u64[+0x4900] >= max(part.ptr[+0x44c0].u64[+0x138], 0x4e20))`, set `avail = 0` (does **not** early-return: mode counter is still incremented and mode-4 low-age still overrides `avail`).
  5. Exact 3-mode formulas (with `b2 = ws.u8[+0xba]`):
     - `mode <= 1`: `cand = hist >> (if b2 == 2 { 3 } else { 1 })`; if `total_pages >= hist`, `cand = max(cand, ((hist * 100 / total_pages) * hist) / 100)`; `avail = min(avail, cand)`.
     - `mode == 4 && part.u64[+0x4900] < 0xe0`: reload `ws_size = ws.u64[+0x90]`; if `ws_size <= ws_min` return `0`; `avail = ws_size - ws_min`.
     - Otherwise: if `trimmed_pages > target_pages` return `0`; if `b2 != 2 && total_pages > denom`, `hist = hist / (total_pages / denom)`; `avail = min(hist, avail)`.
  6. Compute `res = min(avail, target_pages - trimmed_pages)`, increment `*(u32*)(part.ptr[+0x44c0] + 4 * mode + 0x1d4) += 1`, and return `res`.

### `NT-BATCH88-0007` — `0x46d600` (`sub_14046d600`, `.text`, 551 B `.pdata`, `argc = 3`)
- **Purpose:** NUMA-aware scheduler/node work-item picker that scans node buckets, invokes `0021` (`0x48b3ec`) and `H13` (`0x48b52c`), marks the chosen item via `H12` (`0x47a4a4`), and updates tier counters `0xef4f70/74/78`.
- **Signature:** `fn(queue: *mut NodeQueue, probe_only: u32, out_id: *mut u32) -> u32` (returns `8` if empty/probe-only without match, `7` if probe-only with match, `5` when an item is selected and retired via `H12`).
- **Key offsets:** `NodeQueue`: `+0x00: id: u32`, `+0x08: threshold: u32`, `+0x0c: count: u32`, `+0x24: use_static_part: u8`, `+0x88: nodes_ptr: *mut NodeSlot` (stride `0x30`, `+0x20: active: u32`), `+0xb0: group_ctx` (`+0x30: proc_cfg`, `+0x38: part_idx`, `+0x88: tier[3]` stride `0x130` with `+0x0c: tier_count: u32`), `+0xec: empty_hits: u32`.
- **Behavior:**
  1. Write `*out_id = queue.u32[+0x00]`. If `queue.u32[+0x0c] == 0`, increment `queue.u32[+0xec] += 1` and return `8`.
  2. Resolve `node_count = H07(queue).u32[+0x08]`. Set `any_hit = 0`. If `queue.u32[+0x00] != 0`, for `i = 0..node_count`: if `slot[i].u32[+0x20] != 0` and `H13(queue, i) != 0`, set `any_hit = 1`.
  3. If `probe_only != 0`: return `7` if `any_hit != 0`, else `8`.
  4. Initialize `picked = NULL`, `chosen = queue`:
     - If `queue.u32[+0x0c] > queue.u32[+0x08]` (unsigned): **skip tier search** (keep `chosen = queue`, `picked = NULL`).
     - Else: sum `total = tier[0].count + tier[1].count + tier[2].count` (`group_ctx + 0x94 + k*0x130`, `k = 0..3`). If `total <= 1` (unsigned): return `8` immediately (without incrementing `queue[+0xec]`). Otherwise search **only tiers `1` and `2`** (order `[2, 1]` if `proc_cfg.u32[+0x4254] == 1`, else `[1, 2]`): for each non-empty tier `t`, call `item = 0021(t, 1)`; if non-null set `picked = item, chosen = t` and break, else record the first non-empty tier in `first_nonempty`. If `picked == NULL`, set `chosen = first_nonempty` if non-null, else `&tier[0]` (`group_ctx + 0x88`).
  5. Write `*out_id = chosen.u32[+0x00]`.
  6. Counter & fallback chain: if `picked != NULL` increment `g_ef4f70 += 1`; else if `(picked = 0021(chosen, 1)) != NULL` increment `g_ef4f74 += 1`; else if `(picked = 0021(chosen, 0)) != NULL` increment `g_ef4f78 += 1`; else return `8` (`*out_id` remains updated to `chosen.id`).
  7. Call `H12(picked)` and return `5`.

### `NT-BATCH88-0008` — `0x9040a4` (`sub_1409040a4`, `PAGE`, 513 B `.pdata`, `argc = 3`)
- **Purpose:** Validates and commits virtual address / NUMA / protection attributes for a memory region descriptor (e.g., AWE/VAD/section mapping range).
- **Signature:** `fn(desc: *mut RegionDesc, obj: *const ObjHdr, req: *mut RegionReq) -> NTSTATUS`
- **Key offsets:** `RegionDesc`: `+0x00: start: u64`, `+0x08: end: u64`, `+0x10: align: u64`, `+0x28: flags: u32`, `+0x34: numa_node: u32`, `+0x3a: word_3a: u16` (`+0x38` is never read or written), `+0x3c: ext_flags: u32`, `+0x40: attr: u32`, `+0x70: req_70: u64`, `+0x78: flags_78: u32`. `ObjHdr`: `+0x00: fixed_flag: u64`, `+0x08: min_span: u64`, `+0x20: ca_ptr`, `+0x28: proc` (`+0x368: highest_va`). `RegionReq`: `+0x00: start: u64`, `+0x08: end: u64`, `+0x10: must_be_zero: u64`, `+0x20: numa_node: u32`, `+0x32: word_32: u16`, `+0x38: flags_38: u64`.
- **Behavior:**
  1. Resolve `ca = H02(obj.ca_ptr)`. Reject `req.must_be_zero != 0` (`0xC000000D`). If `obj.u64[+0x00] != 0`, require `req.start == 0 && req.end == 0 && req.must_be_zero == 0` (else `0xC000000D`).
  2. Pre-failure side effect (a): if `(desc.flags & 0x4000) != 0`, require `req.start == 0 && req.end == 0` (else `0xC000000D`) and immediately mutate `desc[+0x40] |= 1<<26`, `desc[+0x3c] |= 2`, `desc[+0x10] = 0x1000`.
  3. Validate `req.start & (desc.align - 1) == 0`. Compute `max_va = if (desc.u32[+0x40] & 8) != 0 { 0x7ffffffeffff } else { min(obj.ptr[+0x28].u64[+0x368].wrapping_sub(1), 0x7ffffffeffff) }`.
  4. Pre-failure side effect (b): if `req.end == 0`, set `req.end = max_va` and write it back to `req.u64[+0x08]` before later checks; else require `req.end <= max_va && ((req.end + 1) & 0xfff) == 0`.
  5. Require `req.start < req.end`, and when `obj.u64[+0x08] != 0` require inclusive span `(req.end - req.start) + 1 >= obj.u64[+0x08]`. Require `(desc.flags & 0x7f) == 0`, `desc.numa_node == 0`, `req.numa_node <= g_fc5000`.
  6. Section flag compatibility vs `ca.u32[+0x38]`: bit 30 of `desc.flags` requires `(ca.u32[+0x38] & 0x420) == 0`; bit 29 of `desc.flags` rejects `(ca.u32[+0x38] & 0x20) != 0 && (desc.u32[+0x3c] & 1) != 0`.
  7. Commit `desc[+0x34] = req.numa_node`, `desc[+0x00] = req.start`, `desc[+0x08] = req.end`, `desc.u16[+0x3a] = req.u16[+0x32]`, `desc[+0x70] = req[+0x38]`; propagate `req.u8[+0x38]` bit `0x20` -> `desc[+0x40] |= 2` and bit `0x40` -> `desc[+0x78] |= 8`; clear `desc.flags` bit 14 (`& !0x4000`); return `0`.

### `NT-BATCH88-0009` — `0x5242e4` (`sub_1405242e4`, `.text`, 496 B `.pdata`, `argc = 2`)
- **Purpose:** Computes scratch-buffer and digit-count estimates for a cryptographic curve/field parameter descriptor (SymCrypt/CNG `EC`/prime-field family).
- **Signature:** `fn(cfg: *const ParamCfg, out: *mut ParamSizes) -> u8` (`1` valid, `0` rejected)
- **Offsets (`ParamCfg`):** `+0x04: alg_type: u32` (`1 -> (0x43, k=3)`, `2 -> (0x54, k=4)`, `3 -> (0x62, k=2)`), `+0x0c: p0: u32 (<= 0x80)`, `+0x10: p1: u32 (<= 0x81)`, `+0x14: p2: u32 (<= 2)`, `+0x18: p3: u32 (<= 0x100)`.
- **Offsets (`ParamSizes`):** `+0x00: d0 = H21(p0<<3)`, `+0x04: d1 = H21(p1<<3)`, `+0x08: d2 = H21(p2<<3)`, `+0x0c: total_scratch`, `+0x10: s10 = H22(d0)`, `+0x14: s14 = ((p0<<3)>>9 + (((p0<<3)&0x1ff)+0x1ff)>>9)<<6`, `+0x18: s18 = H23(s14, k)`, `+0x1c: s1c = H22(d1)`, `+0x20: s20 = b87::H15(d2)`, `+0x24: work_scratch`, `+0x28: tag (0x43/0x54/0x62)`.
- **Formula:** `s0c = s10 + 0x2a0 + 2*s14 + s20 + s1c + (s18 << 4 if alg_type in {1, 2} else s18)`. For `s24`, takes `edx = H23(s14, 4) + max((d0<<8)+0x40, 2*(d0<<8)+0x40+3*((d0<<6)+0x40)) + (s14<<3)`, compares against `c = min(d0, d1)` threshold `max(c<<4, (c<<8)+0xc0)` (using `c<<4` or `((2*c)<<7)+0xc0` when `edx <= thresh`), then `max(edx, (d0<<8)+0x40)`.

### `NT-BATCH88-0010` — `0x539910` (`sub_140539910`, `.text`, 378 B `.pdata`, `argc = 1`)
- **Purpose:** Computes and stores scratch-space sub-totals into an asymmetric-key context struct (variant A using `p_24` and `H21(p_0c)`).
- **Signature:** `fn(ctx: *mut KeyScratchCtx) -> ()`
- **Reads:** `+0x0c: u32`, `+0x10: u32`, `+0x1c: u32`, `+0x24: u32`, `+0x5c: u32`, `+0x60: u32` (plus `H20`/`H24` fields `+0x08`, `+0x18`, `+0x40`).
- **Writes:** `+0x2c = 8*((d0<<5)+p24) + 0x40`, `+0x30 = max_term + 2*(b87::H15(p1c)+H24(ctx)) + p24 + 0x40`, `+0x34 = H24(ctx)*p5c + align32(8*p60)`, `+0x38 = max(H23(p24, 4) + limb_term + 2*p24, b87::H15(d0))`, `+0x3c = max(s30 + s34, s38) + max(b87::H15(H20(ctx)) + p24, H24(ctx))`.

### `NT-BATCH88-0011` — `0x5f0a44` (`sub_1405f0a44`, `.text`, 353 B `.pdata`, `argc = 4`)
- **Purpose:** Zlib `deflateInit2_` fixed-arena state initializer: starts arena cursor at `s + 0x1770`, aligns upward to 32 bytes via `H30` before each of the 4 buffers (`window` `0x10000` -> `s[+0xa0]`, `prev` `0x10000` -> `s[+0xb0]`, `head` `0x10000` -> `s[+0xb8]`, `pending_buf` -> `s[+0x10]`), sets `sym_buf = pending_buf + 0x4000` (`s[+0x1738]`), installs ICF-folded stubs `0x490960` (`strm[+0x30]` `zalloc`) and `0x4a10c0` (`strm[+0x38]` `zfree`), links `strm[+0x28] = s` and `s[+0x00] = strm`, populates exact Win64 LLP64 `DeflateState` fields (`+0x08 status = 0x2a`, `+0x18 pending_buf_size = 0x10000`, `+0x2c wrap: i32 = (use_zlib == 1) as i32`, `+0x30 gzhead: u64 = 0`, `+0x3c method: u8 = 8`, `+0x94 w_size = 0x8000`, `+0x98 w_bits = 15`, `+0x9c w_mask = 0x7fff`, `+0xc4 hash_size = 0x8000`, `+0xc8 hash_bits = 15`, `+0xcc hash_mask = 0x7fff`, `+0xd0 hash_shift = 5`, `+0xfc level: i32 = arg2`, `+0x100 strategy = 0`, `+0x1740 lit_bufsize = 0x4000`, `+0x1748 sym_end = 0xbffd`, `+0x1764 high_water = 0`), sets `s[+0x1768] = 1` **only** if `g_e67b08 != 0` (leaving `+0x1768` untouched if `0`), and returns `H31(strm)` (`deflateReset`).
- **Signature:** `fn(strm: *mut ZStream, level: i32, use_zlib: u8, s: *mut DeflateState) -> i32`

### `NT-BATCH88-0012` — `0x538a30` (`sub_140538a30`, `.text`, 348 B `.pdata`, `argc = 1`)
- **Purpose:** Computes and stores scratch-space sub-totals into an asymmetric-key context struct (variant B, differing from `0010` in `+0x2c` and `+0x38` formulas).
- **Signature:** `fn(ctx: *mut KeyScratchCtx) -> ()`
- **Differences from `0010`:**
  - `+0x2c`: `r14 = 2 * (H24(ctx) + 4*((p10<<5) + p24))`, `s2c = r14 + 0x40`.
  - `+0x38`: uses `max((p10<<8)+0x40, 2*(p10<<8)+0x40+3*((p10<<6)+0x40)) + H23(p24, 4) + 2*p24`, clamped up to `b87::H15(H21(p0c))`.
  - `+0x30`, `+0x34`, `+0x3c` follow the exact same formulas as `0010`.

### `NT-BATCH88-0013` — `0x72d2b4` (`sub_14072d2b4`, `PAGE`, 334 B `.pdata`, `argc = 2`)
- **Purpose:** Pure switch predicate returning `0` or `1` for an info/class ID `edx` (`0..0x3a+`).
- **Signature:** `fn(obj: *const Obj, id: u32) -> u32`
- **Behavior (exact Python-simulated against machine code):**
  - If `id == 3`: returns `1` if `(*(u32*)(obj + 0x18c) & 0x20000) != 0`, else `0`.
  - Otherwise returns `0` iff `id ∈ {0x01, 0x0a, 0x0e, 0x12, 0x13, 0x15, 0x16, 0x1c, 0x1f, 0x20, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2b, 0x2c, 0x30, 0x33, 0x34, 0x35, 0x38, 0x39}` (23 unconditional zeros; 24 including `id == 3` with bit clear).
  - All other `id` values (including `0`, `0x3a`, and `> 0x3a`) return `1`.

### `NT-BATCH88-0014` — `0x40fd60` (`sub_14040fd60`, `.text`, 330 B `.pdata`, `argc = 2`)
- **Purpose:** Working-set trim eligibility predicate checking active-trim ownership, WS size vs `ws_min`, cache-line crossing of `ws_size + delta`, partition aging counter `part[+0x4900]`, and 7-bucket wrapping `u32` sum `sum(part.u32[0x1c24..0x1c40]) != *(u32*)(part[+0x44c0]+0x2c)`.
- **Signature:** `fn(ws: *const MmWsl, delta: u64) -> u32` (`0` or `1`)
- **Behavior:** Resolves `part = g_e300c8[ws.u16[+0xae]]`. When `(ws.u32[+0xb8] & 0x0f) == 0`, computes `owner = ws - 0x400` (`owner.u16[+0x4ae]` == `ws.u16[+0xae]`) and returns `0` immediately if `part.i32[+0x4b4] != -1 && part.ptr[+0x6a0] == owner`. Returns `0` if `ws_size <= ws_min` (unsigned `u64`). Loads `cap = part.u64[+0x4850]`. If `delta == 0` or `((ws_size + delta) ^ ws_size) & !0x3f != 0`, sets `flag = 1`, loads `age = part.u64[+0x4900]`, and early-returns `1` if `age < (cap >> 4) && ws_size >= (cap >> 4)`; else sets `flag = 0`. Returns `0` if `ws_size - ws_min < 3 * (cap >> 2)` or the wrapping 32-bit sum over the 7 `u32` counters `part[0x1c24, 0x1c28, 0x1c2c, 0x1c30, 0x1c34, 0x1c38, 0x1c3c]` equals `part.ptr[+0x44c0].u32[+0x2c]`. Before the final comparison, if `flag == 0`, **reloads `age = part.u64[+0x4900]`**; returns `(age < (part.ptr[+0x44c0].u64[+0x138] << 3)) as u32` (all page-count comparisons are unsigned `u64`).

### `NT-BATCH88-0015` — `0x83bc40` (`sub_14083bc40`, `PAGE`, 315 B `.pdata`, `argc = 4`)
- **Purpose:** Case-insensitive interned UTF-16LE string pool lookup with optional append.
- **Signature:** `fn(pool: *mut StrPool, s: *const u16, insert: u8, out_needed_cch: *mut u32) -> i32` (returns index `>= 0` or `-1`).
- **Layout (`StrPool`):** `+0x04: max_entries: u16`, `+0x06: count: u16`, `+0x08: pool_cap_cch: u16`, `+0x0a: pool_used_cch: u16`, `+0x10: offsets: *mut i16`, `+0x18: chars: *mut u16`.
- **Behavior:** Linearly searches `0..count` matching `chars + offsets[i]` via pointer equality or `_wcsicmp`. Sets `*out_needed_cch = 0` (if non-null) and returns index on hit. On miss: if `pool == NULL || s == NULL`, return `-1`. Measures `cch_incl = wcslen(s) + 1`. If `pool_used_cch + cch_incl > pool_cap_cch`, stores `*out_needed_cch = cch_incl` and returns `-1`. If `insert == 0 || count >= max_entries` or `b87::H07(cch_incl, 2, &mut cb)` fails, return `-1`. Copies `cb` bytes to `chars + pool_used_cch`, records `offsets[count] = old_used`, increments `count += 1`, and returns old `count`.
- **`QUIRK-BATCH88-0001`:** When inserting, `pool_used_cch` (`+0x0a`) is incremented by `1` *before* copying and then by `cch_incl` *after* copying (total advance = `cch_incl + 1` = `wcslen(s) + 2` code units, leaving a 1-`u16` gap after each NUL terminator). Preserve this exact stride.

### `NT-BATCH88-0016` — `0x4f6644` (`sub_1404f6644`, `.text`, 315 B `.pdata`, `argc = 1`)
- **Purpose:** Walks `PsLoadedModuleList` (`0xef5410`) and 16 hash buckets (`0xe38930`, stride `0x10`) to mark matching entries (flag bit `0x02` at `+0x40`) whose `addr0 (+0x50)` or `addr1 (+0x58)` falls within a module's `[base, base + size)` (`H17`), returning the module with the highest summed `weight (+0x18)`.
- **Signature:** `fn(out_weight: *mut u64) -> *const LdrEntry`
- **Behavior:** Zeroes `*out_weight`. Returns `NULL` if `(g_fc51fc & 1) == 0`, `g_e35fe5 != 0`, `PsLoadedModuleList.Flink == 0`, or all 16 buckets are empty. Otherwise traverses `PsLoadedModuleList` via `Blink` (`+0x08` — note reverse walk!), sums matching unmarked entry weights per module, tracks strict maximum (`>`), writes `*out_weight = max_weight`, and returns winning module pointer.

### `NT-BATCH88-0017` — `0x4265e8` (`sub_1404265e8`, `.text`, 315 B `.pdata`, `argc = 2`)
- **Purpose:** Converts an array of `0x400`-byte telemetry entries into `0x298`-byte snapshot entries, scaling 3 top-level timers and 26 sub-bucket `(u64, u64, u64)` triples by `1_000_000` (`0xf4240`) via `0x4269dc`.
- **Signature:** `fn(src: *const TeleSrc, dst: *mut TeleDst) -> ()`
- **Offsets:** Header: `dst[+0x00] = src[+0x04]` (`count: u32`), `dst[+0x04] = src[+0x00]`, `dst[+0x10] = src[+0x20]`. If `count == 0`, writes `dst[+0x08] = 0` and returns. Otherwise for each entry (`src_e` starting at `+0x2c`, stride `0x400`; `dst_e` starting at `+0x28`, stride `0x298`): sums `src_e[-4]+src_e[0]+src_e[+4]`, writes counts to `dst_e[-8..-0x04..0]` and `dst_e[+0x0c] = src_e[+0x24]`, scales `src_e[+0x1c/+0x14/+0x0c]` -> `dst_e[+0x10/+0x08/+0x04]`, then loops 26× (`src_b` starting at `src_e+0xcc`, stride `0x20`; `dst_b` starting at `dst_e+0x2c`, stride `0x18`) scaling `src_b[-0x10/-0x08/0]` -> `dst_b[-0x0c/-0x04/0]` and copying `u32` `src_b[+0x08]` -> `dst_b[+0x04]`. Writes `total_sum` to `dst[+0x08]`.

### `NT-BATCH88-0018` — `0x798d74` (`sub_140798d74`, `PAGE`, 314 B `.pdata`, `argc = 2`)
- **Purpose:** Decodes a 6-byte compression/stream header (magic `0xC039E510`) into a packed `u16` output descriptor and normalizes header flags.
- **Signature:** `fn(hdr: *mut CompHdr, out_desc: *mut u16) -> NTSTATUS`
- **Behavior:** Zeroes `*(u64*)out_desc`. Requires `hdr.u32[+0x00] == 0xC039E510` (else `0xC0000242`). Maps `hdr.u16[+0x04] & 7` to `{0:0xc, 1:0xd, 2:0xe, 3:0x10, 4:0x12, 5:0x14, 6:0x16, 7:0x18}`. Sets bit `7` (`0x80`) if `(hdr_w >> 3) & 1 != 0`, else `0x60`. If `(hdr_w >> 4) & 3 != 0`: returns `0xC0000002`. Clears bits `[5:4]` of `hdr.u16[+0x04]`, inserts `(hdr_w << 2)` into `out_desc` bits `[13:8]` (mask `0x3f00`) and `hdr_w` bit `14` (mask `0x4000`). If `(hdr_w & 0x3000) != 0` or `(hdr_w & 0x8000) != 0`, returns `0xC0000242`; else `0`.

### `NT-BATCH88-0019` — `0x7c6f6c` (`sub_1407c6f6c`, `PAGE`, 312 B `.pdata`, **`argc = 5` `GT4`**)
- **Purpose:** Walks and optionally validates a length-prefixed TLV container (`0x14`-byte header, `+0x04: payload_len: u32`) emitting `{type: u8 = 2, ptr: *const u8}` records (`16 B` stride).
- **Signature:** `fn(pkg: *const PkgHdr, validate: u8, out_entries: *mut PkgOutEntry, max_entries: u32, out_count: *mut u32) -> NTSTATUS`
- **Behavior:** Zeroes `out_entries[0..max_entries]` (`16 * max_entries` bytes) when non-null. Sets `total = 0x14 + pkg.payload_len`. Iterates entries starting at `pkg + 0x14` while `cur < pkg + total`. When `validate == 1`: requires `off + 0x14 <= total`, `entry_len (u16@+0x00) <= total - off`, `inner_off (u16@+0x02) <= entry_len`, `0x10 + inner_off <= entry_len`, `0x10 + inner_off + u16@+0x06 <= entry_len`, and if `u32@+0x08 != 0` then `(u32@+0x08 & 3) != 0` (else `0xC000003E`). Stores `{2, cur}` while `idx < max_entries`. Advances `cur += entry_len`, `idx += 1`. At end writes `*out_count = idx` (if non-null) and returns `0` if `max_entries >= idx` else `0xC0000023`.

### `NT-BATCH88-0020` — `0x6932d0` (`sub_1406932d0`, `.text`, 312 B `.pdata`, `argc = 1`)
- **Purpose:** Iterates `node = 0..g_fc5000` (re-reading `g_fc5000: u16` on each termination check) over NUMA node records `rdi = ctx[+0x10] + node*0xdf80 + 0x3ba8`. For each of 3 tiers (`tier = 0..3`, `LIST_ENTRY` head `tier_head = rdi + 0x148 + tier * 0x130`), checks active byte **`*(u8*)(tier_head - 0xa1)`** (= `rdi + 0xa7 + tier * 0x130`, relative to node record `rdi`). When active: (1) walks `LIST_ENTRY` `tier_head`, mapping each entry `e` to `obj = H10(e - 0x1a0)` and updating every `u64` in inline array `obj + 0x18` (count `obj.u32[+0x118]`) matching `(v & 0x0a) == 0x08` to `v | 2`; (2) walks secondary `LIST_ENTRY` at `rdi + 0x20` (running per active tier), updating every `u64` in inline array `e - 0x130` (count `*(u32*)(e - 0x30)`) matching `(v & 0x0a) == 0x08` to `v | 2`.
- **Signature:** `fn(ctx: *const NumaRoot) -> ()`

### `NT-BATCH88-0021` — `0x48b3ec` (`sub_14048b3ec`, `.text`, 311 B `.pdata`, `argc = 2`)
- **Purpose:** Selects a work item from the highest-priority active node slot in a `NodeQueue`, calling `H14` (`0x48b5e8`) when `strict != 0`, or checking `(item.u32[+0x180] & 2) == 0` when `strict == 0`.
- **Signature:** `fn(queue: *mut NodeQueue, strict: u32) -> *mut Item` (returns `NULL` if none; increments `queue[+0xf0]` on strict hit or `queue[+0xf4]` on non-strict hit). Also called directly by `NT-BATCH88-0007`.
- **Behavior:** Resolves `node_count = H07(queue).u32[+0x08]`. Zeroes `slot[i].u32[+0x24] = 0` for all `i < node_count`. Repeatedly selects the unvisited (`slot[+0x24] == 0`) slot with non-zero and strictly greatest `slot.u32[+0x20]` (unsigned, first-wins on ties), walks its `LIST_ENTRY` at `slot + 0x10` resolving **`item = entry - 0x1b0`**, tests `H14(item) != 0` (`strict != 0`) or `(item.u32[+0x180] & 2) == 0` (`strict == 0`), and marks exhausted slots visited (`slot[+0x24] = 1`).

### `NT-BATCH88-0022` — `0xc3052c` (`sub_140c3052c`, `INIT`, 309 B `.pdata`, **`argc = 5` `GT4`**)
- **Purpose:** Extracts the 1-based `target_idx`-th NUL-terminated ASCII string from an SMBIOS-style record's trailing string table (starting at `rec + rec.u8[+0x01]`), bounded by `[buf_start, buf_start + buf_len - 1)`, max length `65` (`<= 0x40` before NUL), trims leading and trailing `" \t\r"` (`0x27b88`) via `strchr`, and allocates a UTF-16LE `UNICODE_STRING` via `RtlAnsiStringToUnicodeString(out_ustr, &ansi, 1)`.
- **Signature:** `fn(rec: *const SmbiosHdr, target_idx: u8, buf_start: *const u8, buf_len: u32, out_ustr: *mut UNICODE_STRING) -> NTSTATUS`
- **Behavior:** Returns `0xC0000225` if `target_idx == 0`, double-NUL encountered early, bounds exceeded, or length `> 0x40`. Sets `ansi.MaxLen = ansi.Len + 1` after trimming.

### `NT-BATCH88-0023` — `0x33dce0` (`sub_14033dce0`, `.text`, 304 B `.pdata`, `argc = 3`)
- **Purpose:** HAL interrupt GSIV-to-controller/line lookup (`connect.c`, `0x10b70`).
- **Signature:** `fn(gsiv: u32, out_ctrl: *mut *const Ctrl, out_line: *mut *const LineDesc) -> NTSTATUS`
- **Behavior:** Calls `H04(gsiv, gsiv + 1)` to locate the matching line range; on miss writes `0xf8fce0=0, 0xf8fcf0=file, 0xf8fcb4=0x12, 0xf8fcbc=0, 0xf8fce8=0x274`, `*out_ctrl=0, *out_line=0`, returns `0xC000000D`. Computes `pin = range.u32[+0x14] - range.u32[+0x1c] + gsiv`, looks up controller via `H05(range.u32[+0x10])`; on miss records `code=0x11, line=0x281` and returns `0xC0000225`. Scans `ctrl+0x108` list for `r.start (+0x14) <= pin < r.end (+0x18)`; on miss calls `H16(ctrl, 0x12, 0, file, 0x291)` and returns `0xC0000225`. On hit sets `*out_ctrl = ctrl`, `*out_line = r.arr (+0x28) + (pin - r.start) * 0x38`, returns `0`.

### `NT-BATCH88-0024` — `0x3cd6dc` (`sub_1403cd6dc`, `.text`, 302 B `.pdata`, **`argc = 6` `GT4`**, `preserve_rax = 2`)
- **Purpose:** Appends or coalesces a 16-byte event record into a ring buffer (`ctx[+0x128]`), wrapping `cursor (+0x08)` back to `1` when `cursor >= cap (+0x00)`.
- **Signature:** `fn(ctx: *const TraceCtx, kind_hi2: u32, val_a: u64, val_b: u64, tag_u16: u16, subtype_lo4: u8) -> ()`
- **Entry layout (`16 B`):** `+0x00: a: u32` (low bit = `val_a >= 1<<32`), `+0x04: b: u32` (low bit = `val_b >= 1<<32`), `+0x08: tag: u16`, `+0x0a: ctx_tag: u16` (`ctx[+0x0c]`), `+0x0c: flags: u8` (`(kind_hi2 << 6) | ((ctx[+0x00] & 3) << 4) | (subtype_lo4 & 0xf)`), `+0x0d: 0`, `+0x0e: count: u16 = 1`.
- **Behavior:** Increments `total (+0x04)`. If `cursor != 1` and `H08(cur, prev) != 0` and `prev.count < 0xFFFF`: increments `prev.count` and global `0xef4f84`. Else increments global `0xef4f88` and `cursor`.

### `NT-BATCH88-0025` — `0x5ef5f0` (`sub_1405ef5f0`, `.text`, 298 B `.pdata`, `argc = 2`)
- **Purpose:** Initializes a `0x38e0`-byte subsystem context (`ctx[+0x00] = &g_e28340`, zeroes `+0x58..+0x38e0` and `+0x08..+0x58`, initializes embedded sub-headers via `H40` at `+0x10` len `0x48` and `+0x78` len `0x840`, clears 255 `0x30`-byte entries at `+0x8d0`), resets global `0xf04fe0..0xf04ff8` table (64 `u64` slots filled with `0xf04fe1`), stores `*arg2` at `ctx[+0x38d8]`, and calls `RtlRunOnceInitialize` on 4 slots at `ctx+0x38a0..+0x38d0` (`0x10` stride).
- **Signature:** `fn(ctx: *mut SubsysCtx, init_ptr: *const u64) -> ()`

### `NT-BATCH88-0026` — `0x7faf1c` (`sub_1407faf1c`, `PAGE`, 296 B `.pdata`, `argc = 2`)
- **Purpose:** Computes packed per-NUMA-node MM region offsets from `base_va` (optionally populating pointer fields of `out_ctx` when non-null) and returns total byte size relative to `base_va`.
- **Signature:** `fn(out_ctx: *mut NodeLayoutCtx, base_va: u64) -> u64`
- **Formula:** `nodes = g_fc5000` (`u16`), `c: u32 = (nodes as u32).wrapping_mul(g_e2dd0c)`. Writes `out[+0x1bd8] = base_va`. First two region sizes truncate `4*c` and `2*c` to `u32` before zero-extending and shifting: `off = ((4u32.wrapping_mul(c)) as u64) << 3` -> `out[+0x3ff0]`; `off = align64(off + (((2u32.wrapping_mul(c)) as u64) << 4))` -> `out[+0x10]`. `off += (nodes as u64) * 0xdf80` -> `out[+0x3fe8]`. Lazily caches wrapping `u32` `g_e2ffe0 = ((16*d0 + 16*d1 + 16*d2 + 8*d3) * g_fc5002)` if zero, zero-extending to `u64` before `off += (g_e2ffe0 as u64) * (nodes as u64) * 0x58` -> `out[+0x4110]`. `off = align16(off + H41())` -> `out[+0x1c0]`. Returns `off + (H42() << 5)` (`H42()` is `0x600`/node, so `H42() << 5` is `0xc000`/node).

### `NT-BATCH88-0027` — `0x445494` (`sub_140445494`, `.text`, 288 B `.pdata`, `argc = 3`)
- **Purpose:** Updates a shadow/leaf PTE value at `ctx[+0x10]` via `0x2995c0` (`NT-MM-0050`), masking dirty/prototype bits conditionally on bit 10, optionally re-encoding physical page frame number + 4-bit tag from `obj_opt.u16[+0xac]` and `pfn_hi` via `H06` (`0x371a08`) or `H01` (`0x2a6300`).
- **Signature:** `fn(ctx: *mut PteCtx, obj_opt: *const ObjOpt, pfn_hi: u32) -> ()`
- **Behavior:**
  1. Read `old_pte = ctx.u64[+0x10]`, `keep_bit1 = (old_pte >> 1) & 1`.
  2. Call `v = sub_1402995c0(&old_pte)`.
  3. Apply bit-10-conditional clear mask: if `(v & 0x400) != 0`, `pte = v & !0x800` (clears bit 11 only, `-0x801`); else `pte = v & !0x08` (clears bit 3 only, `-9`).
  4. Secondary clear on `old_pte`: if `(old_pte & 0x400) == 0`, clear bits 1 and 2 (`pte &= !0x06`).
  5. If `obj_opt == NULL`: write `ctx.u64[+0x10] = pte` and return.
  6. Else (`obj_opt != NULL`): read `tag4 = (obj_opt.u16[+0xac] & 0x0f) as u64`. If `pte == 0`: `encoded = H06(pfn_hi)`. Else: if `g_e2dcc0 != 0` then (if `(pte & 0x10) != 0` `pte &= !0x10` else `pte &= !g_e2dcc0`); `combined = ((pfn_hi as u64) << 32) | (pte & 0xffff_ffff)`; `encoded = H01(combined)`. Write `ctx.u64[+0x10] = (encoded & !0xf000) | (tag4 << 12) | 0x4 | (if keep_bit1 != 0 { 0x2 } else { 0 })` and return.

### `NT-BATCH88-0028` — `0x528610` (`sub_140528610`, `.text`, 287 B `.pdata`, `argc = 2`)
- **Purpose:** `SymCryptSha512Result`: appends `0x80` padding byte, zero-fills via `H19`, flushes full 128-byte block via `0x5270f4` if `bytes_in_buf > 0x70`, writes big-endian 128-bit bit-length at `buf[0x70..0x80]`, compresses final block via `0x5270f4`, byte-swaps 8 `u64` hash words to `out_digest[0..64]`, wipes entire `0xe0`-byte state via `H19`, and reloads standard FIPS 180-4 SHA-512 IV from `0x20490..0x204c0`.
- **Signature:** `fn(state: *mut Sha512State, out_digest: *mut [u8; 64]) -> ()`

### `NT-BATCH88-0029` — `0x834d98` (`sub_140834d98`, `PAGE`, 275 B `.pdata`, `argc = 3`)
- **Purpose:** Evaluates a policy/revocation rule array (`ctx[+0x10]`: `+0x28: *const Rule` stride `0x78`, `+0x30: count: u32`) against target threshold `*ver_ptr`.
- **Signature:** `fn(ctx: *mut PolicyCtx, ver_ptr: *const i64, out_ctx: *const PolicyAux) -> NTSTATUS` (`0` or `0xC0000603`)
- **Behavior:** For each rule `r` (`+0x00: table_id`, `+0x04: key_len`, `+0x08: key[]`): calls `0x6a2cc4(table_id, key, key_len, &mut val, &mut flag, &mut low28)`. On hit: increments match count; if `*ver_ptr == 0` sets bit `26` of `ctx[+0x08]`; else if `*ver_ptr >= val` sets bit `24`; else if `low28 != 0 && H48(low28, out_ctx[+0x10]) != 0` reverts match count, sets `status = 0`, and continues; else sets bit `25`. Tracks `all_flagged &= (flag != 0)`. After loop: if `match_count != 0`, forces `status = 0xC0000603` and sets bit `23` of `ctx[+0x08]` if `all_flagged`.

### `NT-BATCH88-0030` — `0x52ceec` (`sub_14052ceec`, `.text`, 266 B `.pdata`, `argc = 3`)
- **Purpose:** Multi-digit arbitrary-precision addition `dst = a + b` over SymCrypt `INT` headers (`+0x04: n_digits: u32`, limbs starting at `+0x20`, `64 B` = `16 u32` per digit).
- **Signature:** `fn(a: *const ScInt, b: *const ScInt, dst: *mut ScInt) -> u32` (returns final carry out `0`/`1`).
- **Behavior:** Adds `min(a.n, b.n)` digits via `0x535fe0`, propagates carry through the remaining `16 * |a.n - b.n|` `u32` words of the longer operand, and if `max(a.n, b.n) < dst.n`, wipes the tail via `H19`, stores final carry into the first tail `u32`, and returns `0` (else returns carry).

---

## 4. Co-Specced Helpers (`NT-BATCH88-H01`..`H48`)

| ID | RVA | Summary Behavioral Contract |
|---|---|---|
| `H01` | `0x2a6300` | `(v: u64) -> u64`: if `g_e2dcc0 == 0` return `v`; else if `(v & g_e2dcc0) != 0` return `v \| 0x10`; else return `v \| g_e2dcc0`. |
| `H02` | `0x2ab9d0` | `(obj: *const Obj) -> u64`: reads `d = obj[+0x28]`, `p = d & !3`; if `d & 1` returns `p[+0x28][+0x10]`; if `d & 2` returns `p[+0x28][+0x00]`; else `p`. |
| `H03` | `0x320210` | `(owner: *const Owner) -> u32`: checks `p = g_e300c8[owner.u16[+0x4ae]]`; returns `1` iff `p[+0x4b4] != -1 && p[+0x6a0] == owner`. |
| `H04` | `0x33cd6c` | `(start: u32, end: u32) -> *const LineRange`: scans `g_fc2f30` controller list (`+0x108` line list) returning first entry whose `[base, base+span)` overlaps `[start, end)`. |
| `H05` | `0x33cdf4` | `(ctrl_id: u32) -> *const Ctrl`: scans `g_fc2f30` returning entry with `u32[+0x100] == ctrl_id`, else `NULL`. |
| `H06` | `0x371a08` | `(hi: u32) -> u64`: calls `H01(hi << 32)` inlined. |
| `H07` | `0x3cc294` | `(q: *const NodeQueue) -> *const NodeDesc`: returns `&g_e2dc18` if `q[+0x24] != 0`, else `*(g_e2dc38 + part_idx*0x180 + 0x178)`. |
| `H08` | `0x3cf5ac` | `(a: *const Entry, b: *const Entry) -> u32`: matches `tag (+0x08)`, `ctx_tag (+0x0a)`, both `subtype_lo4` `<= 4` or both `> 4`, both `a.u32[+0x00]` low bits `0`, and `\|a.v - b.v\| <= max(a.v, b.v) / 10` (exact formula: `(max * 0xcccccccd) >> 35`). |
| `H09` | `0x42e5e0` | **`argc = 6` (`GT4`)**: `RtlStringCbCopyExW` fail/fill post-processor handling `STRSAFE_FILL_ON_FAILURE` (`0x400`), `STRSAFE_NULL_ON_FAILURE` (`0x800`), `STRSAFE_IGNORE_NULLS`/`NO_TRUNCATION` (`0x1000`). |
| `H10` | `0x439340` | `(e: *const Entry) -> *const Entry`: returns `e` if `e.u32[+0x140] != 0 || e.u8[+0x146] != 0 || e.u8[+0x144] != 0`, else `e.ptr[+0x248]` (falling back to `e` if `NULL`). |
| `H11` | `0x45772c` | `RtlStringCbLengthW(s: *const u16, cb_max: usize, out_cb: *mut usize) -> NTSTATUS`: rejects `s == NULL` or `cb_max/2 > 0x7fffffff` or missing NUL with `0xC000000D`. |
| `H12` | `0x47a4a4` | `(item: *mut Item)`: if `(item[+0x180] & 2) == 0`, sets bit `1`, decrements `bucket[+0x0c]` (`bucket = item[+0x150]`), and if all 3 tier counts at `group+0x94` (`group = bucket[+0xb0]`, stride `0x130`) are zero, clears byte `proc_cfg[+0x10] + (group.u32[+0x38] as u64)*0xdf80 + 0x3bc0`. |
| `H13` | `0x48b52c` | `(q: *mut NodeQueue, unused_slot: u32) -> u32` (`argc = 2`, `arg2` unused): iterates all `i = 0..H07(q).u32[+0x08]` slots (without checking `slot[+0x20]`), computes `quota = H15(q, i)`, walks `LIST_ENTRY` at `slot[i]+0x10` resolving **`item = entry - 0x1a0`**, and on `H14(item) != 0` unconditionally increments `q[+0xe0] += 1`, and while `quota > 0` increments `q[+0xe8] += 1`, decrements `quota -= 1`, zeroes `*(u64*)(entry - 0x30)` (`item[+0x170]`), and sets `ret = 1`. |
| `H14` | `0x48b5e8` | `(item: *const Item) -> u32`: requires `(item.u32[+0x180] & 3) == 1` and `mask = item.u64[+0x170] != 0`; starts at `idx = g_f22ad8[(item.u16[+0x178] << 6) + mask.trailing_zeros()]`, forms `rem = (prcb0.u64[+0x8e60] & mask) | prcb0.u64[+0xc8]`, and walks linearly (`idx += 1`, clearing `prcb.u64[+0xc8]`): if `cur_thread != idle_thread` and `!= item.ptr[+0x148]`, increments `q[+0xe0]` and returns `1`; if `== item.ptr[+0x148]`, increments `self_hits`. After loop increments `q[+0xe4]` if `self_hits != 0` else `q[+0xdc]`, returning `0`. |
| `H15` | `0x48b6bc` | `(q: *const NodeQueue, slot_idx: u32) -> u32`: counts **completely idle SMT cores/sibling sets** across `q.u32[+0x14]` 16-byte `GROUP_AFFINITY` entries (`+0x00: mask: u64`, `+0x08: group: u16`) at `*(q[+0x88] + slot_idx*0x30)`. For each set bit in `rem`, forms `core = (prcb0.u64[+0x8e60] & rem) | prcb0.u64[+0xc8]`, clears `rem &= !core`, and walks linearly (`idx = prcb_idx`, `idx += 1`) while `core != 0` verifying every sibling satisfies `p.ptr[+0x08] == p.ptr[+0x18]` (idle), clearing `core &= !p.u64[+0xc8]`; increments `idle_cores` iff all siblings in `core` are idle. |
| `H16` | `0x49cac0` | **`argc = 5` (`GT4`)**: stores `(ctrl, code, subcode, file, line)` into globals `0xf8fce0/b4/bc/f0/e8` and mirrors `(code, subcode, file, line)` into `ctrl[+0x13c..+0x150]` when non-null. |
| `H17` | `0x4a4168` | `(mod: *const LdrEntry, addr: u64) -> u32`: returns `1` iff `mod.base (+0x30) <= addr < mod.base + mod.size (+0x40)`. |
| `H18` | `0x51ed20` | `prax = 2`: `SymCryptWipe` SSE2/scalar zeroer (`dst, len`). |
| `H19` | `0x51f3e4` | 15-byte wrapper calling `H18(dst, len)`. |
| `H20` | `0x523c2c` | Calls `H21(ctx.u32[+0x40] + ctx.u32[+0x18])`. |
| `H21` | `0x524f1c` | Wrapper calling `H26(n)`. |
| `H22` | `0x525824` | Wrapper calling `H25(n)`. |
| `H23` | `0x52c9a4` | `(x: u32, d: u32) -> u32`: if `1 <= d <= 4` return `x * d + 0x20`, else `0`. |
| `H24` | `0x52c9c0` | `(ctx: *const KeyScratchCtx) -> u32`: `d = ctx.u32[+0x08] & 0xf`; if `1 <= d <= 4` return `d * ctx.u32[+0x24] + 0x20`, else `0`. |
| `H25` | `0x5351f8` | `(n: u32) -> u32`: if `1 <= n <= 0x800` return `H27(n) + (n << 7) + 0x40`, else `0`. |
| `H26` | `0x53537c` | `(n: u32) -> u32`: if `n == 0` return `1`; if `n > 0x100000` return `n`; else return `(n + 0x1ff) >> 9`. |
| `H27` | `0x535a28` | `(n: u32) -> u32`: if `1 <= n <= 0x800` return `(n + 1) << 6`, else `0`. |
| `H28` | `0x5ec184` | `(c1: u32, c2: u32) -> u8`: Hangul L+V or LV+T (`H29`) composability predicate. |
| `H29` | `0x5ec230` | `(cp: u32) -> u8`: returns `1` iff `0xAC00 <= cp <= 0xD7A3 && (cp - 0xAC00) % 28 == 0` (Hangul LV syllable). |
| `H30` | `0x5f0a28` | `(ptr: *mut u64)`: aligns `*ptr` upward to a 32-byte boundary (`(p + 0x20) & !0x1f` when `p & 0x1f != 0`). |
| `H31` | `0x5f23cc` | Calls `H32(strm)`; if `0`, calls `H35(strm.state)`. |
| `H32` | `0x5f2404` | Zlib `deflateResetKeep`: returns `-2` if `H33(strm) != 0`; zeroes `strm.u32[+0x0c]` (`total_in`) & `strm.u32[+0x1c]` (`total_out`), sets `strm.ptr[+0x20] = NULL` (`msg`), `strm.u32[+0x48] = 2` (`data_type`), `strm.u32[+0x4c] = adler32(0, NULL, 0)`, `s.ptr[+0x20] = s.ptr[+0x10]` (`pending_out`), `s.u32[+0x28] = 0` (`pending`), negates signed `s.i32[+0x2c]` (`wrap`) if `< 0`, sets `s.u32[+0x08] = 0x2a` unconditionally, `s.i32[+0x40] = -2` (`last_flush`), sets `dyn_tree` pointers (`+0xb90/+0xba8/+0xbc0`) and `stat_desc` (`+0xba0/+0xbb8/+0xbd0` = `0xb700/40/20`), zeroes `s.u16[+0x175c]` (`bi_buf`) and `s.i32[+0x1760]` (`bi_valid`), calls `H39(s)`, returns `0`. |
| `H33` | `0x5f24f4` | Zlib stream/state validator (checks non-null `zalloc`/`zfree`/back-ptr and `status` magic `0x71`, `0x29a`, or bitmask `0x2002000088000001` over `42..103`). |
| `H34` | `0x5f3d28` | Zlib `flush_pending`: calls `H37` (`_tr_flush_bits`), copies `min(pending, avail_out)` to `next_out`, updates `u32 total_out` (`+0x1c`), resets `pending_out` when drained. |
| `H35` | `0x5f3da4` | Zlib `lm_init`: sets `window_size (+0xa8) = 2*w_size (+0x94)`, zeroes `head (+0xb8)` (`hash_size (+0xc4) * 2` bytes), loads `0x9360[level (+0xfc)]` parameters, resets match/lookahead counters (`+0xe4/+0xd4/+0xec/+0x1758`). |
| `H36` | `0x5ff890` | Zlib `_tr_stored_block`: writes 3-bit stored-block header (unmasked `last as u16`, signed `bi_valid <= 13` else flushes 16 bits to `pending_buf` before shifting), aligns via `H38`, writes `LEN`/`NLEN`, skips `memmove` when `stored_len == 0` (so `buf == NULL` is valid). |
| `H37` | `0x5ff9a0` | Zlib `bi_flush`: signed `i32` comparisons on `bi_valid` (`== 16` -> 2 bytes; else `>= 8` -> 1 byte). |
| `H38` | `0x5ffa20` | Zlib `bi_windup`: signed `i32` comparisons on `bi_valid` (`> 8` -> 2 bytes; else `> 0` -> 1 byte) and zeroes `bi_buf`/`bi_valid`. |
| `H39` | `0x60040c` | Zlib `init_block`: zeroes **only the 2-byte `u16` `.Freq` field** (offset `+0` of each 4-byte `ct_data`, leaving `.Dad`/`.Len` at `+2` untouched) across `dyn_ltree` (`+0x10c`, `0x11e` entries), `dyn_dtree` (`+0xa00`, `0x1e` entries), `bl_tree` (`+0xaf4`, `0x13` entries); sets `dyn_ltree[256].Freq = 1` (`+0x50c`); zeroes `sym_next` (`+0x1744`), `opt_len`/`static_len` (`+0x174c..+0x1754` as `u64`), and `matches` (`+0x1754`), leaving `sym_end` (`+0x1748`) untouched. |
| `H40` | `0x603d94` | `(buf: *mut u8, len: u32)`: zeroes `buf[0..len]`, sets `u64[+0x20] = !0`, `u32[+0x34] = if len >= 0x38 { len - 0x38 } else { 0 }`. |
| `H41` | `0x672a38` | `() -> u64`: returns `(g_e2dd00[0] * g_fc5000) << 4`. |
| `H42` | `0x6839c0` | `() -> u64`: returns `(g_fc5000 * 3) << 9` (`0x600` per node; `0026` shifts `<< 5` on top = `0xc000` per node). |
| `H43` | `0x791ae8` | Lazily resolves `c1` via `H45`, then returns `0x79197c(tables, c1, cp2)`. |
| `H44` | `0x791b34` | **`argc = 5` (`GT4`)**: lazily resolves `c1` (`H45`), `H47`, `0x79197c(tables, c1, d)` -> `c12`, then returns `0x79197c(tables, c12, cp2)`. |
| `H45` | `0x791c00` | `(tables, cp) -> u16`: signed 32-bit remainder `idx = (cp as i32) % tables.i32[+0x38]`, `v = hash_buckets[idx]`; if `(v & 0xe000) == 0`, walks `hash_chains` starting at wrapping `u16` `pos = v.wrapping_add(v)` while `key = hash_chains[pos]` is non-zero and `(key as u32) != cp` (`pos = pos.wrapping_add(2)`), then `v = hash_chains[pos + 1]`; returns `class_values[v & 0x1fff]`. |
| `H46` | `0x791c6c` | **`argc = 6` (`GT4`)**: backward UTF-16 codepoint & `(ccc, flags)` decoder handling surrogate pairs; compares `*io_prev_ptr` to `cur_ptr - 2` bytes (`cur_ptr - 1` `u16` units) to decide whether to decode backward. |
| `H47` | `0x791e10` | `(tables, cp) -> u16`: identical signed modulo and indirect collision-chain lookup to `H45`, returning `class_values[(v & 0x1fff) + 1]`. |
| `H48` | `0x834a44` | `(off: u32, aux: *const PolicyAux) -> u8`: checks `g_fd8098[+0xa0] != 0`, scans `pool_base + off` entry array against `aux[+0x28]` (`count = +0x30`, stride `0x78`) matching `u32` ID + `memcmp` key. |

---

## 5. Python-Verified Test Vectors

| Item | Input | Expected Output |
|---|---|---|
| `0001` (`0x6b7d70`) | `[0x02, 'A', 0x00, 0x00]`, `out_cap = 16` | `(0, b"AAAA")`, `out_sz = 4` (`fmt: 13 -> 12`) |
| `0001` (`0x6b7d70`) | `[0x04, 'A', 'B', 0x03, 0x10]`, `out_cap = 16` | `(0, b"ABABABAB")`, `out_sz = 8` |
| `0001` (`0x6b7d70`) | `[0x00, b'a'..b'h', 0x00, b'i'..b'p', 0x01, 0x00, 0x10]` | `(0, b"abcdefghijklmnopopo")`, `out_sz = 19` |
| `0001` (`0x6b7d70`) | `[0x02, 'A', 0x00, 0x10]` (disp=2 > di=1) / `[0x01, 0x00]` | `0xC0000242` / `0xC0000242` |
| `0002` (`0x4bc13c`) | `ValueType=1 (INT64)`, `Name="A"`, `ValueCount=2` | `req_bytes = 60` (`0x3c`) |
| `0002` (`0x4bc13c`) | `ValueType=3 (STRING)`, `Name="AB"`, `["X","YZ"]` | `req_bytes = 92` (`0x5c`) |
| `0009` (`0x5242e4`) | `(alg=1, p0=32, p1=32, p2=1, p3=64)` | `(1, d=[1,1,1], s0c=5120, s10=320, s14=64, s18=224, s1c=320, s20=96, s24=1760, tag=0x43)` |
| `0009` (`0x5242e4`) | `(alg=3, p0=128, p1=129, p2=2, p3=256)` | `(1, d=[2,3,1], s0c=2528, s10=512, s14=128, s18=288, s1c=704, s20=96, s24=3232, tag=0x62)` |
| `0009` (`0x5242e4`) | `(alg=1, p0=129, p1=1, p2=1, p3=1)` | `(0, unchanged)` |
| `0013` (`0x72d2b4`) | `id = 0 / 1 / 3(f=0) / 3(f=0x20000) / 0x39 / 0x3a / 0xff` | `1 / 0 / 0 / 1 / 0 / 1 / 1` |
| `0018` (`0x798d74`) | `(0xc039e510, 0x0000)` / `(0xc039e510, 0x4f0f)` / `(0xc039e510, 0x0010)` | `(0x0, 0x6c, 0x0)` / `(0x0, 0x7c98, 0x4f0f)` / `(0xC0000002, 0x6c, 0x10)` |
| `0026` (`0x7faf1c`) | `base=0, nodes=1, b2=1, d0c=1, d00=[4,0,0,0]` | `3ff0=0x20, 10=0x40, 3fe8=0xdfc0, e2ffe0=0x40, 4110=0xf5c0, 1c0=0xf600, ret=0x1b600` (`0xf600 + (0x600 << 5)`) |
| `0027` (`0x445494`) | `old=0x402, v=0xc02, obj=NULL` / `old=0x006, v=0x00e, obj=NULL` / `old=0x402, v=0x402, obj(ac=0x35), hi=0x12, g_mask=0` | `0x402` (`!0x800`) / `0x000` (`!0x08 & !0x06`) / `0x0000_0012_0000_5406` (`tag4=5 << 12 \| 4 \| 2`) |
| `0014` (`0x40fd60`) | `ws_size=0x100, ws_min=0x10, delta=1` (`flag=0`, same 64-page line), `cap=0x80, age=0x10, bsum=1!=stats_2c=2, stats_138=0x10` | `1` (reloads `age=0x10 < 0x80`, does NOT compare `u64::MAX`) |
| `H15` (`0x48b6bc`) | 2 SMT cores `{0,1}` (both idle) and `{2,3}` (CPU 2 idle, CPU 3 busy), `entry.mask=0xF` | `1` (counts completely idle SMT cores only) |
| `0007` (`0x46d600`) | `count <= threshold`, `tier_counts=[1,0,0]` / `tier_counts=[1,1,0], rev=0` / `rev=1` | early exit `8` (`sum <= 1`) / searches `[1, 2]` / searches `[2, 1]` |
| `0003` (`0x791f20`) | `cp=0xAC00, +0x70=1` / `cp=0xD7A4` / `cp=0xD7B0` / `cp=0x115F, form=0x10d` | `*out_is_norm=0` / re-dispatch `0xfb` / re-dispatch `0x00` / re-dispatch `0xfb` |
| `H08` (`0x3cf5ac`) | `tol(100,110) / tol(100,111) / tol(100,112) / tol(100,90) / tol(100,89)` | `1 / 1 / 0 / 1 / 0` (asymmetric: `diff <= max(a,b) / 10`) |
| `H23/H25/H26/H27` | `H23(64,3)` / `H25(1,2,0x801)` / `H26(0,1,512,513)` / `H27(1,2,0x801)` | `224` / `[320,512,0]` / `[1,1,1,2]` / `[128,192,0]` |
| `H29` (`0x5ec230`) | `0xAC00 / 0xAC01 / 0xAC1C / 0xD788 / 0xD7A3 / 0xD7A4` | `1 / 0 / 1 / 1 / 0 / 0` |
| `H45/H47` (`0x791c00`/`e10`) | Direct bucket `v=0x2003` (`&0xe000!=0`); indirect `v=0x0001` -> chain `[key=0x41, val=0x2005, 0, 0x2000]` | Direct: `class[3]`/`class[4]`; chain hit `0x41`: `class[5]`/`class[6]`; non-BMP `0x10041`: sentinel `class[0]`/`class[1]` |
