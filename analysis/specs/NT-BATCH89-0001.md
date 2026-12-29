# NT-BATCH89-0001 — Clean-Room Behavioral Specifications (CRT Wide Scanset Reader, Complete Unicode Normalization Engine & Hangul Composer/Decomposer, SymCrypt RSA/Modulus/Fdef Arithmetic & Barrett Reduction & ARX Stream Hash & CNG Hash Initializer Dispatch, `REG_MULTI_SZ` Appender, `DEV_QUERY_FLAG_*` Formatter, 13-Arg Timer/Frame Initializer, Binary Rule Expression Evaluator, XSAVE Extended-Context Length Calculator, 2 MiB Large-Page Occupancy Check, MDL Segment Alignment/Bounds Validator, Interned Case-Insensitive `UNICODE_STRING` BST, Hive Stack-Frame Cell Mapper, Partition/Pagefile Flag Evaluator, Base-10 `u32` UTF-16LE Formatter, Binary TLV Record Conflict Checker, Cache Quota Tuner, HAL Interrupt Affinity Converter, Active CPU-Group Budget Updater, Glyph Row-Height Selector, Thread Target-Processor Eligibility Check, PE Data-Directory RVA/VA Resolver, ASN.1 DER Integer/TLV Parser, INI `%VAR%` Key Lookup, Segment-Heap Coalescer & RB-Tree Re-Inserter, and Exclusion-List Range Splitter)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH89-0001` (items `NT-BATCH89-0001`..`NT-BATCH89-0035`, plus **116** co-specced helpers `NT-BATCH89-H001`..`NT-BATCH89-H116`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Baseline exclusion | `/tmp/pn_fast1181_manifest.tsv` (1,181 entries) + `analysis/specs/NT-BATCH88-0001.md` (78 entries) + all prior `analysis/specs/NT-*.md` / `NT-*.toml` spec definitions (**0 overlaps** across all 35 main functions and all 116 helpers) |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/unwind/reloc/DVRT audit + machine-code behavioral analysis via `/usr/bin/objdump`; `official` for WDK-documented `UNICODE_STRING`/`RTL_BITMAP64`/`IMAGE_NT_HEADERS64`/`ExAllocatePool2`/`RtlRbInsertNodeEx`/`RtlRbRemoveNode`/FIPS 180-4/MD5/SHA-1/SHA-256/SHA-384/SHA-512 IVs & `[MS-ERREF]` `NTSTATUS` contracts; `target-binary-fact` for PE/export/table/global-data metadata; prose, tables, formulas, and Python-verified test vectors only — zero copied pseudocode, disassembly, or implementation code) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch89`) |

> [!NOTE]
> **Relocation, DVRT, unwind & split-chunk audit:** All **151 functions** (35 main + 116 helpers) in `NT-BATCH89-0001` have **0 base `.reloc` overlaps** (12,851 entries) and **0 DVRT overlaps** (`LoadConfig` RVA `0x6560`, `dvrt_off = 0x66dc` at `LoadConfig+0xe0`, `dvrt_sec = 36` [`.reloc`], `ver = 1`, `size = 0xfe60`, 416 non-zero-type `sym=3` sites / 414 unique RVAs).
> - **All 151 functions** have **zero SEH / exception / termination handlers** (`flags = [0]`, `chained = 0`, `has_handler = 0`) and **zero exports** (all 151 are internal kernel routines).
> - **Strict chunk-boundary audit:** All 151 functions satisfy `nat <= pdata` and terminate strictly with `ret`/`jmp` prior to `end` (no fallthrough into adjacent split chunks). **All 35 main functions** satisfy `nat == pdata - 1`. Among the 116 helpers, 98 satisfy `nat == pdata - 1`, 3 satisfy `nat == pdata` (`H069` `0x53afa0`, `H070` `0x53aff0`, `H071` `0x53b040` — exact-fit scalar loop kernels with no trailing `0xcc`), and 15 have `2..13 B` unreachable MSVC inter-block `0xcc` padding.
> - **All 151 functions are `safe=1` (`reason = ok`)** in `/tmp/flex_native_ntoskrnl_v84/fear_native_manifest.tsv` (`preserve_rax = 2` on `M0021` `0xad48c4`, `H010` `0x46bc5c`, `H050` `0x52d700`, `H063` `0x535558`; `preserve_rax = 1` on `H025` `0x51dd90`; `0` on the remaining 146).
> - **Zero targets acquire any spinlock, mutex, pushlock, or rundown protection; zero targets emit `lock`-prefixed instructions, memory `xchg`/`cmpxchg`/`xadd`, `gs:`/`fs:` segment reads, `KUSER_SHARED_DATA` (`0xFFFFF780...`), `PTE_BASE`/self-map (`0xFFFFF680...`/`0xFFFFF6FB...`/`-0x98000000000`/`-0x97f...`), control/debug-register reads/writes, indirect calls/jumps, `int 0x29`, reachable `int3`, `__ImageBase` (`lea [rip - ...]`), `pause`/`lfence`/`mfence`/`sfence`/cache-flush intrinsics, or image-base-relative RVA tables.**
> - **String-literal audit:** Pooled in-section UTF-16LE string literals referenced by `M0005` (`0xaf51c0`, `0xaf5200`, `0xaf5240`, `0xaf5270` in `PAGE`) were verified to lie outside `.pdata` (pure data, zero code pointers).
> - **External callee reuse:** Every external callee across all 151 functions is **already present in `/tmp/pn_fast1181_manifest.tsv` (24 callees) or `analysis/specs/NT-BATCH88-0001.md` (11 callees)** — **0 unimplemented external callees**. All 35 external callee signatures and `argc` counts were cross-checked against both prior `NT-*.md` specs and the binary.
> - **High-leverage size total:** **`8,471 B .pdata` / `8,436 B` manifest native** (main 35) + **`12,864 B .pdata` / `12,700 B` manifest native** (116 helpers) = **`21,335 B .pdata` / `21,136 B` manifest native**.
> - **Notable exclusions during scanning:**
>   - `0x5f411c` (10,050 B, `.text`): **excluded** — calls `0x5f6864` (`unsafe:large_var_bank`).
>   - `0x5f0d50` (4,244 B, `.text`, zlib `inflate`): **excluded** — calls `0x5ff134` (`unwind_flags=[3]`, SEH handler).
>   - `0xaddb68` (1,018 B, `PAGE`): **excluded** — helper `0xaf123c` transitively reaches `0xaf1088` (SEH), `0x461844` (`stack_args>8`), and `0x40be08` (`lock cmpxchg`).
>   - `0x2d9a84` (475 B, `.text`) and `0x7f7070` (289 B, `PAGE`): **excluded** — synthesize hardcoded `PTE_BASE` (`-0x97ffffffff8` / `-0x98000000000`).
>   - `0x4d86d8` (297 B, `.text`) and `0xa47c70` (203 B, `PAGE`): **excluded** — call spinlock routines (`0x301a90`/`0x3023f0` and `0x3012a0`/`0x300ed0`).
>   - `0x4d90d0` (helper): **excluded** — loads `__ImageBase` (`lea r8, [rip - 0x4d90d9]`).
>   - `0x378af0` (239 B, `.text`): **excluded** — helper `0x378c14` executes `pause`.
>   - `0xaca164` (303 B, `PAGE`): **excluded** — executes `lfence`.
>   - `0x83a374` (321 B, `PAGE`): **excluded** — calls `0x4342c8` (image-base-relative RVA table noted in `NT-BATCH77-0001.md`).
>   - `0x78ca84` (260 B, `PAGE`) / `0x43a690` (108 B, `.text`): **skipped** — described in `NT-BATCH61-0001.md`.
>   - `0x4f00dc`, `0x4fec00`, `0x245550`, `0x419030`, `0x453b1c`, `0x4503b0`, `0x5ffcc8`, `0x5efe34`, `0x73cd54`, `0x433fb0`, `0x3e19e4`, `0x44bdfc`, `0xa227a4`, `0x426144`, `0x501ce4`, `0x4feec8`, `0x7a2fc0`, `0x666b9c`, `0xa3deb8`, `0x377c30`, `0xc5e9a0`, `0x692398`, `0xada598`, `0x82e118`: **skipped** due to prior `NT-BATCH*.md` exclusions/notes.
>   - **Note on `0x4a10c0`:** mislabeled `ExCleanupRundownProtectionCacheAware` / `__misaligned_access` in older manifests; in this build it is a 4-byte MSVC ICF-folded no-op (`ret 0`).
>   - **Note on `0x85d200` / `0x85d250` (`H010` / `M0013`):** already present in `/tmp/pn_fast1181_manifest.tsv` (`NT-BATCH85-0008`); callers must not pass `HCELL_NIL` (`0xFFFFFFFF`).
>   - **Note on `H099` (`0x792784`, 2,102 B) and `H050` (`0x52d700`, 587 B):** co-specced helpers with full behavioral breakdowns in Section 4.1–4.2 (largest pieces of the Unicode normalization and SymCrypt modular reduction clusters).
> - **Section distribution:** Main 35 = `24 .text`, `8 PAGE`, `3 INIT`. Helpers 116 = `94 .text`, `14 PAGE`, `6 INIT`, `1 PAGEBGFX`, `1 PAGECMRC`.
> - **`GT4` (`argc > 4`) functions:** **13 main** (`0x508480`, `0x7925c0`, `0x666d60`, `0x524e20`, `0xab7ea4`, `0x52d5d4`, `0xc7ddac`, `0x526bac`, `0x534108`, `0x3c1e24`, `0x536e90`, `0xc244b4`, `0x593fc4`) + **5 helpers** (`0x483ae4`, `0x524d78`, `0x52d700`, `0x535980`, `0x5a147c`) = **18 `GT4` total**.

---

## 1. Summary Matrix

### 1.1 Main 35-Function Roster (**8,471 B `.pdata` / 8,436 B manifest native** — 35 `safe=1`, 0 exports, 0 SEH, 0 locks, 0 `gs:`, 0 `KUSER_SHARED_DATA`, **13 `GT4`**)

| Spec ID | RVA | Name | Sec / Ch | `.pdata` | Manifest Nat | `argc` | `safe` (`prax`) | Unwind | Key Callees (`*` = `fast1181`, `b88` = `NT-BATCH88`, `H` = helper) / Globals |
|---|---|---|---|---:|---:|---:|---|---|---|
| `NT-BATCH89-0001` | `0x508480` | `sub_140508480` | `.text` / 1 ch | **575 B** | 574 B | **9 (`GT4`)** | `1` (`0`) | `{0}` | `H024`, `H023`, `0x6c3640*`; global `0xe0a700` |
| `NT-BATCH89-0002` | `0x7925c0` | `sub_1407925c0` | `PAGE` / 1 ch | **444 B** | 443 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | `0x6c3a40*`, `H099`, `H081`, `H098` |
| `NT-BATCH89-0003` | `0x523064` | `sub_140523064` | `.text` / 1 ch | **387 B** | 386 B | 3 | `1` (`0`) | `{0}` | `H028`, `0x51f3e4`(b88), `0x524f1c`(b88), `0x525824`(b88), `H039`, `0x5257f4*` |
| `NT-BATCH89-0004` | `0x9c6b98` | `sub_1409c6b98` | `PAGE` / 1 ch | **385 B** | 384 B | 4 | `1` (`0`) | `{0}` | `0x4544bc`(b88) |
| `NT-BATCH89-0005` | `0xadc15c` | `sub_140adc15c` | `PAGE` / 1 ch | **383 B** | 382 B | 4 | `1` (`0`) | `{0}` | `0x4544bc`(b88); `PAGE` wstr `0xaf51c0/5200/5240/5270` |
| `NT-BATCH89-0006` | `0x666d60` | `sub_140666d60` | `.text` / 1 ch | **291 B** | 290 B | **13 (`GT4`)** | `1` (`0`) | `{0}` | `H013`, `0x6c3a40*` |
| `NT-BATCH89-0007` | `0x69a888` | `sub_14069a888` | `.text` / 1 ch | **286 B** | 285 B | 2 | `1` (`0`) | `{0}` | `H003` |
| `NT-BATCH89-0008` | `0x4ee888` | `sub_1404ee888` | `.text` / 1 ch | **266 B** | 265 B | 4 | `1` (`0`) | `{0}` | `H018`, `H002`, `H019` |
| `NT-BATCH89-0009` | `0x67cffc` | `sub_14067cffc` | `.text` / 1 ch | **264 B** | 263 B | 3 | `1` (`0`) | `{0}` | `H008` |
| `NT-BATCH89-0010` | `0x54ff48` | `sub_14054ff48` | `.text` / 1 ch | **254 B** | 253 B | 4 | `1` (`0`) | `{0}` | `H072` |
| `NT-BATCH89-0011` | `0xc2f508` | `sub_140c2f508` | `INIT` / 1 ch | **245 B** | 244 B | 2 | `1` (`0`) | `{0}` | `H116`, `0x9195e0*`; global `0xf8c630` |
| `NT-BATCH89-0012` | `0x524e20` | `sub_140524e20` | `.text` / 1 ch | **244 B** | 243 B | **8 (`GT4`)** | `1` (`0`) | `{0}` | `H029` |
| `NT-BATCH89-0013` | `0x46bb60` | `sub_14046bb60` | `.text` / 1 ch | **244 B** | 243 B | 2 | `1` (`0`) | `{0}` | `H106`, `H104`, `H105`, `H010`, `0xb800f0*`, `H016` |
| `NT-BATCH89-0014` | `0x9ab2c0` | `sub_1409ab2c0` | `PAGE` / 1 ch | **242 B** | 241 B | 3 | `1` (`0`) | `{0}` | `H108`, `0x451540*`, `H014` |
| `NT-BATCH89-0015` | `0xab7ea4` | `sub_140ab7ea4` | `PAGE` / 1 ch | **240 B** | 239 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | `0xb800f0*`, `H021` |
| `NT-BATCH89-0016` | `0x57a59c` | `sub_14057a59c` | `.text` / 1 ch | **235 B** | 234 B | 2 | `1` (`0`) | `{0}` | `H073`, `H076`, `H074` |
| `NT-BATCH89-0017` | `0x4bfeac` | `sub_1404bfeac` | `.text` / 1 ch | **235 B** | 234 B | 1 | `1` (`0`) | `{0}` | `H077`; globals `0xfc521c`, `0xe0a878` |
| `NT-BATCH89-0018` | `0x52d4a0` | `sub_14052d4a0` | `.text` / 1 ch | **225 B** | 224 B | 3 | `1` (`0`) | `{0}` | `0x536040*`, `H054`, `H055` |
| `NT-BATCH89-0019` | `0x33ee18` | `sub_14033ee18` | `.text` / 1 ch | **222 B** | 221 B | 3 | `1` (`0`) | `{0}` | `0x3468a0*`, `H004`; global `0xe10218` |
| `NT-BATCH89-0020` | `0x52d5d4` | `sub_14052d5d4` | `.text` / 1 ch | **217 B** | 216 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | `0x4a10c0*`, `H063`, `H030`, `H036` |
| `NT-BATCH89-0021` | `0xad48c4` | `sub_140ad48c4` | `PAGE` / 1 ch | **212 B** | 211 B | 0 | `1` (**`2`**) | `{0}` | `0x341fa0*`, `H009`; globals `0xe0b5c0/c8`, `0xf22ad8`, `0xfc6be8` |
| `NT-BATCH89-0022` | `0xc7ddac` | `sub_140c7ddac` | `INIT` / 1 ch | **203 B** | 202 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | `H109`, `H017` |
| `NT-BATCH89-0023` | `0x526bac` | `sub_140526bac` | `.text` / 1 ch | **189 B** | 188 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | `H027`, `0x5257f4*`, `H031`, `H035`, `H032`, `H034` |
| `NT-BATCH89-0024` | `0x51ef7c` | `sub_14051ef7c` | `.text` / 1 ch | **189 B** | 188 B | 3 | `1` (`0`) | `{0}` | `0x6c3640*`, `H026` |
| `NT-BATCH89-0025` | `0x229710` | `sub_140229710` | `.text` / 1 ch | **187 B** | 186 B | 3 | `1` (`0`) | `{0}` | `H001`; global `0xfc6c38` |
| `NT-BATCH89-0026` | `0x52420c` | `sub_14052420c` | `.text` / 1 ch | **185 B** | 184 B | 2 | `1` (`0`) | `{0}` | `H032`, `H033`, `H038` |
| `NT-BATCH89-0027` | `0x534108` | `sub_140534108` | `.text` / 1 ch | **182 B** | 181 B | **7 (`GT4`)** | `1` (`0`) | `{0}` | `0x4a10c0*`, `H068`, `H050` |
| `NT-BATCH89-0028` | `0x3c1e24` | `sub_1403c1e24` | `.text` / 1 ch | **166 B** | 165 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | `H006` |
| `NT-BATCH89-0029` | `0x83f2e8` | `sub_14083f2e8` | `PAGE` / 1 ch | **161 B** | 160 B | 2 | `1` (`0`) | `{0}` | `H042`, `H041`, `H025`, `H043`, `H044` |
| `NT-BATCH89-0030` | `0x8376b8` | `sub_1408376b8` | `PAGE` / 1 ch | **159 B** | 158 B | 2 | `1` (`0`) | `{0}` | `H102`, `H103` |
| `NT-BATCH89-0031` | `0x536e90` | `sub_140536e90` | `.text` / 1 ch | **159 B** | 158 B | **6 (`GT4`)** | `1` (`0`) | `{0}` | `0x4a10c0*`, `H069`, `H070`, `H071` |
| `NT-BATCH89-0032` | `0xc244b4` | `sub_140c244b4` | `INIT` / 1 ch | **157 B** | 156 B | **5 (`GT4`)** | `1` (`0`) | `{0}` | `H111`, `0x4ff900*`, `H112` |
| `NT-BATCH89-0033` | `0x356fd4` | `sub_140356fd4` | `.text` / 1 ch | **150 B** | 149 B | 2 | `1` (`0`) | `{0}` | `H005`, `0x34db40*` |
| `NT-BATCH89-0034` | `0x593fc4` | `sub_140593fc4` | `.text` / 1 ch | **145 B** | 144 B | **7 (`GT4`)** | `1` (`0`) | `{0}` | `H078`, `0x595be8*`; globals `0xe66090`, `0xe0a9d8` |
| `NT-BATCH89-0035` | `0x524530` | `sub_140524530` | `.text` / 1 ch | **143 B** | 142 B | 3 | `1` (`0`) | `{0}` | `0x523c2c`(b88), `0x52c9c0`(b88), `0x5257f4*`, `H045`, `H031` |

### 1.2 Co-Specced Helpers (**12,864 B `.pdata` / 12,700 B manifest native** — 116 `safe=1`, 0 SEH, 0 locks, 0 `gs:`, **5 `GT4`**)

*Note: `H001..H116` metrics below are generated directly from PE `.pdata` and `/tmp/flex_native_ntoskrnl_v84/fear_native_manifest.tsv`.*

| Spec ID | RVA | Sec | `.pdata` | Nat | `argc` | `prax` | Caller(s) | Callees |
|---|---|---|---:|---:|---:|---:|---|---|
| `NT-BATCH89-H001` | `0x2297d4` | `.text` | 134 B | 133 B | 3 | `0` | `M0025` | `H020`, `H012` |
| `NT-BATCH89-H002` | `0x2b5b7c` | `.text` | 55 B | 53 B | 3 | `0` | `M0008` | — |
| `NT-BATCH89-H003` | `0x2c59fc` | `.text` | 103 B | 97 B | 3 | `0` | `M0007` | — |
| `NT-BATCH89-H004` | `0x33eefc` | `.text` | 135 B | 130 B | 2 | `0` | `M0019` | — |
| `NT-BATCH89-H005` | `0x357070` | `.text` | 263 B | 262 B | 2 | `0` | `M0033` | `0x34e1e0*` |
| `NT-BATCH89-H006` | `0x3c1ed0` | `.text` | 81 B | 80 B | 3 | `0` | `M0028` | `H007` |
| `NT-BATCH89-H007` | `0x3c1f30` | `.text` | 120 B | 119 B | 3 | `0` | `H006` | — |
| `NT-BATCH89-H008` | `0x3e2ee8` | `.text` | 142 B | 129 B | 1 | `0` | `M0009` | — |
| `NT-BATCH89-H009` | `0x410a58` | `.text` | 284 B | 283 B | 1 | `0` | `M0021` | — |
| `NT-BATCH89-H010` | `0x46bc5c` | `.text` | 80 B | 79 B | 3 | **`2`** | `M0013` | `0x85d200*`, `0x85d250*` |
| `NT-BATCH89-H011` | `0x471778` | `.text` | 25 B | 23 B | 1 | `0` | `H094` | — |
| `NT-BATCH89-H012` | `0x4809a8` | `.text` | 59 B | 55 B | 3 | `0` | `H001` | — |
| `NT-BATCH89-H013` | `0x483ae4` | `.text` | 78 B | 77 B | 7 | `0` | `M0006` | — |
| `NT-BATCH89-H014` | `0x48da00` | `.text` | 9 B | 8 B | 1 | `0` | `M0014` | — |
| `NT-BATCH89-H015` | `0x496cf0` | `.text` | 7 B | 6 B | 0 | `0` | `H023` | — |
| `NT-BATCH89-H016` | `0x4a0034` | `.text` | 29 B | 28 B | 1 | `0` | `M0013` | `H107` |
| `NT-BATCH89-H017` | `0x4e8b74` | `.text` | 41 B | 40 B | 2 | `0` | `M0022` | `H094` |
| `NT-BATCH89-H018` | `0x4ee998` | `.text` | 206 B | 205 B | 3 | `0` | `M0008` | — |
| `NT-BATCH89-H019` | `0x4eea6c` | `.text` | 79 B | 77 B | 2 | `0` | `M0008` | — |
| `NT-BATCH89-H020` | `0x4eeac4` | `.text` | 214 B | 211 B | 3 | `0` | `H001` | — |
| `NT-BATCH89-H021` | `0x4ff550` | `.text` | 27 B | 26 B | 3 | `0` | `M0015` | `H022` |
| `NT-BATCH89-H022` | `0x4ff574` | `.text` | 136 B | 135 B | 4 | `0` | `H021` | — |
| `NT-BATCH89-H023` | `0x509384` | `.text` | 67 B | 66 B | 1 | `0` | `M0001` | `0x4a10c0*`, `H015` |
| `NT-BATCH89-H024` | `0x5093d0` | `.text` | 156 B | 155 B | 2 | `0` | `M0001` | `0x4a10c0*` |
| `NT-BATCH89-H025` | `0x51dd90` | `.text` | 32 B | 31 B | 1 | **`1`** | `M0029` | — |
| `NT-BATCH89-H026` | `0x51f040` | `.text` | 193 B | 192 B | 3 | `0` | `M0024` | — |
| `NT-BATCH89-H027` | `0x523a88` | `.text` | 11 B | 10 B | 1 | `0` | `M0023` | — |
| `NT-BATCH89-H028` | `0x523ab4` | `.text` | 137 B | 136 B | 1 | `0` | `M0003` | `0x524f1c(b88)`, `0x5257f4*`, `0x525824(b88)` |
| `NT-BATCH89-H029` | `0x524d78` | `.text` | 161 B | 160 B | 8 | `0` | `M0012` | `0x51f3e4(b88)`, `0x524c30*`, `H047` |
| `NT-BATCH89-H030` | `0x524fc4` | `.text` | 15 B | 14 B | 1 | `0` | `M0020` | `H062` |
| `NT-BATCH89-H031` | `0x52503c` | `.text` | 15 B | 14 B | 3 | `0` | `M0023`, `M0035`, `H061` | `H064` |
| `NT-BATCH89-H032` | `0x5250d8` | `.text` | 15 B | 14 B | 1 | `0` | `M0023`, `M0026` | `H056` |
| `NT-BATCH89-H033` | `0x525168` | `.text` | 15 B | 14 B | 2 | `0` | `M0026` | `H065` |
| `NT-BATCH89-H034` | `0x525198` | `.text` | 15 B | 14 B | 2 | `0` | `M0023` | `H049` |
| `NT-BATCH89-H035` | `0x525200` | `.text` | 15 B | 14 B | 4 | `0` | `M0023` | `H066` |
| `NT-BATCH89-H036` | `0x525218` | `.text` | 15 B | 14 B | 2 | `0` | `M0020` | `H067` |
| `NT-BATCH89-H037` | `0x5253d0` | `.text` | 15 B | 14 B | 3 | `0` | `H046` | `H057` |
| `NT-BATCH89-H038` | `0x52541c` | `.text` | 15 B | 14 B | 3 | `0` | `M0026` | `H058` |
| `NT-BATCH89-H039` | `0x5257c4` | `.text` | 15 B | 14 B | 3 | `0` | `M0003` | `H059` |
| `NT-BATCH89-H040` | `0x5257dc` | `.text` | 15 B | 14 B | 1 | `0` | `H061` | `0x535a28(b88)` |
| `NT-BATCH89-H041` | `0x526f34` | `.text` | 70 B | 69 B | 1 | `0` | `M0029` | — |
| `NT-BATCH89-H042` | `0x5285c4` | `.text` | 70 B | 69 B | 1 | `0` | `M0029` | — |
| `NT-BATCH89-H043` | `0x529940` | `.text` | 34 B | 33 B | 1 | `0` | `M0029` | — |
| `NT-BATCH89-H044` | `0x52a360` | `.text` | 26 B | 25 B | 1 | `0` | `M0029` | — |
| `NT-BATCH89-H045` | `0x52c070` | `.text` | 23 B | 22 B | 3 | `0` | `M0035` | `H046` |
| `NT-BATCH89-H046` | `0x52c090` | `.text` | 138 B | 137 B | 4 | `0` | `H045` | `H037` |
| `NT-BATCH89-H047` | `0x52ce84` | `.text` | 97 B | 96 B | 3 | `0` | `H029` | — |
| `NT-BATCH89-H048` | `0x52d200` | `.text` | 6 B | 5 B | 1 | `0` | `H056` | — |
| `NT-BATCH89-H049` | `0x52d288` | `.text` | 204 B | 203 B | 2 | `0` | `H034` | `H051` |
| `NT-BATCH89-H050` | `0x52d700` | `.text` | 587 B | 586 B | 7 | **`2`** | `M0027` | `0x51f3e4(b88)`, `0x6c3640*`, `0x4a10c0*`, `H053`, `H052` |
| `NT-BATCH89-H051` | `0x52d96c` | `.text` | 56 B | 55 B | 3 | `0` | `H049` | — |
| `NT-BATCH89-H052` | `0x52d9ac` | `.text` | 57 B | 56 B | 4 | `0` | `H050` | — |
| `NT-BATCH89-H053` | `0x52da5c` | `.text` | 150 B | 149 B | 4 | `0` | `H050` | — |
| `NT-BATCH89-H054` | `0x52daf8` | `.text` | 57 B | 56 B | 4 | `0` | `M0018` | — |
| `NT-BATCH89-H055` | `0x52dba4` | `.text` | 54 B | 53 B | 4 | `0` | `M0018` | — |
| `NT-BATCH89-H056` | `0x533b70` | `.text` | 19 B | 18 B | 1 | `0` | `H032` | `H048` |
| `NT-BATCH89-H057` | `0x533f90` | `.text` | 51 B | 50 B | 3 | `0` | `H037` | — |
| `NT-BATCH89-H058` | `0x534074` | `.text` | 53 B | 52 B | 3 | `0` | `H038` | — |
| `NT-BATCH89-H059` | `0x534ffc` | `.text` | 118 B | 117 B | 3 | `0` | `H039` | `0x5351f8(b88)`, `H061` |
| `NT-BATCH89-H060` | `0x535228` | `.text` | 191 B | 190 B | 1 | `0` | `H062` | — |
| `NT-BATCH89-H061` | `0x5353ac` | `.text` | 106 B | 105 B | 3 | `0` | `H059` | `H040`, `H031` |
| `NT-BATCH89-H062` | `0x53548c` | `.text` | 111 B | 110 B | 1 | `0` | `H030` | `H060` |
| `NT-BATCH89-H063` | `0x535558` | `.text` | 39 B | 38 B | 2 | **`2`** | `M0020` | `0x6c3640*` |
| `NT-BATCH89-H064` | `0x53564c` | `.text` | 52 B | 51 B | 3 | `0` | `H031` | — |
| `NT-BATCH89-H065` | `0x5356cc` | `.text` | 199 B | 198 B | 2 | `0` | `H033` | — |
| `NT-BATCH89-H066` | `0x5357e4` | `.text` | 27 B | 26 B | 4 | `0` | `H035` | `H068` |
| `NT-BATCH89-H067` | `0x535808` | `.text` | 44 B | 43 B | 2 | `0` | `H036` | `0x51f3e4(b88)` |
| `NT-BATCH89-H068` | `0x535980` | `.text` | 162 B | 161 B | 5 | `0` | `M0027`, `H066` | — |
| `NT-BATCH89-H069` | `0x53afa0` | `.text` | 67 B | 67 B | 4 | `0` | `M0031` | — |
| `NT-BATCH89-H070` | `0x53aff0` | `.text` | 67 B | 67 B | 4 | `0` | `M0031` | — |
| `NT-BATCH89-H071` | `0x53b040` | `.text` | 80 B | 80 B | 4 | `0` | `M0031` | — |
| `NT-BATCH89-H072` | `0x55004c` | `.text` | 191 B | 182 B | 3 | `0` | `M0010` | — |
| `NT-BATCH89-H073` | `0x57a210` | `.text` | 38 B | 37 B | 3 | `0` | `M0016` | `H075` |
| `NT-BATCH89-H074` | `0x57a23c` | `.text` | 193 B | 192 B | 2 | `0` | `M0016` | — |
| `NT-BATCH89-H075` | `0x57a500` | `.text` | 65 B | 64 B | 3 | `0` | `H073` | — |
| `NT-BATCH89-H076` | `0x57a548` | `.text` | 75 B | 73 B | 2 | `0` | `M0016` | — |
| `NT-BATCH89-H077` | `0x57d5ec` | `.text` | 141 B | 140 B | 1 | `0` | `M0017` | — |
| `NT-BATCH89-H078` | `0x5a147c` | `.text` | 264 B | 263 B | 6 | `0` | `M0034` | `0x595be8*` |
| `NT-BATCH89-H079` | `0x5ec1c8` | `.text` | 41 B | 39 B | 2 | `0` | `H099` | — |
| `NT-BATCH89-H080` | `0x5ec1f8` | `.text` | 48 B | 47 B | 2 | `0` | `H099` | `0x5ec230(b88)` |
| `NT-BATCH89-H081` | `0x5ec268` | `.text` | 93 B | 91 B | 2 | `0` | `M0002`, `H083`, `H099` | — |
| `NT-BATCH89-H082` | `0x5ec2cc` | `.text` | 86 B | 85 B | 2 | `0` | `H090`, `H091` | `0x791bc0*`, `H093`, `H086` |
| `NT-BATCH89-H083` | `0x5ec328` | `.text` | 65 B | 64 B | 4 | `0` | `H086`, `H099` | `H081` |
| `NT-BATCH89-H084` | `0x5ec3c8` | `.text` | 133 B | 132 B | 1 | `0` | `H099` | `H100`, `H101` |
| `NT-BATCH89-H085` | `0x5ec454` | `.text` | 195 B | 194 B | 3 | `0` | `H085`, `H086` | `H085` |
| `NT-BATCH89-H086` | `0x5ec520` | `.text` | 38 B | 37 B | 4 | `0` | `H082`, `H099` | `H083`, `H085` |
| `NT-BATCH89-H087` | `0x5ec54c` | `.text` | 113 B | 112 B | 2 | `0` | `H099` | `0x5ec370*`, `H100`, `H101` |
| `NT-BATCH89-H088` | `0x5ec5c4` | `.text` | 38 B | 37 B | 1 | `0` | `H089`, `H099` | `0x791c00(b88)` |
| `NT-BATCH89-H089` | `0x5ec5f0` | `.text` | 71 B | 70 B | 1 | `0` | `H099` | `0x791e10(b88)`, `H088`, `0x79197c*` |
| `NT-BATCH89-H090` | `0x5ec78c` | `.text` | 119 B | 118 B | 4 | `0` | `H099` | `H096`, `H082` |
| `NT-BATCH89-H091` | `0x5ec80c` | `.text` | 111 B | 110 B | 4 | `0` | `H099` | `H097`, `H082` |
| `NT-BATCH89-H092` | `0x5ec884` | `.text` | 61 B | 60 B | 1 | `0` | `H099` | — |
| `NT-BATCH89-H093` | `0x5ec8c8` | `.text` | 177 B | 176 B | 2 | `0` | `H082` | `0x5ec370*`, `H100`, `H101` |
| `NT-BATCH89-H094` | `0x69e700` | `.text` | 164 B | 163 B | 3 | `0` | `H017` | `H011` |
| `NT-BATCH89-H095` | `0x791870` | `PAGE` | 260 B | 259 B | 3 | `0` | `H099` | `H099` |
| `NT-BATCH89-H096` | `0x791d44` | `PAGE` | 198 B | 197 B | 4 | `0` | `H090` | — |
| `NT-BATCH89-H097` | `0x791e84` | `PAGE` | 109 B | 108 B | 2 | `0` | `H091` | — |
| `NT-BATCH89-H098` | `0x791ef8` | `PAGE` | 33 B | 32 B | 2 | `0` | `M0002` | — |
| `NT-BATCH89-H099` | `0x792784` | `PAGE` | 2102 B | 2101 B | 4 | `0` | `M0002`, `H095` | `H084`, `0x79197c*`, `H092`, `0x5ec230(b88)`, `H080`, `H079`, `H081`, `H083`, `H087`, `H086`, `H089`, `H088`, `H091`, `H090`, `0x5ec640*`, `H095` |
| `NT-BATCH89-H100` | `0x792fc0` | `PAGE` | 17 B | 16 B | 2 | `0` | `H084`, `H087`, `H093` | — |
| `NT-BATCH89-H101` | `0x792fd8` | `PAGE` | 29 B | 28 B | 3 | `0` | `H084`, `H087`, `H093` | — |
| `NT-BATCH89-H102` | `0x836f88` | `PAGE` | 124 B | 123 B | 4 | `0` | `M0030` | — |
| `NT-BATCH89-H103` | `0x8372d8` | `PAGE` | 226 B | 225 B | 4 | `0` | `M0030` | — |
| `NT-BATCH89-H104` | `0x846a64` | `PAGE` | 42 B | 40 B | 2 | `0` | `M0013` | — |
| `NT-BATCH89-H105` | `0x846cc0` | `PAGE` | 25 B | 15 B | 2 | `0` | `M0013` | — |
| `NT-BATCH89-H106` | `0x84a5f8` | `PAGE` | 42 B | 40 B | 2 | `0` | `M0013` | — |
| `NT-BATCH89-H107` | `0x85e4b0` | `PAGE` | 30 B | 29 B | 1 | `0` | `H016` | `H110` |
| `NT-BATCH89-H108` | `0x9ab47c` | `PAGE` | 88 B | 87 B | 1 | `0` | `M0014` | `0x3dfdc0*` |
| `NT-BATCH89-H109` | `0xbc32b0` | `PAGEBGFX` | 165 B | 164 B | 2 | `0` | `M0022` | `0x4ffb50*` |
| `NT-BATCH89-H110` | `0xbc78d0` | `PAGECMRC` | 7 B | 6 B | 1 | `0` | `H107` | — |
| `NT-BATCH89-H111` | `0xc2638c` | `INIT` | 49 B | 48 B | 3 | `0` | `M0032` | `H115`, `H114` |
| `NT-BATCH89-H112` | `0xc263c4` | `INIT` | 111 B | 110 B | 4 | `0` | `M0032` | `H115`, `H114`, `H113` |
| `NT-BATCH89-H113` | `0xc26c10` | `INIT` | 157 B | 156 B | 2 | `0` | `H112` | `0x4ff900*` |
| `NT-BATCH89-H114` | `0xc26cb4` | `INIT` | 36 B | 35 B | 2 | `0` | `H111`, `H112` | — |
| `NT-BATCH89-H115` | `0xc26ce0` | `INIT` | 156 B | 155 B | 2 | `0` | `H111`, `H112` | `0x4ff850*` |
| `NT-BATCH89-H116` | `0xc2e7b4` | `INIT` | 94 B | 93 B | 1 | `0` | `M0011` | `0xb800f0*`, `0x6c3640*` |

*Combined `batch89` footprint (151 functions = 35 main + 116 helpers): **21,335 B `.pdata` / 21,136 B manifest native**.*

### 1.3 `GT4` (`argc > 4`) Functions in This Batch (13 main + 5 helpers = 18 total)

**Main `GT4` (13):**
1. `NT-BATCH89-0001` — `0x508480` (**`argc = 9`**, 7 pushes + `sub 0x20`, frame `0x58`):
   - `ecx = flags: u32`, `rdx = scanset_bitmap: *const u8` (saved at `entry_rsp+0x10` = `[rsp+0x68]`), `r8 = ch_io: *mut u16`, `r9 = char_count_io: *mut i32`.
   - Stack args (`entry_rsp+0x28..0x48` = `[rsp+0x80..0xa0]`): `arg5 = out_ptr_io: *mut *mut u8`, `arg6 = field_width: u32`, `arg7 = stream: *mut CrtStream`, `arg8 = out_cap_chars: usize`, `arg9 = assigned_count: *mut i32`.
2. `NT-BATCH89-0002` — `0x7925c0` (**`argc = 6`**, `rbp = entry_rsp - 0x4f`):
   - `rcx = tables: *const NormTables`, `rdx = src: *const u16`, `r8d = src_len: i32`, `r9 = dst: *mut u16`.
   - Stack args (`entry_rsp+0x28..0x30` = `[rbp+0x77..0x7f]`): `arg5 = dst_len: i32`, `arg6 = out_len: *mut i32`.
3. `NT-BATCH89-0006` — `0x666d60` (**`argc = 13`**, frame `0x48`):
   - `rcx = obj: *mut Obj`, `rdx = hdr_val: u64`, `r8 = buf: *mut u8`, `r9 = src_data: *const u8`.
   - Stack args (`entry_rsp+0x28..0x68` = `[rsp+0x70..0xb0]`): `arg5 = f10: u64`, `arg6 = f20: u32`, `arg7 = f18: u64`, `arg8 = f30: u32`, `arg9 = flag_bit5: u8`, `arg10 = h013_bit31: u8`, `arg11 = h013_mask20: u32`, `arg12 = h013_b4_bit1: u8`, `arg13 = h013_b5_bit0: u8`.
4. `NT-BATCH89-0012` — `0x524e20` (**`argc = 8`**, frame `0x68`):
   - `rcx = ctx1`, `rdx = ctx2`, `r8 = entries: *const CandEntry`, `r9 = entry_count: usize`.
   - Stack args (`entry_rsp+0x28..0x40` = `[rsp+0x90..0xa8]`): `arg5 = out_buf: *mut u8`, `arg6 = out_len: usize`, `arg7 = flags: u32`, `arg8 = target_buf: *const u8`.
5. `NT-BATCH89-0015` — `0xab7ea4` (**`argc = 6`**, frame `0x38`):
   - `ecx = val: u32`, `rdx = out_ustr: *mut UNICODE_STRING`, `r8 = out_desc: *mut StrDesc`, `r9 = scratch_buf: *mut u16`.
   - Stack args (`entry_rsp+0x28..0x30` = `[rsp+0x60..0x68]`): `arg5 = scratch_idx_io: *mut u32`, `arg6 = out_allocated: *mut u8`.
6. `NT-BATCH89-0020` — `0x52d5d4` (**`argc = 6`**, frame `0x28`):
   - `rcx = src_mod: *const ScModulus`, `rdx = dst_mod: *mut ScModulus`, `r8/r9` unused.
   - Stack args (`entry_rsp+0x28..0x30` = `[rsp+0x50..0x58]`): `arg5 = unused_scratch`, `arg6 = unused_scratch_len` (forwarded to no-op `0x4a10c0`).
7. `NT-BATCH89-0022` — `0xc7ddac` (**`argc = 6`**, frame `0x68`, `rbp = entry_rsp - 0x28`):
   - `ecx = target_px: u32`, `rdx/r8` unused, `r9 = out_pair: *mut [u32; 2]`.
   - Stack args (`entry_rsp+0x28..0x30` = `[rbp+0x50..0x58]`): `arg5 = out_size: *mut u32`, `arg6 = out_font: *mut *const Font`.
8. `NT-BATCH89-0023` — `0x526bac` (**`argc = 6`**, frame `0x38`):
   - `rcx = mod_obj: *const ScModObj`, `rdx = src: *const u8`, `r8 = src_len: usize`, `r9d = fmt: u32`.
   - Stack args (`entry_rsp+0x28..0x30` = `[rsp+0x60..0x68]`): `arg5 = dst_cap: usize`, `arg6 = out_int: *mut ScInt`.
9. `NT-BATCH89-0027` — `0x534108` (**`argc = 7`**, frame `0x68`):
   - `rcx = src: *const u8`, `rdx = src_len: usize`, `r8d = fmt: u32`, `r9 = mod_obj: *const ScModObj`.
   - Stack args (`entry_rsp+0x28..0x38` = `[rsp+0x90..0xa0]`): `arg5 = dst: *mut u8`, `arg6 = scratch: *mut u8`, `arg7 = scratch_len: usize`.
10. `NT-BATCH89-0028` — `0x3c1e24` (**`argc = 6`**, frame `0x28`):
    - `rcx = base: u64`, `dl = mapped_as_image: u8`, `r8w = dir_idx: u16`, `r9 = out_size: *mut u32`.
    - Stack args (`entry_rsp+0x28..0x30` = `[rsp+0x50..0x58]`): `arg5 = nt_hdr: *const IMAGE_NT_HEADERS64`, `arg6 = out_ptr: *mut u64`.
11. `NT-BATCH89-0031` — `0x536e90` (**`argc = 6`**, frame `0x28`):
    - `rcx = mod_obj: *const ScModObj`, `rdx = a: *const u64`, `r8 = b: *const u64`, `r9 = dst: *mut u64`.
    - Stack args (`entry_rsp+0x28..0x30` = `[rsp+0x50..0x58]`): `arg5 = scratch: *mut u64`, `arg6 = scratch_len: usize`.
12. `NT-BATCH89-0032` — `0xc244b4` (**`argc = 5`**, frame `0x38`):
    - `rcx = ini_ctx: *mut IniCtx`, `rdx = section: *const u8`, `r8 = prefix: *const u8`, `r9` unused.
    - Stack arg (`entry_rsp+0x28` = `[rsp+0x60]`): `arg5 = out_idx: *mut u32` (optional).
13. `NT-BATCH89-0034` — `0x593fc4` (**`argc = 7`**, frame `0x38`):
    - `rcx = ctx`, `rdx = bitmap: *const RTL_BITMAP64`, `r8 = rem_budget: *mut u64`, `r9 = start_bit: u64`.
    - Stack args (`entry_rsp+0x28..0x38` = `[rsp+0x60..0x70]`): `arg5 = bit_count: u64`, `arg6 = clamp_flag: u8`, `arg7 = op_flags: u32`.

**Helper `GT4` (5):**
1. `H013` `0x483ae4` (**`argc = 7`**, leaf): `(flag_b7: u8, dst: *mut u8, q08: u64, bit31: u8, mask20: u32, b4_bit1: u8, b5_bit0: u8)` (`[rsp+0x28..0x38]`).
2. `H029` `0x524d78` (**`argc = 8`**, frame `0x58`): `(ctx1, ctx2, ptr, len: u32, target_buf: *const u8, flags: u32, scratch: *mut u8, scratch_len: usize)` (`[rsp+0x80..0x98]`).
3. `H050` `0x52d700` (**`argc = 7`**, frame `0x68`, `prax = 2`): `(src: *const u32, n_digits: u32, mod_obj: *const ScModObj, q_out: *mut u32, rem_out: *mut u32, scratch: *mut u32, scratch_len: usize)` (`[rsp+0x90..0xa0]`).
4. `H068` `0x535980` (**`argc = 5`**, leaf): `(src: *const u8, src_len: usize, fmt: u32, dst_u32: *mut u32, n_digits: u32)` (`[rsp+0x28]`).
5. `H078` `0x5a147c` (**`argc = 6`**, frame `0x58`): `(ctx, bitmap, rem_budget, start_bit, bit_count: u64, op_flags: u32)` (`[rsp+0x80..0x88]`).

---

## 2. Shared Callees, Global RVAs & Verified Status Constants

### 2.1 External / Manifest Callees (24 in `/tmp/pn_fast1181_manifest.tsv` + 11 in `NT-BATCH88-0001.md`)

All 35 signatures and `argc` counts verified against both prior `NT-*.md` specs and the binary:

| RVA | Source / Spec Name | Verified `argc` & Exact Contract | Used By |
|---|---|---|---|
| `0x341fa0` | `NT-BATCH82-H05` (`fast1181`) | `argc = 1`: `(idx: u32) -> *const NodeDesc`. Returns `g_fc8c80[idx]` if `idx < g_fc6ac0`, else `NULL`. | `0021` |
| `0x3468a0` | `KeGetProcessorIndexFromNumber` (`fast1181`) | `argc = 1`: `(proc_num: *const PROCESSOR_NUMBER) -> u32` (`0xFFFFFFFF` if invalid). | `0019` |
| `0x34db40` | `RtlRbInsertNodeEx` (`fast1181`) | `argc = 4`: `(tree: *mut RTL_RB_TREE, parent: *mut RTL_BALANCED_NODE, right: u8, node: *mut RTL_BALANCED_NODE)`. | `0033` |
| `0x34e1e0` | `RtlRbRemoveNode` (`fast1181`) | `argc = 2`: `(tree: *mut RTL_RB_TREE, node: *mut RTL_BALANCED_NODE)`. | `H005` |
| `0x3dfdc0` | `RtlFindNextForwardRunClear` (`fast1181`) | `argc = 3`: `(bitmap: *const RTL_BITMAP, from_index: u32, out_start: *mut u32) -> u32`. | `H108` |
| `0x451540` | `RtlAreBitsClear` (`fast1181`) | `argc = 3`: `(bitmap: *const RTL_BITMAP, start: u32, count: u32) -> u8`. | `0014` |
| `0x4544bc` | `NT-BATCH88-0005` (`RtlStringCbCopyExW`) | **`argc = 6` (`GT4`)**: `(dst: *mut u16, dst_bytes: usize, src: *const u16, out_end: *mut *mut u16, out_rem_bytes: *mut usize, flags: u32) -> NTSTATUS`. | `0004`, `0005` |
| `0x4a10c0` | ICF no-op stub (`fast1181`) | `argc = 0..4`: 4-byte `ret 0` no-op (mislabeled `ExCleanupRundownProtectionCacheAware`). | `0020`, `0027`, `0031`, `H023`, `H024`, `H050` |
| `0x4ff850` | `_stricmp` (`fast1181`) | `argc = 2`: `(a: *const u8, b: *const u8) -> i32`. | `H115` |
| `0x4ff900` | `_strnicmp` (`fast1181`) | `argc = 3`: `(a: *const u8, b: *const u8, n: usize) -> i32`. | `0032`, `H113` |
| `0x4ffb50` | `_wcsicmp` (`fast1181`) | `argc = 2`: `(a: *const u16, b: *const u16) -> i32`. | `H109` |
| `0x51f3e4` | `NT-BATCH88-H19` (`SymCryptWipe`) | `argc = 2`: `(dst: *mut u8, len: usize)`. Zeroes buffer. | `0003`, `H029`, `H050`, `H067` |
| `0x523c2c` | `NT-BATCH88-H20` | `argc = 1`: `(ctx: *const KeyScratchCtx) -> u32`. Calls `0x524f1c(ctx.u32[+0x40] + ctx.u32[+0x18])`. | `0035` |
| `0x524c30` | `NT-BATCH85-0023` (`fast1181`) | **`argc = 7` (`GT4`)**: `(ctx1, ctx2, ptr, len: u32, scratch: *mut u8, scratch_len: usize, ...) -> u32`. | `H029` |
| `0x524f1c` | `NT-BATCH88-H21` | `argc = 1`: `(n: u32) -> u32`. If `n == 0` -> `1`; if `n > 0x100000` -> `n`; else `(n + 0x1ff) >> 9`. | `0003`, `H028` |
| `0x5257f4` | `NT-BATCH87-H15` (`fast1181`) | `argc = 1`: `(n: u32) -> u32`. If `1 <= n <= 0x800` -> `(n << 6) + 0x20`; else `0`. | `0003`, `0023`, `0035`, `H028` |
| `0x525824` | `NT-BATCH88-H22` | `argc = 1`: `(n: u32) -> u32`. Forwards to `0x5351f8`. | `0003`, `H028` |
| `0x52c9c0` | `NT-BATCH88-H24` | `argc = 1`: `(ctx: *const KeyScratchCtx) -> u32`. `d = ctx.u32[+0x08] & 0xf`; if `1 <= d <= 4` -> `d * ctx.u32[+0x24] + 0x20`; else `0`. | `0035` |
| `0x5351f8` | `NT-BATCH88-H25` | `argc = 1`: `(n: u32) -> u32`. If `1 <= n <= 0x800` -> `0x535a28(n) + (n << 7) + 0x40`; else `0`. | `H059` |
| `0x535a28` | `NT-BATCH88-H27` | `argc = 1`: `(n: u32) -> u32`. If `1 <= n <= 0x800` -> `(n + 1) << 6`; else `0`. | `H040` |
| `0x536040` | `NT-SYMCRYPT-0036` (`FdefRawSub`, `fast1181`) | `argc = 4`: `(a: *const u64, b: *const u64, dst: *mut u64, digits: u32) -> u64`. Subtracts `8 * digits` `u64` limbs, returning borrow (`0`/`1`). | `0018` |
| `0x595be8` | `NT-BATCH87-0009` (`fast1181`) | **`argc = 6` (`GT4`)**: `(ctx, bitmap: *const RTL_BITMAP64, rem_budget: *mut u64, start_bit: u64, bit_count: u64, op_flags: u32) -> u32`. | `0034`, `H078` |
| `0x5ec230` | `NT-BATCH88-H29` | `argc = 1`: `(cp: u32) -> u8`. Returns `1` iff `0xAC00 <= cp <= 0xD7A3 && (cp - 0xAC00) % 28 == 0` (Hangul LV). | `H080`, `H099` |
| `0x5ec370` | `NT-BATCH85-H09` (`fast1181`) | `argc = 2`: `(unused: u64, ptr_ref: *mut *const u16) -> u32`. Backward UTF-16 codepoint reader. | `H087`, `H093` |
| `0x5ec640` | `NT-BATCH85-0022` (`fast1181`) | `argc = 1`: `(ctx: *mut NormCtx) -> ()`. Re-composes starter+combining sequence. | `H099` |
| `0x6c3640` | `RtlCopyMemory` / `memmove` (`fast1181`) | `argc = 3`: `(dst: *mut u8, src: *const u8, len: usize) -> *mut u8`. Overlap-safe copy. | `0001`, `0024`, `H050`, `H063`, `H116` |
| `0x6c3a40` | `memset` (`fast1181`) | `argc = 3`: `(dst: *mut u8, val: i32, len: usize) -> *mut u8`. | `0002`, `0006` |
| `0x79197c` | `NT-BATCH81-0008` (`fast1181`) | `argc = 3`: `(tables: *const NormTables, cp1: u32, cp2: u32) -> u32`. Canonical composition; `0` if none. | `H089`, `H099` |
| `0x791bc0` | `NT-BATCH85-H10` (`fast1181`) | `argc = 4`: `(tables: *const NormTables, cp: i32, out_ccc: *mut u8, out_qc: *mut u8)`. Two-level trie lookup. | `H082` |
| `0x791c00` | `NT-BATCH88-H45` | `argc = 2`: `(tables: *const NormTables, cp: u32) -> u16`. Hash lookup returning `class_values[idx & 0x1fff]`. | `H088` |
| `0x791e10` | `NT-BATCH88-H47` | `argc = 2`: `(tables: *const NormTables, cp: u32) -> u16`. Hash lookup returning `class_values[(idx & 0x1fff) + 1]`. | `H089` |
| `0x85d200` | `NT-BATCH85-0008` (`fast1181`) | `argc = 3`: `(hive: *mut Hive, cell: u32, out_hcell: *mut u64) -> *const u8`. Flat-hive cell map (bugchecks on `HCELL_NIL`). | `H010` |
| `0x85d250` | `NT-BATCH85-0008` (`fast1181`) | `argc = 3`: `(hive: *mut Hive, cell: u32, out_hcell: *mut u64) -> *const u8`. Paged-hive cell map (bugchecks on `HCELL_NIL`). | `H010` |
| `0x9195e0` | `RtlEqualUnicodeString` (`fast1181`) | `argc = 3`: `(a: *const UNICODE_STRING, b: *const UNICODE_STRING, case_insensitive: u8) -> u8` (preserves `QUIRK-RTL-0001`). | `0011` |
| `0xb800f0` | `ExAllocatePool2` (`fast1181`) | `argc = 3`: `(flags: u64, bytes: usize, tag: u32) -> *mut u8`. | `0013`, `0015`, `H116` |

### 2.2 Global Data RVAs (`target-binary-fact`)

| RVA | Section | Initial Value / Layout | Type / Meaning | Used By |
|---|---|---|---|---|
| `0x001f9b0..0x001f9cf` | `.rdata` | `[u32; 8]` = `[0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]` | Standard FIPS 180-4 SHA-256 IV (`state+0x60..+0x7f`). | `H025` |
| `0x0020450..0x002048f` | `.rdata` | `[u64; 8]` = `[0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939, 0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4]` | Standard FIPS 180-4 SHA-384 IV (`state+0xa0..+0xdf`). | `H041` |
| `0x0020490..0x00204cf` | `.rdata` | `[u64; 8]` = `[0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]` | Standard FIPS 180-4 SHA-512 IV (`state+0xa0..+0xdf`). | `H042` |
| `0x00204d0..0x00204e3` | `.rdata` | `[u32; 5]` = `[0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]` | Standard FIPS 180-4 SHA-1 IV (`state+0x60..+0x73`). | `H043` |
| `0x00204e8..0x00204f7` | `.rdata` | `[u32; 4]` = `[0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]` | Standard RFC 1321 MD5 IV (`state+0x60..+0x6f`). | `H044` |
| `0x0af51c0` | `PAGE` | UTF-16LE `L"DevQueryFlagUpdateResults "` (54 B incl. NUL) | Flag bit `0x1` label in `0005`. | `0005` |
| `0x0af5200` | `PAGE` | UTF-16LE `L"DevQueryFlagAllProperties "` (54 B incl. NUL) | Flag bit `0x2` label in `0005`. | `0005` |
| `0x0af5240` | `PAGE` | UTF-16LE `L"DevQueryFlagLocalize "` (44 B incl. NUL) | Flag bit `0x4` label in `0005`. | `0005` |
| `0x0af5270` | `PAGE` | UTF-16LE `L"<more flags>"` (26 B incl. NUL) | Residual-flag fallback label in `0005`. | `0005` |
| `0x0e0a700` | `.data` | `i32 = 1` | CRT `MB_CUR_MAX` threshold read by `0001`. | `0001` |
| `0x0e0a878` | `.data` | `u32 = 8` | Quota divisor used when `0xfc521c == 0` in `0017`. | `0017` |
| `0x0e0a9d8` | `.data` | `u32 = 1` | Mode enable flag gating `H078` in `0034` (`== 1`). | `0034` |
| `0x0e0b5c0` | `.data` | `u16 = 1` (packed in dword `0x200001`) | Active group count in `0021`. | `0021` |
| `0x0e0b5c8` | `.data` | `[u64; ...]` (init `0`) | Active-processor group bitmask array in `0021`. | `0021` |
| `0x0e10208` | `.data` | `*const HalIntEntry` (BSS, stride `0x18`: `+0x00: u32 kind`, `+0x08: u32 lo`, `+0x0c: u32 hi`) | HAL interrupt target descriptor array indexed by processor index in `H004`. | `H004` |
| `0x0e10218` | `.data` | `*const u32` (BSS) | HAL logical-destination table indexed by `arg2.u32[+0x08]` in `0019`. | `0019` |
| `0x0e2ef10..0x0e2f150` | `.data` | 9 BSS `LargePageBitmap` structs (`0x48` B stride: `+0x00: u64 nbits`, `+0x08: *const u64 buf`, `+0x20: u64 base_va`) | Returned by `H008(kind)`: `0=>0xe2f030`, `5=>0xe2f078`, `6=>0xe2efe8`, `7=>0xe2f0c0`, `8/12=>0xe2efa0`, `10=>0xe2efe8`, `13=>0xe2ef10`, `14=>0xe2f150`, `15=>0xe2ef58`, `17=>0xe2f108`. | `H008` |
| `0x0e66090` | `.data` | `*const CtxOpt` (BSS; `+0x558: u32 flags`, bit `2` enables exclusion check) | Optional context checked by `0034`. | `0034` |
| `0x0e661b0` | `.data` | `*const ExclList` (BSS; `+0x00: u32 count`, entries stride `0x10` at `+0x08: base: u64, +0x10: len: u64`) | Sorted exclusion intervals walked by `H078`. | `H078` |
| `0x0ef0300` | `.data` | `LIST_ENTRY` (BSS) | Registered font-family list head (`+0x1c: u32 flags`, `+0x28: LIST_ENTRY fonts`). | `H109` |
| `0x0ef0310` | `.data` | `u8` (BSS) | Font-list initialized flag checked by `H109`. | `H109` |
| `0x0f22ad8` | `.data` | `*const u32` (BSS) | Global logical-CPU-to-PRCB-index table. | `0021` |
| `0x0f8c630` | `.data` | `*mut InternNode` (BSS) | Root of interned case-insensitive `UNICODE_STRING` BST in `0011`. | `0011` |
| `0x0fc521c` | `ALMOSTRO` | `u8 = 0` | Fast-path `div 2` vs `div g_e0a878` selector in `0017` and `H077`. | `0017`, `H077` |
| `0x0fc5460` | `ALMOSTRO` | `[u32; 4] = [3, 2, 3, 2]` | Priority-class mapping table indexed by `((b>>6)&1) + 2*(b&7)` in `H001`. | `H001` |
| `0x0fc6b78` | `ALMOSTRO` | `u32 = 0` | Feature enable word (bit `24` = `0x1000000`) checked in `H020`. | `H020` |
| `0x0fc6bb8` | `ALMOSTRO` | `u32 = 0` | Enable flag checked in `H001`. | `H001` |
| `0x0fc6be8` | `ALMOSTRO` | `LIST_ENTRY` (`0`) | Node-group list head (`+0x128: u32 count`, `+0x138: *const Entry` stride `0x4a8`, entry `+0x00: *mut BudgetCtx`, `+0x10: u32 active==1`). | `0021` |
| `0x0fc6c38` | `ALMOSTRO` | `u64 = 0` | Expected object-type/class pointer compared against `obj[+0x238]` in `0025`. | `0025` |
| `0x1201841` | `CFGRO` | `u8 = 0` | Feature gate enabling XSAVE bit `0x100080` (`result |= 4`) in `H018`. | `H018` |

### 2.3 Verified Status Constants (`official` `[MS-ERREF]` / `target-binary-fact`)

| Constant | Hex Value | Meaning | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` / `SYMCRYPT_NO_ERROR` | `0x00000000` | Success. | Most functions |
| `SYMCRYPT_VALUE_TOO_LARGE` | `0x0000800d` | Non-zero high trailing bytes in `H068`. | `H068` |
| `SYMCRYPT_INVALID_ARGUMENT` | `0x0000800e` | Invalid buffer size, flag mask, or format in SymCrypt. | `0012`, `0023`, `H068` |
| `SYMCRYPT_SIGNATURE_VERIFICATION_FAILURE` | `0x00008010` | Constant-time compare (`H047`) mismatch in `H029`. | `H029` |
| `STATUS_UNSUCCESSFUL` | `0xC0000001` | Conflict or no matching font size found. | `0016`, `0022` |
| `STATUS_NOT_IMPLEMENTED` | `0xC0000002` | Zero data-directory RVA in `0028`. | `0028` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | Null/bounds/flag/format validation failure. | `0002`, `0005`, `0015`, `0019`, `0028`, `H017`, `H018`, `H072`, `H109` |
| `STATUS_NO_MEMORY` | `0xC0000017` | `ExAllocatePool2` returned `NULL` in `0015`. | `0015` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | Output buffer too small. | `0002`, `0005`, `H099` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `ExAllocatePool2` returned `NULL` in `0013`. | `0013` |
| `STATUS_NOT_SUPPORTED` | `0xC00000BB` | Unsupported option/feature flag. | `H018`, `H072` |
| `STATUS_INVALID_BUFFER_SIZE` / MDL | `0xC00000EF` | Invalid MDL/segment header or offset outside chain. | `0010` |
| `STATUS_INVALID_BLOCK_LENGTH` | `0xC00000F0` | Segment alignment or TLV parse failure. | `0010` |
| `STATUS_DATA_ERROR` / range | `0xC0000141` | Range outside `[0, bitmap.size)` without clamp in `0034`. | `0034` |
| `STATUS_NOT_FOUND` | `0xC0000225` | Font entry not found in `H109`. | `H109` |
| `STATUS_INVALID_IMAGE_HASH` | `0xC0000428` | Unsupported hash algorithm ID in `0029`. | `0029` |
| `STATUS_INVALID_UNICODE_CHARACTER` | `0xC0000717` | Disallowed/malformed Unicode code unit in `H099`. | `H099` |

---

## 3. Clean-Room Behavioral Specifications (Main Functions)

### `NT-BATCH89-0001` — `0x508480` (`sub_140508480`, `.text`, 575 B `.pdata`, **`argc = 9` `GT4`**)
- **Purpose:** CRT `scanf`-style string/scanset reader pulling UTF-16LE code units from `stream` via `H023` (pushback via `H024`) and writing wide (`flags & 2`) or narrow output to `*out_ptr_io`.
- **Signature:** `fn(flags: u32, scanset_bitmap: *const u8, ch_io: *mut u16, char_count_io: *mut i32, out_ptr_io: *mut *mut u8, field_width: u32, stream: *mut CrtStream, out_cap_chars: usize, assigned_count: *mut i32) -> i32` (`0` success, `-1` EOF/overflow)
- **Flags:** `0x01` = width-limited (`field_width` decremented each char), `0x02` = wide `u16` output, `0x04` = assignment suppressed (advance `start` without writing/incrementing `*assigned_count`), `0x08` = invert scanset (`^`), `0x10` = raw char mode (no NUL terminator, `rem = out_cap_chars`, else `out_cap_chars - 1`), `0x20` = stop on ASCII whitespace (`0x09..=0x0d` or `0x20`), `0x40` = scanset mode (`scanset_bitmap`).
- **Stream layout (`CrtStream`, used by `H023`/`H024`):** `+0x00: *mut u8 ptr`, `+0x08: i32 cnt_bytes`, `+0x10: *mut u8 base`, `+0x18: u32 flags`, `+0x24: u32 bufsiz`.
- **Behavior:** Decrements `*char_count_io`; if `*ch_io != 0xFFFF`, ungets `*ch_io` via `H024`. Loops reading `ch = H023(stream)` (incrementing `*char_count_io`, storing `*ch_io = ch`), stopping on `ch == 0xFFFF`, whitespace (`0x20` when `!0x10`), or scanset mismatch (`QUIRK-B89-002`: tests `ch < (ch >> 3)` which is always false for `u16`, then checks bit `(ch & 7)` of `scanset_bitmap[ch >> 3] ^ (if flags & 8 { -1 } else { 0 })`). Writes wide `u16` or narrow byte (comparing `rem` against `MB_CUR_MAX` at `0xe0a700`; if `rem < MB_CUR_MAX` checks signed `*(i8*)ch_io <= 0 || <= rem` and unsigned `<= 5` before `memmove`). On stop, decrements `*char_count_io`, pushes back non-`0xFFFF` char via `H024`. Returns `-1` if no chars were consumed; else if `!(flags & 4)` increments `*assigned_count` and writes NUL terminator (unless `flags & 0x10`), returning `0`.

### `NT-BATCH89-0002` — `0x7925c0` (`sub_1407925c0`, `PAGE`, 444 B `.pdata`, **`argc = 6` `GT4`**)
- **Purpose:** Core `RtlNormalizeString` driver allocating a 120-byte (`0x78` B) `NormCtx` on the stack, scanning UTF-16LE input `src[0..src_len]`, dispatching non-trivial code units to `H099` (`0x792784`), and estimating required buffer length on `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
- **Signature:** `fn(tables: *const NormTables, src: *const u16, src_len: i32, dst: *mut u16, dst_len: i32, out_len: *mut i32) -> NTSTATUS`
- **`NormTables` layout:** `+0x00: u32 form`, `+0x18: i32 max_expansion`, `+0x1c: i32 quick_ascii_limit`, `+0x20: *const u8 l1_trie`, `+0x28: *const u8 l2_trie`, `+0x38: i32 bucket_count`, `+0x40: *const u16 bucket_heads`, `+0x48: *const u16 bucket_chains`, `+0x50: *const u16 decomp_utf16`, `+0x70: u8 hangul_decompose`, `+0x71: u8 allow_special_f5`, `+0x72: u8 ccc_lo`, `+0x73: u8 ccc_hi`, `+0x74: u8 prev_ccc_a`, `+0x75: u8 ccc_b`, `+0x76: u8 prev_ccc_b`.
- **`NormCtx` layout (`0x78` B):** `+0x00: src_begin`, `+0x08: src_end`, `+0x10: src_cur`, `+0x18: dst_begin`, `+0x20: dst_end`, `+0x28: dst_cur`, `+0x30: i32 dst_cap`, `+0x34: i32 src_len`, `+0x38: u32 last_cp`, `+0x40: last_cp_ptr`, `+0x48: u8 last_ccc`, `+0x49: u8 last_flags`, `+0x50: starter_ptr`, `+0x58: u32 starter_cp`, `+0x5c: u8 starter_ccc`, `+0x5d: u8 starter_flags`, `+0x60: u32 cached_class`, `+0x64: u32 cached_comp`, `+0x68: insert_pos`, `+0x70: tables`.
- **Behavior:** Returns `0xC000000D` if `src == NULL || dst == NULL || out_len == NULL`. Zeroes `NormCtx` and `*out_len`. Loops while `src_cur != src_end && status == 0`: reads `u16 ch`; if `ch >= tables.quick_ascii_limit`, `l1 = l1_trie[ch >> 7]`, and `l1 != 0 && !(l1 == 0xfb && tables.allow_special_f5 != 0)` calls `status = H099(tables, ch, l1, &mut ctx)`; else emits directly via `H081(&mut ctx, ch)` (setting `status = 0xC0000023` on overflow). On success sets `*out_len = (dst_cur - dst_begin) / 2`. On `0xC0000023`: `rem_in = (src_end - src_cur)/2 + 1`, `done_out = (dst_cur - dst_begin)/2`, `done_in = (src_cur - src_begin)/2` (if `0`: `done_out += tables.max_expansion; done_in = 1`), `est = max(done_out * rem_in / done_in, H098(tables, rem_in))`, `*out_len = done_out + (est >> 3) + est`. On other error: `*out_len = (src_cur - src_begin)/2 - 1`.

### `NT-BATCH89-0003` — `0x523064` (`sub_140523064`, `.text`, 387 B `.pdata`, `argc = 3`)
- **Purpose:** Initializes a SymCrypt RSA/key-pair object inside caller-supplied buffer `dst[0..dst_len]` from `params`.
- **Signature:** `fn(dst: *mut ScKeyObj, dst_len: usize, params: *const ScKeyParams) -> *mut ScKeyObj` (`NULL` on failure)
- **`ScKeyParams` layout:** `+0x04: u32 mod_bits` (must be `0x100..=0x10000`), `+0x08: u32 n_primes` (must be `0` or `2`), `+0x0c: u32 n_pub_exp` (must be `1`).
- **`ScKeyObj` layout (`0xc0`-byte header + contiguous sub-objects):** `+0x04: u32 total_bytes`, `+0x08: u8 state=0`, `+0x0c: u32 mod_bits`, `+0x14: u32 n_digits`, `+0x18: u32 n_pub_exp`, `+0x1c: u32 n_primes`, `+0x40: [*mut ScMod; 2]`, `+0x50: [*mut u8; 2]` (stride `((mod_bits>>9) + (((mod_bits&0x1ff)+0x1ff)>>9)) << 6`), `+0x60: [*mut ScInt; 1]`, `+0x68: [*mut ScInt; 2]`, `+0x78: *mut ScModulus`.
- **Behavior:** Computes `req = H028(params)`. If `dst_len < req` or param checks fail returns `NULL`. Calls `SymCryptWipe(dst, dst_len)`, computes `n_digits = 0x524f1c(mod_bits)`, allocates `n_mod_sz = 0x525824(n_digits)` via `H039` at `dst+0xc0`, followed by `n_primes` prime moduli, `n_primes` bit-block arrays, `n_pub_exp` ints (`0x5257f4(n_digits)` each), and `n_pub_exp * n_primes` CRT ints (`0x5257f4(n_digits)` each).

### `NT-BATCH89-0004` — `0x9c6b98` (`sub_1409c6b98`, `PAGE`, 385 B `.pdata`, `argc = 4`)
- **Purpose:** Appends a NUL-terminated UTF-16LE string `src` into a double-NUL-terminated `REG_MULTI_SZ` buffer `buf`, updating `*io_bytes` to the new total byte length (including the final double NUL).
- **Signature:** `fn(buf: *mut u16, io_bytes: *mut u32, src: *const u16, out_appended: *mut *mut u16) -> u8` (`1` success, `0` failure)
- **Behavior:** Reads `cap = *io_bytes`. If `buf[0] == 0` (empty list): checks `(wcslen(src) * 2 + 4) <= cap`, copies via `RtlStringCbCopyExW(buf, cap, src, NULL, NULL, 0x900)`, writes trailing extra NUL after copied string, sets `*io_bytes = req`, optionally stores `*out_appended = &buf[wcslen(buf) + 1]`. If non-empty: scans `buf` while byte offset `< cap` until double NUL (`0, 0`), checks `offset + wcslen(src)*2 + 4 <= cap`, copies via `RtlStringCbCopyExW(..., 0x900)`, writes terminating NUL, updates `*io_bytes` and optional `*out_appended`.

### `NT-BATCH89-0005` — `0xadc15c` (`sub_140adc15c`, `PAGE`, 383 B `.pdata`, `argc = 4`)
- **Purpose:** Formats a `DEV_QUERY_FLAG_*` bitmask (`0x1..=0x7`) into a space-delimited UTF-16LE string using `RtlStringCbCopyExW` (`flags = 0x400`).
- **Signature:** `fn(flags: u32, out_buf: *mut u16, out_bytes: u32, out_req_bytes: *mut u32) -> NTSTATUS`
- **Behavior:** Rejects `flags & !0x7 != 0` with `0xC000000D`. If `out_bytes >= 2`, writes `out_buf[0] = 0`. Accumulates `req = 2` and appends labels for set bits while `req <= out_bytes`: bit `0x1` -> `L"DevQueryFlagUpdateResults "` (`+0x34` B), bit `0x2` -> `L"DevQueryFlagAllProperties "` (`+0x34` B), bit `0x4` -> `L"DevQueryFlagLocalize "` (`+0x2a` B), residual non-zero -> `L"<more flags>"` (`+0x18` B). Stores `*out_req_bytes = req` if non-null; returns `0xC0000023` if `req < out_bytes`? **Note quirk:** binary at `adc2b7..adc2be` executes `cmp ebx, esi; cmovb eax, 0xC0000023` (returns `0xC0000023` when `req < out_bytes`!). Preserve exact comparison.

### `NT-BATCH89-0006` — `0x666d60` (`sub_140666d60`, `.text`, 291 B `.pdata`, **`argc = 13` `GT4`**)
- **Purpose:** Initializes a descriptor header `obj` (via `H013`), clears a `0x620`-byte context buffer `buf`, and copies `0x400` bytes (`8 * 0x80` B) from `src_data` into `buf + 0x120`.
- **Signature:** `fn(obj: *mut Obj, hdr_val: u64, buf: *mut u8, src_data: *const u8, f10: u64, f20: u32, f18: u64, f30: u32, flag_bit5: u8, h013_bit31: u8, h013_mask20: u32, h013_b4_bit1: u8, h013_b5_bit0: u8) -> ()`
- **`Obj` layout:** `+0x00..+0x0f` updated by `H013(0x43, obj, hdr_val, h013_bit31, h013_mask20, h013_b4_bit1, h013_b5_bit0)`; `+0x06: (b & !2) | 1`; `+0x10: u64 = f10`; `+0x18: u64 = f18`; `+0x20: u32 = f20`; `+0x26: u16 = (old & 0xffdf) | ((flag_bit5 & 1) << 5) | 0x12`; `+0x28: *mut u8 = buf`; `+0x30: u32 = f30`; `+0x34: u32 = 0x620`.

### `NT-BATCH89-0007` — `0x69a888` (`sub_14069a888`, `.text`, 286 B `.pdata`, `argc = 2`)
- **Purpose:** Evaluates a binary comparison opcode `op` (`0x80..=0x85`: `==`, `!=`, `<`, `<=`, `>`, `>=`) on two operand descriptors `ops[0..2]` (stride `0x28`).
- **Signature:** `fn(op: u8, ops: *const OpDesc) -> i32` (`1` true, `0` false, `-1` invalid kind-6 range)
- **`OpDesc` layout (`0x28` B stride):** `+0x00: u16 type_kind` (`1` signed, `2` unsigned, `6` bool-pair checked `<= 1`), `+0x0c: u32 is_direct`, `+0x10: *const Slot` (indirect: value at `*(slot.ptr[+0x30])`), `+0x20: *const i64 direct_ptr`.
- **Behavior:** Reads two `i64` operands (`kind` comes from the last non-direct operand, default `2`). Kind `1`: signed compare. Kind `2`: unsigned compare via `H003`. Kind `6`: if `op0 > 1 || op1 > 1` returns `-1`, else unsigned compare via `H003`.

### `NT-BATCH89-0008` — `0x4ee888` (`sub_1404ee888`, `.text`, 266 B `.pdata`, `argc = 4`)
- **Purpose:** Computes the required buffer size and alignment for an extended CPU context / XSAVE buffer given `context_flags`, `xstate_mask`, and `xstate_cfg`.
- **Signature:** `fn(context_flags: u32, out_len: *mut u32, xstate_mask: u64, xstate_cfg: *const XStateCfg) -> NTSTATUS`
- **`XStateCfg` layout:** `+0x00: u64 mask_0`, `+0x10: u32 legacy_size`, `+0x14: u32 flags` (bit `1` = compaction/XSAVE enabled), `+0x220: u64 compacted_mask`, `+0x234: [u32; 62] feature_sizes`, `+0x330: u64 mask_330`.
- **Behavior:** Validates `context_flags` via `H018` (`&out_kind, &xstate_mask`). Selects base size/align: bit `16` -> `(0x2cc, 4)`, bit `20` -> `(0x4d0, 0x10)`, bit `21` -> `(0x1a0, 8)`, bit `22` -> `(0x390, 0x10)`. Adds `0x20`. If `out_kind & 2`: aligns up to `align`, masks `xstate_mask` with `mask_0 | mask_330 | 0x8000000000000000` and calls `H002` if `xstate_cfg.flags & 2`, then adds `H019(xstate_mask, xstate_cfg) - align - 0x1c0`. If `out_kind & 4`: adds `0x20`. Writes `*out_len = total + align - 1` and returns `0`.

### `NT-BATCH89-0009` — `0x67cffc` (`sub_14067cffc`, `.text`, 264 B `.pdata`, `argc = 3`)
- **Purpose:** Checks whether every 2 MiB large-page slot covering `[va, va + byte_len)` is marked set in kernel bitmap `H008(0x0e)` (`0xe2f150`).
- **Signature:** `fn(unused_rcx: u64, va: u64, byte_len: u64) -> u8` (`1` all set, `0` otherwise)
- **Behavior:** Fetches `bm = H008(0x0e)` (`+0x00: u64 nbits`, `+0x08: *const u64 words`, `+0x20: u64 base_va`). Computes `start = (va - bm.base_va) >> 21` and `count = (((va + byte_len - 1) >> 12) & 0x3ffffff8 - ((va >> 12) & 0x3ffffff8)) / 8 + 1` (exact shift `>> 18` then `>> 3`). Returns `0` if out of bounds (`start >= nbits` or `nbits - start < count`), else tests all `count` contiguous bits starting at `start` (single-word fast path, multi-word mask scan).

### `NT-BATCH89-0010` — `0x54ff48` (`sub_14054ff48`, `.text`, 254 B `.pdata`, `argc = 4`)
- **Purpose:** Validates an MDL chain segment descriptor and TLV option array (`H072`) for 4 KiB (`0x1000`) page alignment and range containment.
- **Signature:** `fn(mdl_io: *mut *const Mdl, opts: *const TlvOpt, opt_count: u32, out_state: *mut SegState) -> NTSTATUS`
- **`Mdl` layout:** `+0x00: *const Mdl next`, `+0x0a: u8 mdl_flags` (must have `0x05` non-zero), `+0x28: u32 byte_count`, `+0x2c: u32 byte_offset`.
- **`SegState` layout (`0x28` B):** `+0x00: u64 min_len`, `+0x08: u64 max_len`, `+0x10: u64 seg_len`, `+0x18: u64 seg_off`, `+0x20: u32 mode`, `+0x24: u8 has_bounds`, `+0x25: u8 has_seg`, `+0x26: u8 has_mode`.
- **Behavior:** Returns `0xC00000EF` if `(mdl.mdl_flags & 5) == 0`. Parses `opts[0..opt_count]` via `H072` (returns `0xC00000F0` on failure). If `has_seg != 0`, walks `mdl->next` subtracting `byte_count` until `seg_off < mdl.byte_count` (updating `*mdl_io`), returning `0xC00000EF` if exhausted or `seg_off + seg_len > mdl.byte_count`; else requires `mdl->next == NULL` and fills `seg_off = 0, seg_len = mdl.byte_count, has_seg = 1`. Verifies `(seg_len & 0xfff) == 0`, `((mdl.byte_offset + seg_off) & 0xfff) == 0`, and (if `has_bounds`) `max_len - min_len >= seg_len - 1` (else `0xC00000F0`). Sets `mode = 2, has_mode = 1` if `has_mode == 0`.

### `NT-BATCH89-0011` — `0xc2f508` (`sub_140c2f508`, `INIT`, 245 B `.pdata`, `argc = 2`)
- **Purpose:** Looks up (and optionally inserts) a case-insensitive interned `UNICODE_STRING` node in the BST rooted at `0xf8c630` (ordered by `Length`, with hash-collision singly-linked chain at `+0x10`).
- **Signature:** `fn(key: *const UNICODE_STRING, create: u32) -> *mut InternNode` (`NULL` if absent and `create == 0`, or on alloc failure)
- **`InternNode` layout (`0x30` B + inline UTF-16LE bytes):** `+0x00: *mut InternNode left`, `+0x08: *mut InternNode right`, `+0x10: *mut InternNode eq_next`, `+0x20: UNICODE_STRING str` (`Buffer` points to `node + 0x30`). Allocated by `H116` (`ExAllocatePool2(0x100, key.Length + 0x30, 'PpIn')`).

### `NT-BATCH89-0012` — `0x524e20` (`sub_140524e20`, `.text`, 244 B `.pdata`, **`argc = 8` `GT4`**)
- **Purpose:** SymCrypt candidate-verification loop: checks a list of `(len: u32, ptr: *const u8)` entries (`stride 0x10`) via `H029` (which invokes `0x524c30` + constant-time compare `H047`).
- **Signature:** `fn(ctx1, ctx2, entries: *const CandEntry, entry_count: usize, out_buf: *mut u8, out_len: usize, flags: u32, target_buf: *const u8) -> u32`
- **Behavior:** Rejects `flags & !2 != 0` with `0x800E`. Loops `entries[0..entry_count]` (`+0x00: u32 len`, `+0x08: *const u8 ptr`) returning `0` on the first match. If `entries == NULL` or all entries failed and `flags & 2 != 0`, invokes fallback `H029(..., NULL, 0, flag=1)`.

### `NT-BATCH89-0013` — `0x46bb60` (`sub_14046bb60`, `.text`, 244 B `.pdata`, `argc = 2`)
- **Purpose:** Maps registry hive cell references from a stack frame (`src`) into a destination frame (`dst`), pool-allocating overflow entries when `count >= 2`.
- **Signature:** `fn(dst: *mut HiveFrame, src: *const HiveSrc) -> NTSTATUS` (`0` or `0xC000009A`)
- **`HiveFrame` layout:** `+0x0c: i16 count`, `+0x10: [CellMap; 2]` (inline, stride `0x20`), `+0x50: *mut CellMap overflow` (allocated `ExAllocatePool2(0x100, (count - 1) << 5, 'CM70')`, initialized via `H016`/`H107`/`H110`).
- **Behavior:** Walks `i = count` down to `0`, indexing `dst` via `H106` and `src` via `H104` (`+0x00: *mut Hive`, `+0x10: *const CellDesc`). When `desc != NULL` and `H105(hive, desc) != 1`, maps cell via `H010` (`0x85d200` if `hive.u8[+0x8c] & 1`, else `0x85d250`); stops early if `H105(hive, desc) != 0`.

### `NT-BATCH89-0014` — `0x9ab2c0` (`sub_1409ab2c0`, `PAGE`, 242 B `.pdata`, `argc = 3`)
- **Purpose:** Computes a diagnostic bitmask for a partition/pagefile descriptor based on run count (`H108`), leading clear bits (`RtlAreBitsClear(0, 8)`), threshold `0x2000000`, and caller limit `limit`.
- **Signature:** `fn(ctx: *const PartCtx, limit: u64, out_flags: *mut u32) -> ()`
- **`PartCtx` layout:** `+0x58: RTL_BITMAP bm`, `+0x68: u32 shift_scale`, `+0xac: i32 state_flag`, `+0xb4: u32 base_add`, `+0xc3: u8 dirty_flag`, `+0x1070: *const u64 opt_ptr`.
- **Behavior:** `runs = H108(&ctx.bm)`. `base = (ctx.shift_scale << 9) + 0x28 + runs * 8`; if `RtlAreBitsClear(&ctx.bm, 0, 8)` adds `0x1008`. `total = base + ctx.base_add`. Sets `*out_flags = 0`, then: bit `0x02` if `dirty_flag != 0`; bit `0x04` if `total > 0x2000000`; bit `0x08` if `state_flag == -1`; if any of `{0x02,0x04,0x08}` is set and `H014(&ctx.opt_ptr) != 0` sets bit `0x01` and returns immediately! Otherwise sets bit `0x10` if `total >= limit`, and bit `0x20` if `total >= limit` (`QUIRK-B89-001`: identical comparison).

### `NT-BATCH89-0015` — `0xab7ea4` (`sub_140ab7ea4`, `PAGE`, 240 B `.pdata`, **`argc = 6` `GT4`**)
- **Purpose:** Formats a `u32` value in base 10 as a NUL-terminated UTF-16LE string, carving 11 wchars (`0x16` B) from caller `scratch_buf` (`0x400`-wchar capacity) when available, else allocating 22 bytes (`ExAllocatePool2(0x100, 0x16, 'SeAk')`).
- **Signature:** `fn(val: u32, out_ustr: *mut UNICODE_STRING, out_desc: *mut StrDesc, scratch_buf: *mut u16, scratch_idx_io: *mut u32, out_allocated: *mut u8) -> NTSTATUS`
- **`StrDesc` layout (`0x10` B):** `+0x00: *mut u16 buf`, `+0x08: u32 byte_len_incl_nul`, `+0x0c: u32 reserved = 0`.
- **Behavior:** Returns `0xC000000D` if `out_ustr == NULL && out_desc == NULL`. Formats via `H021(val, buf, 10)` (`H022`), sets `*out_allocated` (`0` carved, `1` allocated), and populates `out_desc` (if non-null) or `out_ustr` (`MaximumLength = 22`, `Length = wcslen * 2`).

### `NT-BATCH89-0016` — `0x57a59c` (`sub_14057a59c`, `.text`, 235 B `.pdata`, `argc = 2`)
- **Purpose:** Checks whether any sub-record attached to `entry` conflicts with any matching-group sibling record in container `hdr` via `H074`.
- **Signature:** `fn(hdr: *const ContHdr, entry: *const RecEntry) -> NTSTATUS` (`0` ok, `0xC0000001` conflict)
- **`ContHdr`:** `+0x04: u32 total_bytes`, first `RecEntry` at `+0x30`. **`RecEntry`:** `+0x00: u16 kind` (`0` active), `+0x02: u16 size`, `+0x04: u8 flags` (bit `0`), `+0x06: u16 group_id`, sub-records at `+0x10`.
- **Behavior:** If `entry.kind != 0` returns `0xC0000001`. If `entry.flags & 1 != 0`, scans `entry`'s sub-records (`H073`/`H075`); returns `0xC0000001` if any has `sub.u8[0]` in `{1, 2}`. Then walks all `RecEntry` records in `hdr` (`H076`): for each active sibling (`!= entry`, same `group_id`), rejects if both have `flags & 1`, else compares all pairs of sub-records via `H074`, returning `0xC0000001` on any match.

### `NT-BATCH89-0017` — `0x4bfeac` (`sub_1404bfeac`, `.text`, 235 B `.pdata`, `argc = 1`)
- **Purpose:** Updates a cache/working-set quota pair `(ctx[+0x3f8], ctx[+0x410])` using global mode flag `0xfc521c` and divisor `0xe0a878`.
- **Signature:** `fn(ctx: *mut QuotaCtx) -> ()`
- **`QuotaCtx` layout:** `+0x3f8: u64 soft_limit`, `+0x410: u32 low_limit`, `+0x438: u64 used_a`, `+0x440: u64 used_b`, `+0x448: u64 pending_reset`, `+0x508: u32 min_pages` (clamped `>= 0x200`), `+0x610: u32 scale_hi`, `+0x614: u32 scale_lo`, `+0x650: u32 flags` (bit `4` = `0x10` delegates to `H077`).
- **Behavior:** When bit `4` of `flags` is clear: zeroes `pending_reset`, computes `cur = soft_limit - (soft_limit >> 2)` (and `cur_lo = cur >> 1`), replaces with `(min_pages * scale_hi, min_pages * scale_lo)` if `min_pages * scale_hi >= cur`. Computes `sum = used_a + used_b`, scales by `>> 1` (if `g_fc521c != 0`) or `/ g_e0a878`, then computes `cap = (4 * scaled) / 5` (via magic multiply `0xcccccccccccccccd >> 66`). Stores `soft_limit = min(cur, cap)`, `low_limit = if cur < cap { cur_lo as u32 } else { (cap >> 1) as u32 }`.

### `NT-BATCH89-0018` — `0x52d4a0` (`sub_14052d4a0`, `.text`, 225 B `.pdata`, `argc = 3`)
- **Purpose:** Arbitrary-precision multi-digit subtraction `dst = a - b` over SymCrypt `INT` objects (`+0x04: u32 n_digits`, limbs at `+0x20`, `64 B = 16 u32` per digit).
- **Signature:** `fn(a: *const ScInt, b: *const ScInt, dst: *mut ScInt) -> u32` (returns final borrow `0`/`1`)
- **Behavior:** Subtracts `min(a.n, b.n)` digits via `FdefRawSub` (`0x536040`). If `a.n < b.n`, propagates borrow through negated tail of `b` via `H054`; else propagates borrow through tail of `a` via `H055`. Sign-extends `-borrow` (`0` or `0xFFFFFFFF`) across remaining `u32` words up to `dst.n * 16`.

### `NT-BATCH89-0019` — `0x33ee18` (`sub_14033ee18`, `.text`, 222 B `.pdata`, `argc = 3`)
- **Purpose:** Converts a HAL interrupt destination descriptor (`arg2`) into a hardware target descriptor (`arg3`).
- **Signature:** `fn(unused_rcx: u64, src: *const HalDestSrc, dst: *mut HalDestDst) -> NTSTATUS`
- **`HalDestSrc` layout:** `+0x00: u32 kind` (`1`=affinity, `2`=all-incl-self, `3`=all-excl-self, `4`=self, `5`=logical-table), `+0x08: u64/u32 payload` (for `1`: `*const GROUP_AFFINITY` `{+0x00: u64 mask, +0x08: u16 group}`; for `5`: `u32 index`).
- **`HalDestDst` layout:** `+0x00: u32 kind`, `+0x08: u32 target_lo`, `+0x0c: u32 target_hi`.
- **Behavior:** Clears `dst.kind = 0`. Kind `1`: iterates set bits in `mask`, converts each `(group, bit)` via `KeGetProcessorIndexFromNumber`, accumulates via `H004(dst, proc_idx)`. Kind `2` -> `dst.kind = 1`. Kind `3` -> `dst.kind = 2`. Kind `4` -> `dst.kind = 3`. Kind `5` -> `dst.kind = 4; dst.target_lo = g_e10218[src.payload]`. Other kinds -> `0xC000000D`.

### `NT-BATCH89-0020` — `0x52d5d4` (`sub_14052d5d4`, `.text`, 217 B `.pdata`, **`argc = 6` `GT4`**)
- **Purpose:** Copies a SymCrypt modulus value into `dst`, records its bit length (`H030`), sets value to `1` if zero (`H036`), and computes the 32-bit reciprocal division constant `floor((2^{bitlen+32} - 1) / m) - 2^{32}` via a 32-iteration bit-by-bit loop (stored as `u64` at `dst[+0x18]`).
- **Signature:** `fn(src_mod: *const ScModulus, dst_mod: *mut ScModulus, r8_unused, r9_unused, scratch_unused, scratch_len_unused) -> ()`

### `NT-BATCH89-0021` — `0xad48c4` (`sub_140ad48c4`, `PAGE`, 212 B `.pdata`, `argc = 0`, `preserve_rax = 2`)
- **Purpose:** Refreshes per-processor and per-group resource budget statistics by calling `H009` on every active CPU's `NodeDesc + 0x89b0` (via `0xe0b5c0/0xe0b5c8`, `0xf22ad8`, `0x341fa0`) and on every active entry (`entry[+0x10] == 1`, stride `0x4a8`, count at `node[+0x128]`, array at `node[+0x138]`) in the `0xfc6be8` list.
- **Signature:** `fn() -> ()`

### `NT-BATCH89-0022` — `0xc7ddac` (`sub_140c7ddac`, `INIT`, 203 B `.pdata`, **`argc = 6` `GT4`**)
- **Purpose:** Selects a bitmap font size (`4` or `5`) matching target pixel height `target_px` by locating the default font via `H109(NULL, &mut font)` and evaluating scaled cell metrics via `H017` (`H094` + `H011`).
- **Signature:** `fn(target_px: u32, rdx_unused, r8_unused, out_pair: *mut [u32; 2], out_size: *mut u32, out_font: *mut *const Font) -> NTSTATUS`
- **Behavior:** Tries `size = 5`, then `size = 6, 7, ...` while `height < target_px`. If `height > target_px` and `size == 5` returns `0xC0000001`; if `size > 5`, steps back to `size - 1` and recomputes via `H017`. Writes `*out_pair`, `*out_size`, `*out_font`, returns `0`.

### `NT-BATCH89-0023` — `0x526bac` (`sub_140526bac`, `.text`, 189 B `.pdata`, **`argc = 6` `GT4`**)
- **Purpose:** Decodes a byte array (`fmt = 1` LE, `2` BE) into a SymCrypt modular element `dst_el` inside `mod_obj`, verifying `src_len <= ceil(bitlen/8)`, `dst_cap >= ceil(bitlen/8)`, and `value < modulus`.
- **Signature:** `fn(mod_obj: *const ScModObj, src: *const u8, src_len: usize, fmt: u32, dst_cap: usize, out_el: *mut ScModEl) -> u32` (`0` ok, `0x800E` invalid, `0x800D` value too large)
- **Behavior:** Uses `H027` (`(mod_obj.u32[+0x10] + 7) >> 3`), initializes temporary `ScInt` via `H031` (`H064`), decodes bytes via `H035` (`H066`/`H068`), verifies `value < modulus` via `H032` + `H034` (`H049`/`H051`).

### `NT-BATCH89-0024` — `0x51ef7c` (`sub_14051ef7c`, `.text`, 189 B `.pdata`, `argc = 3`)
- **Purpose:** Streaming append for a 64-bit ARX hash state (4-byte block size) using `H026` (`rol 20, 9, 27, 19`).
- **Signature:** `fn(state: *mut ArxHashState, data: *const u8, len: usize) -> ()`
- **`ArxHashState` layout:** `+0x00: [u8; 4] buf`, `+0x10: u32 h0`, `+0x14: u32 h1`, `+0x28: u32 total_bytes`.
- **Behavior:** Adds `len` to `total_bytes`, completes partial buffered 4-byte block if `old_bytes & 3 != 0`, processes full 4-byte chunks via `H026`, buffers trailing `0..3` bytes.

### `NT-BATCH89-0025` — `0x229710` (`sub_140229710`, `.text`, 187 B `.pdata`, `argc = 3`)
- **Purpose:** Determines whether a target processor `target` is eligible to run the thread currently associated with `src`, writing `target.u32[+0x24]` to `thread[+0x218]` on success.
- **Signature:** `fn(target: *const Prcb, src: *const Prcb, max_prio: i32) -> *mut Thread` (`NULL` if ineligible)
- **Behavior:** Calls `H001(src, target, 1)`. Reads `thread = src.ptr[+0x10]`, checks priority `(thread.u32[+0x78] >> 1) & 1` vs `max_prio` (allowing matching `u64[+0x8e58]` bypass when `== 1`). Requires `thread.ptr[+0x238] == g_fc6c38` or `(thread.u32[+0x74] & 8) != 0`, then checks affinity bit `(target.u8[+0xd0], target.u8[+0xd1])` in `KAFFINITY_EX` at `thread.ptr[+0x240]`.

### `NT-BATCH89-0026` — `0x52420c` (`sub_14052420c`, `.text`, 185 B `.pdata`, `argc = 2`)
- **Purpose:** Constant-time-safe equality comparator for two SymCrypt curve/group key objects (`a`, `b`).
- **Signature:** `fn(a: *const ScGroupObj, b: *const ScGroupObj) -> u8` (`1` equal, `0` not equal)
- **Layout:** `+0x04: u32 kind`, `+0x268: *const ScModObj mod_obj`, `+0x278: *const ScElem e0`, `+0x280: *const ScElem e1`.
- **Behavior:** Returns `1` immediately if `a == b`. Checks `a.kind == b.kind`, moduli equal via `H032` + `H033` (`H065`), and both elements equal via `H038` (`H058`).

### `NT-BATCH89-0027` — `0x534108` (`sub_140534108`, `.text`, 182 B `.pdata`, **`argc = 7` `GT4`**)
- **Purpose:** Parses a byte buffer into a SymCrypt multi-digit integer (`H068`) and reduces it modulo `mod_obj` via `H050` (`0x52d700`, 587 B).
- **Signature:** `fn(src: *const u8, src_len: usize, fmt: u32, mod_obj: *const ScModObj, dst: *mut u32, scratch: *mut u32, scratch_len: usize) -> u32`

### `NT-BATCH89-0028` — `0x3c1e24` (`sub_1403c1e24`, `.text`, 166 B `.pdata`, **`argc = 6` `GT4`**)
- **Purpose:** Safe PE64 data-directory locator enforcing user-mode VA upper bound `0x7ffffffeffff`.
- **Signature:** `fn(base: u64, mapped_as_image: u8, dir_idx: u16, out_size: *mut u32, nt_hdr: *const IMAGE_NT_HEADERS64, out_ptr: *mut u64) -> NTSTATUS`
- **Behavior:** Rejects `dir_idx >= nt_hdr.u32[+0x74]` (`NumberOfRvaAndSizes`) with `0xC000000D`. Reads `rva = nt_hdr.u32[+0x78 + 8*dir_idx]`, `sz = nt_hdr.u32[+0x7c + 8*dir_idx]`. Rejects `rva == 0` with `0xC0000002`. Checks overflow and `0x7ffffffeffff` bound when `base <= 0x7ffffffeffff`. Writes `*out_size = sz`. If `mapped_as_image != 0 || rva < SizeOfHeaders (+0x54)` returns `base + rva`; else translates via `H006` (`H007` section header scan).

### `NT-BATCH89-0029` — `0x83f2e8` (`sub_14083f2e8`, `PAGE`, 161 B `.pdata`, `argc = 2`)
- **Purpose:** Dispatches CNG/CAPI hash algorithm ID (`+0x00: u32`) to its state initializer (`H041..H044`, `H025`) and records digest size at `ctx[+0x04]` and optional `*out_digest_len`.
- **Mapping:** `0x8003` (MD5) -> `H044` / `0x10`; `0x8004` (SHA-1) -> `H043` / `0x14`; `0x800C` (SHA-256) -> `H025` / `0x20`; `0x800D` (SHA-384) -> `H041` / `0x30`; `0x800E` (SHA-512) -> `H042` / `0x40`; other -> `0xC0000428`.

### `NT-BATCH89-0030` — `0x8376b8` (`sub_1408376b8`, `PAGE`, 159 B `.pdata`, `argc = 2`)
- **Purpose:** Parses a DER/ASN.1 integer value at `ctx[+0x38/+0x30]` via `H102`; if positive, non-negative-flag, and `>= 3` bytes, checks fallback TLV at `ctx[+0x60..+0x70]` (tag byte `== 0x04` octet string) and parses it via `H103` into `out_blob` (`{len: u32, pad: u32, ptr: *const u8}`).
- **Signature:** `fn(ctx: *const AsnCtx, out_blob: *mut BlobDesc) -> i32` (returns `out_blob.len`)

### `NT-BATCH89-0031` — `0x536e90` (`sub_140536e90`, `.text`, 159 B `.pdata`, **`argc = 6` `GT4`**)
- **Purpose:** SymCrypt `FdefModAdd`: computes `dst = (a + b) mod m` in constant time using `H069` (multi-word add, `3*u64` unrolled), `H070` (sub modulus at `mod_obj+0x80`), and `H071` (masked select with mask `(c ^ b) - 1`).
- **Signature:** `fn(mod_obj: *const ScModObj, a: *const u64, b: *const u64, dst: *mut u64, scratch: *mut u64, scratch_len: usize) -> ()`

### `NT-BATCH89-0032` — `0xc244b4` (`sub_140c244b4`, `INIT`, 157 B `.pdata`, **`argc = 5` `GT4`**)
- **Purpose:** Finds the first INI/config line in `(ini_ctx, section)` whose key starts with `prefix` (case-insensitive `_strnicmp`), expands `%VAR%` substitutions via `H112`/`H113`, and optionally stores the matching index in `*out_idx`.
- **Signature:** `fn(ini_ctx: *mut IniCtx, section: *const u8, prefix: *const u8, unused_r9, out_idx: *mut u32) -> *const u8`

### `NT-BATCH89-0033` — `0x356fd4` (`sub_140356fd4`, `.text`, 150 B `.pdata`, `argc = 2`)
- **Purpose:** Coalesces a freed segment-heap chunk (`H005`, invoking `RtlRbRemoveNode` on adjacent free neighbors and writing poison magic `0x89abcdef`), then either returns it (if size equals `heap.u16[+0x28]`) or re-inserts it into the RB-tree at `heap + 0x08` via `RtlRbInsertNodeEx` (ordered by `chunk.u16[+0x18]`).
- **Signature:** `fn(heap: *mut SegHeap, chunk: *mut HeapChunk) -> *mut HeapChunk` (`NULL` if inserted)

### `NT-BATCH89-0034` — `0x593fc4` (`sub_140593fc4`, `.text`, 145 B `.pdata`, **`argc = 7` `GT4`**)
- **Purpose:** Bounds-checks `[start_bit, start_bit + bit_count)` against `bitmap.size` (`+0x00: u64`), optionally clamps to `bitmap.size` when `clamp_flag != 0` (else returns `0xC0000141`), and forwards to exclusion-list splitter `H078` (when `g_e66090 != NULL && (g_e66090.u32[+0x558] & 4) != 0 && g_e0a9d8 == 1`) or directly to `0x595be8` (`NT-BATCH87-0009`).
- **Signature:** `fn(ctx, bitmap: *const RTL_BITMAP64, rem_budget: *mut u64, start_bit: u64, bit_count: u64, clamp_flag: u8, op_flags: u32) -> u32`

### `NT-BATCH89-0035` — `0x524530` (`sub_140524530`, `.text`, 143 B `.pdata`, `argc = 3`)
- **Purpose:** Initializes a SymCrypt scratch/element context (`+0x00: u32=0, +0x04: u8=0, +0x08: src, +0x10: H045(...), +0x18: H031(...)`) using `0x523c2c` (`b88`), `0x52c9c0` (`b88`), and `0x5257f4` (`fast1181`).
- **Signature:** `fn(dst: *mut ScCtx, unused_rdx, key_ctx: *const KeyScratchCtx) -> *mut ScCtx`

---

## 4. Key Multi-Helper Subsystems & Complete Helper Table

### 4.1 `H099` (`0x792784`, `PAGE`, 2,102 B `.pdata`) — Unicode Normalization Core State Machine
- **Signature:** `fn(tables: *const NormTables, cp: u32, l1_class: u8, ctx: *mut NormCtx) -> NTSTATUS`
- **Handles:**
  1. Hangul Jamo & precomposed syllable range (`0x1100..=0x1112` L via `H079`, `0x1161..=0x1175` V via `H079`, `0x11A8..=0x11C2` T via `H080`, `0xAC00..=0xD7A3` LV/LVT composition or decomposition when `tables.hangul_decompose == 1`, `0x115F..=0x1160`/`0xD7B0..=0xD7FB` filler rules).
  2. Surrogate pair decoding (`l1_class == 0xfe`) validating low surrogate `0xDC00..=0xDFFF` (else `0xC0000717`).
  3. Special L1/L2 classes: `0xfb` (private/disallowed unless `tables.allow_special_f5 != 0`, else `0xC0000717`), `0xfd` (multi-codepoint decomposition via `H095`), `0x7f` (disallowed unless `allow_special_f5 != 0`), `0xbf` (`H095`), `0xc0` (compose with previous codepoint via `H084` + `0x79197c` + `H092`).
  4. Canonical combining class (CCC) reordering and starter composition (`H082`, `H083`, `H085`, `H086`, `H087`, `H088`, `H089`, `H090`, `H091`, `H093`, `H096`, `H097`, `H100`, `H101`, `0x5ec640`, `0x79197c`).

### 4.2 `H050` (`0x52d700`, `.text`, 587 B `.pdata`, **`argc = 7` `GT4`**, `preserve_rax = 2`) — SymCrypt Barrett/Knuth Modular Reduction
- **Signature:** `fn(src: *const u32, n_digits: u32, mod_obj: *const ScModObj, q_out: *mut u32, rem_out: *mut u32, scratch: *mut u32, scratch_len: usize) -> ()`
- **`ScModObj` layout:** `+0x04: u32 mod_digits`, `+0x0c: u32 bitlen`, `+0x18: u32 inv_div` (computed by `0020`), `+0x40: [u32; ...] modulus_limbs`.
- **Behavior:** If `src_words < mod_words` (`n_digits*16 < (bitlen+31)>>5`), wipes `q_out`, copies `src` to `rem_out` and wipes tail. Otherwise copies `src` to `scratch+2`, estimates quotient word using `inv_div + 2^32` multiplier, subtracts `q * m` via `H053`, conditionally adds back `m` via `H052` (constant-time mask `-borrow`), records `q_out` word, and finally copies normalized remainder to `rem_out`.

### 4.3 Complete Helper Roster (`NT-BATCH89-H001`..`H116`)

| ID | RVA | Summary Behavioral Contract |
|---|---|---|
| `H001` | `0x2297d4` | (src: *const Prcb, tgt: *const Prcb, flag: u8) -> u8: calls H020; checks g_fc6bb8 & H012 priority table g_fc5460. |
| `H002` | `0x2b5b7c` | (flags: u32, unused, mask_io: *mut u64): ANDs *mask_io with 0x40000000000009ff (b16), 0x4000000000060dff (b20), or 0x4 (b22). |
| `H003` | `0x2c59fc` | (op: u8, a: u64, b: u64) -> u8: unsigned compare for op 0x80..=0x85 (==, !=, <, <=, >, >=). |
| `H004` | `0x33eefc` | (dst: *mut HalDestDst, proc_idx: u32): accumulates g_e10208[proc_idx] (stride 0x18) into dst (kinds 4/5/6/3). |
| `H005` | `0x357070` | (heap: *mut SegHeap, chunk: *mut HeapChunk) -> *mut HeapChunk: coalesces prev/next free chunks via RtlRbRemoveNode, writes poison 0x89abcdef. |
| `H006` | `0x3c1ed0` | (nt_hdr, base: u64, rva: u32) -> u64: resolves section via H007, returns base + (PointerToRawData - VirtualAddress) + rva (<= 0x7ffffffeffff). |
| `H007` | `0x3c1f30` | (nt_hdr, unused, rva: u32) -> *const IMAGE_SECTION_HEADER: scans NumberOfSections (+0x06) entries (stride 0x28) for VA <= rva < VA + VirtualSize. |
| `H008` | `0x3e2ee8` | (kind: u32) -> *const LargePageBitmap: returns BSS bitmap descriptor in 0xe2ef10..0xe2f150 (0x0e -> 0xe2f150). |
| `H009` | `0x410a58` | (ctx: *mut BudgetCtx): recomputes percentage metrics (+0x04..+0x1b) and table rows (+0x2c, stride 0x0c) in *ctx[+0x20]. |
| `H010` | `0x46bc5c` | (dst: *mut CellMap, hive: *mut Hive, desc: *const CellDesc): maps hive cell via 0x85d200 (flat) or 0x85d250 (paged) unless desc[+0x02]&0x40 or desc[+0x24]==0. |
| `H011` | `0x471778` | (x: i32) -> i32: if x < 0 return (x >> 6) | 0xfc000000; else (x >> 6) + (if x & 0x3f != 0 {1} else {0}). |
| `H012` | `0x4809a8` | (prcb: *const Prcb, kind: u32, idx: u8) -> u8: reads priority byte from prcb[+0x8a50] table (+0x04/+0x05, stride 4) or fallback prcb[+0x8a09/a]. |
| `H013` | `0x483ae4` | GT4: (b7: u8, dst: *mut u8, q08: u64, bit31: u8, mask20: u32, b4_b1: u8, b5_b0: u8): packs flags and low 20 bits into dst[0..0x10]. |
| `H014` | `0x48da00` | (p: *const u64) -> u8: returns 1 iff *p != 0. |
| `H015` | `0x496cf0` | () -> u16: returns constant 0xFFFF (WEOF). |
| `H016` | `0x4a0034` | (dst: *mut [u8; 0x20]): zeroes 32 bytes and initializes cell ref at dst+0x10 via H107. |
| `H017` | `0x4e8b74` | (req: *const GlyphReq, out_pair: *mut [u32; 2]) -> NTSTATUS: rejects nulls with 0xC000000D, computes pair via H094. |
| `H018` | `0x4ee998` | (ctx_flags: u32, out_kind: *mut u32, xmask: *const u64) -> NTSTATUS: validates arch context bits, sets kind 1/3/|=4 (0x1201841). |
| `H019` | `0x4eea6c` | (xmask: u64, cfg: *const XStateCfg) -> u32: sums compacted/legacy XSAVE feature sizes (bits 2..63, 64-byte aligned when compacted). |
| `H020` | `0x4eeac4` | (src: *const Prcb, tgt: *const Prcb, flag: u8) -> u8: eligibility pre-check against idle/nested threads, g_fc6b78 bit 24, and queue load. |
| `H021` | `0x4ff550` | (val: u32, buf: *mut u16, radix: u32) -> *mut u16: unsigned _ultow wrapper calling H022(..., is_neg=0). |
| `H022` | `0x4ff574` | (val: u32, buf: *mut u16, radix: u32, neg: u32): formats integer digits in reverse (lowercase hex >= 10), writes NUL, reverses in-place. |
| `H023` | `0x509384` | (s: *mut CrtStream) -> u16: reads next UTF-16LE code unit (cnt -= 2); returns 0xFFFF (H015) on empty/null. |
| `H024` | `0x5093d0` | (ch: u16, s: *mut CrtStream) -> u16: pushes back UTF-16LE code unit into CrtStream (0xFFFF on null/invalid). |
| `H025` | `0x51dd90` | (s: *mut Sha256State): zeroes count/len (+0x00,+0x10), loads SHA-256 IV from 0x1f9b0..0x1f9cf into +0x60..+0x7f. |
| `H026` | `0x51f040` | (h: *mut [u32; 2], data: *const u8, len: usize): 4-byte-word ARX hash mixer (rol 20, 9, 27, 19). |
| `H027` | `0x523a88` | (mod_obj: *const ScModObj) -> u32: returns (mod_obj.u32[+0x10] + 7) >> 3 (byte width). |
| `H028` | `0x523ab4` | (params: *const ScKeyParams) -> u32: computes total SymCrypt key buffer byte size (header 0xc0 + moduli + bitblocks + ints). |
| `H029` | `0x524d78` | GT4: wipes scratch (0x51f3e4), runs 0x524c30, compares via H047 (returns 0x8010 on mismatch). |
| `H030` | `0x524fc4` | (int_obj: *const ScInt) -> u32: wrapper forwarding to H062 (IntBitsizeOfObject). |
| `H031` | `0x52503c` | (dst: *mut u8, cap: usize, n_digits: u32) -> *mut ScInt: wrapper forwarding to H064. |
| `H032` | `0x5250d8` | (mod_obj: *const ScModObj) -> *const ScInt: wrapper forwarding to H056 -> H048 (mod_obj + 0x60). |
| `H033` | `0x525168` | (a: *const ScInt, b: *const ScInt) -> u32: wrapper forwarding to H065 (constant-time equality). |
| `H034` | `0x525198` | (a: *const ScInt, b: *const ScInt) -> u32: wrapper forwarding to H049 (constant-time less-than). |
| `H035` | `0x525200` | (src, len, fmt, dst_int) -> u32: wrapper forwarding to H066 -> H068. |
| `H036` | `0x525218` | (val: u32, dst_int: *mut ScInt): wrapper forwarding to H067 (wipe + set limb 0). |
| `H037` | `0x5253d0` | (dst, len, mod_obj) -> *mut u8: wrapper forwarding to H057 (zero last 64-byte digit). |
| `H038` | `0x52541c` | (mod_obj, a, b) -> u32: wrapper forwarding to H058 (constant-time element equality). |
| `H039` | `0x5257c4` | (dst, cap, n_digits) -> *mut ScModObj: wrapper forwarding to H059. |
| `H040` | `0x5257dc` | (n_digits: u32) -> u32: wrapper forwarding to 0x535a28 (NT-BATCH88-H27). |
| `H041` | `0x526f34` | (s: *mut Sha384State): zeroes (+0x00,+0x10,+0x18), loads SHA-384 IV from 0x20450..0x2048f into +0xa0..+0xdf. |
| `H042` | `0x5285c4` | (s: *mut Sha512State): zeroes (+0x00,+0x10,+0x18), loads SHA-512 IV from 0x20490..0x204cf into +0xa0..+0xdf. |
| `H043` | `0x529940` | (s: *mut Sha1State): zeroes (+0x00,+0x10,+0x18), loads SHA-1 IV from 0x204d0..0x204e3 into +0x60..+0x73. |
| `H044` | `0x52a360` | (s: *mut Md5State): zeroes (+0x00,+0x10,+0x18), loads MD5 IV from 0x204e8..0x204f7 into +0x60..+0x6f. |
| `H045` | `0x52c070` | (dst, avail, key_ctx) -> *mut ScCtx: extracts d = key_ctx.u32[+0x08] & 0xf and calls H046. |
| `H046` | `0x52c090` | (dst, avail, key_ctx, d: u32) -> *mut ScCtx: initializes d elements (stride key_ctx.u32[+0x24]) via H037. |
| `H047` | `0x52ce84` | (a: *const u8, b: *const u8, len: usize) -> u8: constant-time memcmp (4-byte + tail byte loop; returns 1 iff equal). |
| `H048` | `0x52d200` | (obj: *const u8) -> *const u8: returns obj + 0x20. |
| `H049` | `0x52d288` | (a: *const ScInt, b: *const ScInt) -> u32: constant-time unsigned less-than mask (0xFFFFFFFF or 0) using H051. |
| `H050` | `0x52d700` | GT4, prax=2: SymCrypt Barrett/Knuth modular reduction (see Section 4.2). |
| `H051` | `0x52d96c` | (a: *const u32, b: *const u32, n_digits: u32) -> u32: borrow-out mask (0xFFFFFFFF if a < b else 0) over 16*n_digits u32 limbs. |
| `H052` | `0x52d9ac` | (dst: *mut u32, src: *const u32, mask: u32, n_words: u32): dst += src & mask (constant-time conditional add). |
| `H053` | `0x52da5c` | (dst: *mut u32, src: *const u32, mul: u32, n_words: u32) -> u32: dst -= src * mul, returns borrow (0/1). |
| `H054` | `0x52daf8` | (b: *const u32, borrow: u32, dst: *mut u32, n_digits: u32) -> u32: propagates borrow through negated b tail. |
| `H055` | `0x52dba4` | (a: *const u32, borrow: u32, dst: *mut u32, n_digits: u32) -> u32: propagates borrow through a tail. |
| `H056` | `0x533b70` | (mod_obj: *const ScModObj) -> *const ScInt: calls H048(mod_obj + 0x40) -> mod_obj + 0x60. |
| `H057` | `0x533f90` | (dst: *mut u8, unused, mod_obj: *const ScModObj) -> *mut u8: zeroes final 64-byte digit at dst + ((n_digits - 1) << 6). |
| `H058` | `0x534074` | (mod_obj: *const ScModObj, a: *const u32, b: *const u32) -> u32: constant-time equality mask (0xFFFFFFFF or 0) over 16*n_digits u32 limbs. |
| `H059` | `0x534ffc` | (dst: *mut ScModObj, cap: usize, n_digits: u32) -> *mut ScModObj: writes magic 0x674d0000 header, initializes embedded ScDivisor via H061. |
| `H060` | `0x535228` | (x: u32) -> u32: constant-time bit length (0 for 0, 1..32 otherwise). |
| `H061` | `0x5353ac` | (dst: *mut ScDivisor, cap: usize, n_digits: u32) -> *mut ScDivisor: writes magic 0x67440000 header, calls H040 + H031. |
| `H062` | `0x53548c` | (int_obj: *const ScInt) -> u32: constant-time bit length of multi-digit integer using H060. |
| `H063` | `0x535558` | prax=2: (src: *const ScInt, dst: *mut ScInt): copies n_digits << 6 limb bytes if src != dst. |
| `H064` | `0x53564c` | (dst: *mut ScInt, cap: usize, n_digits: u32) -> *mut ScInt: checks 1 <= n_digits <= 0x800 and cap >= n_digits*64+0x20, writes magic 0x67490000. |
| `H065` | `0x5356cc` | (a: *const ScInt, b: *const ScInt) -> u32: constant-time arbitrary-length equality mask (0xFFFFFFFF or 0). |
| `H066` | `0x5357e4` | (src, len, fmt, dst_int) -> u32: forwards to H068(src, len, fmt, dst_int + 0x20, dst_int.n_digits). |
| `H067` | `0x535808` | (val: u32, dst_int: *mut ScInt): wipes dst_int+0x20 (0x51f3e4), stores val at limb 0. |
| `H068` | `0x535980` | GT4: (src, len, fmt: 1=LE/2=BE, dst_u32, n_digits) -> u32: decodes bytes to u32 limbs; returns 0x800E (bad fmt) or 0x800D (overflow). |
| `H069` | `0x53afa0` | (a, b, dst: *mut u64, n_blocks_m1: u32) -> u64: 3*u64 unrolled add-with-carry loop, returning carry (0/1). |
| `H070` | `0x53aff0` | (a, b, dst: *mut u64, n_blocks_m1: u32) -> u64: 3*u64 unrolled sub-with-borrow loop, returning borrow (0/1). |
| `H071` | `0x53b040` | (src, dst: *mut u64, n_blocks_m1: u32, mask_i32: i32): 3*u64 unrolled constant-time masked select (dst ^= (src ^ dst) & sext(mask)). |
| `H072` | `0x55004c` | (opts: *const TlvOpt, count: u32, out: *mut SegState) -> NTSTATUS: parses unique opt types 0 (bounds), 1 (seg), 2 (mode < 3); else 0xC00000BB/0xC000000D. |
| `H073` | `0x57a210` | (rec: *const RecEntry, cur: *const SubRec) -> *const SubRec: walks sub-records starting at rec+0x10 via H075. |
| `H074` | `0x57a23c` | (a: *const SubRec, b: *const SubRec) -> u8: compares sub-record types (1/2), byte[+0x05], and 2-byte pairs starting at +0x06. |
| `H075` | `0x57a500` | (start, end, cur) -> *const SubRec: bounds-checked sub-record step (byte[+0x01] length). |
| `H076` | `0x57a548` | (hdr: *const ContHdr, cur: *const RecEntry) -> *const RecEntry: bounds-checked record step (u16[+0x02] length, starts at hdr+0x30). |
| `H077` | `0x57d5ec` | (ctx: *mut QuotaCtx): alternate quota updater when bit 4 of ctx[+0x650] is set (min 0x200, low = 3/4 or 0x180). |
| `H078` | `0x5a147c` | GT4: walks exclusion list g_e661b0 (stride 0x10), splitting [start, start+count) and forwarding uncovered spans to 0x595be8. |
| `H079` | `0x5ec1c8` | (l: u32, v: u32) -> u32: Hangul L (0x1100..=0x1112) + V (0x1161..=0x1175) -> LV syllable ((l*21+v)*28 - 0x28469c), else 0. |
| `H080` | `0x5ec1f8` | (lv: u32, t: u32) -> u32: Hangul LV (via 0x5ec230) + T (0x11a8..=0x11c2) -> LVT syllable, else 0. |
| `H081` | `0x5ec268` | (ctx: *mut NormCtx, cp: u32) -> u8: encodes BMP/supplementary cp as UTF-16LE into dst_cur (0 on overflow). |
| `H082` | `0x5ec2cc` | (ctx: *mut NormCtx, cp: u32) -> u8: looks up (ccc, qc) via 0x791bc0, positions via H093, emits via H086. |
| `H083` | `0x5ec328` | (ctx: *mut NormCtx, cp: u32, ccc: u8, flags: u8) -> u8: emits via H081 and updates last_cp/last_cp_ptr/last_ccc/last_flags. |
| `H084` | `0x5ec3c8` | (ctx: *mut NormCtx) -> u32: returns/decodes last emitted codepoint (with surrogate handling + H100/H101 lookup). |
| `H085` | `0x5ec454` | (ctx: *mut NormCtx, cp: u32, pos: *mut u16) -> u8: inserts UTF-16LE codepoint at pos, shifting tail right by 1 or 2 wchars. |
| `H086` | `0x5ec520` | (ctx: *mut NormCtx, cp: u32, ccc: u8, flags: u8) -> u8: appends via H083 if insert_pos == dst_cur, else inserts via H085. |
| `H087` | `0x5ec54c` | (ctx: *mut NormCtx, ccc: u8) -> u8: scans backward via 0x5ec370 + H100/H101 to find equal-CCC insertion point. |
| `H088` | `0x5ec5c4` | (ctx: *mut NormCtx) -> u32: caches/returns starter primary class via 0x791c00 (ctx[+0x60]). |
| `H089` | `0x5ec5f0` | (ctx: *mut NormCtx) -> u32: caches/returns starter composition class via 0x791e10 + H088 + 0x79197c (ctx[+0x64]). |
| `H090` | `0x5ec78c` | (ctx, cp: u32, ccc: u8, flags: u8) -> u8: replaces starter cp, decomposes previous via H096, re-emits via H082. |
| `H091` | `0x5ec80c` | (ctx, cp: u32, ccc: u8, flags: u8) -> u8: replaces starter cp, decomposes via H097, re-emits via H082. |
| `H092` | `0x5ec884` | (ctx: *mut NormCtx): pops last emitted codepoint (1 or 2 wchars if low surrogate 0xDC00..=0xDFFF) and clears last_cp/ccc/flags. |
| `H093` | `0x5ec8c8` | (ctx: *mut NormCtx, ccc: u8): finds canonical combining-class insertion point backward from dst_cur via 0x5ec370 + H100/H101. |
| `H094` | `0x69e700` | (req: *const GlyphReq, out_x: *mut i32, out_y: *mut i32): scales fixed-point 26.6 glyph bounds by req[+0x10] and rounds via H011. |
| `H095` | `0x791870` | (tables: *const NormTables, cp: u32, ctx: *mut NormCtx) -> NTSTATUS: recursively decomposes cp from hash table into H099. |
| `H096` | `0x791d44` | (tables, cp: u32, out_a: *mut u32, out_b: *mut u32): looks up 2-codepoint decomposition pair in bucket_heads/chains/decomp_utf16. |
| `H097` | `0x791e84` | (tables, cp: u32) -> u32: looks up trailing decomposition codepoint (idx + 2) in decomp_utf16. |
| `H098` | `0x791ef8` | (tables: *const NormTables, rem_len: i32) -> i32: s = rem_len + (rem_len>>3); if s >= 64 return s; else min(rem_len * max_exp, 64). |
| `H099` | `0x792784` | Unicode normalization core state machine (2,102 B, see Section 4.1). |
| `H100` | `0x792fc0` | (tables: *const NormTables, cp: i32) -> u8: returns l1_trie[cp >> 7]. |
| `H101` | `0x792fd8` | (tables: *const NormTables, cp: i32, l1: u8) -> u8: returns l2_trie[(l1 << 7) + (cp & 0x7f) - 0x80]. |
| `H102` | `0x836f88` | (data: *const u8, len: u32, out_val: *mut u64, out_neg: *mut u8) -> i32: ASN.1 big-endian signed integer decoder (-1 if > 8 significant bytes). |
| `H103` | `0x8372d8` | (data: *const u8, len: u32, out_len: *mut u32, out_val: *mut *const u8) -> i32: ASN.1 BER/DER TLV parser (-1 len>4B, -2 trunc, -3 indef 0x80). |
| `H104` | `0x846a64` | (src: *const HiveSrc, idx: i16) -> *const HivePair: inline at src+0x08 (idx<2) or overflow src[+0x48] (stride 0x20). |
| `H105` | `0x846cc0` | (hive: *const Hive, desc: *const CellDesc) -> u32: if hive.u32[+0xa0]&0x80000 returns desc.u8[+0x0d]&3, else 0. |
| `H106` | `0x84a5f8` | (dst: *mut HiveFrame, idx: i16) -> *mut CellMap: inline at dst+0x10 (idx<2) or overflow dst[+0x50] (stride 0x20). |
| `H107` | `0x85e4b0` | (p: *mut [u8; 8]): writes -1i32 at +0x00, 0i32 at +0x04, and clears u16 at +0x04 via H110. |
| `H108` | `0x9ab47c` | (bm: *const RTL_BITMAP) -> u32: counts contiguous set/gap runs using RtlFindNextForwardRunClear. |
| `H109` | `0xbc32b0` | (name_opt: *const u16, out_font: *mut *const Font) -> NTSTATUS: scans g_ef0300 (g_ef0310!=0) matching default flag or _wcsicmp. |
| `H110` | `0xbc78d0` | (p: *mut u16): writes 0 to *p. |
| `H111` | `0xc2638c` | (ctx, section, idx: u32) -> *const u8: finds section (H115) and entry idx (H114), returns entry.ptr[+0x08]. |
| `H112` | `0xc263c4` | (ctx, section, idx: u32, val_idx: u32) -> *const u8: fetches value node val_idx of entry idx and expands via H113. |
| `H113` | `0xc26c10` | (ctx, val: *const u8) -> *const u8: expands %NAME% macro via _strnicmp against ctx[+0x28][+0x10] list. |
| `H114` | `0xc26cb4` | (sec: *const IniSec, idx: u32) -> *const IniEntry: walks singly-linked list at sec[+0x10] idx steps. |
| `H115` | `0xc26ce0` | (ctx: *mut IniCtx, name: *const u8) -> *const IniSec: case-insensitive _stricmp section lookup caching last hit at ctx[+0x08]. |
| `H116` | `0xc2e7b4` | (key: *const UNICODE_STRING) -> *mut InternNode: allocates key.Length+0x30 B via ExAllocatePool2(0x100, ..., 'PpIn') and copies UTF-16LE bytes to +0x30. |

---

## 5. Python-Verified Test Vectors & Documented Quirks

### 5.1 Test Vectors

| Item | Input | Expected Output |
|---|---|---|
| `H002` (`0x2b5b7c`) | `flags` bit `16` / bit `20` / bit `22` | AND masks `0x40000000000009ff` / `0x4000000000060dff` / `0x4` |
| `H011` (`0x471778`) | `0 / 1 / 63 / 64 / 65 / -1 / -64 / -65` | `0 / 1 / 1 / 1 / 2 / 0xffffffff / 0xffffffff / 0xfffffffe` |
| `H026` (`0x51f040`) | `s=(0,0), words=[1]` / `[1,2,3,4]` | `(0x08108201, 0x10080080)` / `(0x9852fc3e, 0x4f03c6f7)` |
| `H060` (`0x535228`) | `0 / 1 / 2 / 3 / 4 / 0x80 / 0x80000000 / 0xffffffff` | `0 / 1 / 2 / 2 / 3 / 8 / 32 / 32` |
| `H079` (`0x5ec1c8`) | `(0x1100, 0x1161)` / `(0x1112, 0x1175)` | `0xAC00` / `0xD788` |
| `H080` (`0x5ec1f8`) | `(0xAC00, 0x11A8)` / `(0xD788, 0x11C2)` / `(0xAC01, 0x11A8)` | `0xAC01` / `0xD7A3` / `0` |
| `H098` (`0x791ef8`) | `(exp=3, len=10 / 30 / 60)` | `30 / 64 / 67` |
| `0017` (`0x4bfeac`) | magic mul `(4*x * 0xcccccccccccccccd) >> 66` | exact `(4*x) // 5` for `x = 100, 500, 1024, 10000` |
| `0020` (`0x52d5d4`) | `(m=0x80000005, bl=32)` / `(m=0x10001, bl=17)` / `(m=0xd, bl=4)` | `r8 = 0xffffffec / 0xfffe0001 / 0x3b13b13b` (`m*(r8+2^32) < 2^{bl+32}`) |
| `H102` (`0x836f88`) | `b""` / `b"\x00\x05"` / `b"\x01\x00"` / `b"\xff\xff\x80"` / `b"\x80"` | `(0,0,0)` / `(2,0,0x5)` / `(2,0,0x100)` / `(3,1,-128)` / `(1,1,-128)` |

### 5.2 Documented Quirks

- **`QUIRK-B89-001` (`0x9ab2c0`, `NT-BATCH89-0014`):** Both bit `0x10` and bit `0x20` compare the exact same computed `total` against `limit` (`total >= limit`) when none of `{0x02, 0x04, 0x08}` triggered the `H014` early exit.
- **`QUIRK-B89-002` (`0x508480`, `NT-BATCH89-0001`):** In scanset mode (`flags & 0x40`), the binary executes `cmp ch, (ch >> 3); jb stop`, which is unconditionally false for unsigned 16-bit `ch`; callers must still provide a bitmap large enough for `ch >> 3`.
- **`QUIRK-B89-003` (`0xadc15c`, `NT-BATCH89-0005`):** Returns `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`) when `req_bytes < out_bytes` (`cmp ebx, esi; cmovb eax, 0xC0000023`). Preserved verbatim for parity.
