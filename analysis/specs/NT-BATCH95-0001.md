# NT-BATCH95-0001 — Clean-Room Behavioral Specifications (ACPI NUMA Static Topology Initializer, SymCrypt ECDSA Signing Engine, Firmware Environment Variable Enumerator, Section/VAD Memory-View Range Resolver, WNF Subscription Teardown, Thread Unwait & Mutant Ownership Handoff, Errata Manager Braced Token-List Parser, Classic NT Heap Segment Initializer, and PE Resource Version-Block Locator)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH95-0001` (items `NT-BATCH95-0001`..`NT-BATCH95-0009`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Batch footprint | **9 functions**, **`9,859 B .pdata`** / **`9,850 B` manifest native** (`4 .text`, `3 PAGE`, `2 INIT`) |
| `GT4` (`argc > 4`) | **5 functions**: `0x52583c` (`argc=8`), `0x721910` (`argc=6`), `0x34a7c0` (`argc=7`), `0xc2595c` (`argc=7`), `0x5e9cac` (`argc=8`) |
| `preserve_rax != 0` | **0 functions** (all 9 have `preserve_rax = 0`) |
| Primary evidence class | `decompiler-derived` (machine-code behavioral analysis from pre-audited `analysis/corpus/wave1/batch95.txt` dossier; `official` for ACPI SRAT/SLIT/MSCT/MPST specs, UEFI `EFI_STATUS` codes, `[MS-ERREF]` `NTSTATUS` contracts, PE `IMAGE_RESOURCE_DIRECTORY`/`IMAGE_RESOURCE_DATA_ENTRY`, and WDK `ExAllocatePool2`/`ExFreePoolWithTag`/`ZwAllocateVirtualMemory`/`ExWaitForRundownProtectionRelease`/`RtlCharToInteger`/`FAST_FAIL_CORRUPT_LIST_ENTRY`; `target-binary-fact` for PE metadata, global RVAs, and verified binary gates; prose, tables, state machines, formulas, and concrete test vectors only — zero copied pseudocode, disassembly, or implementation code) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch95`) — note critical implementer alerts below for `NT-BATCH95-0003`, `0004`, `0005`, `0006` |

> [!IMPORTANT]
> **Pre-audited binary gates & critical implementer findings (beyond dossier header):**
> - All 9 functions are pre-audited `safe = 1`, single-chunk (`nat == pdata - 1`), `UNWIND_INFO flags = [0]` (zero SEH), 0 exports, 0 base `.reloc`, 0 DVRT, 0 real floating-point math, 0 `gs:`/`fs:`/CR/DR/MSR access, 0 overlaps with `pn_fast1259` or `batch89..139`.
> - **Critical finding 1 — `KUSER_SHARED_DATA` read in `NT-BATCH95-0006` (`0x3a87d0`):** Despite the dossier header noting `0 KUSER_SHARED_DATA`, `NT-BATCH95-0006` loads a `u32` from absolute virtual address **`0xFFFFF780_00000320`** (`KUSER_SHARED_DATA.TickCount.LowPart`, encoded as signed 64-bit immediate `-0x87ffffffce0`). Implementers must access this via a HAL/kernel tick-count read primitive (or raw read of `0xFFFFF780_00000320`).
> - **Critical finding 2 — CFG indirect callback in `NT-BATCH95-0003` (`0x721910`):** Callee `0x6b77f0` is the CFG indirect-call dispatch trampoline (`_guard_dispatch_icall`), which expects the target function pointer (`arg4`) in **`rax`** alongside arguments `(rcx, rdx)`. Calling `0x6b77f0` through a generic `CALL_VA` wrapper without setting `rax` will fail; invoke `arg4` directly as a 2-argument function pointer `fn(*const [u8; 16], *const u16) -> u8` (or via a CFG-aware HAL indirect-call bridge).
> - **Critical finding 3 — Atomic RMW, spinlocks, `pause`, and `__fastfail(3)`:**
>   - `NT-BATCH95-0004` (`0x34a7c0`): atomic non-zero increment (`lock cmpxchg` + `prefetchw`) on `OBJECT_HEADER.PointerCount`.
>   - `NT-BATCH95-0005` (`0x894c78`): `lock bts` / `lock xadd` push-lock acquire/release, atomic `i32` decrements, and `__fastfail(3)` (`FAST_FAIL_CORRUPT_LIST_ENTRY`) on doubly-linked list corruption.
>   - `NT-BATCH95-0006` (`0x3a87d0`): `lock bts` / `lock and` / `pause` queued spinlock acquire/release, `lock inc` queue counters, and `__fastfail(3)` on doubly-linked list corruption.
> - **Critical finding 4 — `NT-BATCH95-0001` (`0xc200d8`) function-pointer comparators:** Passes kernel `.text` comparator addresses `ImageBase + 0x558970` and `ImageBase + 0x558940` as the 4th argument to `qsort` (`0x5004c0`).
> - **Critical finding 5 — `NT-BATCH95-0009` (`0x81da9c`) LTCG callee register reuse:** The binary relies on `0x69a4c8` not clobbering `rcx`, `rdx`, `r8`, `r9`; clean-room implementations must pass all 4 arguments explicitly on every call to `0x69a4c8`.

---

## 1. Summary Table

| Spec ID | Function | RVA Range | `.pdata` | `nat` | Sec | `argc` | `GT4` | `preserve_rax` | Callees (`*` = `nb_fast_*`, else `CALL_VA`) |
|---|---|---|---:|---:|---|---:|---|---:|---|
| `NT-BATCH95-0001` | `sub_140c200d8` | `0xc200d8..0xc20978` | **2,208 B** | 2,207 B | `INIT` | 1 | No | 0 | `0x3f77d8`, `0x5004c0`, `0x544460`, `0x6c3a40*`, `0xc1f90c`, `0xc1fab0`, `0xc1fb40`, `0xc1fd54`, `0xc20d14`, `0xc20db0*`, `0xc21158`, `0xc23318` |
| `NT-BATCH95-0002` | `sub_14052583c` | `0x52583c..0x525df4` | **1,464 B** | 1,463 B | `.text` | **8** | **Yes** | 0 | `0x51f3e4*`, `0x523c2c*`, `0x5242cc`, `0x52500c`, `0x52503c*`, `0x5250d8*`, `0x525180`, `0x525198*`, `0x5252d4`, `0x525338`, `0x5253d0*`, `0x5253e8`, `0x525434`, `0x525464`, `0x52563c`, `0x525678`, `0x5257f4*`, `0x52580c`, `0x525dfc`, `0x52c070*`, `0x52c120`, `0x52c9c0*`, `0x52cbec`, `0x52cc40`, `0x6a9270`, `0x6a92a8` |
| `NT-BATCH95-0003` | `sub_140721910` | `0x721910..0x721d9b` | **1,163 B** | 1,162 B | `PAGE` | **6** | **Yes** | 0 | `0x59fd5c`, `0x6b77f0` (CFG icall), `0x6c3640*`, `0x7216a0`, `0xb800f0*`, `0xb80870` |
| `NT-BATCH95-0004` | `sub_14034a7c0` | `0x34a7c0..0x34abc9` | **1,033 B** | 1,032 B | `.text` | **7** | **Yes** | 0 | `0x219f80`, `0x2d1a10`, `0x3c716c`, `0x3ca220`, `0x3ca654`, `0xb80870` |
| `NT-BATCH95-0005` | `sub_140894c78` | `0x894c78..0x89500f` | **919 B** | 918 B | `PAGE` | 2 | No | 0 | `0x20a810`, `0x219490*`, `0x219a30*`, `0x21fe20*`, `0x27c9d0*`, `0x34abd0*`, `0x3cb2f0*`, `0x8988b0`, `0xb80870` |
| `NT-BATCH95-0006` | `sub_1403a87d0` | `0x3a87d0..0x3a8b1e` | **846 B** | 845 B | `.text` | 4 | No | 0 | `0x22b530*`, `0x22b560*` |
| `NT-BATCH95-0007` | `sub_140c2595c` | `0xc2595c..0xc25c71` | **789 B** | 788 B | `INIT` | **7** | **Yes** | 0 | `0x500fc0*`, `0xa6fc70*`, `0xb800f0*`, `0xb80870`, `0xc244b4*` |
| `NT-BATCH95-0008` | `sub_1405e9cac` | `0x5e9cac..0x5e9f8a` | **734 B** | 733 B | `.text` | **8** | **Yes** | 0 | `0x2d1c8c`, `0x45834c`, `0x5e8ae0`, `0x5e9f90`, `0x6aa110` |
| `NT-BATCH95-0009` | `sub_14081da9c` | `0x81da9c..0x81dd5b` | **703 B** | 702 B | `PAGE` | 4 | No | 0 | `0x69a4c8`, `0x69a588`, `0x81cf24`, `0x81ee38`, `0x943e5c` |
| **Total** | **9 functions** | — | **9,859 B** | **9,850 B** | `4 .text / 3 PAGE / 2 INIT` | — | **5 `GT4`** | **0 non-zero** | — |

### 1.1 `GT4` (`argc > 4`) Stack-Argument Summary

| Spec ID | RVA | `argc` | Register Args (`rcx, rdx, r8, r9`) | Stack Args (`entry_rsp + 0x28 ..`) |
|---|---|---|---|---|
| `NT-BATCH95-0002` | `0x52583c` | **8** | `(key, hash, hash_len, opt_pi_k)` | `+0x28: format: u32`, `+0x30: flags: u32`, `+0x38: sig_out: *mut u8`, `+0x40: sig_len: usize` |
| `NT-BATCH95-0003` | `0x721910` | **6** | `(ctx1, ctx2, info_class: u32, filter_cb)` | `+0x28: out_buf: *mut u8`, `+0x30: io_buf_len: *mut u32` |
| `NT-BATCH95-0004` | `0x34a7c0` | **7** | `(control_area, filter, flags: u32, view_node)` | `+0x28: range_start: u64`, `+0x30: range_end: u64`, `+0x38: out_entry: *mut *mut ViewEntry` |
| `NT-BATCH95-0007` | `0xc2595c` | **7** | `(ini_ctx, input_str, expected_str_cnt: u32, expected_hex_cnt: u32)` | `+0x28: out_array: *mut u32`, `+0x30: out_cap: u32`, `+0x38: io_count: *mut u32` |
| `NT-BATCH95-0008` | `0x5e9cac` | **8** | `(heap, segment, header_size: usize, _unused_r9: u64)` | `+0x28: seg_flags: u32`, `+0x30: base_addr: u64`, `+0x38: commit_end: u64`, `+0x40: reserve_end: u64` |

---

## 2. Shared Status Constants & External Callee Reference

### 2.1 Verified Status / Error Constants (`official` / `target-binary-fact`)

| Name | Hex Value | Meaning | Used By |
|---|---|---|---|
| `STATUS_SUCCESS` / `SYMCRYPT_NO_ERROR` | `0x00000000` | Operation succeeded. | `0002`, `0003`, `0004`, `0009` |
| `SYMCRYPT_INVALID_ARGUMENT` | `0x0000800e` | Invalid key flags/state, flag mask, nonce `k`, or 100 failed random tries. | `0002` |
| `SYMCRYPT_MEMORY_ALLOCATION_FAILURE` | `0x0000800f` | Scratch allocation returned `NULL`. | `0002` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `info_class` not in `{1, 2}`. | `0003` |
| `STATUS_BUFFER_TOO_SMALL` | `0xC0000023` | Output buffer too small (sizing query or overflow). | `0003` |
| `STATUS_RESOURCE_TYPE_NOT_FOUND` | `0xC0000089` | `RT_VERSION` (`16`) or nested resource entry absent. | `0009` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | Pool allocation returned `NULL`. | `0003`, `0004` |
| `STATUS_BAD_DATA` / invalid image resource | `0xC000022E` | Resource directory/data/version-block bounds check failed. | `0009` |
| `EFI_BUFFER_TOO_SMALL` | `0x80000000_00000005` | Firmware variable value buffer must be resized. | `0003` |
| `EFI_NOT_FOUND` | `0x80000000_0000000E` | End of firmware variable enumeration. | `0003` |
| `FAST_FAIL_CORRUPT_LIST_ENTRY` | `0x00000003` | `int 0x29` fail-fast code on corrupted `LIST_ENTRY`. | `0005`, `0006` |

---

## 3. Per-Function Clean-Room Behavioral Specifications

---

### `NT-BATCH95-0001` — `sub_140c200d8` (ACPI NUMA Static Topology Initializer)

| Attribute | Value |
|---|---|
| RVA / Size / Section | `0xc200d8..0xc20978`, **2,208 B `.pdata`**, 2,207 B `nat`, `INIT` |
| Signature | `fn(loader_block: *const LoaderParameterBlock) -> ()` (`argc = 1`, `GT4 = No`, `preserve_rax = 0`) |
| HAL notes | `xmm_zero_copy` (16-byte entry copy during memory-range deduplication -> 2 × `u64` copy) |

#### Global RVAs (`target-binary-fact`)

| RVA | Section | Width / Initial Value | Role |
|---|---|---|---|
| `0x558970` | `.text` | Function VA (`cmp_range16`) | `qsort` comparator comparing `u64[a+0x00]` vs `u64[b+0x00]`. |
| `0x558940` | `.text` | Function VA (`cmp_range24`) | `qsort` comparator comparing `u64[a+0x08]` vs `u64[b+0x08]`. |
| `0xe0a81c` | `.data` | `u32` (init `0x40` = 64) | Maximum processors per NUMA node before splitting. |
| `0xe0a820` | `.data` | `u32` (init `1`) | Clock-domain homogeneity / mode flag (set to `2` on SRAT rev >= 3 clock-domain mismatch; passed `&g_e0a820` to `0xc20db0`). |
| `0xe0a828` | `.data` | `u64` (init `0xFFFFFFFF_FFFFFFFF`) | Minimum start PFN observed across SRAT memory affinity entries. |
| `0xe10489` | `.data` | `u8` (init `0`) | Enables oversized-node splitting pass when non-zero. |
| `0xe11818` | `.data` | `u64` (init `0x13700000001`, overwritten with `*const u8`) | Cached pointer to ACPI `"MPST"` table. |
| `0xf8fc20` | `.data` | `u64` (BSS) | Maximum inclusive end PFN observed across SRAT memory affinity entries. |
| `0xf8fc28` | `.data` | `*mut MemRange16` (BSS) | Array of 16-byte `(start_pfn, domain_or_node_idx)` entries (coalesced + sentinel). |
| `0xf8fc38` | `.data` | `*const AcpiSrat` (BSS) | Cached pointer to ACPI `"SRAT"` table. |
| `0xf8fc44` | `.data` | `u32` (BSS) | Memory range count (raw count before dedup, coalesced count after dedup). |
| `0xf8fc48` | `.data` | `*mut MemRange24` (BSS) | Array of 24-byte `(prox_domain, start_pfn, end_pfn)` entries allocated via `0x544460`. |
| `0xf8fc50` | `.data` | `u64` (BSS) | Cumulative count of 4 KiB pages across SRAT memory affinity entries. |
| `0xf8fc58` | `.data` | `u32` (BSS) | Coalesced memory range count (mirrors `0xf8fc44` post-dedup). |
| `0xf8fc70` | `.data` | `u32` (BSS) | Raw memory range count (passed to second `qsort`). |
| `0xf8fc78` | `.data` | `*mut NumaConfig` (BSS) | Active NUMA configuration descriptor populated by `0xc1f90c`. |
| `0xf8fc80` | `.data` | `u8` (BSS) | Initialization-started marker (set to `1` unconditionally on entry). |
| `0xf8fc88` | `.data` | `*const AcpiSlit` (BSS) | Validated ACPI `"SLIT"` pointer (`NULL` if absent or invalid). |
| `0xf8fc90` | `.data` | `*const AcpiMsct` (BSS) | Cached pointer to ACPI `"MSCT"` table. |
| `0xfc3690` | `.data` | `u8` (BSS) | Set to `1` at completion if `u32[0xe0a820] != 1`. |

#### Exact Struct Byte Offsets & Widths

- **`NumaConfig` (`*u64[0xf8fc78]`):**
  - `+0x00` (`*mut u32`): `apic_ids` — processor APIC/x2APIC ID array (`0xFFFFFFFF` sentinel initialized).
  - `+0x10` (`*mut u32`): `proc_domains` — per-processor proximity domain ID array.
  - `+0x18` (`*mut u32`): `node_domains` — unique proximity domain ID per NUMA node.
  - `+0x20` (`*mut u32`): `orig_node_domains` — original (pre-split) proximity domain ID per NUMA node.
  - `+0x28` (`*mut u32`): `node_proc_counts` — processor count per NUMA node.
  - `+0x30` (`*mut u16`): `distance_matrix` — row-major `u16` matrix with row stride `max_nodes` (`+0x40`).
  - `+0x38` (`u32`): `node_count` — discovered unique node count (grows on node split).
  - `+0x3c` (`u32`): `proc_count` — parsed SRAT processor entry count.
  - `+0x40` (`u32`): `max_nodes` — allocated distance-matrix stride.
  - `+0x44` (`u32`): `max_procs` — allocated processor capacity.
- **`MemRange16` (`*u64[0xf8fc28]`, stride `0x10` B):** `+0x00` (`u64`): `base_pfn`; `+0x08` (`u32`): `domain_or_node_idx`; `+0x0c` (`u32`): padding.
- **`MemRange24` (`*u64[0xf8fc48]`, stride `0x18` B):** `+0x00` (`u32`): `prox_domain`; `+0x08` (`u64`): `start_pfn`; `+0x10` (`u64`): `end_pfn_inclusive`.
- **ACPI `SRAT` (`*u64[0xf8fc38]`):** `+0x04` (`u32`): `length`; `+0x08` (`u8`): `revision`; `+0x30..`: packed subtables:
  - Header: `+0x00` (`u8`): `type`, `+0x01` (`u8`): `len`.
  - Type `0` (Local APIC): `+0x02` (`u8`): `dom_lo`, `+0x03` (`u8`): `apic_id`, `+0x09..+0x0b` (`[u8; 3]`): `dom_hi` (rev >= 2), `+0x0c` (`u32`): `clock_domain` (rev >= 3).
  - Type `1` (Memory): `+0x02` (`u32`): `prox_domain` (rev >= 2; rev 1 uses `u8[+0x02]`), `+0x08` (`u64`): `base_addr`, `+0x10` (`u64`): `byte_len`.
  - Type `2` (Local x2APIC): `+0x04` (`u32`): `prox_domain` (rev >= 2; rev 1 uses `u8[+0x02]`), `+0x08` (`u32`): `x2apic_id`, `+0x10` (`u32`): `clock_domain` (rev >= 3).
- **ACPI `SLIT`:** `+0x04` (`u32`): `length`; `+0x24` (`u32` low half of `u64`): `locality_count`; `+0x2c..`: `u8[locality_count * locality_count]` distance byte matrix.
- **`LoaderParameterBlock` (`arg1`):** `+0xf0` (`*const LoaderExtension`). **`LoaderExtension`:** `+0x128` (`*const LoaderNumaTable`, optional). **`LoaderNumaTable`:** `+0x00` (`u32`): `node_count`; `+0x04` (`[u32; node_count]`): `domains`; `+0x04 + 4*node_count` (`[u16; node_count * node_count]`): row-major distances.

#### Callees & Exact Signatures

| RVA | Invocation | Signature / Role |
|---|---|---|
| `0x3f77d8` | `CALL_VA` | `fn(loader_block, sig: u32, oem_id: u64, oem_tbl: u64) -> *const u8` (`HalAcpiGetTableEx`) |
| `0xc1fd54` | `CALL_VA` | `fn(loader_block) -> ()` (non-SRAT fallback init) |
| `0xc1fb40` | `CALL_VA` | `fn(out_nodes: *mut u32, out_procs: *mut u32, out_mems: *mut u32, out_extra: *mut u32) -> u8` |
| `0xc1f90c` | `CALL_VA` | `fn(nodes: u32, procs: u32, mems: u32, extra: u32) -> ()` (allocates `g_f8fc78` and `g_f8fc28`) |
| `0x544460` | `CALL_VA` | `fn(bytes: u32, flags: u32) -> *mut u8` (pool/boot allocator for `g_f8fc48`) |
| `0x6c3a40` | `nb_fast_sub_1406c3a40` | `fn(dst: *mut u8, byte_val: i32, len: usize) -> *mut u8` (`memset`) |
| `0xc21158` | `CALL_VA` | `fn(srat_entry: *const u8, rev_ge_3: u8) -> u8` (entry validity/enabled predicate) |
| `0x5004c0` | `CALL_VA` | `fn(base: *mut u8, count: usize, elem_size: usize, cmp_fn: u64) -> ()` (`qsort`) |
| `0xc20db0` | `nb_fast_sub_140c20db0` | **8-arg** `fn(&mut node_count, max_nodes: u32, &mut proc_count, max_procs: u32, &mut g_e0a820, node_domains, node_proc_counts, proc_domains) -> ()` |
| `0xc20d14` | `CALL_VA` | `fn(proc_count: u32, proc_domains: *mut u32, apic_ids: *mut u32) -> ()` |
| `0xc1fab0` | `CALL_VA` | `fn() -> u32` (allocates synthetic proximity domain ID) |
| `0xc23318` | `CALL_VA` | `fn() -> ()` (finalizes NUMA configuration) |

#### Control Flow, Arithmetic & Return Semantics

1. **ACPI Discovery:** Sets `u8[0xf8fc80] = 1`. Fetches `"MPST"` (`0x5453504d` -> `0xe11818`), `"SRAT"` (`0x54415253` -> `0xf8fc38`), and `"MSCT"` (`0x5443534d` -> `0xf8fc90`) via `0x3f77d8(loader_block, sig, 0, 0)`. If `u64[0xf8fc38] == 0`, calls `0xc1fd54(loader_block)` and returns.
2. **Sizing & Allocation:** Reads `srat_rev = u8[srat + 0x08]`, sets `rev_ge_3 = (srat_rev >= 3) as u8`. Calls `0xc1fb40(&out_nodes, &out_procs, &out_mems, &out_extra)`; returns immediately if result is `0`. Calls `0xc1f90c(out_nodes, out_procs, out_mems, out_extra)`; returns if `u64[0xf8fc78] == 0`. If `out_mems != 0`, allocates `0x544460((out_mems.wrapping_mul(3)) << 3, 1)` -> `0xf8fc48`; returns if `NULL`.
3. **APIC ID Initialization:** Sets `cfg.apic_ids[0..out_procs]` to `0xFFFFFFFF`. For `out_procs >= 4` with non-overlapping `cfg` and `apic_ids[0..out_procs]`, calls `memset(apic_ids, -1, (out_procs & !3) * 4)` then fills the remaining `out_procs & 3` dwords with `0xFFFFFFFF`.
4. **SRAT Subtable Walk:** Scans `cur` from `srat + 0x30` while `cur + 2 <= srat + u32[srat + 0x04]`. Reads `len = u8[cur + 0x01]`; breaks if `len < 2` or `cur + len > end`. If `0xc21158(cur, rev_ge_3) != 0`:
   - Extracts `prox_domain: u32`: if `u8[srat + 0x08] == 1` uses `u8[cur + 0x02]`; else for `type == 0` packs `(u8[cur+0x0b]<<24)|(u8[cur+0x0a]<<16)|(u8[cur+0x09]<<8)|u8[cur+0x02]`, for `type == 2` reads `u32[cur + 0x04]`, otherwise reads `u32[cur + 0x02]`.
   - Linearly finds `prox_domain` in `cfg.node_domains[0..cfg.node_count]`; if absent, appends to both `cfg.node_domains` and `cfg.orig_node_domains` and increments `cfg.node_count`.
   - If `type == 1` (Memory): `start_pfn = u64[cur+0x08] >> 12`, `pages = u64[cur+0x10] >> 12`, `end_pfn = start_pfn.wrapping_sub(1).wrapping_add(pages)`. Updates `min(u64[0xe0a828], start_pfn)`, `max(u64[0xf8fc20], end_pfn)`, `u64[0xf8fc50] += pages`. Records `MemRange16{start_pfn, prox_domain}` at `g_f8fc28[mem_idx]` and `MemRange24{prox_domain, start_pfn, end_pfn}` at `g_f8fc48[mem_idx]`, incrementing `mem_idx`.
   - If `type == 0` or `type == 2` (Processor): extracts `apic_id` (`type == 0`: `b = u8[cur+0x03]; if b == 0xFF { 0xFFFFFFFF } else { b as u32 }`; `type == 2`: `u32[cur+0x08]`). Writes `cfg.apic_ids[proc_idx] = apic_id`, `cfg.proc_domains[proc_idx] = prox_domain`, increments `proc_idx` and `cfg.node_proc_counts[node_idx]`. If `srat_rev >= 3`: reads `clk = u32[cur + (if type==0 {0x0c} else {0x10})]`; records first observed `clk`, and on any subsequent mismatch sets `u32[0xe0a820] = 2`.
   - Advances `cur += u8[cur + 0x01]`.
5. **Sort, Coalesce & Remap Memory Ranges:** Stores `u32[0xf8fc44] = mem_idx`, `u32[0xf8fc70] = mem_idx`, `cfg.proc_count = proc_idx`. Calls `qsort(g_f8fc28, mem_idx, 0x10, ImageBase + 0x558970)` and `qsort(g_f8fc48, u32[0xf8fc70], 0x18, ImageBase + 0x558940)`. Coalesces consecutive `MemRange16` entries with identical `u32[+0x08]` (`write_idx = 0`; for `r` in `1..mem_idx` if `dom[r] != dom[write_idx]` increment `write_idx` and copy 16 bytes). Sets `final_cnt = write_idx + 1`, stores to `0xf8fc44` and `0xf8fc58`, writes sentinel `g_f8fc28[final_cnt] = { base_pfn: u64::MAX, domain: 0 }`, and forces `g_f8fc28[0].base_pfn = 0`. Remaps each `g_f8fc28[k].domain` (`0..final_cnt`) to its matching index in `cfg.node_domains[0..cfg.node_count]` (unchanged if absent).
6. **MSCT Hook:** If `u64[0xf8fc90] != 0`, invokes `0xc20db0(&cfg.node_count, cfg.max_nodes, &cfg.proc_count, cfg.max_procs, &g_e0a820, cfg.node_domains, cfg.node_proc_counts, cfg.proc_domains)`.
7. **Distance Matrix Construction (3-tier priority):**
   - **Tier 1 (ACPI `"SLIT"`):** Fetches `"SLIT"` (`0x54494c53`). If `NULL`, stores `0` to `0xf8fc88`. Otherwise validates `loc_cnt * loc_cnt + 0x2c <= u32[slit+0x04]` (32-bit unsigned) and for all `(i, j)` in `0..node_count`: `dom_i < loc_cnt`, `dom_j < loc_cnt`, `raw = u8[slit + 0x2c + dom_i * loc_cnt + dom_j] >= 10`, writes `dist[i*max_nodes + j] = (raw as u16) * 0x80`; verifies diagonal `dist[i*(max_nodes+1)] == 0x500` then zeroes diagonal. On full pass stores `slit` into `0xf8fc88`.
   - **Tier 2 (`LoaderBlock->Extension->NumaTable`):** If `u64[0xf8fc88] == 0`, reads `lb_tbl = u64[u64[loader_block+0xf0]+0x128]`. If `lb_tbl != NULL && u32[lb_tbl] == cfg.node_count`, remaps each `(cfg.node_domains[i], cfg.node_domains[j])` via lookup in `lb_tbl.domains` into `cfg.distance_matrix`, zeroing diagonals.
   - **Tier 3 (Default Uniform Matrix):** If Tier 1 and Tier 2 did not complete, fills every off-diagonal `(i, j)` in `0..node_count` with `1` and every diagonal `(i, i)` with `0`.
8. **Oversized-Node Splitting:** If `u8[0xe10489] != 0`: calls `0xc20d14(cfg.proc_count, cfg.proc_domains, cfg.apic_ids)`, then loops `i = 0` while `i < cfg.node_count` (re-reading `cfg.node_count` each iteration): whenever `cfg.node_proc_counts[i] > u32[0xe0a81c]`:
   - Allocates `new_dom = 0xc1fab0()`, appends node `new_idx = cfg.node_count` (`cfg.node_count += 1`), sets `overflow = old_cnt - max_per_node`, `node_proc_counts[i] = max_per_node`, `node_proc_counts[new_idx] = overflow`, `node_domains[new_idx] = new_dom`, `orig_node_domains[new_idx] = orig_node_domains[i]`.
   - Copies row `i` and column `i` of `distance_matrix` to `new_idx` for `0..new_idx`, and sets diagonal `(new_idx, new_idx) = 0`.
   - Scans processor index `p` downwards from `cfg.proc_count - 1` down to `1` (`p != 0`), reassigning up to `overflow` entries whose `proc_domains[p] == node_domains[i]` to `new_dom`.
9. **Finalization:** If `u32[0xe0a820] != 1`, sets `u8[0xfc3690] = 1`. Calls `0xc23318()` and returns.

#### Quirks
- **`QUIRK-B95-001` (Split scan skips processor index 0):** In the oversized-node processor reassignment loop (`p = proc_count - 1` down to `1`), index `0` is never inspected (preserving BSP affinity); if `proc_count == 1`, the reassignment loop is skipped completely.
- **`QUIRK-B95-002` (Zero-range memory count forced to 1):** Even when `mem_idx == 0`, coalescing computes `final_cnt = write_idx + 1 = 1`, writes sentinel at `g_f8fc28[1]`, and zeroes `g_f8fc28[0].base_pfn`.

#### Concrete Test Vectors
- **TV-01A (No SRAT):** `0x3f77d8` returns `NULL` for `"SRAT"` -> `u8[0xf8fc80] == 1`, `0xc1fd54(loader_block)` invoked once, `0xc23318` NOT called.
- **TV-01B (SRAT rev 3, 2 nodes, 2 CPUs, 2 memory ranges, valid SLIT):**
  - SRAT rev `3`: APIC CPU0 (`dom=0`, `apic=0`, `clk=1`), APIC CPU1 (`dom=1`, `apic=2`, `clk=2`), Mem0 (`dom=0`, `base=0x100000`, `len=0x1000000` -> `pfn 0x100..0x10ff`), Mem1 (`dom=1`, `base=0x2000000`, `len=0x1000000` -> `pfn 0x2000..0x2fff`).
  - SLIT `2x2` matrix `[10, 20; 20, 10]`.
  - Expected: `u32[0xe0a820] == 2` (clock mismatch -> `u8[0xfc3690] == 1`), `u64[0xe0a828] == 0x100`, `u64[0xf8fc20] == 0x2fff`, `u64[0xf8fc50] == 0x2000`, `g_f8fc28[0] == {0, 0}`, `g_f8fc28[1] == {0x2000, 1}`, `g_f8fc28[2] == {u64::MAX, 0}`, `distance_matrix == [0, 0x0a00; 0x0a00, 0]`, `u64[0xf8fc88] == slit`.
- **TV-01C (Invalid SLIT diagonal `12 != 10` + NULL LoaderBlock NumaTable):** SLIT validation fails -> `u64[0xf8fc88]` remains `0`, Tier 3 fills `distance_matrix == [0, 1; 1, 0]`.
- **TV-01D (Node splitting enabled):** `u8[0xe10489] = 1`, `u32[0xe0a81c] = 2`, 1 node (`dom=0`) with 3 CPUs -> splits into node 0 (`cnt=2`) and node 1 (`new_dom`, `cnt=1`), reassigning `proc_domains[2] = new_dom` while leaving `proc_domains[0]` and `proc_domains[1]` unchanged.

---

### `NT-BATCH95-0002` — `sub_14052583c` (SymCrypt ECDSA Signing Engine — `SymCryptEcDsaSignEx`)

| Attribute | Value |
|---|---|
| RVA / Size / Section | `0x52583c..0x525df4`, **1,464 B `.pdata`**, 1,463 B `nat`, `.text` |
| Signature | `fn(key: *const EcKey, hash: *const u8, hash_len: usize, opt_pi_k: *const ScInt, format: u32, flags: u32, sig_out: *mut u8, sig_len: usize) -> u32` (`argc = 8`, **`GT4 = Yes`**, `preserve_rax = 0`) |
| Global RVAs | None |

#### Exact Struct Byte Offsets & Widths

- **`EcKey` (`arg1`):**
  - `+0x00` (`u32`): `flags` (bit `0x1000` must be set for ECDSA signing).
  - `+0x04` (`u8`): `has_private_key` (must be non-zero).
  - `+0x08` (`*const EcCurve`): `p_curve`.
  - `+0x18` (`*const ScInt`): `p_private_key`.
- **`EcCurve` (`key->p_curve`):**
  - `+0x10` (`u32`): `f_digits` (field digit count).
  - `+0x1c` (`u32`): `g_digits` (group order digit count).
  - `+0x30` (`u32`): `cb_scratch_1`.
  - `+0x34` (`u32`): `cb_scratch_2`.
  - `+0x38` (`u32`): `cb_scratch_min`.
  - `+0x40` (`u32`): `cofactor_log2` (number of modular doublings applied to private key before multiplying by `r`).
  - `+0x270` (`*const ScModulus`): `g_ord` (group order modulus `n`).

#### Callees & Exact Signatures

| RVA | Invocation | Arity & Role |
|---|---|---|
| `0x51f3e4` | `nb_fast_sub_14051f3e4` | 2: `(dst: *mut u8, len: usize)` (`SymCryptWipe`) |
| `0x523c2c` | `nb_fast_sub_140523c2c` | 1: `(curve) -> u32` (private-key digit count) |
| `0x5257f4` | `nb_fast_sub_1405257f4` | 1: `(digits: u32) -> u32` (`SymCryptSizeofIntFromDigits`) |
| `0x52c9c0` | `nb_fast_sub_14052c9c0` | 1: `(curve) -> u32` (`SymCryptSizeofEcpointFromCurve`) |
| `0x52580c` | `CALL_VA` | 1: `(modulus) -> u32` (`SymCryptSizeofModElementFromModulus`) |
| `0x5242cc` | `CALL_VA` | 1: `(curve) -> u32` (size of X-coordinate byte buffer `cb_x_buf`) |
| `0x6a9270` | `CALL_VA` | 1: `(bytes: usize) -> *mut u8` (`SymCryptCallbackAlloc`) |
| `0x6a92a8` | `CALL_VA` | 1: `(ptr: *mut u8) -> ()` (`SymCryptCallbackFree`) |
| `0x52503c` | `nb_fast_sub_14052503c` | 3: `(buf, cb: usize, digits: u32) -> *mut ScInt` (`SymCryptIntCreate`) |
| `0x52c070` | `nb_fast_sub_14052c070` | 3: `(buf, cb: usize, curve) -> *mut EcPoint` (`SymCryptEcpointCreate`) |
| `0x5253d0` | `nb_fast_sub_1405253d0` | 3: `(buf, cb: usize, modulus) -> *mut ModElem` (`SymCryptModElementCreate`) |
| `0x525dfc` | `CALL_VA` | **8**: `(curve, hash, hash_len, flag_bit3: u32, pe_hash, pi_hash, scratch, cb_scratch) -> u32` |
| `0x525180` | `CALL_VA` | 2: `(pi, val: u32) -> u32` (`SymCryptIntIsEqualUint32`) |
| `0x5250d8` | `nb_fast_sub_1405250d8` | 1: `(modulus) -> *const ScInt` (`SymCryptIntFromModulus`) |
| `0x525198` | `nb_fast_sub_140525198` | 2: `(a, b) -> u32` (`SymCryptIntIsLessThan`) |
| `0x52500c` | `CALL_VA` | 2: `(src, dst) -> ()` (`SymCryptIntCopy`) |
| `0x5252d4` | `CALL_VA` | **5**: `(pi, modulus, pe_dst, scratch, cb_scratch) -> ()` (`SymCryptIntToModElement`) |
| `0x52cbec` | `CALL_VA` | **7**: `(curve, pi_scalar, opt_src_pt=NULL, flags=0, po_dst, scratch, cb_scratch) -> u32` (`SymCryptEcpointScalarMul`) |
| `0x52cc40` | `CALL_VA` | **5**: `(curve, pi_k_out, po_r_out, scratch, cb_scratch) -> ()` (random `(k, k*G)`) |
| `0x52563c` | `CALL_VA` | **6**: `(modulus, pe_src, pe_dst, flags: u32, scratch, cb_scratch) -> u32` (`SymCryptModInv`) |
| `0x52c120` | `CALL_VA` | **9**: `(curve, po_src, fmt=2, num_fmt=1, dst_buf, dst_len, flags: u32, scratch, cb_scratch) -> u32` (`SymCryptEcpointGetValue`) |
| `0x525464` | `CALL_VA` | **7**: `(src_buf, src_len, fmt=2, modulus, pe_dst, scratch, cb_scratch_arg) -> u32` (`SymCryptModElementSetValue`) |
| `0x525338` | `CALL_VA` | **6**: `(modulus, pe_a, pe_b, pe_dst, scratch, cb_scratch) -> ()` (`SymCryptModAdd`) |
| `0x525678` | `CALL_VA` | **6**: `(modulus, pe_a, pe_b, pe_dst, scratch, cb_scratch) -> ()` (`SymCryptModMul`) |
| `0x525434` | `CALL_VA` | 2: `(modulus, pe) -> u32` (`SymCryptModElementIsZero`) |
| `0x5253e8` | `CALL_VA` | **7**: `(modulus, pe, dst, dst_len, format: u32, scratch, cb_scratch) -> u32` (`SymCryptModElementGetValue`) |

#### Control Flow, Arithmetic & Return Semantics

1. **Pre-validation:** Extracts `flag_bit0 = flags & 1` and `flag_bit3 = flags & 8`. If `(key.flags & 0x1000) == 0` or `(flags & 0xFFFFFFF6) != 0` or `key.has_private_key == 0`: calls `SymCryptWipe(sig_out, sig_len)` and returns `0x800e`.
2. **Exact Scratch & Allocation Formula:**
   - `g_digits = curve.u32[+0x1c]`, `f_digits = curve.u32[+0x10]`, `n_priv = 0x523c2c(curve)`.
   - `cb_int_g = 0x5257f4(g_digits)`, `cb_int_priv = 0x5257f4(n_priv)`, `cb_pt = 0x52c9c0(curve)`, `cb_me = 0x52580c(curve.g_ord)`, `cb_x = 0x5242cc(curve)`.
   - Scratch size `cb_scratch: u64` = maximum of five unsigned terms (preserving exact 32-bit shift/add widths):
     - `s1 = (curve.u32[+0x34].wrapping_add(curve.u32[+0x30])) as u64`
     - `s2 = ((g_digits << 8).wrapping_add(0x40)) as u64`
     - `s3 = ((f_digits << 8).wrapping_add(0x40)) as u64`
     - `s4 = ((g_digits << 8) as u64) + s2 + 3 * (((g_digits << 6) as u64) + 0x40)` (for non-overflowing `g_digits`: `0x2c0 * g_digits + 0x100`)
     - `s5 = curve.u32[+0x38] as u64`
   - `total_alloc: u64 = ((cb_me << 2) as u32 as u64) + cb_scratch + cb_int_g + cb_int_priv + cb_pt + cb_x`.
   - Allocates `buf = 0x6a9270(total_alloc)`. If `NULL`: calls `SymCryptWipe(sig_out, sig_len)` and returns `0x800f`.
3. **Buffer Partitioning:** `pb_scratch = buf` (`cb_scratch` B), followed contiguously by: `pi_hash` (`cb_int_g`), `pi_k` (`cb_int_priv`), `po_r` (`cb_pt`), `pe_hash` (`cb_me`), `pe_r` (`cb_me`), `pe_s` (`cb_me`), `pe_k` (`cb_me`), and `pb_x` (`cb_x`).
4. **Hash Conversion:** Calls `err = 0x525dfc(curve, hash, hash_len, flag_bit3, pe_hash, pi_hash, buf, cb_scratch)`; on non-zero `err`, jumps to cleanup.
5. **Nonce Preparation & Retry Loop (`tries = 0`):**
   - **Deterministic (`opt_pi_k != NULL`):** Rejects with `0x800e` if `0x525180(opt_pi_k, 0) != 0` or `0x525198(opt_pi_k, 0x5250d8(g_ord)) == 0`. Copies `opt_pi_k -> pi_k`, converts `pi_k -> pe_k` via `0x5252d4`, computes `po_r = pi_k * G` via `0x52cbec(curve, pi_k, NULL, 0, po_r, buf, cb_scratch)` (aborting on error).
   - **Randomized (`opt_pi_k == NULL`):** Generates `(pi_k, po_r)` via `0x52cc40(curve, pi_k, po_r, buf, cb_scratch)` and converts `pi_k -> pe_k` via `0x5252d4`.
   - **Core ECDSA Equations:**
     1. `pe_k = pe_k^{-1} mod n` via `0x52563c(g_ord, pe_k, pe_k, flag_bit0, buf, cb_scratch)`.
     2. Extract x-coordinate into `pb_x` via `0x52c120(curve, po_r, 2, 1, pb_x, cb_x, flag_bit0, buf, cb_scratch)`.
     3. Reduce x-coordinate mod `n` into `pe_r` via `0x525464(pb_x, cb_x, 2, g_ord, pe_r, buf, total_alloc)` (see `QUIRK-B95-003`).
     4. Load private key `pe_s = d mod n` via `0x5252d4(key.p_private_key, g_ord, pe_s, buf, cb_scratch)`.
     5. Repeat `curve.u32[+0x40]` times: `pe_s = (pe_s + pe_s) mod n` via `0x525338`.
     6. `pe_s = (pe_r * pe_s) mod n` (`0x525678`), `pe_s = (pe_hash + pe_s) mod n` (`0x525338`), `pe_s = (pe_s * pe_k) mod n` (`0x525678`).
     7. Test `(IsZero(pe_s) | IsZero(pe_r)) != 0` via `0x525434`: if non-zero, abort with `0x800e` if `opt_pi_k != NULL`; else increment `tries` and loop back to `0x52cc40` while `tries < 100` (`0x64`), returning `0x800e` if all 100 attempts produce zero `r` or `s`.
6. **Signature Output & Cleanup:** Splits `half = sig_len >> 1`. Encodes `pe_r` into `sig_out[0..half]` and (if `err == 0`) `pe_s` into `sig_out[half..2*half]` via `0x5253e8(g_ord, pe, dst, half, format, buf, cb_scratch)`. Always wipes `buf` (`total_alloc` B) via `0x51f3e4` and frees via `0x6a92a8`. If `err != 0`, also wipes `sig_out` (`sig_len` B). Returns `err`.

#### Quirks
- **`QUIRK-B95-003` (`total_alloc` passed as scratch size to `0x525464`):** Unlike all other scratch-taking callees that receive `cb_scratch`, `0x525464` receives `total_alloc` as its 7th argument (`cbScratch`). Preserve exact argument for 1:1 parity.

#### Concrete Test Vectors
- **TV-02A (Invalid key/flags):** `key.flags = 0` or `key.has_private_key = 0` or `flags = 0x2` -> `SymCryptWipe(sig_out, sig_len)` called, returns `0x800e`, `0x6a9270` NOT called.
- **TV-02B (Scratch formula check):** `g_digits = 1`, `f_digits = 1`, `cb_scratch_1 = 0x100`, `cb_scratch_2 = 0x80`, `cb_scratch_min = 0x200` -> `s1 = 0x180`, `s2 = 0x140`, `s3 = 0x140`, `s4 = 0x2c0 + 0x100 = 0x3c0`, `s5 = 0x200` -> `cb_scratch = 0x3c0`.
- **TV-02C (Allocation failure):** `0x6a9270` returns `NULL` -> wipes `sig_out`, returns `0x800f`.
- **TV-02D (Caller `opt_pi_k` out of range):** `opt_pi_k != NULL` and `0x525180(opt_pi_k, 0) == 1` (or `0x525198 == 0`) -> skips `0x52cbec`, wipes/frees `buf`, wipes `sig_out`, returns `0x800e`.
- **TV-02E (Zero `s` retry exhaustion):** `opt_pi_k == NULL` and `0x525434` always returns `1` -> calls `0x52cc40` exactly `100` times, then wipes/frees `buf`, wipes `sig_out`, returns `0x800e`.

---

### `NT-BATCH95-0003` — `sub_140721910` (Firmware Environment Variable Enumerator)

| Attribute | Value |
|---|---|
| RVA / Size / Section | `0x721910..0x721d9b`, **1,163 B `.pdata`**, 1,162 B `nat`, `PAGE` |
| Signature | `fn(ctx1: u64, ctx2: u64, info_class: u32, filter_cb: Option<fn(*const [u8; 16], *const u16) -> u8>, out_buf: *mut u8, io_buf_len: *mut u32) -> NTSTATUS` (`argc = 6`, **`GT4 = Yes`**, `preserve_rax = 0`) |
| Global RVAs | None (pool tag `0x79536f49` = `'IoSy'`, pool flags `0x100`) |
| HAL notes | `xmm_zero_copy` (16-byte GUID copies -> 2 × `u64`); **CFG indirect callback** via `0x6b77f0` (`rax = filter_cb`) |

#### Exact Struct Byte Offsets & Widths

- **Internal Request Buffer (`req_name_buf`, `req_val_buf`, `0x214` B):**
  - `+0x00` (`[u8; 16]`): `vendor_guid`.
  - `+0x10` (`[u16; ...]`): NUL-terminated UTF-16LE variable name.
- **Internal Name Response Buffer (`resp_name_buf`, `0x220` B):**
  - `+0x00` (`u64`): `efi_status`.
  - `+0x08` (`[u8; 16]`): `vendor_guid`.
  - `+0x18` (`u32`): `name_byte_len`.
  - `+0x1c` (`[u16; ...]`): variable name bytes.
- **Internal Value Response Buffer (`val_buf`, initial `0x120` B, dynamically grown):**
  - `+0x00` (`u64`): `efi_status`.
  - `+0x08` (`u32`): `attributes`.
  - `+0x10` (`u64`): `value_length` (low 32 bits used for resize `+ 0x20` and output `ValueLength`; full 64 bits used for cursor advance and `memmove`).
  - `+0x18` (`[u8; ...]`): raw variable value bytes.
- **Output Entry — `info_class == 1` (`VARIABLE_NAME`, 8-byte aligned):**
  - `+0x00` (`u32`): `NextEntryOffset` (`0` on last written entry).
  - `+0x04` (`[u8; 16]`): `VendorGuid`.
  - `+0x14` (`[u8; name_byte_len]`): `Name`.
  - Aligned next cursor: `(cur + 0x14 + name_byte_len + 7) & !7`.
- **Output Entry — `info_class == 2` (`VARIABLE_NAME_AND_VALUE`, 8-byte aligned):**
  - `+0x00` (`u32`): `NextEntryOffset` (`0` on last written entry).
  - `+0x04` (`u32`): `ValueOffset` (`val_ptr - cur`).
  - `+0x08` (`u32`): `ValueLength`.
  - `+0x0c` (`u32`): `Attributes`.
  - `+0x10` (`[u8; 16]`): `VendorGuid`.
  - `+0x20` (`[u8; name_byte_len]`): `Name`.
  - `val_ptr = (cur + 0x20 + name_byte_len + 7) & !7`: `[u8; value_length]` value payload.
  - Aligned next cursor: `(val_ptr + value_length + 7) & !7`.

#### Callees & Exact Signatures

| RVA | Invocation | Arity & Role |
|---|---|---|
| `0xb800f0` | `nb_fast_sub_140b800f0` | 3: `(flags: u64, bytes: usize, tag: u32) -> *mut u8` (`ExAllocatePool2`, zero-initialized) |
| `0xb80870` | `CALL_VA` | 2: `(ptr: *mut u8, tag: u32) -> ()` (`ExFreePoolWithTag`, always called with `tag = 0`) |
| `0x6c3640` | `nb_fast_RtlCopyMemory` | 3: `(dst, src, len: usize) -> *mut u8` (`memmove`) |
| `0x59fd5c` | `CALL_VA` | **9**: `(op: u32, ctx1, ctx2, in_buf, in_len: u32, out_buf, out_len: u32, min_hdr: u32, out_info: *mut u32) -> NTSTATUS` |
| `0x6b77f0` | **CFG icall (`rax = filter_cb`)** | 2: `(guid_ptr: *const [u8; 16], name_ptr: *const u16) -> u8` (`_guard_dispatch_icall` — see Alert 2) |
| `0x7216a0` | `CALL_VA` | 1: `(efi_status: u64) -> NTSTATUS` |

#### Control Flow, Arithmetic & Return Semantics

1. Rejects `info_class != 1 && info_class != 2` immediately with `0xC000000D`.
2. Allocates zeroed pool buffers (`flags = 0x100`, `tag = 'IoSy'`): `req_name_buf` (`0x214` B), `resp_name_buf` (`0x220` B), and when `info_class == 2`, `req_val_buf` (`0x214` B) and `val_buf` (`val_buf_size = 0x120` B). Any failure sets `status = 0xC000009A` and jumps to cleanup (note `QUIRK-B95-004`).
3. Sets `out_end = out_buf + (*io_buf_len as u64)`, zeroes `*io_buf_len = 0`, sets `writing_ptr = out_buf` (cleared to `NULL` once output overflows), `cur = out_buf`, `last_entry = NULL`, `status = 0`.
4. **Enumeration Loop (`while (status as i32) >= 0`):**
   - Copies 16-byte GUID `resp_name_buf+0x08 -> req_name_buf+0x00`, copies `n = u32[resp_name_buf+0x18]` bytes `resp_name_buf+0x1c -> req_name_buf+0x10`, writes `u16 = 0` at `req_name_buf + 0x10 + (n >> 1) * 2`.
   - Calls `status = 0x59fd5c(1, ctx1, ctx2, req_name_buf, 0x214, resp_name_buf, 0x220, 0x1c, &out_info)`. Breaks on negative `status`.
   - Reads `efi = u64[resp_name_buf]`: if `efi == 0x80000000_0000000E` (`EFI_NOT_FOUND`), sets `status = 0` and breaks; if `(efi as i64) < 0`, sets `status = 0x7216a0(efi)` and breaks.
   - If `filter_cb != NULL`: invokes `filter_cb(resp_name_buf + 0x08, resp_name_buf + 0x1c)`; if `0`, skips entry and continues loop.
   - **If `info_class == 2`:** Copies GUID + name into `req_val_buf`. Loops calling `status = 0x59fd5c(0, ctx1, ctx2, req_val_buf, 0x214, val_buf, val_buf_size as u32, 0x18, &out_info)`:
     - Breaks outer loop on negative `status`.
     - If `u64[val_buf] == 0x80000000_00000005` (`EFI_BUFFER_TOO_SMALL`): if `writing_ptr == NULL`, exits retry loop keeping required `value_length` in `val_buf+0x10`; else sets `val_buf_size = u32[val_buf+0x10].wrapping_add(0x20) as u64`, frees/reallocates `val_buf` (breaking outer loop with `0xC000009A` on failure), sets `status = 0xC0000023` and retries.
     - Else if `(u64[val_buf] as i64) < 0`: `status = 0x7216a0(u64[val_buf])`.
     - Repeats retry loop while `status == 0xC0000023`. Breaks outer loop if `(status as i32) < 0`.
     - Computes `val_ptr` and `next_cur`; if `next_cur > out_end` sets `writing_ptr = NULL`; else populates `VARIABLE_NAME_AND_VALUE` at `cur`. Updates `last_entry = cur`, `cur = next_cur`, `*io_buf_len += (next_cur - cur_old) as u32`.
   - **If `info_class == 1`:** Computes `next_cur = (cur + 0x14 + name_len + 7) & !7`; if `next_cur > out_end` sets `writing_ptr = NULL`; else populates `VARIABLE_NAME` at `cur`. Updates `last_entry = cur`, `cur = next_cur`, `*io_buf_len += (next_cur - cur_old) as u32`.
5. **Cleanup & Epilogue:** If `last_entry != NULL && writing_ptr != NULL`, writes `u32[last_entry] = 0`. Frees non-null pool buffers (`req_name_buf`, `resp_name_buf`, `req_val_buf`, `val_buf`) via `ExFreePoolWithTag(ptr, 0)`. Finally, if `writing_ptr == NULL && *io_buf_len != 0`, overrides `status = 0xC0000023`. Returns `status`.

#### Quirks
- **`QUIRK-B95-004` (Post-cleanup `STATUS_BUFFER_TOO_SMALL` override):** Whenever `writing_ptr == NULL` and `*io_buf_len != 0` at epilogue, `status` is unconditionally replaced with `0xC0000023`, even if an earlier allocation failed with `0xC000009A` (when caller passed `out_buf == NULL` with non-zero `*io_buf_len`) or a later EFI call returned another error after overflow!

#### Concrete Test Vectors
- **TV-03A (Invalid class):** `info_class = 3` -> returns `0xC000000D` without calling `ExAllocatePool2`.
- **TV-03B (Class 1, 2 entries fitting in buffer):** 2 variables with `name_byte_len = 8` (`L"Foo\0"`) each. `out_buf = 0x1000`, `*io_buf_len = 0x100`. Entry 0 size = `(0x14 + 8 + 7) & !7 = 0x20`; Entry 1 size = `0x20`. `NextEntryOffset`: entry 0 = `0x20`, entry 1 = `0`. `*io_buf_len = 0x40`, returns `0`.
- **TV-03C (Class 2 sizing query, `out_buf == NULL`, `*io_buf_len == 0`):** 1 variable (`name_len = 6`, `val_len = 500`): `0x59fd5c(0, ...)` returns `EFI_BUFFER_TOO_SMALL` with `val_buf[+0x10] = 500`. Since `writing_ptr == NULL`, no reallocation occurs; `val_ptr = (0 + 0x20 + 6 + 7) & !7 = 0x28`, `next_cur = (0x28 + 500 + 7) & !7 = 0x220`. `*io_buf_len = 0x220`, returns `0xC0000023`.
- **TV-03D (Filter rejection):** `filter_cb` returns `0` for all variables -> `*io_buf_len = 0`, returns `0`.

---

### `NT-BATCH95-0004` — `sub_14034a7c0` (Section / VAD Memory-View Range Resolver)

| Attribute | Value |
|---|---|
| RVA / Size / Section | `0x34a7c0..0x34abc9`, **1,033 B `.pdata`**, 1,032 B `nat`, `.text` |
| Signature | `fn(ca: *const ControlArea, filter: *const FilterCtx, flags: u32, view_node: *const ViewNode, range_start: u64, range_end: u64, out_entry: *mut *mut ViewEntry) -> NTSTATUS` (`argc = 7`, **`GT4 = Yes`**, `preserve_rax = 0`) |
| Global RVAs | None (pool tag `0x6156694d` = `'MiVa'`, OB ref tag `0x77566d4d` = `'MmVw'`) |
| Concurrency notes | Atomic non-zero increment (`lock cmpxchg` + `prefetchw`) on `OBJECT_HEADER.PointerCount` at `ref_obj - 0x30` |

#### Exact Struct Byte Offsets & Widths

- **`ControlArea` (`arg1`):** `+0x38` (`u32`): `ca_flags` (bit `0x20` = image section; bit `0x08000000` checked in tag-3); `+0x80`: inline first `Subsection`; `+0x88` (`u64`): first subsection's `SubsectionBase`; `+0x1d0` (`u32`): `filter_id`.
- **`FilterCtx` (`arg2`, optional):** `+0x00` (`u32`): `expected_id`; `+0x04` (`u32`): `match_all` (non-zero bypasses filter rejection).
- **`ViewNode` (`arg4`, embedded descriptor with 2-bit tag in `u64[+0x10] & 3`):**
  - Common: `+0x10` (`u64`): `tagged_ptr` (`tag = tagged_ptr & 3`).
  - Tag `0`: `+0x20` (`u64`): packed offset/type/size word (`bits[63:62]` must be `3`; `bits[63:16]` scaled by `<< 2` -> `mapped_start`; `bits[5:0]`: `0 => 0x40000`, else `val << 12`).
  - Tag `1` (`MMVAD` embedded at `+0x48`): `-0x48` (`u32`): `StartingVpn`, `-0x44` (`u32`): `EndingVpn`, `-0x40` (`u8`): `StartingVpnHigh`, `-0x3f` (`u8`): `EndingVpnHigh`, `-0x30` (`u32`): `VadFlags` (bit `9` = `0x200`, bit `7` = `0x80`), `-0x18` (`*const Subsection`): `Subsection`, `-0x10` (`u64`): `FirstPrototypePte`, `+0x10 & !1` (`*mut u8`): owning `EPROCESS` body.
  - Tag `2`: `-0x30` (`u64`): `start_page` (`mapped_start = val << 12`), `-0x28` (`u64`): `byte_len`, `+0x10 & !2` (`u64`): `base_va`.
  - Tag `3`: `+0x10 & !3` (`u64`): `base_va`.
- **`Subsection`:** `+0x00` (`*const ControlArea`): `ControlArea`; `+0x08` (`u64`): `SubsectionBase`; `+0x10` (`*const Subsection`): `NextSubsection`; `+0x20` (`u32`): `flags_and_hi` (bits `[15:6]` = `0xffc0` are high file-offset bits; bit `17` checked in tag-3); `+0x24` (`u32`): `StartingSector`; `+0x2c` (`u32`): `PtesInSubsection`.
- **`ViewEntry` (`0x30` B allocated by `0x2d1a10`):** `+0x08` (`u64`): `ref_obj`; `+0x10` (`u64`): `va_start`; `+0x18` (`u64`): `va_end`; `+0x20` (`u64`): `file_off`; `+0x28` (`u32`): `tag` (`u32[view_node + 0x10] & 3`).

#### Callees & Exact Signatures

| RVA | Invocation | Arity & Role |
|---|---|---|
| `0x3ca220` | `CALL_VA` | 3: `(subsec, sub_base: u64, idx: u32 = 0xFFFFFFFF) -> u64` (subsection start offset) |
| `0x3c716c` | `CALL_VA` | 1: `(subsec) -> u64` (subsection end offset) |
| `0x3ca654` | `CALL_VA` | 3: `(sub_ca, idx: u32 = 0xFFFFFFFF, subsec) -> *const u8` (returns header whose `+0x48` is `u64` base PTE) |
| `0x2d1a10` | `CALL_VA` | 3: `(pool_flags: u64 = 0x40, bytes: usize = 0x30, tag: u32 = 0x6156694d) -> *mut ViewEntry` |
| `0x219f80` | `CALL_VA` | 3: `(obj_hdr: *mut u8, count: u32 = 1, tag: u32 = 0x77566d4d) -> ()` (`ObpIncrPointerCount` / trace) |
| `0xb80870` | `CALL_VA` | 2: `(ptr: *mut u8, tag: u32 = 0) -> ()` (`ExFreePoolWithTag`) |

#### Control Flow, Arithmetic & Return Semantics

1. Initializes `*out_entry = NULL` and `ref_obj = NULL`. Extracts `tagged = u64[view_node + 0x10]` and `tag = tagged & 3`.
2. **Filter gate (for `tag != 1`):** If `filter != NULL && filter.match_all == 0`, returns `0`.
3. **Tag Dispatch:**
   - **Tag `0`:** `q20 = u64[view_node + 0x20]`. If `(q20 >> 62) != 3`, returns `0`. `mapped_start = (q20 & !0xFFFF) * 4`, `len = if (q20 & 0x3f) == 0 { 0x40000 } else { (q20 & 0x3f) << 12 }`, `mapped_end = mapped_start + len`, `base_va = u64[view_node + 0x10]`.
   - **Tag `1`:** `ref_obj = tagged & !1`. If `filter != NULL && filter.match_all == 0 && filter.expected_id != ca.filter_id`, returns `0`.
     - If `(ca.ca_flags & 0x20) != 0`: if `(flags & 0x20) != 0`, returns `0`; else sets `mapped_start = 0`, `mapped_end = 0`, `base_va = (((u8[view_node-0x40] as u64) << 32) | u32[view_node-0x48]) << 12`.
     - Else (`(ca.ca_flags & 0x20) == 0`): if `(flags & 0x20) != 0`, requires `(u32[view_node-0x30] & 0x200) != 0` and `(u32[view_node-0x30] & 0x80) == 0` (else returns `0`). Computes `mapped_start` from `subsec = u64[view_node-0x18]` and `first_pte = u64[view_node-0x10]`:
       - If `(subsec.ControlArea.ca_flags & 0x20) == 0`: `pte_off = if sub_base == 0 { 0 } else { (((first_pte.wrapping_sub(sub_base) as i64) >> 3) << 12) as u64 }`; `mapped_start = (((((subsec.flags_and_hi & 0xffc0) as u64) << 26) | subsec.StartingSector) << 12).wrapping_add(pte_off)`.
       - Else: if `sub_base <= first_pte < sub_base + subsec.PtesInSubsection * 8`, `delta = (first_pte << 9).wrapping_sub(sub_base << 9)`; else `hdr = 0x3ca654(sub_ca, 0xFFFFFFFF, subsec)`, `delta = (first_pte << 9).wrapping_sub(u64[hdr+0x48] << 9)`; `mapped_start = (delta & !0xFFF).wrapping_add((subsec.StartingSector as u64) << 9)`.
       - Computes `start_vpn = ((u8[view_node-0x40] as u64) << 32) | u32[view_node-0x48]`, `end_vpn = ((u8[view_node-0x3f] as u64) << 32) | u32[view_node-0x44]`, `mapped_end = ((end_vpn - start_vpn + 1) << 12) + mapped_start`, `base_va = start_vpn << 12`.
   - **Tag `2`:** `mapped_start = u64[view_node - 0x30] << 12`, `base_va = tagged & !2`, `mapped_end = mapped_start + u64[view_node - 0x28]`.
   - **Tag `3`:** `base_va = tagged & !3`. Walks `subsec` starting at `ca + 0x80` via `subsec->NextSubsection` until `sub_start <= range_start < sub_end` (using `0x3ca220`/`0x3c716c`); returns `0` if list exhausted. Computes `pte_ptr = sub_base + ((range_start - sub_start) >> 12) * 8`; returns `0` if `pte_ptr >= sub_base + subsec.PtesInSubsection * 8` or if `(subsec.flags_and_hi & (1 << 17)) != 0 && (ca.ca_flags & 0x08000000) != 0`. Updates `base_va += (((pte_ptr - u64[ca + 0x88]) as i64) >> 3) << 12`, sets `mapped_start = 0, mapped_end = 0`.
4. **Overlap Clamping & Allocation:**
   - If `(ca.ca_flags & 0x20) != 0`: skips overlap check, sets `out_file_off = 0`, `out_va_end = base_va + 0x1000`.
   - Else: requires `range_start < mapped_end && range_end > mapped_start` (unsigned; else returns `0`). Clamps: if `range_start >= mapped_start`, `out_file_off = range_start` and `base_va += range_start - mapped_start`; else `out_file_off = mapped_start`. Sets `out_va_end = base_va + (min(range_end, mapped_end) - out_file_off)`.
   - Allocates `entry = 0x2d1a10(0x40, 0x30, 'MiVa')`; returns `0xC000009A` if `NULL`. Writes `+0x08..+0x28`.
   - If `ref_obj != NULL`: atomically increments `u64[ref_obj - 0x30]` only if currently non-zero (`lock cmpxchg` loop). If `0`, frees `entry` via `ExFreePoolWithTag(entry, 0)` and returns `0` with `*out_entry == NULL`. Otherwise calls `0x219f80(ref_obj - 0x30, 1, 'MmVw')`.
   - Stores `*out_entry = entry` and returns `0`.

#### Concrete Test Vectors
- **TV-04A (Tag 0 non-overlapping vs overlapping):** `ca.ca_flags = 0`, `view_node+0x10 = 0x100000` (tag 0), `view_node+0x20 = 0xC000_0000_0004_0000` (`bits[63:62]=3`, `mapped_start = (0xC000_0000_0004_0000 & !0xFFFF)*4 = 0x100000`, `low6=0 -> len=0x40000`, `mapped_end = 0x140000`). Query `[0x110000, 0x150000)` -> `out_file_off = 0x110000`, `va_start = 0x110000`, `va_end = 0x140000`, `tag = 0`, returns `0`.
- **TV-04B (Tag 1 dying process `PointerCount == 0`):** `ref_obj = 0x200000`, `u64[0x1fffd0] = 0` -> frees allocated `ViewEntry`, `*out_entry == NULL`, returns `0`.
- **TV-04C (Tag 2 image section bypass):** `ca.ca_flags = 0x20`, `view_node+0x10 = 0x500002` (tag 2) -> `va_start = 0x500000`, `va_end = 0x501000`, `file_off = 0`, `tag = 2`, returns `0`.

---

### `NT-BATCH95-0005` — `sub_140894c78` (WNF Subscription Teardown — `ExpWnfDeleteSubscription`)

| Attribute | Value |
|---|---|
| RVA / Size / Section | `0x894c78..0x89500f`, **919 B `.pdata`**, 918 B `nat`, `PAGE` |
| Signature | `fn(sub: *mut WnfSubscription, process: *mut Eprocess) -> ()` (`argc = 2`, `GT4 = No`, `preserve_rax = 0`) |
| HAL notes | `fastfail` (`int 0x29` with code `3` = `FAST_FAIL_CORRUPT_LIST_ENTRY`); `lock bts`, `lock xadd` |

#### Global RVAs (`target-binary-fact`)

| RVA | Section | Width | Role |
|---|---|---|---|
| `0xfc6af0` | `ALMOSTRO` | `*const Eprocess` (`u64`) | `PsInitialSystemProcess` pointer. |

#### Exact Struct Byte Offsets & Widths

- **`Eprocess` (`arg2`):** `+0x5e8` (`*mut WnfProcessContext`, may be `NULL`).
- **`WnfProcessContext`:** `+0x50` (`u64` `EX_PUSH_LOCK` `lock_50`); `+0x68` (`u64` `EX_PUSH_LOCK` `lock_68`).
- **`WnfSubscription` (`arg1`):**
  - `+0x08` (`u64`): `EX_RUNDOWN_REF rundown`.
  - `+0x18` (`LIST_ENTRY`, 16 B): `proc_list_entry` (`+0x18: Flink`, `+0x20: Blink`).
  - `+0x28` (`*mut Eprocess`): `owning_process` (`NULL` indicates already unlinked/deleted).
  - `+0x30` (`*mut WnfNameInstance`): `name_inst`.
  - `+0x40` (`LIST_ENTRY`, 16 B): `name_list_entry`.
  - `+0x64` (`u32`): `flags_64` (bit `0`).
  - `+0x68` (`LIST_ENTRY`, 16 B): `delivery_list_entry`.
  - `+0x78` (`u32`): `state_78`.
  - `+0x7c` (`u32`): `flags_7c` (bit `0`).
  - `+0x80` (`u32`): `flags_80` (bit `0`).
- **`WnfNameInstance`:**
  - `+0x08` (`u64`): `EX_RUNDOWN_REF rundown`.
  - `+0x70` (`u64`): `EX_PUSH_LOCK lock_70`.
  - `+0xa0` (`i32`): atomic active-subscriber count (`notify_a0` on transition to `0`).
  - `+0xa4` (`i32`): atomic delivery-subscriber count (`notify_a4` on transition to `0`).
- **`AbEntry` (returned by `0x219a30`, optional):** `+0x0a` (`u8`): set to `1` once pushlock acquired.

#### Callees & Exact Signatures

| RVA | Invocation | Arity & Role |
|---|---|---|
| `0x219a30` | `nb_fast_sub_140219a30` | 3: `(lock_ptr, 0, 0) -> *mut AbEntry` (`KeAbPreAcquire`) |
| `0x219490` | `nb_fast_sub_140219490` | 3: `(lock_ptr, ab_entry, lock_ptr) -> ()` (`ExfAcquirePushLockExclusiveEx`) |
| `0x27c9d0` | `nb_fast_ExfTryToWakePushLock` | 1: `(lock_ptr) -> ()` |
| `0x34abd0` | `nb_fast_sub_14034abd0` | 1: `(lock_ptr) -> ()` (`KeAbPostRelease`) |
| `0x21fe20` | `nb_fast_ExfAcquireRundownProtection` | 1: `(rundown_ptr) -> u8` |
| `0x3cb2f0` | `nb_fast_ExfReleaseRundownProtection` | 1: `(rundown_ptr) -> ()` |
| `0x20a810` | `CALL_VA` | 1: `(rundown_ptr) -> ()` (`ExWaitForRundownProtectionRelease`) |
| `0x8988b0` | `CALL_VA` | 4: `(name_inst, mask: u32 /* 8 or 4 */, flag: u32 = 1, is_non_system: u8) -> ()` |
| `0xb80870` | `CALL_VA` | 2: `(ptr, tag: u32 = 0x20666e57 /* 'Wnf ' */) -> ()` (`ExFreePoolWithTag`) |

#### Control Flow, Arithmetic & Return Semantics

1. **PushLock Macros:**
   - *Acquire Exclusive(`L`):* `ab = 0x219a30(L, 0, 0)`; if `atomic_bts_u64(L, 0) != 0` call `0x219490(L, ab, L)`; if `ab != NULL` set `u8[ab + 0x0a] = 1`.
   - *Release Exclusive(`L`):* `old = atomic_fetch_add_u64(L, -1)`; if `(old & 6) == 2` call `0x27c9d0(L)`; call `0x34abd0(L)`.
   - *Safe RemoveEntryList(`E`):* `f = u64[E]`, `b = u64[E+8]`; if `u64[f+8] != E || u64[b] != E` invoke `__fastfail(3)`; else `u64[b] = f; u64[f+8] = b`.
2. **Entry & Already-Deleted Fast Path:** Reads `proc_ctx = u64[process + 0x5e8]`. Sets `should_free = 1`. If `proc_ctx != NULL`, acquires `proc_ctx + 0x50`. If `sub.owning_process == NULL`: sets `should_free = 0` and jumps directly to step 7.
3. **Name-Instance Unlink:** Initializes `notify_a0 = 0`, `notify_a4 = 0`. Reads `name_inst = sub.name_inst`. If `name_inst != NULL`:
   - Acquires `name_inst + 0x70`.
   - Safe-removes `sub + 0x40`.
   - Reads `f64 = sub.flags_64`, sets `sub.name_inst = NULL`.
   - If `(f64 & 1) != 0`: atomically decrements `i32[name_inst + 0xa0]`; sets `notify_a0 = (new_val == 0) as u32`.
4. **Process List & Delivery List Unlink:**
   - Safe-removes `sub + 0x18`.
   - Acquires `proc_ctx + 0x68`.
   - Computes `unlink_delivery = (sub.state_78 == 1) || (sub.owning_process != u64[0xfc6af0] && sub.state_78 != 0)`.
   - If `unlink_delivery`: safe-removes `sub + 0x68`. If `name_inst != NULL && (sub.flags_64 & 1) != 0 && ((sub.flags_7c & 1) != 0 || (sub.flags_80 & 1) != 0)`: atomically decrements `i32[name_inst + 0xa4]`, sets `notify_a4 = (new_val == 0) as u32`.
   - Clears `sub.owning_process = NULL`.
   - Releases `proc_ctx + 0x68`.
5. **Lock-Release Ordering & Notifications (if `name_inst != NULL`):**
   - `got_rundown = 0`. If `notify_a0 != 0 || notify_a4 != 0`: if `0x21fe20(name_inst + 0x08) != 0`, sets `got_rundown = 1`; else clears both `notify_a0 = 0` and `notify_a4 = 0`.
   - Releases `name_inst + 0x70`.
   - If `proc_ctx != NULL`: releases `proc_ctx + 0x50` and sets `proc_ctx = NULL`.
   - Computes `is_non_sys = (process != u64[0xfc6af0]) as u8`.
   - If `notify_a4 != 0`: calls `0x8988b0(name_inst, 8, 1, is_non_sys)`.
   - If `notify_a0 != 0`: calls `0x8988b0(name_inst, 4, 1, is_non_sys)`.
   - If `got_rundown != 0`: calls `0x3cb2f0(name_inst + 0x08)`.
6. **Final Release & Free:** If `proc_ctx != NULL`, releases `proc_ctx + 0x50`. Calls `0x3cb2f0(sub + 0x08)`. If `should_free != 0`: calls `0x20a810(sub + 0x08)` and `ExFreePoolWithTag(sub, 'Wnf ')`.

#### Concrete Test Vectors
- **TV-05A (Already deleted):** `sub.owning_process == NULL`, `proc_ctx != NULL` -> acquires/releases `proc_ctx+0x50`, calls `ExfReleaseRundownProtection(sub+0x08)`, does NOT call `ExWaitForRundownProtectionRelease` or `ExFreePoolWithTag`.
- **TV-05B (Last subscriber triggers both masks 8 then 4):** `process != PsInitialSystemProcess`, `sub.flags_64 = 1`, `sub.state_78 = 2`, `sub.flags_80 = 1`, `name_inst.a0 = 1`, `name_inst.a4 = 1`, `ExfAcquireRundownProtection` returns `1` -> decrements both counters to `0`, releases locks `lock_68`, `lock_70`, `lock_50` in exact order, invokes `0x8988b0(name_inst, 8, 1, 1)` then `0x8988b0(name_inst, 4, 1, 1)`, releases `name_inst` rundown, releases/waits/frees `sub` with tag `'Wnf '`.
- **TV-05C (System process skips delivery unlink for `state_78 == 2`):** `sub.owning_process == PsInitialSystemProcess`, `sub.state_78 = 2` -> `sub + 0x68` NOT unlinked, `a4` NOT decremented.

---

### `NT-BATCH95-0006` — `sub_1403a87d0` (Thread Unwait & Mutant Ownership Handoff — `KiTryUnwaitThread`)

| Attribute | Value |
|---|---|
| RVA / Size / Section | `0x3a87d0..0x3a8b1e`, **846 B `.pdata`**, 845 B `nat`, `.text` |
| Signature | `fn(prcb: *mut Kprcb, wait_block: *mut KwaitBlock, wait_status: u64, out_thread: *mut *mut Kthread) -> u8` (`argc = 4`, `GT4 = No`, `preserve_rax = 0`) |
| HAL notes | `fastfail` (`int 0x29` code `3`), `xmm_zero_copy` (local zeroing around 32-bit RMW of mutant header); `lock bts`, `lock inc`, `lock and`, `pause`; **reads `KUSER_SHARED_DATA + 0x320` (`0xFFFFF780_00000320`)** |

#### Global RVAs & Fixed Kernel Addresses (`target-binary-fact`)

| Address / RVA | Section | Width / Init | Role |
|---|---|---|---|
| `0xfc52ac` (RVA) | `ALMOSTRO` | `u32` (init `0xFFFFFFFF`) | `HvlLongSpinCountMask` — spin-wait notification bitmask. |
| `0xfc6af8` (RVA) | `ALMOSTRO` | `u32` (init `0`) | `HvlEnlightenments` — bit `6` (`0x40`) enables long-spin notify. |
| **`0xFFFFF780_00000320`** (abs VA) | `KUSER_SHARED_DATA` | `u32` | `TickCount.LowPart` (encoded in binary as `-0x87ffffffce0`). |

#### Exact Struct Byte Offsets & Widths

- **`Kprcb` (`arg1`):** `+0x08` (`*mut Kthread` `CurrentThread`); `+0x2d08` (`*mut u8` `DeferredReadyListHead`); `+0x38ba` (`u8` `GroupIndex`/header byte); `+0x83d0` (`u64` wait-list spinlock on `WaitPrcb`).
- **`KwaitBlock` (`arg2`):** `+0x11` (`u8` `BlockState`); `+0x18` (`*mut Kthread` `Thread`); `+0x20` (`*mut Kobject` `Object`).
- **`Kthread` (`wait_block->Thread`):**
  - `+0x40` (`u64`): `ThreadLock` spinlock.
  - `+0x70` (`u8`): `WaitRegister` (low 3 bits = `wait_state`).
  - `+0x74` (`u32`): `MiscFlags` (bit `1` = `0x2`).
  - `+0xc8` (`u64`): `WaitStatus` (ORed with `0x80` if abandoned mutant).
  - `+0xd8` (`LIST_ENTRY`, 16 B): `WaitListEntry` (also reused as `SINGLE_LIST_ENTRY` pushed onto `prcb+0x2d08`).
  - `+0xe8` (`*mut Kqueue`): `Queue` (optional).
  - `+0x184` (`u8`): `State` (`1` = Ready, `5` = Waiting, `7` = DeferredReady).
  - `+0x187` (`u8`): wait-bucket selector (`0 => +0x3e0`, `!= 0 => +0x3e8`).
  - `+0x1b4` (`u32`): `WaitTime` (tick count when wait began).
  - `+0x1e4` (`u16`): `KernelApcDisable`.
  - `+0x21c` (`u32`): queue priority/node index (masked `&= 0xFF` and stored back on `0x15` queue type).
  - `+0x2c8` (`*mut Kprcb`): `WaitPrcb` (optional).
  - `+0x308` (`LIST_ENTRY`, 16 B): `MutantListHead`.
  - `+0x3d0` (`*mut Kmutant`): active/pending mutant pointer (cleared to `0` or set to `obj`).
  - `+0x3e0` (`u64`): wait-time accumulator (when `u8[+0x187] == 0`).
  - `+0x3e8` (`u64`): wait-time accumulator (when `u8[+0x187] != 0`).
- **`Kqueue` (`thread->Queue`):** `+0x00` (`u8` `Type`; `Type & 0x7f == 0x15` uses per-index counters); `+0x28` (`u32` `CurrentCount`); `+0x218 + 4*idx` (`u32` per-bucket counter for `0x15`).
- **`Kmutant` (`wait_block->Object` when `(u8[+0x00] & 0x7f) == 2`):** `+0x00` (`u32` header; byte `+0x02` updated); `+0x18` (`LIST_ENTRY` `MutantListEntry`); `+0x28` (`*mut Kthread` `OwnerThread`); `+0x30` (`u8` `MutantFlags`: bit `0` = Abandoned, bit `1` = track in `thread+0x3d0`); `+0x31` (`u8` `ApcDisable`).

#### Callees & Exact Signatures

| RVA | Invocation | Arity & Role |
|---|---|---|
| `0x22b560` | `nb_fast_sub_14022b560` | 0: `() -> u8` (hypervisor spin-wait notify eligibility check) |
| `0x22b530` | `nb_fast_sub_14022b530` | 1: `(spin_count: u32) -> ()` (`HvlNotifyLongSpinWait`) |

#### Control Flow, Arithmetic & Return Semantics

1. **Spinlock Acquire(`L`):** Loops `lock bts [L], 0`; on contention increments `spin_count`, checks `(u32[0xfc52ac] & spin_count) == 0 && (u32[0xfc6af8] & 0x40) != 0 && 0x22b560() != 0` to call `0x22b530(spin_count)` (else `pause`), spinning until `*L == 0` before retrying `lock bts`.
2. Reads `thread = wait_block->Thread`, initializes `ret = 0`, acquires spinlock `thread + 0x40`.
3. If `thread.State != 5` (not `Waiting`): skips to exit.
4. Dispatches on `ws = thread.WaitRegister & 7`:
   - **`ws == 1` or `ws == 4` (Active wait):**
     - If `queue = thread.Queue` is non-null: if `(u8[queue] & 0x7f) == 0x15`, sets `idx = thread.u32[+0x21c] & 0xff`, writes `thread.u32[+0x21c] = idx`, and `lock inc u32[queue + 0x218 + 4*idx]`; else `lock inc u32[queue + 0x28]`.
     - If `wait_prcb = thread.WaitPrcb` is non-null: acquires spinlock `wait_prcb + 0x83d0`; if `thread.WaitPrcb != NULL`, safe-unlinks `thread + 0xd8` (`__fastfail(3)` on corruption) and zeroes `thread.WaitPrcb = NULL`; releases spinlock via `lock and u64[wait_prcb + 0x83d0], 0`.
     - Re-reads `st = thread.State`: if `st == 1`, sets `thread.MiscFlags |= 2`; else if `st == 5`, computes `delta = (u32[0xFFFFF780_00000320].wrapping_sub(thread.WaitTime)) as u64` and adds `delta` to `thread.u64[+0x3e8]` (if `thread.u8[+0x187] != 0`) or `thread.u64[+0x3e0]` (if `== 0`).
     - Sets `thread.State = 7`, pushes `thread + 0xd8` onto head of `prcb + 0x2d08`, sets `thread.WaitStatus = wait_status`, `thread.u64[+0x3d0] = 0`, `ret = 1`.
   - **`ws == 0` (Wait in progress):** Sets `thread.WaitRegister = (wr & 0xFA) | 0x02`, `thread.WaitStatus = wait_status`, `thread.u64[+0x3d0] = 0`, `wait_block.BlockState = 0`, `ret = 1`.
   - **`ws == 5`:** Sets `thread.WaitRegister = (wr & 0xFE) | 0x06`; skips to exit (`ret = 0`).
   - **`ws == 3`:** Sets `wait_block.BlockState = 2`; skips to exit (`ret = 0`).
   - **Other `ws` (`2, 6, 7`):** Skips to exit (`ret = 0`).
5. **Mutant Ownership Handoff (runs if `ret == 1 && out_thread != NULL`):**
   - Stores `*out_thread = thread`. Reads `obj = wait_block.Object`.
   - If `(u8[obj] & 0x7f) == 2`:
     - If `obj.ApcDisable != 0`: `thread.KernelApcDisable = thread.KernelApcDisable.wrapping_sub(1)`.
     - Sets byte `+0x02` of `u32[obj]` (via 32-bit RMW) to `if prcb.CurrentThread == thread { prcb.u8[+0x38ba] } else { 0 }`.
     - Sets `obj.OwnerThread = thread`.
     - If `(obj.MutantFlags & 1) != 0`: clears bit `0` of `obj.MutantFlags` and sets `thread.WaitStatus |= 0x80`.
     - Sets `thread.u64[+0x3d0] = if (obj.MutantFlags & 2) != 0 { obj } else { 0 }`.
     - Safe-inserts `obj + 0x18` at tail of `thread + 0x308` (`if u64[tail] != head { __fastfail(3) }`).
6. **Exit (always runs):** Releases `thread.ThreadLock` via store `u64[thread + 0x40] = 0`, increments `wait_block.BlockState = wait_block.BlockState.wrapping_add(1)`, returns `ret` (`0` or `1`).

#### Concrete Test Vectors
- **TV-06A (Active wait `ws == 1` + Abandoned Mutant):** `thread.State = 5`, `wr = 1`, `WaitTime = 100`, `TickCountLow = 145`, `thread.u8[+0x187] = 0`, `wait_status = 0`, `obj.Type = 2`, `obj.MutantFlags = 3`, `obj.ApcDisable = 1`, `prcb.CurrentThread == thread`, `prcb.u8[+0x38ba] = 5`, `wait_block.BlockState = 4` -> `thread.u64[+0x3e0] += 45`, `thread.State = 7`, `thread.WaitStatus = 0x80`, `thread.KernelApcDisable -= 1`, `u8[obj+0x02] = 5`, `obj.MutantFlags = 2`, `thread.u64[+0x3d0] = obj`, `wait_block.BlockState = 5`, returns `1`.
- **TV-06B (`ws == 0`, in-progress wait):** `wr = 0x80`, `wait_block.BlockState = 9` -> `wr` becomes `0x82`, `wait_block.BlockState` set to `0` then incremented to `1` on exit, `thread.State` stays `5`, returns `1`.
- **TV-06C (`ws == 3`):** `wait_block.BlockState` set to `2` then incremented to `3` on exit, returns `0`.

---

### `NT-BATCH95-0007` — `sub_140c2595c` (Errata Manager Braced Token-List Parser)

| Attribute | Value |
|---|---|
| RVA / Size / Section | `0xc2595c..0xc25c71`, **789 B `.pdata`**, 788 B `nat`, `INIT` |
| Signature | `fn(ini_ctx: *mut IniCtx, input_str: *const u8, expected_str_cnt: u32, expected_hex_cnt: u32, out_array: *mut u32, out_cap: u32, io_count: *mut u32) -> u8` (`argc = 7`, **`GT4 = Yes`**, `preserve_rax = 0`) |

#### Global RVAs (`target-binary-fact`)

| RVA | Section | Width / Value | Role |
|---|---|---|---|
| `0xc76e70` | `INIT` | C-string `"Strings\0"` | Section name passed to `0xc244b4`. |
| `0xc76e80` | `INIT` | C-string `".}\0"` | Delimiter set passed to `strchr` (`0x500fc0`). |
| `0xe65c18` | `.data` | `u32` (init `0x34` = 52) | Number of canonical string entries in lookup table. |
| `0xe65c28` | `.data` | `*const *const u8` (`u64`) | Pointer to array of `u32[0xe65c18]` NUL-terminated ASCII strings. |

#### Callees & Exact Signatures

| RVA | Invocation | Arity & Role |
|---|---|---|
| `0x500fc0` | `nb_fast_strchr` | 2: `(s: *const u8, ch: i32) -> *const u8` (`strchr`) |
| `0xb800f0` | `nb_fast_sub_140b800f0` | 3: `(flags: u64 = 0x100, bytes: usize, tag: u32 = 0x74694d45 /* 'EMit' */) -> *mut u8` |
| `0xb80870` | `CALL_VA` | 2: `(ptr: *mut u8, tag: u32 = 0x74694d45 /* 'EMit' */) -> ()` |
| `0xc244b4` | `nb_fast_sub_140c244b4` | **5**: `(ini_ctx, section: *const u8, key: *const u8, _unused_r9: u64, out_idx: *mut u32 = NULL) -> *const u8` (`NT-BATCH89-0032`) |
| `0xa6fc70` | `nb_fast_RtlCharToInteger` | 3: `(s: *const u8, base: u32 = 16, out_val: *mut u32) -> NTSTATUS` |

#### Control Flow, Arithmetic & Return Semantics

1. Reads `base_idx = *io_count`. If `out_array == NULL`, returns `0`.
2. Runs a 4-state FSM (`state = 0`, `str_cnt = 0`, `hex_cnt = 0`, `failed = 0`, `p = input_str`) while `failed == 0`:
   - **State `0`:** Requires `*p == '{'` (`0x7b`); sets `state = 1, p += 1`; else `failed = 1`.
   - **State `1`:**
     - If `*p == '}'` (`0x7d`): sets `state = 3, p += 1`; continues.
     - Validates `str_cnt <= expected_str_cnt`, `hex_cnt <= expected_hex_cnt`, and `write_idx = base_idx.wrapping_add(str_cnt).wrapping_add(hex_cnt) < out_cap`; otherwise sets `failed = 1` and exits loop.
     - Scans `tok_start = p` advancing `p` while `*p != 0 && strchr(".}", *p as i8 as i32) == NULL`.
     - Computes `tok_len = p - tok_start`, `alloc_len = tok_len + 1`. If `alloc_len == 0`, sets `failed = 1`.
     - Allocates `tok_buf = ExAllocatePool2(0x100, alloc_len, 'EMit')`; if `NULL`, sets `failed = 1`.
     - Copies `tok_len` bytes into `tok_buf` with NUL terminator (`alloc_len > 0x7fffffff` or `tok_len > 0x7ffffffe` sets `failed = 1` without freeing `tok_buf`).
     - **If `str_cnt < expected_str_cnt`:** Calls `resolved = 0xc244b4(ini_ctx, "Strings", tok_buf, _, NULL)`. If `NULL`, sets `failed = 1`. Otherwise linearly searches `idx` in `0..u32[0xe65c18]` comparing `u64[0xe65c28][idx]` against `resolved` via exact byte-wise `strcmp`; on match writes `out_array[base_idx + str_cnt] = idx`, increments `str_cnt`, sets `state = 2`; if not found sets `failed = 1`.
     - **Else (`str_cnt >= expected_str_cnt`):** Calls `st = RtlCharToInteger(tok_buf, 16, &val)`. If `(st as i32) < 0`, sets `failed = 1`; else increments `hex_cnt`, writes `out_array[write_idx] = val`, sets `state = 2`.
     - Frees `ExFreePoolWithTag(tok_buf, 'EMit')`.
   - **State `2`:** If `*p == '.'` (`0x2e`), `state = 1, p += 1`; else if `*p == '}'` (`0x7d`), `state = 3, p += 1`; else `failed = 1`.
   - **State `3`:** Requires `*p == 0 && str_cnt == expected_str_cnt && hex_cnt == expected_hex_cnt`; on match stores `*io_count = base_idx + str_cnt + hex_cnt` and exits loop with `failed = 0`; else sets `failed = 1`.
3. Returns `(failed == 0) as u8`.

#### Quirks
- **`QUIRK-B95-005` (Trailing dot accepted):** Input like `"{Tok.}"` transitions `state 2 --'.'--> state 1 --'}'--> state 3`, succeeding when token counts match.
- **`QUIRK-B95-006` (Empty braces bypass capacity check):** `"{}"` with `(expected_str_cnt=0, expected_hex_cnt=0)` transitions directly from state 1 to state 3 before testing `write_idx < out_cap`, succeeding even when `*io_count >= out_cap`.

#### Concrete Test Vectors
- **TV-07A (1 string token + 2 hex tokens):** `input_str = "{K1.1A.FF}"`, `expected_str_cnt = 1`, `expected_hex_cnt = 2`, `*io_count = 1`, `out_cap = 4`. Suppose `0xc244b4(..., "K1")` returns `"Alpha"` which is at index `7` in `0xe65c28`. Result: `out_array[1..4] = [7, 0x1A, 0xFF]`, `*io_count = 4`, returns `1`.
- **TV-07B (Trailing junk after `}`):** `input_str = "{1A}x"`, `(0, 1)` -> state 3 sees `'x' != 0`, `*io_count` unchanged, returns `0`.
- **TV-07C (Capacity overflow):** `input_str = "{1A.2B}"`, `(0, 2)`, `*io_count = 0`, `out_cap = 1` -> first token written to `out_array[0] = 0x1A`, second token fails `write_idx (1) >= out_cap (1)`, `*io_count` stays `0`, returns `0`.

---

### `NT-BATCH95-0008` — `sub_1405e9cac` (Classic NT Heap Segment Initializer — `RtlpInitializeHeapSegment`)

| Attribute | Value |
|---|---|
| RVA / Size / Section | `0x5e9cac..0x5e9f8a`, **734 B `.pdata`**, 733 B `nat`, `.text` |
| Signature | `fn(heap: *mut RtlHeap, segment: *mut HeapSegment, header_size: usize, _unused_r9: u64, seg_flags: u32, base_addr: u64, commit_end: u64, reserve_end: u64) -> u8` (`argc = 8`, **`GT4 = Yes`**, `preserve_rax = 0`) |
| Global RVAs | None |

#### Exact Struct Byte Offsets & Widths

- **`RtlHeap` (`arg1`):**
  - `+0x7c` (`u32`): `EncodeFlagMask` (non-zero enables segment `HEAP_ENTRY` XOR encoding).
  - `+0x88` (`u32`): `EncodingKey0` (XORed into `u32[segment + 0x08]`).
  - `+0x8c` (`u16`): `EncodingKey4` (stored at `segment + 0x0c` and XORed into `first_entry + 0x0c`).
  - `+0x120` (`LIST_ENTRY`, 16 B): `SegmentList` (`+0x120: Flink`, `+0x128: Blink`).
  - `+0x178` (address passed to `0x45834c`): commit-accounting sub-structure.
  - `+0x238` (`u64`): reserved memory counter 1 (`+= num_pages << 12`).
  - `+0x240` (`u64`): reserved memory counter 2 (read before commit check, `+= num_pages << 12`).
  - `+0x260` (`u32`): `SegmentCount` (incremented on success).
  - `+0x280` (`u32`): `CommitFailureCount` (incremented when commit gate or `ZwAllocateVirtualMemory` fails).
  - `+0x2a0` (`u64`): base memory offset subtracted from `u64[heap + 0x240]` for `0x45834c`.
- **`HeapSegment` (`arg2`):**
  - `+0x08` (`u16`): `Entry.Size` = `(aligned_hdr >> 4) as u16`.
  - `+0x0a` (`u8`): `Entry.Flags` = `1`.
  - `+0x0b` (`u8`): `Entry.SmallTagIndex` = `0` (then `b[+0x08] ^ b[+0x09] ^ b[+0x0a]` if encoded).
  - `+0x0c` (`u16`): `Entry.PreviousSize` = `heap.u16[+0x8c]`.
  - `+0x0e` (`u8`): `Entry.SegmentOffset` = `(segment != heap) as u8`.
  - `+0x0f` (`u8`): `Entry.UnusedBytes` = `1`.
  - `+0x10` (`u32`): `SegmentSignature` = `0xFFEEFFEE`.
  - `+0x14` (`u32`): `SegmentFlags` = `seg_flags` (`arg5`).
  - `+0x18` (`LIST_ENTRY`, 16 B): `SegmentListEntry` (inserted at tail of `heap + 0x120`).
  - `+0x28` (`*mut RtlHeap`): `Heap` = `heap`.
  - `+0x30` (`u64`): `BaseAddress` = `base_addr`.
  - `+0x38` (`u32`): `NumberOfPages` = `num_pages as u32`.
  - `+0x40` (`*mut HeapEntry`): `FirstEntry` = `segment + aligned_hdr`.
  - `+0x48` (`u64`): `LastValidEntry` = `base_addr + ((num_pages as u32) << 12)`.
  - `+0x50` (`u32`): `NumberOfUnCommittedPages` = `0`.
  - `+0x60` (`LIST_ENTRY`, 16 B): `UCRSegmentList` (self-linked empty list).
- **`HeapEntry` (`first_entry = segment + aligned_hdr`):** `+0x0c` (`u16`): `u16[segment+0x08] ^ heap.u16[+0x8c]`; `+0x0e` (`u8`): `if segment == heap { 0 } else { ((aligned_hdr >> 16) + 1) as u8 }`.

#### Callees & Exact Signatures

| RVA | Invocation | Arity & Role |
|---|---|---|
| `0x45834c` | `CALL_VA` | 4: `(commit_size: u64, avail_delta: u64, heap, &heap.f178) -> u32` (commit limit gate) |
| `0x6aa110` | `CALL_VA` | **6**: `(proc: u64 = u64::MAX, base_io: *mut u64, zero_bits: usize = 0, size_io: *mut u64, alloc_type: u32 = 0x1000, protect: u32 = 4) -> NTSTATUS` (`ZwAllocateVirtualMemory`) |
| `0x2d1c8c` | `CALL_VA` | **6**: `(code: u32, p2: u64, p3: u64, p4: u64, p5: u64, p6: u64) -> ()` (`RtlpLogHeapFailure`) |
| `0x5e8ae0` | `CALL_VA` | **6**: `(heap, segment, last_commit_va: u64, uncommitted_bytes: u32, first_entry, out_ucr: *mut u64) -> ()` |
| `0x5e9f90` | `CALL_VA` | 3: `(heap, first_entry, ucr_ptr: u64) -> ()` |

#### Control Flow, Arithmetic & Return Semantics

1. Computes `span = reserve_end.wrapping_sub(base_addr)`. If `span > 0xFFFFF000` (unsigned), returns `0`.
2. Computes `num_pages = (span as i64) / 0x1000`, `aligned_hdr = (header_size.wrapping_add(0xf)) & !0xf`, `granules = (aligned_hdr as i64) >> 4`, `first_entry = segment + aligned_hdr`.
3. **Initial Commit Check (`first_entry + 0x50`):**
   - If `first_entry + 0x50 >= commit_end` (unsigned):
     - If `first_entry + 0x50 >= reserve_end` (unsigned): returns `0`.
     - `commit_sz = ((first_entry.wrapping_sub(commit_end)).wrapping_add(0x100f)) & !0xfff`.
     - Calls `0x45834c(commit_sz, heap.u64[+0x240].wrapping_sub(heap.u64[+0x2a0]), heap, heap + 0x178)`. If `0`, increments `heap.u32[+0x280]` and returns `0`.
     - Calls `st = ZwAllocateVirtualMemory(u64::MAX, &mut commit_end, 0, &mut commit_sz, 0x1000, 4)`. If `(st as i32) < 0`, increments `heap.u32[+0x280]` and returns `0`.
     - Updates `commit_end = commit_end.wrapping_add(commit_sz)`.
4. Computes `uncommitted_pages = ((reserve_end.wrapping_sub(commit_end)) as i64) / 0x1000`.
5. Populates all `HeapSegment` fields, adds `span_bytes = ((num_pages as u32) << 12) as u64` to both `heap.u64[+0x240]` and `heap.u64[+0x238]`, initializes `UCRSegmentList` empty, sets `first_entry+0x0c = granules ^ heap.u16[+0x8c]`.
6. Computes `seg_off`: if `segment == heap`, `0`; else `v = (aligned_hdr >> 16) + 1`, logging `0x2d1c8c(3, heap, first_entry, segment, 0, 0)` if `v >= 0xfe`, then storing `v as u8` into `first_entry + 0x0e`.
7. Calls `0x5e8ae0(heap, segment, commit_end.wrapping_sub(0x30), (uncommitted_pages as u32) << 12, first_entry, &mut out_ucr)`.
8. If `heap.EncodeFlagMask != 0`: computes XOR checksum `b[+0x08]^b[+0x09]^b[+0x0a]` into `segment+0x0b`, then XORs `u32[segment+0x08] ^= heap.EncodingKey0`.
9. If `out_ucr != 0`: calls `0x5e9f90(heap, first_entry, out_ucr)`.
10. Appends `segment + 0x18` to tail of `heap + 0x120`: if `u64[tail] != head`, calls `0x2d1c8c(0x0d, 0, head, 0, u64[tail], 0)` and skips list linkage; else links normally.
11. Increments `heap.u32[+0x260]` and returns `1`.

#### Concrete Test Vectors
- **TV-08A (Oversized span):** `base_addr = 0x100000`, `reserve_end = 0x1_0010_0000` (`span = 0x1_0000_0000 > 0xFFFFF000`) -> returns `0` immediately.
- **TV-08B (Already committed segment with encoding enabled):** `heap = 0x10000`, `segment = 0x20000`, `header_size = 0x78` (`aligned_hdr = 0x80`, `granules = 8`), `seg_flags = 2`, `base_addr = 0x20000`, `commit_end = 0x22000`, `reserve_end = 0x30000`, `heap.EncodeFlagMask = 1`, `heap.EncodingKey0 = 0x11223344`, `heap.EncodingKey4 = 0x5566`.
  - Pre-encode `segment[+0x08..+0x0c]` bytes: `[0x08, 0x00, 0x01, 0x08^0x00^0x01 = 0x09]` (`0x09010008`), XORed with `0x11223344` -> `u32[segment+0x08] = 0x1823334c`.
  - `segment+0x10 = 0xFFEEFFEE`, `segment+0x38 = 0x10`, `segment+0x40 = 0x20080`, `segment+0x48 = 0x30000`, `first_entry+0x0c = 0x556e`, `first_entry+0x0e = 1`, `0x5e8ae0` receives `last_commit_va = 0x21fd0` and `uncommitted_bytes = 0xe000`, returns `1`.

---

### `NT-BATCH95-0009` — `sub_14081da9c` (PE Resource Version-Block Locator — `AslpFileGetVersionBlockFromResourceDirectory`)

| Attribute | Value |
|---|---|
| RVA / Size / Section | `0x81da9c..0x81dd5b`, **703 B `.pdata`**, 702 B `nat`, `PAGE` |
| Signature | `fn(out_ver_block: *mut *const u8, out_ver_size: *mut u64, rsrc_dir: *const ImageResourceDirectory, file_ctx: *const AslFileMapping) -> NTSTATUS` (`argc = 4`, `GT4 = No`, `preserve_rax = 0`) |

#### Global RVAs (`.rdata` diagnostic strings, `target-binary-fact`)

| RVA | String Prefix | Logged Line(s) (`r8d`) |
|---|---|---|
| `0x3fa38` | `"AslpFileGetVersionBlockFromResourceDirectory"` | Function-name `rdx` arg to `0x943e5c` on all errors. |
| `0x3fa60` | `"Found resource directory..."` (entry OOB) | `0x8dc`, `0x901`, `0x916` |
| `0x3fa08` | `"Found resource directory..."` (subdir OOB) | `0x8f7`, `0x90c` |
| `0x404f8` | `"Found resource data entr..."` | `0x924` |
| `0x3fac0` | `"AslpFileGetImageNtHeader..."` (5-arg log with `st`) | `0x92e` |
| `0x404c0` | `"Found version block root..."` (mapped-file OOB) | `0x934` |
| `0x40480` | `"Found version block root..."` (`0x26` vs `rsrc_size`) | `0x93a` |
| `0x40450` | `"Found version block with..."` (`wLength` vs `rsrc_size`) | `0x93f` |

#### Exact Struct Byte Offsets & Widths

- **`AslFileMapping` (`arg4`):** `+0x08` (sub-struct passed by address `&file_ctx+0x08` to `0x81ee38`); `+0x20` (`u64` `base_addr`); `+0x28` (`u64` `view_size`).
- **`ImageResourceDirectory` (`arg3` and subdirectories, `0x10` B header):** `+0x0c` (`u16` `NumberOfNamedEntries`); `+0x0e` (`u16` `NumberOfIdEntries`); `+0x10..` array of 8-byte `ImageResourceDirectoryEntry` (`+0x00: u16 Id`, `+0x04: u32 OffsetToData` [bit 31 = `1` means subdirectory]).
- **`ImageResourceDataEntry` (`0x10` B):** `+0x00` (`u32` `OffsetToData` RVA); `+0x04` (`u32` `Size`).
- **Version Block Header (`ver_block`, min `0x26` B):** `+0x00` (`u16` `wLength`).

#### Callees & Exact Signatures

| RVA | Invocation | Arity & Role |
|---|---|---|
| `0x69a4c8` | `CALL_VA` | 4: `(ptr: u64, size: u64, region_base: u64, region_size: u64) -> u8` (bounds check; note LTCG register reuse in binary — pass all 4 args explicitly!) |
| `0x69a588` | `CALL_VA` | 0: `() -> u32` (WIL feature flag enabling extra `data_entry.Size` bounds checks) |
| `0x81cf24` | `CALL_VA` | 2: `(out_nt_hdr: *mut u64, file_ctx) -> NTSTATUS` (`AslpFileGetImageNtHeader`) |
| `0x81ee38` | `CALL_VA` | 3: `(nt_hdr: u64, file_info_ptr: u64, rva: u32) -> u64` (translates RVA to mapped VA) |
| `0x943e5c` | `CALL_VA` | 4 or **5** (varargs): `(level: u32 = 1, fn_name: u64, line: u32, fmt: u64, [opt_status: u32]) -> ()` |

#### Control Flow, Arithmetic & Return Semantics

1. Reads `base_addr = file_ctx.u64[+0x20]`, `view_size = file_ctx.u64[+0x28]`, `num_named = rsrc_dir.u16[+0x0c]`, `num_id = rsrc_dir.u16[+0x0e]`. Sets `entry = rsrc_dir + 0x10 + num_named * 8`.
2. **Level 1 (`RT_VERSION == 0x10` search):** Loops `i` in `0..num_id`: checks `0x69a4c8(entry, 8, base_addr, view_size)` (failing with log line `0x8dc` and `0xC000022E`); breaks if `u16[entry] == 0x10`; else `entry += 8`. If not found (`i == num_id`), returns `0xC0000089`.
3. **Level 2 (optional subdir):** If `u32[entry + 0x04]` has bit 31 set: `dir2 = rsrc_dir + (off & 0x7FFFFFFF)`, validates `0x10` B (line `0x8f7`), returns `0xC0000089` if `dir2.num_id == 0 && dir2.num_named == 0`, selects first entry `entry = dir2 + 0x10`, validates `8` B (line `0x901`). Else jumps to step 5.
4. **Level 3 (optional subdir):** If `u32[entry + 0x04]` has bit 31 set: `dir3 = rsrc_dir + (off & 0x7FFFFFFF)`, validates `0x10` B (line `0x90c`), returns `0xC0000089` if `dir3.num_id == 0 && dir3.num_named == 0`, selects first entry `entry = dir3 + 0x10`, validates `8` B (line `0x916`).
5. **Data Entry & RVA Translation:** `data_entry = rsrc_dir + u32[entry + 0x04]` (unmasked). Validates `0x10` B at `data_entry` (line `0x924`). Calls `st = 0x81cf24(&mut nt_hdr, file_ctx)`: if `(st as i32) < 0`, logs 5-arg error (line `0x92e`, `VA(0x3fac0)`, `st`) and returns `st`. Validates `8` B at `nt_hdr`: on failure logs 5-arg error (line `0x92e`, `VA(0x3fac0)`, `0xC000022E`) and returns `0xC000022E`.
6. Calls `ver_block = 0x81ee38(nt_hdr, file_ctx + 0x08, u32[data_entry])`. Validates `0x26` B at `ver_block` inside `(base_addr, view_size)` (line `0x934`).
7. If `0x69a588() != 0`: validates `0x26` B at `ver_block` inside `(ver_block, u32[data_entry + 0x04])` (line `0x93a`), then validates `u16[ver_block]` B at `ver_block` inside `(ver_block, u32[data_entry + 0x04])` (line `0x93f`).
8. Writes `*out_ver_block = ver_block`, `*out_ver_size = u16[ver_block] as u64`, returns `0`.

#### Quirks
- **`QUIRK-B95-007` (Unmasked 3rd-level `OffsetToData`):** Step 5 adds the raw `u32[entry + 0x04]` without masking bit 31; a malformed 4-level resource tree will compute an out-of-range pointer caught by the `0x10`-byte bounds check at line `0x924`.

#### Concrete Test Vectors
- **TV-09A (Missing `RT_VERSION`):** Root has `num_named = 1`, `num_id = 2` with IDs `{1, 3}` -> returns `0xC0000089`, `out_ver_block` and `out_ver_size` untouched.
- **TV-09B (3-level valid `RT_VERSION`, feature enabled):** Root ID `16` -> subdir2 (`0x8000_0040`) -> subdir3 (`0x8000_0060`) -> data entry (`0x80`) with `RVA = 0x2000`, `Size = 0x100`; `0x81ee38` returns `ver_block` with `u16[ver_block] = 0x90`, `0x69a588()` returns `1` -> all checks pass, `*out_ver_block = ver_block`, `*out_ver_size = 0x90`, returns `0`.
- **TV-09C (Truncated `wLength > data_entry.Size`, feature enabled):** Same as TV-09B except `u16[ver_block] = 0x120 > 0x100` -> `0x69a4c8(ver_block, 0x120, ver_block, 0x100)` returns `0`, logs line `0x93f` with `0x40450`, returns `0xC000022E`.
