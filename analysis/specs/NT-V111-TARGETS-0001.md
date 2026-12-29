# NT-V111-TARGETS-0001 — Clean-Room Behavioral Specifications (`v111` `smp=4` Stack & Bloat Targets)

| Field | Value |
|---|---|
| Spec ID | `NT-V111-TARGETS-0001` (items `NT-V111-0001`..`NT-V111-0004`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct PE/unwind/DVRT audit + machine-code behavior analysis; `official` noted for WDK-documented `FsRtlQueryKernelEaFile` and FIPS 180-4 SHA-256; prose, tables, and state transitions only — zero pseudocode or disassembly) |
| Context | `v111` `smp=4` `BugCheck 0x7f(8)` overflowing stack frames (`0xa183c0`, `0x907eb0`) + top code-bloat routines (`0x51c79c`, `0x521d04`) |

> [!NOTE]
> All 4 targets have **zero base `.reloc` overlaps** and **zero DVRT hits** (`sym=3`, `sym=4`, `sym=5`, `sym=7` function overrides, and all `movabs` dynamic-relocation groups checked).

---

## 1. Summary Matrix & Recommended Rewrite Order

| Order | Spec ID | RVA | Name | Sec / Chunks / Code Size | Native Frame / Ours / Delta | `argc` | Flags | SEH / `/GS` | DVRT (`sym=7`/`movabs`) / Reloc | Callers | Callees | Rewrite Verdict (`batch54.blood`) |
|---:|---|---|---|---|---:|---:|---|---|---|---|---:|---|
| **#1** | `NT-V111-0003` | `0x51c79c` | `sub_14051c79c` *(SHA-256 NI block loop)* | `.text` / 1 / **955 B** | `104 B` nat *(ours `6,748 B`, `7.07x`, `+5,794 B`)* | **4** | none | None / No | `0 / 0` / `0` | 1 | **0** | **Trivial / Highest bloat win** — pure scalar FIPS 180-4 SHA-256 loop needs zero inline asm, zero XMM, zero callees |
| **#2** | `NT-V111-0004` | `0x521d04` | `sub_140521d04` *(8-way AVX2 SHA-256)* | `.text` / 1 / **2,496 B** | `648 B` nat *(ours `7,465 B`, `2.99x`, `+4,970 B`)* | **4** | none | None / No | `0 / 0` / `0` | 1 | **0** | **Easy / Huge bloat win** — reuse #1's scalar SHA-256 helper with aliasing-safe lane skipping; zero inline asm, zero YMM |
| **#3** | `NT-V111-0002` | `0x907eb0` | `sub_140907eb0` *(VA range partition selector)* | `PAGE` / 2 / **1,178 B** | `184 B` nat / `472 B` ours (`+288 B`) | **10** | **`GT4`** | None / No | `0 / 0` / `0` | **8** | **3** | **Clean & high stack win** — zero globals, zero SEH, 3 callees (`call_va9`, `call_va8`/`call_va7`, `call_va2`), `gs:[0x188]` |
| **#4** | `NT-V111-0001` | `0xa183c0` | `FsRtlQueryKernelEaFile` | `PAGE` / 1 / **547 B** | `104 B` nat / `416 B` ours (`+312 B`) | **9** | **`GT4`** | **`__C_specific_handler` `__finally`** / No | `0 / 0` / `0` | 1 | **8** *(2 in manifest)* | **Feasible w/ SEH caveat** — straightforward IRP send/wait/cleanup, but lacks `__finally` unwind handler if driver throws |

*(Note: `.pdata` end−start spans are `547 B`, `1,178 B`, `955 B`, and `2,496 B` — 1 byte above the prompt's values due to trailing `int3` padding byte on the terminal instruction.)*

---

## 2. `NT-V111-0001` — `0xa183c0` (`FsRtlQueryKernelEaFile`)

- **Evidence class:** `official` (WDK `ntifs.h` exported contract) + `decompiler-derived` (exact internal IRP/wait/termination paths).
- **Section / chunks / code size:** `PAGE`, 1 chunk `[0xa183c0..0xa185e3)`, **547 B** (incl. 1 B trailing pad).
- **Stack frame / SEH / `/GS`:** Native frame **104 B** (`push r15` + `sub rsp, 0x60`; 4 nonvol regs saved in home space; `416 B` ours = `+312 B`). No `/GS` cookie. Uses `__C_specific_handler` (`0x4fcee0`) with 1 scope entry (`[0xa18408..0xa185a3)`) targeting a `__finally` termination handler at `0xb0a056` (no `try/except` filter).
- **DVRT / Relocs:** `0` `sym=7`, `0` `movabs`, `0` other DVRT, `0` base `.reloc` overlaps.
- **Callers:** 1 direct (`PAGE` `0xa18093`), plus exported as `FsRtlQueryKernelEaFile`.
- **Win64 signature (`_NB_FAST_ARGC_GT4` required; no `_NB_FAST_RETADDR`, no `preserve_rax`):**
  `FsRtlQueryKernelEaFile(file_object: u64, return_buffer: u64, length: u32, return_single_entry: u8, ea_list: u64, ea_list_length: u32, ea_index: *const u32, restart_scan: u8, length_returned: *mut u32) -> i32`
  - Stack args (`entry_rsp = rsp + 0x68`): `ea_list` (`+0x28`), `ea_list_length` (`+0x30`), `ea_index` (`+0x38`), `restart_scan` (`+0x40`), `length_returned` (`+0x48`).
- **Globals:** None (reads current `ETHREAD` via `gs:[0x188]`).
- **Callees & callback targets (8):**

| RVA | Name | Manifest (`/tmp/pn_fast496/manifest.tsv`) | Role / Signature |
|---|---|---|---|
| `0x413860` | `KeInitializeEvent` | **YES** (`nb_fast_KeInitializeEvent`, `ke_more.blood`) | `(event: *mut KEVENT, type: u32, state: u8)` |
| `0x2b21d0` | `IofCallDriver` | **YES** (`nb_fast_IofCallDriver`, `batch21.blood`) | `(device_obj: u64, irp: u64) -> i32` |
| `0x2b1e40` | `IoGetRelatedDeviceObject` | no | `(file_object: u64) -> u64` |
| `0x210d10` | `IoAllocateIrpEx` | no | `(device_obj: u64, stack_size: u8, charge_quota: u8) -> u64` |
| `0x217eb0` | `KeWaitForSingleObject` | no | `(obj: u64, reason: u32, mode: u32, alertable: u8, timeout: u64) -> i32` |
| `0x288e00` | `IoCancelIrp` | no | `(irp: u64) -> u8` |
| `0x306b80` | `IoFreeIrp` | no | `(irp: u64)` |
| `0x715c04` | `sub_140715c04` *(MDL chain unlock + free)* | no | `(mdl: u64)` — loops `mdl->Next`, calls `MmUnlockPages` (`0x20d310`) if `MdlFlags & 0x2`, then `IoFreeMdl` (`0x20d7c0`) |
| `0x48b0f0` *(addr taken)* | completion routine | no | Calls `KeSetEvent` (`0x25b3e0`) on `context` (`&event`), returns `STATUS_MORE_PROCESSING_REQUIRED` (`0xC0000016`) |

**Behavioral contract & state transitions:**
1. Zero a local 24-byte `KEVENT` and initialize it as `NotificationEvent` (`0`), unsignaled (`0`), via `KeInitializeEvent`. Initialize tracked `irp = 0`.
2. **Closed/bit-11 guard:** Read `u32` `file_object[+0x50]` (`Flags`). If bit 11 (`0x800`) is set, return `STATUS_INVALID_DEVICE_REQUEST` (`0xC0000010`) without touching `*length_returned`.
3. Resolve `dev = IoGetRelatedDeviceObject(file_object)`. Allocate `irp = IoAllocateIrpEx(dev, *(u8*)(dev + 0x4c), 0)`. If `irp == 0`, return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`) without touching `*length_returned`.
4. Populate `IRP` and next `IO_STACK_LOCATION` (`sp = *(u64*)(irp + 0xb8) - 0x48`):
   - `irp[+0x10]` (`Flags`) = `4`; `irp[+0x40]` (`RequestorMode`) = `0`; `irp[+0x70]` (`UserBuffer`) = `return_buffer`; `irp[+0x98]` (`Tail.Overlay.Thread`) = `gs:[0x188]`.
   - `sp[+0x00]` (`MajorFunction`) = `0x07` (`IRP_MJ_QUERY_EA`); `sp[+0x08]` = `length` (`u32`); `sp[+0x10]` = `ea_list` (`u64`); `sp[+0x18]` = `ea_list_length` (`u32`).
   - `sp[+0x20]` (`EaIndex`): if `ea_index != 0`, copy `*ea_index` and set flag bit `0x04` in `sp[+0x02]`; else zero `sp[+0x20]`.
   - `sp[+0x02]` (`Flags`): set bit `0x01` if `restart_scan != 0`; set bit `0x02` if `return_single_entry != 0`.
   - `sp[+0x30]` (`FileObject`) = `file_object`.
   - `sp[+0x38]` (`CompletionRoutine`) = `nt_base + 0x48b0f0`; `sp[+0x40]` (`Context`) = `&event`; `sp[+0x03]` (`Control`) = `0xE0` (invoke on success, error, and cancel).
5. Call `st = IofCallDriver(dev, irp)`.
6. **If `st == STATUS_PENDING` (`0x103`):**
   - Loop calling `ws = KeWaitForSingleObject(&event, 0, 0, 1, 0)` (alertable).
   - If `ws == STATUS_ALERTED` (`0x101`): check `*(u32*)(gs:[0x188] + 0x5a0) & 1`; if clear, continue looping; if set, proceed to cancel.
   - If `ws == STATUS_THREAD_IS_TERMINATING` (`0xC000004B`) (or alert+bit set): call `IoCancelIrp(irp)` and perform non-alertable `KeWaitForSingleObject(&event, 0, 0, 0, 0)`.
7. **Completion readout:** Set `result = *(i32*)(irp + 0x30)` (`IoStatus.Status`) and `*length_returned = *(u32*)(irp + 0x38)` (`IoStatus.Information` low 32 bits).
8. **Cleanup (also mirrored by `__finally` `0xb0a056` on unwind):** If `irp != 0`: if `*(u64*)(irp + 0x08)` (`MdlAddress`) != 0, call `sub_140715c04(mdl)` and store `0` to `irp[+0x08]`; then call `IoFreeIrp(irp)`.
9. Return `result`.

- **Feasibility verdict (`batch54.blood`):** **Feasible with SEH caveat.** Uses only `Hal.call_va1..3`, `Hal.call_va5`, `Hal.gs_load_u64`, `Hal.buf_ptr`, `Hal.raw_load/store_*` (all already present in `exports.blood`). Does not need any new `Hal` primitive. **Caveat:** the stock `__finally` handler `0xb0a056` only frees the allocated IRP/MDL chain if an exception unwinds out of `IoGetRelatedDeviceObject` / `IofCallDriver` / `KeWaitForSingleObject`; a pure-Blood wrapper cannot register a Windows `__C_specific_handler` frame, so an exception escaping those callees would leak the IRP/MDL. Verify whether `FsRtlQueryKernelEaFile` callers depend on exception unwinding before deploying.

---

## 3. `NT-V111-0002` — `0x907eb0` (`sub_140907eb0`, VA Range Partition Selector & Allocator Dispatch)

- **Evidence class:** `decompiler-derived`.
- **Section / chunks / code size:** `PAGE`, 2 chunks (`[0x907eb0..0x9082b9)` `1,033 B` + `[0xb1873a..0xb187cb)` `145 B`), **1,178 B** (incl. 1 B trailing pad).
- **Stack frame / SEH / `/GS`:** Native frame **184 B** (7 pushes + `sub rsp, 0x80`; `472 B` ours = `+288 B`). No SEH, no `/GS` cookie.
- **DVRT / Relocs:** `0` `sym=7`, `0` `movabs`, `0` other DVRT, `0` base `.reloc` overlaps.
- **Callers:** **8 direct** (`PAGE`: `0x8060b0`, `0x906989`, `0x907386`, `0x931f9f`, `0x97900d`, `0x979e9a`, `0x97a692`, `0xb24b65`).
- **Win64 signature (`_NB_FAST_ARGC_GT4` required; no `_NB_FAST_RETADDR`, no `preserve_rax`):**
  `sub_140907eb0(alloc_type: u32, low_addr: u64, high_addr: u64, region_size: u64, alignment: u64, zero_bits_or_ctx: u64, flags: u32, page_flags: u32, out_partition: *mut u64, out_base: *mut u64) -> i32`
  - Stack args (`entry_rsp = rsp + 0xB8`): `alignment` (`+0x28`), `zero_bits_or_ctx` (`+0x30`), `flags` (`+0x38`), `page_flags` (`+0x40`), `out_partition` (`+0x48`), `out_base` (`+0x50`).
- **Globals:** None (reads `EPROCESS = *(u64*)(gs:[0x188] + 0xb8)`; fields used: `+0x1f4` flags bit `0x200000`, `+0x368` `max_addr`, `+0x410` partition table base with array starting at `+0x300` and element stride `0x48`, `+0x558` top-down search tree root).
- **Callees (3, none in `manifest.tsv`):**

| RVA | Role | Win64 `argc` & Args |
|---|---|---|
| `0x9082c0` | Bottom-up VA range search | **9 args** (`Hal.call_va9` exists!): `(partition, region_size, alignment, zero_bits_or_ctx, low_addr, high_addr, flags, out_base, &mut used_fallback) -> i32` |
| `0x908a20` | Top-down VA range search | **7 args** *(no `call_va7` in `exports.blood`; use `call_va8` with trailing `0` or add `call_va7`)*: `(eprocess+0x558, region_size, alignment, zero_bits_or_ctx, search_lo, cap, out_base) -> i32` |
| `0x909dd4` | Lazy partition-2 initializer | **2 args** (`Hal.call_va2`): `(partition, 1u32) -> i32` |

**Behavioral contract & state transitions:**
1. Zero `*out_partition = 0` and `*out_base = 0`. Initialize local `used_fallback: u32 = 0`, `upgraded = 0`, `orig_alignment = alignment`.
2. Read `eprocess = *(u64*)(gs:[0x188] + 0xb8)`. Set `top_down = (alloc_type & 0x10_0000) != 0 || (*(u32*)(eprocess + 0x1f4) & 0x20_0000) != 0`.
3. **Select partition `part = *(u64*)(eprocess + 0x410) + 0x300 + idx * 0x48`:**
   - Let `max_addr = *(u64*)(eprocess + 0x368)`.
   - Default `idx = 1`.
   - If `max_addr <= 0x1_0000_0000` and `high_addr > max_addr - 1`, set `idx = 2`.
   - Else if `(page_flags as i32) >= 0 && !top_down && high_addr < max_addr - 1`:
     - Default `idx = 0` on this sub-branch.
     - If `max_addr > 0x1_0000_0000`: examine `p2 = base + 0x90`:
       - If `*(u64*)(p2) == 1`: if `(low_addr >> 16) != 0 && (high_addr - low_addr + 1) >= 0x4000_0000`, initialize `p2[+0x28] = high_addr >> 16`, `p2[+0x30] = high_addr + 1`, `p2[+0x38] = (low_addr >> 16) << 16`, `p2[+0x40] = low_addr >> 16`, call `st_init = 0x909dd4(p2, 1)`, and set `idx = if st_init >= 0 { 2 } else { 0 }`.
       - Else if `low_addr >= *(u64*)(p2 + 0x38)`: set `idx = if (high_addr >> 16) <= *(u64*)(p2 + 0x28) { 2 } else { 0 }`.
4. **Alignment auto-upgrade:** Let `masked = alloc_type & 0x2040_0000`. If `masked != 0x2040_0000`:
   - If `(alloc_type & 0x2000_0000) != 0 && region_size >= 0x4000_0000 && alignment == 0x20_0000`: set `alignment = 0x4000_0000`, `upgraded = 1`.
   - Else if `(page_flags & 0x4) != 0 && masked == 0x40_0000`:
     - If `region_size >= 0x4000_0000 && (region_size & 0x3fff_ffff) == 0 && alignment < 0x4000_0000`: set `alignment = 0x4000_0000`, `upgraded = 1`.
     - Else if `region_size >= 0x20_0000 && (region_size & 0x1f_ffff) == 0 && alignment < 0x20_0000`: set `alignment = 0x20_0000`, `upgraded = 1`.
5. **Dispatch loop (with alignment-downgrade retry):**
   - If `!top_down`: call `st = 0x9082c0(part, region_size, alignment, zero_bits_or_ctx, low_addr, high_addr, flags, out_base, &mut used_fallback)`.
   - If `top_down`:
     - If `(high_addr - low_addr + 1) < region_size`, set `st = STATUS_NO_MEMORY` (`0xC0000017`).
     - Else compute `hi_plus1 = high_addr + 1`, `cap = min(hi_plus1, *(u64*)(part + 0x30))`, `step_gran = if *(u8*)(part + 0x40) == 0 { 1 } else { *(u8*)(part + 0x40) as u64 }`, `search_lo = max(*(u64*)(part + 0x38), low_addr)`.
     - Repeat: if `search_lo < high_addr && (high_addr - search_lo + 1) >= region_size`, call `st = 0x908a20(eprocess + 0x558, region_size, alignment, zero_bits_or_ctx, search_lo, cap, out_base)` (break on `st >= 0`); else `st = STATUS_NO_MEMORY`. On failure, if `cap != hi_plus1 && (flags & 0x2) == 0`, set `cap = hi_plus1` and continue; otherwise compute `new_lo = max(if (flags & 0x2) != 0 { step_gran << 16 } else { 0x10000 }, low_addr)` and break if `new_lo >= search_lo`, else set `search_lo = new_lo` and continue.
   - If `st < 0 && upgraded != 0`:
     - If `alignment == 0x4000_0000`, set `alignment = 0x20_0000` and repeat step 5.
     - Else if `alignment == 0x20_0000 && orig_alignment != 0x20_0000`, set `alignment = orig_alignment` and repeat step 5.
6. If `st >= 0 && alignment == 0x10000 && used_fallback != 0`, write `*out_partition = part`.
7. Return `st`.

- **Feasibility verdict (`batch54.blood`):** **Clean & high-leverage.** Zero globals, zero SEH, zero `/GS`, zero DVRT, 8 callers, saves `+288 B` per frame. All required `Hal` operations exist today (`call_va9`, `call_va8` with dummy arg7 or new `call_va7`, `call_va2`, `gs_load_u64`, `buf_ptr`, `raw_load/store_*`). Notice `used_fallback` needs only 1× `u64` stack buffer (`Hal.buf_ptr`).

---

## 4. `NT-V111-0003` — `0x51c79c` (`sub_14051c79c`, Single-Buffer SHA-256 NI Block Compression)

- **Evidence class:** `decompiler-derived` (exact ABI & ISA) + `official` (FIPS 180-4 SHA-256 compression function; constants at `.rdata` `0x1fa00..0x1fb00` verified exact match to SHA-256 `K[0..63]`).
- **Section / chunks / code size:** `.text`, 1 chunk `[0x51c79c..0x51cb57)`, **955 B** (incl. 1 B trailing pad); ours **`6,748 B`** (`7.07x` / **`+5,794 B` bloat**).
- **ISA used in stock:** SSE/SSSE3 + Intel SHA Extensions (`sha256rnds2`, `sha256msg1`, `sha256msg2`, `pshufb`, `pshufd`, `palignr`, `paddd`, `punpcklqdq`, `punpckhqdq`). **No AVX/YMM/ZMM.**
- **Stack frame / SEH / `/GS`:** Native frame **104 B** (`sub rsp, 0x68`; saves `xmm6..xmm11`). No SEH, no `/GS` cookie.
- **DVRT / Relocs:** `0` `sym=7`, `0` `movabs`, `0` other DVRT, `0` base `.reloc` overlaps.
- **Callers:** 1 direct (`.text` `0x51c72d`, wrapped by extended-state save/restore `0x49afdc` / equivalent).
- **Win64 signature (no `_NB_FAST_ARGC_GT4`, no `_NB_FAST_RETADDR`, no `preserve_rax`):**
  `sub_14051c79c(state: *mut [u32; 8], data: *const u8, len: u64, out_rem: *mut u64) -> void`
- **Globals:** Read-only `.rdata` constants only: `0x1fa00..0x1fb00` (FIPS 180-4 SHA-256 round constants `K[0..63]`), `0x1fb00..0x1fb10` (32-bit big-endian byte-swap mask).
- **Callees:** **None (0).**

**Behavioral contract & edge cases:**
1. Load the 8 host-endian (little-endian x64) `u32` chaining words `H[0..7]` from `state[0..32]`.
2. Compute `nblocks = len >> 6` and `rem = len & 0x3f`.
3. For each of the `nblocks` consecutive 64-byte blocks in `data`:
   - Parse 16 big-endian `u32` message words `W[0..15]`.
   - Expand `W[16..63]` and run the 64 standard FIPS 180-4 SHA-256 rounds using `K[0..63]` and wrapping 32-bit arithmetic.
   - Add working registers `(a..h)` back into `H[0..7]` (wrapping 32-bit).
4. Store `H[0..7]` back to `state[0..32]` (unchanged if `len < 64`).
5. Always store `rem` (`u64`) to `*out_rem` (including when `len < 64`).

- **Feasibility verdict (`batch54.blood`):** **Trivial / #1 best bloat rewrite.** A pure scalar Blood implementation using `@overflow(wrap)` and standard `u32` rotates/shifts is **100% bit-exact** to the SHA-NI implementation, requires **zero** inline asm / **zero** new `Hal` intrinsics / **zero** `sha256rnds2` intrinsics, does not touch `xmm6..xmm11`, works even if SHA-NI were absent, and should shrink `6,748 B` down to ~`400–800 B` (and remove LLVM vector spill bloat). Note: double-check performance if this path is hot — stock uses hardware SHA-NI (`~3-4x` faster per byte than scalar), though code-size parity and stack-safety win immediately; if throughput matters later, an optional `sha256rnds2` inline-asm intrinsic can be added as a separate optimization.

---

## 5. `NT-V111-0004` — `0x521d04` (`sub_140521d04`, 8-Way AVX2 Multi-Buffer SHA-256 Compression)

- **Evidence class:** `decompiler-derived` (exact ABI, lane-aliasing behavior, scratch bounds) + `official` (FIPS 180-4 SHA-256; constants at `.rdata` `0x1fa00..0x1fb00` verified exact match).
- **Section / chunks / code size:** `.text`, 1 chunk `[0x521d04..0x5226c4)`, **2,496 B** (incl. 1 B trailing pad); ours **`7,465 B`** (`2.99x` / **`+4,970 B` bloat**).
- **ISA used in stock:** AVX2 (`ymm` 8×32-bit lanes, `vpshufb`, `vperm2i128`, `vpunpck*`, `vpsrld`/`vpslld`, `vpxor`/`vpand`/`vpor`/`vpaddd`, `vbroadcastss`, `vzeroupper`). **No AVX-512/ZMM, no SHA-NI.**
- **Stack frame / SEH / `/GS`:** Native frame **648 B** (`push rbp` + `sub rsp, 0x280`; aligned `rbp`, saves `xmm6..xmm15`). No SEH, no `/GS` cookie.
- **DVRT / Relocs:** `0` `sym=7`, `0` `movabs`, `0` other DVRT, `0` base `.reloc` overlaps.
- **Callers:** 1 direct (`.text` `0x51dfeb`).
- **Win64 signature (no `_NB_FAST_ARGC_GT4`, no `_NB_FAST_RETADDR`, no `preserve_rax`):**
  `sub_140521d04(state_ptrs: *const [*mut [u32; 8]; 8], data_ptrs: *mut [*const u8; 8], len: u64, scratch: *mut u8) -> void`
- **Globals:** Read-only `.rdata` constants only: `0x1fa00..0x1fb00` (`K[0..63]`), `0x1fc00..0x1fc20` (256-bit big-endian byte-swap mask).
- **Callees:** **None (0).**

**Behavioral contract & critical aliasing edge case:**
1. Caller passes arrays of 8 stream-state pointers (`state_ptrs[0..7]`), 8 mutable data pointers (`data_ptrs[0..7]`), a shared byte length `len`, and a scratch buffer `scratch` (stock accesses up to `scratch + 0x8e0`, i.e., `0x900` bytes; caller does not consume `scratch` after return).
2. Let `nblocks = len >> 6`.
3. If `nblocks == 0` (`len < 64`), leave `data_ptrs[0..7]` and all `*state_ptrs[0..7]` unchanged and return.
4. For each lane `i` in `0..8`:
   - In the stock code, all 8 initial states are transposed into `scratch` before any block executes, and all 8 final states are written back in ascending lane order `0..7` (`last lane wins` if two entries in `state_ptrs` alias).
   - **CRITICAL:** Caller `0x51dfbd..0x51dfd5` intentionally **duplicates lane 0's `state_ptr` and `data_ptr`** into unused trailing lanes when fewer than 8 streams are active. A naive sequential loop over `i = 0..7` would compress lane 0's buffer multiple times into the same state and **corrupt the digest**.
   - **Exact aliasing-safe rule:** For each `i` in `0..8`:
     - Only compress lane `i` (running `nblocks` of FIPS 180-4 SHA-256 on `*state_ptrs[i]` with `data_ptrs[i]`, reusing the #1 scalar helper) **if no later lane `j > i` has `state_ptrs[j] == state_ptrs[i]`** (identical semantics to stock transpose+writeback even for arbitrary aliasing, with zero extra stack allocation).
     - Unconditionally advance `data_ptrs[i] += nblocks * 64` (each lane slot in `data_ptrs[0..7]` is updated once per call).
   - *(Note: stock writes `scratch[0x000..0x8ff]`; callers treat `scratch` as dead scratch after return.)*

- **Feasibility verdict (`batch54.blood`):** **Easy / #2 best bloat rewrite.** Sharing the scalar SHA-256 block helper from `NT-V111-0003` makes `0x521d04` a ~20-line wrapper with **zero** inline asm, **zero** AVX2 intrinsics, **zero** callees, and tiny stack footprint. As with `0x51c79c`, scalar execution trades throughput for dramatic code-size (`7,465 B` -> ~`250 B` wrapper sharing #1's helper) and frame-size reduction (`648 B` -> `< 160 B`).

---

## 6. Compatibility & Verification Checklist

- **Unit tests (`tests.blood`):**
  - `NT-V111-0003` (`0x51c79c`): NIST FIPS 180-4 SHA-256 test vectors (`""` / len `< 64` leaves state untouched & sets `*out_rem = len`; `"abc"` padded to 64 B; 2-block 112 B message; non-multiple-of-64 length verifying `*out_rem == len % 64`).
  - `NT-V111-0004` (`0x521d04`): 8 distinct streams matching single-stream SHA-256; **duplicate-lane padding test** (3 active streams + lanes `3..7` duplicating lane 0 `state_ptr` & `data_ptr`); `len < 64` no-op; verify all 8 `data_ptrs[i]` advance by `(len >> 6) * 64`.
- **QEMU boot / runtime verification (`v112`):**
  - Hook all 4 RVAs (`0x51c79c`, `0x521d04`, `0x907eb0`, `0xa183c0`), verify `BugCheck 0x7f(8)` disappears / frame sizes drop sharply (`0xa183c0` and `0x907eb0` are both `GT4`), and verify `.text` / `PAGE` code-size delta against `v111`.
  - Confirm `NT-V111-0001` (`FsRtlQueryKernelEaFile`) SEH-free behavior does not break any caller throwing exceptions through `IofCallDriver`.
