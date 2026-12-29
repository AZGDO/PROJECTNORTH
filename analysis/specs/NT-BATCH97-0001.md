# NT-BATCH97-0001 — Clean-Room Behavioral Specifications (XPRESS Huffman Standard Compression Engine, Software Licensing IPC Marshal/Dispatch, Configuration Manager Hive Refresh/Rollback, Kernel Integrity Context Decryption & Dispatch, Boot Driver Override Policy Lookup, Firmware/EFI Partition Path Translator, Shim Database Registry Value Matcher, AppCompat Environment Variable Resolver, and Driver Verifier Deadlock Detection Initializer)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH97-0001` (items `NT-BATCH97-0001`..`NT-BATCH97-0009`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Dossier source | `analysis/corpus/wave1/batch97.txt` (pre-audited wave-1 shard; 0 overlaps with `pn_fast1259`, `NT-BATCH89`, or `batch90..139`) |
| Primary evidence class | `decompiler-derived` (machine-code behavioral specification from pre-audited disassembly; `official` for WDK-documented `PARTITION_INFORMATION_EX`, `DRIVE_LAYOUT_INFORMATION_EX`, `OBJECT_ATTRIBUTES`, `IO_STATUS_BLOCK`, `UNICODE_STRING`, `KEY_VALUE_FULL_INFORMATION`, `LIST_ENTRY`, `ExAllocatePool2`, `ExFreePoolWithTag`, `ZwOpenFile`, `ZwDeviceIoControlFile`, `ZwClose`, `ZwQueryValueKey`, `[MS-XCA]` XPRESS Huffman format, and `[MS-ERREF]` `NTSTATUS` contracts; `target-binary-fact` for PE `.pdata`/section/global-RVA/table layouts; prose, tables, formulas, and concrete test vectors only — zero copied disassembly, pseudocode, or implementation code) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch97`) |

> [!NOTE]
> **Binary gate audit (pre-verified in dossier):**
> - **Count & size:** **9 functions**, **`9,734 B .pdata`** / **`9,721 B` manifest native** (`2 .text`, `5 PAGE`, `1 INIT`, `1 PAGEVRFY`).
> - **Safety gates:** All 9 functions have `safe = 1`, `UNWIND_INFO flags = [0]` (zero SEH/termination handlers), `0` exports, `0` base `.reloc`, `0` DVRT, `0` real FP math (`xorps`/`movups`/`movdqu` are 16-byte stack zeroing/copying only), `0` `KUSER_SHARED_DATA`/`PTE_BASE`/`fs:`/`CR0-7`/`DR`/`rdmsr`/`wrmsr`/indirect jump tables/reachable `int3`.
> - **`GT4` (`argc > 4`):** **4 functions** — `NT-BATCH97-0001` (`0x282660`, `argc=9`), `NT-BATCH97-0005` (`0xc5a3d8`, `argc=7` live inputs; see dead-slot reuse quirk), `NT-BATCH97-0007` (`0x81211c`, `argc=9`), `NT-BATCH97-0008` (`0x81b0f8`, `argc=7`).
> - **`preserve_rax`:** **`0`** across all 9 functions (0 functions require `preserve_rax != 0`).
> - **CFG indirect-call dispatch (`0x6b77f0`):** Three functions (`NT-BATCH97-0002`, `NT-BATCH97-0004`, `NT-BATCH97-0005`) invoke a runtime function pointer through the Control Flow Guard dispatch trampoline at RVA `0x6b77f0` (`_guard_dispatch_icall`), which receives the target function pointer in `rax` and forwards the Win64 ABI arguments unchanged. Clean-room implementations dispatch directly to the resolved target function pointer with the exact argument list specified below.
> - **LTCG unused-first-argument callees:** `NT-BATCH97-0006` (`0xab50e0`) and `NT-BATCH97-0007` (`0x9416a4`, `0x940fe4`) invoke internal helpers whose first register parameter (`rcx`) is dead/unspecified and whose live argument is passed in `rdx`. Clean-room callers pass `0` for `arg1` and the live value in `arg2`.

---

## 1. Summary Table

| Spec ID | RVA Range | Name | `.pdata` | `nat` | `sec` | `argc` | `GT4` | `preserve_rax` | Callees (RVA / fast symbol) |
|---|---|---|---:|---:|---|---:|:---:|---:|---|
| `NT-BATCH97-0001` | `0x282660..0x282eae` | `sub_140282660` | 2,126 B | 2,121 B | `.text` | 9 | **yes** | 0 | `0x282ec0`, `nb_fast_sub_1402832e0` (`0x2832e0`), `0x421c10`, `nb_fast_sub_1406c3a40` (`0x6c3a40`) |
| `NT-BATCH97-0002` | `0xad8ea0..0xad943e` | `sub_140ad8ea0` | 1,438 B | 1,437 B | `PAGE` | 4 | no | 0 | `0x6b77f0` (`_guard_dispatch_icall` -> `[0xfd83e0]`), `nb_fast_RtlCopyMemory` (`0x6c3640`), `nb_fast_sub_1406c3a40` (`0x6c3a40`), `nb_fast_sub_140b800f0` (`0xb800f0`), `ExFreePoolWithTag` (`0xb80870`) |
| `NT-BATCH97-0003` | `0x7dc860..0x7dcce5` | `sub_1407dc860` | 1,157 B | 1,156 B | `PAGE` | 1 | no | 0 | `nb_fast_ExfAcquireRundownProtection` (`0x21fe20`), `nb_fast_ExfReleaseRundownProtection` (`0x3cb2f0`), `0x3de994`, `0x423bd0`, `0x431500`, `SeFreePrivileges` (`0x4764a0`), `0x7e5bb0`, `0x7e5c40`, `0x7ec2dc`, `0x857efc`, `0x857f54`, `nb_fast_sub_14085d200` (`0x85d200`), `nb_fast_sub_14085d250` (`0x85d250`), `nb_fast_sub_14085e4b0` (`0x85e4b0`), `nb_fast_sub_14085e4e0` (`0x85e4e0`), `0x860620`, `0x861e34`, `0x861e84`, `nb_fast_sub_1408651c0` (`0x8651c0`), `0x8907a8`, `0x891e78`, `0x99bad8`, `0x9a4448`, `0x9a66c4`, `0xa49b28`, `0xa6941c`, `0xbc72c0`, `0xbc77d0`, `0xbc7a1c`, `0xbc7a84`, `0xbc7b34`, `0xbc7c6c`, `0xbc7cac` |
| `NT-BATCH97-0004` | `0x6d1040..0x6d1446` | `sub_1406d1040` | 1,030 B | 1,029 B | `.text` | 2 | no | 0 | `0x51c2ec`, `0x6b77f0` (`_guard_dispatch_icall` -> `buf_base`) |
| `NT-BATCH97-0005` | `0xc5a3d8..0xc5a76d` | `sub_140c5a3d8` | 917 B | 916 B | `INIT` | 7* | **yes** | 0 | `nb_fast_RtlInitUnicodeStringEx` (`0x463050`), `0x6b77f0` (`_guard_dispatch_icall` -> `[hive+0x20]`), `0x7f16c4`, `nb_fast_sub_14085d200` (`0x85d200`), `nb_fast_sub_14085d250` (`0x85d250`), `nb_fast_sub_14085e4e0` (`0x85e4e0`), `nb_fast_sub_1408651c0` (`0x8651c0`), `0x88ce90`, `0xa52088`, `0xc5a13c` |
| `NT-BATCH97-0006` | `0x7cb244..0x7cb591` | `sub_1407cb244` | 845 B | 844 B | `PAGE` | 4 | no | 0 | `nb_fast_RtlInitUnicodeString` (`0x431490`), `ZwDeviceIoControlFile` (`0x6a9ef0`), `ZwClose` (`0x6a9ff0`), `ZwOpenFile` (`0x6aa470`), `nb_fast_sub_1406c3a40` (`0x6c3a40`), `0x7c965c`, `0x7c9754`, `0xa7f1cc`, `0xa7fcc4`, `0xab50e0`, `nb_fast_sub_140b800f0` (`0xb800f0`), `ExFreePoolWithTag` (`0xb80870`) |
| `NT-BATCH97-0007` | `0x81211c..0x81242f` | `sub_14081211c` | 787 B | 786 B | `PAGE` | 9 | **yes** | 0 | `nb_fast_RtlInitUnicodeString` (`0x431490`), `nb_fast__wcsicmp` (`0x4ffb50`), `ZwQueryValueKey` (`0x6aa0f0`), `nb_fast_RtlCopyMemory` (`0x6c3640`), `nb_fast_memcmp` (`0x6c3910`), `0x93df94`, `0x940fe4`, `0x9416a4`, `0x943e5c`, `0x9441c0` |
| `NT-BATCH97-0008` | `0x81b0f8..0x81b3d4` | `sub_14081b0f8` | 732 B | 731 B | `PAGE` | 7 | **yes** | 0 | `0x286480`, `0x4c95a0`, `nb_fast__wcsnicmp` (`0x4ffc90`), `0x943e5c` |
| `NT-BATCH97-0009` | `0xba5dec..0xba60aa` | `sub_140ba5dec` | 702 B | 701 B | `PAGEVRFY` | 0 | no | 0 | `0x468ec0`, `nb_fast_sub_140b800f0` (`0xb800f0`), `ExFreePoolWithTag` (`0xb80870`), `0xba7188`, `0xba7b5c` |
| **Total** | **9 functions** | | **9,734 B** | **9,721 B** | | **4 `GT4`** | | **0 non-zero** | |

*\*`NT-BATCH97-0005` (`0xc5a3d8`): highest live-read argument is `arg7` (`[RSP0+0x38]`); the native binary also reuses dead formal stack parameter slots `arg5` (`[RSP0+0x28]`) and `arg8..10` (`[RSP0+0x40..+0x57]`) as scratch locals (see §2.5).*

---

## 2. Per-Function Behavioral Specifications

---

### 2.1 `NT-BATCH97-0001` — `sub_140282660` (XPRESS Huffman Standard Compression Engine)

- **RVA / Size / Section:** `0x282660..0x282eae` (`.pdata = 2,126 B`, `nat = 2,121 B`, `.text`, `preserve_rax = 0`, `hal = ['xmm_zero_copy']`).
- **Evidence class:** `decompiler-derived` (compression engine control flow, hash formulas, workspace offsets); `official` (`[MS-XCA]` §2.3 XPRESS Huffman chunk/length/offset encoding, `STATUS_SUCCESS`, `STATUS_BUFFER_TOO_SMALL`).
- **Exact Signature (`argc = 9`, `GT4`):**
  ```
  fn sub_140282660(
      in_buf:         *const u8,   // rcx: uncompressed input buffer
      in_size:        u32,         // edx: uncompressed length in bytes
      out_buf:        *mut u8,     // r8:  compressed output buffer
      out_size:       u32,         // r9d: compressed output capacity in bytes
      out_final_size: *mut u32,    // [RSP0+0x28]: receives compressed byte count on success
      workspace:      *mut u8,     // [RSP0+0x30]: caller-supplied scratch workspace
      progress_cb:    u64,         // [RSP0+0x38]: optional progress callback pointer (0 = none)
      progress_ctx:   u64,         // [RSP0+0x40]: optional progress callback context
      progress_step:  u32,         // [RSP0+0x48]: optional progress callback interval in bytes
  ) -> i32                         // NTSTATUS (0 or 0xC0000023)
  ```

#### Exact Structure & Workspace Layout

1. **Workspace Layout (`workspace: *mut u8`)**:

| Byte Offset | Size (bytes) | Element Type / Count | Description |
|---|---:|---|---|
| `+0x00000` | `0x057B0` (22,448) | `[*const u8; 2806]` (`0xAF6` `u64`s) | Primary 3-byte hash table; every entry initialized to `in_buf` |
| `+0x057B0` | `0x09770` (38,768) | `[*const u8; 4846]` (`0x12EE` `u64`s) | Secondary 4/5/6-byte cascade hash table; every entry initialized to `in_buf` |
| `+0x0EF20` | `0x07220` | opaque Huffman encoder state | Base pointer passed to Huffman table builder (`0x282ec0`) and bitstream encoder (`0x2832e0`) |
| `+0x16140` | `0x00400` (1,024) | `[u32; 256]` | Literal byte frequencies (`sym 0..255`), zeroed per chunk |
| `+0x16540` | `0x00400` (1,024) | `[u32; 256]` | Match/EOB symbol frequencies (`sym 256..511`; `+0x16540` is EOB symbol `256`), zeroed per chunk |
| `+0x16A40` | variable | staging token stream (`u8` array) | Per-chunk LZ77 staging buffer (interleaved 32-bit flag words, literal bytes, match symbols, extended length bytes, and 16-bit offset remainders) |

2. **Local Progress Descriptor (24 bytes, passed by address to `0x421c10`)**:

| Offset | Width | Field | Initialization |
|---|---:|---|---|
| `+0x00` | 8 B | `callback: u64` | `progress_cb` (`arg7`) |
| `+0x08` | 8 B | `context: u64` | `progress_ctx` (`arg8`) |
| `+0x10` | 4 B | `effective_step: u32` | `if progress_cb != 0 && progress_step <= in_size { progress_step } else { in_size }` |
| `+0x14` | 4 B | `reserved: u32` | `0` |

#### Global Data RVAs

| RVA | Section | Size | Contents |
|---|---|---:|---|
| `0x104F0` | `.rdata` | 256 B | Byte lookup table `LOG2_U8[x]`: `LOG2_U8[0] = 0`, and for `1 <= x <= 255`, `LOG2_U8[x] = floor(log2(x))` (`0..7`). First 16 bytes: `00 00 01 01 02 02 02 02 03 03 03 03 03 03 03 03`. |

#### Callee Contracts

| Target | Args | Semantics |
|---|---|---|
| `nb_fast_sub_1406c3a40` (`0x6c3a40`) | `(dst: *mut u8, val: u32, len: u64)` | `memset`: zeroes `0x800` bytes at `workspace + 0x16140` at the start of every chunk. |
| `CALL_VA(0x421c10)` | `(prog: *mut ProgressDesc, limit: *const u8, cur: *const u8) -> *const u8` | Invokes progress callback and returns the next checkpoint pointer `r11`. |
| `CALL_VA(0x282ec0)` | `(huff_ctx: *mut u8 [workspace + 0xEF20]) -> u64` | Builds canonical XPRESS Huffman code table from frequencies at `workspace + 0x16140..0x16940`; returns total Huffman-coded symbol bit count (`huff_bits`). |
| `nb_fast_sub_1402832e0` (`0x2832e0`) | `(huff_ctx: *mut u8 [workspace + 0xEF20], stage_start: *const u8 [workspace + 0x16A40], stage_end: *const u8, out_cur: *mut u8, is_final: u32) -> *mut u8` | Writes the 256-byte nibble-packed Huffman length table followed by the encoded bitstream for one chunk; returns updated `out_cur`. |

#### Exact Control-Flow, Arithmetic, and Return Semantics

1. **Minimum output size gate:**
   - Compute `in_end = in_buf + (in_size as u64)` and `out_end = out_buf + (out_size as u64)`.
   - If `out_size < 0x12C` (300 bytes), immediately return `0xC0000023` (`STATUS_BUFFER_TOO_SMALL`) without modifying `workspace`, `out_buf`, or `*out_final_size`.
2. **Initialization:**
   - Fill all `2,806` (`0xAF6`) `u64` entries at `workspace + 0x0000` with `in_buf`.
   - Fill all `4,846` (`0x12EE`) `u64` entries at `workspace + 0x57B0` with `in_buf`.
   - Compute `effective_step = if progress_cb != 0 && progress_step <= in_size { progress_step } else { in_size }`. Initialize local `ProgressDesc` `{ progress_cb, progress_ctx, effective_step, 0 }`.
   - Set `cur = in_buf`, `out_cur = out_buf`.
3. **Chunk loop (processes up to 64 KiB `0x10000` per chunk until `cur >= in_end`):**
   - Reset per-chunk counters: `extra_offset_bits: u64 = 0`, `extra_len_bytes: u64 = 0`.
   - Zero `0x800` bytes at `workspace + 0x16140` via `0x6c3a40`.
   - Set staging cursor `stage = workspace + 0x16A40`, reserve initial 32-bit flag slot `tag_ptr = stage`, advance `stage += 4`, set flag shift-register `flags: u32 = 1` (sentinel bit in bit 0).
   - Compute `chunk_end = min_u64(cur + 0x10000, in_end)` and `chunk_safe_end = chunk_end.wrapping_sub(0x28)`.
   - Compute checkpoint `chk_limit = min_u64(cur + (effective_step as u64), chunk_safe_end)`.
   - **First-byte literal rule:** If `cur == in_buf` (first byte of entire input):
     - Read `b = *cur`, increment `freq[b]`, write `*stage = b`, advance `cur += 1`, `stage += 1`, set `flags = 2`.
   - **Match-finder loop (entered only if `cur < chunk_safe_end`):**
     - **Step A — 3-byte primary hash lookup & update:**
       - Let `b0 = cur[0]`, `b1 = cur[1]`, `b2 = cur[2]` (zero-extended `u64`).
       - `h_base3 = b2 + 4 * b1`; `idx3 = b0 + 2 * h_base3` (`= b0 + 2*b2 + 8*b1`, range `0..2805`).
       - `cand = primary_hash[idx3]`; `primary_hash[idx3] = cur`.
       - Verify `cand[0] == cur[0]`, `cand[1] == cur[1]`, `cand[2] == cur[2]`, and signed `(cur as i64 - cand as i64) < 0x10000`. If any check fails -> **Emit Literal** at `cur`.
       - Save `match_start = cur`.
     - **Step B — 4th byte check & secondary cascade #1:**
       - If `cur[3] != cand[3]`:
         - `h4 = b0 + 2 * h_base3` (`= idx3`).
         - `cand2 = secondary_hash[h4 + cur[3]]`; `secondary_hash[h4 + cand[3]] = cand`.
         - If `(cur as i64 - cand2 as i64) < 0x10000` and `*(u32*)cur == *(u32*)cand2`:
           - `cand = cand2`; `secondary_hash[h4 + cur[3]] = cur`; proceed to Step C.
         - Else: advance `cur += 3`, `cand += 3`; proceed to **Emit Match** (`match_len = 3`).
     - **Step C — 5th byte check & secondary cascade #2:**
       - If `cur[4] != cand[4]`:
         - Compute 5-byte hash base from `cur[0..4]`:
           - `t1 = rol8(ror8((cur[1].wrapping_add(0x61).wrapping_add(cur[2])), 1) ^ cur[0], 3)` (`u8`)
           - `t2 = ror8(rol8(cur[0].wrapping_add(cur[3]), 3) ^ cur[1], 1)` (`u8`)
           - `h5 = 2 * ((t2 as u64) + 4 * (t1 as u64))` (range `0..2550`)
         - `cand2 = secondary_hash[h5 + cur[4]]`; `secondary_hash[h5 + cand[4]] = cand`.
         - If `(cur as i64 - cand2 as i64) < 0x10000` and `*(u32*)cand2 == *(u32*)cur` and `cur[4] == cand2[4]` and `cur != cand2`:
           - `cand = cand2`; `secondary_hash[h5 + cur[4]] = cur`; proceed to Step D.
         - Else: advance `cur += 4`, `cand += 4`; proceed to **Emit Match** (`match_len = 4`).
     - **Step D — 6th byte check & secondary cascade #3:**
       - If `cur[5] != cand[5]`:
         - Compute 6-byte hash base from `cur[0..5]`:
           - `c1 = (rol8(cur[0], cur[4] & 7) ^ cur[2]) as u64`
           - `a1 = rol8((ror8(cur[0], 1).wrapping_add(0x45)) ^ cur[4], 3) as u64`
           - `a2 = ror8(rol8(cur[3], 3) ^ cur[1], 1) as u64`
           - `h6 = 2 * (c1 + 4 * (a1 + a2))` (range `0..4590`)
         - `cand2 = secondary_hash[h6 + cur[5]]`; `secondary_hash[h6 + cand[5]] = cand`.
         - If `(cur as i64 - cand2 as i64) < 0x10000` and `*(u32*)cur == *(u32*)cand2` and `cur[4] == cand2[4]` and `cur[5] == cand2[5]` and `cur != cand2`:
           - `cand = cand2`; `secondary_hash[h6 + cur[5]] = cur`; proceed to Step E.
         - Else: advance `cur += 5`, `cand += 5`; proceed to **Emit Match** (`match_len = 5`).
     - **Step E — Maximal extension beyond 6 bytes (up to `in_end`, NOT `chunk_end`):**
       - Advance `cur += 6`, `cand += 6`.
       - Extend `cur` and `cand` forward while `cur < in_end && *cur == *cand` (implemented via 32-byte/4-byte unrolled loop while `cur < in_end - 0x28`, then byte-by-byte to `in_end`, which is bit-identical to maximal byte-by-byte matching up to `in_end`).
     - **Emit Match:**
       - `match_len = cur - match_start`; `match_dist = cur - cand`.
       - **3-byte far-match rejection:** If `match_len == 3 && match_dist > 0x1000`: reject match, revert to **Emit Literal** at `match_start` (leaving hash table updates intact).
       - `off_bits = if match_dist < 0x100 { LOG2_U8[match_dist] } else { LOG2_U8[match_dist >> 8] + 8 }` (exact `floor(log2(match_dist))` in `0..15`).
       - `extra_offset_bits += off_bits`.
       - `off_rem = match_dist - (1u64 << off_bits)`.
       - `len_adj = match_len - 3`.
       - Encode symbol & extended length:
         - If `len_adj < 15`: `sym = (off_bits << 4) | len_adj`; write `sym: u8` at `stage`, `stage += 1`.
         - Else (`len_adj >= 15`): `sym = (off_bits << 4) | 0x0F`; write `sym: u8` at `stage`. Let `rem = len_adj - 15`:
           - If `rem < 255`: write `rem: u8` at `stage + 1`; `extra_len_bytes += 1`; `stage += 2`.
           - Else if `len_adj < 0x10000`: write `0xFFu8` at `stage + 1`, `len_adj as u16` (LE) at `stage + 2`; `extra_len_bytes += 3`; `stage += 4`.
           - Else (`len_adj >= 0x10000`): write `0xFFu8` at `stage + 1`, `0u16` at `stage + 2`, `len_adj as u32` (LE) at `stage + 4`; `extra_len_bytes += 7`; `stage += 8`.
       - Increment `freq[256 + sym]` (`workspace + 0x16540 + 4 * sym`).
       - Write `off_rem as u16` (LE) at `stage`, `stage += 2`.
       - Push flag bit `1`: let `next = (flags << 1) | 1`. If `(flags as i32) <= 0`: store `*(u32*)tag_ptr = next`, set `flags = 1`, `tag_ptr = stage`, `stage += 4`; else `flags = next`.
       - **Boundary / progress check:**
         - If `cur < chk_limit`: continue match-finder loop.
         - Else if `cur < chunk_safe_end`: `chk_limit = CALL_VA(0x421c10)(&prog, chunk_safe_end, cur)`; continue match-finder loop.
         - Else: exit match-finder loop to tail literal loop.
     - **Emit Literal (from `lit_ptr = match_start` / `cur`):**
       - `b = *lit_ptr`; `cur = lit_ptr + 1`.
       - Increment `freq[b]` (`workspace + 0x16140 + 4 * b`).
       - Write `*stage = b`; `stage += 1`.
       - Push flag bit `0`: let `next = flags << 1`.
       - If `(flags as i32) > 0`: set `flags = next` and **immediately continue match-finder loop WITHOUT checking `cur < chk_limit` or `cur < chunk_safe_end`** (see Quirk below).
       - Else (`(flags as i32) <= 0`, flag word full): store `*(u32*)tag_ptr = next`, set `flags = 1`, `tag_ptr = stage`, `stage += 4`; then perform the exact same **Boundary / progress check** as Emit Match (if `< chk_limit` continue; else if `< chunk_safe_end` call `0x421c10` and continue; else exit to tail literal loop).
   - **Tail literal loop (`while cur < chunk_end`):**
     - Emit `*cur` as literal (`freq[*cur]++`, `*stage++ = *cur`, `cur++`), pushing flag bit `0` and flushing `tag_ptr` whenever `(flags as i32) <= 0`.
   - **Flush final flag word of chunk:**
     - `while (flags as i32) > 0 { flags = (flags << 1) | 1; }`
     - `*(u32*)tag_ptr = (flags << 1) | 1;`
   - **Final-chunk check & Huffman build:**
     - If `cur < in_end`: `is_final = 0`.
     - Else (`cur >= in_end`): `freq[256] += 1` (`workspace + 0x16540`), `is_final = 1`.
     - `huff_bits = CALL_VA(0x282ec0)(workspace + 0xEF20)`.
   - **Output capacity check:**
     - `bitstream_dwords = (huff_bits + 0x1F + extra_offset_bits) >> 5` (unsigned 64-bit).
     - `needed_end = out_cur + 0x102 + extra_len_bytes + 4 * bitstream_dwords`.
     - If `needed_end >= out_end` (unsigned `jae`): return `0xC0000023` (`STATUS_BUFFER_TOO_SMALL`) without writing `*out_final_size`.
   - **Encode chunk:**
     - `out_cur = nb_fast_sub_1402832e0(workspace + 0xEF20, workspace + 0x16A40, stage, out_cur, is_final)`.
     - If `is_final == 0`: repeat chunk loop for next chunk.
     - If `is_final != 0`: store `*out_final_size = (out_cur as u32).wrapping_sub(out_buf as u32)`, return `0` (`STATUS_SUCCESS`).

#### Quirks

- **`QUIRK-B97-01A` (Deferred boundary check on non-flush literals):** Inside the match-finder loop, emitting a literal when `(flags as i32) > 0` jumps directly back to the 3-byte hash probe *without* checking `cur < chk_limit` or `cur < chunk_safe_end`. Consequently, up to 31 literals can run past `chunk_safe_end = chunk_end - 0x28` (and still find matches in `[chunk_end - 0x28, chunk_end - 9]`) until the next match or 32nd-token flag flush. A clean-room implementation must preserve this deferral for bit-identical compressed output.
- **`QUIRK-B97-01B` (Cross-chunk match extension):** Although `chunk_end = min(cur + 0x10000, in_end)`, match extension beyond 6 bytes is bounded by `in_end`, not `chunk_end`. A match starting before `chunk_safe_end` may extend across a 64 KiB boundary, in which case the tail literal loop (`cur < chunk_end`) is skipped cleanly.
- **`QUIRK-B97-01C` (Non-empty input & base-address precondition):** If `in_size == 0`, the `cur == in_buf` check still reads `in_buf[0]`; callers must pass `in_size >= 1` and `in_buf >= 0x28`.

#### Concrete Test Vectors

1. **Undersized output buffer:** `out_size = 0x12B` (299) -> returns `0xC0000023`; workspace and `*out_final_size` untouched.
2. **1-byte input (`in_buf = [0x41]`, `in_size = 1`, `out_size = 0x200`, `progress_cb = 0`):**
   - `freq[0x41] = 1`, `freq[256] = 1`, all other 510 frequencies `0`.
   - Staging buffer at `workspace + 0x16A40..0x16A45`: flag word `0x7FFFFFFF` (LE: `FF FF FF 7F`), followed by byte `0x41`.
   - `is_final = 1`; `0x282ec0` returns `huff_bits` (e.g. `2`); `needed_end = out_buf + 0x102 + 4 = out_buf + 0x106 < out_buf + 0x200`; `0x2832e0` encodes chunk; `*out_final_size = out_cur - out_buf`; returns `0`.
3. **Hash index verification for `[0x10, 0x20, 0x30, 0x40, 0x50, 0x60]`:**
   - Primary 3-byte index = `0x10 + 2*0x30 + 8*0x20 = 368` (workspace byte offset `0x0B80`).
   - Secondary 4-byte index (`b3=0x40`) = `368 + 64 = 432` (byte offset `0x6530`).
   - Secondary 5-byte index (`b4=0x50`): `t1 = 0x46` (70), `t2 = 0x51` (81), `h5 = 2*(81 + 280) = 722`, index `802` (byte offset `0x70C0`).
   - Secondary 6-byte index (`b5=0x60`): `c1 = 0x20` (32), `a1 = 0xE8` (232), `a2 = 0x11` (17), `h6 = 2*(32 + 4*249) = 2056`, index `2152` (byte offset `0x9AF0`).
4. **Match encoding boundary vectors:**
   - `(match_len=3, match_dist=0x1001)` -> rejected (`> 0x1000`), emitted as literal `in[0]`.
   - `(match_len=3, match_dist=0x1000)` -> `off_bits=12`, `off_rem=0`, `sym=0xC0`, staging bytes `[0xC0, 0x00, 0x00]`, `extra_offset_bits += 12`, `extra_len_bytes += 0`.
   - `(match_len=273, match_dist=5)` -> `off_bits=2`, `off_rem=1`, `len_adj=270`, `sym=0x2F`, staging bytes `[0x2F, 0xFF, 0x0E, 0x01, 0x01, 0x00]`, `extra_offset_bits += 2`, `extra_len_bytes += 3`.
   - `(match_len=65539, match_dist=1)` -> `off_bits=0`, `off_rem=0`, `len_adj=0x10000`, `sym=0x0F`, staging bytes `[0x0F, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]`, `extra_offset_bits += 0`, `extra_len_bytes += 7`.

---

### 2.2 `NT-BATCH97-0002` — `sub_140ad8ea0` (Software Licensing IPC Unmarshal, Callback Dispatch & Response Marshal)

- **RVA / Size / Section:** `0xad8ea0..0xad943e` (`.pdata = 1,438 B`, `nat = 1,437 B`, `PAGE`, `preserve_rax = 0`, `hal = []`).
- **Evidence class:** `decompiler-derived`; `official` (`ExAllocatePool2`, `ExFreePoolWithTag`, `RtlCopyMemory`, `NTSTATUS` codes).
- **Exact Signature (`argc = 4`, non-`GT4`):**
  ```
  fn sub_140ad8ea0(
      in_msg:    *const SlsMsgBuf,  // rcx: input packed field buffer
      req_ctx:   *const SlsReqCtx,  // rdx: request envelope sizes for overflow validation
      _unused:   u32,               // r8d: unused (home slot zeroed and reused for returned_size)
      out_msg:   *mut SlsMsgBuf,    // r9:  output packed field buffer descriptor
  ) -> i32                          // NTSTATUS
  ```

#### Exact Structure Layouts

1. **`SlsMsgBuf` (16 bytes, `in_msg` and `out_msg`)**:

| Offset | Width | Field | Semantics |
|---|---:|---|---|
| `+0x00` | 4 B | `field_count: u32` | Number of sequential `[u32 len][u8 payload[len]]` records in `buffer` (no padding between records) |
| `+0x04` | 4 B | `byte_capacity: u32` | Allocated size of `buffer` in bytes |
| `+0x08` | 8 B | `buffer: *mut u8` | Pointer to packed record stream |

2. **`SlsReqCtx` (`req_ctx`, read only during response overflow validation)**:

| Offset | Width | Field | Semantics |
|---|---:|---|---|
| `+0x10` | 4 B | `extra_hdr_a: u32` | First envelope header byte count added in overflow pre-check |
| `+0x20` | 4 B | `extra_hdr_b: u32` | Second envelope header byte count added in overflow pre-check |

#### Global Data RVAs

| RVA | Section | Width | Description |
|---|---|---:|---|
| `0xFD83E0` | `PAGEDATA` | 8 B | Nullable function pointer `g_SlsCallbackPtr`: `fn(u32, *const u8, u32, *const u8, u32, *mut u8, u32, *mut u32) -> i32` (invoked via CFG trampoline `0x6b77f0`). |

#### Exact Control-Flow, Arithmetic, and Return Semantics

1. **Input validation & field extraction (Fields 3..7):**
   - Local `returned_size: u32 = 0`, `tmp_buf: *mut u8 = NULL`.
   - If `in_msg.buffer == NULL`: return `0xC000000D` (`STATUS_INVALID_PARAMETER`).
   - Helper `GetField(in_msg, k)`:
     - If `in_msg.field_count <= k`: return error `0xC000000D`.
     - Starting at `p = in_msg.buffer`, repeat for `idx = 0..k`:
       - `len = *(u32*)p`; `payload = p + 4`. If `payload < p` (64-bit wrap): return `0xC0000095` (`STATUS_INTEGER_OVERFLOW`).
       - `next = payload + (len as u64)`. If `next < payload` (64-bit wrap): return `0xC0000095`.
       - `p = next`.
     - At `idx == k`: `len = *(u32*)p`; `payload = p + 4`. If `payload < p`: return `0xC0000095`.
     - Return `(ptr = if len != 0 { payload } else { NULL }, len)`.
   - Extract in exact order:
     - **Field 3:** must have `len == 8` (else return `0xC0000023` `STATUS_BUFFER_TOO_SMALL`); `val3: u64 = *(u64*)ptr3`.
     - **Field 4:** must have `len == 4` (else return `0xC0000023`); `val4: u32 = *(u32*)ptr4`.
     - **Field 5:** any `len5: u32`, `ptr5: *const u8` (NULL when `len5 == 0`).
     - **Field 6:** any `len6: u32`, `ptr6: *const u8` (NULL when `len6 == 0`).
     - **Field 7:** must have `len == 4` (else return `0xC0000023`); `out_buf_len: u32 = *(u32*)ptr7`.
2. **Temporary output buffer allocation:**
   - If `out_buf_len != 0`:
     - `tmp_buf = nb_fast_sub_140b800f0(0x100 [POOL_FLAG_PAGED], out_buf_len as u64, 0x20534C53 ['SLS '])`.
     - If `tmp_buf == NULL`: return `0xC0000017` (`STATUS_NO_MEMORY`).
     - Zero `tmp_buf`: `nb_fast_sub_1406c3a40(tmp_buf, 0, out_buf_len as u64)`.
3. **Callback dispatch:**
   - Load `cb = *(u64*)(image_base + 0xFD83E0)`.
   - If `cb == 0`: `call_status = 0xC00000BBu32` (`STATUS_NOT_SUPPORTED`).
   - Else: invoke `cb` (via `_guard_dispatch_icall` `0x6b77f0`) with **8 arguments**:
     `(val4, ptr5, len5, ptr6, len6, tmp_buf, out_buf_len, &mut returned_size) -> call_status: u32`.
     (When `out_buf_len == 0`, `tmp_buf` is `NULL`.)
4. **Checked `u32` response size & envelope overflow validation:**
   - Perform sequential checked `u32` additions (any carry/wrap jumps to cleanup: free `tmp_buf` if non-null, return `0xC0000095`):
     1. `s1 = checked_add_u32(out_buf_len, 4)`
     2. `s2 = checked_add_u32(s1, 0x14)` (`+ 20`)
     3. `payload_bytes = checked_add_u32(s2, 8)` (`= out_buf_len + 32`)
     4. `s4 = checked_add_u32(payload_bytes, 8)`
     5. `s5 = checked_align8_u32(s4)` (`t = (s4.wrapping_add(7)) & !7`; fail if `t < s4`)
     6. `s6 = checked_add_u32(s5, 8)`
     7. Read `h1 = *(u32*)(req_ctx + 0x10)`, `h2 = *(u32*)(req_ctx + 0x20)`.
     8. `s7 = checked_add_u32(s6, 4)`
     9. `s8 = checked_add_u32(s7, 4)`
     10. `s9 = checked_add_u32(s8, h1)`
     11. `s10 = checked_add_u32(s9, 4)`
     12. `s11 = checked_add_u32(s10, h2)` (value discarded; overflow check only)
5. **Output message allocation:**
   - If `out_msg == NULL`: cleanup `tmp_buf`, return `0xC000000D`.
   - Store `out_msg.byte_capacity = payload_bytes`.
   - If `payload_bytes == 0`: cleanup `tmp_buf`, return `0xC000003E` (`STATUS_DATA_ERROR`). (Unreachable given `payload_bytes >= 32` without overflow.)
   - `out_buf = nb_fast_sub_140b800f0(0x100, payload_bytes as u64, 0x20534C53 ['SLS '])`.
   - If `out_buf == NULL`: cleanup `tmp_buf`, return `0xC0000017`.
   - Store `out_msg.buffer = out_buf`, `out_msg.field_count = 0`.
6. **Marshal 4 output fields into `out_msg`:**
   - Set bit 28 (`FACILITY_NT_BIT`) in `call_status`: `hr_status = call_status | 0x1000_0000u32` (unconditional `bts r14d, 28`, even when `call_status == 0`).
   - Helper `AppendField(out_msg, src_ptr, src_len)`:
     - If `out_msg.buffer == NULL`: `out_msg.byte_capacity = checked_add_u32(out_msg.byte_capacity, checked_add_u32(src_len, 4))` (setting `byte_capacity = 0xFFFFFFFF` and returning `0xC0000095` on wrap), increment `out_msg.field_count`, succeed.
     - Else: walk `out_msg.field_count` existing records from `p = out_msg.buffer` (checking `len + 4` u32 overflow and `p + (len + 4)` u64 overflow -> `0xC0000095`), verify `p + 4` doesn't wrap (`0xC0000095`) and `p + 4 + src_len <= out_msg.buffer + out_msg.byte_capacity` (else `0xC0000023`), write `*(u32*)p = src_len`, write `src_len` payload bytes at `p + 4` (using `nb_fast_RtlCopyMemory` for Field 2 when `src_ptr != NULL`), increment `out_msg.field_count`.
   - Append in exact order:
     - **Out-Field 0:** 4 bytes = `hr_status: u32`.
     - **Out-Field 1:** 8 bytes = `val3: u64`.
     - **Out-Field 2:** validate `(tmp_buf == NULL) == (out_buf_len == 0)` (else return `0xC000000D`); append `out_buf_len` bytes from `tmp_buf` (copy skipped if `tmp_buf == NULL`).
     - **Out-Field 3:** 4 bytes = `returned_size: u32`.
7. **Cleanup & return:**
   - If `tmp_buf != NULL`: call `ExFreePoolWithTag(tmp_buf, 0)` (`0xb80870`).
   - Return `0` (`STATUS_SUCCESS`) — note that callback errors (including `cb == NULL` -> `0xD00000BB`) are reported inside Out-Field 0 while the function itself returns `STATUS_SUCCESS`.

#### Quirks

- **`QUIRK-B97-02A` (Unconditional bit-28 HRESULT conversion):** `call_status | 0x1000_0000` is applied unconditionally even when `call_status == 0` (producing `0x10000000`).
- **`QUIRK-B97-02B` (`STATUS_BUFFER_TOO_SMALL` on oversized fixed fields):** Fields 3, 4, and 7 check exact equality (`!= 8`, `!= 4`, `!= 4`), returning `0xC0000023` whether too short *or* too long.

#### Concrete Test Vectors

1. **Null input buffer / short count:** `in_msg.buffer = NULL` -> `0xC000000D`. `in_msg.field_count = 3` -> `0xC000000D`.
2. **Wrong fixed field length:** 8-field `in_msg` with `len(Field 3) = 4` -> `0xC0000023`.
3. **Null global callback (`[0xFD83E0] == 0`), `Field3 = 0x1122334455667788`, `Field4 = 7`, `Field5/6 = empty`, `Field7 = 0`, `req_ctx.{+0x10,+0x20} = (0, 0)`:**
   - Allocates 32 bytes for `out_msg.buffer`, sets `out_msg.field_count = 4`, `out_msg.byte_capacity = 32`.
   - `out_msg.buffer` payload: `[u32(4), u32(0xD00000BB), u32(8), u64(0x1122334455667788), u32(0), u32(4), u32(0)]`.
   - Returns `0`.
4. **Envelope overflow:** `Field7 = 0xFFFFFFD0`, `req_ctx.{+0x10,+0x20} = (0, 0)` -> `payload_bytes = 0xFFFFFFF0`, `s4 = 0xFFFFFFF8`, `s5 = 0xFFFFFFF8`, `s6 = s5 + 8` wraps -> frees `tmp_buf` (if allocated), returns `0xC0000095`.

---

### 2.3 `NT-BATCH97-0003` — `sub_1407dc860` (Configuration Manager Hive Refresh / Replace Operation)

- **RVA / Size / Section:** `0x7dc860..0x7dcce5` (`.pdata = 1,157 B`, `nat = 1,156 B`, `PAGE`, `preserve_rax = 0`, `hal = ['xmm_zero_copy']`).
- **Evidence class:** `decompiler-derived`; `official` (`ExfAcquireRundownProtection`, `ExfReleaseRundownProtection`, `NTSTATUS`).
- **Exact Signature (`argc = 1`, non-`GT4`):**
  ```
  fn sub_1407dc860(
      key_obj: *mut CmKeyObj, // rcx: key object wrapper referencing KCB
  ) -> i32                    // NTSTATUS
  ```

#### Exact Structure Layouts

| Struct | Byte Offset | Width | Field | Access |
|---|---:|---:|---|---|
| `CmKeyObj` (`arg1`) | `+0x0008` | 8 B | `kcb: *mut CmKcb` | Read |
| `CmKcb` (`kcb`) | `+0x0020` | 8 B | `hive: *mut CmHive` | Read |
| `CmKcb` (`kcb`) | `+0x00B8` | 4 B | `ext_flags: u32` | Read; bit `0x40000` required |
| `CmHive` (`hive`/`new_hive`) | `+0x0040` | 8 B | `base_block: *const HBaseBlock` | Read |
| `CmHive` (`hive`/`new_hive`) | `+0x008C` | 1 B | `flat_flag: u8` | Read; bit 0 selects flat vs paged cell map/release |
| `CmHive` (`hive`) | `+0x00A0` | 4 B | `hive_flags: u32` | Read; bit 1 (`0x2`) required; bit 16 (`0x10000`) cleared when loading replacement |
| `CmHive` (`hive`) | `+0x00A8` | 4 B | `log_mode: u32` | Read (`0`, `1`, or `>=2` selects file handle array population) |
| `CmHive` (`hive`) | `+0x00D4` | 4 B | `refresh_generation: u32` | Read/Write (`+= 1` on success) |
| `CmHive` (`hive`) | `+0x0390` | 4 B | `dirty_or_tx_count: u32` | Read (must be `0`) |
| `CmHive` (`hive`) | `+0x0608` | 8 B | `primary_file_handle: u64` | Read -> `handles[0]` |
| `CmHive` (`hive`) | `+0x0610` | 8 B | `single_log_handle: u64` | Read -> `handles[1]` when `log_mode == 1` |
| `CmHive` (`hive`) | `+0x0628` | 8 B | `dual_log_handle_1: u64` | Read -> `handles[1]` when `log_mode != 0 && log_mode != 1` |
| `CmHive` (`hive`) | `+0x0630` | 8 B | `dual_log_handle_2: u64` | Read -> `handles[2]` when `log_mode != 0 && log_mode != 1` |
| `CmHive` (`hive`) | `+0x0668` | 8 B | `rundown_ref: EX_RUNDOWN_REF` | Address passed to `ExfAcquireRundownProtection` / `ExfReleaseRundownProtection` |
| `CmHive` (`hive`) | `+0x0B68` | 4 B | `active_count: u32` | Read (must be `0`) |
| `CmHive` (`hive`) | `+0x0B80` | 1 B | `unloading_flag: u8` | Read (must be `!= 1`; equality to `1` fails with `0xC0000189`) |
| `CmHive` (`hive`) | `+0x1010` | 4 B | `extra_flags: u32` | Read; bit 16 (`0x10000`) selects `open_flags` `0x01190022` vs `0x01190042` |
| `HBaseBlock` (`[hive+0x40]`) | `+0x0024` | 4 B | `root_cell: u32` | Read (must match between `new_hive` and `hive`) |
| `CmKeyNode` (mapped root cell) | `+0x0002` | 2 B | `flags: u16` | Write (`|= 0x000C` on `new_root_node`) |
| `CmKeyNode` (mapped root cell) | `+0x0010` | 4 B | `parent_cell: u32` | Read from `old_root_node`, written to `new_root_node` |

#### Referenced Code Pointer RVA

| RVA | Section | Usage |
|---|---|---|
| `0x7DCCF0` | `PAGE` | Callback function pointer passed as `arg1` (`rcx`) to `CALL_VA(0xa6941c)`. |

#### Exact Control-Flow, Arithmetic, and Return Semantics

Define cell helpers (dispatching on `(*(u8*)(h + 0x8C) & 1)`):
- `GetCell(h, cell, &ref)` = if bit 0 set: `nb_fast_sub_14085d200(h, cell, &ref)` else `nb_fast_sub_14085d250(h, cell, &ref)`.
- `ReleaseCell(h, &ref)` = if bit 0 set: `nb_fast_sub_1408651c0(h, &ref)` else `nb_fast_sub_14085e4e0(h, &ref)`.

1. **Local initialization:**
   - Zero `cell_ctx_old: u64 = 0`, `cell_ctx_new: u64 = 0`, `file_handles: [u64; 4] = [0; 4]`, `post_list: [u8; 16] = [0; 16]`, `new_hive: *mut CmHive = NULL`, `alloc_buf: *mut u8 = NULL`, `rundown_acq: u8 = 0`, `hive_lock_b_acq: u8 = 0`, `reg_lock_acq: u8 = 0`.
   - Call `nb_fast_sub_14085e4b0(&cell_ctx_old)`, `nb_fast_sub_14085e4b0(&cell_ctx_new)`, `CALL_VA(0x431500)(&post_list)`.
   - Load `kcb = *(u64*)(key_obj + 0x08)`, `hive = *(u64*)(kcb + 0x20)`.
2. **Phase 1 — Lock acquisition & initial validation:**
   - `lock_a_acq = CALL_VA(0xbc7c6c)() as u8`. If `lock_a_acq == 0`: `status = 0xC0000189`, goto Cleanup.
   - `rundown_acq = nb_fast_ExfAcquireRundownProtection(hive + 0x668)`. If `rundown_acq == 0`: `status = 0xC0000425`, goto Cleanup.
   - Call `CALL_VA(0x7e5bb0)(hive)`; set `hive_lock_b_acq = 1`.
   - Call `CALL_VA(0xbc7b34)()`; set `reg_lock_acq = 1`.
   - Call `CALL_VA(0xbc7a1c)(kcb)`.
   - `status = CALL_VA(0xbc77d0)(key_obj, 0)`. If `status < 0`: call `CALL_VA(0xbc72c0)(kcb)`, goto Cleanup.
   - If `*(u8*)(hive + 0xB80) == 1`: `status = 0xC0000189`, call `CALL_VA(0xbc72c0)(kcb)`, goto Cleanup.
   - If `(*(u32*)(hive + 0xA0) & 0x2) == 0`: `status = 0xC000000D`, call `CALL_VA(0xbc72c0)(kcb)`, goto Cleanup.
   - Call `CALL_VA(0x857efc)(hive)`, then `CALL_VA(0x861e34)(hive)`.
   - Check `*(u32*)(hive + 0x390)`:
     - If `!= 0`: `status = 0xC0000001`, call `CALL_VA(0x861e84)(hive)`, `CALL_VA(0x8907a8)(hive)`, `CALL_VA(0xbc72c0)(kcb)`, goto Cleanup.
     - Else: call `CALL_VA(0x861e84)(hive)`, `CALL_VA(0x8907a8)(hive)`.
   - If `(*(u32*)(kcb + 0xB8) & 0x40000) == 0`: `status = 0xC000000D`, call `CALL_VA(0xbc72c0)(kcb)`, goto Cleanup.
   - If `*(u32*)(hive + 0xB68) > 0` (unsigned `!= 0`): `status = 0xC0000001`, call `CALL_VA(0xbc72c0)(kcb)`, goto Cleanup.
   - Release KCB and registry locks prior to I/O: call `CALL_VA(0xbc72c0)(kcb)`, call `CALL_VA(0xbc7a84)()`, set `reg_lock_acq = 0`.
3. **Phase 2 — Allocate context & load replacement hive:**
   - `alloc_buf = CALL_VA(0x3de994)(0x100, 0x1B0, 0x33394D43 ['CM93'])`. If `alloc_buf == NULL`: `status = 0xC000009A`, goto Cleanup.
   - Build `file_handles[4] = [*(u64*)(hive + 0x608), 0, 0, 0]`:
     - Read `log_mode = *(u32*)(hive + 0xA8)`:
       - `0`: `handle_cnt = 0`.
       - `1`: `file_handles[1] = *(u64*)(hive + 0x610)`, `handle_cnt = 1`.
       - any other value: `file_handles[1] = *(u64*)(hive + 0x628)`, `file_handles[2] = *(u64*)(hive + 0x630)`, `handle_cnt = 2`.
   - `load_hive_flags = *(u32*)(hive + 0xA0) & !0x10000u32`.
   - `open_flags = if (*(u32*)(hive + 0x1010) & 0x10000) != 0 { 0x01190022u32 } else { 0x01190042u32 }`.
   - Call `status = CALL_VA(0x99bad8)` with **13 arguments**:
     `(&mut new_hive, 2, load_hive_flags, handle_cnt, 0, &file_handles, 0, open_flags, 0, 0, 0, 0, alloc_buf)`.
   - If `status < 0`: goto Cleanup.
4. **Phase 3 — Exclusive re-validation, root cell copy, and commit:**
   - Call `CALL_VA(0x857f54)()` (acquires exclusive registry lock; every subsequent exit sets `reg_lock_acq = 1` before Cleanup).
   - `status = CALL_VA(0xbc77d0)(key_obj, 0)`. If `status < 0`: `reg_lock_acq = 1`, goto Cleanup.
   - Re-validate (all failures set `reg_lock_acq = 1` and goto Cleanup):
     - `*(u8*)(hive + 0xB80) == 1` -> `status = 0xC0000189`.
     - `(*(u32*)(hive + 0xA0) & 0x2) == 0` -> `status = 0xC000000D`.
     - `*(u32*)(hive + 0x390) != 0` -> `status = 0xC0000001`.
     - `(*(u32*)(kcb + 0xB8) & 0x40000) == 0` -> `status = 0xC000000D`.
     - `*(u32*)(hive + 0xB68) != 0` -> `status = 0xC0000001`.
   - Compare root cells: `new_root = *(u32*)(*(u64*)(new_hive + 0x40) + 0x24)`, `old_root = *(u32*)(*(u64*)(hive + 0x40) + 0x24)`. If `new_root != old_root`: `status = 0xC000000D`, `reg_lock_acq = 1`, goto Cleanup.
   - `new_node = GetCell(new_hive, new_root, &cell_ctx_new)`.
   - `old_node = GetCell(hive, old_root, &cell_ctx_old)`.
   - `status = CALL_VA(0x860620)(new_hive, *(u32*)(*(u64*)(new_hive + 0x40) + 0x24), 0, 0)`.
   - If `status < 0`:
     - If `old_node != NULL`: `ReleaseCell(hive, &cell_ctx_old)`.
     - If `new_node != NULL`: `ReleaseCell(new_hive, &cell_ctx_new)`.
     - `reg_lock_acq = 1`, goto Cleanup.
   - Copy root metadata:
     - `*(u16*)(new_node + 0x02) |= 0x000C`.
     - `*(u32*)(new_node + 0x10) = *(u32*)(old_node + 0x10)`.
   - Release both cells unconditionally: `ReleaseCell(hive, &cell_ctx_old)`, then `ReleaseCell(new_hive, &cell_ctx_new)`.
   - Commit sequence:
     1. `CALL_VA(0x9a4448)(hive)`
     2. `CALL_VA(0xa6941c)(image_base + 0x7DCCF0, hive, &post_list, 0, 1)` (5 args; `arg5` is `u8 = 1`)
     3. `CALL_VA(0x891e78)(kcb, 0, &post_list, 1)` (4 args; `arg4` is `u8 = 1`)
     4. `CALL_VA(0x7ec2dc)(hive, new_hive)`
     5. `CALL_VA(0xa49b28)(kcb, &post_list)`
     6. `*(u32*)(hive + 0xD4) = (*(u32*)(hive + 0xD4)).wrapping_add(1)`
   - Set `status = 0`, `reg_lock_acq = 1`, goto Cleanup.
5. **Cleanup (always runs in exact order):**
   1. `CALL_VA(0x423bd0)(&post_list, 0)`
   2. If `reg_lock_acq != 0`: `CALL_VA(0xbc7a84)()`
   3. If `hive_lock_b_acq != 0`: `CALL_VA(0x7e5c40)(hive)`
   4. If `rundown_acq != 0`: `nb_fast_ExfReleaseRundownProtection(hive + 0x668)`
   5. If `lock_a_acq != 0`: `CALL_VA(0xbc7cac)()`
   6. If `new_hive != NULL`: `CALL_VA(0x9a66c4)(new_hive)`
   7. If `alloc_buf != NULL`: `CALL_VA(0x4764a0)(alloc_buf)` (`SeFreePrivileges`)
   - Return `status`.

#### Quirks

- **`QUIRK-B97-03A` (Strict `== 1` test on `hive+0xB80`):** Both Phase 1 and Phase 3 test `*(u8*)(hive + 0xB80) == 1` (not `!= 0`); any value other than `1` passes.
- **`QUIRK-B97-03B` (Asymmetric KCB lock release):** Phase 1 calls `0xbc7a1c(kcb)` and releases via `0xbc72c0(kcb)` on error or before Phase 2. Phase 3 does *not* call `0xbc7a1c(kcb)` (holding exclusive lock from `0x857f54` instead) and therefore does not call `0xbc72c0(kcb)`.

#### Concrete Test Vectors

1. **`0xbc7c6c()` returns `0`:** calls `0x423bd0(&post_list, 0)`, skips all other release calls, returns `0xC0000189`.
2. **Rundown acquisition fails (`ExfAcquireRundownProtection` returns `0`):** calls `0x423bd0`, `0xbc7cac`, returns `0xC0000425`.
3. **Root cell mismatch in Phase 3 (`new_root != old_root`):** does not map cells, releases exclusive lock (`0xbc7a84`), `hive_lock_b`, rundown, `lock_a`, `new_hive`, `alloc_buf`, returns `0xC000000D`.
4. **Full success (`hive+0xA8 = 2`, `hive+0x1010 = 0x10000`, `hive+0xA0 = 0x10002`, `old_node+0x10 = 0x20`, `new_node+0x02 = 0x0020`, `hive+0xD4 = 5`):**
   - Calls `0x99bad8` with `load_hive_flags = 0x2`, `handle_cnt = 2`, `open_flags = 0x01190022`.
   - Updates `new_node+0x02` to `0x002C`, `new_node+0x10` to `0x20`, `hive+0xD4` to `6`.
   - Executes all 5 commit callees and cleanup in exact order, returns `0`.

---

### 2.4 `NT-BATCH97-0004` — `sub_1406d1040` (Kernel Integrity Context Decryption & Dispatch Stub)

- **RVA / Size / Section:** `0x6d1040..0x6d1446` (`.pdata = 1,030 B`, `nat = 1,029 B`, `.text`, `preserve_rax = 0`, `hal = []`).
- **Evidence class:** `decompiler-derived`.
- **Exact Signature (`argc = 2`, non-`GT4`):**
  ```
  fn sub_1406d1040(
      _unused_rcx: u64,     // rcx: unused
      ctx:         *mut u8, // rdx: in/out state & scratch context buffer (at least 0x180 B)
  ) -> u32                  // 0 if already triggered, 1 if decrypted and dispatched
  ```

#### Exact Structure Layout (`ctx`, `rdx`)

Because the binary stores all working variables directly inside `ctx`, every field write below is externally observable and must be preserved at its exact byte offset:

| Offset | Width | Access | Role |
|---|---:|---|---|
| `+0x030` | 4 B | R/W | Gate counter: incremented by `9`; body runs iff post-increment value `== 9` (i.e. initial value `== 0`) |
| `+0x034` | 4 B | W/R | Loop index `i: u32` (`0..count`) |
| `+0x038` | 8 B | W/R | Scratch magic constant (`0x0851_3148_1131_482E`, then `0x0000_0000_1131_482E`) |
| `+0x040` | 8 B | W/R | `buf_base: *mut u64` (decrypted canonical kernel pointer) |
| `+0x048` | 8 B | W/R | Rolling 64-bit stream cipher `state`; post-loop holds `key_final = MAGIC ^ buf_base[0]` |
| `+0x050` | 8 B | W/R | Running cursor `cur: *mut u64` (`buf_base + 8*i`) |
| `+0x05C` | 4 B | W/R | Total qword `count: u32` (initialized to `0x19` [25]; dynamically extended at `i + 1 == 25`) |
| `+0x060` | 8 B | W/R | Per-iteration transformed word scratch |
| `+0x068` | 4 B | W/R | Mode flags `flags_68: u32` (initialized to `0`; read dynamically in case `buf_base` aliases `ctx`) |
| `+0x070` | 8 B | W/R | Per-iteration pre-decryption `orig_word: u64` |
| `+0x078` | 4 B | W | Completion flag, set to `1` before returning `1` |
| `+0x080` | 8 B | W/R | Intermediate `enc_buf_ptr ^ key_xor`, then OR'd with `0xFFFF_8000_0000_0000` |
| `+0x088` | 8 B | W/R | Copy of unaligned `*(u64*)(ctx + 0x111)` (`val_a`) |
| `+0x090` | 8 B | W/R | Copy of unaligned `*(u64*)(ctx + 0x161)` (`rot_a`) |
| `+0x098` | 8 B | W/R | Copy of unaligned `*(u64*)(ctx + 0x159)` (`val_b`) |
| `+0x0A0` | 8 B | W/R | Copy of unaligned `*(u64*)(ctx + 0x161)` (`rot_b`) |
| `+0x0A8` | 8 B | W/R | `target_struct: *const u8 = rol64(val_b, (rot_b & 0x3F) as u32)` (contains `enc_buf_ptr: u64` at `target_struct + 0x40`) |
| `+0x0B8` | 8 B | W/R | Pointer `ctx + 0x161` |
| `+0x0C0` | 8 B | W/R | Pointer `ctx + 0x111` |
| `+0x0C8` | 8 B | W/R | Pointer `ctx + 0x161` |
| `+0x0D0` | 8 B | W/R | Pointer `ctx + 0x159` |
| `+0x0D8` | 8 B | W/R | `key_xor: u64 = ror64(val_a, (rot_a & 0x3F) as u32)` |
| `+0x0E0` | 8 B | W/R | Copy of `orig_word` |
| `+0x0E8` | 8 B | W/R | Copy of `state` |
| `+0x0F0` | 8 B | W/R | `mask_f0: u64 = if (flags_68 & 3) == 0 { 0x77D0 } else { 0 }` |
| `+0x111` | 8 B | R | Unaligned encoded XOR seed `val_a` |
| `+0x159` | 8 B | R | Unaligned encoded `target_struct` pointer `val_b` |
| `+0x161` | 8 B | R | Unaligned rotation count source `rot_a`/`rot_b` |
| `+0x178` | 8 B | W | Saved `buf_base` written prior to dispatch |

#### Global Data RVAs

| RVA | Section | Width | Description |
|---|---|---:|---|
| `0xFC6FB0` | `ALMOSTRO` | 8 B | `g_key1: u64` — XOR key and low-6-bit left-rotation count per qword |
| `0xFC7290` | `ALMOSTRO` | 8 B | `g_key2: u64` — post-byte-swap XOR key per qword |

#### Exact Control-Flow, Arithmetic, and Return Semantics

1. **One-shot gate:**
   - `v = (*(u32*)(ctx + 0x30)).wrapping_add(9); *(u32*)(ctx + 0x30) = v;`
   - If `v != 9`: immediately return `0`.
2. **Decode pointers & initialize rolling state:**
   - Write pointers `ctx+0x161 -> [ctx+0xB8]`, `ctx+0x111 -> [ctx+0xC0]`, `ctx+0x161 -> [ctx+0xC8]`, `ctx+0x159 -> [ctx+0xD0]`, and load unaligned 64-bit values `rot_a -> [ctx+0x90]`, `val_a -> [ctx+0x88]`, `rot_b -> [ctx+0xA0]`, `val_b -> [ctx+0x98]`.
   - `key_xor = ror64(val_a, (rot_a & 0x3F) as u32)` -> `[ctx+0xD8]`.
   - `target_struct = rol64(val_b, (rot_b & 0x3F) as u32)` -> `[ctx+0xA8]`.
   - `*(u32*)(ctx + 0x68) = 0`.
   - `enc_buf_ptr = *(u64*)(target_struct + 0x40)` -> `[ctx+0x48]`.
   - `buf_base = (enc_buf_ptr ^ key_xor) | 0xFFFF_8000_0000_0000u64` -> `[ctx+0x80]`, `[ctx+0x40]`, `[ctx+0x50]`.
   - `state = ror64(buf_base, (buf_base & 0x3F) as u32)` -> `[ctx+0x48]` (exact for all `buf_base & 0x3F in 0..63`, including `0`).
   - `mask_f0 = if (*(u32*)(ctx + 0x68) & 3) == 0 { 0x77D0u64 } else { 0u64 }` -> `[ctx+0xF0]`.
   - `*(u32*)(ctx + 0x5C) = 0x19` (`25`); `*(u32*)(ctx + 0x34) = 0`.
3. **In-place qword decryption loop (`while *(u32*)(ctx + 0x34) < *(u32*)(ctx + 0x5C)`):**
   - Let `i = *(u32*)(ctx + 0x34)`, `cur = *(u64*)(ctx + 0x50)`, `state = *(u64*)(ctx + 0x48)`, `buf_base = *(u64*)(ctx + 0x40)`, `mask_f0 = *(u64*)(ctx + 0xF0)`.
   - `orig_word = *(u64*)cur`; store to `[ctx+0x70]`, `[ctx+0xE0]`, `[ctx+0x60]`; store `state` to `[ctx+0xE8]`.
   - Read `g1 = *(u64*)(image_base + 0xFC6FB0)` and `g2 = *(u64*)(image_base + 0xFC7290)`.
   - Compute decrypted word:
     - `w = rol64(orig_word ^ g1, (g1 & 0x3F) as u32)`
     - `w = (w ^ state).swap_bytes() ^ g2` -> store to `[ctx+0x60]` and `*(u64*)cur`.
     - `w2 = w.wrapping_add(i as u64).wrapping_add(buf_base)` -> store to `*(u64*)cur`.
   - Update rolling `state`:
     - `x = (i as u64) ^ (0xC8u32.wrapping_sub(i) as u64)` (**32-bit wrapping subtraction zero-extended to `u64`**).
     - `rot1 = ((!orig_word) & 0x3F) as u32`.
     - `s1 = state ^ ror64(x, rot1)`.
     - `rot2 = ((orig_word ^ 0x3Au64) & 0x3F) as u32` (equivalent to `(orig_word ^ (-6i64 as u64)) & 0x3F`).
     - `s2 = rol64(s1, rot2)`.
     - `state = buf_base.wrapping_add(s2) ^ mask_f0` -> store to `[ctx+0x48]`.
   - Advance `cur = cur.wrapping_add(8)` -> `[ctx+0x50]`.
   - **Dynamic expansion at `i + 1 == 25` (`i == 24`):**
     - Store `MAGIC = 0x0851_3148_1131_482Eu64` to `[ctx+0x38]`.
     - Let `hdr_mask = MAGIC ^ *(u64*)buf_base`.
     - If `hdr_mask != 0`:
       - `*(u64*)(cur - 8) ^= hdr_mask`
       - `extra_qwords = *(u32*)(cur - 4)` (upper 32 bits of temporarily unmasked `buf_base[24]`)
       - `*(u32*)(ctx + 0x5C) = (*(u32*)(ctx + 0x5C)).wrapping_add(extra_qwords)`
       - `*(u64*)(cur - 8) ^= hdr_mask` (restores `buf_base[24]` to its pre-unmasked value)
   - Store `*(u32*)(ctx + 0x34) = i.wrapping_add(1)`.
4. **Header patch & dispatch:**
   - Store `MAGIC = 0x0851_3148_1131_482Eu64` to `[ctx+0x38]`.
   - `key_final = MAGIC ^ *(u64*)buf_base` -> `[ctx+0x48]`.
   - Store `buf_base` to `[ctx+0x178]`.
   - Store `0x0000_0000_1131_482Eu64` to `[ctx+0x38]`.
   - Overwrite ONLY the low 32 bits at `buf_base`: `*(u32*)buf_base = 0x1131_482Eu32` (bytes `+4..+7` remain unchanged).
   - Read `f = *(u32*)(ctx + 0x68)`:
     - If `(f & 1) != 0`: call `CALL_VA(0x51c2ec)(*(u64*)(ctx + 0xA8), buf_base, key_final)` (3 args).
     - Else: invoke `buf_base` as a function pointer (via `_guard_dispatch_icall` `0x6b77f0`, `rax = buf_base`) with **4 arguments**: `(buf_base, key_final, 0, 0)`.
   - Store `*(u32*)(ctx + 0x78) = 1`.
   - Return `1`.

#### Quirks

- **`QUIRK-B97-04A` (32-bit wrap in `0xC8 - i`):** When dynamic expansion produces `count > 201`, iterations `i > 200` compute `0xC8u32.wrapping_sub(i)` as a zero-extended `u32` (high 32 bits are `0`, NOT sign-extended).
- **`QUIRK-B97-04B` (Unaligned context reads & live `ctx+0x68`):** Offsets `+0x111`, `+0x159`, `+0x161` are unaligned `u64` reads. Although `ctx+0x68` is initialized to `0`, reading it dynamically preserves aliasing semantics if `buf_base` overlaps `ctx`.

#### Concrete Test Vectors

1. **Already triggered (`*(u32*)(ctx + 0x30) = 1`):** writes `*(u32*)(ctx + 0x30) = 10`, returns `0`, no other memory touched.
2. **First iteration exact arithmetic check:**
   - Inputs: `*(u32*)(ctx+0x30) = 0`, `*(u64*)(ctx+0x161) = 0`, `*(u64*)(ctx+0x111) = 0`, `*(u64*)(ctx+0x159) = target_struct`, `*(u64*)(target_struct+0x40) = 0xFFFF_8000_0000_1000`, `g1 = 0`, `g2 = 0`, `buf_base[0] = 0`.
   - Derived: `buf_base = 0xFFFF_8000_0000_1000`, initial `state = 0xFFFF_8000_0000_1000`, `mask_f0 = 0x77D0`.
   - Iteration `i = 0`:
     - `w = 0x0010_0000_0080_FFFF`; `buf_base[0]` becomes `w2 = 0x000F_8000_0081_0FFF`.
     - `x = 0xC8`, `rot1 = 63`, `ror64(0xC8, 63) = 0x190`, `s1 = 0xFFFF_8000_0000_1190`.
     - `rot2 = 58`, `s2 = rol64(s1, 58) = 0x43FF_FE00_0000_0046`.
     - `s3 = buf_base.wrapping_add(s2) = 0x43FF_7E00_0000_1046`.
     - New `state = s3 ^ 0x77D0 = 0x43FF_7E00_0000_6796`.

---

### 2.5 `NT-BATCH97-0005` — `sub_140c5a3d8` (Boot/Init Registry Driver Override Flag Lookup)

- **RVA / Size / Section:** `0xc5a3d8..0xc5a76d` (`.pdata = 917 B`, `nat = 916 B`, `INIT`, `preserve_rax = 0`, `hal = ['xmm_zero_copy']`).
- **Evidence class:** `decompiler-derived`; `official` (`RtlInitUnicodeStringEx`, `UNICODE_STRING`).
- **Exact Signature (`argc = 7` live inputs, `GT4`):**
  ```
  fn sub_140c5a3d8(
      primary_hive:       *mut HHive,      // rcx: primary registry hive
      key_cell:           u32,             // edx: HCELL_INDEX of service/driver key
      _unused_r8:         u32,             // r8d: unused
      _unused_r9:         u64,             // r9:  unused
      _unused_arg5:       u64,             // [RSP0+0x28]: unused (clobbered as local in native binary)
      override_hive:      *mut HHive,      // [RSP0+0x30]: nullable override hive
      override_root_node: *mut CmKeyNode,  // [RSP0+0x38]: nullable override root key node
  ) -> u8                                  // 1 if resolved value == 1, else 0
  ```

#### Exact Structure Layouts

| Struct | Byte Offset | Width | Field | Access |
|---|---:|---:|---|---|
| `HHive` (`primary_hive` / `override_hive`) | `+0x0020` | 8 B | `free_fn: fn(*mut u8, u32)` | Read on `primary_hive`; invoked via CFG trampoline `0x6b77f0` with `(ptr, zero_ext(out_len: u16))` |
| `HHive` | `+0x008C` | 1 B | `flat_flag: u8` | Read; bit 0 selects flat vs paged cell map/release |
| `HCellReleaseEx` (local 8-byte cell reference) | `+0x0000` | 4 B | `cell_index: u32` | Initialized to `0xFFFFFFFF` |
| `HCellReleaseEx` | `+0x0004` | 4 B | `reserved: u32` | Initialized to `0` |

#### Global Data RVAs (`INIT` section `UNICODE_STRING` descriptors)

| RVA | `Length` / `MaxLength` | `Buffer` VA | Role |
|---|---|---|---|
| `0xC7F978` | `0x000A` / `0x000C` (5 wchars) | `0x140C8E988` | Primary target value name queried on override subkey or primary key |
| `0xC7FAD0` | `0x0008` / `0x000A` (4 wchars) | `0x140C8E9C0` | Classification value name queried on primary key for Attempt B |
| `0xC7FA60` | `0x000E` / `0x0010` (7 wchars) | `0x140C8E720` | Override subkey name selected when `(type_dword & 0x0B) != 0` |
| `0xC7FAF0` | `0x0002` / `0x0004` (1 wchar) | `0x140C8EBBC` | Override subkey name selected when `(type_dword & 0x0B) == 0` |

#### Exact Control-Flow, Arithmetic, and Return Semantics

Define `GetCell(h, cell, &ref)` (`0x85d200` if `h+0x8C & 1`, else `0x85d250`) and `ReleaseCell(h, &ref)` (`0x8651c0` if `h+0x8C & 1`, else `0x85e4e0`). Every `HCellReleaseEx` local starts at `{ 0xFFFFFFFF, 0 }`.

1. **Map primary key node:**
   - `result: u8 = 0`, `val_cell: u32 = 0xFFFFFFFF`, `val_hive = NULL`.
   - `key_node = GetCell(primary_hive, key_cell, &ref_key)`.
   - If `key_node == NULL`: return `0` immediately (without releasing `ref_key`).
2. **Override hive lookup (executed iff `override_hive != NULL && override_root_node != NULL`):**
   - **Attempt A (direct subkey match by key name):**
     - `out_len: u16 = 0`; `name_wstr = CALL_VA(0xc5a13c)(primary_hive, key_node, &mut out_len)`.
     - If `name_wstr != NULL`:
       - If `nb_fast_RtlInitUnicodeStringEx(&mut ustr, name_wstr) >= 0`:
         - `sub_cell = CALL_VA(0xa52088)(override_hive, override_root_node, &ustr)`.
         - If `sub_cell != 0xFFFFFFFF`:
           - `sub_node = GetCell(override_hive, sub_cell, &ref_alt)`.
           - If `sub_node != NULL`:
             - `val_hive = override_hive`.
             - `val_cell = CALL_VA(0x88ce90)(override_hive, sub_node, image_base + 0xC7F978)`.
             - `ReleaseCell(override_hive, &ref_alt)`.
       - Free `name_wstr` by calling `(*(u64*)(primary_hive + 0x20))(name_wstr, out_len as u32)` via `_guard_dispatch_icall` (`0x6b77f0`).
       - If `val_cell != 0xFFFFFFFF`: jump to Step 4.
   - **Attempt B (classification-based override subkey lookup):**
     - `type_cell = CALL_VA(0x88ce90)(primary_hive, key_node, image_base + 0xC7FAD0)`.
     - If `type_cell == 0xFFFFFFFF`: jump to Step 5 (**returns `0`, does NOT fall back to Step 3!**).
     - `type_node = GetCell(primary_hive, type_cell, &ref_type_val)`.
     - If `type_node == NULL`: jump to Step 5 (**returns `0`**).
     - `type_data = CALL_VA(0x7f16c4)(primary_hive, type_cell, type_node, &mut data_len, &mut ref_type_data)` (5 args).
     - Unconditionally call `ReleaseCell(primary_hive, &ref_type_val)`.
     - If `type_data == NULL`: jump to Step 5 (**returns `0`**).
     - `chosen_subkey = if (*(u32*)type_data & 0x0B) != 0 { image_base + 0xC7FA60 } else { image_base + 0xC7FAF0 }`.
     - Call `ReleaseCell(primary_hive, &ref_type_data)`.
     - `sub2_cell = CALL_VA(0xa52088)(override_hive, override_root_node, chosen_subkey)`.
     - If `sub2_cell != 0xFFFFFFFF`:
       - `sub2_node = GetCell(override_hive, sub2_cell, &ref_alt)`.
       - If `sub2_node != NULL`:
         - `val_hive = override_hive`.
         - `val_cell = CALL_VA(0x88ce90)(override_hive, sub2_node, image_base + 0xC7F978)`.
         - `ReleaseCell(override_hive, &ref_alt)`.
         - If `val_cell != 0xFFFFFFFF`: jump to Step 4.
     - (If `sub2_cell == 0xFFFFFFFF`, `sub2_node == NULL`, or `val_cell == 0xFFFFFFFF`, fall through to Step 3.)
3. **Primary hive fallback:**
   - `val_hive = primary_hive`.
   - `val_cell = CALL_VA(0x88ce90)(primary_hive, key_node, image_base + 0xC7F978)`.
   - If `val_cell == 0xFFFFFFFF`: jump to Step 5 (returns `0`).
4. **Read final value & test `== 1`:**
   - `val_node = GetCell(val_hive, val_cell, &ref_val)`.
   - If `val_node == NULL`: jump to Step 5 (returns `0`).
   - `val_data = CALL_VA(0x7f16c4)(val_hive, val_cell, val_node, &mut data_len, &mut ref_val_data)` (5 args).
   - Unconditionally call `ReleaseCell(val_hive, &ref_val)`.
   - If `val_data != NULL`:
     - `v = *(u32*)val_data`.
     - Call `ReleaseCell(val_hive, &ref_val_data)`.
     - If `v == 1`: `result = 1`.
5. **Cleanup & return:**
   - Call `ReleaseCell(primary_hive, &ref_key)`.
   - Return `result` (`0` or `1`).

#### Quirks

- **`QUIRK-B97-05A` (Dead stack parameter slot reuse):** The native binary writes local `HCellReleaseEx` values into caller stack slots `[RSP0+0x28]` (`arg5`) and `[RSP0+0x40..+0x57]` (`arg8..10`), indicating an original 10-parameter C prototype with unused parameters `3, 4, 5, 8, 9, 10`. Clean-room code must use its own stack locals and only read `arg1, arg2, arg6, arg7`.
- **`QUIRK-B97-05B` (Asymmetric early exit on missing `0xC7FAD0` value):** When `override_hive` and `override_root_node` are non-null and Attempt A misses, a missing `0xC7FAD0` value on `primary_hive` returns `0` immediately *without* falling back to Step 3, whereas a missing `0xC7FA60`/`0xC7FAF0` subkey in `override_hive` *does* fall back to Step 3.
- **`QUIRK-B97-05C` (Unchecked data length):** Neither `type_data` nor `val_data` checks `data_len >= 4` before reading `*(u32*)`.

#### Concrete Test Vectors

1. **`GetCell(primary_hive, key_cell)` returns `NULL`:** returns `0` with zero release calls.
2. **No override (`override_hive = NULL`), primary `0xC7F978` value = `1`:** skips Attempts A & B, reads primary value, releases `ref_val`, `ref_val_data`, `ref_key`, returns `1`.
3. **Override present, Attempt A misses, `0xC7FAD0` missing:** returns `0` without querying `0xC7F978` on `primary_hive`.
4. **Override present, Attempt A misses, `0xC7FAD0` value = `0x04` (`0x04 & 0x0B == 0`):** selects `0xC7FAF0` subkey; if `0xC7FAD0` value = `0x08` (`0x08 & 0x0B != 0`), selects `0xC7FA60` subkey.

---

### 2.6 `NT-BATCH97-0006` — `sub_1407cb244` (Firmware/EFI Device & Partition File-Path Translator)

- **RVA / Size / Section:** `0x7cb244..0x7cb591` (`.pdata = 845 B`, `nat = 844 B`, `PAGE`, `preserve_rax = 0`, `hal = ['xmm_zero_copy']`).
- **Evidence class:** `decompiler-derived`; `official` (`FILE_PATH`, `OBJECT_ATTRIBUTES`, `IO_STATUS_BLOCK`, `PARTITION_INFORMATION_EX`, `DRIVE_LAYOUT_INFORMATION_EX`, `IOCTL_DISK_GET_PARTITION_INFO_EX`, `IOCTL_DISK_GET_DRIVE_LAYOUT_EX`, `ZwOpenFile`, `ZwDeviceIoControlFile`, `ZwClose`, `ExAllocatePool2`, `ExFreePoolWithTag`).
- **Exact Signature (`argc = 4`, non-`GT4`):**
  ```
  fn sub_1407cb244(
      file_path:   *const u8, // rcx: FILE_PATH structure (double-NUL UTF-16LE path pair at +0x0C)
      target_type: u32,       // edx: translation mode (1 = symlink/ARC, 4 = GPT-override EFI, other = standard EFI)
      out_ctx_a:   u64,       // r8:  opaque target arg1 forwarded to output builder
      out_ctx_b:   u64,       // r9:  opaque target arg2 forwarded to output builder
  ) -> i32                    // NTSTATUS
  ```

#### Exact Structure Layouts

| Struct | Byte Offset | Width | Field | Access |
|---|---:|---:|---|---|
| `FILE_PATH` (`file_path`) | `+0x000C` | variable | `FilePath[]: u16` | Read: NUL-terminated `dev_wstr`, immediately followed by NUL-terminated `rel_wstr` |
| `OBJECT_ATTRIBUTES` (local, `0x30` B) | `+0x00`..`+0x2F` | 48 B | Standard Win64 `OBJECT_ATTRIBUTES` | `Length=0x30`, `RootDirectory=0`, `ObjectName=&dev_name`, `Attributes=0x240`, `SD=0`, `SQOS=0` |
| `PARTITION_INFORMATION_EX` (local, `0x90` B) | `+0x0000` | 4 B | `PartitionStyle: u32` | `0` = MBR, `1` = GPT |
| `PARTITION_INFORMATION_EX` | `+0x0008` | 8 B | `StartingOffset: i64` | Passed by pointer as `arg5` |
| `PARTITION_INFORMATION_EX` | `+0x0010` | 8 B | `PartitionLength: i64` | Passed by pointer as `arg6` |
| `PARTITION_INFORMATION_EX` | `+0x0018` | 4 B | `PartitionNumber: u32` | May be overwritten by `0xab50e0`; passed by pointer as `arg4` |
| `PARTITION_INFORMATION_EX` | `+0x0030` | 16 B | `Gpt.PartitionId: GUID` | Used as `sig_ptr` when `PartitionStyle == 1` |
| `DRIVE_LAYOUT_INFORMATION_EX` (heap) | `+0x0008` | 4 B | `Mbr.Signature: u32` | Copied to local `mbr_signature` when `PartitionStyle == 0` |
| `PartOverrideQuery` (local, 16 B) | `+0x0000` | 8 B | `sig_ptr: *const GUID` | Input to `0xab50e0` |
| `PartOverrideQuery` | `+0x0008` | 4 B | `override_part_num: u32` | Output from `0xab50e0` (initialized to `0`) |
| `PartOverrideQuery` | `+0x000C` | 1 B | `override_flag: u8` | Output from `0xab50e0` (initialized to `0`); non-zero overrides `PartitionNumber` |

#### Exact Control-Flow, Arithmetic, and Return Semantics

1. **Extract device and relative path strings:**
   - Zero `file_handle = 0`, `translated_name`, `dev_name`, `iosb`, `part_query`, `mbr_signature = 0`, and `part_info` (native zeroes `0x8C` bytes at `part_info+0x00`; zeroing full `0x90` bytes is strictly cleaner and unobservable).
   - `dev_wstr = file_path + 0x0C`.
   - Call `nb_fast_RtlInitUnicodeString(&mut dev_name, dev_wstr)`.
   - `rel_wstr = dev_wstr + (dev_name.Length as usize) + 2`.
   - Scan `rel_len: u32 = wcslen(rel_wstr) as u32`; `rel_ptr = if rel_len != 0 { rel_wstr } else { NULL }`.
2. **Mode `target_type == 1`:**
   - `should_free = true`.
   - `st = CALL_VA(0xa7f1cc)(dev_wstr, &mut translated_name)`.
   - If `st < 0`:
     - If `st != 0xC0000024` (`STATUS_OBJECT_TYPE_MISMATCH`): return `st`.
     - Else: `should_free = false`; copy `dev_name` into `translated_name`; `free_ptr = dev_name.Buffer`.
   - Else: `free_ptr = translated_name.Buffer`.
   - `ret = CALL_VA(0x7c965c)(out_ctx_a, out_ctx_b, &translated_name, rel_ptr)`.
   - If `should_free`: call `ExFreePoolWithTag(free_ptr, 0)`.
   - Return `ret`.
3. **Mode `target_type != 1`:**
   - Open device: `st = ZwOpenFile(&mut file_handle, 0x100080, &oa, &mut iosb, 0x3, 0x60)` (`0x6aa470`). If `st < 0`: return `st`.
   - Query partition info: `st = ZwDeviceIoControlFile(file_handle, 0, 0, 0, &mut iosb, 0x00070048, NULL, 0, &mut part_info, 0x90)` (`0x6a9ef0`, 10 args). If `st < 0`: `ZwClose(file_handle)`, return `st`.
   - Inspect `part_info.PartitionStyle`:
     - **`0` (MBR):**
       - Set `buf_sz: u32 = 0x930`. Loop:
         - `buf = nb_fast_sub_140b800f0(0x40 [POOL_FLAG_NON_PAGED], buf_sz as u64, 0x72766E45 ['Envr'])`.
         - If `buf == NULL`: `ZwClose(file_handle)`, return `0xC000009A` (`STATUS_INSUFFICIENT_RESOURCES`).
         - `st = ZwDeviceIoControlFile(file_handle, 0, 0, 0, &mut iosb, 0x00070050, NULL, 0, buf, buf_sz)`.
         - If `st >= 0`: `mbr_signature = *(u32*)(buf + 0x08)`; `ExFreePoolWithTag(buf, 0)`; break loop.
         - Else: `ExFreePoolWithTag(buf, 0)`. If `st == 0xC0000023`: `buf_sz = buf_sz.wrapping_add(buf_sz)` and continue; else `ZwClose(file_handle)`, return `st`.
     - **`1` (GPT):** proceed directly to close.
     - **Any other value:** `ZwClose(file_handle)`, return `0xC0000014` (`STATUS_UNRECOGNIZED_MEDIA`).
   - Call `ZwClose(file_handle)` (`0x6a9ff0`).
   - Select `(sig_ptr, is_gpt)`:
     - If `part_info.PartitionStyle == 1`: `sig_ptr = &part_info.Gpt.PartitionId`, `is_gpt = 1u8`.
     - Else: `sig_ptr = &mbr_signature`, `is_gpt = 0u8`.
   - Final builder dispatch:
     - If `target_type == 4`:
       - If `is_gpt != 0`:
         - Set `part_query = { sig_ptr, 0, 0 }`.
         - Call `st = CALL_VA(0xab50e0)(0 /* unused rcx */, &mut part_query)`.
         - If `st >= 0 && part_query.override_flag != 0`: `part_info.PartitionNumber = part_query.override_part_num`.
       - Return `CALL_VA(0xa7fcc4)(out_ctx_a, out_ctx_b, sig_ptr, &part_info.PartitionNumber, &part_info.StartingOffset, &part_info.PartitionLength, rel_ptr, is_gpt)` (8 args; `arg8` is `u8`).
     - Else (`target_type != 4`):
       - Return `CALL_VA(0x7c9754)(out_ctx_a, out_ctx_b, sig_ptr, &part_info.PartitionNumber, &part_info.StartingOffset, &part_info.PartitionLength, rel_ptr, is_gpt)` (8 args; `arg8` is `u8`).

#### Quirks

- **`QUIRK-B97-06A` (Dead first argument to `0xab50e0`):** `0xab50e0` does not read `rcx` (native leaves volatile `rcx` untouched after `ZwClose`); pass `(0, &part_query)`.
- **`QUIRK-B97-06B` (Empty relative path normalized to NULL):** A zero-length second UTF-16LE string (`rel_wstr[0] == 0`) yields `rel_ptr = NULL`.

#### Concrete Test Vectors

1. **`target_type == 1`, `0xa7f1cc` returns `0xC0000024`, `dev_wstr = L"\\Device\\X"`, `rel_wstr = L""`:** copies `dev_name` into `translated_name`, passes `rel_ptr = NULL` to `0x7c965c`, does *not* call `ExFreePoolWithTag`, returns `0x7c965c`'s status.
2. **`target_type == 2`, `PartitionStyle == 2`:** closes `file_handle`, returns `0xC0000014`.
3. **`target_type == 2`, `PartitionStyle == 0` (MBR), first `0x70050` returns `0xC0000023`, second succeeds with `buf+8 = 0xDEADBEEF`:** allocates `0x930`, frees, allocates `0x1260`, reads `0xDEADBEEF`, frees, closes handle, calls `0x7c9754(..., &mbr_signature, ..., is_gpt = 0)`.
4. **`target_type == 4`, `PartitionStyle == 1` (GPT), `0xab50e0` returns `0` with `override_flag = 1`, `override_part_num = 9`:** replaces `part_info.PartitionNumber` with `9`, calls `0xa7fcc4(..., &Gpt.PartitionId, &part_info.PartitionNumber, ..., is_gpt = 1)`.

---

### 2.7 `NT-BATCH97-0007` — `sub_14081211c` (`SdbpCheckMatchingRegistryValue`)

- **RVA / Size / Section:** `0x81211c..0x81242f` (`.pdata = 787 B`, `nat = 786 B`, `PAGE`, `preserve_rax = 0`, `hal = ['xmm_zero_copy']`).
- **Evidence class:** `decompiler-derived`; `official` (`ZwQueryValueKey`, `KEY_VALUE_FULL_INFORMATION`, `REG_*` constants, `RtlInitUnicodeString`, `_wcsicmp`, `RtlCopyMemory`, `memcmp`).
- **Exact Signature (`argc = 9`, `GT4`):**
  ```
  fn sub_14081211c(
      key_handle:       u64,        // rcx: open registry key HANDLE
      value_name:       *const u16, // rdx: nullable UTF-16LE value name
      expected_type:    u32,        // r8d: REG_* type (0 = existence check only)
      expected_str:     *const u16, // r9:  wildcard pattern for REG_SZ/REG_EXPAND_SZ/REG_MULTI_SZ
      expected_dword:   u32,        // [RSP0+0x28]: expected value for REG_DWORD (4)
      expected_qword:   u64,        // [RSP0+0x30]: expected value for REG_QWORD (11)
      expected_bin_ptr: *const u8,  // [RSP0+0x38]: expected bytes for REG_BINARY (3)
      expected_bin_len: u64,        // [RSP0+0x40]: expected byte length for REG_BINARY (3)
      out_matched:      *mut u32,   // [RSP0+0x48]: PBOOL; written `1` on match, untouched on mismatch/error
  ) -> u32                          // BOOL: 1 = evaluation succeeded (match or mismatch), 0 = internal error
  ```

#### Exact Structure Layout (`KEY_VALUE_FULL_INFORMATION`)

| Offset | Width | Field | Usage |
|---|---:|---|---|
| `+0x04` | 4 B | `Type: u32` | Compared against `expected_type` and dispatched in type switch |
| `+0x08` | 4 B | `DataOffset: u32` | Byte offset from base of `KEY_VALUE_FULL_INFORMATION` to value data (`data_ptr = info + DataOffset`) |
| `+0x0C` | 4 B | `DataLength: u32` | Byte length of value data |

#### Global Data RVAs (`.rdata`)

| RVA | Encoding | Purpose |
|---|---|---|
| `0x3C4A0` | UTF-16LE | `L"dbRegistryDefaultName"` — sentinel name mapping to unnamed `(Default)` registry value |
| `0x3C468` | ASCII | Function name string `"SdbpCheckMatchingRegistryValue"` passed to logger `0x943e5c` |
| `0x3C4D0` | ASCII | `"Failed to allocate memory..."` (lines `0x4B5`, `0x4E5`, `0x4FC`) |
| `0x3C488` | ASCII | `"Failed to read value..."` (line `0x4C0`) |
| `0x3C410` | ASCII | `"Unknown registry value data type..."` (line `0x547`) |

#### Exact Control-Flow, Arithmetic, and Return Semantics

1. **NULL or empty `value_name`:**
   - If `value_name == NULL || value_name[0] == 0`: write `*out_matched = 1`, return `1`.
2. **Resolve value name into `UNICODE_STRING`:**
   - If `nb_fast__wcsicmp(value_name, image_base + 0x3C4A0) == 0`:
     - `nb_fast_RtlInitUnicodeString(&mut ustr, NULL)`.
   - Else:
     - `st = CALL_VA(0x93df94)(&mut expanded_name, value_name)`.
     - If `st < 0`: if `expanded_name != NULL` call `CALL_VA(0x940fe4)(0, expanded_name)`; return `0`.
     - `nb_fast_RtlInitUnicodeString(&mut ustr, expanded_name)`.
3. **Probe required size & allocate `KEY_VALUE_FULL_INFORMATION`:**
   - `result_len: u32 = 0`.
   - `st = ZwQueryValueKey(key_handle, &ustr, 1 [KeyValueFullInformation], NULL, 0, &mut result_len)` (`0x6aa0f0`).
   - If `st < 0 && st != 0x80000005 && st != 0xC0000023`: free `expanded_name` (if non-null), return `1` (mismatch, `*out_matched` untouched).
   - `val_info = CALL_VA(0x9416a4)(0 /* unused rcx */, result_len as u64)`.
   - If `val_info == NULL`: log `CALL_VA(0x943e5c)(1, image_base + 0x3C468, 0x4B5, image_base + 0x3C4D0)`, free `expanded_name` (if non-null), return `0`.
4. **Query full value data:**
   - `st = ZwQueryValueKey(key_handle, &ustr, 1, val_info, result_len, &mut result_len)`.
   - If `st < 0`: log `CALL_VA(0x943e5c)(1, image_base + 0x3C468, 0x4C0, image_base + 0x3C488)`, free `val_info` and `expanded_name`, return `0`.
5. **Compare against expected type & data:**
   - `actual_type = *(u32*)(val_info + 0x04)`.
   - If `expected_type == 0`: `*out_matched = 1`, `ret_ok = 1`, goto Cleanup.
   - If `actual_type != expected_type`: `ret_ok = 1` (`*out_matched` untouched), goto Cleanup.
   - `data_ptr = val_info + (*(u32*)(val_info + 0x08) as u64)`; `data_len = *(u32*)(val_info + 0x0C)`.
   - Switch on `actual_type`:
     - **`1` (`REG_SZ`) or `2` (`REG_EXPAND_SZ`):**
       - `str_buf = CALL_VA(0x9416a4)(0, (data_len as u64) + 2)`.
       - If `str_buf == NULL`: log `CALL_VA(0x943e5c)(1, 0x3C468, 0x4E5, 0x3C4D0)`, `ret_ok = 0`, goto Cleanup.
       - `nb_fast_RtlCopyMemory(str_buf, data_ptr, data_len as u64)`.
       - `*(u16*)(str_buf + 2 * ((data_len as u64) >> 1)) = 0`.
       - If `CALL_VA(0x9441c0)(expected_str, str_buf) != 0`: `*out_matched = 1`.
       - `ret_ok = 1`, goto Cleanup.
     - **`3` (`REG_BINARY`):**
       - If `expected_bin_len == (data_len as u64)` and `nb_fast_memcmp(expected_bin_ptr, data_ptr, expected_bin_len) == 0`: `*out_matched = 1`.
       - `ret_ok = 1`, goto Cleanup.
     - **`4` (`REG_DWORD`):**
       - If `*(u32*)data_ptr == expected_dword`: `*out_matched = 1`.
       - `ret_ok = 1`, goto Cleanup.
     - **`7` (`REG_MULTI_SZ`):**
       - `str_buf = CALL_VA(0x9416a4)(0, (data_len as u64) + 2)`.
       - If `str_buf == NULL`: log `CALL_VA(0x943e5c)(1, 0x3C468, 0x4FC, 0x3C4D0)`, `ret_ok = 0`, goto Cleanup.
       - `nb_fast_RtlCopyMemory(str_buf, data_ptr, data_len as u64)`.
       - `*(u16*)(str_buf + 2 * ((data_len as u64) >> 1)) = 0`.
       - Normalize internal NUL separators to `';'` (`0x003B`):
         - Let `end = str_buf + ((data_len as u64) & !1u64)`.
         - For `p = str_buf; p < end; p += 2`:
           - If `*(u16*)p == 0`:
             - If `*(u16*)(p + 2) == 0`: break (double-NUL terminator).
             - Else: `*(u16*)p = 0x003B`.
       - If `CALL_VA(0x9441c0)(expected_str, str_buf) != 0`: `*out_matched = 1`.
       - `ret_ok = 1`, goto Cleanup.
     - **`11` (`REG_QWORD`):**
       - If `*(u64*)data_ptr == expected_qword`: `*out_matched = 1`.
       - `ret_ok = 1`, goto Cleanup.
     - **Default (any other type):**
       - Log `CALL_VA(0x943e5c)(1, image_base + 0x3C468, 0x547, image_base + 0x3C410)`.
       - `ret_ok = 0`, goto Cleanup.
6. **Cleanup:**
   - Free in exact order if non-null: `CALL_VA(0x940fe4)(0, val_info)`, `CALL_VA(0x940fe4)(0, str_buf)`, `CALL_VA(0x940fe4)(0, expanded_name)`.
   - Return `ret_ok`.

#### Quirks

- **`QUIRK-B97-07A` (Dead first argument to allocator/freer):** Both `0x9416a4` (alloc) and `0x940fe4` (free) take their single live argument in `rdx` (`arg2`); `rcx` (`arg1`) is unused/ignored.
- **`QUIRK-B97-07B` (`*out_matched` write-only-on-match):** Mismatch paths leave `*out_matched` unmodified (callers pre-zero `*out_matched`).
- **`QUIRK-B97-07C` (Unchecked `data_len` for `REG_DWORD`/`REG_QWORD`):** Directly dereferences `*(u32*)data_ptr` / `*(u64*)data_ptr` without checking `data_len >= 4` / `>= 8`.

#### Concrete Test Vectors

1. **`value_name = NULL` or `L""`:** sets `*out_matched = 1`, returns `1`, zero syscalls.
2. **`value_name = L"DBREGISTRYDEFAULTNAME"` (case-insensitive):** calls `RtlInitUnicodeString(&ustr, NULL)` without calling `0x93df94`.
3. **`REG_MULTI_SZ` data `L"ab\0cd\0\0"` (`data_len = 14`):** `str_buf` becomes `L"ab;cd\0\0\0"` before calling `0x9441c0(expected_str, str_buf)`.
4. **Unsupported type (`expected_type = 5`, `actual_type = 5`):** logs line `0x547`, frees buffers, returns `0` (`*out_matched` untouched).

---

### 2.8 `NT-BATCH97-0008` — `sub_14081b0f8` (`AslpEnvResolveVars`)

- **RVA / Size / Section:** `0x81b0f8..0x81b3d4` (`.pdata = 732 B`, `nat = 731 B`, `PAGE`, `preserve_rax = 0`, `hal = []`).
- **Evidence class:** `decompiler-derived`; `official` (`_wcsnicmp`, `RtlStringCchCopyW`, `RtlStringCchCatW`, `STATUS_SUCCESS`, `STATUS_BUFFER_TOO_SMALL`).
- **Exact Signature (`argc = 7`, `GT4`):**
  ```
  fn sub_14081b0f8(
      src_path:    *const u16, // rcx: input UTF-16LE path
      src_cch:     u32,        // edx: input character count (incl. NUL)
      dst_buf:     *mut u16,   // r8:  output UTF-16LE buffer
      dst_cch:     u32,        // r9d: output buffer capacity in WCHARs
      host_arch:   u16,        // [RSP0+0x28]: host architecture identifier
      target_arch: u16,        // [RSP0+0x30]: target architecture identifier
      out_cch:     *mut u32,   // [RSP0+0x38]: receives required/resulting WCHAR count
  ) -> i32                     // NTSTATUS
  ```

#### Global Data Tables & String RVAs

All table accesses use `image_base` (`0x140000000`) plus fixed RVA offsets:

1. **Table 1 — Environment Variable Prefix Table (`image_base + 0xE0A180`, 4 entries, stride `0x18` [24 B]):**

| Field Offset in Entry | RVA Formula (`i = 0..3`) | Width | Field |
|---|---|---:|---|
| `+0x00` | `0xE0A180 + 24*i` | 8 B | `var_name: *const u16` |
| `+0x08` | `0xE0A188 + 24*i` | 8 B | `default_repl: *const u16` |
| `+0x10` | `0xE0A190 + 24*i` | 4 B | `var_cch: u32` |
| `+0x14` | `0xE0A194 + 24*i` | 4 B | `repl_cch: u32` |

2. **Table 2 — Architecture-Pair System Subdirectory Table (`image_base + 0xE0A1E0`, 8 entries, stride `0x10` [16 B]):**

| Field Offset in Entry | RVA Formula (`j = 0..7`) | Width | Field |
|---|---|---:|---|
| `+0x00` | `0xE0A1E0 + 16*j` | 2 B | `host_arch: u16` |
| `+0x02` | `0xE0A1E2 + 16*j` | 2 B | `target_arch: u16` |
| `+0x08` | `0xE0A1E8 + 16*j` | 8 B | `subdir: *const u16` |

3. **String Literals (`.rdata`):**
   - `0x3F5A0`: `L"%systemroot%"` (UTF-16LE)
   - `0x3F520`: `"AslpEnvResolveVars"` (ASCII, logger arg2)
   - `0x3E5C8`: `"RtlStringCchCopyW failed..."` (ASCII, lines `0x3BF`, `0x3E7`, `0x40D`)
   - `0x3DB50`: `"RtlStringCchCatW failed..."` (ASCII, lines `0x3C5`, `0x3CB`, `0x3ED`)
   - `0x3F4B0`: `"Invalid combination of H..."` (ASCII, line `0x3D6`, 6-arg log with `host_arch`, `target_arch`)

#### Exact Control-Flow, Arithmetic, and Return Semantics

- Callees: `CALL_VA(0x286480)` = `RtlStringCchCopyW(dst, dst_cch as u64, src) -> i32`; `CALL_VA(0x4c95a0)` = `RtlStringCchCatW(dst, dst_cch as u64, src) -> i32`; `CALL_VA(0x943e5c)` = variadic logger (5 args on copy/cat errors, 6 args on invalid arch pair).
- Initialize `matched = false`, `arch_matched = false`, `needed_cch: u32 = 0`.
- **Loop `i = 0..4`:**
  - If `matched`: break to **Success** (`*out_cch = needed_cch`, return `0`).
  - If `src_cch <= Table1[i].var_cch`: continue (`i += 1`).
  - If `nb_fast__wcsnicmp(src_path, Table1[i].var_name, Table1[i].var_cch as u64) != 0`: continue (`i += 1`).
  - **Prefix match:**
    - `needed_cch = Table1[i].repl_cch.wrapping_sub(Table1[i].var_cch).wrapping_add(src_cch)`.
    - If `needed_cch > dst_cch`: write `*out_cch = needed_cch`, return `0xC0000023` (`STATUS_BUFFER_TOO_SMALL`).
    - If `i == 0`:
      - Scan ALL 8 entries `j = 0..8` of `Table2` (does **not** break on match):
        - If `Table2[j].host_arch == host_arch && Table2[j].target_arch == target_arch`:
          1. `st = CALL_VA(0x286480)(dst_buf, dst_cch as u64, image_base + 0x3F5A0)`. If `st < 0`: log `(1, 0x3F520, 0x3BF, 0x3E5C8, st)`, return `st` (`*out_cch` untouched).
          2. `st = CALL_VA(0x4c95a0)(dst_buf, dst_cch as u64, Table2[j].subdir)`. If `st < 0`: log `(1, 0x3F520, 0x3C5, 0x3DB50, st)`, return `st`.
          3. `st = CALL_VA(0x4c95a0)(dst_buf, dst_cch as u64, src_path + 2 * (Table1[0].var_cch as usize))`. If `st < 0`: log `(1, 0x3F520, 0x3CB, 0x3DB50, st)`, return `st`.
          4. `arch_matched = true`.
      - If `!arch_matched`:
        - Log `CALL_VA(0x943e5c)(1, image_base + 0x3F520, 0x3D6, image_base + 0x3F4B0, host_arch as u32, target_arch as u32)` (6 args).
        - Fall through to Default Replacement below.
    - **Default Replacement (runs if `!arch_matched`):**
      1. `st = CALL_VA(0x286480)(dst_buf, dst_cch as u64, Table1[i].default_repl)`. If `st < 0`: log `(1, 0x3F520, 0x3E7, 0x3E5C8, st)`, return `st`.
      2. `st = CALL_VA(0x4c95a0)(dst_buf, dst_cch as u64, src_path + 2 * (Table1[i].var_cch as usize))`. If `st < 0`: log `(1, 0x3F520, 0x3ED, 0x3DB50, st)`, return `st`.
    - Set `matched = true`, `i += 1`.
- **After loop (`i == 4`):**
  - If `matched`: write `*out_cch = needed_cch`, return `0`.
  - Else (no prefix matched):
    - `needed_cch = src_cch`.
    - If `src_cch > dst_cch`: write `*out_cch = src_cch`, return `0xC0000023`.
    - `st = CALL_VA(0x286480)(dst_buf, dst_cch as u64, src_path)`.
    - If `st < 0`: log `(1, 0x3F520, 0x40D, 0x3E5C8, st)`, return `st` (`*out_cch` untouched).
    - Write `*out_cch = src_cch`, return `0`.

#### Quirks

- **`QUIRK-B97-08A` (Strict `>` on `src_cch` vs `var_cch`):** `src_cch <= Table1[i].var_cch` skips entry `i` without calling `_wcsnicmp`.
- **`QUIRK-B97-08B` (Full scan of `Table2`):** The `j = 0..7` loop does not `break` after setting `arch_matched = true`.
- **`QUIRK-B97-08C` (`*out_cch` not written on string-helper failure):** Copy/cat failure returns `st` directly without updating `*out_cch`, whereas `STATUS_BUFFER_TOO_SMALL` and `STATUS_SUCCESS` always write `*out_cch`.

#### Concrete Test Vectors

1. **No prefix matched, `src_cch = 12`, `dst_cch = 10`:** writes `*out_cch = 12`, returns `0xC0000023`, never calls `0x286480`.
2. **No prefix matched, `src_cch = 12`, `dst_cch = 16`:** calls `RtlStringCchCopyW(dst_buf, 16, src_path)`; on success writes `*out_cch = 12`, returns `0`.
3. **Entry `i = 0` matched with unknown `(host_arch, target_arch)`:** logs 6-arg warning at line `0x3D6`, falls back to `Table1[0].default_repl` + suffix, writes `*out_cch = Table1[0].repl_cch - Table1[0].var_cch + src_cch`, returns `0`.
4. **Entry `i = 0` matched with known `(host_arch, target_arch)` at `Table2[j]`:** builds `L"%systemroot%" + Table2[j].subdir + (src_path + Table1[0].var_cch)`, writes `*out_cch = needed_cch`, returns `0`.

---

### 2.9 `NT-BATCH97-0009` — `sub_140ba5dec` (`ViDeadlockInitialize` — Driver Verifier Deadlock Detection Initializer)

- **RVA / Size / Section:** `0xba5dec..0xba60aa` (`.pdata = 702 B`, `nat = 701 B`, `PAGEVRFY`, `preserve_rax = 0`, `hal = []`).
- **Evidence class:** `decompiler-derived`; `official` (`ExAllocatePool2`, `ExFreePoolWithTag`, `LIST_ENTRY` initialization, `NPAGED_LOOKASIDE_LIST`).
- **Exact Signature (`argc = 0`, non-`GT4`):**
  ```
  fn sub_140ba5dec() // void
  ```

#### Exact Structure Layout (`ViDeadlockGlobals`, `0x8180` B allocated at `*(u64*)(image_base + 0xFFDA00)`)

| Offset | Width | Field | Initialization |
|---|---:|---|---|
| `+0x0010` | 8 B | `resource_buckets: *mut ListEntry` | `0x3FF0`-byte non-paged array of `1,023` (`0x3FF`) self-linked `LIST_ENTRY` heads (`Flink = Blink = &bucket[i]`) |
| `+0x4010` | 8 B | `thread_buckets: *mut ListEntry` | `0x3FF0`-byte non-paged array of `1,023` (`0x3FF`) self-linked `LIST_ENTRY` heads (`Flink = Blink = &bucket[i]`) |
| `+0x8028` | 4 B | `max_recursion_depth: u32` | `let v = *(u32*)(0xFFDAE8); if v != 0 { v } else { 4 }` |
| `+0x802C` | 4 B | `max_search_nodes: u32` | `let v = *(u32*)(0xFFDAE4); if v != 0 { v } else { 0x3E8 }` (`1000`) |

#### Global Data & Code Pointer RVAs

| RVA | Section | Width | Role |
|---|---|---:|---|
| `0xFFDA00` | `PAGEVRFD` | 8 B | `ViDeadlockGlobals` pointer (set to `0` on allocation rollback) |
| `0xFFDA20` | `PAGEVRFD` | 4 B | Verifier deadlock status bitmask (`|= 0x2` if `[0xF04830] != 0`; `|= 0x4` if `[0xF04838] == 1`) |
| `0xFFDAE4` | `PAGEVRFD` | 4 B | Config override for `globals+0x802C` (default `0x3E8`) |
| `0xFFDAE8` | `PAGEVRFD` | 4 B | Config override for `globals+0x8028` (default `4`) |
| `0xFFF300` | `PAGEVRFD` | 128 B | `NPAGED_LOOKASIDE_LIST` for Thread entries (`'VThr'`, `size = 0x38`) |
| `0xFFF380` | `PAGEVRFD` | 128 B | `NPAGED_LOOKASIDE_LIST` for Resource entries (`'VRes'`, `size = 0xF8`) |
| `0xFFF400` | `PAGEVRFD` | 128 B | `NPAGED_LOOKASIDE_LIST` for Node entries (`'VNod'`, `size = 0xD0`) |
| `0xF03E40` | `.data` | 4 B | Cleared to `0` after all three pool allocations succeed |
| `0xF04248` | `.data` | 4 B | Extra flags (`arg8`) passed to `CALL_VA(0x468ec0)` |
| `0xF04830` | `.data` | 4 B | Pre-allocate/strict mode flag (`!= 0` selects `Allocate` callback `0xBA7920`, elevated depths, pre-population, and `0xFFDA20 |= 0x2`) |
| `0xF04838` | `.data` | 4 B | Feature flag (`== 1` sets `0xFFDA20 |= 0x4`) |
| `0xF04840` | `.data` | 4 B | Bitfield; `(val >> 5) & 1` passed as `arg1` to `CALL_VA(0xba7188)` |
| `0x4C8500` | `.text` | code | Lookaside `Free` callback (`arg3` to `0x468ec0`) |
| `0xBA7920` | `PAGEVRFY` | code | Lookaside `Allocate` callback (`arg2` to `0x468ec0` when `[0xF04830] != 0`, else `0`) |

#### Exact Control-Flow, Arithmetic, and Return Semantics

1. **Allocate `ViDeadlockGlobals` & both hash tables (pool flags `0x40` [`POOL_FLAG_NON_PAGED`], tag `0x6B636C44` [`'Dlck'`]):**
   - `g = nb_fast_sub_140b800f0(0x40, 0x8180, 0x6B636C44)`; store `*(u64*)(0xFFDA00) = g`. If `g == NULL`: return.
   - `t1 = nb_fast_sub_140b800f0(0x40, 0x3FF0, 0x6B636C44)`; store `*(u64*)(*(u64*)(0xFFDA00) + 0x10) = t1`. If `t1 == NULL`: goto Rollback.
   - `t2 = nb_fast_sub_140b800f0(0x40, 0x3FF0, 0x6B636C44)`; store `*(u64*)(*(u64*)(0xFFDA00) + 0x4010) = t2`. If `t2 == NULL`: goto Rollback.
2. **Initialize buckets & thresholds:**
   - Store `*(u32*)(0xF03E40) = 0`.
   - For `i = 0..0x3FF` (`1023` buckets, stride `0x10`):
     - Let `e1 = *(u64*)(g + 0x10) + 16*i`: `*(u64*)(e1 + 8) = e1; *(u64*)(e1) = e1;`
     - Let `e2 = *(u64*)(g + 0x4010) + 16*i`: `*(u64*)(e2 + 8) = e2; *(u64*)(e2) = e2;`
   - Reload `g = *(u64*)(0xFFDA00)`.
   - `*(u32*)(g + 0x8028) = { let v = *(u32*)(0xFFDAE8); if v != 0 { v } else { 4 } }`.
   - `*(u32*)(g + 0x802C) = { let v = *(u32*)(0xFFDAE4); if v != 0 { v } else { 0x3E8 } }`.
3. **Initialize 3 lookaside lists via `CALL_VA(0x468ec0)` (`ExInitializeNPagedLookasideListInternal`, 8 args):**
   - Signature: `(list_ptr, alloc_fn, free_fn, flags: u32, entry_size: u64, tag: u32, depth: u16, extra_flags: u32)`.
   - Before each call, re-read `strict = *(u32*)(0xF04830)` and `extra = *(u32*)(0xF04248)`, setting `alloc_fn = if strict != 0 { image_base + 0xBA7920 } else { 0 }` and `free_fn = image_base + 0x4C8500`, `flags = 0x200`:

   | Order | List RVA | `entry_size` | `tag` | `depth` (`strict == 0`) | `depth` (`strict != 0`) |
   |---:|---|---:|---|---:|---:|
   | 1 | `0xFFF300` | `0x38` (56 B) | `0x72685456` (`'VThr'`) | `0x0020` (32) | `0x0200` (512) |
   | 2 | `0xFFF380` | `0xF8` (248 B) | `0x73655256` (`'VRes'`) | `0x0040` (64) | `0x2000` (8,192) |
   | 3 | `0xFFF400` | `0xD0` (208 B) | `0x646F4E56` (`'VNod'`) | `0x0040` (64) | `0x4000` (16,384) |

4. **Optional pre-population & final activation:**
   - If `*(u32*)(0xF04830) != 0`:
     1. `CALL_VA(0xba7b5c)(image_base + 0xFFF300, 0x200)` (Thread)
     2. `CALL_VA(0xba7b5c)(image_base + 0xFFF400, 0x4000)` (Node — note before Resource)
     3. `CALL_VA(0xba7b5c)(image_base + 0xFFF380, 0x2000)` (Resource)
     4. `*(u32*)(0xFFDA20) |= 0x2`
   - If `*(u32*)(0xF04838) == 1`: `*(u32*)(0xFFDA20) |= 0x4`.
   - `CALL_VA(0xba7188)((*(u32*)(0xF04840) >> 5) & 1)`.
   - Return.
5. **Rollback (on 2nd or 3rd `ExAllocatePool2` failure):**
   - If `*(u64*)(g + 0x10) != 0`: `ExFreePoolWithTag(*(u64*)(g + 0x10), 0)`.
   - Reload `g = *(u64*)(0xFFDA00)`.
   - If `*(u64*)(g + 0x4010) != 0`: `ExFreePoolWithTag(*(u64*)(g + 0x4010), 0)`.
   - Reload `g = *(u64*)(0xFFDA00)`.
   - `ExFreePoolWithTag(g, 0)`.
   - Store `*(u64*)(0xFFDA00) = 0`.
   - Return.

#### Quirks

- **`QUIRK-B97-09A` (Pre-population order differs from init order):** Lookasides are initialized in order `Thread (0xFFF300) -> Resource (0xFFF380) -> Node (0xFFF400)`, but pre-populated in order `Thread (0xFFF300) -> Node (0xFFF400) -> Resource (0xFFF380)`.
- **`QUIRK-B97-09B` (Exact `== 1` test on `0xF04838`):** Unlike `0xF04830` (`!= 0`), `0xF04838` sets bit `0x4` in `0xFFDA20` only when strictly equal to `1`.

#### Concrete Test Vectors

1. **3rd allocation fails:** allocates `g` (`0x8180`) and `t1` (`0x3FF0`), fails on `t2`; frees `t1`, frees `g`, zeroes `[0xFFDA00]`, never initializes lookasides or calls `0xba7188`.
2. **Default config (`[0xFFDAE4]=0`, `[0xFFDAE8]=0`, `[0xF04830]=0`, `[0xF04838]=0`, `[0xF04840]=0x20`):**
   - `g+0x8028 = 4`, `g+0x802C = 1000`, `[0xF03E40] = 0`, all 1,023 buckets in both tables self-linked.
   - 3 lookasides initialized with `alloc_fn = 0`, depths `32 / 64 / 64`; skips `0xba7b5c`; `[0xFFDA20]` unchanged; calls `0xba7188(1)`.
3. **Strict config (`[0xFFDAE4]=500`, `[0xFFDAE8]=12`, `[0xF04830]=1`, `[0xF04838]=1`, `[0xF04840]=0`):**
   - `g+0x8028 = 12`, `g+0x802C = 500`.
   - 3 lookasides initialized with `alloc_fn = image_base + 0xBA7920`, depths `512 / 8192 / 16384`.
   - Calls `0xba7b5c` on `0xFFF300 (512)`, `0xFFF400 (16384)`, `0xFFF380 (8192)`.
   - Sets `[0xFFDA20] |= 0x6`; calls `0xba7188(0)`.
