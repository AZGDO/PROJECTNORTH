# NT-BATCH55-0001 — Clean-Room Behavioral Specifications (High-Excess Code-Bloat Targets)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH55-0001` (items `NT-BATCH55-0001`..`NT-BATCH55-0005`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct PE/unwind/DVRT audit + machine-code behavior analysis; `official` noted for FIPS 180-4 SHA-256 and exported `RtlZeroHeap` contract; prose, tables, and state transitions only — zero pseudocode or disassembly) |
| Context | Top high-excess code-bloat targets slated for `blood/north_ntos_fast/batch55.blood` |

> [!NOTE]
> All 5 targets are **single-chunk**, have **zero base `.reloc` overlaps**, and have **zero DVRT hits** (`sym=7` function overrides and all `movabs`/dynamic-relocation groups checked across every chunk). None of the 5 targets inspect their return address (`_NB_FAST_RETADDR`: **no**) or require `preserve_rax` (**0**).

> [!NOTE]
> For targets #2–#5, raw `.pdata` `[Begin, End)` spans are 1 byte larger than the prompt's body lengths (`1,200` vs `1,199`, `2,434` vs `2,433`, `2,023` vs `2,022`, `2,522` vs `2,521`; target #1 is exact `8,861 B` ending on `ret`). Both are noted per entry; `0x7d1b70`'s `.pdata` range includes a trailing `0xcc` padding byte.

---

## 1. Summary Matrix Ranked by Clean-Room ROI (Bytes Saved / Complexity)

| Rank | Spec ID | RVA | Name | Sec / Chunks / `.pdata` Size | Stock vs Ours (Excess) | Native Frame (`pushes`/`alloc`/`xmm`) | `argc` / Flags | SEH / `/GS` | DVRT / Reloc | Callers | Callees *(in `manifest.tsv`)* | Rewrite Verdict (`batch55.blood`) |
|---:|---|---|---|---|---:|---:|---|---|---|---|---:|---|
| **#1** | `NT-BATCH55-0001` | `0x51f420` | `sub_14051f420` *(4-block SSSE3+BMI2 SHA-256)* | `.text` / 1 / **8,861 B** | `8,861` vs `10,963` (**`+2,102 B`**; `~10.5 KB` total drop) | `1,272 B` (`8`/`0x4b8`/`xmm6..15`) | **4** / none | None / No | `0` / `0` | 1 | **0** | **Trivial / #1 ROI** — reuse `batch54.blood` `sha256_compress_blocks_b54` / `nb_fast_sub_14051c79c` directly; zero asm, zero XMM, zero callees |
| **#2** | `NT-BATCH55-0002` | `0x78f520` | `RtlZeroHeap` *(exported)* | `PAGE` / 1 / **1,200 B** *(prompt: 1,199 B)* | `1,199` vs `2,957` (**`+1,758 B`**, `2.47x`) | `232 B` (`7`/`0xb0`/none) | **2** / none | `__C_specific_handler` (`__except` + `__finally`) / No | `0` / `0` | 0 direct *(export)* | **8** *(0)* | **Moderate w/ SEH caveat** — clean segment walk, no globals, max 6 callee args (`call_va6` exists); must note missing native `__except`/`__finally` |
| **#3** | `NT-BATCH55-0003` | `0x5e75ec` | `sub_1405e75ec` *(NT heap alloc slow-path / carve & virtual alloc)* | `.text` / 1 / **2,434 B** *(prompt: 2,433 B)* | `2,433` vs `4,835` (**`+2,402 B`**, `1.99x`) | `296 B` (`7`/`0xf0`/none) | **6** used / **7** passed (`GT4`) | `__C_specific_handler` (`__finally`) / No | `0` / `0` | 1 | **14** *(1)* | **Medium-Hard w/ SEH caveat** — highest raw excess delta, needs `call_va8` (for 7-arg callee `0x5e83c0`), `lock cmpxchg` PRNG global, and complex heap split/debug logic |
| **#4** | `NT-BATCH55-0004` | `0x7c773c` | `sub_1407c773c` *(SPP / licensing value lookup & CFG dispatch)* | `PAGE` / 1 / **2,023 B** *(prompt: 2,022 B)* | `2,022` vs `4,121` (**`+2,099 B`**, `2.04x`) | `520 B` (`7`/`0x1d0`/none) | **6** (`GT4`) | **`__GSHandlerCheck_SEH`** (2 `__except`) / **Yes** | `0` / `0` | 2 | **18** *(10)* | **Hard / Blocked** — dynamic CFG callback takes **11 args** (no `call_va11` in `exports.blood`), `/GS` cookie, 2 user-mode `__except` scopes, 14 XOR-obfuscated keys |
| **#5** | `NT-BATCH55-0005` | `0x7d1b70` | `sub_1407d1b70` *(session/section cache syscall-like routine)* | `PAGE` / 1 / **2,522 B** *(prompt: 2,521 B)* | `2,521` vs `4,520` (**`+1,999 B`**, `1.79x`) | `376 B` (`7`/`0x140`/none) | **6** (`GT4`) | `__C_specific_handler` (2 `__finally` + 1 `__except(1)`) / No | `0` / `0` | 0 direct *(`.rdata` `0xdb230`)* | **21** *(4)* | **Skip / Lowest ROI** — `MmMapViewOfSection` (**10 args**), `PsCreateSystemThreadEx` (**9 args**), worker thread, 8 RW globals, `ProbeForWrite` `__except(1)` |

---

## 2. `NT-BATCH55-0001` — `0x51f420` (`sub_14051f420`, 4-Block SSSE3+BMI2 SHA-256)

- **Evidence class:** `decompiler-derived` (exact ABI, ISA, batching, stack zeroing) + `official` (FIPS 180-4 SHA-256 compression function; constants at `.rdata` `0x1fa00..0x1fb00` match standard `K[0..63]` word-for-word).
- **Section / chunks / code size:** `.text`, 1 chunk `[0x51f420..0x5216bd)`, **8,861 B** (exact; ends on `ret`).
- **Stack frame / SEH / `/GS`:** Native frame **1,272 B** (`8` GPR pushes + `sub rsp, 0x4b8`; saves `xmm6..xmm15` at `[rsp+0x410..0x4a0]`). No SEH, no `/GS` cookie.
- **DVRT / Relocs:** `0` `sym=7`, `0` `movabs`, `0` other DVRT, `0` base `.reloc` overlaps.
- **Callers:** 1 direct (`.text` `0x51c75d`), inside the SHA-256 dispatcher `0x51c6f0` (sibling to `0x51c79c` SHA-NI path at `0x51c72d` and scalar fallback `0x51cb60` at `0x51c77a`; dispatcher gates `0x51f420` on extended-state feature bits `0x82` and wraps the call in extended-state save/restore `0x49afdc` / `0x4a7dfc`).
- **ISA used in stock:** SSE/SSSE3 (`movdqa`/`movdqu`/`pshufb`/`punpck*`/`paddd`) + BMI2/BMI1 (`rorx`, `andn`). **No AVX/YMM/ZMM, no SHA-NI.**
- **Win64 signature (no `_NB_FAST_ARGC_GT4`, no `_NB_FAST_RETADDR`, no `preserve_rax`):**
  `sub_14051f420(state: *mut [u32; 8], data: *const u8, len: u64, out_rem: *mut u64) -> u64` *(always returns `0` in `rax`; caller ignores return value)*
- **Globals:** Read-only `.rdata` tables only (zero RW globals, zero `gs:` accesses):
  - `0x1fa00..0x1fb00` (`K[0..63]` FIPS 180-4 SHA-256 round constants; `0x1fac0` indexes `K[48..63]`).
  - `0x1fb00..0x1fb10` and `0x1fc20..0x1fc50` (SSSE3 byte-swap and lane-shift `pshufb` masks).
- **Callees:** **None (0).**

**Behavioral contract & edge cases:**
1. Load the 8 host-endian (little-endian x64) `u32` chaining words `H[0..7]` from `state[0..32]`.
2. Record scratch-wipe size as `1,024 B` if `len >= 0xc0` (192 B, 3 blocks), else `64 B`.
3. While `len >= 0xc0`, compress `min(len >> 6, 4)` consecutive 64-byte blocks (3 or 4 blocks per batch, transposing their message schedules in XMM registers), updating `H[0..7]` with standard FIPS 180-4 wrapping 32-bit additions, advancing `data` by `batch * 64`, and decrementing `len` by `batch * 64`.
4. While `len >= 0x40`, compress 1 remaining 64-byte block at a time with standard FIPS 180-4 SHA-256, updating `H[0..7]`, `data += 64`, `len -= 64`.
5. Store updated `H[0..7]` back to `state[0..32]` (unchanged if initial `len < 64`).
6. Always store remaining byte count `len & 0x3f` (`u64`) to `*out_rem` (including when initial `len < 64`).
7. Zero the local message-schedule scratch buffer on stack (64 B or 1,024 B) and return `0`.

- **Feasibility verdict (`batch55.blood`):** **Trivial / #1 highest ROI.** Exact same ABI and mathematical contract as `NT-V111-0003` (`0x51c79c`). Can delegate directly to `batch54.blood`'s existing `sha256_compress_blocks_b54` / `nb_fast_sub_14051c79c` (returning `0`). Eliminates the entire `+2,102 B` excess and shrinks emitted code from `10,963 B` to under ~`100 B` (wrapper) with a tiny frame vs `1,272 B` native. Note the same scalar-vs-SIMD throughput tradeoff documented in `NT-V111-TARGETS-0001.md`.

---

## 3. `NT-BATCH55-0002` — `0x78f520` (`RtlZeroHeap`)

- **Evidence class:** `official` (exported as `RtlZeroHeap` in `.edata`; kernel-mode heap zeroing routine) + `decompiler-derived` (exact segment walk, free-list reinsertion, header encoding, `0xfeeefeee` vs `0` fill, return value, SEH scopes).
- **Section / chunks / code size:** `PAGE`, 1 chunk `[0x78f520..0x78f9d0)`, **1,200 B** `.pdata` span (`1,199 B` cited in prompt).
- **Stack frame / SEH / `/GS`:** Native frame **232 B** (`7` GPR pushes + `sub rsp, 0xb0`; no XMM saves). No `/GS` cookie. Uses `__C_specific_handler` (`0x4fcee0`) with **2 scope entries**:
  - Scope 0 `[0x78f590..0x78f988)`: `__except` filter `0xb0b720` (calls `0x5ef720(exc_code, exc_ptrs)`), handler at `0x78f988` (returns exception code).
  - Scope 1 `[0x78f578..0x78f996)`: `__finally` termination handler `0xb0b73e` (if `prev_block != 0` and heap encoding enabled, recomputes XOR checksum and re-encodes `prev_block` header; if `lock_held != 0`, releases `ExReleaseResourceLite(heap[+0x160])`).
- **DVRT / Relocs:** `0` `sym=7`, `0` `movabs`, `0` other DVRT, `0` base `.reloc` overlaps.
- **Callers:** 0 direct in-image callers; exported in `.edata` as `RtlZeroHeap`.
- **Win64 signature (no `_NB_FAST_ARGC_GT4`, no `_NB_FAST_RETADDR`, no `preserve_rax`):**
  `RtlZeroHeap(heap: u64, flags: u32) -> i32` *(note: returns `0` on both success and `0xddeeddee` sentinel in this kernel build, or exception code if scope 0 catches a fault)*
- **Globals:** None (zero RIP-relative globals, zero `gs:` accesses).
- **Callees (8; 0 in `manifest.tsv`):**

| RVA | Name / Role | Manifest | Max Args |
|---|---|---|---|
| `0x21e620` | `ExAcquireResourceExclusiveLite` | no | 2 |
| `0x276610` | `ExReleaseResourceLite` | no | 1 |
| `0x2d1c8c` | `RtlpLogHeapFailure` (`code = 13`) | no | 6 |
| `0x5ef720` | Heap exception filter *(in scope 0 `0xb0b720`)* | no | 2 |
| `0x5efa6c` | Heap block header decode-failure handler | no | 2 |
| `0x5f0284` | Free-list bucket lookup hint `(heap, size_units)` | no | 2 |
| `0x5f0398` | Free-list bitmap set / insert notification | no | 6 |
| `0x5f0660` | Free-list bitmap clear / remove notification | no | 6 |

**Behavioral contract & edge cases:**
1. If `*(u32*)(heap + 0x10) == 0xddeeddee` (destroyed/invalid sentinel), return `0` immediately without acquiring any lock.
2. Combine `flags |= *(u32*)(heap + 0x74)`. If `(flags & 1) == 0` (`HEAP_NO_SERIALIZE` clear), call `ExAcquireResourceExclusiveLite(*(u64*)(heap + 0x160), 1)` and record `lock_held = 1`.
3. Walk every segment in the doubly-linked list at `heap + 0x120`, iterating blocks from `seg[+0x28]` up to `seg[+0x30]`:
   - If `prev_block != 0` and encoding is enabled (`*(u32*)(heap + 0x7c) != 0`), recompute the 8-bit XOR checksum byte `[+0x0b] = b0 ^ b1 ^ b2` over `[+0x08..+0x0b]` and XOR dword `[+0x08]` with `heap[+0x88]`.
   - If encoding is enabled, decode the current block header `[+0x08]` by XORing with `heap[+0x88]` and validate `[+0x0b] == b0 ^ b1 ^ b2`; on mismatch call `0x5efa6c(heap, block)`.
   - Track `prev_block = block`, `size_units = *(u16*)(block + 0x08)`, `byte_size = size_units << 4`, `entry_flags = *(u8*)(block + 0x0a)`.
   - If the block is **free** (`(entry_flags & 1) == 0`):
     - If `(entry_flags & 8) != 0` (on free list / virtual flag): validate doubly-linked list pointers at `block + 0x10` (on mismatch call `0x2d1c8c(13, heap, node, 0, ...)`), subtract `size_units` from `heap[+0xc0]`, invoke `0x5f0660` if `heap[+0x138]` bitmap tree is present, unlink node, clear `[+0x0a]` and `[+0x0f]`, find insertion point (`0x5f0284` if bitmap present, else `heap + 0x150`), reinsert sorted by decoded `size_units` (logging failure code `13` via `0x2d1c8c` on list corruption), add `size_units` back to `heap[+0xc0]`, and invoke `0x5f0398` if bitmap present. Re-encode block header if encoding enabled, reset `prev_block = 0`.
     - Else: target payload `[block + 0x20, block + byte_size)` (length `byte_size - 0x20`). If `(*(u8*)(heap + 0x70) & 0x40) != 0 && (entry_flags & 0x04) != 0`, fill full dwords with `0xfeeefeee`; otherwise fill full dwords with `0x00000000` (using aligned qword stores with optional leading/trailing dword).
   - Advance to next block: if `*(u8*)(block + 0x0f) == 3`, jump to `(block + 0x40) + *(u64*)(block + 0x38)`; else `block += size_units << 4`.
4. Cleanup (normal exit or `__finally` `0xb0b73e`): re-encode `prev_block` if non-null and encoding enabled; if `lock_held`, call `ExReleaseResourceLite(*(u64*)(heap + 0x160))`.
5. Return `0` on normal exit, or the caught exception status if scope 0 triggers.

- **Feasibility verdict (`batch55.blood`):** **Moderate / #2 ROI.** Smallest non-crypto target (`1,200 B`), `argc = 2` (no `GT4`), zero globals, and all callees take `<= 6` args (`Hal.call_va1..6` already exist). **Caveat:** pure Blood cannot register the `__C_specific_handler` frame (`__except` filter `0x5ef720` + `__finally` `0xb0b73e`); if a caller relies on catching access violations or releasing the heap lock + re-encoding headers on exception unwind, skipping SEH is unsafe unless verified. Also note `RtlZeroHeap` returns `0` (`NTSTATUS` `STATUS_SUCCESS`) on the normal path here rather than `TRUE` (`1`).

---

## 4. `NT-BATCH55-0003` — `0x5e75ec` (`sub_1405e75ec`, NT Heap Allocation Slow Path / Carve & Virtual Alloc)

- **Evidence class:** `decompiler-derived`.
- **Section / chunks / code size:** `.text`, 1 chunk `[0x5e75ec..0x5e7f6e)`, **2,434 B** `.pdata` span (`2,433 B` cited in prompt).
- **Stack frame / SEH / `/GS`:** Native frame **296 B** (`7` GPR pushes + `sub rsp, 0xf0`; no XMM saves). No `/GS` cookie. Uses `__C_specific_handler` (`0x4fcee0`) with **1 scope entry**:
  - Scope 0 `[0x5e776f..0x5e7f56)`: `__finally` termination handler `0x6d291a` (if `lock_held != 0`, releases `ExReleaseResourceLite(heap[+0x160])`).
- **DVRT / Relocs:** `0` `sym=7`, `0` `movabs`, `0` other DVRT, `0` base `.reloc` overlaps.
- **Callers:** 1 direct (`.text` `0x6dfc32`).
- **Win64 signature (`_NB_FAST_ARGC_GT4` required; no `_NB_FAST_RETADDR`, no `preserve_rax`):**
  `sub_1405e75ec(heap: u64, flags: u32, req_size: u64, alloc_size: u64, lock_held_slot: u8, out_kind: *mut u32, aligned_size_unused: u64) -> u64`
  - Stack args (`entry_rsp = caller_rsp - 8 = rsp + 0x128`): `lock_held_slot` (`+0x28`, initialized to `0` at entry and overwritten internally as `lock_held`), `out_kind` (`+0x30`, written `3` for normal path or `4` for large/virtual/fallback path), `aligned_size_unused` (`+0x38`, passed by caller `0x6dfc2d` and unread inside callee).
  - Returns user pointer (`block + 0x10` or virtual header `+ 0x40`) in `rax`, or `0` on failure.
- **Globals:**
  - `0xe28380` (`.data`, **RW**, `lock cmpxchg` loop): 64-bit xorshift PRNG state (`>> 12`, `<< 25`, `>> 27`) used to randomize virtual-block guard offset (`0..15` pages).
  - `0xf46c78` (`KdDebuggerEnabled`, `.data`, **RO**): gates debug breakpoint (`int3`) after `"HEAP: Free Heap block %p modified at %p after it was freed\n"` `DbgPrint`.
  - `0x42e40` (`.rdata`, **RO**): 16-byte tail-check fill pattern (`0xabababab` × 4).
  - `0x6c9860` (`.rdata`, **RO**): format string for modified-free-block diagnostic.
- **Callees (14; 1 in `manifest.tsv`):**

| RVA | Name / Role | Manifest | Max Args |
|---|---|---|---|
| `0x6b7410` | `RtlCompareMemoryUlong` | **YES** (`nb_fast_RtlCompareMemoryUlong`) | 3 |
| `0x21e620` | `ExAcquireResourceExclusiveLite` | no | 2 |
| `0x276610` | `ExReleaseResourceLite` | no | 1 |
| `0x2cf180` | `DbgPrint` | no | 3 |
| `0x2d1c8c` | `RtlpLogHeapFailure` (`code = 3` or `13`) | no | 6 |
| `0x45834c` | Virtual-block commit/reserve quota check | no | 4 |
| `0x5e83c0` | Free-block split helper | no | **7** *(needs `call_va8` padded or new `call_va7`)* |
| `0x5e91d8` | Extend/grow heap segment | no | 2 |
| `0x5e9bcc` | Allocate virtual/large heap block | no | 4 |
| `0x5efa6c` | Heap block header decode-failure handler | no | 2 |
| `0x5f0284` | Free-list bucket lookup hint | no | 2 |
| `0x5f0660` | Free-list bitmap clear / remove notification | no | 6 |
| `0x6c3a40` | `memset` (zero-init) | no | 3 |
| `0xad3810` | `RtlGetNtGlobalFlags` | no | 0 |

**Behavioral contract & edge cases:**
1. **Path selection:** If `(flags & 0x3c01_0f60) == 0 && req_size < 0x8000_0000`, enter fast-carve mode (`out_kind = 3`, `block_units = max(alloc_size >> 4, 2)` adding `0x10` if rounded `< 2`). Otherwise enter extended mode (`out_kind = 4`): reject `req_size > 0x7fff_ffff_ffff_ffff` returning `0`; round `max(req_size, 0x20)` up using `heap[+0x100]` / `heap[+0x108]`; add `0x10` if `(flags & 0x3c00_0100) != 0 || heap[+0x148] != 0` (tail-check / extra header).
2. If `(flags & 0x800000)` is set and `RtlGetNtGlobalFlags()` bit 11 is clear, set entry flag bit `0x08` (`HEAP_ZERO_MEMORY`).
3. Acquire `ExAcquireResourceExclusiveLite(heap[+0x160], 1)` unless `(flags & 1) != 0`.
4. **Large/virtual branch (`block_units > *(u32*)(heap + 0x94)`):** Requires `heap[+0x70] & 2`, else return `0` (`0xc0000023`). Round `alloc_size + 0x38` to page boundary, check quota via `0x45834c` (fail -> `0xc000012d` / `0`), advance global xorshift PRNG at `0xe28380` via `lock cmpxchg`, allocate via `0x5e9bcc` (on failure bump `heap[+0x280]` and return `0`), populate virtual header at `+0x20..+0x3f`, update totals `heap[+0x250/0x258]`, optionally encode header, insert into `heap + 0x110` list (checking links else `0x2d1c8c(13)`), return `virt + 0x40`.
5. **Free-list search / heap grow:** Look up candidate via `0x5f0284(heap, block_units)`. Decode and validate header if encoding enabled (`0x5efa6c` on mismatch). If found and large enough, verify free-list links (`0x2d1c8c(13)` on corruption), decrement `heap[+0xc0]`, remove from bitmap (`0x5f0660`), unlink; otherwise re-encode and call `0x5e91d8(heap, alloc_size)` to extend segment and unlink new block (fail -> `0xc0000017` / `0`).
6. **Extended free-check:** In extended mode, if `(entry_flags & 4) != 0`, verify payload `[block+0x20..)` equals `0xfeeefeee` via `RtlCompareMemoryUlong`; on mismatch emit `DbgPrint` (`0x6c9860`) and `int3` if `KdDebuggerEnabled`. If `(entry_flags & 1) != 0` (already busy), call `0x2d1c8c(3, ...)` and return `0`.
7. **Carve / split:** Compute `remainder = block_units_avail - block_units`. If `remainder == 1`, fold extra unit into allocated block; if `remainder >= 2`, call `0x5e83c0` to split off remainder.
8. **Zero/fill/tail-guard & lock release:** On fast-carve path, re-encode header, release lock early, then zero payload via `memset` if `zero_flag` (`0x08`) set. On extended path, either `memset(0)` if `zero_flag` set or fill `0xbaadf00d` if `heap[+0x70] & 0x40`, stamp 16-byte `0xabababab` tail guard if `heap[+0x70] & 0x20`, zero 16-byte extra trailer if `entry_flags & 2`, re-encode header, then release lock on exit.

- **Feasibility verdict (`batch55.blood`):** **Medium-Hard / #3 ROI.** Highest raw excess (`+2,402 B`), but substantial semantic complexity (`14` callees, only `1` in manifest, 7-arg split helper `0x5e83c0`, `lock cmpxchg` on global PRNG `0xe28380`, `KdDebuggerEnabled` check, `DbgPrint`, free-block integrity check, and `__finally` lock-release handler `0x6d291a`). Best tackled after #1 and #2.

---

## 5. `NT-BATCH55-0004` — `0x7c773c` (`sub_1407c773c`, Software Licensing / SPP Value Lookup & CFG Dispatch)

- **Evidence class:** `decompiler-derived`.
- **Section / chunks / code size:** `PAGE`, 1 chunk `[0x7c773c..0x7c7f23)`, **2,023 B** `.pdata` span (`2,022 B` cited in prompt).
- **Stack frame / SEH / `/GS`:** Native frame **520 B** (`7` GPR pushes + `sub rsp, 0x1d0`; no XMM saves). **Uses `/GS` cookie (`0xe0a740` + `__security_check_cookie` `0x6a9380`).** Uses **`__GSHandlerCheck_SEH` (`0x6a92e4`)** with **2 scope entries**:
  - Scope 0 `[0x7c79b6..0x7c79f7)`: `__except` filter `0xb0c1aa` (returns `1` iff `gs:[0x188]->PreviousMode (+0x232) != 0`), handler sets `found = 1` and stores exception status.
  - Scope 1 `[0x7c7aa2..0x7c7ac4)`: `__except` filter `0xb0c1e6` (same `PreviousMode != 0` filter), handler stores exception status and jumps to pool cleanup.
- **DVRT / Relocs:** `0` `sym=7`, `0` `movabs`, `0` other DVRT, `0` base `.reloc` overlaps.
- **Callers:** 2 direct (`PAGE`: `0x9565da`, `0x95664a`).
- **Win64 signature (`_NB_FAST_ARGC_GT4` required; no `_NB_FAST_RETADDR`, no `preserve_rax`):**
  `sub_1407c773c(ctx: u64, value_name: *const UNICODE_STRING, out_type: *mut u32, value_buf: u64, value_buf_len: u32, result_len: *mut u32) -> i32`
  - Stack args (`entry_rsp = caller_rsp - 8 = rsp + 0x208`): `value_buf_len` (`+0x28`), `result_len` (`+0x30`).
- **Globals:**
  - `0xe0a740` (`.data`, **RO**): `/GS` `__security_cookie`.
  - `0xfd8398` (`PAGEDATA`, **RW**): optional fallback license-query callback pointer (invoked via CFG `0x6b77f0` with **11 arguments**!).
  - `0xb490d0` (`.rdata`, **RO**): 14-entry table (stride `0x28` = 40 B): `{ enc_str_ptr: u64, byte_len: u16, fn1: u64, fn2: u64, needs_lock: u8 }`. Entry keys are XOR-obfuscated UTF-16LE strings decoded with rolling key `((off << 8) | (off + 1) | 0x5555)` (starting `off = 1`), covering names including `Kernel-Session-Machine-Identifier`, `Security-SPP-GenuineLocalStatus`, `Security-SPP-Reserved-TBLState`, `Security-SPP-Reserved-TBLRemainingTime`, `Security-SPP-Reserved-LocalHardwareId`, `Kernel-OsProduct-PFN`, `Kernel-OsProduct-ContentId`, `Kernel-ExpirationDate`, etc.
  - `0xb49b30` / `0xb49b40` (`.rdata`, **RO**): lookup descriptor and `UNICODE_STRING` pattern; plus 7 stack-referenced wide denylist strings (`0x6ccee0..0x6cd0e0`: `Security-SPP-GenuineLocalStatus`, `Security-SPP-Action-StateData`, `Security-SPP-LastWindowsActivationHResult`, `Security-SPP-LastWindowsActivationTime`, `Kernel-ExpirationDate`, `SMR-HostManaged-Enabled`, `TerminalServices-RemoteConnectionManager-AllowAppServerMode`).
  - `gs:[0x188]`: current `ETHREAD` (`+0x1e4` `KernelApcDisable`, `+0x232` `PreviousMode` in SEH filters).
- **Callees (18; 10 in `manifest.tsv`):**

| RVA | Name / Role | Manifest | Max Args |
|---|---|---|---|
| `0x219490` | `sub_140219490` *(push-lock exclusive wait)* | **YES** (`nb_fast_sub_140219490`) | 3 |
| `0x219a30` | `sub_140219a30` *(acquire auto-boost entry)* | **YES** (`nb_fast_sub_140219a30`) | 3 |
| `0x34abd0` | `sub_14034abd0` *(release auto-boost entry)* | **YES** (`nb_fast_sub_14034abd0`) | 1 |
| `0x2744b0` | `KeLeaveCriticalRegion` | **YES** (`nb_fast_KeLeaveCriticalRegion`) | 0 |
| `0x27a040` | `ExfReleasePushLockShared` | **YES** (`nb_fast_ExfReleasePushLockShared`) | 1 |
| `0x27c9d0` | `ExfTryToWakePushLock` | **YES** (`nb_fast_ExfTryToWakePushLock`) | 1 |
| `0x4ffb50` | `_wcsicmp` | **YES** (`nb_fast__wcsicmp`) | 2 |
| `0x6c3640` | `RtlCopyMemory` | **YES** (`nb_fast_RtlCopyMemory`) | 3 |
| `0x6c3910` | `memcmp` | **YES** (`nb_fast_memcmp`) | 3 |
| `0xb800f0` | `ExAllocatePool2` (`'SLS '`) | **YES** (`-`) | 3 |
| `0x219c4c` | Push-lock shared wait | no | 4 |
| `0x4bd23c` | Registry/policy store query helper | no | 6 |
| `0x6a9380` | `__security_check_cookie` | no | 1 |
| `0x6b77f0` | `__guard_dispatch_icall` (CFG indirect call) | no | **11** *(no `call_va11` in `exports.blood`!)* |
| `0x7c6af4` | License policy cache init/refresh | no | 1 |
| `0x7c7458` | Fallback target-context builder | no | 2 |
| `0x9195e0` | `RtlEqualUnicodeString` | no | 3 |
| `0xb80870` | `ExFreePoolWithTag` | no | 2 |

**Behavioral contract & edge cases:**
1. Validate `value_name != 0`, `result_len != 0`, `value_name->Buffer != 0`, `value_name->Length >= 2`; else return `STATUS_INVALID_PARAMETER` (`0xc000000d`).
2. Call `0x7c6af4(ctx)` to refresh/check cache status.
3. Scan the 14-entry XOR-obfuscated table `0xb490d0`: XOR-encode `value_name` into a stack buffer matching the rolling key and compare via `memcmp`. If matched, record `fn1` and `needs_lock`.
4. **Matched `fn1` path:** If `needs_lock != 0`, enter critical region and acquire shared push-lock at `ctx + 0xb6f8`. Call `fn1(ctx, out_type, value_buf, value_buf_len, result_len, &handled)` via CFG (`0x6b77f0`) inside SEH scope 0. Release push-lock and leave critical region. If `handled != 0`: inside SEH scope 1, if `st >= 0 && *result_len > value_buf_len`, return `STATUS_BUFFER_TOO_SMALL` (`0xc0000023`); jump to pool cleanup and return `st`.
5. **Unmatched / unhandled path:** If refresh status `< 0`, fail with that status. Otherwise query policy store via `0x4bd23c`. If fallback callback `0xfd8398` is non-null, store flag non-zero, `value_name` != `0xb49b40` descriptor string, allocate null-terminated UTF-16 copy (`'SLS '`), and verify not in the 7 denylisted wide strings via `_wcsicmp`, then invoke `0x7c7458` and call fallback `0xfd8398` via CFG (`0x6b77f0`, **11 arguments**!). If still allowed, call `0x4bd23c` again; if it returns `0xc000003e` (`STATUS_DATA_ERROR`), acquire exclusive push-lock at `ctx + 0xb6f8` and set `*(u8*)(ctx + 0xb790) = 1`.
6. **Secondary `fn2` hook:** Re-scan `0xb490d0` for `fn2`. If non-null and status is non-negative, `0xc0000034`, or `0xc0000225`, invoke `fn2` via CFG (`0x6b77f0`).
7. Free temporary pool allocations (`ExFreePoolWithTag`), verify `/GS` cookie, and return status.

- **Feasibility verdict (`batch55.blood`):** **Hard / Blocked on primitives & SEH.** Despite having `10/18` callees in `manifest.tsv`, it requires: (a) an **11-argument indirect CFG call** (`Hal.call_va11` does not exist; `exports.blood` tops out at `call_va9`), (b) **2 user-mode SEH `__except` scopes** (`__GSHandlerCheck_SEH`) catching faults during `fn1` and `*result_len` dereference, and (c) embedding/referencing the 14-entry XOR-obfuscated `.rdata` table and 7 wide denylist strings.

---

## 6. `NT-BATCH55-0005` — `0x7d1b70` (`sub_1407d1b70`, Session/Section Cache Syscall-Style Routine)

- **Evidence class:** `decompiler-derived`.
- **Section / chunks / code size:** `PAGE`, 1 chunk `[0x7d1b70..0x7d254a)`, **2,522 B** `.pdata` span (`2,521 B` cited in prompt; final byte is `0xcc` padding).
- **Stack frame / SEH / `/GS`:** Native frame **376 B** (`7` GPR pushes + `sub rsp, 0x140`; no XMM saves). No `/GS` cookie. Uses `__C_specific_handler` (`0x4fcee0`) with **3 scope entries**:
  - Scope 0 `[0x7d1ce4..0x7d1e2d)`: `__finally` handler `0xb0c70c` (releases `ERESOURCE` `0xeeef70` and leaves critical region).
  - Scope 1 `[0x7d1e6a..0x7d2456)`: `__finally` handler `0xb0c72e` (releases `ERESOURCE` `0xeeef70` and leaves critical region).
  - Scope 2 `[0x7d2477..0x7d2505)`: `__except(1)` constant-execute handler at `0x7d2505` (catches user-mode `ProbeForWrite` faults on the 4 output pointers, returns exception code in `eax`).
- **DVRT / Relocs:** `0` `sym=7`, `0` `movabs`, `0` other DVRT, `0` base `.reloc` overlaps.
- **Callers:** 0 direct `call`/`jmp` callers; referenced by RVA in `.rdata` table at `0xdb230` and in `GFIDS` (`0x1774ae`).
- **Win64 signature (`_NB_FAST_ARGC_GT4` required; no `_NB_FAST_RETADDR`, no `preserve_rax`):**
  `sub_1407d1b70(flags: u32, index: u32, out_index: *mut u32, out_flags: *mut u32, out_size: *mut u32, out_base: *mut u64) -> i32`
  - Stack args (`entry_rsp = caller_rsp - 8 = rsp + 0x178`): `out_size` (`+0x28`), `out_base` (`+0x30`).
- **Globals (8 mutable + 2 system globals):**
  - `0xfc3804` (`InitSafeBootMode`, **RO**): must be `0`, else `STATUS_UNSUCCESSFUL` (`0xc0000001`).
  - `0xe0ec40` (`.data`, **RW**, init `0x2710` = `10000`): active cache count / generation threshold.
  - `0xe0ec44` (`.data`, **RW**, init `1`): one-shot flag cleared after calling `0x7d1090(1)`.
  - `0xeeef50` (`.data`, **RW**): primary section object pointer.
  - `0xeeef58` (`.data`, **RW**): mode-`0x100` section object pointer.
  - `0xeeef68` (`.data`, **RW**): lazily allocated 240-byte (`30 * 8 B`, pool tag `'Pfmc'`) section pointer array (installed via `lock cmpxchg`).
  - `0xeeef70` (`.data`, **RW**): pointer to `ERESOURCE` guarding cache state.
  - `0xeeef90` (`.data`, **RW**): persisted mode/policy flags (`0x1c0000` bits + low nibble `0xf`).
  - `0xeeef98` (`.data`, **RW**): last-refresh `SharedUserData.SystemTime` timestamp (read from `0xfffff78000000014`, 1-hour = `0x861c46800` 100ns throttle via `lock cmpxchg`).
  - `gs:[0x188]`: current `ETHREAD` (`+0xb8` `KPROCESS`, `+0x1e4` `KernelApcDisable`, `+0x232` `PreviousMode`).
- **Callees (21; 4 in `manifest.tsv`):**

| RVA | Name / Role | Manifest | Max Args |
|---|---|---|---|
| `0x21b3c0` | `ExAcquireResourceSharedLite` | **YES** (`nb_fast_ExAcquireResourceSharedLite`) | 2 |
| `0x2744b0` | `KeLeaveCriticalRegion` | **YES** (`nb_fast_KeLeaveCriticalRegion`) | 0 |
| `0x413860` | `KeInitializeEvent` | **YES** (`nb_fast_KeInitializeEvent`) | 3 |
| `0xb800f0` | `ExAllocatePool2` (`'Pfmc'`, 240 B) | **YES** (`-`) | 3 |
| `0x217eb0` | `KeWaitForSingleObject` / `KeWaitForMutexObject` | no | 5 |
| `0x21e620` | `ExAcquireResourceExclusiveLite` | no | 2 |
| `0x276610` | `ExReleaseResourceLite` | no | 1 |
| `0x2ad01c` | Unmap view in session space helper | no | 2 |
| `0x3a7800` | `ExConvertExclusiveToSharedLite` | no | 1 |
| `0x6a9ff0` | `ZwClose` | no | 1 |
| `0x6c3a40` | `memset` | no | 3 |
| `0x7d0118` | Section access/state transition check | no | 3 |
| `0x7d09a4` | Periodic view refresh (1-hr throttle) | no | 2 |
| `0x7d1090` | State notification helper | no | 1 |
| `0x7d18f0` | Session policy update helper | no | 1 |
| `0x83f808` | Lazy `ERESOURCE` initializer | no | 1 |
| `0x840360` | `PsCreateSystemThreadEx` (worker `0x7d12d0`) | no | **9** |
| `0x8aac94` | `MmUnmapViewOfSection` | no | 4 |
| `0x931660` | `MmMapViewOfSection` | no | **10** *(no `call_va10` in `exports.blood`!)* |
| `0x932460` | `MmMapViewInSessionSpace` | no | 3 |
| `0xb80870` | `ExFreePoolWithTag` | no | 2 |

**Behavioral contract & edge cases:**
1. Require `PreviousMode != KernelMode` and `InitSafeBootMode == 0`, else return `STATUS_UNSUCCESSFUL` (`0xc0000001`). Reject any flag bit in `0xffe0fe81` with `STATUS_INVALID_PARAMETER` (`0xc000000d`).
2. Lazily initialize `ERESOURCE` `0xeeef70` via `0x83f808`.
3. **Policy-update mode (`flags & 0x20000`):** Reject invalid combinations of `0x1c0000`. If bits match `0xeeef90 & 0x1c0000`, return `0`. Under exclusive lock (scope 0 `__finally`), re-check bits, transition existing `0xeeef50` section via `0x7d0118` (returning `0xc00000bb` if trying to clear while section exists), update `0xeeef90`, optionally map `0xeeef50` in session space (`MmMapViewInSessionSpace`) to update header flags at `+0x30`, unmap via `0x2ad01c`, notify `0x7d18f0` and `0x7d1090(4)`, release lock, return `0`.
4. **Query/map mode:** Under shared lock (scope 1 `__finally`), merge mode bits from `0xeeef90` (returning `0xc0000098` if disallowed without bit `0x10`). Select target section slot by `flags & 0x130`:
   - `0x10`: primary slot `0xeeef50` (validates `index < 10000` when `0xe0ec40 >= 10000`, else clears `0xe0ec44` after `0x7d1090(1)` and returns `0xc000000d`).
   - `0x20`: lazily allocate 30-slot pointer array (`'Pfmc'`, 240 B) at `0xeeef68` via `lock cmpxchg`, require `index < 30` and `0xe0ec40 != 10000`, select `arr[index]`.
   - `0x100`: slot `0xeeef58`, seed `0xeeef98` from `SharedUserData.SystemTime` if slot null.
5. If selected section slot is null, drop shared lock, acquire exclusive lock, re-check mode/slot, spawn worker thread `0x7d12d0` via `PsCreateSystemThreadEx`, close handle (`ZwClose`), wait on stack `KEVENT`, read result status/flags, and convert lock back to shared (`ExConvertExclusiveToSharedLite`).
6. If `out_base != 0`, check section via `0x7d0118` (except mode `0x100`), map into current process via `MmMapViewOfSection` (**10 args**). For mode `0x100`, if `SharedUserData.SystemTime - 0xeeef98 > 0x861c46800` (1 hour), claim refresh slot via `lock cmpxchg` and invoke `0x7d09a4(view, size)` (rolling back timestamp on failure).
7. Release lock and leave critical region. Inside scope 2 `__except(1)`, perform inline `ProbeForWrite` (`< 0x7fffffff0000`) and store non-null outputs (`out_base`, `out_size`, `out_index`, `out_flags`). On exit (or fault), if a mapped view remains unowned, unmap via `0x8aac94(process, view, 0, 0)`.

- **Feasibility verdict (`batch55.blood`):** **Skip / Lowest ROI.** Too many hard blockers for `+1,999 B`: requires `MmMapViewOfSection` (**10 args**, no `call_va10`), `PsCreateSystemThreadEx` (9 args) spawning kernel thread `0x7d12d0`, `MmMapViewInSessionSpace`, **8 mutable globals**, `KUSER_SHARED_DATA` direct read, `lock cmpxchg`, and **3 SEH scopes** including `__except(1)` over 4 user-mode `ProbeForWrite` outputs (unsafe to drop without kernel exception handling).

---

## 7. Verification Plan

- **`NT-BATCH55-0001` (`0x51f420`):** Reuse `batch54.blood` SHA-256 unit tests in `tests.blood` covering `len < 64` (state untouched, `*out_rem = len`), `len == 64`, `len == 192` (`0xc0`, 3-block batch entry), `len == 256` (`0x100`, 4-block batch), `len == 320` (4-block batch + 1-block tail), and non-multiple-of-64 lengths; verify return value is `0`.
- **`NT-BATCH55-0002` (`0x78f520`):** If implemented in `batch55.blood`, unit test destroyed sentinel (`0xddeeddee` -> `0`, no lock taken), empty segment list, free block zeroing vs `0xfeeefeee` fill when `(heap[+0x70] & 0x40) && (entry_flags & 0x04)`, and verify `0` return status. Confirm via QEMU whether any caller exercises the `0x5ef720` exception filter.
- **`NT-BATCH55-0003` (`0x5e75ec`):** Only consider after `#1` and `#2`; verify `Hal.call_va8` padding (or add `call_va7`) for `0x5e83c0`, heap-encoding round-trip, and `out_kind` (`3` vs `4`) outputs.
- **`NT-BATCH55-0004` (`0x7c773c`) & `NT-BATCH55-0005` (`0x7d1b70`):** Leave native until/unless Blood gains `call_va10`/`call_va11` and SEH exception handling (or prove zero-fault contracts).
