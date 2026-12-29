# NT-BATCH96-0001 — Clean-Room Behavioral Specifications (Boot Graphics Initializer, Kernel Shim Engine Phase 0/1 Initializer, TrueType Simple Glyph Outline Parser, Interrupt-Steering Cluster Registration, WHEA PRM Physical-Address Translation Unpacker, Pending Driver Operations Registry Migrator, Parenthesized Dotted-Integer Tuple Parser, Boot-Driver IAT Import-Graph Builder, and Adjacent Range-Tree Coalescer)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH96-0001` (items `NT-BATCH96-0001`..`NT-BATCH96-0009`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Dossier source | `analysis/corpus/wave1/batch96.txt` (pre-audited: `safe=1`, `flags=[0]`, `UNWIND_INFO flags=0`, 0 exports, 0 base `.reloc`, 0 DVRT, 0 FP math, 0 `KUSER_SHARED_DATA`/`PTE_BASE`/`fs:`/CR/DR/MSR/indirect calls-jumps/reachable `int3`, 0 overlaps with `pn_fast1259`/`NT-BATCH89`/other `batch90..139` shards) |
| Primary evidence class | `decompiler-derived` (machine-code behavioral analysis of the pre-audited dossier; `target-binary-fact` for PE section, `.pdata`, RVA, global-data, and callee-address metadata; `official` for WDK-documented `LIST_ENTRY`, `GROUP_AFFINITY`, `KAFFINITY_EX`, `RTL_RB_TREE`, `ExAllocatePool2`, `ExFreePoolWithTag`, `KeAcquireSpinLockRaiseToDpc`, `KeReleaseSpinLock`, `KeAddGroupAffinityEx`, `EtwRegister`, `MmGetPhysicalAddress`, `DbgPrintEx`, `RtlImageDirectoryEntryToData`, `RtlRbRemoveNode`, `WheaPrmTranslatePhysicalAddress`, `KseRegisterShim`, `wcscpy_s`, `strtoul`, OpenType `glyf` format, and `[MS-ERREF]` `NTSTATUS` contracts; clean-room prose, tables, formulas, and test vectors only — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch96`) |

> [!NOTE]
> **Batch totals & ABI summary (`target-binary-fact`):**
> - **Function count:** **9** (`NT-BATCH96-0001`..`NT-BATCH96-0009`).
> - **Size total:** **`9,783 B .pdata` / `9,774 B` native** (`nat == pdata - 1` on all 9 functions).
> - **Section distribution:** `4 .text`, `4 INIT`, `1 PAGEBGFX`.
> - **`GT4` (`argc > 4`) functions:** **2** — `NT-BATCH96-0004` (`0x32ff7c`, `argc = 5`) and `NT-BATCH96-0007` (`0xc25140`, `argc = 5`).
> - **`preserve_rax != 0` functions:** **0** (all 9 have `preserve_rax = 0`).
> - **HAL intrinsics required:** `xmm_zero_copy` (`0001`, `0004` — 16-byte unaligned loads/stores/zeroing lowered to paired 64-bit accesses), `fastfail` (`0004` — `__fastfail(3)` = `FAST_FAIL_CORRUPT_LIST_ENTRY`), and 32-bit atomic compare-exchange / fetch-add (`0002`).

---

## 1. Summary Table

| Spec ID | RVA Range | `.pdata` | `nat` | Sec | `argc` | `GT4` | `preserve_rax` | Callees (`*` = `nb_fast_*`, others `CALL_VA`) |
|---|---|---:|---:|---|---:|---|---:|---|
| `NT-BATCH96-0001` | `0xbc3400..0xbc3c67` | 2,151 B | 2,150 B | `PAGEBGFX` | 2 | No | 0 | `0x2cf760` (`DbgPrintEx`), `0x2f3560` (`MmGetPhysicalAddress`), `0x4718f0`, `0x4719ac`, `0x4b5ddc`, `0x4b63c4`, `0x505f80*` (`wcscpy_s`), `0x69bbb4`, `0x69c06c`, `0x6c3640*` (`RtlCopyMemory`), `0x6c3a40*` (`memset`), `0xbbe008`, `0xbbf634`, `0xbbf678`, `0xbbf828`, `0xbbf8c4`, `0xbbfcfc`, `0xbc0e70`, `0xc7dd9c`, `0xc7de80`, `0xc7ec24` |
| `NT-BATCH96-0002` | `0xc3954c..0xc39af9` | 1,453 B | 1,452 B | `INIT` | 2 | No | 0 | `0x49b818`, `0x49b848`, `0x4e1980`, `0x748c80` (`KseRegisterShim`), `0x74a780`, `0x940538`, `0x9406ec`, `0xa72030` (`EtwRegister`), `0xc39440`, `0xc39f5c`, `0xc3a0c4`, `0xc3a5ec` |
| `NT-BATCH96-0003` | `0x4706fc..0x470b85` | 1,161 B | 1,160 B | `.text` | 4 | No | 0 | `0x470b8c*`, `0x471858`, `0x4718d4`, `0x4f93e0*`, `0x6c3a40*` (`memset`) |
| `NT-BATCH96-0004` | `0x32ff7c..0x330383` | 1,031 B | 1,030 B | `.text` | **5** | **Yes** | 0 | `0x211c70*` (`KeAcquireSpinLockRaiseToDpc`), `0x2722c0` (`KeAddGroupAffinityEx`), `0x32f794`, `0x32f8a0`, `0x33f194`, `0x33f1f4`, `0x3878a0*` (`KeReleaseSpinLock`), `0x482950`, `0x6c3a40*` (`memset`), `0xa72030` (`EtwRegister`), `0xb800f0*` (`ExAllocatePool2`), `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH96-0005` | `0x544898..0x544c2f` | 919 B | 918 B | `.text` | 2 | No | 0 | `0x65e170` (`WheaPrmTranslatePhysicalAddress`), `0x6c3a40*` (`memset`) |
| `NT-BATCH96-0006` | `0xc33b10..0xc33e5d` | 845 B | 844 B | `INIT` | 3 | No | 0 | `0x8ef4c8`, `0x8ef83c`, `0x94a398`, `0x98cf60`, `0x9cb4f8`, `0x9cb6f8`, `0xa2edd4`, `0xa6dae4` |
| `NT-BATCH96-0007` | `0xc25140..0xc25454` | 788 B | 787 B | `INIT` | **5** | **Yes** | 0 | `0x4fee88` (`strtoul`) |
| `NT-BATCH96-0008` | `0xc68ac8..0xc68da4` | 732 B | 731 B | `INIT` | 0 | No | 0 | `0x20867c*`, `0x20892c`, `0x2d1a10`, `0x3c1b10*` (`RtlImageDirectoryEntryToData`), `0x4d7d60*`, `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH96-0009` | `0x4de71c..0x4de9db` | 703 B | 702 B | `.text` | 3 | No | 0 | `0x230874`, `0x34e1e0*` (`RtlRbRemoveNode`), `0x3fb464`, `0x48a188`, `0x4afb8c`, `0x7ac304`, `0x7ac48c`, `0xa79174` |

### `GT4` (`argc > 4`) Function Inventory (2 total)
1. **`NT-BATCH96-0004`** (`0x32ff7c`, `argc = 5`): 5th argument `out_affinity: *mut GROUP_AFFINITY` is read from `entry_rsp + 0x28` (`[rbp + 0x50]`).
2. **`NT-BATCH96-0007`** (`0xc25140`, `argc = 5`): 5th argument `count3: u32` is read from `entry_rsp + 0x28` (`[rsp + 0xa0]`).

---

## 2. Verified `NTSTATUS` Constants Used Across Batch 96

| Constant | Hex Value | Used By |
|---|---:|---|
| `STATUS_SUCCESS` | `0x00000000` | All (except `0007` which returns `u8` boolean) |
| `STATUS_PENDING` | `0x00000103` | `0002` |
| `STATUS_NO_MORE_ENTRIES` | `0x8000001A` | `0006` |
| `STATUS_UNSUCCESSFUL` | `0xC0000001` | `0002`, `0003`, `0005` |
| `STATUS_INVALID_PARAMETER` | `0xC000000D` | `0001`, `0003` |
| `STATUS_NO_MEMORY` | `0xC0000017` | `0001` |
| `STATUS_OBJECT_NAME_NOT_FOUND` | `0xC0000034` | `0006` |
| `STATUS_REVISION_MISMATCH` | `0xC0000059` | `0001` |
| `STATUS_INSUFFICIENT_RESOURCES` | `0xC000009A` | `0001`, `0003`, `0004`, `0008` |
| `STATUS_NOT_SUPPORTED` | `0xC00000BB` | `0002`, `0005` |
| `STATUS_INVALID_ADDRESS` | `0xC0000141` | `0009` |
| `STATUS_KEY_DELETED` | `0xC000017C` | `0006` |
| `STATUS_NOT_FOUND` | `0xC0000225` | `0008` |
| `STATUS_RANGE_NOT_FOUND` / merge incompatibility | `0xC0000282` | `0009` |
| `STATUS_ADDRESS_NOT_ASSOCIATED` / missing left node | `0xC000028C` | `0009` |
| `STATUS_INVALID_IMAGE_HASH` / disallowed boot-driver import | `0xC00004C0` | `0008` |
| `STATUS_INVALID_TOKEN` / context token mismatch | `0xC0000719` | `0009` |

---

## 3. Clean-Room Behavioral Specifications

---

### `NT-BATCH96-0001` — `sub_140bc3400` (`0xbc3400..0xbc3c67`, `PAGEBGFX`, 2,151 B `.pdata`, 2,150 B `nat`)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for layout/RVAs; `official` for `MmGetPhysicalAddress`, `DbgPrintEx`, `wcscpy_s`, `RtlCopyMemory`, `memset`).
- **Purpose:** Boot Graphics (`BGFX`) subsystem initializer supporting three distinct operating modes selected by bit 20 (`0x00100000`) of input flags and the `phase` argument: (A) re-initialization / resume when flag bit 20 is set, (B1) early phase (`phase == 0xFFFFFFFF`) using caller-provided scratch pool, and (B2) full/late phase (`phase != 0xFFFFFFFF`) cloning the descriptor block, building an internal bitmap-managed pool, copying fonts/logo/strings/cursor descriptors, and snapshotting framebuffer geometry.
- **Exact signature:** `fn(ctx: *const BgfxInitParam, phase: u32) -> i32` (`argc = 2`, `GT4 = No`, `preserve_rax = 0`).

#### Struct Layouts (`target-binary-fact`)

**`BgfxInitParam` (`ctx`, at least `0x1a8` B = 424 B):**

| Offset | Width | Field / Role |
|---|---:|---|
| `+0x00` | `u32` | Total size of cloned block (overwritten in cloned copy at `buf + 0x00`) |
| `+0x10` | `u64` | Optional resume/resource pointer (checked non-zero in Branch A1) |
| `+0x20` | opaque | Embedded display/graphics sub-descriptor passed by address (`ctx + 0x20`) to `0x69bbb4` |
| `+0x48` | `*const u8` | Optional primary (system) font blob pointer |
| `+0x50` | `u32` | Primary font blob byte length |
| `+0x54` | `u32` | Additional internal pool byte capacity requested when primary font is present |
| `+0x58` | `*const u8` | Optional auxiliary font/resource blob pointer |
| `+0x60` | `u32` | Auxiliary blob byte length |
| `+0x64` | `[u8; 16]` | 16-byte config/color/GUID block copied to `0xef03c8..0xef03d7` in Phase `-1` |
| `+0x74` | `u32` | Structure version/revision (must be `>= 5`; also checked `>= 3` and `>= 5` later) |
| `+0x78` | `u32` | Initialization flags (masked with `0x16FF0000`; bit 20 = `0x00100000` selects Branch A; bit 20 set in cloned copy) |
| `+0x7c` | `u32` | Secondary flags copied to `0xef0394` in Branch B2 |
| `+0x80` | `*const u8` | Optional secondary resource/font blob pointer |
| `+0x88` | `u32` | Secondary blob byte length |
| `+0x90` | `*const u8` | Optional logo/image buffer pointer |
| `+0xa0` | `u32` | Logo/image buffer byte length |
| `+0xa4` | `u64` | Unaligned 8-byte logo metadata copied to `0xef03ec` |
| `+0xb8` | `u64` | Optional sub-object input pointer passed to `0x69c06c` |
| `+0xd8` | `*const u16` | Optional NUL-terminated UTF-16LE string pointer |
| `+0xe8` | `u64` | Opaque context value copied to `0xef0430` |
| `+0xf0` | `*mut u8` | Scratch/framebuffer pool buffer pointer (zeroed in cloned copy) |
| `+0xf8` | `u32` | Scratch pool byte length (zeroed in cloned copy) |
| `+0x100` | `*const [u8; 0x24]` | Optional 36-byte descriptor #1 (zeroed in clone unless copied; passed to `0xbbf8c4`) |
| `+0x108` | `*const [u8; 0x24]` | Optional 36-byte descriptor #2 (zeroed in clone unless copied; passed to `0xbbfcfc`) |
| `+0x110..+0x18f` | `[u8; 0x80]` | 128-byte palette/theme block copied to `0xef0470..0xef04ef` |
| `+0x190` | `u32` | Parameter copied to `0xef04f8` |
| `+0x194` | `u64` | Unaligned 8-byte parameter copied to `0xef0510` when `version >= 3` |
| `+0x19c` | `u32` | Parameter copied to `0xef0518` when `version >= 3` |
| `+0x1a0` | `u32` | Parameter copied to `0xef051c` when `version >= 5` |

**`BgfxBlobDesc` (`0x18` B when heap-allocated, `0x20` B slot when embedded in clone):**

| Offset | Width | Field / Role |
|---|---:|---|
| `+0x00` | `*mut u8` | Data base pointer |
| `+0x08` | `u32` | Byte length |
| `+0x0c` | `u32` | Ownership/embedded flag (`1` for embedded/in-place descriptors; `0` for heap-cloned `+0x58` descriptor in Branch B2) |
| `+0x10` | `*mut u8` | Current/base data pointer duplicate (set equal to `+0x00`) |

#### Global Data RVAs (`target-binary-fact`)

| RVA | Section | Width / Layout | Role |
|---|---|---|---|
| `0xbc3d60` | `PAGEBGFX` | ASCII NUL-terminated string | `"BGFX system font initial..."` (`DbgPrintEx` error format string) |
| `0xe64790` | `.data` | Static struct/bitmap | Allocator metadata passed to `0xbbf634` in Phase `-1` |
| `0xef0320..0xef033f` | `.data` | 32 B (`+0x04: u32`, `+0x08: u32`, `+0x0c: u32`, `+0x10: u32` format) | Active framebuffer geometry block (zeroed in Branch A1; snapshotted in Branch B2) |
| `0xef0340` | `.data` | `u64` | Active framebuffer virtual address (zeroed in Branch A1; passed to `MmGetPhysicalAddress` in Branch B2) |
| `0xef0370` | `.data` | `u64` | Cached framebuffer physical address |
| `0xef0378`, `0xef037c`, `0xef0380` | `.data` | `u32` each | Copies of `0xef0328`, `0xef0324`, `0xef032c` respectively |
| `0xef0388` | `.data` | `u32` | Mapped pixel format (`0xef0330 == 4 -> 3`; `== 5 -> 4`; else `0`) |
| `0xef0390`, `0xef0394` | `.data` | `u32`, `u32` | Primary BGFX global state flags & secondary flags |
| `0xef03c0` | `.data` | `*mut u8` | Cloned `BgfxInitParam` + embedded pools allocation |
| `0xef03c8..0xef03d7` | `.data` | `[u8; 16]` | Copy of `ctx + 0x64..0x73` |
| `0xef03d8..0xef042f` | `.data` | `0x58` B zeroed block | `+0x00` (`0xef03d8`): logo ptr; `+0x10` (`0xef03e8`): `u32` logo len; `+0x14` (`0xef03ec`): `u64` logo meta; `+0x40` (`0xef0418`): `0x69c06c` output; `+0x48` (`0xef0420`): wide string copy |
| `0xef0430` | `.data` | `u64` | Copy of `ctx + 0xe8` |
| `0xef0438`, `0xef0440`, `0xef0448` | `.data` | `*mut BgfxBlobDesc` each | Auxiliary (`+0x58`), system font (`+0x48`), and secondary (`+0x80`) descriptors |
| `0xef0450`, `0xef0458` | `.data` | `u64`, `u64` | Results of `0xbbfcfc(ctx+0x108)` and `0xbbf8c4(ctx+0x100)` respectively |
| `0xef0460`, `0xef0468` | `.data` | `LIST_ENTRY` (`Flink`, `Blink`) | Doubly-linked list head initialized empty in Branch B1 |
| `0xef0470..0xef04ef` | `.data` | `[u8; 0x80]` | Copy of `ctx + 0x110..0x18f` |
| `0xef04f8`, `0xef0510`, `0xef0518`, `0xef051c` | `.data` | `u32`, `u64`, `u32`, `u32` | Copies of `ctx+0x190`, `ctx+0x194`, `ctx+0x19c`, `ctx+0x1a0` |

#### Callee Contracts (`target-binary-fact`)

| Callee | Args | Role |
|---|---|---|
| `0x2cf760` (`DbgPrintEx`) | `(0x65, 0, base + 0xbc3d60)` | Logs system font init failure |
| `0x2f3560` (`MmGetPhysicalAddress`) | `(va: u64) -> u64` | Translates framebuffer VA at `0xef0340` |
| `0x4718f0` | `(ptr: *mut u8)` | Frees internal allocation |
| `0x4719ac` | `(bytes: u64) -> *mut u8` | Allocates internal buffer (argument zero-extended when `u32`) |
| `0x4b63c4` / `0x4b5ddc` | `()` | Acquires / releases BGFX initialization lock |
| `0x505f80` (`nb_fast_wcscpy_s`) | `(dst: *mut u16, cap_elems: usize, src: *const u16) -> i32` | Copies wide string from `ctx+0xd8` |
| `0x69bbb4` | `(sub: *const u8) -> i32` | Validates/initializes display sub-descriptor `ctx+0x20` |
| `0x69c06c` | `(src: u64, out: *mut u64) -> i32` | Initializes optional sub-object from `ctx+0xb8` into `0xef0418` |
| `0x6c3640` (`nb_fast_RtlCopyMemory`) | `(dst, src, len)` | Copies font/logo/resource blobs |
| `0x6c3a40` (`nb_fast_sub_1406c3a40`) | `(dst, 0, 0x58)` | Zeroes `0xef03d8..0xef042f` |
| `0xbbe008`, `0xbc0e70`, `0xbbf678` | `()` | Re-init sub-handlers and failure cleanup |
| `0xbbf634` | `(pool_buf: *mut u8, pool_bytes: u32, meta: *mut u8)` | Initializes internal pool allocator |
| `0xbbf828` | `(0, ptr_f0: u64, len_f8: u32, ptr_10: u64)` | Resumes/binds pool in Branch A1 |
| `0xbbf8c4`, `0xbbfcfc` | `(desc_ptr: u64) -> u64` | Processes `ctx+0x100` and `ctx+0x108` |
| `0xc7dd9c` | `(ctx: *const BgfxInitParam) -> u32` | Computes initial global flags in Branch B1 (see `QUIRK-B96-0001`) |
| `0xc7de80` | `(desc: *mut BgfxBlobDesc, mode: u32) -> i32` | Registers font/resource descriptor (`mode = 0` or `1`) |
| `0xc7ec24` | `(ctx: *const BgfxInitParam, phase: u32) -> i32` | Completes display/boot-logo phase setup |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Pre-checks:**
   - If `ctx == NULL` -> return `0xC000000D`.
   - If `*(u32*)(ctx + 0x74) < 5` (unsigned) -> return `0xC0000059`.
   - Let `masked_flags = *(u32*)(ctx + 0x78) & 0x16FF0000` and `g = *(u32*)(0xef0390)`.
   - If `(g & 0x01) != 0 && (g & 0x04) == 0 && (masked_flags & 0x00100000) == 0` -> return `0xC000000D`.
2. **Branch A — `(masked_flags & 0x00100000) != 0`:**
   - Call `0x4b63c4()`.
   - If `phase == 0xFFFFFFFF`:
     - Set `*(u64*)(0xef0340) = 0`.
     - Set `*(u32*)(0xef0390) = (*(u32*)(0xef0390) & 0xFFFFFFFD) | 0x00101800`.
     - Zero 32 bytes at `0xef0320..0xef033f` (four `u64` zeros).
     - Call `st = 0x69bbb4(ctx + 0x20)`. If `st < 0` -> **return `st` immediately** (see `QUIRK-B96-0002`).
     - Clear bit 13 (`0x2000`) in `*(u32*)(0xef0390)`.
     - If `*(u64*)(ctx + 0x10) == 0`: set `*(u64*)(0xef0458) = 0` and `*(u64*)(0xef0450) = 0`.
     - Else: call `0xbbf828(0, *(u64*)(ctx + 0xf0), *(u32*)(ctx + 0xf8), *(u64*)(ctx + 0x10))`; store `*(u64*)(0xef0458) = 0xbbf8c4(*(u64*)(ctx + 0x100))`; store `*(u64*)(0xef0450) = 0xbbfcfc(*(u64*)(ctx + 0x108))`.
     - Call `0xbc0e70()`.
   - Else (`phase != 0xFFFFFFFF`):
     - Clear bit 12 (`0x1000`) in `*(u32*)(0xef0390)`.
     - Call `0xbbe008()`.
   - Call `0x4b5ddc()`, set `*(u32*)(0xef0390) |= 1`, return `0`.
3. **Branch B1 — `(masked_flags & 0x00100000) == 0 && phase == 0xFFFFFFFF`:**
   - Call `base_flags = 0xc7dd9c(ctx)`; store `*(u32*)(0xef0390) = base_flags | 0x0C04`.
   - Initialize `LIST_ENTRY` at `0xef0460`: `Flink = Blink = base + 0xef0460`.
   - If `*(u64*)(ctx + 0xf0) == 0 || *(u32*)(ctx + 0xf8) == 0` -> return `0xC000009A` (without calling `0xbbf678`).
   - Call `0xbbf634(*(u64*)(ctx + 0xf0), 0x4000, base + 0xe64790)`.
   - Call `st = 0x69bbb4(ctx + 0x20)`. If `st < 0` -> call `0xbbf678()`, return `st`.
   - Copy 16 bytes `ctx + 0x64..0x73` -> `0xef03c8..0xef03d7`.
   - If `*(u64*)(ctx + 0x58) != 0`:
     - Call `p = 0x4719ac(0x18)`. If `p == NULL` -> call `0xbbf678()`, return `0xC0000017`.
     - Populate `BgfxBlobDesc` at `p`: `+0x00 = *(u64*)(ctx+0x58)`, `+0x08 = *(u32*)(ctx+0x60)`, `+0x0c = 1`, `+0x10 = *(u64*)(ctx+0x58)`.
     - Store `*(u64*)(0xef0438) = p`.
     - Call `st = 0xc7de80(p, 0)`. If `st < 0` -> call `0xbbf678()`, return `st`.
   - If `*(u32*)(ctx + 0x74) >= 3`: store `*(u64*)(0xef0510) = *(u64*)(ctx + 0x194)` and `*(u32*)(0xef0518) = *(u32*)(ctx + 0x19c)`.
   - Store `*(u32*)(0xef04f8) = *(u32*)(ctx + 0x190)`.
   - Call `st = 0xc7ec24(ctx, 0xFFFFFFFF)`.
   - If `st < 0` -> call `0xbbf678()`, return `st`.
   - Else -> set `*(u32*)(0xef0390) |= 1`, return `0` (even if `st > 0`).
4. **Branch B2 — `(masked_flags & 0x00100000) == 0 && phase != 0xFFFFFFFF`:**
   - Call `0x4b63c4()`.
   - Call `st = 0x69bbb4(ctx + 0x20)`. If `st < 0` -> call `0x4b5ddc()`, call `0xbbf678()`, return `st`.
   - Snapshot framebuffer geometry:
     - `*(u64*)(0xef0370) = MmGetPhysicalAddress(*(u64*)(0xef0340))`.
     - `*(u32*)(0xef0378) = *(u32*)(0xef0328)`; `*(u32*)(0xef037c) = *(u32*)(0xef0324)`; `*(u32*)(0xef0380) = *(u32*)(0xef032c)`.
     - `*(u32*)(0xef0388) = match *(u32*)(0xef0330) { 4 => 3, 5 => 4, _ => 0 }`.
   - Copy 128 bytes (`0x80` B) from `ctx + 0x110..0x18f` -> `0xef0470..0xef04ef`.
   - Compute contiguous buffer layout (all arithmetic 32-bit wrapping `u32`, then zero-extended):
     - If `*(u64*)(ctx + 0x48) != 0`: `hdr1 = 0x20`, `sz1 = (*(u32*)(ctx + 0x50).wrapping_add(0xf)) & 0xFFFFFFF0`, `extra = *(u32*)(ctx + 0x54)`; else `hdr1 = 0`, `sz1 = 0`, `extra = 0`.
     - If `*(u64*)(ctx + 0x80) != 0`: `hdr2 = 0x20`, `sz2 = (*(u32*)(ctx + 0x88).wrapping_add(0xf)) & 0xFFFFFFF0`; else `hdr2 = 0`, `sz2 = 0`.
     - `pool_sz = extra.wrapping_add(0x4070)`.
     - `meta_sz = ((pool_sz >> 3).wrapping_add(0xf)) & 0xFFFFFFF0`.
     - `meta_off = 0x1b0u32.wrapping_add(hdr1).wrapping_add(sz1).wrapping_add(hdr2).wrapping_add(sz2)`.
     - `total_alloc = meta_off.wrapping_add(pool_sz).wrapping_add(meta_sz)`.
   - Call `buf = 0x4719ac(total_alloc as u64)`; store `*(u64*)(0xef03c0) = buf`.
   - If `buf == NULL` -> call `0x4b5ddc()`, call `0xbbf678()`, return `0xC0000017`.
   - Copy `0x1a8` bytes (`424` B) from `ctx[0..0x1a8]` to `buf[0..0x1a8]`.
   - Patch cloned block:
     - `*(u32*)(buf + 0x00) = total_alloc`; `*(u32*)(buf + 0x78) |= 0x00100000`.
     - `*(u64*)(buf + 0xf0) = 0`; `*(u32*)(buf + 0xf8) = 0`; `*(u64*)(buf + 0x108) = 0`; `*(u64*)(buf + 0x100) = 0`.
   - Initialize embedded pool: `meta_ptr = buf + meta_off`, `pool_ptr = meta_ptr + meta_sz`; call `0xbbf634(pool_ptr, pool_sz, meta_ptr)`.
   - System font 1: store `*(u64*)(0xef0440) = 0`. If `sz1 != 0`:
     - `desc1 = buf + 0x1b0`, `dst1 = desc1 + hdr1` (`buf + 0x1d0`).
     - Copy `*(u32*)(ctx + 0x50)` bytes from `*(u64*)(ctx + 0x48)` to `dst1` via `0x6c3640`.
     - Set `desc1`: `+0x00 = dst1`, `+0x08 = *(u32*)(ctx + 0x50)`, `+0x0c = 1`, `+0x10 = dst1`.
     - Set bit 11 (`0x800`) in `*(u32*)(0xef0390)`; call `st1 = 0xc7de80(desc1, 1)`; clear bit 11 in `*(u32*)(0xef0390)`.
     - If `st1 >= 0`: store `*(u64*)(0xef0440) = desc1`.
   - If `*(u64*)(0xef0440) == 0`: call `DbgPrintEx(0x65, 0, base + 0xbc3d60)`.
   - Secondary resource 2: store `*(u64*)(0xef0448) = 0`. If `sz2 != 0`:
     - `desc2 = buf + 0x1b0u32.wrapping_add(hdr1).wrapping_add(sz1)`, `dst2 = desc2 + hdr2`.
     - Copy `*(u32*)(ctx + 0x88)` bytes from `*(u64*)(ctx + 0x80)` to `dst2` via `0x6c3640`.
     - Set `desc2`: `+0x00 = dst2`, `+0x08 = *(u32*)(ctx + 0x88)`, `+0x0c = 1`, `+0x10 = dst2`.
     - Store `*(u64*)(0xef0448) = desc2`.
   - Call `memset(base + 0xef03d8, 0, 0x58)`.
   - If `*(u64*)(ctx + 0x90) != 0`:
     - Call `logo = 0x4719ac(*(u32*)(ctx + 0xa0) as u64)`; store `*(u64*)(0xef03d8) = logo`.
     - If `logo != NULL`: copy `*(u32*)(ctx + 0xa0)` bytes from `*(u64*)(ctx + 0x90)` to `logo` via `0x6c3640`; store `*(u32*)(0xef03e8) = *(u32*)(ctx + 0xa0)`; store `*(u64*)(0xef03ec) = *(u64*)(ctx + 0xa4)`.
   - If `*(u64*)(ctx + 0xb8) != 0`:
     - Call `st = 0x69c06c(*(u64*)(ctx + 0xb8), base + 0xef0418)`. If `st < 0`: store `*(u64*)(0xef0418) = 0`.
   - If `wstr = *(const u16**)(ctx + 0xd8)` is non-null:
     - Compute `n = wcslen(wstr)` (`u16` elements excluding NUL); call `wbuf = 0x4719ac(2 * n + 2)`; store `*(u64*)(0xef0420) = wbuf`.
     - If `wbuf != NULL`: re-read `wstr2 = *(const u16**)(ctx + 0xd8)`, compute `n2 = wcslen(wstr2)`, call `wcscpy_s(*(u64*)(0xef0420), n2 + 1, wstr2)`.
   - Auxiliary resource (`+0x58`): store `*(u64*)(0xef0438) = 0`. If `*(u64*)(ctx + 0x58) != 0`:
     - Call `data = 0x4719ac(*(u32*)(ctx + 0x60) as u64)`.
     - If `data != NULL`:
       - Copy `*(u32*)(ctx + 0x60)` bytes from `*(u64*)(ctx + 0x58)` to `data` via `0x6c3640`.
       - Call `desc = 0x4719ac(0x18)`.
       - If `desc == NULL`: call `0x4718f0(data)`.
       - Else: set `desc`: `+0x00 = data`, `+0x08 = *(u32*)(ctx + 0x60)`, `+0x0c = 0`, `+0x10 = data`; call `st = 0xc7de80(desc, 0)`; if `st >= 0` store `*(u64*)(0xef0438) = desc`, else call `0x4718f0(data)` then `0x4718f0(desc)`.
   - Version-gated copies:
     - If `*(u32*)(ctx + 0x74) >= 3`: `*(u64*)(0xef0510) = *(u64*)(ctx + 0x194)`; `*(u32*)(0xef0518) = *(u32*)(ctx + 0x19c)`.
     - `*(u32*)(0xef04f8) = *(u32*)(ctx + 0x190)`.
     - If `*(u32*)(ctx + 0x74) >= 5`: `*(u32*)(0xef051c) = *(u32*)(ctx + 0x1a0)`.
   - Set bit 15 (`0x8000`) in `*(u32*)(0xef0390)`; call `0xc7ec24(ctx, phase)` (return value ignored).
   - Clear bit 15 (`0x8000`) and set bit 11 (`0x800`) in `*(u32*)(0xef0390)`; call `pair = 0x4719ac(0x48)`; clear bit 11 (`0x800`) in `*(u32*)(0xef0390)`.
   - If `pair != NULL`:
     - `cursor = pair`.
     - If `s1 = *(u64*)(ctx + 0x100)` is non-null: copy `0x24` bytes from `s1` to `cursor`; set `*(u64*)(buf + 0x100) = cursor`; `cursor += 0x24`.
     - If `s2 = *(u64*)(ctx + 0x108)` is non-null: copy `0x24` bytes from `s2` to `cursor`; set `*(u64*)(buf + 0x108) = cursor`.
   - Store `*(u64*)(0xef0458) = 0xbbf8c4(*(u64*)(ctx + 0x100))` and `*(u64*)(0xef0450) = 0xbbfcfc(*(u64*)(ctx + 0x108))`.
   - Set `*(u32*)(0xef0390) |= (masked_flags | 0x80)` and `*(u32*)(0xef0394) = *(u32*)(ctx + 0x7c)`.
   - Call `0x4b5ddc()`.
   - Store `*(u64*)(0xef0430) = *(u64*)(ctx + 0xe8)`.
   - Set `*(u32*)(0xef0390) |= 1`, return `0`.

#### Quirks
- **`QUIRK-B96-0001`:** In Branch B1, the original binary invokes `0xc7dd9c` with `rcx` still holding `ctx` and relies on MSVC LTCG preserving `rcx` across the call to subsequently read `*(u64*)(ctx + 0xf0)`. Clean-room code must pass `ctx` as `arg1` to `0xc7dd9c(ctx)` and load `*(u64*)(ctx + 0xf0)` from the saved `ctx` parameter.
- **`QUIRK-B96-0002`:** In Branch A1 (`phase == 0xFFFFFFFF`), if `0x69bbb4(ctx + 0x20)` returns `< 0`, the function returns immediately **without** calling `0x4b5ddc()` (releasing the lock acquired by `0x4b63c4()`).
- **`QUIRK-B96-0003`:** In Branch B2, if `*(u64*)(ctx + 0x48) != 0` but `*(u32*)(ctx + 0x50) == 0`, `hdr1 = 0x20` is still included in `total_alloc` and `meta_off`, yet `sz1 == 0` causes the font-copy block to be skipped and `DbgPrintEx` to be called. Same for `+0x80` with `+0x88 == 0` (`hdr2 = 0x20`, `sz2 == 0`).
- **`QUIRK-B96-0004`:** In Branch B2, the return value of `0xc7ec24(ctx, phase)` is discarded (unlike Branch B1, where `< 0` triggers `0xbbf678()` and error return).

#### Concrete Test Vectors
1. **Null pointer:** `ctx = NULL, phase = 0` -> returns `0xC000000D`, zero callees invoked.
2. **Low version:** `ctx->u32[+0x74] = 4, phase = 0` -> returns `0xC0000059`, zero callees invoked.
3. **Already-initialized gate:** `g_ef0390 = 0x01, ctx->u32[+0x74] = 5, ctx->u32[+0x78] = 0, phase = 0` -> returns `0xC000000D`.
4. **Branch B1 missing scratch pool:** `g_ef0390 = 0, ctx->u32[+0x74] = 5, ctx->u32[+0x78] = 0, ctx->u64[+0xf0] = 0, phase = 0xFFFFFFFF`, `0xc7dd9c` returns `0x10` -> `g_ef0390 = 0x0C14`, `0xef0460` self-linked, returns `0xC000009A` (without `0xbbf678`).
5. **Branch B2 minimal layout sizing:** `g_ef0390 = 0, phase = 0`, `ctx->u32[+0x74] = 5, ctx->u32[+0x78] = 0x00200000, ctx->u32[+0x7c] = 0x1234`, `g_ef0330 = 4`, all optional pointers (`+0x48,+0x58,+0x80,+0x90,+0xb8,+0xd8,+0x100,+0x108`) null -> `pool_sz = 0x4070`, `meta_sz = ((0x4070 >> 3) + 0xf) & ~0xf = 0x810`, `meta_off = 0x1b0`, `total_alloc = 0x1b0 + 0x4070 + 0x810 = 0x4a30`; `0x4719ac(0x4a30)` called; `g_ef0388 = 3`; `DbgPrintEx(0x65, 0, base+0xbc3d60)` called; `g_ef0390` gains `0x00200081`; `g_ef0394 = 0x1234`; returns `0`.

---

### `NT-BATCH96-0002` — `sub_140c3954c` (`0xc3954c..0xc39af9`, `INIT`, 1,453 B `.pdata`, 1,452 B `nat`)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for layout/RVAs/ring buffers/codes; `official` for `EtwRegister`, `KseRegisterShim`, `NTSTATUS`).
- **Purpose:** Kernel Shim Engine (`KSE`) phase 0 and phase 1 initializer. Phase 0 performs atomic state-machine entry (`0 -> 1 -> 2`), loads shim database blobs from `LOADER_PARAMETER_EXTENSION`, initializes the KSE engine, and registers the driver-scope shim. Phase 1 registers the KSE ETW provider, binds device-data/engine structures, and registers 7 built-in kernel shims. Both phases record diagnostic events into two lock-free 64-entry ring buffers and dispatch formatted diagnostics.
- **Exact signature:** `fn(lpb: *const LoaderParamBlock, phase: u32) -> i32` (`argc = 2`, `GT4 = No`, `preserve_rax = 0`).

#### Struct Layouts (`target-binary-fact`)

**`LoaderParamBlock` (`lpb`, `arg1`):**
- `+0xf0`: `*const LoaderParamExt` (`ext`, dereferenced in Phase 0 only).

**`LoaderParamExt` (`ext`):**
- `+0x40`: `u64` shim DB buffer pointer A (`arg1` to `0xc3a0c4`, checked non-zero)
- `+0x48`: `u32` shim DB buffer length A (`arg2` to `0xc3a0c4`, checked non-zero)
- `+0x50`: `u64` shim DB buffer pointer B (`arg3` to `0xc3a0c4`)
- `+0x58`: `u32` shim DB buffer length B (`arg4` to `0xc3a0c4`)

**Diagnostic Ring Entry (`8` B stride, 64 entries per ring):**
- `+0x00`: `u32` event code
- `+0x04`: `u32` `NTSTATUS` (`0` for info ring, error status for error ring)

#### Global Data RVAs (`target-binary-fact`)

| RVA | Section | Width / Role |
|---|---|---|
| `0x021de8` | `.rdata` | 16-byte ETW provider GUID (`EtwRegister` `arg1`) |
| `0xc78ce0`, `0xc78d10`, `0xc78d30` | `INIT` | Format strings: `"KSE: Initialization fail..."`, `"KSE: Initialized phase 0..."` (`%d`), `"KSE: Engine not initiali..."` |
| `0xc79280`, `0xc79370`, `0xc793a0`, `0xc793d0`, `0xc79400`, `0xc79430`, `0xc79470`, `0xc794b0` | `INIT` | Format strings for the 8 built-in shims (`ZeroPool`, `KSE-DS`, `ClearPCIDBits`, `Memcpy`, `Kaspersky`, `KernelPadSectionsOverride`, `SkipDriverUnload`, `UserCetBasicModeAllowReturn`) |
| `0xe01790`, `0xe018e8`, `0xe07150`, `0xe07308`, `0xe07408`, `0xe07370`, `0xe018b0`, `0xe01960` | `.data` | Static `KSE_SHIM` descriptors (`0x38`-byte headers) passed to `KseRegisterShim` |
| `0xe66c70` | `.data` | `u32` KSE flags / engine structure base (ORed with `1` if `0xfc3788 != 0`, ORed with `3` on failure) |
| `0xe66c74` | `.data` | `u32` atomic init state (`0` = uninit, `1` = in-progress, `2` = phase-0 done) |
| `0xe66c78` | `.data` | `u32` KSE failure/status bitmask (bit 6 = `0x40`, bit 7 = `0x80`, bit 10 = `0x400`) |
| `0xe66cb8` | `.data` | `u64` cleanup handle passed to `0x74a780` on failure and cleared to `0` |
| `0xe66cd0` | `.data` | `u64` ETW `REGHANDLE` output for `EtwRegister` |
| `0xe66cd8` | `.data` | `u32` diagnostic print mask (bit 0 = enable `0x4e1980` for info; bit 1 = enable `0x4e1980` for error) |
| `0xf047e4` | `.data` | `u32` boot/environment flag (non-zero sets bit 6 of `0xe66c78` when DB absent) |
| `0xf0f7c0` | `.data` | `u32` atomic error ring index counter; 64-entry ring array at `base + 0xf0f7e0..0xf0f9df` |
| `0xf0fbe0` | `.data` | `u32` atomic info ring index counter; 64-entry ring array at `base + 0xf0f9e0..0xf0fbdf` |
| `0xfc3788` | `.data` | `u8` global boolean flag gating `*(u32*)(0xe66c70) |= 1` |

#### Callee Contracts (`target-binary-fact`)

| Callee | Args | Role |
|---|---|---|
| `0x4e1980` | `(channel: u32, fmt: *const u8 [, arg: u32])` | Optional debug logger (called when mask bit set) |
| `0x49b818` / `0x49b848` | `(channel: u32, fmt: *const u8 [, arg: u32])` | Unconditional info / error diagnostic logger |
| `0x748c80` (`KseRegisterShim`) | `(shim_desc, 0, 0) -> i32` | Registers built-in shim |
| `0x74a780` | `(handle: u64)` | Tears down handle from `0xe66cb8` on failure |
| `0x9406ec` / `0x940538` | `(out_dev: *mut u64) -> i32` / `(dev: u64)` | Acquires / processes phase-1 device data |
| `0xa72030` (`EtwRegister`) | `(base + 0x21de8, 0, 0, base + 0xe66cd0) -> i32` | Registers ETW provider (return ignored) |
| `0xc39440` | `(base + 0xe66c70) -> i32` | Phase-0 engine core init |
| `0xc39f5c` | `(lpb) -> i32` | Phase-0 LPB binding |
| `0xc3a0c4` | `(p40: u64, len48: u32, p50: u64, len58: u32) -> i32` | Validates/maps SDB blobs from `LoaderParamExt` |
| `0xc3a5ec` | `()` | Phase-1 post-device setup |

#### Exact Control-Flow, Arithmetic & Return Semantics

Define two inline logging helpers:
- **`emit_info(code, ch, fmt_rva, opt_arg)`**:
  - `idx = (atomic_fetch_add_u32(base + 0xf0fbe0, 1).wrapping_add(1)) & 0x3f`
  - `*(u32*)(base + 0xf0f9e0 + 8*idx + 4) = 0`; `*(u32*)(base + 0xf0f9e0 + 8*idx + 0) = code`
  - If `(*(u32*)(base + 0xe66cd8) & 1) != 0`: call `0x4e1980(ch, base + fmt_rva [, opt_arg])`.
  - Call `0x49b818(ch, base + fmt_rva [, opt_arg])`.
- **`emit_err(code, st, ch, fmt_rva, opt_arg)`**:
  - `idx = (atomic_fetch_add_u32(base + 0xf0f7c0, 1).wrapping_add(1)) & 0x3f`
  - `*(u32*)(base + 0xf0f7e0 + 8*idx + 4) = st`; `*(u32*)(base + 0xf0f7e0 + 8*idx + 0) = code`
  - If `(*(u32*)(base + 0xe66cd8) & 2) != 0`: call `0x4e1980(ch, base + fmt_rva [, opt_arg])`.
  - Call `0x49b848(ch, base + fmt_rva [, opt_arg])`.

Execution (`status: i32 = 0`):
1. **If `phase == 0`:**
   - Perform `prev = atomic_cmpxchg_u32(base + 0xe66c74, expected=0, new=1)`.
   - If `prev == 2` -> return `0` immediately.
   - If `prev == 1` -> return `0x00000103` (`STATUS_PENDING`) immediately.
   - Let `ext = *(const u8**)(lpb + 0xf0)`.
   - Call `st = 0xc3a0c4(*(u64*)(ext + 0x40), *(u32*)(ext + 0x48), *(u64*)(ext + 0x50), *(u32*)(ext + 0x58))`.
     - If `st < 0` -> return `0xC0000001` immediately (skips failure cleanup; leaves `0xe66c74 == 1`).
   - Re-read `ext = *(const u8**)(lpb + 0xf0)`. If `*(u64*)(ext + 0x40) == 0 || *(u32*)(ext + 0x48) == 0`:
     - If `*(u32*)(base + 0xf047e4) != 0`: `*(u32*)(base + 0xe66c78) |= 0x40`.
     - Re-read `ext = *(const u8**)(lpb + 0xf0)`; if `*(u64*)(ext + 0x40) == 0 || *(u32*)(ext + 0x48) == 0`: `*(u32*)(base + 0xe66c78) |= 0x80`.
     - Set `status = 0xC00000BB` and jump directly to **Step 5 (Failure Cleanup)** (skipping Step 4).
   - Call `status = 0xc39440(base + 0xe66c70)`. If `status < 0` -> jump directly to **Step 5**.
   - Call `status = 0xc39f5c(lpb)`. If `status < 0` -> jump directly to **Step 5**.
   - Store `*(u32*)(base + 0xe66c74) = 2`.
   - Call `rs = KseRegisterShim(base + 0xe01790, 0, 0)`.
   - If `rs >= 0` (success!): call `emit_info(0x000b0090, 0xb, 0xc79370, None)` (2 args). (If `rs < 0`, does nothing and does NOT alter `status`.)
   - Proceed to **Step 4**.
2. **Else if `phase == 1`:**
   - Local `u64 dev = 0`.
   - Call `EtwRegister(base + 0x21de8, 0, 0, base + 0xe66cd0)`.
   - Call `status = 0x9406ec(&dev)`.
   - If `status < 0 || dev == 0`:
     - Set `*(u32*)(base + 0xe66c78) |= 0x80`; `status = 0xC00000BB`.
     - Proceed to **Step 4** (NOT Step 5 directly — see `QUIRK-B96-0005`!).
   - Else:
     - Call `0x940538(dev)`; call `0xc3a5ec()`.
     - Register 7 shims sequentially via `rs = KseRegisterShim(base + shim_rva, 0, 0)`; whenever `rs < 0`, call `emit_err(code, rs, 0xc, fmt_rva, None)` (2 args) without changing `status`:

       | # | `shim_rva` | Error `code` | `fmt_rva` |
       |---:|---|---:|---|
       | 1 | `0xe018e8` | `0x000d0093` | `0xc79470` |
       | 2 | `0xe07150` | `0x00100074` | `0xc79280` |
       | 3 | `0xe07308` | `0x000e007d` | `0xc793a0` |
       | 4 | `0xe07408` | `0x000f007d` | `0xc79400` |
       | 5 | `0xe07370` | `0x00110060` | `0xc793d0` |
       | 6 | `0xe018b0` | `0x00120069` | `0xc79430` |
       | 7 | `0xe01960` | `0x0013005b` | `0xc794b0` |

     - Proceed to **Step 4**.
3. **Else (`phase != 0 && phase != 1`):**
   - `status` remains `0`; proceed directly to **Step 4**.
4. **Common Post-Init Log:**
   - Call `emit_info(0x000500fe, 1, 0xc78d10, Some(phase))` (3 args).
   - If `*(u8*)(base + 0xfc3788) != 0`: `*(u32*)(base + 0xe66c70) |= 1`.
   - If `status >= 0`: return `status`.
5. **Failure Cleanup (when `status < 0`):**
   - Read `h = *(u64*)(base + 0xe66cb8)`. Store `*(u32*)(base + 0xe66c74) = 0`.
   - If `h != 0`: call `0x74a780(h)`; store `*(u64*)(base + 0xe66cb8) = 0`.
   - `*(u32*)(base + 0xe66c70) |= 3`; `*(u32*)(base + 0xe66c78) |= 0x400`.
   - If `status == 0xC00000BB`: call `emit_err(0x0005011a, 0xC00000BB, 1, 0xc78d30, None)` (2 args).
   - Else: call `emit_err(0x0005011e, status, 1, 0xc78ce0, Some(status))` (3 args).
   - Return `status`.

#### Quirks
- **`QUIRK-B96-0005`:** Phase-1 failure (`0x9406ec` returns `< 0` or `dev == 0`) still executes Step 4 (`emit_info(0x500fe)` and optional `0xe66c70 |= 1`) **before** falling into Step 5 (`Failure Cleanup`), whereas Phase-0 failures (`ext+0x40/48 == 0`, `0xc39440 < 0`, `0xc39f5c < 0`) jump straight to Step 5 without logging `0x500fe`.
- **`QUIRK-B96-0006`:** In Phase 0, failure of `0xc3a0c4` returns `0xC0000001` immediately without resetting `0xe66c74` from `1` back to `0` and without calling `0x74a780` or writing error logs.
- **`QUIRK-B96-0007`:** In Phase 0, `KseRegisterShim(0xe01790, 0, 0)` logs an **info** record (`0xb0090`) on **success** (`>= 0`) and is silent on failure (`< 0`); in Phase 1, the 7 shims log **error** records on **failure** (`< 0`) and are silent on success.

#### Concrete Test Vectors
1. **Phase 0 already initialized:** `g_e66c74 = 2`, `phase = 0` -> returns `0` immediately; no callees called.
2. **Phase 0 concurrent in-progress:** `g_e66c74 = 1`, `phase = 0` -> returns `0x00000103`; no callees called.
3. **Phase 0 missing SDB:** `g_e66c74 = 0`, `g_f047e4 = 1`, `ext->u64[+0x40] = 0`, `0xc3a0c4` returns `0` -> `g_e66c74` reset to `0`, `g_e66c78 |= 0x4c0`, `g_e66c70 |= 3`, error ring slot `(old+1)&63` receives `(0x5011a, 0xC00000BB)`, returns `0xC00000BB`.
4. **Phase 2 (no-op phase):** `phase = 2`, `g_fc3788 = 1` -> info ring records `(0x500fe, 0)`, `0x49b818(1, 0xc78d10, 2)` called, `g_e66c70 |= 1`, returns `0`.

---

### `NT-BATCH96-0003` — `sub_1404706fc` (`0x4706fc..0x470b85`, `.text`, 1,161 B `.pdata`, 1,160 B `nat`)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for exact packed offsets and truncation/wrap semantics; `official` for OpenType/TrueType `glyf` simple-glyph binary format).
- **Purpose:** Parses a TrueType/OpenType simple glyph (`numberOfContours >= 0`) from a `glyf` table byte stream at `glyf_table_offset + glyph_offset`, allocating a single contiguous `GlyphOutline` buffer (`0x42`-byte packed header + contour endpoints + instructions + RLE-decompressed flags + `i32` X-deltas + `i32` Y-deltas). Rejects negative `numberOfContours` (composite glyphs) with `0xC000000D`.
- **Exact signature:** `fn(font_ctx: *const FontCtx, glyph_offset: u32, out_glyph: *mut *mut GlyphOutline, alloc_ctx: *mut u8) -> i32` (`argc = 4`, `GT4 = No`, `preserve_rax = 0`).

#### Struct Layouts (`target-binary-fact`)

**`FontCtx` (`arg1`):**
- `+0x10`: `*const FontWrap` (`wrap`), where `wrap + 0x10` holds `*const ByteStream` (`stream`)
- `+0x3c`: `u32` `glyf_table_offset` (must be non-zero)

**`ByteStream` (`stream`):**
- `+0x00`: `*const u8` `data`
- `+0x08`: `u32` `size`

**`GlyphOutline` (packed `0x42` = 66-byte header, followed inline by 5 arrays when `num_contours > 0`):**

| Offset | Width | Field / Role |
|---|---:|---|
| `+0x00` | `i16` (`u16`) | `num_contours` |
| `+0x02` | `i32` | `x_min` (`sign_extend(i16 xMin)`) |
| `+0x06` | `i32` | `y_min` (`sign_extend(i16 yMin)`) |
| `+0x0a` | `i32` | `x_max` (`sign_extend(i16 xMax)`) |
| `+0x0e` | `i32` | `y_max` (`sign_extend(i16 yMax)`) |
| `+0x12` | `i32` | `x_min_dup` (also set to `sign_extend(i16 xMin)`) |
| `+0x16` | `u16` | `instruction_len` (zeroed together with `+0x18` as `u32` when `num_contours == 0`) |
| `+0x18` | `u16` | `num_points` (`(last_end_pt as u16).wrapping_add(1)`) |
| `+0x1a` | `*mut u16` | `end_pts_of_contours` (`glyph + 0x42`) |
| `+0x22` | `*mut u8` | `instructions` (`end_pts_of_contours + 2 * num_contours`) |
| `+0x2a` | `*mut u8` | `flags` (`instructions + instruction_len`) |
| `+0x32` | `*mut i32` | `x_deltas` (`flags + num_points`) |
| `+0x3a` | `*mut i32` | `y_deltas` (`x_deltas_bytes + 4 * num_points + 8`) |

#### Global Data RVAs
None.

#### Callee Contracts (`target-binary-fact`)

| Callee | Args | Role |
|---|---|---|
| `0x471858` | `(bytes: usize, alloc_ctx: *mut u8) -> *mut u8` | Custom allocator |
| `0x4718d4` | `(ptr: *mut u8, alloc_ctx: *mut u8)` | Custom deallocator |
| `0x470b8c` (`nb_fast_sub_140470b8c`) | `(stream, offset: u32, len: u32, dst: *mut u8)` | Bounds-checked byte-slice copy from `stream` |
| `0x4f93e0` (`nb_fast_sub_1404f93e0`) | `(stream, offset: u32, dst: *mut u16)` | Bounds-checked big-endian `u16` read from `stream` into `*dst` |
| `0x6c3a40` (`nb_fast_sub_1406c3a40`) | `(dst, 0, len)` | `memset` |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. If `font_ctx == NULL || *(u32*)(font_ctx + 0x3c) == 0` -> return `0xC0000001`.
2. Let `stream = *(const ByteStream**)(*(const u8**)(font_ctx + 0x10) + 0x10)`, `lim = stream->size`, `base_off = font_ctx->glyf_table_offset.wrapping_add(glyph_offset)`.
3. Helper `read_be16_or_zero(pos: u32) -> u16`: if `pos.wrapping_add(2) <= lim`, return `u16::from_be_bytes(stream->data[pos..pos+2])`; else return `0`.
4. Read 5 header words:
   - `num_contours = read_be16_or_zero(base_off)` (`i16`)
   - `x_min = read_be16_or_zero(base_off + 2)` (`i16`)
   - `y_min = read_be16_or_zero(base_off + 4)` (`i16`)
   - `x_max = read_be16_or_zero(base_off + 6)` (`i16`)
   - `y_max = read_be16_or_zero(base_off + 8)` (`i16`)
5. If `num_contours < 0` -> return `0xC000000D`.
6. **Empty glyph (`num_contours == 0`):**
   - Call `g = 0x471858(0x42, alloc_ctx)`. If `g == NULL` -> return `0xC000009A`.
   - Do **not** zero the allocation; write `+0x00 = 0u16`, `+0x02 = x_min as i32`, `+0x06 = y_min as i32`, `+0x0a = x_max as i32`, `+0x0e = y_max as i32`, `+0x12 = x_min as i32`, `+0x16 = 0u32` (clearing `instruction_len` and `num_points`; `+0x1a..+0x41` remain unmodified).
   - Store `*out_glyph = g`; return `0`.
7. **Simple glyph (`num_contours > 0`):**
   - Let `last_end_off = base_off.wrapping_add(8).wrapping_add(2 * (num_contours as i32 as u32))`.
   - `last_end = read_be16_or_zero(last_end_off)`; `num_points: u16 = last_end.wrapping_add(1)`.
   - `instr_len: u16 = read_be16_or_zero(last_end_off.wrapping_add(2))`.
   - Let `n_c = num_contours as u64`, `n_p = num_points as u64`, `i_len = instr_len as u64`, `coord_bytes = 4 * n_p + 8`.
   - Allocation formula: `alloc_bytes = 0x42 + 2 * n_c + i_len + n_p + 2 * coord_bytes = 0x52 + 2 * n_c + i_len + 9 * n_p`.
   - Call `g = 0x471858(alloc_bytes, alloc_ctx)`. If `g == NULL` -> return `0xC000009A`.
   - Call `memset(g, 0, alloc_bytes)`.
   - Populate header `+0x00..+0x19` (`num_contours`, sign-extended `x_min/y_min/x_max/y_max/x_min`, `instr_len`, `num_points`).
   - Initialize `cursor = g + 0x42`, `pos: u32 = base_off.wrapping_add(10)`.
   - **Contours:** Store `g+0x1a = cursor`. Repeat `num_contours` times: `0x4f93e0(stream, pos, cursor)`, `pos += 2`, `cursor += 2`.
   - **Instructions:** `pos += 2` (skip `instructionLength`). Store `g+0x22 = cursor`. Call `0x470b8c(stream, pos, instr_len as u32, cursor)`. `cursor += instr_len`, `pos += instr_len`.
   - **RLE Flags:** Store `g+0x2a = cursor`. Allocate `tmp = 0x471858(num_points as usize, alloc_ctx)`. If `tmp == NULL`: call `0x4718d4(g, alloc_ctx)`, return `0xC000009A`.
     - Call `0x470b8c(stream, pos, num_points as u32, tmp)`.
     - Set `src_idx: u32 = 0`, `dst_idx: i16 = 0`.
     - If `num_points != 0`: while `(dst_idx as i32) < (num_points as i32)`:
       - `f = tmp[src_idx]`; `flags[dst_idx as isize] = f`; `dst_idx = dst_idx.wrapping_add(1)`.
       - If `(f & 0x08) != 0`:
         - `src_idx = src_idx.wrapping_add(1)`; `rep = tmp[src_idx]`.
         - Repeat `rep` times: `flags[dst_idx as isize] = f`; `dst_idx = dst_idx.wrapping_add(1)`.
       - `src_idx = src_idx.wrapping_add(1)`.
     - `cursor += num_points`, `pos = pos.wrapping_add(src_idx)`.
   - **X deltas:** Store `g+0x32 = cursor` (`x_deltas`). If `num_points != 0`: for `i: i16 = 0` while `(i as i32) < (num_points as i32)` (`i = i.wrapping_add(1)`):
     - `elem = x_deltas + 4 * (i as isize)`; `*(i32*)elem = 0`; `f = flags[i as isize]`.
     - If `(f & 0x02) != 0`: call `0x470b8c(stream, pos, 1, elem)`, `pos += 1`; if `(flags[i as isize] & 0x10) == 0`, `*(i32*)elem = (*(i32*)elem).wrapping_neg()`.
     - Else if `(f & 0x10) == 0`: call `0x4f93e0(stream, pos, elem)`, `pos += 2`.
   - **Y deltas:** `y_deltas = x_deltas + coord_bytes`; store `g+0x3a = y_deltas`. If `num_points != 0`: for `j: i16 = 0` while `(j as i32) < (num_points as i32)` (`j = j.wrapping_add(1)`):
     - `elem = y_deltas + 4 * (j as isize)`; `*(i32*)elem = 0`; `f = flags[j as isize]`.
     - If `(f & 0x04) != 0`: call `0x470b8c(stream, pos, 1, elem)`, `pos += 1`; if `(flags[j as isize] & 0x20) == 0`, `*(i32*)elem = (*(i32*)elem).wrapping_neg()`.
     - Else if `(f & 0x20) == 0`: call `0x4f93e0(stream, pos, elem)`, `pos += 2`.
   - Store `*out_glyph = g`; call `0x4718d4(tmp, alloc_ctx)`; return `0`.

#### Quirks
- **`QUIRK-B96-0008`:** `num_points = (last_end as u16).wrapping_add(1)` wraps to `0` if `last_end == 0xFFFF`, still allocating `tmp` of size `0` and skipping the RLE/X/Y loops.
- **`QUIRK-B96-0009`:** The RLE, X, and Y loop indices are signed 16-bit (`i16`) sign-extended to `isize` for indexing and compared against `num_points as u32`. Furthermore, the RLE repeat inner loop does not clamp `dst_idx` to `num_points`.
- **`QUIRK-B96-0010`:** Each coordinate array reserves `4 * num_points + 8` bytes (two extra trailing `i32` slots). In the `num_contours == 0` path, header pointer fields `+0x1a..+0x41` are left uninitialized by this function.

#### Concrete Test Vectors
1. **Null or zero table:** `font_ctx = NULL` or `font_ctx->u32[+0x3c] = 0` -> returns `0xC0000001`.
2. **Composite glyph:** stream bytes `FF FF 00 00 ...` (`num_contours = -1`) -> returns `0xC000000D`.
3. **Empty glyph:** stream bytes `00 00 FF F6 00 05 01 00 02 00` (`num_contours=0, xMin=-10, yMin=5, xMax=256, yMax=512`) -> allocates `0x42` B, writes `num_contours=0, x_min=-10, y_min=5, x_max=256, y_max=512, x_min_dup=-10, instr_len=0, num_points=0`, returns `0`.
4. **1-contour, 2-point simple glyph:** `num_contours=1, bbox=(0,0,10,20), endPts=[1], instrLen=0, flags=[0x36, 0x16]` (`0x36`: +1B X, +1B Y; `0x16`: +1B X, -1B Y), `X=[5, 3], Y=[7, 4]` -> `alloc_bytes = 0x52 + 2 + 0 + 18 = 0x66`, `end_pts=[1]`, `flags=[0x36, 0x16]`, `x_deltas=[5, 3]`, `y_deltas=[7, -4]`, returns `0`.

---

### `NT-BATCH96-0004` — `sub_14032ff7c` (`0x32ff7c..0x330383`, `.text`, 1,031 B `.pdata`, 1,030 B `nat`, **`argc = 5` `GT4`**)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for exact offsets/tags/globals; `official` for `ExAllocatePool2`, `ExFreePoolWithTag`, `KeAcquireSpinLockRaiseToDpc`, `KeReleaseSpinLock`, `KeAddGroupAffinityEx`, `EtwRegister`, `GROUP_AFFINITY`, `KAFFINITY_EX`, `LIST_ENTRY`, `FAST_FAIL_CORRUPT_LIST_ENTRY`).
- **Purpose:** Registers an array of interrupt objects with the kernel Interrupt Steering tracker (`'IrTk'` pool tag). Lazily registers ETW, classifies the descriptor via `0x32f8a0`, creates a `TrackNode` linked from every interrupt object, acquires the global steering spinlock, either reuses an existing `Cluster` (downgrading mode-2 clusters) or allocates and links a new `Cluster`, optionally retargets affinity via `0x33f1f4` (writing `*out_retargeted = 1` and `*out_affinity`), links the `TrackNode` into the cluster, and logs an ETW event via `0x33f194`.
- **Exact signature:** `fn(interrupt_array: *const *mut KInterrupt, interrupt_count: u32, desc: *const IntSteerDesc, out_retargeted: *mut u8, out_affinity: *mut GROUP_AFFINITY) -> i32` (**`argc = 5`, `GT4 = Yes`**, `preserve_rax = 0`; stack arg `out_affinity` at `entry_rsp + 0x28`).

#### Struct Layouts (`target-binary-fact`)

**`IntSteerDesc` (`desc`, `0x58` = 88 B):**
- `+0x00`: `u32` `kind` (`0` enables existing-cluster lookup by `out_id`; non-zero always creates a new cluster)
- `+0x18`: `u64` `affinity_mask`
- `+0x20`: `u16` `affinity_group`

**`KInterrupt` (elements of `interrupt_array[0..interrupt_count]`):**
- `+0xa8`: `*mut TrackNode` (written to allocated `TrackNode`)
- `+0xb0`, `+0xc0`, `+0xc8`, `+0xd8`: `u64` each (zeroed)
- `+0x110`: `*mut Mode2Aux` (read from `interrupt_array[0]` when `cluster.mode == 2`; `*(u8*)(aux + 0x10)` cleared on mode-2 downgrade)

**`TrackNode` (`0x98` = 152 B, `ExAllocatePool2(0x40, 0x98, 0x6b725449)`):**
- `+0x00`: `LIST_ENTRY` linked into `Cluster + 0x10`
- `+0x10`: `*mut Cluster`
- `+0x18`: `u32` `interrupt_count`
- `+0x20`: `*const *mut KInterrupt` `interrupt_array`
- `+0x28`, `+0x30`: `u64 = 0`
- `+0x38`: `u8` `saved_flag` (from `0x32f8a0`)
- `+0x40..+0x97`: `[u8; 0x58]` verbatim copy of `*desc`

**`Cluster` (`0xe0` = 224 B, `ExAllocatePool2(0x40, 0xe0, 0x6b725449)` + `memset(0, 0xe0)`):**
- `+0x00`: `LIST_ENTRY` linked into global `0xf100e0`
- `+0x10`: `LIST_ENTRY` head of child `TrackNode`s
- `+0x20`: `u32` `id` (`out_id` from `0x32f8a0`)
- `+0x28..+0x7f`: `[u8; 0x58]` verbatim copy of `*desc`
- `+0x80`: `u32` `mode` (`out_mode` from `0x32f794`)
- `+0x84`: `u8 = 0`
- `+0x88`: `u64 = 0`
- `+0x90`: `u16` `affinity_group` (`*(u16*)(desc + 0x20)`)
- `+0x98`: `u64 = 0`
- `+0xa0`: `GROUP_AFFINITY` (`+0xa0: u64 Mask`, `+0xa8: u16 Group`) — active affinity
- `+0xb0`: `GROUP_AFFINITY` (`+0xb0: u64 Mask`, `+0xb8: u16 Group`) — initial affinity copy
- `+0xc8`: `*mut Mode2Aux` (set from `interrupt_array[0]+0x110` iff `mode == 2`)

**`GROUP_AFFINITY` (`out_affinity`, `arg5`):**
- `+0x00`: `u64 Mask`; `+0x08`: `u16 Group`.

**Global `KAFFINITY_EX` at `0xf10240`:**
- `+0x00` (`0xf10240`): `u16 Count`; `+0x02` (`0xf10242`): `u16 Size`; `+0x08`: `[u64; Size] Bitmap`.

#### Global Data RVAs (`target-binary-fact`)

| RVA | Section | Width / Role |
|---|---|---|
| `0x0110a0` | `.rdata` | 16-byte ETW `EVENT_DESCRIPTOR` passed to `0x33f194` |
| `0x022e60` | `.rdata` | 16-byte ETW Provider GUID |
| `0x746b40` | `PAGE` | ETW enable callback function address |
| `0xe66940` | `.data` | `u64` ETW `REGHANDLE` |
| `0xf100d0` | `.data` | `u32` total cluster count |
| `0xf100e0`, `0xf100e8` | `.data` | `LIST_ENTRY` (`Flink`, `Blink`) global cluster list head |
| `0xf10240`, `0xf10242` | `.data` | Global `KAFFINITY_EX` (`Count`, `Size`, `Bitmap` at `0xf10248`) |
| `0xf10350` | `.data` | `KSPIN_LOCK` protecting cluster list & steering state |

#### Callee Contracts (`target-binary-fact`)

| Callee | Args | Role |
|---|---|---|
| `0x211c70` (`nb_fast_KeAcquireSpinLockRaiseToDpc`) | `(base + 0xf10350) -> u8` | Acquires steering spinlock, returns `old_irql` |
| `0x2722c0` (`KeAddGroupAffinityEx`) | `(base + 0xf10240, group: u16, mask: u64)` | Adds affinity on mode-2 downgrade |
| `0x32f794` | **`(intr_arr, intr_cnt, desc, 0 /* unused r9 */, saved_flag: u8, out_aff: *mut GROUP_AFFINITY, out_mode: *mut u32) -> i32`** (**7 args!**) | Computes initial cluster affinity & mode (see `QUIRK-B96-0011`) |
| `0x32f8a0` | `(desc, out_id: *mut u32, out_flag: *mut u8) -> i32` | Classifies descriptor into `(out_id, out_flag)` |
| `0x33f194` | `(node, base + 0x110a0)` | Emits ETW telemetry for linked `TrackNode` |
| `0x33f1f4` | `(cluster, cluster + 0xa0)` | Applies steering target affinity when `mode != 0` |
| `0x3878a0` (`nb_fast_KeReleaseSpinLock`) | `(base + 0xf10350, old_irql: u8)` | Releases steering spinlock |
| `0x482950` | `(cluster + 0xa0, 0)` | Normalizes/registers cluster target affinity |
| `0x6c3a40` (`nb_fast_sub_1406c3a40`) | `(cluster, 0, 0xe0)` | Zeroes newly allocated `Cluster` |
| `0xa72030` (`EtwRegister`) | `(base + 0x22e60, base + 0x746b40, 0, base + 0xe66940)` | Lazy ETW provider registration |
| `0xb800f0` (`nb_fast_sub_140b800f0`) | `(0x40, bytes, 0x6b725449) -> *mut u8` | `ExAllocatePool2` (`POOL_FLAG_NON_PAGED`, tag `'IrTk'`) |
| `0xb80870` (`ExFreePoolWithTag`) | `(node, 0x6b725449)` | Frees `TrackNode` on failure |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. Initialize locals: `flag_b: u8 = 0`, `out_id: u32 = 0`, `out_mode: u32 = 0`, `local_aff = {0, 0}` (16 B). Set `*out_retargeted = 0`.
2. If `*(u64*)(base + 0xe66940) == 0`: call `EtwRegister(base + 0x22e60, base + 0x746b40, 0, base + 0xe66940)`.
3. Call `st = 0x32f8a0(desc, &out_id, &flag_b)`.
   - If `st < 0`: inline-add `(grp = *(u16*)(desc+0x20), mask = *(u64*)(desc+0x18))` to `KAFFINITY_EX` at `0xf10240`:
     - If `*(u16*)(0xf10240) > grp`: `*(u64*)(0xf10248 + 8 * grp) |= mask`.
     - Else if `*(u16*)(0xf10242) > grp`: `*(u16*)(0xf10240) = grp + 1`; `*(u64*)(0xf10248 + 8 * grp) |= mask`.
     - Return `0` (`STATUS_SUCCESS`, see `QUIRK-B96-0012`).
4. Allocate `node = ExAllocatePool2(0x40, 0x98, 0x6b725449)`. If `node == NULL` -> return `0xC000009A`.
5. Save `saved_flag = flag_b`; populate `node`: `+0x38 = saved_flag`, `+0x20 = interrupt_array`, `+0x18 = interrupt_count`, `+0x28 = 0`, `+0x30 = 0`, `+0x40..+0x97 = *desc` (`0x58` B).
6. For `i` in `0..interrupt_count`: let `intr = interrupt_array[i]`; set `intr+0xb0 = intr+0xc0 = intr+0xc8 = intr+0xd8 = 0` (`u64`) and `intr+0xa8 = node`.
7. `old_irql = KeAcquireSpinLockRaiseToDpc(base + 0xf10350)`.
8. **Cluster lookup vs allocation:**
   - `found: *mut Cluster = NULL`.
   - If `*(u32*)(desc + 0x00) == 0`: walk `cur = *(u64*)(0xf100e0)` while `cur != base + 0xf100e0`:
     - If `*(u32*)(cur + 0x20) == out_id && out_id != 0xFFFFFFFF`: `found = cur`; break.
     - `cur = *(u64*)(cur)`.
   - If `found != NULL`:
     - `cluster = found`; `status = 0`.
     - If `*(u32*)(cluster + 0x80) == 2`:
       - `*(u8*)(*(u64*)(cluster + 0xc8) + 0x10) = 0`; `*(u32*)(cluster + 0x80) = 0`; `*(u8*)(cluster + 0x84) = 0`.
       - Call `KeAddGroupAffinityEx(base + 0xf10240, *(u16*)(desc + 0x20), *(u64*)(desc + 0x18))`.
   - Else (allocate new cluster):
     - Call `cluster = ExAllocatePool2(0x40, 0xe0, 0x6b725449)`.
     - If `cluster == NULL`: `status = 0xC000009A`; goto **Step 9**.
     - Call `status = 0x32f794(interrupt_array, interrupt_count, desc, 0, saved_flag, &local_aff, &out_mode)`.
     - If `status < 0`: goto **Step 9** (see `QUIRK-B96-0013`!).
     - Call `memset(cluster, 0, 0xe0)`.
     - Populate `cluster`: `cluster+0x10` self-linked `LIST_ENTRY`; `+0x20 = out_id`; `+0x80 = out_mode`; `+0x84 = 0`; `+0x88 = 0`; `+0x90 = *(u16*)(desc+0x20)`; `+0x98 = 0`; `+0xa0/+0xa8 = local_aff.Mask/Group`; `+0xb0/+0xb8 = local_aff.Mask/Group`; `+0x28..+0x7f = *desc` (`0x58` B); if `out_mode == 2`, `+0xc8 = *(u64*)(interrupt_array[0] + 0x110)`.
     - Checked tail-insert `cluster` into `0xf100e0`: let `tail = *(u64*)(0xf100e8)`; if `*(u64*)(tail) != base + 0xf100e0`, invoke `__fastfail(3)`. Link `cluster` at tail and increment `*(u32*)(base + 0xf100d0) += 1`.
     - Call `0x482950(cluster + 0xa0, 0)`.
     - If `*(u32*)(cluster + 0x80) != 0`:
       - Call `0x33f1f4(cluster, cluster + 0xa0)`.
       - Set `*out_retargeted = 1`; `out_affinity->Group = *(u16*)(cluster + 0xa8)`; `out_affinity->Mask = *(u64*)(cluster + 0xa0)`.
9. **Finalize or Cleanup:**
   - If `status == 0`:
     - Set `*(u64*)(node + 0x10) = cluster`.
     - Checked tail-insert `node` into `cluster + 0x10`: let `head = cluster + 0x10`, `tail = *(u64*)(head + 0x08)`; if `*(u64*)(tail) != head`, invoke `__fastfail(3)`. Link `node` at tail.
     - Call `0x33f194(node, base + 0x110a0)`.
   - Else (`status != 0`):
     - Call `ExFreePoolWithTag(node, 0x6b725449)`.
   - Call `KeReleaseSpinLock(base + 0xf10350, old_irql)`.
   - Return `status`.

#### Quirks
- **`QUIRK-B96-0011`:** Callee `0x32f794` takes 7 arguments with an unused 4th register argument (`r9` is not loaded before the call); stack arguments `[rsp+0x20..+0x30]` pass `(saved_flag: u8, &local_aff, &out_mode)`. Pass `0` in `arg4` when calling via `CALL_VA`.
- **`QUIRK-B96-0012`:** When `0x32f8a0` returns `< 0`, this function updates `KAFFINITY_EX` at `0xf10240` inline and returns `STATUS_SUCCESS` (`0`), **not** the error from `0x32f8a0`.
- **`QUIRK-B96-0013`:** When `0x32f794` fails (`status < 0`), `node` (`0x98` B) is freed via `ExFreePoolWithTag`, but the newly allocated `cluster` (`0xe0` B) is **not** freed (matching original kernel behavior). Also, if `0x32f794` returns a positive non-zero `NTSTATUS`, `cluster` is linked into `0xf100e0`, yet `status != 0` causes `node` to be freed instead of linked.

#### Concrete Test Vectors
1. **Unsteerable descriptor (`0x32f8a0 < 0`):** `g_e66940 = 1`, `g_f10240 = {Count: 1, Size: 4, Bitmap: [0x1, 0, 0, 0]}`, `desc = {kind: 0, mask: 0x0C, group: 2}`, `0x32f8a0` returns `0xC00000BB` -> `*out_retargeted = 0`, `g_f10240.Count` updated to `3`, `Bitmap[2] = 0x0C`, returns `0`.
2. **New mode-1 cluster:** `g_e66940 = 1`, `desc.kind = 1`, `0x32f8a0` sets `out_id = 7, flag_b = 1` and returns `0`, `0x32f794` sets `local_aff = {Mask: 0x2, Group: 0}, out_mode = 1` and returns `0` -> `g_f100d0` increments by 1, `*out_retargeted = 1`, `out_affinity = {Mask: 0x2, Group: 0}`, `node` linked into `cluster+0x10`, `0x33f194(node, 0x110a0)` called, returns `0`.
3. **Mode-2 downgrade on existing cluster:** `desc.kind = 0`, global list contains `cluster` with `id = 7, mode = 2, aux = &aux_obj`, `0x32f8a0` yields `out_id = 7` -> `aux_obj.u8[+0x10] = 0`, `cluster.mode = 0`, `cluster.u8[+0x84] = 0`, `KeAddGroupAffinityEx(0xf10240, desc.group, desc.mask)` called, `node` linked into `cluster+0x10`, `*out_retargeted` stays `0`, returns `0`.
4. **Corrupt tail pointer:** `g_f100e8->Flink != &g_f100e0` on cluster insert -> invokes `__fastfail(3)`.

---

### `NT-BATCH96-0005` — `sub_140544898` (`0x544898..0x544c2f`, `.text`, 919 B `.pdata`, 918 B `nat`)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for exact `prm_out` and output struct offsets/bitmasks; `official` for `WheaPrmTranslatePhysicalAddress`, `memset`, `NTSTATUS`).
- **Purpose:** Invokes `WheaPrmTranslatePhysicalAddress` into a zeroed `0x134`-byte stack buffer and unpacks non-sentinel (`!= 0xFFFFFFFFFFFFFFFF`) physical memory location fields (selecting primary slot set `bank = 1` if `prm_out+0x34 != -1`, otherwise secondary slot set `bank = 2` if `prm_out+0x3c != -1`, plus 11 common fields) into a packed caller output record, updating status flags at `out + 0x00` and field-validity bitmask at `out + 0x08`.
- **Exact signature:** `fn(phys_addr: u64, out: *mut WheaPrmMemInfo) -> i32` (`argc = 2`, `GT4 = No`, `preserve_rax = 0`).

#### Struct Layouts (`target-binary-fact`)

**Stack buffer `prm_out` (`0x134` = 308 B, zeroed before calling `WheaPrmTranslatePhysicalAddress`):**
All fields read from `prm_out` are `u64` values; `0xFFFFFFFFFFFFFFFF` (`NONE`) indicates an absent field.

**Packed output `WheaPrmMemInfo` (`out`, `arg2`, >= `0x56` B; unaligned multi-byte fields at `+0x14,+0x1c,+0x24,+0x2c,+0x34,+0x47,+0x4b`):**
- `+0x00`: `u64` `ResultFlags` (bit `0` = `0x1` on success; bit `1` = `0x2` on error `!= 0xC00000BB`; bit `2` = `0x4` on `0xC00000BB`)
- `+0x08`: `u64` `ValidBits` (ORed with validity bits below; preserved existing bits)
- `+0x10`: `u32` `SelectedBank` (`1` = primary, `2` = secondary; validity bit `0`)

**Bank-Specific Fields (`base_delta = 0` for Bank 1 when `prm_out.u64[+0x34] != NONE`; `base_delta = +8` for Bank 2 when `prm_out.u64[+0x34] == NONE && prm_out.u64[+0x3c] != NONE`):**

| `prm_out` Offset (Bank 1 / Bank 2) | `out` Offset | Write Width | `ValidBits` Bit | Condition |
|---|---|---|---:|---|
| (always on bank selection) | `+0x10` | `u32` (`1` or `2`) | bit `0` (`0x1`) | Unconditional |
| `+0x0c` / `+0x14` | `+0x14` | `u64` | bit `1` (`0x2`) | `!= NONE` |
| `+0x54` / `+0x5c` | `+0x2c` | `u64` | bit `4` (`0x10`) | `!= NONE` |
| `+0x74` / `+0x7c` | `+0x34` | `u64` | bit `5` (`0x20`) | `!= NONE` |
| `+0x34` / `+0x3c` | `+0x3d` | `u8` (low byte) | bit `7` (`0x80`) | Unconditional (already `!= NONE`) |
| `+0x64` / `+0x6c` | `+0x40` | `u8` | bit `10` (`0x400`) | `!= NONE` |
| `+0x84` / `+0x8c` | `+0x42` | `u8` | bit `12` (`0x1000`) | `!= NONE` |
| `+0x94` / `+0x9c` | `+0x43` | `u8` | bit `13` (`0x2000`) | `!= NONE` |
| `+0xcc` / `+0xd4` | `+0x45` | `u8` | bit `15` (`0x8000`) | `!= NONE` |
| `+0xdc` / `+0xe4` | `+0x46` | `u8` | bit `16` (`0x10000`) | `!= NONE` |
| `+0xac` / `+0xb4` | `+0x47` | `u32` (low dword) | bit `17` (`0x20000`) | `!= NONE` |
| `+0xbc` / `+0xc4` | `+0x4b` | `u32` (low dword) | bit `18` (`0x40000`) | `!= NONE` |
| `+0x10c` / `+0x114` | `+0x53` | `u8` | bit `23` (`0x800000`) | `!= NONE` |
| `+0x124` / `+0x12c` | `+0x55` | `u8` | bit `25` (`0x2000000`) | `!= NONE` |

**Common Fields (copied for BOTH Bank 1 and Bank 2 whenever `!= NONE`):**

| `prm_out` Offset | `out` Offset | Write Width | `ValidBits` Bit |
|---|---|---|---:|
| `+0x1c` | `+0x1c` | `u64` | bit `2` (`0x4`) |
| `+0x24` | `+0x24` | `u64` | bit `3` (`0x8`) |
| `+0x2c` | `+0x3c` | `u8` | bit `6` (`0x40`) |
| `+0x44` | `+0x3e` | `u8` | bit `8` (`0x100`) |
| `+0x4c` | `+0x3f` | `u8` | bit `9` (`0x200`) |
| `+0xa4` | `+0x44` | `u8` | bit `14` (`0x4000`) |
| `+0xec` | `+0x4f` | `u8` | bit `19` (`0x80000`) |
| `+0xf4` | `+0x50` | `u8` | bit `20` (`0x100000`) |
| `+0xfc` | `+0x51` | `u8` | bit `21` (`0x200000`) |
| `+0x104` | `+0x52` | `u8` | bit `22` (`0x400000`) |
| `+0x11c` | `+0x54` | `u8` | bit `24` (`0x1000000`) |

#### Global Data RVAs
None.

#### Callee Contracts (`target-binary-fact`)

| Callee | Args | Role |
|---|---|---|
| `0x6c3a40` (`nb_fast_sub_1406c3a40`) | `(&prm_out, 0, 0x134)` | Zeroes local `0x134`-byte buffer |
| `0x65e170` (`WheaPrmTranslatePhysicalAddress`) | `(phys_addr, &prm_out) -> i32` | Queries ACPI PRM physical address translation |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. Zero `prm_out[0..0x134]` via `0x6c3a40`.
2. Call `st = WheaPrmTranslatePhysicalAddress(phys_addr, &prm_out)`.
3. If `st < 0`:
   - If `st == 0xC00000BB`: `*(u64*)(out + 0x00) |= 0x4`.
   - Else: `*(u64*)(out + 0x00) |= 0x2`.
   - Return `st`.
4. Select bank:
   - If `prm_out.u64[+0x34] != NONE`: `bank = 1`, `delta = 0`.
   - Else if `prm_out.u64[+0x3c] != NONE`: `bank = 2`, `delta = 8`.
   - Else: `*(u64*)(out + 0x00) |= 0x2`; return `0xC0000001`.
5. Populate `out + 0x10 = bank`, unpack all Bank-Specific fields (using `offset + delta`), then unpack all Common fields, accumulating into `*(u64*)(out + 0x08)`.
6. Set `*(u64*)(out + 0x00) |= 0x1`; return `st` (preserves exact non-negative `st` returned by `0x65e170`).

#### Quirks
- **`QUIRK-B96-0014`:** All fields in `out` at `+0x14`, `+0x1c`, `+0x24`, `+0x2c`, `+0x34`, `+0x47`, `+0x4b` are unaligned (`#[repr(C, packed)]` or raw unaligned byte/integer stores required).
- **`QUIRK-B96-0015`:** Existing bits in `out+0x00` and `out+0x08` are OR-preserved, never cleared.

#### Concrete Test Vectors
1. **`WheaPrmTranslatePhysicalAddress` returns `0xC00000BB`:** `out+0x00` gains bit `2` (`|= 4`), `out+0x08` untouched, returns `0xC00000BB`.
2. **Both banks sentinel (`NONE`):** `0x65e170` fills `prm_out` with `0xFF` and returns `0` -> `out+0x00 |= 2`, `out+0x08` untouched, returns `0xC0000001`.
3. **Bank 1 minimal:** `0x65e170` fills `prm_out` with `0xFF`, sets `prm_out.u64[+0x34] = 0x42`, `prm_out.u64[+0xac] = 0x11223344`, `prm_out.u64[+0x11c] = 0x77`, returns `0` -> `out+0x10 = 1`, `out.u8[+0x3d] = 0x42`, `out.u32[+0x47] = 0x11223344`, `out.u8[+0x54] = 0x77`, `out+0x08 |= (1 | 0x80 | 0x20000 | 0x1000000) = 0x01020081`, `out+0x00 |= 1`, returns `0`.
4. **Bank 2 fallback:** `0x65e170` fills `prm_out` with `0xFF`, sets `prm_out.u64[+0x3c] = 0x09`, `prm_out.u64[+0x12c] = 0xAB`, returns `0` -> `out+0x10 = 2`, `out.u8[+0x3d] = 0x09`, `out.u8[+0x55] = 0xAB`, `out+0x08 |= (1 | 0x80 | 0x2000000) = 0x02000081`, `out+0x00 |= 1`, returns `0`.

---

### `NT-BATCH96-0006` — `sub_140c33b10` (`0xc33b10..0xc33e5d`, `INIT`, 845 B `.pdata`, 844 B `nat`)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for global RVAs, access masks, and callee signatures; `official` for `NTSTATUS` and registry access masks `0x2001F`/`0x20019`/`0x20006`).
- **Purpose:** Migrates a driver's pending registry configuration (and optional `EventLog` subkey) from `Control\PendingDriverOperations\<driver_name>` into the active Services hive (`key_id = 6`), deletes the migrated pending subkeys (and deletes `EventLog` / `PendingDriverOperations` parent keys if now empty), and closes all locally opened handles.
- **Exact signature:** `fn(driver_name: *const u16, opt_pending_root: u64, opt_pending_sub: u64) -> i32` (`argc = 3`, `GT4 = No`, `preserve_rax = 0`).

#### Struct Layouts
No caller-passed structs are dereferenced; handles are opaque `u64` values (`HANDLE`), and `driver_name` is a NUL-terminated UTF-16LE string passed through to registry helpers.

#### Global Data RVAs (`target-binary-fact`)

| RVA | Section | Value / Role |
|---|---|---|
| `0xc788d0` | `INIT` | UTF-16LE `L"EventLog"` |
| `0xc788f0` | `INIT` | UTF-16LE `L"Control\\PendingDriverOperations\\"` |
| `0xe66398` | `.data` | `u64` PnP/registry context handle (reloaded before each call) |

#### Callee Contracts (`target-binary-fact`)

| Callee | Args | Role |
|---|---|---|
| `0x8ef83c` | `(ctx, key_id: u32, out_h: *mut u64) -> i32` | Resolves predefined root handle (`4` = CCS root, `6` = Services root; borrowed, never closed) |
| `0x8ef4c8` | **`(ctx, parent: u64, subkey: *const u16, 0, access: u32, out_h: *mut u64) -> i32`** (**6 args!**) | Opens registry subkey |
| `0xa6dae4` | **`(ctx, parent: u64, subkey: *const u16, 0, access: u32, 0, out_h: *mut u64, 0) -> i32`** (**8 args!**) | Creates/opens destination registry subkey |
| `0x94a398` | `(src_key: u64, dst_key: u64, 0 /* unused r8 */, 0) -> i32` | Recursively copies key tree/values (`QUIRK-B96-0016`) |
| `0x9cb4f8` | `(ctx, parent: u64, subkey: *const u16) -> i32` | Deletes named subkey |
| `0x98cf60` | **`(ctx /* unused/LTCG rcx */, key: u64, 0, 0, out_len: *mut u32) -> i32`** (**5 args!**) | Probes subkey 0 (`0x8000001A` = empty; `QUIRK-B96-0016`) |
| `0x9cb6f8` | `(ctx, key: u64, 0) -> i32` | Deletes empty key itself |
| `0xa2edd4` | `(0 /* unused rcx */, handle: u64)` | Closes owned registry handle (`QUIRK-B96-0016`) |

#### Exact Control-Flow, Arithmetic & Return Semantics

Initialize 8 local `u64` slots to `0`: `h_sys_root`, `h_pending_root_owned`, `h_pending_sub_owned`, `h_evlog_root`, `h_evlog_sub`, `h_svc_root`, `h_dst_svc`, `h_dst_evlog`. Let `pending_root = opt_pending_root`, `pending_sub = opt_pending_sub`, `ctx() = *(u64*)(base + 0xe66398)`. Any failure step (`st < 0`, except tolerant checks in step 3) jumps directly to **Step 9 (Cleanup)** returning `st`.

1. **Resolve `pending_root`:** If `pending_root == 0`:
   - `st = 0x8ef83c(ctx(), 4, &h_sys_root)`; if `st < 0` -> cleanup.
   - `st = 0x8ef4c8(ctx(), h_sys_root, base + 0xc788f0, 0, 0x2001F, &h_pending_root_owned)`; if `st < 0` -> cleanup.
   - `pending_root = h_pending_root_owned`.
2. **Resolve `pending_sub`:** If `pending_sub == 0`:
   - `st = 0x8ef4c8(ctx(), pending_root, driver_name, 0, 0x20019, &h_pending_sub_owned)`; if `st < 0` -> cleanup.
   - `pending_sub = h_pending_sub_owned`.
3. **Open optional `EventLog` source keys:**
   - `st = 0x8ef4c8(ctx(), pending_root, base + 0xc788d0, 0, 0x2001F, &h_evlog_root)`.
   - If `st != 0xC0000034 && st != 0xC000017C && st < 0` -> cleanup.
   - Unconditionally call `st = 0x8ef4c8(ctx(), h_evlog_root, driver_name, 0, 0x20019, &h_evlog_sub)` (even if `h_evlog_root == 0` — see `QUIRK-B96-0017`).
   - If `st != 0xC0000034 && st != 0xC000017C && st < 0` -> cleanup.
4. **Open target Services root & create destination service key:**
   - `st = 0x8ef83c(ctx(), 6, &h_svc_root)`; if `st < 0` -> cleanup.
   - `st = 0xa6dae4(ctx(), h_svc_root, driver_name, 0, 0x20006, 0, &h_dst_svc, 0)`; if `st < 0` -> cleanup.
5. **Migrate `EventLog` if present (`h_evlog_sub != 0`):**
   - `st = 0xa6dae4(ctx(), h_svc_root, base + 0xc788d0, 0, 0x20006, 0, &h_dst_evlog, 0)`; if `st < 0` -> cleanup.
   - If `h_evlog_sub != 0`: `st = 0x94a398(h_evlog_sub, h_dst_evlog, 0, 0)`; if `st < 0` -> cleanup.
6. **Migrate main service key:**
   - `st = 0x94a398(pending_sub, h_dst_svc, 0, 0)`; if `st < 0` -> cleanup.
7. **Delete migrated `EventLog` source (`h_evlog_sub != 0`):**
   - `st = 0x9cb4f8(ctx(), h_evlog_root, driver_name)`; if `st < 0` -> cleanup.
   - `let mut probe_len: u32 = 0`; if `0x98cf60(ctx(), h_evlog_root, 0, 0, &mut probe_len) == 0x8000001A`: call `0x9cb6f8(ctx(), h_evlog_root, 0)` (return ignored).
8. **Delete migrated pending source:**
   - `st = 0x9cb4f8(ctx(), pending_root, driver_name)`; if `st < 0` -> cleanup.
   - `let mut probe_len: u32 = 0`; if `0x98cf60(ctx(), pending_root, 0, 0, &mut probe_len) == 0x8000001A`: call `0x9cb6f8(ctx(), pending_root, 0)` (return ignored).
9. **Cleanup:** For each handle in exact order `[h_dst_svc, h_dst_evlog, h_evlog_root, h_evlog_sub, h_pending_root_owned, h_pending_sub_owned]`, if non-zero call `0xa2edd4(0, handle)`. Return `st`.

#### Quirks
- **`QUIRK-B96-0016`:** Under MSVC LTCG, `0x94a398` omits loading `r8` (dead 3rd arg), `0x98cf60` omits reloading `rcx` after `0x9cb4f8`, and `0xa2edd4` never loads `rcx` (dead 1st context arg). Passing `0` for dead `r8`/`rcx` (and `ctx()` for `0x98cf60`'s `rcx`) preserves full ABI compatibility.
- **`QUIRK-B96-0017`:** When opening `EventLog` returns `0xC0000034` or `0xC000017C` (leaving `h_evlog_root == 0`), the function still invokes `0x8ef4c8(ctx(), 0, driver_name, 0, 0x20019, &h_evlog_sub)`.
- **`QUIRK-B96-0018`:** Predefined handles `h_sys_root` and `h_svc_root` (from `0x8ef83c`) and caller-supplied `opt_pending_root`/`opt_pending_sub` are never closed.

#### Concrete Test Vectors
1. **No `EventLog`, caller supplies handles:** `opt_pending_root = 0x100, opt_pending_sub = 0x200`; `0x8ef4c8` for `EventLog` & subkey return `0xC0000034`; `0x8ef83c(6)` returns `0x300`; `0xa6dae4` creates `0x400`; `0x94a398(0x200, 0x400, 0, 0)` succeeds; `0x9cb4f8(ctx, 0x100, name)` succeeds; `0x98cf60(ctx, 0x100, 0, 0, &0)` returns `0x8000001A` -> calls `0x9cb6f8(ctx, 0x100, 0)`, closes only `0x400` via `0xa2edd4`, returns `0`.
2. **Fail opening `PendingDriverOperations`:** `opt_pending_root = 0`, `0x8ef83c(4)` yields `0x10`, `0x8ef4c8` returns `0xC0000034` -> zero handles closed (`0x10` not owned), returns `0xC0000034`.
3. **Full migration with `EventLog`:** `opt_pending_root = 0, opt_pending_sub = 0`, all opens succeed (`h_pending_root_owned=0x11, h_pending_sub_owned=0x22, h_evlog_root=0x33, h_evlog_sub=0x44, h_dst_svc=0x55, h_dst_evlog=0x66`), `0x98cf60` returns `0` (non-empty) -> copies `0x44->0x66` then `0x22->0x55`, deletes `EventLog\<name>` and `Pending\<name>`, does NOT call `0x9cb6f8`, closes in exact order `[0x55, 0x66, 0x33, 0x44, 0x11, 0x22]`, returns `0`.

---

### `NT-BATCH96-0007` — `sub_140c25140` (`0xc25140..0xc25454`, `INIT`, 788 B `.pdata`, 787 B `nat`, **`argc = 5` `GT4`**)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for exact DFA states and `argc = 5`; `official` for `strtoul`).
- **Purpose:** Deterministic finite-state parser for ASCII parenthesized dot-delimited base-10 integer tuples of 1 to 3 groups — `(g1_0.g1_1...)(g2_0...)(g3_0...)` — writing parsed `u32` values sequentially into `out_values` and validating that the parsed group lengths exactly match `(count1, count2, count3)`.
- **Exact signature:** `fn(input: *const u8, out_values: *mut u32, count1: u32, count2: u32, count3: u32) -> u8` (**`argc = 5`, `GT4 = Yes`**, `preserve_rax = 0`; stack arg `count3` at `entry_rsp + 0x28`; returns `1` on valid parse, `0` on failure).

#### Struct Layouts & Global Data RVAs
None (`out_values` is a flat `[u32; count1 + count2 + count3]` array; `input` is a NUL-terminated ASCII byte string).

#### Callee Contracts (`target-binary-fact`)

| Callee | Args | Role |
|---|---|---|
| `0x4fee88` (`strtoul`) | `(p: *const u8, out_endptr: *mut *const u8, radix: 10) -> u32` | Parses base-10 unsigned 32-bit integer |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. If `out_values == NULL` -> return `0`.
2. Let `total_cap: u32 = count1.wrapping_add(count2).wrapping_add(count3)`.
3. Initialize `p = input`, `state: u32 = 0`, `n1: u32 = 0`, `n2: u32 = 0`, `n3: u32 = 0`, `err: bool = false`, `done: bool = false`.
4. Loop while `!err && !done`:

| `state` | Condition on `*p` | Action & Next `state` | Pointer Advance |
|---:|---|---|---|
| `0` | `*p == '('` (`0x28`) | `state = 1` | `p += 1` |
| `0` | otherwise | `err = true` | `p += 1` |
| `1` | `*p == ')'` (`0x29`) | `state = 3` | `p += 1` |
| `1` | `*p != ')'` and `n1 >= total_cap` | `err = true; done = true` | `p += 1` |
| `1` | `*p != ')'` and `n1 < total_cap` | `val = strtoul(p, &end, 10)`; `out_values[n1] = val`; if `end == p` `{ err = true }` else `{ n1 += 1; state = 2 }` | `p = end` |
| `2` | `*p == ')'` | `state = 3` | `p += 1` |
| `2` | `*p == '.'` (`0x2e`) | `state = 1` | `p += 1` |
| `2` | otherwise | `err = true` | `p += 1` |
| `3` | `*p == '\0'` | if `n1 == count1 && count2 == 0 && count3 == 0` `{ done = true }` else `{ err = true }` | `p += 1` |
| `3` | `*p == '('` | `state = 4` | `p += 1` |
| `3` | otherwise | `err = true` | `p += 1` |
| `4` | `*p == ')'` | `state = 6` | `p += 1` |
| `4` | `*p != ')'` and `idx >= total_cap` (`idx = n1.wrapping_add(n2)`) | `err = true; done = true` | `p += 1` |
| `4` | `*p != ')'` and `idx < total_cap` | `val = strtoul(p, &end, 10)`; `out_values[idx] = val`; if `end == p` `{ err = true }` else `{ n2 += 1; state = 5 }` | `p = end` |
| `5` | `*p == ')'` | `state = 6` | `p += 1` |
| `5` | `*p == '.'` | `state = 4` | `p += 1` |
| `5` | otherwise | `err = true` | `p += 1` |
| `6` | `*p == '\0'` | if `n1 == count1 && n2 == count2 && count3 == 0` `{ done = true }` else `{ err = true }` | `p += 1` |
| `6` | `*p == '('` | `state = 7` | `p += 1` |
| `6` | otherwise | `err = true` | `p += 1` |
| `7` | `*p == ')'` | `state = 9` | `p += 1` |
| `7` | `*p != ')'` and `idx >= total_cap` (`idx = n1.wrapping_add(n2).wrapping_add(n3)`) | `err = true; done = true` | `p += 1` |
| `7` | `*p != ')'` and `idx < total_cap` | `val = strtoul(p, &end, 10)`; `out_values[idx] = val`; if `end == p` `{ err = true }` else `{ n3 += 1; state = 8 }` | `p = end` |
| `8` | `*p == ')'` | `state = 9` | `p += 1` |
| `8` | `*p == '.'` | `state = 7` | `p += 1` |
| `8` | otherwise | `err = true` | `p += 1` |
| `9` | `*p == '\0'` | if `n1 == count1 && n2 == count2 && n3 == count3` `{ done = true }` else `{ err = true }` | `p += 1` |
| `9` | otherwise | `err = true` | `p += 1` |

5. Return `if !err { 1 } else { 0 }`.

#### Quirks
- **`QUIRK-B96-0019`:** Trailing dots before `)` (e.g., `"(1.2.)"`) and empty groups (e.g., `"()"` or `"(1)()()"`) are accepted whenever the parsed element counts match `(count1, count2, count3)`.
- **`QUIRK-B96-0020`:** Capacity checking tests `idx < total_cap`, **not** per-group limits; values from an over-long group can spill into subsequent `out_values` slots before the final NUL count check rejects the parse. Similarly, `out_values[idx]` is written even when `strtoul` fails (`end == p`, writing `0`).

#### Concrete Test Vectors
1. **Null output buffer:** `input = "(1)"`, `out_values = NULL`, `(1, 0, 0)` -> returns `0`.
2. **Three-group valid tuple:** `input = "(10.20)(30)(40.50)"`, `(2, 1, 2)` -> `out_values = [10, 20, 30, 40, 50]`, returns `1`.
3. **Single-group with trailing dot (quirk):** `input = "(7.8.)"`, `(2, 0, 0)` -> `out_values = [7, 8]`, returns `1`.
4. **Spill & reject (quirk):** `input = "(1.2.3)(4)"`, `(2, 2, 0)` -> writes `out_values = [1, 2, 3, 4]`, fails at `'\0'` because `n1 (3) != 2`, returns `0`.
5. **Non-numeric element:** `input = "(abc)"`, `(1, 0, 0)` -> writes `out_values[0] = 0`, detects `end == p`, returns `0`.

---

### `NT-BATCH96-0008` — `sub_140c68ac8` (`0xc68ac8..0xc68da4`, `INIT`, 732 B `.pdata`, 731 B `nat`)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for `KLDR_DATA_TABLE_ENTRY` offsets, pool tag, and globals; `official` for `RtlImageDirectoryEntryToData`, `ExFreePoolWithTag`, `PsLoadedModuleList`, `IMAGE_DIRECTORY_ENTRY_IAT`).
- **Purpose:** Builds the per-module `LoadedImports` dependency graph and increments `LoadCount` for all boot-loaded drivers on `PsLoadedModuleList` (`0xef5410`). Resolves each driver's PE IAT (`dir_entry = 12`) thunks to owning modules (excluding `ntoskrnl`, `hal`, and self), validates disallowed module flags, materializes tagged single-import pointers or `'MmDT'` pool tables, and performs a full rollback of all list entries on any error.
- **Exact signature:** `fn() -> i32` (`argc = 0`, `GT4 = No`, `preserve_rax = 0`).

#### Struct Layouts (`target-binary-fact`)

**`KLDR_DATA_TABLE_ENTRY` (nodes in `PsLoadedModuleList`):**

| Offset | Width | Field / Role |
|---|---:|---|
| `+0x00` | `*mut Entry` | `InLoadOrderLinks.Flink` |
| `+0x30` | `u64` | `DllBase` |
| `+0x40` | `u32` | `SizeOfImage` |
| `+0x6c` | `u16` | `LoadCount` (incremented per importing driver; reset to `1` on rollback) |
| `+0x6e` | `u16` | `Flags2` (bit `9` = `0x0200` checked alongside `FlagsEx` bit `7`) |
| `+0x88` | `u64` | `LoadedImports`: `1` = uninit/reset; `0xFFFFFFFFFFFFFFFE` (`-2`) = none; `entry \| 1` = single import; even non-null ptr = `LoadedImportsTable` |
| `+0xb8` | `u32` | `FlagsEx` (bit `7` = `0x80` special/restricted module flag; bit `20` = `0x100000` temporary per-driver dedup mark) |
| `+0xf0` | `*mut Entry` | Temporary singly-linked import chain head (cleared to `0` after drain or on rollback) |
| `+0xf8` | `*mut Entry` | Exempted import target checked when current driver has bit `7` of `+0xb8` or bit `9` of `+0x6e` |

**`LoadedImportsTable` (allocated via `0x2d1a10(0x100, 8 * (count - 1) + 0x10, 0x54446d4d)` when `count > 1`):**
- `+0x00`: `u64` `count`
- `+0x08`: `[*mut Entry; count]` imported module pointers

#### Global Data RVAs (`target-binary-fact`)

| RVA | Section | Width / Role |
|---|---|---|
| `0xef5410` | `.data` | `LIST_ENTRY` `PsLoadedModuleList` |
| `0xfc6b68` | `ALMOSTRO` | `u64` `ntoskrnl` `DllBase` |
| `0xfc6bd8` | `ALMOSTRO` | `u64` `hal` `DllBase` |

#### Callee Contracts (`target-binary-fact`)

| Callee | Args | Role |
|---|---|---|
| `0x20867c` (`nb_fast_sub_14020867c`) | `(1) -> u64` | Acquires loaded-module lock, returns `lock_token` |
| `0x20892c` | `(va: u64) -> *mut Entry` | Looks up `KLDR_DATA_TABLE_ENTRY` containing `va` |
| `0x2d1a10` | `(0x100, bytes: u64, 0x54446d4d) -> *mut u8` | Paged pool allocator (`POOL_FLAG_PAGED`, tag `'MmDT'`) |
| `0x3c1b10` (`nb_fast_RtlImageDirectoryEntryToData`) | `(dll_base, 1, 12, &mut iat_size) -> *const u64` | Locates PE IAT (`IMAGE_DIRECTORY_ENTRY_IAT = 0xc`) |
| `0x4d7d60` (`nb_fast_sub_1404d7d60`) | `(lock_token: u64)` | Releases loaded-module lock |
| `0xb80870` (`ExFreePoolWithTag`) | `(ptr, 0)` | Frees `LoadedImportsTable` during rollback |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. Call `lock_token = 0x20867c(1)`. Initialize `nt_entry = NULL`, `hal_entry = NULL`, `found = 0`, `status = 0`.
2. **Pass 1 (locate `nt` and `hal`):** Walk `cur` along `PsLoadedModuleList`:
   - If `cur->DllBase == *(u64*)(0xfc6b68)`: `nt_entry = cur`; `found += 1`.
   - Else if `cur->DllBase == *(u64*)(0xfc6bd8)`: `hal_entry = cur`; `found += 1`.
   - If `found == 2`: break to Pass 2.
   - If end of list reached with `found != 2`: `status = 0xC0000225`; goto **Step 4 (Rollback)**.
3. **Pass 2 (build import sets):** Walk `drv` along `PsLoadedModuleList`:
   - Call `iat = RtlImageDirectoryEntryToData(drv->DllBase, 1, 12, &mut iat_size)`.
   - If `iat == NULL`: set `drv->LoadedImports = 0xFFFFFFFFFFFFFFFE` (`-2`); continue to next `drv`.
   - `num_thunks = iat_size >> 3`; `imp_count: u32 = 0`; `imp_head = NULL`; `cached_mod = NULL`.
   - Helper `is_special(m)`: `((*(u32*)(m + 0xb8) & 0x80) != 0) || ((*(u16*)(m + 0x6e) & 0x0200) != 0)`.
   - For `i` in `0..num_thunks` (`va = iat[i]`):
     - If `cached_mod != NULL && va >= cached_mod->DllBase && va < cached_mod->DllBase.wrapping_add(cached_mod->SizeOfImage as u64)`: continue.
     - `target = 0x20892c(va)`; `cached_mod = target`.
     - If `target != NULL`:
       - If `(*(u32*)(target + 0xb8) & 0x100000) != 0 || target == nt_entry || target == hal_entry || target == drv`: continue.
       - If `is_special(target)`: `status = 0xC00004C0`; goto **Step 4 (Rollback)**.
       - If `is_special(drv) && *(u64*)(drv + 0xf8) == target`: continue.
       - `*(u32*)(target + 0xb8) |= 0x100000`; `imp_count += 1`; `target->TempImportNext = imp_head`; `imp_head = target`.
     - Else if `va != 0 && !is_special(drv)`:
       - `status = 0xC0000225`; goto **Step 4 (Rollback)**.
   - Materialize `drv->LoadedImports`:
     - If `imp_head == NULL`: `drv->LoadedImports = 0xFFFFFFFFFFFFFFFE` (`-2`).
     - Else:
       - `table = NULL`. If `imp_count > 1`:
         - `alloc_bytes = 8 * ((imp_count.wrapping_sub(1)) as u64) + 0x10`.
         - `table = 0x2d1a10(0x100, alloc_bytes, 0x54446d4d)`.
         - If `table == NULL`: `status = 0xC000009A`; goto **Step 4 (Rollback)**.
         - `*(u64*)(table + 0x00) = imp_count as u64`; `drv->LoadedImports = table`.
       - Drain `node = imp_head` (`idx = 0`):
         - `next = node->TempImportNext`; `node->TempImportNext = NULL`; `*(u32*)(node + 0xb8) &= !0x100000`; `node->LoadCount = node->LoadCount.wrapping_add(1)`.
         - If `imp_count == 1`: `drv->LoadedImports = (node as u64) | 1`.
         - Else: `*(u64*)(table + 8 + 8 * idx) = node as u64`; `idx += 1`.
         - `node = next` until `NULL`.
   - On finishing all `drv` nodes: goto **Step 5 (Unlock & Return `0`)**.
4. **Rollback (error path only):** Walk every `entry` on `PsLoadedModuleList`:
   - `*(u32*)(entry + 0xb8) &= !0x100000`; `entry->TempImportNext = NULL`.
   - `imp = entry->LoadedImports`.
   - If `imp != 1 && imp != 0xFFFFFFFFFFFFFFFE && (imp & 1) == 0`: call `ExFreePoolWithTag(imp, 0)`.
   - `entry->LoadedImports = 1`; `entry->LoadCount = 1`.
5. Call `0x4d7d60(lock_token)`; return `status`.

#### Quirks
- **`QUIRK-B96-0021`:** In Pass 1, `if/else if` increments `found` to `2` even if two distinct list entries share `0xfc6b68` (leaving `hal_entry == NULL`).
- **`QUIRK-B96-0022`:** In Rollback, any `LoadedImports` value other than `1`, `-2`, or an odd tagged pointer (including `0`) is passed directly to `ExFreePoolWithTag(imp, 0)`.

#### Concrete Test Vectors
1. **Missing HAL in list:** `PsLoadedModuleList` has only `nt_entry` -> Pass 1 fails with `0xC0000225`, Rollback resets `nt_entry->LoadedImports = 1, LoadCount = 1`, unlocks, returns `0xC0000225`.
2. **Driver importing 1 DLL (`dllA`) + `ntoskrnl`:** `drv` IAT points to `nt_entry` and `dllA` -> `nt_entry` skipped, `drv->LoadedImports = (&dllA) | 1`, `dllA->LoadCount` incremented by 1, `nt_entry` & `dllA` with no IAT get `LoadedImports = -2`, returns `0`.
3. **Driver importing 2 DLLs (`dllA`, `dllB`):** allocates `0x18` B (`8*1 + 0x10`) with tag `'MmDT'`, writes `[2, &dllB, &dllA]` (LIFO order of discovery), increments both `LoadCount`s, returns `0`.
4. **Importing restricted target (`target.u32[+0xb8] & 0x80 != 0`):** fails with `0xC00004C0`, rolls back previously allocated `'MmDT'` tables via `ExFreePoolWithTag`, resets all `LoadCount = 1` and `LoadedImports = 1`, returns `0xC00004C0`.

---

### `NT-BATCH96-0009` — `sub_1404de71c` (`0x4de71c..0x4de9db`, `.text`, 703 B `.pdata`, 702 B `nat`)

- **Evidence class:** `decompiler-derived` (`target-binary-fact` for exact tree/list/flag offsets; `official` for `RTL_RB_TREE`, `RTL_BALANCED_NODE`, `LIST_ENTRY`, `RtlRbRemoveNode`, `NTSTATUS`).
- **Purpose:** Coalesces two immediately adjacent inclusive range nodes `L = [L.Start..=boundary_key]` and `R = [boundary_key+1..=R.End]` in an encoded-pointer-aware `RTL_RB_TREE` range manager (`mgr`), validating context token, tag equality, flag compatibility, and lockstep sub-range adjacency; reallocating merged backing reservations if either range has a backing handle; removing `R`'s sub-nodes from `mgr.SubTree` and `R` from `mgr.MainTree`; extending `L.End = R.End`; incrementing `mgr+0x48`; and freeing `R` outside the lock.
- **Exact signature:** `fn(mgr: *mut RangeMgr, boundary_key: u64, expected_token: u64) -> i32` (`argc = 3`, `GT4 = No`, `preserve_rax = 0`).

#### Struct Layouts (`target-binary-fact`)

**`RangeMgr` (`mgr`, `arg1`):**
- `+0x08`: `RTL_RB_TREE` `SubTree` (`16` B, passed to `RtlRbRemoveNode`)
- `+0x18`: `RTL_RB_TREE` `MainTree` (`+0x18: u64 Root`, `+0x20: u8 Flags` where bit `0` = `Encoded`)
- `+0x48`: `u64` `MergeCount` / generation counter (incremented on success)
- `+0x68`: `u64` `ExpectedToken` (must equal `arg3`)

**`MainNode` (`L`, `R` in `MainTree`):**
- `+0x00`: `RTL_BALANCED_NODE` (`+0x00 Left`, `+0x08 Right`, `+0x10 ParentValue` — poisoned to `0xFFFFFFFFFFFFFFFF` on removal)
- `+0x18`: `u64` `Start` (inclusive)
- `+0x20`: `u64` `End` (inclusive; span length = `End.wrapping_sub(Start).wrapping_add(1)`)
- `+0x28`: `LIST_ENTRY` `SubListHead` (non-empty circular doubly-linked list of `SubNode`s of equal length in `L` and `R`)
- `+0x38`: `u64` `BackingHandle` (optional; `0` if none)
- `+0x48`: `u32` `Flags` (bit `0` = backing mode, must match if both backings non-zero; bit `1` = must always match between `L` and `R`)

**`SubNode` (element of `MainNode.SubListHead`):**
- `+0x00`: `LIST_ENTRY` `Link` (`+0x00 Flink`)
- `+0x18`: `RTL_BALANCED_NODE` `SubTreeNode` (`+0x28 ParentValue` — poisoned to `0xFFFFFFFFFFFFFFFF` on removal)
- `+0x30`: `u64` `SubStart`
- `+0x38`: `u64` `SubEnd`
- `+0x40`: `u32` `SubFlags` (bit `0` transferred from `sub_R` to `sub_L` on merge)

#### Global Data RVAs
None.

#### Callee Contracts (`target-binary-fact`)

| Callee | Args | Role |
|---|---|---|
| `0x230874` | `(mgr) -> u64` | Acquires manager lock; returns `lock_ctx` (`0xFFFFFFFFFFFFFFFF` = no lock) |
| `0x48a188` | `(mgr, lock_ctx: u64)` | Releases manager lock |
| `0x4afb8c` | `(mgr, node: *mut MainNode) -> *mut MainNode` | Returns in-order successor of `node` in `MainTree` |
| `0x3fb464` | `(node: *mut MainNode) -> u64` | Computes/retrieves merge-compatibility tag |
| `0x7ac304` | `(mgr, start: u64, len: u64, out_backing: *mut u64) -> i32` | Allocates merged backing reservation |
| `0x7ac48c` | **`(mgr, old_backing: u64, start: u64, len: u64, start: u64, len: u64)`** (**6 args!**) | Releases old backing reservation (passes `(start, len)` twice) |
| `0x34e1e0` (`nb_fast_RtlRbRemoveNode`) | `(tree: *mut RTL_RB_TREE, node: *mut RTL_BALANCED_NODE)` | Removes node from red-black tree |
| `0xa79174` | `(node: *mut MainNode)` | Frees coalesced right node `R` after releasing lock |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. Initialize `node_to_free = NULL`, `new_backing: u64 = 0`.
2. `lock_ctx = 0x230874(mgr)`.
3. If `*(u64*)(mgr + 0x68) != expected_token`: `status = 0xC0000719`; goto **Step 9**.
4. **Encoded-aware search in `tree = mgr + 0x18`:**
   - `encoded = (*(u8*)(tree + 0x08)) & 1`.
   - `cur = *(u64*)(tree + 0x00)`; if `encoded != 0 && cur != 0`: `cur ^= (tree as u64)`.
   - While `cur != 0`:
     - If `boundary_key > *(u64*)(cur + 0x20)`: `child = *(u64*)(cur + 0x08)`.
     - Else if `boundary_key >= *(u64*)(cur + 0x18)`: break (found `L = cur`).
     - Else: `child = *(u64*)(cur + 0x00)`.
     - `cur = if encoded != 0 && child != 0 { cur ^ child } else { child }`.
5. **Adjacency & compatibility checks:**
   - If `L == NULL`: `status = 0xC000028C`; goto **Step 9**.
   - If `*(u64*)(L + 0x20) != boundary_key`: `status = 0xC0000141`; goto **Step 9**.
   - `R = 0x4afb8c(mgr, L)`. If `R == NULL || *(u64*)(R + 0x18) != boundary_key.wrapping_add(1)`: `status = 0xC0000141`; goto **Step 9**.
   - If `0x3fb464(L) != 0x3fb464(R)`: `status = 0xC0000282`; goto **Step 9**.
   - Let `bL = *(u64*)(L + 0x38)`, `bR = *(u64*)(R + 0x38)`.
   - If `bL != 0 && bR != 0 && (((*(u32*)(L + 0x48) ^ *(u32*)(R + 0x48)) & 1) != 0)`: `status = 0xC0000282`; goto **Step 9**.
   - If `(((*(u32*)(L + 0x48) ^ *(u32*)(R + 0x48)) & 2) != 0)`: `status = 0xC0000282`; goto **Step 9**.
6. **Lockstep sub-list adjacency validation (do-while, assumes non-empty circular `L.SubListHead`):**
   - `head_L = L + 0x28`, `sL = *(u64*)(head_L)`, `sR = *(u64*)(R + 0x28)`.
   - Do:
     - `end_L = *(u64*)(sL + 0x38)`; `next_s = end_L.wrapping_add(1)`.
     - If `next_s < end_L || next_s != *(u64*)(sR + 0x30)`: `status = 0xC0000282`; goto **Step 9**.
     - `sL = *(u64*)(sL + 0x00)`; `sR = *(u64*)(sR + 0x00)`.
   - While `sL != head_L`.
7. **Optional backing merge (iff `bL != 0 || bR != 0`):**
   - Call `0x48a188(mgr, lock_ctx)` (drop lock).
   - `merged_bit0 = ((*(u32*)(R + 0x48) | *(u32*)(L + 0x48)) & 1)`.
   - `merged_start = *(u64*)(L + 0x18)`; `merged_len = (*(u64*)(R + 0x20)).wrapping_sub(merged_start).wrapping_add(1)`.
   - Call `st = 0x7ac304(mgr, merged_start, merged_len, &mut new_backing)`.
   - If `st < 0` -> **return `st` immediately** (lock already dropped; do not call `0x48a188` or `0xa79174`).
   - If `old_R = *(u64*)(R + 0x38)` is non-zero:
     - `rs = *(u64*)(R + 0x18)`, `rl = (*(u64*)(R + 0x20)).wrapping_sub(rs).wrapping_add(1)`; call `0x7ac48c(mgr, old_R, rs, rl, rs, rl)`.
   - If `old_L = *(u64*)(L + 0x38)` is non-zero:
     - `ls = *(u64*)(L + 0x18)`, `ll = (*(u64*)(L + 0x20)).wrapping_sub(ls).wrapping_add(1)`; call `0x7ac48c(mgr, old_L, ls, ll, ls, ll)`.
   - `lock_ctx = 0x230874(mgr)` (re-acquire lock).
   - `*(u64*)(L + 0x38) = new_backing`; `*(u32*)(L + 0x48) = (*(u32*)(L + 0x48) & !1) | merged_bit0`.
   - `*(u64*)(R + 0x38) = 0`; `*(u32*)(R + 0x48) &= !1`.
8. **Commit merge:**
   - `head_L = L + 0x28`, `sL = *(u64*)(head_L)`, `sR = *(u64*)(R + 0x28)`.
   - Do:
     - Call `RtlRbRemoveNode(mgr + 0x08, sR + 0x18)`.
     - `*(u64*)(sR + 0x28) = 0xFFFFFFFFFFFFFFFF`.
     - `*(u64*)(sL + 0x38) = *(u64*)(sR + 0x38)`.
     - If `(*(u32*)(sR + 0x40) & 1) != 0`: `*(u32*)(sL + 0x40) |= 1`; `*(u32*)(sR + 0x40) &= !1`.
     - `sL = *(u64*)(sL + 0x00)`; `sR = *(u64*)(sR + 0x00)`.
   - While `sL != head_L`.
   - Call `RtlRbRemoveNode(mgr + 0x18, R)`.
   - `*(u64*)(R + 0x10) = 0xFFFFFFFFFFFFFFFF`.
   - `node_to_free = R`; `*(u64*)(L + 0x20) = *(u64*)(R + 0x20)`; `*(u64*)(mgr + 0x48) = (*(u64*)(mgr + 0x48)).wrapping_add(1)`; `status = 0`.
9. **Cleanup:**
   - If `lock_ctx != 0xFFFFFFFFFFFFFFFF`: call `0x48a188(mgr, lock_ctx)`.
   - If `node_to_free != NULL`: call `0xa79174(node_to_free)`.
   - Return `status`.

#### Quirks
- **`QUIRK-B96-0023`:** Both sub-list loops (Steps 6 and 8) are post-tested (`do ... while (sL != &L.SubListHead)`), requiring every valid `MainNode` to have at least one `SubNode` and `L`/`R` to have equal sub-list lengths.
- **`QUIRK-B96-0024`:** When `0x7ac304` fails in Step 7, the function returns `st` directly without releasing a lock (already released before `0x7ac304`) and without touching `L`, `R`, or `mgr+0x48`.
- **`QUIRK-B96-0025`:** `0x7ac48c` receives `(start, len)` duplicated across `(arg3, arg4)` and `(arg5, arg6)` (`argc = 6` callee).

#### Concrete Test Vectors
1. **Token mismatch:** `mgr+0x68 = 0xAA, expected_token = 0xBB`, `0x230874` returns `0x55` -> calls `0x48a188(mgr, 0x55)`, returns `0xC0000719`.
2. **Boundary not at end of `L`:** `L = [0x100..=0x1FF]`, `boundary_key = 0x150` -> finds `L`, sees `L.End (0x1FF) != 0x150`, unlocks, returns `0xC0000141`.
3. **Sub-range overflow (`u64::MAX`):** `L = [0..=9]`, `R = [10..=19]`, matching tags/flags, `sL.SubEnd = 0xFFFFFFFFFFFFFFFF` -> `next_s = 0 < sL.SubEnd`, rejects with `0xC0000282`.
4. **Full merge with backing:** `L = [0x10..=0x1F]` (`BackingHandle=0xAAA, Flags=0x1`, 1 subnode `[0x100..=0x10F, flags=0]`), `R = [0x20..=0x2F]` (`BackingHandle=0, Flags=0x0`, 1 subnode `[0x110..=0x11F, flags=1]`), `boundary_key = 0x1F` -> releases lock, calls `0x7ac304(mgr, 0x10, 0x20, &new_b)` yielding `0xBBB`, calls `0x7ac48c(mgr, 0xAAA, 0x10, 0x10, 0x10, 0x10)`, reacquires lock, sets `L.BackingHandle = 0xBBB, L.Flags = 1`, `R.BackingHandle = 0, R.Flags = 0`, removes `sR` from `SubTree` and poisons `sR+0x28 = -1`, extends `sL.SubEnd = 0x11F, sL.SubFlags = 1, sR.SubFlags = 0`, removes `R` from `MainTree` and poisons `R+0x10 = -1`, sets `L.End = 0x2F`, increments `mgr+0x48`, unlocks, calls `0xa79174(R)`, returns `0`.
