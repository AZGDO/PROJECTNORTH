# NT-MM-FRAME-FAST-0011 — Clean-Room Screen & Behavioral Specifications (`0x31f970`, `0x24b830`, `0xa30454`, `0x21e620`, `0x295ba0`, `0x276610`)

| Field | Value |
|---|---|
| Spec ID | `NT-MM-FRAME-FAST-0011` |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct machine-code + PE `.pdata` / `.reloc` / DVRT audit; behavioral contract only — no copied pseudocode or assembly) |
| Dynamic address helpers | `pte_base_b38() = *(u64*)(nt_base + 0xfc54c8)`, `pte_top_b40(pb) = pb + 0x7fffffffff`, `pxe_base(pb)` (`NT-MM-FRAME-FAST-0010` §3.1) |
| Existing Blood callees found | `0x211c70`/`0x4f5088`/`0x4f50ec` (`batch20`), `0x219a30`/`0x2995c0` (`batch22`), `0x219f10` (`batch24`), `0x31fff0` (`batch25`), `0x27aaa0` (`batch27`), `0x6a9380`/`0xb800f0` (`batch48`) |

> [!NOTE]
> **All 6 candidates are SEH-free**, have **zero base `.reloc` overlaps**, and do **not** capture `[entry_rsp + 0x00]` (`_NB_FAST_RETADDR` not required). Handlers `0x5038d4` on `0x276610`, `0x31f970`, and `0x295ba0` are standard `__GSHandlerCheck`. Only **`0xa30454`** requires **`_NB_FAST_ARGC_GT4`** (`argc = 5`).

---

## 1. Screen Matrix & Recommended Order

| Order | RVA | Export / Role | Sec / Chunks / Size | Delta | `argc` | `GT4` | DVRT (`movabs` / `sym=7`) | Callers | Fit |
|---:|---|---|---:|---:|---:|---|---|---:|---|
| 1 | `0x31f970` | Prototype/VAD fault-range handler | `.text` / 11 / 1,645 B | +192 B | 4 | No | 2 (zero-bias `pte_base`) / 0 | 5 | **Yes — #1 cleanly** (reuses `batch22`/`25`/`48`) |
| 2 | `0x24b830` | Single/cluster demand-zero allocator (callee of `0x31f970`) | `.text` / 9 / 2,566 B | +176 B | 1 | No | 8 (`3× pte_base`, `4× pxe_base[+0x7f8]`, `1× pte_top`) / 2 | 2 | **Yes — #2 pair w/ `0x31f970`** (drops `.bthnk`) |
| 3 | `0xa30454` | Driver/section loader list lookup & insert | `PAGE` / 1 / 735 B | +176 B | **5** | **Yes** | 0 / 0 | 1 | **Yes — #3 tiny** (confirm `PAGE` hook residency) |
| 4 | `0x21e620` | `ExAcquireResourceExclusiveLite` | `.text` / 6 / 3,342 B | +192 B | 2 | No | 0 / 0 | **244** | **Defer to `ERESOURCE` pass** (14 `cr8`, 25 `gs`, 7 `lock`, 6 bugchecks, 1 fastfail) |
| 5 | `0x295ba0` | Address-space / VAD query helper | `.text` / 20 / 1,940 B | +176 B | 4 | No | 1 (zero-bias `pte_base`) / 0 | 27 | **Defer** (31 callees, 20 chunks) |
| 6 | `0x276610` | `ExReleaseResourceLite` | `.text` / 21 / **6,575 B** | +208 B | 1 | No | 0 / 0 | **613** | **Defer to `ERESOURCE` pass** (23 `cr8`, 22 `gs`, 22 `lock`, 11 bugchecks, 1 fastfail) |

---

## 2. Detailed Specs for Top 3 Cleanest Candidates

### 2.1 `0x31f970` — Prototype / VAD Fault-Range Handler (`.text`, 11 contiguous chunks `0x31f970..0x31ffdd`, 1,645 B)
- **DVRT:** `0x31fa90`, `0x31ff23` -> zero-bias `pte_base_b38()`. Zero `sym=7`, zero base relocs.
- **Signature:** `fn(fault_ctx: *mut u8, pte: *mut u64, lock_ctx: *mut u8, arg4: u64) -> i32` (`argc = 4`, 5 callers).
- **Globals:** `0x145d8` (`.rdata` u64 table), `0xe0a740` (`/GS` cookie).
- **Callees (17):** Existing Blood: `0x2995c0` (`batch22`), `0x31fff0` (`batch25`), `0x6a9380` (`batch48`). Native: `0x2329a0`, `0x234248`, `0x244c40`, `0x24a5c0`, `0x24b830` (Target 2), `0x261fa0`, `0x292e10`, `0x2add40`, `0x2da4e0`, `0x2feca0`, `0x320210`, `0x320248`, `0x35d8ac`, `0x4894f4`.
- **Behavioral contract:**
  1. Read `0x2995c0(pte)` and `vad = *(u64*)(fault_ctx + 0x38)`. Zero local `sub_ctx` (`0x60..0x7f`, `-0x80..-0x50`) and set `flags |= 0x100` if `(*(u32*)(vad + 0xb8) & 0x0f) == 0`.
  2. Decode `proto = *(u64*)(fault_ctx + 0x10)` (`tag = proto & 1`, `base = proto & !1`): if `tag != 0`, set `flags` bits `0x01` (`*base == 2`), `0x02` (`*base == 1`), `0x20` (`*base == 5`); if `*base == 4`, save `base` and `*(u64*)(base + 0x30)`. If `(flags & 0x23) != 0`, save `base`; when `flags & 2`, test `*(u32*)(base + 0x50)` bit `18` (`flags |= 0x08`) else bit `14` (`flags |= 0x14`). When `flags & 0x20`, set `0x40` if `*(u64*)(*(u64*)(base + 0x08) + 0x08) > 0x1000`, set bit `18` if `*(u32*)(base + 0x38) & 0x20`, and return `0xc0000017` if `*(u32*)(base + 0x38) & 0x08` and `lock_ctx == 0`.
  3. Call `st = 0x31fff0(fault_ctx, 0, &mut out_vad)` (`batch25`); if `out_vad == 0` and `pte ∈ [pte_base, pte_base + 0x3fffffff78]` and `0x320210(proc) != 0`, resolve `out_vad = 0x2329a0(*(u64*)fault_ctx)` under `0x292e10(1)`/`0x2add40(1, 0x11)`.
  4. Re-read `pte_val = 0x2995c0(pte)`.
     - **`lock_ctx == 0`:** compute `prot = 4` if `(tag != 0 && *base == 4) || (pte_val & 0x400) != 0`, else `(pte_val >> 5) & 0x1f`; store into `sub_ctx` and return `0x24b830(&sub_ctx)`.
     - **`lock_ctx != 0`:** if `(flags & 0x0e) == 2`, call `0x2feca0(lock_ctx, 0x11)` and return `0`. Resolve backing via `0x24a5c0` (`(flags & 0x43) != 0 && (flags & 0x100) != 0`) or `0x4894f4` (`out_vad != 0 && (out_vad[+0x30] & 0x200000) == 0 && 0x145d8[(out_vad[+0x30]>>19)&3] == 0x10`). Apply `flags & 0x08` (`0x244c40` on `0x2995c0(pte_base + ((va >> 9) & 0x7ffffffff8))`), `flags & 0x04` protection early-exit (`0`), and optional `0x35d8ac(&sub_ctx)`. Call `st = 0x320248(&sub_ctx, &mut count)`; on `st < 0 || (flags & 0x10) != 0`, call `0x2feca0(lock_ctx, 0x11)` and return `st`. Gather up to 15 PFNs inline (or call `0x234248(lock_ctx)` for `>= 16`), unlock `0x2feca0(lock_ctx, 0x11)`, loop `count` times calling `0x261fa0(fault_ctx, pfn_idx, arg4, 1, opt)` (recording first failing status on iteration 0), release via `0x2da4e0(lock_ctx)` if `count >= 16`, add `count` to `gs:[0x2e9c]`, restore `*(u64*)fault_ctx`, and return `st`.

### 2.2 `0x24b830` — Single / Cluster Demand-Zero Allocator (`.text`, 9 chunks `0x24b830..0x24c1f6` + cold `0x6d53ca..0x6d540a`, 2,566 B)
- **DVRT (8 `movabs` + 2× `sym=7` memset `0x6c3a40` at `0x24bb08`, `0x24bd48`):**
  - `0x24b900`, `0x24ba83`, `0x24bd01`: `pte_base_b38()`
  - `0x24b9ec`, `0x24bf98`: `pxe_base(pte_base_b38())`
  - `0x24b9f6`, `0x24bfa2`: `pxe_base(pte_base_b38()) + 0x7f8`
  - `0x24c181`: `pte_top_b40(pte_base_b38())` (`0xfffff6ffffffffff`)
- **Signature:** `fn(sub_ctx: *mut u8) -> i32` (`argc = 1`, 2 callers incl. `0x31f970`).
- **Globals:** `0x145d8` (`.rdata`), `0xe300c8` (`MI_PARTITION**`), `0xe38d50` (node table base, stride `0xdf80`), `0xfc5002` (`u8` node retry count), `0xfc8c80` (`KPRCB**` array indexed by `*(u32*)(thread + 0x24c)`).
- **Callees (11):** `0x2329a0`, `0x247a68`, `0x24c200`, `0x24cd90`, `0x292e10`, `0x2d9c70`, `0x2e7e60`, `ExReleaseSpinLockSharedFromDpcLevel` (`0x3031a0`), `0x44bdfc`, `0x4e0e4c`, `0x6c3a40` (memset).
- **Behavioral contract (phases):**
  1. Fast-exit via `0x2d9c70(sub_ctx[+0x38])` returning `0` when `(flags & 2) != 0` and either `(flags & 8) == 0 && (flags & 4) == 0`, `(prot & !7) == 0x10`, or `(prot >> 3)` is neither `1` nor `3` (with `(prot & 7) != 0` for `3`). If `(flags & 0x20) != 0 && (sub_ctx[+0x38][+0x38] & 0x08) != 0`, return `0xc0000017`.
  2. Resolve partition (`0xe300c8`) and optional in-page guard (`flags & 0x100` vs `proc[+0x270] != gs:[0x188]` -> set bit 1 of `sub_ctx[+0x50]`, return `0xc0000434`). Derive `pte_addr = pte_base + ((va >> 9) & 0x7ffffffff8)` and priority (`9` or `8` or `2`).
  3. Lookup `vad` (`sub_ctx[+0x40]`, or `0x2329a0(va)` under `0x292e10(1)` + `ExReleaseSpinLockSharedFromDpcLevel(proc_ext + 0x3ec)`). Optionally cluster-read ahead via `0x4e0e4c` (up to 16 PTEs aligned to 64 KB) and verify neighboring PTEs (`0x247a68` / `proc[+0x508]` bit promotion; `0x2e7e60` protection match; `0x44bdfc`).
  4. Zero 84-byte allocator request block (`-0x74(%rbp)`), pick NUMA node (`gs:[0x188]+0x24c` -> `0xfc8c80` -> `+0x8754`, or `gs:[0x20]+0x8754`, or `proc[+0x104]`) and node-color preference (`0x3b85` table in cold chunk `0x6d53ca`), call `0x24c200(&req)`. On null result return `0xc0000017` (priority `9`) or loop/update `0x80`/`0x90`. On success link and finalize via `0x24cd90(sub_ctx, &desc, pfn_list)`.

### 2.3 `0xa30454` — Module / Section Loader List Lookup & Insert (`PAGE`, 1 chunk `0xa30454..0xa30733`, 735 B)
- **DVRT / Relocs:** None. **Signature (`_NB_FAST_ARGC_GT4` required):** `fn(name: *const UNICODE_STRING, arg2: u64, arg3: u64, flags: u32, out_obj: *mut u64) -> i32` (`argc = 5`: `out_obj` at `entry_rsp + 0x28`).
- **Globals:** `0xe2d9c8` (secondary `LIST_ENTRY` head), `0xef5410` (`PsLoadedModuleList` head).
- **Callees (10):** `ObDereferenceObjectDeferDeleteWithTag` (`0x27aaa0`, **`batch27`**, tag `0x63536d4d`), `RtlEqualUnicodeString` (`0x9195e0`), `ExFreePoolWithTag` (`0xb80870`, tag `0`), `0x2ab9d0`, `0x3c1078`, `0x4d7d60`, `0x4de574`, `0x4e0b70`, `0xa3073c`, `0xa30a40`.
- **Behavioral contract:** Zero `*out_obj`. Two-pass scan over `PsLoadedModuleList` (pass 0) then `0xe2d9c8` (pass 1) comparing `name` vs `entry + 0x48` case-insensitively (and matching `0x2ab9d0(entry[+0x70]) == r14` when `(flags & 0x40000000) != 0`). On hit: call `0x4de574(entry)`; fail `0xc00004c0` if `(flags & 0x40000000) == 0 && (hdr[+0xb8] & 0x80) != 0`; else increment `*(u16*)(entry + 0x6c)` when `(flags & 8) != 0 && *(u64*)(entry + 0x88) != 1`. On miss after pass 1: call `0x4d7d60(0)` + `0xa3073c(arg2, arg3, flags, &mut sec_obj)` (return negative after `0x4e0b70()`), resolve `r14 = 0x2ab9d0(sec_obj)` (return `0xc0000018` after deref+unlock if `*(i16*)(sec[+0x38]+0x2e) < 0 && *(u32*)(sec+0x20) == 1`), allocate wrapper via `0xa30a40()` (return `0xc000009a` on null), populate `+0x48`/`+0x70`, call `0x4e0b70()`, and re-search. Free temporary wrapper (deref `+0x70` tag `0x63536d4d` + `ExFreePoolWithTag(0)`) if lookup hit an existing entry; otherwise call `0x4de574`/`0x3c1078` and set bit `0x04` of `*(u32*)(res + 0xb8)` if matching entry exists in `PsLoadedModuleList`. Store `*out_obj = res`, return `status`.

---

## 3. Deferred Candidates Summary

- **`0x21e620` (`ExAcquireResourceExclusiveLite`, `.text`, 3,342 B, 244 callers, `argc = 2`, 0 DVRT):** SEH-free, reuses `batch20`/`22`/`24`, **+192 B**. Defer to a dedicated `ERESOURCE` batch (14 `cr8`, 25 `gs`, 7 `lock`, 6 bugchecks, 1 fastfail).
- **`0x276610` (`ExReleaseResourceLite`, `.text`, 6,575 B, 613 callers, `argc = 1`, 0 DVRT):** SEH-free (`0x5038d4` `__GSHandlerCheck`), reuses `batch20`/`batch48`, **+208 B**. Defer to the same dedicated `ERESOURCE` batch (23 `cr8`, 22 `gs`, 22 `lock`, 11 bugchecks, 1 fastfail).
- **`0x295ba0` (`.text`, 20 chunks, 1,940 B, 27 callers, `argc = 4`, 1× zero-bias `pte_base_b38()` DVRT at `0x295cf5`):** SEH-free (`0x5038d4` `__GSHandlerCheck`), reuses `batch48` `0x6a9380`, 31 callees, **+176 B**. Defer behind `0x31f970` + `0x24b830` + `0xa30454`.
