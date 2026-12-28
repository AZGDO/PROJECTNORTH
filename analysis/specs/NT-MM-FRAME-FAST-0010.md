# NT-MM-FRAME-FAST-0010 — Clean-Room Behavioral Specifications (`0x29f1e0`, `0x299660`)

| Field | Value |
|---|---|
| Spec ID | `NT-MM-FRAME-FAST-0010` |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct machine-code + PE `.pdata` / `.reloc` / DVRT audit; behavioral contract only — no copied pseudocode or assembly) |
| Dynamic address helpers | `pte_base_b38() = *(u64*)(nt_base + 0xfc54c8)` (`batch38.blood`), `pfn_database_b40() = *(u64*)(nt_base + 0x2008a1)` (`batch40.blood`), `pxe_base(pb)` derived below |
| Existing Blood callees found | `0x6b7290` (`batch17`), `0x22b530`/`0x22b560`/`0x4f5088`/`0x4f50ec` (`batch20`), `0x2995c0` (`batch22`), `0x254da0` (`batch38`), `0x24ef9c` (`batch41`), `0x2a1210`/`0x2a16f8` (`batch45`), `0x2a09c8` (`batch46`), `0x6a9380` (`batch48`), `0x6c3640` (`exports.blood`) |

> [!NOTE]
> **Neither** candidate has an SEH handler or base `.reloc` overlap (`0x5038d4` on `0x29f1e0` is standard `__GSHandlerCheck`). Neither captures `[entry_rsp + 0x00]`. Only **`0x299660`** requires **`_NB_FAST_ARGC_GT4`** (`argc = 5`).

---

## 1. Summary Matrix

| Order | RVA | Role | Chunks / Size | `v81_opt40` Delta | `argc` | `GT4` / `RETADDR` | DVRT (`movabs` / `sym=7`) | Callers | Fit |
|---:|---|---|---:|---|---:|---|---|---:|---|
| 1 | `0x29f1e0` | Node/color PFN allocator (`MiGetPage` role, `bc4` crash site) | 2 / 5,181 B | +256 B | 3 | No / No | 5 (all zero-bias `pfn_database_b40()`) / 0 | **46** | **Yes — #1** (reuses **12** Blood targets) |
| 2 | `0x299660` | Prototype/transition PTE fault completion | 2 / 3,808 B | +256 B | **5** | **Yes** / No | 13 (`pte_base`, `pxe_base`, `pfn_database` + `+0x28`/`+0x30`) / 0 | 2 | **Yes — #2** (pairs with `0x29a520`) |

Also screened out earlier (do not port in this pass): `0x92bb90` (`PAGE`, 3,149 B, **`handler=0x6a92e4` = `__GSHandlerCheck_SEH`**, **reject**), `0x2d1f00` (`.text`, 16,164 B, 62 callees, **defer/split**).

---

## 2. Target 1 — `0x29f1e0` (Node/Color PFN Allocator)

### 2.1 Metadata, DVRT & Signature
- **Chunks (2 non-contiguous, `.text`, 5,181 B):** `0x29f1e0..0x2a05fa` (5,146 B, root, `u=0x6780c`, `flags=3`, handler `0x5038d4` `__GSHandlerCheck`), cold `0x6d72a2..0x6d72c5` (35 B, `flags=4`, chain `0x29f1e0`).
- **DVRT:** Five zero-bias `pfn_database_b40()` (`0xffffde0000000000`) `movabs` slots at `0x29f82e`, `0x29fdb5`, `0x2a035f`, `0x2a03fc`, `0x2a046a`. Zero `sym=7`, zero base relocs.
- **Signature:** `fn(partition: *mut u8, color_and_flags: u32, alloc_flags: u32) -> u64` (`argc = 3`). Returns PFN index (`u64`), or **`!0u64` (`-1`)** on failure/no page.
- **Callers:** 46 direct callers (`0x201071`, `0x203fcb`, `0x205e12`, `0x23a447`, `0x24c34f`, ...).
- **Input bitfields:**
  - `color_and_flags`: `[7:0]` color/SLIST slot; `[8]` `prefer_zero`; `[14:9]` color index (`0..=63`); `[15]` sub-list selector (`0x8000`); `[17:16]` `list_type` (`0..=3`, `3` uses watermark at `node + 0x3b58` else `node + 0x3b60`); `[19:18]` requested state.
  - `alloc_flags`: `0x02` strict type (no fallback mask); `0x08` skip final color/state update; `0x10` SLIST pool selector (`sel = 0` when set else `1`); `0x20` verify/retag PFN color; `0x40` try `0x2a24bc` before `0x2a16f8`; `0x1040` single-node cap; `0x1000`/`0x2000` (`0x4a3f68` gate, `0x2000` also enables cold-chunk node rotation and `0x257b60` check); `0x10000` disables `0x2506d0` fallback; `0x20000` skips `0x374784` node migration; `0x40000` sets `max_nodes = 0` (jumps straight to fallback).

### 2.2 Globals & Callees
- **Globals:** `0x10410` (`u64` default `pfn[+0x10]` for SLIST pop), `0x10418`/`0x10670` (descriptor pointers selected by `alloc_flags & 0x10`), `0xe0a740` (`/GS` cookie), `0xe2dc00`/`0xe2dc04`/`0xe2dc60` (physical-run binary-search cache/max/array, stride `0x10`: `[start_pfn: u64, node_id: u32]`), `0xe2dc10` (`u32[]` node-order table indexed `color_idx * n_nodes + iter`), `0xe2dc68` (optional callback gate -> `0x323a78`), `0xe2dd00`/`0xe2dd0c` (`u32[]` per-list bitmap count tables), `0xe2dd18` (`u8` color-mismatch bitmask), `0xe302b0`/`0xfc5054` (sampling counter/mask -> `0x4d8808`), `0xfc5000` (`u16` node count), `0xfc5002` (`u8` retry count), `0xfc52ac` (`u32` spin mask), `0xfc6ac8` (`u64` bits `0x30`, `0x80`), `0xfc6af8` (`u32` bit `0x40` hypervisor spin), `0xfc6d60` (`u32` IRQL trace gate).
- **Callees (32):**
  - Existing Blood (12): `0x6b7290` (`batch17`), `0x22b530`/`0x22b560`/`0x4f5088`/`0x4f50ec` (`batch20`), `0x254da0` (`batch38`), `0x24ef9c` (`batch41`), `0x2a1210`/`0x2a16f8` (`batch45`), `0x2a09c8` (`batch46`), `0x6a9380` (`batch48`), `0x6c3640` (`exports.blood`).
  - Native (20): `0x207638`, `0x23a680`, `0x24e660`, `0x2506d0`, `0x250bb0`, `0x257b60`, `0x2a0600`, `0x2a0e6c`, `0x2a16bc`, `0x2a1f1c`, `0x2a24bc`, `0x323a78`, `0x3397e4`, `0x374784`, `0x40cdb0`, `0x4399a4`, `0x439b14`, `0x4a3f68`, `0x4d8808`, `KeBugCheckEx` (`0x4fd130`).

### 2.3 Behavioral Contract (High-Level Phases)
1. **State init:** Build `req_state`: bits `[3:2] = (color >> 18) & 3`; if `(alloc_flags & 2) == 0`, set bits `[7:4] = (!(1u32 << (req_state >> 2)) & 0x0f)`; set bits `[1:0] = (req_state >> 2) & 3`. Compute `max_nodes` (`0` if `0x40000`, `1` if `0x1040`, else `*(u16*)0xfc5000`), `retries = max(1, *(u8*)0xfc5002)`, `prefer_zero = (color >> 8) & 1`, `color_idx = (color >> 9) & 0x3f`.
2. **Node & fallback loop (`0x29f2b7..0x29f818`):**
   - For each node index `iter < max_nodes`, resolve `node_id = *(u32*)(0xe2dc10 + 4 * (color_idx * *(u16*)0xfc5000 + iter))` and `node = *(u64*)(partition + 0x10) + 0xdf80 * node_id`. Rewrite `color[14:9] = node_id & 0x3f`.
   - If `*(u64*)(node + 0x3a80) == 0 && (0xfc6ac8 & 0x30) != 0`, call `0x207638(node, alloc_flags)` (if non-zero rotate fallback state; else return `!0u64`).
   - Record node watermark `*(u64*)(node + (0x3b58 if orig_type == 3 else 0x3b60))` on first visit; snapshot `node[+0x3b50]` bit 0 inverted and `u16` at `node[+0x3b81]`; when `(alloc_flags & 0x2000) != 0`, run cold-chunk `0x6d72a2` rotation over preference bytes.
   - Check per-list availability counts at `node + 0x500 * list_type + 0x18 + 8 * (cur_type + 4 * sub_idx)`, `u16` at `node + 0x3b60`, earlier list headers (`+0x08`/`+0x10`), and bitmap counts (`0xe2dd00`/`0xe2dd0c` over `node + 0x3a00 + 0x10 * slot`). When exhausted, advance fallback mask/step (`bits [10:8] <= 3`), spin-wait briefly on `node[+0x3b58]`/`0x3b60` low `u16` when needed (with `0xfc52ac` / `0xfc6af8 & 0x40` / `0x22b560` / `0x22b530` / `pause`), and continue retries.
   - **SLIST fast path (`(color & 0x30000) == 0x30000 && (color & 0xc0000) == 0x40000`):** test bit `color & 0xff` in `*(u64*)(node + 0x3a00 + 0x10 * sel + 8)` (`sel = 0` if `alloc_flags & 0x10` else `1`); pop from `*(u64*)(node + 0x3a60 + 8 * sel) + 0x10 * (color & 0xff)` via `ExpInterlockedPopEntrySList`. On miss, raise `cr8 = 2` (if `(alloc_flags & 3) == 0`, with `0x4f50ec`), clear bit atomically (`lock and`), retry pop, restore bit (`lock or`) on race hit, restore `cr8` (`0x4f5088`). On hit, write `*(u64*)0x10410` to `pfn[+0x10]`, call `0x2a16bc()` if `sel != 0`, optionally sample `0xe302b0`/`0xfc5054` -> `0x4d8808(pfn_idx, 1)`, zero `*(u64*)pfn`, and proceed to step 4.
   - **Slow dequeue path:** invoke `0x2a09c8(&ctx)` (`batch46`), then on `< 2` run `0x2a0600` (with optional `memmove` + `popcntq >= 8` shortcut into `0x2a16f8`), optional `0x2a1f1c` (`list_type == 3`), optional `0x2a0e6c` / `0x2a1210` (`batch45`) + `0x439b14`, optional `0x2a24bc` (`alloc_flags & 0x40`), `0x2a16f8` (`batch45`), `0x4399a4`, `0x207638`, and `0x23a680`. Any return `>= 2` exits loop (`2` -> return `!0u64`).
3. **Zero-result fallback (`0x29fd7a..0x29fdcc`):** If no PFN found, return `!0u64` when `(alloc_flags & 0x10002) != 0` or (`(alloc_flags & 0x3000) != 0 && 0x4a3f68(partition, color_idx, prefer_zero) == 0`). Otherwise call `pfn_idx = 0x2506d0(partition, 8, alloc_flags)`; return `!0u64` if `!0u64`, else `pfn = pfn_database_b40() + pfn_idx * 0x30`.
4. **PFN finalization (`0x29f82c..0x29f96c`, `0x2a0325..0x2a05f5`):**
   - Compute `pfn_idx = (pfn - pfn_database_b40()) / 0x30`. Zero `*(u64*)pfn`; update `*(u32*)(pfn + 0x24)` to `old & 0x18000000` if bit `40` of `pfn[+0x28]` set else `0`.
   - Binary-search `*(u64*)0xe2dc60` (hint `0xe2dc00`, max `0xe2dc04`, stride `0x10`) for `pfn_idx`; on out-of-range, bugcheck `0x1a(0x5180, pfn_idx, entry_or_0, 0)`.
   - If `entry[+0x08] != color_idx`: unless `alloc_flags & 2`, call `0x374784` (if bit `17` clear), check `0x254da0(pfn_idx)` (`batch38`) when bit `12` set (on mismatch, call `0x250bb0(pfn)` and return `!0u64`), and check `0x257b60(pfn)` when bit `13` set.
   - If `*(u64*)0xe2dc68 != 0`, call `0x323a78(pfn_idx)`.
   - If `(alloc_flags & 0x20) != 0`, verify `pfn[+0x10] & 0x3e0 == 0` and top 2 bits of `pfn[+0x20] >> 16` against `0xe2dd18`; if `(alloc_flags & 0x08) == 0` or mismatch, reconcile via `0x40cdb0`, `0x24ef9c` (`batch41`), `0x3397e4` or `0x24e660`, and clear bits `[9:5]` of `pfn[+0x10]`.
   - Return `pfn_idx`.

---

## 3. Target 2 — `0x299660` (Prototype / Transition PTE Fault Completion)

### 3.1 Metadata, DVRT & Signature
- **Chunks (2 non-contiguous, `.text`, 3,808 B):** `0x299660..0x29a519` (3,769 B, root, `u=0x67240`, `flags=0`, no handler), cold `0x6d7108..0x6d712f` (39 B, `flags=4`, chain `0x299660`).
- **DVRT (13 `movabs` slots, zero `sym=7`, zero base relocs):**
  - `0x29993b`, `0x29a348`, `0x29a43c`: `0xfffff68000000000` -> `pte_base_b38()`.
  - `0x2996bb`, `0x29995a`: `0xfffff6fb7dbed000` -> `pxe_base(pte_base_b38())`, where `si = (pb >> 39) & 0x1ff` and `pxe_base = pb + (si << 30) + (si << 21) + (si << 12)`.
  - `0x2996c5`, `0x299974`: `0xfffff6fb7dbed7f8` -> `pxe_base(pte_base_b38()) + 0x7f8`.
  - `0x299732`, `0x299a80`, `0x299bae`, `0x299cce`: `0xffffde0000000000` -> `pfn_database_b40()`.
  - `0x299c27`: `0xffffde0000000028` -> `pfn_database_b40() + 0x28`.
  - `0x29a0b0`: `0xffffde0000000030` -> `pfn_database_b40() + 0x30`.
- **Signature (`_NB_FAST_ARGC_GT4` required):** `fn(fault_ctx: *mut u8, pte: *mut u64, lock_ctx: *mut u8, proto_or_flag: u64, out_cb: *mut u64) -> i32` (`argc = 5`: `arg5 = out_cb` at `entry_rsp + 0x28` / `0xe0(%rsp)`). Shadows `arg2` (`0xc8(%rsp)`) and `arg4` (`0xd8(%rsp)`) in caller home slots (not extra parameters).
- **Callers (2):** `0x23cc60`, `0x23ddf2`.

### 3.2 Globals, Callees & Special Ops
- **Globals:** `0x10410` (`u64` default PTE template), `0xe2dcc0` (`u64` PTE key mask), `0xe2dd20` (`u64` PFN index ceiling for bit-54 check), `0xe300c8` (`MI_PARTITION**`), `0xfc52ac` (`u32` spin mask), `0xfc6ac8` (`u64` bits `0x24`, `0x600000`), `0xfc6af8` (`u32` bit `0x40` hypervisor spin).
- **GS / Atomics / Traps:** `gs:[0x188]` (`KTHREAD` -> `EPROCESS + 0xb8` -> `+0x160`, `+0x1f4`, `+0x508`, `+0x778`); `incl gs:[0x2e98]`; `lock bts 63` / `lock and` on `pfn[+0x18]`; `int 0x29` code `3` at `0x29a488` (corrupt doubly-linked list when unlinking `pfn[+0x00]`); bugcheck `0x1a(0x411, pte, proto_val, pfn[+0x08])` at `0x29a297`.
- **Callees (30):** Existing Blood: `0x22b530`/`0x22b560` (`batch20`), `0x2995c0` (`batch22`). Key native: **`0x29a520`** (`NT-MM-FRAME-FAST-0009` §2.7, 7 args!), `KeSetEvent` (`0x25b3e0`), `KeBugCheckEx` (`0x4fd130`), `0x206904`, `0x24775c`, `0x24f390`, `0x261fa0`, `0x298530`, `0x29aa80`, `0x29acf0`, `0x29b2fc`, `0x2a4ff0`, `0x2a9aa0`, `0x2ab888`, `0x2abbcc`, `0x2fe5e0`, `0x2feca0`, `0x31f830`, `0x323170`, `0x323c60`, `0x3581e4`, `0x35f470`, `0x3623dc`, `0x3c6fb0`, `0x3ca080`, `0x48e7d8`, `0x4ce97c`.

### 3.3 Behavioral Contract (High-Level Phases)
1. **Acquire/validate target PFN (`0x299660..0x299781`, `0x299ba2..0x299ce6`):** Zero `*out_cb` and local count (`0xc0(%rsp)`).
   - If `lock_ctx != 0`: read `pte_val = *pte`; if `pte` is inside `[pxe_base, pxe_base + 0x7f8]` with present bit `0` set and either `(0x42 & pte_val) == 0` or `(0x20 & pte_val) == 0`, optionally promote bits `0x20`/`0x42` from `*(u64*)(proc[+0x508] + 8 * ((pte >> 3) & 0x1ff))` when `(0xfc6ac8 & 0x600000) != 0 && proc[+0x160] != 1`. Strip `0xe2dcc0` (when bit `4` clear), derive `pfn = pfn_database_b40() + ((val >> 12) & 0xffffffffff) * 0x30`.
   - If `lock_ctx == 0`: loop reading `pte_val = 0x2995c0(pte)` until transition bit `11` (`0x800`) set and present bit `0` clear; validate `pfn_idx <= *(u64*)0xe2dd20` and bit `54` of `*(u64*)(pfn_database_b40() + 0x28 + pfn_idx * 0x30)` set (else return `0xc0000434`). Acquire bit-63 lock on `pfn[+0x18]`, re-verify `*pte == pte_val` (retry on change), resolve `0x3c6fb0(pfn, 2)` if partition flag bit `7` set, and bugcheck `0x1a(0x411, pte, pte_val, pfn[+0x08])` if `(pfn[+0x08] | (1<<63)) != pte` and bit `40` of `pfn[+0x28]` clear.
2. **PFN state/priority check (`0x299748..0x2997ea`):** If bit `4` (`0x10`) of `pfn[+0x23]` set, return `0xc0000709` (if bit `6` of `pfn[+0x22]`/`+0x23` set) else `0xc0000017` after unlocking. Handle `fault_ctx[+0x10] & 1` priority check (`0x323c60`), partition flag bit `7` (`0x4ce97c`), increment `gs:[0x2e98]`, handle `pfn[+0x22] & 0x08` (`0x48e7d8`), and dispatch either `0x3581e4` (if `pfn[+0x22] & 0x20`) or **`0x29a520`** (`NT-MM-FRAME-FAST-0009` §2.7, 7 args). Negative status returns directly.
3. **Commit PTE & release locks (`0x2997df..0x299ac4`):** Apply protection/access adjustments (`0x29b2fc`, `0x29aa80`, `0x298530`, `0x35f470`, `0x3623dc`, `0x24775c`, `0x2a9aa0` when bit `0x24` of `0xfc6ac8` set and `pte >= pte_base + 0x4000000000`), write `*pte` (using `0x2ab888`/`0x2abbcc` inside `[pxe_base, pxe_base + 0x7f8]`), unlock `pfn[+0x18]`, unlink `lock_ctx` list (fastfail `3` on corrupt links) calling `0x2fe5e0`, run `0x29acf0` if needed, clean up any pending callback event (`KeSetEvent(cb + 0x38, 0, 0)` + `0x31f830(cb)`), and either complete via `0x261fa0` (when `pfn[+0x28] < 0`) or `0x24f390` (with `0x3ca080` / `0x206904` fallback returning `0xc0000017`). Returns **`0x110`** on success.
