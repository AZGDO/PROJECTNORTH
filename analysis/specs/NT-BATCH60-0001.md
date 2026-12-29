# NT-BATCH60-0001 — Clean-Room Behavioral Specs: Intrusive Red-Black Trees (`RTL_RB_TREE`), UTF-8/UTF-16 Conversion, ASCII IPv6 Address Parsing, Version Verification, and DBCS Global RVAs

- **Target binary:** Windows 11 26H2 `ntoskrnl.exe` (`10.0.26100.9457`, x86-64)
- **Local corpus path:** `/tmp/flex-corpus/ntoskrnl.exe`
- **SHA-256:** `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`
- **ImageBase:** `0x140000000`
- **Evidence class:** `decompiler-derived` (machine-code inspection of PE exports, chained `.pdata` unwind records, and disassembly via `radare2`, cross-checked against `official` WDK/MSDN contracts and verified with Python reference models; no pseudocode copied)
- **Companion map checked:** `/tmp/pn_v114_opt73/payload.map`
- **Clean-room status:** Behavioral specification only; implementers should write Rust solely from this spec, `official` documentation, and the verified test vectors.

---

## 1. Executive Summary & Byte Accounting

### 1.1 Specced Clean-Room Rewritable Targets

| Group | Spec IDs | Function(s) | RVA | Chained `.pdata` | `payload.map` | Chunks / Handler | Dependencies / Notes |
|---|---|---|---|---:|---:|---|---|
| **G1** | `NT-BATCH60-0001`–`0002` | `RtlRbInsertNodeEx`, `RtlRbRemoveNode` | `0x34db40`, `0x34e1e0` | `1,689 B` + `3,408 B` = `5,097 B` | `1,217 B` + `2,561 B` = **`3,778 B`** | 16 / none; 4 / none | **Zero globals, zero calls, zero SEH, zero locks.** Supports both plain and XOR-encoded `RTL_RB_TREE`. |
| **G2** | `NT-BATCH60-0003`–`0004` | `RtlUTF8ToUnicodeN`, `RtlUnicodeToUTF8N` | `0x89a7b0`, `0x89a340` | `1,252 B` + `899 B` = `2,151 B` | `1,299 B` + `965 B` = **`2,264 B`** | 9 / none; 11 / none | **Zero globals, zero SEH, zero locks.** Includes size-query mode (`Destination == NULL`, helpers `0x4869d0` / `0x457d5c`). |
| **G3** | `NT-BATCH60-0005`–`0006` | `RtlIpv6StringToAddressA`, `RtlIpv6StringToAddressExA` | `0x4a9a00`, `0x5eac20` | `1,298 B` + `665 B` = `1,963 B` | `1,153 B` + `642 B` = **`1,795 B`** | 2 / none; 1 / none | **Zero globals, zero SEH, zero locks.** Shares parser algorithm with `NT-BATCH59-0011`/`0012` (ASCII bytes `< 0x80` only). |
| **G4** | `NT-BATCH60-0007` | `RtlVerifyVersionInfo` | `0x4577b0` | `1,184 B` | **`1,115 B`** | 2 / `__GSHandlerCheck` (`0x5038d4`) | **Zero SEH, zero locks.** Delegates OS version read to `RtlGetVersion` (`0xa27900`); see §5 for exact global RVAs & string-compare quirk. |

- **Zero-global / zero-SEH / zero-lock pure core (G1–G3, 6 functions):** **`9,211 B` chained `.pdata` / `7,837 B` `payload.map`**
- **Total including `RtlVerifyVersionInfo` (G1–G4, 7 functions):** **`10,395 B` chained `.pdata` / `8,952 B` `payload.map`**

### 1.2 Note on `FsRtlIsDbcsInExpression` (`0x983980`, `1,803 B` map)

Already specced in [`NT-BATCH59-0001.md`](NT-BATCH59-0001.md) (`NT-BATCH59-0014`). All relevant NLS globals are **directly exported** by `ntoskrnl.exe`:

| Exported Symbol | RVA (`ntoskrnl.exe` `10.0.26100.9457`) | Role |
|---|---:|---|
| `NlsMbOemCodePageTag` | `0xfd8000` | `u8` (`BOOLEAN`); non-zero enables OEM DBCS lead-byte decoding |
| `NlsOemLeadByteInfo` | `0xfd8090` | `*const u16` table pointer for OEM DBCS lead-byte ranges |
| `NlsMbCodePageTag` | `0xfd803d` | `u8` (`BOOLEAN`); ANSI code-page MBCS tag (for reference) |
| `NlsLeadByteInfo` | `0xfd8298` | `*const u16` table pointer for ANSI DBCS lead-byte ranges (for reference) |

No targets in this batch were skipped for SEH, locks, pool allocation, or ETW dependencies.

---

## 2. G1 — Intrusive Red-Black Tree (`RTL_RB_TREE`) (`0x34db40`, `0x34e1e0`)

*(Evidence: `official` for WDK `RTL_RB_TREE` / `RTL_BALANCED_NODE` / `RtlRbInsertNodeEx` / `RtlRbRemoveNode`; `decompiler-derived` for exact XOR pointer encoding, `Min` pointer maintenance, `ParentValue` masking, and `__fastfail` check.)*

### Shared Layout & Pointer Encoding (`#[repr(C)]`)

```text
RTL_RB_TREE (16 bytes, at address `tree_addr`):
  +0x00  Root: usize          // encoded root pointer (0 if empty)
  +0x08  Min:  usize          // bit 0 = Encoded flag; remaining bits = encoded min pointer

RTL_BALANCED_NODE (24 bytes, at address `node_addr`):
  +0x00  Left:        usize   // encoded left child pointer (0 if null)
  +0x08  Right:       usize   // encoded right child pointer (0 if null)
  +0x10  ParentValue: usize   // bits 0..1: bit 0 = Red (1) / Black (0), bit 1 = reserved/balance (0)
                              // bits 2..: encoded parent pointer (0 if root)
```

Let `encoded = (tree.Min & 1) != 0`. Pointer decoding and encoding are symmetric:

| Field | Decode (`raw -> ptr`) | Encode (`ptr -> raw`) |
|---|---|---|
| `tree.Root` | If `!encoded \|\| raw == 0` → `raw`; else `raw ^ tree_addr` | If `!encoded \|\| ptr == 0` → `ptr`; else `ptr ^ tree_addr` |
| `tree.Min` | Let `p = raw & !1`. If `!encoded \|\| p == 0` → `p`; else `p ^ tree_addr` | Let `p = if !encoded \|\| ptr == 0 { ptr } else { ptr ^ tree_addr }`. Result = `p \| (encoded as usize)` |
| `node.Left` / `node.Right` | If `!encoded \|\| raw == 0` → `raw`; else `raw ^ node_addr` | If `!encoded \|\| ptr == 0` → `ptr`; else `ptr ^ node_addr` |
| `node.ParentValue` (parent part) | Let `p = raw & !3`. If `!encoded \|\| p == 0` → `p`; else `p ^ node_addr` | Let `p = if !encoded \|\| ptr == 0 { ptr } else { ptr ^ node_addr }`. Result = `p \| (is_red as usize)` |

- **Empty tree representation:**
  - Unencoded (`encoded == false`): `Root = 0`, `Min = 0`.
  - Encoded (`encoded == true`): `Root = 0`, `Min = 1`.
- **Alignment assumption:** All `RTL_RB_TREE` and `RTL_BALANCED_NODE` pointers are at least 4-byte aligned (bits `0..1` are always zero on valid pointers).
- **Color bit:** `ParentValue & 1 == 1` is **Red**; `0` is **Black**. Decoding always masks off both low bits with `& !3`.

### `NT-BATCH60-0001` — `RtlRbInsertNodeEx` (`0x34db40`, `1,689 B` chained `.pdata` / `1,217 B` map, export)

- **ABI (`argc = 4`):**
  ```rust
  extern "win64" fn RtlRbInsertNodeEx(
      tree: *mut RtlRbTree,          // rcx
      parent: *mut RtlBalancedNode,  // rdx (NULL iff inserting root into empty tree)
      right: u8,                     // r8b (BOOLEAN: 0 = Left child, non-zero = Right child)
      node: *mut RtlBalancedNode,    // r9  (caller-allocated, must be distinct from existing nodes)
  ) // returns void
  ```
- **Behavior:**
  1. Zero-initialize `node.Left = 0` and `node.Right = 0`.
  2. Read `encoded = (tree.Min & 1) != 0`.
  3. **Empty-tree / root insertion (`parent == NULL`):**
     - Set `tree.Root = enc_tree_ptr(node)`.
     - Set `tree.Min = enc_tree_min(node)` (preserving the `Encoded` LSB).
     - Set `node.ParentValue = 0` (parent `NULL`, color **Black**).
     - Return.
  4. **Non-empty insertion (`parent != NULL`):**
     - Link `node` as `parent`'s left child (`right == 0`) or right child (`right != 0`) using `enc_child(parent, node)`.
     - Set `node.ParentValue = enc_parent(node, parent, red = true)`.
     - **Min maintenance:** if `right == 0` and `dec_tree_min(tree.Min) == parent`, update `tree.Min = enc_tree_min(node)`.
     - **Red-black rebalance loop** (while `z`'s parent `p` is non-null and **Red**):
       - Let `g` be `p`'s parent, `p_side = (g.Left != p) as usize`, and `u` be `g`'s opposite child (the uncle).
       - **Case 1 — Uncle `u` is non-null and Red:** recolor `p` and `u` Black; if `g` has a non-null parent, recolor `g` Red and repeat with `z = g`; else stop (root remains Black).
       - **Case 2/3 — Uncle `u` is null or Black:**
         - If `z` is on the opposite side of `p` from `p`'s side of `g`, rotate around `p` toward `p_side` so `z` becomes the outer child (updating `z`/`p`).
         - Recolor `p` Black and `g` Red; rotate around `g` toward `1 - p_side`; update `tree.Root` if `g` was root; stop.
- **QUIRK-RTL-RB-01:** Native code uses `movzx r14d, r8b` and indexes `[parent + r14 * 8]` without normalizing `r8b` to `0`/`1`. Per the `BOOLEAN` ABI contract, callers must pass `0` or `1`; a clean-room Rust implementation should branch on `right != 0` to avoid out-of-bounds access.
- **Edge cases & aliasing:**
  - `tree` and `node` must be valid, aligned, non-null pointers. `node` must not already be in `tree`.
  - When `parent != NULL`, `parent`'s target slot (`Left` or `Right`) must currently be empty (`0`).
  - Rebalancing preserves `tree.Min` automatically (rotations never alter in-order sequence).
  - Returns nothing; zero global state, zero locks, zero SEH.

### `NT-BATCH60-0002` — `RtlRbRemoveNode` (`0x34e1e0`, `3,408 B` chained `.pdata` / `2,561 B` map, export)

- **ABI (`argc = 2`):**
  ```rust
  extern "win64" fn RtlRbRemoveNode(
      tree: *mut RtlRbTree,        // rcx
      node: *mut RtlBalancedNode,  // rdx (must be present in `tree`)
  ) // returns void
  ```
- **Behavior:**
  1. Read `encoded = (tree.Min & 1) != 0` and decode `left = node.Left`, `right = node.Right`.
  2. **Structural removal (intrusive — node addresses are preserved, never payload-swapped):**
     - **Case A — At most one child (`left == NULL` or `right == NULL`):**
       - Let `child = if left == NULL { right } else { left }`, `parent = dec_parent(node)`.
       - If `parent == NULL` (removing root):
         - Verify `dec_tree_root(tree.Root) == node` (otherwise native triggers `__fastfail(0x1d)` via `int 0x29`).
         - Set `tree.Root = enc_tree_ptr(child)`.
         - If `child != NULL`: set `child.ParentValue = 0` (parent `NULL`, Black).
         - If `dec_tree_min(tree.Min) == node`: set `tree.Min = enc_tree_min(child)` (which yields `0` unencoded or `1` encoded when the tree becomes empty).
       - Else (`parent != NULL`):
         - Verify `node` is actually `parent.Right` or `parent.Left` (otherwise native triggers `__fastfail(0x1d)`).
         - Replace `node` with `child` in `parent`'s corresponding child link.
         - If `node` was `parent.Left` and `dec_tree_min(tree.Min) == node`:
           - Set `tree.Min = enc_tree_min(if child != NULL { child } else { parent })`.
           - (Because `node == Min` implies `left == NULL`; in a valid RB tree, any non-null `right` child has no left child of its own, so `right` is the exact in-order successor.)
       - Record `removed_is_red = (node.ParentValue & 1) != 0`, `fix_node = child`, `fix_parent = parent`, `fix_side = old side of node in parent`.
     - **Case B — Two children (`left != NULL` and `right != NULL`):**
       - Find in-order successor `y = leftmost(right)` (so `y.Left == NULL`).
       - `tree.Min` cannot equal `node` because `left != NULL`, so `tree.Min` is unchanged.
       - Record `removed_is_red = (y.ParentValue & 1) != 0`, `fix_node = dec_child(y.Right)`.
       - Physically splice `y` out of its old position and into `node`'s position (copying `node`'s `Left`, `Right` (unless `y == right`), `Parent`, and color bit onto `y`, and updating `tree.Root` or `node`'s parent link to point to `y`).
       - Set `fix_parent = if y == right { y } else { y_old_parent }`, `fix_side = if y == right { 1 } else { 0 }`.
  3. **Red-black double-black fixup** (when `!removed_is_red`):
     - Standard CLRS RB-delete fixup loop while `fix_parent != NULL` and (`fix_node == NULL` or `fix_node` is Black):
       - **Sibling `s` is Red:** recolor `s` Black, `fix_parent` Red, rotate `fix_parent` toward `fix_side`, refresh `s`.
       - **Both children of `s` are NULL or Black:** recolor `s` Red, step `fix_node = fix_parent` upward.
       - **Otherwise:** if `s`'s far child is NULL or Black, recolor `s`'s near child Black and `s` Red, rotate `s` away from `fix_side`, refresh `s`; then copy `fix_parent`'s color to `s`, recolor `fix_parent` Black and `s`'s far child Black, rotate `fix_parent` toward `fix_side`, and break.
     - On loop exit, if `fix_node != NULL`, ensure `fix_node` is colored Black.
- **Note on corruption checks:** Native verifies the target node is linked from its parent (or `tree.Root` when parent is `NULL`) and executes `int 0x29` with `ecx = 0x1d` (`__fastfail(0x1d)`) on mismatch.
- **Edge cases & aliasing:** Removing the sole node in an encoded tree leaves `tree.Root = 0` and `tree.Min = 1` (preserving `Encoded`). `node` is unlinked from the tree but its own fields are not required to be zeroed by the caller contract.

### Verified Python Test Vectors (G1)

All vectors verified against a full invariant checker (root is Black, no red-red edges, equal black-height on every path, `dec_tree_min(tree.Min)` equals leftmost node, exact encoded pointer round-trip):

```text
# Simulated tree_addr = 0xffff800000000000
# Insert keys [50, 20, 70, 10, 30, 60, 80, 5, 15, 25, 35, 1]
# at node addresses 0xffff800000010000 + i * 0x20:
Encoded = 0:
  decoded root = 0xffff800000010020 (key 20), decoded min = 0xffff800000010160 (key 1), black_height = 3
  raw tree.Root = 0xffff800000010020, raw tree.Min = 0xffff800000010160
  after removing all 12 keys in order [1,5,50,20,70,10,15,25,30,35,60,80]:
    raw tree.Root = 0x0, raw tree.Min = 0x0

Encoded = 1:
  decoded root = 0xffff800000010020 (key 20), decoded min = 0xffff800000010160 (key 1), black_height = 3
  raw tree.Root = 0x0000000000010020 (root ^ tree_addr)
  raw tree.Min  = 0x0000000000010161 ((min ^ tree_addr) | 1)
  after removing all 12 keys in order [1,5,50,20,70,10,15,25,30,35,60,80]:
    raw tree.Root = 0x0, raw tree.Min = 0x1 (Encoded bit preserved!)
```

---

## 3. G2 — UTF-8 / UTF-16LE Conversion (`0x89a7b0`, `0x89a340`)

*(Evidence: `official` for WDK `RtlUTF8ToUnicodeN` / `RtlUnicodeToUTF8N`; `decompiler-derived` for exact validation order, odd-length quirks, replacement-char consumption rules, and partial surrogate write on `STATUS_BUFFER_TOO_SMALL`.)*

### `NT-BATCH60-0003` — `RtlUTF8ToUnicodeN` (`0x89a7b0`, `1,252 B` chained `.pdata` / `1,299 B` map, export)

- **ABI (`argc = 5`, 5th arg on stack at `[rsp+0x70]`):**
  ```rust
  extern "win64" fn RtlUTF8ToUnicodeN(
      unicode_dest: *mut u16,     // rcx (NULL = size query mode)
      unicode_max_bytes: u32,     // edx (floored to even byte count: edx & !1)
      unicode_actual_bytes: *mut u32, // r8 (may be NULL when unicode_dest != NULL)
      utf8_src: *const u8,        // r9
      utf8_src_bytes: u32,        // [rsp+0x70]
  ) -> i32 // NTSTATUS
  ```
- **Validation order:**
  1. If `utf8_src.is_null()` → return `0xc00000f2` (`STATUS_INVALID_PARAMETER_4`). Does not write `*unicode_actual_bytes`.
  2. If `unicode_dest.is_null()`:
     - If `unicode_actual_bytes.is_null()` → return `0xc000000d` (`STATUS_INVALID_PARAMETER`).
     - Run size-query mode (helper `0x4869d0`): compute exact UTF-16LE output byte count using the identical decoding/replacement rules below, write `*unicode_actual_bytes`, return `0x00000000` (`STATUS_SUCCESS`) or `0x00000107` (`STATUS_SOME_NOT_MAPPED`).
  3. Floor output capacity to whole `u16` code units: `cap_u16 = unicode_max_bytes / 2`.
- **Decoding rules (UTF-8 → UTF-16LE, invalid sequences replaced with `U+FFFD` and `status = 0x00000107`):**
  - `0x00..=0x7f` → 1 `u16` (`0x0000..=0x007f`).
  - `0x80..=0xbf` (unexpected standalone continuation byte) → emit `U+FFFD`, set `status = 0x107`, advance 1 byte.
  - `0xc0..=0xc1` (overlong 2-byte lead) → emit `U+FFFD`, set `status = 0x107`, advance 1 byte (subsequent byte processed independently).
  - `0xc2..=0xdf` (2-byte lead): requires 1 continuation byte (`0x80..=0xbf`) → 1 `u16` (`U+0080..=U+07FF`).
  - `0xe0..=0xef` (3-byte lead):
    - After continuation #1 (`b1`): if `(lead == 0xe0 && b1 < 0xa0)` (overlong `< U+0800`) **or** `(lead == 0xed && b1 >= 0xa0)` (surrogate `U+D800..=U+DFFF`), **both `lead` and `b1` are consumed together** as a single `U+FFFD`, `status = 0x107`, state resets to 0.
    - Requires continuation #2 (`0x80..=0xbf`) → 1 `u16` (`U+0800..=U+FFFF`).
  - `0xf0..=0xf4` (4-byte lead):
    - After continuation #1 (`b1`): if `(lead == 0xf0 && b1 < 0x90)` (overlong `< U+10000`) **or** `(lead == 0xf4 && b1 >= 0x90)` (`> U+10FFFF`), **both `lead` and `b1` are consumed together** as a single `U+FFFD`, `status = 0x107`, state resets to 0.
    - Requires continuations #2 and #3 (`0x80..=0xbf`) → 2 `u16` surrogate pair (`hi = 0xd800 + ((cp - 0x10000) >> 10)`, `lo = 0xdc00 + ((cp - 0x10000) & 0x3ff)`).
  - `0xf5..=0xff` (invalid lead byte) → emit `U+FFFD`, set `status = 0x107`, advance 1 byte.
  - **Non-continuation byte while `state != 0`:** consumes the accumulated valid prefix bytes as a single `U+FFFD`, sets `status = 0x107`, resets state to 0, and **re-processes the offending byte** as a fresh lead byte.
  - **Truncated sequence at EOF (`state != 0`):** emits a single `U+FFFD`, sets `status = 0x107`.
- **QUIRK-RTL-UTF8TOU-01 (Partial surrogate write on buffer-too-small):** When decoding a valid 4-byte UTF-8 sequence with **exactly 2 bytes (1 `u16` slot)** remaining in `unicode_dest`, `RtlUTF8ToUnicodeN` writes the high surrogate `hi` into the final slot, advances `actual_bytes` to include those 2 bytes, fails the slot check for `lo`, writes `*unicode_actual_bytes` (if non-null), and returns `0xc0000023` (`STATUS_BUFFER_TOO_SMALL`).
- **QUIRK-RTL-UTF8TOU-02 (2-byte invalid consumption vs. WHATWG):** Unlike WHATWG maximal-subpart replacement (which emits 3 `U+FFFD`s for `E0 80 80` and 4 for `F0 80 80 80`), `RtlUTF8ToUnicodeN` consumes the `(lead, cont1)` pair together on overlong/surrogate/out-of-range detection, yielding **2** `U+FFFD`s for `E0 80 80` / `ED A0 80` and **3** `U+FFFD`s for `F0 80 80 80` / `F4 90 80 80`.
- **Buffer overflow precedence:** Whenever output space runs out, `0xc0000023` (`STATUS_BUFFER_TOO_SMALL`) overrides any prior `0x00000107` (`STATUS_SOME_NOT_MAPPED`). `*unicode_actual_bytes` is written if non-null on both success and `STATUS_BUFFER_TOO_SMALL`.
- **Aliasing:** `utf8_src` and `unicode_dest` should not overlap (no overlap handling in native fast/slow loops).

### `NT-BATCH60-0004` — `RtlUnicodeToUTF8N` (`0x89a340`, `899 B` chained `.pdata` / `965 B` map, export)

- **ABI (`argc = 5`, 5th arg on stack at `[rsp+0x50]`):**
  ```rust
  extern "win64" fn RtlUnicodeToUTF8N(
      utf8_dest: *mut u8,          // rcx (NULL = size query mode)
      utf8_max_bytes: u32,         // edx
      utf8_actual_bytes: *mut u32, // r8 (unconditionally written when utf8_dest != NULL!)
      unicode_src: *const u16,     // r9
      unicode_src_bytes: u32,      // [rsp+0x50]
  ) -> i32 // NTSTATUS
  ```
- **Validation order:**
  1. If `unicode_src.is_null()` → return `0xc00000f2` (`STATUS_INVALID_PARAMETER_4`).
  2. If `utf8_dest.is_null()`:
     - If `utf8_actual_bytes.is_null()` → return `0xc000000d` (`STATUS_INVALID_PARAMETER`).
     - Run size-query mode (helper `0x457d5c`): silently floors `unicode_src_bytes / 2` (does **not** reject odd byte count!), writes required UTF-8 byte count to `*utf8_actual_bytes`, returns `0x00000000` or `0x00000107`.
  3. If `(unicode_src_bytes & 1) != 0` → return `0xc00000f3` (`STATUS_INVALID_PARAMETER_5`).
- **QUIRK-RTL-UTOTF8-01:** Odd `unicode_src_bytes` returns `0xc00000f3` when `utf8_dest != NULL`, but is silently rounded down (`>> 1`) in size-query mode (`utf8_dest == NULL`).
- **QUIRK-RTL-UTOTF8-02:** Unlike `RtlUTF8ToUnicodeN`, `RtlUnicodeToUTF8N` writes `*utf8_actual_bytes` unconditionally when `utf8_dest != NULL` (caller must pass a non-null pointer).
- **Encoding rules (UTF-16LE → UTF-8):**
  - `0x0000..=0x007f` → 1 byte.
  - `0x0080..=0x07ff` → 2 bytes.
  - `0xd800..=0xdbff` (high surrogate):
    - If next code unit exists and is `0xdc00..=0xdfff` (low surrogate): combine to scalar `0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)` → 4 bytes.
    - Else (at EOF, or next unit is not a low surrogate): emit `U+FFFD` (`ef bf bd`, 3 bytes), set `status = 0x107`; if a non-low next unit was peeked, do **not** consume it — re-process it on the next iteration.
  - `0xdc00..=0xdfff` (unpaired low surrogate): emit `U+FFFD` (`ef bf bd`, 3 bytes), set `status = 0x107`.
  - All other `0x0800..=0xffff` → 3 bytes.
- **Buffer-too-small semantics:** Before writing any scalar's UTF-8 bytes, check `bytes_written + encoded_len <= utf8_max_bytes`. Never writes a partial UTF-8 sequence. On overflow, writes `*utf8_actual_bytes = bytes_written` and returns `0xc0000023` (`STATUS_BUFFER_TOO_SMALL`, overriding any prior `0x107`).

### Verified Python Test Vectors (G2)

```text
# RtlUnicodeToUTF8N (0x89a340)
units=[],                       max=16 -> st=0x00000000, n=0, bytes=""
units="Hello",                  max=16 -> st=0x00000000, n=5, bytes="48656c6c6f"
units=[0x00e9],                 max=16 -> st=0x00000000, n=2, bytes="c3a9"
units=[0x20ac],                 max=16 -> st=0x00000000, n=3, bytes="e282ac"
units=[0xd83d, 0xde00],         max=16 -> st=0x00000000, n=4, bytes="f09f9880"
units=[0xd800],                 max=16 -> st=0x00000107, n=3, bytes="efbfbd"
units=[0xd800, 0x0041],         max=16 -> st=0x00000107, n=4, bytes="efbfbd41"
units=[0xdc00],                 max=16 -> st=0x00000107, n=3, bytes="efbfbd"
units=[0xd800, 0xd83d, 0xde00], max=16 -> st=0x00000107, n=7, bytes="efbfbdf09f9880"
units=[0xd83d, 0xde00],         max=3  -> st=0xc0000023, n=0, bytes=""
units=[0xd800],                 max=2  -> st=0xc0000023, n=0, bytes=""

# RtlUTF8ToUnicodeN (0x89a7b0) — all valid UTF-8 verified == str.decode('utf-8').encode('utf-16-le')
src=b"",                    max=16 -> st=0x00000000, n=0,  u16=[]
src=b"Hello",               max=16 -> st=0x00000000, n=10, u16=[0x0048,0x0065,0x006c,0x006c,0x006f]
src=b"\xc3\xa9",            max=16 -> st=0x00000000, n=2,  u16=[0x00e9]
src=b"\xe2\x82\xac",        max=16 -> st=0x00000000, n=2,  u16=[0x20ac]
src=b"\xf0\x9f\x98\x80",    max=16 -> st=0x00000000, n=4,  u16=[0xd83d,0xde00]
src=b"\xf4\x8f\xbf\xbf",    max=16 -> st=0x00000000, n=4,  u16=[0xdbff,0xdfff]
src=b"\x80",                max=16 -> st=0x00000107, n=2,  u16=[0xfffd]
src=b"\xc0\xaf",            max=16 -> st=0x00000107, n=4,  u16=[0xfffd,0xfffd]
src=b"\xc1\xbf",            max=16 -> st=0x00000107, n=4,  u16=[0xfffd,0xfffd]
src=b"\xe0\x80\x80",        max=16 -> st=0x00000107, n=4,  u16=[0xfffd,0xfffd]
src=b"\xed\xa0\x80",        max=16 -> st=0x00000107, n=4,  u16=[0xfffd,0xfffd]
src=b"\xf0\x80\x80\x80",    max=16 -> st=0x00000107, n=6,  u16=[0xfffd,0xfffd,0xfffd]
src=b"\xf4\x90\x80\x80",    max=16 -> st=0x00000107, n=6,  u16=[0xfffd,0xfffd,0xfffd]
src=b"\xf5\x80",            max=16 -> st=0x00000107, n=4,  u16=[0xfffd,0xfffd]
src=b"\xe2\x82",            max=16 -> st=0x00000107, n=2,  u16=[0xfffd]
src=b"\xe2\x82A",           max=16 -> st=0x00000107, n=4,  u16=[0xfffd,0x0041]
src=b"\xf0\x9f\x98\x80",    max=2  -> st=0xc0000023, n=2,  u16=[0xd83d]
src=b"AB",                  max=3  -> st=0xc0000023, n=2,  u16=[0x0041]
```

---

## 4. G3 — ASCII IPv6 Address String Parsers (`0x4a9a00`, `0x5eac20`)

*(Evidence: `official` for WDK `RtlIpv6StringToAddressA` / `RtlIpv6StringToAddressExA`; `decompiler-derived` for exact ASCII `< 0x80` gate, NULL-check asymmetry, and reuse of `NT-BATCH59-0011`/`0012` grammar.)*

### `NT-BATCH60-0005` — `RtlIpv6StringToAddressA` (`0x4a9a00`, `1,298 B` chained `.pdata` / `1,153 B` map, export)

- **ABI (`argc = 3`):**
  ```rust
  extern "win64" fn RtlIpv6StringToAddressA(
      s: *const u8,               // rcx (NUL-terminated ASCII)
      terminator: *mut *const u8, // rdx (always written on normal exit; NOT NULL-checked)
      addr: *mut [u8; 16],        // r8  (network byte order / big-endian; NOT NULL-checked)
  ) -> i32 // NTSTATUS
  ```
- **Behavior:** Exact byte-width (`u8`) counterpart of `RtlIpv6StringToAddressW` (`NT-BATCH59-0011`), sharing the same state machine and validation rules:
  1. Every digit/hex test is gated by `0x500130` (`(c as i8 as u32) < 0x80`), so all bytes `>= 0x80` are rejected as terminators (never treated as digits or hex digits).
  2. Parses up to 8 colon-separated hex groups (`1..=4` ASCII hex digits each), at most one `::` compression sequence, and an optional trailing embedded IPv4 dotted-quad (`d.d.d.d`, base-10 octets `0..=255`, `1..=3` ASCII digits each).
  3. Integer conversion uses `0x4fee28(start, 0, base)` with explicit base `16` (hex) or `10` (IPv4 octets).
  4. Stops at the first byte that cannot extend the address (`\0`, `%`, `]`, byte `>= 0x80`, second `::`, 9th group's `:`, etc.) and writes `*terminator` to that byte.
  5. Returns `0` (`STATUS_SUCCESS`) with 16 big-endian bytes written to `*addr`, or `0xc000000d` (`STATUS_INVALID_PARAMETER`) on malformed input.
- **Aliasing:** `s` is read-only; `*addr` may be partially modified on failure.
- **Clean-room win:** Share a single generic `parse_ipv6<T: CodeUnit>` core between `RtlIpv6StringToAddressW` (`NT-BATCH59-0011`) and `RtlIpv6StringToAddressA`.

### `NT-BATCH60-0006` — `RtlIpv6StringToAddressExA` (`0x5eac20`, `665 B` `.pdata` / `642 B` map, export)

- **ABI (`argc = 4`):**
  ```rust
  extern "win64" fn RtlIpv6StringToAddressExA(
      address_string: *const u8, // rcx (NUL-terminated ASCII)
      address: *mut [u8; 16],    // rdx (big-endian)
      scope_id: *mut u32,        // r8  (host byte order)
      port: *mut u16,            // r9  (big-endian / network byte order in memory)
  ) -> i32 // NTSTATUS
  ```
- **Behavior:** Exact byte-width (`u8`) counterpart of `RtlIpv6StringToAddressExW` (`NT-BATCH59-0012`):
  1. If any of the 4 pointers is `NULL`, return `0xc000000d` (`STATUS_INVALID_PARAMETER`).
  2. If `address_string[0] == b'['`, record `bracketed = true` and advance past `'['`.
  3. Call `RtlIpv6StringToAddressA(cur, &mut term, address)`. If status `< 0`, return `0xc000000d`.
  4. Optional `%<scope>`: requires at least one ASCII decimal digit (`'0'..='9'`), reads digits until `'\0'` or `']'`, checks `<= u32::MAX` (`0xffffffff`).
  5. Optional `]` (only if `bracketed`) and optional `:<port>`: default base `10`; leading `'0'` selects base `8` (or base `16` if followed by `'x'` or `'X'`); reads digits `< base` until `'\0'`; checks `<= u16::MAX` (`0xffff`). Empty port (`"[::1]:"`), `"[::1]:0"`, and `"[::1]:0x"` all succeed with `port = 0`.
  6. Require `*term == 0` and `!bracketed`; otherwise return `0xc000000d`.
  7. Write `*scope_id = scope` (host endian) and `*port = port.to_be()` (big-endian bytes in memory, `ror si, 8`). Return `0` (`STATUS_SUCCESS`).

### Verified Python Test Vectors (G3)

```text
# RtlIpv6StringToAddressA (0x4a9a00)
b"::"                 -> st=0x00000000, term=2,  addr=00000000000000000000000000000000
b"::1"                -> st=0x00000000, term=3,  addr=00000000000000000000000000000001
b"fe80::1"            -> st=0x00000000, term=7,  addr=fe800000000000000000000000000001
b"2001:db8::1"        -> st=0x00000000, term=11, addr=20010db8000000000000000000000001
b"::ffff:192.0.2.128" -> st=0x00000000, term=18, addr=00000000000000000000ffffc0000280
b"1:2:3:4:5:6:7:8:9"  -> st=0x00000000, term=15, addr=00010002000300040005000600070008
b"fe80::1%12"         -> st=0x00000000, term=7,  addr=fe800000000000000000000000000001
b"::1\x80"            -> st=0x00000000, term=3,  addr=00000000000000000000000000000001

# RtlIpv6StringToAddressExA (0x5eac20) — port_bytes = big-endian bytes written at *port
b"[2001:db8::1]:443"  -> st=0x00000000, scope=0,  port_bytes=01bb (LE u16=0xbb01), addr=20010db8000000000000000000000001
b"[::1]:0x1bb"        -> st=0x00000000, scope=0,  port_bytes=01bb (LE u16=0xbb01), addr=00000000000000000000000000000001
b"[::1]:010"          -> st=0x00000000, scope=0,  port_bytes=0008 (LE u16=0x0800), addr=00000000000000000000000000000001
b"[::1]:"             -> st=0x00000000, scope=0,  port_bytes=0000 (LE u16=0x0000), addr=00000000000000000000000000000001
b"[::1]:0x"           -> st=0x00000000, scope=0,  port_bytes=0000 (LE u16=0x0000), addr=00000000000000000000000000000001
b"[fe80::1%42]:8080"  -> st=0x00000000, scope=42, port_bytes=1f90 (LE u16=0x901f), addr=fe800000000000000000000000000001
b"[::1]:08"           -> st=0xc000000d
b"[::1]:65536"        -> st=0xc000000d
b"::1]"               -> st=0xc000000d
b"[::1"               -> st=0xc000000d
```

---

## 5. G4 — `RtlVerifyVersionInfo` (`0x4577b0`, Calls `RtlGetVersion`)

*(Evidence: `official` for WDK `RtlVerifyVersionInfo` / `RTL_OSVERSIONINFOEXW` / `VER_*` constants; `decompiler-derived` for exact condition-mask decoding, legacy fallback shifts, `RtlGetVersion` globals, and decimal string-comparison quirk.)*

### `NT-BATCH60-0007` — `RtlVerifyVersionInfo` (`0x4577b0`, `1,184 B` chained `.pdata` / `1,115 B` map, export)

- **ABI (`argc = 3`):**
  ```rust
  extern "win64" fn RtlVerifyVersionInfo(
      version_info: *const RtlOsVersionInfoExW, // rcx (size 0x11c = 284 B)
      type_mask: u32,                           // edx (VER_* bitmask)
      condition_mask: u64,                      // r8  (built by VerSetConditionMask)
  ) -> i32 // NTSTATUS
  ```
- **Relevant `RTL_OSVERSIONINFOEXW` offsets:**
  - `+0x00`: `dwOSVersionInfoSize` (`u32`, `0x11c`)
  - `+0x04`: `dwMajorVersion` (`u32`)
  - `+0x08`: `dwMinorVersion` (`u32`)
  - `+0x0c`: `dwBuildNumber` (`u32`)
  - `+0x10`: `dwPlatformId` (`u32`)
  - `+0x114`: `wServicePackMajor` (`u16`)
  - `+0x116`: `wServicePackMinor` (`u16`)
  - `+0x118`: `wSuiteMask` (`u16`)
  - `+0x11a`: `wProductType` (`u8`)
- **External dependencies (read via `RtlGetVersion` at `0xa27900` — NOT direct globals in `0x4577b0`):**

  | Dependency / Global | RVA (`ntoskrnl.exe`) | Role in `RtlGetVersion` (`0xa27900`) |
  |---|---:|---|
  | `RtlGetVersion` | `0xa27900` | Exported helper filling local `RTL_OSVERSIONINFOEXW` (size `0x11c`) |
  | `NtBuildNumber` | `0xe0a74c` | Exported `u32`; low 16 bits written to `dwBuildNumber` |
  | (unnamed byte) | `0xfc3801` | Written (zero-extended) to `wServicePackMajor` |
  | (unnamed byte) | `0xfc3800` | Low 8 bits written to `wServicePackMinor` |
  | (unnamed dword) | `0xfc37e0` | If `> 0`, invokes `RtlGetNtProductType` and `RtlGetSuiteMask` |
  | `RtlGetNtProductType` | `0x43ae90` | Exported helper populating `wProductType` |
  | `RtlGetSuiteMask` | `0xa279d0` | Exported helper populating `wSuiteMask` |

  *(Note: `NtMajorVersion` and `NtMinorVersion` are **not** exported; `RtlGetVersion` writes `dwMajorVersion = 10` and `dwMinorVersion = 0` directly as literal `qword [rcx+4] = 0xa` and `dwPlatformId = 2`.)*

- **Condition mask extraction (`0x457c78`):**
  - **Modern encoding (bit 63 set, `(condition_mask as i64) < 0`):** for single-bit `type_bit`, condition = `(condition_mask >> (3 * floor_log2(type_bit))) & 7`:
    - `VER_MINORVERSION (0x01)` → shift `0`
    - `VER_MAJORVERSION (0x02)` → shift `3`
    - `VER_BUILDNUMBER (0x04)` → shift `6`
    - `VER_PLATFORMID (0x08)` → shift `9`
    - `VER_SERVICEPACKMINOR (0x10)` → shift `12`
    - `VER_SERVICEPACKMAJOR (0x20)` → shift `15`
    - `VER_SUITENAME (0x40)` → shift `18`
    - `VER_PRODUCT_TYPE (0x80)` → shift `21`
  - **Legacy fallback (bit 63 clear, `(condition_mask as i64) >= 0`):**
    - `VER_SUITENAME (0x40)` with non-zero `wSuiteMask` → returns `0xc000000d` (`STATUS_INVALID_PARAMETER`).
    - `VER_MAJORVERSION (0x02)` → `(condition_mask >> 4) & 0xff`.
    - `VER_MINORVERSION (0x01)` → `(condition_mask >> 2) & 0xff` (only if `VER_MAJORVERSION` condition was `1`).
    - `VER_BUILDNUMBER (0x04)` → `(condition_mask >> 16) & 0xff`.
    - `VER_SERVICEPACKMAJOR (0x20)`, `VER_SERVICEPACKMINOR (0x10)`, `VER_PLATFORMID (0x08)`, `VER_PRODUCT_TYPE (0x80)` → condition defaults to `0` (causing mismatch unless skipped).
- **Behavior & comparison order:**
  1. If `type_mask == 0`, return `0xc000000d` (`STATUS_INVALID_PARAMETER`).
  2. Zero-initialize a stack `RTL_OSVERSIONINFOEXW` (`dwOSVersionInfoSize = 0x11c`) and call `RtlGetVersion(&os)`. If it returns non-zero, propagate that status.
  3. **`VER_SUITENAME (0x40)`:** if `version_info.wSuiteMask != 0`, iterate bits `0..16`. For `VER_AND (6)`, every set bit in requested `wSuiteMask` must be set in `os.wSuiteMask` (else return `0xc0000059`, `STATUS_REVISION_MISMATCH`). For `VER_OR (7)`, at least one requested bit must be set in `os.wSuiteMask` (else `0xc0000059`). Any other condition code returns `0xc000000d`.
  4. **Hierarchical version check (`VER_MAJORVERSION`, `VER_MINORVERSION`, `VER_SERVICEPACKMAJOR`, `VER_SERVICEPACKMINOR`):**
     - `VER_MAJORVERSION (0x02)`: **signed** 32-bit comparison (`os.dwMajorVersion` vs `req.dwMajorVersion`). If satisfied and **not equal**, short-circuit past minor/SP checks straight to build/platform/product. If failed and not equal, return `0xc0000059`.
     - `VER_MINORVERSION (0x01)`: if requested, compared using helper `0x457b9c(..., string_cmp = true)` (**see QUIRK-RTL-VERIFYVER-01**!). If condition is `VER_EQUAL (1)` (or if major was equal), continues down the hierarchy; if satisfied and not equal, jumps straight to build/platform/product.
     - `VER_SERVICEPACKMAJOR (0x20)`: helper `0x457b9c(..., string_cmp = false)` (signed 32-bit compare).
     - `VER_SERVICEPACKMINOR (0x10)`: helper `0x457b9c(..., string_cmp = true)` (**see QUIRK-RTL-VERIFYVER-01**!).
  5. **Independent checks:**
     - `VER_BUILDNUMBER (0x04)`: helper `0x457b9c(..., string_cmp = false)` (signed 32-bit compare).
     - `VER_PLATFORMID (0x08)`: helper `0x457b9c(..., string_cmp = false)` (signed 32-bit compare).
     - `VER_PRODUCT_TYPE (0x80)`: **unsigned** `u8` comparison (`os.wProductType` vs `req.wProductType`).
  6. If all required checks pass, return `0` (`STATUS_SUCCESS`); otherwise return `0xc0000059` (`STATUS_REVISION_MISMATCH`).
- **Condition codes (`1..=5`):** `1` (`VER_EQUAL`), `2` (`VER_GREATER`), `3` (`VER_GREATER_EQUAL`), `4` (`VER_LESS`), `5` (`VER_LESS_EQUAL`); any other value evaluates to `false`.
- **QUIRK-RTL-VERIFYVER-01 (Lexicographic string comparison):** Helper `0x457b9c` takes a 5th flag (`arg5 & 1`). When set — which `RtlVerifyVersionInfo` passes for **`VER_MINORVERSION`** and **`VER_SERVICEPACKMINOR`** — both `u32` values are formatted with `"%d"` and compared with ASCII `strcmp(os_str, req_str)` instead of numerically! Thus `"2" > "10"` evaluates `true` and `"10" > "2"` evaluates `false`.
- **Note on `__GSHandlerCheck`:** `0x4577b0` has unwind handler `0x5038d4` solely for its stack buffer security cookie (`0xe0a740`), not SEH.

### Verified Python Test Vectors (G4 — `0x457b9c` String-Compare Quirk)

```text
# strcmp(str(os_val), str(req_val)) for VER_MINORVERSION and VER_SERVICEPACKMINOR
(os=2,  req=10, cond=VER_GREATER)       -> True   ("2" > "10")
(os=2,  req=10, cond=VER_GREATER_EQUAL) -> True   ("2" >= "10")
(os=2,  req=10, cond=VER_LESS)          -> False  ("2" < "10")
(os=10, req=2,  cond=VER_GREATER)       -> False  ("10" > "2")
(os=0,  req=0,  cond=VER_EQUAL)         -> True   ("0" == "0")
```

---

## 6. Open Clean-Room / Verification Items

1. All behavioral rules above are `decompiler-derived` from `ntoskrnl.exe` `10.0.26100.9457` (SHA-256 `d90c69cf...de2f2`) and checked with Python reference models. Differential black-box verification against live Windows is required before claiming 1:1 parity per `AGENTS.md` §10.
2. Verify `QUIRK-RTL-UTF8TOU-01` (writing high surrogate into final 2-byte slot on `STATUS_BUFFER_TOO_SMALL`) and `QUIRK-RTL-UTF8TOU-02` (2-byte `(lead, cont1)` consumption for `E0 80 80`, `ED A0 80`, `F0 80 80 80`, `F4 90 80 80`) against live Windows `RtlUTF8ToUnicodeN` differential tests.
3. Verify `QUIRK-RTL-VERIFYVER-01` (lexicographic `"%d"` comparison on `VER_MINORVERSION` and `VER_SERVICEPACKMINOR`) and legacy `condition_mask` (`bit 63 == 0`) behavior against live Windows `RtlVerifyVersionInfo`.
4. Confirm `RtlVerifyVersionInfo` stack-buffer cookie removal is safe in clean-room Rust (no C stack buffer needed).
