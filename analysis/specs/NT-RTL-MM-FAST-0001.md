# NT-RTL-MM-FAST-0001 — Clean-room behavioral spec (Batch 28: `0x7f(8)` stack-frame reduction)

Primary evidence classes:
- `bsearch_s` (`0x500010`): `official` (C11 Annex K / MSVC `bsearch_s` contract) + `target-binary-fact` (Win11 26H2 `10.0.26100.9457` `ntoskrnl.exe` CFG check RVA `0x6B77A0` and invalid-parameter handler RVA `0x4A10C0`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`, zero DVRT imm64 constants).
- `sub_1402d1e40` (`0x2d1e40`): `decompiler-derived` (behavioral extraction from Win11 26H2 `10.0.26100.9457` `ntoskrnl.exe`, zero DVRT imm64 constants).

## Functions

### `bsearch_s` (`0x500010`) — Bounds-checked binary search with context pointer
- Inputs: `(key: u64, base: u64, num: u64, width: u64, compare: u64, context: u64) -> u64`.
- Validation order (matching target binary contract):
  1. If `base == 0 && num != 0`, invoke invalid-parameter handler `nt_base + 0x4A10C0(0, 0, 0, 0, 0)` and return `0`.
  2. If `width == 0`, invoke `nt_base + 0x4A10C0(0, 0, 0, 0, 0)` and return `0`.
  3. If `compare == 0`, invoke `nt_base + 0x4A10C0(0, 0, 0, 0, 0)` and return `0`.
  4. Validate indirect target via CFG check helper `nt_base + 0x6B77A0(compare)` before any indirect call.
- Binary search over `[lo, hi]` with `lo = base`, `hi = base + (num - 1) * width` (wrapping arithmetic):
  - While `lo <= hi` (unsigned):
    - `half = num >> 1`.
    - If `half == 0`: if `num != 0` and `(compare(context, key, lo) as i32) == 0`, return `lo`; otherwise return `0`.
    - `mid_idx = half` if `num` is odd, else `half - 1`.
    - `mid = lo + mid_idx * width`.
    - `cmp = compare(context, key, mid) as i32`.
    - If `cmp == 0`, return `mid`.
    - If `cmp < 0`, set `hi = mid - width` and `num = mid_idx`.
    - Else set `lo = mid + width` and `num = half`.
  - If loop exits via `lo > hi`, return `0`.
- Stack frame impact: `-128 B` on callers in `v57_opt17` `0x7f(8)` stacks.

### `sub_1402d1e40` (`0x2d1e40`) — NUMA-ordered fallback retry wrapper
- Inputs: `(arg1: u64, arg2: u64, arg3: u32, node_flags: u32) -> u64`.
- `base_node = node_flags & 0x7FFF_FFFF`.
- If bit 31 of `node_flags` is set, `remaining = *(u16*)(nt_base + 0xFC5000)`; else `remaining = 1`.
- Starts with `cur_node = base_node`, `idx = 0`.
- Loop:
  - Calls `res = (nt_base + 0x2D1F00)(arg1, arg2, arg3, cur_node)`. If `res != 0`, returns `res`.
  - Decrements `remaining` (wrapping); if `remaining == 0`, increments `*(u32*)(nt_base + 0xEFAB5C)` and returns `0`.
  - Reads `count = *(u16*)(nt_base + 0xFC5000)`, increments `idx`; if `idx == count`, increments `*(u32*)(nt_base + 0xEFAB5C)` and returns `0`.
  - Reads `tbl = *(u64*)(nt_base + 0xE2DC10)` and `next_node = *(u32*)(tbl + (count * base_node + idx) * 4)`.
  - If `next_node == 0xFFFF_FFFF`, increments `*(u32*)(nt_base + 0xEFAB5C)` and returns `0`.
  - Sets `cur_node = next_node` and repeats.
- Observed on both test `A` and test `D` `0x7f(8)` double-fault `ovf_rets` stacks (`0x2d1e92`).

## Verification
- Pure helpers tested via `blood test` (`bsearch_mid_idx_b28`, `numa_base_node_b28`, `numa_is_multi_b28`).
- Preserves CFG check `0x6B77A0` and zero DVRT imm64 constants.
