# NT-MM-VS-FAST-0001 — Clean-room behavioral spec (Batch 30: `v61` `0x7f(8)` stack-frame reduction)

Primary evidence class:
- `sub_14069a730` (`0x69a730`, single chunk `0x69a730..0x69a7e4`, `180 B`): `decompiler-derived` (Win11 26H2 `10.0.26100.9457` `ntoskrnl.exe`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`, zero base `.reloc`, zero DVRT, zero RIP-relative globals, zero GS/CR8/cli/sti/lock).
- `sub_140354108` (`0x354108`, single chunk `0x354108..0x3543fa`, `754 B`): `decompiler-derived` (same target binary, zero base `.reloc`, zero DVRT).

## `sub_14069a730` (`0x69a730`) — Node detach & child-list drain
- Inputs: `(parent_ctx: u64, node: u64) -> u8` (`BOOLEAN`).
- `preserve_rax`: `0`.
- Internal / exported callees:
  - `0x4410d0(parent_ctx, node, 0, 1)` — unlinks `node+0x10` from parent list if `*(u32*)(node+0x38) & 0x02 != 0`, clears bit 1, decrements `*(u32*)(parent_ctx+0x18)` if non-null.
  - `0x3a4c50(node, clear_flag)` — cleanup/release helper.
  - `0x2c5810(node, entry, 0)` — child entry unlink helper.
  - `0xb80870` (`ExFreePoolWithTag(entry, 0)`).
- Behavior:
  1. Call `0x4410d0(parent_ctx, node, 0, 1)`.
  2. Read `flags = *(u32*)(node + 0x38)`.
  3. If `(flags & 0x04) != 0`:
     - If `(flags & 0x01) == 0`: call `0x3a4c50(node, 0)` and return `1`.
     - Else clear bit `0x04` in `*(u32*)(node + 0x38)`, call `0x3a4c50(node, 1)`, and return `1`.
  4. Otherwise drain doubly-linked list at `head = node + 0x60` while `*(u64*)head != head`:
     - `entry = *(u64*)head - 0x10`.
     - Call `0x2c5810(node, entry, 0)`.
     - `eflags = *(u32*)(entry + 0x20)`.
     - If `(eflags & 0x04) != 0`: decrement `*(u32*)(node + 0x40)`, clear bit `0x04` in `*(u32*)(entry + 0x20)`, re-read `eflags`.
     - If `(eflags & 0x01) == 0`: call `ExFreePoolWithTag(entry, 0)`.
  5. Return `1` if `(*(u8*)(node + 0x38) & 0x01) == 0`, else `0`.

## `sub_140354108` (`0x354108`) — Segment Heap VS best-fit allocation & expansion (spec ready; pending `call_va6` + `fastfail` HAL ops)
- Inputs: `(vs_ctx: u64, subseg: u64, req_units: u32, search_key: u32, lock_ctx: u64) -> u64`.
- `preserve_rax`: `0`. **5 arguments** -> MUST be in `_NB_FAST_ARGC_GT4` in `scripts/flex_pe_link.py`.
- RIP-relative global: `0xe28340` (`u64` `HeapKey`).
- Callees: `0x34f250`, `0x34c040`, `0x2408f0`, `0x354400`, `0x354560`, `0x354720`, `0x2d1c8c` (6 args).
- Special op: `int 0x29` (`ecx = 3`, `FAST_FAIL_CORRUPT_LIST_ENTRY`) on corrupt XOR-encoded list at `subseg+0x20`.
- Full RB-tree search (plain or XOR-encoded on `byte [tree+0x8] & 1`), expand-and-retry loop, at most 2 backward chunk hops to locate `subseg_page_hdr`, `0x2bed` checksum verification, and `0x34f250` commit.

## Target Build Notes & Uncertainties
- Build-specific offsets apply to Win11 26H2 `10.0.26100.9457`.
- `sub_1403c6bd0` (`0x3c6bd0`, 1 DVRT `MmPfnDatabase` slot) and `sub_1402fbe80` (`0x2fbe80`, 2 DVRT `PTE_BASE` slots) are deferred until DVRT-safe base lookup is exposed.
