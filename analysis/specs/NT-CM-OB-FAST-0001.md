# NT-CM-OB-FAST-0001 — Clean-Room Pure-Blood Batch-21 Specification (CM Cell Helpers & KeLeaveCriticalRegionThread)

- **Primary evidence class:** `decompiler-derived` / `target-binary-fact` (Win11 26H2 `10.0.26100.9457`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`)
- **Clean-room status:** Behavior-only specification. Zero decompiler pseudocode copied.
- **Purpose:** Replace the top remaining hot internal CM/KE/OB leaf wrappers (`ObfDereferenceObject`: 847 refs, `ObfDereferenceObjectWithTag`: 730 refs, `0x85e4e0`: 499 refs, `0x8651c0`: 444 refs, `0x85d200`: 342 refs, `0x275bf0`: 326 refs = `3,188` call sites).

## Behavioral Contracts (`10.0.26100.9457`)

### `NT-CM-0100`: Hive Cell Release Wrapper (`0x8651c0`)
- Inputs: `unused: u64`, `cell_ref: *mut HCELL_REF` (8 bytes). Returns: none (`void`).
- Stores `0x0000_0000_FFFF_FFFFu64` at `cell_ref` (sets cell index to `HCELL_NIL` and clears the trailing 16-bit tracking word at `+4`).

### `NT-CM-0101`: Hive Cell Check & Release (`0x85e4e0`)
- Inputs: `hive: u64`, `cell_ref: *mut HCELL_REF`. Returns: `u64` (`0` after release).
- Reads `cell = *(u32*)cell_ref`.
- Calls `p = nt_base + 0x00BC_7710(hive, cell)`.
- If `p == 0`, calls `KeBugCheckEx(0x51, 1, hive, cell, 0x2CD)`.
- Clears `*(u16*)(cell_ref + 4) = 0`, stores `*(u64*)cell_ref = 0x0000_0000_FFFF_FFFFu64` (matching `0xbc7790` + `0x85e2e0` -> `0x85e4b0` -> `0xbc78d0`), and returns `0`.

### `NT-CM-0102`: Flat Hive Cell Address & Record (`0x85d200`)
- Inputs: `hive: u64`, `cell: u32`, `cell_ref_out: *mut u32`. Returns: `u64`.
- If `cell == 0xFFFF_FFFFu32`, calls `KeBugCheckEx(0x51, 0x32, 1, hive, 0xFFFF_FFFF)`.
- Reads `base_ptr = *(u64*)(hive + 0x40)`.
- Stores `*(u32*)cell_ref_out = cell`.
- Returns `base_ptr + 0x1004 + cell.to_u64()`.

### `NT-KE-0028`: `KeLeaveCriticalRegionThread` (`0x275bf0`)
- Inputs: `thread: *KTHREAD`. Returns: none (`void`).
- Same contract as `NT-KE-0026` (`KeLeaveCriticalRegion`), parameterized by explicit `thread` instead of `gs:[0x188]`:
  - Increment `*(u16*)(thread + 0x1E4)` with wrapping 16-bit arithmetic (`next = old + 1`).
  - If `next == 0`: `head = thread + 0x98`; if `*(u64*)head != head` and `*(u16*)(thread + 0x1E6) == 0`, call `nt_base + 0x0034_C250()` (`KiCheckForKernelApcDelivery`).

### `NT-OB-0020` / `NT-OB-0021`: `ObfDereferenceObject` (`0x2bbbd0`) & `ObfDereferenceObjectWithTag` (`0x2ba160`)
- Inputs: `obj: *void` (`ObfDereferenceObject` uses default tag `0x746C6644` = `'Dflt'`; `ObfDereferenceObjectWithTag` takes explicit `tag: u32`). Returns: `LONG_PTR` (`i64`, new `PointerCount`).
- `hdr = obj - 0x30` (`OBJECT_HEADER`).
- If `*(u32*)(nt_base + 0x00FC_5010) != 0`: call `nt_base + 0x0021_A1E4(hdr, 0, 1, tag)` (object ref-count trace).
- `new_cnt = atomic_xadd_u64(hdr, -1) - 1` (signed `i64`).
- If `new_cnt > 0`: return `new_cnt`.
- If `*(u64*)(hdr + 0x08) != 0` (`HandleCount != 0`):
  - `idx = ((hdr >> 8) & 0xFF) ^ *(u8*)(hdr + 0x18) ^ *(u8*)(nt_base + 0x00FC_6E8C)`.
  - `otype = *(u64*)(nt_base + 0x00FC_7840 + idx * 8)`.
  - `KeBugCheckEx(0x18, otype, obj, 1, handle_count)`.
- If `new_cnt < 0`:
  - `KeBugCheckEx(0x18, 0, obj, 2, new_cnt)`.
- Otherwise (`new_cnt == 0` and `HandleCount == 0`):
  - `thread = gs:[0x188]`.
  - If `*(u16*)(thread + 0x1E6) == 0` (`SpecialApcDisable == 0`) and `nt_base + 0x002B_A8E0() != 0` and `cr8 == 0`:
    - If `(*(u8*)(hdr + 0x1A) & 0x40) != 0`:
      - `info_off = *(u8*)(nt_base + 0x00F0_F5A0 + (*(u8*)(hdr + 0x1A) & 0x7F))`.
      - `name_info = *(u64*)(hdr - info_off)`.
      - If `*(u8*)(name_info + 0x18) != 0`: call `nt_base + 0x009E_4200(name_info)`.
    - If `*(u32*)(nt_base + 0x00FC_5010) != 0`: call `nt_base + 0x009E_4348(hdr)`.
    - Call `nt_base + 0x0086_D000(hdr, 0)` (`ObpRemoveObjectRoutine`).
    - Return `0`.
  - Else (deferred deletion):
    - Lock-free push `hdr` onto singly linked list at `nt_base + 0x00F0_F3C8` via `hdr + 0x08` (`next`).
    - If previous head was `0`:
      - If `nt_base + 0x002B_A8B0() <= 2` (`KeGetEffectiveIrql`): call `ExQueueWorkItem(nt_base + 0x00F0_F400, 0)` (`nt_base + 0x002B_BDA0`).
      - Else: call `KeInsertQueueDpc(nt_base + 0x00F0_F440, 0, 0)` (`nt_base + 0x0021_1450`).
    - Return `0`.

## Open Verification
- Note: `0x85e4e0`, `0x85d200`, and `ObfDereferenceObject*` call `KeBugCheckEx` (5 args); add `hal_flex_call_va4` and `hal_flex_call_va5` to `_NATIVE_INLINE_DEFS` and `exports.blood`.
- Implement in `blood/north_ntos_fast/batch21.blood` after `v51_opt11` finishes, verify `blood test north_ntos_fast`, compile `pn_fast404`, link `v52_opt12`, and test on Win11 26H2 KVM.
