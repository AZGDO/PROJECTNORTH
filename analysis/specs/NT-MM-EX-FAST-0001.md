# NT-MM-EX-FAST-0001 — Clean-Room Pure-Blood Batch-25 Specification (ExRaiseDatatypeMisalignment + KASLR-Safe MM Double-Fault Stack Frames)

- **Primary evidence class:** `decompiler-derived` / `target-binary-fact` (Win11 26H2 `10.0.26100.9457`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`)
- **Clean-room status:** Behavior-only specification derived from full `.pdata` chunk inspection (zero decompiler pseudocode copied).
- **KASLR discipline:** Every `PTE_BASE`, `PDE_BASE`, `PTE_END`, `PXE_BASE`/`PXE_END`, and `MmPfnDatabase` constant is loaded dynamically from DVRT-patched `ntoskrnl.exe` immediate slots (`0x24EC65`, `0x24ECAD`, `0x22F8E3`, `0x2206E4`, `0x206E93`, `0x24EC31`).

## Behavioral Contracts (`10.0.26100.9457`)

### `NT-EX-0050`: `ExRaiseDatatypeMisalignment` (`0x8b66f0`, exported)
- Inputs: none. Returns: none (raises exception).
- Calls `RtlRaiseStatus(0x80000002)` (`nt_base + 0x2B92D0`, `STATUS_DATATYPE_MISALIGNMENT`).

### `NT-MM-0052`: Kernel PTE Access Policy Check (`0x24c9a0`, internal)
- Inputs: `va: u64`. Returns: `u8`.
- Loads `pte_base = *(u64*)(nt_base + 0x24EC65)` and `pte_end = *(u64*)(nt_base + 0x22F8E3)`.
- If `va < 0xFFFF_8000_0000_0000`: returns `*(u8*)(nt_base + 0xE2EEC5)`.
- If `va >= pte_base && va <= pte_end`: returns `0`.
- Else if `va < *(u64*)(nt_base + 0xE2F3C0)` or `va > *(u64*)(nt_base + 0xE2F3D0)`: returns `*(u8*)(nt_base + 0xE2EEC4)`.
- Else: returns `*(u8*)(nt_base + 0xE2EEC5)`.

### `NT-MM-0053`: Hyperspace/System-PTE PFN Mapper (`0x24ebe0`, internal, `0x7f(8)` stack frame)
- Inputs: `pfn: u64`, `out_irql_ptr: u64`, `flags: u32`. Returns: `u64` (mapped virtual address).
- Loads `pte_base = *(u64*)(nt_base + 0x24EC65)` and `pde_base = *(u64*)(nt_base + 0x24ECAD)`.
- Computes protection index `prot = if (flags & 0x20000000) != 0 { 1 } else { 4 }`.
- If `(flags & 0x40000000) != 0`: if `(flags & 3) == 2`, sets `prot |= 0x18`.
- Else: reads PFN database byte `( *(u32*)(0xFFFF_DE00_0000_0000 + pfn * 0x30 + 0x20) >> 16 ) & 0xFF`, shifts right by `6` (cache attribute); if `0` or `3`, sets `prot |= 8`; else if `2`, sets `prot |= 0x18`.
- Masks `prot &= 0x1F`, loads template `*(u64*)(nt_base + 0x10A70 + prot * 8)`, clears bits `0x000FFFFF_FFFF_F180`, inserts `(pfn & 0xFF_FFFF_FFFF) << 12`, sets `0x21`.
- Computes global bit `8` (`0x100`): if `pte_base != 0`, sets bit `8`; else checks `pde_base` and `0x3386C0` and `0x24C9A0` exactly matching stock transitions.
- If `(prot & 5) == 4`, sets `0x42` (dirty+writable).
- Applies global NX/global XOR mask from `*(u8*)(nt_base + 0xE2EEC4) << 8` clearing bit `8`, then sets top bits `(pte & ~0x0500_0000_0000_0000) | 0x0A00_0000_0000_0000`.
- If `out_irql_ptr != 0`: raises `cr8` to `2` (calling `0x4F50EC(old_irql, 2)` when `*(u32*)(nt_base + 0xFC6D60) != 0`) and stores `*(u8*)out_irql_ptr = old_irql`.
- Computes `n_pages = if (flags & 0x10000000) != 0 { 16 } else { 1 }`, `kind = if (flags & 0x10000000) != 0 { 2 } else { 3 }`.
- Loads `syspte = *(u64*)(gs:[0x20] + 0x8838)` and allocates `va = 0x23F340(syspte + 8 + kind * 0x20, kind, n_pages, 4)`.
- Computes `pte_ptr = pte_base + ((va >> 9) & 0x7FFFFFFFF8)`, stores `*(u64*)syspte = pte_ptr`.
- Writes `n_pages` consecutive PTEs (incrementing PFN bits `[51:12]` by `1` each iteration), calling `0x2A9AA0(pte_ptr, pte, 0x80)` whenever shadow tracking (`*(u64*)(nt_base + 0xFC6AC8) & (1 << 36)`) applies (bit `31` of `flags` set, or `(pte & 0x20) == 0` and `pte_ptr >= pte_base + 0x4000000000`).
- Returns `va`.

### `NT-MM-0054`: Working-Set/PFN State Validation (`0x31fff0`, internal, `0x7f(8)` stack frame)
- Inputs: `ctx: u64`, `param1: u64`, `out_pfn_ptr: u64`. Returns: `u32`.
- Inspects `*(u64*)(ctx + 0x10)` tagged pointer (low bit indicates active object); extracts `ebx` if type byte in `{2, 4, 7, 8}` and `*(u32*)(obj + 0x28) != 0`.
- Reads `pfn_entry = *(u64*)out_pfn_ptr`, checks `*(u32*)(*(u64*)(ctx + 0x38) + 0xB8) & 0xF`.
- If `pfn_entry == 0`, checks `*(u64*)ctx` against `[pte_base, pte_end]` (DVRT-loaded) and process fields `+0x490`, `+0x498`, `+0x424`; if needed calls `0x292E10(1)`, `0x2329A0(*(u64*)ctx)`, releases lock at `proc_410 + 0x3EC` (via `0x2B3488` with `retaddr()` when debug flags set, else atomic AND `0xBFFFFFFF` + atomic DEC), and stores `*out_pfn_ptr = pfn_entry`.
- Checks PFN `+0x30` bits `[18:12]`, calls `0x66B708()`, reads `*(u64*)(pfn_entry + 0x48)` per mask `0x200000` / `0x200004`, checks `param1 + 0x38` bits `[26:20]`, and sets `*(u32*)(ctx + 0x50) |= 0x20000` if nonzero.
- Returns `ebx`.
