# NT-BATCH94-0001 — Clean-Room Behavioral Specifications (Registry System-Hive Special Key & ControlSet Merger, PnP Event Queue Enqueuer & Synchronous Waiter, Security ACL Single-ACE Inheritor & Redundant-ACE Eliminator, Driver Verifier Volatile Registry Cleaner, Kernel Dispatch Table Copier, BCD Resume Object Synchronizer, HAL IOMMU Device-Domain Attacher, Dispatcher Wait-List Unwaiter, and PnP Device Registry Property Reader)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH94-0001` (items `NT-BATCH94-0001`..`NT-BATCH94-0009`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Dossier input | `analysis/corpus/wave1/batch94.txt` (9 functions, `9,939 B .pdata`, `9,930 B` manifest native) |
| Primary evidence class | `decompiler-derived` (direct machine-code behavioral analysis of the pre-audited dossier; `official` for WDK/NT ABI contracts — `NTSTATUS`, `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, `ACL`/`ACE_HEADER`, `LIST_ENTRY`, `KEVENT`, `KGUARDED_MUTEX`, `WORK_QUEUE_ITEM`, `KLOCK_QUEUE_HANDLE`, `KUSER_SHARED_DATA`, registry value types; `target-binary-fact` for PE section, `.pdata` bounds, RVA, pool tags, and global data metadata; pure behavioral prose, tables, formulas, and verified test vectors — zero copied pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch94`) |

> [!IMPORTANT]
> **Critical Implementation & Audit Findings (Beyond Pre-Audit Header):**
> 1. **Direct `KUSER_SHARED_DATA` reads (`movabs`)**:
>    - `NT-BATCH94-0002` (`0x9f6324`) directly reads `u64` at virtual address `0xFFFFF78000000014` (`KUSER_SHARED_DATA.SystemTime`, 100 ns ticks) at two sites when ETW bit `*(u8*)(base + 0xef0064) & 0x02` is set.
>    - `NT-BATCH94-0008` (`0x2614a0`) directly reads `u32` at virtual address `0xFFFFF78000000320` (`KUSER_SHARED_DATA.TickCount.LowPart`) when unwaiting a `Waiting` thread.
> 2. **Image-base-relative lookup tables (`__ImageBase`)**:
>    - `NT-BATCH94-0003` (`0x8cd460`) computes `__ImageBase` (`0x140000000`) to index two read-only byte tables at **RVA `0xb49358`** (ACE polarity table) and **RVA `0xb49628`** (ACE audit/alarm flag table); neither table RVA appears in the dossier `RIP_DATA` list.
> 3. **Devirtualized CFG indirect call (`_guard_dispatch_icall`)**:
>    - `NT-BATCH94-0009` (`0x98f264`) checks `cb = *(u64*)(ctx + 0x208)`. If `cb == 0` or `cb == image_base + 0x8edf20`, it calls `0x8edf20` directly; otherwise it dispatches `cb` via `_guard_dispatch_icall` (`0x6b77f0`, passing target pointer in `rax` with 7 arguments).
> 4. **High-arity (`GT4`) functions and callees**:
>    - **2 `GT4` batch functions**: `NT-BATCH94-0003` (`0x8cd460`, **`argc = 14`**) and `NT-BATCH94-0009` (`0x98f264`, **`argc = 8`**).
>    - High-arity callees invoked by this batch include **16-arg** `0x8cde10` (from `0003`), **9-arg** `0x5a6b08` (from `0002`) and `0x33d268` (from `0007`), **8-arg** `KeWaitForMultipleObjects` (`0x216910`), `0x4f8c7c` (from `0007`), and `0x8efc6c` (from `0009`), and **7-arg** `0x85f350`/`0x853adc` (from `0001`), `ZwUpdateWnfStateData` (`0x6ada30`), `0x98e010`/`0x8edf20`/`0x6b77f0` (from `0009`).
> 5. **Synchronization, IRQL, Atomics & Fastfail**:
>    - `NT-BATCH94-0002` (`0x9f6324`): acquires/releases global guarded mutex `0xf8c120`; emits `__fastfail(3)` (`FAST_FAIL_CORRUPT_LIST_ENTRY`) on list corruption.
>    - `NT-BATCH94-0007` (`0x56e860`): raises/restores `cr8` to `0x0F` (`HIGH_LEVEL`) twice (with conditional IRQL-trace hooks `0x4f50ec`/`0x4f5088` gated by `0xfc6d60`), acquires queued spinlock at `ctx+0xd0`, executes atomic `lock dec` / `lock add` on `domain+0x34`, and emits `__fastfail(3)`.
>    - `NT-BATCH94-0008` (`0x2614a0`): acquires two spinlocks via `lock bts ..., 0` + `pause` + hypervisor long-spin-wait notification (`0xfc52ac`, `0xfc6af8`, `0x22b560`, `0x22b530`), releases second lock with `lock and ..., 0`, executes `lock inc`, and emits `__fastfail(3)`.
> 6. **MSVC LTCG cross-call register preservation & dead-parameter sites**:
>    - `NT-BATCH94-0009` (`0x98f264`) relies on `0x46235c` not clobbering `rdx` (`arg2 = dev_inst_name`) before passing `rdx` to `0x8efc6c`. Clean-room implementations must save and explicitly pass `arg2`.
>    - Dead/unused callee argument slots eliminated by MSVC LTCG (pass `0` cleanly): `0x4e3920` (`arg1`, `arg3`), `0x5a6b08` (`arg1`, `arg3`), `0x9dd4dc` (`arg3`), `0x4f8c7c` (`arg3`, `arg5`), `0x473cc4` (`arg1`), `0x98e010` (`arg6`).
> 7. **Batch totals**: **9 functions**, **`9,939 B .pdata`**, **`9,930 B` native**, **5 `PAGE` / 4 `.text`**, **2 `GT4`** (`0003` `argc=14`, `0009` `argc=8`), **0 `preserve_rax`** (all 9 have `preserve_rax = 0`).

---

## 1. Summary Table

| ID | RVA Range | Name | `.pdata` | `nat` | Sec | `argc` | `GT4` | `preserve_rax` | Callees (RVA -> Symbol / Dispatch) |
|---|---|---|---:|---:|---|---:|---|---:|---|
| `NT-BATCH94-0001` | `0x7f02a8..0x7f0b7d` | `sub_1407f02a8` | 2,261 B | 2,260 B | `PAGE` | 2 | No | 0 | `0x431490` (`nb_fast_RtlInitUnicodeString`), `0x4ff900` (`nb_fast__strnicmp`), `0x4ffc90` (`nb_fast__wcsnicmp`), `0x6c3640` (`nb_fast_RtlCopyMemory`), `0x7eff30`, `0x7f144c`, `0x853adc`, `0x85d200` (`nb_fast_sub_14085d200`), `0x85d250` (`nb_fast_sub_14085d250`), `0x85e4e0` (`nb_fast_sub_14085e4e0`), `0x85f350`, `0x864ed0`, `0x8651c0` (`nb_fast_sub_1408651c0`), `0x88ce90`, `0xb800f0` (`nb_fast_sub_140b800f0`), `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH94-0002` | `0x9f6324..0x9f68ec` | `sub_1409f6324` | 1,480 B | 1,479 B | `PAGE` | 1 | No | 0 | `0x216910` (`KeWaitForMultipleObjects`), `0x217da0` (`KeAcquireGuardedMutex`), `0x2bbda0` (`ExQueueWorkItem`), `0x30a5d0` (`KeReleaseGuardedMutex`), `0x413860` (`nb_fast_KeInitializeEvent`), `0x467820` (`nb_fast_KeInitializeGuardedMutex`), `0x471adc`, `0x492440`, `0x4e3920`, `0x4f52b4`, `0x5a6b08`, `0x6ada30` (`ZwUpdateWnfStateData`), `0x6c3640` (`nb_fast_RtlCopyMemory`), `0x703d10`, `0x8d43c4`, `0x8d4424`, `0x8fb334`, `0x9f71dc`, `0xa2db1c`, `0xa34d78`, `0xa59030`, `0xa72ecc`, `0xa8f8ac`, `0xb800f0` (`nb_fast_sub_140b800f0`) |
| `NT-BATCH94-0003` | `0x8cd460..0x8cd8f0` | `sub_1408cd460` | 1,168 B | 1,167 B | `PAGE` | **14** | **Yes** | 0 | `0x40da70` (`nb_fast_RtlEqualSid`), `0x6c3640` (`nb_fast_RtlCopyMemory`), `0x703ee4` (`nb_fast_sub_140703ee4`), `0x8cd2d0`, `0x8cde10` |
| `NT-BATCH94-0004` | `0x60fec0..0x6102ca` | `sub_14060fec0` | 1,034 B | 1,033 B | `.text` | 0 | No | 0 | `0x431490` (`nb_fast_RtlInitUnicodeString`), `0x6103bc`, `0x6a9ff0` (`ZwClose`), `0x6aa050` (`ZwOpenKey`), `0x6aaa10` (`ZwSetValueKey`), `0x6ab9f0` (`ZwDeleteValueKey`), `0x6abc50` (`ZwFlushKey`) |
| `NT-BATCH94-0005` | `0x54cc00..0x54cf9a` | `sub_14054cc00` | 922 B | 921 B | `.text` | 0 | No | 0 | `0x5627f8` |
| `NT-BATCH94-0006` | `0x9e067c..0x9e09ca` | `sub_1409e067c` | 846 B | 845 B | `PAGE` | 2 | No | 0 | `0x4a7584`, `0x501920` (`nb_fast_wcsrchr`), `0x6c3640` (`nb_fast_RtlCopyMemory`), `0x9dd4dc`, `0x9de9b0`, `0x9e09d0`, `0x9e0ac8`, `0xb800f0` (`nb_fast_sub_140b800f0`), `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH94-0007` | `0x56e860..0x56eb76` | `sub_14056e860` | 790 B | 789 B | `.text` | 3 | No | 0 | `0x2209b0` (`KeReleaseInStackQueuedSpinLockFromDpcLevel`), `0x28c460` (`KeAcquireInStackQueuedSpinLockAtDpcLevel`), `0x33c978`, `0x33d0b0`, `0x33d268`, `0x4f5088` (`nb_fast_sub_1404f5088`), `0x4f50ec` (`nb_fast_sub_1404f50ec`), `0x4f8c7c`, `0x56e728`, `0x56f450`, `0x56f5a8`, `0x6c3a40` (`nb_fast_sub_1406c3a40`) |
| `NT-BATCH94-0008` | `0x2614a0..0x26177f` | `sub_1402614a0` | 735 B | 734 B | `.text` | 3 | No | 0 | `0x22b530` (`nb_fast_sub_14022b530`), `0x22b560` (`nb_fast_sub_14022b560`) |
| `NT-BATCH94-0009` | `0x98f264..0x98f523` | `sub_14098f264` | 703 B | 702 B | `PAGE` | **8** | **Yes** | 0 | `0x46235c`, `0x473cc4`, `0x6a9ff0` (`ZwClose`), `0x6b77f0` (`_guard_dispatch_icall`), `0x8edf20`, `0x8efc6c`, `0x98e010` |
| **Total** | **9 functions** | — | **9,939 B** | **9,930 B** | **5 `PAGE`, 4 `.text`** | — | **2 `GT4`** | **0 non-zero** | — |

---

## 2. Per-Function Behavioral Specifications

---

### 2.1 `NT-BATCH94-0001` — `sub_1407f02a8` (Registry System-Hive Special Key & ControlSet Merger)

| Attribute | Value |
|---|---|
| RVA / Section / Size | `0x7f02a8..0x7f0b7d`, `PAGE`, `.pdata = 2,261 B`, `nat = 2,260 B` |
| Signature | `fn sub_1407f02a8(src_hive: *mut u8, dst_hive: *mut u8) -> i32` (`NTSTATUS`) |
| Calling Convention | Windows x64 ABI; `argc = 2` (`rcx = src_hive`, `rdx = dst_hive`); `GT4 = No`; `preserve_rax = 0` |
| Evidence Class | `decompiler-derived` (`official` for `NTSTATUS`, `REG_LINK`, `ExAllocatePool2`/`ExFreePoolWithTag`, `UNICODE_STRING`) |

#### Exact Structure Byte Offsets & Widths

| Structure | Offset | Width | Type | Field Semantics |
|---|---:|---:|---|---|
| `HHIVE` (`src_hive`, `dst_hive`) | `+0x40` | 8 B | `*const u8` | Pointer to `HBASE_BLOCK` |
| `HHIVE` | `+0x8c` | 1 B (in `u32`) | `u8` | Hive flags; bit 0 (`0x01`) = `Flat` (selects flat vs. paged cell map/release helpers) |
| `HBASE_BLOCK` (`*(hive+0x40)`) | `+0x24` | 4 B | `u32` | `RootCell` (`HCELL_INDEX`; `0xFFFFFFFF` = `HCELL_NIL`) |
| `CM_KEY_NODE` | `+0x02` | 1 B (in `u16`) | `u8` | `Flags`; bit 5 (`0x20`) = `KEY_COMP_NAME` (compressed ASCII name vs. UTF-16LE name) |
| `CM_KEY_NODE` | `+0x14` | 4 B | `u32` | `SubKeyCounts[0]` (number of stable subkeys) |
| `CM_KEY_NODE` | `+0x48` | 2 B | `u16` | `NameLength` (name length field) |
| `CM_KEY_NODE` | `+0x4c` | var | `[u8]` / `[u16]` | `Name` inline array (ASCII if `Flags & 0x20`, UTF-16LE otherwise) |
| `CM_KEY_VALUE` | `+0x04` | 4 B | `u32` | `DataLength` (byte length of value data) |
| `CM_KEY_VALUE` | `+0x08` | 4 B | `u32` | `Data` (`HCELL_INDEX` of value data cell) |
| `CM_KEY_VALUE` | `+0x0c` | 4 B | `u32` | `Type` (registry value type; `6` = `REG_LINK`) |
| `HCELL_RELEASE` (stack local) | `+0x00` | 4 B | `u32` | Cell index (initialized to `0xFFFFFFFF`) |
| `HCELL_RELEASE` (stack local) | `+0x04` | 4 B | `u32` | Context/bin state (initialized to `0`) |
| Local `ControlSetItem` (`0x58` B, count = 2) | `+0x00` | 8 B | `*const u16` | `subkey_path`: item 0 = `0xb005a0` (`L"Control\\FastCache"`), item 1 = `0xb005d0` (`L"Control\\ProductOptions"`) |
| Local `ControlSetItem` | `+0x08` | 8 B | `*const u16` | `value_name`: item 0 = `NULL`, item 1 = `0xb00570` (`L"ProductPolicy"`) |
| Local `ControlSetItem` | `+0x10` | 4 B | `u32` | `src_key_cell` (init `0xFFFFFFFF`) |
| Local `ControlSetItem` | `+0x18` | 8 B | `*mut u8` | `src_key_node` (init `NULL`) |
| Local `ControlSetItem` | `+0x20` | 8 B | `HCELL_RELEASE` | `src_key_rel` (init `{0xFFFFFFFF, 0}`) |
| Local `ControlSetItem` | `+0x28` | 4 B | `u32` | `src_val_cell` (init `0xFFFFFFFF`) |
| Local `ControlSetItem` | `+0x30` | 8 B | `*mut u8` | `src_val_node` (init `NULL`) |
| Local `ControlSetItem` | `+0x38` | 8 B | `HCELL_RELEASE` | `src_val_rel` (init `{0xFFFFFFFF, 0}`) |
| Local `ControlSetItem` | `+0x40` | 8 B | `*mut u8` | `src_val_data` (init `NULL`) |
| Local `ControlSetItem` | `+0x48` | 8 B | `HCELL_RELEASE` | `src_val_data_rel` (init `{0xFFFFFFFF, 0}`) |
| Local `ControlSetItem` | `+0x50` | 4 B | `u32` | `src_val_data_len` (init `0`) |
| Local `ControlSetItem` | `+0x54` | 1 B | `u8` | `src_val_data_is_pool` (init `0`) |

#### Global Data RVAs

| RVA | Section | Contents / Role |
|---|---|---|
| `0xaf6e00` | `PAGE` | UTF-16LE `L"CurrentControlSet"` |
| `0xb00540` | `PAGE` | UTF-16LE `L"WPA"` |
| `0xb00550` | `PAGE` | UTF-16LE `L"ControlSet000"` |
| `0xb00570` | `PAGE` | UTF-16LE `L"ProductPolicy"` |
| `0xb00590` | `PAGE` | ASCII `"ControlSet000"` |
| `0xb005a0` | `PAGE` | UTF-16LE `L"Control\\FastCache"` |
| `0xb005d0` | `PAGE` | UTF-16LE `L"Control\\ProductOptions"` |
| `0xfd9bf8` | `PAGEDATA` | Global `UNICODE_STRING` (16 B, symbolic link value name `L"SymbolicLinkValue"` initialized at boot) |

#### Callee Contracts Used by `NT-BATCH94-0001`

- `map_cell(hive, cell, rel)`: if `(*(u8*)(hive + 0x8c) & 1) != 0` calls `0x85d200(hive, cell, rel) -> *mut u8`, else calls `0x85d250(hive, cell, rel) -> *mut u8` (3 args).
- `release_cell(hive, rel)`: if `(*(u8*)(hive + 0x8c) & 1) != 0` calls `0x8651c0(hive, rel)`, else calls `0x85e4e0(hive, rel)` (2 args).
- `0x7f144c(hive, parent_cell: u32, rel_wide_path: *const u16) -> u32`: resolves relative subkey path to `HCELL_INDEX` (`0xFFFFFFFF` if not found).
- `0x7eff30(src_hive, src_cell: u32, dst_hive, dst_cell: u32, flags: u32, mode: u32) -> i32`: copies registry subkey tree (6 args; always invoked with `flags = 2, mode = 1`).
- `0x88ce90(hive, key_node: *const u8, val_name: *const UNICODE_STRING) -> u32`: finds value cell index by name (`0xFFFFFFFF` if not found).
- `0x85f350(hive, val_cell: u32, val_node: *const u8, out_len: *mut u32, out_data: *mut *mut u8, out_is_pool: *mut u8, out_rel: *mut HCELL_RELEASE) -> u8`: extracts value data buffer (7 args; returns nonzero on success).
- `0x864ed0(hive, key_node: *const u8, subkey_index: u32, out_subkey_cell: *mut u32)`: resolves `subkey_index`-th stable subkey into `*out_subkey_cell` (4 args).
- `0x853adc(hive, val_cell: u32, val_node: *mut u8, reg_type: u32, data: *const u8, data_len: u32, storage_type: u32) -> i32`: replaces value cell data (7 args; `storage_type = val_cell >> 31`).
- `0x431490` (`RtlInitUnicodeString`, 2 args), `0x4ff900` (`_strnicmp`, 3 args), `0x4ffc90` (`_wcsnicmp`, 3 args), `0x6c3640` (`RtlCopyMemory`, 3 args), `0xb800f0` (`ExAllocatePool2`, 3 args), `0xb80870` (`ExFreePoolWithTag`, 2 args).

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Root cell lookup & validation**:
   - Read `src_root_cell = *(u32*)(*(u64*)(src_hive + 0x40) + 0x24)` and `dst_root_cell = *(u32*)(*(u64*)(dst_hive + 0x40) + 0x24)`.
   - If either equals `0xFFFFFFFF`, set `status = 0xC000014C` (`STATUS_REGISTRY_CORRUPT`) and go to Cleanup.
2. **Map both root key nodes**:
   - Unconditionally call `src_root_node = map_cell(src_hive, src_root_cell, &src_root_rel)` AND `dst_root_node = map_cell(dst_hive, dst_root_cell, &dst_root_rel)`.
   - If either returned pointer is `NULL`, set `status = 0xC000009A` (`STATUS_INSUFFICIENT_RESOURCES`) and go to Cleanup.
3. **Phase 1 — Mandatory root subkey copy (`L"WPA"`)**:
   - Resolve `src_wpa = 0x7f144c(src_hive, src_root_cell, L"WPA" @ 0xb00540)` AND unconditionally `dst_wpa = 0x7f144c(dst_hive, dst_root_cell, L"WPA" @ 0xb00540)`.
   - If either is `0xFFFFFFFF`, set `status = 0xC000014C` and go to Cleanup.
   - Call `status = 0x7eff30(src_hive, src_wpa, dst_hive, dst_wpa, 2, 1)`. If `status < 0`, go to Cleanup.
4. **Phase 2 — Resolve `CurrentControlSet` (following `REG_LINK` if present)**:
   - `cs_cell = 0x7f144c(src_hive, src_root_cell, L"CurrentControlSet" @ 0xaf6e00)`.
   - If `cs_cell == 0xFFFFFFFF`: set `status = 0` (`STATUS_SUCCESS`) and go to Cleanup.
   - `cs_node = map_cell(src_hive, cs_cell, &cs_rel)`. If `NULL`: set `status = 0xC000009A` and go to Cleanup.
   - `link_val_cell = 0x88ce90(src_hive, cs_node, &g_fd9bf8)`.
   - `release_cell(src_hive, &cs_rel)`.
   - If `link_val_cell != 0xFFFFFFFF`:
     - `link_val_node = map_cell(src_hive, link_val_cell, &link_val_rel)`.
     - If `link_val_node != NULL`:
       - If `*(u32*)(link_val_node + 0x0c) != 6` (`REG_LINK`): call `release_cell(src_hive, &link_val_rel)` and proceed to Phase 3 with original `cs_cell`.
       - Else (`Type == 6`):
         - `link_data = map_cell(src_hive, *(u32*)(link_val_node + 0x08), &link_data_rel)`.
         - If `link_data == NULL`: call `release_cell(src_hive, &link_val_rel)`, set `status = 0xC000009A`, go to Cleanup.
         - `data_len = *(u32*)(link_val_node + 0x04) as u64`.
         - `scan = (link_data as usize).wrapping_add(data_len as usize).wrapping_sub(2)` (pointer to last UTF-16LE unit).
         - `release_cell(src_hive, &link_val_rel)`.
         - Count trailing wide characters after final `L'\\'` (`0x005C`): `len: u32 = 0`; while `*(u16*)scan != 0x005C` { if `scan < link_data as usize` { break; } `len = len.wrapping_add(1)`; `scan -= 2`; }.
         - Allocate `alloc_bytes = ((len.wrapping_add(1)) as u64) * 2` via `target_name = ExAllocatePool2(0x100 /* Paged */, alloc_bytes, 0x68504d43 /* 'hPmC' */)`.
         - If `target_name == NULL`: `release_cell(src_hive, &link_data_rel)`, set `status = 0xC0000017` (`STATUS_NO_MEMORY`), go to Cleanup.
         - Copy `copy_bytes = (len as u64) * 2` bytes from `(scan + 2) as *const u8` to `target_name` via `RtlCopyMemory`, then write `*(u16*)(target_name + copy_bytes) = 0`.
         - `cs_cell = 0x7f144c(src_hive, src_root_cell, target_name)`.
         - `release_cell(src_hive, &link_data_rel)`.
         - If `cs_cell == 0xFFFFFFFF`: set `status = 0` (`STATUS_SUCCESS`) and go to Cleanup.
5. **Phase 3 — Pre-fetch the 2 `ControlSetItem` sources from `src_hive`**:
   - Set `any_found = 0`.
   - For `i` in `0..2`:
     - `items[i].src_key_cell = 0x7f144c(src_hive, cs_cell, items[i].subkey_path)`.
     - If `items[i].src_key_cell == 0xFFFFFFFF`: continue.
     - If `items[i].value_name == NULL`: set `any_found = 1` and continue.
     - Else (`i == 1`, `L"ProductPolicy"`):
       - `items[i].src_key_node = map_cell(src_hive, items[i].src_key_cell, &items[i].src_key_rel)`. If `NULL`: `status = 0xC000009A`, go to Cleanup.
       - `RtlInitUnicodeString(&ustr, items[i].value_name)`.
       - `items[i].src_val_cell = 0x88ce90(src_hive, items[i].src_key_node, &ustr)`. If `0xFFFFFFFF`: continue.
       - Set `any_found = 1`.
       - `items[i].src_val_node = map_cell(src_hive, items[i].src_val_cell, &items[i].src_val_rel)`. If `NULL`: `status = 0xC000009A`, go to Cleanup.
       - Call `ok = 0x85f350(src_hive, items[i].src_val_cell, items[i].src_val_node, &items[i].src_val_data_len, &items[i].src_val_data, &items[i].src_val_data_is_pool, &items[i].src_val_data_rel)`.
       - If `ok == 0`: `status = 0xC000014C` (`STATUS_REGISTRY_CORRUPT`), go to Cleanup.
6. **Phase 4 — Propagate into every `ControlSetNNN` subkey of `dst_root_node`**:
   - Set `status = 0`. If `any_found == 0`: go to Cleanup.
   - For `sub_idx = 0; sub_idx < *(u32*)(dst_root_node + 0x14); sub_idx += 1`:
     - Call `0x864ed0(dst_hive, dst_root_node, sub_idx, &dst_sub_cell)`.
     - `sub_node = map_cell(dst_hive, dst_sub_cell, &dst_tmp_rel)`. If `NULL`: `status = 0xC000009A`, go to Cleanup.
     - If `*(u16*)(sub_node + 0x48) != 13`: call `release_cell(dst_hive, &dst_tmp_rel)` and continue.
     - Compare first 10 characters of `sub_node + 0x4c`:
       - If `(*(u8*)(sub_node + 0x02) & 0x20) != 0`: `eq = (_strnicmp(sub_node + 0x4c, "ControlSet000" @ 0xb00590, 10) == 0)`.
       - Else: `eq = (_wcsnicmp(sub_node + 0x4c, L"ControlSet000" @ 0xb00550, 10) == 0)`.
     - Call `release_cell(dst_hive, &dst_tmp_rel)`.
     - If `eq`:
       - For `i` in `0..2`:
         - If `items[i].src_key_cell == 0xFFFFFFFF`: continue.
         - If `items[i].value_name != NULL && items[i].src_val_cell == 0xFFFFFFFF`: continue.
         - `dst_key_cell = 0x7f144c(dst_hive, dst_sub_cell, items[i].subkey_path)`. If `0xFFFFFFFF`: continue.
         - If `items[i].value_name == NULL`:
           - Call `0x7eff30(src_hive, items[i].src_key_cell, dst_hive, dst_key_cell, 2, 1)` (return status ignored).
         - Else:
           - `dst_key_node = map_cell(dst_hive, dst_key_cell, &dst_tmp_rel)`. If `NULL`: `status = 0xC000009A`, go to Cleanup.
           - `RtlInitUnicodeString(&ustr, items[i].value_name)`.
           - `dst_val_cell = 0x88ce90(dst_hive, dst_key_node, &ustr)`.
           - `release_cell(dst_hive, &dst_tmp_rel)`.
           - If `dst_val_cell == 0xFFFFFFFF`: continue.
           - `dst_val_node = map_cell(dst_hive, dst_val_cell, &dst_val_rel)`. If `NULL`: `status = 0xC000009A`, go to Cleanup.
           - `status = 0x853adc(dst_hive, dst_val_cell, dst_val_node, *(u32*)(items[i].src_val_node + 0x0c), items[i].src_val_data, items[i].src_val_data_len, dst_val_cell >> 31)`.
           - `release_cell(dst_hive, &dst_val_rel)`.
           - If `status < 0`: go to Cleanup.
     - Reset `status = 0` before next `sub_idx`.
7. **Cleanup** (strict order):
   - For `i` in `0..2`:
     - If `items[i].src_key_node != NULL`: `release_cell(src_hive, &items[i].src_key_rel)`.
     - If `items[i].src_val_node != NULL`: `release_cell(src_hive, &items[i].src_val_rel)`.
     - If `items[i].src_val_data != NULL`:
       - If `items[i].src_val_data_is_pool != 0`: `ExFreePoolWithTag(items[i].src_val_data, 0)`.
       - Else: `release_cell(src_hive, &items[i].src_val_data_rel)`.
   - If `src_root_node != NULL`: `release_cell(src_hive, &src_root_rel)`.
   - If `dst_root_node != NULL`: `release_cell(dst_hive, &dst_root_rel)`.
   - If `target_name != NULL`: `ExFreePoolWithTag(target_name, 0)`.
   - Return `status`.

#### Quirks

- `QUIRK-CM-9401`: The backward backslash scan on `REG_LINK` data reads `*(u16*)scan` **before** checking `scan < link_data`; if no `L'\\'` exists in `link_data` (or `data_len == 0`), it performs one 2-byte read at `link_data - 2` before terminating with `scan + 2 == link_data`.
- `QUIRK-CM-9402`: Destination ControlSet subkey matching checks `NameLength == 13` unconditionally **before** checking `Flags & 0x20` (`KEY_COMP_NAME`), then compares only the first `10` characters against `"ControlSet000"` / `L"ControlSet000"`. (Thus an uncompressed 13-wchar name whose byte `NameLength` is `26` is skipped.)
- `QUIRK-CM-9403`: When copying `Control\FastCache` into a destination `ControlSetNNN` (Phase 4), the `NTSTATUS` returned by `0x7eff30` is ignored, whereas Phase 1 (`WPA`) aborts on negative `0x7eff30` status and Phase 4 (`ProductPolicy`) aborts on negative `0x853adc` status.

#### Concrete Test Vectors

1. **Invalid root cell**: `src_hive->BaseBlock->RootCell = 0xFFFFFFFF`, `dst_hive->BaseBlock->RootCell = 0x20` -> returns `0xC000014C` (`STATUS_REGISTRY_CORRUPT`); zero cell maps performed.
2. **Root map failure**: Both root cells valid (`0x20`, `0x40`), `src_hive` flat (`+0x8c = 1`), `dst_hive` paged (`+0x8c = 0`), `0x85d200` returns valid ptr and `0x85d250` returns `NULL` -> calls `0x8651c0` to release `src_root_rel`, returns `0xC000009A`.
3. **Symlink extraction**: `CurrentControlSet` has `REG_LINK` (`Type = 6`) data `L"\\Registry\\Machine\\SYSTEM\\ControlSet001"` (78 bytes, 39 wchars, no NUL). Backward scan counts `13` wchars (`ControlSet001`), allocates `(13 + 1) * 2 = 28` bytes (`0x100`, tag `'hPmC'`), copies 26 bytes + NUL, queries `L"ControlSet001"`, and frees `target_name` with tag `0` on exit.
4. **Missing `CurrentControlSet` after successful `WPA` copy**: `0x7eff30` returns `0` for `WPA`, `0x7f144c(..., L"CurrentControlSet")` returns `0xFFFFFFFF` -> releases both roots and returns `0` (`STATUS_SUCCESS`).

---

### 2.2 `NT-BATCH94-0002` — `sub_1409f6324` (PnP Event Queue Enqueuer & Synchronous Waiter)

| Attribute | Value |
|---|---|
| RVA / Section / Size | `0x9f6324..0x9f68ec`, `PAGE`, `.pdata = 1,480 B`, `nat = 1,479 B` |
| Signature | `fn sub_1409f6324(req: *mut u8) -> i32` (`NTSTATUS`) |
| Calling Convention | Windows x64 ABI; `argc = 1` (`rcx = req`); `GT4 = No`; `preserve_rax = 0` |
| Evidence Class | `decompiler-derived` (`official` for `NTSTATUS`, `KEVENT`, `KGUARDED_MUTEX`, `WORK_QUEUE_ITEM`, `KeWaitForMultipleObjects`, `ZwUpdateWnfStateData`, `KUSER_SHARED_DATA`) |

#### Exact Structure Byte Offsets & Widths

| Structure | Offset | Width | Type | Field Semantics |
|---|---:|---:|---|---|
| `PnpEventReq` (`req`) | `+0x18` | 8 B | `u64` | Synchronous-wait trigger (nonzero forces synchronous wait) |
| `PnpEventReq` | `+0x30` | 8 B | `*mut u32` | Caller `VetoType` output pointer (nullable when `is_vetoable == 0`) |
| `PnpEventReq` | `+0x38` | 8 B | `*mut UNICODE_STRING` | Caller `VetoName` output (`+0x00: u16 Length`, `+0x08: *mut u16 Buffer`) |
| `PnpEventReq` | `+0x68` | 8 B | `*mut u8` | Optional ref-holder; if non-null during sync path, `*(u64*)(holder + 0x08)` passed to `0x9f71dc` / `0x8fb334` |
| `PnpEventReq` | `+0x78` | var | `[u8]` | Event payload source bytes (length = `*(u32*)(req + 0x9c)`) |
| `PnpEventReq` | `+0x88` | 4 B | `u32` | Event category (`4` triggers optional telemetry path on `req + 0xa8`) |
| `PnpEventReq` | `+0x9c` | 4 B | `u32` | `payload_size` (byte count copied from `req + 0x78` to `entry + 0x50`) |
| `PnpEventReq` | `+0xa0` | 8 B | `*const u8` | Optional `DEVICE_OBJECT`; `dev_ext = *(u64*)(dev + 0x138)`, `dev_node = *(u64*)(dev_ext + 0x28)`, `inst_path: *const u16 = *(u64*)(dev_node + 0x30)` |
| `PnpEventReq` | `+0xa8` | var | struct/GUID | Embedded target descriptor passed by address to `0xa8f8ac` / `0x4e3920` when category == `4` |
| `PnpQueueEntry` (`entry`, paged, tag `'PnpY'` `0x59706e50`) | `+0x00` | 16 B | `LIST_ENTRY` | Links into global list head `0xf8c0c0` (`+0x00 Flink`, `+0x08 Blink`) |
| `PnpQueueEntry` | `+0x10` | 8 B | `*mut KGUARDED_MUTEX` | Non-paged `0x38` B guarded mutex (`ExAllocatePool2(0x40, 0x38, 0x59706e50)`) |
| `PnpQueueEntry` | `+0x18` | 8 B | `*mut KEVENT` | Non-paged `0x18` B notification event (allocated iff `need_wait != 0`) |
| `PnpQueueEntry` | `+0x20` | 8 B | `*mut u32` | Saved `VetoType` pointer (set iff `is_vetoable != 0`, cleared to `0` under `0xf8c120` after wait) |
| `PnpQueueEntry` | `+0x28` | 8 B | `*mut UNICODE_STRING` | Saved `VetoName` pointer (set iff `is_vetoable != 0`, cleared to `0` under `0xf8c120` after wait) |
| `PnpQueueEntry` | `+0x38` | 4 B | `u32` | Reference count (initialized to `1`) |
| `PnpQueueEntry` | `+0x40` | 8 B | `*mut u16` | Pointer to copied instance path at `entry + 0x50 + payload_size` (if `inst_chars != 0`) |
| `PnpQueueEntry` | `+0x48` | 4 B | `u32` | `payload_size.wrapping_add(8)` |
| `PnpQueueEntry` | `+0x4c` | 1 B | `u8` | `need_wait` (`0` or `1`) |
| `PnpQueueEntry` | `+0x4d` | 1 B | `u8` | `is_vetoable` (`0` or `1`) |
| `PnpQueueEntry` | `+0x50` | `payload_size` | `[u8]` | Copied payload (`*(u32*)(entry + 0x60)` passed to ETW `0x5a6b08`) |
| `WORK_QUEUE_ITEM` (`0x20` B, non-paged `0x40`, tag `'PnpY'`) | `+0x00` | 8 B | `u64` | `List.Flink = 0` |
| `WORK_QUEUE_ITEM` | `+0x10` | 8 B | `u64` | `WorkerRoutine = image_base + 0x8d39f0` |
| `WORK_QUEUE_ITEM` | `+0x18` | 8 B | `u64` | `Parameter = work_item` (self-pointer) |

#### Global Data RVAs & Absolute Virtual Addresses

| Address / RVA | Section | Type / Initial Value | Role |
|---|---|---|---|
| `0xFFFFF78000000014` (abs VA) | `KUSER_SHARED_DATA` | `u64` (`SystemTime`, 100 ns ticks) | Sampled before/after wait when `*(u8*)(base + 0xef0064) & 0x02 != 0` |
| `0x1e1f8` | `.rdata` | `EVENT_DESCRIPTOR` (16 B) | Category-4 ETW descriptor passed to `0x4e3920` |
| `0x1e338` | `.rdata` | `WNF_STATE_NAME` (8 B) | WNF state name passed to `ZwUpdateWnfStateData` |
| `0x26e90` | `.rdata` | `EVENT_DESCRIPTOR` (16 B) | Timeout ETW descriptor passed to `0x5a6b08` |
| `0x27190` | `.rdata` | `EVENT_DESCRIPTOR` (16 B) | Slow-completion ETW descriptor passed to `0x5a6b08` |
| `0x8d39f0` | `PAGE` | Code pointer | Worker routine stored in `WORK_QUEUE_ITEM.WorkerRoutine` |
| `0xe0aa04` | `.data` | `u16` (init `0x7530` = 30,000) | Wait timeout in milliseconds |
| `0xe0aa0c` | `.data` | `u16` (init `0x2710` = 10,000) | Slow-wait ETW threshold in milliseconds |
| `0xef0062` | `.data` | `u8` bitmask | Bit 4 (`0x10`) enables `0x4e3920` telemetry |
| `0xef0064` | `.data` | `u8` bitmask | Bit 1 (`0x02`) enables wait timing & `0x5a6b08` telemetry |
| `0xf8bc60` | `.data` | `KEVENT` | Global PnP shutdown/stop event (`wait_objects[0]`) |
| `0xf8bc64` | `.data` | `u32` | Global shutdown flag (nonzero -> immediate `0xC0000189`) |
| `0xf8c0c0` / `0xf8c0c8` | `.data` | `LIST_ENTRY` (`Flink` / `Blink`) | Global PnP event queue list head |
| `0xf8c120` | `.data` | `KGUARDED_MUTEX` | Global mutex protecting `0xf8c0c0` list and entry veto pointers |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Shutdown check**: If `*(u32*)(base + 0xf8bc64) != 0`, return `0xC0000189` (`STATUS_TOO_LATE`).
2. **Optional category-4 telemetry**: If `*(u32*)(req + 0x88) == 4`:
   - Call `st = 0xa8f8ac(req + 0xa8, &flag)` (2 args).
   - If `st >= 0 && flag != 0`: call `st2 = 0x703d10()` (0 args); if `st2 >= 0 && (*(u8*)(base + 0xef0062) & 0x10) != 0`, call `0x4e3920(0 /* unused */, base + 0x1e1f8, 0 /* unused */, req + 0xa8)` (4 args).
3. **Eligibility filter**: Call `ok = 0x492440(req) -> u8` (1 arg). If `ok == 0`, return `0` (`STATUS_SUCCESS`).
4. **Vetoability & device instance path sizing**:
   - `is_vetoable = 0xa59030(req) -> u8` (1 arg).
   - `check_null = 0x4f52b4() -> u32` (0 args).
   - Init `inst_path = NULL`, `inst_chars: u64 = 0`.
   - If `dev = *(u64*)(req + 0xa0)` is non-null: `dev_node = *(u64*)(*(u64*)(dev + 0x138) + 0x28)`. If `dev_node != NULL`:
     - If `check_null != 0`: `p = *(u64*)(dev_node + 0x30)`; if `p != NULL` { `inst_path = p`; `inst_chars = wcslen(p) + 1`; }.
     - Else: `inst_path = *(u64*)(dev_node + 0x30)` (unconditional dereference); `inst_chars = wcslen(inst_path) + 1`.
5. **Allocate `entry` and its mutex**:
   - `alloc_bytes: u32 = (*(u32*)(req + 0x9c)).wrapping_add(0x50).wrapping_add((inst_chars as u32).wrapping_mul(2))`.
   - `entry = ExAllocatePool2(0x100, alloc_bytes as u64, 0x59706e50)`. If `NULL`: return `0xC000009A`.
   - `mtx = ExAllocatePool2(0x40, 0x38, 0x59706e50)`. Store at `entry + 0x10`. If `NULL`: call `0x8d4424(entry)`, return `0xC000009A`.
   - Call `KeInitializeGuardedMutex(mtx)`.
6. **Initialize entry fields & caller veto outputs**:
   - `*(u8*)(entry + 0x4d) = is_vetoable`; `*(u32*)(entry + 0x38) = 1`.
   - If `is_vetoable != 0`: copy `req+0x30` -> `entry+0x20` and `req+0x38` -> `entry+0x28`, unconditionally zero `*(u16*)(*(u64*)(veto_name + 0x08)) = 0`, `*(u16*)(veto_name) = 0`, `*(u32*)(veto_type) = 0`.
   - Else: if `req+0x30 != NULL` zero `*(u32*)(req+0x30)`; if `req+0x38 != NULL` zero `*(u16*)(*(u64*)(req+0x38 + 0x08))` and `*(u16*)(req+0x38)`.
7. **Synchronous wait preparation**:
   - Init `need_wait = 0`, `ref_acquired = 0`.
   - If `*(u64*)(req + 0x18) != 0 || is_vetoable != 0`:
     - `need_wait = 1`.
     - If `holder = *(u64*)(req + 0x68)` is non-null: call `0x9f71dc(*(u64*)(holder + 0x08))` (1 arg), set `ref_acquired = 1`.
     - `ev = ExAllocatePool2(0x40, 0x18, 0x59706e50)`. Store at `entry + 0x18`. If `NULL`: set `queued = 0`, `work_ok = 0`, `status = 0xC000009A`, go to Step 11.
     - `KeInitializeEvent(ev, 0 /* NotificationEvent */, 0 /* FALSE */)`.
     - Call `0xa2db1c(entry)` (1 arg).
8. **Payload & instance path copy**:
   - `*(u8*)(entry + 0x4c) = need_wait`; `*(u32*)(entry + 0x48) = (*(u32*)(req + 0x9c)).wrapping_add(8)`.
   - `RtlCopyMemory(entry + 0x50, req + 0x78, *(u32*)(req + 0x9c) as u64)`.
   - If `inst_chars != 0`: `dst = entry + 0x50 + *(u32*)(req + 0x9c) as u64`; `*(u64*)(entry + 0x40) = dst`; call `0x471adc(dst, inst_chars, inst_path, inst_chars)` (4 args).
   - Call `0xa34d78(entry)` (1 arg).
9. **Enqueue onto `g_f8c0c0` and dispatch worker if previously empty**:
   - Acquire `KeAcquireGuardedMutex(base + 0xf8c120)`.
   - `head = base + 0xf8c0c0`, `old_flink = *(u64*)(head)`, `old_blink = *(u64*)(head + 8)`.
   - If `*(u64*)(old_blink) != head`: `__fastfail(3)`.
   - Insert `entry` at tail (`entry->Flink = head`, `entry->Blink = old_blink`, `old_blink->Flink = entry`, `head->Blink = entry`), set `queued = 1`.
   - Release `KeReleaseGuardedMutex(base + 0xf8c120)`.
   - If `old_flink == head` (queue was empty):
     - `wi = ExAllocatePool2(0x40, 0x20, 0x59706e50)`.
     - If `wi == NULL`: set `status = 0xC000009A`, `work_ok = 0` (keeping `queued = 1`), go to Step 11.
     - `*(u64*)(wi) = 0`; `*(u64*)(wi + 0x10) = base + 0x8d39f0`; `*(u64*)(wi + 0x18) = wi`.
     - `ExQueueWorkItem(wi, 3)`.
   - Set `work_ok = 1`.
10. **Synchronous wait & post-wait telemetry (only if `need_wait != 0`)**:
    - `start_time: u64 = if (*(u8*)(base + 0xef0064) & 0x02) != 0 { *(u64*)(0xFFFFF78000000014) } else { 0 }`.
    - `timeout_ms = *(u16*)(base + 0xe0aa04) as i32`; `timeout_100ns: i64 = (timeout_ms.wrapping_mul(-10000)) as i64`.
    - `objs = [base + 0xf8bc60, *(u64*)(entry + 0x18)]`.
    - `wst = KeWaitForMultipleObjects(2, &objs, 1 /* WaitAny */, 0 /* Executive */, 0 /* KernelMode */, 1 /* Alertable */, &timeout_100ns, NULL)` (8 args).
    - `wnf_zero: u32 = 0`; `ZwUpdateWnfStateData(base + 0x1e338, &wnf_zero, 4, NULL, NULL, 0, 0)` (7 args; return value ignored).
    - Branch on `wst`:
      - `0` (`STATUS_WAIT_0`): `status = 0xC0000189` (`STATUS_TOO_LATE`).
      - `1` (`STATUS_WAIT_1`):
        - `status = if is_vetoable != 0 && *(u32*)(*(u64*)(req + 0x30)) != 0 { 0xC0000120 /* STATUS_CANCELLED */ } else { 0 }`.
        - If `(*(u8*)(base + 0xef0064) & 0x02) != 0`:
          - `delta: i64 = (*(u64*)(0xFFFFF78000000014)).wrapping_sub(start_time) as i64`.
          - `elapsed_ms: i64 = delta / 10_000` (exact signed division truncating toward zero; implemented via `imul` by `0x346dc5d63886594b`, `sar 11`, add sign bit).
          - If `elapsed_ms > (*(u16*)(base + 0xe0aa0c) as i64)`:
            - `0xa72ecc(entry, &a1, &a2, &a3)` (4 args).
            - Re-check `(*(u8*)(base + 0xef0064) & 0x02) != 0`: if still set, call `0x5a6b08(0, base + 0x27190, 0, entry + 0x50, *(u32*)(entry + 0x60), a1, a2, a3, elapsed_ms)` (9 args).
      - `0x102` (`STATUS_TIMEOUT`):
        - If `(*(u8*)(base + 0xef0064) & 0x02) != 0`:
          - `0xa72ecc(entry, &a1, &a2, &a3)` (4 args).
          - Call `0x5a6b08(0, base + 0x26e90, 0, entry + 0x50, *(u32*)(entry + 0x60), a1, a2, a3, *(u16*)(base + 0xe0aa04) as u64)` (9 args).
        - `status = 0` (`STATUS_SUCCESS`).
      - Any other `wst`: `status = 0xC0000001` (`STATUS_UNSUCCESSFUL`).
    - Acquire `KeAcquireGuardedMutex(base + 0xf8c120)`, clear `*(u64*)(entry + 0x20) = 0` and `*(u64*)(entry + 0x28) = 0`, release `KeReleaseGuardedMutex(base + 0xf8c120)`, call `0x8d43c4(entry)` (1 arg).
11. **Teardown / error rollback**:
    - If `ref_acquired != 0`: call `0x8fb334(*(u64*)(*(u64*)(req + 0x68) + 0x08))` (1 arg).
    - If `work_ok != 0`: return `status` (note: `status == 0` on async path `need_wait == 0`).
    - Failure path (`work_ok == 0`):
      - If `queued != 0`: acquire `0xf8c120`, unlink `entry` (with `__fastfail(3)` if `flink->Blink != entry || blink->Flink != entry`), release `0xf8c120`.
      - If `need_wait != 0 && *(u64*)(entry + 0x18) != NULL`: call `0x8d43c4(entry)`.
      - Call `0x8d4424(entry)`.
      - Return `status`.

#### Quirks

- `QUIRK-PNP-9401`: `STATUS_TIMEOUT` (`0x102`) from `KeWaitForMultipleObjects` returns **`0` (`STATUS_SUCCESS`)**, not `STATUS_TIMEOUT`, after optionally emitting ETW event `0x26e90`.
- `QUIRK-PNP-9402`: When `0x4f52b4()` returns `0`, `dev_node->u64[+0x30]` is dereferenced by the wide-string length loop without a null check; when `0x4f52b4()` returns nonzero, a null check is performed.
- `QUIRK-PNP-9403`: `ZwUpdateWnfStateData` is called on every synchronous completion regardless of wait outcome (`STATUS_WAIT_0`, `STATUS_WAIT_1`, `STATUS_TIMEOUT`, or error).

#### Concrete Test Vectors

1. **Global shutdown active**: `*(u32*)(base + 0xf8bc64) = 1` -> immediate return `0xC0000189` (`STATUS_TOO_LATE`), zero allocations or callees invoked.
2. **Wait timeout conversion**: `*(u16*)(base + 0xe0aa04) = 0x7530` (30,000 ms) -> `timeout_100ns = -300_000_000i64` (`0xFFFFFFFFEE1E5D00`). `0xFFFF` (65,535 ms) -> `-655_350_000i64` (`0xFFFFFFFFD8F03A90`, fits signed 32-bit without overflow).
3. **Slow-wait threshold boundary**: `ef0064 = 0x02`, `e0aa0c = 10000`, `start_time = 100_000_000`:
   - `now = 200_009_999` (`delta = 100_009_999`) -> `elapsed_ms = 10_000` -> `10_000 <= 10_000` -> does NOT call `0x5a6b08`.
   - `now = 200_010_000` (`delta = 100_010_000`) -> `elapsed_ms = 10_001` -> `10_001 > 10_000` -> calls `0xa72ecc` and `0x5a6b08` with `arg9 = 10_001`.
4. **Vetoed synchronous event**: `is_vetoable = 1`, `KeWaitForMultipleObjects` returns `1`, worker wrote `*(req.VetoType) = 5` -> returns `0xC0000120` (`STATUS_CANCELLED`) after clearing `entry+0x20`/`+0x28` under mutex `0xf8c120`.
5. **Work-item allocation failure rollback**: Queue initially empty (`head.Flink == head`), `ExAllocatePool2` for work item returns `NULL` -> unlinks `entry` from `g_f8c0c0` under `0xf8c120`, calls `0x8d43c4(entry)` (if `need_wait`), calls `0x8d4424(entry)`, returns `0xC000009A`.

---

### 2.3 `NT-BATCH94-0003` — `sub_1408cd460` (Security ACL Single-ACE Inheritor & Redundant-ACE Eliminator)

| Attribute | Value |
|---|---|
| RVA / Section / Size | `0x8cd460..0x8cd8f0`, `PAGE`, `.pdata = 1,168 B`, `nat = 1,167 B` |
| Signature | `fn sub_1408cd460(ace: *const u8, is_container: u8, auto_inherit: u8, generic_mapping: *const u8, owner_sid: *const u8, group_sid: *const u8, server_owner_sid: *const u8, server_group_sid: *const u8, object_types: *const u8, object_type_count: u32, out_bytes_used: *mut u32, dst_acl: *mut u8, out_deleted_bytes: *mut u32, out_creator_inherited: *mut u8) -> i32` (`NTSTATUS`) |
| Calling Convention | Windows x64 ABI; **`argc = 14` (`GT4`)**; `preserve_rax = 0` |
| Evidence Class | `decompiler-derived` (`official` for `ACL`, `ACE_HEADER`, `ACCESS_ALLOWED_ACE`, `NTSTATUS`, `RtlEqualSid`) |

#### Exact Argument ABI Mapping (`rbp = entry_rsp - 0x3f`)

| Arg # | Location | Entry Offset | Type | Name |
|---:|---|---|---|---|
| 1 | `rcx` | — | `*const u8` | `ace` (source `ACE_HEADER`) |
| 2 | `dl` | — | `u8` | `is_container` |
| 3 | `r8b` | — | `u8` | `auto_inherit` |
| 4 | `r9` | — | `*const u8` | `generic_mapping` |
| 5 | `[rbp + 0x67]` | `entry_rsp + 0x28` | `*const u8` | `owner_sid` |
| 6 | `[rbp + 0x6f]` | `entry_rsp + 0x30` | `*const u8` | `group_sid` |
| 7 | `[rbp + 0x77]` | `entry_rsp + 0x38` | `*const u8` | `server_owner_sid` |
| 8 | `[rbp + 0x7f]` | `entry_rsp + 0x40` | `*const u8` | `server_group_sid` |
| 9 | `[rbp + 0x87]` | `entry_rsp + 0x48` | `*const u8` | `object_types` |
| 10 | `[rbp + 0x8f]` | `entry_rsp + 0x50` | `u32` | `object_type_count` |
| 11 | `[rbp + 0x97]` | `entry_rsp + 0x58` | `*mut u32` | `out_bytes_used` |
| 12 | `[rbp + 0x9f]` | `entry_rsp + 0x60` | `*mut u8` | `dst_acl` |
| 13 | `[rbp + 0xa7]` | `entry_rsp + 0x68` | `*mut u32` | `out_deleted_bytes` |
| 14 | `[rbp + 0xaf]` | `entry_rsp + 0x70` | `*mut u8` | `out_creator_inherited` |

#### Exact Structure Byte Offsets & Widths

| Structure | Offset | Width | Type | Field Semantics |
|---|---:|---:|---|---|
| `ACL` (`dst_acl`) | `+0x02` | 2 B | `u16` | `AclSize` (total byte capacity of `dst_acl`) |
| `ACL` | `+0x04` | 2 B | `u16` | `AceCount` (current ACE count; incremented/decremented in place) |
| `ACL` | `+0x08` | var | `[u8]` | Start of packed ACE array |
| `ACE_HEADER` (`ace`, `cur`, `added`) | `+0x00` | 1 B | `u8` | `AceType` (`0..=3` basic, `4` compound, `5..=8` object ACE) |
| `ACE_HEADER` | `+0x01` | 1 B | `u8` | `AceFlags` (`0x01` `OI`, `0x02` `CI`, `0x04` `NP`, `0x08` `IO`, `0x10` `INHERITED`, `0xC0` audit flags) |
| `ACE_HEADER` | `+0x02` | 2 B | `u16` | `AceSize` (byte size of this ACE) |
| `ACE_HEADER` | `+0x04` | 4 B | `u32` | `Mask` (`ACCESS_MASK`) |
| `ACE_HEADER` (types `0..=3`) | `+0x08` | var | `SID` | `SidStart` |

#### Global Data RVAs (Indexed Relative to `__ImageBase`)

| RVA | Type | Role |
|---|---|---|
| `0xb49358` | `[u8; 9+]` | ACE type polarity/class lookup table; for basic ACEs (`0..=3`), `cur` and `added` match only if `table[cur.AceType] == table[added.AceType]` |
| `0xb49628` | `[u8; 9+]` | ACE audit/alarm flag indicator; if `table[added.AceType] != 0`, requires `((cur.AceFlags ^ added.AceFlags) & 0xC0) == 0` |

#### Callee Contracts Used by `NT-BATCH94-0003`

- `0x8cde10` (**16 arguments**): `(ace, auto_inherit as u32, propagate_ace as u32, generic_mapping, owner_sid, group_sid, server_owner_sid, server_group_sid, object_types, object_type_count, &mut append_ptr, &mut effective_ace_size, dst_acl, out_creator_inherited, &mut is_creator_sid, &mut buffer_too_small) -> u8` (returns `0` on invalid ACL).
- `0x703ee4` (`nb_fast_sub_140703ee4(ace_a, ace_b) -> u8`, 2 args): compares two object ACEs (`AceType ∈ 5..=8`) for type/GUID/audit/SID compatibility.
- `0x40da70` (`nb_fast_RtlEqualSid(sid_a, sid_b) -> u8`, 2 args).
- `0x8cd2d0(dst_acl, inherit_only_ace) -> u8` (2 args): checks if newly appended inherit-only ACE is subsumed by earlier ACEs in `dst_acl`.
- `0x6c3640` (`nb_fast_RtlCopyMemory`, 3 args).

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Initialization**:
   - Write `*out_creator_inherited = 0`.
   - Init `effective_ace_size: u32 = 0`, `is_creator_sid: u8 = 0`, `buffer_too_small: u8 = 0`, `deleted_bytes: u32 = 0`, `bytes_used: u32 = 0`.
2. **Compute `propagate_ace: u8`**:
   - If `is_container != 0 && (ace->AceFlags & 0x04) == 0 && (ace->AceFlags & 0x03) != 0`: `propagate_ace = 1`, else `0`.
3. **Locate end of existing ACEs (`append_ptr`)**:
   - `first_ace = dst_acl + 8`; `cur = first_ace`; `acl_end = dst_acl + (dst_acl->AclSize as usize)`.
   - Repeat `dst_acl->AceCount` times:
     - If `cur >= acl_end` (unsigned): return `0xC000007D` (`STATUS_INVALID_ACL`).
     - `cur += (*(u16*)(cur + 2)) as usize`.
   - If `cur > acl_end` (unsigned) or `cur == NULL`: return `0xC000007D` (`STATUS_INVALID_ACL`).
   - `append_ptr = cur`.
4. **Effective ACE creation**:
   - Effective applicability: if `is_container != 0` then `(ace->AceFlags & 0x02) != 0`, else `(ace->AceFlags & 0x01) != 0`.
   - If NOT applicable: skip Steps 4 and 5 (leaving `effective_ace_size = 0`, `bytes_used = 0`, `deleted_bytes = 0`, `is_creator_sid = 0`) and jump to Step 6.
   - If applicable:
     - Save `added_ace = append_ptr`.
     - Call `ok = 0x8cde10(...)` (16 args as above). If `ok == 0`: return `0xC000007D`.
5. **Redundant effective ACE elimination**:
   - Runs iff `buffer_too_small == 0 && effective_ace_size != 0 && added_ace != NULL && added_ace->AceType != 4 && added_ace->AceType <= 8 && (added_ace->AceFlags & 0x10) != 0`.
   - Initialize residual masks from `m = added_ace->Mask`, `af = added_ace->AceFlags`:
     - `rem_ci = if (af & 0x02) != 0 { m } else { 0 }`
     - `rem_oi = if (af & 0x01) != 0 { m } else { 0 }`
     - `rem_eff = if (af & 0x08) == 0 { m } else { 0 }`
   - Scan `cur = first_ace` for `idx = 0; idx < (dst_acl->AceCount as i32) - 1; idx += 1` (signed comparison):
     - Skip `cur` if `cur->AceType > 8 || cur->AceType == 4 || (cur->AceFlags & 0x10) == 0`.
     - Match predicate:
       - If `cur->AceType >= 5`: matched iff `5 <= added_ace->AceType <= 8` AND `0x703ee4(cur, added_ace) != 0`.
       - Else (`cur->AceType < 5`): matched iff `!(5 <= added_ace->AceType <= 8)` AND `*(u8*)(base + 0xb49358 + cur->AceType) == *(u8*)(base + 0xb49358 + added_ace->AceType)` AND (`*(u8*)(base + 0xb49628 + added_ace->AceType) == 0 || ((cur->AceFlags ^ added_ace->AceFlags) & 0xC0) == 0`) AND `RtlEqualSid(cur + 8, added_ace + 8) != 0`.
     - If matched:
       - `inv = !cur->Mask`.
       - If `(cur->AceFlags & 0x02) != 0`: `rem_ci &= inv`.
       - If `(cur->AceFlags & 0x01) != 0`: `rem_oi &= inv`.
       - If `(cur->AceFlags & 0x08) == 0`: `rem_eff &= inv`.
       - If `(rem_ci | rem_oi | rem_eff) == 0`:
         - `deleted_bytes = effective_ace_size`; `effective_ace_size = 0`; `dst_acl->AceCount -= 1`; `append_ptr = added_ace`; break!
     - Advance `cur += cur->AceSize as usize`.
   - Set `bytes_used = effective_ace_size`.
6. **Inherit-only propagation (only if `propagate_ace != 0`)**:
   - **Branch A (`effective_ace_size != 0 && is_creator_sid == 0`)**:
     - If `buffer_too_small == 0`:
       - `added_ace->AceFlags |= (ace->AceFlags & 0x03)`.
       - If `auto_inherit != 0`: `added_ace->AceFlags |= 0x10`.
   - **Branch B (`effective_ace_size == 0 || is_creator_sid != 0`)**:
     - If `ace->AceType <= 8 && ace->Mask == 0`: skip to Step 7.
     - `sz = ace->AceSize as u32`; `bytes_used = bytes_used.wrapping_add(sz)`.
     - If `bytes_used > 0xFFFF`: return `0xC000007D` (`STATUS_INVALID_ACL`).
     - `rem_space: isize = ((dst_acl->AclSize as usize).wrapping_add(dst_acl as usize).wrapping_sub(append_ptr as usize)) as isize`.
     - If `(sz as isize) > rem_space` (signed comparison): set `buffer_too_small = 1`, go to Step 7.
     - If `buffer_too_small == 0`:
       - `RtlCopyMemory(append_ptr, ace, sz as usize)`.
       - `append_ptr->AceFlags |= 0x08` (`INHERIT_ONLY_ACE`).
       - `dst_acl->AceCount += 1`.
       - If `auto_inherit != 0`:
         - `append_ptr->AceFlags |= 0x10` (`INHERITED_ACE`).
         - If `0x8cd2d0(dst_acl, append_ptr) != 0`:
           - `dst_acl->AceCount -= 1`.
           - `orig_sz = ace->AceSize as u32`.
           - `deleted_bytes = max(deleted_bytes, orig_sz)`.
           - `bytes_used = bytes_used.wrapping_sub(orig_sz)`.
7. **Outputs & return**:
   - `*out_bytes_used = bytes_used`.
   - `*out_deleted_bytes = deleted_bytes`.
   - Return `if buffer_too_small != 0 { 0xC0000023u32 as i32 /* STATUS_BUFFER_TOO_SMALL */ } else { 0 }`.

#### Quirks

- `QUIRK-SE-9401`: On any `STATUS_INVALID_ACL` (`0xC000007D`) exit, `*out_creator_inherited` has already been zeroed to `0`, while `*out_bytes_used` and `*out_deleted_bytes` are NOT written.
- `QUIRK-SE-9402`: In Step 6 Branch B, when `0x8cd2d0` deduplicates the newly copied inherit-only ACE, `deleted_bytes` becomes `max(deleted_bytes, orig_sz)` (NOT their sum), preserving the maximum single-ACE rollback size if Step 5 also rolled back an effective ACE.
- `QUIRK-SE-9403`: When `ace->AceType > 8` (e.g., callback/resource-attribute ACEs), `ace->Mask == 0` does NOT suppress inherit-only propagation in Step 6 Branch B, and Step 5 redundancy elimination is skipped.

#### Concrete Test Vectors

1. **Corrupt `dst_acl`**: `dst_acl->AclSize = 16`, `AceCount = 2`, first ACE `AceSize = 12` -> second iteration sees `cur = dst_acl + 20 >= dst_acl + 16` -> returns `0xC000007D`, `*out_creator_inherited = 0`.
2. **Non-container with `CI`-only ACE**: `is_container = 0`, `ace->AceFlags = 0x02` (`CI` only) -> `propagate_ace = 0`, effective check `(0x02 & 0x01) == 0` -> skips `0x8cde10`, writes `*out_bytes_used = 0`, `*out_deleted_bytes = 0`, returns `0`.
3. **Container with `OI`-only ACE (buffer too small)**: `is_container = 1`, `ace->AceType = 0`, `AceFlags = 0x01`, `AceSize = 20`, `Mask = 0x10000000`, `dst_acl->AclSize = 16`, `AceCount = 0` -> `propagate_ace = 1`, effective skipped (`CI` clear), Branch B computes `bytes_used = 20`, `rem_space = 8 < 20` -> `buffer_too_small = 1`, writes `*out_bytes_used = 20`, `*out_deleted_bytes = 0`, returns `0xC0000023`.
4. **Effective ACE fully subsumed by prior inherited ACE**: `dst_acl` already contains an `INHERITED` allow ACE for SID S with `Mask = 0x1F01FF`, `Flags = 0x13` (`OI|CI|INHERITED`). `0x8cde10` appends a 20-byte `INHERITED` allow ACE for SID S with `Mask = 0x000100`, `Flags = 0x10`. Step 5 clears `rem_eff = 0x100 & !0x1F01FF = 0` (`rem_ci = rem_oi = 0`), rolls back `AceCount -= 1`, sets `deleted_bytes = 20`, `bytes_used = 0`, returns `0`.

---

### 2.4 `NT-BATCH94-0004` — `sub_14060fec0` (Driver Verifier Volatile Registry Cleaner)

| Attribute | Value |
|---|---|
| RVA / Section / Size | `0x60fec0..0x6102ca`, `.text`, `.pdata = 1,034 B`, `nat = 1,033 B` |
| Signature | `fn sub_14060fec0()` (`void`, no meaningful return value) |
| Calling Convention | Windows x64 ABI; `argc = 0`; `GT4 = No`; `preserve_rax = 0` |
| Evidence Class | `decompiler-derived` (`official` for `OBJECT_ATTRIBUTES`, `UNICODE_STRING`, `ZwOpenKey`/`ZwSetValueKey`/`ZwDeleteValueKey`/`ZwFlushKey`/`ZwClose`) |

#### Exact Structure Byte Offsets & Widths (Stack `OBJECT_ATTRIBUTES`, `0x30` B)

| Structure | Offset | Width | Type | Value Initialized |
|---|---:|---:|---|---|
| `OBJECT_ATTRIBUTES` | `+0x00` | 4 B | `u32` | `Length = 0x30` |
| `OBJECT_ATTRIBUTES` | `+0x04` | 4 B | `u32` | Padding `0` |
| `OBJECT_ATTRIBUTES` | `+0x08` | 8 B | `HANDLE` | `RootDirectory = 0` |
| `OBJECT_ATTRIBUTES` | `+0x10` | 8 B | `*const UNICODE_STRING` | `ObjectName = if *(u32*)(base + 0xeefb28) == 0 { base + 0xfd9fa8 } else { base + 0xe09060 }` |
| `OBJECT_ATTRIBUTES` | `+0x18` | 4 B | `u32` | `Attributes = 0x240` (`OBJ_CASE_INSENSITIVE \| OBJ_KERNEL_HANDLE`) |
| `OBJECT_ATTRIBUTES` | `+0x1c` | 4 B | `u32` | Padding `0` |
| `OBJECT_ATTRIBUTES` | `+0x20` | 8 B | `*const u8` | `SecurityDescriptor = 0` |
| `OBJECT_ATTRIBUTES` | `+0x28` | 8 B | `*const u8` | `SecurityQualityOfService = 0` |

#### Global Data RVAs

| RVA | Section | Type | Role |
|---|---|---|---|
| `0xe09060` | `.data` | `UNICODE_STRING` | Alternate registry key path (used when `*(u32*)(base + 0xeefb28) != 0`) |
| `0xeefb28` | `.data` | `u32` | Registry path selector flag |
| `0xf04180` | `.data` | `u32` | Verbose logging flag (if nonzero, logs `0x6cacb0` after `ZwFlushKey`) |
| `0xf047b0` | `.data` | `u32` | Current Driver Verifier options bitmask |
| `0xf047ec` | `.data` | `u32` | Nonzero enables deletion #5 (`0x6cab20`) |
| `0xfd9fa8` | `PAGEDATA` | `UNICODE_STRING` | Default registry key path (used when `*(u32*)(base + 0xeefb28) == 0`) |
| `0x1008158` | `INITDATA` | `u32` (init `0x800`) | Value `!= 0xFFFFFFFF` enables deletion #8 (`0x6ca840`) |
| `0x6ca790` | `.text` | `const [u16]` | UTF-16LE value name for `ZwSetValueKey` (`L"VerifierOptions..."`) |
| `0x6cad10` / `0x6cad80` / `0x6cacb0` | `.text` | `const [u8]` | ASCII log format strings for `ZwSetValueKey` error, `ZwOpenKey` error, and flush-complete info message |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Compute updated `VerifierOptions` DWORD (`val: u32`)**:
   - Read `flags = *(u32*)(base + 0xf047b0)`.
   - If `(flags & 0x20) != 0`: `val = flags & 0xFFFFFFCF` (clears bits 4, 5).
   - Else if `(flags & 0x400) != 0`: `val = flags & 0xFFFFFBC7` (clears bits 3, 4, 5, 10).
   - Else: `val = flags & 0xFFFFFFE7` (clears bits 3, 4).
2. **Open registry key**:
   - `st = ZwOpenKey(&key_handle, 0x000F003F /* KEY_ALL_ACCESS */, &obj_attr)`.
   - If `st < 0`: call `0x6103bc(base + 0x6cad80, st)` (2 args) and return.
3. **Write updated `VerifierOptions`**:
   - `RtlInitUnicodeString(&ustr, base + 0x6ca790)`.
   - `st = ZwSetValueKey(key_handle, &ustr, 0, 4 /* REG_DWORD */, &val, 4)` (6 args).
   - If `st < 0`: call `0x6103bc(base + 0x6cad10, st)` (2 args), call `ZwClose(key_handle)`, and return.
4. **Sequential deletion of 13 registry values**:
   - Helper rule for each entry `(guard, val_rva, err_rva)`: if `guard` holds, call `RtlInitUnicodeString(&ustr, base + val_rva)`, then `st = ZwDeleteValueKey(key_handle, &ustr)`. If `st < 0 && st != 0xC0000034` (`STATUS_OBJECT_NAME_NOT_FOUND`), call `0x6103bc(base + err_rva, st)` (2 args) and continue.

| Step | Guard Condition | Value Name RVA (UTF-16LE) | Error Log String RVA (ASCII) |
|---:|---|---|---|
| 1 | Always | `0x6ca7b0` | `0x6cab50` |
| 2 | Always | `0x6cabb0` | `0x6cabe0` |
| 3 | Always | `0x6cac30` | `0x6caa40` |
| 4 | Always | `0x6caa90` | `0x6caac0` |
| 5 | `*(u32*)(base + 0xf047ec) != 0` | `0x6cab20` | `0x6ca910` |
| 6 | Always | `0x6ca970` | `0x6ca9b0` |
| 7 | Always | `0x6caa10` | `0x6ca7e0` |
| 8 | `*(u32*)(base + 0x1008158) != 0xFFFFFFFF` | `0x6ca840` | `0x6ca870` |
| 9 | Always | `0x6ca8d0` | `0x6caf10` |
| 10 | Always | `0x6caf70` | `0x6cafb0` |
| 11 | Always | `0x6cb010` | `0x6cadf0` |
| 12 | Always | `0x6cae50` | `0x6cae80` |
| 13 | Always | `0x6caee0` | `0x6cac50` |

5. **Flush, optional log & close**:
   - Call `ZwFlushKey(key_handle)` (return status ignored).
   - If `*(u32*)(base + 0xf04180) != 0`: call `0x6103bc(base + 0x6cacb0)` (1 arg).
   - Call `ZwClose(key_handle)`.

#### Quirks

- `QUIRK-VF-9401`: Bit 5 (`0x20`) takes precedence over bit 10 (`0x400`) when masking `0xf047b0`, so when bit 5 is set both bit 3 (`0x08`) and bit 10 (`0x400`) are preserved.
- `QUIRK-VF-9402`: Deletion failures never abort subsequent deletions or `ZwFlushKey`; only `ZwOpenKey` or `ZwSetValueKey` failure aborts early.

#### Concrete Test Vectors

1. **Bitmask precedence**:
   - `g_f047b0 = 0x0000043F` -> writes `0x0000040F` (`& 0xFFFFFFCF`).
   - `g_f047b0 = 0x0000041F` -> writes `0x00000007` (`& 0xFFFFFBC7`).
   - `g_f047b0 = 0x0000001F` -> writes `0x00000007` (`& 0xFFFFFFE7`).
   - `g_f047b0 = 0x00000028` -> writes `0x00000008` (bit 3 preserved).
2. **Guarded deletions skipped**: `g_f047ec = 0`, `g_1008158 = 0xFFFFFFFF` -> performs exactly 11 `ZwDeleteValueKey` calls (skipping `0x6cab20` and `0x6ca840`).
3. **`STATUS_OBJECT_NAME_NOT_FOUND` suppressed**: `ZwDeleteValueKey` returns `0xC0000034` -> does NOT invoke `0x6103bc`; returning `0xC0000022` (`STATUS_ACCESS_DENIED`) DOES invoke `0x6103bc(err_rva, 0xC0000022)`.

---

### 2.5 `NT-BATCH94-0005` — `sub_14054cc00` (Global Dispatch Table Selective Copier)

| Attribute | Value |
|---|---|
| RVA / Section / Size | `0x54cc00..0x54cf9a`, `.text`, `.pdata = 922 B`, `nat = 921 B` |
| Signature | `fn sub_14054cc00() -> u64` (returns result of `0x5627f8`, or `void` if caller ignores `rax`) |
| Calling Convention | Windows x64 ABI; `argc = 0`; `GT4 = No`; `preserve_rax = 0` |
| Evidence Class | `decompiler-derived` (`target-binary-fact` for exact global RVAs) |

#### Global Data RVAs & Exact Field Copy Table

Copies **50 fields** (3 `u32` + 47 `u64`, totaling `388` bytes) from source table `src = image_base + 0xfc1520` (`.data`) into destination table `dst = image_base + 0xfc12a0` (`.data`), preserving exact relative offsets (`dst + off = src + off`):

| Group | Offsets Copied (relative to `0xfc12a0` / `0xfc1520`) | Width | Count | Source RVA Span |
|---|---|---:|---:|---|
| Header `u32`s | `+0x000`, `+0x004`, `+0x01c` | 4 B | 3 | `0xfc1520`, `0xfc1524`, `0xfc153c` |
| Low `u64`s | `+0x008`, `+0x010`, `+0x020` | 8 B | 3 | `0xfc1528`, `0xfc1530`, `0xfc1540` |
| Mid `u64`s | `+0x030`, `+0x038`, `+0x040`, `+0x048`, `+0x050`, `+0x058`, `+0x060`, `+0x068`, `+0x070`, `+0x078`, `+0x080`, `+0x088`, `+0x090`, `+0x098`, `+0x0a0`, `+0x0a8`, `+0x0b0`, `+0x0b8`, `+0x0c0` | 8 B | 19 | `0xfc1550..0xfc15e0` (contiguous step `0x08`) |
| High `u64`s | `+0x0d0`, `+0x0d8`, `+0x0e0`, `+0x0e8`, `+0x0f0`, `+0x0f8`, `+0x100`, `+0x108`, `+0x110`, `+0x118`, `+0x120`, `+0x128`, `+0x130`, `+0x138`, `+0x140`, `+0x148`, `+0x150`, `+0x158`, `+0x160`, `+0x168`, `+0x170`, `+0x178`, `+0x180`, `+0x188`, `+0x190` | 8 B | 25 | `0xfc15f0..0xfc16b0` (contiguous step `0x08`) |

**Deliberately UNTOUCHED gap offsets in `0x000..0x198`** (MUST NOT be overwritten):
- `+0x018` (4 bytes: `0xfc12b8..0xfc12bb`)
- `+0x028` (8 bytes: `0xfc12c8..0xfc12cf`)
- `+0x0c8` (8 bytes: `0xfc1368..0xfc136f`)

#### Exact Control-Flow & Return Semantics

1. Copy all 50 fields from `src + off` to `dst + off` (exact native store order: `+0x00, +0x04, +0x1c, +0x20, +0x30..+0x58, +0x70, +0x98..+0xc0, +0x188, +0x190, +0x100, +0xe8, +0xf0, +0x08, +0x10, +0x60, +0x68, +0x78..+0x90, +0xd0..+0xe0, +0xf8, +0x108..+0x180`).
2. Call `CALL_VA(0x5627f8)(image_base + 0xfc12a0)` and return its result.

#### Quirks

- `QUIRK-HAL-9401`: Because `rcx` holds `image_base + 0xfc12a0` immediately before `call 0x5627f8`, passing `image_base + 0xfc12a0` as `arg1` satisfies both a 1-arg and 0-arg `0x5627f8` ABI.
- `QUIRK-HAL-9402`: Offsets `+0x018` (4 B), `+0x028` (8 B), and `+0x0c8` (8 B) MUST remain unmodified in `0xfc12a0`.

#### Concrete Test Vectors

1. **Gap preservation**: Fill `dst` (`0xfc12a0..0xfc1438`) with sentinel `0xAA` and `src` (`0xfc1520..0xfc16b8`) with `0x55` -> after call, all 50 listed fields in `dst` hold `0x55`, while `dst+0x018` (4 B), `dst+0x028` (8 B), and `dst+0x0c8` (8 B) remain `0xAA`, and `0x5627f8` was called once with `rcx = dst`.

---

### 2.6 `NT-BATCH94-0006` — `sub_1409e067c` (BCD Resume Object Synchronizer)

| Attribute | Value |
|---|---|
| RVA / Section / Size | `0x9e067c..0x9e09ca`, `PAGE`, `.pdata = 846 B`, `nat = 845 B` |
| Signature | `fn sub_1409e067c(dst_bcd_obj: *mut u8, src_bcd_obj: *mut u8) -> i32` (`NTSTATUS`) |
| Calling Convention | Windows x64 ABI; live `argc = 2` (`rcx = dst_bcd_obj`, `rdx = src_bcd_obj`; prologue saves unused `r8`/`r9` to shadow space before overwriting them for local buffers); `GT4 = No`; `preserve_rax = 0` |
| Evidence Class | `decompiler-derived` (`official` for `NTSTATUS`, BCD element types, `KdDebuggerEnabled`, `ExAllocatePool2`/`ExFreePoolWithTag`) |

#### Global Data RVAs

| RVA | Section | Type / Value | Role |
|---|---|---|---|
| `0xafa770` | `PAGE` | UTF-16LE `L"winresume.exe"` (13 wchars + NUL) | Resume loader filename when `*(u32*)(base + 0xefeeb0) != 2` |
| `0xafa790` | `PAGE` | UTF-16LE `L"winresume.efi"` (13 wchars + NUL) | Resume loader filename when `*(u32*)(base + 0xefeeb0) == 2` (UEFI) |
| `0xefeeb0` | `.data` | `u32` | Firmware type (`2` = UEFI) |
| `0xf46c78` | `.data` | `u8` (`KdDebuggerEnabled`) | Kernel debugger enabled flag; sets low byte of element `0x26000006` to `1` if nonzero |

#### Callee Contracts Used by `NT-BATCH94-0006`

- `0x9e0ac8(bcd_obj, elem_type: u32, out_buf: *mut *mut u8, out_size: *mut u32) -> i32` (4 args): allocates pool buffer and retrieves BCD element data.
- `0x9de9b0(bcd_obj, elem_type: u32, buf: *mut u8, inout_size: *mut u32) -> i32` (4 args): queries BCD element into fixed caller buffer.
- `0x9dd4dc(bcd_obj, elem_type: u32, _unused_r8: u64, data: *const u8, size: u32) -> i32` (5 args; `arg3` unused — pass `0`): sets BCD element data.
- `0x4a7584() -> u8` (0 args): if nonzero, also mirrors `app_dev` to element `0x21000005`.
- `0x9e09d0(dst_bcd_obj) -> i32` (1 arg): finalizes/validates resume object before debugger option write.
- `0x501920` (`nb_fast_wcsrchr`, 2 args), `0xb800f0` (`ExAllocatePool2`, 3 args), `0x6c3640` (`RtlCopyMemory`, 3 args), `0xb80870` (`ExFreePoolWithTag`, 2 args).

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Initialize locals**: `app_dev_buf = NULL`, `app_dev_size = 0`, `app_path_buf = NULL`, `new_path_buf = NULL`, `elem52: u64 = 0`, `elem54: u16 = 0`, `elem46: u16 = 0`, `dbg_opt: u16 = 0`.
2. **Fetch mandatory source elements**:
   - `st = 0x9e0ac8(src_bcd_obj, 0x11000001, &app_dev_buf, &app_dev_size)`. If `st < 0`: go to Cleanup returning `st`.
   - `st = 0x9e0ac8(src_bcd_obj, 0x12000002, &app_path_buf, &tmp_sz)`. If `st < 0`: go to Cleanup returning `st` (note: `app_path_buf` is still freed if non-null).
3. **Fetch optional source elements (errors recorded, do NOT abort)**:
   - `sz52: u32 = 8`; `st52 = 0x9de9b0(src_bcd_obj, 0x15000052, &elem52, &sz52)`.
   - `sz_bool: u32 = 2`; `st54 = 0x9de9b0(src_bcd_obj, 0x16000054, &elem54, &sz_bool)`.
   - `sz_bool = 2`; `st46 = 0x9de9b0(src_bcd_obj, 0x16000046, &elem46, &sz_bool)`.
4. **Construct `winresume.{efi|exe}` application path**:
   - `slash = wcsrchr(app_path_buf, 0x005C /* L'\\' */)`.
   - If `slash == NULL`: set `status = 0xC0000024` (`STATUS_OBJECT_TYPE_MISMATCH`), go to Cleanup.
   - `leaf = if *(u32*)(base + 0xefeeb0) == 2 { base + 0xafa790 /* L"winresume.efi" */ } else { base + 0xafa770 /* L"winresume.exe" */ }`.
   - `prefix_wchars: isize = ((slash as isize) - (app_path_buf as isize) + 2) >> 1` (includes trailing backslash).
   - `leaf_wchars = wcslen(leaf)` (`13`).
   - `new_path_bytes: u32 = ((leaf_wchars as u32).wrapping_add(prefix_wchars as u32)).wrapping_mul(2).wrapping_add(2)`.
   - `new_path_buf = ExAllocatePool2(0x100 /* Paged */, new_path_bytes as u64, 0x64634250 /* 'PBcd' */)`.
   - If `new_path_buf == NULL`: set `status = 0xC000009A`, go to Cleanup.
   - `prefix_bytes = ((prefix_wchars as u32) as u64) * 2`.
   - `RtlCopyMemory(new_path_buf, app_path_buf, prefix_bytes)`.
   - `RtlCopyMemory(new_path_buf + prefix_bytes, leaf, (leaf_wchars + 1) * 2)`.
5. **Write destination elements**:
   - `st = 0x9dd4dc(dst_bcd_obj, 0x11000001, 0, app_dev_buf, app_dev_size)`. If `st < 0`: go to Cleanup returning `st`.
   - If `0x4a7584() != 0`:
     - `st = 0x9dd4dc(dst_bcd_obj, 0x21000005, 0, app_dev_buf, app_dev_size)`. If `st < 0`: go to Cleanup returning `st`.
   - `st = 0x9dd4dc(dst_bcd_obj, 0x12000002, 0, new_path_buf, new_path_bytes)`. If `st < 0`: go to Cleanup returning `st`.
   - If `st52 >= 0`: `0x9dd4dc(dst_bcd_obj, 0x15000052, 0, &elem52, sz52)` (status ignored).
   - `saved_bool_sz = sz_bool`.
   - If `st54 >= 0`: `0x9dd4dc(dst_bcd_obj, 0x16000054, 0, &elem54, saved_bool_sz)` (status ignored).
   - If `st46 >= 0`: `0x9dd4dc(dst_bcd_obj, 0x16000046, 0, &elem46, saved_bool_sz)` (status ignored).
   - `st = 0x9e09d0(dst_bcd_obj)`.
   - If `st >= 0`:
     - `dbg_opt = if *(u8*)(base + 0xf46c78) != 0 { 0x0001u16 } else { 0x0000u16 }`.
     - `st2 = 0x9dd4dc(dst_bcd_obj, 0x26000006, 0, &dbg_opt, 2)`.
     - `status = if st2 < 0 { st2 } else { 0 }` (normalizes any non-negative status to `0`).
   - Else: `status = st`.
6. **Cleanup**:
   - If `app_dev_buf != NULL`: `ExFreePoolWithTag(app_dev_buf, 0)`.
   - If `app_path_buf != NULL`: `ExFreePoolWithTag(app_path_buf, 0)`.
   - If `new_path_buf != NULL`: `ExFreePoolWithTag(new_path_buf, 0)`.
   - Return `status`.

#### Quirks

- `QUIRK-BCD-9401`: Elements `0x16000054` and `0x16000046` share the single `sz_bool` stack variable during Step 3. When writing `0x16000054` in Step 5 (if `st54 >= 0`), the byte length passed is the final value of `sz_bool` written by the `0x16000046` query.
- `QUIRK-BCD-9402`: A non-negative status from the final `0x9dd4dc(..., 0x26000006, ...)` call (even if `> 0`) is normalized to `0` (`STATUS_SUCCESS`).

#### Concrete Test Vectors

1. **No backslash in `app_path`**: `app_path_buf = L"winload.efi"` -> `wcsrchr` returns `NULL` -> frees `app_dev_buf` and `app_path_buf`, returns `0xC0000024`.
2. **UEFI path rewrite**: `app_path_buf = L"\\Windows\\system32\\winload.efi"`, `g_efeeb0 = 2` -> `prefix_wchars = 18` (`L"\\Windows\\system32\\"`), `leaf_wchars = 13`, `new_path_bytes = (18 + 13) * 2 + 2 = 64` bytes -> allocates 64 B (`'PBcd'`), produces `L"\\Windows\\system32\\winresume.efi\0"`.
3. **BIOS path rewrite & `KdDebuggerEnabled = 1`**: `g_efeeb0 = 1`, `g_f46c78 = 1`, `0x4a7584() = 1` -> writes `0x11000001`, `0x21000005`, `0x12000002` (`L"...\\winresume.exe\0"`), calls `0x9e09d0`, writes `0x26000006` with 2-byte LE value `[0x01, 0x00]`, returns `0`.

---

### 2.7 `NT-BATCH94-0007` — `sub_14056e860` (HAL IOMMU Device-Domain Attacher)

| Attribute | Value |
|---|---|
| RVA / Section / Size | `0x56e860..0x56eb76`, `.text`, `.pdata = 790 B`, `nat = 789 B` |
| Signature | `fn sub_14056e860(ctx: *mut u8, entry: *mut u8, target: *mut u8) -> i32` (`NTSTATUS`) |
| Calling Convention | Windows x64 ABI; live `argc = 3` (`rcx = ctx`, `rdx = entry`, `r8 = target` nullable; prologue saves unused `r9` then overwrites that slot with `r8`); `GT4 = No`; `preserve_rax = 0` |
| Evidence Class | `decompiler-derived` (`official` for `NTSTATUS`, `KLOCK_QUEUE_HANDLE`, `LIST_ENTRY`, `KeAcquireInStackQueuedSpinLockAtDpcLevel`/`KeReleaseInStackQueuedSpinLockFromDpcLevel`, `HIGH_LEVEL` IRQL `0x0F`) |

#### Exact Structure Byte Offsets & Widths

| Structure | Offset | Width | Type | Field Semantics |
|---|---:|---:|---|---|
| `IommuCtx` (`ctx`) | `+0xd0` | 8 B | `KSPIN_LOCK` | Context spinlock acquired at `HIGH_LEVEL` (`cr8 = 0x0F`) |
| `IommuCtx` | `+0x134` | 4 B | `u32` | Detach mode (used iff `target == NULL`: `2` sets `local_target+0x04 = 1`; `1` leaves `0`; other -> `0xC0000001`) |
| `IommuDevEntry` (`entry`) | `+0x00` | 8 B | `u64` | Device/source identifier passed as `arg6` to `0x33d268` |
| `IommuDevEntry` | `+0x10` | 8 B | `*mut u8` | Current attached `IommuDomain` pointer (nullable when `target != NULL`) |
| `IommuDevEntry` | `+0x18` | 8 B | `u64` | Current attached `domain_id` (updated from `*(u32*)(active_target + 0x30) as u64`) |
| `IommuDevEntry` | `+0x28` | 16 B | `LIST_ENTRY` | Links into `domain + 0x38` (`+0x28 Flink`, `+0x30 Blink`) |
| `IommuDevEntry` | `+0x40` | 8 B | `u64` | Active context table pointer (updated from `+0x48` when `+0x48 != 0`) |
| `IommuDevEntry` | `+0x48` | 8 B | `u64` | Pending context table pointer (cleared to `0` under lock) |
| `IommuDomain` (`target`, `old_dom`, `0x70` B locals) | `+0x04` | 4 B | `u32` | Domain kind (`1` for `local_target` when `ctx+0x134 == 2`) |
| `IommuDomain` | `+0x30` | 4 B | `u32` | `domain_id` (stored in `old_domain_stub+0x30` for flush) |
| `IommuDomain` | `+0x34` | 4 B | `u32` (atomic) | Attached device reference count (`lock dec` on old, `lock add ..., 1` on new) |
| `IommuDomain` | `+0x38` | 16 B | `LIST_ENTRY` | List head of attached `IommuDevEntry` nodes (`+0x38 Flink`, `+0x40 Blink`) |
| `IommuDomain` | `+0x58` | 8 B | lock | Domain spinlock acquired via `0x33d0b0` / released via `0x33c978` |
| `IommuDomain` | `+0x60` | 1 B | `u8` | Saved old IRQL returned by `0x33d0b0`, passed back to `0x33c978` |

#### Global Data RVAs

| RVA | Section | Type | Role |
|---|---|---|---|
| `0xfc6d60` | `ALMOSTRO` | `u32` (init `0`) | Nonzero enables IRQL raise/lower ETW hooks `0x4f50ec(old, new)` and `0x4f5088(cur, target)` |

#### Callee Contracts Used by `NT-BATCH94-0007`

- `0x6c3a40` (`memset`, 3 args): zeroes two `0x70`-byte stack structs (`old_domain_stub` and `local_target`).
- `0x56e728(ctx, entry, active_target) -> i32` (3 args): prepares/validates attachment.
- `0x56f5a8(ctx, entry) -> u64` (2 args): returns `old_domain_id` (`0x10000` = sentinel/unattached).
- `0x4f8c7c(ctx, entry, _unused_r8: u64, arg4: u32 /* 0 */, _unused_arg5: u64, active_target, arg7: u32 /* 0 */, old_domain_id: u64)` (**8 args**; `arg3` and `arg5` unused — pass `0`): updates hardware context entry.
- `0x33d0b0(lock_ptr) -> u8` (1 arg) / `0x33c978(lock_ptr, old_irql: u8)` (2 args): domain lock acquire/release.
- `0x33d268(ctx, arg2: u32 /* 0 */, arg3: u32 /* 0 */, domain_ptr: *const u8, arg5: u8 /* 1 */, dev_id: u64, arg7: u64 /* 0 */, arg8: u32 /* 0 */, arg9: u64 /* 0 */)` (**9 args**): invalidates IOMMU caches.
- `0x56f450(ctx, old_ctx_val: u64)` (2 args): frees/releases superseded context table.
- `0x28c460` (`KeAcquireInStackQueuedSpinLockAtDpcLevel`, 2 args), `0x2209b0` (`KeReleaseInStackQueuedSpinLockFromDpcLevel`, 1 arg), `0x4f50ec` (2 args), `0x4f5088` (2 args).

#### Exact Control-Flow, Arithmetic & Return Semantics

1. Zero `lock_handle` (24 B), `old_domain_stub` (`0x70` B), `local_target` (`0x70` B). Init `did_update = 0`, `free_old_ctx = 0`, `old_ctx_val = 0`, `orig_target = target`.
2. **Resolve `active_target`**:
   - If `target == NULL`:
     - `mode = *(u32*)(ctx + 0x134)`.
     - If `mode == 2`: `local_target.u32[+0x04] = 1`.
     - Else if `mode != 1`: return `0xC0000001` (`STATUS_UNSUCCESSFUL`).
     - `active_target = &local_target`.
   - Else: `active_target = target`.
3. **Prepare**: `st = 0x56e728(ctx, entry, active_target)`. If `st < 0`, return `st`.
4. **First `HIGH_LEVEL` critical section**:
   - `old_irql = read_cr8() as u8`; `write_cr8(0x0F)`.
   - If `*(u32*)(base + 0xfc6d60) != 0`: `0x4f50ec(old_irql, 0x0F)`.
   - `KeAcquireInStackQueuedSpinLockAtDpcLevel(ctx + 0xd0, &lock_handle)`.
   - `old_domain_id = 0x56f5a8(ctx, entry)`.
   - If `orig_target != NULL || old_domain_id == *(u64*)(entry + 0x18)`:
     - `did_update = 1`.
     - `pending = *(u64*)(entry + 0x48)`; `old_ctx_val = *(u64*)(entry + 0x40)`.
     - If `pending != 0`:
       - If `old_ctx_val != 0 && pending != old_ctx_val`: `free_old_ctx = 1`.
       - `*(u64*)(entry + 0x40) = pending`.
     - `*(u64*)(entry + 0x48) = 0`.
     - Call `0x4f8c7c(ctx, entry, 0, 0, 0, active_target, 0, old_domain_id)`.
     - `*(u64*)(entry + 0x18) = *(u32*)(active_target + 0x30) as u64`.
   - `KeReleaseInStackQueuedSpinLockFromDpcLevel(&lock_handle)`.
   - If `*(u32*)(base + 0xfc6d60) != 0`: `0x4f5088(read_cr8() as u8, old_irql)`.
   - `write_cr8(old_irql as u64)`.
5. **Domain list transfer & cache invalidation (only if `did_update != 0`)**:
   - If `orig_target == NULL || *(u64*)(entry + 0x10) != NULL`:
     - `old_dom = *(u64*)(entry + 0x10)`.
     - `*(u8*)(old_dom + 0x60) = 0x33d0b0(old_dom + 0x58)`.
     - Unlink `node = entry + 0x28` (with `__fastfail(3)` if `flink->Blink != node || blink->Flink != node`).
     - Reload `old_dom = *(u64*)(entry + 0x10)`; call `0x33c978(old_dom + 0x58, *(u8*)(old_dom + 0x60))`.
     - Atomic `lock dec *(u32*)(*(u64*)(entry + 0x10) + 0x34)`.
   - If `orig_target != NULL`:
     - `*(u8*)(active_target + 0x60) = 0x33d0b0(active_target + 0x58)`.
     - Append `node = entry + 0x28` to tail of `head = active_target + 0x38` (with `__fastfail(3)` if `head->Blink->Flink != head`).
     - Call `0x33c978(active_target + 0x58, *(u8*)(active_target + 0x60))`.
     - Atomic `lock add *(u32*)(active_target + 0x34), 1`.
   - Set `old_domain_stub.u32[+0x30] = old_domain_id as u32`.
   - **Second `HIGH_LEVEL` critical section**:
     - `old_irql2 = read_cr8() as u8`; `write_cr8(0x0F)`.
     - If `*(u32*)(base + 0xfc6d60) != 0`: `0x4f50ec(old_irql2, 0x0F)`.
     - `dev_id = *(u64*)(entry + 0x00)`.
     - If `old_domain_id != 0x10000`:
       - Call `0x33d268(ctx, 0, 0, &old_domain_stub, 1, dev_id, 0, 0, 0)`.
       - Reload `dev_id = *(u64*)(entry + 0x00)`.
       - `flush_dom = active_target`.
     - Else: `flush_dom = NULL`.
     - Call `0x33d268(ctx, 0, 0, flush_dom, 1, dev_id, 0, 0, 0)`.
     - If `*(u32*)(base + 0xfc6d60) != 0`: `0x4f5088(read_cr8() as u8, old_irql2)`.
     - `write_cr8(old_irql2 as u64)`.
6. **Optional old context cleanup**: If `free_old_ctx != 0`, call `0x56f450(ctx, old_ctx_val)`.
7. Return `0` (`STATUS_SUCCESS`).

#### Quirks

- `QUIRK-IOMMU-9401`: When `orig_target == NULL` (detach) and `did_update == 1`, `entry+0x10` is dereferenced unconditionally without a null check to unlink from the old domain.
- `QUIRK-IOMMU-9402`: When `old_domain_id == 0x10000`, `0x33d268` is called only **once** with `domain_ptr = NULL`; otherwise it is called **twice** — first with `&old_domain_stub` (carrying `old_domain_id as u32` at `+0x30`), then with `active_target`.

#### Concrete Test Vectors

1. **Invalid detach mode**: `target = NULL`, `ctx->u32[+0x134] = 0` -> returns `0xC0000001` immediately (before calling `0x56e728`).
2. **No-op detach**: `target = NULL`, `ctx->u32[+0x134] = 1`, `0x56e728` returns `0`, `0x56f5a8` returns `0x42`, `entry->u64[+0x18] = 0x99` (`!= 0x42`) -> `did_update = 0` -> releases spinlock, restores `cr8`, skips list transfer and flushes, returns `0`.
3. **First-time attach from sentinel `0x10000`**: `target = dom_A` (`dom_A+0x30 = 7`), `entry+0x10 = NULL`, `entry+0x40 = 0x1000`, `entry+0x48 = 0x2000`, `0x56f5a8` returns `0x10000` -> updates `entry+0x40 = 0x2000`, `entry+0x48 = 0`, `entry+0x18 = 7`, inserts `entry+0x28` into `dom_A+0x38`, increments `dom_A+0x34` by 1, calls `0x33d268` once with `domain_ptr = NULL`, calls `0x56f450(ctx, 0x1000)`, returns `0`.

---

### 2.8 `NT-BATCH94-0008` — `sub_1402614a0` (Dispatcher Wait-List Unwaiter)

| Attribute | Value |
|---|---|
| RVA / Section / Size | `0x2614a0..0x26177f`, `.text`, `.pdata = 735 B`, `nat = 734 B` |
| Signature | `fn sub_1402614a0(prcb: *mut u8, obj: *mut u8, wait_status: u64) -> u8` (`BOOLEAN`) |
| Calling Convention | Windows x64 ABI; `argc = 3` (`rcx = prcb`, `rdx = obj`, `r8 = wait_status`); `GT4 = No`; `preserve_rax = 0` |
| Evidence Class | `decompiler-derived` (`official` for `KUSER_SHARED_DATA`, `LIST_ENTRY`, dispatcher wait states) |

#### Exact Structure Byte Offsets & Widths

| Structure | Offset | Width | Type | Field Semantics |
|---|---:|---:|---|---|
| `KPRCB` (`prcb`) | `+0x2d08` | 8 B | `*mut u8` | `DeferredReadyListHead` (singly-linked LIFO stack head) |
| `DISPATCHER_HEADER` (`obj`) | `+0x08` | 16 B | `LIST_ENTRY` | `WaitListHead` (`+0x08 Flink`, `+0x10 Blink`) |
| `KWAIT_BLOCK` (`wb`) | `+0x00` | 16 B | `LIST_ENTRY` | `WaitListEntry` (`+0x00 Flink`, `+0x08 Blink`) |
| `KWAIT_BLOCK` | `+0x10` | 1 B | `u8` | `WaitType` / `BlockState` (loop terminates returning `0` if `!= 3`) |
| `KWAIT_BLOCK` | `+0x11` | 1 B | `u8` | `WaitKey` / completion state byte (set to `0` on `state3 == 0`, set to `2` on `state3 == 3`, and ALWAYS incremented wrapping `+1` on every iteration after releasing `ThreadLock`) |
| `KWAIT_BLOCK` | `+0x18` | 8 B | `*mut u8` | `Thread` (`PKTHREAD`) |
| `KTHREAD` (`thread`) | `+0x40` | 8 B | `u64` (atomic) | `ThreadLock` (spinlock acquired via `lock bts ..., 0`, released via plain store `0`) |
| `KTHREAD` | `+0x70` | 1 B | `u8` | `WaitRegister` (low 3 bits `state3 = val & 0x07`) |
| `KTHREAD` | `+0x74` | 4 B | `u32` | `MiscFlags` (bit 1 `0x02` ORed if re-checked `State == 1`) |
| `KTHREAD` | `+0xc8` | 8 B | `u64` | `WaitStatus` (written with `wait_status`) |
| `KTHREAD` | `+0xd8` | 16 B | `LIST_ENTRY` / `SLIST` | `WaitListEntry` (unlinked from wait PRCB list if `thread+0x2c8 != NULL`, then pushed as singly-linked entry onto `prcb+0x2d08`) |
| `KTHREAD` | `+0xe8` | 8 B | `*mut u8` | `Queue` (`KQUEUE` / `KPRIQUEUE`, nullable; if `(*(u8*)q & 0x7F) == 0x15` increments `q + 4*prio + 0x218`, else `q + 0x28`) |
| `KTHREAD` | `+0x184` | 1 B | `u8` | `State` (`1` = `Ready`, `5` = `Waiting`, `7` = `DeferredReady`) |
| `KTHREAD` | `+0x187` | 1 B | `u8` | `WaitMode` (`0` = `KernelMode`, nonzero = `UserMode`) |
| `KTHREAD` | `+0x1b4` | 4 B | `u32` | `WaitTime` (32-bit tick count snapshot when wait started) |
| `KTHREAD` | `+0x21c` | 4 B | `u32` | Priority index for `0x15` queue (masked in place to low byte `val & 0xFF`) |
| `KTHREAD` | `+0x2c8` | 8 B | `*mut u8` | `WaitPrcb` (nullable; contains spinlock at `+0x83d0`, cleared to `0` under that lock) |
| `KTHREAD` | `+0x3d0` | 8 B | `u64` | Cleared to `0` on unwait |
| `KTHREAD` | `+0x3e0` | 8 B | `u64` | Cumulative kernel wait ticks (`WaitMode == 0`) |
| `KTHREAD` | `+0x3e8` | 8 B | `u64` | Cumulative user wait ticks (`WaitMode != 0`) |
| `WaitPrcb` (`*(thread+0x2c8)`) | `+0x83d0` | 8 B | `u64` (atomic) | Wait-list spinlock (`lock bts ..., 0` to acquire, `lock and ..., 0` to release) |

#### Global Data RVAs & Absolute Virtual Addresses

| Address / RVA | Section | Type / Initial Value | Role |
|---|---|---|---|
| `0xFFFFF78000000320` (abs VA) | `KUSER_SHARED_DATA` | `u32` (`TickCount.LowPart`) | Read to accumulate elapsed wait ticks when `State == 5` |
| `0xfc52ac` | `ALMOSTRO` | `u32` (init `0xFFFFFFFF`) | Spin-count mask (`HvlLongSpinCountMask`); `(spin_count & mask) == 0` triggers long-spin check |
| `0xfc6af8` | `ALMOSTRO` | `u32` (init `0`) | Feature flags (`HvlEnlightenments`); bit 6 (`0x40`) enables hypervisor long-spin notification |

#### Exact Control-Flow, Arithmetic & Return Semantics

1. Let `head = obj + 0x08`, `next_wb = *(u64*)(head)`.
2. **`do` loop** (executes at least once; assumes wait list is non-empty on entry):
   - `wb = next_wb`; `next_wb = *(u64*)(wb)`.
   - If `*(u8*)(wb + 0x10) != 3`: return `0`.
   - Unlink `wb`: `blink = *(u64*)(wb + 0x08)`. If `*(u64*)(next_wb + 0x08) != wb || *(u64*)(blink) != wb`: `__fastfail(3)`. Set `*(u64*)(blink) = next_wb`; `*(u64*)(next_wb + 0x08) = blink`.
   - `woken: u8 = 0`; `thread = *(u64*)(wb + 0x18)`.
   - **Acquire spinlock `thread + 0x40`**:
     - `spins: u32 = 0`. Loop until `atomic_bts(thread + 0x40, 0) == 0`:
       - Inner poll: `spins = spins.wrapping_add(1)`; if `(spins & *(u32*)(base + 0xfc52ac)) == 0 && (*(u32*)(base + 0xfc6af8) & 0x40) != 0 && 0x22b560() != 0` { `0x22b530(spins)`; } else { `pause()`; }; if `*(u64*)(thread + 0x40) == 0` retry `atomic_bts`, else repeat inner poll.
   - If `*(u8*)(thread + 0x184) == 5` (`Waiting`):
     - `wr = *(u8*)(thread + 0x70)`; `state3 = wr & 0x07`.
     - **Case `state3 == 0`**:
       - `*(u8*)(thread + 0x70) = (wr & 0xFA) | 0x02` (sets low 3 bits to `2`).
       - `*(u64*)(thread + 0xc8) = wait_status`; `*(u64*)(thread + 0x3d0) = 0`.
       - `*(u8*)(wb + 0x11) = 0`; `woken = 1`.
     - **Case `state3 == 5`**:
       - `*(u8*)(thread + 0x70) = (wr & 0xFE) | 0x06` (sets low 3 bits to `6`).
     - **Case `state3 == 3`**:
       - `*(u8*)(wb + 0x11) = 2`.
     - **Case `state3 == 1` or `state3 == 4`**:
       - If `q = *(u64*)(thread + 0xe8)` is non-null:
         - If `(*(u8*)q & 0x7F) == 0x15`: `prio = *(u32*)(thread + 0x21c) & 0xFF`; `*(u32*)(thread + 0x21c) = prio`; `atomic_inc_u32(q + 4 * prio + 0x218)`.
         - Else: `atomic_inc_u32(q + 0x28)`.
       - If `wprcb = *(u64*)(thread + 0x2c8)` is non-null:
         - Acquire spinlock `wprcb + 0x83d0` via identical `atomic_bts` + `spins` + `0xfc52ac`/`0xfc6af8`/`0x22b560`/`0x22b530` + `pause` loop.
         - If `*(u64*)(thread + 0x2c8) != NULL`:
           - Unlink `wle = thread + 0xd8` (with `__fastfail(3)` on corrupt links).
           - `*(u64*)(thread + 0x2c8) = 0`.
         - Release spinlock via `atomic_and_u64(wprcb + 0x83d0, 0)`.
       - Re-read `st = *(u8*)(thread + 0x184)`:
         - If `st == 1`: `*(u32*)(thread + 0x74) |= 0x02`.
         - Else if `st == 5`:
           - `elapsed: u64 = (*(u32*)(0xFFFFF78000000320)).wrapping_sub(*(u32*)(thread + 0x1b4)) as u64`.
           - If `*(u8*)(thread + 0x187) != 0`: `*(u64*)(thread + 0x3e8) = (*(u64*)(thread + 0x3e8)).wrapping_add(elapsed)`.
           - Else: `*(u64*)(thread + 0x3e0) = (*(u64*)(thread + 0x3e0)).wrapping_add(elapsed)`.
       - `*(u8*)(thread + 0x184) = 7` (`DeferredReady`).
       - Push `thread + 0xd8` onto `prcb + 0x2d08`: `*(u64*)(thread + 0xd8) = *(u64*)(prcb + 0x2d08)`; `*(u64*)(prcb + 0x2d08) = thread + 0xd8`.
       - `*(u64*)(thread + 0xc8) = wait_status`; `*(u64*)(thread + 0x3d0) = 0`; `woken = 1`.
     - **Cases `state3 ∈ {2, 6, 7}`**: no state modification (`woken` stays `0`).
   - **Release `ThreadLock` & finalize wait block**:
     - `*(u64*)(thread + 0x40) = 0` (plain 8-byte release store).
     - `*(u8*)(wb + 0x11) = (*(u8*)(wb + 0x11)).wrapping_add(1)`.
     - If `woken != 0`: return `1`.
   - **`while`** `next_wb != head`.
3. Return `0`.

#### Quirks

- `QUIRK-KE-9401`: `wb+0x11` is ALWAYS incremented by 1 (wrapping `u8`) after `ThreadLock` release on every iteration — so `state3 == 0` leaves `wb+0x11 == 1` (`0 -> 1`) and `state3 == 3` leaves `wb+0x11 == 3` (`2 -> 3`).
- `QUIRK-KE-9402`: For `(*(u8*)q & 0x7F) == 0x15`, `*(u32*)(thread + 0x21c)` is masked to its low 8 bits and written BACK to `thread + 0x21c` before indexing `q + 4 * prio + 0x218`.
- `QUIRK-KE-9403`: `thread+0x40` is released with a non-locked 8-byte store `0`, whereas `wprcb+0x83d0` is released with a locked `lock and qword, 0`.

#### Concrete Test Vectors

1. **Non-type-3 wait block at head**: `wb->u8[+0x10] = 1` -> returns `0` immediately; `wb` remains linked in `obj+0x08`.
2. **`state3 == 0` quick transition**: `wb->u8[+0x10] = 3`, `thread->State = 5`, `thread->WaitRegister = 0xF8` (`state3 = 0`), `wait_status = 0x102` -> unlinks `wb`, sets `WaitRegister = 0xFA`, `thread+0xc8 = 0x102`, `thread+0x3d0 = 0`, `wb+0x11 = 1`, does NOT push onto `prcb+0x2d08`, returns `1`.
3. **`state3 == 1` full unwait with TickCount wrap**: `thread->State = 5`, `WaitRegister = 0x01`, `WaitMode = 0`, `WaitTime = 0xFFFFFFFC`, `KUSER_SHARED_DATA+0x320 = 0x00000005`, `Queue = NULL`, `WaitPrcb = NULL` -> `elapsed = 9`, adds `9` to `thread+0x3e0`, sets `State = 7`, pushes `thread+0xd8` onto `prcb+0x2d08`, sets `thread+0xc8 = wait_status`, increments `wb+0x11`, returns `1`.
4. **`state3 == 5` skips to next waiter**: First waiter has `WaitRegister = 0xFD` (`state3 = 5`) -> unlinks first `wb`, sets `WaitRegister = 0xFE`, increments `wb+0x11`, `woken = 0`, advances to second `wb` (or returns `0` if list exhausted).

---

### 2.9 `NT-BATCH94-0009` — `sub_14098f264` (PnP Device Registry Property Reader)

| Attribute | Value |
|---|---|
| RVA / Section / Size | `0x98f264..0x98f523`, `PAGE`, `.pdata = 703 B`, `nat = 702 B` |
| Signature | `fn sub_14098f264(ctx: *mut u8, dev_inst_name: *const u16, key_handle: *mut u8, prop_id: u32, out_reg_type: *mut u32, out_buf: *mut u8, inout_buf_size: *mut u32, flags: u16) -> i32` (`NTSTATUS`) |
| Calling Convention | Windows x64 ABI; **`argc = 8` (`GT4`)**; `preserve_rax = 0` |
| Evidence Class | `decompiler-derived` (`official` for `NTSTATUS`, registry value types `REG_SZ`/`REG_DWORD`/`REG_MULTI_SZ`, `ZwClose`) |

#### Exact Argument ABI Mapping (`rbp = entry_rsp - 0x28`)

| Arg # | Location | Entry Offset | Type | Name |
|---:|---|---|---|---|
| 1 | `rcx` | — | `*mut u8` | `ctx` (`+0x208: u64` optional query-value callback pointer) |
| 2 | `rdx` | — | `*const u16` | `dev_inst_name` (passed to `0x8efc6c` when `key_handle == NULL`) |
| 3 | `r8` | — | `*mut u8` (`HANDLE`) | `key_handle` (optional open device registry key) |
| 4 | `r9d` | — | `u32` | `prop_id` (valid range `1..=37` / `1..=0x25`) |
| 5 | `[rbp + 0x50]` | `entry_rsp + 0x28` | `*mut u32` | `out_reg_type` (required non-null) |
| 6 | `[rbp + 0x58]` | `entry_rsp + 0x30` | `*mut u8` | `out_buf` (required non-null iff `*inout_buf_size != 0`; forced `NULL` if `*inout_buf_size == 0`) |
| 7 | `[rbp + 0x60]` | `entry_rsp + 0x38` | `*mut u32` | `inout_buf_size` (required non-null) |
| 8 | `[rbp + 0x68]` | `entry_rsp + 0x40` | `u16` | `flags` (only low 16 bits checked; must be `0`) |

#### Exact Structure Byte Offsets & Widths

| Structure | Offset | Width | Type | Field Semantics |
|---|---:|---:|---|---|
| `PnpRtlCtx` (`ctx`) | `+0x208` | 8 B | `u64` (fn ptr) | Optional override for `0x8edf20`; if `0` or `image_base + 0x8edf20`, calls `0x8edf20` directly, else dispatches indirectly via `_guard_dispatch_icall` (`0x6b77f0` with `rax = cb`) |

#### Global Data RVAs

| RVA | Section | Role |
|---|---|---|
| `0x8edf20` | `PAGE` | Default registry-value query callback address compared against `*(u64*)(ctx + 0x208)` for devirtualization |

#### Callee Contracts Used by `NT-BATCH94-0009`

- `0x46235c(prop_id: u32) -> u8` (1 arg): validates property ID support (`0` -> reject with `0xC0000230`). Native binary preserves `rdx` across this call.
- `0x8efc6c(ctx, dev_inst_name, obj_type: u32 /* 0x20 */, arg4: u32 /* 0 */, desired_access: u32 /* 0x02000001 */, arg6: u8 /* 0 */, out_handle: *mut HANDLE, arg8: u64 /* 0 */) -> i32` (**8 args**).
- `0x98e010(ctx, base_key: HANDLE, arg3: u32 /* 0 */, arg4: u32 /* 1 */, arg5: u8 /* 0 */, _unused_arg6: u64 /* 0 */, out_sub_handle: *mut HANDLE) -> i32` (**7 args**; `arg6` unused — pass `0`).
- `0x473cc4(_unused_rcx: u64 /* 0 */, prop_id: u32) -> *const u16` (2 args; `arg1` unused — pass `0`): returns registry value name pointer (`NULL` -> `0xC0000230`).
- `0x8edf20` / `*(u64*)(ctx + 0x208)` (**7 args**): `(ctx, target_key: HANDLE, val_name: *const u16, out_type: *mut u32, buf: *mut u8, inout_size: *mut u32, arg7: u64 /* 0 */) -> i32`.
- `0x6b77f0` (`_guard_dispatch_icall`): CFG indirect-call trampoline taking target address in `rax`.
- `0x6a9ff0` (`ZwClose`, 1 arg).

#### Exact Control-Flow, Arithmetic & Return Semantics

1. **Parameter validation (exact order)**:
   - Init `opened_dev_key = NULL`, `opened_sub_key = NULL`, `reg_type = 0`, `local_size = 0`, `last_open_st = 0`.
   - If `(flags & 0xFFFF) != 0`: return `0xC000000D` (`STATUS_INVALID_PARAMETER`).
   - If `inout_buf_size == NULL` or `out_reg_type == NULL`: return `0xC000000D`.
   - `caller_size = *inout_buf_size`.
   - If `caller_size == 0`: `buf = NULL`.
   - Else: `buf = out_buf`; if `buf == NULL`: return `0xC000000D`.
   - Zero outputs immediately: `*inout_buf_size = 0`; `*out_reg_type = 0`.
   - If `prop_id.wrapping_sub(1) > 0x24` (i.e., `prop_id == 0 || prop_id > 37`): return `0xC0000230`.
   - If `0x46235c(prop_id) == 0`: return `0xC0000230`.
2. **Open device key if `key_handle == NULL`**:
   - If `key_handle == NULL`:
     - `st = 0x8efc6c(ctx, dev_inst_name, 0x20, 0, 0x02000001, 0, &opened_dev_key, 0)`.
     - `last_open_st = st`. If `st < 0`: go to Cleanup returning `st`.
3. **Select target key handle**:
   - If `prop_id ∈ {8, 13, 18, 19}`:
     - `target_key = if key_handle != NULL { key_handle } else { opened_dev_key }`.
   - Else:
     - `base_key = if key_handle != NULL { key_handle } else { opened_dev_key }`.
     - `st = 0x98e010(ctx, base_key, 0, 1, 0, 0, &opened_sub_key)`.
     - `last_open_st = st`. If `st < 0`: set `status = 0xC0000225` (`STATUS_NOT_FOUND`), go to Cleanup.
     - `target_key = opened_sub_key`.
4. **Resolve value name & query value**:
   - `val_name = 0x473cc4(0, prop_id)`. If `val_name == NULL`: set `status = 0xC0000230`, go to Cleanup.
   - `local_size = caller_size`; `cb = *(u64*)(ctx + 0x208)`.
   - If `cb == 0 || cb == image_base + 0x8edf20`:
     `qst = 0x8edf20(ctx, target_key, val_name, &reg_type, buf, &local_size, 0)`.
   - Else:
     `qst = call_indirect_cfg(cb)(ctx, target_key, val_name, &reg_type, buf, &local_size, 0)`.
5. **Post-query status mapping & type/size validation**:
   - If `qst == 0xC0000034` (`STATUS_OBJECT_NAME_NOT_FOUND`) or `qst == 0xC000017C` (`STATUS_KEY_DELETED`):
     `status = 0xC0000225` (`STATUS_NOT_FOUND`), go to Cleanup.
   - If `qst < 0` and `qst != 0xC0000023` (`STATUS_BUFFER_TOO_SMALL`):
     `status = qst`, go to Cleanup.
   - Validate `(local_size, reg_type)` (if any fails, outputs remain `0` and go to Cleanup):
     - If `reg_type == 1` (`REG_SZ`) and `local_size < 2`: `status = 0xC0000225`.
     - If `reg_type == 7` (`REG_MULTI_SZ`) and `local_size < 2`: `status = 0xC0000225`.
     - If `reg_type == 4` (`REG_DWORD`) and `local_size != 4`: `status = 0xC0000225`.
     - If `prop_id == 8` and `local_size > 0x40` (64 B): `status = 0xC00000E5` (`STATUS_INTERNAL_ERROR`).
   - Write outputs: `*inout_buf_size = local_size`; `*out_reg_type = reg_type`.
   - Final status:
     - If `qst == 0 && caller_size != 0`: `status = last_open_st` (normally `0`, `STATUS_SUCCESS`).
     - Else: `status = 0xC0000023` (`STATUS_BUFFER_TOO_SMALL`).
6. **Cleanup**:
   - If `opened_sub_key != NULL`: `ZwClose(opened_sub_key)`.
   - If `opened_dev_key != NULL`: `ZwClose(opened_dev_key)`.
   - Return `status`.

#### Quirks

- `QUIRK-PNP-9404`: Even if the query callback returns `qst == 0`, calling with `*inout_buf_size == 0` forces return status `0xC0000023` (`STATUS_BUFFER_TOO_SMALL`) after writing the required byte count to `*inout_buf_size` and type to `*out_reg_type`. Likewise, any positive `qst > 0` also maps to `0xC0000023`.
- `QUIRK-PNP-9405`: When `qst == 0 && caller_size != 0`, the returned status is the non-negative status stored from the most recent open call (`0x8efc6c` or `0x98e010`), or `0` if neither was invoked.
- `QUIRK-PNP-9406`: Outputs `*inout_buf_size` and `*out_reg_type` are zeroed **before** validating `prop_id`, so invalid `prop_id` still zeroes both caller pointers, whereas non-zero `flags` or `out_buf == NULL` (when `caller_size != 0`) leaves them untouched.
- `QUIRK-PNP-9407`: Any negative status from `0x98e010` is unconditionally remapped to `0xC0000225` (`STATUS_NOT_FOUND`), whereas negative status from `0x8efc6c` is propagated verbatim.

#### Concrete Test Vectors

1. **Non-zero flags**: `flags = 1`, `*inout_buf_size = 16`, `*out_reg_type = 4` -> returns `0xC000000D`, caller outputs unchanged.
2. **Invalid `prop_id` after zeroing**: `flags = 0`, `prop_id = 38` (`0x26`), `*inout_buf_size = 0`, `out_buf = NULL`, `*out_reg_type = 9` -> writes `*inout_buf_size = 0`, `*out_reg_type = 0`, returns `0xC0000230`.
3. **Size-probe call (`caller_size == 0`)**: `prop_id = 8` (direct device key, no `0x98e010`), `key_handle = valid`, `caller_size = 0`, `out_buf = 0xDEADBEEF` (ignored -> `NULL` passed), `0x8edf20` writes `reg_type = 1`, `local_size = 24`, returns `0` -> writes `*inout_buf_size = 24`, `*out_reg_type = 1`, returns `0xC0000023`.
4. **Property 8 > 64-byte cap**: `prop_id = 8`, `0x8edf20` returns `0` with `reg_type = 3` (`REG_BINARY`), `local_size = 65` -> outputs remain `0`, returns `0xC00000E5` (`STATUS_INTERNAL_ERROR`).
5. **Malformed `REG_DWORD` size**: `prop_id = 13`, `0x8edf20` returns `0` with `reg_type = 4`, `local_size = 8` (`!= 4`) -> outputs remain `0`, returns `0xC0000225` (`STATUS_NOT_FOUND`).
6. **Custom callback dispatch**: `*(u64*)(ctx + 0x208) = custom_fn` (`!= 0 && != image_base + 0x8edf20`) -> invokes `custom_fn` via `_guard_dispatch_icall` (`0x6b77f0`) instead of `0x8edf20`.
