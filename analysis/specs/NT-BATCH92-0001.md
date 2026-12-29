# NT-BATCH92-0001 — Clean-Room Behavioral Specifications (Segment-Heap VS Chunk Free/Coalesce/Decommit/Split, Boot-Graphics BugCheck Display Initializer, PnP Device-Interface Property Query, 21-Field Telemetry Event Descriptor Packer, WNF Name-Instance Deletion & Subscriber Notification, Memory-Partition Child Mirror Provisioning, Registry Hive Key-Node Creation, and BCD Store Object Enumeration)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH92-0001` (items `NT-BATCH92-0001`..`NT-BATCH92-0009`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Source dossier | `analysis/corpus/wave1/batch92.txt` (pre-audited: `safe=1`, `UNWIND_INFO flags=[0]`, 0 exports, 0 base `.reloc`, 0 DVRT, 0 overlaps with `pn_fast1259` / `NT-BATCH89` / `batch90..139`) |
| Primary evidence class | `decompiler-derived` (machine-code behavioral analysis rewritten strictly into clean-room prose, tables, formulas, and test vectors; `official` for WDK-documented `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, `LIST_ENTRY`, `RTL_RB_TREE`, `RTL_AVL_TREE`, `DEVPROPKEY`/`DEVPROP_TYPE_*`, `RtlRbInsertNodeEx`, `RtlRbRemoveNode`, `RtlAvlRemoveNode`, `RtlInitUnicodeString`, `RtlInitUnicodeStringEx`, `RtlGUIDFromString`, `ZwClose`, `KeSetEvent`, `ExQueueWorkItem`, `KeExpandKernelStackAndCallout`, `ObDuplicateObject`, `ObfReferenceObjectWithTag`, `ObDereferenceSecurityDescriptor`, `ExWaitForRundownProtectionRelease`, `ExFreePoolWithTag`, and `[MS-ERREF]` `NTSTATUS` codes; `target-binary-fact` for PE metadata, RVAs, pool tags, GUID/string constants, and global addresses) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch92`) |

> [!IMPORTANT]
> **Critical Implementation Hazards Discovered During Audit:**
> 1. **CFG Indirect Call Dispatch (`0x6b77f0` = `_guard_dispatch_icall`) in `NT-BATCH92-0003` (`sub_1408f3dcc`):** Two call sites invoke dynamic function pointers stored in the caller context (`ctx[+0x120]` taking 4 args, and `ctx[+0x208]` taking 7 args) through `0x6b77f0`, which expects the target address in `RAX`. A clean-room implementation MUST invoke the loaded function pointer directly (`Hal.call_va4(fn_ptr, ...)` / `Hal.call_va7(fn_ptr, ...)`) rather than calling `0x6b77f0` without loading `RAX`.
> 2. **MSVC LTCG Register-Reuse Sites:** Several call sites omit reloading volatile argument registers (`r8` across back-to-back calls to `0x475680` in `0002`; `rcx` before `0x98e86c` in `0003`; `rdx` across `0x85e4b0`, `r8d=-1` across `0x848790`, and `rcx` across `0xa520ac` in `0008`; `r11` across `0x42d2b0` in `0004`) because whole-program codegen relied on those specific callees not clobbering them. Every clean-room call site MUST pass all explicit arguments documented below.
> 3. **HAL Primitives Required:**
>    - `xmm_zero_copy` (`0001`, `0002`, `0003`, `0007`, `0009`): 16-byte unaligned zeroing/copying only (lower to two 64-bit stores/loads; zero floating-point math).
>    - `fastfail` (`0005`, `0006`, `0007`): `__fastfail(3)` (`FAST_FAIL_CORRUPT_LIST_ENTRY`, `int 0x29` with `ecx = 3`) on doubly-linked list integrity failure.
>    - Atomics (`0001`, `0005`, `0006`, `0007`): 64-bit `lock add`, `lock xadd`, `lock bts`, `lock cmpxchg`, and 32-bit `lock inc`, `lock or`, `lock cmpxchg`.

---

## 1. Summary Table

**Totals:** **9 functions** | **`10,257 B` `.pdata`** | **`10,248 B` native** | **Sections:** `3 .text`, `5 PAGE`, `1 INIT` | **`GT4` (`argc > 4`):** **3** (`0001`, `0003`, `0009`) | **`preserve_rax != 0`:** **0**

| ID | Name | RVA Range | `.pdata` | `nat` | `sec` | `argc` | `GT4` | `preserve_rax` | Callees (`*` = `nb_fast_*`, else `CALL_VA`) |
|---|---|---|---:|---:|---|---:|---|---:|---|
| `NT-BATCH92-0001` | `sub_14034cf50` | `0x34cf50..0x34d93f` | 2,543 B | 2,542 B | `.text` | **6** | **Yes** | `0` | `0x2408f0*`, `0x34c040*`, `0x34db40*` (`RtlRbInsertNodeEx`), `0x34e1e0*` (`RtlRbRemoveNode`), `0x34f18c`, `0x350244*`, `0x350378` |
| `NT-BATCH92-0002` | `sub_140c7ec24` | `0xc7ec24..0xc7f1f3` | 1,487 B | 1,486 B | `INIT` | 2 | No | `0` | `0x431490*` (`RtlInitUnicodeString`), `0x4718f0`, `0x4719ac`, `0x475680`, `0x69d8b0`, `0x69d970`, `0x69e65c`, `0xbbe834`, `0xbbe860`, `0xc7ddac*`, `0xc7ea64` |
| `NT-BATCH92-0003` | `sub_1408f3dcc` | `0x8f3dcc..0x8f4266` | 1,178 B | 1,177 B | `PAGE` | **8** | **Yes** | `0` | `0x463050*` (`RtlInitUnicodeStringEx`), `0x6a9ff0` (`ZwClose`), `0x6b77f0` (`_guard_dispatch_icall`), `0x8edf20`, `0x8ef520`, `0x8f2f04`, `0x98e86c` |
| `NT-BATCH92-0004` | `sub_14060e69c` | `0x60e69c..0x60eaac` | 1,040 B | 1,039 B | `.text` | 2 | No | `0` | `0x42d2b0`, `0x60ef5c` |
| `NT-BATCH92-0005` | `sub_140895018` | `0x895018..0x8953b4` | 924 B | 923 B | `PAGE` | 3 | No | `0` | `0x20a810` (`ExWaitForRundownProtectionRelease`), `0x219490*`, `0x219a30*`, `0x21fe20*` (`ExfAcquireRundownProtection`), `0x27c9d0*` (`ExfTryToWakePushLock`), `0x2ad370*` (`RtlAvlRemoveNode`), `0x34abd0*`, `0x3cb2f0*` (`ExfReleaseRundownProtection`), `0x851610` (`ObDereferenceSecurityDescriptor`), `0xa52e60`, `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH92-0006` | `sub_1408988b0` | `0x8988b0..0x898bff` | 847 B | 846 B | `PAGE` | 4 | No | `0` | `0x219490*`, `0x219a30*`, `0x219c4c`, `0x25b3e0` (`KeSetEvent`), `0x27a040*` (`ExfReleasePushLockShared`), `0x27c9d0*` (`ExfTryToWakePushLock`), `0x2bbda0` (`ExQueueWorkItem`), `0x34abd0*`, `0x898c70`, self (`0x8988b0`) |
| `NT-BATCH92-0007` | `sub_14080d3f4` | `0x80d3f4..0x80d711` | 797 B | 796 B | `PAGE` | 2 | No | `0` | `0x219490*`, `0x219a30*`, `0x219f10*` (`ObfReferenceObjectWithTag`), `0x25f700`, `0x27c9d0*` (`ExfTryToWakePushLock`), `0x2d1a10`, `0x34abd0*`, `0x467e00` (`KeExpandKernelStackAndCallout`), `0x69230c`, `0x6a9ff0` (`ZwClose`), `0x786c70`, `0x88a040` (`ObDuplicateObject`), `0x9b0dec`, `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH92-0008` | `sub_140668520` | `0x668520..0x668801` | 737 B | 736 B | `.text` | 2 | No | `0` | `0x6c3640*` (`RtlCopyMemory`), `0x6c3a40*` (`memset`), `0x702970`, `0x848790`, `0x8487b4`, `0x853310`, `0x853748`, `0x854034`, `0x854b48`, `0x854c94`, `0x857efc`, `0x85d200*`, `0x85d250*`, `0x85e4b0*`, `0x85e4e0*`, `0x861cf8`, `0x862234`, `0x8651c0*`, `0x8906bc`, `0x8907a8`, `0x99f0d0`, `0xa520ac`, `0xbc79c8` |
| `NT-BATCH92-0009` | `sub_140820f10` | `0x820f10..0x8211d0` | 704 B | 703 B | `PAGE` | **5** | **Yes** | `0` | `0x431490*` (`RtlInitUnicodeString`), `0x4b7920`, `0x82139c`, `0x8d5340`, `0x8f1c00` (`RtlGUIDFromString`), `0x9dcc18`, `0x9dccdc`, `0x9dd8d4`, `0x9ddbe4`, `0x9dee40`, `0xb80870` (`ExFreePoolWithTag`) |

---

## 2. Shared Synchronization & List Primitives (Used by `0005`, `0006`, `0007`)

### 2.1 AutoBoost PushLock Exclusive Acquire (`ab_pushlock_acquire_excl(lock: *mut u64)`)
1. Call `ab_entry = nb_fast_sub_140219a30(lock, 0, 0)` (3 args: `rcx = lock, edx = 0, r8d = 0`).
2. Atomically test-and-set bit `0` of `*lock` (`old_bit0 = atomic_bts_u64(lock, 0)`).
3. If `old_bit0 != 0` (lock was already held): call `nb_fast_sub_140219490(lock, ab_entry, lock)` (3 args: `rcx = lock, rdx = ab_entry, r8 = lock`).
4. If `ab_entry != 0`: write `*(u8*)(ab_entry + 0x0a) = 1`.

### 2.2 AutoBoost PushLock Exclusive Release (`ab_pushlock_release_excl(lock: *mut u64)`)
1. `old = atomic_fetch_add_u64(lock, u64::MAX)` (atomic decrement by `1`).
2. If `(old & 0x6) == 0x2` (waiters present and waking bit clear): call `nb_fast_ExfTryToWakePushLock(lock)` (`0x27c9d0`, 1 arg).
3. Call `nb_fast_sub_14034abd0(lock)` (`0x34abd0`, 1 arg).

### 2.3 AutoBoost PushLock Shared Acquire (`ab_pushlock_acquire_shared(lock: *mut u64)`)
1. Call `ab_entry = nb_fast_sub_140219a30(lock, 0, 0)`.
2. Atomic compare-exchange `*lock`: expected `0`, desired `0x11` (locked + share count 1).
3. If CAS failed: call `CALL_VA(0x219c4c, lock, 0, ab_entry, lock)` (4 args: `rcx = lock, edx = 0, r8 = ab_entry, r9 = lock`).
4. If `ab_entry != 0`: write `*(u8*)(ab_entry + 0x0a) = 1`.

### 2.4 AutoBoost PushLock Shared Release (`ab_pushlock_release_shared(lock: *mut u64)`)
1. Atomic compare-exchange `*lock`: expected `0x11`, desired `0`.
2. If CAS failed: call `nb_fast_ExfReleasePushLockShared(lock)` (`0x27a040`, 1 arg).
3. Call `nb_fast_sub_14034abd0(lock)` (`0x34abd0`, 1 arg).

### 2.5 Checked `LIST_ENTRY` Operations (`FAST_FAIL_CORRUPT_LIST_ENTRY = 3`)
- **Checked Unlink (`list_unlink(entry: *mut LIST_ENTRY)`):**
  1. `flink = *(u64*)(entry + 0x00)`. If `*(u64*)(flink + 0x08) != entry`: invoke `__fastfail(3)`.
  2. `blink = *(u64*)(entry + 0x08)`. If `*(u64*)(blink + 0x00) != entry`: invoke `__fastfail(3)`.
  3. Write `*(u64*)(blink + 0x00) = flink` and `*(u64*)(flink + 0x08) = blink`.
- **Checked Insert Tail (`list_insert_tail(head: *mut LIST_ENTRY, node: *mut LIST_ENTRY)`):**
  1. `blink = *(u64*)(head + 0x08)`. If `*(u64*)(blink + 0x00) != head`: invoke `__fastfail(3)`.
  2. Write `*(u64*)(node + 0x00) = head`, `*(u64*)(node + 0x08) = blink`, `*(u64*)(blink + 0x00) = node`, `*(u64*)(head + 0x08) = node`.

---

## 3. Global Data RVAs (`target-binary-fact`)

| RVA | Section | Width / Initial Value | Description | Used By |
|---|---|---|---|---|
| `0x0114e8..0x0114fb` | `.rdata` | 20 B: GUID `{78c34fc8-104a-4aca-9ea4-524d52996e57}` (`0x4aca104a78c34fc8`, `0x576e99524d52a49e`), PID `0x100` | `DEVPKEY_Device_InstanceId` | `0003` |
| `0x011528..0x01153b` | `.rdata` | 20 B: GUID `{026e516e-b814-414b-83cd-856d6fef4822}` (`0x414bb814026e516e`, `0x2248ef6f6d85cd83`), PID `0x3` | `DEVPKEY_DeviceInterface_Enabled` | `0003` |
| `0x011550..0x011563` | `.rdata` | 20 B: GUID `{026e516e-b814-414b-83cd-856d6fef4822}` (`0x414bb814026e516e`, `0x2248ef6f6d85cd83`), PID `0x2` | `DEVPKEY_DeviceInterface_FriendlyName` | `0003` |
| `0x692370` | `.text` | code pointer | Stack-expansion callout routine passed to `KeExpandKernelStackAndCallout` | `0007` |
| `0x8edf20` | `PAGE` | code pointer | Default registry indirect-string reader compared against `ctx[+0x208]` | `0003` |
| `0xaffb70` | `PAGE` | UTF-16LE `L"FriendlyName"` | Registry value name queried for PID `2` | `0003` |
| `0xb011a0` | `PAGE` | UTF-16LE `L"Objects"` | BCD store subkey name | `0009` |
| `0xb03fa0` | `PAGE` | UTF-16LE `L"Device Parameters"` | Device-interface subkey name queried for PID `2` | `0003` |
| `0xb041b0` | `PAGE` | UTF-16LE `L"DeviceInstance"` | Registry value name queried for PID `0x100` | `0003` |
| `0xb49800` | `PAGE` | 3 entries, stride `0x10`: `+0x00: *const DEVPROPKEY` | Supported `DEVPROPKEY` descriptor table (`0x140011550`, `0x140011528`, `0x1400114e8`) | `0003` |
| `0xe0ef90` | `.data` | `[u32; >= 88]` (init `[0x12, 0x16, 0x1a, 0x78, ...]`) | Boot-graphics bugcheck font pixel-height table (5 groups of stride `0x15`, first 4 entries scaled) | `0002` |
| `0xe28340` | `.data` | `u64` (init `0`; sub-words at `0xe28340` `u16`/`u32`, `0xe28342` `u16`) | Segment-heap global XOR encoding key (`RtlpHpHeapGlobals.HeapKey`) | `0001` |
| `0xe2eeb8` | `.data` | `u64` (init `0`) | Atomic monotonic partition-mirror sequence counter | `0007` |
| `0xe38d40` | `.data` | `MiPartition` struct address (`MiSystemPartition`) | Address compared by identity against `arg1` | `0007` |
| `0xe3eac0..0xe3ebd0` | `.data` | 18 x `UNICODE_STRING` (16 B each, init `0`) | Resource string descriptors initialized by `0002` (`eac0`, `ead0`, `eae0`, `eaf0`, `eb00`, `eb10`, `eb20`, `eb30`, `eb40`, `eb50`, `eb60`, `eb70`, `eb80`, `eb90`, `eba0`, `ebb0`, `ebc0`, `ebd0`) | `0002` |
| `0xe3ebe0` | `.data` | `u64` (init `0`) | Allocated boot-graphics display region/context handle | `0002` |
| `0xe3ebe8`, `0xe3ebf0`, `0xe3ec00`, `0xe3ec10`, `0xe3ec20` | `.data` | 5 x `*mut u8` (init `0`) | Dynamically allocated string staging buffers when `g_ef0311 != 0` | `0002` |
| `0xe3ebf8`, `0xe3ec08`, `0xe3ec18`, `0xe3ec28` | `.data` | 4 x `u16` (init `0`) | Computed byte sizes for the staging buffers above | `0002` |
| `0xeefe4c` | `.data` | `u8` (init `0`) | Flag set to `1` when bit `25` (`0x02000000`) of `ctx.u32[+0x78]` is set | `0002` |
| `0xef02c0`, `0xef02c8`, `0xef02d0` | `.data` | 3 x `u64` (init `0`) | Display framebuffer pointer (`0xef02c0`), byte size (`0xef02c8`), and offset/flags (`0xef02d0 = 0`) | `0002` |
| `0xef0311` | `.data` | `u8` (init `0`) | Black-screen / new-layout bugcheck mode flag (`0x69e65c() != 0`) | `0002` |
| `0xef0390` | `.data` | `u32` (init `0`) | Boot-graphics state bitmask (bit `22` = `0x400000`, bit `17` = `0x20000`, bit `4` = `0x10`) | `0002` |
| `0xfc5020` | `ALMOSTRO` | `u32` (init `0x6000`) | Kernel stack size (`KeKernelStackSize`), divided by 3 for callout expansion | `0007` |
| `0xfc6af0` | `ALMOSTRO` | `*mut EPROCESS` (init `0`) | `PsInitialSystemProcess` | `0006`, `0007` |
| `0xfd9b90` | `PAGEDATA` | `*mut WnfDispatcher` (init `0`) | Global WNF kernel work-item dispatcher (`+0x08: WORK_QUEUE_ITEM`, `+0x28: u32 state`) | `0006` |

---

## 4. Detailed Function Specifications

---

### `NT-BATCH92-0001` — `sub_14034cf50` (Segment-Heap VS Chunk Free, Coalesce, Decommit, Page-Boundary Split & RB-Tree Insert)

- **Location:** `.text`, RVA `0x34cf50..0x34d93f`, `.pdata = 2543 B`, `nat = 2542 B`, `preserve_rax = 0`, `HAL = [xmm_zero_copy]`
- **Signature (`argc = 6`, `GT4`):**
  ```
  fn sub_14034cf50(
      vs_ctx:    *mut HpVsContext,     // rcx
      tree_ctx:  *mut HpVsTreeCtx,     // rdx (saved to [entry_rsp + 0x10])
      subseg:    *mut HpVsSubsegment,  // r8
      chunk:     *mut HpVsChunkHeader, // r9
      flags:     u32,                  // [entry_rsp + 0x28] (bit 0 tested as u8)
      lock_ctx:  u64,                  // [entry_rsp + 0x30]
  ) -> *mut HpVsSubsegment             // returns subseg if entire subsegment freed, else NULL (0)
  ```
- **Struct Layouts (exact byte offsets and widths):**
  - `HpVsContext` (`vs_ctx`):
    - `+0x03` (`u8`): lock mode/type passed to unlock (`0x34c040`) and relock (`0x2408f0`).
    - `+0x04` (`u8`): bit `0` (`0x01`) enables page-boundary splitting and a second forward coalesce check.
    - `+0x05` (`u8`): bit `0` (`0x01`) suppresses releasing/re-acquiring the lock around decommit (`0x350244`).
    - `+0x06` (`i16`): signed byte offset to shared stats counter (`!= 0` => atomic `lock add i64` at `vs_ctx + sext(off) + 0x20`; `== 0` => non-atomic `add i64` at `vs_ctx + 0x58`).
    - `+0x58` (`i64`): local committed-free-pages counter (updated non-atomically when `vs_ctx.i16[+0x06] == 0`).
  - `HpVsTreeCtx` (`tree_ctx`):
    - `+0x08` (`u64`): lock address passed as `arg1` to `0x2408f0`.
    - `+0x10` (`RTL_RB_TREE`, 16 B): `+0x10` (`u64`) `Root`; `+0x18` (`u64`) `Min` (bit `0` = `Encoded` flag: when `1`, non-zero links are XOR-encoded with their containing slot address: `root ^ (tree_ctx + 0x10)`, `child ^ node`).
  - `HpVsSubsegment` (`subseg`):
    - `+0x10` (`u64`): `CommitBitmap` (bit `p` = 1 iff 4 KiB page `p` from `subseg` is committed).
    - `+0x20` (`u16`): `Size` in 16-byte units of the chunk region starting at `subseg + 0x30`. End address is `subseg + 0x30 + ((Size as u64) << 4)`.
    - `+0x30`: first chunk header.
  - `HpVsChunkHeader` (`chunk`, 16-byte aligned, 32-byte minimum free chunk):
    - `+0x00..+0x08` (`u64`): XOR-encoded header: `decoded = (*(u64*)p) ^ g_e28340 ^ (p as u64)`:
      - bits `0..15` (`+0x00`, `u16`): `MemoryCost` (uncommitted interior pages plus cross-page overhead).
      - bits `16..31` (`+0x02`, `u16`): `UnsafeSize` (chunk size in 16-byte units; byte size = `UnsafeSize << 4`).
      - bits `32..47` (`+0x04`, `u16`): `UnsafePrevSize` (previous chunk size in 16-byte units; `0` at start of subsegment).
      - bits `48..55` (`+0x06`, `u8`): `Allocated` (`0` = free, non-zero = allocated/busy).
      - RB-tree unsigned 32-bit sort key = `decoded as u32` = `(UnsafeSize << 16) | MemoryCost`.
    - `+0x08..+0x20` (`RTL_BALANCED_NODE`, 24 B when free): `+0x08` `Left`, `+0x10` `Right`, `+0x18` `ParentValue`. While decommitting, `+0x08` (`u32`) temporarily holds `((((rel >> 12) ^ (chunk as u32) ^ (g_e28340 as u32)) & 0xff) | 0x200)` with bit `9` cleared upon re-acquiring the lock.

- **Helper Formulas (exact 32/64-bit wrapping semantics):**
  - `update_counter(vs_ctx, delta: i64)`:
    - Let `off = *(i16*)(vs_ctx + 0x06) as i64`.
    - If `off != 0`: `atomic_fetch_add_i64((vs_ctx as i64 + off + 0x20) as *mut i64, delta)`.
    - Else: `*(i64*)(vs_ctx + 0x58) = (*(i64*)(vs_ctx + 0x58)).wrapping_add(delta)`.
  - `interior_page_range(p: u64, subseg: u64, size_bytes: u32) -> (start_off: u32, end_off: u32)`:
    - `start_off = ((p as u32).wrapping_sub(subseg as u32).wrapping_add(0x101f)) & 0xfffff000`.
    - `end_off = (size_bytes.wrapping_sub(subseg as u32).wrapping_add(p as u32)) & 0xfffff000`.
  - `calc_remove_delta(p: u64, subseg: u64) -> i64`:
    - `raw32 = *(u32*)p`, `key_lo32 = *(u32*)(g_e28340)`, `key_w1 = *(u16*)(g_e28342)`.
    - `size_units = (((raw32 ^ (p as u32)) >> 16) ^ (key_w1 as u32))` (`0..=0xffff`); `size_bytes = size_units << 4`.
    - `(start_off, end_off) = interior_page_range(p, subseg, size_bytes)`.
    - `interior_pages = if start_off < end_off { (end_off - start_off) >> 12 } else { 0 }`.
    - `mem_cost = ((p as u32 ^ raw32 ^ key_lo32) & 0xffff) as u32`.
    - `off_in_page = (p & 0xfff) as u64`, `sb = size_bytes as u64`.
    - `span_pages = ((sb + 0xfff + off_in_page) >> 12) as u32`.
    - `base_pages = ((sb + 0xfff) >> 12) as u32`.
    - Return `mem_cost.wrapping_sub(interior_pages).wrapping_sub(span_pages).wrapping_add(base_pages) as i32 as i64`.
  - `committed_mask(subseg: u64, start_off: u32, end_off: u32) -> u64` (called when `start_off < end_off`):
    - `hi_bit = ((end_off.wrapping_sub(1)) as u64) >> 12` (zero-extended 32-bit `end_off - 1`).
    - `lo_bit = start_off >> 12`.
    - `mask = (u64::MAX >> ((63u8.wrapping_sub(hi_bit as u8)) & 63)) & (u64::MAX << ((lo_bit as u8) & 63))`.
    - Return `mask & *(u64*)(subseg + 0x10)`.
  - `insert_chunk_into_tree(vs_ctx, tree_ctx, subseg, p)`:
    - Decode `size_units = ((*(u32*)p ^ (p as u32)) >> 16) ^ (*(u16*)(g_e28342) as u32)` (equivalently for split chunk `r9`: `(*(u16*)(p + 2) ^ ((p as u32) >> 16) ^ *(u16*)(g_e28342)) & 0xffff`); `size_bytes = size_units << 4`.
    - `off_in_page = p & 0xfff`; `sb = size_bytes as u64`.
    - `cross_delta = (((sb + 0xfff + off_in_page) >> 12) - ((sb + 0xfff) >> 12)) as u32`.
    - `(start_off, end_off) = interior_page_range(p, subseg, size_bytes)`.
    - If `start_off < end_off`: `byte_span = end_off - start_off`, `bits = committed_mask(subseg, start_off, end_off)`.
      Else: `byte_span = 0`, `bits = 0`.
    - `committed = bits.count_ones() as u32`.
    - `update_counter(vs_ctx, (committed as i32) as i64)`.
    - `new_mem_cost = ((byte_span >> 12) as u16).wrapping_sub(committed as u16).wrapping_add(cross_delta as u16)`.
    - Store encoded `MemoryCost` at `*(u16*)p = new_mem_cost ^ (p as u16) ^ (*(u16*)(g_e28340))`.
    - Compute sort key `key32 = (p as u32) ^ (*(u32*)p) ^ (*(u32*)(g_e28340))`.
    - Walk RB-tree at `tree = tree_ctx + 0x10`:
      - `encoded = (*(u8*)(tree + 0x08)) & 1`.
      - `raw_root = *(u64*)(tree + 0x00)`.
      - If `raw_root == 0`: `parent = 0`, `is_right = 0`.
      - Else: `cur = if encoded != 0 { tree ^ raw_root } else { raw_root }`. Loop:
        - `node_chunk = cur - 8`.
        - `node_key = (node_chunk as u32) ^ (*(u32*)node_chunk) ^ (*(u32*)(g_e28340))`.
        - If `key32 < node_key` (unsigned):
          - `raw_child = *(u64*)(cur + 0x00)`.
          - `child = if raw_child == 0 { 0 } else if encoded != 0 { raw_child ^ cur } else { raw_child }`.
          - If `child == 0`: `parent = cur`, `is_right = 0`, break.
          - `cur = child`.
        - Else (`key32 >= node_key`):
          - `raw_child = *(u64*)(cur + 0x08)`.
          - `child = if raw_child == 0 { 0 } else if encoded != 0 { raw_child ^ cur } else { raw_child }`.
          - If `child == 0`: `parent = cur`, `is_right = 1`, break.
          - `cur = child`.
    - Call `nb_fast_RtlRbInsertNodeEx(tree, parent, is_right, p + 8)`.

- **Exact Control Flow:**
  1. Set `min_decommit_size: u32 = 0`.
  2. **Outer loop:**
     - Decode `hdr = (*(u64*)chunk) ^ g_e28340 ^ chunk`.
     - `orig_size = ((hdr >> 16) & 0xffff) as u32`, `cur_size = orig_size`, `prev_size = ((hdr >> 32) & 0xffff) as u32`.
     - Mark `chunk` free: `*(u8*)(chunk + 6) = ((g_e28340 >> 48) as u8) ^ ((chunk >> 48) as u8)`.
     - **Backward coalesce:** if `prev_size != 0`, let `prev = chunk - ((prev_size as u64) << 4)`. Decode `prev_hdr = (*(u64*)prev) ^ g_e28340 ^ prev`. If `((prev_hdr >> 48) & 0xff) == 0`:
       - Call `nb_fast_RtlRbRemoveNode(tree_ctx + 0x10, prev + 8)`.
       - `update_counter(vs_ctx, calc_remove_delta(prev, subseg))`.
       - `chunk = prev`; `cur_size = cur_size.wrapping_add(((prev_hdr >> 16) & 0xffff) as u32)`.
     - **Forward coalesce #1:** let `subseg_end = (subseg + 0x30) + ((*(u16*)(subseg + 0x20) as u64) << 4)`, `next = chunk + ((cur_size as u64) << 4)`. If `next < subseg_end`:
       - Decode `next_hdr = (*(u64*)next) ^ g_e28340 ^ next`. If `((next_hdr >> 48) & 0xff) == 0`:
         - Call `nb_fast_RtlRbRemoveNode(tree_ctx + 0x10, next + 8)`.
         - `update_counter(vs_ctx, calc_remove_delta(next, subseg))`.
         - `cur_size = cur_size.wrapping_add(((next_hdr >> 16) & 0xffff) as u32)`.
     - **Forward coalesce #2:** if `(*(u8*)(vs_ctx + 0x04) & 1) != 0`:
       - Recompute `subseg_end = (subseg + 0x30) + ((*(u16*)(subseg + 0x20) as u64) << 4)`, `next2 = chunk + ((cur_size as u64) << 4)`. If `next2 < subseg_end`:
         - Decode `next2_hdr = (*(u64*)next2) ^ g_e28340 ^ next2`. If `((next2_hdr >> 48) & 0xff) == 0`:
           - Call `nb_fast_RtlRbRemoveNode(tree_ctx + 0x10, next2 + 8)`.
           - `update_counter(vs_ctx, calc_remove_delta(next2, subseg))`.
           - `cur_size = cur_size.wrapping_add(((next2_hdr >> 16) & 0xffff) as u32)`.
     - **Update sizes if coalesced:** if `cur_size != orig_size`:
       - `*(u16*)(chunk + 2) = ((chunk >> 16) as u16) ^ (cur_size as u16) ^ (*(u16*)(g_e28342))`.
       - `after = chunk + ((cur_size as u64) << 4)`; `subseg_end = (subseg + 0x30) + ((*(u16*)(subseg + 0x20) as u64) << 4)`.
       - If `after < subseg_end`: `*(u16*)(after + 4) = (cur_size as u16) ^ ((g_e28340 >> 32) as u16) ^ ((after >> 32) as u16)`.
     - **Whole-subsegment free check:** if `cur_size == (*(u16*)(subseg + 0x20) as u32)`:
       - Call `CALL_VA(0x350378, vs_ctx, subseg)` (2 args).
       - Return `subseg`.
     - **Decommit attempt:** if `cur_size > min_decommit_size` (unsigned):
       - Decode `chunk_units = (*(u16*)(chunk + 2)) ^ ((chunk >> 16) as u16) ^ (*(u16*)(g_e28342))`; `size_bytes = (chunk_units as u32) << 4`.
       - `(start_off, end_off) = interior_page_range(chunk, subseg, size_bytes)`.
       - If `start_off < end_off`:
         - `byte_span = end_off - start_off`; `bits = committed_mask(subseg, start_off, end_off)`.
         - If `byte_span >= 0x1000 && bits != 0`:
           - `n_pages = bits.count_ones() as u32`.
           - Proceed if `(flags & 1) != 0` OR `CALL_VA(0x34f18c, vs_ctx, subseg, n_pages) != 0`:
             - Temporarily mark `chunk` allocated: `*(u8*)(chunk + 6) = 1u8 ^ ((g_e28340 >> 48) as u8) ^ ((chunk >> 48) as u8)`.
             - `rel = (chunk as u32).wrapping_sub(subseg as u32)`.
             - `*(u32*)(chunk + 8) = (((rel >> 12) ^ (chunk as u32) ^ (*(u32*)(g_e28340))) & 0xff) | 0x200`.
             - If `(*(u8*)(vs_ctx + 0x05) & 1) == 0`: call `nb_fast_sub_14034c040(*(u8*)(vs_ctx + 0x03) as u32, lock_ctx)` (2 args).
             - Call `nb_fast_sub_140350244(vs_ctx, subseg, bits, n_pages, 0)` (5 args).
             - If `(*(u8*)(vs_ctx + 0x05) & 1) == 0`: call `nb_fast_sub_1402408f0(tree_ctx + 0x08, *(u8*)(vs_ctx + 0x03) as u32, lock_ctx)` (3 args).
             - `*(u32*)(chunk + 8) &= 0xfffffdff`.
             - `min_decommit_size = cur_size`.
             - **Continue outer loop.**
     - **Page-boundary split (if `(*(u8*)(vs_ctx + 0x04) & 1) != 0` and `((chunk + 0x20) & 0xfff) != 0`):**
       - Decode `chunk_units = (*(u16*)(chunk + 2)) ^ ((chunk >> 16) as u16) ^ (*(u16*)(g_e28342))`.
       - `next_page = (chunk.wrapping_add(0x100f)) & !0xfff_u64`.
       - If `next_page.wrapping_sub(chunk) < ((chunk_units as u64) << 4)`:
         - `split = next_page.wrapping_sub(0x20)`.
         - `first_units = (split.wrapping_sub(chunk) as i64) >> 4`.
         - `second_units = (chunk_units as u32).wrapping_sub(first_units as u32)`.
         - Update `*(u16*)(chunk + 2) = ((chunk >> 16) as u16) ^ (*(u16*)(g_e28342)) ^ (first_units as u16)`.
         - Zero 32 bytes at `split[+0x00..+0x20]` (`4 x u64 = 0`).
         - Write `*(u16*)(split + 2) = second_units as u16`, `*(u16*)(split + 4) = first_units as u16`.
         - Encode header: `*(u64*)split = (*(u64*)split) ^ split ^ g_e28340`.
         - `after_split = split + ((second_units as u64) << 4)`; `subseg_end = subseg + (((*(u16*)(subseg + 0x20) as u64) + 3) << 4)`.
         - If `after_split < subseg_end`: `*(u16*)(after_split + 4) = (second_units as u16) ^ ((after_split >> 32) as u16) ^ ((g_e28340 >> 32) as u16)`.
         - `insert_chunk_into_tree(vs_ctx, tree_ctx, subseg, split)`.
     - **Final insert:** `insert_chunk_into_tree(vs_ctx, tree_ctx, subseg, chunk)`.
     - Return `0` (`NULL`).

- **Quirks:**
  - `QUIRK-BATCH92-0001`: When `vs_ctx.i16[+0x06] == 0`, the counter at `vs_ctx + 0x58` is updated with a **non-atomic** 64-bit `add`, whereas when non-zero, `vs_ctx + sext(off) + 0x20` is updated atomically (`lock add`).
  - `QUIRK-BATCH92-0002`: If `0x34f18c` returns `0`, `min_decommit_size` is NOT updated and the function falls directly into split + insert.

- **Concrete Test Vectors:**
  1. **Single chunk, declined decommit:** `g_e28340 = 0x1122334455667788`, `subseg = 0x1_00010000` (`Size = 0x400`, `CommitBitmap = 0b10`), `vs_ctx = { +0x04=0, +0x05=1, +0x06=0, +0x58=10 }`, `chunk = 0x1_00010fe0`, encoded header `0x1123334554657868` (`MemoryCost=0, UnsafeSize=0x102, UnsafePrevSize=0, Allocated=1`), next chunk at `0x1_00012000` allocated, `flags = 0`, `0x34f18c -> 0`.
     - Result: `start_off=0x1000, end_off=0x2000, bits=0b10, committed=1, cross_delta=0, new_mem_cost=0`; `vs_ctx[+0x58]` becomes `11`; `chunk[+0x06] = 0x22`; `chunk[+0x00] = 0x7868`; RB sort key `0x01020000`; returns `0`.
  2. **Forced decommit (`flags = 1`) + second pass:** Same inputs as #1 except `flags = 1`, `0x350244` clears bit `1` of `CommitBitmap` (`0b10 -> 0`).
     - Pass 1 writes `chunk[+0x06] = 0x23`, `chunk.u32[+0x08] = 0x268`, calls `0x350244(vs_ctx, subseg, 2, 1, 0)`, clears bit 9 -> `0x68`, sets `min_decommit_size = 0x102`, loops.
     - Pass 2 skips decommit (`0x102 <= 0x102`), computes `committed = 0`, `new_mem_cost = 1`, `vs_ctx[+0x58]` stays `10`, `chunk[+0x00] = 0x7869`, RB sort key `0x01020001`, returns `0`.
  3. **Whole subsegment free:** `chunk = subseg + 0x30`, `UnsafeSize = 0x400 == subseg.u16[+0x20]`, `UnsafePrevSize = 0` -> calls `0x350378(vs_ctx, subseg)` and returns `subseg`.

---

### `NT-BATCH92-0002` — `sub_140c7ec24` (Boot-Graphics BugCheck Display & Resource String Initializer)

- **Location:** `INIT`, RVA `0xc7ec24..0xc7f1f3`, `.pdata = 1487 B`, `nat = 1486 B`, `preserve_rax = 0`, `HAL = [xmm_zero_copy]`
- **Signature (`argc = 2`):**
  ```
  fn sub_140c7ec24(
      ctx:    *const BgpInitCtx, // rcx (+0x78: u32 flags)
      param2: u32,               // edx (0xFFFFFFFF => early exit)
  ) -> i32                       // ALWAYS returns 0 (STATUS_SUCCESS)
  ```
- **Struct Layouts:**
  - `BgpInitCtx` (`ctx`):
    - `+0x78` (`u32`): boot/display flags:
      - bit `22` (`0x00400000`): disable bugcheck graphics init (sets bit `22` in `g_ef0390` and returns `0`).
      - bit `25` (`0x02000000`): sets `*(u8*)(g_eefe4c) = 1`.
      - bit `28` (`0x10000000`): selects Insider green background color (`0xFF246F24`).
  - Stack structs passed to callees:
    - `pair: [u32; 2]` (8 B, zero-initialized; passed as `arg4` to `0xc7ddac`; `pair[1]` copied into `region_dims[1]`).
    - `region_dims: [u32; 3]` (12 B, zero-initialized; `[0] = buf_info.u32[2]`, `[1] = pair[1]`, `[2] = 0`; passed as `arg2` to `0xbbe860`).
    - `buf_info: [u64; 2]` (16 B, zero-initialized; out-param of `0x69d8b0`; `+0x00` = `u64` framebuffer byte size, `+0x08` = `u32` passed in `region_dims[0]`).
    - `display_cfg` (24 B, zero-initialized; passed as `arg1` to `0x69d8b0` and `0xbbe860`):
      - `+0x00` (`u32`): ARGB background color.
      - `+0x04` (`u32`): `0xFFFFFFFF`.
      - `+0x08` (`u64`): `out_font` (passed as `arg6` to `0xc7ddac`).
      - `+0x10` (`u32`): `out_size` (passed as `arg5` to `0xc7ddac`).
      - `+0x14` (`u32`): explicitly cleared to `0` before calling `0x69d8b0`.
- **Exact Control Flow:**
  1. Call `0x69e65c()` (0 explicit args; note MSVC leaves `rcx`/`rdx` undisturbed at the call site). Set `*(u8*)(g_ef0311) = if ret != 0 { 1 } else { 0 }`.
  2. Read `flags = *(u32*)(ctx + 0x78)`.
     - If `(flags & 0x00400000) != 0`: `*(u32*)(g_ef0390) |= 0x00400000`; return `0`.
     - If `(flags & 0x02000000) != 0`: `*(u8*)(g_eefe4c) = 1`.
  3. Zero locals `str1a = 0`, `str1b = 0`, `str2 = 0`. If `param2 == 0xFFFFFFFF`: return `0`.
  4. Load 5 resource strings in exact order via `p = CALL_VA(0xc7ea64, id)` then `nb_fast_RtlInitUnicodeString(&dst, p)`:
     - `0xc1008001 -> g_e3eac0`, `0xc1008008 -> g_e3eae0`, `0x41008009 -> g_e3eaf0`, `0x41008010 -> g_e3eb00`, `0x41008011 -> g_e3eb10`.
  5. If `*(u8*)(g_ef0311) != 0`:
     - `max_len = max_u16(*(u16*)(g_e3eb10), *(u16*)(g_e3eaf0), *(u16*)(g_e3eb00))`.
     - Checked `u16` adds via `CALL_VA(0x475680, a, b, &out)` (MUST pass explicit 3rd arg `&out` on every call; negative `NTSTATUS` jumps to `cleanup_allocs`):
       - `0x475680(*(u16*)(g_e3eac0), max_len, &g_e3ec28)`; `0x475680(*(u16*)(g_e3ec28), 4, &g_e3ec28)`.
     - `p = CALL_VA(0x4719ac, *(u16*)(g_e3ec28) as u64)`; `*(u64*)(g_e3ec20) = p`; if `p == 0` -> goto `cleanup_allocs`.
  6. Load 8 more resource strings in exact order via `0xc7ea64` + `RtlInitUnicodeString`:
     - `0xc1008003 -> g_e3ead0`, `0x41008014 -> g_e3eb60`, `0x41008015 -> g_e3eb70`, `0x41008016 -> g_e3eb80`, `0x41008018 -> g_e3eb90`, `0x41008017 -> g_e3eba0`, `0x41008019 -> g_e3ebb0`, `0x41008020 -> g_e3ebc0`.
  7. If `*(u8*)(g_ef0311) != 0`:
     - `0x475680(*(u16*)(g_e3ebb0), *(u16*)(g_e3ebc0), &g_e3ec18)` (< 0 -> `cleanup_allocs`).
     - `0x475680(*(u16*)(g_e3ec18), 4, &g_e3ec18)` (< 0 -> `cleanup_allocs`).
     - `p = 0x4719ac(*(u16*)(g_e3ec18) as u64)`; `*(u64*)(g_e3ec10) = p`; if `p == 0` -> `cleanup_allocs`.
  8. Load `0x41008021 -> g_e3ebd0` via `0xc7ea64` + `RtlInitUnicodeString`.
  9. Call `st = CALL_VA(0x69d970, 0xc1008012, &str1a, &str2)`; if `st < 0` -> goto `cleanup_strs`.
     - `RtlInitUnicodeString(&g_e3eb20, str1a)`; `RtlInitUnicodeString(&g_e3eb30, str2)`.
  10. Call `st = CALL_VA(0x69d970, 0xc1008013, &str1b, &str2)`; capture `str1b` before checking `st < 0` (so `cleanup_strs` frees it if non-null even on failure). If `st < 0` -> goto `cleanup_strs`.
      - `RtlInitUnicodeString(&g_e3eb40, str1b)`; `RtlInitUnicodeString(&g_e3eb50, str2)`.
  11. If `*(u8*)(g_ef0311) != 0`:
      - `0x475680(*(u16*)(g_e3eb20), *(u16*)(g_e3eb30), &g_e3ebf8)` (< 0 -> `cleanup_strs`).
      - `0x475680(*(u16*)(g_e3ebf8), *(u16*)(g_e3eb40), &g_e3ebf8)` (< 0 -> `cleanup_strs`).
      - `0x475680(*(u16*)(g_e3ebf8), *(u16*)(g_e3eb50), &g_e3ebf8)` (< 0 -> `cleanup_strs`).
      - `0x475680(*(u16*)(g_e3ebf8), 8, &g_e3ebf8)` (< 0 -> `cleanup_strs`).
      - `p = 0x4719ac(*(u16*)(g_e3ebf8) as u64)`; `*(u64*)(g_e3ebf0) = p`; if `p == 0` -> `cleanup_strs`.
      - `p = 0x4719ac(0x400)`; `*(u64*)(g_e3ebe8) = p`; if `p == 0` -> `cleanup_strs`.
      - `0x475680(*(u16*)(g_e3eb60), 4, &g_e3ec08)` (< 0 -> `cleanup_strs`).
      - `0x475680(*(u16*)(g_e3ec08), 0x100, &g_e3ec08)` (< 0 -> `cleanup_strs`).
      - `p = 0x4719ac(*(u16*)(g_e3ec08) as u64)`; `*(u64*)(g_e3ec00) = p`; if `p == 0` -> `cleanup_strs`.
  12. Call `p = CALL_VA(0xc7ea64, 0x41008006)`. If `*(u16*)p == 0x0030` (`L'0'`): `*(u32*)(g_ef0390) |= 0x00020000` (bit 17).
  13. Set `display_cfg.u32[0]`:
      - If `(*(u32*)(ctx + 0x78) & 0x10000000) != 0`: `0xFF246F24` (green).
      - Else if `*(u8*)(g_ef0311) != 0`: `0xFF000000` (black; computed as `(0xFF003D92_u32).wrapping_add(0xFFFFC26E)`).
      - Else: `0xFF003D92` (blue).
      - Set `display_cfg.u32[1] = 0xFFFFFFFF`.
  14. Scale 20 entries in `g_e0ef90`: for `i` in `{0, 21, 42, 63, 84}` (`step = 0x15`, `< 0x69`) and `j` in `0..4`:
      - `idx = i + j`.
      - Call `st = nb_fast_sub_140c7ddac(g_e0ef90[idx], 0, 0, &pair, &display_cfg.u32[4], &display_cfg.u64[1])` (`argc = 6`, per `NT-BATCH89-0022`).
      - If `st < 0` -> goto `cleanup_strs`.
      - `g_e0ef90[idx] = display_cfg.u32[4]`.
  15. Set `display_cfg.u32[5] = 0`.
      - Call `st = CALL_VA(0x69d8b0, &display_cfg, &buf_info)`; if `st < 0` -> `cleanup_strs`.
      - `fb_size = buf_info[0]`; `fb = CALL_VA(0x4719ac, fb_size)`; if `fb == 0` -> `cleanup_strs`.
      - Write `*(u64*)(g_ef02d0) = 0`, `*(u64*)(g_ef02c0) = fb`, `*(u64*)(g_ef02c8) = fb_size`.
      - Write `region_dims[0] = (buf_info[1] as u32)`, `region_dims[1] = pair[1]` (`region_dims[2]` remains `0`).
      - `h = CALL_VA(0xbbe860, &display_cfg, &region_dims, 3)`; `*(u64*)(g_e3ebe0) = h`; if `h == 0` -> `cleanup_strs`.
      - `*(u32*)(g_ef0390) |= 0x10`; return `0`.
  16. **Error Cleanup:**
      - `cleanup_strs`: if `str1a != 0` call `0x4718f0(str1a)`; if `str1b != 0` call `0x4718f0(str1b)`.
      - `cleanup_allocs`: if `*(u8*)(g_ef0311) != 0`, free non-null pointers in order `g_e3ec10`, `g_e3ebf0`, `g_e3ebe8`, `g_e3ec00` via `0x4718f0`. If `*(u64*)(g_e3ebe0) != 0`, call `0xbbe834(*(u64*)(g_e3ebe0))`.
      - Return `0`.
- **Quirks:**
  - `QUIRK-BATCH92-0003`: Error cleanup intentionally does NOT free `g_e3ec20` or `g_ef02c0` and does NOT zero freed global pointer slots; the function always returns `0` (`STATUS_SUCCESS`) regardless of failure (callers observe bit `0x10` of `g_ef0390`).
  - `QUIRK-BATCH92-0004`: LTCG elides reloading `r8` between consecutive calls to `0x475680`; clean-room code must pass `&g_e3ec28`/`&g_e3ec18`/`&g_e3ebf8`/`&g_e3ec08` explicitly on every call.
- **Concrete Test Vectors:**
  1. `ctx.u32[+0x78] = 0x00400000`, `0x69e65c() = 1` -> `g_ef0311 = 1`, `g_ef0390 |= 0x00400000`, returns `0`, 0 calls to `0xc7ea64`.
  2. `ctx.u32[+0x78] = 0x02000000`, `param2 = 0xFFFFFFFF`, `0x69e65c() = 0` -> `g_ef0311 = 0`, `g_eefe4c = 1`, returns `0`, 0 calls to `0xc7ea64`.
  3. Color selection: `flags = 0x10000000 -> 0xFF246F24`; `flags = 0, g_ef0311 = 1 -> 0xFF000000`; `flags = 0, g_ef0311 = 0 -> 0xFF003D92`.
  4. Font-table scaling indices: exactly `{0,1,2,3, 21,22,23,24, 42,43,44,45, 63,64,65,66, 84,85,86,87}` are updated in `g_e0ef90`.

---

### `NT-BATCH92-0003` — `sub_1408f3dcc` (PnP Device-Interface Property Query)

- **Location:** `PAGE`, RVA `0x8f3dcc..0x8f4266`, `.pdata = 1178 B`, `nat = 1177 B`, `preserve_rax = 0`, `HAL = [xmm_zero_copy]`
- **Signature (`argc = 8`, `GT4`):**
  ```
  fn sub_1408f3dcc(
      ctx:           *mut PnpCtx,      // rcx
      iface_name:    *const u16,       // rdx (saved to [entry_rsp + 0x10])
      existing_hkey: u64,              // r8  (optional registry handle)
      prop_key:      *const DEVPROPKEY,// r9  (+0x00: [u64; 2] GUID, +0x10: u32 PID)
      out_prop_type: *mut u32,         // [entry_rsp + 0x28]
      buf:           *mut u8,          // [entry_rsp + 0x30] (optional)
      buf_size:      u32,              // [entry_rsp + 0x38]
      out_req_size:  *mut u32,         // [entry_rsp + 0x40]
  ) -> i32                             // NTSTATUS
  ```
- **Struct Layouts:**
  - `PnpCtx` (`ctx`):
    - `+0xe0` (`*const TxHolder`, optional): if `ctx != NULL` and `ctx[+0xe0] != NULL`, `tx_param = *(u64*)(ctx[+0xe0] + 0x08)`, else `0`.
    - `+0x120` (`u64`, optional fn ptr): 4-arg callback `(ctx, &ustr: *const UNICODE_STRING, &enabled_out: *mut u8, 0) -> i32` (invoked via `_guard_dispatch_icall` `0x6b77f0`).
    - `+0x208` (`u64`, optional fn ptr): 7-arg callback `(ctx, hkey, L"FriendlyName", &reg_type, eff_buf, &io_size, &is_indirect) -> i32` (invoked directly at `0x8edf20` if NULL or equal to `image_base + 0x8edf20`, else via `_guard_dispatch_icall` `0x6b77f0`).
  - `DEVPROPKEY` (`prop_key`, 20 B): `+0x00..+0x10` 16-byte GUID, `+0x10` (`u32`) property ID.
- **Exact Control Flow:**
  1. Zero `*out_prop_type = 0`, `*out_req_size = 0`, `opened_hkey = 0`, `dev_hkey = 0`, `params_hkey = 0`, `reg_type = 0`, `io_size = 0`, `enabled_flag = 0`, `is_indirect = 0`, `status = 0`.
  2. Normalize `(buf, buf_size)`:
     - If `buf == NULL`: `eff_buf = NULL`, `eff_size = 0`.
     - Else: `eff_size = buf_size`; if `eff_size == 0` then `eff_buf = NULL` else `eff_buf = buf`.
  3. **Supported-key table check:** read `pid = *(u32*)(prop_key + 0x10)`. If `pid < 2`: return `0xC0000230`.
     - Scan `i = 0..3` at `entry = (image_base + 0xb49800) + i * 0x10`, `cand = *(u64*)entry`: match iff `pid == *(u32*)(cand + 0x10)` and 16-byte GUID equals `cand[+0x00..+0x10]`. If none match: return `0xC0000230`.
  4. **Open interface key if needed:** if `existing_hkey == 0`:
     - Call `status = CALL_VA(0x8f2f04, ctx, iface_name, 0x30, 0 /*arg4 unused*/, 1u32, 0u8, &opened_hkey, 0u64)` (8 args).
     - If `status < 0` -> goto `epilogue_close`.
  5. **Dispatch on `pid = *(u32*)(prop_key + 0x10)`:**
     - **`pid == 3` (`DEVPKEY_DeviceInterface_Enabled`):**
       - Verify 16-byte GUID equals `0x11528` (`0x414bb814026e516e`, `0x2248ef6f6d85cd83`); mismatch -> `status = 0xC0000230`, goto `epilogue_close`.
       - Write `*out_req_size = 1`, `*out_prop_type = 0x11` (`DEVPROP_TYPE_BOOLEAN`).
       - If `eff_size < 1` -> `status = 0xC0000023` (`STATUS_BUFFER_TOO_SMALL`), goto `epilogue_close`.
       - Zero 16-byte `ustr`, call `status = nb_fast_RtlInitUnicodeStringEx(&ustr, iface_name)`.
       - If `status >= 0`:
         - `fn_ptr = *(u64*)(ctx + 0x120)`.
         - If `fn_ptr == 0`: `status = 0xC0000002` (`STATUS_NOT_IMPLEMENTED`).
         - Else: `status = call_va4(fn_ptr, ctx, &ustr, &enabled_flag, 0)`.
       - If `status >= 0`: `*eff_buf = if enabled_flag != 0 { 0xFF } else { 0x00 }`.
       - Goto `epilogue_close`.
     - **`pid == 2` (`DEVPKEY_DeviceInterface_FriendlyName`):**
       - Verify 16-byte GUID equals `0x11550`; mismatch -> `status = 0xC0000230`, goto `epilogue_close`.
       - `base_hkey = if existing_hkey != 0 { existing_hkey } else { opened_hkey }`.
       - `tx_param = if ctx != 0 && *(u64*)(ctx + 0xe0) != 0 { *(u64*)(*(u64*)(ctx + 0xe0) + 0x08) } else { 0 }`.
       - Call `st = CALL_VA(0x8ef520, base_hkey, image_base + 0xb03fa0 /*L"Device Parameters"*/, 0u32, 1u32, &params_hkey, tx_param)` (6 args).
       - If `st == 0xC0000034 || st == 0xC000017C`: `status = 0xC0000225` (`STATUS_NOT_FOUND`), goto `epilogue_close`.
       - If `st < 0`: `status = st`, goto `epilogue_close`.
       - `io_size = eff_size`; `fn_ptr = *(u64*)(ctx + 0x208)`.
       - `target = if fn_ptr == 0 || fn_ptr == image_base + 0x8edf20 { image_base + 0x8edf20 } else { fn_ptr }`.
       - Call `st = call_va7(target, ctx, params_hkey, image_base + 0xaffb70 /*L"FriendlyName"*/, &reg_type, eff_buf, &io_size, &is_indirect)` (7 args).
       - Call `ZwClose(params_hkey)` (`0x6a9ff0`).
       - If `st == 0xC0000034 || st == 0xC000017C`: `status = 0xC0000225`, goto `epilogue_close`.
       - If `st != 0 && st != 0xC0000023`: `status = st`, goto `epilogue_close`.
       - Write `*out_req_size = io_size`, `*out_prop_type = 0x12` (`DEVPROP_TYPE_STRING`).
       - If `st != 0 || eff_size == 0`: `status = 0xC0000023`.
       - **Unconditionally (even when `status == 0xC0000023`):** if `is_indirect != 0`, overwrite `*out_prop_type = 0x19` (`DEVPROP_TYPE_STRING_INDIRECT`).
       - Goto `epilogue_close`.
     - **`pid == 0x100` (`DEVPKEY_Device_InstanceId`):**
       - Verify 16-byte GUID equals `0x114e8`; mismatch -> `status = 0xC0000230`, goto `epilogue_close`.
       - Call `status = CALL_VA(0x8f2f04, ctx, iface_name, 0x31, 0 /*arg4 unused*/, 1u32, 0u8, &dev_hkey, 0u64)` (8 args).
       - If `status < 0` -> goto `epilogue_close`.
       - `io_size = eff_size`.
       - Call `st = CALL_VA(0x98e86c, ctx, dev_hkey, image_base + 0xb041b0 /*L"DeviceInstance"*/, &reg_type, eff_buf, &io_size)` (6 args; see LTCG quirk below).
       - Call `ZwClose(dev_hkey)`.
       - If `st == 0xC0000034 || st == 0xC000017C`: `status = 0xC0000225`, goto `epilogue_close`.
       - If `st != 0 && st != 0xC0000023`: `status = st`, goto `epilogue_close`.
       - Write `*out_req_size = io_size`, `*out_prop_type = 0x12`.
       - If `st != 0 || eff_size == 0`: `status = 0xC0000023`.
       - Goto `epilogue_close`.
     - **Any other `pid`:** `status = 0xC0000230`, goto `epilogue_close`.
  6. **`epilogue_close`:** if `opened_hkey != 0`, call `ZwClose(opened_hkey)`. Return `status`.
- **Quirks:**
  - `QUIRK-BATCH92-0005`: Before calling `0x98e86c` in the `pid == 0x100` branch, MSVC LTCG omits reloading `rcx = ctx` because `0x8f2f04` had `rcx = ctx` and did not clobber it (or `0x98e86c` ignores `rcx`). Clean-room code should pass `rcx = ctx`.
  - `QUIRK-BATCH92-0006`: `0x8f2f04`'s 4th argument (`r9`) is unused by the callee (LTCG leaves a stale pointer from the `0xb49800` scan in `r9`). Passing `0` is safe.
  - `QUIRK-BATCH92-0007`: On `pid == 2` and `pid == 0x100`, if the value query returns `0` (`STATUS_SUCCESS`) while `eff_size == 0` (e.g., empty string or `buf == NULL`), the function overrides the return status to `0xC0000023` (`STATUS_BUFFER_TOO_SMALL`). On `pid == 2`, `is_indirect != 0` upgrades `*out_prop_type` to `0x19` even when returning `0xC0000023`.
- **Concrete Test Vectors:**
  1. `prop_key.pid = 1` -> `*out_prop_type = 0, *out_req_size = 0`, returns `0xC0000230`.
  2. `pid = 3` (matching `0x11528`), `existing_hkey = 1`, `buf != NULL, buf_size = 1`, `ctx[+0x120]` writes `enabled_flag = 1`, returns `0` -> `*out_req_size = 1, *out_prop_type = 0x11, *buf = 0xFF`, returns `0`.
  3. `pid = 3`, `buf != NULL, buf_size = 0` -> normalized `eff_size = 0`, `*out_req_size = 1, *out_prop_type = 0x11`, returns `0xC0000023`.
  4. `pid = 2` (matching `0x11550`), `0x8edf20` returns `0xC0000023` with `io_size = 26, is_indirect = 1` -> `*out_req_size = 26, *out_prop_type = 0x19`, returns `0xC0000023`.
  5. `pid = 0x100` (matching `0x114e8`), `0x98e86c` returns `0xC0000034` -> closes `dev_hkey`, returns `0xC0000225`.

---

### `NT-BATCH92-0004` — `sub_14060e69c` (21-Field Telemetry Event Data Descriptor Packer)

- **Location:** `.text`, RVA `0x60e69c..0x60eaac`, `.pdata = 1040 B`, `nat = 1039 B`, `preserve_rax = 0`, `HAL = []`
- **Signature (`argc = 2`):**
  ```
  fn sub_14060e69c(
      obj:    *const TelemetrySource, // rcx
      writer: *mut EventDataWriter,   // rdx
  ) -> ()                             // void
  ```
- **Struct Layouts:**
  - `EventDataWriter` (`writer`):
    - `+0x00` (`*mut EventDataDesc`): array of 16-byte descriptors (`+0x00: u64 ptr`, `+0x08: u64 byte_len`).
    - `+0x08` (`*mut u8`): linear staging buffer.
    - `+0x10` (`u32`): descriptor count (incremented by `21` total).
    - `+0x18` (`u32`): byte offset into staging buffer (incremented by `96` = `0x60` bytes total).
  - `TelemetrySource` (`obj`) accessed offsets:
    - `+0x10` (`u32`), `+0x50` (embedded struct passed to `0x42d2b0`), `+0x58` (`u32`), `+0x358` (`u32`), `+0x3a8` (`u32`), `+0x60c` (`u32`), `+0x960` (embedded struct passed to `0x42d2b0`), `+0xcb8` (`u32`), `+0x12f8` (`u32`), `+0x1a90` (`u16`), `+0x1a94` (`u8`), `+0x1b60` (`u32`), `+0x1b70` (`*const SubObj` with `+0x18: u64`, dereferenced only when `u8[obj + 0x1a94] == 1`), `+0x1d90` (`*const P1` -> `*(u64*)(P1 + 0x830)` -> `*(u64*)P2` -> `*(u16*)P3`).
- **Append Primitive (`emit(writer, width, val)`):**
  - `dst = writer.buf + (writer.buf_offset as u64)`.
  - Write `val` of `width` bytes (`2`, `4`, or `8`) at `dst`.
  - `desc = writer.descs + ((writer.desc_count as u64) << 4)`; write `desc.ptr = dst`, `desc.byte_len = width as u64`.
  - `writer.desc_count = writer.desc_count.wrapping_add(1)`; `writer.buf_offset = writer.buf_offset.wrapping_add(width)`.
- **Exact Sequence of 21 Emitted Descriptors (96 B total):**
  First zero four `u32` locals `out_a1 = 0, out_a2 = 0, out_b1 = 0, out_b2 = 0`.

  | # | Buf Delta | Width | Value Formula (Exact Wrapping Semantics) |
  |---:|---:|---:|---|
  | 0 | `+0x00` | 8 B | `obj as u64` |
  | 1 | `+0x08` | 8 B | `if *(u8*)(obj + 0x1a94) == 1 { *(u64*)(*(u64*)(obj + 0x1b70) + 0x18) } else { 0 }` |
  | 2 | `+0x10` | 8 B | `(obj + 0x50) as u64` |
  | 3 | `+0x18` | 8 B | `(obj + 0x960) as u64` |
  | 4 | `+0x20` | 4 B | `*(u32*)(obj + 0x1b60)` (guarded: skipped if `obj + 0x1b60 == 0`) |
  | 5 | `+0x24` | 4 B | `(*(u32*)(obj + 0x3a8)).wrapping_add(*(u32*)(obj + 0xcb8))` |
  | 6 | `+0x28` | 4 B | `0x00001000` (constant `4096`) |
  | 7 | `+0x2c` | 4 B | `*(u32*)(obj + 0x10)` (guarded: skipped if `obj + 0x10 == 0`) |
  | 8 | `+0x30` | 4 B | `(*(u32*)(obj + 0x12f8)) << 3` |
  | 9 | `+0x34` | 2 B | `(*(u8*)(obj + 0x1a94)) as u16` |
  | 10 | `+0x36` | 2 B | `*(u16*)(obj + 0x1a90)` (guarded: skipped if `obj + 0x1a90 == 0`) |
  | 11 | `+0x38` | 4 B | `*(u32*)(obj + 0x58)` (guarded: skipped if `obj + 0x58 == 0`) |
  | — | — | — | Call `CALL_VA(0x42d2b0, obj + 0x50, &out_a1, &out_a2)` and `CALL_VA(0x42d2b0, obj + 0x960, &out_b1, &out_b2)` |
  | 12 | `+0x3c` | 4 B | `out_a1.wrapping_add(out_b1)` |
  | 13 | `+0x40` | 4 B | `out_a2.wrapping_add(out_b2)` |
  | 14 | `+0x44` | 4 B | `*(u32*)(obj + 0x358)` |
  | 15 | `+0x48` | 4 B | `*(u32*)(obj + 0xcb8)` (guarded: skipped if `obj + 0xcb8 == 0`) |
  | 16 | `+0x4c` | 4 B | `out_b1` |
  | 17 | `+0x50` | 4 B | `out_b2` |
  | 18 | `+0x54` | 4 B | `*(u32*)(obj + 0x60c)` (guarded: skipped if `obj + 0x60c == 0`) |
  | — | — | — | Call `v19 = CALL_VA(0x60ef5c, obj) as u32` |
  | 19 | `+0x58` | 4 B | `v19` |
  | 20 | `+0x5c` | 4 B | `(*(u16*)(*(u64*)(*(u64*)(*(u64*)(obj + 0x1d90) + 0x830)))) as u32` |

- **Quirks:**
  - `QUIRK-BATCH92-0008`: Items #4, #7, #10, #11, #15, #18 originate from a nullable-pointer helper inlined by MSVC, leaving a `if ptr != 0 { *dst = *ptr; }` guard on `&obj->field` (for valid non-wrapping pointers always true; if `0`, the staging slot is not written though the descriptor is still emitted).
- **Concrete Test Vector:**
  - `writer = { descs, buf, desc_count = 0, buf_offset = 0 }`, `obj` with `+0x1a94 = 1`, `*(obj+0x1b70)+0x18 = 0xCAFE`, `+0x1b60 = 5`, `+0x3a8 = 10`, `+0xcb8 = 20`, `+0x10 = 7`, `+0x12f8 = 9`, `+0x1a90 = 0x1234`, `+0x58 = 33`, `+0x358 = 44`, `+0x60c = 55`, `0x42d2b0` writing `(100, 200)` then `(3, 4)`, `0x60ef5c -> 999`, `***(obj+0x1d90)+0x830 = 0x4321`.
  - Outputs: `writer.desc_count == 21`, `writer.buf_offset == 0x60` (96); `buf[+0x08] = 0xCAFE`, `buf[+0x24] = 30`, `buf[+0x28] = 0x1000`, `buf[+0x30] = 72`, `buf[+0x34] = 1`, `buf[+0x36] = 0x1234`, `buf[+0x3c] = 103`, `buf[+0x40] = 204`, `buf[+0x4c] = 3`, `buf[+0x50] = 4`, `buf[+0x58] = 999`, `buf[+0x5c] = 0x4321`.

---

### `NT-BATCH92-0005` — `sub_140895018` (WNF Name-Instance Deletion & Subscription Teardown)

- **Location:** `PAGE`, RVA `0x895018..0x8953b4`, `.pdata = 924 B`, `nat = 923 B`, `preserve_rax = 0`, `HAL = [fastfail]`
- **Signature (`argc = 3`):**
  ```
  fn sub_140895018(
      scope:            *mut WnfScopeInstance, // rcx
      name_instance:    *mut WnfNameInstance,  // rdx
      remove_from_tree: u8,                    // r8b (boolean)
  ) -> u8                                      // 1 if deleted, 0 if already unlinked
  ```
- **Struct Layouts:**
  - `WnfScopeInstance` (`scope`):
    - `+0x30` (`u64`): `ScopeLock` (AB-pushlock).
    - `+0x38` (`RTL_AVL_TREE`): `NameSet` root pointer.
  - `WnfNameInstance` (`ni`):
    - `+0x08` (`u64`): `RunRef` (`EX_RUNDOWN_REF`).
    - `+0x10` (`RTL_BALANCED_NODE`, 24 B): `TreeLinks` in `scope.NameSet`.
    - `+0x30` (`*mut WnfScopeInstance`): `ScopeInstance` back-pointer (`0` indicates already deleted).
    - `+0x48` (`*mut u8`): `SecurityDescriptor`.
    - `+0x70` (`u64`): `SubscriptionLock` (AB-pushlock).
    - `+0x78` (`LIST_ENTRY`, 16 B): `SubscriptionsListHead` (`+0x78` Flink, `+0x80` Blink). Nodes are embedded at `sub + 0x38`.
    - `+0x88` (`LIST_ENTRY`, 16 B): `TemporaryNameListEntry` (`+0x88` Flink, `+0x90` Blink).
    - `+0x98` (`*mut EPROCESS`): `CreatorProcess` (optional; `*(u64*)(proc + 0x5e8)` = `WnfProcessContext`, lock at `+0x38`).
  - `WnfSubscription` (`sub = entry - 0x38`):
    - `+0x00` (`entry - 0x38`, `u64`): `RunRef` (`EX_RUNDOWN_REF`).
    - `+0x20` (`entry - 0x18`, `*mut EPROCESS`): `Process` (`*(u64*)(proc + 0x5e8) + 0x50` = process subscription AB-pushlock).
    - `+0x28` (`entry - 0x10`, `*mut WnfNameInstance`): `NameInstance` back-pointer.
    - `+0x38` (`entry + 0x00`, `LIST_ENTRY`): `NamesTableEntry`.
- **Exact Control Flow:**
  1. `ab_pushlock_acquire_excl(scope + 0x30)`.
  2. If `*(u64*)(ni + 0x30) == 0`:
     - `ab_pushlock_release_excl(scope + 0x30)`.
     - Return `0`.
  3. `ab_pushlock_acquire_excl(ni + 0x70)`.
  4. If `remove_from_tree != 0`: call `nb_fast_RtlAvlRemoveNode(scope + 0x38, ni + 0x10)`.
  5. Write `*(u64*)(ni + 0x30) = 0`.
  6. `ab_pushlock_release_excl(ni + 0x70)`; `ab_pushlock_release_excl(scope + 0x30)`.
  7. `ab_pushlock_acquire_excl(ni + 0x70)`.
  8. **Drain subscriptions:** let `head = ni + 0x78`. Loop while `(entry = *(u64*)head) != head`:
     - Call `nb_fast_ExfAcquireRundownProtection(entry - 0x38)` (return value ignored).
     - `proc = *(u64*)(entry - 0x18)`.
     - `ab_pushlock_release_excl(ni + 0x70)`.
     - `proc_lock = *(u64*)(proc + 0x5e8) + 0x50`.
     - `ab_pushlock_acquire_excl(proc_lock)`.
     - `ab_pushlock_acquire_excl(ni + 0x70)`.
     - If `*(u64*)(entry - 0x10) != 0`:
       - `list_unlink(entry)` (triggers `__fastfail(3)` on corrupt Flink/Blink).
       - Write `*(u64*)(entry - 0x10) = 0`.
     - `ab_pushlock_release_excl(proc_lock)`.
     - Call `nb_fast_ExfReleaseRundownProtection(entry - 0x38)`.
     - (Loop continues with `ni + 0x70` still held.)
  9. `ab_pushlock_release_excl(ni + 0x70)`.
  10. If `(creator = *(u64*)(ni + 0x98)) != 0`:
      - `creator_lock = *(u64*)(creator + 0x5e8) + 0x38`.
      - `ab_pushlock_acquire_excl(creator_lock)`.
      - `list_unlink(ni + 0x88)` (triggers `__fastfail(3)` on corrupt links).
      - Write `*(u64*)(ni + 0x98) = 0`.
      - `ab_pushlock_release_excl(creator_lock)`.
  11. Final teardown:
      - Call `nb_fast_ExfReleaseRundownProtection(ni + 0x08)`.
      - Call `CALL_VA(0x20a810, ni + 0x08)` (`ExWaitForRundownProtectionRelease`).
      - Call `CALL_VA(0xa52e60, ni)`.
      - Call `CALL_VA(0x851610, *(u64*)(ni + 0x48), 1u32)` (`ObDereferenceSecurityDescriptor`).
      - Call `CALL_VA(0xb80870, ni, 0x20666e57u32 /*'Wnf '*/)` (`ExFreePoolWithTag`).
      - Return `1`.
- **Concrete Test Vectors:**
  1. `ni[+0x30] == 0` -> acquires/releases `scope + 0x30`, returns `0` (no tree removal, no pool free).
  2. `ni[+0x30] == scope`, `remove_from_tree = 1`, 1 valid subscription on `ni + 0x78`, `ni[+0x98] = creator_proc` -> removes AVL node, unlinks subscription (clearing `sub+0x28`), unlinks `ni + 0x88` (clearing `ni+0x98`), frees `ni` with tag `'Wnf '`, returns `1`.
  3. Corrupt `entry->Flink->Blink != entry` -> `__fastfail(3)`.

---

### `NT-BATCH92-0006` — `sub_1408988b0` (WNF Name-Instance Subscriber Notification & Kernel Dispatch)

- **Location:** `PAGE`, RVA `0x8988b0..0x898bff`, `.pdata = 847 B`, `nat = 846 B`, `preserve_rax = 0`, `HAL = [fastfail]`
- **Signature (`argc = 4`):**
  ```
  fn sub_1408988b0(
      name_instance:   *mut WnfNameInstance, // rcx
      event_mask:      u32,                  // edx
      allow_dispatch:  u32,                  // r8d (boolean)
      dispatch_inline: u32,                  // r9d (boolean)
  ) -> ()                                    // void
  ```
- **Struct Layouts:**
  - `WnfNameInstance` (`ni`):
    - `+0x70` (`u64`): `SubscriptionLock` (acquired **shared**).
    - `+0x78` (`LIST_ENTRY`): `SubscriptionsListHead` (entries are `sub + 0x38`).
    - `+0xa4` (`u32`): atomic count of subscribers with pending state-data notifications (bit `0`).
  - `WnfSubscription` (`entry = sub + 0x38`):
    - `entry - 0x18` (`sub + 0x20`, `*mut EPROCESS`): `Process` (may be `NULL`; `wnf_ctx = *(u64*)(Process + 0x5e8)`).
    - `entry - 0x10` (`sub + 0x28`, `*mut WnfNameInstance`): `NameInstance`.
    - `entry + 0x00` (`sub + 0x38`, `LIST_ENTRY`): `NamesTableEntry`.
    - `entry + 0x24` (`sub + 0x5c`, `u32`): `SubscribedEventSet` (bit `0` = state-data event, bit `3` = `0x08` no-subscribers event).
    - `entry + 0x28` (`sub + 0x60`, `LIST_ENTRY`): `PendingEntry` (inserted into `wnf_ctx + 0x70`).
    - `entry + 0x38` (`sub + 0x70`, `u32`): `DeliveryState` (`0` = idle, `1` = queued, `3` = re-arm).
    - `entry + 0x3c` (`sub + 0x74`, `u32`): `PendingEvents`.
    - `entry + 0x40` (`sub + 0x78`, `u32`): `CurrentRetryEvents`.
  - `WnfProcessContext` (`wnf_ctx = *(u64*)(Process + 0x5e8)`):
    - `+0x68` (`u64`): `NotificationLock` (acquired **exclusive**).
    - `+0x70` (`LIST_ENTRY`): `PendingListHead` (`+0x70` Flink, `+0x78` Blink).
    - `+0x80` (`*mut KEVENT`): `NotificationEvent` (optional).
  - `WnfDispatcher` (`*(u64*)(g_fd9b90)`):
    - `+0x08` (`WORK_QUEUE_ITEM`): work item queued with `DelayedWorkQueue` (`1`).
    - `+0x28` (`u32`): atomic state flags (bit `1` = `0x2` pending, `0x3` = queued).
- **Exact Control Flow:**
  1. Set `no_data_subs = 1u32`, `system_notified = 0u32`.
  2. `ab_pushlock_acquire_shared(ni + 0x70)`.
  3. Walk `entry = *(u64*)(ni + 0x78)` while `entry != ni + 0x78` (stepping `entry = *(u64*)entry`):
     - If `no_data_subs != 0` and `(*(u8*)(entry + 0x24) & 1) != 0`: `no_data_subs = 0`.
     - `proc = *(u64*)(entry - 0x18)`. If `proc == 0`: continue.
     - `wnf_ctx = *(u64*)(proc + 0x5e8)`; `should_signal = 0u32`.
     - `ab_pushlock_acquire_excl(wnf_ctx + 0x68)`.
     - `matched = event_mask & (*(u32*)(entry + 0x24))`.
     - If `(matched & 0x08) != 0`:
       - `sub_ni = *(u64*)(entry - 0x10)`.
       - If `sub_ni != 0 && *(u32*)(sub_ni + 0xa4) != 0`: `matched &= !0x08_u32`.
     - If `matched == 0`:
       - `ab_pushlock_release_excl(wnf_ctx + 0x68)`.
       - Continue.
     - Switch on `state = *(u32*)(entry + 0x38)`:
       - `state == 0`: `list_insert_tail(wnf_ctx + 0x70, entry + 0x28)` (`__fastfail(3)` if corrupt); `should_signal = 1`; `*(u32*)(entry + 0x38) = 1`.
       - `state == 3`: `should_signal = 1`; `*(u32*)(entry + 0x38) = 1`.
       - `state == 1` or any other value: leave `should_signal = 0` and `state` unchanged.
     - `prev = (*(u32*)(entry + 0x40)) | (*(u32*)(entry + 0x3c))`.
     - If `(prev & 1) == 0 && (matched & 1) != 0`:
       - `sub_ni = *(u64*)(entry - 0x10)`.
       - `atomic_fetch_add_u32((sub_ni + 0xa4) as *mut u32, 1)`.
       - `matched &= !0x08_u32`.
     - `*(u32*)(entry + 0x3c) = (matched | (*(u32*)(entry + 0x3c))) & (*(u32*)(entry + 0x24))`.
     - `ab_pushlock_release_excl(wnf_ctx + 0x68)`.
     - Reload `proc = *(u64*)(entry - 0x18)` and `wnf_ctx = *(u64*)(proc + 0x5e8)`.
     - If `should_signal != 0`:
       - If `proc == *(u64*)(g_fc6af0)` (`PsInitialSystemProcess`): `system_notified = 1`.
       - Else if `(ev = *(u64*)(wnf_ctx + 0x80)) != 0`: call `CALL_VA(0x25b3e0, ev, 1i32, 0u8)` (`KeSetEvent`).
  4. `ab_pushlock_release_shared(ni + 0x70)`.
  5. If `no_data_subs != 0 && (event_mask & 1) != 0`:
     - `sub_allow = if system_notified == 0 && allow_dispatch != 0 { 1 } else { 0 }`.
     - Recursively call `sub_1408988b0(ni, 0x08, sub_allow, dispatch_inline)`.
  6. If `system_notified != 0 && allow_dispatch != 0`:
     - If `dispatch_inline != 0`: call `CALL_VA(0x898c70)` (0 args).
     - Else:
       - `atomic_fetch_or_u32((*(u64*)(g_fd9b90) + 0x28) as *mut u32, 0x2)`.
       - If `atomic_cmpxchg_u32((*(u64*)(g_fd9b90) + 0x28) as *mut u32, expected = 2, desired = 3)` succeeds:
         - Call `CALL_VA(0x2bbda0, *(u64*)(g_fd9b90) + 0x08, 1u32)` (`ExQueueWorkItem(..., DelayedWorkQueue)`).
- **Concrete Test Vectors:**
  1. Single user-process subscriber (`proc != PsInitialSystemProcess`, `state = 0`, `SubscribedEventSet = 1`, `PendingEvents = 0`, `CurrentRetryEvents = 0`, `event_mask = 1`): linked into `wnf_ctx + 0x70`, `state -> 1`, `ni.u32[+0xa4]` incremented by 1, `PendingEvents -> 1`, `KeSetEvent(ev, 1, 0)` called, `no_data_subs = 0` (no recursion).
  2. Single system-process subscriber subscribed only to `0x08` (`state = 3`), `ni.u32[+0xa4] == 0`, called with `(ni, 1, 1, 0)`: outer loop sees `no_data_subs = 1, system_notified = 0`, recurses with `(ni, 8, 1, 0)`; inner call transitions `state: 3 -> 1` (without list insert), sets `PendingEvents |= 8`, sets `disp.u32[+0x28] |= 2`, CAS `2 -> 3`, queues `ExQueueWorkItem(disp + 0x08, 1)`.

---

### `NT-BATCH92-0007` — `sub_14080d3f4` (Memory-Partition Child Mirror Provisioning)

- **Location:** `PAGE`, RVA `0x80d3f4..0x80d711`, `.pdata = 797 B`, `nat = 796 B`, `preserve_rax = 0`, `HAL = [fastfail, xmm_zero_copy]`
- **Signature (`argc = 2`):**
  ```
  fn sub_14080d3f4(
      mi_part: *mut MiPartition,  // rcx
      key:     *const [u8; 32],   // rdx (32-byte partition-mirror key)
  ) -> i32                        // NTSTATUS
  ```
- **Struct Layouts:**
  - `MiPartition` (`mi_part`):
    - `+0xb8` (`*mut EpPartition`): owning executive partition object (`ep_part`, with `+0x00: *mut MiPartition`, `+0x48: *mut EpPartition` parent).
    - `+0x44d8` (`LIST_ENTRY` on parent; `*mut EpPartition` on child mirror!):
      - On `mi_part` (parent): `+0x44d8` (`LIST_ENTRY`) head of child mirror entry list.
      - On `child_mi_part`: `+0x44d8` (`*mut EpPartition`) parent `ep_part`; `+0x44e0` (`u64`) duplicated parent handle (`0` for system partition); `+0x44e8..+0x4508` (`[u8; 32]`) copy of `key`.
    - `+0x4508` (`u64`): child-mirror AB-pushlock (acquired exclusively on `parent_mi_part`).
  - `MirrorEntry` (96 B = `0x60`, pool tag `'MiMt'` = `0x744d694d`):
    - `+0x00` (`LIST_ENTRY`, 16 B): links in `mi_part + 0x44d8`.
    - `+0x10` (`u64`): monotonic sequence ID (`InterlockedIncrement64(&g_e2eeb8)`).
    - `+0x18..+0x38` (`[u8; 32]`): copy of `key`.
    - `+0x38` (`u64`): `new_part_handle` (kernel handle to newly created partition).
    - `+0x40` (`*mut MiPartition`): `child_mi_part`.
  - Stack `CalloutCtx` (24 B): `+0x00: parent_mi_part`, `+0x08: key`, `+0x10: out_status: i32` (8-byte slot zeroed before call).
  - Stack `OBJECT_ATTRIBUTES` (48 B): `+0x00: u32 = 0x30`, `+0x18: u32 = 0x200` (`OBJ_KERNEL_HANDLE`), all other bytes `0`.
- **Exact Control Flow:**
  1. If `CALL_VA(0x69230c, mi_part, key) != 0`: return `0` (`STATUS_SUCCESS`).
  2. Initialize `dup_parent_handle = 0u64`, `new_part_handle = 0u64`, `part_obj = 0u64`, `entry = 0u64`, `parent_handle = 0u64`.
  3. **If `mi_part != (image_base + 0xe38d40)` (`MiSystemPartition`):**
     - `ep_part = *(u64*)(mi_part + 0xb8)`; `parent_ep = *(u64*)(ep_part + 0x48)`; `parent_mi = *(u64*)(parent_ep + 0x00)`.
     - Set `callout_ctx = { parent_mi, key, 0u64 }`; `parent_lock = parent_mi + 0x4508`.
     - `ab_pushlock_acquire_excl(parent_lock)`.
     - Compute `expand_size = (((*(u32*)(g_fc5020) as u64) * 0xaaaaaaab_u64) >> 33) as u32` (exact unsigned floor division by 3).
     - Call `status = CALL_VA(0x467e00, image_base + 0x692370, &callout_ctx, expand_size as u64)` (`KeExpandKernelStackAndCallout`).
     - If `status < 0` -> release `parent_lock` and goto `cleanup`.
     - `status = callout_ctx.out_status`; if `status < 0` -> release `parent_lock` and goto `cleanup`.
     - `parent_entry = CALL_VA(0x69230c, parent_mi, key)`.
     - Call `status = CALL_VA(0x88a040, *(u64*)(g_fc6af0), *(u64*)(parent_entry + 0x38), 0u64, &dup_parent_handle, 0u32, 0x200u32, 2u32, 0u8)` (`ObDuplicateObject`, **8 args**).
     - If `status < 0` -> release `parent_lock` and goto `cleanup`.
     - `ab_pushlock_release_excl(parent_lock)`.
     - `parent_handle = dup_parent_handle`.
  4. Allocate entry: `entry = CALL_VA(0x2d1a10, 0x40u32, 0x60u32, 0x744d694du32 /*'MiMt'*/)`.
     - If `entry == 0`: `status = 0xC000009A` (`STATUS_INSUFFICIENT_RESOURCES`), goto `cleanup`.
  5. Create partition: call `status = CALL_VA(0x786c70, parent_handle, &new_part_handle, 0x1f0003u32, &obj_attr, 0u8, 2u32)` (6 args).
     - If `status < 0` -> goto `cleanup`.
  6. Reference partition: call `status = CALL_VA(0x9b0dec, new_part_handle, 0x1f0003u32, 0u64, 0x4d536d4du32 /*'MmSM'*/, &part_obj)` (5 args).
     - If `status < 0` -> goto `cleanup`.
  7. Populate & link:
     - `child_mi = *(u64*)(part_obj + 0x00)`.
     - Call `nb_fast_ObfReferenceObjectWithTag(*(u64*)(mi_part + 0xb8), 0x72536d4du32 /*'MmSr'*/)`.
     - Clear `dup_parent_handle = 0` (ownership transferred).
     - Write `*(u64*)(child_mi + 0x44d8) = *(u64*)(mi_part + 0xb8)`, `*(u64*)(child_mi + 0x44e0) = parent_handle`, and copy 32 bytes `key[0..32]` -> `child_mi[+0x44e8..+0x4508]`.
     - `seq = atomic_fetch_add_u64(g_e2eeb8, 1) + 1`.
     - Write `*(u64*)(entry + 0x10) = seq`, copy 32 bytes `key[0..32]` -> `entry[+0x18..+0x38]`, write `*(u64*)(entry + 0x38) = new_part_handle`, `*(u64*)(entry + 0x40) = child_mi`.
     - Validate `blink = *(u64*)(mi_part + 0x44e0)` (`*(u64*)blink == mi_part + 0x44d8`, else `__fastfail(3)`), clear `new_part_handle = 0`, and insert `entry` at tail of `mi_part + 0x44d8`.
     - Clear `entry = 0`, set `status = 0` (`STATUS_SUCCESS`).
  8. **`cleanup`:**
     - If `dup_parent_handle != 0`: call `ZwClose(dup_parent_handle)`.
     - If `new_part_handle != 0`: call `ZwClose(new_part_handle)`.
     - If `part_obj != 0`: call `CALL_VA(0x25f700, part_obj)` (called on **both** success and failure!).
     - If `entry != 0`: call `CALL_VA(0xb80870, entry, 0u32)` (`ExFreePoolWithTag`).
     - Return `status`.
- **Concrete Test Vectors:**
  1. `0x69230c` returns non-null -> immediately returns `0`.
  2. `mi_part == image_base + 0xe38d40` (`MiSystemPartition`), `g_e2eeb8 = 41`: skips `KeExpandKernelStackAndCallout`/`ObDuplicateObject`, passes `parent_handle = 0` to `0x786c70`, writes `entry.u64[+0x10] = 42` (`g_e2eeb8` becomes `42`), links `entry` at tail of `mi_part + 0x44d8`, dereferences `part_obj` via `0x25f700`, returns `0`.
  3. Non-system partition with `g_fc5020 = 0x6000`: computes `expand_size = (0x6000 * 0xaaaaaaab) >> 33 = 0x2000`; if `0x467e00` returns `0xC000009A`, releases `parent_mi + 0x4508` and returns `0xC000009A`.

---

### `NT-BATCH92-0008` — `sub_140668520` (Registry Hive `CM_KEY_NODE` Creation & Parent Subkey Linkage)

- **Location:** `.text`, RVA `0x668520..0x668801`, `.pdata = 737 B`, `nat = 736 B`, `preserve_rax = 0`, `HAL = []`
- **Signature (`argc = 2`):**
  ```
  fn sub_140668520(
      _unused:    u64,                  // rcx (ignored; home slot overwritten with -1)
      path_stack: *mut CmCreateStack,   // rdx (+0x02: u16 top_index)
  ) -> i32                              // NTSTATUS
  ```
- **Struct Layouts:**
  - `CmCreateStack` (`path_stack`): `+0x02` (`u16`) current stack entry index.
  - `CmKeyControlBlock` (`target_kcb`, `parent_kcb`):
    - `+0x20` (`*mut Hhive`): owning hive (`+0x8c: u8` flags; bit `0` selects flat-hive map/release `0x85d200`/`0x8651c0` vs paged-hive `0x85d250`/`0x85e4e0`).
    - `+0x28` (`u32`): `KeyCell` (`HCELL_INDEX`; `0xFFFFFFFF` = `HCELL_NIL`; bit `31` = volatile storage).
    - `+0x42` (`i16`): starting stack index for ancestor storage-type search.
    - `+0x48` (`*mut CmKeyControlBlock`): `ParentKcb`.
    - `+0x50` (`*const CmNameBlock`): `+0x00: u32 flags` (bit `0` = compressed ASCII name), `+0x18: u16 name_len`, `+0x1a`: name bytes.
    - `+0xb0` (`u16`): cached `MaxNameLen` mirrored from parent `CM_KEY_NODE.u16[+0x34]`.
  - `CM_KEY_NODE` (`new_node`, `parent_node`, size `0x4c + name_len`):
    - `+0x00` (`u16`): `0x6b6e` (`'nk'`), `+0x02` (`u16`): `Flags` (`0x0020` `KEY_COMP_NAME` if `name_block.flags & 1 != 0`, else `0`).
    - `+0x04` (`u64`): `LastWriteTime = 0`; `+0x0c` (`u8`): return of `0x702970()`; `+0x0d` (`u8`): `(old & 0xfd) | 1` (`= 1`).
    - `+0x10` (`u32`): `Parent = parent_kcb.u32[+0x28]`.
    - `+0x1c`, `+0x20`, `+0x28`, `+0x2c`, `+0x30` (`u32` each): initialized to `0xFFFFFFFF` (`HCELL_NIL`).
    - `+0x34` (`u32`): `MaxNameLen` (`u16` at `+0x34`), bits `16..31` cleared to `0` (`&= 0xfff0ffff`, `u8[+0x37] = 0`, `&= 0xff0fffff`).
    - `+0x48` (`u16`): `NameLength = name_len`; `+0x4a` (`u16`): `ClassLength = 0`; `+0x4c`: name bytes.
- **Exact Control Flow:**
  1. Initialize locals `hcell_new = 0u64`, `hcell_parent = 0u64`, `new_cell = 0xFFFFFFFFu32`, `new_node = 0u64`.
  2. Call `nb_fast_sub_14085e4b0(&hcell_new)` and `nb_fast_sub_14085e4b0(&hcell_parent)`.
  3. `target_kcb = CALL_VA(0x848790, path_stack, *(u16*)(path_stack + 0x02) as u32)`.
  4. `parent_kcb = *(u64*)(target_kcb + 0x48)`.
  5. **Determine `storage_type` (`0` = Stable, `1` = Volatile):**
     - `idx = *(i16*)(target_kcb + 0x42)`; `entry = 0u64`.
     - While `idx >= 0`:
       - `entry = CALL_VA(0x848790, path_stack, (idx as u16) as u32)`.
       - If `*(u32*)(entry + 0x28) != 0xFFFFFFFF`: break.
       - `idx -= 1`.
     - `storage_type = if (*(i32*)(parent_kcb + 0x28)) < 0 { 1u32 } else { (*(u32*)(entry + 0x28)) >> 31 }`.
  6. Call `CALL_VA(0x857efc, *(u64*)(target_kcb + 0x20))`.
  7. Allocate key-node cell:
     - `cell_size = (*(u16*)(*(u64*)(target_kcb + 0x50) + 0x18) as u32) + 0x4c`.
     - `status = CALL_VA(0x862234, *(u64*)(target_kcb + 0x20), cell_size, storage_type, &new_cell, &new_node, &hcell_new)` (6 args).
     - If `status < 0`: `cell_to_free = new_cell`, goto `cleanup`.
  8. Initialize `new_node`:
     - `nb_fast_sub_1406c3a40(new_node, 0, cell_size as usize)` (`memset`).
     - Populate all `CM_KEY_NODE` fields listed above (calling `0x702970()` for `+0x0c`), then copy `name_len` bytes via `nb_fast_RtlCopyMemory(new_node + 0x4c, name_block + 0x1a, name_len as usize)`.
  9. Assign security & link subkey:
     - `sd_obj = CALL_VA(0x99f0d0, path_stack, 0u32)`.
     - Call `CALL_VA(0x853748, *(u64*)(target_kcb + 0x20))`.
     - `cell_to_free = new_cell`.
     - `status = CALL_VA(0x8487b4, *(u64*)(target_kcb + 0x20), cell_to_free, new_node, sd_obj)`.
     - Call `CALL_VA(0xbc79c8, *(u64*)(target_kcb + 0x20))` (always called).
     - If `status < 0` -> goto `cleanup`.
     - `status = CALL_VA(0x861cf8, *(u64*)(parent_kcb + 0x20), *(u32*)(parent_kcb + 0x28), 0u32)`; if `status < 0` -> goto `cleanup`.
     - `status = CALL_VA(0x854034, *(u64*)(parent_kcb + 0x20), *(u32*)(parent_kcb + 0x28), cell_to_free)`; if `status < 0` -> goto `cleanup`.
     - Call `CALL_VA(0xa520ac, target_kcb)`.
     - Write `*(u32*)(target_kcb + 0x28) = cell_to_free`; set `cell_to_free = 0xFFFFFFFF` (committed).
     - Call `CALL_VA(0x854b48, target_kcb, new_node, 0u32, 0u32)` (4 args; see LTCG quirk below).
  10. Update parent node & KCB:
      - `p_hive = *(u64*)(parent_kcb + 0x20)`, `p_cell = *(u32*)(parent_kcb + 0x28)`.
      - `parent_node = if (*(u8*)(p_hive + 0x8c) & 1) != 0 { nb_fast_sub_14085d200(p_hive, p_cell, &hcell_parent) } else { nb_fast_sub_14085d250(p_hive, p_cell, &hcell_parent) }`.
      - Call `CALL_VA(0x8906bc, p_hive, parent_node, p_cell)`.
      - `eff_len = *(u16*)(new_node + 0x48)`; if `(*(u8*)(new_node + 0x02) & 0x20) != 0` { `eff_len = eff_len.wrapping_add(eff_len)`; }.
      - If `*(u16*)(parent_node + 0x34) < eff_len`: `*(u16*)(parent_node + 0x34) = eff_len`.
      - Call `CALL_VA(0xa520ac, parent_kcb)`.
      - Write `*(u16*)(parent_kcb + 0xb0) = *(u16*)(parent_node + 0x34)`.
      - Release `parent_node`: reload `p_hive = *(u64*)(parent_kcb + 0x20)`; if `(*(u8*)(p_hive + 0x8c) & 1) != 0` call `nb_fast_sub_1408651c0(p_hive, &hcell_parent)` else `nb_fast_sub_14085e4e0(p_hive, &hcell_parent)`.
      - Call `CALL_VA(0x854c94, parent_kcb, 1u8)`.
      - `status = 0`.
  11. **`cleanup`:**
      - If `new_node != 0`: `hive = *(u64*)(target_kcb + 0x20)`; if `(*(u8*)(hive + 0x8c) & 1) != 0` call `nb_fast_sub_1408651c0(hive, &hcell_new)` else `nb_fast_sub_14085e4e0(hive, &hcell_new)`.
      - If `cell_to_free != 0xFFFFFFFF`: call `CALL_VA(0x853310, *(u64*)(target_kcb + 0x20), cell_to_free, 0u32)`.
      - Call `CALL_VA(0x8907a8, *(u64*)(target_kcb + 0x20))`.
      - Return `status`.
- **Quirks:**
  - `QUIRK-BATCH92-0009`: Three MSVC LTCG register-preservation shortcuts appear: `rdx` (`path_stack`) across `0x85e4b0`, `r8d = 0xFFFFFFFF` across `0x848790`, and `rcx = target_kcb` across `0xa520ac` into `0x854b48`. Clean-room code must pass all arguments explicitly.
- **Concrete Test Vectors:**
  1. Compressed ASCII name `"Foo"` (`len = 3`, `name_block.flags = 1`), `parent_kcb.cell = 0x1000` (stable), `parent_node.u16[+0x34] = 4`: allocates `79 B` (`0x4f`) with `storage_type = 0`, sets `new_node.u16[+0x00] = 0x6b6e`, `u16[+0x02] = 0x0020`, `u16[+0x48] = 3`, expands `eff_len = 6 > 4` -> updates `parent_node.u16[+0x34] = 6` and `parent_kcb.u16[+0xb0] = 6`, returns `0`.
  2. Volatile parent (`parent_kcb.cell = 0x80000020`), `0x8487b4` returns `0xC000009A`: passes `storage_type = 1`, still calls `0xbc79c8`, releases `hcell_new`, frees `new_cell` via `0x853310`, calls `0x8907a8`, returns `0xC000009A`.

---

### `NT-BATCH92-0009` — `sub_140820f10` (BCD Store Object Enumeration)

- **Location:** `PAGE`, RVA `0x820f10..0x8211d0`, `.pdata = 704 B`, `nat = 703 B`, `preserve_rax = 0`, `HAL = [xmm_zero_copy]`
- **Signature (`argc = 5`, `GT4`):**
  ```
  fn sub_140820f10(
      store_hkey:  u64,                  // rcx
      enum_desc:   *const BcdEnumDesc,   // rdx (+0x00: u32 version, +0x04: u32 type_filter)
      out_buf:     *mut u8,              // r8  (optional when *buf_size_io == 0)
      buf_size_io: *mut u32,             // r9  (in: capacity, out: required/used bytes)
      out_count:   *mut u32,             // [entry_rsp + 0x28]
  ) -> i32                               // NTSTATUS
  ```
- **Struct Layouts:**
  - `BcdEnumDesc` (`enum_desc`, 8 B): `+0x00` (`u32`) `Version` (must be non-zero), `+0x04` (`u32`) `Type` filter passed as `arg1` to `0x82139c`.
  - `BCD_OBJECT_DESCRIPTION` (8 B): `+0x00` (`u32`) `Version`, `+0x04` (`u32`) `Type` passed as `arg2` to `0x82139c`.
  - Output buffer layout for `N` matched entries:
    - `[0 .. N * 0x18]`: array of `N` 24-byte `BCD_OBJECT` records (`+0x00..+0x10`: 16-byte `GUID`; `+0x10..+0x18`: `*mut BCD_OBJECT_DESCRIPTION`).
    - `[N * 0x18 .. N * 0x20]`: array of `N` 8-byte `BCD_OBJECT_DESCRIPTION` values pointed to by the records above.
- **Exact Control Flow:**
  1. **Validation (exact order):**
     - If `out_buf == NULL && *buf_size_io != 0`: return `0xC000000D` (`STATUS_INVALID_PARAMETER`).
     - If `out_count == NULL`: return `0xC000000D`.
     - If `*(u32*)(enum_desc + 0x00) == 0`: return `0xC000000D`.
  2. **Acquire BCD access token:** `lock_flag = CALL_VA(0x4b7920) as u8`; `st = CALL_VA(0x9dcc18, lock_flag)`. If `st < 0`: return `st` immediately (without calling `0x9dccdc`).
  3. **Open `L"Objects"` & enumerate subkeys:**
     - `objects_hkey = 0u64`, `names = 0u64`, `subkey_count = 0u32`.
     - `status = CALL_VA(0x9ddbe4, store_hkey, image_base + 0xb011a0 /*L"Objects"*/, 0x20019u32, &objects_hkey)`; if `status < 0` -> goto `cleanup`.
     - `status = CALL_VA(0x9dee40, objects_hkey, &names, &subkey_count)`; if `status < 0` -> goto `cleanup`.
  4. **Pass 1 (count matching subkeys):** `match_count = 0u32`. For `i` in `0..subkey_count`:
     - `st = CALL_VA(0x9ddbe4, objects_hkey, *(u64*)(names + i * 8), 0x20019u32, &cur_hkey)`; if `st < 0`, continue.
     - `st = CALL_VA(0x9dd8d4, cur_hkey, &obj_desc)`; call `CALL_VA(0x8d5340, cur_hkey)`. If `st < 0`, continue.
     - If `(CALL_VA(0x82139c, *(u32*)(enum_desc + 0x04), (obj_desc >> 32) as u32) as u8) != 0`: `match_count += 1`.
  5. **Size & overflow calculation (exact 64/32-bit checks):**
     - `n = match_count as u64`.
     - `arr_64 = (n * 3) << 3`. If `arr_64 > 0xFFFFFFFF`: `status = 0xC0000095` (`STATUS_INTEGER_OVERFLOW`), goto `cleanup`.
     - `arr_sz = ((arr_64 as u32).wrapping_add(7)) & 0xFFFFFFF8`.
     - `desc_cursor = (out_buf as u64).wrapping_add(arr_sz as u64)`.
     - `desc_64 = n << 3`. If `desc_64 > 0xFFFFFFFF`: `status = 0xC0000095`, goto `cleanup`.
     - `desc_sz = ((desc_64 as u32).wrapping_add(7)) & 0xFFFFFFF8`.
     - `total_bytes = desc_sz.wrapping_add(arr_sz)`.
     - If `total_bytes < arr_sz`: `status = 0xC0000095`, goto `cleanup`.
     - If `total_bytes > *buf_size_io` (unsigned):
       - Write `*buf_size_io = total_bytes`, `*out_count = match_count`.
       - `status = 0xC0000023` (`STATUS_BUFFER_TOO_SMALL`); goto `cleanup`.
  6. **Pass 2 (populate output buffer):** `written = 0u32`, `obj_cursor = out_buf as u64`. For `i` in `0..subkey_count`:
     - If `written >= match_count`: break.
     - `subkey_name = *(u64*)(names + i * 8)`.
     - `st = CALL_VA(0x9ddbe4, objects_hkey, subkey_name, 0x20019u32, &cur_hkey)`; if `st < 0`, continue.
     - `st = CALL_VA(0x9dd8d4, cur_hkey, &obj_desc)`; call `CALL_VA(0x8d5340, cur_hkey)`. If `st < 0`, continue.
     - If `(CALL_VA(0x82139c, *(u32*)(enum_desc + 0x04), (obj_desc >> 32) as u32) as u8) == 0`: continue.
     - Call `nb_fast_RtlInitUnicodeString(&ustr, subkey_name)`.
     - `st = CALL_VA(0x8f1c00, &ustr, obj_cursor)` (`RtlGUIDFromString`); if `st < 0`, continue.
     - Write `*(u64*)(obj_cursor + 0x10) = desc_cursor`; `obj_cursor += 0x18`.
     - Write `*(u64*)(desc_cursor) = obj_desc`; `desc_cursor += 0x08`.
     - `written += 1`.
     - After loop: write `*buf_size_io = total_bytes`, `*out_count = written`, `status = 0` (`STATUS_SUCCESS`).
  7. **`cleanup`:**
     - If `objects_hkey != 0`: call `CALL_VA(0x8d5340, objects_hkey)`.
     - If `names != 0`: call `CALL_VA(0xb80870, names, 0x4b444342u32 /*'BCDK'*/)` (`ExFreePoolWithTag`).
     - Call `CALL_VA(0x9dccdc, lock_flag)`.
     - Return `status`.
- **Quirks:**
  - `QUIRK-BATCH92-0010`: If a subkey matched in Pass 1 has a malformed GUID string in Pass 2 (`RtlGUIDFromString < 0`), it is silently skipped (`written < match_count`), while `*buf_size_io` still reports `total_bytes` computed from `match_count` and `*out_count` reports `written`.
- **Concrete Test Vectors:**
  1. Validation failures (`0xC000000D`): `(out_buf = NULL, *buf_size_io = 32)`, `(out_count = NULL)`, or `(enum_desc.Version = 0)`.
  2. Size query: 2 matching subkeys, `out_buf = NULL, *buf_size_io = 0` -> `arr_sz = 48, desc_sz = 16, total_bytes = 64 > 0` -> writes `*buf_size_io = 64, *out_count = 2`, returns `0xC0000023`.
  3. Success: 2 matching subkeys, `out_buf = 0x10000, *buf_size_io = 64` -> populates `BCD_OBJECT[0]` at `0x10000` (ptr `0x10030`), `BCD_OBJECT[1]` at `0x10018` (ptr `0x10038`), descriptions at `0x10030`/`0x10038`, `*buf_size_io = 64`, `*out_count = 2`, returns `0`.
  4. 32-bit wrap overflow: `match_count = 0x08000000` -> `arr_sz = 0xC0000000`, `desc_sz = 0x40000000`, `total_bytes = 0x00000000 < 0xC0000000` -> returns `0xC0000095`.
