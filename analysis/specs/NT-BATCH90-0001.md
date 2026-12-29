# NT-BATCH90-0001 — Clean-Room Behavioral Specifications (Power Manager Multi-Phase Init, Software Licensing Marshaled Dispatch, PnP Driver Database Hive Mount & Node Registration, Boot CPU-Set Registry Loader, AppCompat Manifested Merge-SDB Stub Lookup, IDN-to-ASCII / Nameprep Unicode Converter, IPI-Synchronized Barrier Page-Table Access Worker, Registry Hive Security-Cell Circular List Inserter, and Zlib Deflate Block Flusher)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH90-0001` (items `NT-BATCH90-0001`..`NT-BATCH90-0009`) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Dossier source | `analysis/corpus/wave1/batch90.txt` (9 functions, **11,601 B `.pdata` / 11,592 B manifest native**) |
| Primary evidence class | `decompiler-derived` (clean-room behavioral specification derived from pre-audited `batch90` dossier; `official` for WDK-documented `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, `KAFFINITY_EX`, `KEY_BASIC_INFORMATION`, `KEY_VALUE_*_INFORMATION`, `KEVENT`, `KTIMER`, `KDPC`, `FAST_MUTEX`, `LIST_ENTRY`, `NTSTATUS`, and RFC 1951 / RFC 3490 contracts; `target-binary-fact` for PE section, `.pdata`, RVA, and static `.rdata`/`.data` table metadata; zero copied pseudocode, disassembly, or third-party source) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch90`) |

> [!NOTE]
> **Binary Gate & Implementation Notes:**
> - All **9 functions** passed 100% of `batch90` binary gates (`safe=1`, `UNWIND_INFO flags=0`, 0 exports, 0 base `.reloc`, 0 DVRT, 0 real FP math, 0 `KUSER_SHARED_DATA`/`PTE_BASE`/`fs:`/CR/DR/MSR/reachable `int3`, 0 overlaps with `pn_fast1259` / `NT-BATCH89` / `batch90..139`).
> - **`xmm_zero_copy` lowering:** In `0001`, `0003`, `0004`, and `0007`, 16-byte XMM operations are purely zero-initialization or 16-byte unaligned copies (lower to 2× `u64` stores/copies).
> - **`GT4` (`argc > 4`) functions (2 of 9):**
>   - `NT-BATCH90-0003` (`0x741e28`): **`argc = 5`** (`arg5` at `entry_rsp + 0x28`).
>   - `NT-BATCH90-0006` (`0x5eb8c8`): **`argc = 9`** (`arg5..arg9` at `entry_rsp + 0x28..0x48`; `arg8` unused; native binary also spills a local byte into the `arg10` stack slot `entry_rsp + 0x50`).
> - **`preserve_rax` functions:** **None** (`preserve_rax = 0` on all 9 functions).
> - **CFG Indirect Calls (`0x6b77f0`):** `NT-BATCH90-0001` (Phase 3, 0-arg indirect call to `*(u64*)(image_base + 0xe00b10)`) and `NT-BATCH90-0002` (9-arg indirect call to `*(u64*)(image_base + 0xfd83e8)`) dispatch via the CFG trampoline `0x6b77f0`, which receives the target function VA in `rax` and forwards all standard x64 arguments directly to the target. Clean-room implementations must call the loaded function pointer directly via `Hal.call_va0(fn_ptr)` / `Hal.call_va9(fn_ptr, ...)` (not `CALL_VA(0x6b77f0)` without `rax`).
> - **Atomic Instructions & Spin-Wait (`NT-BATCH90-0007`):** `0x682470` performs atomic 32-bit fetch-sub, swap, compare-exchange, decrement (`SeqCst` / full-barrier semantics on x86-64), and processor spin-hint (`pause`) for a two-phase multi-CPU barrier.
> - **LTCG Dead-Parameter & Preserved-Register Notes:** Several internal kernel callees in `0001`, `0003`, `0005`, and `0009` omit reloading constant/preserved registers (`rcx` or `r8`) or leave unused ABI slots unpopulated in the compiled binary. Every call site below states the exact populated parameter slots so clean-room callers pass explicit values for every required argument and `0` for dead slots.

---

## 1. Master Function Table

Total footprint: **9 functions**, **11,601 B `.pdata`**, **11,592 B `nat`** (`3 .text`, `4 PAGE`, `2 INIT`).

| Spec ID | Name | RVA Range | `.pdata` | `nat` | Sec | `argc` | `prax` | `hal` | External Callees (`nb_fast_*` / `CALL_VA(0xRVA)`) |
|---|---|---|---:|---:|---|---:|---:|---|---|
| `NT-BATCH90-0001` | `sub_140c6fb38` | `0xc6fb38..0xc70a49` | 3857 B | 3856 B | `INIT` | 2 | 0 | `xmm_zero_copy` | `nb_fast_sub_140285f3c`, `nb_fast_sub_1406c3a40`; 114 `CALL_VA` (full list in §3.1) |
| `NT-BATCH90-0002` | `sub_140adceec` | `0xadceec..0xadd4c9` | 1501 B | 1500 B | `PAGE` | 4 | 0 | — | `nb_fast_RtlCopyMemory`, `nb_fast_sub_140b800f0`; `CALL_VA(0x458db0)`, `CALL_VA(0x6b77f0)` *(indirect `*(u64*)0xfd83e8`)*, `CALL_VA(0xb80870)` |
| `NT-BATCH90-0003` | `sub_140741e28` | `0x741e28..0x7422c8` | 1184 B | 1183 B | `PAGE` | **5 (`GT4`)** | 0 | `xmm_zero_copy` | `nb_fast_RtlInitUnicodeString`, `nb_fast_RtlDuplicateUnicodeString`, `nb_fast_RtlFindUnicodeSubstring`, `nb_fast_RtlFreeUnicodeString`, `nb_fast_sub_140b800f0`; `CALL_VA(0x482f08)`, `CALL_VA(0x6a9ff0)`, `CALL_VA(0x6aa910)`, `CALL_VA(0x6ab710)`, `CALL_VA(0x7402cc)`, `CALL_VA(0x7405c8)`, `CALL_VA(0x74066c)`, `CALL_VA(0x82699c)`, `CALL_VA(0x83281c)`, `CALL_VA(0x8329c0)`, `CALL_VA(0x8e1570)`, `CALL_VA(0x8ef4c8)`, `CALL_VA(0x8f63f8)`, `CALL_VA(0xb80870)` |
| `NT-BATCH90-0004` | `sub_140c42c48` | `0xc42c48..0xc4305a` | 1042 B | 1041 B | `INIT` | 0 | 0 | `xmm_zero_copy` | `nb_fast_ObfDereferenceObjectWithTag`, `nb_fast_RtlInitUnicodeString`, `nb_fast_RtlCopyMemory`, `nb_fast_sub_1406c3a40`, `nb_fast_sub_140b800f0`; `CALL_VA(0x33c2a0)`, `CALL_VA(0x3ba0e0)`, `CALL_VA(0x6a9ff0)`, `CALL_VA(0x6aa050)`, `CALL_VA(0x6aa070)`, `CALL_VA(0x6aa450)`, `CALL_VA(0x78295c)`, `CALL_VA(0x78297c)`, `CALL_VA(0x98dbf0)`, `CALL_VA(0xb80870)`, `CALL_VA(0xc43060)` |
| `NT-BATCH90-0005` | `sub_140810450` | `0x810450..0x8107ed` | 925 B | 924 B | `PAGE` | 2 | 0 | — | `nb_fast__wcsicmp`, `nb_fast__wcsnicmp`; `CALL_VA(0x6a9ff0)`, `CALL_VA(0x6aa070)`, `CALL_VA(0x810d9c)`, `CALL_VA(0x817a54)`, `CALL_VA(0x818e60)`, `CALL_VA(0x93df94)`, `CALL_VA(0x940fe4)`, `CALL_VA(0x9416a4)`, `CALL_VA(0x943e5c)`, `CALL_VA(0xa29970)` |
| `NT-BATCH90-0006` | `sub_1405eb8c8` | `0x5eb8c8..0x5ebc1b` | 851 B | 850 B | `.text` | **9 (`GT4`)** | 0 | — | `nb_fast_sub_14043a690`, `nb_fast_sub_1405eb544`, `nb_fast_RtlCopyMemory`, `nb_fast_sub_1407909b8`; `CALL_VA(0x791144)`, `CALL_VA(0x793090)` |
| `NT-BATCH90-0007` | `sub_140682470` | `0x682470..0x68278f` | 799 B | 798 B | `.text` | 4 | 0 | `xmm_zero_copy` | `nb_fast_sub_14022b530`, `nb_fast_sub_14022b560`, `nb_fast_sub_1402995c0`; `CALL_VA(0x221420)`, `CALL_VA(0x292dc0)`, `CALL_VA(0x298530)`, `CALL_VA(0x2a59a0)`, `CALL_VA(0x3f8b70)`, `CALL_VA(0x4fb50c)`, `CALL_VA(0x4fbcfc)`, `CALL_VA(0x5bd5a4)`, `CALL_VA(0x681d44)`, `CALL_VA(0x681e94)`, `CALL_VA(0x68379c)` |
| `NT-BATCH90-0008` | `sub_1409589a0` | `0x9589a0..0x958c81` | 737 B | 736 B | `PAGE` | 4 | 0 | — | `nb_fast_sub_14085d200`, `nb_fast_sub_14085d250`, `nb_fast_sub_14085e4e0`, `nb_fast_sub_1408651c0`; `CALL_VA(0x860620)`, `CALL_VA(0x958c88)` |
| `NT-BATCH90-0009` | `sub_1405ff5c8` | `0x5ff5c8..0x5ff889` | 705 B | 704 B | `.text` | 4 | 0 | — | `nb_fast_sub_1405ff890`, `nb_fast_sub_1405ffa20`, `nb_fast_sub_1405ffcc8`, `nb_fast_sub_14060040c`, `nb_fast_sub_140600544`, `nb_fast_sub_140600660`; `CALL_VA(0x5ffa80)`, `CALL_VA(0x6000c4)` |

---

## 2. Shared Standard Structure Layouts & External Callee Index

All multi-byte integers are little-endian. All pointers are 64-bit (`u64`).

### 2.1 Common NT Structures Referenced Across Batch90

| Struct | Size | Byte Offsets, Widths, and Field Types |
|---|---:|---|
| `LIST_ENTRY` | `0x10` | `+0x00` `u64` `Flink`; `+0x08` `u64` `Blink` (empty list: `Flink = Blink = &self`) |
| `KEVENT` | `0x18` | `+0x00` `u16` `TypeAndFlags` (`0` = NotificationEvent, `1` = SynchronizationEvent); `+0x02` `u8` `Size` (`0x06`); `+0x03` `u8` `Reserved`; `+0x04` `i32` `SignalState` (`0` or `1`); `+0x08` `LIST_ENTRY` `WaitListHead` (`+0x08`/`+0x10`) |
| `FAST_MUTEX` | `0x38` | `+0x00` `i32` `Count` (`1`); `+0x04` `u32` pad; `+0x08` `u64` `Owner` (`0`); `+0x10` `u32` `Contention` (`0`); `+0x14` `u32` pad; `+0x18` `KEVENT` `Event` (`+0x18` `u16=1`, `+0x1a` `u8=6`, `+0x1c` `i32=0`, `+0x20`/`+0x28` empty `LIST_ENTRY`) |
| `KTIMER` | `0x40` | `+0x00` `u64` Header (`+0x00` `u8` `Type = 8`, `+0x01..+0x07` zeroed); `+0x08` `LIST_ENTRY` `WaitListHead` (`+0x08`/`+0x10`); `+0x18` `u64` `DueTime` (`0`); `+0x38` `u16` `Processor` (`0`); `+0x3c` `u32` `Period` (`0`) |
| `KDPC` | `0x40` | `+0x00` `u32` `TargetInfoAsUlong` (`0x113` = Type `0x13` \| Importance `1`); `+0x10` `u64` `DpcListEntry.Next` (`0`); `+0x18` `u64` `DeferredRoutine`; `+0x20` `u64` `DeferredContext` (`0`); `+0x38` `u64` `DpcData` (`0`) |
| `UNICODE_STRING` | `0x10` | `+0x00` `u16` `Length` (bytes, excl. NUL); `+0x02` `u16` `MaximumLength` (bytes); `+0x04` `u32` pad; `+0x08` `*mut u16` `Buffer` |
| `OBJECT_ATTRIBUTES` | `0x30` | `+0x00` `u32` `Length` (`0x30`); `+0x04` `u32` pad; `+0x08` `u64` `RootDirectory`; `+0x10` `*const UNICODE_STRING` `ObjectName`; `+0x18` `u32` `Attributes`; `+0x1c` `u32` pad; `+0x20` `u64` `SecurityDescriptor`; `+0x28` `u64` `SecurityQualityOfService` |
| `KAFFINITY_EX` | `0x108` | `+0x00` `u16` `Count`; `+0x02` `u16` `Size` (`0x20`); `+0x04` `u32` `Reserved` (`0`); `+0x08..+0x107` `[u64; 32]` `Bitmap` |

### 2.2 Complete `nb_fast_*` Callees Used in Batch90

| RVA | Symbol | Arity & Behavioral Contract | Used By |
|---|---|---|---|
| `0x22b530` | `nb_fast_sub_14022b530` | `(spin_count: u32) -> ()`: Hypervisor long-spin notification (`HvlNotifyLongSpinWait`). | `0007` |
| `0x22b560` | `nb_fast_sub_14022b560` | `() -> u8`: Returns non-zero if hypervisor spin-wait enlightenment is active. | `0007` |
| `0x285f3c` | `nb_fast_sub_140285f3c` | `(list_array: *mut LIST_ENTRY, count: u32) -> ()`: Initializes an array of `count` empty `LIST_ENTRY` heads. | `0001` |
| `0x2995c0` | `nb_fast_sub_1402995c0` | `(pte_ptr: *const u64) -> u64`: Reads hardware page-table entry value from `pte_ptr`. | `0007` |
| `0x2ba160` | `nb_fast_ObfDereferenceObjectWithTag` | `(obj: *mut u8, tag: u32) -> i64`: Decrements kernel object reference count with pool tag. | `0004` |
| `0x431490` | `nb_fast_RtlInitUnicodeString` | `(dst: *mut UNICODE_STRING, src: *const u16) -> ()`: Initializes `UNICODE_STRING` from optional NUL-terminated UTF-16LE string. | `0003`, `0004` |
| `0x43a690` | `nb_fast_sub_14043a690` | `(str: *const u16, cch_max: usize, out_cch: *mut usize) -> i32`: Bounded wide string length (`RtlStringCchLengthW`). | `0006` |
| `0x4ffb50` | `nb_fast__wcsicmp` | `(a: *const u16, b: *const u16) -> i32`: ASCII/case-insensitive wide string compare (`0` = equal). | `0005` |
| `0x4ffc90` | `nb_fast__wcsnicmp` | `(a: *const u16, b: *const u16, count: usize) -> i32`: Bounded case-insensitive wide prefix compare (`0` = equal). | `0005` |
| `0x5eb544` | `nb_fast_sub_1405eb544` | `(src: *const u16, src_len: i32) -> i32`: Returns raw-Punycode prefix length (`0` if invalid/empty). | `0006` |
| `0x5ff890` | `nb_fast_sub_1405ff890` | `(s: *mut DeflateState, buf: *const u8, stored_len: u32, last: i32) -> ()`: Emits zlib stored block (`_tr_stored_block`). | `0009` |
| `0x5ffa20` | `nb_fast_sub_1405ffa20` | `(s: *mut DeflateState) -> ()`: Flushes remaining bit buffer on byte boundary (`bi_windup`). | `0009` |
| `0x5ffcc8` | `nb_fast_sub_1405ffcc8` | `(s: *mut DeflateState, ltree: *const CtData, dtree: *const CtData) -> ()`: Encodes buffered symbols (`compress_block`). | `0009` |
| `0x60040c` | `nb_fast_sub_14060040c` | `(s: *mut DeflateState) -> ()`: Resets per-block symbol frequencies (`init_block`). | `0009` |
| `0x600544` | `nb_fast_sub_140600544` | `(s: *mut DeflateState, tree: *mut CtData, max_code: u32) -> ()`: Scans tree bit lengths into `bl_tree` (`scan_tree`). | `0009` |
| `0x600660` | `nb_fast_sub_140600660` | `(s: *mut DeflateState, lcodes: u32, dcodes: u32, blcodes: u32) -> ()`: Emits dynamic Huffman header (`send_all_trees`). | `0009` |
| `0x6c3640` | `nb_fast_RtlCopyMemory` | `(dst: *mut u8, src: *const u8, len: usize) -> *mut u8`: Overlap-safe byte copy (`memmove`). | `0002`, `0004`, `0006` |
| `0x6c3a40` | `nb_fast_sub_1406c3a40` | `(dst: *mut u8, val: i32, len: usize) -> *mut u8`: Byte fill (`memset`). | `0001`, `0004` |
| `0x7909b8` | `nb_fast_sub_1407909b8` | `(src: *const u16, src_len: i32, raw_punycode: u8, use_std3: u8) -> u8`: Fast-path check whether input is already normalized ASCII IDN. | `0006` |
| `0x85d200` | `nb_fast_sub_14085d200` | `(hive: *mut HHIVE, cell: u32, rel: *mut HcellRelease) -> *mut u8`: Flat-hive cell mapper (`HvpGetCellFlat`). | `0008` |
| `0x85d250` | `nb_fast_sub_14085d250` | `(hive: *mut HHIVE, cell: u32, rel: *mut HcellRelease) -> *mut u8`: Paged-hive cell mapper (`HvpGetCellPaged`). | `0008` |
| `0x85e4e0` | `nb_fast_sub_14085e4e0` | `(hive: *mut HHIVE, rel: *mut HcellRelease) -> ()`: Paged-hive cell release (`HvpReleaseCellPaged`). | `0008` |
| `0x8651c0` | `nb_fast_sub_1408651c0` | `(hive: *mut HHIVE, rel: *mut HcellRelease) -> ()`: Flat-hive cell release (`HvpReleaseCellFlat`). | `0008` |
| `0x918db0` | `nb_fast_RtlDuplicateUnicodeString` | `(flags: u32, src: *const UNICODE_STRING, dst: *mut UNICODE_STRING) -> i32`: Duplicates `UNICODE_STRING`. | `0003` |
| `0x957b00` | `nb_fast_RtlFindUnicodeSubstring` | `(haystack: *const UNICODE_STRING, needle: *const UNICODE_STRING, ci: u8) -> *const u16`: Substring search; returns match pointer or `NULL`. | `0003` |
| `0x9d1dc0` | `nb_fast_RtlFreeUnicodeString` | `(s: *mut UNICODE_STRING) -> ()`: Frees `s.Buffer` if non-null and zeroes `s`. | `0003` |
| `0xb800f0` | `nb_fast_sub_140b800f0` | `(flags: u64, size: usize, tag: u32) -> *mut u8`: `ExAllocatePool2` (returns zeroed pool block or `NULL`). | `0002`, `0003`, `0004` |

---

## 3. Detailed Function Specifications

### 3.1 `NT-BATCH90-0001` — `sub_140c6fb38` (`PoInitSystem` — Power Manager Multi-Phase Initialization)

- **Location:** RVA `0xc6fb38..0xc70a49` | `.pdata` `3857 B` | `nat` `3856 B` | Section `INIT` | `preserve_rax = 0` | `hal = ['xmm_zero_copy']`
- **Signature (`argc = 2`):**
  ```
  fn sub_140c6fb38(phase: u32 /* ecx */, loader_block: *const LoaderParameterBlock /* rdx */) -> u8 /* al: 1=success, 0=failure */
  ```
- **Complete External Callee Roster (116 unique: 2 `nb_fast_*` + 114 `CALL_VA`):**
  - `nb_fast_*`: `nb_fast_sub_140285f3c` (`0x285f3c`), `nb_fast_sub_1406c3a40` (`0x6c3a40`).
  - `CALL_VA`: `0x285170`, `0x32e3cc`, `0x32e8b8`, `0x343474`, `0x36de20` (`KeQueryPerformanceCounter`), `0x42f860` (`ExInitializeResourceLite2`), `0x468ec0`, `0x4b0890` (`HviIsAnyHypervisorPresent`), `0x4b10bc`, `0x4c4e10` (`HalGetInterruptTargetInformation`), `0x4f7234`, `0x4f7cb8`, `0x5cd6f4`, `0x5cd748`, `0x5d44e8`, `0x5d4c04`, `0x5d4f10`, `0x5d78e8`, `0x6ada30` (`ZwUpdateWnfStateData`), `0x6b77f0` *(CFG indirect `*(u64*)0xe00b10`)*, `0x705150`, `0x745cf0` (`KeRegisterProcessorChangeCallback`), `0x7530dc`, `0x753134`, `0x753200`, `0x75323c`, `0x753278`, `0x7532b4`, `0x7532f0`, `0x75332c`, `0x7533a8`, `0x7533e4`, `0x753420`, `0x75345c`, `0x7538d8`, `0x753ee0`, `0x754770`, `0x75ec00`, `0x762710`, `0x767914`, `0x767b7c`, `0x768550`, `0x76a748`, `0x776060`, `0x9d6540`, `0x9d6a68`, `0xa38b88`, `0xa5bb40`, `0xa884d0`, `0xaa17b0`, `0xad1cd0` (`EmpProviderRegister`), `0xadafac`, `0xb75db0` (`EmClientQueryRuleState`), `0xb76400`, `0xb76450`, `0xc1bdc0` (`HalReportResourceUsage`), `0xc3b268`, `0xc3b314`, `0xc3b624`, `0xc3b6b8`, `0xc3b7ec`, `0xc3b894`, `0xc3b9ec`, `0xc3ba74`, `0xc3c1fc`, `0xc3c24c`, `0xc3c654`, `0xc3c688`, `0xc3c764`, `0xc3c7dc`, `0xc3cad4`, `0xc3ccb8`, `0xc3cd54`, `0xc3ce14`, `0xc3cecc`, `0xc3d070`, `0xc3d0c8`, `0xc3d1bc`, `0xc3d260`, `0xc3e474`, `0xc3e518`, `0xc3e6a8`, `0xc3e88c`, `0xc3e970`, `0xc3e9bc`, `0xc3eaa0`, `0xc3ec04`, `0xc3ed78`, `0xc3fc6c`, `0xc3fe80`, `0xc400e8`, `0xc40254`, `0xc402a8`, `0xc404a4`, `0xc4071c`, `0xc40798`, `0xc407ec`, `0xc40a68`, `0xc40c1c`, `0xc40c98`, `0xc40e20`, `0xc40f14`, `0xc4122c`, `0xc41324`, `0xc41370`, `0xc413dc`, `0xc4169c`, `0xc416e8`, `0xc41844`, `0xc41a18`, `0xc41ac8`, `0xc42558`, `0xc75040`, `0xc75f74`.
- **Input Struct Layouts:**

  | Struct | Base Ptr | Byte Offset | Width / Type | Meaning |
  |---|---|---:|---|---|
  | `LoaderParameterBlock` | `loader_block` (`rdx`) | `+0x0f0` | `*const LoaderParameterExtension` (`u64`) | Pointer to loader parameter extension (read in Phase 3) |
  | `LoaderParameterBlock` | `loader_block` (`rdx`) | `+0x108` | `u32` | Boot flags; bit 1 (`(val >> 1) & 1`) copied to `g_f07b30` in Phase 3 |
  | `LoaderParameterExtension` | `*(u64*)(loader_block + 0xf0)` | `+0x084` | `u32` | Extension flags; bit 28 (`(val >> 28) & 1`) copied to `g_f0d4c1` in Phase 3 |
  | `LoaderParameterExtension` | `*(u64*)(loader_block + 0xf0)` | `+0x0a58` | `u32` | Extended flags; bit 3 (`& 0x08`) triggers `g_f0d4a0 = 1` & diagnostic code `4`; bit 15 (`& 0x8000`) sets `g_f0d4c0 = 1` |
  | `LoaderParameterExtension` | `*(u64*)(loader_block + 0xf0)` | `+0x1120` | `[u8; 16]` (2× `u64`) | 16-byte GUID/ID copied to `g_f0d4b0..g_f0d4bf` in Phase 3 |
  | `HalInterruptTargetInfo` *(local stack, 28 B)* | local `[rbp - 0x20]` | `+0x00..+0x1b` | `[u8; 28]` | Zero-initialized on entry; populated by `HalGetInterruptTargetInformation(2, 0, &info)` in Phase 3 |
  | `HalInterruptTargetInfo` | local | `+0x14` | `u32` | Target mode stored to `g_fc518c`; if `== 3`, triggers `g_fc5354`/`g_fc5314` writes |
  | `HalInterruptTargetInfo` | local | `+0x18` | `u32` | Value stored to `g_fc5354` when `+0x14 == 3` |

- **Common Preamble (all phases):**
  1. Write `*(u32*)(base + 0xf0bcc8) = phase`.
  2. Zero-initialize local `u64` (`perf_freq_or_handle = 0`) and 28-byte local `target_info = [0u8; 28]`.
  3. Dispatch on `phase`: `0` -> Phase 0; `1` -> Phase 1; `2` -> Phase 2; `3` -> Phase 3; any other value (`phase >= 4`) -> return `1u8` immediately without calling any external routine.
  4. **Return convention:** Whenever a checked `NTSTATUS` call returns `status < 0` (`(status as i32) < 0`), return `0u8` (`((status >> 31) ^ 1) as u8`, upper 56 bits of `rax` zero). On completing the phase without checked error, return `1u8`.

- **Phase 0 (`phase == 0`) — Exact Ordered Side Effects & Calls:**
  1. `CALL_VA(0x36de20)(&perf_freq)` (`KeQueryPerformanceCounter`); `freq = perf_freq`; write `*(u64*)(base + 0xfc6c20) = freq`.
  2. `CALL_VA(0x4f7cb8)(freq, base + 0xfc6ff0, base + 0xfc6fec)`.
  3. `CALL_VA(0x4f7cb8)(0x989680u64 /* 10_000_000 */, base + 0xfc6fe8, base + 0xfc6fe4)`.
  4. Write `*(u64*)(base + 0xf0bcc0) = 0`; `CALL_VA(0xc75040)(0)`.
  5. `st = CALL_VA(0xc75f74)(0)`; **if `st < 0` return `0`**.
  6. Initialize globals prior to lookaside init:
     - Empty `LIST_ENTRY` heads (`Flink = Blink = &self`): `0xf0a388`, `0xf0bcb0`, `0xf0bc90`.
     - Zero `u64`s: `0xf08d40`, `0xf08d48`, `0xf08a20`, `0xf08a28`, `0xf0d6d0`, `0xf0d6d8`, `0xf08978`, `0xf0bca0`.
     - `KEVENT` at `0xf0a380`: `+0x00 u16 = 0`, `+0x02 u8 = 6`, `+0x04 u32 = 0` (`WaitListHead` at `0xf0a388` above).
     - `CALL_VA(0x468ec0)` (`ExInitializeNPagedLookasideListInternal`, 8 args): `(base + 0xe27680, 0, 0, 0x200u32, 0x138u64, 0x72496f50u32 /* 'PoIr' */, 0u16, 0u32)`.
  7. Write `*(u64*)(base + 0xf08920) = 0`; empty `LIST_ENTRY` at `0xf08910`; `nb_fast_sub_1406c3a40(base + 0xf0c7c0, 0, 0xc18)` (`memset` zero `0xc18` bytes).
  8. Initialize dispatch/work-item globals:
     - `*(u32*)(base + 0xf0d3c0) |= 0xFFFF_FFFF` (sets to `0xFFFF_FFFF`).
     - `*(u64*)(base + 0xf0bc70) = base + 0x4a6ce0`; `*(u64*)(base + 0xf0bc78) = 0`; `*(u64*)(base + 0xf0bc80) = 0`; `*(u64*)(base + 0xf0bc60) = 0`.
     - `*(u8*)(base + 0xf05258) = (*(u8*)(base + 0xefeeb8) >> 2) & 1`; `*(u8*)(base + 0xf05259) = 0`; `*(u8*)(base + 0xf0525a) = 0`; `*(u64*)(base + 0xf05248) = 0`; `*(u64*)(base + 0xf05250) = 0`.
     - Zero 16 bytes at `0xf0d3c8..0xf0d3d7`.
     - `KEVENT` at `0xf0e800`: `+0x00 u16 = 1`, `+0x02 u8 = 6`, `+0x04 u32 = 1`, empty `LIST_ENTRY` at `0xf0e808`; `*(u8*)(base + 0xf0e818) = 0`; `*(u64*)(base + 0xf0e820) = 0`; `*(u64*)(base + 0xf0e828) = 0`.
     - Register 4 work-item objects via `CALL_VA(0x7538d8)(obj, routine, 0)` *(pass `r8 = 0` explicitly on every call; binary relied on `0x7538d8` preserving `r8`)*:
       - `(base + 0xf0e7c0, base + 0x753e90, 0)`
       - `(base + 0xf0e780, base + 0x753840, 0)`
       - `(base + 0xf0e740, base + 0xa86280, 0)`
       - `(base + 0xf0e700, base + 0xa862c0, 0)`
     - `*(u64*)(base + 0xf0acd0) = 0`; `*(u64*)(base + 0xf0acc8) = base + 0x109a8`.
     - `CALL_VA(0x7538d8)(base + 0xf088e0, base + 0xab5740, 0)`.
     - If `CALL_VA(0x4f7234)() != 0`: `CALL_VA(0x7538d8)(base + 0xf088a0, base + 0x764ef0, 0)`.
     - `CALL_VA(0x7538d8)(base + 0xf0de20, base + 0xad2820, 0)`.
  9. Zero `u64`s `0xf08880`, `0xf08888`, `0xf08840`, `0xf08848`, `0xf0e680`, `0xf0e688`; empty `LIST_ENTRY` at `0xf0e690`; `*(u8*)(base + 0xf0de00) = 0`.
  10. `CALL_VA(0xc3e518)()`; `st = CALL_VA(0xc3ec04)()`; **if `st < 0` return `0`**.
  11. Initialize locks, lists, events:
      - Zero `u64`s `0xf0bcd0`, `0xf0bce0`, `0xf0bce8`, `0xf0be10`, `0xf0be60`, `0xf0be68`, `0xe27f08`.
      - Empty `LIST_ENTRY`s at `0xf0be50`, `0xf0be20`, `0xf0be30`, `0xf0af48`, `0xf0be00`, `0xf0de80`, `0xf0de50`.
      - `KEVENT` at `0xf0be48`: `u16=1, u8=6, u32=1` (`WaitListHead` at `0xf0be50`).
      - `KEVENT` at `0xf0af40`: `u16=1, u8=6, u32=1` (`WaitListHead` at `0xf0af48`).
      - `FAST_MUTEX` at `0xf0de60`: `+0x00 u32=1`, `+0x08 u64=0`, `+0x10 u32=0`, `+0x18 u16=1`, `+0x1a u8=6`, `+0x1c u32=0` (`WaitListHead` at `0xf0de80`).
      - `CALL_VA(0xc3ccb8)()`.
  12. Watchdog/interval clamping (`0xe0b57c`):
      - Empty `LIST_ENTRY` at `0xf0bdf0`; `*(u64*)(base + 0xf0bde8) = 0`.
      - Let `v = *(u32*)(base + 0xe0b57c)`. If `v != 0`:
        - If `v == 0xFFFF_FFFF`: `v = 0x1e` (30); write `*(u32*)(base + 0xe0b57c) = 0x1e`.
        - Else if `v > 0x12c` (300, unsigned): `v = 0x12c`; write `*(u32*)(base + 0xe0b57c) = 0x12c`.
        - `*(u32*)(base + 0xf0ddf4) = (v + 0x3b) / v` (`ceil(60 / v)`, unsigned 32-bit div).
        - `*(u32*)(base + 0xf0ddf0) = (v + 0xb3) / v` (`ceil(180 / v)`, unsigned 32-bit div).
  13. Resource & callback setup:
      - `*(u64*)(base + 0xf0bde0) = 0`; `*(u64*)(base + 0xf0bdd0) = base + 0x493150`; `*(u64*)(base + 0xf0bdc0) = 0`; `*(u64*)(base + 0xf0bdd8) = 0x0000_0000_8000_0000`; `*(u32*)(base + 0xf0bd38) = 0xFFFF_FFFF`.
      - `CALL_VA(0x42f860)(base + 0xf0bd40, 0xFFFF_FFFFu32)` (`ExInitializeResourceLite2`).
      - `*(u64*)(base + 0xf0bcf0) = 0`; `FAST_MUTEX` at `0xf0bd00` (`+0x00 u32=1`, `+0x08 u64=0`, `+0x10 u32=0`, `+0x18 u16=1`, `+0x1a u8=6`, `+0x1c u32=0`, empty `LIST_ENTRY` at `0xf0bd20`).
      - `KEVENT` at `0xf0d5e0` (`u16=0, u8=6, u32=0`, empty `LIST_ENTRY` at `0xf0d5e8`).
      - Empty `LIST_ENTRY`s at `0xf0c100`, `0xf0c0e0`, `0xf0c0f0`, `0xf0c0d0`.
      - `*(u8*)(base + 0xf087a8) = 0`; `*(u64*)(base + 0xf0af60) = 0`; `*(u64*)(base + 0xf0af68) = 0`.
      - `nb_fast_sub_140285f3c(base + 0xf0c0d0, 0x10u32)`.
      - Empty `LIST_ENTRY` at `0xf0c0c0`; `CALL_VA(0x705150)()`.
      - `*(u64*)(base + 0xf0c0b8) = base + 0xf0bf44`; `CALL_VA(0x753134)(base + 0xf0bf44)`.
      - `*(u32*)(base + 0xf0c0a0) = 2`; `*(u64*)(base + 0xf0c0a4) = 5` *(unaligned 8-byte write: `0xf0c0a4 u32 = 5`, `0xf0c0a8 u32 = 0`)*; `*(u32*)(base + 0xf0c0ac) = 0xFFFF_FFFF`; `*(u32*)(base + 0xf0c0b0) = 0`; `*(u32*)(base + 0xf0c0b4) = 0xFFFF_FFFF`; `*(u32*)(base + 0xf0bf28) = 1`.
      - If `CALL_VA(0x5cd6f4)() != 0`: `*(u64*)(base + 0xf0d568) = 0`; empty `LIST_ENTRY` at `0xf0d570`.
  14. Subsystem phase-0 calls:
      - `*(u32*)(base + 0xe67798) = 0`; `*(u32*)(base + 0xe27f00) = 0xFFFF_FFFF`; `*(u32*)(base + 0xe27f04) = 2`.
      - Sequential 0-arg calls: `0xc3e6a8`, `0xc3b894`, `0xc3cad4`, `0xc3b7ec`, `0xc3fc6c`, `0x754770`; then `CALL_VA(0xc3e970)(0)`; then 0-arg `0xc3ce14`, `0x285170`.
      - `*(u64*)(base + 0xf0b220) = 0`; `*(u64*)(base + 0xf0b228) = 0`.
      - 0-arg calls: `0xc3fe80`, `0xc3d0c8`.
  15. Timers, DPCs, and additional events:
      - Empty `LIST_ENTRY`s at `0xf0c3e0`, `0xf0c400`, `0xf0d4d0`, `0xf0d508`, `0xf0d520`, `0xf085a8`, `0xe67688`, `0xf0c7a8`.
      - Zero `u64`s `0xf0c3f0`, `0xf0c3f8`, `0xf0c410`, `0xf0c418`, `0xf0d4e0`, `0xf0d4e8`, `0xf0d540`, `0xf0d558`, `0xf0d560`.
      - `*(u64*)(base + 0xf0bee8) = base + 0xb6f790`; `*(u32*)(base + 0xf0bee0) = 4`; `*(u8*)(base + 0xf0bee4) = 0`.
      - `*(u32*)(base + 0xf0d4c4) = 0`; `KEVENT` at `0xf0d500` (`u16=0, u8=6, u32=1`, `WaitListHead` at `0xf0d508`); `*(u32*)(base + 0xf0d518) = 0`; `*(u64*)(base + 0xf0d550) = base + 0x4a0060`.
      - `KTIMER` at `0xf085a0`: `u64@+0x00 = 0` then `u8@+0x00 = 8`, `WaitListHead` at `0xf085a8`, `u64@+0x18 (0xf085b8) = 0`, `u16@+0x38 (0xf085d8) = 0`, `u32@+0x3c (0xf085dc) = 0`.
      - `KDPC` at `0xf085e0`: `u32@+0x00 = 0x113`, `u64@+0x10 (0xf085f0) = 0`, `u64@+0x18 (0xf085f8) = base + 0x5d88b0`, `u64@+0x20 (0xf08600) = 0`, `u64@+0x38 (0xf08618) = 0`.
      - `KTIMER` at `0xe67680`: `u64@+0x00 = 0` then `u8@+0x00 = 8`, `WaitListHead` at `0xe67688`, `u64@+0x18 (0xe67698) = 0`, `u16@+0x38 (0xe676b8) = 0`, `u32@+0x3c (0xe676bc) = 0`.
      - `KEVENT` at `0xf0c7a0`: `u16=1, u8=6, u32=0` (`WaitListHead` at `0xf0c7a8`).
      - `CALL_VA(0xc40254)()`.
      - `KEVENT` at `0xf0dca8`: `u16=1, u8=6, u32=1`, empty `LIST_ENTRY` at `0xf0dcb0`; `CALL_VA(0xc3c7dc)()`.
  16. Final Phase 0 steps:
      - `*(u32*)(base + 0xf0c04c) = 0`; `*(u64*)(base + 0xf0c050) = 0x64`; `*(u64*)(base + 0xf0c058) = 0x64`; `*(u32*)(base + 0xf0c060) = 0x64`.
      - `CALL_VA(0xc402a8)(0)`; `CALL_VA(0xc404a4)(0)`.
      - `*(u64*)(base + 0xf07b20) = 0`; `*(u64*)(base + 0xf07b28) = 0`.
      - `CALL_VA(0xc4071c)()`; `CALL_VA(0xc3c1fc)(loader_block)`.
      - `st = CALL_VA(0xc3b268)()`; **if `st < 0` return `0`**.
      - `CALL_VA(0xc3c654)(0)`; `CALL_VA(0xc42558)(0)`; **return `1`**.

- **Phase 1 (`phase == 1`) — Exact Ordered Side Effects & Calls:**
  1. If `CALL_VA(0x4b0890)()` (`HviIsAnyHypervisorPresent`) returns `al != 0`: write `*(u32*)(base + 0xfc5350) = 0` and `*(u32*)(base + 0xe675d0) = 0`.
  2. Write `*(u64*)(base + 0xf0b240) = 0`, `*(u64*)(base + 0xf0b248) = 0`, `*(u32*)(base + 0xf0b2ec) = 0`; `CALL_VA(0x768550)(0)`.
  3. Let `v = *(u32*)(base + 0xfc6ffc)`; if `v < 0x10` (unsigned): write `*(u32*)(base + 0xf0c208) = v`.
  4. Zero `u64`s `0xf0c740`, `0xf0c748`, `0xf0c750`, `0xf0c758`.
  5. `CALL_VA(0xc42558)(1)`; `CALL_VA(0xc407ec)()`; `CALL_VA(0xc40a68)()`.
  6. Write `*(u64*)(base + 0xf07a70) = 0`, `*(u64*)(base + 0xf07a80) = 0`, `*(u64*)(base + 0xf07a90) = base + 0x768a00`, `*(u64*)(base + 0xf07a98) = 0`.
  7. `CALL_VA(0xc40e20)(1)`; `CALL_VA(0xc3c688)()`.
  8. Checked calls (abort and **return `0`** on first `status < 0`):
     - `CALL_VA(0xc40f14)()`
     - `CALL_VA(0xc3c24c)()`
     - `CALL_VA(0xc75f74)(1)`
     - `CALL_VA(0xc3b6b8)()`
  9. Unchecked calls: `CALL_VA(0x5d4c04)()`, `CALL_VA(0xc4122c)()`, `CALL_VA(0xc404a4)(1)`, `CALL_VA(0xc3b314)()`.
  10. `st = CALL_VA(0xad1cd0)` (`EmpProviderRegister`, 6 args): `(0u64, base + 0xb430, 1u32, base + 0x8710, 2u32, &emp_handle_u64)`; **if `st < 0` return `0`**.
  11. Local `rule_state: u32 = 1`; write `*(u8*)(base + 0xf07a10) = 0`; `CALL_VA(0xb75db0)(base + 0x297b8, &rule_state)` (`EmClientQueryRuleState`, return ignored); if `rule_state == 2`: write `*(u8*)(base + 0xf07a10) = 1`.
  12. `CALL_VA(0xc3ed78)()`; `CALL_VA(0x5d78e8)(0, 0)`; **return `1`**.

- **Phase 2 (`phase == 2`) — Exact Ordered Side Effects & Calls:**
  1. `CALL_VA(0xc413dc)()`; `CALL_VA(0xc1bdc0)(1)` (`HalReportResourceUsage`); `CALL_VA(0xc400e8)()`.
  2. `st = CALL_VA(0xc4169c)()`; **if `st < 0` return `0`**.
  3. `CALL_VA(0x745cf0)(base + 0x7531b0, 0, 0)` (`KeRegisterProcessorChangeCallback`).
  4. `CALL_VA(0x343474)(base + 0xf0be40)`; `CALL_VA(0xa5bb40)(1u8)`; `CALL_VA(0x32e3cc)(base + 0xf0be40)`.
  5. Let `cfg = *(u32*)(base + 0xfc5190)`; if `cfg != 0xFFFF_FFFF`: write `*(u32*)(base + 0xfc6d0c) = (cfg != 0) as u32`.
  6. `CALL_VA(0x754770)()`.
  7. `st = CALL_VA(0xc416e8)()`; **if `st < 0` return `0`**.
  8. `CALL_VA(0xa884d0)(0, 1)`.
  9. `CALL_VA(0x343474)(base + 0xf0dca0)`; `CALL_VA(0x32e8b8)()`; `CALL_VA(0x32e3cc)(base + 0xf0dca0)`.
  10. `CALL_VA(0xc40c98)()`; `CALL_VA(0xadafac)(0)`.
  11. `CALL_VA(0x6ada30)` (`ZwUpdateWnfStateData`, 7 args): `(base + 0x20c00, base + 0xf0d814, 4u32, 0u64, 0u64, 0u32, 0u32)`.
  12. `CALL_VA(0xc3b624)()`; **return `1`**.

- **Phase 3 (`phase == 3`) — Exact Ordered Side Effects & Calls:**
  1. `st = CALL_VA(0xc3d260)()`; **if `st < 0` return `0`**.
  2. `CALL_VA(0xc42558)(3)`; `CALL_VA(0xc75040)(3)`.
  3. Let `b = if *(u32*)(base + 0xe672f8) != 0 { *(u8*)(base + 0xe672f4) } else { 0 }`; `CALL_VA(0xc3e474)(b)`.
  4. `CALL_VA(0xc40798)()`; `CALL_VA(0xc3c764)()`; `CALL_VA(0xc41844)()`.
  5. `CALL_VA(0xc75f74)(3)` *(return status intentionally ignored)*.
  6. `st = CALL_VA(0xc3d070)()`; **if `st < 0` return `0`**.
  7. Interrupt-target policy based on `mode = *(u32*)(base + 0xfc5288)`:
     - If `mode == 0`: write `*(u32*)(base + 0xfc50e4) = 2`; `CALL_VA(0x762710)(1u8, 1u8)`.
     - Else if `mode == 1`:
       - `st = CALL_VA(0x4c4e10)(2u32, 0u64, &target_info)` (`HalGetInterruptTargetInformation`).
       - If `st < 0`: write `*(u32*)(base + 0xfc50e4) = 2`; `CALL_VA(0x762710)(1u8, 0u8)`.
       - Else (`st >= 0`):
         - `t = target_info.u32[+0x14]`; write `*(u32*)(base + 0xfc518c) = t`.
         - If `t == 3`: write `*(u32*)(base + 0xfc5354) = target_info.u32[+0x18]` and `*(u32*)(base + 0xfc5314) = 8`.
         - `r = CALL_VA(0x7530dc)()`; write `*(u32*)(base + 0xfc50e4) = (r == 0) as u32`.
     - Else (`mode >= 2`): write `*(u32*)(base + 0xfc50e4) = 0`; `CALL_VA(0x762710)(0u8, 1u8)`.
  8. `CALL_VA(0x5cd748)()`; `CALL_VA(0xc3ba74)(loader_block)`; `CALL_VA(0xc3b9ec)()`.
  9. **Indirect HAL callback (`0x6b77f0` CFG dispatch):** load `fn_ptr = *(u64*)(base + 0xe00b10)`; invoke `res = call_va0(fn_ptr)` (`u8`).
     - If `res != 0` **OR** (`(*(u32*)(base + 0xf0e840)).wrapping_sub(1) <= 2` [i.e., value in `{1, 2, 3}`] **AND** `*(u32*)(base + 0xf0e844) != 0`):
       - `CALL_VA(0x5d4f10)(*(u32*)(base + 0xf0e844))`.
  10. `CALL_VA(0x76a748)()`; `CALL_VA(0xb76400)()`; `CALL_VA(0x753ee0)(0)`.
  11. Diagnostic telemetry notifications (`0x9d6a68`):
      - If `*(u8*)(base + 0xfc3788) != 0`: `CALL_VA(0x9d6a68)(0x10u32, 0x0fu32, 0, 0)`.
      - If `*(u8*)(base + 0xf0c134) != 0`: `CALL_VA(0x9d6a68)(0x11u32, 0x07u32, 0, 0)`.
      - Let `ext = *(u64*)(loader_block + 0xf0)`, `code = 0u32`.
      - If `(*(u8*)(ext + 0xa58) & 0x08) != 0`: write `*(u8*)(base + 0xf0d4a0) = 1`; `code = 4`.
      - If `(*(u32*)(base + 0xfc6ad0) & 0x02) == 0 && *(u8*)(base + 0xfc6ac4) != 0`: `code = 0x17` *(overrides `4` if both hold)*.
      - If `code != 0`: `CALL_VA(0x9d6a68)(0x15u32, code, 0, 0)`.
  12. `CALL_VA(0xc3e970)(3)`; `CALL_VA(0xaa17b0)()`.
  13. Policy bitmask `pflags = *(u32*)(base + 0xf0c16c)`:
      - If `(pflags & 0x01) != 0`: write `0xf0c13e u8 = 1`, `0xf0c140 u32 = 0x64`, `0xf0c144 u32 = 0x190`, `0xf0c148 u32 = 0x0a`, `0xf0c14c u32 = 0xffff`, `0xf0c160 u32 = 4`, `0xf0c168 u32 = 2`.
      - If `(pflags & 0x02) != 0`: write `0xf0c120 u32 = 0x01010101`, `0xf0c124 u16 = 0x0101`, `0xf0c126 u8 = 1`, `0xf0c131 u16 = 0x0101`.
  14. `CALL_VA(0x9d6540)()`; `CALL_VA(0xc41a18)()`; `CALL_VA(0xc40e20)(3)`; `CALL_VA(0x285170)()`.
  15. Local `wnf_val: u32 = 1`; `CALL_VA(0xa38b88)(1)`; `CALL_VA(0x6ada30)(base + 0x20bd8, &wnf_val, 4u32, 0u64, 0u64, 0u32, 0u32)`.
  16. `CALL_VA(0xc402a8)(3)`; `CALL_VA(0xb76450)()`; `CALL_VA(0x767b7c)()`; `CALL_VA(0xc40c1c)()`; `CALL_VA(0xc3e88c)()`.
  17. `ext = *(u64*)(loader_block + 0xf0)`; write `*(u8*)(base + 0xf0d4c1) = ((*(u32*)(ext + 0x84) >> 28) & 1) as u8`.
  18. `CALL_VA(0x7532f0)()`; `CALL_VA(0x767914)()`.
  19. `ext = *(u64*)(loader_block + 0xf0)`; if `(*(u32*)(ext + 0xa58) & 0x8000) != 0`: write `*(u8*)(base + 0xf0d4c0) = 1`. Copy 16 bytes `ext + 0x1120..0x112f` -> `base + 0xf0d4b0..0xf0d4bf`.
  20. `CALL_VA(0xb76400)()`; `CALL_VA(0xc3cd54)()`; `CALL_VA(0xb76450)()`; `CALL_VA(0xc3c654)(3)`; `CALL_VA(0xc41ac8)()`.
  21. Nine consecutive 0-arg calls: `0x75323c`, `0x75332c`, `0x7532b4`, `0x75345c`, `0x7533e4`, `0x753200`, `0x753278`, `0x7533a8`, `0x75ec00`.
  22. Write `*(u8*)(base + 0xf07b30) = ((*(u32*)(loader_block + 0x108) >> 1) & 1) as u8`.
  23. `CALL_VA(0x776060)()`; `CALL_VA(0xc41324)()`; `CALL_VA(0x5d44e8)()`; `CALL_VA(0xc3e9bc)()`.
  24. If `CALL_VA(0x4f7234)() != 0`: `CALL_VA(0x753420)()`.
  25. `CALL_VA(0xc3eaa0)()`; `CALL_VA(0x4b10bc)(1)`; `CALL_VA(0xc3d1bc)()`; `CALL_VA(0xc3cecc)()`; `CALL_VA(0xc41370)()`; **return `1`**.

- **Quirks:**
  - `QUIRK-BATCH90-0001-A`: Phase 0 writes `*(u32*)(base + 0xf0c0a4..0xf0c0ab) = 5u64` as a single 4-byte-aligned 64-bit store (zeros `+0xf0c0a8`).
  - `QUIRK-BATCH90-0001-B`: Phase 3 ignores the return value of `0xc75f74(3)` even though Phases 0 and 1 abort on negative returns from `0xc75f74`.
  - `QUIRK-BATCH90-0001-C`: Phase `>= 4` still stores `phase` to `0xf0bcc8` before returning `1`.

- **Test Vectors:**
  1. `phase = 4, loader_block = NULL` -> stores `4` to `0xf0bcc8`, executes zero calls, returns `1`.
  2. `phase = 0, loader_block = &lb`, `0xc75f74(0)` returns `0xC000009A` -> aborts immediately after `0xc75f74`, returns `0`.
  3. `phase = 0`, `*(u32*)0xe0b57c == 0xFFFFFFFF` -> updates `0xe0b57c = 30`, `0xf0ddf4 = (30+59)/30 = 2`, `0xf0ddf0 = (30+179)/30 = 6`.
  4. `phase = 0`, `*(u32*)0xe0b57c == 500` -> clamps `0xe0b57c = 300`, `0xf0ddf4 = (300+59)/300 = 1`, `0xf0ddf0 = (300+179)/300 = 1`.
  5. `phase = 0`, `*(u32*)0xe0b57c == 0` -> leaves `0xe0b57c`, `0xf0ddf4`, `0xf0ddf0` untouched.
  6. `phase = 3`, `mode = *(u32*)0xfc5288 == 1`, `HalGetInterruptTargetInformation` succeeds with `info+0x14 = 3, info+0x18 = 0x42`, `0x7530dc()` returns `0` -> sets `0xfc518c = 3`, `0xfc5354 = 0x42`, `0xfc5314 = 8`, `0xfc50e4 = 1`, does not call `0x762710`.

---

### 3.2 `NT-BATCH90-0002` — `sub_140adceec` (Software Licensing Marshaled TLV Parameter Unpacker & Callback Dispatcher)

- **Location:** RVA `0xadceec..0xadd4c9` | `.pdata` `1501 B` | `nat` `1500 B` | Section `PAGE` | `preserve_rax = 0` | `hal = []`
- **Signature (`argc = 4`):**
  ```
  fn sub_140adceec(
      in_list: *const SlArgList /* rcx */,
      ctx: *const SlContext /* rdx */,
      _unused: u32 /* r8d */,
      out_list: *mut SlArgList /* r9 */,
  ) -> i32 /* NTSTATUS */
  ```
- **Exact Struct & Global Layouts:**

  | Struct / Global | Byte Offset | Width / Type | Semantics |
  |---|---:|---|---|
  | `SlArgList` (`in_list`, `out_list`) | `+0x00` | `u32` | `count`: number of length-prefixed records |
  | `SlArgList` | `+0x04` | `u32` | `total_size`: total byte size of `data` buffer |
  | `SlArgList` | `+0x08` | `*mut u8` (`u64`) | `data`: contiguous sequence of `{ len: u32, payload: [u8; len] }` records |
  | `SlContext` (`ctx`) | `+0x10` | `u32` | `size_a`: used in post-callback `u32` overflow guard |
  | `SlContext` (`ctx`) | `+0x20` | `u32` | `size_b`: used in post-callback `u32` overflow guard |
  | Global `0xfd83e8` (`PAGEDATA`) | — | `u64` | Function pointer for 9-arg SL callback (dispatched via `0x6b77f0`) |

- **Record Indexing Helper (`get_entry(data, idx)`):**
  - Starts `p = data`. For `i` in `0..=idx`:
    - `len = *(u32*)p`, `payload = p.wrapping_add(4)`. If `payload < p`: return `STATUS_INTEGER_OVERFLOW` (`0xC0000095`).
    - If `i < idx`: `next = payload.wrapping_add(len as usize)`; if `next < payload`: return `0xC0000095`; `p = next`.
    - If `i == idx`: return `(len, if len != 0 { payload } else { NULL })`.
- **UTF-16LE String Record Copy Helper (`copy_wstr(len, ptr)`):**
  - Reject with `STATUS_DATA_ERROR` (`0xC000003E`) if: `len == 0`, `(len & 1) != 0`, `*(u16*)(ptr + ((len >> 1) * 2) - 2) != 0`, `CALL_VA(0x458db0)(ptr, len as u64, &cb_len)` (`RtlStringCbLengthW`) `< 0`, `cb_len + 2 != len as u64`, or `alloc_len = ((((cb_len >> 1) * 2) + 2) as u32) == 0`.
  - Allocate `buf = nb_fast_sub_140b800f0(0x100 /* Paged */, alloc_len as usize, 0x20534c53 /* 'SLS ' */)`. If `NULL`, return `STATUS_NO_MEMORY` (`0xC0000017`).
  - `nb_fast_RtlCopyMemory(buf, ptr, alloc_len as usize)`; return `buf`.
- **Exact Control Flow:**
  1. If `ctx == NULL || out_list == NULL || in_list.data == NULL || in_list.count <= 3`: return `STATUS_INVALID_PARAMETER` (`0xC000000D`).
  2. **Entry 3:** `(len3, ptr3) = get_entry(in_list.data, 3)`. If `len3 != 8`: return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`). Read `val3: u64 = *(u64*)ptr3`. If `in_list.count <= 4`: return `0xC000000D`.
  3. **Entry 4:** `(len4, ptr4) = get_entry(in_list.data, 4)`. If `len4 != 4`: return `0xC0000023`. Read `val4: u32 = *(u32*)ptr4`. If `in_list.count <= 5`: return `0xC000000D`.
  4. **Entry 5:** `(len5, ptr5) = get_entry(in_list.data, 5)`; `str5 = copy_wstr(len5, ptr5)`.
  5. **Entry 6:** Re-read `data = in_list.data`. If `data == NULL || in_list.count <= 6`: goto cleanup with `0xC000000D`. `(len6, ptr6) = get_entry(data, 6)`; `str6 = copy_wstr(len6, ptr6)`.
  6. **Entries 7, 8, 9:** Re-read `data = in_list.data`. If `data == NULL || in_list.count <= 7`: goto cleanup with `0xC000000D`. `(len7, ptr7) = get_entry(data, 7)`. If `in_list.count <= 8`: goto cleanup with `0xC000000D`. `(len8, ptr8) = get_entry(data, 8)`. If `in_list.count <= 9`: goto cleanup with `0xC000000D`. `(len9, ptr9) = get_entry(data, 9)`.
  7. **Indirect Dispatch:** Load `cb = *(u64*)(base + 0xfd83e8)`. If `cb == 0`: goto cleanup with `STATUS_NOT_SUPPORTED` (`0xC00000BB`).
     - Invoke `cb_status = call_va9(cb, val4, str5, str6, ptr7, len7, ptr8, len8, ptr9, len9)` (`NTSTATUS`).
     - If `cb_status < 0`: goto cleanup returning `cb_status`.
  8. **Context Overflow Guard:** Compute checked 32-bit unsigned additions `t1 = ctx.size_a.checked_add(0x30)`, `t2 = t1.checked_add(4)`, `t3 = t2.checked_add(ctx.size_b)`. If any overflows `u32`: goto cleanup with `0xC0000095`.
  9. **Serialize 2-Entry Output List:**
     - Write `out_list.total_size = 0x14` (20 bytes).
     - Allocate `out_buf = nb_fast_sub_140b800f0(0x100, 0x14, 0x20534c53)`. If `NULL`: goto cleanup with `0xC0000017`.
     - Write `out_list.data = out_buf`, `out_list.count = 0`.
     - `tagged_status = (cb_status as u32) | 0x1000_0000` (sets bit 28).
     - Append Entry 0 (4 bytes): verify `out_buf + 4 >= out_buf` and `out_buf + 8 <= out_buf + out_list.total_size`; write `*(u32*)(out_buf + 0) = 4`, `*(u32*)(out_buf + 4) = tagged_status`; `out_list.count = 1`.
     - Append Entry 1 (8 bytes): walk existing `out_list.count` entries to `out_buf + 8`, verify bounds `<= out_buf + out_list.total_size`; write `*(u32*)(out_buf + 8) = 8`, `*(u64*)(out_buf + 12) = val3`; `out_list.count = 2`.
     - Return status `0` (`STATUS_SUCCESS`).
  10. **Cleanup:** Free `str5` (if non-null) and `str6` (if non-null) via `CALL_VA(0xb80870)(ptr, 0)` (`ExFreePoolWithTag`). Return status.

- **Quirks:**
  - `QUIRK-BATCH90-0002-A`: On `out_buf` allocation failure, `out_list.total_size` has already been overwritten with `0x14` before returning `STATUS_NO_MEMORY`.
  - `QUIRK-BATCH90-0002-B`: Output Entry 0 unconditionally sets bit 28 (`| 0x1000_0000`) on `cb_status`.
  - `QUIRK-BATCH90-0002-C`: Entries 0..2 are skipped over (only their lengths are read for traversal) and never validated.

- **Test Vectors:**
  1. `ctx = NULL` -> returns `0xC000000D`.
  2. `in_list.count = 10`, Entry 3 has `len = 4` -> returns `0xC0000023`.
  3. `in_list.count = 10`, Entry 5 has `len = 6` with payload `[0x41, 0x00, 0x00, 0x00, 0x00, 0x00]` (embedded NUL, `RtlStringCbLengthW` returns `cb_len = 2`, `2 + 2 != 6`) -> returns `0xC000003E`.
  4. Valid 10 entries, `*(u64*)0xfd83e8 == 0` -> frees `str5` and `str6`, returns `0xC00000BB`.
  5. Valid 10 entries (`val3 = 0x1122334455667788`, `val4 = 7`), callback returns `0x00000000`, `ctx.size_a = 0xFFFF_FFD0, ctx.size_b = 0` -> `0xFFFF_FFD0 + 0x30` wraps -> returns `0xC0000095`.
  6. Same as (5) with `ctx.size_a = 0x10, ctx.size_b = 0x20` -> returns `0`; `out_list = { count: 2, total_size: 20, data: [u32(4), u32(0x10000000), u32(8), u64(0x1122334455667788)] }`.

---

### 3.3 `NT-BATCH90-0003` — `sub_140741e28` (`GT4` — PnP Driver Database Hive Mount & Node Registration)

- **Location:** RVA `0x741e28..0x7422c8` | `.pdata` `1184 B` | `nat` `1183 B` | Section `PAGE` | `preserve_rax = 0` | `hal = ['xmm_zero_copy']`
- **Signature (`argc = 5`, **`GT4`**):**
  ```
  fn sub_140741e28(
      ctx: *mut DrvDbCtx /* rcx */,
      flags: u32 /* edx */,
      reg_path: *const UNICODE_STRING /* r8 */,
      node_name: *const UNICODE_STRING /* r9 */,
      hive_path: *const UNICODE_STRING /* [entry_rsp + 0x28] */,
  ) -> i32 /* NTSTATUS */
  ```
- **Exact Struct & Global Layouts:**

  | Struct / Global | Byte Offset | Width / Type | Semantics |
  |---|---:|---|---|
  | `DrvDbNode` (output of `0x7402cc`) | `+0x10` | `UNICODE_STRING` (16 B) | Node symlink name (`+0x10 u16 Length`, `+0x12 u16 MaxLength`, `+0x18 *const u16 Buffer`, also passed directly as node name string) |
  | `DrvDbNode` | `+0x20` | `UNICODE_STRING` (16 B) | Hive registry root path (`+0x20 u16 Length` used for `alloc = Length + 0x20`) |
  | `DrvDbNode` | `+0x30` | `UNICODE_STRING` (16 B) | Hive file path (`+0x30 u16 Length`, `+0x38 *const u16 Buffer`) |
  | `DrvDbNode` | `+0x40` | `u32` | `node_flags` (bit 0 = already mounted) |
  | `DrvDbNode` | `+0x48` | `u64` | Database/context handle passed to property get/set calls |
  | Global `0xe66398` (`.data`) | — | `u64` | PnP database handle passed as `arg1` to `0x8f63f8`, `0x8e1570`, `0x8ef4c8` |
  | Global `0xfd9aa8` (`PAGEDATA`) | — | `u64` | Security descriptor pointer for `OBJECT_ATTRIBUTES` |
  | `.rdata` `0x21b88`, `0x22900` | — | `DEVPROPKEY` (20 B) | Property keys (`GUID = 8163eb00-142c-4f7a-94e1-a274cc47dbba`, distinct PIDs) |
  | `PAGE` string literals | `0xaf6d40`, `0xaf6d70`, `0xaf6dc0`, `0xaf6e60` | UTF-16LE | `L"\\System32\\config\\"`, `L"\\DriverStore\\Nodes"`, `L"DriverDatabase"`, `L"%wZ\\%ws"` |

- **Exact Control Flow:**
  1. Zero locals (`key_handle = 0`, `dir_handle = 0`, `symlink_handle = 0`, `fmt_buf = NULL`, `mounted = 0`, `node = NULL`); `nb_fast_RtlInitUnicodeString(&dup_str, NULL)`.
  2. `st = CALL_VA(0x7402cc)(ctx, flags, node_name, hive_path, &node)`. If `st < 0`: goto Cleanup.
  3. **Hive Mount (only if `(node.node_flags & 1) == 0`):**
     - `alloc_bytes: usize = (node.hive_reg_root.Length as usize) + 0x20`.
     - `fmt_buf = nb_fast_sub_140b800f0(0x100, alloc_bytes, 0x62647050 /* 'Ppdb' */)`. If `NULL`: `st = STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`), goto Cleanup.
     - `st = CALL_VA(0x482f08)(fmt_buf, alloc_bytes >> 1, base + 0xaf6e60, &node.hive_reg_root, base + 0xaf6dc0)` (`RtlStringCchPrintfW`, 5 args). If `st < 0`: goto Cleanup.
     - `mount_flags: u32 = (if (flags & 0x08) != 0 { 2 } else { 0 }) | (if (flags & 0x40) != 0 { 1 } else { 0 })`.
     - `st = CALL_VA(0x83281c)(mount_flags /* rcx */, ctx, reg_path, 0 /* dead r9 */, fmt_buf, mount_flags, 0 /* dead arg7 */, node)` (8 args). If `st < 0`: goto Cleanup.
     - `mounted = 1`.
  4. **Registration & Symlink Path (only if `(flags & 0x08) != 0`):**
     - **Set Property 1 (`0x21b88`):** `st = CALL_VA(0x8f63f8)` (10 args): `(*(u64*)(base+0xe66398), node+0x18, 7u32, node+0x48, 0u64, base+0x21b88, 0x12u32, node.hive_file_path.Buffer, (node.hive_file_path.Length as u32) + 2, 0u32)`. If `st < 0`: goto Cleanup.
     - **Derive `dir_prefix` (`UNICODE_STRING`):**
       - `dir_prefix.Buffer = node.hive_file_path.Buffer`.
       - `nb_fast_RtlInitUnicodeString(&tmp, base + 0xaf6d40 /* L"\\System32\\config\\" */)`.
       - `hit = nb_fast_RtlFindUnicodeSubstring(&node.hive_file_path, &tmp, 1)`.
       - If `hit != NULL`: `prefix_bytes = (((hit as u32).wrapping_sub(dir_prefix.Buffer as u32) >> 1) * 2) as u16`.
       - Else: start `len = node.hive_file_path.Length`. While `len > 2 && dir_prefix.Buffer[(len >> 1) - 1] != 0x005C ('\\')`: `len -= 2`. After loop, if `len > 2 && dir_prefix.Buffer[(len >> 1) - 1] == 0x005C`: `len -= 2`. Set `prefix_bytes = len`.
       - `dir_prefix.Length = prefix_bytes`; `dir_prefix.MaximumLength = prefix_bytes`.
     - **Optional Symlink (`(flags & 0x10) != 0`):**
       - `nb_fast_RtlInitUnicodeString(&tmp, base + 0xaf6d70 /* L"\\DriverStore\\Nodes" */)`.
       - `OA = { 0x30, 0, &tmp, 0x250, *(u64*)(base+0xfd9aa8), 0 }`.
       - `st = CALL_VA(0x6aa910)(&dir_handle, 0xF000Fu32, &OA)` (`ZwOpenDirectoryObject`). If `st < 0`: goto Cleanup.
       - `OA = { 0x30, dir_handle, &node.symlink_name (node+0x10), 0x250, *(u64*)(base+0xfd9aa8), 0 }`.
       - `st = CALL_VA(0x6ab710)(&symlink_handle, 0xF0001u32, &OA, &dir_prefix)` (`ZwCreateSymbolicLinkObject`). If `st < 0`: goto Cleanup.
     - **Query & Populate Property 2 (`0x22900`):**
       - `qst = CALL_VA(0x8e1570)` (11 args): `(*(u64*)(base+0xe66398), node+0x18, 7u32, node+0x48, 0u64, base+0x22900, &prop_type, 0u64, 0u32, &prop_size, 0u32)`.
       - If `qst == 0xC0000225` (`STATUS_NOT_FOUND`):
         - `st = nb_fast_RtlDuplicateUnicodeString(1, &dir_prefix, &dup_str)`. If `st < 0`: goto Cleanup.
         - `st = CALL_VA(0x8f63f8)` (10 args): `(*(u64*)(base+0xe66398), node+0x18, 7u32, node+0x48, 0u64, base+0x22900, 0x12u32, dup_str.Buffer, (dup_str.Length as u32) + 2, 0u32)`. If `st < 0`: goto Cleanup.
     - **Open & Register Node Key:**
       - `st = CALL_VA(0x8ef4c8)(*(u64*)(base+0xe66398), 0x80000002u32, node+0x18, 0u64, 0x02000000u32, &key_handle)` (6 args). If `st < 0`: goto Cleanup.
       - `st = CALL_VA(0x82699c)(0 /* dead */, node+0x18, 3u32, 0 /* dead */, key_handle)` (5 args).
       - If `st == 0x40000000` (`STATUS_OBJECT_NAME_EXISTS`): `st = 0`.
       - Else if `st < 0`: goto Cleanup.
  5. **Commit:** `CALL_VA(0x74066c)()` (0 args); set `node = NULL` (disarms rollback).
  6. **Cleanup:**
     - Close non-zero handles in order: `key_handle`, `symlink_handle`, `dir_handle` via `CALL_VA(0x6a9ff0)` (`ZwClose`).
     - `nb_fast_RtlFreeUnicodeString(&dup_str)`.
     - If `fmt_buf != NULL`: `CALL_VA(0xb80870)(fmt_buf, 0)`.
     - If `node != NULL`: if `mounted != 0`, `CALL_VA(0x8329c0)(0 /* dead */, ctx)`; then `CALL_VA(0x7405c8)(node)`.
     - Return `st`.

- **Quirks:**
  - `QUIRK-BATCH90-0003-A`: When `0x8e1570` returns any status other than `STATUS_NOT_FOUND` (`0xC0000225`), the error is ignored and execution proceeds to `0x8ef4c8`.
  - `QUIRK-BATCH90-0003-B`: Path-stripping fallback never shrinks `dir_prefix.Length` below `2` bytes (e.g., `L"\\foo"` becomes `L"\\"`).

- **Test Vectors:**
  1. `0x7402cc` returns `0xC0000034` -> no pool alloc, calls `RtlFreeUnicodeString(&empty)`, returns `0xC0000034`.
  2. `node_flags = 1`, `flags = 0` -> skips mount and registration, calls `0x74066c()`, returns `0`.
  3. `hive_file_path = L"\\Device\\HarddiskVolume1\\Windows\\System32\\config\\DRIVERS"` -> `RtlFindUnicodeSubstring` matches `L"\\System32\\config\\"` at char 31 -> `dir_prefix` = `L"\\Device\\HarddiskVolume1\\Windows"` (`Length = 62`).
  4. `hive_file_path = L"\\Device\\V1\\Custom\\DRIVERS"` (no `\System32\config\`) -> strips `\DRIVERS` -> `dir_prefix` = `L"\\Device\\V1\\Custom"` (`Length = 34`).
  5. `flags = 0x08`, `0x82699c` returns `0x40000000` -> normalized to `0`, commits via `0x74066c()`, closes `key_handle`, returns `0`.

---

### 3.4 `NT-BATCH90-0004` — `sub_140c42c48` (Boot-Time Registry CPU-Set Affinity Loader)

- **Location:** RVA `0xc42c48..0xc4305a` | `.pdata` `1042 B` | `nat` `1041 B` | Section `INIT` | `preserve_rax = 0` | `hal = ['xmm_zero_copy']`
- **Signature (`argc = 0`):**
  ```
  fn sub_140c42c48() -> i32 /* NTSTATUS */
  ```
- **Exact Pool Workspace (`0x640` B, NonPaged `0x40`, Tag `'PspP' = 0x50707350`) & Global Layouts:**

  | Region / Struct | Byte Offset | Width / Type | Semantics |
  |---|---:|---|---|
  | Workspace `buf` | `+0x000..+0x0ff` | `[u8; 256]` | Zero-padded value payload buffer (referenced by `MaskBufDesc`) |
  | Workspace `buf` (`KEY_VALUE_FULL_INFORMATION`) | `+0x100..+0x217` | `0x118` B | `+0x108 u32 DataOffset`, `+0x10c u32 DataLength`, `+0x110 u32 NameLength` (low `u16` used), `+0x114 [u16; ...]` `Name` |
  | Workspace `buf` (`entry_aff: KAFFINITY_EX`) | `+0x218..+0x31f` | `0x108` B | `+0x218 u16 Count=1`, `+0x21a u16 Size=0x20`, `+0x21c u32=0`, `+0x220 [u64; 32] Bitmap` |
  | Workspace `buf` (`accum_aff: KAFFINITY_EX`) | `+0x320..+0x427` | `0x108` B | `+0x320 u16 Count=1`, `+0x322 u16 Size=0x20`, `+0x324 u32=0`, `+0x328 [u64; 32] Bitmap` |
  | Workspace `buf` (`KEY_BASIC_INFORMATION`) | `+0x428..+0x63f` | `0x218` B | Passed with `Length = 0x216` (2 B reserved for manual NUL); `+0x434 u32 NameLength`, `+0x438 [u16; ...]` `Name` |
  | Local `MaskBufDesc` | `+0x00` / `+0x04` / `+0x08` | `u32` / `u32` / `*mut u8` | `{ size: 0x100, pad: 0, buf: buf }` (passed as `rdx` to `0xc43060`) |
  | `INIT` strings | `0xc79fb0` / `0xc79fa0` | UTF-16LE | Root key path (`Length = 0xb0, MaxLength = 0xb2`); `L"Masks"` (`Length = 0x0a, MaxLength = 0x0c`) |
  | Globals (`ALMOSTRO`) | `0xfc6db8`, `0xfc7068`, `0xfc7318` | `u64` each | Object-type/domain context, SecurityDescriptor, RootDirectory handle |

- **Exact Control Flow:**
  1. `buf = nb_fast_sub_140b800f0(0x40, 0x640, 0x50707350)`. If `NULL`: return `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`).
  2. Init `entry_aff` (`buf+0x218`) and `accum_aff` (`buf+0x320`): `*(u64*)aff = 0x0020_0001`, zero 256 bitmap bytes via `nb_fast_sub_1406c3a40`.
  3. Open root key (`0xc79fb0`, `Length=0xb0, MaxLength=0xb2`, `OA.Attributes = 0x240`, `Access = 0x08`) via `CALL_VA(0x6aa050)` (`ZwOpenKey`).
     - If `st < 0`: set return status `0` if `st == 0xC0000034` (`STATUS_OBJECT_NAME_NOT_FOUND`), else `st`; goto Cleanup.
  4. **Outer Subkey Loop (`sub_idx = 0`):**
     - `st = CALL_VA(0x6aa450)(root_key, sub_idx, 0, buf + 0x428, 0x216, &res_len)` (`ZwEnumerateKey`).
     - If `st == 0x8000001A` (`STATUS_NO_MORE_ENTRIES`): set return status `0`, break to Cleanup.
     - `sub_idx += 1`. If `st < 0`: continue outer loop.
     - Write NUL terminator `*(u16*)(buf + 0x438 + ((*(u32*)(buf + 0x434) >> 1) * 2)) = 0`; `nb_fast_RtlInitUnicodeString(&sub_name, buf + 0x438)`.
     - Open `sub_key` under `root_key` (`Access = 0x08`, `Attr = 0x240`). If `st < 0`: break to Cleanup returning `st`.
     - Open `masks_key` (`L"Masks"`) under `sub_key` (`Access = 0x01`, `Attr = 0x240`). If `st < 0`: break to Cleanup returning `st`.
     - **Inner Value Loop (`val_idx = 0`):**
       - `vst = CALL_VA(0x6aa070)(masks_key, val_idx, 1, buf + 0x100, 0x118, &res_len)` (`ZwEnumerateValueKey`).
       - If `vst == 0x8000001A`: break inner loop.
       - `val_idx += 1`. If `vst < 0`: continue inner loop.
       - Construct `val_ustr = { Length: *(u16*)(buf+0x110), MaxLength: same, Buffer: buf+0x114 }`.
       - If `CALL_VA(0x98dbf0)(&val_ustr, 10u32, &group_num) < 0` (`RtlUnicodeStringToInteger`): continue inner loop.
       - `nb_fast_sub_1406c3a40(buf, 0, 0x100)`.
       - `copy_len = min(*(u32*)(buf + 0x10c), 0x100)`.
       - `nb_fast_RtlCopyMemory(buf, buf + 0x100 + (*(u32*)(buf + 0x108) as usize), copy_len as usize)`.
       - `CALL_VA(0xc43060)((group_num as u16) as u32, &MaskBufDesc, &entry_aff)`.
       - `CALL_VA(0x3ba0e0)(&accum_aff, &entry_aff, &accum_aff)` (`KeOrAffinityEx2`).
     - **Register Non-Empty Affinity:**
       - If `CALL_VA(0x33c2a0)(&accum_aff) == 0` (`KeIsEmptyAffinityEx` returns `0` = non-empty):
         - Build `OA = { 0x30, *(u64*)0xfc7318, &sub_name, 0x250, *(u64*)0xfc7068, 0 }`.
         - `cst = CALL_VA(0x78297c)(&OA, 0xE0007u32, 0u64, 1u32, *(u64*)0xfc6db8, &obj, 0u64)` (7 args).
         - If `cst < 0`: **continue outer loop directly** *(see Quirk A)*.
         - `sst = CALL_VA(0x78295c)(obj, *(u64*)0xfc6db8, &accum_aff)`.
         - If `sst < 0`: `nb_fast_ObfDereferenceObjectWithTag(obj, 0x746c6644 /* 'Dflt' */)`; **continue outer loop directly** *(see Quirk A)*.
         - Reset `accum_aff`: `nb_fast_sub_1406c3a40(&accum_aff.Bitmap, 0, (accum_aff.Count as usize) << 3)`; `accum_aff.Count = 1`.
     - Close `sub_key` (`sub_key = 0`) and `masks_key` (`masks_key = 0`) via `CALL_VA(0x6a9ff0)`; continue outer loop.
  5. **Cleanup:** Free `buf` via `CALL_VA(0xb80870)(buf, 0)`; close any non-zero handles in order `masks_key`, `sub_key`, `root_key` via `CALL_VA(0x6a9ff0)`; return status.

- **Quirks:**
  - `QUIRK-BATCH90-0004-A`: If `0x78297c` or `0x78295c` fails (`< 0`), the loop jumps directly to the next `ZwEnumerateKey` iteration without closing `sub_key`/`masks_key` and without clearing `accum_aff`.
  - `QUIRK-BATCH90-0004-B`: Missing root key (`STATUS_OBJECT_NAME_NOT_FOUND`) is treated as success (`0`).

- **Test Vectors:**
  1. `ExAllocatePool2` returns `NULL` -> returns `0xC000009A`.
  2. Root `ZwOpenKey` returns `0xC0000034` -> frees `buf`, returns `0`.
  3. Root `ZwOpenKey` returns `0xC0000022` -> frees `buf`, returns `0xC0000022`.
  4. Root has 1 subkey with 1 valid value `"0"` (`DataLength = 0x180`) -> copies clamped `0x100` bytes to `buf[0..0x100]`, calls `0xc43060(0, ...)`, `KeOrAffinityEx2`, creates & commits object, resets `accum_aff`, closes all 3 handles, frees `buf`, returns `0`.

---

### 3.5 `NT-BATCH90-0005` — `sub_140810450` (`SdbpGetManifestedMergeStubAlloc` — Manifested SDB Stub Path Lookup)

- **Location:** RVA `0x810450..0x8107ed` | `.pdata` `925 B` | `nat` `924 B` | Section `PAGE` | `preserve_rax = 0` | `hal = []`
- **Signature (`argc = 2`):**
  ```
  fn sub_140810450(out_path: *mut *mut u16 /* rcx */, sdb_name: *const u16 /* rdx */) -> i32 /* NTSTATUS */
  ```
- **Exact Struct & Global Layouts:**

  | Table / Struct | Byte Offset | Width / Type | Semantics |
  |---|---:|---|---|
  | Built-in SDB table `0x9778..0x9898` (`.rdata`) | `i * 0x20 + 0x00` (`i in 0..9`) | `*const u16` | 9 entries (stride `0x20`), each starting with UTF-16LE SDB name pointer |
  | `KEY_VALUE_PARTIAL_INFORMATION` | `+0x04` / `+0x0c` | `u32` / `[u16; ...]` | `Type` (must be `1` = `REG_SZ`) and `Data` (UTF-16LE string) |
  | `KEY_VALUE_BASIC_INFORMATION` | `+0x0c` | `[u16; ...]` | `Name` (UTF-16LE stub path string) |
  | `.rdata` reg key path `0x3b4c0` | — | UTF-16LE | `L"Software\\Microsoft\\Windows NT\\Cu..."` |
  | `.rdata` log strings | `0x3b5f0`, `0x3b3a0..0x3b5c8` | ASCII | Function name `"SdbpGetManifestedMergeStubAlloc"` + 10 error format strings |

- **Exact Control Flow:**
  1. If `out_path == NULL`: return `STATUS_INVALID_PARAMETER_1` (`0xC00000EF`).
  2. Write `*out_path = NULL`.
  3. `st = CALL_VA(0x810d9c)(&disabled_flag)` (`SdbpGetMergeSdbsDisabled`).
     - If `st < 0`: `CALL_VA(0x943e5c)(1, base+0x3b5f0, 0x471, base+0x3b5c8, st)`; return `st`.
     - If `disabled_flag != 0`: return `STATUS_OBJECT_NAME_NOT_FOUND` (`0xC0000034`).
  4. `st = CALL_VA(0x817a54)(&reg_key, base + 0x3b4c0, 0x80000100u32, 1u32)` (`AslRegistryGetKey`).
     - If `st < 0`: if `st != 0xC0000034`, log `(1, 0x3b5f0, 0x481, 0x3b580, st)`; goto Cleanup returning `st`.
  5. **Whitelist Check:** Scan `i = 0..9` comparing `nb_fast__wcsicmp(sdb_name, *(u64*)(base + 0x9778 + i*0x20)) == 0`. If none match: `st = 0xC0000034`, goto Cleanup.
  6. `name_wlen = wcslen(sdb_name)`; `partial_size: u32 = (2 * name_wlen + 0x12) as u32`.
     - `partial_buf = CALL_VA(0x9416a4)(0, partial_size)`. If `NULL`: log `(1, 0x3b5f0, 0x495, 0x3b478)`, `st = STATUS_NO_MEMORY` (`0xC0000017`), goto Cleanup.
  7. **Value Search Loop (`val_idx = 0`):**
     - `st = CALL_VA(0x6aa070)(reg_key, val_idx, 2 /* Partial */, partial_buf, partial_size, &res_len)`.
     - If `st == 0x80000005` (`STATUS_BUFFER_OVERFLOW`) or `st == 0xC0000023` (`STATUS_BUFFER_TOO_SMALL`): `val_idx += 1`, continue.
     - If `st == 0x8000001A` (`STATUS_NO_MORE_ENTRIES`): `st = 0xC0000034`, goto Cleanup.
     - If `st < 0`: log `(1, 0x3b5f0, 0x4a8, 0x3b4a0)`, goto Cleanup returning `st`.
     - If `*(u32*)(partial_buf + 4) == 1 && nb_fast__wcsicmp(sdb_name, partial_buf + 0x0c) == 0`: break (match at `val_idx`).
     - Else: `val_idx += 1`, continue.
  8. **Query Matched Value Name:**
     - `basic_size: u32 = (2 * wcslen(sdb_name) + 0x21a) as u32`.
     - `basic_buf = CALL_VA(0x9416a4)(0, basic_size)`. If `NULL`: log `(1, 0x3b5f0, 0x4b9, 0x3b438)`, `st = 0xC0000017`, goto Cleanup.
     - `st = CALL_VA(0x6aa070)(reg_key, val_idx, 0 /* Basic */, basic_buf, basic_size, &res_len)`.
     - If `st < 0`: log `(1, 0x3b5f0, 0x4c4, 0x3b458)`, goto Cleanup returning `st`.
     - If `(res_len as u64) + 2 > basic_size as u64`: log `(1, 0x3b5f0, 0x4c9, 0x3b3e0)`, `st = 0xC0000023`, goto Cleanup.
  9. **SystemRoot Normalization & Allocation:**
     - `sysroot = CALL_VA(0xa29970)()` (`RtlGetNtSystemRoot`); `root_wlen = wcslen(sysroot)`.
     - If `nb_fast__wcsnicmp(sysroot, basic_buf + 0x0c, root_wlen) == 0`:
       - `st = CALL_VA(0x818e60)(&stub_alloc, basic_buf + 0x0c + 2 * root_wlen)`.
       - If `st < 0`: log `(1, 0x3b5f0, 0x4dd, 0x3b408)`, goto Cleanup (freeing `stub_alloc` if non-null).
     - Else:
       - `st = CALL_VA(0x93df94)(&stub_alloc, basic_buf + 0x0c)`.
       - If `st < 0`: log `(1, 0x3b5f0, 0x4e4, 0x3b3a0)`, goto Cleanup (freeing `stub_alloc` if non-null).
     - If `stub_alloc == NULL`: log `(1, 0x3b5f0, 0x4eb, 0x3b3c0)`, `st = 0xC0000017`, goto Cleanup.
     - Write `*out_path = stub_alloc`; `stub_alloc = NULL` (transfer ownership); `st = 0`.
  10. **Cleanup:**
      - If `reg_key != 0 && reg_key != u64::MAX` (`reg_key.wrapping_sub(1) <= u64::MAX - 2`): `CALL_VA(0x6a9ff0)(reg_key)`.
      - Free non-null buffers in order: `stub_alloc`, `partial_buf`, `basic_buf` via `CALL_VA(0x940fe4)(0 /* dead */, ptr)`.
      - Return `st`.

- **Test Vectors:**
  1. `out_path = NULL` -> returns `0xC00000EF`.
  2. `disabled_flag = 1` -> sets `*out_path = NULL`, returns `0xC0000034` without opening registry.
  3. `sdb_name = L"unknown.sdb"` (not in 9-entry table `0x9778..0x9898`) -> closes `reg_key`, returns `0xC0000034`.
  4. Matched `REG_SZ` value whose Name is `L"C:\\Windows\\apppatch\\custom.sdb"` and `RtlGetNtSystemRoot()` is `L"C:\\Windows"` -> calls `0x818e60(&stub_alloc, L"\\apppatch\\custom.sdb")`, stores `*out_path = stub_alloc`, returns `0`.
  5. Matched `REG_SZ` value whose Name is `L"D:\\alt\\custom.sdb"` -> calls `0x93df94(&stub_alloc, L"D:\\alt\\custom.sdb")`, stores `*out_path = stub_alloc`, returns `0`.

---

### 3.6 `NT-BATCH90-0006` — `sub_1405eb8c8` (`GT4` — `RtlpIdnToAsciiOrNameprepUnicode`)

- **Location:** RVA `0x5eb8c8..0x5ebc1b` | `.pdata` `851 B` | `nat` `850 B` | Section `.text` | `preserve_rax = 0` | `hal = []`
- **Signature (`argc = 9`, **`GT4`**):**
  ```
  fn sub_1405eb8c8(
      flags: u32 /* ecx */,
      src: *const u16 /* rdx */,
      src_len: i32 /* r8d */,
      dst: *mut u16 /* r9 */,
      out_len: *mut i32 /* [entry_rsp + 0x28] */,
      to_ascii: u8 /* [entry_rsp + 0x30] */,
      norm_buf: *mut u16 /* [entry_rsp + 0x38], capacity >= 0x200 u16s */,
      _unused_norm_cap: u32 /* [entry_rsp + 0x40], ignored */,
      ascii_buf: *mut u16 /* [entry_rsp + 0x48], capacity >= 0x203 u16s */,
  ) -> i32 /* NTSTATUS */
  ```
  *(Note: In the native binary, caller passes a 10th constant arg `ascii_cap = 0x203` at `entry_rsp + 0x50`; MSVC reused the dead `arg8` and `arg10` stack slots as local byte spills. Clean-room implementations declare 9 parameters and use local variables.)*

- **Flags Bitmask (`flags`):**
  - Bit 0 (`0x1`): `IDN_ALLOW_UNASSIGNED`
  - Bit 1 (`0x2`): `IDN_USE_STD3_ASCII_RULES`
  - Bit 2 (`0x4`): `IDN_RAW_PUNYCODE`
  - Bits `3..31` (`0xFFFF_FFF8`): reserved (must be 0).

- **Exact Control Flow:**
  1. **Early Validation (returns `0xC000000D` WITHOUT writing `*out_len`):**
     - Fail if `src == NULL` OR `src_len < -1` OR `out_len == NULL`.
     - Read `dst_cap = *out_len`. Fail if `dst_cap < 0` OR `(dst_cap > 0 && dst == NULL)` OR `(flags & 0xFFFF_FFF8) != 0`.
  2. **Resolve Length & Strip Single Trailing NUL:**
     - `has_nul: u8 = 0`.
     - If `src_len == -1`:
       - If `nb_fast_sub_14043a690(src, 0x7FFF_FFFF, &cch) < 0`: return `0xC000000D` (without modifying `*out_len`).
       - `src_len = (cch as i32) + 1`.
     - If `src_len > 0 && src[(src_len - 1) as usize] == 0`: `has_nul = 1`; `src_len -= 1`.
  3. **ASCII Fast Path:**
     - If `nb_fast_sub_1407909b8(src, src_len, (flags & 4 != 0) as u8, ((flags >> 1) & 1) as u8) != 0`:
       - If `src_len == 0`: return `STATUS_ILLEGAL_CHARACTER` (`0xC0000716`) *(without modifying `*out_len`)*.
       - `out_n = src_len + (has_nul as i32)`.
       - If `dst != NULL && dst_cap != 0`:
         - If `out_n > dst_cap`: `*out_len = 0`; return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`).
         - `nb_fast_RtlCopyMemory(dst as *mut u8, src as *const u8, (out_n as usize) * 2)`.
       - `*out_len = out_n`; return `0`.
  4. **Normalization (`norm_buf` limit `0x1ff` `u16`s):**
     - Helper `map_norm_err(st, produced)`: `*out_len = 0`; if `st == 0 || st == 0xC0000023 || st == 0xC0000717 || produced > 0` return `0xC0000716`, else return `st`.
     - Init `prefix_len = 0`, `norm_pos = 0`, `rem_cap = 0x1ff`, `norm_dst = norm_buf`.
     - If `(flags & 4) != 0`:
       - `prefix_len = nb_fast_sub_1405eb544(src, src_len)`. If `prefix_len == 0`: `*out_len = 0`; return `0xC0000716`.
       - `io_len = 0x1ff`; `st = CALL_VA(0x793090)(1 /* NormalizationC */, src, prefix_len, norm_buf, &io_len)`.
       - `norm_pos = io_len`. If `st < 0 || norm_pos == 0`: return `map_norm_err(st, norm_pos)`.
       - `norm_dst = norm_buf.add(norm_pos as usize)`; `rem_cap = 0x1ff - norm_pos`.
     - If `prefix_len < src_len`:
       - `form = (((flags & 1) ^ 1) << 8) + 0x0d` (`0x10d` if unassigned disallowed, `0x00d` if allowed).
       - `io_len = rem_cap`; `st = CALL_VA(0x793090)(form, src.add(prefix_len as usize), src_len - prefix_len, norm_dst, &io_len)`.
       - If `st < 0 || io_len == 0`: return `map_norm_err(st, io_len)`.
       - `norm_pos += io_len`.
     - **Trailing Dot / NUL Check:** If `norm_pos > 0`:
       - `last_n = norm_buf[(norm_pos - 1) as usize]`.
       - If `last_n == 0x002E` (`'.'`): check `last_s = src[(src_len - 1) as usize]` is in `{0x002E, 0x3002, 0xFF0E, 0xFF61}`; otherwise `*out_len = 0` and return `0xC0000716`.
       - Else if `last_n == 0`: `*out_len = 0`; return `0xC0000716`.
  5. **Punycode Conversion / Validation (`0x791144`, 6 args):**
     - `puny_len = 0x203`; `st = CALL_VA(0x791144)(norm_buf, norm_pos, ascii_buf, &puny_len, (flags & 4 != 0) as u8, ((flags >> 1) & 1) as u8)`.
     - If `puny_len == 0`: `*out_len = 0`; return `st`.
  6. **Final Output Copy (or Size Query when `dst == NULL || dst_cap == 0`):**
     - If `to_ascii != 0`:
       - If `has_nul != 0`: if `puny_len >= 0x203`, `*out_len = 0`, return `0xC0000716`; else `ascii_buf[puny_len] = 0`, `puny_len += 1`.
       - If `dst != NULL && dst_cap != 0`: if `puny_len > dst_cap`, `*out_len = 0`, return `0xC0000023`; else copy `puny_len * 2` bytes from `ascii_buf` to `dst`.
       - `*out_len = puny_len`; return `0`.
     - Else (`to_ascii == 0`):
       - If `has_nul != 0`: if `norm_pos > 0x1ff`, `*out_len = 0`, return `0xC0000716`; else `norm_buf[norm_pos] = 0`, `norm_pos += 1`.
       - If `dst != NULL && dst_cap != 0`: if `norm_pos > dst_cap`, `*out_len = 0`, return `0xC0000023`; else copy `norm_pos * 2` bytes from `norm_buf` to `dst`.
       - `*out_len = norm_pos`; return `0`.

- **Test Vectors:**
  1. `flags = 0x8`, valid pointers, `*out_len = 10` -> returns `0xC000000D`, `*out_len` remains `10`.
  2. `src = L""`, `src_len = -1`, `flags = 0`, fast-path returns `1` -> `src_len` becomes `0` (`has_nul = 1`), returns `0xC0000716`, `*out_len` unchanged.
  3. `src = L"example.com\0"`, `src_len = -1`, `dst = NULL`, `*out_len = 0` -> fast-path returns `1`, writes `*out_len = 12`, returns `0`.
  4. `src = L"a\u3002"`, `src_len = 2`, normalized to `L"a."` -> trailing dot matches `0x3002`, accepted.
  5. `src` normalizing to trailing `'.'` whose last source char is `0x2024` (ONE DOT LEADER) -> rejected with `0xC0000716`, `*out_len = 0`.
  6. `to_ascii = 0`, `has_nul = 1`, `norm_pos = 0x1ff` -> appends NUL at `norm_buf[0x1ff]`, `norm_pos = 0x200`; `norm_pos = 0x200` would return `0xC0000716`.

---

### 3.7 `NT-BATCH90-0007` — `sub_140682470` (IPI-Synchronized Two-Phase Barrier Page-Table Access Worker)

- **Location:** RVA `0x682470..0x68278f` | `.pdata` `799 B` | `nat` `798 B` | Section `.text` | `preserve_rax = 0` | `hal = ['xmm_zero_copy']`
- **Signature (`argc = 4`):**
  ```
  fn sub_140682470(
      _unused: u64 /* rcx */,
      work_ctx: *mut PatchWorkCtx /* rdx */,
      completion_counter: *mut AtomicI32 /* r8 */,
      barrier: *mut BarrierState /* r9 */,
  ) -> ()
  ```
- **Exact Struct & Global Layouts:**

  | Struct / Global | Byte Offset | Width / Type | Semantics |
  |---|---:|---|---|
  | `BarrierState` (`barrier`) | `+0x00` | `AtomicU32` | Bits `0..29`: remaining CPU arrivals; bit 30 (`0x4000_0000`): parked-waiter flag; bit 31 (`0x8000_0000`): phase toggle bit |
  | `BarrierState` (`barrier`) | `+0x04` | `u32` | `reset_count`: initial CPU count reloaded when remaining count hits 0 |
  | `PatchWorkCtx` (`work_ctx`) | `+0x00` | `u64` | `target_va`: virtual address to walk and access |
  | `PatchWorkCtx` | `+0x08` | `u64` | `buffer`: data buffer pointer |
  | `PatchWorkCtx` | `+0x10` | `u32` | `size` / `arg5` (passed to `0x681e94` or `r8d` of `0x681d44`) |
  | `PatchWorkCtx` | `+0x14` | `u32` | `aux` / `arg6` (passed to `0x681e94` or `r9d` of `0x681d44`) |
  | `PatchWorkCtx` | `+0x18` | `u32` | `op_flags`: bit 0 (`1` = write mode, `0` = read mode) |
  | `PatchWorkCtx` | `+0x1c` | `i32` (OUT) | `status`: `NTSTATUS` written by leader CPU |
  | Local `pte_levels` | `[rsp+0x48..+0x67]` | `[u64; 4]` (32 B) | Zeroed on entry; populated by `0x3f8b70(target_va, &pte_levels)` (levels `0..=3`) |
  | Globals (`ALMOSTRO`) | `0xfc52ac`, `0xfc6af8`, `0xfc6b78` | `u32` each | Spin-wait mask (`0xfc52ac`), hypervisor feature flags (`& 0x40` at `0xfc6af8`; `& 0x20000` at `0xfc6b78`) |

- **Reusable Two-Phase Barrier Primitive (`barrier_sync(barrier) -> bool` [returns `true` on leader CPU]):**
  1. `old = barrier.state.fetch_sub(1, SeqCst)`; `new = old.wrapping_sub(1)`.
  2. `next_phase = (!new) & 0x8000_0000`.
  3. If `(new & 0x3FFF_FFFF) == 0` (**Leader CPU**):
     - `prev = barrier.state.swap(next_phase | barrier.reset_count, SeqCst)`.
     - If `(prev & 0x4000_0000) != 0`: `CALL_VA(0x221420)(barrier)`.
     - Return `true`.
  4. Else (**Waiter CPU**):
     - `spins = 0u32`, `hv_yields = 0u32`.
     - While `(barrier.state.load(Relaxed) & 0x8000_0000) != next_phase`:
       - `spins = spins.wrapping_add(1)`.
       - If `(spins & *(u32*)(base + 0xfc52ac)) == 0 && (*(u32*)(base + 0xfc6af8) & 0x40) != 0 && nb_fast_sub_14022b560() != 0`:
         - `hv_yields = hv_yields.wrapping_add(1)`.
         - If `CALL_VA(0x4fbcfc)() != 0 && (*(u32*)(base + 0xfc6b78) & 0x20000) != 0 && (hv_yields & 7) == 0`:
           - `cur = barrier.state.load(Relaxed)`.
           - While `(cur & 0x8000_0000) != next_phase`:
             - `armed = cur | 0x4000_0000`.
             - Match `barrier.state.compare_exchange(cur, armed, SeqCst, Relaxed)`:
               - `Ok(_)`: loop `{ let mut exp = armed; CALL_VA(0x4fb50c)(barrier, &exp, 4u32); cur = barrier.state.load(Relaxed); if cur != armed { break; } }`.
               - `Err(actual)`: `cur = actual`.
         - Else: `nb_fast_sub_14022b530(spins)`.
       - Else: `spin_loop_hint()` (`pause`).
     - Return `false`.

- **Exact Main Flow:**
  1. Zero local `pte_levels = [0u64; 4]`.
  2. `is_leader = barrier_sync(barrier)`.
  3. **If `is_leader`:**
     - `va = work_ctx.target_va`; `CALL_VA(0x3f8b70)(va, &mut pte_levels)`.
     - Walk `lvl` from `3` down to `0`:
       - `pte_ptr = pte_levels[lvl]`; `pte = nb_fast_sub_1402995c0(pte_ptr)`.
       - If `(pte & 0x01) == 0` (not valid): `status = STATUS_ACCESS_VIOLATION` (`0xC0000005`), jump to step 3d.
       - If `(pte & 0x80) != 0` (LargePage) OR `lvl == 0`: break with `(pte_ptr, pte)`.
     - If `(work_ctx.op_flags & 1) != 0` (write mode):
       - If `(pte & 0x800) == 0` (bit 11 clear): `status = 0xC0000005`, jump to step 3d.
       - If `(pte & 0x42) == 0` (both Write bit 1 and Dirty bit 6 clear):
         - `CALL_VA(0x298530)(pte_ptr, pte | 0x42)`.
         - `obj = CALL_VA(0x292dc0)(va)`; `a = CALL_VA(0x2a59a0)(obj)`; `b = CALL_VA(0x68379c)(obj)`.
         - `CALL_VA(0x5bd5a4)(va, b, if a != 1 { 2u32 } else { 0u32 })` (TB flush).
     - Execute access:
       - If `(work_ctx.op_flags & 1) != 0`: `status = CALL_VA(0x681e94)(va, u64::MAX, 0u64, work_ctx.buffer, work_ctx.size, work_ctx.aux, 0 /* dead */, 1u32)` (8 args).
       - Else: `status = CALL_VA(0x681d44)(work_ctx.buffer, va, work_ctx.size, work_ctx.aux)` (4 args).
     - Step 3d: write `work_ctx.status = status`.
  4. **All CPUs:** `barrier_sync(barrier)` (exit barrier).
  5. **All CPUs:** `completion_counter.fetch_sub(1, SeqCst)` (`lock dec`).

- **Test Vectors:**
  1. Single CPU (`barrier = { state: 1, reset_count: 1 }`), read mode (`op_flags = 0`), level-3 PTE has bit 0 = 0 -> leader sets `work_ctx.status = 0xC0000005`, toggles `barrier.state` twice (`1 -> 0x80000001 -> 0x00000001`), decrements `completion_counter` by 1.
  2. Single CPU, write mode (`op_flags = 1`), level-2 LargePage PTE = `0x881` (Valid + LargePage + bit 11, bits 1 & 6 clear), `0x2a59a0` returns `0` -> writes `0x8C3` via `0x298530`, calls `0x5bd5a4(va, b, 2)`, invokes `0x681e94`, stores return status in `work_ctx.status`.
  3. Single CPU, write mode, PTE = `0x8C3` (bit 11 & bit 1/6 already set) -> skips `0x298530` and TB flush, directly calls `0x681e94`.
  4. Two CPUs (`barrier = { state: 2, reset_count: 2 }`): CPU 0 decrements `2 -> 1`, spins until CPU 1 flips bit 31 (`0x80000002`), skips `work_ctx`, hits exit barrier, decrements `completion_counter`.

---

### 3.8 `NT-BATCH90-0008` — `sub_1409589a0` (`CmpInsertSecurityCellList` — Hive Security Cell List Insertion)

- **Location:** RVA `0x9589a0..0x958c81` | `.pdata` `737 B` | `nat` `736 B` | Section `PAGE` | `preserve_rax = 0` | `hal = []`
- **Signature (`argc = 4`):**
  ```
  fn sub_1409589a0(
      hive: *mut HHIVE /* rcx */,
      key_cell: u32 /* edx */,
      sec_cell: u32 /* r8d */,
      use_key_security: u8 /* r9b */,
  ) -> i32 /* NTSTATUS */
  ```
- **Exact Struct Layouts:**

  | Struct | Byte Offset | Width / Type | Semantics |
  |---|---:|---|---|
  | `HHIVE` (`hive`) | `+0x8c` | `u8` (bit 0) | Flat-hive flag: `1` -> use `0x85d200`/`0x8651c0`; `0` -> use `0x85d250`/`0x85e4e0` |
  | `HcellRelease` (5 locals, 8 B each) | `+0x00` / `+0x04` | `u32` / `u32` | Initialized to `{ cell: 0xFFFF_FFFF, bin: 0 }` |
  | `CM_KEY_NODE` | `+0x02` | `u16` | `Flags`: bit 2 (`0x0004`) = `KEY_HIVE_ENTRY` (root key) |
  | `CM_KEY_NODE` | `+0x10` | `u32` | `Parent`: parent key `HCELL_INDEX` |
  | `CM_KEY_NODE` | `+0x2c` | `u32` | `Security`: key's `CM_KEY_SECURITY` `HCELL_INDEX` |
  | `CM_KEY_SECURITY` | `+0x04` | `u32` | `Flink`: next security `HCELL_INDEX` in circular list |
  | `CM_KEY_SECURITY` | `+0x08` | `u32` | `Blink`: previous security `HCELL_INDEX` in circular list |

- **Exact Control Flow:**
  - Helpers `map(hive, cell, rel)` and `release(hive, rel)` dispatch on `(hive.flags_8c & 1) != 0`.
  1. Init all 5 `HcellRelease` locals to `{ 0xFFFF_FFFF, 0 }`; pointers `next_sec = NULL`, `prev_sec = NULL`, `anchor_node = NULL`, `key_node = NULL`, `linked = 0u8`.
  2. `sec_ptr = map(hive, sec_cell, &rel_sec)`.
  3. **Case A — Volatile Security Cell (`(sec_cell as i32) < 0`, bit 31 set):**
     - `sec_ptr.Blink = sec_cell`; `sec_ptr.Flink = sec_cell`; jump to Step 5.
  4. **Case B — Stable Security Cell (`(sec_cell as i32) >= 0`):**
     - `key_node = map(hive, key_cell, &rel_key)`.
     - If `use_key_security != 0`: `anchor_node = key_node`.
     - Else if `(key_node.Flags & 0x0004) != 0` (`KEY_HIVE_ENTRY`):
       - `sec_ptr.Blink = sec_cell`; `sec_ptr.Flink = sec_cell`; jump to Step 5.
     - Else: `anchor_node = map(hive, key_node.Parent, &rel_parent)`.
     - `prev_sec = map(hive, anchor_node.Security, &rel_prev_sec)`.
     - `next_sec = map(hive, prev_sec.Flink, &rel_next_sec)`.
     - `st = CALL_VA(0x860620)(hive, anchor_node.Security, 0u32, 0u32)` (`HvMarkCellDirty`). If `st < 0`: goto Cleanup returning `st`.
     - `st = CALL_VA(0x860620)(hive, prev_sec.Flink, 0u32, 0u32)`. If `st < 0`: goto Cleanup returning `st`.
     - Splice into circular list:
       - `sec_ptr.Flink = prev_sec.Flink`
       - `sec_ptr.Blink = next_sec.Blink`
       - `prev_sec.Flink = sec_cell`
       - `next_sec.Blink = sec_cell`
       - `linked = 1`.
  5. **Cache Registration & Rollback:**
     - `st = CALL_VA(0x958c88)(hive, sec_cell, 0u32)`.
     - If `st < 0`:
       - If `linked != 0`: restore `prev_sec.Flink = sec_ptr.Flink` and `next_sec.Blink = sec_ptr.Blink`.
       - Goto Cleanup returning `st`.
     - Else: set return status `0` (`STATUS_SUCCESS`, normalizing any positive `st` to `0`).
  6. **Cleanup (strict release order):**
     1. If `next_sec != NULL`: `release(hive, &rel_next_sec)`.
     2. If `prev_sec != NULL`: `release(hive, &rel_prev_sec)`.
     3. If `anchor_node != NULL && anchor_node != key_node`: `release(hive, &rel_parent)`.
     4. If `key_node != NULL`: `release(hive, &rel_key)`.
     5. If `sec_ptr != NULL`: `release(hive, &rel_sec)`.
     6. Return status.

- **Test Vectors:**
  1. `sec_cell = 0x80000020` (volatile), `0x958c88` returns `0` -> self-links `Flink = Blink = 0x80000020`, never maps `key_cell`, releases `rel_sec`, returns `0`.
  2. `sec_cell = 0x100`, `use_key_security = 0`, `key_node.Flags = 0x0004` -> self-links `sec_ptr`, does not map parent, releases `rel_key` & `rel_sec`, returns `0`.
  3. `sec_cell = 0x300`, `use_key_security = 1`, `key_node.Security = 0x100` (list `0x100 <-> 0x200`), `0x958c88` fails with `0xC000009A` -> splices `0x100 <-> 0x300 <-> 0x200`, then rolls back `prev.Flink = 0x200` and `next.Blink = 0x100`, does NOT double-release `rel_parent`, returns `0xC000009A`.
  4. Same as (3) with `use_key_security = 0`, `key_node.Flags = 0`, `key_node.Parent = 0x40`, `0x958c88` returns `0` -> maps `parent`, splices `0x300` after `parent.Security`, releases all 5 cells in exact reverse order, returns `0`.

---

### 3.9 `NT-BATCH90-0009` — `sub_1405ff5c8` (Zlib `_tr_flush_block` — Deflate Block Flusher)

- **Location:** RVA `0x5ff5c8..0x5ff889` | `.pdata` `705 B` | `nat` `704 B` | Section `.text` | `preserve_rax = 0` | `hal = []`
- **Signature (`argc = 4`):**
  ```
  fn sub_1405ff5c8(
      s: *mut DeflateState /* rcx */,
      buf: *const u8 /* rdx */,
      stored_len: u32 /* r8d */,
      last: i32 /* r9d */,
  ) -> ()
  ```
- **Exact Struct & `.rdata` Table Layouts:**

  | Struct / Table | Byte Offset | Width / Type | Semantics |
  |---|---:|---|---|
  | `ZStream` (`*(u64*)(s + 0x00)`) | `+0x0048` | `i32` | `data_type` (`2` = `Z_UNKNOWN`) |
  | `DeflateState` (`s`) | `+0x0000` | `*mut ZStream` | `strm` |
  | `DeflateState` | `+0x0010` | `*mut u8` | `pending_buf` |
  | `DeflateState` | `+0x0028` | `u32` | `pending` (output byte cursor in `pending_buf`) |
  | `DeflateState` | `+0x00fc` | `i32` | `level` (`<= 0` = stored-only) |
  | `DeflateState` | `+0x0100` | `u32` | `strategy` (`4` = `Z_FIXED`) |
  | `DeflateState` | `+0x010c` | `[CtData; 573]` | `dyn_ltree` (4 B/entry: `{ fc: u16, dl: u16 }`) |
  | `DeflateState` | `+0x0a00` | `[CtData; 61]` | `dyn_dtree` |
  | `DeflateState` | `+0x0af4` | `[CtData; 39]` | `bl_tree` (`bl_tree[i].dl` at `s + 0xaf6 + 4*i`) |
  | `DeflateState` | `+0x0b90` | `TreeDesc` | `l_desc` (`+0x0b98 u32 max_code`) |
  | `DeflateState` | `+0x0ba8` | `TreeDesc` | `d_desc` (`+0x0bb0 u32 max_code`) |
  | `DeflateState` | `+0x0bc0` | `TreeDesc` | `bl_desc` |
  | `DeflateState` | `+0x174c` | `u32` | `opt_len` (dynamic block bit count) |
  | `DeflateState` | `+0x1750` | `u32` | `static_len` (static block bit count) |
  | `DeflateState` | `+0x175c` | `u16` | `bi_buf` (low byte `+0x175c`, high byte `+0x175d`) |
  | `DeflateState` | `+0x1760` | `i32` | `bi_valid` (valid bit count in `bi_buf`, `0..15`) |
  | `.rdata` `0x36fa0` | `+0x00..+0x12` | `[u8; 19]` | RFC 1951 `bl_order`: `[16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15]` |
  | `.rdata` `0x36b20` / `0x36850` | — | `*const CtData` | `static_ltree` / `static_dtree` |

- **Inline Bit-Emit Helper (`send_3bits(s, val: u16)`):**
  - If `s.bi_valid > 13` (signed):
    - `w: u16 = s.bi_buf | (val << (s.bi_valid as u8))`; `s.bi_buf = w`.
    - `s.pending_buf[s.pending as usize] = (w & 0xFF) as u8`; `s.pending += 1`.
    - `s.pending_buf[s.pending as usize] = ((w >> 8) & 0xFF) as u8`; `s.pending += 1`.
    - `shift = 16u8.wrapping_sub(s.bi_valid as u8)`; `s.bi_valid -= 13`; `s.bi_buf = val >> shift`.
  - Else (`s.bi_valid <= 13`):
    - `s.bi_buf |= val << (s.bi_valid as u8)`; `s.bi_valid += 3`.

- **Exact Control Flow:**
  1. `max_blindex: i32 = 0`.
  2. If `s.level > 0`:
     - If `s.strm.data_type == 2`: `s.strm.data_type = CALL_VA(0x6000c4)(s)`.
     - `CALL_VA(0x5ffa80)(s, &s.l_desc)`; `CALL_VA(0x5ffa80)(s, &s.d_desc)`.
     - `nb_fast_sub_140600544(s, &s.dyn_ltree, s.l_desc.max_code)`.
     - `nb_fast_sub_140600544(s, &s.dyn_dtree, s.d_desc.max_code)`.
     - `CALL_VA(0x5ffa80)(s, &s.bl_desc)`.
     - Set `max_blindex = 18`; while `max_blindex >= 3`:
       - `idx = bl_order[max_blindex as usize] as usize`; if `s.bl_tree[idx].dl != 0` break; `max_blindex -= 1`.
     - `s.opt_len = s.opt_len.wrapping_add((3 * max_blindex + 17) as u32)`.
     - `static_lenb = s.static_len.wrapping_add(10) >> 3`.
     - `opt_lenb = s.opt_len.wrapping_add(10) >> 3`.
     - If `static_lenb <= opt_lenb || s.strategy == 4`: `opt_lenb = static_lenb`.
  3. Else (`s.level <= 0`):
     - `static_lenb = stored_len.wrapping_add(5)`; `opt_lenb = static_lenb`.
  4. **Emit Block:**
     - If `stored_len.wrapping_add(4) <= opt_lenb && buf != NULL`:
       - `nb_fast_sub_1405ff890(s, buf, stored_len, last)`.
     - Else if `static_lenb == opt_lenb`:
       - `send_3bits(s, (2 + last) as u16)`.
       - `nb_fast_sub_1405ffcc8(s, base + 0x36b20, base + 0x36850)`.
     - Else:
       - `send_3bits(s, (4 + last) as u16)`.
       - `nb_fast_sub_140600660(s, s.l_desc.max_code + 1, s.d_desc.max_code + 1, (max_blindex + 1) as u32)`.
       - `nb_fast_sub_1405ffcc8(s, &s.dyn_ltree, &s.dyn_dtree)`.
  5. `nb_fast_sub_14060040c(s)`.
  6. If `last != 0`: `nb_fast_sub_1405ffa20(s)`.

- **Test Vectors:**
  1. `s.level = 0`, `buf != NULL`, `stored_len = 100`, `last = 0` -> `opt_lenb = static_lenb = 105`, `104 <= 105`, calls `_tr_stored_block(s, buf, 100, 0)`, then `init_block(s)`, does NOT call `bi_windup`.
  2. `s.level = 6`, `s.strategy = 4` (`Z_FIXED`), `stored_len = 200`, `static_len = 800` (`static_lenb = 101`), `opt_len = 400`, `bi_valid = 14`, `bi_buf = 0x1234`, `last = 1` -> forces `opt_lenb = static_lenb = 101`, emits 3-bit value `3`: `w = 0x1234 | (3 << 14) = 0xD234`, appends `[0x34, 0xD2]` to `pending_buf`, `pending += 2`, `bi_valid = 1`, `bi_buf = 3 >> 2 = 0`, calls `compress_block(s, static_ltree, static_dtree)`, `init_block(s)`, `bi_windup(s)`.
  3. `s.level = 6`, `s.strategy = 0`, `stored_len = 500`, `static_len = 2000` (`static_lenb = 251`), all `bl_tree[bl_order[3..=18]].dl == 0` -> `max_blindex = 2`, adds `3*2 + 17 = 23` to `opt_len` (suppose `opt_len` becomes `1000` -> `opt_lenb = 126 < 251`), `bi_valid = 5`, `bi_buf = 0x0015`, `last = 0` -> emits 3-bit value `4`: `bi_buf = 0x0015 | (4 << 5) = 0x0095`, `bi_valid = 8`, calls `send_all_trees(s, l_max+1, d_max+1, 3)`, `compress_block(s, dyn_ltree, dyn_dtree)`, `init_block(s)`.
