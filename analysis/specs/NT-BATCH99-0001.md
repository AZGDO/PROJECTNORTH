# Clean-Room Behavioral Specification: `NT-BATCH99-0001`

## Provenance and Metadata

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH99-0001` |
| Scope | 9 non-exported kernel functions (`FN01`–`FN09`), 9,693 bytes `.pdata` (9,684 bytes native body) |
| Target Binary | `ntoskrnl.exe` version `10.0.26100.9457` (x86-64, `ImageBase = 0x140000000`) |
| Target SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary Evidence Class | `decompiler-derived` (behavioral semantics); `target-binary-fact` (RVAs, section placement, `.pdata` sizes, read-only constants) |
| Pre-Audit Gate Note | Pre-audit header claims zero `KUSER_SHARED_DATA` accesses, **but `FN07` (`0x927ee8`) directly reads `KUSER_SHARED_DATA` via 64-bit absolute addressing** at `0xFFFFF78000000320` (`TickCountQuad`) and `0xFFFFF78000000004` (`TickCountMultiplier`). See `QUIRK-BATCH99-FN07-01`. |
| Clean-Room Status | Clean-room behavioral specification derived from disassembly dossier; contains prose, tables, algebraic formulas, and test vectors only. All unspecified Windows-build variations remain `unverified` outside build `10.0.26100.9457`. |

---

## Summary Table

Totals: **9 functions**, **9,693 B** `.pdata`, **9,684 B** native body, **5 `GT4` functions** (`argc > 4`: `FN01`, `FN03`, `FN05`, `FN08`, `FN09`), **1 `preserve_rax != 0` function** (`FN08`, `preserve_rax = 2`).

| ID | Target Symbol | RVA Range | `.pdata` (B) | `nat` (B) | Sec | `argc` | `GT4` | `preserve_rax` | HAL / Special | Callees (RVA -> Binding) |
|---|---|---|---|---|---|---|---|---|---|---|
| `NT-BATCH99-0001-FN01` | `sub_1408217c0` | `0x8217c0..0x821ffb` | 2107 | 2106 | `PAGE` | 5 | Yes | 0 | `xmm_zero_copy` | self (`0x8217c0`), `0x505a80` (`nb_fast_strcpy_s`), `0x505f80` (`nb_fast_wcscpy_s`), `0x6c3640` (`nb_fast_RtlCopyMemory`), `0x6c3a40` (`nb_fast_sub_1406c3a40` / memset), `0x8220f0`, `0x822b9c`, `0x823224`, `0x8234c4`, `0xb800f0` (`nb_fast_sub_140b800f0` / ExAllocatePool2), `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH99-0001-FN02` | `sub_1407090a8` | `0x7090a8..0x709640` | 1432 | 1431 | `PAGE` | 4 | No | 0 | — (13-arg callee `0x705f10`) | `0x20d980` (`IoAllocateMdl`), `0x217eb0` (`KeWaitForSingleObject`), `0x25b3e0` (`KeSetEvent`), `0x2bbbd0` (`nb_fast_ObfDereferenceObject`), `0x382afc`, `0x43d8f0` (`ObReferenceObjectByPointer`), `0x53f6a0`, `0x53f75c`, `0x55200c`, `0x553ab0`, `0x553d44`, `0x553f30`, `0x553fe4`, `0x705f10`, `0x706810` |
| `NT-BATCH99-0001-FN03` | `sub_1409ac494` | `0x9ac494..0x9ac918` | 1156 | 1155 | `PAGE` | 5 | Yes | 0 | `xmm_zero_copy` | `0x3de994`, `0x4384f0` (`nb_fast_RtlNumberOfSetBits`), `0x440f70` (`nb_fast_RtlMergeBitMaps`), `0x4502b0` (`nb_fast_RtlClearAllBits`), `0x469fa8`, `0x46e5a4`, `0x4764a0` (`SeFreePrivileges`), `0x7ed59c`, `0x7f4378`, `0x856120`, `0x99dbb4`, `0x9a7150`, `0x9a7834`, `0x9a7ad8`, `0x9a7e88`, `0x9a9a00`, `0x9aa3c8`, `0x9ae2f4`, `0xa5e350`, `0xa6ab34`, `0xaa2d64` |
| `NT-BATCH99-0001-FN04` | `sub_14068d4dc` | `0x68d4dc..0x68d8de` | 1026 | 1025 | `.text` | 4 | No | 0 | `xmm_zero_copy` | `0x27c390` (`nb_fast_RtlAvlInsertNodeEx`), `0x2ae460` (`nb_fast_RtlClearBitsEx`), `0x2d1a10`, `0x3e44d0` (`nb_fast_RtlSetBitsEx`), `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH99-0001-FN05` | `sub_140795d44` | `0x795d44..0x7960d2` | 910 | 909 | `PAGE` | 7 | Yes | 0 | `xmm_zero_copy` | `0x6c3a40` (`nb_fast_sub_1406c3a40` / memset), `0x7962f4` (`nb_fast_sub_1407962f4`), `0x796b50`, `0x796fec` (`nb_fast_sub_140796fec`), `0x797744` (`nb_fast_sub_140797744`), `0x798eb4` (`nb_fast_sub_140798eb4`) |
| `NT-BATCH99-0001-FN06` | `sub_140498994` | `0x498994..0x498cdf` | 843 | 842 | `.text` | 1 | No | 0 | `xmm_zero_copy`, atomic `cmpxchg`/`xchg` | `0x3498f0`, `0x3cdeb8`, `0x3ce130`, `0x3ce640`, `0x3cf110`, `0x3d4e6c`, `0x3d9910`, `0x409f5c`, `0xb80870` (`ExFreePoolWithTag`) |
| `NT-BATCH99-0001-FN07` | `sub_140927ee8` | `0x927ee8..0x9281f9` | 785 | 784 | `PAGE` | 1 | No | 0 | `xmm_zero_copy`, **KUSER_SHARED_DATA** | `0x376e2c`, `0x493988`, `0x4aeb30`, `0x6c3640` (`nb_fast_RtlCopyMemory`), `0x926f04`, `0x9272e0`, `0x928200`, `0x928238`, `0x9283a0` |
| `NT-BATCH99-0001-FN08` | `sub_140359890` | `0x359890..0x359b6c` | 732 | 731 | `.text` | 7 | Yes | 2 | `cr8` (IRQL raise/lower) | `0x232760`, `0x239a50`, `0x23a2e0`, `0x29d980` (`nb_fast_sub_14029d980`), `0x318e40`, `0x31ae60`, `0x322460`, `0x3e6bd0`, `0x464354`, `0x4f5088` (`nb_fast_sub_1404f5088`), `0x4f50ec` (`nb_fast_sub_1404f50ec`) |
| `NT-BATCH99-0001-FN09` | `sub_140550e28` | `0x550e28..0x5510e6` | 702 | 701 | `.text` | 6 | Yes | 0 | `cr8` (IRQL read) | `0x211c70` (`nb_fast_KeAcquireSpinLockRaiseToDpc`), `0x2f38d0` (`MmBuildMdlForNonPagedPool`), `0x37fd60` (`nb_fast_sub_14037fd60`), `0x3878a0` (`nb_fast_KeReleaseSpinLock`), `0x443fd0` (`KeFlushIoBuffers`) |

---

## `NT-BATCH99-0001-FN01`: `sub_1408217c0` — Recursive Boot-Device Descriptor Serializer

### Signature and Calling Convention
- **ABI Signature**:
  `fn(in_device: *const u8, element_type: u32, flags: u32, out_buffer: *mut *mut u8, out_size: *mut u32) -> i32`
  - `rcx`: `in_device` (input descriptor)
  - `edx`: `element_type` (context selector used when constructing type-8 locate descriptors)
  - `r8d`: `flags` (bit 5 = `0x20` suppresses direct NT path resolution in favor of parent recursion)
  - `r9`: `out_buffer` (receives heap-allocated output descriptor on `NT_SUCCESS`)
  - `[rsp+0x28]`: `out_size` (receives byte length of `*out_buffer` on `NT_SUCCESS`)
  - `eax`: `NTSTATUS` (`i32`; negative indicates failure)
- **`GT4`**: Yes (`argc = 5`). **`preserve_rax`**: `0`.

### Global RVAs and Constants
- **`0xb02650..0xb026bc`** (`PAGE`, read-only, 108 bytes = `0x6c` bytes): NUL-terminated UTF-16LE string `L"\Device\Ramdisk{d9b257fc-684e-4dcb-ab79-03cfa2f6b750}\0"` (53 code units plus 1 NUL unit).
- **Pool allocation parameters**: all heap allocations use `ExAllocatePool2(flags = 0x102, size, tag = 0x4b444342)` (`'BCDK'`), followed immediately by `memset(ptr, 0, size)` (`0x6c3a40`). All frees pass tag `0x4b444342`.

### Callee Interface Contracts
| RVA | Binding | Signature / Observed Call Pattern |
|---|---|---|
| `0x8217c0` | self | Recursive `(inner_device, element_type, 0, &child_buf, &child_size) -> i32` (always passes `flags = 0`) |
| `0x505a80` | `nb_fast_strcpy_s` | `(dst: *mut u8, dst_cap: u64, src: *const u8) -> i32` (return value ignored) |
| `0x505f80` | `nb_fast_wcscpy_s` | `(dst: *mut u16, dst_chars: u64, src: *const u16) -> i32` (return value ignored) |
| `0x6c3640` | `nb_fast_RtlCopyMemory` | `(dst: *mut u8, src: *const u8, len: u64)` |
| `0x6c3a40` | `nb_fast_sub_1406c3a40` | `memset(dst: *mut u8, val: u32, len: u64)` |
| `0x8220f0` | `CALL_VA(0x8220f0)` | Fallback serializer `(in_device, &out_buf, &out_size) -> i32` |
| `0x822b9c` | `CALL_VA(0x822b9c)` | NT device path resolver `(in_device, &out_wstr_ptr) -> i32`; allocates `*out_wstr_ptr` with tag `'BCDK'` on success (`>= 0`) |
| `0x823224` | `CALL_VA(0x823224)` | GUID predicate `(guid_ptr: *const u8) -> u8` (non-zero if matches special Ramdisk GUID) |
| `0x8234c4` | `CALL_VA(0x8234c4)` | Parent-offset locator `(in_device, 0, 0, 0, 0, &parent_offset: *mut u32) -> i32` (6 args) |
| `0xb800f0` | `nb_fast_sub_140b800f0` | `ExAllocatePool2(0x102, size: u64, 0x4b444342) -> *mut u8` |
| `0xb80870` | `CALL_VA(0xb80870)` | `ExFreePoolWithTag(ptr: *mut u8, 0x4b444342)` |

### Exact Structure Layouts (Input and Output)

**Input Descriptor (`in_device`)**:
| Offset | Width | Applicability | Meaning |
|---|---|---|---|
| `+0x00` | `u32` | All types | `DeviceType` selector (`0, 2, 5, 6, 7, 8, 9, 10, 11`; others fall back) |
| `+0x08` | `u32` | Type `0`, Type `8` | `TotalSize` (byte size of this descriptor) |
| `+0x10` | `u32` | Type `0` | `Subtype` (`3`, `5`, `6`; others fall back) |
| `+0x10` | `u32` | Type `8` | `LocateKind` (`0` = element ID, `1` = UTF-16 string) |
| `+0x10` | `u32` | Type `9` | `AnsiStringSize` (byte capacity/length) |
| `+0x10` | `16 B` | Type `10` | Opaque 16-byte payload copied to output `+0x14..+0x24` |
| `+0x10` | `u32` | Type `11` | 32-bit field copied to output `+0x14` |
| `+0x14` | `u32` | Type `8` (`LocateKind == 0`) | `ElementId` copied to output `+0x1c` |
| `+0x14` | `u8[..]` | Type `9` | NUL-terminated ANSI string source |
| `+0x14` | `16 B` | Type `0` Subtype `3` | GUID tested by `sub_140823224` |
| `+0x18` | `u32` | Type `8` | `ParentOffset` (0 if no parent; byte offset from `in_device`) |
| `+0x1c` | `u16[..]` | Type `8` (`LocateKind != 0`) | NUL-terminated UTF-16LE string |
| `+0x20` | `16 B` | Type `7`, Type `11` | Opaque 16-byte payload (copied to output `+0x14` for type 7, `+0x18` for type 11) |
| `+0x20` | `u32` | Type `10` | Trailing `u32` copied to output `+0x24` |
| `+0x20` | embedded | Type `0` Subtype `5` | Embedded child descriptor (`hdr_off = 0x20`) |
| `+0x28` | embedded | Type `0` Subtype `6` | Embedded child descriptor (`hdr_off = 0x28`) |
| `+0x2c` | `u32` | Type `0` Subtype `3` | Must equal `0x0c` for Ramdisk shortcut |
| `+0x30` | `u32` | Type `0` Subtype `3` | Must equal `5` for Ramdisk shortcut |
| `+0x34` | embedded | Type `0` Subtype `3` | Embedded child descriptor (`hdr_off = 0x34`) |

**Output Descriptor (`*out_buffer`)** — always zero-initialized before populating:
| Output `+0x00` (`u32`) | Produced By | Total Size | Populated Fields |
|---|---|---|---|
| `1` | Input type `5` | `0x14` (20 B) | `+0x00 = 1` only |
| `2` | Input type `2`/`6` (path resolved), Type `8` child path, Type `0` Subtype `3` Ramdisk shortcut | `0x14 + path_bytes` (`0x80` for Ramdisk) | `+0x00 = 2`, `+0x14..`: NUL-terminated UTF-16LE device path (`path_bytes = 2*wcslen + 2`) |
| `3` | Input type `0` Subtype `5` | `aligned_off + child_size` | `+0x00 = 3`, `+0x14 = aligned_off` (`u32`), `+0x18..`: UTF-16LE file path, `+aligned_off..`: child bytes |
| `4` | Input type `0` Subtype `3` (non-Ramdisk) | `aligned_off + child_size` | `+0x00 = 4`, `+0x14 = aligned_off` (`u32`), `+0x18..`: UTF-16LE file path, `+aligned_off..`: child bytes |
| `7` | Input type `7` | `0x24` (36 B) | `+0x00 = 7`, `+0x14..+0x24 = in[+0x20..+0x30]` |
| `8` | Input type `8`, or Input type `2`/`6` (parent recursion) | `base_size + child_size` (`0x22 + child_size` for type 2/6) | `+0x00 = 8`, `+0x14 = kind (0 or 1)`, `+0x18 = child_offset (0 if no child, else base_size)`, if `kind==0`: `+0x1c = element_id`, if `kind==1`: `+0x20.. = wstr`, if child present: `+child_offset.. = child_buf` |
| `9` | Input type `9` | `in[+0x10].wrapping_add(0x15)` | `+0x00 = 9`, `+0x14..`: ANSI string via `strcpy_s(..., in[+0x10], in+0x14)` |
| `10` (`0xa`) | Input type `10` | `0x28` (40 B) | `+0x00 = 10`, `+0x14..+0x24 = in[+0x10..+0x20]`, `+0x24 = in[+0x20]` (`u32`) |
| `11` (`0xb`) | Input type `11` | `0x28` (40 B) | `+0x00 = 11`, `+0x14 = in[+0x10]` (`u32`), `+0x18..+0x28 = in[+0x20..+0x30]` |

### Exact Control-Flow, Arithmetic, and Return Semantics
1. Initialize locals: `out_buf = NULL`, `out_size = 0`, `child_buf = NULL`, `child_size = 0`, `path_out = NULL`, `free_path = false`, `parent_off = 0`.
2. Dispatch on `DeviceType = *(u32*)(in_device + 0x00)`:
   - **Types `5`, `7`, `9`, `10`, `11`**: Allocate and populate per output table above; return `STATUS_SUCCESS` (`0`) or `STATUS_INSUFFICIENT_RESOURCES` (`0xc000009a`, skipping fallback) if allocation returns `NULL`.
   - **Type `8`**:
     - Set `base_size = 0x22`. If `*(u32*)(in_device + 0x10) == 1`, scan UTF-16LE string at `in_device + 0x1c` for NUL (`wcslen`) and set `base_size = (2 * wcslen + 0x22) as u32`.
     - Read `parent_off = *(u32*)(in_device + 0x18)`. If `parent_off != 0`:
       - If `(flags & 0x20) == 0`: call `st = sub_140822b9c(in_device, &path_out)`. If `st >= 0`: set `free_path = true`, compute `path_bytes = 2 * wcslen(path_out) + 2`, `child_size = path_bytes + 0x14`, allocate/zero `child_buf` (on `NULL` return `0xc000009a`), write `*(u32*)(child_buf) = 2`, copy `path_bytes` from `path_out` to `child_buf + 0x14`.
       - If `child_buf == NULL` (either `(flags & 0x20) != 0` or `sub_140822b9c` returned `< 0`):
         - Let `emb = in_device + (parent_off as usize)`. Validate `*(u32*)(emb + 0x00) == 0`, `*(u32*)(emb + 0x10) == 6`, and `(*(u32*)(in_device + 0x08)).wrapping_sub(parent_off) >= 0x4c`. If any fails, jump to **Fallback**.
         - Call `st = self(emb + 0x28, element_type, 0, &child_buf, &child_size)`. If `st < 0`, jump to **Error-or-Fallback**.
       - Set `out_size = base_size.wrapping_add(child_size)`.
     - Else (`parent_off == 0`): `out_size = base_size`.
     - Allocate/zero `out_buf` of `out_size` bytes (on `NULL` return `0xc000009a`). Write `*(u32*)(out_buf) = 8`.
     - If `*(u32*)(in_device + 0x10) == 0`: write `*(u32*)(out_buf + 0x14) = 0`, `*(u32*)(out_buf + 0x1c) = *(u32*)(in_device + 0x14)`.
     - Else: write `*(u32*)(out_buf + 0x14) = 1`, compute `n = wcslen(in_device + 0x1c)`, call `wcscpy_s(out_buf + 0x20, n + 1, in_device + 0x1c)`.
     - If `child_buf != NULL`: write `*(u32*)(out_buf + 0x18) = base_size`, copy `child_size` bytes from `child_buf` to `out_buf + base_size`.
     - Set `status = 0` and commit outputs.
   - **Types `2` and `6`**:
     - Call `st = sub_1408234c4(in_device, 0, 0, 0, 0, &parent_off)`. If `st < 0`, jump to **Error-or-Fallback**.
     - If `(flags & 0x20) != 0 && parent_off != 0`: set `st = 0xc0000001` (skipping `sub_140822b9c`).
     - Else: call `st = sub_140822b9c(in_device, &path_out)`. If `st >= 0`: set `free_path = true`, `path_bytes = 2 * wcslen(path_out) + 2`, `out_size = path_bytes + 0x14`, allocate/zero `out_buf` (on `NULL` return `0xc000009a`), write `*(u32*)(out_buf) = 2`, copy `path_out` to `out_buf + 0x14`, set `status = 0` and commit outputs.
     - On `st < 0`: if `parent_off == 0`, jump to **Error-or-Fallback**. Otherwise call `st = self(in_device + parent_off, element_type, 0, &child_buf, &child_size)`. If `st < 0`, jump to **Error-or-Fallback**.
     - Allocate/zero `out_buf` of `out_size = child_size.wrapping_add(0x22)` bytes (on `NULL` return `0xc000009a`).
     - Write `*(u32*)(out_buf) = 8`, `*(u32*)(out_buf + 0x14) = 0`, `*(u32*)(out_buf + 0x18) = 0x22`.
     - Map `element_type` to `locate_id`:
       - `0x21000001` -> `0x22000002`
       - `0x11000043` -> `0x12000044`
       - all other values (including `0`) -> `0x12000002`
     - Write `*(u32*)(out_buf + 0x1c) = locate_id`, copy `child_buf` (`child_size` bytes) to `out_buf + 0x22`. Commit outputs with `status = st` (the non-negative return value of the recursive call).
   - **Type `0`**: read `subtype = *(u32*)(in_device + 0x10)`:
     - **Subtype `6`**: let `total = *(u32*)(in_device + 0x08)`, `inner = in_device + 0x28`. If `total < 0x34` or `*(u32*)(inner + 0x08) > total - 0x28`, jump to **Fallback**. Otherwise call `st = self(inner, element_type, 0, &out_buf, &out_size)`. If `st >= 0`, commit outputs with `status = st`; else jump to **Error-or-Fallback**.
     - **Subtype `3`**: if `*(u32*)(in_device + 0x30) == 5 && *(u32*)(in_device + 0x2c) == 0x0c && sub_140823224(in_device + 0x14) != 0`:
       - Allocate/zero `0x80` bytes (on `NULL` return `0xc000009a`), write `*(u32*)(out_buf) = 2`, copy the 108 bytes from RVA `0xb02650..0xb026bc` to `out_buf + 0x14..0x80`, commit outputs with `status = 0`.
       - Otherwise set `hdr_off = 0x34`, `inner = in_device + 0x34` and proceed to shared Subtype `3`/`5` path.
     - **Subtype `5`**: set `hdr_off = 0x20`, `inner = in_device + 0x20` and proceed to shared Subtype `3`/`5` path.
     - **Shared Subtype `3`/`5` path**:
       - Let `total = *(u32*)(in_device + 0x08) as u64`. If `total < (hdr_off as u64) + 0x0c` or `*(u32*)(inner + 0x08) > (total as u32) - hdr_off`, jump to **Fallback**.
       - Call `st = self(inner, element_type, 0, &child_buf, &child_size)`. If `st < 0`, jump to **Error-or-Fallback**.
       - If `*(u32*)(child_buf + 0x00) == 3`, jump to **Fallback**.
       - Let `file_path = inner + (*(u32*)(inner + 0x08) as usize)`. Compute `path_bytes = (2 * wcslen(file_path) + 2) as u32`.
       - Overflow guards (`u32`): let `t = path_bytes.wrapping_add(0x20)`; if `t < 0x20` or `t.wrapping_add(child_size) < t`, jump to **Fallback**.
       - Compute 8-byte aligned child offset: `aligned_off = (path_bytes.wrapping_add(0x1f)) & !7u32` (equals `align_up(0x18 + path_bytes, 8)`).
       - `out_size = child_size.wrapping_add(aligned_off)`. Allocate/zero `out_buf` (on `NULL` return `0xc000009a`).
       - Copy `file_path` (`path_bytes` bytes) to `out_buf + 0x18`, write `*(u32*)(out_buf + 0x14) = aligned_off`, copy `child_buf` (`child_size` bytes) to `out_buf + aligned_off`.
       - Write `*(u32*)(out_buf + 0x00) = if *(u32*)(in_device + 0x10) == 3 { 4 } else { 3 }`. Commit outputs with `status = 0`.
     - **Other subtypes**: jump to **Fallback**.
   - **Default (`DeviceType` not in `{0,2,5,6,7,8,9,10,11}`)**: jump to **Fallback**.
3. **Error-or-Fallback**: if `st == 0xc000009a` (`STATUS_INSUFFICIENT_RESOURCES`), skip fallback and go directly to **Cleanup** returning `0xc000009a`. Otherwise proceed to **Fallback**.
4. **Fallback**: if `out_buf != NULL`, call `ExFreePoolWithTag(out_buf, 0x4b444342)`. Call `status = sub_1408220f0(in_device, &out_buf, &out_size)`. If `status >= 0`, commit outputs (`*out_buffer = out_buf`, `*out_size = out_size`).
5. **Cleanup**: if `child_buf != NULL`, call `ExFreePoolWithTag(child_buf, 0x4b444342)`. If `free_path`, call `ExFreePoolWithTag(path_out, 0x4b444342)`. Return `status`.

### Quirks
- **`QUIRK-BATCH99-FN01-01`**: In Type `8`, buffer sizing checks `*(u32*)(in_device + 0x10) == 1`, whereas buffer population checks `*(u32*)(in_device + 0x10) == 0` vs `!= 0`. Any value `>= 2` allocates only `0x22` bytes for the base record yet copies the UTF-16 string at `+0x1c` into `out_buf + 0x20`.
- **`QUIRK-BATCH99-FN01-02`**: In Type `9`, allocation size is `len + 0x15` (`0x14` header + `len + 1`), but `strcpy_s` is passed `dst_cap = len` (not `len + 1`).
- **`QUIRK-BATCH99-FN01-03`**: In Type `2`/`6` parent-recursion mode and Type `0` Subtype `6`, a non-zero positive `NTSTATUS` returned by the recursive call is propagated verbatim as the return value (not normalized to `0`).

### Concrete Test Vectors
1. **Type `5` minimal**: `in = [5, 0, 0x14, ...]` -> allocates `0x14` bytes, zeroes it, writes `u32(1)` at `+0x00`, sets `*out_size = 0x14`, returns `0`.
2. **Type `11`**: `in[+0x00]=11, in[+0x10]=0xdeadbeef, in[+0x20..+0x30]=[0x11; 16]` -> `*out_size = 0x28`, `out[+0x00]=11`, `out[+0x14]=0xdeadbeef`, `out[+0x18..+0x28]=[0x11; 16]`, returns `0`.
3. **Type `2` with `flags = 0x20` and `parent_off = 0x40`, `element_type = 0x21000001`**: mock `sub_1408234c4` returns `0` with `*parent_off = 0x40`; `sub_140822b9c` is **not** called; recursive call on `in + 0x40` (say Type `5`) yields `child_size = 0x14`; allocates `0x36` bytes, writes `out[+0x00]=8`, `out[+0x14]=0`, `out[+0x18]=0x22`, `out[+0x1c]=0x22000002`, copies 20-byte child to `+0x22..+0x36`, frees `child_buf`, returns `0`.
4. **Type `0` Subtype `3` Ramdisk shortcut**: `in[+0x00]=0, in[+0x10]=3, in[+0x2c]=0x0c, in[+0x30]=5`, mock `sub_140823224` returns `1` -> allocates `0x80` bytes, `out[+0x00]=2`, `out[+0x14..+0x80] = L"\Device\Ramdisk{d9b257fc-684e-4dcb-ab79-03cfa2f6b750}\0"`, `*out_size = 0x80`, returns `0`.
5. **Type `0` Subtype `5` nested with Type `5` child and file path `L"\\a.vhd\0"` (`path_bytes = 14 = 0x0e`)**: `aligned_off = (0x0e + 0x1f) & !7 = 0x28`, `child_size = 0x14`, `*out_size = 0x3c`, `out[+0x00]=3`, `out[+0x14]=0x28`, `out[+0x18..+0x26]=L"\\a.vhd\0"`, `out[+0x28..+0x3c]=child`, returns `0`.
6. **OOM bypasses fallback**: any `ExAllocatePool2` returning `NULL` returns `0xc000009a` without calling `sub_1408220f0`, while still freeing `path_out` (if `free_path`) and `child_buf` (if non-null).

---

## `NT-BATCH99-0001-FN02`: `sub_1407090a8` — DMA Adapter Acquisition / Lookup

### Signature and Calling Convention
- **ABI Signature**:
  `fn(device_desc: *const u8, pdo: *mut u8, adapter_ver: u32, out_map_regs: *mut u32) -> *mut u8`
  - `rcx`: `device_desc` (`DEVICE_DESCRIPTION`-compatible descriptor)
  - `rdx`: `pdo` (physical device object pointer; must be non-null)
  - `r8d`: `adapter_ver` (DMA version/mode selector; overridden to `0` when global `0xfc0ee0` is non-zero)
  - `r9`: `out_map_regs` (written on non-null return with effective map register count)
  - `rax`: pointer to acquired/created adapter object, or `NULL` (`0`) on failure
- **`GT4`**: No (`argc = 4`). **`preserve_rax`**: `0`.

### Global RVAs
| RVA | Section | Width | Access | Semantics |
|---|---|---|---|---|
| `0xfc0d80` | `.data` | `KEVENT` | R/W | Global synchronization event passed to `KeWaitForSingleObject(..., WaitReason=7, KernelMode=0, Alertable=0, Timeout=NULL)` and `KeSetEvent(..., Increment=0, Wait=0)` |
| `0xfc0ee0` | `.data` | `u8` | R | Global force-bounce/override flag; if non-zero, zeroes `adapter_ver`, disables zero-map-register bypass, and clamps `map_regs >= *(u32*)(0xfc0ee4)` |
| `0xfc0ee4` | `.data` | `u32` | R | Minimum map register count enforced when `*(u8*)(0xfc0ee0) != 0` |
| `0xfc3248` | `.data` | `u64` | R | Highest physical address threshold (`can_address_all_ram = (max_dma_addr >= *(u64*)0xfc3248)`) |
| `0xfc3328` | `.data` | `u32` | R | Pool byte-cap parameter for `< 32`-bit devices (shifted right by 13 -> page/register cap) |
| `0xfc3428` | `.data` | `u32` | R | Pool byte-cap parameter for `>= 32`-bit devices (shifted right by 13 -> page/register cap) |
| `0xfc6d78` | `ALMOSTRO` | `*mut u8` | R | `POBJECT_TYPE` pointer passed as 3rd arg to `ObReferenceObjectByPointer` |

### Callee Interface Contracts
| RVA | Binding | Arg Count & Call Pattern |
|---|---|---|
| `0x20d980` | `IoAllocateMdl` | 5 args: `(NULL, map_regs << 12, 0, 0, NULL) -> *mut u8` |
| `0x217eb0` | `KeWaitForSingleObject` | 5 args: `(&global_fc0d80, 7, 0, 0, NULL) -> i32` |
| `0x25b3e0` | `KeSetEvent` | 3 args: `(&global_fc0d80, 0, 0) -> i32` |
| `0x2bbbd0` | `nb_fast_ObfDereferenceObject` | 1 arg: `(obj) -> i64` |
| `0x382afc` | `CALL_VA(0x382afc)` | 1 arg: `(existing_adapter) -> u32` (returns `3` if active/reusable) |
| `0x43d8f0` | `ObReferenceObjectByPointer` | 4 args: `(adapter, 0x20000, *(u64*)0xfc6d78, 0) -> i32` |
| `0x53f6a0` | `CALL_VA(0x53f6a0)` | 1 arg: `(adapter)` — registers bus-master adapter |
| `0x53f75c` | `CALL_VA(0x53f75c)` | 1 arg: `(pdo) -> *mut u8` — looks up existing adapter for PDO |
| `0x55200c` | `CALL_VA(0x55200c)` | 1 arg: `(*(u64*)(existing + 0x200)) -> u8` — non-zero if adapter can be superseded |
| `0x553ab0` | `CALL_VA(0x553ab0)` | 2 args: `(dma_ctrl, adapter)` — registers slave adapter on controller |
| `0x553d44` | `CALL_VA(0x553d44)` | 2 args: `(dma_ctrl, device_desc) -> u8` — validates slave descriptor (`0` fails) |
| `0x553f30` | `CALL_VA(0x553f30)` | 2 args: `(dma_ctrl, dma_channel) -> *mut u8` — looks up existing slave adapter |
| `0x553fe4` | `CALL_VA(0x553fe4)` | 1 arg: `(dma_channel) -> *mut u8` — resolves slave DMA controller |
| `0x705f10` | `CALL_VA(0x705f10)` | **13 args**: `(map_regs: u32, max_len: u32, dma_width: u32, sg_eff: u8, master: u8, unconstrained: u8, coherent: u8, port_width: u32, dev_ctx: u64, eff_ver: u32, pdo: *mut u8, 0u64, &mut map_regs: *mut u32) -> *mut u8` |
| `0x706810` | `CALL_VA(0x706810)` | 3 args: `(dma_ctrl, pdo, &mut coherent_out: *mut u8)` |

### Exact Structure Layouts
**Input `device_desc`**:
- `+0x00` (`u32`): `Version` (`0..=3`; `> 3` rejected)
- `+0x04` (`u8`): `Master` (`0` = slave DMA, non-zero = bus-master)
- `+0x05` (`u8`): `ScatterGather`
- `+0x07` (`u8`): `AutoInitialize` (copied to `adapter + 0x1bb`)
- `+0x08` (`u8`): `Dma32BitAddresses` (used for `Version < 3`)
- `+0x09` (`u8`): `IgnoreCount` (copied to `adapter + 0x1bc` when `Version >= 1`; checked for reuse)
- `+0x0b` (`u8`): `Dma64BitAddresses` (used for `Version < 3`)
- `+0x10` (`u32`): `DmaChannel` / speed field (slave: copied to `adapter + 0x17c`)
- `+0x18` (`u32`): `DmaPort` / width field (slave: copied to `adapter + 0x1c4`)
- `+0x20` (`u32`): `MaximumLength` (bit 31 cleared, then rounded up to 4 KB)
- `+0x28` (`u32`): `DmaAddressWidth` (used directly when `Version == 3`)
- `+0x30` (`u32`): `DmaRequestLine` (`dma_channel`, slave only)
- `+0x38` (`u64`): `DeviceContext` (slave only; copied to `adapter + 0x1c8` on lookup hit, passed as arg 9 to `0x705f10`)

**DMA Controller (`dma_ctrl`, returned by `0x553fe4`)**:
- `+0x30` (`u32`): controller port-width value, clamped to `min(val, 8)`
- `+0x4c` (`u32`): controller `dma_width_bits`

**Adapter Object (`adapter`, returned; shared layout with `FN09`)**:
- `+0xe8` (`u32`): `MapRegistersPerChannel`
- `+0x130` (`*mut u8`): `FlushMdl` (written unconditionally on success from local `flush_mdl`)
- `+0x138` (`u64`): `FlushLock` spinlock (zeroed on newly created adapter)
- `+0x170` (`*mut u8`): `DmaController` (slave create)
- `+0x17c` (`u32`): copied from `device_desc + 0x10` (slave create)
- `+0x180` (`u32`): `dma_channel` (slave create)
- `+0x1b8` (`u8`): `NeedsMapRegisters` (`1` if `map_regs != 0`, else `0`)
- `+0x1ba` (`u8`): `ScatterGather` (compared with `device_desc + 0x05` on reuse)
- `+0x1bb` (`u8`): copied from `device_desc + 0x07`
- `+0x1bc` (`u8`): `0` if `Version == 0`, else `device_desc + 0x09` (also compared on reuse)
- `+0x1c0` (`u32`): `DmaWidthBits` (compared with `dma_width_bits` on reuse)
- `+0x1c4` (`u32`): copied from `device_desc + 0x18` (slave create)
- `+0x1c8` (`u64`): copied from `device_desc + 0x38` (slave fast/recheck lookup hit)
- `+0x200` (`*mut u8`): passed to `0x55200c` on incompatible reuse
- `+0x208` (`u32`): adapter version tag (`== 3` forbids superseding)
- `+0x20c` (`u8`): `ReplacedFlag` (`1` if an older PDO adapter was superseded/discarded)
- `+0x210` (`*mut u8`): `Pdo` (bus-master create)

### Exact Control-Flow, Arithmetic, and Return Semantics
1. `eff_ver = if *(u8*)0xfc0ee0 != 0 { 0 } else { adapter_ver }`. `coherent = 0`, `flush_mdl = NULL`, `replaced = 0`.
2. Check `ver = *(u32*)(device_desc + 0x00)`:
   - If `ver == 3`: `dma_width = *(u32*)(device_desc + 0x28)`.
   - Else if `ver > 3`: return `NULL`.
   - Else (`ver < 3`): if `eff_ver == 0` or `*(u8*)(device_desc + 0x04) == 0`, return `NULL`. Otherwise:
     - If `*(u8*)(device_desc + 0x0b) != 0`: `dma_width = 64`.
     - Else if `*(u8*)(device_desc + 0x08) != 0 || *(u8*)(device_desc + 0x05) != 0`: `dma_width = 32`.
     - Else: `dma_width = 24`.
3. If `pdo == NULL`, return `NULL`.
4. `dev_ctx = 0`, `dma_chan = 0`, `adapter = NULL`. If `*(u8*)(device_desc + 0x04) == 0` (slave):
   - `dev_ctx = *(u64*)(device_desc + 0x38)`, `dma_chan = *(u32*)(device_desc + 0x30)`, `is_slave = 1`.
   - `dma_ctrl = sub_140553fe4(dma_chan)`; if `NULL`, return `NULL`.
   - `adapter = sub_140553f30(dma_ctrl, dma_chan)`.
   - If `adapter == NULL` and `sub_140553d44(dma_ctrl, device_desc) == 0`: return `NULL`.
   - Else (master): `is_slave = 0`, `dma_ctrl = NULL`.
5. `max_len = ((*(u32*)(device_desc + 0x20) & 0x7fff_ffff).wrapping_add(0xfff)) & 0xffff_f000`.
6. If `*(u8*)(device_desc + 0x04) != 0`: `sg_eff = *(u8*)(device_desc + 0x05)`, `port_width = 0`.
   Else: `sg_eff = 1`, `port_width = min(*(u32*)(dma_ctrl + 0x30), 8)`, `dma_width = *(u32*)(dma_ctrl + 0x4c)`.
7. `is_32plus = if dma_width >= 32 { 1 } else { 0 }`; `unconstrained = if is_32plus != 0 || *(u8*)(device_desc + 0x04) != 0 { 1 } else { 0 }`.
8. Call `sub_140706810(dma_ctrl, pdo, &mut coherent)`.
9. Compute `max_addr = if dma_width >= 64 { u64::MAX } else { (1u64 << dma_width) - 1 }`. `covers_ram = (max_addr >= *(u64*)0xfc3248)`.
   - `override_on = (*(u8*)0xfc0ee0 != 0)`.
   - **Zero-map-register fast path**: if `!override_on && covers_ram && coherent != 0 && sg_eff != 0 && (eff_ver == 0 || eff_ver == 2)`: set `map_regs = 0`.
   - **Otherwise**:
     - `cap = if is_32plus == 0 { 0x10 } else if sg_eff != 0 && (coherent != 0 || override_on || !covers_ram) { 0x200 } else { 0x40 }`.
     - `map_regs = min((max_len >> 12).wrapping_add(1), cap)`.
     - If `unconstrained == 0`: `pool_cap = (if is_32plus != 0 { *(u32*)0xfc3428 } else { *(u32*)0xfc3328 }) >> 13`; `map_regs = min(map_regs, pool_cap)`.
10. If `coherent == 0`: `flush_mdl = IoAllocateMdl(NULL, map_regs.wrapping_shl(12), 0, 0, NULL)`; if `NULL`, return `NULL`.
11. If `adapter != NULL` (unlocked slave lookup hit): if `map_regs > *(u32*)(adapter + 0xe8)`, store `map_regs` there; write `*(u64*)(adapter + 0x1c8) = *(u64*)(device_desc + 0x38)`; call `ObReferenceObjectByPointer(adapter, 0x20000, *(u64*)0xfc6d78, 0)`; jump to Step 16.
12. Acquire lock: `KeWaitForSingleObject(&global_fc0d80, 7, 0, 0, NULL)`.
    - If `is_slave != 0`: re-lookup `adapter = sub_140553f30(dma_ctrl, dma_chan)`; if non-null, perform Step 11 updates + `ObReferenceObjectByPointer`, jump to Step 15.
13. Lookup existing PDO adapter: `existing = sub_14053f75c(pdo)`. If `existing != NULL`:
    - If `sub_140382afc(existing) != 3`: `ObfDereferenceObject(existing)`, `replaced = 1`, proceed to Step 14.
    - Else (`== 3`): if `*(u8*)(device_desc + 0x04) != 0 && *(u8*)(device_desc + 0x05) == *(u8*)(existing + 0x1ba) && *(u8*)(device_desc + 0x09) == *(u8*)(existing + 0x1bc) && dma_width == *(u32*)(existing + 0x1c0)`:
      - Reuse `adapter = existing`. If `*(u8*)(existing + 0x1b8) == 0`: `req = (max_len >> 12).wrapping_add(1)`; `map_regs = req`; if `req > *(u32*)(existing + 0xe8)`, store `req` at `existing + 0xe8`. Jump to Step 15.
    - Else (incompatible): if `sub_14055200c(*(u64*)(existing + 0x200)) != 0 && *(u32*)(existing + 0x208) != 3 && eff_ver != 3`:
      - `*(u8*)(existing + 0x20c) = 1`, `ObfDereferenceObject(existing)`, `replaced = 1`, proceed to Step 14.
    - Else: `ObfDereferenceObject(existing)`, `KeSetEvent(&global_fc0d80, 0, 0)`, return `NULL`.
14. Create adapter:
    - If `*(u8*)0xfc0ee0 != 0`: `map_regs = max(map_regs, *(u32*)0xfc0ee4)`.
    - Call `adapter = sub_140705f10(map_regs, max_len, dma_width, sg_eff, *(u8*)(device_desc+4), unconstrained, coherent, port_width, dev_ctx, eff_ver, pdo, 0, &mut map_regs)`.
    - If `adapter == NULL`: `KeSetEvent(&global_fc0d80, 0, 0)`, return `NULL`.
    - `*(u8*)(adapter + 0x20c) = replaced`.
    - If `is_slave == 0`: `*(u64*)(adapter + 0x210) = pdo`; call `sub_14053f6a0(adapter)`.
    - Else: call `sub_140553ab0(dma_ctrl, adapter)`; write `adapter+0x180 = dma_chan`, `adapter+0x17c = *(u32*)(device_desc+0x10)`, `adapter+0x170 = dma_ctrl`, `adapter+0x1c4 = *(u32*)(device_desc+0x18)`; call `ObReferenceObjectByPointer(adapter, 0x20000, *(u64*)0xfc6d78, 0)`.
    - If `map_regs != 0`: `*(u32*)(adapter + 0xe8) = map_regs`, `*(u8*)(adapter + 0x1b8) = 1`.
    - Else: `*(u32*)(adapter + 0xe8) = (max_len >> 12).wrapping_add(1)`, `*(u8*)(adapter + 0x1b8) = 0`.
    - `*(u64*)(adapter + 0x138) = 0`.
15. Release lock: `KeSetEvent(&global_fc0d80, 0, 0)`.
16. Finalize:
    - `*(u8*)(adapter + 0x1bb) = *(u8*)(device_desc + 0x07)`.
    - `*(u8*)(adapter + 0x1bc) = if *(u32*)(device_desc + 0x00) >= 1 { *(u8*)(device_desc + 0x09) } else { 0 }`.
    - `*out_map_regs = if eff_ver == 2 && *(u8*)(adapter + 0x1b8) == 0 { (max_len >> 12).wrapping_add(1) } else { *(u32*)(adapter + 0xe8) }`.
    - `*(u64*)(adapter + 0x130) = flush_mdl`.
    - Return `adapter`.

### Quirks
- **`QUIRK-BATCH99-FN02-01`**: `sub_140705f10` takes **13 arguments** (9 on stack); any foreign-call bridge limited to 9 arguments cannot invoke it without an extended trampoline.
- **`QUIRK-BATCH99-FN02-02`**: If `coherent == 0` causes `IoAllocateMdl` to succeed in Step 10, and a subsequent error occurs (incompatible existing adapter or `sub_140705f10` returning `NULL`), `flush_mdl` is **not** freed before returning `NULL`.
- **`QUIRK-BATCH99-FN02-03`**: `*(u64*)(adapter + 0x130)` is overwritten with `flush_mdl` on every success path, including when reusing an existing adapter.
- **`QUIRK-BATCH99-FN02-04`**: When `*(u8*)0xfc0ee0 != 0`, `eff_ver` is forced to `0` before the `Version < 3` check, causing all `Version < 3` descriptors to fail immediately with `NULL`.

### Concrete Test Vectors
1. **Invalid version**: `device_desc[+0x00] = 4` -> returns `NULL` immediately without calling any callee.
2. **Version 2, 64-bit SG coherent master, zero-map-register fast path**: `global_fc0ee0 = 0`, `global_fc3248 = 0x1_0000_0000`, `ver = 2`, `master = 1`, `sg = 1`, `dma64 = 1`, `max_len = 0x10000`, `adapter_ver = 2`, `sub_140706810` sets `coherent = 1`, `sub_14053f75c` returns `NULL`, `sub_140705f10` receives `map_regs = 0`, leaves `*out_map_regs = 0`, returns `A` -> `A+0xe8 = 0x11` (`(0x10000>>12)+1`), `A+0x1b8 = 0`, `A+0x130 = NULL`, `*out_map_regs = 0x11`, returns `A`.
3. **24-bit non-SG non-coherent master**: `ver = 1`, `master = 1`, `sg = 0`, `dma32 = 0`, `dma64 = 0`, `adapter_ver = 1`, `max_len = 0x12345` -> `dma_width = 24`, `aligned_max_len = 0x13000`, `req = 0x14`, clamped to `cap = 0x10` (`16`); `coherent = 0` calls `IoAllocateMdl(NULL, 0x10000, 0, 0, NULL)`.

---

## `NT-BATCH99-0001-FN03`: `sub_1409ac494` — Registry Hive Log Recovery / Apply

### Signature and Calling Convention
- **ABI Signature**:
  `fn(hive: *mut u8, log_ctx: *mut u8, _unused_arg3: u32, recovery_info: *const u8, diag_ctx: *mut u8) -> i32`
  - `rcx`: `hive` (registry hive structure)
  - `rdx`: `log_ctx` (opaque log buffer/context passed to `sub_1407f4378`)
  - `r8d`: `_unused_arg3` (saved to home space in prologue, never read; home slot overwritten with `new_len`)
  - `r9`: `recovery_info` (recovery descriptor with target length, log entry array, counters, and flags)
  - `[rsp+0x28]`: `diag_ctx` (telemetry/error-reporting context passed as arg 1 to `sub_14046e5a4`)
  - `eax`: `NTSTATUS` (`i32`)
- **`GT4`**: Yes (`argc = 5`). **`preserve_rax`**: `0`.

### Global RVAs
None (no RIP-relative data references).

### Callee Interface Contracts
| RVA | Binding | Arg Count & Observed Call Pattern |
|---|---|---|
| `0x3de994` | `CALL_VA(0x3de994)` | 3 args: `(0x100, alloc_bytes: u64, 0x38334d43 /* 'CM38' */) -> *mut u8` |
| `0x4384f0` | `nb_fast_RtlNumberOfSetBits` | 1 arg: `(bitmap_hdr) -> u32` |
| `0x440f70` | `nb_fast_RtlMergeBitMaps` | 2 args: `(dst_bitmap, src_bitmap)` |
| `0x4502b0` | `nb_fast_RtlClearAllBits` | 1 arg: `(bitmap_hdr)` |
| `0x469fa8` | `CALL_VA(0x469fa8)` | 2 args: `(hive, new_len) -> i32` |
| `0x46e5a4` | `CALL_VA(0x46e5a4)` | 5 args: `(diag_ctx, 0, 0x1b, status: i32, step_code: u32)` — error logger |
| `0x4764a0` | `SeFreePrivileges` | 1 arg: `(ptr)` (ICF/alias for pool free) |
| `0x7ed59c` | `CALL_VA(0x7ed59c)` | 3 args: `(hive, offset: u32, &mut tmp_u64) -> i32` |
| `0x7f4378` | `CALL_VA(0x7f4378)` | **9 arg slots** (slots 3 and 5 **dead/unset** by LTCG): `(base_block, log_ctx, <dead>, recovery_info, <dead>, hive, *(u64*)(hive+0x18), *(u64*)(hive+0x20), &mut bitmap_ctx) -> i32` |
| `0x856120` | `CALL_VA(0x856120)` | 3 args: `(hive, new_len, 0) -> i32` |
| `0x99dbb4` | `CALL_VA(0x99dbb4)` | 1 arg: `(hive) -> i32` |
| `0x9a7150` | `CALL_VA(0x9a7150)` | 3 args: `(hive, 0, 0) -> i32` |
| `0x9a7834` | `CALL_VA(0x9a7834)` | 4 args: `(hive, 1u8, 0, 0) -> i32` |
| `0x9a7ad8` | `CALL_VA(0x9a7ad8)` | 4 args: `(hive, 0, new_len.wrapping_add(0x1000), 1) -> i32` |
| `0x9a7e88` | `CALL_VA(0x9a7e88)` | 1 arg: `(entry_type: u32) -> u32` (returns byte index into `hive + 0xc0`) |
| `0x9a9a00` | `CALL_VA(0x9a9a00)` | 2 args: `(hive + 0xe0, new_len) -> i32` (non-fatal on failure) |
| `0x9aa3c8` | `CALL_VA(0x9aa3c8)` | 4 args: `(hive, 0, *(u32*)(base_block + 0x28), 2)` |
| `0x9ae2f4` | `CALL_VA(0x9ae2f4)` | 3 args: `(hive, cur_len, mapped_limit - cur_len) -> i32` |
| `0xa5e350` | `CALL_VA(0xa5e350)` | 4 args: `(hive, 0, cur_len, new_len) -> i32` |
| `0xa6ab34` | `CALL_VA(0xa6ab34)` | 3 args: `(hive, *(u32*)(base_block + 0x28), 0)` |
| `0xaa2d64` | `CALL_VA(0xaa2d64)` | 1 arg: `(hive)` |

### Exact Structure Layouts
**`hive` (`arg1`)**:
- `+0x18` (`u64`), `+0x20` (`u64`): passed as args 7 and 8 to `sub_1407f4378`
- `+0x40` (`*mut u8`): `BaseBlock` (`+0x28` (`u32`): `Length`)
- `+0x58` (`RTL_BITMAP`, 16 B): secondary dirty vector (`+0x68` (`u32`): `DirtyCount` for `+0x58`)
- `+0x70` (`RTL_BITMAP`, 16 B): primary dirty vector (`+0x80` (`u32`): `DirtyCount` for `+0x70`)
- `+0xa0` (`u32`): `HiveFlags` (mask `0x8001` = read-only/volatile; bit 17 = `0x20000` = mapped view; bit 8 = `0x100` set in flush phase)
- `+0xa8` (`u32`), `+0xac` (`u32`), `+0xb0` (`u32`), `+0xb4` (`u32`), `+0xb8` (`u32`): recovery sequence/log metadata fields
- `+0xc0` (`u8[..]`): per-log-slot active flags (`+0xc2` cleared to `0`; `+0xc0 + slot` set to `1`)
- `+0xd0` (`u16`): bit-packed log-type mask (OR-accumulated in 3-bit lanes)
- `+0xd2` (`u8[..]`): per-index clamped delta table
- `+0xe0`: embedded view structure (passed to `sub_1409a9a00`); `+0xe8` (`u32`): mapped view size
- `+0x118` (`u32`): set to `new_len` during growth

**`recovery_info` (`arg4`)**:
- `+0x00 + 24*idx` (24-byte entries):
  - `+0x08`: `u16` (step 5 shift/OR into `hive+0xd0`) / `u32` (step 7 passed to `0x9a7e88`)
  - `+0x0c` (`u32`): `StartSeq`
  - `+0x10` (`u32`): `EndSeq` (`delta = EndSeq.wrapping_sub(StartSeq).wrapping_add(1)`, clamped to `0xff`)
- `+0x34 + 4*i` (`u32`): `idx` array (length `entry_count`)
- `+0x3c` (`u32`): `entry_count`
- `+0x40` (`u32`): `TargetLength`
- `+0x44` (`u32`) -> `hive+0xb8`; `+0x48` (`u32`) -> `hive+0xa8`; `+0x4c` (`u32`) -> `hive+0xb0`; `+0x50` (`u32`) -> `hive+0xac`; `+0x54` (`u32`) -> `hive+0xb4`
- `+0x58` (`u32`): `Flags` (bit 0 = `1` triggers full flush/reorg phase if `(hive+0xa0 & 0x8001) == 0`)

**Stack-allocated `bitmap_ctx` (32 bytes, zero-initialized, passed to `sub_1407f4378`)**:
- `+0x00` (`u32`): `SizeOfBitMap = new_len >> 9`
- `+0x08` (`*mut u8`): `Buffer = bitmap_buf`
- `+0x18` (`*mut u8`): optional auxiliary buffer allocated by `sub_1407f4378`; freed via `SeFreePrivileges` at cleanup if non-null.

### Exact Control-Flow, Arithmetic, and Return Semantics
1. Compute `cur_len = *(u32*)(*(u64*)(hive + 0x40) + 0x28)` and `new_len = max(*(u32*)(recovery_info + 0x40), cur_len)`.
2. **Hive growth** (only if `new_len > cur_len`):
   - If `(*(u32*)(hive + 0xa0) & 0x8001) == 0`:
     - Call `sub_1409a7ad8(hive, 0, new_len.wrapping_add(0x1000), 1)`. On failure (`< 0`), log `(diag_ctx, 0, 0x1b, st, 0x00)` and cleanup/return `st`.
     - If `(*(u32*)(hive + 0xa0) & 0x20000) != 0`: call `sub_1409a9a00(hive + 0xe0, new_len)`. On failure (`< 0`), log `(diag_ctx, 0, 0x1b, st, 0x10)` and **continue** (non-fatal).
   - Call `sub_140a5e350(hive, 0, cur_len, new_len)`. On failure, log step `0x20`, return `st`.
   - Write `*(u32*)(hive + 0x118) = new_len`.
   - Call `sub_140856120(hive, new_len, 0)`. On failure, log step `0x30`, return `st`.
   - Call `sub_140469fa8(hive, new_len)`. On failure, log step `0x40`, return `st`.
   - Compute `mapped_limit = if (*(u32*)(hive + 0xa0) & 0x20000) != 0 { (*(u32*)(hive + 0xe8)).wrapping_sub(0x1000) } else { 0 }`.
   - If `cur_len < mapped_limit`: call `sub_1409ae2f4(hive, cur_len, mapped_limit - cur_len)`; on failure log step `0x50`, return `st`; else `cur_len = mapped_limit`.
   - Loop while `cur_len < new_len`: call `sub_1407ed59c(hive, cur_len, &mut tmp_u64)`; on failure log step `0x60`, return `st`; `cur_len = cur_len.wrapping_add(0x1000)`.
3. **Dirty-sector bitmap allocation**:
   - `bit_count = new_len >> 9`.
   - `alloc_bytes = (((bit_count >> 3).wrapping_add(3)) & 0xffff_fffc) as u64`.
   - `bitmap_buf = sub_1403de994(0x100, alloc_bytes, 0x38334d43)`. If `NULL`, log `(diag_ctx, 0, 0x1b, 0xc000009a, 0x70)` and return `0xc000009a`.
4. **Apply log entries**:
   - Populate `bitmap_ctx.SizeOfBitMap = bit_count`, `bitmap_ctx.Buffer = bitmap_buf`.
   - Call `st = sub_1407f4378(*(u64*)(hive + 0x40), log_ctx, 0, recovery_info, 0, hive, *(u64*)(hive + 0x18), *(u64*)(hive + 0x20), &mut bitmap_ctx)`.
   - On failure, log step `0x80` and cleanup/return `st`.
5. **Metadata loop 1**: for `i` in `0 .. *(u32*)(recovery_info + 0x3c)`:
   - `idx = *(u32*)(recovery_info + 0x34 + 4*i)`; `base = recovery_info + 24*idx`.
   - `*(u16*)(hive + 0xd0) |= (*(u16*)(base + 0x08)).wrapping_shl((3 * i) & 0x1f)` (16-bit shift with x86 mask `& 0x1f`).
   - `delta = (*(u32*)(base + 0x10)).wrapping_sub(*(u32*)(base + 0x0c)).wrapping_add(1)`.
   - `*(u8*)(hive + 0xd2 + idx) = if delta < 0xff { delta as u8 } else { 0xff }`.
6. **Merge dirty bitmap & validate**:
   - Call `sub_1409aa3c8(hive, 0, *(u32*)(*(u64*)(hive + 0x40) + 0x28), 2)`.
   - `RtlMergeBitMaps(hive + 0x70, &bitmap_ctx)`.
   - `*(u32*)(hive + 0x80) = RtlNumberOfSetBits(hive + 0x70)`.
   - Call `st = sub_14099dbb4(hive)`. On failure, log step `0x90`, cleanup/return `st`.
7. **Copy fields & metadata loop 2**:
   - `*(u8*)(hive + 0xc2) = 0`; copy `recovery_info` `+0x44->+0xb8`, `+0x48->+0xa8`, `+0x50->+0xac`, `+0x4c->+0xb0`, `+0x54->+0xb4`.
   - For `i` in `0 .. *(u32*)(recovery_info + 0x3c)`: `idx = *(u32*)(recovery_info + 0x34 + 4*i)`; `slot = sub_1409a7e88(*(u32*)(recovery_info + 24*idx + 0x08))`; `*(u8*)(hive + 0xc0 + slot) = 1`.
8. **Optional flush phase**: if `(*(u32*)(recovery_info + 0x58) & 1) != 0 && (*(u32*)(hive + 0xa0) & 0x8001) == 0`:
   - `RtlMergeBitMaps(hive + 0x70, hive + 0x58)`; `*(u32*)(hive + 0x80) = RtlNumberOfSetBits(hive + 0x70)`.
   - `RtlClearAllBits(hive + 0x58)`; `*(u32*)(hive + 0x68) = 0`.
   - `*(u32*)(hive + 0xa0) |= 0x100`.
   - Call `st = sub_1409a7150(hive, 0, 0)`. On failure, log step `0x100`, cleanup/return `st`.
   - `*(u32*)(hive + 0xb8) = *(u32*)(hive + 0xac)`.
   - Call `st = sub_1409a7834(hive, 1, 0, 0)`. On failure, log step `0x110`, cleanup/return `st`.
   - `RtlClearAllBits(hive + 0x70)`; `*(u32*)(hive + 0x80) = 0`; call `sub_140aa2d64(hive)`; `*(u32*)(hive + 0xa8) = 1`.
9. **Optional shrink**: reload `final_len = *(u32*)(*(u64*)(hive + 0x40) + 0x28)`. If `final_len < new_len`, call `sub_140a6ab34(hive, final_len, 0)`. Set `status = 0`.
10. **Cleanup**: if `bitmap_ctx.+0x18 != NULL`, call `SeFreePrivileges(bitmap_ctx.+0x18)`. If `bitmap_buf != NULL`, call `SeFreePrivileges(bitmap_buf)`. Return `status`.

### Quirks
- **`QUIRK-BATCH99-FN03-01`**: `arg3` (`r8d`) is dead/unused; callers still pass it in `r8d` (making `diag_ctx` arg 5 at `[rsp+0x28]`).
- **`QUIRK-BATCH99-FN03-02`**: `sub_1407f4378` is invoked with 9 parameter slots where slots 3 (`r8`) and 5 (`[rsp+0x20]`) are uninitialized dead parameters optimized out by LTCG.
- **`QUIRK-BATCH99-FN03-03`**: Failure of `sub_1409a9a00` is logged (step code `0x10`) but deliberately non-fatal.
- **`QUIRK-BATCH99-FN03-04`**: `hive + 0xd0` is bitwise-ORed without prior zeroing.

### Concrete Test Vectors
1. **No growth, no flush, 2 log entries**: `base_block+0x28 = 0x4000`, `recovery_info+0x40 = 0x2000` -> `new_len = 0x4000`, growth skipped, `bit_count = 32`, `alloc_bytes = 4`. Entries: `count = 2`, indices `[0, 1]`, entry 0 `(tag=2, start=10, end=12)` -> `delta=3`, entry 1 `(tag=5, start=1, end=500)` -> `delta=500 -> clamped 0xff`. Starting `hive+0xd0 = 0`: becomes `(2 << 0) | (5 << 3) = 0x2a`, `hive+0xd2 = 3`, `hive+0xd3 = 0xff`. Returns `0`, frees `bitmap_buf` (and `bitmap_ctx+0x18` if populated).
2. **Bitmap OOM**: `sub_1403de994` returns `NULL` -> `sub_14046e5a4(diag_ctx, 0, 0x1b, 0xc000009a, 0x70)` called, returns `0xc000009a`.
3. **Growth with mapped view & shrink**: `cur_len = 0x1000`, `target = 0x4000`, `hive+0xa0 = 0x20000`, `hive+0xe8 = 0x3000` -> `mapped_limit = 0x2000`: calls `0x9ae2f4(hive, 0x1000, 0x1000)`, then calls `0x7ed59c` twice (`0x2000`, `0x3000`). If `sub_1407f4378` reduces `base_block+0x28` to `0x3000`, step 9 calls `0xa6ab34(hive, 0x3000, 0)`.

---

## `NT-BATCH99-0001-FN04`: `sub_14068d4dc` — Sparse AVL-Backed Range Bitmap Setter with Rollback

### Signature and Calling Convention
- **ABI Signature**:
  `fn(tree_root: *mut *mut u8, start_index: u64, count: u64, flags: u32) -> u8`
  - `rcx`: `tree_root` (pointer to `RTL_AVL_TREE` root pointer)
  - `rdx`: `start_index` (62-bit bit index; top 2 bits masked off)
  - `r8`: `count` (number of bits to cover)
  - `r9d`: `flags`:
    - bit 0 (`0x1`): `Flag62` value for newly allocated nodes; if `0`, clears bit 62 on existing touched nodes
    - bit 1 (`0x2`): variable-size node allocation up to next successor or `aligned_end` (otherwise fixed `0x40000` bits)
    - bit 2 (`0x4`): reserve-nodes-only mode (skips `RtlSetBitsEx` / `RtlClearBitsEx` and bit-63 updates)
  - `eax`: `1` (`u8` zero-extended to `u32`) on success, `0` on allocation failure (after rollback)
- **`GT4`**: No (`argc = 4`). **`preserve_rax`**: `0`.

### Global RVAs
None.

### Callee Interface Contracts
| RVA | Binding | Arg Count & Call Pattern |
|---|---|---|
| `0x27c390` | `nb_fast_RtlAvlInsertNodeEx` | 4 args: `(tree_root, parent_node, right_child: u8, new_node)` |
| `0x2ae460` | `nb_fast_RtlClearBitsEx` | 3 args: `(node + 0x20, bit_offset: u64, len: u64)` |
| `0x2d1a10` | `CALL_VA(0x2d1a10)` | 3 args: `(pool_flags = 0x40, bytes: u64, tag: u32) -> *mut u8` (zero-initialized NonPagedNx pool allocator; tags `'Mipp'` = `0x7070694d`, `'Mipb'` = `0x6270694d`) |
| `0x3e44d0` | `nb_fast_RtlSetBitsEx` | 3 args: `(node + 0x20, bit_offset: u64, len: u64)` |
| `0xb80870` | `ExFreePoolWithTag` | 2 args: `(node, 0)` |

### Exact Structure Layout (Range Node, `0x30` = 48 bytes)
| Offset | Width | Field |
|---|---|---|
| `+0x00` | `*mut u8` | `Left` (`RTL_BALANCED_NODE.Left`) |
| `+0x08` | `*mut u8` | `Right` (`RTL_BALANCED_NODE.Right`) |
| `+0x10` | `u64` | `ParentValue` (`RTL_BALANCED_NODE.ParentValue`) |
| `+0x18` | `u64` | Packed `StartAndFlags`: bits `0..62` = `StartIndex` (`& 0x3fff_ffff_ffff_ffff`), bit `62` (`1 << 62`) = `Flag62`, bit `63` (`1 << 63`) = `AllBitsSet` |
| `+0x20` | `u64` | `Bitmap.SizeOfBitMap` (`RTL_BITMAP_EX`) |
| `+0x28` | `*mut u64` | `Bitmap.Buffer` (`RTL_BITMAP_EX`, `ceil(SizeOfBitMap / 64)` `u64` words) |

### Exact Control-Flow, Arithmetic, and Return Semantics
1. Initialize `rollback = false`, `processed = 0`, `aligned_start = start_index & 0x3fff_ffff_fffc_0000` (rounded down to `0x40000` and masked to 62 bits).
2. **Start / Restart-for-Rollback entry**:
   - `remaining = if rollback { processed } else { count }`.
   - `aligned_end = (start_index.wrapping_add(remaining).wrapping_add(0x3ffff)) & !0x3ffffu64`.
   - `cur_pos = start_index`; `search_key = aligned_start` (top 2 bits zero).
3. **Main loop** (`while remaining != 0`):
   - **Lookup**: walk `*tree_root` tracking lowest greater ancestor `succ = NULL`, comparing `key = search_key & 0x3fff_ffff_ffff_ffff` against each node's `n_start = *(u64*)(n + 0x18) & 0x3fff_ffff_ffff_ffff` and `n_size = *(u64*)(n + 0x20)`:
     - If `key < n_start`: `succ = n; n = n->Left`.
     - Else if `key < n_start.wrapping_add(n_size)`: found `node = n`; break.
     - Else: `n = n->Right`.
   - **If found**:
     - Update `Flag62` (bit 62): if `!(((raw >> 62) & 1 != 0) && ((flags & 1) != 0))`, clear bit 62 (`*(u64*)(node + 0x18) &= !(1u64 << 62)`).
   - **If not found**:
     - `upper = if succ != NULL { *(u64*)(succ + 0x18) & 0x3fff_ffff_ffff_ffff } else { aligned_end }`.
     - `node = sub_1402d1a10(0x40, 0x30, 0x7070694d)`. If `NULL`: jump to **Alloc Failure**.
     - `node_size = if (flags & 2) != 0 { upper.wrapping_sub(key) } else { 0x40000 }`.
     - `qwords = (node_size >> 6) + (if (node_size & 0x3f) != 0 { 1 } else { 0 })`.
     - `buf = sub_1402d1a10(0x40, qwords << 3, 0x6270694d)`. If `NULL`: `ExFreePoolWithTag(node, 0)`, jump to **Alloc Failure**.
     - Store `node+0x20 = node_size`, `node+0x28 = buf`. Insert `key` into low 62 bits of `node+0x18` preserving top 2 bits; if `(flags & 1) != 0`, set bit 62 in `node+0x18`.
     - Insert `node` into `*tree_root` ordered by `StartIndex` (`new_start < cur_start` goes left, `>=` goes right) via `RtlAvlInsertNodeEx`.
   - **Process `node`**:
     - `n_start = *(u64*)(node + 0x18) & 0x3fff_ffff_ffff_ffff`, `n_size = *(u64*)(node + 0x20)`.
     - `chunk = min(n_size.wrapping_sub(cur_pos).wrapping_add(n_start), remaining)`.
     - If `(flags & 4) == 0`:
       - `bit_off = cur_pos.wrapping_sub(n_start)`.
       - If `!rollback`:
         - Call `RtlSetBitsEx(node + 0x20, bit_off, chunk)`.
         - Set bit 63 (`AllBitsSet`) of `*(u64*)(node + 0x18)` if either (`cur_pos == n_start && chunk == n_size`) OR all `n_size` bits in `node->Bitmap` are `1` (exact check: if `n_size == 0` -> false; if `n_size == 1` -> `(Buffer[0] & 1) != 0`; if `2 <= n_size <= 64` -> `(Buffer[0] & (u64::MAX >> ((64 - n_size) & 63))) == mask`; if `n_size > 64` -> `Buffer[0..last_idx]` all `u64::MAX` and `(Buffer[last_idx] & (u64::MAX >> ((!(n_size - 1)) & 63))) == mask`, where `last_idx = (n_size - 1) >> 6`).
       - Else (`rollback`):
         - Call `RtlClearBitsEx(node + 0x20, bit_off, chunk)`.
         - Clear bit 63 of `*(u64*)(node + 0x18)`.
   - **Advance**: `cur_pos = cur_pos.wrapping_add(chunk)`, `remaining -= chunk`, `processed = processed.wrapping_add(chunk)`, `search_key = cur_pos & 0x3fff_ffff_ffff_ffff`.
4. **Alloc Failure**: set `rollback = true`. If `processed == 0`, return `0`. Else jump back to Step 2 (re-walks from `start_index` for `processed` bits clearing all bits set so far, then exits Step 5 returning `0`).
5. **Loop Exit**: return `if rollback { 0 } else { 1 }`.

### Quirks
- **`QUIRK-BATCH99-FN04-01`**: On the first iteration (and first iteration of rollback), the lookup key is rounded down to `0x40000` (`start_index & 0x3fff_ffff_fffc_0000`), whereas subsequent iterations search with the unaligned `cur_pos & 0x3fff_ffff_ffff_ffff`.
- **`QUIRK-BATCH99-FN04-02`**: Rollback clears set bits and bit 63, but intentionally leaves newly inserted AVL nodes in the tree (it does not unlink or free them).
- **`QUIRK-BATCH99-FN04-03`**: `count == 0` returns `1` immediately without touching `*tree_root`.

### Concrete Test Vectors
1. **Empty tree, fixed-size node, full node set**: `start = 0x40000`, `count = 0x40000`, `flags = 1` -> allocates 1 node (`Start = 0x40000`, `Flag62 = 1`, `Size = 0x40000`, `buf = 32768 B`), calls `RtlSetBitsEx(node+0x20, 0, 0x40000)`, sets bit 63 (`node+0x18 = 0xc000_0000_0004_0000`), returns `1`.
2. **Variable-size node (`flags = 2`) spanning two `0x40000` blocks**: `start = 0x10`, `count = 0x50000`, `flags = 2` -> `aligned_start = 0`, `aligned_end = 0x80000`, allocates 1 node covering `[0, 0x80000)` (`buf = 65536 B`), sets bits `[0x10, 0x50010)`, bit 63 remains `0`, returns `1`.
3. **Mid-range OOM triggers rollback**: `start = 0`, `count = 0x80000`, `flags = 0`; 1st node (`[0, 0x40000)`) succeeds (bits set, bit 63 = 1), 2nd node allocation returns `NULL` -> rollback runs for `processed = 0x40000`, finds 1st node, calls `RtlClearBitsEx(node+0x20, 0, 0x40000)`, clears bit 63, returns `0`.
4. **Reserve-only (`flags = 4`)**: `start = 0`, `count = 0x40000`, `flags = 4` -> allocates and inserts node, does **not** call `RtlSetBitsEx`, bit 63 stays `0`, returns `1`.

---

## `NT-BATCH99-0001-FN05`: `sub_140795d44` — Block Bitstream Compressor Driver

### Signature and Calling Convention
- **ABI Signature**:
  `fn(config: *const u16, src: *const u8, src_len: u32, dst: *mut u8, dst_len: u32, out_final_size: *mut u32, workspace: *mut u8) -> i32`
  - `rcx`: `config` (2-byte configuration word at `+0x00`: bits `0..5` = `window_shift`, bits `5..8` = `mode`)
  - `rdx`: `src` (uncompressed input buffer)
  - `r8d`: `src_len` (uncompressed length in bytes; **must be `> 0`**, see quirk)
  - `r9`: `dst` (compressed output buffer)
  - `[rsp+0x28]`: `dst_len` (capacity of `dst` in bytes)
  - `[rsp+0x30]`: `out_final_size` (receives final compressed byte count on success)
  - `[rsp+0x38]`: `workspace` (caller-supplied scratch buffer of at least `0x12520 + 2 * (1 << window_shift)` bytes)
  - `eax`: `NTSTATUS` (`i32`)
- **`GT4`**: Yes (`argc = 7`). **`preserve_rax`**: `0`.

### Global RVAs
| RVA | Section | Width | Access | Semantics |
|---|---|---|---|---|
| `0x34850` | `.rdata` | `[u32; 9]` | R | Bit-mask table `Mask[k] = (1u32 << k) - 1` (`0, 1, 3, 7, 15, 31, 63, 127, 255`); indexed by `4 * k` (`k in 1..=8`), low byte used |

### Callee Interface Contracts
| RVA | Binding | Arg Count & Call Pattern |
|---|---|---|
| `0x6c3a40` | `nb_fast_sub_1406c3a40` | 3 args: `memset(ptr, 0, len)` |
| `0x7962f4` | `nb_fast_sub_1407962f4` | 3 args: `(config, &in_desc, &mut bs) -> i32` — finalizes trailer/checksum into bitstream |
| `0x796b50` | `CALL_VA(0x796b50)` | 7 args: `(workspace, chunk_start, chunk_len: u32, scratch_base, sym_count: u32, &mut bs, &mut is_uncompressed: *mut u32) -> i32` |
| `0x796fec` | `nb_fast_sub_140796fec` | 6 args: `(workspace, chunk_start, chunk_end, scratch_base, scratch_end, &mut sym_count) -> i32` (`mode == 3`) |
| `0x797744` | `nb_fast_sub_140797744` | 6 args: `(workspace, chunk_start, chunk_end, scratch_base, scratch_end, &mut sym_count) -> i32` (`mode == 4`) |
| `0x798eb4` | `nb_fast_sub_140798eb4` | 2 args: `(config, &mut hdr6_buf) -> i32` — builds 6-byte stream header |

### Exact Structure Layouts
**`workspace` (`arg7`)**:
- `+0x00` (`*const u16`): set to `config`
- `+0x08..+0x18` (16 B): zeroed once at entry
- `+0x18..+0x12520` (`0x12508` B): zeroed once at entry
  - `+0x1c..+0xb1c` (`0xb00` B): re-zeroed at the start of every block
  - `+0xb1c..+0xf1c` (`0x400` B): re-zeroed at the start of every block
- `+0x12520..`: `scratch_base` (`2 * window_size` bytes passed as `[scratch_base, scratch_base + 2*window_size)`)

**Stack-allocated Bitstream Writer (`bs`, 16 bytes)**:
- `+0x00` (`*mut u8`): `base` (`dst`)
- `+0x08` (`u32`): `bit_pos` (initialized to `0x30` = 48 bits = 6 bytes)
- `+0x0c` (`u32`): `bit_cap` (`min(dst_len, 0x1fff_ffff) << 3`)

**Stack-allocated Input Descriptor (`in_desc`, 16 bytes, passed to `0x7962f4`)**:
- `+0x00` (`*const u8`): `src`
- `+0x08` (`u32`): `0`
- `+0x0c` (`u32`): `src_len`

### Exact Control-Flow, Arithmetic, and Return Semantics
1. `memset(workspace + 0x18, 0, 0x12508)`; `sym_count = 0`; `is_uncompressed = 0`; `*(u64*)(workspace) = config`; zero 16 bytes at `workspace + 0x08`.
2. `window_size = 1u32 << (*(u16*)(config) & 0x1f)`; `scratch_len = window_size.wrapping_mul(2)`.
3. `memset(dst, 0, dst_len)`.
4. Call `st = sub_140798eb4(config, &mut hdr6)`. If `st < 0`, return `st`.
5. Copy 6 bytes from `hdr6` to `dst[0..6]` (`u32` at `+0x00`, `u16` at `+0x04`).
6. Initialize `bs = { base: dst, bit_pos: 0x30, bit_cap: min(dst_len, 0x1fff_ffff) << 3 }`. Initialize `src_off = 0`, `last_hdr_end_bit = 0`, `last_hdr_cap = 0`, `last_hdr_base = NULL`.
7. **Block loop** (`while src_off < src_len`):
   - `memset(workspace + 0x1c, 0, 0xb00)`; `memset(workspace + 0xb1c, 0, 0x400)`.
   - `chunk_len = min(src_len - src_off, window_size)`.
   - `mode = (*(u16*)(config) >> 5) & 7`.
     - If `mode == 3`: `st = sub_140796fec(workspace, src + src_off, src + src_off + chunk_len, scratch_base, scratch_base + scratch_len, &mut sym_count)`.
     - Else if `mode == 4`: `st = sub_140797744(workspace, src + src_off, src + src_off + chunk_len, scratch_base, scratch_base + scratch_len, &mut sym_count)`.
     - Else: keep previous `st` (`>= 0`) and previous `sym_count`.
   - If `st < 0`, return `st`.
   - Snapshot `saved_bs = bs` (16 bytes).
   - If `bs.bit_pos.wrapping_add(32) > bs.bit_cap` (unsigned): return `STATUS_BUFFER_TOO_SMALL` (`0xc0000023`).
   - `bs.bit_pos += 32`.
   - Call `st = sub_140796b50(workspace, src + src_off, chunk_len, scratch_base, sym_count, &mut bs, &mut is_uncompressed)`. If `st < 0`, return `st`.
   - Build 32-bit block header:
     `block_bits = bs.bit_pos.wrapping_sub(saved_bs.bit_pos)`;
     `hdr_word = (block_bits & 0x0fff_ffff) | ((is_uncompressed & 1) << 29)`.
   - Write `32` bits of `hdr_word` (LSB-first) into `saved_bs.base` at bit offset `saved_bs.bit_pos` (clamped by `saved_bs.bit_cap`):
     - Let `n = min(32, saved_bs.bit_cap - saved_bs.bit_pos)` (when `saved_bs.bit_pos + 32 > saved_bs.bit_cap`, skipped if `n == 0`).
     - Let `p = saved_bs.base + (saved_bs.bit_pos >> 3)`, `bo = saved_bs.bit_pos & 7`, `avail = 8 - bo`, `k0 = min(avail, n)`.
     - `*p |= ((hdr_word as u8) & Mask[k0]) << bo`; `hdr_word >>= avail`; `rem = n - k0`; `p += 1`.
     - While `rem >= 8`: `*p = hdr_word as u8`; `hdr_word >>= 8`; `rem -= 8`; `p += 1`.
     - If `rem > 0`: `*p |= (hdr_word as u8) & Mask[rem]`.
   - Save `last_hdr_base = saved_bs.base`, `last_hdr_cap = saved_bs.bit_cap`, `last_hdr_end_bit = saved_bs.bit_pos + n`.
   - `src_off = src_off.wrapping_add(window_size)`.
8. **Mark final block**: set bit 31 of the final block's 32-bit header by writing 1 bit (`value = 1`) at bit index `last_hdr_end_bit.wrapping_sub(1)` in `last_hdr_base` (with capacity `last_hdr_cap`) using the same bit-OR algorithm.
9. **Finalize**: build `in_desc = { src, 0, src_len }`; call `st = sub_1407962f4(config, &in_desc, &mut bs)`. If `st < 0`, return `st`.
10. Write `*out_final_size = bs.bit_pos >> 3`; return `st`.

### Quirks
- **`QUIRK-BATCH99-FN05-01`**: If `src_len == 0`, the block loop executes zero times, leaving `last_hdr_end_bit = 0`, `last_hdr_cap = 0`, `last_hdr_base = NULL`; Step 8 computes `bit_idx = 0xffff_ffff`, passes `0 <= 0`, and writes to `NULL + 0x1fffffff` (invalid dereference). Callers must enforce `src_len > 0`.
- **`QUIRK-BATCH99-FN05-02`**: If `mode` is neither `3` nor `4`, no match-finder is called and `sym_count` retains its prior value (`0` on block 0).
- **`QUIRK-BATCH99-FN05-03`**: `dst` is completely zero-filled before `sub_140798eb4` is even called, so failure of `sub_140798eb4` still leaves `dst` zeroed.

### Concrete Test Vectors
1. **Single block, `mode = 3`, `window_shift = 12` (`window_size = 4096`)**: `config = (3 << 5) | 12 = 0x6c`, `src_len = 100`, `dst_len = 256`. `0x798eb4` writes 6-byte header `[1,2,3,4,5,6]`. `0x796fec` sets `sym_count = 10`. `bs.bit_pos` advances from `48` to `80` (reserving header). `0x796b50` writes 120 payload bits (`bs.bit_pos = 200`) and sets `is_uncompressed = 1`. Block header patched at bit 48 (byte 6) is `(200 - 48) | (1 << 29) = 0x2000_0098`; Step 8 sets bit 31 (`0x80` at byte 9) -> final 32-bit LE word at `dst[6..10]` is `0xa000_0098`. `0x7962f4` pads to byte 32 (`bit_pos = 256`) -> `*out_final_size = 32`, returns `0`.
2. **Buffer too small for header reservation**: `dst_len = 9` (`bit_cap = 72`), `src_len = 10` -> `48 + 32 = 80 > 72` -> returns `0xc0000023` without calling `0x796b50` or modifying `*out_final_size`.

---

## `NT-BATCH99-0001-FN06`: `sub_140498994` — Store-Manager Region Pinning and Swap Submission

### Signature and Calling Convention
- **ABI Signature**:
  `fn(store: *mut u8) -> i32`
  - `rcx`: `store` (store manager object)
  - `eax`: `NTSTATUS` (`i32`)
- **`GT4`**: No (`argc = 1`). **`preserve_rax`**: `0`.

### Global RVAs
None.

### Callee Interface Contracts
| RVA | Binding | Arg Count & Call Pattern |
|---|---|---|
| `0x3498f0` | `CALL_VA(0x3498f0)` | 1 arg: `(store + 0x1a98)` — releases store lock |
| `0x3cdeb8` | `CALL_VA(0x3cdeb8)` | 1 arg: `(store + 0x1a98)` — acquires store lock |
| `0x3ce130` | `CALL_VA(0x3ce130)` | 3 args: `(bytes: u64, tag = 0x77536d73 /* 'smSw' */, 0xffff_ffffu32) -> *mut u32` |
| `0x3ce640` | `CALL_VA(0x3ce640)` | **6 arg slots** (slots 3, 4, 5 **dead/unset** by LTCG): `(store, region_idx: u32, <dead>, <dead>, <dead>, 2u32)` — unpins region |
| `0x3cf110` | `CALL_VA(0x3cf110)` | **5 arg slots** (slot 4 **dead/unset** by LTCG): `(store, region_idx: u32, 0u32, <dead>, 4u32) -> u64` — pins region and returns pointer |
| `0x3d4e6c` | `CALL_VA(0x3d4e6c)` | **4 arg slots** (slot 2 **dead/unset** by LTCG): `(count: u32, <dead>, &mut cap: *mut u32, &mut entries_buf: *mut *mut u8) -> u32` (non-zero on success) |
| `0x3d9910` | `CALL_VA(0x3d9910)` | 1 arg: `(store)` — pre-operation housekeeping |
| `0x409f5c` | `CALL_VA(0x409f5c)` | 2 args: `(1u32, &mut io_ctx) -> i32` — submits array of `{ptr, size}` entries |
| `0xb80870` | `ExFreePoolWithTag` | 2 args: `(ptr, 0)` |

### Exact Structure Layouts
**`store` (`arg1`)**:
- `+0x1a98`: lock object
- `+0x1b60` (`u32`): `RegionByteSize` (zero-extended to `u64` in each 16-byte submission entry)
- `+0x1b64` (`u32`): `MaxRegionCount` (index array allocated as `((MaxRegionCount << 2) as u32) as u64` bytes)
- `+0x1b68` (`*const i64`): `RegionTable` (array of 8-byte descriptors; eligible iff `(val as u64 & 0x7fff_ffff_ffff_0000) != 0 && val >= 0`)
- `+0x1cf0` (`AtomicU64`): pointer to `swap_ctx` (`NULL` or `u64::MAX` sentinel means unavailable/busy)

**`swap_ctx` (pointed to by `store + 0x1cf0`)**:
- `+0x00` (`u64`): `CommittedHandle` (must be `0` on entry; written with `io_ctx.out_handle` on success)
- `+0x08` (`u32`): `Bitmap.SizeOfBitMap`
- `+0x10` (`*const u32`): `Bitmap.Buffer` (32-bit word array; **0-bits** indicate regions to scan)

**Stack-allocated `io_ctx` (24 bytes, zero-initialized, passed to `0x409f5c`)**:
- `+0x00` (`u64`): `out_handle` (populated by `0x409f5c` on success)
- `+0x08` (`*mut u8`): `entries_buf` (array of `count` 16-byte records `{ +0x00: region_ptr: u64, +0x08: region_size: u64 }`)
- `+0x10` (`u32`): `count`
- `+0x14` (`u32`): `0`

### Exact Control-Flow, Arithmetic, and Return Semantics
1. Initialize `entries_buf = NULL`, `io_ctx = {0}`, `to_free_ctx = NULL`, `idx_array = NULL`, `count = 0`.
2. Call `sub_1403d9910(store)`.
3. **Atomic claim**: load `ctx = *(u64*)(store + 0x1cf0)`. If `ctx == 0 || ctx == u64::MAX` (checked as `ctx.wrapping_sub(1) > u64::MAX - 2`), return `0xc000a003`. Execute `lock cmpxchg` on `store + 0x1cf0` (`expected = ctx`, `new = u64::MAX`); if CAS fails, return `0xc000a003`.
4. If `*(u64*)(ctx + 0x00) != 0`: atomically `xchg(store + 0x1cf0, ctx)` and return `STATUS_ALREADY_COMMITTED` (`0xc0000021`).
5. Set `restore_val = 0`, `to_free_ctx = ctx`. Acquire lock `sub_1403cdeb8(store + 0x1a98)`.
6. Allocate `idx_array = sub_1403ce130(((*(u32*)(store + 0x1b64)).wrapping_shl(2)) as u64, 0x77536d73, 0xffff_ffff)`. If `NULL`: `status = 0xc000009a`, jump to **Unlock & Cleanup**.
7. **Clear-bit run scan** over `swap_ctx`'s bitmap (`size = *(u32*)(ctx + 0x08)`, `buf = *(u64*)(ctx + 0x10)`), starting at `pos = 0`, `vec_cap = 0`:
   - While `pos < size`:
     - Find first `0`-bit at index `run_start >= pos` (`< size`) by scanning inverted `u32` words (`!(word | ((1 << (pos & 31)) - 1))` then `!word` up to `last_word = buf + 4 * ((size - 1) >> 5)` using `bsf`). If none (`run_start >= size`), break.
     - Find first `1`-bit at index `run_end > run_start` (capped at `size`) by scanning `orig_word` with bits `< (run_start & 31)` masked off, then subsequent words up to `last_word`. `run_len = run_end - run_start`; if `run_len == 0`, break.
     - For `idx` in `run_start .. run_end`:
       - `val = *(i64*)(*(u64*)(store + 0x1b68) + 8 * idx)`.
       - If `(val as u64 & 0x7fff_ffff_ffff_0000) == 0 || val < 0`: continue.
       - `ptr = sub_1403cf110(store, idx, 0, 0, 4)`.
       - If `sub_1403d4e6c(count, 0, &mut vec_cap, &mut entries_buf) == 0`:
         - Call `sub_1403ce640(store, idx, 0, 0, 0, 2)` to unpin `idx`.
         - `status = 0xc000009a`.
         - Unpin all previously collected `idx_array[0..count]` via `sub_1403ce640(store, idx_array[i], 0, 0, 0, 2)`.
         - Jump to **Unlock & Cleanup**.
       - Record `idx_array[count] = idx`, `entries_buf[count] = { ptr, *(u32*)(store + 0x1b60) as u64 }`, `count += 1`.
     - Set `pos = run_end`.
8. Release lock `sub_1403498f0(store + 0x1a98)`.
9. If `count == 0`: `status = 0xc00000d9`, jump to **Restore & Free** (skipping unlock).
10. Fill `io_ctx = { 0, entries_buf, count, 0 }` and call `status = sub_140409f5c(1, &mut io_ctx)`.
    - If `status >= 0`: write `*(u64*)(ctx + 0x00) = io_ctx.out_handle`, set `to_free_ctx = NULL`, `restore_val = ctx`, `status = 0`.
11. Re-acquire lock `sub_1403cdeb8(store + 0x1a98)`; for `i` in `0..count`, call `sub_1403ce640(store, idx_array[i], 0, 0, 0, 2)`; fall through to **Unlock & Cleanup**.
12. **Unlock & Cleanup**: release lock `sub_1403498f0(store + 0x1a98)`.
13. **Restore & Free**:
    - If `restore_val != u64::MAX`: atomically `xchg(store + 0x1cf0, restore_val)`.
    - Free `to_free_ctx` (if non-null), `entries_buf` (if non-null), `idx_array` (if non-null) via `ExFreePoolWithTag(ptr, 0)`.
    - Return `status`.

### Quirks
- **`QUIRK-BATCH99-FN06-01`**: Three callees (`0x3cf110`, `0x3d4e6c`, `0x3ce640`) have dead/unset LTCG parameter slots; pass `0` in clean-room call wrappers.
- **`QUIRK-BATCH99-FN06-02`**: On any failure after Step 4 (`0xc000009a`, `0xc00000d9`, or negative return from `0x409f5c`), `store + 0x1cf0` is overwritten with `0` (NOT restored to `ctx`) and `ctx` is freed via `ExFreePoolWithTag(ctx, 0)`. Only `STATUS_ALREADY_COMMITTED` and `STATUS_SUCCESS` restore `ctx` into `store + 0x1cf0`.

### Concrete Test Vectors
1. **Null or `-1` sentinel at `store+0x1cf0`**: returns `0xc000a003` after calling `0x3d9910`, without touching lock or `store+0x1cf0`.
2. **Already committed (`ctx+0x00 = 0x1234`)**: CAS sets `store+0x1cf0 = -1`, sees `ctx+0x00 != 0`, `xchg` restores `store+0x1cf0 = ctx`, returns `0xc0000021`, `ctx` is NOT freed.
3. **2 clear bits (indices 1, 2) in 4-bit bitmap `0b1001` (`0x9`), region 1 eligible (`0x10000`), region 2 negative (`-1`)**: only region 1 is pinned (`count = 1`); `0x409f5c` writes `out_handle = 0xabcd` and returns `0` -> `ctx+0x00 = 0xabcd`, region 1 unpinned under lock, `store+0x1cf0` restored to `ctx`, `entries_buf` & `idx_array` freed, `ctx` NOT freed, returns `0`.

---

## `NT-BATCH99-0001-FN07`: `sub_140927ee8` — Prefetcher Section-Page Batch Driver

### Signature and Calling Convention
- **ABI Signature**:
  `fn(prefetch_ctx: *mut u8) -> i32`
  - `rcx`: `prefetch_ctx` (prefetcher execution context)
  - `eax`: `NTSTATUS` (`0` on completion, `0xc0000240` if aborted)
- **`GT4`**: No (`argc = 1`). **`preserve_rax`**: `0`.

### Global / Fixed Virtual Addresses
| Address | Width | Access | Semantics |
|---|---|---|---|
| `0xFFFFF78000000320` | `u64` | R | **`KUSER_SHARED_DATA.TickCountQuad`** (encoded as `movabs -0x87ffffffce0`) |
| `0xFFFFF78000000004` | `u32` | R | **`KUSER_SHARED_DATA.TickCountMultiplier`** (encoded as `movabs -0x87ffffffffc`) |

Millisecond tick formula (computed at entry as `start_ms` and at exit as `end_ms`):
`tick_ms(quad, mult) = ((((quad & 0xffff_ffff) * (mult as u64)) >> 24) as u32).wrapping_add((((quad >> 32) as u32).wrapping_mul(mult)) << 8)`.

### Callee Interface Contracts
| RVA | Binding | Arg Count & Call Pattern |
|---|---|---|
| `0x376e2c` | `CALL_VA(0x376e2c)` | **5 arg slots** (slot 4 `r9` **dead/unset** by LTCG): `(u64::MAX, prefetch_ctx + 0x30, 0xb0u32, <dead>, &mut saved_u32)` |
| `0x493988` | `CALL_VA(0x493988)` | 1 arg: `(prefetch_ctx) -> u32` (non-zero = abort requested) |
| `0x4aeb30` | `CALL_VA(0x4aeb30)` | 1 arg: `(&mut read_list_state)` — initializes 56-byte local state |
| `0x6c3640` | `nb_fast_RtlCopyMemory` | 3 args: `(dst, src, bytes)` — overlapping shift (`memmove`) of up to 16 `u64` entries |
| `0x926f04` | `CALL_VA(0x926f04)` | 5 args: `(prefetch_ctx, section_entry, vol_idx: u32, pass: u8, &mut read_list_state) -> i32` |
| `0x9272e0` | `CALL_VA(0x9272e0)` | 2 args: `(*(u64*)(prefetch_ctx + 0x28), &mut read_list_state)` — cleans up read list |
| `0x928200` | `CALL_VA(0x928200)` | 2 args: `(prefetch_ctx + 0x30, priority_u16: u32) -> u32` (`0` = throttle/abort) |
| `0x928238` | `CALL_VA(0x928238)` | 2 args: `(prefetch_ctx + 0x30, batch_entries: u32)` — accounts issued pages |
| `0x9283a0` | `CALL_VA(0x9283a0)` | 3 args: `(1u32, &read_list_ptr: *mut *mut u8, 0u32) -> i32` — issues `MmPrefetchPages` |

### Exact Structure Layouts
**`prefetch_ctx` (`arg1`)**:
- `+0x00` (`*mut u8`): `ScenarioInfo`
- `+0x10` (`*const u8`): `VolumeArray` (64-byte stride `0x40`; `+0x18` (`u64`): flags, bit 34 (`0x22`) must be `1` to process volume)
- `+0x28` (`*mut u8`): `CleanupCtx` (passed as arg 1 to `0x9272e0`)
- `+0x30`: embedded throttle/priority sub-struct (passed by pointer to `0x376e2c`, `0x928200`, `0x928238`)

**`ScenarioInfo` (`*(u64*)(prefetch_ctx + 0x00)`)**:
- `+0x08` (`u32`): `VolumeCount`
- `+0x1c` (`u32`): `PriorityLow3` (low 3 bits `& 7` ORed into `ReadList.Entries[0]`)
- `+0x1e` (`u16`): `PriorityHigh3` (zero-extended once at entry; passed to `0x928200`, and `(val & 7) << 3` ORed into `ReadList.Entries[0]`)
- `+0x20` (`*const u8`): `VolumeMetaArray` (40-byte stride `0x28`):
  - `+0x0c` (`u32`): `SectionCountShifted` (actual section count = `val >> 1`)
  - `+0x10` (`*const u8`): `SectionArray` (48-byte stride `0x30`):
    - `+0x00` (`u32`): `Flags` (bit 1 `0x2`: skip section; bit 0 `0x1`: selects pass `0` vs pass `1`; bit 3 `0x8`: abort further passes & suppress `+0x54` increment)
    - `+0x10` (`u32`): `PageCount` (`0` = skip section)
- `+0x54` (`u32`): `CompletedSections` (incremented per section when final `Flags & 8 == 0`)
- `+0x60` (`u32`): `Pass0PagesPrefetched`
- `+0x64` (`u32`): `Pass1PagesPrefetched`
- `+0x70` (`u32`): `ElapsedMs` (accumulated `end_ms.wrapping_sub(start_ms)` on exit)

**Local `read_list_state` (56 bytes, zeroed at entry)** and **`ReadList` (`*(u64*)(&read_list_state + 0x00)`)**:
- `read_list_state + 0x00` (`*mut u8`): `ReadList` (populated by `0x926f04`)
- `read_list_state + 0x10` (`*mut u8`): `FileObject` (populated by `0x926f04`, written to `ReadList + 0x00`)
- `ReadList + 0x00` (`*mut u8`): `FileObject`
- `ReadList + 0x08` (`u32`): `NumberOfEntries` (initial total saved; overwritten with each batch count `<= 16`; read back after `0x9283a0`)
- `ReadList + 0x10` (`[u64; ..]`): page entry array

### Exact Control-Flow, Arithmetic, and Return Semantics
1. Read `start_ms` from `KUSER_SHARED_DATA`. Cache `priority = *(u16*)(ScenarioInfo + 0x1e) as u32`. Initialize `aborted = false`, `status = 0`, zero 56-byte `read_list_state`, `saved_u32 = 0`.
2. For `vol_idx` in `0 .. *(u32*)(ScenarioInfo + 0x08)`:
   - If bit 34 of `*(u64*)(VolumeArray + 64 * vol_idx + 0x18)` is `0`: continue.
   - `sec_count = *(u32*)(VolumeMetaArray + 40 * vol_idx + 0x0c) >> 1`.
   - For `sec_idx` in `0 .. sec_count`:
     - `sec = *(u64*)(VolumeMetaArray + 40 * vol_idx + 0x10) + 48 * sec_idx`.
     - `sec_flags = *(u32*)(sec + 0x00)`.
     - If `(sec_flags & 2) != 0 || *(u32*)(sec + 0x10) == 0`: continue.
     - `pass = 0u8`: while `pass <= 1`:
       - If `(pass == 0 && (sec_flags & 1) != 0) || (pass == 1 && (sec_flags & 1) == 0)`: `pass += 1; continue`.
       - Call `sub_1404aeb30(&mut read_list_state)`.
       - Call `st = sub_140926f04(prefetch_ctx, sec, vol_idx, pass, &mut read_list_state)`.
       - If `st >= 0`:
         - `rl = read_list_state.ReadList`; `*(u64*)(rl + 0x00) = read_list_state.FileObject`; `total = *(u32*)(rl + 0x08)`; `pages_done = 0`; `idx = 0`.
         - Call `sub_140376e2c(u64::MAX, prefetch_ctx + 0x30, 0xb0, 0, &mut saved_u32)`.
         - While `idx < total`:
           - If `sub_140493988(prefetch_ctx) != 0` or `sub_140928200(prefetch_ctx + 0x30, priority) == 0`: `aborted = true; break`.
           - `batch = if idx.wrapping_add(16) <= total { 16 } else { total - idx }`.
           - `*(u32*)(rl + 0x08) = batch`.
           - `RtlCopyMemory(rl + 0x10, rl + 0x10 + 8 * idx, 8 * batch)` (must support overlapping copy, `memmove`).
           - `tag = ((*(u32*)(*(u64*)(prefetch_ctx) + 0x1c) & 7) | ((priority & 7) << 3)) as u64`.
           - `*(u64*)(rl + 0x10) |= tag`.
           - `pf_st = sub_1409283a0(1, &rl, 0)`.
           - Call `sub_140928238(prefetch_ctx + 0x30, *(u32*)(rl + 0x08))`.
           - If `pf_st < 0`: break.
           - `done = *(u32*)(rl + 0x08)`; `pages_done = pages_done.wrapping_add(done)`; `idx = idx.wrapping_add(done)`.
         - If `pass != 0`: `*(u32*)(ScenarioInfo + 0x64) = (*(u32*)(ScenarioInfo + 0x64)).wrapping_add(pages_done)`.
         - Else: `*(u32*)(ScenarioInfo + 0x60) = (*(u32*)(ScenarioInfo + 0x60)).wrapping_add(pages_done)`.
       - Call `sub_1409272e0(*(u64*)(prefetch_ctx + 0x28), &mut read_list_state)`.
       - If `aborted || sub_140493988(prefetch_ctx) != 0`: set `status = 0xc0000240`, break all loops to Exit.
       - Re-read `sec_flags = *(u32*)(sec + 0x00)`. If `(sec_flags & 8) != 0`: break pass loop.
       - `pass += 1`.
     - If `(sec_flags & 8) == 0`: `*(u32*)(ScenarioInfo + 0x54) = (*(u32*)(ScenarioInfo + 0x54)).wrapping_add(1)`.
3. **Exit**: read `end_ms` from `KUSER_SHARED_DATA`; add `end_ms.wrapping_sub(start_ms)` to `*(u32*)(*(u64*)(prefetch_ctx) + 0x70)`. Return `status`.

### Quirks
- **`QUIRK-BATCH99-FN07-01`**: **Pre-audit discrepancy** — `FN07` directly reads `KUSER_SHARED_DATA` (`0xFFFFF78000000320` and `0xFFFFF78000000004`) via negative signed `movabs` immediates. Clean-room environments without a mapped `KUSER_SHARED_DATA` page must provide a HAL tick-count provider for these two addresses.
- **`QUIRK-BATCH99-FN07-02`**: `sec_flags` is dynamically re-read after each pass (`0x9281c3`); callees may mutate bit 0 (triggering pass 1 after pass 0) or bit 3 (suppressing the `+0x54` counter increment).
- **`QUIRK-BATCH99-FN07-03`**: `sub_140376e2c` has a dead/unset 4th parameter (`r9`).

### Concrete Test Vectors
1. **Zero volumes (`VolumeCount = 0`)**: `TickCountQuad = 0x1000`, `mult = 0x0fa0_0000` at entry and `0x100a` at exit -> `start_ms = 0xfa00`, `end_ms = 0xfa9c` (diff `0x9c = 156`), `ScenarioInfo+0x70 += 156`, returns `0`.
2. **1 volume (bit 34 set), 1 section (`flags = 0`, `page_count = 20`), `ReadList` has 20 entries**: runs pass 0 in two batches (`16`, then `4`), shifts entries `[16..20]` to `[0..4]`, ORs low 6 bits of `Entries[0]` each batch, updates `ScenarioInfo+0x60 += 20`, `ScenarioInfo+0x54 += 1`, returns `0`.
3. **Mid-batch abort (`0x493988` returns `1` on 2nd batch)**: `ScenarioInfo+0x60 += 16`, calls `0x9272e0`, does NOT increment `ScenarioInfo+0x54`, updates `ScenarioInfo+0x70`, returns `0xc0000240`.

---

## `NT-BATCH99-0001-FN08`: `sub_140359890` — 2 MB Large-Page Slab Preparation & Caching

### Signature and Calling Convention
- **ABI Signature**:
  `fn(state: *mut u8, ctx: *mut u8, partition: *mut u8, thread_or_ctrl: *const u8, range_desc: *const u8, va: u64, alloc_ctx: u64)` (void)
  - `rcx`: `state` (large-page cache state)
  - `rdx`: `ctx` (active slab/working-set context)
  - `r8`: `partition` (partition/process pointer)
  - `r9`: `thread_or_ctrl` (or sentinel value `0x1` for immediate early return)
  - `[rsp+0x28]`: `range_desc` (16-byte `{ base: u64, length: u64 }`)
  - `[rsp+0x30]`: `va` (target virtual address)
  - `[rsp+0x38]`: `alloc_ctx` (opaque 7th arg forwarded to `0x23a2e0`)
- **`GT4`**: Yes (`argc = 7`).
- **`preserve_rax`**: **`2`** — on early exit (`thread_or_ctrl == 1`), returns immediately via `ret` **without modifying `rax` or stack**. On all other paths, `rax` is clobbered as normal for a `void` function.

### Global RVAs
| RVA | Section | Width | Access | Semantics |
|---|---|---|---|---|
| `0xfc6d60` | `ALMOSTRO` | `u32` | R | IRQL tracing enable flag; when non-zero, calls `0x4f50ec(old_irql)` after raising CR8 to `2` and `0x4f5088(cur_cr8, old_irql)` before lowering CR8 back to `old_irql` |

### Callee Interface Contracts
| RVA | Binding | Arg Count & Call Pattern |
|---|---|---|
| `0x232760` | `CALL_VA(0x232760)` | 3 args: `(va, 6u32, &mut local_vad_ctx: *mut u32) -> *const u8` (acquires/locks VAD) |
| `0x239a50` | `CALL_VA(0x239a50)` | 1 arg: `(new_slab)` — initializes allocated slab |
| `0x23a2e0` | `CALL_VA(0x23a2e0)` | **8 args**: `(partition, va, 1u32, target_node: u32, 1u32, 0x12u32, alloc_ctx: u64, 0u64) -> *mut u8` |
| `0x29d980` | `nb_fast_sub_14029d980` | 4 args: `(partition, 0x200u32, 0x400u32, 6u32) -> i32` (reserve charge; `NT_SUCCESS` = `>= 0`) |
| `0x318e40` | `CALL_VA(0x318e40)` | 1 arg: `(vad)` — unlocks/releases VAD |
| `0x31ae60` | `CALL_VA(0x31ae60)` | 1 arg: `(slab) -> u32` — returns slab's NUMA node ID |
| `0x322460` | `CALL_VA(0x322460)` | 1 arg: `(vad_prot: u32) -> u32` (must return `1` to allow large pages) |
| `0x3e6bd0` | `CALL_VA(0x3e6bd0)` | 2 args: `(thread_or_ctrl, 0u32) -> u32` — default NUMA node ID |
| `0x464354` | `CALL_VA(0x464354)` | 4 args: `(state, ctx, partition, 0u32)` — releases/flushes cached slab |
| `0x4f5088` | `nb_fast_sub_1404f5088` | 2 args: `(cur_cr8: u64, old_irql: u8)` — IRQL-lower trace hook |
| `0x4f50ec` | `nb_fast_sub_1404f50ec` | 1 arg: `(old_irql: u8)` — IRQL-raise trace hook |

### Exact Structure Layouts
**`state` (`arg1`)**:
- `+0x00` (`u64`): `CurrentLargePageVa` (2 MB-aligned active VA, or `0`)
- `+0x08` (`*mut u8`): `ActiveSlab`
- `+0x10` (`u32`): `ChargeReserved` (`0` or `1`)
- `+0x18` (`u64`): `CachedVadStartVa` (inclusive)
- `+0x20` (`u64`): `CachedVadEndVa` (inclusive, low 12 bits = `0xfff`)
- `+0x28` (`u32`): `CachedNodePlusOne` (`0` or `1..=127`)

**`ctx` (`arg2`)**:
- `+0x58` (`*mut u8`): `SlabPtr`
- `+0x60` (`*mut u8`): `SlabTailPtr` (`SlabPtr + 0x5fd0`)
- `+0x68` (`u64`): `RemainingPages` (`0x200` on fresh slab)

**`thread_or_ctrl` (`arg4`, when `!= 1`)**: `+0xb8` (`u32`): low 4 bits (`& 0x0f`); if non-zero, immediate return.
**`range_desc` (`arg5`)**: `+0x00` (`u64`): `Base`; `+0x08` (`u64`): `Length`.
**`vad` (from `0x232760`)**:
- `+0x18` (`u32`): `StartVpnLow`, `+0x20` (`u8`): `StartVpnHigh` -> `StartVa = (((StartVpnHigh as u64) << 32) | StartVpnLow as u64) << 12`
- `+0x1c` (`u32`): `EndVpnLow`, `+0x21` (`u8`): `EndVpnHigh` -> `EndVa = ((((EndVpnHigh as u64) << 32) | EndVpnLow as u64) << 12) | 0xfff`
- `+0x30` (`u32`): `VadFlags` — bits `4..7` (`0x70`) must be `0`; bit `21` (`1 << 21`) must be `1`; bits `12..19` = `node_plus_1` (must be `!= 0`); bits `7..12` = `prot` (must satisfy `sub_140322460(prot) == 1`).

### Exact Control-Flow, Arithmetic, and Return Semantics
1. If `thread_or_ctrl == 1 as *const u8`: return immediately (preserving `rax`).
2. If `(*(u32*)(thread_or_ctrl + 0xb8) & 0x0f) != 0`: return (without calling `0x464354`).
3. `aligned_va = va & !0x1f_ffffu64`; `range_end = (*(u64*)(range_desc + 0x00)).wrapping_add(*(u64*)(range_desc + 0x08))`.
4. If `*(u64*)(state + 0x00) != 0 && aligned_va == *(u64*)(state + 0x00)`: return immediately (cache hit).
5. Validate `va`: require `va.wrapping_sub(1) <= 0x7fff_fffe_fffe` (i.e., `1 <= va <= 0x7fff_fffe_ffff`), `aligned_va == va` (2 MB aligned), and `range_end.wrapping_sub(va) >= 0x200000`. If any fails: write `*(u64*)(state + 0x00) = 0`, jump to **Exit Cleanup**.
6. Write `*(u64*)(state + 0x00) = 0`.
7. If `va < *(u64*)(state + 0x18) || va > *(u64*)(state + 0x20)` (cached VAD miss):
   - Call `vad = sub_140232760(va, 6, &mut local_vad_ctx)`. If `NULL`: jump to **Exit Cleanup**.
   - Check `VadFlags`: `(f & 0x70) == 0 && (f & (1 << 21)) != 0`; `EndVa.wrapping_sub(va).wrapping_add(1) >= 0x200000`; `node_plus_1 = (f >> 12) & 0x7f != 0`; `sub_140322460((f >> 7) & 0x1f) == 1`.
   - If any check fails: call `sub_140318e40(vad)`, jump to **Exit Cleanup**.
   - Update cache: `state+0x18 = StartVa`, `state+0x20 = EndVa`, `state+0x28 = node_plus_1`; call `sub_140318e40(vad)`.
8. If `*(u64*)(ctx + 0x68) != 0`:
   - If `*(u64*)(ctx + 0x58) == *(u64*)(state + 0x08)` and `sub_14031ae60(*(u64*)(ctx + 0x58)) == (*(u32*)(state + 0x28)).wrapping_sub(1)`:
     - Write `*(u64*)(state + 0x00) = va` and return (reused existing slab).
   - Otherwise call `sub_140464354(state, ctx, partition, 0)`.
9. Write `*(u64*)(state + 0x08) = 0`. If `*(u32*)(state + 0x10) == 0`:
   - `st = sub_14029d980(partition, 0x200, 0x400, 6)`. `ok = (!st as u32) >> 31` (`1` if `st >= 0`, else `0`).
   - `*(u32*)(state + 0x10) = ok`; if `ok == 0`, jump to **Exit Cleanup**.
10. `node = if *(u32*)(state + 0x28) != 0 { *(u32*)(state + 0x28) - 1 } else { sub_1403e6bd0(thread_or_ctrl, 0) }`.
11. **IRQL-protected allocation** (`DISPATCH_LEVEL = 2`):
    - `old_irql = read_cr8() as u8`; `write_cr8(2)`.
    - If `*(u32*)0xfc6d60 != 0`: call `sub_1404f50ec(old_irql)`.
    - `new_slab = sub_14023a2e0(partition, va, 1, node, 1, 0x12, alloc_ctx, 0)`.
    - If `new_slab != NULL`: call `sub_140239a50(new_slab)`; write `ctx+0x58 = new_slab`, `ctx+0x60 = new_slab + 0x5fd0`, `ctx+0x68 = 0x200`.
    - If `*(u32*)0xfc6d60 != 0`: call `sub_1404f5088(read_cr8(), old_irql)`.
    - `write_cr8(old_irql as u64)`.
    - Write `*(u64*)(state + 0x00) = va`, `*(u64*)(state + 0x08) = new_slab`.
12. **Exit Cleanup**: if `*(u64*)(state + 0x00) == 0`, call `sub_140464354(state, ctx, partition, 0)`. Return.

### Quirks
- **`QUIRK-BATCH99-FN08-01`**: When `sub_14023a2e0` returns `NULL`, `state+0x00` is still set to `va` (non-zero) and `state+0x08` to `NULL`, forming a negative cache for the 2 MB region and skipping `sub_140464354` at exit.
- **`QUIRK-BATCH99-FN08-02`**: Early return on `thread_or_ctrl == 1` must preserve `rax` (`preserve_rax = 2`).

### Concrete Test Vectors
1. **Sentinel `thread_or_ctrl = 1`**: returns immediately, `rax` unchanged, zero memory reads/writes.
2. **Unaligned `va = 0x201000` (with `state+0x00 = 0`)**: fails `aligned_va == va`, writes `state+0x00 = 0`, calls `sub_140464354(state, ctx, partition, 0)`.
3. **Full allocation on cached VAD hit**: `va = 0x400000`, `range = {0x400000, 0x400000}`, `state+0x18 = 0x200000`, `state+0x20 = 0x7fffff`, `state+0x28 = 2` (node 1), `state+0x10 = 1`, `ctx+0x68 = 0`, `0xfc6d60 = 0`, `0x23a2e0` returns `S` -> raises CR8 to 2, calls `0x23a2e0(..., node=1, ...)`, calls `0x239a50(S)`, sets `ctx+0x58 = S`, `ctx+0x60 = S + 0x5fd0`, `ctx+0x68 = 0x200`, lowers CR8, sets `state+0x00 = 0x400000`, `state+0x08 = S`.

---

## `NT-BATCH99-0001-FN09`: `sub_140550e28` — Map-Register Buffer Cache Flush (Contiguous & Per-Page)

### Signature and Calling Convention
- **ABI Signature**:
  `fn(adapter: *mut u8, offset_or_va: u64, first_map_reg: *const u8, length: u32, write_to_device: u8, skip_flush: u8)` (void)
  - `rcx`: `adapter` (DMA adapter object; same layout as `FN02`)
  - `rdx`: `offset_or_va` (only low 12 bits `& 0xfff` used as initial page offset)
  - `r8`: `first_map_reg` (head of map-register linked list)
  - `r9d`: `length` (byte count to flush)
  - `[rsp+0x28]`: `write_to_device` (`0` = device-to-memory read, non-zero = memory-to-device write)
  - `[rsp+0x30]`: `skip_flush` (`0` = call `KeFlushIoBuffers`, non-zero = skip `KeFlushIoBuffers`)
- **`GT4`**: Yes (`argc = 6`). **`preserve_rax`**: `0`.

### Global RVAs
None.

### Callee Interface Contracts
| RVA | Binding | Arg Count & Call Pattern |
|---|---|---|
| `0x211c70` | `nb_fast_KeAcquireSpinLockRaiseToDpc` | 1 arg: `(adapter + 0x138) -> u8` (old IRQL) |
| `0x2f38d0` | `MmBuildMdlForNonPagedPool` | 1 arg: `(*(u64*)(adapter + 0x130))` |
| `0x37fd60` | `nb_fast_sub_14037fd60` | `(adapter) -> u32` (power-of-2 cache-line alignment; see `QUIRK-BATCH99-FN09-01`) |
| `0x3878a0` | `nb_fast_KeReleaseSpinLock` | 2 args: `(adapter + 0x138, old_irql: u8)` |
| `0x443fd0` | `KeFlushIoBuffers` | 3 args: `(*(u64*)(adapter + 0x130), read_op: u8, 1u8 /* DmaOperation */)` |

### Exact Structure Layouts
**`adapter` (`arg1`, shared with `FN02`)**:
- `+0x130` (`*mut u8`): `FlushMdl` (pre-allocated `MDL` initialized in-place)
- `+0x138` (`u64`): `FlushLock` (`KSPIN_LOCK`)
- `+0x1bd` (`u8`): `NoCacheAlignmentNeeded` (non-zero skips cache-line expansion when `write_to_device == 0`)

**`MapRegisterEntry` (`first_map_reg` list nodes)**:
- `+0x08` (`*const u8`): `Next`
- `+0x30` (`u64`): `VirtualAddressAndFlags` (page base = `val & !0xfffu64`)

**`MDL` (written at `*(u64*)(adapter + 0x130)`)**:
- `+0x00` (`u64`): `Next = 0`
- `+0x08` (`u16`): `Size = (((((va & 0xfff) + 0xfff + flush_len) >> 12) as u16).wrapping_add(6)).wrapping_shl(3)` (`0x30 + 8 * page_count`)
- `+0x0a` (`u16`): `MdlFlags = 0`
- `+0x20` (`u64`): `StartVa = va & !0xfffu64`
- `+0x28` (`u32`): `ByteCount = flush_len`
- `+0x2c` (`u32`): `ByteOffset = (va as u32) & 0xfff`

### Exact Control-Flow, Arithmetic, and Return Semantics
1. Call `align = sub_14037fd60(adapter)` (`u32`, power of 2). Compute `init_off = (offset_or_va as u32) & 0xfff`. Read `entry_irql = read_cr8() as u8` once.
2. **Contiguity scan**: set `rem = length`, `off = init_off`, `node = first_map_reg`, `prev_va = 0u64`, `contiguous = true`.
   - While `rem != 0`:
     - `chunk = min(rem, 0x1000 - off)`.
     - `page_va = *(u64*)(node + 0x30) & !0xfffu64`.
     - If `prev_va != 0 && page_va != prev_va.wrapping_add(0x1000)`: `contiguous = false; break`.
     - `node = *(u64*)(node + 0x08)`; `prev_va = page_va`; `off = 0`; `rem -= chunk`.
3. **Helper `flush_one(va, len)`**:
   - If `write_to_device == 0 && *(u8*)(adapter + 0x1bd) == 0`:
     - `mask = !(align.wrapping_sub(1))`; `misalign = (va as u32).wrapping_sub((va as u32) & mask)`.
     - `va = va.wrapping_sub(misalign as u64)`.
     - `len = (len.wrapping_sub(1).wrapping_add(align.wrapping_add(misalign))) & mask`.
   - If `entry_irql <= 2`: `saved_irql = KeAcquireSpinLockRaiseToDpc(adapter + 0x138)`.
   - Populate `*(u64*)(adapter + 0x130)` MDL fields per table above; call `MmBuildMdlForNonPagedPool(*(u64*)(adapter + 0x130))`.
   - If `skip_flush == 0`: call `KeFlushIoBuffers(*(u64*)(adapter + 0x130), if write_to_device == 0 { 1 } else { 0 }, 1)`.
   - If `entry_irql <= 2`: `KeReleaseSpinLock(adapter + 0x138, saved_irql)`.
4. **Execute**:
   - If `contiguous` (including `length == 0`): call `flush_one((*(u64*)(first_map_reg + 0x30) & !0xfffu64).wrapping_add(init_off as u64), length)` once.
   - Else (non-contiguous): `node = first_map_reg`, `rem = length`, `off = init_off`. While `rem != 0`:
     - `chunk = min(rem, 0x1000 - off)`.
     - Call `flush_one((*(u64*)(node + 0x30) & !0xfffu64).wrapping_add(off as u64), chunk)`.
     - `node = *(u64*)(node + 0x08)`; `off = 0`; `rem -= chunk`.

### Quirks
- **`QUIRK-BATCH99-FN09-01`**: In the native binary, `sub_14037fd60` is an LTCG leaf assumed to preserve volatile registers `r8` and `r9`. Clean-room implementations must save `offset_or_va` and `first_map_reg` in local variables before invoking `0x37fd60`.
- **`QUIRK-BATCH99-FN09-02`**: When `length == 0`, the contiguity loop terminates immediately with `contiguous = true`, so `first_map_reg` is still dereferenced and `flush_one` still runs (if `!write_to_device && !adapter[+0x1bd]`, `len = (0xffffffff + align + misalign) & !(align - 1)`, yielding `0` when `misalign == 0` and `align` when `misalign > 0`).
- **`QUIRK-BATCH99-FN09-03`**: In the non-contiguous path, the spinlock at `adapter + 0x138` is acquired and released independently on every page iteration (only when `entry_irql <= 2`, sampled once at entry).

### Concrete Test Vectors
1. **2 contiguous pages, read (`write_to_device = 0`), `align = 64`, `adapter+0x1bd = 0`, `entry_irql = 0`**: `node0.va = 0xffff8000_00010000`, `node1.va = 0xffff8000_00011000`, `offset = 0x15`, `length = 0x1005` -> contiguous! `va` aligns down `0x10015 -> 0x10000` (`misalign = 0x15`), `len = (0x1004 + 0x40 + 0x15) & !0x3f = 0x1040` (spans 2 pages -> `MDL.Size = (2 + 6) * 8 = 0x40`, `StartVa = 0xffff8000_00010000`, `ByteOffset = 0`, `ByteCount = 0x1040`), single spinlock acquire/release, `KeFlushIoBuffers(mdl, 1, 1)`.
2. **2 non-contiguous pages, write (`write_to_device = 1`), `entry_irql = 3`**: `node0.va = 0x10000`, `node1.va = 0x30000`, `offset = 0x800`, `length = 0x1000` -> non-contiguous, skips spinlock (CR8 > 2) and skips alignment expansion; flushes `(0x10800, 0x800)` then `(0x30000, 0x800)`, each with `KeFlushIoBuffers(mdl, 0, 1)`.
3. **`skip_flush = 1`**: builds MDL via `MmBuildMdlForNonPagedPool` under spinlock (if `entry_irql <= 2`), never calls `KeFlushIoBuffers`.
