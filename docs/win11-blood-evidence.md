# Windows 11 26H2 (`26100.9457`) Blood-Recompiled `ntoskrnl.exe` Evidence

All measurements below were collected on **AMD Ryzen 7 5700X3D** (`vellum-ubuntu`, Linux KVM, `-accel kvm`) and **Apple M1 Max** (macOS arm64, QEMU TCG). No Microsoft binaries, VM disks, or decompiled `.blood` outputs are committed to git.

![Windows 11 26H2 Desktop booted on 1,259 live Blood-recompiled ntoskrnl.exe functions](win11_blood_1259_winver.png)

## 1. Live Windows 11 Desktop Boot (`ntos_v8_1259_s1.exe`)

- **Stock base kernel:** `10.0.26100.9457 (WinBuild.160101.0800)`, `13,104,632 B`, SHA-256 `D90C69CFA925D42037EF1CDBA3FF5B3F13CC14E16060938073B97E396FDDE2F2`
- **Merged Blood drop-in PE:** `57,344,000 B`, `SizeOfImage=0x4607000`, `CheckSum=0x036b53db`, `49` sections (2 MiB-aligned appended Blood sections), SHA-256 `83C1EED7683AEEA994EB9628552B912F3D6BC13E7B7626A9E434E0EDF3FDD7D6`
- **Payload DLL:** `payload_v8_notls.dll` (`43,642,880 B`, `13,297` `safe=1` exports built from `flex --native-x64` v8 in `64.8 s`, `0` TLS/`gs:0x58` accesses, `0` PE imports, `@__blood_arena_*`/`@__blood_rt_tls`/`@__blood_export_*` neutralized for SMP safety)
- **Live patched functions:** `1,259` `E9 -> .bthnk -> .btext` (including `RtlCopyMemory@0x6c3640` and `KeZeroPages@0x6b6d90`)
- **Native SEH unwinding (`--bpdata-option2`):** `DD[3] EXCEPTION = (0x4200000, 0xe9e20)` pointing directly at sorted merged `.bpdata` (`79,832` entries, `0` overlaps: `1,259` `.bthnk` + `40,663` `.btext` + original), with 2 shared `.bthnk` `UNWIND_INFO` v1 records and Win11 26100 `INIT 0xbf01c2` (`CTXE` `.pdata` checksum check) NOP'd (`6x 0x90`)
- **Relocations & PE integrity:** `3,390` exports lossless, all `22` import DLLs/ApiSets intact, `DD[4] SECURITY = (0, 0)`, `DD[5] BASERELOC = .breloc` (`12,851` relocs; dangling `LoadConfig+0x80` `0x65e0` stripped; `g_flex_image_base` `DIR64` present), DVRT `(sec=36, off=0x66DC)` untouched
- **Appended PE sections:** `.btext (0x1600000, 0x2777000)`, `.brdata (0x3e00000, 0x1ae000)`, `.bdata (0x4000000, 0x1000)`, `.bpdata (0x4200000, 0xe9e20)`, `.bmeta (0x42ea000, 0x68, magic=NBLD v1)`, `.bthnk (0x4400000, 0x1a76e)`, `.breloc (0x4600000, 0x66e8)`
- **Screenshot SHA-256:** `a60747d51ceb64adde379db1bf99d991e0e0df6011bf2a41d38f479d06cd9a4e`

### Verified `COM2` Serial Output (`v8_trophy_proof2`, `smp=2`, `91.9 s` incl. settle)

```text
WIN11_DESKTOP_READY ts=2026-12-26T03:30:39.4691848+00:00 sys=True ver=10.0.26100.9457 (WinBuild.160101.0800) sha256=83C1EED7683AEEA994EB9628552B912F3D6BC13E7B7626A9E434E0EDF3FDD7D6 explorer=3808 ports=[COM2]
WIN11_PROOF_RENDERED sha256=83C1EED7683AEEA994EB9628552B912F3D6BC13E7B7626A9E434E0EDF3FDD7D6 explorer=3808 size=57344000
```

Additional passing `v8` Windows 11 KVM boots:
- `v8_6c3640` (`1` fn, `RtlCopyMemory`, `smp=2`): `50.49 s` (`explorer=3804`)
- `v8_1050_zc` (`1,049` fn incl. `RtlCopyMemory` + `KeZeroPages`, `smp=2`): `58.34 s` (`explorer=3928`)
- `v8_1258` (`1,258` fn, `smp=2`): `75.53 s` (`explorer=3828`)
- `v8_1259_s2_shot` (`1,259` fn, `smp=2`): `75.7 s` (`explorer=3804`)
- `v8_1259_s1` (`1,259` fn, `smp=1`): `103.93 s` (`explorer=3432`)

## 2. `PROJECTNORTH` UEFI/KVM & Regression Matrix

| Suite | Environment | Result | Key Markers / Timings |
| :--- | :--- | :---: | :--- |
| `blood test` (uncached) | macOS arm64 | **217/217 PASS** | `0` failed, `0` skipped |
| `flex_native_rt.{c,S}` | `clang -Wall -Wextra -Werror` | **PASS** | `gs:0x58 = 0`, `hal_read_rflags = 9c 58 c3` |
| `verify_tiers.py --tier fast` | macOS arm64 QEMU TCG | **PASS 66/66** | `25.8 s` total; `--profile core` `live_calls=32/32 traps=0` (`3.0–3.1 s` boot) |
| Default EFI (no `flex`) | macOS QEMU TCG / Ryzen KVM | **PASS 66/66** | `1,249,792 B`, `0.83 s` KVM / `3.5 s` TCG, `0` traps |
| `--profile core` (no `NTOSRDAT.BIN`) | macOS QEMU TCG | **PASS 66/66** | `live_calls=18/18 traps=0` (`0` `#PF` on `49` audited pure exports) |
| Wave 2 Master (`--rdata-tier full-image`) | Ryzen 7 5700X3D KVM (`4` vCPU) | **PASS 66/66** | `73.19 MB` EFI, `4.14 s` native build, `1.73 s` KVM, `12,851` `DIR64` relocs, `37,910` `.pdata`, `4`-core `1,024` `SList` ops, `KiInitializeBootStructures(0)` -> `lstar=0xfffff800006c1840`, `exports=3282 ordinals=3312 live_calls=40/40 traps=0` |
| Wave 3 KASLR Drop-In (`16,685` fn PE) | Ryzen 7 5700X3D KVM (`4` vCPU) | **PASS 66/66** | `92.23 MB` PE at `0xfffff80412340000`, `12,851` relocs, `89,314` sorted `.pdata`, `4`-core `1,024` `SList` ops, `KiInitializeBootStructures(0)` (`demand_pages=7`), `10/10 traps=0` (`1.53–2.63 s` KVM) |
| Wave 3 default-flag drop-in regression | Ryzen 7 5700X3D KVM (`4` vCPU) | **PASS 66/66** | `57.22 MB` PE, `78,574` sorted `.pdata`, `merge=396 ms`, `200 fn 9/9 traps=0` (`1.63 s` KVM) |

## 3. Host-Mode Full `35,112`-Function `ntoskrnl.exe` Boot Trace (`flex-boot30`)

In the local host `Mem`-emulation harness (`/tmp/flex-boot30/boot30_final`, real 4-level CR3 paging + Demand-Zero Software PTE `#PF` materialization + `8 KiB` `"regf"`/`"hbin"` SYSTEM hive + Win11 24H2 DVRT Sym 7 `0x6a71cc -> 0x543780`), unmodified decompiled `ntoskrnl.exe` reached `EXIT=0` (`21.13 s`) with `halted=0` through:
- `PHASE A` `18/18` → `KiInitializeBootStructures` (`0x0`) → `HalInitSystem(0)` (phases `7..16`, `22/22` callbacks, `clk_t=0xfffff78040008ad8`, `irq_55ff90` tick) → `e.09` (`InstallUILang=0x0409`) → `MiInitNucleus (0xc5d518) = 0x0`
- `c5bea0(0) = 0x1` (`13` demand-zero faults) → live `ExAllocatePool2(NonPaged/Paged, 256)` + readback + `ExFreePoolWithTag` → `ObInitSystem` → `SeInitSystem` → `PsInitSystem` (`PsInitialSystemProcess`) → `PpInitSystem = 0x0` → `CmInitSystem0` (`19` demand-zero faults) → `k.26 = 0x0`

## 4. Open Frontier & Honest Boundaries

- **What is NOT yet complete:**
  - Only `1,259` of `35,112` `ntoskrnl.exe` functions are patched live on Windows 11 Desktop; `13,297` `safe=1` functions are already compiled into `payload_v8_notls.dll`, with three remaining isolated blockers above `1,259`:
    - `2,360` leaves: `BugCheck 0x67(1, 0x1a, 0xc0000040)` (`2221:2291` slice, containing `KiInitializeBootStructures`).
    - `5,952` (`kf <= 512B`): `BugCheck 0x0A(0x8, 2, 0, nt+0x2aa3b9)` (`flex_nb_5b3a04` on stack).
    - `13,291` full safe set: `BugCheck 0x7D(0xbf9c3, 1, 0x13ffff, 0xb)`.
  - The rest of Windows (`winload.efi`, `hal.dll`, `ci.dll`, `.sys` drivers, `ntdll.dll`, `win32k*.sys`, `dwm.exe`, `explorer.exe`) remains Microsoft's unmodified binaries.
  - Physical bare-metal UEFI hardware boot and throughput/latency microbenchmarks (`RtlCopyMemory` GB/s, `SList` ops/s, syscall latency) have not yet been measured.
  - No `flex_native_rt.c` / Blood codegen optimization against Microsoft `/LTCG` has been done yet: going from `0` → `1,259` live Blood functions currently adds `+32.6 s` boot time (`43.1 s` → `75.7 s`) and `4.38x` on-disk binary size (`13.10 MB` → `57.34 MB`).
