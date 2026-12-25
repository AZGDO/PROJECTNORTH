#!/usr/bin/env python3
"""Pure-Python FAT32 ESP builder + headless QEMU/OVMF runner for Blood BOOTX64.EFI."""

from __future__ import annotations

import argparse
import pathlib
import shutil
import struct
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_EFI = ROOT / "blood" / "build" / "BOOTX64.EFI"
DEFAULT_SYS = ROOT / "blood" / "build" / "north_test_drv.sys"
DEFAULT_WDM_FULL = ROOT / "blood" / "build" / "north_wdm_full.sys"
DEFAULT_PART_DRV = ROOT / "blood" / "build" / "north_part_drv.sys"
DEFAULT_IMG = ROOT / "blood" / "build" / "esp.img"
DEFAULT_VARS = ROOT / "blood" / "build" / "OVMF_VARS.fd"
DEFAULT_SERIAL = ROOT / "blood" / "build" / "serial.log"

QEMU_EXE = pathlib.Path(r"C:\Program Files\qemu\qemu-system-x86_64.exe")
OVMF_CODE = pathlib.Path(r"C:\Program Files\qemu\share\edk2-x86_64-code.fd")
OVMF_VARS_TEMPLATE = pathlib.Path(r"C:\Program Files\qemu\share\edk2-i386-vars.fd")
FLEX_EXE = pathlib.Path(r"C:\Users\Admin\AppData\Local\Programs\flex\bin\flex.exe")

STUB_MARKERS = [
    "NORTH boot proof 0.1",
    "NORTH: ExitBootServices ok",
    "NORTH: cpu tables loaded int3_count 1",
    "NORTH: cpu int3 handled",
    "NORTH: paging cr3 active 0x",
    "NORTH: exception vector 0 error 0x0 rip 0x",
    "NORTH: controlled bugcheck exception",
]

FULL_MARKERS = [
    "NORTH boot proof 0.1",
    "NORTH: ExitBootServices ok",
    "NORTH: cpu tables loaded int3_count 1",
    "NORTH: cpu int3 handled",
    "NORTH: paging cr3 active 0x",
    "NORTH: acpi rsdp rev2 0x",
    "NORTH: acpi xsdt entries ",
    "NORTH: madt lapic 0x",
    "NORTH: apic id 0 msr_enabled 1",
    "NORTH: hpet lapic_hz ",
    "NORTH: apic timer lapic ticks ",
    "NORTH: irq dispatcher timer base 0x20",
    "NORTH: demand fault resolved cr2 0xc0200000 rip 0x",
    "NORTH: demand paging read ok1",
    "NORTH: write fault resolved cr2 0xc0201000 error 0x3",
    "NORTH: write protect fault ok1",
    "NORTH: kernel context roundtrip seen1",
    "NORTH: pe64 loader reloc ok dir64 1",
    "NORTH: pool allocator integrity ok",
    "NORTH: syscall msr configured",
    "NORTH: syscall ring3 batch count 9 mask 0xff",
    "NORTH: ring3->kernel state persistence ok",
    "NORTH: exec ob ok",
    "NORTH: exec ke ok",
    "NORTH: exec mm ok",
    "NORTH: exec cm ok",
    "NORTH: exec io ok",
    "NORTH: exec se ok",
    "NORTH: exec ps ok",
    "NORTH: exec alpc ok",
    "NORTH: exec misc ok",
    "NORTH: persistent exec instances 1 syscalls ",
    "NORTH: executive ssdt dispatch ok 9/9 managers",
    "NORTH: ssdt wired 489/489 active 480/489",
    "NORTH: exports 3361 sys_driver_load ok",
    "NORTH: pfn cow fork ok",
    "NORTH: regf hive roundtrip ok",
    "NORTH: fat32 mount read ok",
    "NORTH: kuser_shared_data peb teb ok",
    "NORTH: drv pci virtio smp ok",
    "NORTH: kuser_shared_data live ring3 0x7ffe0000 build 26100 ok",
    "NORTH: pci q35 live scan devices ",
    "NORTH: ahci live abar 0x",
    "NORTH: ahci live read lba0 sig 0xaa55 esp_ef 1",
    "NORTH: ahci fat32 self_read BOOTX64.EFI bytes ",
    "NORTH: acpi dsdt live devices ",
    "NORTH: live sys_driver DriverEntry 0 create 1 complete 1 info 0x1337 ok",
    "NORTH: boot_drivers order 4 ok",
    "NORTH: wdk mdl lock map unlock ok",
    "NORTH: seh virtual_unwind 3frames ok",
    "NORTH: live wdm_full DriverEntry 0 info 0xbeef unload_del 1 ok",
    "NORTH: wdm_thunks compiled 28 ok",
    "NORTH: wdm_c_exports 1356 ok",
    "NORTH: live part_drv DriverEntry 0 info 0xcafe unload_del 1 ok",
    "NORTH: acpi mcfg ecam 0x",
    "NORTH: smp ap online cpus 4 bsp 0 ipi_acks 3 ok",
    "NORTH: smp tlb_shootdown acked 3 ok",
    "NORTH: e1000e live mac ",
    "NORTH: ahci identify sectors 131072 model QEMU HARDDISK ok",
    "NORTH: rtc filetime year ",
    "NORTH: smp ap work_exec cpus 3 verified ok",
    "NORTH: acpi pm_tmr port 0x",
    "NORTH: e1000e link_up 1 ctrl 0x",
    "NORTH: proof complete",
    "NORTH: exception vector 0 error 0x0 rip 0x",
    "NORTH: controlled bugcheck exception",
]


def _dir_entry(name83: bytes, attr: int, first_cluster: int, file_size: int) -> bytes:
    assert len(name83) == 11
    hi = (first_cluster >> 16) & 0xFFFF
    lo = first_cluster & 0xFFFF
    return struct.pack(
        "<11sBBBHHHHHHHL",
        name83,
        attr,
        0,      # NTRes
        0,      # CrtTimeTenth
        0,      # CrtTime
        0x5999, # CrtDate (2024-12-25)
        0x5999, # LstAccDate
        hi,     # FstClusHI
        0,      # WrtTime
        0x5999, # WrtDate
        lo,     # FstClusLO
        file_size,
    )


def _lfn_checksum(name83: bytes) -> int:
    s = 0
    for b in name83:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def _lfn_entries(long_name: str, name83: bytes) -> bytes:
    """Encode standard FAT32 VFAT LFN entries (attr=0x0F) preceding a short 8.3 entry."""
    csum = _lfn_checksum(name83)
    chars = list(long_name.encode("utf-16-le")) + [0x00, 0x00]
    # Pad to multiple of 13 UTF-16 code units (26 bytes) with 0xFFFF.
    while len(chars) % 26 != 0:
        chars.extend([0xFF, 0xFF])
    chunks = [chars[i : i + 26] for i in range(0, len(chars), 26)]
    out = bytearray()
    for idx in range(len(chunks), 0, -1):
        ord_byte = idx | (0x40 if idx == len(chunks) else 0x00)
        ch = bytes(chunks[idx - 1])
        out += struct.pack("<B10sBBB12sH4s", ord_byte, ch[0:10], 0x0F, 0, csum, ch[10:22], 0, ch[22:26])
    return bytes(out)


def build_fat32_esp(
    efi_bytes: bytes,
    out_path: pathlib.Path,
    size_mib: int = 64,
    sys_bytes: bytes | None = None,
    wdm_full_bytes: bytes | None = None,
    part_drv_bytes: bytes | None = None,
    extra_north_files: list[tuple[bytes, bytes]] | None = None,
) -> None:
    """Create a valid MBR + FAT32 EFI System Partition image containing \\EFI\\BOOT\\BOOTX64.EFI
    and optionally \\NORTH\\{NORTH_TEST_DRV,NORTH_WDM_FULL,NORTH_PART_DRV}.SYS."""
    extra_list = extra_north_files or []
    # Auto-bump cluster size to 1024 B (32 dir entries) when /NORTH exceeds 16 entries.
    sec_per_clus = 1
    if len(extra_list) > 5:
        sec_per_clus = 2
        if size_mib < 128:
            size_mib = 128
    sector_size = 512
    total_disk_sectors = (size_mib * 1024 * 1024) // sector_size
    part_lba = 2048
    part_sectors = total_disk_sectors - part_lba
    if part_sectors < 70000:
        raise ValueError(f"ESP image too small for FAT32: {size_mib} MiB")

    reserved_sectors = 32
    num_fats = 2
    # Compute FAT size enough to address every cluster in the partition.
    fat_sz = ((part_sectors - reserved_sectors) + 127) // 128
    while True:
        data_sectors = part_sectors - reserved_sectors - num_fats * fat_sz
        cluster_count = data_sectors // sec_per_clus
        needed_fat_sectors = ((cluster_count + 2) * 4 + sector_size - 1) // sector_size
        if needed_fat_sectors < fat_sz:
            fat_sz -= 1
        else:
            break

    data_sectors = part_sectors - reserved_sectors - num_fats * fat_sz
    cluster_count = data_sectors // sec_per_clus
    if cluster_count < 65525:
        raise ValueError(f"Too few clusters for FAT32: {cluster_count}")

    efi_clusters = max(1, (len(efi_bytes) + (sec_per_clus * sector_size) - 1) // (sec_per_clus * sector_size))
    sys_clusters = 0
    if sys_bytes is not None:
        sys_clusters = max(1, (len(sys_bytes) + (sec_per_clus * sector_size) - 1) // (sec_per_clus * sector_size))
    wdm_full_clusters = 0
    if wdm_full_bytes is not None:
        wdm_full_clusters = max(1, (len(wdm_full_bytes) + (sec_per_clus * sector_size) - 1) // (sec_per_clus * sector_size))
    part_drv_clusters = 0
    if part_drv_bytes is not None:
        part_drv_clusters = max(1, (len(part_drv_bytes) + (sec_per_clus * sector_size) - 1) // (sec_per_clus * sector_size))
    extra_allocs: list[tuple[bytes, bytes, int, int]] = []
    efi_first_cluster = 6
    sys_first_cluster = efi_first_cluster + efi_clusters
    wdm_full_first_cluster = sys_first_cluster + sys_clusters
    part_drv_first_cluster = wdm_full_first_cluster + wdm_full_clusters
    cur_cluster = part_drv_first_cluster + part_drv_clusters
    for name83, data in extra_list:
        nclus = max(1, (len(data) + (sec_per_clus * sector_size) - 1) // (sec_per_clus * sector_size))
        extra_allocs.append((name83, data, cur_cluster, nclus))
        cur_cluster += nclus
    if cur_cluster >= cluster_count + 2:
        raise ValueError("Payload files do not fit in ESP image")

    img = bytearray(total_disk_sectors * sector_size)

    # 1. Protective/legacy MBR with single FAT32 EFI System Partition (type 0xEF).
    mbr_part = struct.pack(
        "<BBBBBBBBII",
        0x80,       # bootable
        0x00, 0x02, 0x00,
        0xEF,       # EFI System Partition
        0xFE, 0xFF, 0xFF,
        part_lba,
        part_sectors,
    )
    img[446:462] = mbr_part
    img[510:512] = b"\x55\xAA"

    part_off = part_lba * sector_size

    # 2. FAT32 Boot Sector (VBR).
    bpb = bytearray(sector_size)
    bpb[0:3] = b"\xEB\x58\x90"
    bpb[3:11] = b"NORTH   "
    struct.pack_into(
        "<HBHBHHBHHHII",
        bpb, 11,
        sector_size,     # BPB_BytsPerSec
        sec_per_clus,    # BPB_SecPerClus
        reserved_sectors,# BPB_RsvdSecCnt
        num_fats,        # BPB_NumFATs
        0,               # BPB_RootEntCnt (0 for FAT32)
        0,               # BPB_TotSec16
        0xF8,            # BPB_Media
        0,               # BPB_FATSz16
        63,              # BPB_SecPerTrk
        255,             # BPB_NumHeads
        part_lba,        # BPB_HiddSec
        part_sectors,    # BPB_TotSec32
    )
    struct.pack_into(
        "<IHHIHH12sBBBI11s8s",
        bpb, 36,
        fat_sz,          # BPB_FATSz32
        0,               # BPB_ExtFlags
        0,               # BPB_FSVer
        2,               # BPB_RootClus
        1,               # BPB_FSInfo
        6,               # BPB_BkBootSec
        b"\x00" * 12,
        0x80,            # BS_DrvNum
        0,               # BS_Reserved1
        0x29,            # BS_BootSig
        0x4E525448,      # BS_VolID ("NRTH")
        b"NORTHESP   ",  # BS_VolLab
        b"FAT32   ",     # BS_FilSysType
    )
    bpb[510:512] = b"\x55\xAA"
    img[part_off : part_off + sector_size] = bpb
    # Backup boot sector at sector 6.
    img[part_off + 6 * sector_size : part_off + 7 * sector_size] = bpb

    # 3. FSInfo sector (sector 1 & backup at sector 7).
    extra_clusters = sum(x[3] for x in extra_allocs)
    next_free = cur_cluster
    used_clusters = 4 + efi_clusters + sys_clusters + wdm_full_clusters + part_drv_clusters + extra_clusters
    free_clusters = cluster_count - used_clusters
    fsinfo = bytearray(sector_size)
    struct.pack_into("<I", fsinfo, 0, 0x41615252)
    struct.pack_into("<I", fsinfo, 484, 0x61417272)
    struct.pack_into("<II", fsinfo, 488, free_clusters, next_free)
    struct.pack_into("<I", fsinfo, 508, 0xAA550000)
    img[part_off + sector_size : part_off + 2 * sector_size] = fsinfo
    img[part_off + 7 * sector_size : part_off + 8 * sector_size] = fsinfo

    # 4. FAT tables.
    fat = bytearray(fat_sz * sector_size)
    def set_fat(clus: int, val: int) -> None:
        struct.pack_into("<I", fat, clus * 4, val & 0x0FFFFFFF)

    set_fat(0, 0x0FFFFFF8)
    set_fat(1, 0x0FFFFFFF)
    set_fat(2, 0x0FFFFFFF)  # /
    set_fat(3, 0x0FFFFFFF)  # /EFI
    set_fat(4, 0x0FFFFFFF)  # /NORTH
    set_fat(5, 0x0FFFFFFF)  # /EFI/BOOT
    for i in range(efi_clusters):
        c = efi_first_cluster + i
        set_fat(c, c + 1 if i + 1 < efi_clusters else 0x0FFFFFFF)
    for i in range(sys_clusters):
        c = sys_first_cluster + i
        set_fat(c, c + 1 if i + 1 < sys_clusters else 0x0FFFFFFF)
    for i in range(wdm_full_clusters):
        c = wdm_full_first_cluster + i
        set_fat(c, c + 1 if i + 1 < wdm_full_clusters else 0x0FFFFFFF)
    for i in range(part_drv_clusters):
        c = part_drv_first_cluster + i
        set_fat(c, c + 1 if i + 1 < part_drv_clusters else 0x0FFFFFFF)
    for _, _, first_c, nclus in extra_allocs:
        for i in range(nclus):
            c = first_c + i
            set_fat(c, c + 1 if i + 1 < nclus else 0x0FFFFFFF)

    fat0_off = part_off + reserved_sectors * sector_size
    for f in range(num_fats):
        fo = fat0_off + f * fat_sz * sector_size
        img[fo : fo + len(fat)] = fat

    # 5. Data region helper.
    data_off = fat0_off + num_fats * fat_sz * sector_size
    def write_cluster(clus: int, payload: bytes) -> None:
        off = data_off + (clus - 2) * sec_per_clus * sector_size
        img[off : off + len(payload)] = payload

    # Root dir (cluster 2): EFI, NORTH
    has_north_dir = (sys_bytes is not None) or (wdm_full_bytes is not None) or (part_drv_bytes is not None) or bool(extra_allocs)
    root_dir = _dir_entry(b"EFI        ", 0x10, 3, 0)
    if has_north_dir:
        root_dir += _dir_entry(b"NORTH      ", 0x10, 4, 0)
    write_cluster(2, root_dir)

    # /EFI (cluster 3): ., .., BOOT
    efi_dir = (
        _dir_entry(b".          ", 0x10, 3, 0)
        + _dir_entry(b"..         ", 0x10, 0, 0)
        + _dir_entry(b"BOOT       ", 0x10, 5, 0)
    )
    write_cluster(3, efi_dir)

    # /NORTH (cluster 4): ., .., optional NORTHT~1.SYS, NORTHW~1.SYS, NORTHP~1.SYS
    if has_north_dir:
        north_dir = (
            _dir_entry(b".          ", 0x10, 4, 0)
            + _dir_entry(b"..         ", 0x10, 0, 0)
        )
        if sys_bytes is not None:
            short_sys = b"NORTHT~1SYS"
            north_dir += (
                _lfn_entries("NORTH_TEST_DRV.SYS", short_sys)
                + _dir_entry(short_sys, 0x20, sys_first_cluster, len(sys_bytes))
            )
            write_cluster(sys_first_cluster, sys_bytes)
        if wdm_full_bytes is not None:
            short_wdm = b"NORTHW~1SYS"
            north_dir += (
                _lfn_entries("NORTH_WDM_FULL.SYS", short_wdm)
                + _dir_entry(short_wdm, 0x20, wdm_full_first_cluster, len(wdm_full_bytes))
            )
            write_cluster(wdm_full_first_cluster, wdm_full_bytes)
        if part_drv_bytes is not None:
            short_part = b"NORTHP~1SYS"
            north_dir += (
                _lfn_entries("NORTH_PART_DRV.SYS", short_part)
                + _dir_entry(short_part, 0x20, part_drv_first_cluster, len(part_drv_bytes))
            )
            write_cluster(part_drv_first_cluster, part_drv_bytes)
        for name83, data, first_c, _ in extra_allocs:
            north_dir += _dir_entry(name83, 0x20, first_c, len(data))
            write_cluster(first_c, data)
        write_cluster(4, north_dir)

    # /EFI/BOOT (cluster 5): ., .., BOOTX64.EFI
    boot_dir = (
        _dir_entry(b".          ", 0x10, 5, 0)
        + _dir_entry(b"..         ", 0x10, 3, 0)
        + _dir_entry(b"BOOTX64 EFI", 0x20, efi_first_cluster, len(efi_bytes))
    )
    write_cluster(5, boot_dir)

    # /EFI/BOOT/BOOTX64.EFI (cluster 6..)
    write_cluster(efi_first_cluster, efi_bytes)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(img)
    sys_msg = f", NORTH_TEST_DRV.SYS {len(sys_bytes)} bytes" if sys_bytes is not None else ""
    wdm_msg = f", NORTH_WDM_FULL.SYS {len(wdm_full_bytes)} bytes" if wdm_full_bytes is not None else ""
    part_msg = f", NORTH_PART_DRV.SYS {len(part_drv_bytes)} bytes" if part_drv_bytes is not None else ""
    print(f"ESP: {out_path} ({len(img)} bytes, {cluster_count} FAT32 clusters, BOOTX64.EFI {len(efi_bytes)} bytes{sys_msg}{wdm_msg}{part_msg})")


def main() -> int:
    parser = argparse.ArgumentParser(description="Boot PROJECTNORTH Blood BOOTX64.EFI in QEMU/OVMF")
    parser.add_argument("--efi", type=pathlib.Path, default=DEFAULT_EFI)
    parser.add_argument("--img", type=pathlib.Path, default=DEFAULT_IMG)
    parser.add_argument("--serial", type=pathlib.Path, default=DEFAULT_SERIAL)
    parser.add_argument("--vars", type=pathlib.Path, default=DEFAULT_VARS)
    parser.add_argument("--mode", choices=["stub", "full"], default="stub")
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--accel", choices=["whpx", "tcg"], default="whpx")
    parser.add_argument("--flex-check", action="store_true")
    parser.add_argument("--check-real-sys", action="store_true", help="Temporarily copy local Windows 11 .sys drivers into gitignored esp.img for live PE32+ import-resolution proof")
    parser.add_argument("--exec-real-sys", action="store_true", help="Temporarily copy local volume.sys & beep.sys + EXECREAL.FLG into gitignored esp.img for live DriverEntry execution proof")
    parser.add_argument("--debugcon", type=pathlib.Path, default=None)
    args = parser.parse_args()

    if not args.efi.is_file():
        print(f"ERROR: EFI binary not found: {args.efi}", file=sys.stderr)
        return 1
    if not QEMU_EXE.is_file():
        print(f"ERROR: QEMU not found: {QEMU_EXE}", file=sys.stderr)
        return 1
    if not OVMF_CODE.is_file() or not OVMF_VARS_TEMPLATE.is_file():
        print(f"ERROR: OVMF firmware not found under {OVMF_CODE.parent}", file=sys.stderr)
        return 1

    if args.flex_check:
        if not FLEX_EXE.is_file():
            print(f"ERROR: flex.exe not found: {FLEX_EXE}", file=sys.stderr)
            return 1
        print(f"Running flex info --base 0xFFFFF80000000000 on {args.efi}...")
        r = subprocess.run([str(FLEX_EXE), "info", "--base", "0xFFFFF80000000000", str(args.efi)], capture_output=True, text=True)
        print(r.stdout.strip())
        if r.stderr.strip():
            print(r.stderr.strip(), file=sys.stderr)
        if r.returncode != 0:
            print(f"ERROR: flex info --base exited {r.returncode}", file=sys.stderr)
            return r.returncode

    efi_bytes = args.efi.read_bytes()
    sys_bytes = None
    wdm_full_bytes = None
    part_drv_bytes = None
    if args.mode == "full":
        if not DEFAULT_SYS.is_file():
            print(f"ERROR: test driver not found: {DEFAULT_SYS} (run scripts/build_test_sys.py first)", file=sys.stderr)
            return 1
        if not DEFAULT_WDM_FULL.is_file():
            print(f"ERROR: WDM full driver not found: {DEFAULT_WDM_FULL} (run scripts/build_test_sys.py first)", file=sys.stderr)
            return 1
        if not DEFAULT_PART_DRV.is_file():
            print(f"ERROR: part driver not found: {DEFAULT_PART_DRV} (run scripts/build_test_sys.py first)", file=sys.stderr)
            return 1
        sys_bytes = DEFAULT_SYS.read_bytes()
        wdm_full_bytes = DEFAULT_WDM_FULL.read_bytes()
        part_drv_bytes = DEFAULT_PART_DRV.read_bytes()
    extra_north_files: list[tuple[bytes, bytes]] = []
    real_sys_markers: list[str] = []
    real_sys_targets = [
        (b"BEEP    SYS", "beep.sys", "BEEP.SYS"),
        (b"FS_REC  SYS", "fs_rec.sys", "FS_REC.SYS"),
        (b"3WARE   SYS", "3ware.sys", "3WARE.SYS"),
        (b"AMDSATA SYS", "amdsata.sys", "AMDSATA.SYS"),
        (b"NVSTOR  SYS", "nvstor.sys", "NVSTOR.SYS"),
        (b"STORAHCISYS", "storahci.sys", "STORAHCI.SYS"),
        (b"HIDUSB  SYS", "hidusb.sys", "HIDUSB.SYS"),
        (b"VOLUME  SYS", "volume.sys", "VOLUME.SYS"),
        (b"KBDCLASSSYS", "kbdclass.sys", "KBDCLASS.SYS"),
        (b"MOUCLASSSYS", "mouclass.sys", "MOUCLASS.SYS"),
        (b"DISK    SYS", "disk.sys", "DISK.SYS"),
        (b"PARTMGR SYS", "partmgr.sys", "PARTMGR.SYS"),
        (b"MOUNTMGRSYS", "mountmgr.sys", "MOUNTMGR.SYS"),
        (b"VOLMGR  SYS", "volmgr.sys", "VOLMGR.SYS"),
    ]
    exec_real_markers: list[str] = []
    if args.mode == "full" and args.check_real_sys:
        win_drv = pathlib.Path(r"C:\Windows\System32\drivers")
        for short83, fname, label in real_sys_targets:
            p = win_drv / fname
            if not p.is_file():
                print(f"ERROR: local driver not found: {p}", file=sys.stderr)
                return 1
            extra_north_files.append((short83, p.read_bytes()))
            real_sys_markers.append(f"NORTH: real_sys {label} imports ")
    if args.mode == "full" and args.exec_real_sys:
        win_drv = pathlib.Path(r"C:\Windows\System32\drivers")
        existing_names = {n for n, _ in extra_north_files}
        for short83, fname in [(b"VOLUME  SYS", "volume.sys"), (b"BEEP    SYS", "beep.sys")]:
            if short83 not in existing_names:
                p = win_drv / fname
                if not p.is_file():
                    print(f"ERROR: local driver not found: {p}", file=sys.stderr)
                    return 1
                extra_north_files.append((short83, p.read_bytes()))
                existing_names.add(short83)
        extra_north_files.append((b"EXECREALFLG", b"NORTH-EXEC-REAL\n"))
        exec_real_markers.append("NORTH: exec_real_sys VOLUME.SYS DriverEntry 0x0 ")
        exec_real_markers.append("NORTH: exec_real_sys BEEP.SYS DriverEntry 0x")
    build_fat32_esp(
        efi_bytes,
        args.img,
        sys_bytes=sys_bytes,
        wdm_full_bytes=wdm_full_bytes,
        part_drv_bytes=part_drv_bytes,
        extra_north_files=extra_north_files,
    )

    args.vars.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(OVMF_VARS_TEMPLATE, args.vars)

    if args.serial.exists():
        args.serial.unlink()

    cmd = [
        str(QEMU_EXE),
        "-machine", "q35",
        "-accel", args.accel,
        "-m", "128M",
        "-display", "none",
        "-no-reboot",
    ]
    if args.mode == "full":
        cmd.extend(["-smp", "4"])
    cmd.extend([
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"if=pflash,format=raw,file={args.vars}",
        "-drive", f"format=raw,file={args.img}",
        "-serial", f"file:{args.serial}",
    ])
    if args.debugcon is not None:
        args.debugcon.parent.mkdir(parents=True, exist_ok=True)
        cmd.extend(["-debugcon", f"file:{args.debugcon}", "-global", "isa-debugcon.iobase=0x402"])

    print(f"Booting QEMU ({args.accel}, timeout={args.timeout}s, early-exit poll=100ms)...")
    t_boot = time.perf_counter()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    sentinel = "NORTH: controlled bugcheck exception"
    deadline = t_boot + float(args.timeout)
    early_exit = False
    try:
        while time.perf_counter() < deadline:
            if proc.poll() is not None:
                break
            if args.serial.is_file():
                try:
                    txt = args.serial.read_text(encoding="utf-8", errors="replace")
                    if sentinel in txt:
                        early_exit = True
                        break
                except OSError:
                    pass
            time.sleep(0.1)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    boot_ms = (time.perf_counter() - t_boot) * 1000.0
    print(f"QEMU done in {boot_ms:.0f} ms (accel={args.accel}, early_exit={early_exit})")

    serial_text = ""
    if args.serial.is_file():
        serial_text = args.serial.read_text(encoding="utf-8", errors="replace")

    print("--- SERIAL OUTPUT START ---")
    print(serial_text.rstrip("\r\n"))
    print("--- SERIAL OUTPUT END ---")

    markers = list(STUB_MARKERS if args.mode == "stub" else FULL_MARKERS) + real_sys_markers + exec_real_markers
    if args.mode == "full" and len(extra_north_files) > 5:
        markers = [
            "NORTH: ahci identify sectors 262144 model QEMU HARDDISK ok"
            if m == "NORTH: ahci identify sectors 131072 model QEMU HARDDISK ok"
            else m
            for m in markers
        ]
    missing = [m for m in markers if m not in serial_text]
    if args.mode == "full" and args.check_real_sys:
        for _, _, label in real_sys_targets:
            line = next((ln for ln in serial_text.splitlines() if f"NORTH: real_sys {label} imports " in ln), "")
            if ("unresolved 0 " not in line) or ("relocs " not in line) or ("pdata " not in line) or (not line.rstrip().endswith(" ok")):
                missing.append(f"NORTH: real_sys {label} unresolved 0 relocs/pdata ok (got: {line!r})")
    if args.mode == "full" and args.exec_real_sys:
        vol_line = next((ln for ln in serial_text.splitlines() if "NORTH: exec_real_sys VOLUME.SYS DriverEntry " in ln), "")
        if not vol_line.rstrip().endswith(" ok"):
            missing.append(f"NORTH: exec_real_sys VOLUME.SYS ok (got: {vol_line!r})")
        beep_line = next((ln for ln in serial_text.splitlines() if "NORTH: exec_real_sys BEEP.SYS DriverEntry " in ln), "")
        if not beep_line.rstrip().endswith(" ok"):
            missing.append(f"NORTH: exec_real_sys BEEP.SYS ok (got: {beep_line!r})")
    if missing:
        print(f"FAIL: missing {len(missing)} marker(s) for mode={args.mode}:", file=sys.stderr)
        for m in missing:
            print(f"  - {m}", file=sys.stderr)
        return 2

    print(f"PASS: all {len(markers)} marker(s) present for mode={args.mode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
