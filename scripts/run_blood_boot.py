#!/usr/bin/env python3
"""Pure-Python FAT32 ESP builder + headless QEMU/OVMF runner for Blood BOOTX64.EFI."""

from __future__ import annotations

import argparse
import array
import os
import pathlib
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import time

import north_toolchain

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_EFI = ROOT / "blood" / "build" / "BOOTX64.EFI"
DEFAULT_SYS = ROOT / "blood" / "build" / "north_test_drv.sys"
DEFAULT_WDM_FULL = ROOT / "blood" / "build" / "north_wdm_full.sys"
DEFAULT_PART_DRV = ROOT / "blood" / "build" / "north_part_drv.sys"
DEFAULT_FLEX_RDATA = ROOT / "blood" / "build" / "flex_ntoskrnl" / "NTOSRDAT.BIN"
DEFAULT_IMG = ROOT / "blood" / "build" / "esp.img"
DEFAULT_VARS = ROOT / "blood" / "build" / "OVMF_VARS.fd"
DEFAULT_SERIAL = ROOT / "blood" / "build" / "serial.log"

UF_COMPRESSED = getattr(stat, "UF_COMPRESSED", 0x20)

FLEX_KERNEL_RE = re.compile(
    r"NORTH:\s+flex_kernel\s+exports\s+(\d+)(?:\s+ordinals\s+(\d+))?\s+live_calls\s+(\d+)/(\d+)\s+traps\s+(\d+)\s+ok\s*$"
)
FLEX_PE_INTROSPECT_RE = re.compile(
    r"NORTH:\s+flex_pe_introspect\b.*\blookup_rf\s+(\d+)/(\d+)\s+traps\s+(\d+)\s+ok\s*$"
)
FLEX_PHASE0_BOOT_RE = re.compile(
    r"NORTH:\s+flex_phase0_boot\s+KiInitializeBootStructures\s+0\b.*\btraps\s+(\d+)\s+ok\s*$"
)
DROPIN_NTOSKRNL_RE = re.compile(
    r"NORTH:\s+dropin_ntoskrnl\s+kaslr\s+0x([0-9a-fA-F]+)\s+relocs\s+(\d+)\s+blood_funcs\s+(\d+)\s+checks\s+(\d+)/(\d+)\s+traps\s+(\d+)\s+ok\s*$"
)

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
    "NORTH: wdm_c_exports 1629 ok",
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
    size_mib: int = 0,
    sys_bytes: bytes | None = None,
    wdm_full_bytes: bytes | None = None,
    part_drv_bytes: bytes | None = None,
    extra_north_files: list[tuple[bytes, bytes]] | None = None,
) -> int:
    """Create a valid MBR + FAT32 EFI System Partition image containing \\EFI\\BOOT\\BOOTX64.EFI
    and optionally \\NORTH\\{NORTH_TEST_DRV,NORTH_WDM_FULL,NORTH_PART_DRV}.SYS.
    Returns the effective image size in MiB."""
    t_esp = time.perf_counter()
    extra_list = extra_north_files or []
    payload_bytes = (
        len(efi_bytes)
        + (len(sys_bytes) if sys_bytes is not None else 0)
        + (len(wdm_full_bytes) if wdm_full_bytes is not None else 0)
        + (len(part_drv_bytes) if part_drv_bytes is not None else 0)
        + sum(len(data) for _, data in extra_list)
    )
    # Auto-size ESP to fit payloads + FAT overhead (rounded to 64 MiB increments, min 64 MiB).
    min_mib = max(64, (((payload_bytes // (1024 * 1024)) + 20 + 63) // 64) * 64)
    if len(extra_list) > 5:
        min_mib = max(min_mib, 128)
    size_mib = max(size_mib, min_mib) if size_mib > 0 else min_mib
    # Use 1024 B clusters (32 dir entries) when /NORTH has >5 extras or ESP >= 128 MiB.
    sec_per_clus = 2 if (len(extra_list) > 5 or size_mib >= 128) else 1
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

    # 4. FAT tables (vectorized chain writes for <250ms 192-256 MiB ESP packing).
    fat = bytearray(fat_sz * sector_size)
    def set_fat(clus: int, val: int) -> None:
        struct.pack_into("<I", fat, clus * 4, val & 0x0FFFFFFF)

    def set_fat_chain(first_c: int, nclus: int) -> None:
        if nclus <= 0:
            return
        if nclus > 1:
            chain = array.array("I", range(first_c + 1, first_c + nclus))
            if sys.byteorder != "little":
                chain.byteswap()
            raw_chain = chain.tobytes()
            off = first_c * 4
            fat[off : off + len(raw_chain)] = raw_chain
        struct.pack_into("<I", fat, (first_c + nclus - 1) * 4, 0x0FFFFFFF)

    set_fat(0, 0x0FFFFFF8)
    set_fat(1, 0x0FFFFFFF)
    set_fat(2, 0x0FFFFFFF)  # /
    set_fat(3, 0x0FFFFFFF)  # /EFI
    set_fat(4, 0x0FFFFFFF)  # /NORTH
    set_fat(5, 0x0FFFFFFF)  # /EFI/BOOT
    set_fat_chain(efi_first_cluster, efi_clusters)
    set_fat_chain(sys_first_cluster, sys_clusters)
    set_fat_chain(wdm_full_first_cluster, wdm_full_clusters)
    set_fat_chain(part_drv_first_cluster, part_drv_clusters)
    for _, _, first_c, nclus in extra_allocs:
        set_fat_chain(first_c, nclus)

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
    esp_ms = (time.perf_counter() - t_esp) * 1000.0
    sys_msg = f", NORTH_TEST_DRV.SYS {len(sys_bytes)} bytes" if sys_bytes is not None else ""
    wdm_msg = f", NORTH_WDM_FULL.SYS {len(wdm_full_bytes)} bytes" if wdm_full_bytes is not None else ""
    part_msg = f", NORTH_PART_DRV.SYS {len(part_drv_bytes)} bytes" if part_drv_bytes is not None else ""
    print(f"ESP: {out_path} ({len(img)} bytes, {size_mib} MiB, {cluster_count} FAT32 clusters, BOOTX64.EFI {len(efi_bytes)} bytes{sys_msg}{wdm_msg}{part_msg}) in {esp_ms:.0f} ms")
    return size_mib


def prepare_ovmf_code(ovmf_code: pathlib.Path, cache_dir: pathlib.Path) -> pathlib.Path:
    """Return a QEMU-safe OVMF_CODE path.

    On macOS, Homebrew bottles often store edk2-x86_64-code.fd with APFS
    UF_COMPRESSED (0x20). QEMU 11's raw-posix SEEK_DATA/SEEK_HOLE path reads
    compressed readonly pflash files as all zeros at 0xfffffff0, hanging before
    SEC with 0 serial bytes. Materializing an uncompressed copy avoids it.
    """
    try:
        st = os.stat(ovmf_code)
    except OSError:
        return ovmf_code
    if (getattr(st, "st_flags", 0) & UF_COMPRESSED) == 0:
        return ovmf_code
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached = cache_dir / ovmf_code.name
    if cached.is_file():
        try:
            cst = os.stat(cached)
            if cst.st_size == st.st_size and (getattr(cst, "st_flags", 0) & UF_COMPRESSED) == 0:
                return cached
        except OSError:
            pass
    tmp = cache_dir / f".{ovmf_code.name}.{os.getpid()}.tmp"
    # Read/write raw bytes so macOS creates a normal uncompressed file (no APFS clone).
    tmp.write_bytes(ovmf_code.read_bytes())
    tmp.replace(cached)
    return cached


def _find_test_sys(name: str, explicit_dir: pathlib.Path | None, efi_path: pathlib.Path) -> pathlib.Path | None:
    candidates: list[pathlib.Path] = []
    if explicit_dir is not None:
        candidates.append(explicit_dir / name)
    candidates.extend([
        ROOT / "blood" / "build" / name,
        efi_path.parent / name,
        pathlib.Path(__file__).resolve().parent / name,
    ])
    for p in candidates:
        if p.is_file():
            return p
    return None


def main() -> int:
    default_accel = north_toolchain.default_qemu_accel()
    default_timeout = 180 if default_accel == "tcg" else 30
    default_win_drv = pathlib.Path(r"C:\Windows\System32\drivers") if platform.system().lower() == "windows" else None

    parser = argparse.ArgumentParser(description="Boot PROJECTNORTH Blood BOOTX64.EFI in QEMU/OVMF")
    parser.add_argument("--efi", type=pathlib.Path, default=DEFAULT_EFI)
    parser.add_argument("--img", type=pathlib.Path, default=DEFAULT_IMG)
    parser.add_argument("--serial", type=pathlib.Path, default=DEFAULT_SERIAL)
    parser.add_argument("--vars", type=pathlib.Path, default=DEFAULT_VARS)
    parser.add_argument("--mode", choices=["stub", "full"], default="stub")
    parser.add_argument("--timeout", type=int, default=default_timeout)
    parser.add_argument("--accel", choices=["whpx", "kvm", "tcg"], default=default_accel)
    parser.add_argument("--mem", default=None, help="QEMU RAM size (default 128M, auto-bumped to 512M when BOOTX64.EFI > 32 MiB)")
    parser.add_argument("--esp-mib", type=int, default=0, help="FAT32 ESP image size in MiB (0 = auto-size based on payload)")
    parser.add_argument("--test-sys-dir", type=pathlib.Path, default=None, help="Directory containing synthetic test .sys drivers (north_test_drv.sys, north_wdm_full.sys, north_part_drv.sys)")
    parser.add_argument("--win-drivers-dir", type=pathlib.Path, default=default_win_drv, help="Directory containing Windows .sys drivers for --check-real-sys / --exec-real-sys")
    parser.add_argument("--flex-check", action="store_true")
    parser.add_argument("--check-real-sys", action="store_true", help="Temporarily copy local Windows 11 .sys drivers into gitignored esp.img for live PE32+ import-resolution proof")
    parser.add_argument("--exec-real-sys", action="store_true", help="Temporarily copy local volume.sys & beep.sys + EXECREAL.FLG into gitignored esp.img for live DriverEntry execution proof")
    parser.add_argument("--expect-flex-kernel", action="store_true", help="Assert live Ring-0 flex --kernel serial marker (exports [+ ordinals] + live_calls + traps 0 ok)")
    parser.add_argument("--expect-phase0-boot", action="store_true", help="Assert live Ring-0 Win11 PE self-introspection and KiInitializeBootStructures Phase-0 boot markers (traps 0 ok)")
    parser.add_argument("--expect-dropin-ntoskrnl", action="store_true", help="Assert live KASLR drop-in ntoskrnl_blood.exe Ring-0 execution marker (dropin_ntoskrnl ... traps 0 ok)")
    parser.add_argument("--min-flex-exports", type=int, default=0, help="Minimum flex_kernel exports count required with --expect-flex-kernel")
    parser.add_argument("--min-flex-ordinals", type=int, default=0, help="Minimum flex_kernel ordinals count required with --expect-flex-kernel")
    parser.add_argument("--flex-rdata", type=pathlib.Path, default=None, help="Optional NTOSRDAT.BIN PE data bundle to stage into /NORTH/NTOSRDAT.BIN")
    parser.add_argument("--dropin-ntoskrnl", type=pathlib.Path, default=None, help="Optional drop-in PE32+ ntoskrnl_blood.exe to stage into /NORTH/NTOSBLD.EXE")
    parser.add_argument("--debugcon", type=pathlib.Path, default=None)
    parser.add_argument("--remote-kvm", nargs="?", const="vellum-ubuntu", default=None, help="Delegate fast compressed upload + KVM boot to a remote Linux KVM host (default: vellum-ubuntu)")
    args = parser.parse_args()

    if args.remote_kvm is not None:
        import kvm_remote

        return kvm_remote.run_remote_kvm(
            host=args.remote_kvm,
            efi_path=args.efi,
            flex_rdata=args.flex_rdata,
            dropin_ntoskrnl=args.dropin_ntoskrnl,
            mode=args.mode,
            mem=args.mem or "512M",
            esp_mib=args.esp_mib,
            timeout=args.timeout if args.timeout != 180 else 30,
            expect_flex_kernel=args.expect_flex_kernel,
            expect_phase0_boot=args.expect_phase0_boot,
            expect_dropin_ntoskrnl=args.expect_dropin_ntoskrnl,
            min_flex_exports=args.min_flex_exports,
            min_flex_ordinals=args.min_flex_ordinals,
            check_real_sys=args.check_real_sys,
            exec_real_sys=args.exec_real_sys,
            win_drivers_dir=args.win_drivers_dir,
            test_sys_dir=args.test_sys_dir,
            serial_out=args.serial,
        )

    qemu_exe = north_toolchain.find_qemu()
    ovmf_code_src, ovmf_vars_template = north_toolchain.find_ovmf()
    flex_exe = north_toolchain.find_flex()

    if not args.efi.is_file():
        print(f"ERROR: EFI binary not found: {args.efi}", file=sys.stderr)
        return 1
    if qemu_exe is None or not qemu_exe.is_file():
        print("ERROR: QEMU (qemu-system-x86_64) not found (set $QEMU or install qemu)", file=sys.stderr)
        return 1
    if ovmf_code_src is None or not ovmf_code_src.is_file() or ovmf_vars_template is None or not ovmf_vars_template.is_file():
        print(f"ERROR: OVMF firmware not found (code={ovmf_code_src}, vars={ovmf_vars_template}; set $OVMF_CODE/$OVMF_VARS)", file=sys.stderr)
        return 1

    if args.flex_check:
        if flex_exe is None or not flex_exe.is_file():
            print("ERROR: flex binary not found (set $FLEX)", file=sys.stderr)
            return 1
        print(f"Running flex info --base 0xFFFFF80000000000 on {args.efi}...")
        r = subprocess.run([str(flex_exe), "info", "--base", "0xFFFFF80000000000", str(args.efi)], capture_output=True, text=True)
        print(r.stdout.strip())
        if r.stderr.strip():
            print(r.stderr.strip(), file=sys.stderr)
        if r.returncode != 0:
            print(f"ERROR: flex info --base exited {r.returncode}", file=sys.stderr)
            return r.returncode

    efi_bytes = args.efi.read_bytes()
    eff_mem = args.mem if args.mem is not None else ("512M" if len(efi_bytes) > 32 * 1024 * 1024 else "128M")
    sys_bytes = None
    wdm_full_bytes = None
    part_drv_bytes = None
    if args.mode == "full":
        sys_path = _find_test_sys("north_test_drv.sys", args.test_sys_dir, args.efi)
        wdm_path = _find_test_sys("north_wdm_full.sys", args.test_sys_dir, args.efi)
        part_path = _find_test_sys("north_part_drv.sys", args.test_sys_dir, args.efi)
        if sys_path is None:
            print(f"ERROR: test driver not found: north_test_drv.sys (run scripts/build_test_sys.py or pass --test-sys-dir)", file=sys.stderr)
            return 1
        if wdm_path is None:
            print(f"ERROR: WDM full driver not found: north_wdm_full.sys (run scripts/build_test_sys.py or pass --test-sys-dir)", file=sys.stderr)
            return 1
        if part_path is None:
            print(f"ERROR: part driver not found: north_part_drv.sys (run scripts/build_test_sys.py or pass --test-sys-dir)", file=sys.stderr)
            return 1
        sys_bytes = sys_path.read_bytes()
        wdm_full_bytes = wdm_path.read_bytes()
        part_drv_bytes = part_path.read_bytes()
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
        win_drv = args.win_drivers_dir
        if win_drv is None or not win_drv.is_dir():
            print("ERROR: --check-real-sys requires --win-drivers-dir pointing to Windows .sys drivers", file=sys.stderr)
            return 1
        for short83, fname, label in real_sys_targets:
            p = win_drv / fname
            if not p.is_file():
                print(f"ERROR: local driver not found: {p}", file=sys.stderr)
                return 1
            extra_north_files.append((short83, p.read_bytes()))
            real_sys_markers.append(f"NORTH: real_sys {label} imports ")
    if args.mode == "full" and args.exec_real_sys:
        win_drv = args.win_drivers_dir
        if win_drv is None or not win_drv.is_dir():
            print("ERROR: --exec-real-sys requires --win-drivers-dir pointing to Windows .sys drivers", file=sys.stderr)
            return 1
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
    flex_rdata_path = args.flex_rdata
    if flex_rdata_path is None and args.expect_flex_kernel and DEFAULT_FLEX_RDATA.is_file():
        flex_rdata_path = DEFAULT_FLEX_RDATA
    if args.mode == "full" and flex_rdata_path is not None:
        if not flex_rdata_path.is_file():
            print(f"ERROR: --flex-rdata file not found: {flex_rdata_path}", file=sys.stderr)
            return 1
        extra_north_files.append((b"NTOSRDATBIN", flex_rdata_path.read_bytes()))
        print(f"Staging /NORTH/NTOSRDAT.BIN ({flex_rdata_path.stat().st_size} bytes)")
    if args.mode == "full" and args.dropin_ntoskrnl is not None:
        if not args.dropin_ntoskrnl.is_file():
            print(f"ERROR: --dropin-ntoskrnl file not found: {args.dropin_ntoskrnl}", file=sys.stderr)
            return 1
        dropin_bytes = args.dropin_ntoskrnl.read_bytes()
        extra_north_files.append((b"NTOSBLD EXE", dropin_bytes))
        print(f"Staging /NORTH/NTOSBLD.EXE ({len(dropin_bytes)} bytes)")
        if args.mem is None:
            if len(dropin_bytes) > 64 * 1024 * 1024:
                eff_mem = "1024M"
            elif eff_mem == "128M":
                eff_mem = "512M"
    eff_mib = build_fat32_esp(
        efi_bytes,
        args.img,
        size_mib=args.esp_mib,
        sys_bytes=sys_bytes,
        wdm_full_bytes=wdm_full_bytes,
        part_drv_bytes=part_drv_bytes,
        extra_north_files=extra_north_files,
    )

    args.vars.parent.mkdir(parents=True, exist_ok=True)
    ovmf_code = prepare_ovmf_code(ovmf_code_src, args.vars.parent)
    args.vars.write_bytes(ovmf_vars_template.read_bytes())

    if args.serial.exists():
        args.serial.unlink()

    cmd = [
        str(qemu_exe),
        "-machine", "q35",
        "-accel", args.accel,
        "-m", eff_mem,
        "-display", "none",
        "-no-reboot",
    ]
    if args.mode == "full":
        cmd.extend(["-smp", "4"])
    cmd.extend([
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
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
    if args.mode == "full":
        exp_sectors = eff_mib * 2048
        markers = [
            f"NORTH: ahci identify sectors {exp_sectors} model QEMU HARDDISK ok"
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
    flex_summary = ""
    if args.mode == "full" and args.expect_flex_kernel:
        fk_line = next((ln for ln in serial_text.splitlines() if "NORTH: flex_kernel exports " in ln), "")
        m_fk = FLEX_KERNEL_RE.search(fk_line.strip())
        if not m_fk:
            missing.append(
                f"NORTH: flex_kernel exports <N> [ordinals <M>] live_calls <K>/<K> traps 0 ok (got: {fk_line!r})"
            )
        else:
            exp_n = int(m_fk.group(1))
            ord_str = m_fk.group(2)
            lc_pass = int(m_fk.group(3))
            lc_total = int(m_fk.group(4))
            traps_n = int(m_fk.group(5))
            if exp_n <= 0 or lc_total <= 0 or lc_pass != lc_total or traps_n != 0:
                missing.append(
                    f"NORTH: flex_kernel invalid counts exports={exp_n} live_calls={lc_pass}/{lc_total} traps={traps_n} (got: {fk_line!r})"
                )
            if args.min_flex_exports > 0 and exp_n < args.min_flex_exports:
                missing.append(f"NORTH: flex_kernel exports {exp_n} < required {args.min_flex_exports}")
            if ord_str is not None:
                ord_n = int(ord_str)
                if ord_n > 0 and ord_n < exp_n:
                    missing.append(f"NORTH: flex_kernel ordinals {ord_n} < exports {exp_n} (got: {fk_line!r})")
                if args.min_flex_ordinals > 0 and ord_n < args.min_flex_ordinals:
                    missing.append(f"NORTH: flex_kernel ordinals {ord_n} < required {args.min_flex_ordinals}")
                flex_summary = f" | flex_kernel exports={exp_n} ordinals={ord_n} live_calls={lc_pass}/{lc_total} traps={traps_n}"
            else:
                if args.min_flex_ordinals > 0:
                    missing.append(f"NORTH: flex_kernel missing ordinals count (required >= {args.min_flex_ordinals}, got: {fk_line!r})")
                flex_summary = f" | flex_kernel exports={exp_n} live_calls={lc_pass}/{lc_total} traps={traps_n}"
    if args.mode == "full" and args.expect_phase0_boot:
        pe_line = next((ln for ln in serial_text.splitlines() if "NORTH: flex_pe_introspect " in ln), "")
        m_pe = FLEX_PE_INTROSPECT_RE.search(pe_line.strip())
        if not m_pe:
            missing.append(f"NORTH: flex_pe_introspect ... lookup_rf <K>/<K> traps 0 ok (got: {pe_line!r})")
        else:
            rf_pass, rf_total, pe_traps = int(m_pe.group(1)), int(m_pe.group(2)), int(m_pe.group(3))
            if rf_total <= 0 or rf_pass != rf_total or pe_traps != 0:
                missing.append(f"NORTH: flex_pe_introspect invalid counts lookup_rf={rf_pass}/{rf_total} traps={pe_traps} (got: {pe_line!r})")
        p0_line = next((ln for ln in serial_text.splitlines() if "NORTH: flex_phase0_boot " in ln), "")
        m_p0 = FLEX_PHASE0_BOOT_RE.search(p0_line.strip())
        if not m_p0:
            missing.append(f"NORTH: flex_phase0_boot KiInitializeBootStructures 0 ... traps 0 ok (got: {p0_line!r})")
        elif int(m_p0.group(1)) != 0:
            missing.append(f"NORTH: flex_phase0_boot nonzero traps={m_p0.group(1)} (got: {p0_line!r})")
        if m_pe and m_p0 and int(m_p0.group(1)) == 0:
            flex_summary += " | phase0=KiInitializeBootStructures(0)"
    if args.mode == "full" and args.expect_dropin_ntoskrnl:
        dn_line = next((ln for ln in serial_text.splitlines() if "NORTH: dropin_ntoskrnl " in ln), "")
        m_dn = DROPIN_NTOSKRNL_RE.search(dn_line.strip())
        if not m_dn:
            missing.append(
                f"NORTH: dropin_ntoskrnl kaslr 0x<VA> relocs <R> blood_funcs <B> checks <K>/<K> traps 0 ok (got: {dn_line!r})"
            )
        else:
            kaslr_hex = m_dn.group(1)
            rel_n, bf_n, ck_p, ck_t, dn_traps = (
                int(m_dn.group(2)),
                int(m_dn.group(3)),
                int(m_dn.group(4)),
                int(m_dn.group(5)),
                int(m_dn.group(6)),
            )
            if rel_n <= 0 or bf_n <= 0 or ck_t <= 0 or ck_p != ck_t or dn_traps != 0:
                missing.append(
                    f"NORTH: dropin_ntoskrnl invalid counts relocs={rel_n} blood_funcs={bf_n} checks={ck_p}/{ck_t} traps={dn_traps} (got: {dn_line!r})"
                )
            else:
                flex_summary += f" | dropin=0x{kaslr_hex}({bf_n}fn,{ck_p}/{ck_t})"
    if missing:
        print(f"FAIL: missing {len(missing)} marker(s) for mode={args.mode}:", file=sys.stderr)
        for m in missing:
            print(f"  - {m}", file=sys.stderr)
        return 2

    print(f"PASS: all {len(markers)} marker(s) present for mode={args.mode}{flex_summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
