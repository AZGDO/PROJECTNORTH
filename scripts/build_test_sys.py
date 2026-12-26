#!/usr/bin/env python3
"""Build clean-room PE32+ IMAGE_SUBSYSTEM_NATIVE test drivers:
  - blood/build/north_test_drv.sys (3 core imports)
  - blood/build/north_wdm_full.sys (16 beep.sys/null.sys imports)
  - blood/build/north_part_drv.sys (16 security/cancel/session/event/paging imports)
"""

from __future__ import annotations

import pathlib
import subprocess
import sys

import north_toolchain

ROOT = pathlib.Path(__file__).resolve().parent.parent
DRV_DIR = ROOT / "blood" / "north_drv" / "test_driver"
BUILD_DIR = ROOT / "blood" / "build"

CLANG: pathlib.Path | None = None
LLVM_LIB: pathlib.Path | None = None
LLD_LINK: pathlib.Path | None = None
LLVM_READOBJ: pathlib.Path | None = None
FLEX: pathlib.Path | None = None


def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(cmd))
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(res.stdout, end="")
        print(res.stderr, end="", file=sys.stderr)
        sys.exit(res.returncode)
    return res


def build_driver(name: str, def_name: str, src_name: str, flex_base: str | None = None) -> None:
    def_file = DRV_DIR / def_name
    src_file = DRV_DIR / src_name
    implib = BUILD_DIR / f"{name}_ntoskrnl.lib"
    obj_file = BUILD_DIR / f"{name}.obj"
    out_sys = BUILD_DIR / f"{name}.sys"

    run([
        str(LLVM_LIB),
        f"/def:{def_file}",
        "/machine:x64",
        f"/out:{implib}",
    ])

    run([
        str(CLANG),
        "--target=x86_64-pc-windows-msvc",
        "-ffreestanding",
        "-fno-stack-protector",
        "-mno-red-zone",
        "-O2",
        "-Wall",
        "-Wextra",
        "-c",
        str(src_file),
        "-o",
        str(obj_file),
    ])

    run([
        str(LLD_LINK),
        "/subsystem:native",
        "/entry:DriverEntry",
        "/driver",
        "/nodefaultlib",
        "/dll",
        f"/out:{out_sys}",
        str(obj_file),
        str(implib),
    ])

    print(f"ok: built {out_sys} ({out_sys.stat().st_size} bytes)")

    ro = run([str(LLVM_READOBJ), "--file-headers", "--coff-imports", str(out_sys)])
    print(ro.stdout)

    if FLEX is not None and FLEX.is_file():
        fcmd = [str(FLEX), "info"]
        if flex_base:
            fcmd += ["--base", flex_base]
        fcmd.append(str(out_sys))
        fx = run(fcmd)
        print(fx.stdout)


def main() -> None:
    global CLANG, LLVM_LIB, LLD_LINK, LLVM_READOBJ, FLEX
    CLANG = north_toolchain.require_tool("clang", north_toolchain.find_clang(), "set $CLANG or install LLVM")
    LLVM_LIB = north_toolchain.require_tool("llvm-lib", north_toolchain.find_llvm_lib(), "set $LLVM_LIB or install LLVM")
    LLD_LINK = north_toolchain.require_tool("lld-link", north_toolchain.find_lld_link(), "set $LLD_LINK or install LLD/NDK")
    LLVM_READOBJ = north_toolchain.require_tool("llvm-readobj", north_toolchain.find_llvm_readobj(), "set $LLVM_READOBJ or install LLVM")
    FLEX = north_toolchain.find_flex()

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    build_driver("north_test_drv", "ntoskrnl_stub.def", "test_drv.c")
    build_driver("north_wdm_full", "ntoskrnl_wdm.def", "wdm_full_drv.c")
    build_driver("north_part_drv", "ntoskrnl_part.def", "part_drv.c", "0xFFFFF80000000000")


if __name__ == "__main__":
    main()
