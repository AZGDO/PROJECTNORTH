#!/usr/bin/env python3
"""Cross-platform toolchain discovery for PROJECTNORTH build & QEMU boot scripts.

Discovery order for every tool:
  1. Explicit environment variable override (e.g. $BLOOD, $CLANG, $LLD_LINK, ...)
  2. Current $PATH via shutil.which()
  3. OS-specific default installation locations (macOS Homebrew/NDK, Linux, Windows)
"""

from __future__ import annotations

import glob
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _first_existing(candidates: list[pathlib.Path]) -> pathlib.Path | None:
    for p in candidates:
        try:
            if p.is_file():
                # Preserve symlinks: multicall LLVM tools (lld-link -> lld, llvm-lib -> llvm-ar)
                # dispatch based on argv[0].
                return pathlib.Path(os.path.abspath(str(p)))
        except OSError:
            continue
    return None


def _env_path(var: str) -> pathlib.Path | None:
    raw = os.environ.get(var, "").strip()
    if not raw:
        return None
    p = pathlib.Path(raw).expanduser()
    if p.is_file():
        return pathlib.Path(os.path.abspath(str(p)))
    which = shutil.which(raw)
    if which:
        return pathlib.Path(os.path.abspath(which))
    return p


def _which(names: tuple[str, ...]) -> pathlib.Path | None:
    for name in names:
        hit = shutil.which(name)
        if hit:
            return pathlib.Path(os.path.abspath(hit))
    return None


def _llvm_bin_dirs() -> list[pathlib.Path]:
    dirs: list[pathlib.Path] = []
    env_llvm = os.environ.get("LLVM_BIN", "").strip()
    if env_llvm:
        dirs.append(pathlib.Path(env_llvm).expanduser())
    dirs.extend([
        pathlib.Path("/opt/homebrew/opt/llvm/bin"),
        pathlib.Path("/usr/local/opt/llvm/bin"),
    ])
    # Versioned Homebrew LLVM formulas (e.g. llvm@19, llvm@20, ...), newest first.
    hb_llvm = sorted(glob.glob("/opt/homebrew/opt/llvm@*/bin"), reverse=True)
    dirs.extend(pathlib.Path(d) for d in hb_llvm)
    # Linux /usr/lib/llvm-*/bin, sorted by version number descending.
    linux_llvm = glob.glob("/usr/lib/llvm-*/bin")
    def _llvm_ver(path_str: str) -> int:
        m = re.search(r"llvm-(\d+)", path_str)
        return int(m.group(1)) if m else -1
    dirs.extend(pathlib.Path(d) for d in sorted(linux_llvm, key=_llvm_ver, reverse=True))
    dirs.append(pathlib.Path(r"C:\Program Files\LLVM\bin"))
    return dirs


def _local_lld_candidates() -> list[pathlib.Path]:
    """Return user-space ~/local-lld lld-link candidates (newest version first)."""
    home = pathlib.Path.home()
    out: list[pathlib.Path] = []
    out.append(home / "local-lld" / "usr" / "bin" / "lld-link")

    def _ver_key(path_str: str) -> int:
        m = re.search(r"(\d+)(?:\D*)$", os.path.basename(path_str))
        if m:
            return int(m.group(1))
        m2 = re.search(r"llvm-(\d+)", path_str)
        return int(m2.group(1)) if m2 else -1

    ver_bins = glob.glob(str(home / "local-lld" / "usr" / "bin" / "lld-link-*"))
    out.extend(pathlib.Path(p) for p in sorted(ver_bins, key=_ver_key, reverse=True))
    llvm_bins = glob.glob(str(home / "local-lld" / "usr" / "lib" / "llvm-*" / "bin" / "lld-link"))
    out.extend(pathlib.Path(p) for p in sorted(llvm_bins, key=_ver_key, reverse=True))
    return out


def _ndk_lld_link_candidates() -> list[pathlib.Path]:
    patterns = [
        "/opt/homebrew/Caskroom/android-ndk/*/AndroidNDK*.app/Contents/NDK/toolchains/llvm/prebuilt/*/bin/lld-link",
        "/usr/local/Caskroom/android-ndk/*/AndroidNDK*.app/Contents/NDK/toolchains/llvm/prebuilt/*/bin/lld-link",
        str(pathlib.Path.home() / "Library/Android/sdk/ndk/*/toolchains/llvm/prebuilt/*/bin/lld-link"),
        str(pathlib.Path.home() / "Android/Sdk/ndk/*/toolchains/llvm/prebuilt/*/bin/lld-link"),
    ]
    out: list[pathlib.Path] = []
    for pat in patterns:
        for hit in sorted(glob.glob(pat), reverse=True):
            out.append(pathlib.Path(hit))
    return out


def find_blood() -> pathlib.Path | None:
    hit = _env_path("BLOOD")
    if hit is not None:
        return hit if hit.is_file() else None
    hit = _which(("blood", "blood.exe"))
    if hit is not None:
        return hit
    home = pathlib.Path.home()
    return _first_existing([
        home / ".blood" / "bin" / "blood",
        home / ".blood" / "bin" / "blood.exe",
        home / "AppData" / "Local" / "Programs" / "Blood" / "bin" / "blood.exe",
    ])


def _find_llvm_tool(env_var: str, names: tuple[str, ...]) -> pathlib.Path | None:
    hit = _env_path(env_var)
    if hit is not None:
        return hit if hit.is_file() else None
    hit = _which(names)
    if hit is not None:
        return hit
    candidates: list[pathlib.Path] = []
    for d in _llvm_bin_dirs():
        for name in names:
            candidates.append(d / name)
    return _first_existing(candidates)


def find_clang() -> pathlib.Path | None:
    return _find_llvm_tool("CLANG", ("clang", "clang.exe"))


def find_llvm_readobj() -> pathlib.Path | None:
    return _find_llvm_tool("LLVM_READOBJ", ("llvm-readobj", "llvm-readobj.exe"))


def find_llvm_objdump() -> pathlib.Path | None:
    return _find_llvm_tool("LLVM_OBJDUMP", ("llvm-objdump", "llvm-objdump.exe"))


def find_llvm_lib() -> pathlib.Path | None:
    return _find_llvm_tool("LLVM_LIB", ("llvm-lib", "llvm-lib.exe"))


def find_lld_link() -> pathlib.Path | None:
    hit = _env_path("LLD_LINK")
    if hit is not None:
        return hit if hit.is_file() else None
    hit = _which(("lld-link", "lld-link.exe", "lld-link-21", "lld-link-20", "lld-link-19"))
    if hit is not None:
        return hit
    # Check user-space ~/local-lld, Android NDK lld-link, then LLVM bin directories.
    candidates: list[pathlib.Path] = []
    candidates.extend(_local_lld_candidates())
    candidates.extend(_ndk_lld_link_candidates())
    for d in _llvm_bin_dirs():
        candidates.append(d / "lld-link")
        candidates.append(d / "lld-link.exe")
        for vp in sorted(glob.glob(str(d / "lld-link-*")), reverse=True):
            candidates.append(pathlib.Path(vp))
    # Also check Homebrew standalone lld formulas.
    candidates.extend(pathlib.Path(p) for p in sorted(glob.glob("/opt/homebrew/opt/lld*/bin/lld-link"), reverse=True))
    return _first_existing(candidates)


def find_zstd() -> pathlib.Path | None:
    hit = _env_path("ZSTD")
    if hit is not None:
        return hit if hit.is_file() else None
    hit = _which(("zstd", "zstd.exe"))
    if hit is not None:
        return hit
    return _first_existing([
        pathlib.Path("/opt/homebrew/bin/zstd"),
        pathlib.Path("/usr/local/bin/zstd"),
        pathlib.Path("/usr/bin/zstd"),
    ])


def find_qemu() -> pathlib.Path | None:
    hit = _env_path("QEMU")
    if hit is not None:
        return hit if hit.is_file() else None
    hit = _which(("qemu-system-x86_64", "qemu-system-x86_64.exe"))
    if hit is not None:
        return hit
    return _first_existing([
        pathlib.Path("/opt/homebrew/bin/qemu-system-x86_64"),
        pathlib.Path("/usr/local/bin/qemu-system-x86_64"),
        pathlib.Path("/usr/bin/qemu-system-x86_64"),
        pathlib.Path(r"C:\Program Files\qemu\qemu-system-x86_64.exe"),
    ])


def find_ovmf() -> tuple[pathlib.Path | None, pathlib.Path | None]:
    code = _env_path("OVMF_CODE")
    vars_fd = _env_path("OVMF_VARS")

    code_candidates = [
        pathlib.Path("/opt/homebrew/share/qemu/edk2-x86_64-code.fd"),
        pathlib.Path("/usr/local/share/qemu/edk2-x86_64-code.fd"),
        pathlib.Path("/usr/share/OVMF/OVMF_CODE_4M.fd"),
        pathlib.Path("/usr/share/OVMF/OVMF_CODE.fd"),
        pathlib.Path("/usr/share/edk2/ovmf/OVMF_CODE.fd"),
        pathlib.Path("/usr/share/qemu/OVMF.fd"),
        pathlib.Path(r"C:\Program Files\qemu\share\edk2-x86_64-code.fd"),
    ]
    vars_candidates = [
        pathlib.Path("/opt/homebrew/share/qemu/edk2-i386-vars.fd"),
        pathlib.Path("/usr/local/share/qemu/edk2-i386-vars.fd"),
        pathlib.Path("/usr/share/OVMF/OVMF_VARS_4M.fd"),
        pathlib.Path("/usr/share/OVMF/OVMF_VARS.fd"),
        pathlib.Path("/usr/share/edk2/ovmf/OVMF_VARS.fd"),
        pathlib.Path(r"C:\Program Files\qemu\share\edk2-i386-vars.fd"),
    ]

    if code is None or not code.is_file():
        code = _first_existing(code_candidates)
    if vars_fd is None or not vars_fd.is_file():
        vars_fd = _first_existing(vars_candidates)
    return code, vars_fd


def find_flex() -> pathlib.Path | None:
    hit = _env_path("FLEX")
    if hit is not None:
        return hit if hit.is_file() else None
    # Prefer the sibling workspace build (../site/flex) when present so we pick up
    # the matching flex CLI (e.g. --base support) over an older global install.
    sibling = _first_existing([
        ROOT.parent / "site" / "flex",
        ROOT.parent / "site" / "flex.exe",
    ])
    if sibling is not None:
        return sibling
    hit = _which(("flex", "flex.exe"))
    if hit is not None and str(hit) not in ("/usr/bin/flex", "/bin/flex"):
        return hit
    home = pathlib.Path.home()
    return _first_existing([
        home / "flex-verify" / "flex",
        home / "AppData" / "Local" / "Programs" / "flex" / "bin" / "flex.exe",
    ])


def default_qemu_accel() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "windows":
        return "whpx"
    if system == "linux" and machine in ("x86_64", "amd64") and pathlib.Path("/dev/kvm").exists():
        return "kvm"
    return "tcg"


def probe_uefi_target(clang: pathlib.Path) -> str:
    """Return 'x86_64-unknown-uefi' if clang supports it cleanly, else 'x86_64-pc-windows-msvc'.

    LLVM 19 rejects x86_64-unknown-uefi due to a datalayout mismatch (m:w vs m:e);
    x86_64-pc-windows-msvc emits identical COFF x64 objects for lld-link /subsystem:efi_application.
    """
    proc = subprocess.run(
        [str(clang), "--target=x86_64-unknown-uefi", "-ffreestanding", "-c", "-x", "c", "-", "-o", os.devnull],
        input="int __north_probe(void) { return 0; }\n",
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        return "x86_64-unknown-uefi"
    return "x86_64-pc-windows-msvc"


def require_tool(name: str, path: pathlib.Path | None, hint: str = "") -> pathlib.Path:
    if path is None or not path.is_file():
        suffix = f" ({hint})" if hint else ""
        raise SystemExit(f"ERROR: required tool '{name}' not found{suffix}")
    return path


def main() -> int:
    ovmf_code, ovmf_vars = find_ovmf()
    clang = find_clang()
    tools = [
        ("blood", find_blood()),
        ("clang", clang),
        ("llvm-readobj", find_llvm_readobj()),
        ("llvm-objdump", find_llvm_objdump()),
        ("llvm-lib", find_llvm_lib()),
        ("lld-link", find_lld_link()),
        ("qemu-system-x86_64", find_qemu()),
        ("OVMF_CODE", ovmf_code),
        ("OVMF_VARS", ovmf_vars),
        ("flex", find_flex()),
    ]
    for name, path in tools:
        print(f"{name:20s} = {path if path else '<missing>'}")
    if clang:
        print(f"{'uefi_target':20s} = {probe_uefi_target(clang)}")
    print(f"{'default_accel':20s} = {default_qemu_accel()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
