#!/usr/bin/env python3
"""Build a freestanding PE64 UEFI BOOTX64.EFI from a Blood package + blood/rt.

Pipeline (empirically verified on Blood 0.0.22 + LLVM 23.1.7):
  1. Run `blood build <entry> --emit ir --release` with `BLOOD_CPU=generic`.
     (The entry stub calls `@export("efi_entry")` inside `provide { Hal }` so
     the entire multi-package call graph stays rooted in the emitted LLVM IR.)
  2. Drop the host OS runtime shard (`*-rt.ll`) and host entry shard (`*-entry.ll`).
  3. Post-process every remaining `.ll` shard:
     - Rewrite target triple to `x86_64-unknown-uefi`.
     - Strip all LLVM `thread_local(...)` qualifiers so zero `gs:[0x58]` TEB
       TLS accesses are ever emitted (leaving `GS` free for NT CpuLocalState).
     - Ensure `target-cpu` is `x86-64` and `-mno-avx` is enforced.
  4. Compile `blood/rt/{rt_efi.c,hal_x64.c,hal_stubs.S}` and stripped `.ll`
     shards with `clang --target=x86_64-unknown-uefi -ffreestanding
     -fno-stack-protector -mno-red-zone -march=x86-64 -mno-avx`.
  5. Link with `lld-link /subsystem:efi_application /entry:efi_entry /nodefaultlib
     /opt:ref /opt:icf` into `blood/build/BOOTX64.EFI`.
  6. Verify PE64 EFI header (`llvm-readobj`) and assert ZERO `gs:0x58` TLS
     instructions (`llvm-objdump -d`).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOOD_EXE = pathlib.Path(r"C:\Users\Admin\AppData\Local\Programs\Blood\bin\blood.exe")
LLVM_BIN = pathlib.Path(r"C:\Program Files\LLVM\bin")
CLANG_EXE = LLVM_BIN / "clang.exe"
LLD_LINK_EXE = LLVM_BIN / "lld-link.exe"
READOBJ_EXE = LLVM_BIN / "llvm-readobj.exe"
OBJDUMP_EXE = LLVM_BIN / "llvm-objdump.exe"

DEFAULT_PKG_DIR = ROOT / "blood" / "north_boot"
DEFAULT_RT_DIR = ROOT / "blood" / "rt"
DEFAULT_BUILD_DIR = ROOT / "blood" / "build"
DEFAULT_ENTRY = "north_boot.main"

THREAD_LOCAL_RE = re.compile(r"\bthread_local(?:\s*\([^)]*\))?\s*")
TARGET_TRIPLE_RE = re.compile(r'target triple = "[^"]+"')


def run(cmd: list[str], *, cwd: pathlib.Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        print(f"COMMAND FAILED ({proc.returncode}): {' '.join(cmd)}", file=sys.stderr)
        if proc.stdout:
            print(proc.stdout, file=sys.stderr)
        if proc.stderr:
            print(proc.stderr, file=sys.stderr)
        raise SystemExit(proc.returncode)
    return proc


def extract_entry_consts(src: pathlib.Path, dst: pathlib.Path) -> int:
    """Keep only pure constant metadata globals (e.g. @.fn_*) from *-entry.ll,
    dropping host `main` (SetErrorMode, _setmode, fflush, etc.).
    """
    lines_out: list[str] = [
        'source_filename = "entry_consts"',
        'target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"',
        'target triple = "x86_64-unknown-uefi"',
    ]
    count = 0
    for line in src.read_text(encoding="utf-8", errors="strict").splitlines():
        if line.startswith("@.fn_") and " constant " in line:
            lines_out.append(line)
            count += 1
    dst.write_text("\n".join(lines_out) + "\n", encoding="utf-8")
    return count


def emit_uefi_std_shim(ir_dir: pathlib.Path, dst: pathlib.Path) -> int:
    """Emit minimal freestanding LLVM IR shims for pure static CStr helpers
    when shard_std_*.ll / glue_shard_*.ll are skipped to avoid host Win32 deps.
    """
    needed_cstr: list[str] = []
    needed_drop: list[str] = []
    for ll in ir_dir.glob("*.ll"):
        if ll.name.endswith("-rt.ll") or "-shard_std_" in ll.name or "-glue_shard_" in ll.name:
            continue
        txt = ll.read_text(encoding="utf-8", errors="ignore")
        for m in re.findall(r'@"([^"]*std\.ffi\.cstr_static\$[0-9a-f]+)"|@(blood\$std\.ffi\.cstr_static\$[0-9a-f]+)', txt):
            sym = m[0] or m[1]
            if sym and sym not in needed_cstr:
                needed_cstr.append(sym)
        for sym in re.findall(r'@(__blood_drop_t_Str_[0-9a-f]+)', txt):
            if sym not in needed_drop:
                needed_drop.append(sym)
    if not needed_cstr and not needed_drop:
        return 0
    lines = [
        'source_filename = "uefi_std_shim"',
        'target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"',
        'target triple = "x86_64-unknown-uefi"',
    ]
    for sym in needed_cstr:
        lines.extend([
            f'define hidden fastcc {{ i64, i64 }} @"{sym}"(ptr noalias nonnull readonly align 8 dereferenceable(24) %arg_0) {{',
            'entry:',
            '  %p = load i64, ptr %arg_0, align 8',
            '  %r0 = insertvalue { i64, i64 } zeroinitializer, i64 0, 0',
            '  %r1 = insertvalue { i64, i64 } %r0, i64 %p, 1',
            '  ret { i64, i64 } %r1',
            '}',
        ])
    for sym in needed_drop:
        lines.extend([
            f'define hidden void @{sym}(ptr nonnull nocapture %p) {{',
            'entry:',
            '  ret void',
            '}',
        ])
    dst.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(needed_cstr) + len(needed_drop)


def strip_ir(src: pathlib.Path, dst: pathlib.Path) -> tuple[int, bool]:
    """Strip thread_local qualifiers and rewrite triple for UEFI freestanding."""
    text = src.read_text(encoding="utf-8", errors="strict")
    text, tl_count = THREAD_LOCAL_RE.subn("", text)
    text = TARGET_TRIPLE_RE.sub('target triple = "x86_64-unknown-uefi"', text, count=1)
    # Remove Windows CRT runtime lib hint if present in module metadata/flags.
    # Also ensure llvm.threadlocal.address calls stay valid (they become identity ptr returns
    # when the global is no longer thread_local, or clang rejects them if mismatching).
    uses_tl_intrinsic = "llvm.threadlocal.address" in text
    if uses_tl_intrinsic:
        # Replace `@llvm.threadlocal.address.p0(ptr ... %x)` with `%x` directly.
        text = re.sub(
            r"call\s+ptr\s+@llvm\.threadlocal\.address\.p0\s*\(\s*ptr(?:\s+\w+)*\s+([^,)]+)\s*\)",
            r"getelementptr i8, ptr \1, i64 0",
            text,
        )
        # Remove the now-unused declaration line to keep IR spotless.
        text = re.sub(r"^declare\s+ptr\s+@llvm\.threadlocal\.address\.p0\(.*\n", "", text, flags=re.MULTILINE)
    # Neutralize `dso_local` + dllimport/dllexport surprises? Keep dso_local (fine in COFF static).
    dst.write_text(text, encoding="utf-8")
    return tl_count, uses_tl_intrinsic


def _compile_cached(cmd_prefix: list[str], src: pathlib.Path, obj: pathlib.Path, cache_dir: pathlib.Path, extra_hash: bytes = b"") -> bool:
    """Compile src -> obj using a SHA-256 content-addressed cache. Returns True on cache hit."""
    h = hashlib.sha256()
    h.update(" ".join(cmd_prefix).encode("utf-8"))
    h.update(b"\0")
    h.update(extra_hash)
    h.update(b"\0")
    h.update(src.read_bytes())
    cached = cache_dir / f"{h.hexdigest()}.obj"
    if cached.is_file():
        shutil.copyfile(cached, obj)
        return True
    run(cmd_prefix + [str(src), "-o", str(obj)])
    tmp = cache_dir / f".{h.hexdigest()}.{os.getpid()}.tmp"
    shutil.copyfile(obj, tmp)
    tmp.replace(cached)
    return False


def build_efi(
    pkg_dir: pathlib.Path,
    entry: str,
    rt_dir: pathlib.Path,
    build_dir: pathlib.Path,
    out_efi: pathlib.Path,
    opt: str,
    include_std_shards: bool,
) -> None:
    t_total = time.perf_counter()
    for tool in (BLOOD_EXE, CLANG_EXE, LLD_LINK_EXE, READOBJ_EXE, OBJDUMP_EXE):
        if not tool.is_file():
            raise SystemExit(f"ERROR: required tool not found: {tool}")

    ir_dir = build_dir / "ir"
    ir_stripped_dir = build_dir / "ir_efi"
    obj_dir = build_dir / "obj"
    cache_dir = build_dir / "obj_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    for d in (ir_dir, ir_stripped_dir, obj_dir):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True, exist_ok=True)

    # 1. Emit LLVM IR from Blood compiler with BLOOD_CPU=generic.
    t0 = time.perf_counter()
    env = os.environ.copy()
    env["BLOOD_CPU"] = "generic"
    print(f"[1/6] blood build {entry} --emit ir --release (BLOOD_CPU=generic)")
    r = run(
        [str(BLOOD_EXE), "build", entry, "--emit", "ir", "--release", "-o", str(ir_dir)],
        cwd=pkg_dir,
        env=env,
    )
    if r.stdout.strip():
        print("  " + r.stdout.strip())
    t1_ms = (time.perf_counter() - t0) * 1000.0
    print(f"  [1/6] done in {t1_ms:.0f} ms")

    # 2. Filter & strip IR shards.
    t0 = time.perf_counter()
    ll_files = sorted(ir_dir.glob("*.ll"))
    if not ll_files:
        raise SystemExit(f"ERROR: no .ll files emitted into {ir_dir}")

    kept_ir: list[pathlib.Path] = []
    skipped_ir: list[str] = []
    total_tl_stripped = 0
    for ll in ll_files:
        name = ll.name
        if name.endswith("-rt.ll"):
            skipped_ir.append(name)
            continue
        if name.endswith("-entry.ll"):
            dst = ir_stripped_dir / f"{ll.stem}_consts.ll"
            n_consts = extract_entry_consts(ll, dst)
            if n_consts > 0:
                kept_ir.append(dst)
            skipped_ir.append(f"{name}(kept {n_consts} .fn_* consts)")
            continue
        if (not include_std_shards) and ("-shard_std_" in name or "-glue_shard_" in name):
            skipped_ir.append(name)
            continue
        dst = ir_stripped_dir / name
        tl_count, _ = strip_ir(ll, dst)
        total_tl_stripped += tl_count
        kept_ir.append(dst)

    if not include_std_shards:
        shim_ll = ir_stripped_dir / "9999-uefi_std_shim.ll"
        n_shims = emit_uefi_std_shim(ir_dir, shim_ll)
        if n_shims > 0:
            kept_ir.append(shim_ll)
            skipped_ir.append(f"uefi_std_shim({n_shims} funcs)")

    t2_ms = (time.perf_counter() - t0) * 1000.0
    print(f"[2/6] IR post-pass: kept {len(kept_ir)} shards, skipped {len(skipped_ir)} ({', '.join(skipped_ir[:6])}{'...' if len(skipped_ir) > 6 else ''}), stripped {total_tl_stripped} thread_local qualifiers ({t2_ms:.0f} ms)")

    # 3. Compile freestanding C/asm runtime shims (with header-aware cache).
    t0 = time.perf_counter()
    print(f"[3/6] Compiling blood/rt C and asm shims (-O{opt})")
    hdr_hash = hashlib.sha256()
    for hname in ("north_rt.h", "gen_export_index.h"):
        hp = rt_dir / hname
        if hp.is_file():
            hdr_hash.update(hp.read_bytes())
    hdr_digest = hdr_hash.digest()
    common_cflags = [
        str(CLANG_EXE),
        "--target=x86_64-unknown-uefi",
        "-ffreestanding",
        "-fno-stack-protector",
        "-mno-red-zone",
        "-march=x86-64",
        "-mno-avx",
        "-mno-sse",
        f"-O{opt}",
        "-ffunction-sections",
        "-fdata-sections",
        "-Wall",
        "-Wextra",
        "-c",
    ]
    c_sources = ["rt_efi.c", "hal_x64.c", "wdm_thunks.c"]
    opt_c_files = (
        "gen_wdm_shims.c",
        "wdm_core_drivers.c",
        "wdm_wave1_drivers.c",
        "wdm_wave2_sync_ex.c",
        "wdm_wave3_io_mm.c",
        "wdm_wave4_io_ob_se.c",
        "wdm_wave5_greedy.c",
        "wdm_wave6_greedy.c",
        "wdm_wave7_fsrtl_cm_ps.c",
        "wdm_wave8_greedy.c",
        "wdm_wave9_fsrtl_io_rtl.c",
        "wdm_wave10_fs_storage.c",
        "gen_wdm_bulk.c",
        "wdm_autospec_bulk.c",
        "wdm_flex_tiny.c",
    )
    for opt_c in opt_c_files:
        if (rt_dir / opt_c).is_file():
            c_sources.append(opt_c)
    rt_objs: list[pathlib.Path] = []
    rt_hits = 0
    for src_name in c_sources:
        src = rt_dir / src_name
        obj = obj_dir / f"{src.stem}.obj"
        extra = b"" if src_name in opt_c_files else hdr_digest
        if _compile_cached(common_cflags, src, obj, cache_dir, extra_hash=extra):
            rt_hits += 1
        rt_objs.append(obj)

    asm_src = rt_dir / "hal_stubs.S"
    asm_obj = obj_dir / "hal_stubs.obj"
    asm_flags = [
        str(CLANG_EXE),
        "--target=x86_64-unknown-uefi",
        "-ffreestanding",
        "-fno-stack-protector",
        "-mno-red-zone",
        "-march=x86-64",
        "-c",
    ]
    if _compile_cached(asm_flags, asm_src, asm_obj, cache_dir):
        rt_hits += 1
    rt_objs.append(asm_obj)
    t3_ms = (time.perf_counter() - t0) * 1000.0
    print(f"  [3/6] done in {t3_ms:.0f} ms ({len(rt_objs)} units, cache hits={rt_hits})")

    # 4. Compile stripped LLVM IR shards in parallel with SHA-256 object cache.
    t0 = time.perf_counter()
    workers = os.cpu_count() or 8
    print(f"[4/6] Compiling {len(kept_ir)} stripped LLVM IR shard(s) (-O{opt}, workers={workers})")
    ir_cflags = [
        str(CLANG_EXE),
        "--target=x86_64-unknown-uefi",
        "-ffreestanding",
        "-fno-stack-protector",
        "-mno-red-zone",
        "-march=x86-64",
        "-mno-avx",
        f"-O{opt}",
        "-ffunction-sections",
        "-fdata-sections",
        "-Wno-override-module",
        "-c",
    ]
    ir_jobs = [(ll, obj_dir / f"{ll.stem}.obj") for ll in kept_ir]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        hit_flags = list(pool.map(lambda job: _compile_cached(ir_cflags, job[0], job[1], cache_dir), ir_jobs))
    ir_objs = [job[1] for job in ir_jobs]
    ir_hits = sum(1 for f in hit_flags if f)
    t4_ms = (time.perf_counter() - t0) * 1000.0
    print(f"  [4/6] done in {t4_ms:.0f} ms (cache hits={ir_hits}/{len(kept_ir)})")

    # 5. Link PE64 EFI application with lld-link.
    t0 = time.perf_counter()
    print(f"[5/6] Linking {out_efi}")
    out_efi.parent.mkdir(parents=True, exist_ok=True)
    link_cmd = [
        str(LLD_LINK_EXE),
        "/subsystem:efi_application",
        "/entry:efi_entry",
        "/nodefaultlib",
        "/opt:ref",
        "/opt:icf",
        f"/out:{out_efi}",
        *[str(o) for o in rt_objs],
        *[str(o) for o in ir_objs],
    ]
    run(link_cmd)
    t5_ms = (time.perf_counter() - t0) * 1000.0
    print(f"  [5/6] done in {t5_ms:.0f} ms")

    # 6. Verify PE64 EFI headers + zero gs:0x58 TLS accesses.
    t0 = time.perf_counter()
    print("[6/6] Verifying PE64 EFI header and scanning disassembly for TLS (gs:0x58)")
    hdr = run([str(READOBJ_EXE), "--file-headers", "--coff-imports", str(out_efi)]).stdout
    checks = [
        ("IMAGE_FILE_MACHINE_AMD64", "x86-64 machine type"),
        ("IMAGE_SUBSYSTEM_EFI_APPLICATION", "EFI_APPLICATION subsystem"),
        ("Magic: 0x20B", "PE32+ (64-bit) optional header magic"),
    ]
    for needle, desc in checks:
        if needle not in hdr:
            raise SystemExit(f"VERIFY FAILED: missing {desc} ({needle}) in llvm-readobj output")
    if "Import {" in hdr:
        raise SystemExit("VERIFY FAILED: unexpected PE DLL imports found in freestanding BOOTX64.EFI")

    disasm = run([str(OBJDUMP_EXE), "-d", str(out_efi)]).stdout
    tls_hits = [line.strip() for line in disasm.splitlines() if "gs:0x58" in line or "%gs:0x58" in line]
    if tls_hits:
        print("VERIFY FAILED: found forbidden gs:0x58 TEB TLS instruction(s):", file=sys.stderr)
        for hit in tls_hits[:10]:
            print(f"  {hit}", file=sys.stderr)
        raise SystemExit(1)

    t6_ms = (time.perf_counter() - t0) * 1000.0
    total_ms = (time.perf_counter() - t_total) * 1000.0
    entry_line = next((l.strip() for l in hdr.splitlines() if "AddressOfEntryPoint:" in l), "")
    image_size_line = next((l.strip() for l in hdr.splitlines() if "SizeOfImage:" in l), "")
    size = out_efi.stat().st_size
    print(f"OK: {out_efi} ({size} bytes) | {entry_line} | {image_size_line} | gs:0x58 hits=0 | imports=0 | verify {t6_ms:.0f} ms | total {total_ms:.0f} ms")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build freestanding Blood->UEFI BOOTX64.EFI")
    parser.add_argument("--pkg-dir", type=pathlib.Path, default=DEFAULT_PKG_DIR)
    parser.add_argument("--entry", default=DEFAULT_ENTRY)
    parser.add_argument("--rt-dir", type=pathlib.Path, default=DEFAULT_RT_DIR)
    parser.add_argument("--build-dir", type=pathlib.Path, default=DEFAULT_BUILD_DIR)
    parser.add_argument("--out", type=pathlib.Path, default=DEFAULT_BUILD_DIR / "BOOTX64.EFI")
    parser.add_argument("--opt", default="2")
    parser.add_argument("--fast", action="store_true", help="Shorthand for --opt 0 rapid dev iteration")
    parser.add_argument("--include-std", action="store_true", help="Also compile shard_std_*.ll (dead-stripped by /opt:ref)")
    args = parser.parse_args()

    build_efi(
        pkg_dir=args.pkg_dir,
        entry=args.entry,
        rt_dir=args.rt_dir,
        build_dir=args.build_dir,
        out_efi=args.out,
        opt="0" if args.fast else args.opt,
        include_std_shards=args.include_std,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
