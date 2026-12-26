#!/usr/bin/env python3
"""Build a freestanding PE64 UEFI BOOTX64.EFI from a Blood package + blood/rt.

Pipeline (empirically verified on Blood 0.0.22 + LLVM 21/23):
  1. Run `blood build <entry> --emit ir --release` with `BLOOD_CPU=generic`.
     (The entry stub calls `@export("efi_entry")` inside `provide { Hal }` so
     the entire multi-package call graph stays rooted in the emitted LLVM IR.)
  2. Drop the host OS runtime shard (`*-rt.ll`) and host entry shard (`*-entry.ll`).
  3. Post-process every remaining `.ll` shard in parallel:
     - Rewrite target triple to `x86_64-unknown-uefi` (or fallback).
     - Strip all LLVM `thread_local(...)` qualifiers so zero `gs:[0x58]` TEB
       TLS accesses are ever emitted (leaving `GS` free for NT CpuLocalState).
     - Ensure `target-cpu` is `x86-64` and `-mno-avx` is enforced.
  4. Compile `blood/rt/{rt_varargs.c,hal_stubs.S,wdm_export_tables.S}` and
     stripped `.ll` shards in parallel using a shared content-addressed object
     cache (`--cache-dir`, default `blood/build/obj_cache`).
     Optional [4b]: Content-hash cached `flex --kernel` IR emission + parallel
     strip/dedup + cached parallel object compilation.
  5. Link with `lld-link /subsystem:efi_application /entry:efi_entry /nodefaultlib
     /opt:ref /opt:icf` into `BOOTX64.EFI`.
  6. Verify PE64 EFI header (`llvm-readobj`), assert zero `thread_local` and
     zero `addrspace(256)` across all kept `.ll` shards, and assert zero
     `gs:0x58` TLS instructions in `rt_objs` (plus opt-in `--full-disasm` for
     full-binary `llvm-objdump -d`).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import threading
import time

import north_toolchain

ROOT = pathlib.Path(__file__).resolve().parents[1]

DEFAULT_PKG_DIR = ROOT / "blood" / "north_boot"
DEFAULT_RT_DIR = ROOT / "blood" / "rt"
DEFAULT_BUILD_DIR = ROOT / "blood" / "build"
DEFAULT_CACHE_DIR = DEFAULT_BUILD_DIR / "obj_cache"
DEFAULT_ENTRY = "north_boot.main"

# Bump whenever IR strip/dedup semantics change so cached ir_flex_efi invalidates cleanly.
IR_POSTPASS_VERSION = "v2"

THREAD_LOCAL_RE = re.compile(r"\bthread_local(?:\s*\([^)]*\))?\s*")
TARGET_TRIPLE_RE = re.compile(r'target triple = "[^"]+"')
IR_DEFINE_RE = re.compile(r'^define\b[^@\n]*@(?:"([^"]+)"|([^\s(]+))', re.MULTILINE)
IR_GLOB_RE = re.compile(r'^@(?:"([^"]+)"|([^\s=]+))\s*=\s*(.*)$')
LLVM_TL_CALL_RE = re.compile(
    r"call\s+ptr\s+@llvm\.threadlocal\.address\.p0\s*\(\s*ptr(?:\s+\w+)*\s+([^,)]+)\s*\)"
)
LLVM_TL_DECL_RE = re.compile(r"^declare\s+ptr\s+@llvm\.threadlocal\.address\.p0\(.*\n", re.MULTILINE)
DEDUP_DEFINE_RE = re.compile(r"^define\s+")
DEDUP_OPEN_BRACE_RE = re.compile(r"\s*\{\s*$")
DEDUP_LINKAGE_RE = re.compile(r"\b(internal|private|linkonce_odr|weak_odr|weak|available_externally)\s+")
CSTR_SHIM_RE = re.compile(r'@"([^"]*std\.ffi\.cstr_static\$[0-9a-f]+)"|@(blood\$std\.ffi\.cstr_static\$[0-9a-f]+)')
CSTR_AS_PTR_RE = re.compile(r'@"(blood\$std\.ffi\.CStr\.as_ptr\$[0-9a-f]+)"|@(blood\$std\.ffi\.CStr\.as_ptr\$[0-9a-f]+)')
DROP_SHIM_RE = re.compile(r'@(__blood_drop_t_Str_[0-9a-f]+)')
PTR_NONNULL_RE = re.compile(r'@"(blood\$std\.ffi\.ffi_ptr_nonnull\$[0-9a-f]+)"|@(blood\$std\.ffi\.ffi_ptr_nonnull\$[0-9a-f]+)')
IR_CSTR_LITERAL_RE = re.compile(r'c"(?:[^"\\]|\\.)*"')
STD_FUNC_PREFIXES = ("blood$std.", "__blood_", "blood_rt_")


def is_std_only_shard(ll_path: pathlib.Path, text: str | None = None) -> bool:
    """Return True if an IR shard defines at least one function and ALL defined
    functions belong to the Blood stdlib/runtime (blood$std.*, __blood_*, blood_rt_*).
    Works across Blood 0.0.19 and 0.0.22 regardless of shard naming."""
    if "-shard_std_" in ll_path.name:
        return True
    if text is None:
        text = ll_path.read_text(encoding="utf-8", errors="ignore")
    # Fast C-speed scan via str.find with immediate early exit on first non-std function.
    idx = 0 if text.startswith("define ") else text.find("\ndefine ")
    found = False
    while idx != -1:
        start = idx if idx == 0 else idx + 1
        nl = text.find("\n", start)
        line = text[start:] if nl == -1 else text[start:nl]
        m = IR_DEFINE_RE.match(line)
        if m:
            found = True
            name = m.group(1) or m.group(2)
            if not name.startswith(STD_FUNC_PREFIXES):
                return False
        idx = text.find("\ndefine ", start + 7)
    return found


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


def _link_or_copy(src: pathlib.Path, dst: pathlib.Path) -> None:
    """Hardlink an immutable cache artifact into dst, falling back to copy across filesystems."""
    try:
        if dst.exists() or dst.is_symlink():
            dst.unlink()
        os.link(src, dst)
    except OSError:
        shutil.copyfile(src, dst)


def _dedup_cache_file(path: pathlib.Path, sha_hex: str, cache_dir: pathlib.Path) -> None:
    """Deduplicate identical immutable `.ll` cache files across hash keys via hardlinks."""
    if not path.is_file() or not sha_hex:
        return
    blob_dir = cache_dir / "ir_blobs" / sha_hex[:2]
    blob_path = blob_dir / f"{sha_hex}.ll"
    try:
        if blob_path.is_file():
            if path.stat().st_ino != blob_path.stat().st_ino:
                _link_or_copy(blob_path, path)
            return
        blob_dir.mkdir(parents=True, exist_ok=True)
        tmp = blob_dir / f".{sha_hex}.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            os.link(path, tmp)
        except OSError:
            shutil.copyfile(path, tmp)
        tmp.replace(blob_path)
    except OSError:
        # Best-effort space optimization; never fail a build over blob dedup.
        return


def _load_ir_cache_manifest(
    manifest_path: pathlib.Path,
    cache_dir: pathlib.Path,
    expected_version: str,
) -> tuple[list[pathlib.Path], dict[pathlib.Path, bytes], dict[str, object]] | None:
    """Load and validate an IR post-pass manifest, returning `(paths, hashes, manifest)` or None."""
    if not manifest_path.is_file():
        return None
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        entries = manifest.get("kept_files", [])
        if manifest.get("version") != expected_version or not entries:
            return None
        loaded_paths: list[pathlib.Path] = []
        loaded_hashes: dict[pathlib.Path, bytes] = {}
        for item in entries:
            cp = cache_dir / item["name"]
            if not cp.is_file() or cp.stat().st_size != item["size"]:
                return None
            loaded_paths.append(cp)
            loaded_hashes[cp] = bytes.fromhex(item["sha256"])
        return loaded_paths, loaded_hashes, manifest
    except Exception:
        return None


def _publish_dir_atomic(tmp_dir: pathlib.Path, final_dir: pathlib.Path, sentinel_name: str) -> pathlib.Path:
    """Atomically publish tmp_dir -> final_dir, tolerating concurrent writers."""
    if (final_dir / sentinel_name).is_file():
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return final_dir
    try:
        tmp_dir.rename(final_dir)
        return final_dir
    except OSError:
        if (final_dir / sentinel_name).is_file():
            shutil.rmtree(tmp_dir, ignore_errors=True)
            return final_dir
        # Stale incomplete directory from a crashed build; replace cleanly.
        stale = final_dir.parent / f".stale.{final_dir.name}.{os.getpid()}.{threading.get_ident()}"
        try:
            final_dir.rename(stale)
        except OSError:
            pass
        shutil.rmtree(stale, ignore_errors=True)
        try:
            tmp_dir.rename(final_dir)
            return final_dir
        except OSError:
            if (final_dir / sentinel_name).is_file():
                shutil.rmtree(tmp_dir, ignore_errors=True)
                return final_dir
            raise


def extract_entry_consts_text(
    text: str,
    target_triple: str,
    source_name: str = "entry_consts",
    skip_globs: set[str] | None = None,
    strip_fn_names: bool = False,
) -> tuple[str, int]:
    """Keep only pure constant metadata globals (e.g. @.fn_*) from *-entry.ll,
    dropping host `main` (SetErrorMode, _setmode, fflush, etc.).

    When `strip_fn_names=True`, fold all @.fn_* reflection strings (~122 KiB in
    standalone UEFI builds) to a single shared 1-byte NUL constant alias; trap
    handlers only print the pointer value as hex.
    """
    lines_out: list[str] = [
        f'source_filename = "{source_name}"',
        'target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"',
        f'target triple = "{target_triple}"',
    ]
    if strip_fn_names:
        lines_out.append('@.fn_empty = private unnamed_addr constant [1 x i8] zeroinitializer, align 1')
    count = 0
    for line in text.splitlines():
        if line.startswith("@.fn_") and " constant " in line:
            gname = line.split("=", 1)[0].strip().lstrip("@").strip('"')
            if skip_globs is not None and gname in skip_globs:
                continue
            if strip_fn_names:
                lines_out.append(f'@{gname} = hidden alias i8, ptr @.fn_empty')
            else:
                lines_out.append(line)
            count += 1
    return "\n".join(lines_out) + "\n", count


def extract_entry_consts(src: pathlib.Path, dst: pathlib.Path, target_triple: str) -> int:
    out_text, count = extract_entry_consts_text(src.read_text(encoding="utf-8", errors="strict"), target_triple)
    dst.write_text(out_text, encoding="utf-8")
    return count


def emit_uefi_std_shim_from_syms(
    needed_cstr: list[str],
    needed_drop: list[str],
    dst: pathlib.Path,
    target_triple: str,
    needed_nonnull: list[str] | None = None,
    need_blame_caller: bool = False,
    needed_cstr_as_ptr: list[str] | None = None,
) -> int:
    """Emit minimal freestanding LLVM IR shims for pure static std.ffi helpers."""
    nn = needed_nonnull or []
    cap = needed_cstr_as_ptr or []
    if not needed_cstr and not needed_drop and not nn and not need_blame_caller and not cap:
        return 0
    lines = [
        'source_filename = "uefi_std_shim"',
        'target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"',
        f'target triple = "{target_triple}"',
    ]
    if need_blame_caller:
        lines.append('@.blame_caller = hidden unnamed_addr constant [7 x i8] c"caller\\00", align 1')
    if nn:
        lines.append('declare void @__blood_trap_null_pointer(ptr) cold noreturn noinline nounwind')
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
    for sym in nn:
        lines.extend([
            f'define hidden fastcc i8 @"{sym}"(i64 noundef %arg_0, ptr nonnull %__blame_fn, i32 %__blame_site) {{',
            'entry:',
            '  %ok = icmp ne i64 %arg_0, 0',
            '  br i1 %ok, label %ret_ok, label %trap',
            'ret_ok:',
            '  ret i8 0',
            'trap:',
            '  call void @__blood_trap_null_pointer(ptr nonnull %__blame_fn)',
            '  unreachable',
            '}',
        ])
    for sym in cap:
        lines.extend([
            f'define hidden fastcc noundef i64 @"{sym}"(ptr noalias nonnull readonly nocapture align 8 dereferenceable(16) %arg_0) {{',
            'entry:',
            '  %p = getelementptr inbounds i8, ptr %arg_0, i64 8',
            '  %v = load i64, ptr %p, align 8',
            '  ret i64 %v',
            '}',
        ])
    dst.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(needed_cstr) + len(needed_drop) + len(nn) + len(cap) + (1 if need_blame_caller else 0)


def strip_ir_text(text: str, target_triple: str) -> tuple[str, int, bool]:
    """Strip thread_local qualifiers and rewrite triple for UEFI freestanding."""
    tl_count = 0
    if "thread_local" in text:
        # Use C str.find to jump straight to rare `thread_local` hits (~30x faster than full-file regex).
        parts: list[str] = []
        cur = 0
        idx = text.find("thread_local")
        while idx != -1:
            if idx == 0 or not (text[idx - 1].isalnum() or text[idx - 1] == "_"):
                m = THREAD_LOCAL_RE.match(text, idx)
                if m:
                    parts.append(text[cur:idx])
                    cur = m.end()
                    tl_count += 1
                    idx = text.find("thread_local", cur)
                    continue
            idx = text.find("thread_local", idx + 12)
        if tl_count:
            parts.append(text[cur:])
            text = "".join(parts)

    # Target triple sits in the module header; avoid scanning the entire file with regex.
    tt_marker = 'target triple = "'
    tt_idx = text.find(tt_marker, 0, 8192)
    if tt_idx == -1:
        tt_idx = text.find(tt_marker)
    if tt_idx != -1:
        tt_end = text.find('"', tt_idx + len(tt_marker))
        if tt_end != -1:
            text = text[: tt_idx + len(tt_marker)] + target_triple + text[tt_end:]

    uses_tl_intrinsic = "llvm.threadlocal.address" in text
    if uses_tl_intrinsic:
        text = LLVM_TL_CALL_RE.sub(r"getelementptr i8, ptr \1, i64 0", text)
        text = LLVM_TL_DECL_RE.sub("", text)
    return text, tl_count, uses_tl_intrinsic


def strip_ir(src: pathlib.Path, dst: pathlib.Path, target_triple: str) -> tuple[int, bool]:
    """Strip thread_local qualifiers and rewrite triple for UEFI freestanding."""
    text = src.read_text(encoding="utf-8", errors="strict")
    text, tl_count, uses_tl_intrinsic = strip_ir_text(text, target_triple)
    dst.write_text(text, encoding="utf-8")
    return tl_count, uses_tl_intrinsic


def _compile_cached(
    cmd_prefix: list[str],
    src: pathlib.Path,
    obj: pathlib.Path,
    cache_dir: pathlib.Path,
    extra_hash: bytes = b"",
    src_sha256: bytes | None = None,
) -> bool:
    """Compile src -> obj using a SHA-256 content-addressed cache. Returns True on cache hit."""
    h = hashlib.sha256()
    h.update(" ".join(cmd_prefix).encode("utf-8"))
    h.update(b"\0")
    h.update(extra_hash)
    h.update(b"\0")
    if src_sha256 is None:
        src_sha256 = hashlib.sha256(src.read_bytes()).digest()
    h.update(src_sha256)
    digest = h.hexdigest()
    cached = cache_dir / f"{digest}.obj"
    if cached.is_file():
        _link_or_copy(cached, obj)
        return True
    run(cmd_prefix + [str(src), "-o", str(obj)])
    tmp = cache_dir / f".{digest}.{os.getpid()}.{threading.get_ident()}.tmp"
    shutil.copyfile(obj, tmp)
    tmp.replace(cached)
    return False


def _collect_defs_one(p: pathlib.Path) -> tuple[set[str], set[str]]:
    fn_defs: set[str] = set()
    glob_defs: set[str] = set()
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.startswith("define "):
            m = IR_DEFINE_RE.match(line)
            if m:
                fn_defs.add(m.group(1) or m.group(2))
        elif line.startswith("@"):
            mg = IR_GLOB_RE.match(line)
            if mg:
                gname = mg.group(1) or mg.group(2)
                rhs = mg.group(3)
                if rhs.startswith(("external ", "available_externally ", "private ")):
                    continue
                glob_defs.add(gname)
    return fn_defs, glob_defs


def collect_ir_strong_defs(ir_files: list[pathlib.Path], workers: int = 8) -> tuple[set[str], set[str]]:
    """Collect defined function names and non-private strong global names from stripped IR files."""
    fn_defs: set[str] = set()
    glob_defs: set[str] = set()
    if len(ir_files) <= 4 or workers <= 1:
        results = [_collect_defs_one(p) for p in ir_files]
    else:
        with ThreadPoolExecutor(max_workers=min(workers, len(ir_files))) as pool:
            results = list(pool.map(_collect_defs_one, ir_files))
    for fns, globs in results:
        fn_defs.update(fns)
        glob_defs.update(globs)
    return fn_defs, glob_defs


def dedup_flex_ir(text: str, existing_fns: set[str], existing_globs: set[str]) -> tuple[str, int]:
    """Drop duplicate strong function/global definitions in flex IR that are already
    strongly defined by north_boot's IR shards, converting them to external declarations.
    Uses C str.find over top-level `define ` and `@` lines to avoid splitting millions of IR body lines."""
    n = len(text)
    edits: list[tuple[int, int, str]] = []

    idx = 0 if text.startswith("define ") else text.find("\ndefine ")
    while idx != -1:
        start = idx if idx == 0 else idx + 1
        nl = text.find("\n", start)
        line = text[start:] if nl == -1 else text[start:nl]
        m = IR_DEFINE_RE.match(line)
        sym = (m.group(1) or m.group(2)) if m else ""
        if sym and sym in existing_fns and not sym.startswith("flex_nt_"):
            brace_depth = line.count("{") - line.count("}")
            cur = n if nl == -1 else nl + 1
            while cur < n and brace_depth > 0:
                nnl = text.find("\n", cur)
                if nnl == -1:
                    seg = text[cur:]
                    cur = n
                else:
                    seg = text[cur:nnl]
                    cur = nnl + 1
                brace_depth += seg.count("{") - seg.count("}")
            end = cur - 1 if (cur > 0 and cur <= n and text[cur - 1] == "\n") else cur
            sig = DEDUP_DEFINE_RE.sub("declare ", line)
            sig = DEDUP_OPEN_BRACE_RE.sub("", sig)
            sig = DEDUP_LINKAGE_RE.sub("", sig)
            edits.append((start, end, sig))
            idx = text.find("\ndefine ", max(end, start + 7))
        else:
            idx = text.find("\ndefine ", start + 7)

    idx = 0 if text.startswith("@") else text.find("\n@")
    while idx != -1:
        start = idx if idx == 0 else idx + 1
        nl = text.find("\n", start)
        line = text[start:] if nl == -1 else text[start:nl]
        mg = IR_GLOB_RE.match(line)
        if mg:
            gname = mg.group(1) or mg.group(2)
            rhs = mg.group(3)
            if gname in existing_globs and not rhs.startswith(("external ", "available_externally ", "private ")):
                repl = (
                    f"@{gname} = external hidden constant i8"
                    if " constant " in rhs
                    else f"@{gname} = external hidden global i8"
                )
                edits.append((start, n if nl == -1 else nl, repl))
        idx = text.find("\n@", start + 1)

    if not edits:
        return (text if text.endswith("\n") else text + "\n"), 0
    edits.sort(key=lambda x: x[0])
    parts: list[str] = []
    cur = 0
    for s, e, repl in edits:
        parts.append(text[cur:s])
        parts.append(repl)
        cur = e
    parts.append(text[cur:])
    out = "".join(parts)
    if not out.endswith("\n"):
        out += "\n"
    return out, len(edits)


def _process_north_ll(
    ll: pathlib.Path,
    ir_stripped_dir: pathlib.Path,
    target_triple: str,
    include_std_shards: bool,
    strip_fn_names: bool = False,
) -> tuple[str, pathlib.Path | None, str, int, list[str], list[str], list[str], list[str], bool, bytes | None]:
    """Process one north_boot .ll shard in a worker thread."""
    name = ll.name
    if name.endswith("-rt.ll"):
        return ("skip", None, name, 0, [], [], [], [], False, None)
    if name.endswith("-entry.ll"):
        dst = ir_stripped_dir / f"{ll.stem}_consts.ll"
        text = ll.read_text(encoding="utf-8", errors="strict")
        out_text, n_consts = extract_entry_consts_text(text, target_triple, strip_fn_names=strip_fn_names)
        if n_consts > 0:
            out_bytes = out_text.encode("utf-8")
            dst.write_bytes(out_bytes)
            tag = "folded" if strip_fn_names else "kept"
            return ("entry", dst, f"{name}({tag} {n_consts} .fn_* consts)", 0, [], [], [], [], False, hashlib.sha256(out_bytes).digest())
        return ("skip", None, f"{name}(kept 0 .fn_* consts)", 0, [], [], [], [], False, None)
    if not include_std_shards and "-glue_shard_" in name:
        return ("skip", None, name, 0, [], [], [], [], False, None)

    text = ll.read_text(encoding="utf-8", errors="strict")
    if not include_std_shards and is_std_only_shard(ll, text):
        return ("skip", None, name, 0, [], [], [], [], False, None)

    cstr_syms: list[str] = []
    cstr_as_ptr_syms: list[str] = []
    drop_syms: list[str] = []
    nonnull_syms: list[str] = []
    need_blame = False
    if not include_std_shards:
        if "cstr_static$" in text:
            for m in CSTR_SHIM_RE.findall(text):
                sym = m[0] or m[1]
                if sym and sym not in cstr_syms:
                    cstr_syms.append(sym)
        if "CStr.as_ptr$" in text:
            for m in CSTR_AS_PTR_RE.findall(text):
                sym = m[0] or m[1]
                if sym and sym not in cstr_as_ptr_syms:
                    cstr_as_ptr_syms.append(sym)
        if "__blood_drop_t_Str_" in text:
            for sym in DROP_SHIM_RE.findall(text):
                if sym not in drop_syms:
                    drop_syms.append(sym)
        if "ffi_ptr_nonnull$" in text:
            for m in PTR_NONNULL_RE.findall(text):
                sym = m[0] or m[1]
                if sym and sym not in nonnull_syms:
                    nonnull_syms.append(sym)
        if "@.blame_caller" in text:
            need_blame = True

    out_text, tl_count, _ = strip_ir_text(text, target_triple)
    out_bytes = out_text.encode("utf-8")
    dst = ir_stripped_dir / name
    dst.write_bytes(out_bytes)
    return ("keep", dst, name, tl_count, cstr_syms, drop_syms, nonnull_syms, cstr_as_ptr_syms, need_blame, hashlib.sha256(out_bytes).digest())


def _process_flex_ll(
    ll: pathlib.Path,
    dst_dir: pathlib.Path,
    target_triple: str,
    existing_fns: set[str],
    existing_globs: set[str],
) -> tuple[str, str | None, int, int, int, str]:
    """Strip + dedup a single flex .ll shard in a worker thread.
    Returns (status, out_filename, out_size, tl_count, dedup_count, sha256_hex).
    """
    name = ll.name
    if name.endswith("-rt.ll") or "-glue_shard_" in name:
        return ("skip", None, 0, 0, 0, "")
    if name.endswith("-entry.ll"):
        text = ll.read_text(encoding="utf-8", errors="strict")
        out_text, n_consts = extract_entry_consts_text(
            text, target_triple, source_name="flex_entry_consts", skip_globs=existing_globs
        )
        if n_consts > 0:
            out_name = f"{ll.stem}_consts.ll"
            out_bytes = out_text.encode("utf-8")
            (dst_dir / out_name).write_bytes(out_bytes)
            return ("entry", out_name, len(out_bytes), 0, 0, hashlib.sha256(out_bytes).hexdigest())
        return ("skip", None, 0, 0, 0, "")

    text = ll.read_text(encoding="utf-8", errors="strict")
    if is_std_only_shard(ll, text):
        return ("skip", None, 0, 0, 0, "")

    stripped, tl_c, _ = strip_ir_text(text, target_triple)
    deduped, n_drop = dedup_flex_ir(stripped, existing_fns, existing_globs)
    out_bytes = deduped.encode("utf-8")
    (dst_dir / name).write_bytes(out_bytes)
    return ("keep", name, len(out_bytes), tl_c, n_drop, hashlib.sha256(out_bytes).hexdigest())


def _blood_fingerprint(blood_exe: pathlib.Path) -> bytes:
    """Fast deterministic fingerprint of the Blood compiler binary + target config."""
    resolved = blood_exe.resolve()
    st = resolved.stat()
    return f"blood={resolved}|sz={st.st_size}|mt={st.st_mtime_ns}|cpu=generic|target=x86_64-pc-windows-msvc".encode("utf-8")


def _hash_one_file(item: tuple[str, pathlib.Path]) -> tuple[str, int, bytes]:
    rel, path = item
    data = path.read_bytes()
    return rel, len(data), hashlib.sha256(data).digest()


def _hash_flex_kernel_dir(flex_kernel_dir: pathlib.Path, blood_exe: pathlib.Path, workers: int) -> str:
    """Compute a content hash over all .blood sources in flex_kernel_dir + Blood compiler identity."""
    blood_files: list[tuple[str, pathlib.Path]] = []
    for root, dirs, files in os.walk(flex_kernel_dir):
        # Skip hidden cache dirs (.blood, .git, etc.) and build outputs.
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in ("build", "target"))
        root_p = pathlib.Path(root)
        for fname in sorted(files):
            if fname.endswith(".blood"):
                p = root_p / fname
                rel = p.relative_to(flex_kernel_dir).as_posix()
                blood_files.append((rel, p))
    blood_files.sort(key=lambda x: x[0])

    if len(blood_files) <= 8 or workers <= 1:
        digests = [_hash_one_file(item) for item in blood_files]
    else:
        with ThreadPoolExecutor(max_workers=min(workers, len(blood_files))) as pool:
            digests = list(pool.map(_hash_one_file, blood_files))

    h = hashlib.sha256()
    h.update(_blood_fingerprint(blood_exe))
    h.update(b"\0FLEX_SRCS\0")
    for rel, fsize, fdig in digests:
        h.update(rel.encode("utf-8"))
        h.update(f":{fsize}:".encode("ascii"))
        h.update(fdig)
        h.update(b"\n")
    return h.hexdigest()


def _hash_dedup_key(
    flex_src_hash: str,
    target_triple: str,
    existing_fns: set[str],
    existing_globs: set[str],
) -> str:
    h = hashlib.sha256()
    h.update(f"{IR_POSTPASS_VERSION}|{flex_src_hash}|{target_triple}\0FNS\0".encode("utf-8"))
    for fn in sorted(existing_fns):
        h.update(fn.encode("utf-8"))
        h.update(b"\n")
    h.update(b"\0GLOBS\0")
    for g in sorted(existing_globs):
        h.update(g.encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()


def _scan_ir_zero_tls_one(p: pathlib.Path) -> list[str]:
    """Verify a single kept .ll shard has zero thread_local, zero llvm.threadlocal.address,
    and zero addrspace(256) (GS segment) references."""
    raw = p.read_bytes()
    has_tl = b"thread_local" in raw
    has_as256 = b"addrspace(256)" in raw
    has_tlintr = b"llvm.threadlocal.address" in raw
    if not (has_tl or has_as256 or has_tlintr):
        return []
    hits: list[str] = []
    text = raw.decode("utf-8", errors="replace")
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if not stripped or stripped.startswith(";"):
            continue
        code_part = line.split(";", 1)[0]
        if 'c"' in code_part:
            code_part = IR_CSTR_LITERAL_RE.sub('c""', code_part)
        if "thread_local" in code_part and THREAD_LOCAL_RE.search(code_part):
            hits.append(f"{p.name}:{lineno}: thread_local: {stripped[:120]}")
        if "llvm.threadlocal.address" in code_part:
            hits.append(f"{p.name}:{lineno}: llvm.threadlocal.address: {stripped[:120]}")
        if "addrspace(256)" in code_part:
            hits.append(f"{p.name}:{lineno}: addrspace(256): {stripped[:120]}")
        if len(hits) >= 5:
            break
    return hits


def verify_ir_zero_tls(ir_files: list[pathlib.Path], workers: int) -> list[str]:
    """Parallel IR-level zero-TLS guarantee across all kept .ll shards."""
    if not ir_files:
        return []
    if len(ir_files) <= 4 or workers <= 1:
        per_file = [_scan_ir_zero_tls_one(p) for p in ir_files]
    else:
        with ThreadPoolExecutor(max_workers=min(workers, len(ir_files))) as pool:
            per_file = list(pool.map(_scan_ir_zero_tls_one, ir_files))
    hits: list[str] = []
    for sub in per_file:
        if sub:
            hits.extend(sub)
    return hits


def scan_objs_for_gs58(objdump_exe: pathlib.Path, objs: list[pathlib.Path]) -> list[str]:
    """Disassemble small object file(s) with llvm-objdump -d and return any gs:0x58 TLS hits."""
    if not objs:
        return []
    disasm = run([str(objdump_exe), "-d", *[str(o) for o in objs]]).stdout
    return [line.strip() for line in disasm.splitlines() if "gs:0x58" in line or "%gs:0x58" in line]


def build_efi(
    pkg_dir: pathlib.Path,
    entry: str,
    rt_dir: pathlib.Path,
    build_dir: pathlib.Path,
    out_efi: pathlib.Path,
    opt: str,
    include_std_shards: bool,
    flex_kernel_dir: pathlib.Path | None = None,
    flex_opt: str = "1",
    cache_dir: pathlib.Path | None = None,
    full_disasm: bool = False,
    workers: int = 0,
    use_flex_ir_cache: bool = True,
    strip_fn_names: bool = False,
) -> None:
    t_total = time.perf_counter()
    workers = workers if workers > 0 else (os.cpu_count() or 8)
    blood_exe = north_toolchain.require_tool("blood", north_toolchain.find_blood(), "set $BLOOD or install Blood")
    clang_exe = north_toolchain.require_tool("clang", north_toolchain.find_clang(), "set $CLANG or install LLVM")
    lld_link_exe = north_toolchain.require_tool("lld-link", north_toolchain.find_lld_link(), "set $LLD_LINK or install LLD/NDK")
    readobj_exe = north_toolchain.require_tool("llvm-readobj", north_toolchain.find_llvm_readobj(), "set $LLVM_READOBJ or install LLVM")
    objdump_exe = north_toolchain.require_tool("llvm-objdump", north_toolchain.find_llvm_objdump(), "set $LLVM_OBJDUMP or install LLVM")

    target_triple = north_toolchain.probe_uefi_target(clang_exe)
    if target_triple != "x86_64-unknown-uefi":
        print(f"  note: clang rejected --target=x86_64-unknown-uefi, falling back to --target={target_triple}")

    ir_dir = build_dir / "ir"
    ir_stripped_dir = build_dir / "ir_efi"
    obj_dir = build_dir / "obj"
    eff_cache_dir = (cache_dir if cache_dir is not None else DEFAULT_CACHE_DIR).resolve()
    eff_cache_dir.mkdir(parents=True, exist_ok=True)
    for d in (ir_dir, ir_stripped_dir, obj_dir):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True, exist_ok=True)

    # 1. Emit LLVM IR from Blood compiler with BLOOD_CPU=generic and explicit PE64 target.
    t0 = time.perf_counter()
    env = os.environ.copy()
    env["BLOOD_CPU"] = "generic"
    print(f"[1/6] blood build {entry} --target x86_64-pc-windows-msvc --emit ir --release (BLOOD_CPU=generic)")
    blood_cmd = [
        str(blood_exe),
        "build",
        entry,
        "--target",
        "x86_64-pc-windows-msvc",
        "--emit",
        "ir",
        "--release",
        "-o",
        str(ir_dir),
    ]
    # Isolate Blood DB when building in a custom --build-dir so parallel builds never contend on blood/.blood.
    if build_dir.resolve() != DEFAULT_BUILD_DIR.resolve():
        boot_db = build_dir / "blood_db_boot"
        boot_db.mkdir(parents=True, exist_ok=True)
        blood_cmd.extend(["--db", str(boot_db)])
    r = run(blood_cmd, cwd=pkg_dir, env=env)
    if r.stdout.strip():
        print("  " + r.stdout.strip())
    t1_ms = (time.perf_counter() - t0) * 1000.0
    print(f"  [1/6] done in {t1_ms:.0f} ms")

    # 2. Filter & strip IR shards in parallel.
    t0 = time.perf_counter()
    ll_files = sorted(ir_dir.glob("*.ll"))
    if not ll_files:
        raise SystemExit(f"ERROR: no .ll files emitted into {ir_dir}")

    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ll_files)))) as pool:
        north_results = list(
            pool.map(
                lambda ll: _process_north_ll(
                    ll, ir_stripped_dir, target_triple, include_std_shards, strip_fn_names=strip_fn_names
                ),
                ll_files,
            )
        )

    kept_ir: list[pathlib.Path] = []
    kept_ir_hashes: dict[pathlib.Path, bytes] = {}
    skipped_ir: list[str] = []
    total_tl_stripped = 0
    needed_cstr: list[str] = []
    needed_cstr_as_ptr: list[str] = []
    needed_drop: list[str] = []
    needed_nonnull: list[str] = []
    need_blame_caller = False
    for status, dst, label, tl_count, cstrs, drops, nonnulls, cstr_ptrs, need_blame, digest in north_results:
        total_tl_stripped += tl_count
        if status == "skip":
            skipped_ir.append(label)
        elif status == "entry":
            assert dst is not None and digest is not None
            kept_ir.append(dst)
            kept_ir_hashes[dst] = digest
            skipped_ir.append(label)
        else:
            assert dst is not None and digest is not None
            kept_ir.append(dst)
            kept_ir_hashes[dst] = digest
            for s in cstrs:
                if s not in needed_cstr:
                    needed_cstr.append(s)
            for s in drops:
                if s not in needed_drop:
                    needed_drop.append(s)
            for s in nonnulls:
                if s not in needed_nonnull:
                    needed_nonnull.append(s)
            for s in cstr_ptrs:
                if s not in needed_cstr_as_ptr:
                    needed_cstr_as_ptr.append(s)
            if need_blame:
                need_blame_caller = True

    if not include_std_shards:
        shim_ll = ir_stripped_dir / "9999-uefi_std_shim.ll"
        n_shims = emit_uefi_std_shim_from_syms(
            needed_cstr,
            needed_drop,
            shim_ll,
            target_triple,
            needed_nonnull=needed_nonnull,
            need_blame_caller=need_blame_caller,
            needed_cstr_as_ptr=needed_cstr_as_ptr,
        )
        if n_shims > 0:
            kept_ir.append(shim_ll)
            kept_ir_hashes[shim_ll] = hashlib.sha256(shim_ll.read_bytes()).digest()
            skipped_ir.append(f"uefi_std_shim({n_shims} funcs)")

    t2_ms = (time.perf_counter() - t0) * 1000.0
    print(f"[2/6] IR post-pass: kept {len(kept_ir)} shards, skipped {len(skipped_ir)} ({', '.join(skipped_ir[:6])}{'...' if len(skipped_ir) > 6 else ''}), stripped {total_tl_stripped} thread_local qualifiers ({t2_ms:.0f} ms)")

    # 3. Compile freestanding C/asm runtime shims in parallel (with header-aware cache).
    t0 = time.perf_counter()
    flex_table_hdr: pathlib.Path | None = None
    flex_export_sym_count = 0
    if flex_kernel_dir is not None:
        flex_kernel_dir = flex_kernel_dir.resolve()
        flex_table_hdr = flex_kernel_dir / "fear_exports_table.h"
        if not flex_table_hdr.is_file():
            raise SystemExit(f"ERROR: --flex-kernel-dir missing fear_exports_table.h: {flex_table_hdr}")
        hdr_txt = flex_table_hdr.read_text(encoding="utf-8", errors="ignore")
        flex_export_sym_count = len(re.findall(r"extern\s+uint64_t\s+(flex_nt_[A-Za-z0-9_]+)\s*\(", hdr_txt))
        print(f"[3/6] Compiling blood/rt C and asm shims (-O{opt}, target={target_triple}, flex_kernel={flex_export_sym_count} exports)")
    else:
        print(f"[3/6] Compiling blood/rt C and asm shims (-O{opt}, target={target_triple})")
    hdr_hash = hashlib.sha256()
    hp = rt_dir / "north_rt.h"
    if hp.is_file():
        hdr_hash.update(hp.read_bytes())
    hdr_digest = hdr_hash.digest()
    common_cflags = [
        str(clang_exe),
        f"--target={target_triple}",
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
    c_sources = ["rt_varargs.c"]

    rt_jobs: list[tuple[list[str], pathlib.Path, pathlib.Path, bytes]] = []
    for src_name in c_sources:
        src = rt_dir / src_name
        obj = obj_dir / f"{src.stem}.obj"
        rt_jobs.append((common_cflags, src, obj, hdr_digest))

    asm_base_flags = [
        str(clang_exe),
        f"--target={target_triple}",
        "-ffreestanding",
        "-fno-stack-protector",
        "-mno-red-zone",
        "-march=x86-64",
        "-c",
    ]
    for asm_name in ("hal_stubs.S", "wdm_export_tables.S"):
        asm_src = rt_dir / asm_name
        if not asm_src.is_file():
            continue
        asm_obj = obj_dir / f"{asm_src.stem}.obj"
        if asm_name == "hal_stubs.S" and flex_kernel_dir is not None:
            asm_flags = asm_base_flags + ["-DNORTH_WITH_FLEX=1"]
            asm_extra = hashlib.sha256(b"NORTH_WITH_FLEX=1").digest()
        else:
            asm_flags = asm_base_flags
            asm_extra = b""
        rt_jobs.append((asm_flags, asm_src, asm_obj, asm_extra))

    with ThreadPoolExecutor(max_workers=min(workers, len(rt_jobs))) as pool:
        rt_hit_flags = list(
            pool.map(lambda j: _compile_cached(j[0], j[1], j[2], eff_cache_dir, extra_hash=j[3]), rt_jobs)
        )
    rt_objs = [j[2] for j in rt_jobs]
    rt_hits = sum(1 for f in rt_hit_flags if f)
    t3_ms = (time.perf_counter() - t0) * 1000.0
    print(f"  [3/6] done in {t3_ms:.0f} ms ({len(rt_objs)} units, cache hits={rt_hits}, cache={eff_cache_dir})")

    # 4. Compile stripped LLVM IR shards in parallel with SHA-256 object cache.
    t0 = time.perf_counter()
    print(f"[4/6] Compiling {len(kept_ir)} stripped LLVM IR shard(s) (-O{opt}, workers={workers})")
    ir_cflags = [
        str(clang_exe),
        f"--target={target_triple}",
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
    ir_jobs = [(ll, obj_dir / f"{ll.stem}.obj", kept_ir_hashes.get(ll)) for ll in kept_ir]
    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ir_jobs)))) as pool:
        hit_flags = list(
            pool.map(lambda job: _compile_cached(ir_cflags, job[0], job[1], eff_cache_dir, src_sha256=job[2]), ir_jobs)
        )
    ir_objs = [job[1] for job in ir_jobs]
    ir_hits = sum(1 for f in hit_flags if f)
    t4_ms = (time.perf_counter() - t0) * 1000.0
    print(f"  [4/6] done in {t4_ms:.0f} ms (cache hits={ir_hits}/{len(kept_ir)})")

    # Optional [4b]: Build & compile flex --kernel Blood workspace into flex_*.obj with content-hash IR caching.
    flex_objs: list[pathlib.Path] = []
    kept_flex_ir: list[pathlib.Path] = []
    if flex_kernel_dir is not None:
        t0 = time.perf_counter()
        t_hash = time.perf_counter()
        flex_src_hash = _hash_flex_kernel_dir(flex_kernel_dir, blood_exe, workers)
        existing_fns, existing_globs = collect_ir_strong_defs(kept_ir, workers=workers)
        dedup_key = _hash_dedup_key(flex_src_hash, target_triple, existing_fns, existing_globs)
        hash_ms = (time.perf_counter() - t_hash) * 1000.0

        flex_raw_root = eff_cache_dir / "flex_ir_raw"
        flex_efi_root = eff_cache_dir / "flex_ir_efi"
        flex_raw_root.mkdir(parents=True, exist_ok=True)
        flex_efi_root.mkdir(parents=True, exist_ok=True)
        flex_raw_cache = flex_raw_root / flex_src_hash
        flex_efi_cache = flex_efi_root / dedup_key
        manifest_path = flex_efi_cache / "manifest.json"

        ir_flex_efi_dir = build_dir / "ir_flex_efi"
        if ir_flex_efi_dir.exists():
            shutil.rmtree(ir_flex_efi_dir)
        ir_flex_efi_dir.mkdir(parents=True, exist_ok=True)

        kept_flex_hashes: dict[pathlib.Path, bytes] = {}
        skipped_flex = 0
        dedup_total = 0
        tl_flex = 0
        flex_cache_mode = "cold"

        cache_loaded = False
        loaded = (
            _load_ir_cache_manifest(manifest_path, flex_efi_cache, IR_POSTPASS_VERSION)
            if use_flex_ir_cache
            else None
        )
        if loaded is not None:
            kept_flex_ir, kept_flex_hashes, manifest = loaded
            skipped_flex = int(manifest.get("skipped_flex", 0))
            dedup_total = int(manifest.get("dedup_total", 0))
            tl_flex = int(manifest.get("tl_flex", 0))
            flex_cache_mode = "ir_efi_hit"
            cache_loaded = True

        if cache_loaded:
            print(
                f"[4b/6] flex IR cache HIT ({dedup_key[:12]}, hash={hash_ms:.0f} ms) — "
                f"skipped blood build & strip/dedup ({len(kept_flex_ir)} shards)"
            )
        else:
            # Check raw blood IR cache before invoking `blood build fear_out.main`.
            raw_sentinel = ".complete.json"
            if use_flex_ir_cache and (flex_raw_cache / raw_sentinel).is_file():
                ir_flex_source_dir = flex_raw_cache
                flex_cache_mode = "ir_raw_hit"
                print(
                    f"[4b/6] flex raw IR cache HIT ({flex_src_hash[:12]}, hash={hash_ms:.0f} ms) — "
                    f"skipped blood build, running parallel strip+dedup"
                )
            else:
                t_blood = time.perf_counter()
                raw_tmp = flex_raw_root / f".{flex_src_hash}.{os.getpid()}.{threading.get_ident()}.tmp"
                if raw_tmp.exists():
                    shutil.rmtree(raw_tmp)
                raw_tmp.mkdir(parents=True, exist_ok=True)
                flex_db = build_dir / "blood_db_flex"
                flex_db.mkdir(parents=True, exist_ok=True)
                print(f"[4b/6] blood build fear_out.main ({flex_kernel_dir}) --emit ir --release --target x86_64-pc-windows-msvc")
                rf = run(
                    [
                        str(blood_exe),
                        "build",
                        "fear_out.main",
                        "--target",
                        "x86_64-pc-windows-msvc",
                        "--emit",
                        "ir",
                        "--release",
                        "--db",
                        str(flex_db),
                        "-o",
                        str(raw_tmp),
                    ],
                    cwd=flex_kernel_dir,
                    env=env,
                )
                if rf.stdout.strip():
                    print("  " + rf.stdout.strip())
                blood_ms = (time.perf_counter() - t_blood) * 1000.0
                print(f"  [4b/6] blood build fear_out.main done in {blood_ms:.0f} ms")
                if use_flex_ir_cache:
                    (raw_tmp / raw_sentinel).write_text(
                        json.dumps({"flex_src_hash": flex_src_hash, "ll_count": len(list(raw_tmp.glob("*.ll")))}),
                        encoding="utf-8",
                    )
                    ir_flex_source_dir = _publish_dir_atomic(raw_tmp, flex_raw_cache, raw_sentinel)
                else:
                    ir_flex_dir = build_dir / "ir_flex"
                    if ir_flex_dir.exists():
                        shutil.rmtree(ir_flex_dir)
                    raw_tmp.rename(ir_flex_dir)
                    ir_flex_source_dir = ir_flex_dir

            # Parallelize strip_ir + dedup_flex_ir across workers.
            t_post = time.perf_counter()
            flex_ll_files = sorted(ir_flex_source_dir.glob("*.ll"))
            efi_tmp = (
                flex_efi_root / f".{dedup_key}.{os.getpid()}.{threading.get_ident()}.tmp"
                if use_flex_ir_cache
                else ir_flex_efi_dir
            )
            if use_flex_ir_cache:
                if efi_tmp.exists():
                    shutil.rmtree(efi_tmp)
                efi_tmp.mkdir(parents=True, exist_ok=True)

            with ThreadPoolExecutor(max_workers=min(workers, max(1, len(flex_ll_files)))) as pool:
                flex_post_results = list(
                    pool.map(
                        lambda ll: _process_flex_ll(ll, efi_tmp, target_triple, existing_fns, existing_globs),
                        flex_ll_files,
                    )
                )

            manifest_entries: list[dict[str, object]] = []
            for status, out_name, out_size, tl_c, n_drop, sha_hex in flex_post_results:
                tl_flex += tl_c
                dedup_total += n_drop
                if status == "skip":
                    skipped_flex += 1
                else:
                    if status == "entry":
                        skipped_flex += 1
                    assert out_name is not None
                    if use_flex_ir_cache:
                        _dedup_cache_file(efi_tmp / out_name, sha_hex, eff_cache_dir)
                    manifest_entries.append({"name": out_name, "size": out_size, "sha256": sha_hex})

            if use_flex_ir_cache:
                (efi_tmp / "manifest.json").write_text(
                    json.dumps(
                        {
                            "version": IR_POSTPASS_VERSION,
                            "flex_src_hash": flex_src_hash,
                            "dedup_key": dedup_key,
                            "target_triple": target_triple,
                            "skipped_flex": skipped_flex,
                            "dedup_total": dedup_total,
                            "tl_flex": tl_flex,
                            "kept_files": manifest_entries,
                        }
                    ),
                    encoding="utf-8",
                )
                published_efi_dir = _publish_dir_atomic(efi_tmp, flex_efi_cache, "manifest.json")
            else:
                published_efi_dir = ir_flex_efi_dir

            for item in manifest_entries:
                p = published_efi_dir / str(item["name"])
                kept_flex_ir.append(p)
                kept_flex_hashes[p] = bytes.fromhex(str(item["sha256"]))
            post_ms = (time.perf_counter() - t_post) * 1000.0
            print(f"  [4b/6] parallel strip+dedup done in {post_ms:.0f} ms (workers={workers})")

        # Populate build_dir/ir_flex_efi via fast hardlinks when backed by cache (keeps directory inspectable at ~0ms cost).
        if use_flex_ir_cache and kept_flex_ir and kept_flex_ir[0].parent != ir_flex_efi_dir:
            for p in kept_flex_ir:
                _link_or_copy(p, ir_flex_efi_dir / p.name)

        flex_cflags = [
            str(clang_exe),
            f"--target={target_triple}",
            "-ffreestanding",
            "-fno-stack-protector",
            "-mno-red-zone",
            "-march=x86-64",
            "-mno-avx",
            f"-O{flex_opt}",
            "-ffunction-sections",
            "-fdata-sections",
            "-Wno-override-module",
            "-c",
        ]
        flex_jobs = [(ll, obj_dir / f"flex_{ll.stem}.obj", kept_flex_hashes.get(ll)) for ll in kept_flex_ir]
        # Schedule largest IR shards first (LPT) to minimize cold-build tail latency, preserving deterministic link order.
        scheduled_flex_jobs = sorted(flex_jobs, key=lambda j: j[0].stat().st_size, reverse=True)
        t_cc = time.perf_counter()
        with ThreadPoolExecutor(max_workers=min(workers, max(1, len(scheduled_flex_jobs)))) as pool:
            flex_hit_flags = list(
                pool.map(
                    lambda job: _compile_cached(flex_cflags, job[0], job[1], eff_cache_dir, src_sha256=job[2]),
                    scheduled_flex_jobs,
                )
            )
        cc_ms = (time.perf_counter() - t_cc) * 1000.0
        flex_objs = [job[1] for job in flex_jobs]
        flex_hits = sum(1 for f in flex_hit_flags if f)
        t4b_ms = (time.perf_counter() - t0) * 1000.0
        print(
            f"  [4b/6] done in {t4b_ms:.0f} ms (mode={flex_cache_mode}, cc={cc_ms:.0f} ms, "
            f"kept {len(kept_flex_ir)} shards, skipped {skipped_flex}, dedup={dedup_total}, "
            f"tl_stripped={tl_flex}, cache hits={flex_hits}/{len(flex_objs)})"
        )

    # 5. Link PE64 EFI application with lld-link.
    t0 = time.perf_counter()
    print(f"[5/6] Linking {out_efi}")
    out_efi.parent.mkdir(parents=True, exist_ok=True)
    all_objs = rt_objs + ir_objs + flex_objs
    link_cmd = [
        str(lld_link_exe),
        "/subsystem:efi_application",
        "/entry:efi_entry",
        "/nodefaultlib",
        "/merge:.xdata=.rdata",
        "/opt:ref",
        "/opt:icf",
        f"/out:{out_efi}",
    ]
    if len(all_objs) > 128:
        rsp_path = build_dir / "link_objs.rsp"
        rsp_lines = [f'"{o}"' if " " in str(o) else str(o) for o in all_objs]
        rsp_path.write_text("\n".join(rsp_lines) + "\n", encoding="utf-8")
        link_cmd.append(f"@{rsp_path}")
    else:
        link_cmd.extend(str(o) for o in all_objs)
    run(link_cmd)
    t5_ms = (time.perf_counter() - t0) * 1000.0
    print(f"  [5/6] done in {t5_ms:.0f} ms ({len(all_objs)} objs)")

    # 6. Verify PE64 EFI headers + zero TLS (fast IR guarantee + rt_objs disasm, optional --full-disasm).
    t0 = time.perf_counter()
    verify_desc = "IR zero-TLS + rt_objs disasm + full PE disasm" if full_disasm else "IR zero-TLS + rt_objs disasm"
    print(f"[6/6] Verifying PE64 EFI header and TLS guarantee ({verify_desc})")
    hdr = run([str(readobj_exe), "--file-headers", "--coff-imports", str(out_efi)]).stdout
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

    all_kept_ir = kept_ir + kept_flex_ir
    ir_tls_hits = verify_ir_zero_tls(all_kept_ir, workers=workers)
    if ir_tls_hits:
        print("VERIFY FAILED: found forbidden thread_local / addrspace(256) in kept LLVM IR:", file=sys.stderr)
        for hit in ir_tls_hits[:10]:
            print(f"  {hit}", file=sys.stderr)
        raise SystemExit(1)

    rt_tls_hits = scan_objs_for_gs58(objdump_exe, rt_objs)
    if rt_tls_hits:
        print("VERIFY FAILED: found forbidden gs:0x58 TEB TLS instruction(s) in blood/rt objects:", file=sys.stderr)
        for hit in rt_tls_hits[:10]:
            print(f"  {hit}", file=sys.stderr)
        raise SystemExit(1)

    if full_disasm:
        disasm = run([str(objdump_exe), "-d", str(out_efi)]).stdout
        full_tls_hits = [line.strip() for line in disasm.splitlines() if "gs:0x58" in line or "%gs:0x58" in line]
        if full_tls_hits:
            print("VERIFY FAILED: found forbidden gs:0x58 TEB TLS instruction(s) in full disassembly:", file=sys.stderr)
            for hit in full_tls_hits[:10]:
                print(f"  {hit}", file=sys.stderr)
            raise SystemExit(1)

    t6_ms = (time.perf_counter() - t0) * 1000.0
    total_ms = (time.perf_counter() - t_total) * 1000.0
    entry_line = next((l.strip() for l in hdr.splitlines() if "AddressOfEntryPoint:" in l), "")
    image_size_line = next((l.strip() for l in hdr.splitlines() if "SizeOfImage:" in l), "")
    size = out_efi.stat().st_size
    flex_msg = f" | flex_nt={flex_export_sym_count}" if flex_kernel_dir is not None else ""
    disasm_mode = "full" if full_disasm else f"ir({len(all_kept_ir)})+rt({len(rt_objs)})"
    print(
        f"OK: {out_efi} ({size} bytes) | {entry_line} | {image_size_line}{flex_msg} | "
        f"gs:0x58 hits=0 ({disasm_mode}) | imports=0 | verify {t6_ms:.0f} ms | total {total_ms:.0f} ms"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build freestanding Blood->UEFI BOOTX64.EFI")
    parser.add_argument("--pkg-dir", type=pathlib.Path, default=DEFAULT_PKG_DIR)
    parser.add_argument("--entry", default=DEFAULT_ENTRY)
    parser.add_argument("--rt-dir", type=pathlib.Path, default=DEFAULT_RT_DIR)
    parser.add_argument("--build-dir", type=pathlib.Path, default=DEFAULT_BUILD_DIR)
    parser.add_argument("--cache-dir", type=pathlib.Path, default=DEFAULT_CACHE_DIR, help="Shared persistent object & flex-IR cache directory")
    parser.add_argument("--out", type=pathlib.Path, default=DEFAULT_BUILD_DIR / "BOOTX64.EFI")
    parser.add_argument("--opt", default=None, help="Clang -O level for blood/rt and north_boot (default: 2, or s with --size-opt)")
    parser.add_argument("--fast", action="store_true", help="Shorthand for --opt 0 rapid dev iteration")
    parser.add_argument("--size-opt", action="store_true", help="Optimize for binary size (--opt z --flex-opt z --strip-fn-names)")
    parser.add_argument("--strip-fn-names", action="store_true", help="Fold @.fn_* reflection strings to a shared 1-byte NUL constant")
    parser.add_argument("--include-std", action="store_true", help="Also compile shard_std_*.ll (dead-stripped by /opt:ref)")
    parser.add_argument("--flex-kernel-dir", type=pathlib.Path, default=None, help="Compile & link a flex --kernel Blood workspace into BOOTX64.EFI")
    parser.add_argument("--flex-opt", default=None, help="Optimization level for flex IR shards (default 1, or z with --size-opt)")
    parser.add_argument("--full-disasm", action="store_true", help="Also run full-binary llvm-objdump -d on the linked PE64 EFI (slow on 112 MB full-export images)")
    parser.add_argument("--workers", type=int, default=0, help="Parallel worker threads (0 = os.cpu_count())")
    parser.add_argument("--no-flex-ir-cache", action="store_true", help="Bypass cached ir_flex_raw/ir_flex_efi and re-run blood build fear_out.main")
    args = parser.parse_args()

    eff_opt = "0" if args.fast else (args.opt if args.opt is not None else ("z" if args.size_opt else "2"))
    eff_flex_opt = "0" if args.fast else (args.flex_opt if args.flex_opt is not None else ("z" if args.size_opt else "1"))
    eff_strip_fn = args.strip_fn_names or args.size_opt
    build_efi(
        pkg_dir=args.pkg_dir,
        entry=args.entry,
        rt_dir=args.rt_dir,
        build_dir=args.build_dir,
        out_efi=args.out,
        opt=eff_opt,
        include_std_shards=args.include_std,
        flex_kernel_dir=args.flex_kernel_dir,
        flex_opt=eff_flex_opt,
        cache_dir=args.cache_dir,
        full_disasm=args.full_disasm,
        workers=args.workers,
        use_flex_ir_cache=not args.no_flex_ir_cache,
        strip_fn_names=eff_strip_fn,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
