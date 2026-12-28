#!/usr/bin/env python3
"""Build `blood/north_ntos_fast` into a Win64 PE-ready object/IR directory.

Enforces all mandatory invariants learned from v56/v57/v59:
  - `strip_fn_names=True` + `-fdata-sections` (eliminates dead `.fn_*` `.rdata`)
  - `uwtable(async)` injected into every `attributes #N` group of `pp_*shard_*.ll`
    so `clang -funwind-tables` emits real `.xdata`/`.pdata` for every Win64 function
    (prevents silent SEH unwind stalls like `rtl_copy_memory_impl` AV in `b8832c`).
  - Hard assertions: `gs58=0`, every code shard `.obj` has `.pdata > 0` and `.xdata > 0`,
    `new_undefs=[]`, `missing=[]`.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
import build_blood_efi as bbe  # noqa: E402
import flex_pe_link as fpl  # noqa: E402

_ATTR_RE = re.compile(r"^(attributes #\d+ = \{)([^}]*)(\})", re.MULTILINE)
_FN_DEF_RE = re.compile(r"^define\b[^\n]*@(?:nb_fast_\w+|\"blood\$[^\"]+\")", re.MULTILINE)
_FN_ALIGN64_RE = re.compile(r"^(define\b[^\n]*?)\balign\s+64\b", re.MULTILINE)
_WRAP_RET_EXT_RE = re.compile(r"^define ccc (zeroext|signext) (i1|i8|i16) @(nb_fast_\w+)\(", re.MULTILINE)
_WRAP_CALL_FASTCC_RE = re.compile(r"call fastcc (i1|i8|i16) @(\"blood\$[^\"]+\"|blood\$[^\s(]+)\(")


def propagate_wrapper_ret_ext(ir_text: str) -> str:
    """Propagate `zeroext`/`signext` from `@nb_fast_*` wrappers to same-shard `define hidden fastcc`
    bodies so `clang -Oz` emits a 1-instruction `jmp` tail-call instead of a 40 B frame."""
    pairs: list[tuple[str, str, str]] = []
    for m in _WRAP_RET_EXT_RE.finditer(ir_text):
        ext, ty = m.group(1), m.group(2)
        end = ir_text.find("\n}", m.end())
        if end < 0:
            continue
        cm = _WRAP_CALL_FASTCC_RE.search(ir_text, m.end(), end)
        if cm is None or cm.group(1) != ty:
            continue
        bsym = cm.group(2)
        if f"define hidden fastcc noundef {ty} @{bsym}(" not in ir_text:
            continue
        pairs.append((ext, ty, bsym))
    if not pairs:
        return ir_text
    out = ir_text
    for ext, ty, bsym in pairs:
        out = out.replace(
            f"define hidden fastcc noundef {ty} @{bsym}(",
            f"define hidden fastcc noundef {ext} {ty} @{bsym}(",
            1,
        )
        out = out.replace(
            f"call fastcc {ty} @{bsym}(",
            f"call fastcc {ext} {ty} @{bsym}(",
        )
    return out


WIN64_DATALAYOUT = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"


def _patch_win64_ir(txt: str) -> str:
    txt = re.sub(r'^target datalayout = "[^"]*"$', f'target datalayout = "{WIN64_DATALAYOUT}"', txt, flags=re.MULTILINE)
    txt = re.sub(r'^target triple = "[^"]*"$', f'target triple = "{fpl.TARGET_TRIPLE}"', txt, flags=re.MULTILINE)
    return txt


def inject_uwtable_async(ir_text: str) -> str:
    """Strip host `target-cpu`/`target-features` and ensure `uwtable(async)` on every attr group."""
    def _repl(m: re.Match[str]) -> str:
        body = m.group(2)
        body = re.sub(r'\s*"target-cpu"="[^"]*"', "", body)
        body = re.sub(r'\s*"target-features"="[^"]*"', "", body)
        if "uwtable" not in body:
            body = f"{body.rstrip()} uwtable(async) "
        return f"{m.group(1)}{body}{m.group(3)}"

    return _ATTR_RE.sub(_repl, ir_text)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", type=pathlib.Path, required=True)
    ap.add_argument("--ref-manifest", type=pathlib.Path, default=pathlib.Path("/tmp/pn_fast439/manifest.tsv"))
    ap.add_argument("--ref-prax", type=pathlib.Path, default=pathlib.Path("/tmp/pn_fast439/prax.txt"))
    ap.add_argument("--skip-build", action="store_true", help="Reuse --out-dir/../<name>_ir")
    args = ap.parse_args()

    out_dir: pathlib.Path = args.out_dir.resolve()
    ir_dir = out_dir.with_name(out_dir.name + "_ir")
    blood_dir = ROOT / "blood" / "north_ntos_fast"
    clang_exe = shutil.which("clang") or "/opt/homebrew/opt/llvm/bin/clang"
    objdump_exe = shutil.which("llvm-objdump") or "/opt/homebrew/opt/llvm/bin/llvm-objdump"
    nm_exe = shutil.which("llvm-nm") or "/opt/homebrew/opt/llvm/bin/llvm-nm"

    if not args.skip_build:
        if ir_dir.exists():
            shutil.rmtree(ir_dir)
        ir_dir.mkdir(parents=True)
        subprocess.run(
            ["blood", "build", "main.blood", "--emit", "ir", "--release", "-o", str(ir_dir)],
            cwd=str(blood_dir),
            check=True,
        )
    if out_dir.exists():
        shutil.rmtree(out_dir)
    obj_dir = out_dir / "obj_x64"
    obj_dir.mkdir(parents=True)

    # Copy manifest & prax.txt (manifest entries validated below against compiled exports).
    shutil.copy2(args.ref_manifest, out_dir / "manifest.tsv")
    if args.ref_prax.is_file():
        shutil.copy2(args.ref_prax, out_dir / "prax.txt")

    raw_lls = sorted(ir_dir.glob("*.ll"))
    assert raw_lls, f"no .ll files emitted in {ir_dir}"

    # Preprocess IR shards using flex_pe_link's native HAL inline pass + strip_fn_names + uwtable(async).
    pp_files: list[tuple[pathlib.Path, bool]] = []
    gs58_hits = 0
    for ll in raw_lls:
        txt = ll.read_text(encoding="utf-8")
        if "-shard_" in ll.name and "const_shard_" not in ll.name and "blood$north_ntos_fast" not in txt:
            continue
        if ll.name.endswith("-entry.ll"):
            ec_txt, _ = bbe.extract_entry_consts_text(
                txt, fpl.TARGET_TRIPLE, source_name="native_entry_consts", strip_fn_names=True
            )
            dst = out_dir / f"{ll.stem}_consts.ll"
            dst.write_text(ec_txt, encoding="utf-8")
            pp_files.append((dst, False))
            continue
        if ll.name.endswith("-rt.ll") or "-glue_shard_" in ll.name:
            continue
        is_code = "-shard_" in ll.name and "const_shard_" not in ll.name
        txt = _patch_win64_ir(txt)
        txt = fpl._neutralize_native_blood_tls(txt)
        txt, _ = fpl._inline_native_hal_ops(txt)
        if is_code:
            txt = inject_uwtable_async(txt)
            # Strip Blood's `align 64` cache-line padding on function definitions to match `-Oz` kernel density.
            txt = _FN_ALIGN64_RE.sub(r"\1align 1", txt)
            txt = propagate_wrapper_ret_ext(txt)
            assert "call void @__blood_export_enter" not in txt, f"unstripped __blood_export_enter in {ll.name}"
            assert "call void @__blood_export_leave" not in txt, f"unstripped __blood_export_leave in {ll.name}"
            assert "e-m:w-" in txt, f"wrong datalayout in {ll.name}"
            if "gs:0x58" in txt or "0x58(%gs" in txt:
                gs58_hits += 1
        dst = out_dir / f"pp_{ll.name}"
        dst.write_text(txt, encoding="utf-8")
        pp_files.append((dst, is_code))

    assert gs58_hits == 0, f"found {gs58_hits} shards with suspected gs:0x58 access"

    cflags = [
        clang_exe,
        f"--target={fpl.TARGET_TRIPLE}",
        "-ffreestanding", "-fno-stack-protector", "-mno-red-zone",
        "-march=x86-64", "-mno-avx", "-mno-sse", "-mno-sse2",
        "-fno-vectorize", "-fno-slp-vectorize",
        "-Oz", "-funwind-tables",
        "-ffunction-sections", "-fdata-sections",
        "-Wno-override-module", "-c",
    ]
    def_syms: set[str] = set()
    undef_syms: set[str] = set()
    for pp, is_code in pp_files:
        stem = pp.name[3:] if pp.name.startswith("pp_") else pp.name
        obj = obj_dir / stem.replace(".ll", ".obj")
        subprocess.run([*cflags, str(pp), "-o", str(obj)], check=True)
        if is_code:
            hdr = subprocess.run([objdump_exe, "-h", str(obj)], capture_output=True, text=True, check=True).stdout
            n_pd = len(re.findall(r"\.pdata\b", hdr))
            n_xd = len(re.findall(r"\.xdata\b", hdr))
            print(f"  {obj.name}: pdata={n_pd} xdata={n_xd}")
            assert n_pd > 0 and n_xd > 0, f"MISSING unwind tables in {obj.name}: pdata={n_pd} xdata={n_xd}"
        nm = subprocess.run([nm_exe, str(obj)], capture_output=True, text=True, check=True).stdout
        for ln in nm.splitlines():
            parts = ln.split()
            if len(parts) == 2 and parts[0] == "U":
                undef_syms.add(parts[1])
            elif len(parts) == 3 and parts[1] in ("T", "D", "R", "B", "t", "d", "r", "b"):
                def_syms.add(parts[2])

    # Validate manifest native_syms are all defined and no unexpected internal blood$ undefs remain.
    manifest_syms: set[str] = set()
    for ln in (out_dir / "manifest.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        cols = ln.split("\t")
        if len(cols) >= 5 and cols[4].strip():
            manifest_syms.add(cols[4].strip())
    missing = sorted(s for s in manifest_syms if s not in def_syms)
    new_undefs = sorted(
        s for s in undef_syms
        if s not in def_syms and (s.startswith("blood$") or s.startswith("nb_fast_"))
    )
    print(f"gs58={gs58_hits} manifest={len(manifest_syms)} missing={missing} new_undefs={new_undefs}")
    assert not missing, f"missing manifest symbols: {missing}"
    assert not new_undefs, f"unresolved Blood symbols: {new_undefs}"
    print(f"OK: built {out_dir} ({len(pp_files)} objs)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
