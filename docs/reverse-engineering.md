# Reverse-engineering and clean-room evidence pipeline

PROJECTNORTH needs knowledge of undocumented Windows behavior without copying Microsoft's implementation or contaminating contributors. This document defines the pipeline.

## Toolchain roles

| Tool/source | Role | Not allowed |
|---|---|---|
| Microsoft Learn/WDK/SDK docs | supported interfaces, structure declarations, driver contracts | assuming undocumented behavior is absent |
| Target binaries | exports, layout facts, code behavior evidence | committing or redistributing them |
| Microsoft public symbols | debugger-oriented names/types if license review permits | unrestricted redistribution or implementation copying |
| fast-decomp | fast whole-program inventory/navigation/evidence extraction | code generation/copy-paste |
| Ghidra/IDA/other disassemblers | cross-checking ambiguous control flow | treating output as implementation |
| j00ru syscall tables | syscall inventory/version comparison | assuming behavior beyond names/numbers |
| ReactOS/Wine/independent writeups | research leads, architectural comparisons, test ideas | copying incompatible-license implementation code |
| Black-box Windows VM | authoritative externally visible behavior | inferring internals beyond observations without marking uncertainty |

## fast-decomp operating procedure

### Pin and install

Initial reviewed upstream commit:

```text
b64727aded1f6bcd60d866de425a349978522f7b
```

Clone:

```sh
git clone https://github.com/DimitriFourny/fast-decomp.git
cd fast-decomp
git checkout b64727aded1f6bcd60d866de425a349978522f7b
cargo build --release
```

Record the actual binary hash and toolchain in `analysis/evidence/toolchain.toml` (not yet implemented).

### Prepare corpus

Never commit corpus files. Expected local layout:

```text
analysis/corpus/
  windows-11-24h2-x64/
    ntoskrnl.exe
    hal.dll
    kdcom.dll
    ntdll.dll
    smss.exe
    drivers/...
  server-2025-x64/
    ...
```

Generate hashes and metadata with scripts that output only non-copyrighted facts into tracked files.

### Inventory

Use fast-decomp for:

- function discovery and call graph shape;
- export cross-references;
- validation-order clues;
- object/type references;
- comparison across builds;
- naming candidates from public symbols where permitted;
- identification of explicit unknowns that need manual/dynamic analysis.

Example local-only commands:

```sh
fast-decomp export analysis/corpus/windows-11-24h2-x64/ntoskrnl.exe \
  --out analysis/evidence/local/ntoskrnl-fd --jobs 8
fast-decomp serve analysis/corpus/windows-11-24h2-x64/ntoskrnl.exe
```

Output in `analysis/evidence/local/` is ignored by git and must not be copied into implementation.

## Evidence transformation

Machine-code observations must become behavioral facts. Example transformation:

- **Raw observation (not enough):** "function at 0x... calls validation helpers then writes field +0x28."
- **Behavioral specification:** "For input class X, the syscall validates the output pointer for write access before validating the object handle. If both are invalid, STATUS_ACCESS_VIOLATION is returned. On success, the output length field receives the required byte count before object state is modified."

The second form is implementable and testable without reproducing code structure.

## Required evidence record

Each evidence item has:

```toml
id = "EV-NT-IO-000001"
target = "win11-24h2-x64"
binary_sha256 = ""
function_or_export = ""
evidence_class = "black-box" # or decompiler-derived/official/etc.
confidence = "high" # high/medium/low
summary = ""
behavioral_effect = ""
test_required = true
clean_room_ready = false
notes = ""
```

`clean_room_ready` is true only when the entry is written behavior-first and reviewed for contamination risk.

## Analyst/implementer separation

Preferred process:

1. Analyst inspects evidence and writes spec.
2. Reviewer checks spec for copied expressive content and unsupported inference.
3. Implementer writes Rust without reading raw decompiler output.
4. Verifier uses black-box tests and reports discrepancies to the analyst.
5. Analyst updates spec; implementer fixes implementation.

In small agent-driven workflows the same model may be forced into multiple roles. In that case separate passes are mandatory, and the implementation pass must use the spec document rather than raw analysis context. High-risk undocumented core behavior should use separate agents/sessions.

## Handling heuristics and unknowns

- fast-decomp `likely` facts are presentation hypotheses, never enough for implementation.
- explicit unknowns become research tasks, not guesses.
- unresolved indirect jumps or unsupported instructions require dynamic tracing or alternate tooling.
- all uncertainty is carried into spec confidence and test requirements.

## Public symbols policy checkpoint

Before using PDBs or symbol-server artifacts:

- [ ] record exact license text/version reviewed;
- [ ] identify the permitted-use clause relied upon;
- [ ] decide whether names/types may appear in evidence specs;
- [ ] prohibit redistribution of symbol files;
- [ ] document whether implementers may view symbol-derived names.

Until that checkpoint is complete, use export names and public documentation as primary identifiers.

## Microsoft artifact policy

Never commit:

- `ntoskrnl.exe`, `hal.dll`, Windows drivers, DLLs, executables;
- registry hives copied from Windows installations;
- PDB symbol files;
- decompiler exports that constitute substantial expressive pseudocode;
- crash dumps containing proprietary/user data.

Allowed tracked artifacts:

- hashes, sizes, version metadata;
- export names/ordinals and interface facts as legally reviewed;
- behavioral specifications and test results;
- small factual tables necessary for compatibility, with provenance and legal review.

## Dynamic analysis methods

Black-box methods should include:

- syscall test applications for user-visible calls;
- test-signed kernel drivers for driver-visible behavior;
- WinDbg/serial logging where licensed/permitted;
- ETW/kernel event tracing where applicable;
- object enumeration through supported user-mode interfaces;
- fault injection via malformed inputs, memory pressure, controlled cancellation, and race harnesses.

Do not patch Windows binaries, bypass signing, or weaken security in production environments. Test VMs may use documented test-signing/debug modes for interoperability research.

## Cross-build diffing

fast-decomp's speed makes repeated analysis practical. For every target update:

1. hash and inventory exports/syscalls;
2. diff exports and call graphs;
3. identify changed validation sequences or behavior at a high level;
4. rerun black-box probes;
5. update target matrices and quirk versions.

## Output quality bar

A good spec lets an implementer produce correct behavior without knowing how Microsoft implemented it internally. If a spec reads like translated pseudocode, it fails review.
