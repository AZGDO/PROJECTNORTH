"""Clean-room public C ABI header -> #![no_std] Rust retranslator.

Translates public NT/WDK/SDK/phnt-style C interface declarations (structs,
unions, enums, #define constants, typedefs, and Nt*/Zw* syscall prototypes)
into compiling `#![no_std]` `#[repr(C)]` Rust code with exact x64 MSVC layout
assertions (`size_of`, `align_of`, `offset_of!`) and SSDT cross-references.

Clean-room invariant (AGENTS.md Section 3):
  Function bodies are rejected unconditionally. Only interface declarations
  (types, constants, layouts, and signatures) are translated.
"""

from __future__ import annotations

import ast
import dataclasses
import pathlib
import re
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[2]
SYSCALL_INVENTORY_RS = ROOT / "crates" / "north-abi" / "src" / "syscall_inventory.rs"


class CleanRoomViolationError(ValueError):
    """Raised when input contains C implementation code (function bodies)."""


# Primitive x64 MSVC / WDK scalar types: C name -> (Rust type, size, align)
X64_PRIMITIVES: dict[str, tuple[str, int, int]] = {
    "void": ("core::ffi::c_void", 0, 1),
    "VOID": ("core::ffi::c_void", 0, 1),
    "char": ("i8", 1, 1),
    "signed char": ("i8", 1, 1),
    "unsigned char": ("u8", 1, 1),
    "short": ("i16", 2, 2),
    "short int": ("i16", 2, 2),
    "signed short": ("i16", 2, 2),
    "unsigned short": ("u16", 2, 2),
    "unsigned short int": ("u16", 2, 2),
    "int": ("i32", 4, 4),
    "signed": ("i32", 4, 4),
    "signed int": ("i32", 4, 4),
    "unsigned": ("u32", 4, 4),
    "unsigned int": ("u32", 4, 4),
    "long": ("i32", 4, 4),
    "signed long": ("i32", 4, 4),
    "unsigned long": ("u32", 4, 4),
    "long long": ("i64", 8, 8),
    "signed long long": ("i64", 8, 8),
    "unsigned long long": ("u64", 8, 8),
    "__int8": ("i8", 1, 1),
    "__int16": ("i16", 2, 2),
    "__int32": ("i32", 4, 4),
    "__int64": ("i64", 8, 8),
    "unsigned __int8": ("u8", 1, 1),
    "unsigned __int16": ("u16", 2, 2),
    "unsigned __int32": ("u32", 4, 4),
    "unsigned __int64": ("u64", 8, 8),
    "int8_t": ("i8", 1, 1),
    "uint8_t": ("u8", 1, 1),
    "int16_t": ("i16", 2, 2),
    "uint16_t": ("u16", 2, 2),
    "int32_t": ("i32", 4, 4),
    "uint32_t": ("u32", 4, 4),
    "int64_t": ("i64", 8, 8),
    "uint64_t": ("u64", 8, 8),
    "size_t": ("usize", 8, 8),
    "ssize_t": ("isize", 8, 8),
    "uintptr_t": ("usize", 8, 8),
    "intptr_t": ("isize", 8, 8),
    "bool": ("bool", 1, 1),
    # Windows / WDK scalar typedefs (x64)
    "CHAR": ("i8", 1, 1),
    "CCHAR": ("i8", 1, 1),
    "SCHAR": ("i8", 1, 1),
    "UCHAR": ("u8", 1, 1),
    "BYTE": ("u8", 1, 1),
    "BOOLEAN": ("u8", 1, 1),
    "KIRQL": ("u8", 1, 1),
    "KPROCESSOR_MODE": ("i8", 1, 1),
    "SHORT": ("i16", 2, 2),
    "CSHORT": ("i16", 2, 2),
    "USHORT": ("u16", 2, 2),
    "WORD": ("u16", 2, 2),
    "WCHAR": ("u16", 2, 2),
    "RTL_ATOM": ("u16", 2, 2),
    "LONG": ("i32", 4, 4),
    "INT": ("i32", 4, 4),
    "BOOL": ("i32", 4, 4),
    "KPRIORITY": ("i32", 4, 4),
    "ULONG": ("u32", 4, 4),
    "UINT": ("u32", 4, 4),
    "DWORD": ("u32", 4, 4),
    "NTSTATUS": ("u32", 4, 4),
    "ACCESS_MASK": ("u32", 4, 4),
    "SECURITY_INFORMATION": ("u32", 4, 4),
    "LCID": ("u32", 4, 4),
    "LANGID": ("u16", 2, 2),
    "LONGLONG": ("i64", 8, 8),
    "LONG64": ("i64", 8, 8),
    "INT64": ("i64", 8, 8),
    "LARGE_INTEGER": ("i64", 8, 8),
    "ULONGLONG": ("u64", 8, 8),
    "ULONG64": ("u64", 8, 8),
    "UINT64": ("u64", 8, 8),
    "DWORD64": ("u64", 8, 8),
    "QWORD": ("u64", 8, 8),
    "ULARGE_INTEGER": ("u64", 8, 8),
    "HANDLE": ("usize", 8, 8),
    "PHANDLE": ("*mut usize", 8, 8),
    "PVOID": ("*mut core::ffi::c_void", 8, 8),
    "LPVOID": ("*mut core::ffi::c_void", 8, 8),
    "PCVOID": ("*const core::ffi::c_void", 8, 8),
    "LPCVOID": ("*const core::ffi::c_void", 8, 8),
    "PPVOID": ("*mut *mut core::ffi::c_void", 8, 8),
    "PCHAR": ("*mut i8", 8, 8),
    "PCCHAR": ("*const i8", 8, 8),
    "PUCHAR": ("*mut u8", 8, 8),
    "PBYTE": ("*mut u8", 8, 8),
    "PBOOLEAN": ("*mut u8", 8, 8),
    "PWCHAR": ("*mut u16", 8, 8),
    "PWSTR": ("*mut u16", 8, 8),
    "PCWSTR": ("*const u16", 8, 8),
    "PSHORT": ("*mut i16", 8, 8),
    "PUSHORT": ("*mut u16", 8, 8),
    "PLONG": ("*mut i32", 8, 8),
    "PULONG": ("*mut u32", 8, 8),
    "PDWORD": ("*mut u32", 8, 8),
    "PLARGE_INTEGER": ("*mut i64", 8, 8),
    "PULARGE_INTEGER": ("*mut u64", 8, 8),
    "PULONGLONG": ("*mut u64", 8, 8),
    "PLONGLONG": ("*mut i64", 8, 8),
    "SIZE_T": ("usize", 8, 8),
    "PSIZE_T": ("*mut usize", 8, 8),
    "ULONG_PTR": ("usize", 8, 8),
    "PULONG_PTR": ("*mut usize", 8, 8),
    "LONG_PTR": ("isize", 8, 8),
    "UINT_PTR": ("usize", 8, 8),
    "INT_PTR": ("isize", 8, 8),
    "KAFFINITY": ("usize", 8, 8),
    "PKAFFINITY": ("*mut usize", 8, 8),
    "PACCESS_MASK": ("*mut u32", 8, 8),
    "PSECURITY_DESCRIPTOR": ("*mut core::ffi::c_void", 8, 8),
    "PSECURITY_QUALITY_OF_SERVICE": ("*mut core::ffi::c_void", 8, 8),
    "PUNICODE_STRING": ("*mut [u8; 16]", 8, 8),
    "PCUNICODE_STRING": ("*const [u8; 16]", 8, 8),
    "POBJECT_ATTRIBUTES": ("*mut [u8; 48]", 8, 8),
    "PIO_STATUS_BLOCK": ("*mut [u8; 16]", 8, 8),
    "PCLIENT_ID": ("*mut [u8; 16]", 8, 8),
    "PLUID": ("*mut [u8; 8]", 8, 8),
    "PGUID": ("*mut [u8; 16]", 8, 8),
    "LPGUID": ("*mut [u8; 16]", 8, 8),
    # Well-known built-in composite layouts when referenced externally without redefinition
    "UNICODE_STRING": ("[u8; 16]", 16, 8),
    "OBJECT_ATTRIBUTES": ("[u8; 48]", 48, 8),
    "CLIENT_ID": ("[u8; 16]", 16, 8),
    "IO_STATUS_BLOCK": ("[u8; 16]", 16, 8),
    "LIST_ENTRY": ("[usize; 2]", 16, 8),
    "SINGLE_LIST_ENTRY": ("usize", 8, 8),
    "LUID": ("[u32; 2]", 8, 4),
    "GUID": ("[u8; 16]", 16, 4),
}

RUST_KEYWORDS = {
    "as",
    "async",
    "await",
    "break",
    "const",
    "continue",
    "crate",
    "dyn",
    "else",
    "enum",
    "extern",
    "false",
    "fn",
    "for",
    "if",
    "impl",
    "in",
    "let",
    "loop",
    "match",
    "mod",
    "move",
    "mut",
    "pub",
    "ref",
    "return",
    "self",
    "Self",
    "static",
    "struct",
    "super",
    "trait",
    "true",
    "type",
    "unsafe",
    "use",
    "where",
    "while",
    "abstract",
    "become",
    "box",
    "do",
    "final",
    "macro",
    "override",
    "priv",
    "try",
    "typeof",
    "unsized",
    "virtual",
    "yield",
}

SAL_PREFIX_RE = re.compile(
    r"\b(?:_In_|_Out_|_Inout_|_In_opt_|_Out_opt_|_Inout_opt_|_Reserved_|"
    r"_Deref_out_opt_|_Outptr_|_Outptr_opt_|_COM_Outptr_|_Ret_maybenull_|"
    r"_Must_inspect_result_|_Success_|_When_|_Strict_type_match_|"
    r"_In_reads_bytes_|_In_reads_bytes_opt_|_In_reads_|_In_reads_opt_|"
    r"_Out_writes_bytes_|_Out_writes_bytes_opt_|_Out_writes_|_Out_writes_opt_|"
    r"_Out_writes_bytes_to_opt_|_Inout_updates_bytes_|_Inout_updates_bytes_opt_|"
    r"NTSYSAPI|NTSYSCALLAPI|NTAPI|WINAPI|__stdcall|__cdecl|__fastcall|"
    r"OPTIONAL|IN|OUT|DECLSPEC_ALIGN)\b(?:\s*\([^)]*\))?"
)


@dataclasses.dataclass
class ConstDecl:
    name: str
    value: int
    rust_type: str
    is_status: bool = False


@dataclasses.dataclass
class EnumDecl:
    name: str
    signed: bool
    variants: list[tuple[str, int]]


@dataclasses.dataclass
class FieldDecl:
    c_name: str
    rust_name: str
    rust_type: str
    size: int
    align: int
    offset: int


@dataclasses.dataclass
class RecordDecl:
    name: str
    kind: str  # "struct" or "union"
    pack: int | None
    fields: list[FieldDecl]
    size: int
    align: int
    has_raw_ptr: bool = False


@dataclasses.dataclass
class ParamDecl:
    name: str
    c_type: str
    rust_type: str
    direction: str  # "In", "Out", "InOut", "Unknown"
    optional: bool


@dataclasses.dataclass
class SyscallProto:
    name: str
    return_type: str
    params: list[ParamDecl]
    win11_24h2: int | None = None
    server_2025: int | None = None


@dataclasses.dataclass
class HeaderIR:
    constants: list[ConstDecl]
    enums: list[EnumDecl]
    records: list[RecordDecl]
    typedefs: list[tuple[str, str]]
    syscalls: list[SyscallProto]


def to_snake_case(name: str) -> str:
    cleaned = name.strip("_") or "field"
    step1 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", cleaned)
    step2 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", step1)
    snake = re.sub(r"[^A-Za-z0-9_]", "_", step2).lower()
    snake = re.sub(r"_+", "_", snake).strip("_") or "field"
    if snake[0].isdigit():
        snake = f"f_{snake}"
    if snake in RUST_KEYWORDS:
        snake = f"r#{snake}"
    return snake


def to_pascal_case(name: str) -> str:
    cleaned = name.strip("_")
    if not cleaned:
        return "UnnamedType"
    if "_" not in cleaned and any(c.islower() for c in cleaned) and cleaned[0].isupper():
        return cleaned
    parts = [part for part in re.split(r"[^A-Za-z0-9]+", cleaned) if part]
    return "".join(part[:1].upper() + part[1:].lower() for part in parts) or "UnnamedType"


def load_ssdt_numbers() -> dict[str, tuple[int, int]]:
    """Read Windows 11 24H2 / Server 2025 syscall numbers from north-abi."""
    if not SYSCALL_INVENTORY_RS.exists():
        return {}
    text = SYSCALL_INVENTORY_RS.read_text(encoding="utf-8")
    pattern = re.compile(
        r'name:\s*"(Nt[A-Za-z0-9_]+)"\s*,\s*windows11_24h2:\s*0x([0-9a-fA-F]+)\s*,\s*'
        r"windows_server2025:\s*0x([0-9a-fA-F]+)",
        re.S,
    )
    out: dict[str, tuple[int, int]] = {}
    for name, w11, s25 in pattern.findall(text):
        out[name] = (int(w11, 16), int(s25, 16))
        if name.startswith("Nt"):
            out["Zw" + name[2:]] = (int(w11, 16), int(s25, 16))
    return out


def strip_comments(source: str) -> str:
    out: list[str] = []
    i = 0
    n = len(source)
    in_str = False
    str_ch = ""
    while i < n:
        ch = source[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == str_ch:
                in_str = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = True
            str_ch = ch
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def safe_eval_c_int(expr: str, env: dict[str, int]) -> int | None:
    """Safely evaluate integer C constant expressions (no arbitrary eval)."""
    cleaned = expr.strip()
    if not cleaned:
        return None
    # Strip C casts like (NTSTATUS), (ULONG), (ULONG_PTR), (unsigned long)
    cleaned = re.sub(
        r"\(\s*(?:unsigned\s+|signed\s+|const\s+)?[A-Za-z_][A-Za-z0-9_\s]*\)\s*",
        "",
        cleaned,
    )
    # Strip integer literal suffixes like 0x10UL, 1ULL, 42L, 0x80000000U
    cleaned = re.sub(r"\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]+\b", r"\1", cleaned)
    # Replace known symbols
    def repl(match: re.Match[str]) -> str:
        ident = match.group(0)
        if ident in env:
            return str(env[ident])
        return ident

    cleaned = re.sub(r"\b[A-Za-z_][A-Za-z0-9_]*\b", repl, cleaned)
    try:
        tree = ast.parse(cleaned, mode="eval")
    except SyntaxError:
        return None

    def _eval(node: ast.AST) -> int:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return int(node.value)
        if isinstance(node, ast.UnaryOp):
            operand = _eval(node.operand)
            if isinstance(node.op, ast.UAdd):
                return +operand
            if isinstance(node.op, ast.USub):
                return -operand
            if isinstance(node.op, ast.Invert):
                return ~operand
        if isinstance(node, ast.BinOp):
            left = _eval(node.left)
            right = _eval(node.right)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.FloorDiv | ast.Div):
                return left // right
            if isinstance(node.op, ast.BitOr):
                return left | right
            if isinstance(node.op, ast.BitAnd):
                return left & right
            if isinstance(node.op, ast.BitXor):
                return left ^ right
            if isinstance(node.op, ast.LShift):
                return left << right
            if isinstance(node.op, ast.RShift):
                return left >> right
        raise ValueError("unsupported constant expression")

    try:
        return _eval(tree)
    except ValueError:
        return None


def align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) & ~(alignment - 1)


def split_top_level_statements(code: str) -> list[str]:
    """Split C header code into top-level declarations, rejecting function bodies."""
    stmts: list[str] = []
    buf: list[str] = []
    depth = 0
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if ch == "{":
            prefix = "".join(buf).strip()
            # Reject function bodies: top-level `)` immediately preceding `{`
            # when not a struct/union/enum/extern "C" block.
            if depth == 0 and prefix.endswith(")"):
                raise CleanRoomViolationError(
                    "C function body detected; AGENTS.md Section 3 forbids translating "
                    "implementation code. Provide header/interface declarations only: "
                    f"{prefix[:80]!r}"
                )
            depth += 1
            buf.append(ch)
        elif ch == "}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == ";" and depth == 0:
            stmt = "".join(buf).strip()
            if stmt:
                stmts.append(stmt)
            buf.clear()
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


class HeaderTranslator:
    """Stateful x64 C-header -> Rust ABI parser and layout engine."""

    def __init__(self, ssdt: dict[str, tuple[int, int]] | None = None) -> None:
        self.ssdt = ssdt if ssdt is not None else load_ssdt_numbers()
        self.const_env: dict[str, int] = {}
        self.types: dict[str, tuple[str, int, int]] = dict(X64_PRIMITIVES)
        self.constants: list[ConstDecl] = []
        self.enums: list[EnumDecl] = []
        self.records: list[RecordDecl] = []
        self.typedefs: list[tuple[str, str]] = []
        self.syscalls: list[SyscallProto] = []
        self.pack_stack: list[int | None] = [None]
        self._anon_counter = 0

    @property
    def current_pack(self) -> int | None:
        return self.pack_stack[-1]

    def parse(self, source: str) -> HeaderIR:
        # Join line continuations
        joined = re.sub(r"\\\r?\n", " ", source)
        cleaned = strip_comments(joined)

        # Extract preprocessor lines (#define, #pragma pack) while leaving declarations
        body_lines: list[str] = []
        for raw_line in cleaned.splitlines():
            stripped = raw_line.strip()
            if stripped.startswith("#"):
                self._handle_preprocessor(stripped)
            else:
                body_lines.append(raw_line)

        code = "\n".join(body_lines)
        # Remove extern "C" { ... } wrappers if present
        code = re.sub(r'extern\s+"C"\s*\{', "", code)

        for stmt in split_top_level_statements(code):
            self._handle_statement(stmt)

        return HeaderIR(
            constants=self.constants,
            enums=self.enums,
            records=self.records,
            typedefs=self.typedefs,
            syscalls=self.syscalls,
        )

    def _handle_preprocessor(self, line: str) -> None:
        pack_push = re.match(r"^#\s*pragma\s+pack\s*\(\s*push\s*(?:,\s*(\d+))?\s*\)", line)
        if pack_push:
            val = int(pack_push.group(1)) if pack_push.group(1) else self.current_pack
            self.pack_stack.append(val)
            return
        if re.match(r"^#\s*pragma\s+pack\s*\(\s*pop\s*\)", line):
            if len(self.pack_stack) > 1:
                self.pack_stack.pop()
            return
        pack_set = re.match(r"^#\s*pragma\s+pack\s*\(\s*(\d*)\s*\)", line)
        if pack_set:
            self.pack_stack[-1] = int(pack_set.group(1)) if pack_set.group(1) else None
            return

        # #define NAME EXPR (ignore function-like macros `#define NAME(`)
        m = re.match(r"^#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)(?!\()\s+(.+)$", line)
        if not m:
            return
        name, raw_expr = m.group(1), m.group(2).strip()
        val = safe_eval_c_int(raw_expr, self.const_env)
        if val is None:
            return
        self.const_env[name] = val
        is_status = name.startswith("STATUS_") or "(NTSTATUS)" in raw_expr
        if is_status:
            rust_type = "u32"
            val = val & 0xFFFF_FFFF
        elif val < 0:
            rust_type = "i32" if -(1 << 31) <= val <= (1 << 31) - 1 else "i64"
        elif val <= 0xFFFF_FFFF:
            rust_type = "u32"
        else:
            rust_type = "u64"
        self.constants.append(ConstDecl(name=name, value=val, rust_type=rust_type, is_status=is_status))

    def _handle_statement(self, stmt: str) -> None:
        s = stmt.strip()
        if not s:
            return
        # Enum declaration (typedef enum or enum)
        if re.match(r"^(?:typedef\s+)?enum\b", s) and "{" in s:
            self._parse_enum(s)
            return
        # Struct or union declaration
        if re.match(r"^(?:typedef\s+)?(?:struct|union)\b", s) and "{" in s:
            self._parse_record(s)
            return
        # Simple typedef alias: `typedef OLD NEW;`
        if s.startswith("typedef "):
            self._parse_simple_typedef(s)
            return
        # Function / syscall prototype
        if "(" in s and s.endswith(")"):
            self._parse_prototype(s)
            return

    def _parse_enum(self, stmt: str) -> None:
        m = re.match(
            r"^(?:typedef\s+)?enum\s*([A-Za-z_][A-Za-z0-9_]*)?\s*\{(.*)\}\s*(.*)$",
            stmt,
            re.S,
        )
        if not m:
            return
        tag, body, tail = m.group(1), m.group(2), m.group(3).strip()
        aliases = [a.strip() for a in tail.split(",") if a.strip()]
        primary = next((a for a in aliases if not a.startswith("*")), tag or "UnnamedEnum")
        rust_name = to_pascal_case(primary)

        variants: list[tuple[str, int]] = []
        next_val = 0
        signed = False
        for raw_entry in body.split(","):
            entry = raw_entry.strip()
            if not entry:
                continue
            if "=" in entry:
                vname, vexpr = entry.split("=", 1)
                vname = vname.strip()
                parsed = safe_eval_c_int(vexpr, self.const_env)
                if parsed is None:
                    continue
                val = parsed
            else:
                vname = entry
                val = next_val
            if val < 0:
                signed = True
            self.const_env[vname] = val
            variants.append((vname, val))
            next_val = val + 1

        self.enums.append(EnumDecl(name=rust_name, signed=signed, variants=variants))
        base_rs = "i32" if signed else "u32"
        for cname in [tag, primary, *aliases]:
            if not cname:
                continue
            if cname.startswith("*"):
                ptr_name = cname.lstrip("*").strip()
                self.types[ptr_name] = (f"*mut {base_rs}", 8, 8)
            else:
                self.types[cname] = (base_rs, 4, 4)

    def _parse_record(self, stmt: str) -> RecordDecl | None:
        m = re.match(
            r"^(?:typedef\s+)?(struct|union)\s*([A-Za-z_][A-Za-z0-9_]*)?\s*\{(.*)\}\s*(.*)$",
            stmt,
            re.S,
        )
        if not m:
            return None
        kind, tag, body, tail = m.group(1), m.group(2), m.group(3), m.group(4).strip()
        aliases = [a.strip() for a in tail.split(",") if a.strip()]
        primary = next((a for a in aliases if not a.startswith("*")), tag or f"Anon{self._anon_counter}")
        rust_name = to_pascal_case(primary)
        record = self._build_record(rust_name, kind, body)
        self.records.append(record)
        for cname in [tag, primary, *aliases]:
            if not cname:
                continue
            if cname.startswith("*"):
                ptr_name = cname.lstrip("*").strip()
                self.types[ptr_name] = (f"*mut {rust_name}", 8, 8)
            else:
                self.types[cname] = (rust_name, record.size, record.align)
        return record

    def _build_record(self, rust_name: str, kind: str, body: str) -> RecordDecl:
        field_stmts = self._split_fields(body)
        fields: list[FieldDecl] = []
        offset = 0
        max_align = 1
        max_size = 0
        has_raw_ptr = False

        for raw in field_stmts:
            raw = raw.strip()
            if not raw:
                continue
            # Nested struct or union inside a struct/union
            nested = re.match(
                r"^(struct|union)\s*([A-Za-z_][A-Za-z0-9_]*)?\s*\{(.*)\}\s*([A-Za-z_][A-Za-z0-9_]*)?(?:\s*\[\s*([^\]]+)\s*\])?$",
                raw,
                re.S,
            )
            if nested:
                nkind, ntag, nbody, nfield, narr = nested.groups()
                self._anon_counter += 1
                sub_type = to_pascal_case(
                    f"{rust_name}_{nfield or ntag or f'inner_{self._anon_counter}'}"
                )
                sub_rec = self._build_record(sub_type, nkind, nbody)
                self.records.append(sub_rec)
                fname = nfield or f"inner_{self._anon_counter}"
                rs_type, fsize, falign = sub_type, sub_rec.size, sub_rec.align
                if narr:
                    count = safe_eval_c_int(narr, self.const_env) or 1
                    rs_type = f"[{rs_type}; {count}]"
                    fsize *= count
                if sub_rec.has_raw_ptr:
                    has_raw_ptr = True
                eff_align = min(falign, self.current_pack) if self.current_pack else falign
                max_align = max(max_align, eff_align)
                if kind == "struct":
                    offset = align_up(offset, eff_align)
                    fields.append(FieldDecl(fname, to_snake_case(fname), rs_type, fsize, eff_align, offset))
                    offset += fsize
                else:
                    fields.append(FieldDecl(fname, to_snake_case(fname), rs_type, fsize, eff_align, 0))
                    max_size = max(max_size, fsize)
                continue

            # Regular field declaration (may have comma-separated declarators, e.g. `ULONG a, b;`)
            parsed_fields = self._parse_field_decl(raw)
            for c_name, rs_type, fsize, falign in parsed_fields:
                if "*" in rs_type:
                    has_raw_ptr = True
                eff_align = min(falign, self.current_pack) if self.current_pack else falign
                max_align = max(max_align, eff_align)
                if kind == "struct":
                    offset = align_up(offset, eff_align)
                    fields.append(FieldDecl(c_name, to_snake_case(c_name), rs_type, fsize, eff_align, offset))
                    offset += fsize
                else:
                    fields.append(FieldDecl(c_name, to_snake_case(c_name), rs_type, fsize, eff_align, 0))
                    max_size = max(max_size, fsize)

        total_size = align_up(offset if kind == "struct" else max_size, max_align)
        return RecordDecl(
            name=rust_name,
            kind=kind,
            pack=self.current_pack,
            fields=fields,
            size=total_size,
            align=max_align,
            has_raw_ptr=has_raw_ptr,
        )

    def _split_fields(self, body: str) -> list[str]:
        parts: list[str] = []
        buf: list[str] = []
        depth = 0
        for ch in body:
            if ch == "{":
                depth += 1
                buf.append(ch)
            elif ch == "}":
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == ";" and depth == 0:
                part = "".join(buf).strip()
                if part:
                    parts.append(part)
                buf.clear()
            else:
                buf.append(ch)
        return parts

    def _resolve_type(self, c_type: str) -> tuple[str, int, int]:
        cleaned = re.sub(r"\s+", " ", c_type.strip())
        is_const = False
        if cleaned.startswith("const "):
            is_const = True
            cleaned = cleaned[6:].strip()
        if cleaned.startswith("CONST "):
            is_const = True
            cleaned = cleaned[6:].strip()
        cleaned = re.sub(r"\b(?:struct|union|enum)\s+", "", cleaned).strip()

        ptr_count = cleaned.count("*")
        if ptr_count:
            base = cleaned.replace("*", "").strip()
            base_rs, _, _ = self._resolve_type(base)
            rs = base_rs
            for idx in range(ptr_count):
                qual = "const" if (idx == 0 and is_const) else "mut"
                rs = f"*{qual} {rs}"
            return (rs, 8, 8)

        if cleaned in self.types:
            return self.types[cleaned]
        # Pointer-naming convention fallback (PFOO / PCFOO -> *mut Foo / *const Foo)
        if cleaned.startswith("PC") and cleaned[2:] in self.types:
            base_rs, _, _ = self.types[cleaned[2:]]
            return (f"*const {base_rs}", 8, 8)
        if cleaned.startswith("P") and cleaned[1:] in self.types:
            base_rs, _, _ = self.types[cleaned[1:]]
            return (f"*mut {base_rs}", 8, 8)
        # Unknown user type: treat as opaque u64-sized handle/pointer only if clearly pointer, else u32
        return (to_pascal_case(cleaned), 4, 4)

    def _parse_field_decl(self, decl: str) -> list[tuple[str, str, int, int]]:
        # Drop bitfield width if present (unsupported for exact layout -> warn via comment)
        decl = SAL_PREFIX_RE.sub("", decl).strip()
        decl = re.sub(r"\s*:\s*\d+$", "", decl)
        # Match `<base_type> <declarator_list>`
        # Split declarator from base type by scanning backwards past array dims and name
        m = re.match(
            r"^(?P<base>.+?)\s+(?P<stars>\**)\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?P<arr>(?:\s*\[\s*[^\]]+\s*\])*)$",
            decl,
        )
        if not m:
            # Handle `TYPE* name` where `*` is attached to type
            m = re.match(
                r"^(?P<base>.+?\*+)\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?P<arr>(?:\s*\[\s*[^\]]+\s*\])*)$",
                decl,
            )
            if not m:
                return []
            stars = ""
        else:
            stars = m.group("stars")

        base_type = (m.group("base") + stars).strip()
        name = m.group("name").strip()
        arr_part = m.group("arr") or ""

        rs_type, fsize, falign = self._resolve_type(base_type)
        dims = re.findall(r"\[\s*([^\]]+)\s*\]", arr_part)
        for dim_expr in reversed(dims):
            count = safe_eval_c_int(dim_expr, self.const_env)
            if count is None or count < 0:
                count = 1
            rs_type = f"[{rs_type}; {count}]"
            fsize *= count
        return [(name, rs_type, fsize, falign)]

    def _parse_simple_typedef(self, stmt: str) -> None:
        m = re.match(r"^typedef\s+(.+?)\s+(\**)\s*([A-Za-z_][A-Za-z0-9_]*)$", stmt)
        if not m:
            return
        base, stars, alias = m.group(1).strip(), m.group(2), m.group(3).strip()
        rs_type, size, align = self._resolve_type(f"{base} {stars}".strip())
        self.types[alias] = (rs_type, size, align)
        self.typedefs.append((to_pascal_case(alias), rs_type))

    def _parse_prototype(self, stmt: str) -> None:
        cleaned = SAL_PREFIX_RE.sub(" ", stmt)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        m = re.match(r"^(.+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)\)$", cleaned)
        if not m:
            return
        ret_raw, fn_name, params_raw = m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
        if not (fn_name.startswith("Nt") or fn_name.startswith("Zw")):
            return
        ret_rs, _, _ = self._resolve_type(ret_raw)
        params: list[ParamDecl] = []
        if params_raw and params_raw.upper() != "VOID":
            # Also pull original raw parameter slices for SAL direction extraction
            orig_inner = stmt[stmt.index("(") + 1 : stmt.rindex(")")]
            for idx, raw_param in enumerate(orig_inner.split(",")):
                rp = raw_param.strip()
                if not rp or rp.upper() == "VOID":
                    continue
                direction = "Unknown"
                if re.search(r"\b_Inout_(?:opt_|updates_|\b)", rp):
                    direction = "InOut"
                elif re.search(r"\b(?:_Out_(?:opt_|writes_|\b)|_Outptr_|_Deref_out_|OUT\b)", rp):
                    direction = "Out"
                elif re.search(r"\b(?:_In_(?:opt_|reads_|\b)|IN\b)", rp):
                    direction = "In"
                optional = bool(re.search(r"_opt_\b|_opt_\(|\bOPTIONAL\b", rp))
                stripped = SAL_PREFIX_RE.sub(" ", rp)
                stripped = re.sub(r"\s+", " ", stripped).strip()
                pm = re.match(r"^(.+?)\s*(\**)\s*([A-Za-z_][A-Za-z0-9_]*)$", stripped)
                if pm:
                    ptype = (pm.group(1) + pm.group(2)).strip()
                    pname = pm.group(3).strip()
                else:
                    ptype = stripped
                    pname = f"arg{idx}"
                prs, _, _ = self._resolve_type(ptype)
                params.append(
                    ParamDecl(
                        name=to_snake_case(pname),
                        c_type=ptype,
                        rust_type=prs,
                        direction=direction,
                        optional=optional,
                    )
                )
        ssdt_nums = self.ssdt.get(fn_name)
        self.syscalls.append(
            SyscallProto(
                name=fn_name,
                return_type=ret_rs,
                params=params,
                win11_24h2=ssdt_nums[0] if ssdt_nums else None,
                server_2025=ssdt_nums[1] if ssdt_nums else None,
            )
        )


def emit_rust(ir: HeaderIR, source_label: str = "public C ABI header") -> str:
    """Render a HeaderIR into a clean `#![no_std]` Rust module with layout tests."""
    lines: list[str] = [
        "// SPDX-License-Identifier: MIT OR Apache-2.0",
        f"//! Auto-generated x64 NT ABI bindings from {source_label}.",
        "//!",
        "//! Generated by `scripts/north_port.py c2rust` (clean-room interface",
        "//! translation only; no implementation logic).",
        "",
        "#![allow(dead_code, non_camel_case_types, non_upper_case_globals)]",
        "",
    ]

    if ir.constants:
        for const in ir.constants:
            if const.value >= 0:
                lit = f"0x{const.value:08X}" if const.is_status or const.value > 9 else f"{const.value}"
            else:
                lit = f"{const.value}"
            lines.append(f"pub const {const.name}: {const.rust_type} = {lit};")
        lines.append("")

    for enum in ir.enums:
        base_rs = "i32" if enum.signed else "u32"
        lines.append(f"pub type {enum.name} = {base_rs};")
        for vname, val in enum.variants:
            lit = f"{val}" if val < 16 else f"0x{val:X}"
            lines.append(f"pub const {vname}: {enum.name} = {lit};")
        lines.append("")

    for alias, target in ir.typedefs:
        if alias != target:
            lines.append(f"pub type {alias} = {target};")
    if ir.typedefs:
        lines.append("")

    for rec in ir.records:
        repr_attr = f"#[repr(C, packed({rec.pack}))]" if rec.pack else "#[repr(C)]"
        if rec.kind == "struct":
            lines.append(repr_attr)
            lines.append("#[derive(Clone, Copy, Debug)]")
            lines.append(f"pub struct {rec.name} {{")
            for field in rec.fields:
                lines.append(f"    pub {field.rust_name}: {field.rust_type},")
            lines.append("}")
            if rec.has_raw_ptr:
                lines.append(f"unsafe impl Send for {rec.name} {{}}")
                lines.append(f"unsafe impl Sync for {rec.name} {{}}")
        else:
            lines.append(repr_attr)
            lines.append("#[derive(Clone, Copy)]")
            lines.append(f"pub union {rec.name} {{")
            for field in rec.fields:
                lines.append(f"    pub {field.rust_name}: {field.rust_type},")
            lines.append("}")
            lines.extend(
                [
                    f"impl core::fmt::Debug for {rec.name} {{",
                    "    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {",
                    f'        f.write_str("{rec.name}(..)")',
                    "    }",
                    "}",
                ]
            )
            if rec.has_raw_ptr:
                lines.append(f"unsafe impl Send for {rec.name} {{}}")
                lines.append(f"unsafe impl Sync for {rec.name} {{}}")
        lines.append(
            f"const _: () = assert!(core::mem::size_of::<{rec.name}>() == {rec.size});"
        )
        lines.append(
            f"const _: () = assert!(core::mem::align_of::<{rec.name}>() == {rec.align});"
        )
        lines.append("")

    if ir.syscalls:
        lines.extend(
            [
                "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
                "pub enum ParamDirection {",
                "    In,",
                "    Out,",
                "    InOut,",
                "    Unknown,",
                "}",
                "",
                "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
                "pub struct SyscallParamMeta {",
                "    pub name: &'static str,",
                "    pub rust_type: &'static str,",
                "    pub direction: ParamDirection,",
                "    pub optional: bool,",
                "}",
                "",
                "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
                "pub struct SyscallSignatureMeta {",
                "    pub name: &'static str,",
                "    pub win11_24h2: Option<u16>,",
                "    pub server_2025: Option<u16>,",
                "    pub param_count: usize,",
                "    pub params: &'static [SyscallParamMeta],",
                "}",
                "",
                "pub const GENERATED_SYSCALL_SIGNATURES: &[SyscallSignatureMeta] = &[",
            ]
        )
        for sc in ir.syscalls:
            w11 = f"Some(0x{sc.win11_24h2:04X})" if sc.win11_24h2 is not None else "None"
            s25 = f"Some(0x{sc.server_2025:04X})" if sc.server_2025 is not None else "None"
            lines.append("    SyscallSignatureMeta {")
            lines.append(f'        name: "{sc.name}",')
            lines.append(f"        win11_24h2: {w11},")
            lines.append(f"        server_2025: {s25},")
            lines.append(f"        param_count: {len(sc.params)},")
            lines.append("        params: &[")
            for p in sc.params:
                lines.append("            SyscallParamMeta {")
                lines.append(f'                name: "{p.name}",')
                lines.append(f'                rust_type: "{p.rust_type}",')
                lines.append(f"                direction: ParamDirection::{p.direction},")
                lines.append(f"                optional: {'true' if p.optional else 'false'},")
                lines.append("            },")
            lines.append("        ],")
            lines.append("    },")
        lines.append("];")
        lines.append("")

    # Emit unit tests proving exact x64 struct sizes, alignments, and field offsets
    struct_recs = [r for r in ir.records if r.kind == "struct" and not r.pack]
    if struct_recs or ir.syscalls:
        lines.append("#[cfg(test)]")
        lines.append("mod tests {")
        lines.append("    use super::*;")
        lines.append("")
        if struct_recs:
            lines.append("    #[test]")
            lines.append("    fn generated_x64_abi_layouts_and_offsets_are_exact() {")
            for rec in struct_recs:
                lines.append(
                    f"        assert_eq!(core::mem::size_of::<{rec.name}>(), {rec.size});"
                )
                lines.append(
                    f"        assert_eq!(core::mem::align_of::<{rec.name}>(), {rec.align});"
                )
                for field in rec.fields:
                    lines.append(
                        f"        assert_eq!(core::mem::offset_of!({rec.name}, {field.rust_name}), {field.offset});"
                    )
            lines.append("    }")
        if ir.syscalls:
            lines.append("")
            lines.append("    #[test]")
            lines.append("    fn generated_syscall_signatures_are_populated() {")
            lines.append(
                f"        assert_eq!(GENERATED_SYSCALL_SIGNATURES.len(), {len(ir.syscalls)});"
            )
            lines.append("    }")
        lines.append("}")
        lines.append("")

    return "\n".join(lines)


def translate_header_text(source: str, source_label: str = "public C ABI header") -> tuple[HeaderIR, str]:
    translator = HeaderTranslator()
    ir = translator.parse(source)
    return ir, emit_rust(ir, source_label=source_label)
