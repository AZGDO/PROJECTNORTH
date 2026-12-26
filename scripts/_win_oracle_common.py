#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Shared Windows ctypes ABI structs and helpers for `north_auto_oracle*.py`.

Consolidates the duplicated NT structure definitions (`UNICODE_STRING`,
`OBJECT_ATTRIBUTES`, `LARGE_INTEGER`, `IO_STATUS_BLOCK`, `RTL_OSVERSIONINFOW`)
and helper functions shared across `north_auto_oracle.py` (query matrix),
`north_auto_oracle_v2.py` (set/sync/query matrix), and `north_auto_oracle_v3.py`
(create/open matrix).
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import sys


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", wintypes.LPWSTR),
    ]


class OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG),
        ("RootDirectory", wintypes.HANDLE),
        ("ObjectName", ctypes.POINTER(UNICODE_STRING)),
        ("Attributes", wintypes.ULONG),
        ("SecurityDescriptor", ctypes.c_void_p),
        ("SecurityQualityOfService", ctypes.c_void_p),
    ]


class LARGE_INTEGER(ctypes.Structure):
    _fields_ = [("QuadPart", ctypes.c_int64)]


class IO_STATUS_BLOCK(ctypes.Structure):
    _fields_ = [
        ("Status", wintypes.ULONG),
        ("Reserved", ctypes.c_ulong),
        ("Information", ctypes.c_size_t),
    ]


class RTL_OSVERSIONINFOW(ctypes.Structure):
    _fields_ = [
        ("dwOSVersionInfoSize", wintypes.ULONG),
        ("dwMajorVersion", wintypes.ULONG),
        ("dwMinorVersion", wintypes.ULONG),
        ("dwBuildNumber", wintypes.ULONG),
        ("dwPlatformId", wintypes.ULONG),
        ("szCSDVersion", wintypes.WCHAR * 128),
    ]


def u32_hex(val: int) -> str:
    return f"0x{val & 0xFFFF_FFFF:08x}"


def make_unicode_string(text: str) -> tuple[UNICODE_STRING, ctypes.Array]:
    buf = ctypes.create_unicode_buffer(text)
    byte_len = len(text) * 2
    us = UNICODE_STRING(byte_len, byte_len + 2, ctypes.cast(buf, wintypes.LPWSTR))
    return us, buf


def make_object_attributes(
    us: UNICODE_STRING | None = None,
    root: int | None = None,
    attrs: int = 0,
) -> OBJECT_ATTRIBUTES:
    oa = OBJECT_ATTRIBUTES()
    oa.Length = ctypes.sizeof(OBJECT_ATTRIBUTES)
    oa.RootDirectory = root
    oa.ObjectName = ctypes.pointer(us) if us is not None else None
    oa.Attributes = attrs
    return oa


def get_windows_version(ntdll: ctypes.WinDLL) -> dict[str, object]:
    info = RTL_OSVERSIONINFOW()
    info.dwOSVersionInfoSize = ctypes.sizeof(info)
    ntdll.RtlGetVersion.argtypes = [ctypes.POINTER(RTL_OSVERSIONINFOW)]
    ntdll.RtlGetVersion.restype = wintypes.LONG
    if ntdll.RtlGetVersion(ctypes.byref(info)) == 0:
        return {
            "major": int(info.dwMajorVersion),
            "minor": int(info.dwMinorVersion),
            "build": int(info.dwBuildNumber),
            "string": f"{info.dwMajorVersion}.{info.dwMinorVersion}.{info.dwBuildNumber}",
        }
    v = sys.getwindowsversion()
    return {
        "major": v.major,
        "minor": v.minor,
        "build": v.build,
        "string": f"{v.major}.{v.minor}.{v.build}",
    }
