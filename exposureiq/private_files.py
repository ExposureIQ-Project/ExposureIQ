"""Portable checks for private user files (POSIX modes, Windows ACLs).

Preferences and caches may hold API keys. The check is deliberately
best-effort on Windows: Python's ``st_mode`` does not describe ACLs there, so
we ask the OS whether broad groups can read the file. Anything unexpected
fails closed.
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

_BROAD_SIDS = ("S-1-1-0", "S-1-5-32-545")  # Everyone, BUILTIN\Users
_GENERIC_READ = 0x80000000
_FILE_GENERIC_READ = 0x120089
_FILE_ALL_ACCESS = 0x001F01FF


def _windows_api():
    """Load Windows DLLs with explicit signatures for 64-bit handle safety."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    # Without argtypes/restype ctypes passes pointers as 32-bit ints. On 64-bit
    # Windows that truncates HANDLEs such as GetCurrentProcess()'s -1 pseudo
    # handle, and OpenProcessToken silently fails.
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.restype = wintypes.HANDLE
    kernel32.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
    ]
    kernel32.OpenProcessToken.restype = wintypes.BOOL

    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.ConvertStringSidToSidW.argtypes = [
        wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    return ctypes, wintypes, kernel32, advapi32


def _windows_dacl_allows_read(path: Path) -> bool:
    """True when a broad SID has read rights, or when the ACL cannot be read."""
    ctypes, wintypes, kernel32, advapi32 = _windows_api()

    class Trustee(ctypes.Structure):
        _fields_ = [
            ("MultipleTrustee", ctypes.c_void_p),
            ("MultipleTrusteeOperation", ctypes.c_int),
            ("TrusteeForm", ctypes.c_int),
            ("TrusteeType", ctypes.c_int),
            ("ptstrName", ctypes.c_void_p),
        ]

    advapi32.GetEffectiveRightsFromAclW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(Trustee), ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetEffectiveRightsFromAclW.restype = wintypes.DWORD

    security_descriptor = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    result = advapi32.GetNamedSecurityInfoW(
        str(path), 1, 4, None, None, ctypes.byref(dacl), None, ctypes.byref(security_descriptor)
    )
    if result != 0:
        kernel32.LocalFree(security_descriptor)
        return True
    try:
        for sid_text in _BROAD_SIDS:
            sid = ctypes.c_void_p()
            if advapi32.ConvertStringSidToSidW(sid_text, ctypes.byref(sid)) == 0:
                return True
            try:
                trustee = Trustee(None, 0, 0, 0, sid)
                rights = wintypes.DWORD()
                if advapi32.GetEffectiveRightsFromAclW(dacl, ctypes.byref(trustee), ctypes.byref(rights)) != 0:
                    return True
                if rights.value & (_GENERIC_READ | _FILE_GENERIC_READ | _FILE_ALL_ACCESS):
                    return True
            finally:
                kernel32.LocalFree(sid)
    finally:
        kernel32.LocalFree(security_descriptor)
    return False


def _current_user_sid() -> str:
    """Return the current Windows user SID without external dependencies."""
    ctypes, wintypes, kernel32, advapi32 = _windows_api()

    class SidAndAttributes(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class TokenUser(ctypes.Structure):
        _fields_ = [("User", SidAndAttributes)]

    token = wintypes.HANDLE()
    process = ctypes.c_void_p(kernel32.GetCurrentProcess())
    if not advapi32.OpenProcessToken(process, 0x0008, ctypes.byref(token)):
        raise OSError("Could not open the current Windows token")
    try:
        length = wintypes.DWORD()
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(length))
        buffer = ctypes.create_string_buffer(length.value)
        if not advapi32.GetTokenInformation(token, 1, buffer, length.value, ctypes.byref(length)):
            raise OSError("Could not read the current Windows user")
        sid = ctypes.cast(ctypes.cast(buffer, ctypes.c_void_p), ctypes.POINTER(TokenUser)).contents.User.Sid
        text = ctypes.c_wchar_p()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise OSError("Could not convert the current Windows user SID")
        try:
            return text.value or ""
        finally:
            kernel32.LocalFree(ctypes.cast(text, ctypes.c_void_p))
    finally:
        kernel32.CloseHandle(token)


def make_private(path: Path) -> None:
    """Remove inherited access and leave only the current user (best effort).

    POSIX uses ordinary modes. Windows needs an ACL: chmod only changes the
    read-only attribute and would leave user preferences readable by others.
    """
    path = Path(path)
    if os.name != "nt":
        path.chmod(0o700 if path.is_dir() else 0o600)
        return
    sid = _current_user_sid()
    if not sid:
        raise OSError("Could not identify the current Windows user")
    result = subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r", f"*{sid}:(F)"],
        capture_output=True, text=True, check=False, timeout=30,
    )
    if result.returncode != 0:
        raise OSError("Could not restrict the file to the current Windows user")


def is_private(path: Path) -> bool:
    """A file and its parent directory are private enough for a key or cache."""
    try:
        path = Path(path)
        info = path.stat()
        directory = stat.S_ISDIR(info.st_mode)
        if path.is_symlink() or path.parent.is_symlink():
            return False
        if directory:
            # A private directory is safe on its own; its parent only has to
            # be traversable, not private (pytest tmp_path is world-searchable).
            if os.name == "posix":
                return not info.st_mode & 0o077
            if os.name == "nt":
                return not _windows_dacl_allows_read(path)
            return False
        if not stat.S_ISREG(info.st_mode) or path.parent.is_symlink():
            return False
        parent_info = path.parent.stat()
        if not stat.S_ISDIR(parent_info.st_mode):
            return False
        if os.name == "posix":
            return not (info.st_mode & 0o077) and not (parent_info.st_mode & 0o077)
        if os.name == "nt":
            return not _windows_dacl_allows_read(path) and not _windows_dacl_allows_read(path.parent)
        return False
    except (OSError, ValueError):
        return False
