"""Descriptor-relative, no-symlink reads of bounded saved JSON files."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from exposureiq import storage
from exposureiq.history import confined_scan_path

MAX_SCAN_BYTES = 8_000_000


class ViewerError(ValueError):
    """Only fixed messages may cross the HTTP boundary."""


def _secure_open_supported() -> bool:
    """Can this platform confine a read to the selected results directory?

    POSIX uses directory-relative open with O_NOFOLLOW. Windows rejects
    reparse points (its symlinks/junctions) on every path component instead.
    Both paths fail closed when the check cannot be made.
    """
    if os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"):
        return True
    return os.name == "nt" and hasattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT")


def _reparse_point(info) -> bool:
    attributes = getattr(info, "st_file_attributes", 0)
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _read_windows(root: Path, relative: Path):
    """Best-effort no-follow read for Windows, where dir_fd is unavailable."""
    current = root
    if root.is_symlink() or _reparse_point(root.lstat()):
        raise ViewerError("The results root must not be a symlink.")
    for part in relative.parts[:-1]:
        current = current / part
        info = current.lstat()
        if not stat.S_ISDIR(info.st_mode) or _reparse_point(info):
            raise ViewerError("Saved scan is unreadable, invalid or outside the selected results root.")
    target = current / relative.name
    info = target.lstat()
    if _reparse_point(info) or not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SCAN_BYTES:
        raise ViewerError("Saved scan is not a regular file or exceeds the web size limit.")
    with target.open("rb") as handle:
        opened = os.fstat(handle.fileno())
        if not stat.S_ISREG(opened.st_mode) or opened.st_size > MAX_SCAN_BYTES:
            raise ViewerError("Saved scan is not a regular file or exceeds the web size limit.")
        raw = handle.read(MAX_SCAN_BYTES + 1)
    return raw


def read_scan(path, results_dir, *, with_size=False):
    """Open each component relative to a trusted root, never follow symlinks.

    A local process replacing a directory between checking and opening cannot
    redirect this read outside the selected root on POSIX. Windows checks every
    component for reparse points and rechecks the opened descriptor. Unsupported
    platforms fail closed; the normal TUI and offline reports remain available.
    """
    directory_fd = file_fd = None
    try:
        if not _secure_open_supported():
            raise ViewerError("Secure web file reads are unavailable on this platform; use the TUI or offline reports.")
        root = Path(results_dir).absolute()
        if root.is_symlink():
            raise ViewerError("The results root must not be a symlink.")
        safe = confined_scan_path(path, root)
        relative = safe.relative_to(root)
        if os.name == "nt":
            raw = _read_windows(root, relative)
        else:
            directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            directory_fd = os.open(root, directory_flags)
            for part in relative.parts[:-1]:
                next_fd = os.open(part, directory_flags, dir_fd=directory_fd)
                os.close(directory_fd)
                directory_fd = next_fd
            file_fd = os.open(relative.name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=directory_fd)
            info = os.fstat(file_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SCAN_BYTES:
                raise ViewerError("Saved scan is not a regular file or exceeds the web size limit.")
            with os.fdopen(file_fd, "rb") as handle:
                file_fd = None
                raw = handle.read(MAX_SCAN_BYTES + 1)
        if len(raw) > MAX_SCAN_BYTES:
            raise ViewerError("Saved scan exceeds the web size limit.")
        scan = json.loads(raw)
        storage._validate_scan(scan)
        return (scan, len(raw)) if with_size else scan
    except ViewerError:
        raise
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, RecursionError):
        raise ViewerError("Saved scan is unreadable, invalid or outside the selected results root.") from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if directory_fd is not None:
            os.close(directory_fd)
