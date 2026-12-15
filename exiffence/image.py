"""Format detection and file I/O shared by the inspect and strip commands."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from .errors import ExiffenceError
from .jpeg import SOI
from .jpeg import analyze as analyze_jpeg
from .jpeg import strip as strip_jpeg
from .model import Inspection, StripPlan
from .png import SIGNATURE as PNG_SIGNATURE
from .png import analyze as analyze_png
from .png import strip as strip_png

MAX_FILE_BYTES = 256 * 1024 * 1024


def detect_format(data: bytes) -> str:
    if data.startswith(SOI):
        return "jpeg"
    if data.startswith(PNG_SIGNATURE):
        return "png"
    raise ExiffenceError("unsupported format: expected JPEG or PNG")


def inspect_bytes(data: bytes, path: str) -> Inspection:
    media_format = detect_format(data)
    if media_format == "jpeg":
        return analyze_jpeg(data, path)
    return analyze_png(data, path)


def strip_bytes(data: bytes) -> StripPlan:
    media_format = detect_format(data)
    if media_format == "jpeg":
        return strip_jpeg(data)
    return strip_png(data)


def read_file(path: Path) -> bytes:
    """Read a regular file up to MAX_FILE_BYTES, turning OS errors into clean messages."""
    try:
        handle = open(str(path), "rb")
    except FileNotFoundError:
        raise ExiffenceError("no such file") from None
    except IsADirectoryError:
        raise ExiffenceError("is a directory") from None
    except PermissionError:
        raise ExiffenceError("permission denied") from None
    except OSError as exc:
        raise ExiffenceError(exc.strerror or str(exc)) from None
    with handle:
        try:
            info = os.fstat(handle.fileno())
        except OSError as exc:
            raise ExiffenceError(exc.strerror or str(exc)) from None
        if not stat.S_ISREG(info.st_mode):
            raise ExiffenceError("not a regular file")
        if info.st_size > MAX_FILE_BYTES:
            raise ExiffenceError("file is larger than 256 MiB limit")
        try:
            data = handle.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            raise ExiffenceError(exc.strerror or str(exc)) from None
    if len(data) > MAX_FILE_BYTES:
        raise ExiffenceError("file is larger than 256 MiB limit")
    return data


def file_mode(path: Path) -> int:
    """Permission bits of a file, or a conservative default when they cannot be read."""
    try:
        return stat.S_IMODE(os.stat(str(path)).st_mode)
    except OSError:
        return 0o644
