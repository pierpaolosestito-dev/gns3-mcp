"""Read bounded secret files from an externally managed mount."""

from __future__ import annotations

import os
import re
import stat
from typing import BinaryIO


MOUNTED_SECRET_DIRECTORY_ENV = "GNS3_MCP_GUEST_SECRET_DIR"
MAX_MOUNTED_SECRET_FILE_BYTES = 64 * 1024
_SECRET_REFERENCE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class MountedSecretFileError(RuntimeError):
    """Safe-to-report failure while opening or reading a mounted secret."""


def is_valid_secret_reference(value: object) -> bool:
    """Accept only one safe basename, never a path."""
    return isinstance(value, str) and _SECRET_REFERENCE_PATTERN.fullmatch(value) is not None


def _is_reparse_point(info: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(info, "st_file_attributes", 0) & reparse_flag)


def _open_secret_file(root: str, secret_ref: str) -> int:
    read_only = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)

    # On POSIX, open the root and file by descriptor and reject symlinks.
    if os.name == "posix" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"):
        root_fd = os.open(
            root,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            return os.open(secret_ref, read_only | os.O_NOFOLLOW, dir_fd=root_fd)
        finally:
            os.close(root_fd)

    # Windows lacks openat/O_NOFOLLOW; reject reparse points and compare the
    # opened file with the lstat result. The configured root must be trusted.
    root_info = os.lstat(root)
    if not stat.S_ISDIR(root_info.st_mode) or _is_reparse_point(root_info):
        raise OSError("invalid secret root")
    path = os.path.join(root, secret_ref)
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or _is_reparse_point(before):
        raise OSError("invalid secret file")
    fd = os.open(path, read_only | getattr(os, "O_NOFOLLOW", 0))
    try:
        after = os.fstat(fd)
        if (
            not stat.S_ISREG(after.st_mode)
            or _is_reparse_point(after)
            or before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
        ):
            raise OSError("secret file changed during open")
        return fd
    except Exception:
        os.close(fd)
        raise


def _read_bounded(file_obj: BinaryIO, max_bytes: int) -> bytes:
    value = bytearray()
    while len(value) <= max_bytes:
        chunk = file_obj.read(min(4096, max_bytes + 1 - len(value)))
        if not chunk:
            break
        value.extend(chunk)
    if not value or len(value) > max_bytes:
        raise MountedSecretFileError("Mounted secret file is unavailable or invalid.")
    return bytes(value)


def _same_file_state(before: os.stat_result, after: os.stat_result) -> bool:
    return (
        before.st_dev == after.st_dev
        and before.st_ino == after.st_ino
        and before.st_size == after.st_size
        and before.st_mtime_ns == after.st_mtime_ns
        and before.st_ctime_ns == after.st_ctime_ns
    )


def read_mounted_secret_file(secret_ref: str, *, max_bytes: int) -> bytes:
    """Read one stable, regular secret file with a strict byte ceiling."""
    if not is_valid_secret_reference(secret_ref):
        raise MountedSecretFileError("Mounted secret reference is invalid.")
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_MOUNTED_SECRET_FILE_BYTES:
        raise MountedSecretFileError("Mounted secret file limit is invalid.")

    root_value = os.getenv(MOUNTED_SECRET_DIRECTORY_ENV, "")
    if not root_value or any(ord(char) < 32 for char in root_value):
        raise MountedSecretFileError("Mounted secret provider is unavailable.")

    try:
        root = os.path.abspath(root_value)
        descriptor = _open_secret_file(root, secret_ref)
        with os.fdopen(descriptor, "rb") as secret_file:
            before = os.fstat(secret_file.fileno())
            if not stat.S_ISREG(before.st_mode) or _is_reparse_point(before):
                raise MountedSecretFileError("Mounted secret file is unavailable or invalid.")
            value = _read_bounded(secret_file, max_bytes)
            after = os.fstat(secret_file.fileno())
            if not _same_file_state(before, after) or len(value) != after.st_size:
                raise MountedSecretFileError("Mounted secret file changed while being read.")
    except MountedSecretFileError:
        raise
    except (OSError, ValueError):
        raise MountedSecretFileError("Mounted secret file is unavailable or invalid.") from None

    return value
