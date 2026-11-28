"""Read externally managed guest credentials from a mounted secret directory."""

from __future__ import annotations

import os
import re
import stat
from typing import BinaryIO


GUEST_SECRET_DIRECTORY_ENV = "GNS3_MCP_GUEST_SECRET_DIR"
MAX_GUEST_SECRET_BYTES = 4096
_SECRET_REFERENCE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class GuestSecretProviderError(RuntimeError):
    """A safe-to-report failure while resolving a configured guest secret."""


def is_valid_guest_secret_ref(value: object) -> bool:
    """Return whether value is a single safe secret name, never a path."""
    return isinstance(value, str) and _SECRET_REFERENCE_PATTERN.fullmatch(value) is not None


def _is_reparse_point(info: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(info, "st_file_attributes", 0) & reparse_flag)


def _open_secret_file(root: str, secret_ref: str) -> int:
    read_only = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)

    # On POSIX, open the configured root and secret by descriptor so neither a
    # symlinked root nor a symlinked secret can redirect the read.
    if os.name == "posix" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"):
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        try:
            return os.open(secret_ref, read_only | os.O_NOFOLLOW, dir_fd=root_fd)
        finally:
            os.close(root_fd)

    # Windows does not expose openat/O_NOFOLLOW. Reject reparse points and
    # compare the opened file with the lstat result; the configured directory
    # must be writable only by the external secret provider/operator.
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


def _read_bounded(file_obj: BinaryIO) -> bytes:
    value = bytearray()
    while len(value) <= MAX_GUEST_SECRET_BYTES:
        chunk = file_obj.read(min(1024, MAX_GUEST_SECRET_BYTES + 1 - len(value)))
        if not chunk:
            break
        value.extend(chunk)
    if not value or len(value) > MAX_GUEST_SECRET_BYTES:
        raise GuestSecretProviderError("Guest secret is unavailable or invalid.")
    return bytes(value)


def resolve_guest_secret(secret_ref: str) -> str:
    """Read one UTF-8 secret from the configured external read-only mount.

    The caller receives only a generic error; paths, references and secret
    contents are deliberately excluded from exceptions and diagnostics.
    """
    if not is_valid_guest_secret_ref(secret_ref):
        raise GuestSecretProviderError("Guest secret reference is invalid.")

    root_value = os.getenv(GUEST_SECRET_DIRECTORY_ENV, "")
    if not root_value or any(ord(char) < 32 for char in root_value):
        raise GuestSecretProviderError("Guest secret provider is unavailable.")

    try:
        root = os.path.abspath(root_value)
        descriptor = _open_secret_file(root, secret_ref)
        with os.fdopen(descriptor, "rb") as secret_file:
            value = _read_bounded(secret_file).decode("utf-8", errors="strict")
    except GuestSecretProviderError:
        raise
    except (OSError, UnicodeDecodeError, ValueError):
        raise GuestSecretProviderError("Guest secret is unavailable or invalid.") from None

    if not value or any(char in value for char in ("\x00", "\r", "\n")):
        raise GuestSecretProviderError("Guest secret is unavailable or invalid.")
    return value
