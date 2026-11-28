"""Path-confined and bounded TFTP file storage for the HTTP management API."""

from __future__ import annotations

import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path


TFTP_ROOT = Path("/opt/gns3-ssh-proxy/tftp")
DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_FILES = 512
HARD_MAX_FILE_BYTES = 16 * 1024 * 1024  # Keep in sync with Nginx client_max_body_size.
HARD_MAX_FILES = 4096


def _read_limit(name: str, default: int, maximum: int) -> int:
    raw_value = os.getenv(name, str(default))
    try:
        value = int(raw_value, 10)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be a positive integer") from exc
    if value < 1 or value > maximum:
        raise RuntimeError(f"{name} must be between 1 and {maximum}")
    return value


MAX_TFTP_FILE_BYTES = _read_limit(
    "TFTP_MAX_FILE_BYTES", DEFAULT_MAX_FILE_BYTES, HARD_MAX_FILE_BYTES
)
MAX_TFTP_TOTAL_BYTES = _read_limit(
    "TFTP_MAX_TOTAL_BYTES", DEFAULT_MAX_TOTAL_BYTES, 16 * 1024 * 1024 * 1024
)
MAX_TFTP_FILES = _read_limit("TFTP_MAX_FILES", DEFAULT_MAX_FILES, HARD_MAX_FILES)
if MAX_TFTP_TOTAL_BYTES < MAX_TFTP_FILE_BYTES:
    raise RuntimeError("TFTP_MAX_TOTAL_BYTES cannot be smaller than TFTP_MAX_FILE_BYTES")


_FILENAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
_ROOT_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_FILE_READ_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_NONBLOCK", 0)
)


class TFTPStorageLimitError(Exception):
    """The directory inventory is too large to inspect safely."""


def validate_tftp_filename(filename: str) -> str:
    """Accept one conservative ASCII basename, never a path or hidden entry."""
    if (
        not isinstance(filename, str)
        or not _FILENAME_RE.fullmatch(filename)
        or filename in {".", ".."}
        or ".." in filename
    ):
        raise ValueError("filename must be a safe ASCII basename of at most 128 characters")
    return filename


def open_tftp_root() -> int:
    """Open the configured root without following its final path component."""
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise RuntimeError("This platform lacks required no-follow directory open flags")
    root_fd = os.open(str(TFTP_ROOT), _ROOT_FLAGS | getattr(os, "O_CLOEXEC", 0))
    if not stat.S_ISDIR(os.fstat(root_fd).st_mode):
        os.close(root_fd)
        raise RuntimeError("TFTP storage root is not a directory")
    return root_fd


def stat_tftp_entry(root_fd: int, filename: str) -> os.stat_result | None:
    """Stat one entry relative to the opened root without following symlinks."""
    filename = validate_tftp_filename(filename)
    try:
        return os.stat(filename, dir_fd=root_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def open_tftp_file(root_fd: int, filename: str) -> tuple[int, os.stat_result]:
    """Open an existing regular file relative to the root, without symlinks."""
    filename = validate_tftp_filename(filename)
    file_fd = os.open(filename, _FILE_READ_FLAGS, dir_fd=root_fd)
    try:
        file_stat = os.fstat(file_fd)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ValueError("TFTP entries must be regular files")
        return file_fd, file_stat
    except BaseException:
        os.close(file_fd)
        raise


def scan_tftp_inventory(root_fd: int) -> tuple[list[dict[str, object]], int, int]:
    """Return safe regular files and bounded counts/bytes from one directory."""
    files: list[dict[str, object]] = []
    total_bytes = 0
    regular_file_count = 0
    entries_seen = 0

    with os.scandir(root_fd) as entries:
        for entry in entries:
            entries_seen += 1
            if entries_seen > MAX_TFTP_FILES:
                raise TFTPStorageLimitError("TFTP directory exceeds its configured entry limit")
            try:
                item_stat = os.stat(entry.name, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                # A concurrent filesystem change is not a reliable inventory row.
                continue
            if not stat.S_ISREG(item_stat.st_mode):
                continue

            regular_file_count += 1
            total_bytes += item_stat.st_size
            try:
                safe_name = validate_tftp_filename(entry.name)
            except ValueError:
                # Count unsafe legacy entries toward limits, but never expose them.
                continue

            files.append(
                {
                    "filename": safe_name,
                    "size": item_stat.st_size,
                    "modified": datetime.fromtimestamp(
                        item_stat.st_mtime, tz=timezone.utc
                    ).isoformat(),
                    "is_dir": False,
                }
            )

    files.sort(key=lambda item: str(item["filename"]))
    return files, regular_file_count, total_bytes
