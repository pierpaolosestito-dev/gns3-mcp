"""Bounded, read-only inspection of local GNS3 project archives."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import posixpath
import stat
import struct
import tempfile
import threading
import time
import unicodedata
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO
from uuid import UUID

import zstandard
from error_utils import create_error_response, redacted_exception_summary
from models import ErrorCode

_DEFAULT_MAX_ARCHIVE_BYTES = 20 * 1024**3
_DEFAULT_MAX_MEMBER_BYTES = 40 * 1024**3
_DEFAULT_MAX_TOTAL_BYTES = 40 * 1024**3
_DEFAULT_MAX_ENTRIES = 20_000
_DEFAULT_TIMEOUT_SECONDS = 1_800.0
_MAX_CENTRAL_DIRECTORY_BYTES = 64 * 1024**2
_MAX_OUTPUT_BYTES = 2 * 1024**2
_MAX_PROJECT_FILE_BYTES = 4 * 1024**2
_MAX_ZIP_COMMENT_BYTES = 65_535
_MAX_ZIP64_RECORD_BYTES = 65_536
_MAX_PATH_BYTES = 4_096
_MAX_MEMBER_NAME_CHARS = 1_024
_MAX_LISTED_MEMBERS = 1_000
_MAX_SYMLINK_TARGET_BYTES = 4_096
_MAX_COMPRESSION_RATIO = 10_000
_CHUNK_BYTES = 64 * 1024
_MAX_ZSTD_WINDOW_KIB = 64 * 1024
_MAX_TOPOLOGY_RECORDS = 20_000
_MAX_DEPENDENCY_REFERENCES = 1_000
_MAX_NESTED_SNAPSHOT_ARCHIVES = 100

_EOCD = struct.Struct("<4s4H2LH")
_ZIP64_LOCATOR = struct.Struct("<4sLQL")
_ZIP64_EOCD = struct.Struct("<4sQ2H2L4Q")
_CENTRAL_HEADER = struct.Struct("<4s6H3I5H2I")
_LOCAL_HEADER = struct.Struct("<4s5H3I2H")
_ZIP64_EXTRA = 0x0001
_METHODS = {
    zipfile.ZIP_STORED,
    zipfile.ZIP_DEFLATED,
    zipfile.ZIP_BZIP2,
    zipfile.ZIP_LZMA,
    93,  # ZIP Zstandard, emitted by GNS3 v3.1.0a7 by default.
}
_SCAN_LOCK = threading.BoundedSemaphore(1)


class _ArchiveFailure(Exception):
    def __init__(self, message: str, code: ErrorCode = ErrorCode.INVALID_PARAMETER) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class _Limits:
    allowed_roots: tuple[Path, ...]
    allowed_dirs_env: str
    max_archive_bytes: int
    max_member_bytes: int
    max_total_bytes: int
    max_entries: int
    timeout_seconds: float


@dataclass(frozen=True)
class _Member:
    name: str
    raw_name: bytes
    flags: int
    method: int
    crc32: int
    compressed_size: int
    uncompressed_size: int
    local_header_offset: int
    is_directory: bool
    is_symlink: bool


def _positive_int_env(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError("Archive limit configuration is invalid") from exc
    if not minimum <= value <= maximum:
        raise ValueError("Archive limit configuration is out of range")
    return value


def _load_limits(allowed_dirs_env: str = "GNS3_PROJECT_ARCHIVE_ALLOWED_DIRS") -> _Limits:
    roots_value = os.getenv(allowed_dirs_env, "")
    if not roots_value.strip():
        raise PermissionError(f"{allowed_dirs_env} is not configured")
    roots: list[Path] = []
    for raw_root in roots_value.split(os.pathsep):
        if not raw_root.strip():
            continue
        root = Path(raw_root.strip()).expanduser().resolve(strict=True)
        if not root.is_dir():
            raise ValueError("A configured project archive directory is invalid")
        roots.append(root)
    if not roots:
        raise PermissionError(f"{allowed_dirs_env} is not configured")
    try:
        timeout = float(os.getenv("GNS3_PROJECT_ARCHIVE_TIMEOUT", str(_DEFAULT_TIMEOUT_SECONDS)))
    except ValueError as exc:
        raise ValueError("Archive timeout configuration is invalid") from exc
    if not 5 <= timeout <= 7_200:
        raise ValueError("Archive timeout configuration is out of range")
    return _Limits(
        allowed_roots=tuple(roots),
        allowed_dirs_env=allowed_dirs_env,
        max_archive_bytes=_positive_int_env(
            "GNS3_PROJECT_ARCHIVE_MAX_BYTES", _DEFAULT_MAX_ARCHIVE_BYTES, 1_048_576, 100 * 1024**3
        ),
        max_member_bytes=_positive_int_env(
            "GNS3_PROJECT_ARCHIVE_MAX_MEMBER_BYTES",
            _DEFAULT_MAX_MEMBER_BYTES,
            1_048_576,
            1_024 * 1024**3,
        ),
        max_total_bytes=_positive_int_env(
            "GNS3_PROJECT_ARCHIVE_MAX_UNCOMPRESSED_BYTES",
            _DEFAULT_MAX_TOTAL_BYTES,
            1_048_576,
            1_024 * 1024**3,
        ),
        max_entries=_positive_int_env(
            "GNS3_PROJECT_ARCHIVE_MAX_ENTRIES", _DEFAULT_MAX_ENTRIES, 1, 100_000
        ),
        timeout_seconds=timeout,
    )


def _check_running(deadline: float, stop: threading.Event) -> None:
    if stop.is_set():
        raise _ArchiveFailure("Archive inspection was cancelled", ErrorCode.TIMEOUT)
    if time.monotonic() > deadline:
        raise _ArchiveFailure(
            "Archive inspection exceeded its configured deadline", ErrorCode.TIMEOUT
        )


def _open_allowed_file(file_path: str, limits: _Limits) -> tuple[Path, BinaryIO, os.stat_result]:
    if not isinstance(file_path, str) or not file_path or len(file_path) > _MAX_PATH_BYTES:
        raise ValueError("file_path must name one local archive")
    candidate = Path(file_path).expanduser().resolve(strict=True)
    if not any(candidate.is_relative_to(root) for root in limits.allowed_roots):
        raise PermissionError(f"The archive is outside {limits.allowed_dirs_env}")
    if candidate.suffix.lower() != ".gns3project":
        raise ValueError("The selected file must have a .gns3project extension")
    handle = candidate.open("rb")
    try:
        opened_target = Path(handle.name).resolve(strict=True)
        if not any(opened_target.is_relative_to(root) for root in limits.allowed_roots):
            raise PermissionError(f"The opened archive is outside {limits.allowed_dirs_env}")
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("The selected archive is not a regular file")
        if info.st_size <= 0:
            raise ValueError("The selected archive is empty")
        if info.st_size > limits.max_archive_bytes:
            raise ValueError("The archive exceeds GNS3_PROJECT_ARCHIVE_MAX_BYTES")
        return candidate, handle, info
    except BaseException:
        handle.close()
        raise


def _same_file_state(before: os.stat_result, after: os.stat_result) -> bool:
    return (
        before.st_dev == after.st_dev
        and before.st_ino == after.st_ino
        and before.st_size == after.st_size
        and before.st_mtime_ns == after.st_mtime_ns
    )


def _hash_archive(
    handle: BinaryIO, expected_size: int, deadline: float, stop: threading.Event
) -> str:
    handle.seek(0)
    digest = hashlib.sha256()
    total = 0
    while True:
        _check_running(deadline, stop)
        chunk = handle.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > expected_size:
            raise _ArchiveFailure("The archive changed while it was being inspected")
        digest.update(chunk)
    if total != expected_size:
        raise _ArchiveFailure("The archive changed while it was being inspected")
    return digest.hexdigest()


def _find_eocd(handle: BinaryIO, file_size: int) -> tuple[int, tuple[int, ...]]:
    tail_size = min(file_size, _EOCD.size + _MAX_ZIP_COMMENT_BYTES)
    handle.seek(file_size - tail_size)
    tail = handle.read(tail_size)
    search_at = len(tail)
    while True:
        index = tail.rfind(b"PK\x05\x06", 0, search_at)
        if index < 0:
            break
        if index + _EOCD.size <= len(tail):
            fields = _EOCD.unpack_from(tail, index)
            comment_length = fields[-1]
            if index + _EOCD.size + comment_length == len(tail):
                return file_size - tail_size + index, fields
        search_at = index
    raise _ArchiveFailure("The file is not a structurally valid ZIP archive")


def _zip64_values(
    handle: BinaryIO, eocd_offset: int, file_size: int
) -> tuple[int, int, int, int] | None:
    locator_offset = eocd_offset - _ZIP64_LOCATOR.size
    if locator_offset < 0:
        return None
    handle.seek(locator_offset)
    locator_data = handle.read(_ZIP64_LOCATOR.size)
    if len(locator_data) != _ZIP64_LOCATOR.size or locator_data[:4] != b"PK\x06\x07":
        return None
    _, disk_number, record_offset, disk_count = _ZIP64_LOCATOR.unpack(locator_data)
    if disk_number != 0 or disk_count != 1 or record_offset + _ZIP64_EOCD.size > locator_offset:
        raise _ArchiveFailure("Multi-disk or malformed ZIP64 archives are not supported")
    handle.seek(record_offset)
    fixed = handle.read(_ZIP64_EOCD.size)
    if len(fixed) != _ZIP64_EOCD.size or fixed[:4] != b"PK\x06\x06":
        raise _ArchiveFailure("The ZIP64 end record is malformed")
    values = _ZIP64_EOCD.unpack(fixed)
    record_size = values[1]
    if record_size < 44 or record_size > _MAX_ZIP64_RECORD_BYTES:
        raise _ArchiveFailure("The ZIP64 end record exceeds its configured structural limit")
    if (
        record_offset + 12 + record_size != locator_offset
        or record_offset + 12 + record_size > file_size
    ):
        raise _ArchiveFailure("The ZIP64 end record has an invalid boundary")
    _, _, _, _, disk, cd_disk, entries_disk, entries_total, cd_size, cd_offset = values
    if disk != 0 or cd_disk != 0 or entries_disk != entries_total:
        raise _ArchiveFailure("Multi-disk ZIP64 archives are not supported")
    return entries_total, cd_size, cd_offset, record_offset


def _extra_fields(extra: bytes) -> dict[int, bytes]:
    fields: dict[int, bytes] = {}
    offset = 0
    while offset < len(extra):
        if offset + 4 > len(extra):
            raise _ArchiveFailure("A ZIP extra field is truncated")
        tag, length = struct.unpack_from("<HH", extra, offset)
        offset += 4
        end = offset + length
        if end > len(extra) or tag in fields:
            raise _ArchiveFailure("A ZIP extra field is malformed or duplicated")
        fields[tag] = extra[offset:end]
        offset = end
    return fields


def _decode_name(raw_name: bytes, flags: int) -> str:
    if not raw_name or b"\x00" in raw_name:
        raise _ArchiveFailure("An archive member has an empty or NUL-containing name")
    try:
        return raw_name.decode("utf-8" if flags & 0x800 else "cp437", errors="strict")
    except UnicodeDecodeError as exc:
        raise _ArchiveFailure("An archive member name cannot be decoded safely") from exc


def _normalize_member_name(name: str) -> tuple[str, bool]:
    if (
        len(name) > _MAX_MEMBER_NAME_CHARS
        or name.startswith("/")
        or "\\" in name
        or ":" in name
        or unicodedata.normalize("NFC", name) != name
        or any(unicodedata.category(char) in {"Cc", "Cf"} for char in name)
    ):
        raise _ArchiveFailure("An archive member name is not a canonical relative POSIX path")
    is_directory = name.endswith("/")
    raw_parts = name.split("/")
    if is_directory:
        raw_parts = raw_parts[:-1]
    if not raw_parts or any(part in {"", ".", ".."} or len(part) > 255 for part in raw_parts):
        raise _ArchiveFailure("An archive member path contains an unsafe component")
    normalized = "/".join(raw_parts)
    if len(normalized.encode("utf-8")) > _MAX_PATH_BYTES:
        raise _ArchiveFailure("An archive member path exceeds the configured limit")
    return normalized, is_directory


def _resolve_zip64_sizes(
    extra: bytes,
    uncompressed_size: int,
    compressed_size: int,
    local_offset: int,
    disk_number: int,
) -> tuple[int, int, int, int]:
    need_uncompressed = uncompressed_size == 0xFFFFFFFF
    need_compressed = compressed_size == 0xFFFFFFFF
    need_offset = local_offset == 0xFFFFFFFF
    need_disk = disk_number == 0xFFFF
    values = _extra_fields(extra).get(_ZIP64_EXTRA)
    if not (need_uncompressed or need_compressed or need_offset or need_disk):
        return uncompressed_size, compressed_size, local_offset, disk_number
    if values is None:
        raise _ArchiveFailure("A ZIP64 member is missing its ZIP64 size field")
    pos = 0

    def take(fmt: str, required: bool) -> int:
        nonlocal pos
        if not required:
            return 0
        size = struct.calcsize(fmt)
        if pos + size > len(values):
            raise _ArchiveFailure("A ZIP64 member size field is truncated")
        value = struct.unpack_from(fmt, values, pos)[0]
        pos += size
        return value

    return (
        take("<Q", need_uncompressed) if need_uncompressed else uncompressed_size,
        take("<Q", need_compressed) if need_compressed else compressed_size,
        take("<Q", need_offset) if need_offset else local_offset,
        take("<I", need_disk) if need_disk else disk_number,
    )


def _central_directory(
    handle: BinaryIO,
    file_size: int,
    limits: _Limits,
    deadline: float | None = None,
    stop: threading.Event | None = None,
) -> tuple[list[_Member], int, int, int]:
    eocd_offset, eocd = _find_eocd(handle, file_size)
    _, disk, cd_disk, entries_on_disk, entries_total, cd_size32, cd_offset32, _ = eocd
    zip64 = _zip64_values(handle, eocd_offset, file_size)
    if zip64 is not None:
        entries_total, cd_size, cd_offset, directory_end = zip64
    else:
        if entries_on_disk != entries_total or disk != 0 or cd_disk != 0:
            raise _ArchiveFailure("Multi-disk ZIP archives are not supported")
        if 0xFFFF in {entries_on_disk, entries_total} or 0xFFFFFFFF in {cd_size32, cd_offset32}:
            raise _ArchiveFailure("ZIP64 end records are required for this archive")
        cd_size, cd_offset, directory_end = cd_size32, cd_offset32, eocd_offset
    if entries_total <= 0 or entries_total > limits.max_entries:
        raise _ArchiveFailure("The archive entry count exceeds GNS3_PROJECT_ARCHIVE_MAX_ENTRIES")
    if cd_size > _MAX_CENTRAL_DIRECTORY_BYTES:
        raise _ArchiveFailure("The archive central directory exceeds its fixed 64 MiB limit")
    if cd_offset < 0 or cd_offset + cd_size != directory_end or directory_end > file_size:
        raise _ArchiveFailure("The archive central directory boundary is invalid")
    handle.seek(cd_offset)
    directory = handle.read(cd_size)
    if len(directory) != cd_size:
        raise _ArchiveFailure("The archive central directory is truncated")

    members: list[_Member] = []
    offset = 0
    for entry_index in range(entries_total):
        if deadline is not None and stop is not None and entry_index % 256 == 0:
            _check_running(deadline, stop)
        if offset + _CENTRAL_HEADER.size > len(directory):
            raise _ArchiveFailure("A central directory entry is truncated")
        values = _CENTRAL_HEADER.unpack_from(directory, offset)
        if values[0] != b"PK\x01\x02":
            raise _ArchiveFailure("The central directory contains an invalid record")
        _version_made, _version_needed, flags, method, _mtime, _mdate = values[1:7]
        crc, compressed32, uncompressed32 = values[7:10]
        name_len, extra_len, comment_len, disk_start, _internal_attr, external_attr, local32 = (
            values[10:17]
        )
        record_end = offset + _CENTRAL_HEADER.size + name_len + extra_len + comment_len
        if record_end > len(directory):
            raise _ArchiveFailure("A central directory entry exceeds its declared boundary")
        name_start = offset + _CENTRAL_HEADER.size
        raw_name = directory[name_start : name_start + name_len]
        extra_start = name_start + name_len
        extra = directory[extra_start : extra_start + extra_len]
        name = _decode_name(raw_name, flags)
        normalized_name, trailing_directory = _normalize_member_name(name)
        uncompressed, compressed, local_offset, disk_start = _resolve_zip64_sizes(
            extra, uncompressed32, compressed32, local32, disk_start
        )
        if disk_start != 0:
            raise _ArchiveFailure("Multi-disk ZIP member records are not supported")
        if flags & (0x1 | 0x40 | 0x2000):
            raise _ArchiveFailure("Encrypted ZIP members are not supported")
        if method not in _METHODS:
            raise _ArchiveFailure("The archive uses an unsupported compression method")

        unix_mode = external_attr >> 16
        file_type = stat.S_IFMT(unix_mode)
        symlink = file_type == stat.S_IFLNK
        mode_directory = file_type == stat.S_IFDIR
        mode_regular = file_type in {0, stat.S_IFREG}
        if not (symlink or mode_directory or mode_regular):
            raise _ArchiveFailure("The archive contains a special file type")
        is_directory = trailing_directory or mode_directory or bool(external_attr & 0x10)
        if trailing_directory != is_directory and trailing_directory:
            raise _ArchiveFailure("A directory member has inconsistent file type metadata")
        if is_directory and (uncompressed != 0 or symlink):
            raise _ArchiveFailure("Directory members must be empty and cannot be symbolic links")
        if uncompressed > limits.max_member_bytes:
            raise _ArchiveFailure("An archive member exceeds GNS3_PROJECT_ARCHIVE_MAX_MEMBER_BYTES")
        if compressed > limits.max_archive_bytes or local_offset >= cd_offset:
            raise _ArchiveFailure("An archive member has an invalid compressed size or offset")
        if compressed == 0 and uncompressed > 0:
            raise _ArchiveFailure("An archive member has an invalid compression ratio")
        if compressed and uncompressed > compressed * _MAX_COMPRESSION_RATIO:
            raise _ArchiveFailure("An archive member exceeds the maximum compression ratio")
        members.append(
            _Member(
                name=normalized_name,
                raw_name=raw_name,
                flags=flags,
                method=method,
                crc32=crc,
                compressed_size=compressed,
                uncompressed_size=uncompressed,
                local_header_offset=local_offset,
                is_directory=is_directory,
                is_symlink=symlink,
            )
        )
        offset = record_end
    if offset != len(directory):
        raise _ArchiveFailure("The central directory contains unrecognized trailing data")
    return members, cd_offset, entries_total, cd_size


def _validate_member_set(
    members: list[_Member],
    deadline: float | None = None,
    stop: threading.Event | None = None,
) -> _Member:
    folded: dict[str, _Member] = {}
    file_names: set[str] = set()
    prefix_spelling: dict[str, str] = {}
    project_files: list[_Member] = []
    for member_index, member in enumerate(members):
        if deadline is not None and stop is not None and member_index % 256 == 0:
            _check_running(deadline, stop)
        key = unicodedata.normalize("NFC", member.name).casefold()
        if key in folded:
            raise _ArchiveFailure("The archive contains duplicate or case-colliding member paths")
        folded[key] = member
        parts = member.name.split("/")
        for index in range(1, len(parts) + 1):
            spelling = "/".join(parts[:index])
            prefix_key = spelling.casefold()
            previous_spelling = prefix_spelling.setdefault(prefix_key, spelling)
            if previous_spelling != spelling:
                raise _ArchiveFailure("The archive contains case-colliding path components")
        if not member.is_directory:
            file_names.add(member.name)
            if member.name == "project.gns3":
                project_files.append(member)
    folded_files = {name.casefold() for name in file_names}
    for name in file_names:
        parts = name.split("/")
        for index in range(1, len(parts)):
            parent = "/".join(parts[:index]).casefold()
            if parent in folded_files:
                raise _ArchiveFailure("A file path conflicts with a descendant member")
    if len(project_files) != 1:
        raise _ArchiveFailure("The archive must contain exactly one root project.gns3 file")
    if project_files[0].is_symlink:
        raise _ArchiveFailure("The root project.gns3 metadata file cannot be a symbolic link")
    if project_files[0].uncompressed_size > _MAX_PROJECT_FILE_BYTES:
        raise _ArchiveFailure("project.gns3 exceeds the fixed 4 MiB metadata limit")
    return project_files[0]


def _local_data_bounds(handle: BinaryIO, member: _Member, directory_offset: int) -> tuple[int, int]:
    handle.seek(member.local_header_offset)
    fixed = handle.read(_LOCAL_HEADER.size)
    if len(fixed) != _LOCAL_HEADER.size:
        raise _ArchiveFailure("A local ZIP header is truncated")
    values = _LOCAL_HEADER.unpack(fixed)
    if values[0] != b"PK\x03\x04":
        raise _ArchiveFailure("An archive member has an invalid local header")
    (
        _,
        _version,
        flags,
        method,
        _mtime,
        _mdate,
        local_crc,
        local_compressed,
        local_uncompressed,
        name_len,
        extra_len,
    ) = values
    if flags != member.flags or method != member.method:
        raise _ArchiveFailure("Local and central ZIP member metadata disagree")
    if name_len > _MAX_MEMBER_NAME_CHARS * 4 or extra_len > 65_535:
        raise _ArchiveFailure("A local ZIP header exceeds its bounded metadata limits")
    raw_name = handle.read(name_len)
    extra = handle.read(extra_len)
    if raw_name != member.raw_name or len(raw_name) != name_len or len(extra) != extra_len:
        raise _ArchiveFailure("Local and central ZIP member names disagree")
    local_extra = _extra_fields(extra)
    data_offset = member.local_header_offset + _LOCAL_HEADER.size + name_len + extra_len
    data_end = data_offset + member.compressed_size
    if data_end < data_offset or data_end > directory_offset:
        raise _ArchiveFailure("An archive member payload crosses the central directory boundary")
    if flags & 0x8:
        if local_crc not in {0, member.crc32}:
            raise _ArchiveFailure("Local and central ZIP member CRC values disagree")
        if local_compressed not in {0, member.compressed_size, 0xFFFFFFFF}:
            raise _ArchiveFailure("Local and central ZIP compressed sizes disagree")
        if local_uncompressed not in {0, member.uncompressed_size, 0xFFFFFFFF}:
            raise _ArchiveFailure("Local and central ZIP uncompressed sizes disagree")
    else:
        if local_crc != member.crc32:
            raise _ArchiveFailure("Local and central ZIP member CRC values disagree")
        local_zip64 = local_extra.get(_ZIP64_EXTRA, b"")
        zip64_offset = 0
        if local_uncompressed == 0xFFFFFFFF:
            if zip64_offset + 8 > len(local_zip64):
                raise _ArchiveFailure("A local ZIP64 uncompressed size is missing")
            local_uncompressed = struct.unpack_from("<Q", local_zip64, zip64_offset)[0]
            zip64_offset += 8
        if local_compressed == 0xFFFFFFFF:
            if zip64_offset + 8 > len(local_zip64):
                raise _ArchiveFailure("A local ZIP64 compressed size is missing")
            local_compressed = struct.unpack_from("<Q", local_zip64, zip64_offset)[0]
        if local_compressed != member.compressed_size:
            raise _ArchiveFailure("Local and central ZIP compressed sizes disagree")
        if local_uncompressed != member.uncompressed_size:
            raise _ArchiveFailure("Local and central ZIP uncompressed sizes disagree")
    return data_offset, data_end


def _descriptor_end(handle: BinaryIO, member: _Member, data_end: int) -> int:
    handle.seek(data_end)
    raw = handle.read(24)
    cursor = 0
    if raw.startswith(b"PK\x07\x08"):
        cursor = 4
    zip64 = member.compressed_size > 0xFFFFFFFF or member.uncompressed_size > 0xFFFFFFFF
    size_format = "<QQ" if zip64 else "<II"
    required = struct.calcsize(size_format)
    if len(raw) < cursor + 4 + required:
        raise _ArchiveFailure("A ZIP data descriptor is truncated")
    crc = struct.unpack_from("<I", raw, cursor)[0]
    compressed, uncompressed = struct.unpack_from(size_format, raw, cursor + 4)
    if (crc, compressed, uncompressed) != (
        member.crc32,
        member.compressed_size,
        member.uncompressed_size,
    ):
        raise _ArchiveFailure("A ZIP data descriptor disagrees with the central directory")
    return data_end + cursor + 4 + required


def _validate_local_layout(
    handle: BinaryIO,
    members: list[_Member],
    directory_offset: int,
    deadline: float | None = None,
    stop: threading.Event | None = None,
) -> dict[str, tuple[int, int]]:
    spans: list[tuple[int, int, str]] = []
    bounds: dict[str, tuple[int, int]] = {}
    for member_index, member in enumerate(members):
        if deadline is not None and stop is not None and member_index % 256 == 0:
            _check_running(deadline, stop)
        data_offset, data_end = _local_data_bounds(handle, member, directory_offset)
        record_end = _descriptor_end(handle, member, data_end) if member.flags & 0x8 else data_end
        if record_end > directory_offset:
            raise _ArchiveFailure("A ZIP member record crosses the central directory boundary")
        spans.append((member.local_header_offset, record_end, member.name))
        bounds[member.name] = (data_offset, data_end)
    spans.sort()
    if spans and spans[0][0] != 0:
        raise _ArchiveFailure("The archive has an unrecognized prefix before its first member")
    for previous, current in zip(spans, spans[1:], strict=False):
        if previous[1] != current[0]:
            raise _ArchiveFailure("ZIP member records overlap or contain unrecognized data")
    if spans and spans[-1][1] != directory_offset:
        raise _ArchiveFailure("The archive has unrecognized data before its central directory")
    return bounds


class _LimitedReader:
    """A seek-positioned view that never reads beyond one ZIP member's compressed bytes."""

    def __init__(self, handle: BinaryIO, offset: int, length: int) -> None:
        self._handle = handle
        self.remaining = length
        handle.seek(offset)

    def read(self, size: int = -1) -> bytes:
        if self.remaining <= 0:
            return b""
        if size is None or size < 0:
            size = _CHUNK_BYTES
        size = min(size, _CHUNK_BYTES, self.remaining)
        data = self._handle.read(size)
        self.remaining -= len(data)
        return data


def _scan_zstandard_member(
    handle: BinaryIO,
    member: _Member,
    data_offset: int,
    deadline: float,
    stop: threading.Event,
    collect_limit: int,
    output: BinaryIO | None = None,
    digest: Any | None = None,
) -> bytes | None:
    source = _LimitedReader(handle, data_offset, member.compressed_size)
    try:
        decoder = zstandard.ZstdDecompressor(max_window_size=_MAX_ZSTD_WINDOW_KIB)
        with decoder.stream_reader(
            source, read_size=_CHUNK_BYTES, read_across_frames=True, closefd=False
        ) as reader:
            result = bytearray() if collect_limit else None
            total = 0
            checksum = 0
            while True:
                _check_running(deadline, stop)
                chunk = reader.read(_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > member.uncompressed_size or total > collect_limit > 0:
                    raise _ArchiveFailure(
                        "A Zstandard member exceeds its declared or collected size"
                    )
                checksum = zipfile.crc32(chunk, checksum)
                if result is not None:
                    result.extend(chunk)
                if output is not None:
                    output.write(chunk)
                if digest is not None:
                    digest.update(chunk)
            if source.remaining != 0:
                raise _ArchiveFailure("A Zstandard member contains unread compressed data")
    except zstandard.ZstdError as exc:
        raise _ArchiveFailure("A Zstandard member failed bounded decompression") from exc
    if total != member.uncompressed_size or checksum != member.crc32:
        raise _ArchiveFailure("A Zstandard member failed size or CRC verification")
    return bytes(result) if result is not None else None


def _scan_standard_member(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    member: _Member,
    deadline: float,
    stop: threading.Event,
    collect_limit: int,
    output: BinaryIO | None = None,
    digest: Any | None = None,
) -> bytes | None:
    result = bytearray() if collect_limit else None
    total = 0
    try:
        with archive.open(info, "r") as source:
            while True:
                _check_running(deadline, stop)
                chunk = source.read(_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > member.uncompressed_size or total > collect_limit > 0:
                    raise _ArchiveFailure(
                        "An archive member exceeds its declared or collected size"
                    )
                if result is not None:
                    result.extend(chunk)
                if output is not None:
                    output.write(chunk)
                if digest is not None:
                    digest.update(chunk)
    except (zipfile.BadZipFile, EOFError, OSError, RuntimeError, NotImplementedError) as exc:
        raise _ArchiveFailure("An archive member failed decompression or CRC verification") from exc
    if total != member.uncompressed_size:
        raise _ArchiveFailure("An archive member size does not match its central directory")
    return bytes(result) if result is not None else None


def _scan_members(
    handle: BinaryIO,
    members: list[_Member],
    project_file: _Member,
    local_bounds: dict[str, tuple[int, int]],
    limits: _Limits,
    deadline: float,
    stop: threading.Event,
    staged_members: dict[str, Path] | None = None,
) -> tuple[bytes, dict[str, Any]]:
    handle.seek(0)
    try:
        archive = zipfile.ZipFile(handle, mode="r", allowZip64=True)
    except (zipfile.BadZipFile, EOFError, OSError, ValueError) as exc:
        raise _ArchiveFailure("The archive central directory could not be opened safely") from exc
    with archive:
        infos = archive.infolist()
        if len(infos) != len(members):
            raise _ArchiveFailure(
                "ZIP central directory parsing produced inconsistent entry counts"
            )
        by_name: dict[str, zipfile.ZipInfo] = {}
        for info, member in zip(infos, members, strict=True):
            info_crc = info.CRC
            if (
                info.filename != _decode_name(member.raw_name, member.flags)
                or info.header_offset != member.local_header_offset
                or info_crc != member.crc32
                or info.compress_size != member.compressed_size
                or info.file_size != member.uncompressed_size
                or info.compress_type != member.method
                or info.flag_bits != member.flags
            ):
                raise _ArchiveFailure(
                    "ZIP parser metadata disagrees with the prevalidated directory"
                )
            by_name[member.name] = info

        total = 0
        project_data: bytes | None = None
        symlink_count = 0
        category_totals: dict[str, dict[str, int]] = {
            key: {"files": 0, "directories": 0, "compressed_bytes": 0, "uncompressed_bytes": 0}
            for key in ("project_metadata", "project_files", "images", "snapshots", "other")
        }
        listed: list[dict[str, Any]] = []
        omitted = 0
        staged_hashes: dict[str, str] = {}
        for member in members:
            _check_running(deadline, stop)
            if not member.is_directory:
                total += member.uncompressed_size
                if total > limits.max_total_bytes:
                    raise _ArchiveFailure(
                        "The archive exceeds GNS3_PROJECT_ARCHIVE_MAX_UNCOMPRESSED_BYTES"
                    )
            category = _member_category(member.name)
            counts = category_totals[category]
            counts["directories" if member.is_directory else "files"] += 1
            counts["compressed_bytes"] += member.compressed_size
            counts["uncompressed_bytes"] += member.uncompressed_size
            symlink_count += int(member.is_symlink)

            collect_limit = (
                _MAX_SYMLINK_TARGET_BYTES
                if member.is_symlink
                else _MAX_PROJECT_FILE_BYTES
                if member.name == project_file.name
                else 0
            )
            if member.is_directory:
                if member.uncompressed_size != 0 or member.crc32 != 0:
                    raise _ArchiveFailure("ZIP directory entries must have an empty payload")
            if member.is_directory and member.compressed_size == 0:
                data = b""
            else:
                staged_path = (staged_members or {}).get(member.name)
                staged_output = staged_path.open("xb") if staged_path is not None else None
                staged_digest = hashlib.sha256() if staged_path is not None else None
                try:
                    if member.method == 93:
                        data_offset, _ = local_bounds[member.name]
                        data = _scan_zstandard_member(
                            handle,
                            member,
                            data_offset,
                            deadline,
                            stop,
                            collect_limit,
                            staged_output,
                            staged_digest,
                        )
                    else:
                        data = _scan_standard_member(
                            archive,
                            by_name[member.name],
                            member,
                            deadline,
                            stop,
                            collect_limit,
                            staged_output,
                            staged_digest,
                        )
                finally:
                    if staged_output is not None:
                        staged_output.close()
                if staged_path is not None and staged_digest is not None:
                    staged_hashes[member.name] = staged_digest.hexdigest()
            if member.name == project_file.name:
                project_data = data
            if member.is_symlink:
                if data is None:
                    raise _ArchiveFailure("A symbolic link target could not be read")
                _validate_symlink(member.name, data)
            if len(listed) < _MAX_LISTED_MEMBERS:
                listed.append(
                    {
                        "path": member.name[:_MAX_MEMBER_NAME_CHARS],
                        "kind": "directory"
                        if member.is_directory
                        else "symlink"
                        if member.is_symlink
                        else "file",
                        "category": category,
                        "compressed_bytes": member.compressed_size,
                        "uncompressed_bytes": member.uncompressed_size,
                        "compression_method": member.method,
                    }
                )
            else:
                omitted += 1
        if project_data is None:
            raise _ArchiveFailure("project.gns3 could not be read")
        return project_data, {
            "category_totals": category_totals,
            "member_list": listed,
            "member_paths_omitted": omitted,
            "symlink_count": symlink_count,
            "total_uncompressed_bytes": total,
            "staged_sha256": staged_hashes,
        }


def _member_category(name: str) -> str:
    parts = name.split("/")
    first = parts[0].casefold()
    if name == "project.gns3":
        return "project_metadata"
    if first in {"images", "image"}:
        return "images"
    if first in {"snapshots", "snapshot"}:
        return "snapshots"
    if (
        first == "project-files"
        and len(parts) > 1
        and parts[1].casefold() in {"snapshots", "snapshot"}
    ):
        return "snapshots"
    if first == "project-files":
        return "project_files"
    return "other"


def _is_direct_snapshot_archive(member: _Member) -> bool:
    parts = member.name.split("/")
    return (
        not member.is_directory
        and not member.is_symlink
        and len(parts) == 2
        and parts[0] == "snapshots"
        and (parts[1].endswith(".gns3snapshot") or parts[1].endswith(".gns3project"))
    )


def _validate_symlink(name: str, target_bytes: bytes) -> None:
    if not target_bytes or len(target_bytes) > _MAX_SYMLINK_TARGET_BYTES:
        raise _ArchiveFailure("A symbolic link target is empty or exceeds 4 KiB")
    try:
        target = target_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise _ArchiveFailure("A symbolic link target is not valid UTF-8") from exc
    if (
        target.startswith("/")
        or "\\" in target
        or ":" in target
        or "\x00" in target
        or any(unicodedata.category(char) in {"Cc", "Cf"} for char in target)
    ):
        raise _ArchiveFailure("A symbolic link target is not a safe relative path")
    stack = name.split("/")[:-1]
    for part in target.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if not stack:
                raise _ArchiveFailure("A symbolic link escapes the project root")
            stack.pop()
        else:
            stack.append(part)
    if not stack:
        raise _ArchiveFailure("A symbolic link cannot resolve to the archive root")


def _json_no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _ArchiveFailure("project.gns3 contains duplicate JSON object keys")
        result[key] = value
    return result


def _canonical_uuid(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError):
        return None
    return str(parsed) if str(parsed) == value.lower() else None


def _safe_asset_basename(value: Any) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 4_096:
        return None
    basename = posixpath.basename(value.replace("\\", "/")).strip()
    if (
        not basename
        or basename in {".", ".."}
        or len(basename) > 255
        or any(unicodedata.category(char) in {"Cc", "Cf"} for char in basename)
    ):
        return None
    return basename


def _project_manifest(
    project_data: bytes,
    deadline: float | None = None,
    stop: threading.Event | None = None,
) -> dict[str, Any]:
    try:
        document = json.loads(
            project_data.decode("utf-8-sig", errors="strict"),
            object_pairs_hook=_json_no_duplicate_keys,
            parse_constant=lambda _value: (_ for _ in ()).throw(
                _ArchiveFailure("project.gns3 contains a non-finite JSON number")
            ),
        )
    except _ArchiveFailure:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise _ArchiveFailure("project.gns3 is not valid bounded UTF-8 JSON") from exc
    if not isinstance(document, dict):
        raise _ArchiveFailure("project.gns3 root must be a JSON object")
    project_id = _canonical_uuid(document.get("project_id"))
    name = document.get("name")
    revision = document.get("revision")
    version = document.get("version")
    project_type = document.get("type")
    topology = document.get("topology")
    if (
        project_id is None
        or not isinstance(name, str)
        or not name.strip()
        or len(name) > 256
        or any(unicodedata.category(char) in {"Cc", "Cf"} for char in name)
        or project_type != "topology"
        or not isinstance(revision, int)
        or isinstance(revision, bool)
        or revision < 0
        or not isinstance(version, str)
        or len(version) > 128
        or any(unicodedata.category(char) in {"Cc", "Cf"} for char in version)
        or not isinstance(topology, dict)
    ):
        raise _ArchiveFailure("project.gns3 is missing valid project identity or topology metadata")
    arrays: dict[str, list[Any]] = {}
    for key in ("nodes", "links", "drawings", "computes"):
        if key in {"nodes", "links", "drawings"} and key not in topology:
            raise _ArchiveFailure("project.gns3 is missing required topology arrays")
        value = topology.get(key, [])
        if not isinstance(value, list) or len(value) > _MAX_TOPOLOGY_RECORDS:
            raise _ArchiveFailure(
                "project.gns3 topology arrays are invalid or exceed the record cap"
            )
        if any(not isinstance(item, dict) for item in value):
            raise _ArchiveFailure("project.gns3 topology contains a non-object record")
        arrays[key] = value
    if sum(len(values) for values in arrays.values()) > _MAX_TOPOLOGY_RECORDS:
        raise _ArchiveFailure("project.gns3 topology exceeds the total record cap")

    node_ids: set[str] = set()
    template_ids: set[str] = set()
    compute_ids: set[str] = set()
    unknown_template_refs = 0
    unknown_compute_refs = 0
    asset_refs: set[tuple[str, str]] = set()
    for node_index, node in enumerate(arrays["nodes"]):
        if deadline is not None and stop is not None and node_index % 256 == 0:
            _check_running(deadline, stop)
        node_id = _canonical_uuid(node.get("node_id"))
        node_type = node.get("node_type")
        if (
            node_id is None
            or node_id in node_ids
            or not isinstance(node_type, str)
            or not node_type
        ):
            raise _ArchiveFailure("project.gns3 contains an invalid or duplicate node identity")
        node_ids.add(node_id)
        template_id = node.get("template_id")
        if template_id is not None:
            safe_template_id = _canonical_uuid(template_id)
            if safe_template_id is None:
                unknown_template_refs += 1
            else:
                template_ids.add(safe_template_id)
        compute_id = node.get("compute_id")
        if compute_id is not None:
            if isinstance(compute_id, str) and compute_id in {"local", "vm"}:
                compute_ids.add(compute_id)
            else:
                safe_compute_id = _canonical_uuid(compute_id)
                if safe_compute_id is None:
                    unknown_compute_refs += 1
                else:
                    compute_ids.add(safe_compute_id)
        properties = node.get("properties")
        if isinstance(properties, dict):
            asset_fields = (
                "hda_disk_image",
                "hdb_disk_image",
                "hdc_disk_image",
                "hdd_disk_image",
                "cdrom_image",
                "kernel_image",
                "initrd",
                "bios_image",
                "image",
                "docker_image",
                "vmname",
                "vmx_path",
                "iou_image",
            )
            if node_type == "iou":
                asset_fields += ("path",)
            for key in asset_fields:
                basename = _safe_asset_basename(properties.get(key))
                if basename:
                    asset_refs.add((key, basename))
    for compute_index, compute in enumerate(arrays["computes"]):
        if deadline is not None and stop is not None and compute_index % 256 == 0:
            _check_running(deadline, stop)
        if not isinstance(compute, dict):
            continue
        compute_id = compute.get("compute_id")
        if isinstance(compute_id, str) and compute_id in {"local", "vm"}:
            compute_ids.add(compute_id)
        else:
            safe_compute_id = _canonical_uuid(compute_id)
            if safe_compute_id is not None:
                compute_ids.add(safe_compute_id)
            elif compute_id is not None:
                unknown_compute_refs += 1

    sorted_templates = sorted(template_ids)
    sorted_computes = sorted(compute_ids)
    sorted_assets = sorted(asset_refs)
    return {
        "project_id": project_id,
        "name": name.strip()[:128],
        "format_revision": revision,
        "gns3_version": version[:64] if isinstance(version, str) else None,
        "topology_counts": {key: len(value) for key, value in arrays.items()},
        "dependencies": {
            "template_ids": sorted_templates[:_MAX_DEPENDENCY_REFERENCES],
            "template_ids_omitted": max(0, len(sorted_templates) - _MAX_DEPENDENCY_REFERENCES),
            "compute_ids": sorted_computes[:_MAX_DEPENDENCY_REFERENCES],
            "compute_ids_omitted": max(0, len(sorted_computes) - _MAX_DEPENDENCY_REFERENCES),
            "asset_basename_references": [
                {"field": field, "basename": basename, "availability": "not_proven_by_archive"}
                for field, basename in sorted_assets[:_MAX_DEPENDENCY_REFERENCES]
            ],
            "asset_references_omitted": max(0, len(sorted_assets) - _MAX_DEPENDENCY_REFERENCES),
            "unknown_template_reference_count": unknown_template_refs,
            "unknown_compute_reference_count": unknown_compute_refs,
            "coverage": "archive metadata only; target-server availability is not checked",
        },
        "sensitive_fields_omitted": [
            "node properties except allowlisted asset basenames",
            "variables and their values",
            "guest configuration and credentials",
            "drawing and link payloads",
            "project filesystem paths",
        ],
    }


def _json_output(payload: dict[str, Any]) -> str:
    result = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False)
    if len(result.encode("utf-8")) <= _MAX_OUTPUT_BYTES:
        return result
    compact = {
        "status": payload.get("status", "inspected"),
        "archive": payload.get("archive", {}),
        "integrity": payload.get("integrity", {}),
        "project": payload.get("project", {}),
        "member_summary": payload.get("member_summary", {}),
        "member_paths_omitted": payload.get("member_paths_omitted", 0)
        + len(payload.get("members", [])),
        "output_truncated": True,
    }
    return json.dumps(compact, ensure_ascii=False, indent=2, allow_nan=False)


def _inspect_archive(
    file_path: str,
    limits: _Limits,
    stop: threading.Event,
    *,
    deadline: float | None = None,
    snapshot_stage_dir: Path | None = None,
) -> dict[str, Any]:
    started = time.monotonic()
    effective_deadline = deadline if deadline is not None else started + limits.timeout_seconds
    acquired = _SCAN_LOCK.acquire(timeout=min(limits.timeout_seconds, 5.0))
    if not acquired:
        raise _ArchiveFailure(
            "Another bounded archive inspection is in progress", ErrorCode.OPERATION_FAILED
        )
    handle: BinaryIO | None = None
    try:
        candidate, handle, initial_stat = _open_allowed_file(file_path, limits)
        sha256 = _hash_archive(handle, initial_stat.st_size, effective_deadline, stop)
        members, directory_offset, entry_count, central_directory_bytes = _central_directory(
            handle, initial_stat.st_size, limits, effective_deadline, stop
        )
        project_file = _validate_member_set(members, effective_deadline, stop)
        total_size = sum(member.uncompressed_size for member in members if not member.is_directory)
        if total_size > limits.max_total_bytes:
            raise _ArchiveFailure("The archive exceeds GNS3_PROJECT_ARCHIVE_MAX_UNCOMPRESSED_BYTES")
        local_bounds = _validate_local_layout(
            handle, members, directory_offset, effective_deadline, stop
        )

        snapshot_archives: list[dict[str, Any]] = []
        unsupported_snapshot_entries: list[str] = []
        staged_members: dict[str, Path] = {}
        if snapshot_stage_dir is not None:
            snapshot_stage_dir.mkdir(parents=True, exist_ok=True)
            for member in members:
                if _member_category(member.name) != "snapshots":
                    continue
                if member.is_directory and member.name == "snapshots":
                    continue
                if _is_direct_snapshot_archive(member):
                    if len(snapshot_archives) >= _MAX_NESTED_SNAPSHOT_ARCHIVES:
                        raise _ArchiveFailure(
                            "The archive exceeds the fixed 100 direct snapshot archive limit"
                        )
                    staged_path = snapshot_stage_dir / f"snapshot-{len(snapshot_archives):04d}.gns3project"
                    staged_members[member.name] = staged_path
                    snapshot_archives.append(
                        {
                            "member_path": member.name,
                            "compressed_bytes": member.uncompressed_size,
                            "staged_path": str(staged_path),
                        }
                    )
                else:
                    if len(unsupported_snapshot_entries) < 100:
                        unsupported_snapshot_entries.append(member.name[:_MAX_MEMBER_NAME_CHARS])
                    else:
                        unsupported_snapshot_entries.append("<additional entries omitted>")
                        break
        project_data, inventory = _scan_members(
            handle,
            members,
            project_file,
            local_bounds,
            limits,
            effective_deadline,
            stop,
            staged_members,
        )
        manifest = _project_manifest(project_data, effective_deadline, stop)
        after_stat = os.fstat(handle.fileno())
        if not _same_file_state(initial_stat, after_stat):
            raise _ArchiveFailure("The archive changed while it was being inspected")
        result = {
            "status": "inspected",
            "archive": {
                "file_name": candidate.name[:255],
                "local_path_exposed": False,
                "compressed_bytes": initial_stat.st_size,
                "sha256": sha256,
                "format": "ZIP; member payload CRC, size and decompression verified",
            },
            "integrity": {
                "central_directory": "valid_and_bounded",
                "local_records": "non_overlapping_and_validated",
                "member_payloads": "all_decompressed_and_checked",
                "symbolic_links": "relative_contained_targets_only",
            },
            "project": manifest,
            "member_summary": {
                "entry_count": entry_count,
                "central_directory_bytes": central_directory_bytes,
                "file_count": sum(1 for item in members if not item.is_directory),
                "directory_count": sum(1 for item in members if item.is_directory),
                "symlink_count": inventory["symlink_count"],
                "total_uncompressed_bytes": inventory["total_uncompressed_bytes"],
                "categories": inventory["category_totals"],
            },
            "members": inventory["member_list"],
            "member_paths_omitted": inventory["member_paths_omitted"],
            "payload_contents_exposed": False,
            "extraction_performed": False,
            "elapsed_seconds": round(time.monotonic() - started, 3),
        }
        if snapshot_stage_dir is not None:
            staged_hashes = inventory["staged_sha256"]
            for snapshot in snapshot_archives:
                snapshot["sha256"] = staged_hashes[snapshot["member_path"]]
            result["snapshot_archives"] = snapshot_archives
            result["unsupported_snapshot_entries"] = unsupported_snapshot_entries
            result["unsupported_snapshot_entry_count"] = sum(
                1 for member in members
                if _member_category(member.name) == "snapshots"
                and not (
                    member.is_directory and member.name == "snapshots"
                )
                and not _is_direct_snapshot_archive(member)
            )
        return result
    finally:
        if handle is not None:
            handle.close()
        _SCAN_LOCK.release()


async def project_archive_inspect_impl(file_path: str) -> str:
    """Inspect one allowlisted GNS3 project archive without extracting or uploading it."""
    try:
        limits = _load_limits()
    except PermissionError:
        return create_error_response(
            error="Project archive inspection is disabled",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="Set GNS3_PROJECT_ARCHIVE_ALLOWED_DIRS to one or more local directories.",
            suggested_action="Place the archive under an explicitly configured directory and retry.",
        )
    except (OSError, ValueError):
        return create_error_response(
            error="Project archive configuration is invalid",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="Check the configured directories and numeric archive limits.",
        )

    stop = threading.Event()
    worker = asyncio.create_task(asyncio.to_thread(_inspect_archive, file_path, limits, stop))
    try:
        payload = await asyncio.wait_for(asyncio.shield(worker), timeout=limits.timeout_seconds)
        return _json_output(payload)
    except asyncio.TimeoutError:
        stop.set()
        worker.add_done_callback(lambda task: task.exception() if not task.cancelled() else None)
        return create_error_response(
            error="Project archive inspection timed out",
            error_code=ErrorCode.TIMEOUT.value,
            details="No archive content was extracted or sent to GNS3. The bounded scanner is stopping.",
            suggested_action="Inspect a smaller archive or raise GNS3_PROJECT_ARCHIVE_TIMEOUT within its supported range.",
        )
    except asyncio.CancelledError:
        stop.set()
        worker.add_done_callback(lambda task: task.exception() if not task.cancelled() else None)
        raise
    except _ArchiveFailure as exc:
        return create_error_response(
            error="GNS3 project archive inspection failed",
            error_code=exc.code.value,
            details=redacted_exception_summary(exc, label="Project archive inspection"),
            suggested_action="Review the archive integrity and the configured allowlist and limits.",
        )
    except (PermissionError, FileNotFoundError, ValueError):
        return create_error_response(
            error="Project archive path is not allowed or is invalid",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="Only regular .gns3project files under GNS3_PROJECT_ARCHIVE_ALLOWED_DIRS can be inspected.",
            suggested_action="Choose an existing archive inside an explicitly configured directory.",
        )
    except Exception:
        return create_error_response(
            error="Project archive could not be inspected",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details="The archive or local reader failed without exposing local paths or member contents.",
        )


def load_project_export_limits() -> _Limits:
    """Use the archive scanner's resource caps with a separate export allowlist."""
    return _load_limits("GNS3_PROJECT_EXPORT_ALLOWED_DIRS")
