"""Bounded, read-only timeline summaries for local classic PCAP files."""

from __future__ import annotations

import asyncio
import json
import os
import re
import stat
import struct
import threading
import time
from pathlib import Path
from typing import Any

from tools.link_capture_export_tools import _load_limits

_MAX_INPUT_BYTES = 512 * 1024 * 1024
_MAX_FRAMES = 500_000
_MAX_BUCKETS = 600
_MAX_BUCKET_SECONDS = 3_600
_MAX_SCAN_SECONDS = 30.0
_MAX_OUTPUT_BYTES = 128 * 1024
_READ_CHUNK_BYTES = 64 * 1024
_SAFE_PCAP_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.pcap$", re.IGNORECASE)
_WINDOWS_RESERVED_NAME = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9]|LPT[1-9])(?:\..*)?$", re.IGNORECASE
)
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_PCAP_MAGICS: dict[bytes, tuple[str, str]] = {
    b"\xd4\xc3\xb2\xa1": ("<", "microsecond"),
    b"\xa1\xb2\xc3\xd4": (">", "microsecond"),
    b"\x4d\x3c\xb2\xa1": ("<", "nanosecond"),
    b"\xa1\xb2\x3c\x4d": (">", "nanosecond"),
}


class _PcapInputError(ValueError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _PcapScanStop(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _json(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > _MAX_OUTPUT_BYTES:
        return json.dumps(
            {
                "status": "invalid_response",
                "reason": "output_limit",
                "message": "The bounded PCAP timeline exceeded its output limit.",
            },
            separators=(",", ":"),
        )
    return encoded


def _is_reparse_point(metadata: os.stat_result) -> bool:
    return bool(getattr(metadata, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def _reject_reparse_components(path: Path) -> None:
    """Reject symlink/reparse components before resolving the input parent."""
    absolute = Path(os.path.abspath(os.fspath(path)))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            metadata = current.lstat()
        except OSError as exc:
            raise _PcapInputError("path_unavailable") from exc
        if stat.S_ISLNK(metadata.st_mode) or _is_reparse_point(metadata):
            raise _PcapInputError("symlink_or_reparse_path")


def _resolve_input_path(file_path: str) -> Path:
    if not isinstance(file_path, str) or not file_path or len(file_path) > 4096:
        raise _PcapInputError("invalid_path")
    raw_path = Path(file_path).expanduser()
    basename = raw_path.name
    if (
        not basename
        or basename in {".", ".."}
        or basename.endswith((".", " "))
        or _SAFE_PCAP_NAME.fullmatch(basename) is None
        or _WINDOWS_RESERVED_NAME.fullmatch(basename) is not None
        or any(ord(char) < 32 or ord(char) == 127 for char in basename)
    ):
        raise _PcapInputError("unsafe_filename")

    _reject_reparse_components(raw_path.parent)
    try:
        parent = raw_path.parent.resolve(strict=True)
        limits = _load_limits()
    except PermissionError as exc:
        raise _PcapInputError("allowlist_unavailable") from exc
    except (OSError, ValueError) as exc:
        raise _PcapInputError("path_or_configuration_invalid") from exc
    if not parent.is_dir() or not any(parent.is_relative_to(root) for root in limits.allowed_roots):
        raise _PcapInputError("outside_allowlist")

    target = parent / basename
    try:
        metadata = target.lstat()
    except OSError as exc:
        raise _PcapInputError("file_unavailable") from exc
    if stat.S_ISLNK(metadata.st_mode) or _is_reparse_point(metadata):
        raise _PcapInputError("symlink_or_reparse_file")
    if not stat.S_ISREG(metadata.st_mode):
        raise _PcapInputError("not_regular_file")
    if metadata.st_size < 0:
        raise _PcapInputError("invalid_file_size")
    return target


class _PcapReader:
    def __init__(self, stream: Any, cancel_event: threading.Event) -> None:
        self.stream = stream
        self.cancel_event = cancel_event
        self.deadline = time.monotonic() + _MAX_SCAN_SECONDS
        self.bytes_examined = 0

    def _check_limits(self, requested: int) -> None:
        if self.cancel_event.is_set():
            raise _PcapScanStop("cancelled")
        if time.monotonic() >= self.deadline:
            raise _PcapScanStop("deadline")
        if self.bytes_examined + requested > _MAX_INPUT_BYTES:
            raise _PcapScanStop("byte_limit")

    def read_exact(self, size: int, *, clean_eof: bool = False) -> bytes | None:
        if size < 0:
            raise _PcapInputError("invalid_record_length")
        self._check_limits(size)
        content = bytearray()
        while len(content) < size:
            self._check_limits(0)
            requested = min(size - len(content), _READ_CHUNK_BYTES)
            chunk = self.stream.read(requested)
            if not chunk:
                if clean_eof and not content:
                    return None
                raise _PcapInputError("truncated_header_or_frame")
            content.extend(chunk)
            self.bytes_examined += len(chunk)
        return bytes(content)

    def discard_exact(self, size: int) -> None:
        if size < 0:
            raise _PcapInputError("invalid_record_length")
        self._check_limits(size)
        remaining = size
        while remaining:
            self._check_limits(0)
            chunk = self.stream.read(min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise _PcapInputError("truncated_header_or_frame")
            remaining -= len(chunk)
            self.bytes_examined += len(chunk)


def _open_input(target: Path) -> tuple[Any, os.stat_result]:
    try:
        before = target.lstat()
        if stat.S_ISLNK(before.st_mode) or _is_reparse_point(before):
            raise _PcapInputError("symlink_or_reparse_file")
        if not stat.S_ISREG(before.st_mode):
            raise _PcapInputError("not_regular_file")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(target, flags)
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or _is_reparse_point(opened)
            or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
        ):
            os.close(descriptor)
            raise _PcapInputError("file_changed_during_open")
        if opened.st_size < 0:
            os.close(descriptor)
            raise _PcapInputError("invalid_file_size")
        return os.fdopen(descriptor, "rb", buffering=0), opened
    except _PcapInputError:
        raise
    except OSError as exc:
        raise _PcapInputError("file_open_failed") from exc


def _scan_timeline(
    target: Path,
    bucket_seconds: int,
    cancel_event: threading.Event,
    search_query: dict[str, int | None] | None = None,
) -> dict[str, Any]:
    stream, initial_stat = _open_input(target)
    reader = _PcapReader(stream, cancel_event)
    buckets: dict[int, dict[str, int]] = {}
    overflow = {"packets": 0, "captured_bytes": 0, "original_bytes": 0}
    overflowed = False
    frame_count = 0
    captured_total = 0
    original_total = 0
    minimum_timestamp_ns: int | None = None
    maximum_timestamp_ns: int | None = None
    matches_observed = 0
    matching_frames: list[dict[str, int]] = []
    termination_reason = "eof"
    resolution: str | None = None
    snaplen: int | None = None
    linktype: int | None = None

    try:
        with stream:
            global_header = reader.read_exact(24)
            assert global_header is not None
            magic = global_header[:4]
            if magic == b"\x0a\x0d\x0d\x0a":
                raise _PcapInputError("pcapng_unsupported")
            magic_info = _PCAP_MAGICS.get(magic)
            if magic_info is None:
                raise _PcapInputError("unknown_format")
            endian, resolution = magic_info
            version_major, version_minor, _zone, _accuracy, snaplen, network = struct.unpack(
                f"{endian}HHIIII", global_header[4:]
            )
            if version_major != 2 or version_minor != 4:
                raise _PcapInputError("unsupported_pcap_version")
            if snaplen == 0:
                raise _PcapInputError("invalid_snaplen")
            linktype = network & 0xFFFF

            while frame_count < _MAX_FRAMES:
                try:
                    record_header = reader.read_exact(16, clean_eof=True)
                    if record_header is None:
                        break
                    timestamp_seconds, timestamp_fraction, captured_len, original_len = struct.unpack(
                        f"{endian}IIII", record_header
                    )
                    fraction_limit = 1_000_000 if resolution == "microsecond" else 1_000_000_000
                    if timestamp_fraction >= fraction_limit:
                        raise _PcapInputError("invalid_timestamp_fraction")
                    if captured_len > snaplen or captured_len > original_len:
                        raise _PcapInputError("invalid_frame_length")
                    reader.discard_exact(captured_len)
                except _PcapScanStop as exc:
                    termination_reason = exc.reason
                    break

                timestamp_ns = timestamp_seconds * 1_000_000_000
                timestamp_ns += timestamp_fraction * (1_000 if resolution == "microsecond" else 1)
                frame_index = frame_count + 1
                if search_query is not None:
                    after_start = (
                        search_query["start_timestamp_unix_ns"] is None
                        or timestamp_ns >= search_query["start_timestamp_unix_ns"]
                    )
                    before_end = (
                        search_query["end_timestamp_unix_ns"] is None
                        or timestamp_ns <= search_query["end_timestamp_unix_ns"]
                    )
                    above_minimum = (
                        search_query["min_captured_bytes"] is None
                        or captured_len >= search_query["min_captured_bytes"]
                    )
                    below_maximum = (
                        search_query["max_captured_bytes"] is None
                        or captured_len <= search_query["max_captured_bytes"]
                    )
                    if after_start and before_end and above_minimum and below_maximum:
                        matches_observed += 1
                        if len(matching_frames) < search_query["result_limit"]:
                            matching_frames.append(
                                {
                                    "frame_index": frame_index,
                                    "timestamp_unix_ns": timestamp_ns,
                                    "captured_length_bytes": captured_len,
                                    "original_length_bytes": original_len,
                                }
                            )
                else:
                    bucket_index = timestamp_seconds // bucket_seconds
                    if bucket_index not in buckets and len(buckets) >= _MAX_BUCKETS:
                        overflowed = True
                        destination = overflow
                    else:
                        destination = buckets.setdefault(
                            bucket_index,
                            {"packets": 0, "captured_bytes": 0, "original_bytes": 0},
                        )
                    destination["packets"] += 1
                    destination["captured_bytes"] += captured_len
                    destination["original_bytes"] += original_len
                frame_count += 1
                captured_total += captured_len
                original_total += original_len
                minimum_timestamp_ns = (
                    timestamp_ns
                    if minimum_timestamp_ns is None
                    else min(minimum_timestamp_ns, timestamp_ns)
                )
                maximum_timestamp_ns = (
                    timestamp_ns
                    if maximum_timestamp_ns is None
                    else max(maximum_timestamp_ns, timestamp_ns)
                )

            if frame_count >= _MAX_FRAMES and termination_reason == "eof":
                termination_reason = "frame_limit"
            final_stat = os.fstat(stream.fileno())
            if (
                (initial_stat.st_dev, initial_stat.st_ino, initial_stat.st_size,
                 initial_stat.st_mtime_ns, initial_stat.st_ctime_ns)
                != (final_stat.st_dev, final_stat.st_ino, final_stat.st_size,
                    final_stat.st_mtime_ns, final_stat.st_ctime_ns)
            ):
                termination_reason = "file_changed"
    except _PcapScanStop as exc:
        termination_reason = exc.reason
    except _PcapInputError:
        raise
    except OSError as exc:
        raise _PcapInputError("file_read_failed") from exc

    if search_query is not None:
        scan_complete = termination_reason == "eof"
        return {
            "status": "complete" if scan_complete else "partial",
            "format": "pcap",
            "filename": target.name,
            "pcap_version": "2.4",
            "timestamp_resolution": resolution,
            "link_layer_type": linktype,
            "snaplen": snaplen,
            "bytes_examined": reader.bytes_examined,
            "frames_scanned": frame_count,
            "scan_complete": scan_complete,
            "termination_reason": termination_reason,
            "filters": search_query,
            "matches_observed": matches_observed,
            "matches_total": matches_observed if scan_complete else None,
            "results_truncated": matches_observed > search_query["result_limit"],
            "results": matching_frames,
            "payload_included": False,
        }

    timeline = [
        {
            "bucket_start_unix_seconds": bucket_index * bucket_seconds,
            **counts,
        }
        for bucket_index, counts in sorted(buckets.items())
    ]
    complete = termination_reason == "eof" and not overflowed
    return {
        "status": "complete" if complete else "partial",
        "format": "pcap",
        "filename": target.name,
        "pcap_version": "2.4",
        "timestamp_resolution": resolution,
        "link_layer_type": linktype,
        "snaplen": snaplen,
        "bucket_seconds": bucket_seconds,
        "bytes_examined": reader.bytes_examined,
        "frames_scanned": frame_count,
        "captured_bytes": captured_total,
        "original_bytes": original_total,
        "minimum_timestamp_unix_ns": minimum_timestamp_ns,
        "maximum_timestamp_unix_ns": maximum_timestamp_ns,
        "timeline": timeline,
        "overflow_bucket": overflow if overflowed else None,
        "scan_complete": termination_reason == "eof",
        "timeline_complete": complete,
        "termination_reason": "bucket_limit" if overflowed and termination_reason == "eof" else termination_reason,
        "payload_included": False,
    }


async def _run_pcap_scan(
    file_path: str,
    bucket_seconds: int,
    search_query: dict[str, int | None] | None = None,
) -> str:
    try:
        target = _resolve_input_path(file_path)
    except _PcapInputError as exc:
        return _json(
            {
                "status": "blocked",
                "reason": exc.reason,
                "message": "The local PCAP path is unavailable or outside its configured allowlist.",
            }
        )
    except (OSError, RuntimeError, ValueError):
        return _json(
            {
                "status": "blocked",
                "reason": "path_preflight_failed",
                "message": "The local PCAP path could not be validated safely.",
            }
        )

    cancel_event = threading.Event()
    worker = asyncio.create_task(
        asyncio.to_thread(_scan_timeline, target, bucket_seconds, cancel_event, search_query)
    )
    try:
        result = await asyncio.wait_for(asyncio.shield(worker), timeout=_MAX_SCAN_SECONDS + 2)
    except asyncio.TimeoutError:
        cancel_event.set()
        timeout_result: dict[str, Any] = {
            "status": "partial",
            "filename": target.name,
            "scan_complete": False,
            "termination_reason": "deadline",
            "payload_included": False,
        }
        if search_query is None:
            timeout_result["timeline_complete"] = False
        else:
            timeout_result.update(
                {
                    "filters": search_query,
                    "matches_observed": None,
                    "matches_total": None,
                    "results_truncated": None,
                    "results": [],
                }
            )
        return _json(timeout_result)
    except asyncio.CancelledError:
        cancel_event.set()
        try:
            await asyncio.wait_for(asyncio.shield(worker), timeout=2)
        except Exception:
            pass
        raise
    except _PcapInputError as exc:
        return _json(
            {
                "status": "invalid_pcap" if exc.reason != "file_open_failed" else "blocked",
                "reason": exc.reason,
                "filename": target.name,
                "message": "The file is not a supported, structurally valid classic PCAP.",
                "pcapng_supported": False,
            }
        )
    return _json(result)


async def pcap_timeline_impl(file_path: str, bucket_seconds: int = 1) -> str:
    """Read bounded metadata from one allowlisted local classic PCAP file."""
    if type(bucket_seconds) is not int or not 1 <= bucket_seconds <= _MAX_BUCKET_SECONDS:
        return _json(
            {
                "status": "invalid_input",
                "reason": "invalid_bucket_seconds",
                "message": f"bucket_seconds must be an integer from 1 to {_MAX_BUCKET_SECONDS}.",
            }
        )
    return await _run_pcap_scan(file_path, bucket_seconds)


async def pcap_frame_search_impl(
    file_path: str,
    *,
    start_timestamp_unix_ns: int | None = None,
    end_timestamp_unix_ns: int | None = None,
    min_captured_bytes: int | None = None,
    max_captured_bytes: int | None = None,
    result_limit: int = 50,
) -> str:
    """Return bounded timestamp/length metadata matches from one local PCAP."""
    max_timestamp_ns = 0xFFFFFFFF * 1_000_000_000 + 999_999_999
    time_bounds = (start_timestamp_unix_ns, end_timestamp_unix_ns)
    size_bounds = (min_captured_bytes, max_captured_bytes)
    if all(value is None for value in (*time_bounds, *size_bounds)):
        return _json(
            {
                "status": "invalid_input",
                "reason": "search_filter_required",
                "message": "Provide at least one timestamp or captured-length bound.",
            }
        )
    if any(
        value is not None and (type(value) is not int or not 0 <= value <= max_timestamp_ns)
        for value in time_bounds
    ):
        return _json(
            {
                "status": "invalid_input",
                "reason": "invalid_timestamp_bound",
                "message": "Timestamp bounds must be unsigned Unix nanoseconds within classic PCAP range.",
            }
        )
    if (
        start_timestamp_unix_ns is not None
        and end_timestamp_unix_ns is not None
        and start_timestamp_unix_ns > end_timestamp_unix_ns
    ):
        return _json(
            {
                "status": "invalid_input",
                "reason": "reversed_timestamp_range",
                "message": "The start timestamp must not exceed the end timestamp.",
            }
        )
    if any(
        value is not None and (type(value) is not int or not 0 <= value <= 0xFFFFFFFF)
        for value in size_bounds
    ):
        return _json(
            {
                "status": "invalid_input",
                "reason": "invalid_length_bound",
                "message": "Captured-length bounds must be integers from 0 to 4294967295.",
            }
        )
    if (
        min_captured_bytes is not None
        and max_captured_bytes is not None
        and min_captured_bytes > max_captured_bytes
    ):
        return _json(
            {
                "status": "invalid_input",
                "reason": "reversed_length_range",
                "message": "The minimum captured length must not exceed the maximum.",
            }
        )
    if type(result_limit) is not int or not 1 <= result_limit <= 100:
        return _json(
            {
                "status": "invalid_input",
                "reason": "invalid_result_limit",
                "message": "result_limit must be an integer from 1 to 100.",
            }
        )
    query: dict[str, int | None] = {
        "start_timestamp_unix_ns": start_timestamp_unix_ns,
        "end_timestamp_unix_ns": end_timestamp_unix_ns,
        "min_captured_bytes": min_captured_bytes,
        "max_captured_bytes": max_captured_bytes,
        "result_limit": result_limit,
    }
    return await _run_pcap_scan(file_path, 1, query)
