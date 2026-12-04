"""Confirmed, bounded export of one exact GNS3 symbol to an allowlisted local directory."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import tempfile
from pathlib import Path
from typing import Any

from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import (
    mark_local_file_publication_outcome,
    mark_local_file_publication_started,
)
from tools.symbol_tools import (
    _read_verified_symbol_raw,
    _symbol_dimensions,
)

_PLAN_KEY = secrets.token_bytes(32)
_MAX_BYTES = 8 * 1024 * 1024
_TOTAL_TIMEOUT_SECONDS = 120.0
_OUTPUT_MAX_BYTES = 32 * 1024
_OUTPUT_FILENAME = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.(?:svg|png|gif|jpe?g)$", re.IGNORECASE
)
_HASH_TEXT = re.compile(r"^[a-fA-F0-9]{64}$")
_WINDOWS_RESERVED_NAME = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9]|LPT[1-9])(?:\..*)?$",
    re.IGNORECASE,
)
_REPARSE_POINT = 0x400
_FILE_ATTRIBUTE = "st_file_attributes"


def _json(value: dict[str, Any]) -> str:
    output = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if len(output.encode("utf-8")) > _OUTPUT_MAX_BYTES:
        raise ValueError("Symbol export result exceeds the output limit")
    return output


def _fingerprint(plan: dict[str, Any]) -> str:
    canonical = json.dumps(
        plan,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _is_reparse(stat_result: os.stat_result) -> bool:
    return stat.S_ISLNK(stat_result.st_mode) or bool(
        getattr(stat_result, _FILE_ATTRIBUTE, 0) & _REPARSE_POINT
    )


def _reject_reparse_components(path: Path) -> None:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            info = os.lstat(current)
        except OSError as exc:
            raise ValueError("A symbol export path component could not be inspected") from exc
        if _is_reparse(info):
            raise PermissionError("Symbol export paths cannot contain symlinks or reparse points")


def _load_roots() -> tuple[Path, ...]:
    raw_value = os.getenv("GNS3_SYMBOL_EXPORT_ALLOWED_DIRS", "").strip()
    if not raw_value:
        raise PermissionError("GNS3_SYMBOL_EXPORT_ALLOWED_DIRS is not configured")

    roots: list[Path] = []
    for item in raw_value.split(os.pathsep):
        if not item.strip():
            continue
        configured = Path(item.strip()).expanduser()
        _reject_reparse_components(configured)
        root = configured.resolve(strict=True)
        if not root.is_dir():
            raise ValueError("A configured symbol export root is not a directory")
        roots.append(root)
    if not roots:
        raise PermissionError("GNS3_SYMBOL_EXPORT_ALLOWED_DIRS has no valid directories")
    return tuple(roots)


def _output_target(output_path: str, roots: tuple[Path, ...]) -> Path:
    if not isinstance(output_path, str) or not output_path or len(output_path) > 4096:
        raise ValueError("output_path must name one local symbol file")
    raw_target = Path(output_path).expanduser()
    filename = raw_target.name
    if (
        not filename
        or filename in {".", ".."}
        or filename.endswith((".", " "))
        or _OUTPUT_FILENAME.fullmatch(filename) is None
        or _WINDOWS_RESERVED_NAME.fullmatch(filename) is not None
        or any(ord(char) < 32 or ord(char) == 127 for char in filename)
    ):
        raise ValueError("output_path must end in a safe ASCII .svg/.png/.gif/.jpg/.jpeg filename")

    raw_parent = Path(os.path.abspath(raw_target.parent))
    _reject_reparse_components(raw_parent)
    parent = raw_parent.resolve(strict=True)
    if not parent.is_dir():
        raise ValueError("The symbol export destination directory does not exist")
    if not any(parent.is_relative_to(root) for root in roots):
        raise PermissionError("The symbol export destination is outside its configured allowlist")

    target = parent / filename
    if os.path.lexists(target):
        raise FileExistsError("The symbol export destination already exists")
    return target


def _plan(
    symbol: Any,
    raw: bytes,
    filetype: str,
    target: Path,
) -> dict[str, Any]:
    if not isinstance(raw, bytes) or len(raw) > _MAX_BYTES:
        raise ValueError("The raw symbol bytes exceed the supported export limit")
    extension = target.suffix.casefold()
    expected_extensions = {
        "svg": {".svg"},
        "png": {".png"},
        "gif": {".gif"},
        "jpeg": {".jpg", ".jpeg"},
    }
    if extension not in expected_extensions.get(filetype, set()):
        raise ValueError("The destination extension does not match the detected symbol format")
    return {
        "symbol": symbol.model_dump(mode="json"),
        "symbol_sha256": hashlib.sha256(raw).hexdigest(),
        "byte_count": len(raw),
        "filetype": filetype,
        "destination_identity": str(target),
        "destination_file_name": target.name,
        "max_bytes": _MAX_BYTES,
        "timeout_seconds": _TOTAL_TIMEOUT_SECONDS,
        "effects": ["Create one new local file; never overwrite an existing destination."],
    }


def _preview(
    plan: dict[str, Any],
    fingerprint: str,
    *,
    status: str,
    message: str,
) -> str:
    return _json(
        {
            "status": status,
            "message": message,
            "symbol_id": plan["symbol"]["symbol_id"],
            "source_filename": plan["symbol"]["filename"],
            "builtin": plan["symbol"]["builtin"],
            "filetype": plan["filetype"],
            "byte_count": plan["byte_count"],
            "symbol_sha256": plan["symbol_sha256"],
            "output_file_name": plan["destination_file_name"],
            "destination_path_returned": False,
            "max_bytes": plan["max_bytes"],
            "timeout_seconds": plan["timeout_seconds"],
            "effects": plan["effects"],
            "plan_hmac_sha256": fingerprint,
            "confirmation_required": status in {"ready_for_confirmation", "confirmation_required"},
            "next_action": (
                "Repeat with confirm=true and this exact expected_plan_hmac_sha256."
                if status in {"ready_for_confirmation", "confirmation_required"}
                else None
            ),
        }
    )


def _publish_no_overwrite(target: Path, raw: bytes) -> None:
    _reject_reparse_components(target.parent)
    if os.path.lexists(target):
        raise FileExistsError("The symbol export destination already exists")

    fd, staging_name = tempfile.mkstemp(
        dir=target.parent,
        prefix=f".{target.stem}.",
        suffix=".symbol.part",
    )
    staging = Path(staging_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        _reject_reparse_components(target.parent)
        os.link(staging, target)
    finally:
        try:
            staging.unlink(missing_ok=True)
        except OSError:
            pass


def _consume_publication_task_result(task: asyncio.Task[Any]) -> None:
    if task.cancelled():
        return
    try:
        task.exception()
    except BaseException:
        pass


def _settled_publication_outcome(task: asyncio.Task[Any]) -> str:
    if not task.done() or task.cancelled():
        return "unknown"
    try:
        task.result()
    except Exception:
        return "not_published"
    except BaseException:
        return "unknown"
    return "published"


async def _critical_io(function: Any, *args: Any) -> Any:
    task = asyncio.create_task(asyncio.to_thread(function, *args))
    try:
        result = await asyncio.shield(task)
    except asyncio.CancelledError:
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            mark_local_file_publication_outcome(_settled_publication_outcome(task))
            if not task.done():
                task.add_done_callback(_consume_publication_task_result)
            raise
        except Exception:
            mark_local_file_publication_outcome("not_published")
        else:
            mark_local_file_publication_outcome("published")
        raise
    except Exception:
        mark_local_file_publication_outcome("not_published")
        raise
    mark_local_file_publication_outcome("published")
    return result


async def symbol_export_impl(
    gns3: Any,
    *,
    symbol_id: str,
    output_path: str,
    confirm: bool = False,
    expected_plan_hmac_sha256: str | None = None,
) -> str:
    """Preview or confirm one capped, no-overwrite symbol export to an allowlisted path."""
    if type(confirm) is not bool:
        raise ValueError("confirm must be a boolean")

    try:
        roots = _load_roots()
        target = _output_target(output_path, roots)
        symbol, raw = await asyncio.wait_for(
            _read_verified_symbol_raw(gns3, symbol_id), timeout=_TOTAL_TIMEOUT_SECONDS
        )
        _, _, filetype = _symbol_dimensions(raw)
        plan = _plan(symbol, raw, filetype, target)
        fingerprint = _fingerprint(plan)
    except asyncio.CancelledError:
        raise
    except FileExistsError:
        return _json(
            {
                "status": "destination_exists",
                "message": "The selected symbol destination already exists; files are never overwritten.",
            }
        )
    except PermissionError:
        return _json(
            {
                "status": "blocked",
                "failure_category": "symbol_export_allowlist_blocked",
                "message": "Symbol export is disabled or the selected destination is outside its configured directory allowlist.",
                "next_action": "Configure GNS3_SYMBOL_EXPORT_ALLOWED_DIRS with an existing local directory and choose a new image filename inside it.",
            }
        )
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "failure_category": "symbol_export_preflight_failed",
                "error_type": type(exc).__name__,
                "message": "The symbol, file format, destination, or bounded controller read could not be validated.",
            }
        )

    if not confirm:
        return _preview(
            plan,
            fingerprint,
            status="ready_for_confirmation",
            message="Review the exact controller symbol and new local filename, then confirm this export.",
        )
    if (
        not isinstance(expected_plan_hmac_sha256, str)
        or _HASH_TEXT.fullmatch(expected_plan_hmac_sha256) is None
    ):
        return _preview(
            plan,
            fingerprint,
            status="confirmation_required",
            message="No file was created; provide the exact 64-character preview fingerprint.",
        )
    if not hmac.compare_digest(expected_plan_hmac_sha256.casefold(), fingerprint):
        return _preview(
            plan,
            fingerprint,
            status="plan_changed",
            message="The symbol bytes, inventory metadata, allowlist, or destination changed; no file was created.",
        )

    try:
        rechecked_roots = _load_roots()
        rechecked_target = _output_target(output_path, rechecked_roots)
        rechecked_symbol, rechecked_raw = await asyncio.wait_for(
            _read_verified_symbol_raw(gns3, symbol_id), timeout=_TOTAL_TIMEOUT_SECONDS
        )
        _, _, rechecked_filetype = _symbol_dimensions(rechecked_raw)
        rechecked_plan = _plan(rechecked_symbol, rechecked_raw, rechecked_filetype, rechecked_target)
        rechecked_fingerprint = _fingerprint(rechecked_plan)
    except asyncio.CancelledError:
        raise
    except FileExistsError:
        return _json(
            {
                "status": "destination_exists",
                "message": "The destination appeared after preview; no file was overwritten.",
            }
        )
    except PermissionError:
        return _json(
            {
                "status": "blocked",
                "failure_category": "symbol_export_allowlist_blocked",
                "message": "The output directory or allowlist changed after preview; no file was created.",
            }
        )
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "failure_category": "symbol_export_recheck_failed",
                "error_type": type(exc).__name__,
                "message": "No file was created because the bounded final symbol recheck failed.",
            }
        )

    if not hmac.compare_digest(rechecked_fingerprint, expected_plan_hmac_sha256.casefold()):
        return _preview(
            rechecked_plan,
            rechecked_fingerprint,
            status="plan_changed",
            message="The symbol bytes, inventory metadata, allowlist, or destination changed during recheck.",
        )

    try:
        ensure_mutations_allowed("local GNS3 symbol export")
    except MutationPolicyError:
        return _preview(
            rechecked_plan,
            rechecked_fingerprint,
            status="blocked",
            message="The mutation policy blocked local symbol file creation before staging.",
        )
    except ValueError:
        return _preview(
            rechecked_plan,
            rechecked_fingerprint,
            status="blocked",
            message="The mutation policy configuration is invalid; no file was created.",
        )

    try:
        mark_local_file_publication_started(rechecked_target.name)
        await _critical_io(_publish_no_overwrite, rechecked_target, rechecked_raw)
    except asyncio.CancelledError:
        raise
    except FileExistsError:
        return _json(
            {
                "status": "destination_exists",
                "message": "The destination appeared before publication; no existing file was overwritten.",
            }
        )
    except Exception as exc:
        return _json(
            {
                "status": "failed",
                "failure_category": "symbol_export_publish_failed",
                "error_type": type(exc).__name__,
                "message": "The symbol file could not be published; inspect the selected local directory before retrying.",
            }
        )

    return _json(
        {
            "status": "created",
            "message": "The verified symbol bytes were written to one new local file.",
            "symbol_id": rechecked_symbol.symbol_id,
            "output_file_name": rechecked_target.name,
            "destination_path_returned": False,
            "filetype": rechecked_filetype,
            "byte_count": len(rechecked_raw),
            "symbol_sha256": hashlib.sha256(rechecked_raw).hexdigest(),
            "plan_hmac_sha256": rechecked_fingerprint,
            "existing_files_overwritten": False,
        }
    )
