"""Read and update per-template GNS3 base configuration files."""

import hashlib
import json
import re
from typing import TYPE_CHECKING, Any
from uuid import UUID

from error_utils import create_error_response, redacted_exception_summary
from models import ErrorCode

if TYPE_CHECKING:
    from interfaces import IGns3Client


_MAX_BASE_CONFIG_BYTES = 256 * 1024
_SAFE_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def _content_size_bytes(content: str) -> int:
    try:
        size = len(content.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError("base config content must be valid UTF-8 text") from exc
    if size > _MAX_BASE_CONFIG_BYTES:
        raise ValueError(f"base config content exceeds {_MAX_BASE_CONFIG_BYTES} UTF-8 bytes")
    return size


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action=(
            "Check the template UUID, listed base-config filename, content size, and GNS3 privileges."
        ),
    )


def _validate_filename(filename: str) -> str | None:
    if filename in {".", ".."} or _SAFE_FILENAME.fullmatch(filename) is None:
        return (
            "filename must be a plain basename of 1 to 128 letters, digits, dots, "
            "underscores, or hyphens"
        )
    return None


def _plan_hash(
    template_id: str,
    filename: str,
    current_content: str | None,
    new_content: str,
) -> tuple[str, dict[str, Any]]:
    current_hash = (
        hashlib.sha256(current_content.encode("utf-8")).hexdigest()
        if current_content is not None
        else None
    )
    new_bytes = new_content.encode("utf-8")
    new_hash = hashlib.sha256(new_bytes).hexdigest()
    identity = {
        "template_id": template_id,
        "filename": filename,
        "current_content_sha256": current_hash,
        "new_content_sha256": new_hash,
        "new_size_bytes": len(new_bytes),
    }
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    plan_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return plan_hash, identity


async def _load_template_and_filenames(
    gns3: "IGns3Client", template_id: str
) -> tuple[dict[str, Any], list[str]]:
    template: Any = await gns3.get_template(template_id)
    if not isinstance(template, dict):
        raise ValueError("GNS3 template response must be a JSON object")
    raw_files: Any = await gns3.get_template_base_configs(template_id)
    if not isinstance(raw_files, list):
        raise ValueError("GNS3 base-config list response must be a JSON array")
    filenames: list[str] = []
    for item in raw_files:
        filename = item.get("filename") if isinstance(item, dict) else None
        if not isinstance(filename, str):
            raise ValueError("GNS3 base-config list items must contain a filename string")
        filenames.append(filename)
    return template, sorted(set(filenames))


async def template_base_config_impl(
    gns3: "IGns3Client",
    action: str,
    template_id: str,
    filename: str | None = None,
    content: str | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """List/read configs or preview and update one safe per-template file."""
    if action not in {"list", "get", "update"}:
        return _error("Invalid base-config action", action, ErrorCode.INVALID_PARAMETER)
    try:
        normalized_id = str(UUID(template_id))
    except (TypeError, ValueError, AttributeError):
        return _error(
            "Invalid template ID",
            "template_id must be a UUID returned by the GNS3 template inventory.",
            ErrorCode.INVALID_PARAMETER,
        )

    if action == "list":
        if filename is not None or content is not None or confirm:
            return _error(
                "Unexpected base-config parameters",
                "The list action does not accept filename, content, or confirmation parameters.",
                ErrorCode.INVALID_PARAMETER,
            )
        try:
            template, filenames = await _load_template_and_filenames(gns3, normalized_id)
            return json.dumps(
                {
                    "template_id": normalized_id,
                    "template_name": template.get("name"),
                    "filenames": filenames,
                    "count": len(filenames),
                },
                indent=2,
                ensure_ascii=False,
            )
        except Exception as exc:
            return _error(
                "Failed to list template base configs",
                redacted_exception_summary(exc, label="GNS3 template base-config inventory"),
            )

    if filename is None:
        return _error(
            "Missing filename",
            f"filename is required for action '{action}'.",
            ErrorCode.MISSING_PARAMETER,
        )
    filename_error = _validate_filename(filename)
    if filename_error:
        return _error("Invalid base-config filename", filename_error, ErrorCode.INVALID_PARAMETER)

    if action == "get":
        if content is not None or confirm:
            return _error(
                "Unexpected base-config parameters",
                "The get action does not accept content or confirmation parameters.",
                ErrorCode.INVALID_PARAMETER,
            )
        try:
            template, filenames = await _load_template_and_filenames(gns3, normalized_id)
            if filename not in filenames:
                return _error(
                    "Base config not found",
                    f"'{filename}' is not listed for template '{normalized_id}'.",
                    ErrorCode.TEMPLATE_NOT_FOUND,
                )
            result: Any = await gns3.get_template_base_config(normalized_id, filename)
            if not isinstance(result, dict) or not isinstance(result.get("content"), str):
                raise ValueError("GNS3 base-config response must contain text content")
            try:
                content_size = _content_size_bytes(result["content"])
            except ValueError as exc:
                return _error(
                    "Base config exceeds the read limit",
                    "The controller response exceeded the configured base-config limit.",
                    ErrorCode.INVALID_PARAMETER,
                )
            return json.dumps(
                {
                    "template_id": normalized_id,
                    "template_name": template.get("name"),
                    "filename": filename,
                    "content": result["content"],
                    "size_bytes": content_size,
                    "sensitive_content_possible": True,
                    "warning": "Base configuration may contain passwords or other secrets.",
                },
                indent=2,
                ensure_ascii=False,
            )
        except Exception as exc:
            return _error(
                "Failed to read template base config",
                redacted_exception_summary(exc, label="GNS3 template base-config read"),
            )

    if content is None:
        return _error(
            "Missing content",
            "content is required for action 'update'.",
            ErrorCode.MISSING_PARAMETER,
        )
    if not isinstance(content, str):
        return _error("Invalid content", "content must be a string.", ErrorCode.INVALID_PARAMETER)
    try:
        new_size = _content_size_bytes(content)
    except ValueError as exc:
        return _error(
            "Invalid base config content",
            "Base config content is invalid or exceeds the configured limit.",
            ErrorCode.INVALID_PARAMETER,
        )
    if "\x00" in content:
        return _error(
            "Invalid content",
            "content must not contain a NUL character.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        template, filenames = await _load_template_and_filenames(gns3, normalized_id)
        if template.get("builtin"):
            return _error(
                "Built-in template base configs cannot be changed",
                "GNS3 protects built-in templates from modification.",
                ErrorCode.INVALID_PARAMETER,
            )
        current_content: str | None = None
        file_exists = filename in filenames
        if file_exists:
            current_result: Any = await gns3.get_template_base_config(normalized_id, filename)
            if not isinstance(current_result, dict) or not isinstance(
                current_result.get("content"), str
            ):
                raise ValueError("GNS3 base-config response must contain text content")
            current_content = current_result["content"]
            _content_size_bytes(current_content)

        plan_hash, identity = _plan_hash(normalized_id, filename, current_content, content)
        preview = {
            "status": "preview",
            "operation": "update_template_base_config",
            "template_id": normalized_id,
            "template_name": template.get("name"),
            "filename": filename,
            "file_exists": file_exists,
            "file_will_be_created": not file_exists,
            "current_content_sha256": identity["current_content_sha256"],
            "new_content_sha256": identity["new_content_sha256"],
            "new_size_bytes": identity["new_size_bytes"],
            "plan_sha256": plan_hash,
            "confirmation_required": True,
            "sensitive_content_possible": True,
            "concurrency_note": (
                "The file is re-read before update, but GNS3 exposes no conditional write precondition; "
                "a narrow race remains between that read and the PUT."
            ),
        }
        if current_content == content:
            preview["status"] = "no_change"
            preview["confirmation_required"] = False
            preview["message"] = "The stored base config already has this content."
            return json.dumps(preview, indent=2, ensure_ascii=False)
        if not confirm:
            preview["next_action"] = (
                "Review the filename and content hashes; repeat with confirm=True and the same plan_sha256."
            )
            return json.dumps(preview, indent=2, ensure_ascii=False)

        if expected_plan_sha256 is None:
            return _error(
                "Plan confirmation is required",
                "Pass the plan_sha256 value returned by the preview as expected_plan_sha256.",
                ErrorCode.MISSING_PARAMETER,
            )
        if re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None:
            return _error(
                "Invalid plan confirmation",
                "expected_plan_sha256 must be a 64-character SHA-256 value from the preview.",
                ErrorCode.INVALID_PARAMETER,
            )

        current_template, current_filenames = await _load_template_and_filenames(
            gns3, normalized_id
        )
        if current_template.get("builtin"):
            return _error(
                "Built-in template base configs cannot be changed",
                "GNS3 protects built-in templates from modification.",
                ErrorCode.INVALID_PARAMETER,
            )
        current_exists = filename in current_filenames
        latest_content: str | None = None
        if current_exists:
            current_result = await gns3.get_template_base_config(normalized_id, filename)
            if not isinstance(current_result, dict) or not isinstance(
                current_result.get("content"), str
            ):
                raise ValueError("GNS3 base-config response must contain text content")
            latest_content = current_result["content"]
            _content_size_bytes(latest_content)
        current_hash, current_identity = _plan_hash(
            normalized_id, filename, latest_content, content
        )
        if expected_plan_sha256.lower() != current_hash:
            preview.update(
                {
                    "status": "changed_since_preview",
                    "file_exists": current_exists,
                    "file_will_be_created": not current_exists,
                    "current_content_sha256": current_identity["current_content_sha256"],
                    "plan_sha256": current_hash,
                    "next_action": "Review current file state and confirm again with this plan_sha256.",
                }
            )
            return json.dumps(preview, indent=2, ensure_ascii=False)

        result = await gns3.update_template_base_config(normalized_id, filename, content)
        if not isinstance(result, dict):
            raise ValueError("GNS3 base-config update response must be a JSON object")
        return json.dumps(
            {
                "status": "updated",
                "template_id": normalized_id,
                "filename": filename,
                "file_created": not current_exists,
                "size_bytes": new_size,
                "content_sha256": identity["new_content_sha256"],
                "content_returned": False,
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error(
            "Failed to update template base config",
            redacted_exception_summary(exc, label="GNS3 template base-config update"),
        )
