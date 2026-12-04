"""Read and update per-template GNS3 base configuration files."""

import hashlib
import json
import re
from typing import TYPE_CHECKING, Any
from uuid import UUID

import httpx

from exceptions import GNS3ControllerReleaseFeatureUnsupportedError
from error_utils import create_error_response, redacted_exception_summary
from models import ErrorCode
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import (
    mark_controller_resource_acknowledgement_validated,
    mark_controller_resource_mutation_readback,
)

if TYPE_CHECKING:
    from interfaces import IGns3Client


_MAX_BASE_CONFIG_BYTES = 256 * 1024
_MAX_BASE_CONFIG_RESPONSE_BYTES = 1024 * 1024
_SAFE_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_UNKNOWN_BASE_CONFIG_UPDATE_MESSAGE = (
    "The base-config PUT may have reached GNS3. Read-back is an observation only and does not "
    "establish which actor wrote the content. Do not retry until reviewing the current file state."
)


def _content_size_bytes(content: str) -> int:
    if len(content) > _MAX_BASE_CONFIG_BYTES:
        raise ValueError(f"base config content exceeds {_MAX_BASE_CONFIG_BYTES} UTF-8 bytes")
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


def _controller_release_feature_error(error: Exception) -> str | None:
    if not isinstance(error, GNS3ControllerReleaseFeatureUnsupportedError):
        return None
    details = error.details
    feature = details.get("feature")
    version = details.get("controller_version")
    reason = details.get("reason")
    safe_parts = [
        f"feature={feature}"
        if isinstance(feature, str)
        and feature in {"traffic_markers", "template_base_config"}
        else "feature=unknown",
        f"controller_version={version}"
        if isinstance(version, str) and len(version) <= 128
        else "controller_version=unknown",
        f"reason={reason}"
        if isinstance(reason, str)
        and reason in {"release_too_old", "version_unavailable"}
        else "reason=unknown",
    ]
    return create_error_response(
        error=error.message,
        error_code=error.error_code,
        details="; ".join(safe_parts),
        suggested_action=error.suggestions[0],
    )


def _validate_filename(filename: str) -> str | None:
    if not isinstance(filename, str):
        return "filename must be a string"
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
    template: Any = await gns3.get_template(
        template_id, max_response_bytes=_MAX_BASE_CONFIG_RESPONSE_BYTES
    )
    if not isinstance(template, dict):
        raise ValueError("GNS3 template response must be a JSON object")
    if template.get("template_id") != template_id:
        raise ValueError("GNS3 template detail does not match the requested template ID")
    if type(template.get("builtin")) is not bool:
        raise ValueError("GNS3 template builtin flag must be boolean")
    template_name = template.get("name")
    if not isinstance(template_name, str) or not template_name or len(template_name) > 4096:
        raise ValueError("GNS3 template detail must contain a bounded name")
    raw_files: Any = await gns3.get_template_base_configs(
        template_id, max_response_bytes=_MAX_BASE_CONFIG_RESPONSE_BYTES
    )
    if not isinstance(raw_files, list):
        raise ValueError("GNS3 base-config list response must be a JSON array")
    filenames: list[str] = []
    for item in raw_files:
        if type(item) is not dict or set(item) != {"filename"}:
            raise ValueError("GNS3 base-config list items must contain only filename")
        filename = item.get("filename") if isinstance(item, dict) else None
        if not isinstance(filename, str) or not filename or len(filename) > 4096:
            raise ValueError("GNS3 base-config list items must contain a filename string")
        filenames.append(filename)
    if len(filenames) != len(set(filenames)):
        raise ValueError("GNS3 base-config list contains duplicate filenames")
    return template, sorted(filenames)


def _read_base_config_content(result: Any, template_id: str, filename: str) -> str:
    if (
        not isinstance(result, dict)
        or result.get("template_id") != template_id
        or result.get("filename") != filename
        or not isinstance(result.get("content"), str)
    ):
        raise ValueError("GNS3 base-config response identity or content is invalid")
    return result["content"]


async def _read_base_config_after_update(
    gns3: "IGns3Client", template_id: str, filename: str
) -> tuple[str, str | None, int | None, str | None]:
    try:
        result: Any = await gns3.get_template_base_config(
            template_id,
            filename,
            max_response_bytes=_MAX_BASE_CONFIG_RESPONSE_BYTES,
        )
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            return "target_absent", None, None, None
        return "read_back_unavailable", None, None, None
    except Exception:
        return "read_back_unavailable", None, None, None
    try:
        if type(result) is not dict or set(result) != {"template_id", "filename", "content"}:
            raise ValueError("GNS3 base-config read-back field-set is invalid")
        content = _read_base_config_content(result, template_id, filename)
        size_bytes = _content_size_bytes(content)
        content_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
    except Exception:
        return "read_back_unavailable", None, None, None
    return "target_present", content_sha256, size_bytes, content


async def _unknown_base_config_update_outcome(
    gns3: "IGns3Client",
    template_id: str,
    filename: str,
    expected_content_sha256: str,
    expected_size_bytes: int,
    expected_content: str,
    plan_sha256: str,
    error: Exception,
    observation: tuple[str, str | None, int | None, str | None] | None = None,
) -> str:
    if observation is None:
        mark_controller_resource_mutation_readback("template_base_config_update")
        observation = await _read_base_config_after_update(gns3, template_id, filename)
    state, observed_hash, observed_size, observed_content = observation
    if state == "target_absent":
        reconciliation_state = "target_absent"
    elif state == "read_back_unavailable":
        reconciliation_state = "read_back_unavailable"
    elif (
        observed_content == expected_content
        and observed_hash == expected_content_sha256
        and observed_size == expected_size_bytes
    ):
        reconciliation_state = "desired_content_observed"
    else:
        reconciliation_state = "desired_content_not_observed"
    return json.dumps(
        {
            "status": "update_outcome_unknown",
            "operation": "update_template_base_config",
            "template_id": template_id,
            "filename": filename,
            "reconciliation_state": reconciliation_state,
            "content_sha256": expected_content_sha256,
            "size_bytes": expected_size_bytes,
            "observed_content_sha256": observed_hash,
            "observed_size_bytes": observed_size,
            "plan_sha256": plan_sha256,
            "content_returned": False,
            "causality_established": False,
            "error": redacted_exception_summary(
                error, label="GNS3 template base-config update"
            ),
            "message": _UNKNOWN_BASE_CONFIG_UPDATE_MESSAGE,
        },
        indent=2,
        ensure_ascii=False,
    )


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
    if type(confirm) is not bool:
        return _error("Invalid confirmation", "confirm must be a boolean.", ErrorCode.INVALID_PARAMETER)
    try:
        normalized_id = str(UUID(template_id))
    except (TypeError, ValueError, AttributeError):
        return _error(
            "Invalid template ID",
            "template_id must be a UUID returned by the GNS3 template inventory.",
            ErrorCode.INVALID_PARAMETER,
        )

    if action == "list":
        if filename is not None or content is not None or confirm or expected_plan_sha256 is not None:
            return _error(
                "Unexpected base-config parameters",
                "List accepts no filename, content, confirm, or expected_plan_sha256 parameters.",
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
            release_error = _controller_release_feature_error(exc)
            if release_error is not None:
                return release_error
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
        if content is not None or confirm or expected_plan_sha256 is not None:
            return _error(
                "Unexpected base-config parameters",
                "Get accepts only filename; content, confirm, and expected_plan_sha256 are not allowed.",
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
            result: Any = await gns3.get_template_base_config(
                normalized_id,
                filename,
                max_response_bytes=_MAX_BASE_CONFIG_RESPONSE_BYTES,
            )
            base_config_content = _read_base_config_content(result, normalized_id, filename)
            try:
                content_size = _content_size_bytes(base_config_content)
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
                    "content": base_config_content,
                    "size_bytes": content_size,
                    "sensitive_content_possible": True,
                    "warning": "Base configuration may contain passwords or other secrets.",
                },
                indent=2,
                ensure_ascii=False,
            )
        except Exception as exc:
            release_error = _controller_release_feature_error(exc)
            if release_error is not None:
                return release_error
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
    if expected_plan_sha256 is not None and not confirm:
        return _error(
            "Unexpected plan confirmation",
            "expected_plan_sha256 is accepted only with confirm=True.",
            ErrorCode.INVALID_PARAMETER,
        )
    if confirm:
        if expected_plan_sha256 is None:
            return _error(
                "Plan confirmation is required",
                "Pass the plan_sha256 value returned by the preview as expected_plan_sha256.",
                ErrorCode.MISSING_PARAMETER,
            )
        if (
            not isinstance(expected_plan_sha256, str)
            or re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None
        ):
            return _error(
                "Invalid plan confirmation",
                "expected_plan_sha256 must be a 64-character SHA-256 value from the preview.",
                ErrorCode.INVALID_PARAMETER,
            )

    try:
        template, filenames = await _load_template_and_filenames(gns3, normalized_id)
        if template["builtin"]:
            return _error(
                "Built-in template base configs cannot be changed",
                "GNS3 protects built-in templates from modification.",
                ErrorCode.INVALID_PARAMETER,
            )
        current_content: str | None = None
        file_exists = filename in filenames
        if file_exists:
            current_result: Any = await gns3.get_template_base_config(
                normalized_id,
                filename,
                max_response_bytes=_MAX_BASE_CONFIG_RESPONSE_BYTES,
            )
            current_content = _read_base_config_content(current_result, normalized_id, filename)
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

        current_template, current_filenames = await _load_template_and_filenames(
            gns3, normalized_id
        )
        if current_template["builtin"]:
            return _error(
                "Built-in template base configs cannot be changed",
                "GNS3 protects built-in templates from modification.",
                ErrorCode.INVALID_PARAMETER,
            )
        current_exists = filename in current_filenames
        latest_content: str | None = None
        if current_exists:
            current_result = await gns3.get_template_base_config(
                normalized_id,
                filename,
                max_response_bytes=_MAX_BASE_CONFIG_RESPONSE_BYTES,
            )
            latest_content = _read_base_config_content(current_result, normalized_id, filename)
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

        ensure_mutations_allowed("GNS3 operation 'update_template_base_config'")
        try:
            result = await gns3.update_template_base_config(normalized_id, filename, content)
            if (
                type(result) is not dict
                or set(result) != {"template_id", "filename", "content"}
                or result.get("template_id") != normalized_id
                or result.get("filename") != filename
                or result.get("content") != content
            ):
                raise ValueError(
                    "GNS3 base-config update acknowledgement does not match the request"
                )
        except MutationPolicyError:
            raise
        except Exception as exc:
            release_error = _controller_release_feature_error(exc)
            if release_error is not None:
                return release_error
            return await _unknown_base_config_update_outcome(
                gns3,
                normalized_id,
                filename,
                current_identity["new_content_sha256"],
                new_size,
                content,
                current_hash,
                exc,
            )
        mark_controller_resource_acknowledgement_validated(
            "template_base_config_update"
        )
        mark_controller_resource_mutation_readback("template_base_config_update")
        observation = await _read_base_config_after_update(gns3, normalized_id, filename)
        readback_state, observed_hash, observed_size, observed_content = observation
        if (
            readback_state == "target_present"
            and observed_content == content
            and observed_hash == identity["new_content_sha256"]
            and observed_size == new_size
        ):
            return json.dumps(
                {
                    "status": "updated",
                    "template_id": normalized_id,
                    "filename": filename,
                    "file_created": not current_exists,
                    "size_bytes": new_size,
                    "content_sha256": identity["new_content_sha256"],
                    "plan_sha256": current_hash,
                    "content_returned": False,
                    "verification_state": "desired_content_observed",
                    "observed_content_sha256": observed_hash,
                    "observed_size_bytes": observed_size,
                    "causality_established": False,
                },
                indent=2,
                ensure_ascii=False,
            )
        verification_error = ValueError(
            "GNS3 base-config read-back did not match the requested content"
        )
        return await _unknown_base_config_update_outcome(
            gns3,
            normalized_id,
            filename,
            identity["new_content_sha256"],
            new_size,
            content,
            current_hash,
            verification_error,
            observation=observation,
        )
    except Exception as exc:
        release_error = _controller_release_feature_error(exc)
        if release_error is not None:
            return release_error
        return _error(
            "Failed to update template base config",
            redacted_exception_summary(exc, label="GNS3 template base-config update"),
        )
