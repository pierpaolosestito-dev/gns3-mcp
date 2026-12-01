"""Read IOU license presence without exposing license material."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any

from admin_profile import (
    AdminIdentityRequiredError,
    AdminProfileDisabledError,
    require_verified_superadmin,
)

if TYPE_CHECKING:
    from interfaces import IGns3Client


_RESPONSE_BYTES = 1024 * 1024
_IDENTITY_TIMEOUT_SECONDS = 10.0
_READ_TIMEOUT_SECONDS = 20.0
_DEADLINE_SECONDS = 30.0
_OUTPUT_BYTES = 8 * 1024


def _failure(category: str) -> str:
    return json.dumps(
        {"status": "error", "failure_category": category},
        separators=(",", ":"),
    )


def _serialize_result(payload: dict[str, Any]) -> str:
    result = json.dumps(payload, separators=(",", ":"))
    if len(result.encode("utf-8")) > _OUTPUT_BYTES:
        return _failure("output_limit_exceeded")
    return result


def _remaining(deadline: float) -> float:
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        raise asyncio.TimeoutError
    return remaining


def _read_error_category(error: Exception) -> str:
    if type(error).__name__ == "GNS3ResponseTooLargeError":
        return "response_too_large"
    return "controller_unavailable"


async def iou_license_status_impl(
    gns3: "IGns3Client", *, admin_profile_enabled: bool
) -> str:
    """Return only whether controller IOU license content is present and its check flag."""
    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    try:
        await asyncio.wait_for(
            require_verified_superadmin(
                gns3,
                enabled=admin_profile_enabled,
                operation="IOU license status",
            ),
            timeout=min(_IDENTITY_TIMEOUT_SECONDS, _remaining(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except AdminProfileDisabledError:
        return _failure("admin_profile_disabled")
    except AdminIdentityRequiredError:
        return _failure("superadmin_required")
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    except Exception:
        return _failure("superadmin_required")

    try:
        timeout = min(_READ_TIMEOUT_SECONDS, _remaining(deadline))
        raw = await asyncio.wait_for(
            gns3.get_iou_license(
                max_response_bytes=_RESPONSE_BYTES,
                timeout=timeout,
            ),
            timeout=timeout,
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    except Exception as exc:
        return _failure(_read_error_category(exc))

    if not isinstance(raw, dict):
        return _failure("invalid_upstream_response")
    content = raw.get("iourc_content")
    license_check = raw.get("license_check")
    if not isinstance(content, str) or type(license_check) is not bool:
        return _failure("invalid_upstream_response")
    if asyncio.get_running_loop().time() > deadline:
        return _failure("deadline_exceeded")
    return _serialize_result(
        {
            "status": "complete",
            "license_content_present": bool(content),
            "license_check": license_check,
        }
    )
