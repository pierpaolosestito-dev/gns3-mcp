"""Read-only GNS3 appliance image compatibility tools."""

import asyncio
import json
import re
from typing import TYPE_CHECKING, Any, Literal

from error_utils import create_error_response, redacted_exception_summary
from models import (
    ErrorCode,
    ImageCompatibilityCatalog,
    ImageCompatibilityResult,
)

if TYPE_CHECKING:
    from interfaces import IGns3Client


_MAX_COMPATIBILITY_RESPONSE_BYTES = 8 * 1024 * 1024
_MAX_COMPATIBILITY_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_COMPATIBILITY_CHECKSUMS = 1_000
_COMPATIBILITY_REQUEST_TIMEOUT_SECONDS = 20.0
_COMPATIBILITY_DEADLINE_SECONDS = 45.0


def _bounded_compatibility_json(payload: dict[str, Any]) -> str | None:
    encoder = json.JSONEncoder(indent=2, ensure_ascii=True, allow_nan=False)
    chunks: list[str] = []
    size = 0
    for chunk in encoder.iterencode(payload):
        size += len(chunk.encode("utf-8"))
        if size > _MAX_COMPATIBILITY_OUTPUT_BYTES:
            return None
        chunks.append(chunk)
    return "".join(chunks)


def _output_limit_error(*, action: str, checksums: list[str] | None) -> str:
    return create_error_response(
        error="GNS3 image compatibility output exceeds the local byte limit",
        error_code=ErrorCode.GNS3_API_ERROR.value,
        details=(
            f"The serialized compatibility result exceeded {_MAX_COMPATIBILITY_OUTPUT_BYTES} bytes."
        ),
        suggested_action=(
            "For action='check', split the checksum list into smaller requests; "
            "the full catalog cannot be narrowed by this tool."
        ),
        context={
            "action": action,
            "checksum_count": len(checksums) if checksums else 0,
        },
    )


def _validation_error(message: str, *, action: str, checksums: list[str] | None = None) -> str:
    return create_error_response(
        error="Invalid image compatibility request",
        error_code=ErrorCode.INVALID_PARAMETER.value,
        details=message,
        suggested_action=(
            f"Use action='catalog', or action='check' with 1 to {_MAX_COMPATIBILITY_CHECKSUMS} MD5 checksums "
            "containing exactly 32 hexadecimal characters."
        ),
        context={"action": action, "checksum_count": len(checksums) if checksums else 0},
    )


async def image_compatibility_impl(
    gns3: "IGns3Client",
    action: Literal["catalog", "check"],
    checksums: list[str] | None = None,
) -> str:
    """Read the compatibility catalog or match caller-supplied MD5 checksums."""
    if action not in {"catalog", "check"}:
        return _validation_error("action must be 'catalog' or 'check'", action=action)

    if action == "catalog":
        if checksums is not None:
            return _validation_error(
                "checksums must be omitted when action is 'catalog'",
                action=action,
                checksums=checksums,
            )
    else:
        if type(checksums) is not list or not checksums:
            return _validation_error(
                "checksums are required when action is 'check'",
                action=action,
                checksums=checksums,
            )
        if len(checksums) > _MAX_COMPATIBILITY_CHECKSUMS:
            return _validation_error(
                f"GNS3 accepts at most {_MAX_COMPATIBILITY_CHECKSUMS} checksums per request",
                action=action,
                checksums=checksums,
            )
        if any(
            not isinstance(checksum, str)
            or re.fullmatch(r"[a-fA-F0-9]{32}", checksum) is None
            for checksum in checksums
        ):
            return _validation_error(
                "every checksum must be a 32-character hexadecimal MD5 value",
                action=action,
                checksums=checksums,
            )

    async def read_compatibility() -> str:
        if action == "catalog":
            catalog: Any = await gns3.get_image_compatibility_catalog(
                max_response_bytes=_MAX_COMPATIBILITY_RESPONSE_BYTES,
                timeout=_COMPATIBILITY_REQUEST_TIMEOUT_SECONDS,
            )
            result = ImageCompatibilityCatalog.model_validate(catalog)
            payload = {
                "action": "catalog",
                "catalog": result.model_dump(mode="json"),
                "note": (
                    "Known sizes can help avoid hashing obvious nonmatches; size alone "
                    "does not identify an appliance image."
                ),
            }
        else:
            assert checksums is not None
            matches: Any = await gns3.check_image_compatibility(
                checksums,
                max_response_bytes=_MAX_COMPATIBILITY_RESPONSE_BYTES,
                timeout=_COMPATIBILITY_REQUEST_TIMEOUT_SECONDS,
            )
            if not isinstance(matches, list) or any(not isinstance(item, dict) for item in matches):
                raise ValueError("GNS3 compatibility response must be an array of objects")
            if len(matches) > _MAX_COMPATIBILITY_CHECKSUMS:
                raise ValueError(
                    "GNS3 compatibility response exceeds the request checksum count limit"
                )
            results = [ImageCompatibilityResult.model_validate(item) for item in matches]
            payload = {
                "action": "check",
                "checksum_type": "MD5",
                "count": len(results),
                "results": [item.model_dump(mode="json") for item in results],
                "note": (
                    "A match identifies appliance definitions with the same checksum. It does "
                    "not prove that the image is installed, reachable by a selected compute, "
                    "bootable, or licensed for use."
                ),
            }
        serialized = _bounded_compatibility_json(payload)
        if serialized is None:
            return _output_limit_error(action=action, checksums=checksums)
        return serialized

    try:
        return await asyncio.wait_for(
            read_compatibility(), timeout=_COMPATIBILITY_DEADLINE_SECONDS
        )
    except Exception as exc:
        return _api_error(action=action, exc=exc, checksums=checksums)


def _api_error(
    *, action: str, exc: Exception, checksums: list[str] | None = None
) -> str:
    return create_error_response(
        error="GNS3 image compatibility request failed",
        error_code=ErrorCode.GNS3_API_ERROR.value,
        details=redacted_exception_summary(exc, label="GNS3 image compatibility request"),
        suggested_action=(
            "Check the GNS3 controller version and confirm that the image "
            "compatibility API is supported."
        ),
        context={
            "action": action,
            "checksum_count": len(checksums) if checksums else 0,
            "exception": redacted_exception_summary(exc, label="GNS3 image compatibility request"),
        },
    )
