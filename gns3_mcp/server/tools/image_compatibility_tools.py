"""Read-only GNS3 appliance image compatibility tools."""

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


def _validation_error(message: str, *, action: str, checksums: list[str] | None = None) -> str:
    return create_error_response(
        error="Invalid image compatibility request",
        error_code=ErrorCode.INVALID_PARAMETER.value,
        details=message,
        suggested_action=(
            "Use action='catalog', or action='check' with 1 to 1000 MD5 checksums "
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
    if action == "catalog":
        if checksums is not None:
            return _validation_error(
                "checksums must be omitted when action is 'catalog'",
                action=action,
                checksums=checksums,
            )
        try:
            catalog: Any = await gns3.get_image_compatibility_catalog()
            result = ImageCompatibilityCatalog.model_validate(catalog)
            return json.dumps(
                {
                    "action": "catalog",
                    "catalog": result.model_dump(mode="json"),
                    "note": (
                        "Known sizes can help avoid hashing obvious nonmatches; size alone "
                        "does not identify an appliance image."
                    ),
                },
                indent=2,
            )
        except Exception as exc:
            return _api_error(action=action, exc=exc)

    if not checksums:
        return _validation_error(
            "checksums are required when action is 'check'",
            action=action,
            checksums=checksums,
        )
    if len(checksums) > 1000:
        return _validation_error(
            "GNS3 accepts at most 1000 checksums per request",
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

    try:
        matches: Any = await gns3.check_image_compatibility(checksums)
        if not isinstance(matches, list):
            raise ValueError("GNS3 compatibility response must be a JSON array")
        results = [ImageCompatibilityResult.model_validate(item) for item in matches]
        return json.dumps(
            {
                "action": "check",
                "checksum_type": "MD5",
                "count": len(results),
                "results": [item.model_dump(mode="json") for item in results],
                "note": (
                    "A match identifies appliance definitions with the same checksum. It does "
                    "not prove that the image is installed, reachable by a selected compute, "
                    "bootable, or licensed for use."
                ),
            },
            indent=2,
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
