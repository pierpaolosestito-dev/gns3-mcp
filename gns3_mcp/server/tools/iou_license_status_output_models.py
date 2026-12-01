"""Strict structured output for the redacted IOU license status reader."""

from __future__ import annotations

import json
from typing import Literal, Union

from pydantic import BaseModel, ConfigDict, StrictBool, TypeAdapter, ValidationError


class _IOULicenseStatusModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class IOULicenseStatusComplete(_IOULicenseStatusModel):
    status: Literal["complete"]
    license_content_present: StrictBool
    license_check: StrictBool


class IOULicenseStatusError(_IOULicenseStatusModel):
    status: Literal["error"]
    failure_category: Literal[
        "admin_profile_disabled",
        "superadmin_required",
        "deadline_exceeded",
        "controller_unavailable",
        "response_too_large",
        "invalid_upstream_response",
        "output_limit_exceeded",
    ]


class IOULicenseStatusInvalidResponse(_IOULicenseStatusModel):
    status: Literal["invalid_response"]
    failure_category: Literal["output_invalid"]


IOULicenseStatusOutput = Union[
    IOULicenseStatusComplete,
    IOULicenseStatusError,
    IOULicenseStatusInvalidResponse,
]
_IOU_LICENSE_STATUS_ADAPTER = TypeAdapter(IOULicenseStatusOutput)


def structure_iou_license_status_output(value: str) -> IOULicenseStatusOutput:
    """Validate emitted JSON and replace invalid results with a fixed, redacted value."""
    try:
        if not isinstance(value, str):
            raise ValueError
        return _IOU_LICENSE_STATUS_ADAPTER.validate_python(json.loads(value), strict=True)
    except (TypeError, ValueError, ValidationError):
        return IOULicenseStatusInvalidResponse(
            status="invalid_response",
            failure_category="output_invalid",
        )
