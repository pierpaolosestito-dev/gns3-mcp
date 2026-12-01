"""Strict structured results for IOU license replacement planning and reconciliation."""

from __future__ import annotations

import json
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    StringConstraints,
    ValidationError,
    model_validator,
)


_MESSAGE = Annotated[StrictStr, StringConstraints(min_length=1, max_length=512)]
_CONTROLLER = Annotated[StrictStr, StringConstraints(min_length=1, max_length=320)]
_HASH = Annotated[StrictStr, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
_IDENTITY = "verified GNS3 superadmin with the admin profile enabled"
_CONDITIONALITY = "GNS3 exposes no ETag or If-Match; another writer can race after the final read."
_EFFECTS = [
    "The controller-side license content and check flag are replaced in one PUT.",
    "Existing IOU nodes are not restarted and key validity is not verified.",
    "GNS3 may hold the target in memory even when saving the file fails.",
]
_PLAN_STATUSES = {
    "preview",
    "plan_changed",
    "blocked_by_policy",
    "policy_unavailable",
    "admin_profile_disabled",
    "admin_required",
    "secret_source_unavailable",
    "preflight_timeout",
    "preflight_failed",
}


class _StrictOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class IOULicenseUpdatePlan(_StrictOutputModel):
    controller: _CONTROLLER
    license_content_present_before: StrictBool
    license_check_before: StrictBool
    license_content_present_target: Literal[True]
    license_check_target: StrictBool
    secret_source: Literal["externally_managed_mounted_secret_file"]
    required_identity: Literal[_IDENTITY]
    required_mutation_policy: Literal["allow"]
    upstream_privilege: Literal["authenticated_user"]
    license_validity: Literal["not_checked_by_this_operation"]
    persistence_evidence: Literal["HTTP response and read-back do not prove disk persistence"]
    conditional_update: Literal[_CONDITIONALITY]
    effects: list[StrictStr] = Field(min_length=3, max_length=3)
    plan_sha256: _HASH

    @model_validator(mode="after")
    def validate_plan_projection(self) -> "IOULicenseUpdatePlan":
        if self.effects != _EFFECTS:
            raise ValueError("IOU license plan effects do not match the supported operation")
        return self


class IOULicenseUpdateOutput(_StrictOutputModel):
    status: Literal[
        "preview",
        "plan_changed",
        "blocked_by_policy",
        "policy_unavailable",
        "admin_profile_disabled",
        "admin_required",
        "secret_source_unavailable",
        "preflight_timeout",
        "preflight_failed",
        "invalid_confirmation",
        "invalid_request",
        "controller_state_observed",
        "partial",
        "uncertain",
        "output_limit_exceeded",
        "output_invalid",
    ]
    message: _MESSAGE
    plan: IOULicenseUpdatePlan | None = None
    put_attempted: StrictBool
    put_response_matches_target: StrictBool | None = None
    readback_state: Literal[
        "not_attempted", "unknown", "target_observed", "different_state_observed"
    ]
    readback_matches_target: StrictBool | None = None
    put_error_category: Literal["timeout", "request_error"] | None = None
    readback_error_category: Literal["timeout", "read_error"] | None = None
    causality_established: Literal[False]
    disk_persistence: Literal["unverified"]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_outcome_projection(self) -> "IOULicenseUpdateOutput":
        if self.status in _PLAN_STATUSES and self.put_attempted:
            raise ValueError("preflight output cannot report a PUT attempt")
        if not self.put_attempted and (
            self.readback_state != "not_attempted" or self.readback_matches_target is not None
        ):
            raise ValueError("pre-dispatch output cannot report a read-back")
        if self.readback_state == "not_attempted" and self.readback_matches_target is not None:
            raise ValueError("unattempted read-back cannot carry a comparison")
        if self.readback_state == "unknown" and self.readback_matches_target is not None:
            raise ValueError("unknown read-back cannot carry a comparison")
        if self.readback_state == "target_observed" and self.readback_matches_target is not True:
            raise ValueError("target observation requires a positive state comparison")
        if (
            self.readback_state == "different_state_observed"
            and self.readback_matches_target is not False
        ):
            raise ValueError("different-state observation requires a negative comparison")
        if self.status == "controller_state_observed" and (
            not self.put_attempted
            or self.put_response_matches_target is not True
            or self.readback_matches_target is not True
            or self.readback_error_category is not None
        ):
            raise ValueError("controller state was not fully observed")
        if self.causality_established or self.automatic_retry or self.disk_persistence != "unverified":
            raise ValueError("IOU license output overstates operation evidence")
        return self


def structure_iou_license_update_output(result: str) -> IOULicenseUpdateOutput:
    """Validate text output before returning strict MCP structured content."""
    try:
        payload = json.loads(result)
        return IOULicenseUpdateOutput.model_validate(payload, strict=True)
    except (TypeError, ValueError, ValidationError):
        return IOULicenseUpdateOutput(
            status="output_invalid",
            message="The IOU license update result did not match its strict output schema.",
            plan=None,
            put_attempted=False,
            put_response_matches_target=None,
            readback_state="not_attempted",
            readback_matches_target=None,
            put_error_category=None,
            readback_error_category=None,
            causality_established=False,
            disk_persistence="unverified",
            automatic_retry=False,
        )
