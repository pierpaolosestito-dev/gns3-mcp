"""Strict structured outputs for the single-link reset MCP action."""

from __future__ import annotations

import json
import math
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    model_serializer,
    model_validator,
)


_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_MAX_OUTPUT_BYTES = 64 * 1024
_MAX_TEXT = 4096
_READY_NEXT_ACTION = "Repeat with confirm=true and this exact expected_plan_sha256."
_FAILED_NEXT_ACTION = "Request a fresh preview before trying again."
_UNCERTAIN_NEXT_ACTION = "Inspect this exact link before retrying; no retry was sent."
_RESET_SEMANTICS = (
    "GNS3 may delete and recreate the compute-side link, causing a brief outage.",
    "The reset route has no If-Match; another writer may race after the final recheck.",
    "A failed recreation can leave a partial or uncertain link state.",
)


class _LinkResetOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


LinkResetText = Annotated[StrictStr, Field(max_length=_MAX_TEXT)]
LinkResetUuid = Annotated[StrictStr, Field(pattern=_UUID_PATTERN, min_length=36, max_length=36)]
LinkResetSha256 = Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]


class LinkResetProjectOutput(_LinkResetOutputModel):
    project_id: LinkResetUuid
    name: Annotated[StrictStr, Field(max_length=_MAX_OUTPUT_BYTES)] | None
    status: Annotated[StrictStr, Field(max_length=_MAX_OUTPUT_BYTES)]
    locked: StrictBool


class LinkResetEndpointLabelOutput(_LinkResetOutputModel):
    text: Annotated[StrictStr, Field(max_length=256)]
    style: Annotated[StrictStr, Field(max_length=1024)] | None = None
    x: StrictInt | None = None
    y: StrictInt | None = None
    rotation: Annotated[StrictInt, Field(ge=-359, le=360)] | None = None

    @model_validator(mode="after")
    def reject_serialized_nulls(self):
        if any(getattr(self, name) is None for name in self.model_fields_set - {"text"}):
            raise ValueError("link labels omit null fields")
        return self


class LinkResetEndpointOutput(_LinkResetOutputModel):
    node_id: LinkResetUuid
    adapter_number: Annotated[StrictInt, Field(ge=0)]
    port_number: Annotated[StrictInt, Field(ge=0)]
    label: LinkResetEndpointLabelOutput | None = None

    @model_validator(mode="after")
    def reject_serialized_null_label(self):
        if "label" in self.model_fields_set and self.label is None:
            raise ValueError("link endpoint projections omit null labels")
        return self


class LinkResetLinkSummaryOutput(_LinkResetOutputModel):
    link_id: LinkResetUuid
    link_type: Literal["ethernet", "serial"] | None
    endpoints: list[LinkResetEndpointOutput] = Field(min_length=2, max_length=2)
    suspend: StrictBool | None
    capturing: StrictBool | None


class LinkResetTargetOutput(_LinkResetOutputModel):
    project_id: LinkResetUuid
    link_id: LinkResetUuid


class LinkResetPreviewOutput(_LinkResetOutputModel):
    status: Literal["blocked", "ready_for_confirmation", "confirmation_required", "plan_changed"]
    message: LinkResetText
    target: LinkResetTargetOutput
    project: LinkResetProjectOutput
    link_before: LinkResetLinkSummaryOutput
    etag_available: StrictBool
    reset_semantics: list[Annotated[StrictStr, Field(max_length=_MAX_TEXT)]] = Field(
        min_length=3, max_length=3
    )
    blockers: list[LinkResetText] = Field(max_length=64)
    plan_sha256: LinkResetSha256
    confirmation_required: StrictBool
    next_action: LinkResetText | None

    @model_validator(mode="after")
    def validate_preview_correlations(self):
        if self.target.project_id != self.project.project_id:
            raise ValueError("preview project identity does not match its target")
        if self.target.link_id != self.link_before.link_id:
            raise ValueError("preview link identity does not match its target")
        if tuple(self.reset_semantics) != _RESET_SEMANTICS:
            raise ValueError("reset effect descriptions changed")

        if self.status == "blocked":
            if not self.blockers:
                raise ValueError("blocked preview requires at least one blocker")
        elif self.blockers:
            raise ValueError("only blocked previews may contain blockers")
        if self.status != "blocked" and not self.etag_available:
            raise ValueError("unblocked preview requires a strong ETag")

        ready = self.status == "ready_for_confirmation"
        if self.confirmation_required != ready:
            raise ValueError("confirmation flag must match ready-for-confirmation status")
        if self.next_action != (_READY_NEXT_ACTION if ready else None):
            raise ValueError("preview next action does not match its status")
        return self


class LinkResetPreflightFailedOutput(_LinkResetOutputModel):
    status: Literal["blocked"]
    failure_category: Literal["link_reset_preflight_failed"]
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]


class LinkResetOutcomeOutput(_LinkResetOutputModel):
    status: Literal["acknowledged", "failed", "uncertain"]
    message: LinkResetText
    target: LinkResetTargetOutput
    link_before: LinkResetLinkSummaryOutput
    link_observed: LinkResetLinkSummaryOutput | None
    controller_acknowledged: StrictBool
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None
    error_type: Annotated[StrictStr, Field(max_length=128)] | None
    readback_error_type: Annotated[StrictStr, Field(max_length=128)] | None
    next_action: LinkResetText | None

    @model_validator(mode="after")
    def validate_outcome_correlations(self):
        if self.target.link_id != self.link_before.link_id:
            raise ValueError("before summary identity does not match the target")
        if self.link_observed is not None and self.target.link_id != self.link_observed.link_id:
            raise ValueError("observed summary identity does not match the target")

        if self.status == "acknowledged":
            if (
                not self.controller_acknowledged
                or self.http_status != 200
                or self.error_type is not None
                or self.readback_error_type is not None
                or self.link_observed is None
                or self.link_observed.endpoints != self.link_before.endpoints
                or self.next_action is not None
            ):
                raise ValueError("acknowledged reset requires a valid ACK and verified endpoints")
        elif self.status == "failed":
            if (
                self.controller_acknowledged
                or self.http_status is None
                or not 400 <= self.http_status < 500
                or self.error_type is None
                or self.readback_error_type is not None
                or self.link_observed != self.link_before
                or self.next_action != _FAILED_NEXT_ACTION
            ):
                raise ValueError("failed reset requires a rejected request and unchanged link")
        else:
            if self.next_action != _UNCERTAIN_NEXT_ACTION:
                raise ValueError("uncertain reset requires inspection guidance")
            if self.readback_error_type is not None and self.link_observed is not None:
                raise ValueError("failed read-back cannot include an observed link")
            if self.readback_error_type is None and self.link_observed is None:
                raise ValueError("successful read-back must include the observed link")
            if not self.controller_acknowledged and self.error_type is None:
                raise ValueError("unacknowledged reset must include its dispatch error type")
            if self.controller_acknowledged and self.http_status != 200:
                raise ValueError("acknowledged reset response status must match the runner")
        return self


class LinkResetInvalidResponseOutput(_LinkResetOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["link_reset_output_over_limit", "link_reset_output_invalid"]


LinkResetOutput = Union[
    LinkResetPreflightFailedOutput,
    LinkResetPreviewOutput,
    LinkResetOutcomeOutput,
    LinkResetInvalidResponseOutput,
]


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def _parse_finite_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("non-finite JSON number")
    return parsed


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _safe_utf8_length(value: str) -> int:
    try:
        return len(value.encode("utf-8"))
    except UnicodeError:
        return _MAX_OUTPUT_BYTES + 1


def structure_link_reset_output(value: str) -> LinkResetOutput:
    """Validate one legacy link(reset) JSON string without reflecting invalid data."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
        )
        if not isinstance(payload, dict):
            raise ValueError
        fields = set(payload)
        status = payload.get("status")
        if fields == {"status", "failure_category", "http_status", "error_type"}:
            return LinkResetPreflightFailedOutput.model_validate(payload, strict=True)
        if fields == {"status", "failure_category"} and status == "invalid_response":
            return LinkResetInvalidResponseOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "message",
            "target",
            "project",
            "link_before",
            "etag_available",
            "reset_semantics",
            "blockers",
            "plan_sha256",
            "confirmation_required",
            "next_action",
        }:
            return LinkResetPreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "message",
            "target",
            "link_before",
            "link_observed",
            "controller_acknowledged",
            "http_status",
            "error_type",
            "readback_error_type",
            "next_action",
        }:
            return LinkResetOutcomeOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        category = (
            "link_reset_output_over_limit"
            if isinstance(value, str) and _safe_utf8_length(value) > _MAX_OUTPUT_BYTES
            else "link_reset_output_invalid"
        )
        return LinkResetInvalidResponseOutput(
            status="invalid_response",
            failure_category=category,
        )
