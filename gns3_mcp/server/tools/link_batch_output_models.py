"""Strict structured outputs for the ordered link(batch) action."""

from __future__ import annotations

import json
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
_MAX_OUTPUT_BYTES = 1024 * 1024
_MAX_BATCH_OPERATIONS = 64
_MAX_LINKS = 10_000


class _LinkBatchOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


LinkBatchText = Annotated[StrictStr, Field(max_length=4_096)]
LinkBatchUuid = Annotated[StrictStr, Field(pattern=_UUID_PATTERN, min_length=36, max_length=36)]
LinkBatchSha256 = Annotated[
    StrictStr,
    Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64),
]
LinkBatchIndex = Annotated[StrictInt, Field(ge=0, le=_MAX_BATCH_OPERATIONS - 1)]
LinkBatchCoordinate = Annotated[StrictInt, Field(ge=0, le=2_147_483_647)]


class LinkBatchTargetOutput(_LinkBatchOutputModel):
    server: Annotated[StrictStr, Field(max_length=512)] | None
    project_id: LinkBatchUuid
    project_name: Annotated[StrictStr, Field(max_length=512)] | None
    project_path: Annotated[StrictStr, Field(max_length=4_096)] | None
    project_status: Annotated[StrictStr, Field(max_length=128)] | None


class LinkBatchErrorTargetOutput(_LinkBatchOutputModel):
    server: Annotated[StrictStr, Field(max_length=512)] | None
    project_id: LinkBatchUuid


class LinkBatchResultTargetOutput(_LinkBatchOutputModel):
    server: Annotated[StrictStr, Field(max_length=512)] | None
    project_id: LinkBatchUuid
    project_name: Annotated[StrictStr, Field(max_length=512)] | None


class LinkBatchEndpointSummaryOutput(_LinkBatchOutputModel):
    node_id: LinkBatchUuid
    node_name: Annotated[StrictStr, Field(max_length=512)] | None
    adapter_number: LinkBatchCoordinate
    port_number: LinkBatchCoordinate
    port_name: Annotated[StrictStr, Field(max_length=512)] | None


class LinkBatchLinkSummaryOutput(_LinkBatchOutputModel):
    link_id: LinkBatchUuid
    link_type: Annotated[StrictStr, Field(max_length=128)] | None
    capturing: StrictBool | None
    suspend: StrictBool | None
    endpoints: list[LinkBatchEndpointSummaryOutput] = Field(min_length=2, max_length=64)


class LinkBatchConnectEndpointOutput(_LinkBatchOutputModel):
    node_id: LinkBatchUuid
    node_name: Annotated[StrictStr, Field(max_length=512)]
    adapter_number: LinkBatchCoordinate | None = None
    port_number: LinkBatchCoordinate | None = None
    port_name: Annotated[StrictStr, Field(max_length=512)] | None
    port_selector: Literal["auto"] | None = None
    port_existence: Literal["observed", "unknown", "controller_selects"]

    @model_validator(mode="after")
    def validate_selector_coordinates(self):
        if self.port_selector == "auto":
            if (
                self.adapter_number is not None
                or self.port_number is not None
                or self.port_name is not None
                or self.port_existence != "controller_selects"
            ):
                raise ValueError("auto endpoints must defer physical coordinates to GNS3")
        elif (
            self.adapter_number is None
            or self.port_number is None
            or self.port_existence == "controller_selects"
        ):
            raise ValueError("fixed endpoints require adapter and port coordinates")
        return self


class LinkBatchConnectPlanOutput(_LinkBatchOutputModel):
    index: LinkBatchIndex
    action: Literal["connect"]
    node_a: Annotated[StrictStr, Field(max_length=512)]
    node_a_id: LinkBatchUuid
    endpoint_a: LinkBatchConnectEndpointOutput
    node_b: Annotated[StrictStr, Field(max_length=512)]
    node_b_id: LinkBatchUuid
    endpoint_b: LinkBatchConnectEndpointOutput

    @model_validator(mode="after")
    def validate_node_identity(self):
        if (
            self.node_a_id != self.endpoint_a.node_id
            or self.node_b_id != self.endpoint_b.node_id
            or self.node_a != self.endpoint_a.node_name
            or self.node_b != self.endpoint_b.node_name
        ):
            raise ValueError("connect plan node IDs must match their endpoint records")
        return self


class LinkBatchDisconnectPlanOutput(_LinkBatchOutputModel):
    index: LinkBatchIndex
    action: Literal["disconnect"]
    link_id: LinkBatchUuid
    link: LinkBatchLinkSummaryOutput

    @model_validator(mode="after")
    def validate_link_identity(self):
        if self.link_id != self.link.link_id:
            raise ValueError("disconnect plan link ID must match its summary")
        return self


LinkBatchPlanOperationOutput = Annotated[
    Union[LinkBatchConnectPlanOutput, LinkBatchDisconnectPlanOutput],
    Field(discriminator="action"),
]


class LinkBatchImpactOutput(_LinkBatchOutputModel):
    current_link_count: Annotated[StrictInt, Field(ge=0, le=_MAX_LINKS)]
    requested_operation_count: Annotated[StrictInt, Field(ge=1, le=_MAX_BATCH_OPERATIONS)]
    resolved_operation_count: Annotated[StrictInt, Field(ge=0, le=_MAX_BATCH_OPERATIONS)]
    connect_count: Annotated[StrictInt, Field(ge=0, le=_MAX_BATCH_OPERATIONS)]
    disconnect_count: Annotated[StrictInt, Field(ge=0, le=_MAX_BATCH_OPERATIONS)]
    resulting_link_count: Annotated[StrictInt, Field(ge=0, le=_MAX_LINKS + _MAX_BATCH_OPERATIONS)] | None
    execution_order: Literal[
        "Sequential in the order shown; stop after the first failed or uncertain outcome."
    ]

    @model_validator(mode="after")
    def validate_counts(self):
        if self.resolved_operation_count != self.connect_count + self.disconnect_count:
            raise ValueError("resolved operation and action counts do not agree")
        if self.resolved_operation_count > self.requested_operation_count:
            raise ValueError("resolved operation count exceeds the requested count")
        should_have_result = self.resolved_operation_count == self.requested_operation_count
        if (self.resulting_link_count is not None) != should_have_result:
            raise ValueError("resulting link count must be known only for a complete plan")
        return self


class LinkBatchConfirmationOutput(_LinkBatchOutputModel):
    required: Literal[True]
    next_action: Literal[
        "Review each operation, then repeat with confirm=True and this exact expected_plan_sha256."
    ]


class LinkBatchPreviewOutput(_LinkBatchOutputModel):
    status: Literal["preview", "blocked", "confirmation_required", "plan_changed"]
    dry_run: Literal[True]
    message: LinkBatchText | None
    target: LinkBatchTargetOutput
    operations: list[LinkBatchPlanOperationOutput] = Field(max_length=_MAX_BATCH_OPERATIONS)
    impact: LinkBatchImpactOutput
    blockers: list[LinkBatchText] = Field(max_length=64)
    warnings: list[LinkBatchText] = Field(min_length=5, max_length=_MAX_BATCH_OPERATIONS + 5)
    plan_sha256: LinkBatchSha256
    confirmation: LinkBatchConfirmationOutput

    @model_validator(mode="after")
    def validate_preview(self):
        indices = [operation.index for operation in self.operations]
        if indices != list(range(len(indices))):
            raise ValueError("resolved plan operation indices must be contiguous and ordered")
        if len(self.operations) != self.impact.resolved_operation_count:
            raise ValueError("resolved operation count must match the preview operations")
        connect_count = sum(operation.action == "connect" for operation in self.operations)
        disconnect_count = sum(operation.action == "disconnect" for operation in self.operations)
        if (
            connect_count != self.impact.connect_count
            or disconnect_count != self.impact.disconnect_count
        ):
            raise ValueError("preview action counters must match resolved operations")
        if (
            self.status != "blocked"
            and self.impact.resolved_operation_count != self.impact.requested_operation_count
        ):
            raise ValueError("executable previews must resolve every requested operation")
        if self.status == "blocked" and not self.blockers:
            raise ValueError("blocked preview must include at least one blocker")
        if self.status != "blocked" and self.blockers:
            raise ValueError("only blocked previews may contain blockers")
        return self


class LinkBatchOutcomeBase(_LinkBatchOutputModel):
    index: LinkBatchIndex
    action: Literal["connect", "disconnect"]


class LinkBatchCompletedOutcomeOutput(LinkBatchOutcomeBase):
    status: Literal["completed"]
    link_id: LinkBatchUuid
    verification: LinkBatchText
    assigned_endpoints: list[LinkBatchEndpointSummaryOutput] | None = Field(
        default=None, min_length=2, max_length=2
    )

    @model_validator(mode="after")
    def validate_assigned_endpoints(self):
        if self.action == "connect" and self.assigned_endpoints is None:
            raise ValueError("completed connects require observed endpoint assignments")
        if self.action == "disconnect" and self.assigned_endpoints is not None:
            raise ValueError("disconnect outcomes cannot include assigned endpoints")
        return self


class LinkBatchNoDispatchOutcomeOutput(LinkBatchOutcomeBase):
    status: Literal["unknown_before_attempt", "plan_changed_before_attempt", "not_attempted"]
    reason: LinkBatchText


class LinkBatchUncertainOutcomeOutput(LinkBatchOutcomeBase):
    status: Literal["uncertain"]
    link_id: LinkBatchUuid | None
    reason: LinkBatchText


class LinkBatchApiErrorOutcomeOutput(LinkBatchOutcomeBase):
    status: Literal["failed_no_change", "effect_observed_after_api_error", "uncertain"]
    link_id: LinkBatchUuid | None
    api_error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    api_failure_category: Literal[
        "unexpected_success_status",
        "response_too_large",
        "response_parse_error",
        "response_representation_invalid",
        "response_schema_mismatch",
        "resource_identity_invalid",
    ] | None = None
    api_http_status: StrictInt | None = Field(default=None, ge=100, le=599)
    reason: LinkBatchText
    assigned_endpoints: list[LinkBatchEndpointSummaryOutput] | None = Field(
        default=None, min_length=2, max_length=2
    )

    @model_validator(mode="after")
    def validate_response_error_metadata(self):
        is_response_error = self.api_error_type == "GNS3LinkCreateResponseError"
        has_response_metadata = (
            self.api_failure_category is not None or self.api_http_status is not None
        )
        if is_response_error and self.api_failure_category is None:
            raise ValueError("link-create response errors require a fixed failure category")
        if not is_response_error and has_response_metadata:
            raise ValueError("response metadata is only valid for link-create response errors")
        if self.assigned_endpoints is not None and (
            self.action != "connect" or self.status != "effect_observed_after_api_error"
        ):
            raise ValueError("assigned endpoints require an observed connect effect")
        return self


LinkBatchOutcomeOutput = Union[
    LinkBatchCompletedOutcomeOutput,
    LinkBatchNoDispatchOutcomeOutput,
    LinkBatchUncertainOutcomeOutput,
    LinkBatchApiErrorOutcomeOutput,
]


class LinkBatchResultOutput(_LinkBatchOutputModel):
    status: Literal["success", "partial_or_uncertain"]
    dry_run: Literal[False]
    target: LinkBatchResultTargetOutput
    plan_sha256: LinkBatchSha256
    outcomes: list[LinkBatchOutcomeOutput] = Field(min_length=1, max_length=_MAX_BATCH_OPERATIONS)
    completed_count: Annotated[StrictInt, Field(ge=0, le=_MAX_BATCH_OPERATIONS)]
    not_attempted_count: Annotated[StrictInt, Field(ge=0, le=_MAX_BATCH_OPERATIONS)]
    warnings: list[LinkBatchText] = Field(min_length=3, max_length=3)

    @model_validator(mode="after")
    def validate_result(self):
        indices = [outcome.index for outcome in self.outcomes]
        if indices != list(range(len(indices))):
            raise ValueError("result operation indices must be contiguous and ordered")
        completed = sum(outcome.status == "completed" for outcome in self.outcomes)
        not_attempted = sum(outcome.status == "not_attempted" for outcome in self.outcomes)
        if self.completed_count != completed or self.not_attempted_count != not_attempted:
            raise ValueError("result counters must match the per-operation outcomes")
        first_incomplete = next(
            (index for index, outcome in enumerate(self.outcomes) if outcome.status != "completed"),
            None,
        )
        if first_incomplete is not None and any(
            outcome.status != "not_attempted"
            for outcome in self.outcomes[first_incomplete + 1 :]
        ):
            raise ValueError("operations after the first incomplete outcome must be not attempted")
        if (self.status == "success") != (completed == len(self.outcomes)):
            raise ValueError("aggregate result status must match all operation outcomes")
        return self


class LinkBatchReadFailedOutput(_LinkBatchOutputModel):
    status: Literal["read_failed"]
    dry_run: Literal[True]
    message: LinkBatchText
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    target: LinkBatchErrorTargetOutput


class LinkBatchInvalidRequestOutput(_LinkBatchOutputModel):
    status: Literal["invalid_request"]
    message: LinkBatchText
    dry_run: Literal[True] | None = None

    @model_validator(mode="after")
    def validate_optional_dry_run(self):
        if "dry_run" in self.model_fields_set and self.dry_run is not True:
            raise ValueError("invalid-request dry_run must be true when present")
        return self


class LinkBatchInvalidResponseOutput(_LinkBatchOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["link_batch_output_over_limit", "link_batch_output_invalid"]


LinkBatchOutput = Union[
    LinkBatchPreviewOutput,
    LinkBatchResultOutput,
    LinkBatchReadFailedOutput,
    LinkBatchInvalidRequestOutput,
    LinkBatchInvalidResponseOutput,
]


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def structure_link_batch_output(value: str) -> LinkBatchOutput:
    """Validate one legacy batch JSON string without reflecting invalid payloads."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError
        fields = set(payload)
        if fields == {
            "status",
            "dry_run",
            "message",
            "target",
            "operations",
            "impact",
            "blockers",
            "warnings",
            "plan_sha256",
            "confirmation",
        }:
            return LinkBatchPreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "dry_run",
            "target",
            "plan_sha256",
            "outcomes",
            "completed_count",
            "not_attempted_count",
            "warnings",
        }:
            return LinkBatchResultOutput.model_validate(payload, strict=True)
        if fields == {"status", "dry_run", "message", "error_type", "target"}:
            return LinkBatchReadFailedOutput.model_validate(payload, strict=True)
        if fields in ({"status", "message"}, {"status", "message", "dry_run"}):
            return LinkBatchInvalidRequestOutput.model_validate(payload, strict=True)
        if fields == {"status", "failure_category"}:
            return LinkBatchInvalidResponseOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return LinkBatchInvalidResponseOutput(
            status="invalid_response",
            failure_category="link_batch_output_invalid",
        )
