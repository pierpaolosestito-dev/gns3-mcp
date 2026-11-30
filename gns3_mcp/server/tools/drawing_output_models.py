"""Strict structured output for confirmed drawing mutations."""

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
_MAX_DRAWINGS = 20_000
_MAX_SVG_BYTES = 8 * 1024 * 1024


class _DrawingOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


DrawingText = Annotated[StrictStr, Field(max_length=4096)]
DrawingUuid = Annotated[
    StrictStr,
    Field(pattern=_UUID_PATTERN, min_length=36, max_length=36),
]
DrawingSha256 = Annotated[
    StrictStr,
    Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64),
]
DrawingIndex = Annotated[StrictInt, Field(ge=0, le=_MAX_BATCH_OPERATIONS - 1)]
DrawingCoordinate = Annotated[StrictInt, Field(ge=-1_000_000, le=1_000_000)]
DrawingLayer = Annotated[StrictInt, Field(ge=-100_000, le=100_000)]


class DrawingSvgSummaryOutput(_DrawingOutputModel):
    sha256: DrawingSha256
    bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_SVG_BYTES)]


class DrawingTargetOutput(_DrawingOutputModel):
    server: Annotated[StrictStr, Field(max_length=4096)] | None
    project_id: DrawingUuid
    project_name: Annotated[StrictStr, Field(max_length=65_536)]
    project_status: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    project_locked: StrictBool


class DrawingErrorTargetOutput(_DrawingOutputModel):
    project_id: DrawingUuid


class DrawingReadFailedTargetOutput(_DrawingOutputModel):
    server: Annotated[StrictStr, Field(max_length=4096)] | None
    project_id: DrawingUuid


class DrawingResultTargetOutput(_DrawingOutputModel):
    server: Annotated[StrictStr, Field(max_length=4096)] | None
    project_id: DrawingUuid
    project_name: Annotated[StrictStr, Field(max_length=65_536)]


class DrawingCurrentSummaryOutput(_DrawingOutputModel):
    drawing_id: DrawingUuid
    x: StrictInt
    y: StrictInt
    z: StrictInt
    rotation: StrictInt
    locked: StrictBool
    svg: DrawingSvgSummaryOutput


class DrawingPlanCreateRectangleOutput(_DrawingOutputModel):
    index: DrawingIndex
    action: Literal["create"]
    drawing_type: Literal["rectangle"]
    x: DrawingCoordinate
    y: DrawingCoordinate
    z: DrawingLayer
    width: Annotated[StrictInt, Field(ge=1, le=100_000)]
    height: Annotated[StrictInt, Field(ge=1, le=100_000)]
    svg: DrawingSvgSummaryOutput


class DrawingPlanCreateEllipseOutput(_DrawingOutputModel):
    index: DrawingIndex
    action: Literal["create"]
    drawing_type: Literal["ellipse"]
    x: DrawingCoordinate
    y: DrawingCoordinate
    z: DrawingLayer
    rx: Annotated[StrictInt, Field(ge=1, le=50_000)]
    ry: Annotated[StrictInt, Field(ge=1, le=50_000)]
    svg: DrawingSvgSummaryOutput


class DrawingPlanCreateLineOutput(_DrawingOutputModel):
    index: DrawingIndex
    action: Literal["create"]
    drawing_type: Literal["line"]
    x: DrawingCoordinate
    y: DrawingCoordinate
    z: DrawingLayer
    x2: Annotated[StrictInt, Field(ge=-100_000, le=100_000)]
    y2: Annotated[StrictInt, Field(ge=-100_000, le=100_000)]
    svg: DrawingSvgSummaryOutput


class DrawingPlanCreateTextOutput(_DrawingOutputModel):
    index: DrawingIndex
    action: Literal["create"]
    drawing_type: Literal["text"]
    x: DrawingCoordinate
    y: DrawingCoordinate
    z: DrawingLayer
    text_chars: Annotated[StrictInt, Field(ge=1, le=8192)]
    font_size: Annotated[StrictInt, Field(ge=1, le=1000)]
    font_weight: Literal["normal", "bold"]
    font_family: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    svg: DrawingSvgSummaryOutput


DrawingPlanCreateOutput = Union[
    DrawingPlanCreateRectangleOutput,
    DrawingPlanCreateEllipseOutput,
    DrawingPlanCreateLineOutput,
    DrawingPlanCreateTextOutput,
]


class DrawingUpdateFieldsOutput(_DrawingOutputModel):
    x: DrawingCoordinate | None = None
    y: DrawingCoordinate | None = None
    z: DrawingLayer | None = None
    rotation: Annotated[StrictInt, Field(ge=-359, le=360)] | None = None
    svg: DrawingSvgSummaryOutput | None = None
    locked: StrictBool | None = None

    @model_validator(mode="after")
    def validate_nonempty_values(self):
        if not self.model_fields_set or any(
            getattr(self, name) is None for name in self.model_fields_set
        ):
            raise ValueError("drawing update fields must be nonempty and non-null")
        return self


class DrawingPlanUpdateOutput(_DrawingOutputModel):
    index: DrawingIndex
    action: Literal["update"]
    drawing_id: DrawingUuid
    current: DrawingCurrentSummaryOutput | None
    fields: DrawingUpdateFieldsOutput


class DrawingPlanDeleteOutput(_DrawingOutputModel):
    index: DrawingIndex
    action: Literal["delete"]
    drawing_id: DrawingUuid
    current: DrawingCurrentSummaryOutput | None


DrawingPlanOperationOutput = Union[
    DrawingPlanCreateOutput,
    DrawingPlanUpdateOutput,
    DrawingPlanDeleteOutput,
]


class DrawingImpactOutput(_DrawingOutputModel):
    existing_drawing_count: Annotated[StrictInt, Field(ge=0, le=_MAX_DRAWINGS)]
    operation_count: Annotated[StrictInt, Field(ge=1, le=_MAX_BATCH_OPERATIONS)]
    execution_order: Literal[
        "Sequential; stop at the first failed or uncertain operation."
    ]


class DrawingConfirmationOutput(_DrawingOutputModel):
    required: Literal[True]
    next_action: Literal[
        "Review this plan, then repeat the same drawing request with confirm=True and this exact expected_plan_sha256."
    ]


class DrawingPreviewOutput(_DrawingOutputModel):
    status: Literal["blocked", "preview", "confirmation_required", "plan_changed"]
    dry_run: Literal[True]
    message: DrawingText | None
    target: DrawingTargetOutput
    action: Literal["create", "update", "delete", "batch"]
    operations: list[DrawingPlanOperationOutput] = Field(
        min_length=1, max_length=_MAX_BATCH_OPERATIONS
    )
    impact: DrawingImpactOutput
    blockers: list[DrawingText] = Field(max_length=64)
    warnings: list[DrawingText] = Field(min_length=4, max_length=4)
    plan_sha256: DrawingSha256
    confirmation: DrawingConfirmationOutput

    @model_validator(mode="after")
    def validate_preview(self):
        if self.impact.operation_count != len(self.operations):
            raise ValueError("drawing operation count must match the plan rows")
        if [item.index for item in self.operations] != list(range(len(self.operations))):
            raise ValueError("drawing plan indices must be contiguous and ordered")
        if self.action == "batch":
            if any(item.action != "create" for item in self.operations):
                raise ValueError("drawing batch plans may contain create operations only")
        elif len(self.operations) != 1 or self.operations[0].action != self.action:
            raise ValueError("single drawing action must match its sole plan row")
        if (self.status == "blocked") != bool(self.blockers):
            raise ValueError("blocked status must match the presence of blockers")
        if (self.status == "preview") != (self.message is None):
            raise ValueError("preview message must be absent only for a fresh preview")
        return self


class DrawingOutcomeBase(_DrawingOutputModel):
    index: DrawingIndex
    action: Literal["create", "update", "delete"]


class DrawingCompletedOutcomeOutput(DrawingOutcomeBase):
    status: Literal["completed"]
    drawing_id: DrawingUuid
    verification: DrawingText


class DrawingNotAttemptedOutcomeOutput(DrawingOutcomeBase):
    status: Literal["unknown_before_attempt", "plan_changed_before_attempt", "not_attempted"]
    reason: DrawingText


class DrawingUncertainReadOutcomeOutput(DrawingOutcomeBase):
    status: Literal["uncertain"]
    drawing_id: DrawingUuid | None
    api_error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None
    reason: DrawingText


class DrawingUncertainVerificationOutcomeOutput(DrawingOutcomeBase):
    status: Literal["uncertain"]
    drawing_id: DrawingUuid | None
    verification: DrawingText


class DrawingApiErrorOutcomeOutput(DrawingOutcomeBase):
    status: Literal["failed_no_change", "effect_observed_after_api_error", "uncertain"]
    drawing_id: DrawingUuid | None
    api_error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    verification: DrawingText
    reason: DrawingText


DrawingOutcomeOutput = Union[
    DrawingCompletedOutcomeOutput,
    DrawingNotAttemptedOutcomeOutput,
    DrawingUncertainReadOutcomeOutput,
    DrawingUncertainVerificationOutcomeOutput,
    DrawingApiErrorOutcomeOutput,
]


class DrawingResultOutput(_DrawingOutputModel):
    status: Literal["success", "partial_or_uncertain"]
    dry_run: Literal[False]
    target: DrawingResultTargetOutput
    plan_sha256: DrawingSha256
    outcomes: list[DrawingOutcomeOutput] = Field(min_length=1, max_length=_MAX_BATCH_OPERATIONS)
    completed_count: Annotated[StrictInt, Field(ge=0, le=_MAX_BATCH_OPERATIONS)]
    not_attempted_count: Annotated[StrictInt, Field(ge=0, le=_MAX_BATCH_OPERATIONS)]
    warnings: list[DrawingText] = Field(min_length=2, max_length=2)

    @model_validator(mode="after")
    def validate_result(self):
        if [item.index for item in self.outcomes] != list(range(len(self.outcomes))):
            raise ValueError("drawing outcome indices must be contiguous and ordered")
        completed = sum(item.status == "completed" for item in self.outcomes)
        not_attempted = sum(item.status == "not_attempted" for item in self.outcomes)
        if self.completed_count != completed or self.not_attempted_count != not_attempted:
            raise ValueError("drawing result counts must match its outcome rows")
        if len(self.outcomes) == 1 and self.outcomes[0].action in {"update", "delete"}:
            pass
        elif any(item.action != "create" for item in self.outcomes):
            raise ValueError("multi-row drawing outcomes may contain create operations only")
        first_incomplete = next(
            (index for index, item in enumerate(self.outcomes) if item.status != "completed"),
            None,
        )
        if first_incomplete is not None and any(
            item.status != "not_attempted" for item in self.outcomes[first_incomplete + 1 :]
        ):
            raise ValueError("outcomes after the first incomplete row must be not attempted")
        if (self.status == "success") != (completed == len(self.outcomes)):
            raise ValueError("aggregate status must match completed outcomes")
        return self


class DrawingReadFailedOutput(_DrawingOutputModel):
    status: Literal["read_failed"]
    dry_run: Literal[True]
    message: DrawingText
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    target: DrawingReadFailedTargetOutput


class DrawingInvalidRequestOutput(_DrawingOutputModel):
    status: Literal["invalid_request"]
    message: DrawingText
    dry_run: Literal[True] | None = None
    validation_error: DrawingText | None = None
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None = None
    target: DrawingErrorTargetOutput | None = None

    @model_validator(mode="after")
    def validate_error_branch(self):
        fields = self.model_fields_set
        if fields == {"status", "message"}:
            return self
        if fields == {
            "status", "dry_run", "message", "validation_error", "error_type", "target"
        } and self.dry_run is True and self.error_type is not None and self.target is not None:
            return self
        raise ValueError("invalid-request output has an unsupported field set")


class DrawingOutputOverLimitOutput(_DrawingOutputModel):
    status: Literal["output_over_limit"]
    dry_run: StrictBool
    message: DrawingText
    output_byte_limit: Literal[_MAX_OUTPUT_BYTES]
    plan_sha256: DrawingSha256 | None = None


class DrawingInvalidResponseOutput(_DrawingOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["drawing_output_over_limit", "drawing_output_invalid"]


DrawingOutput = Union[
    DrawingPreviewOutput,
    DrawingResultOutput,
    DrawingReadFailedOutput,
    DrawingInvalidRequestOutput,
    DrawingOutputOverLimitOutput,
    DrawingInvalidResponseOutput,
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


def structure_drawing_output(value: str) -> DrawingOutput:
    """Validate one planner JSON result without returning malformed payloads."""
    try:
        if not isinstance(value, str):
            raise ValueError
        if len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            return DrawingInvalidResponseOutput(
                status="invalid_response", failure_category="drawing_output_over_limit"
            )
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError
        fields = set(payload)
        if fields == {
            "status", "dry_run", "message", "target", "action", "operations", "impact",
            "blockers", "warnings", "plan_sha256", "confirmation",
        }:
            return DrawingPreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "status", "dry_run", "target", "plan_sha256", "outcomes", "completed_count",
            "not_attempted_count", "warnings",
        }:
            return DrawingResultOutput.model_validate(payload, strict=True)
        if fields == {"status", "dry_run", "message", "error_type", "target"}:
            return DrawingReadFailedOutput.model_validate(payload, strict=True)
        if fields == {"status", "message"} or fields == {
            "status", "dry_run", "message", "validation_error", "error_type", "target"
        }:
            return DrawingInvalidRequestOutput.model_validate(payload, strict=True)
        if fields in (
            {"status", "dry_run", "message", "output_byte_limit"},
            {"status", "dry_run", "message", "output_byte_limit", "plan_sha256"},
        ):
            return DrawingOutputOverLimitOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return DrawingInvalidResponseOutput(
            status="invalid_response", failure_category="drawing_output_invalid"
        )
