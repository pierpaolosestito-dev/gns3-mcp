"""Strict structured outputs for the conditional link(update) MCP action."""

from __future__ import annotations

import json
import math
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    model_serializer,
    model_validator,
)


_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_MAX_OUTPUT_BYTES = 768 * 1024
_MAX_TEXT = 4096
_FILTER_TYPES = Literal[
    "frequency_drop",
    "packet_loss",
    "delay",
    "corrupt",
    "bpf",
    "rate",
    "reorder",
    "gemodel",
    "duplicate",
    "seed",
    "limit",
    "quota",
    "window_drop",
]
_BRANCHES = {"suspend", "filters", "link_style", "show_filters_icon"}
_READY_NEXT_ACTION = "Repeat with confirm=true and this exact expected_plan_sha256."
_FAILED_NEXT_ACTION = "Request a fresh preview before trying again."
_UNCERTAIN_NEXT_ACTION = "Inspect the exact link before retrying."


class _LinkUpdateOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


LinkUpdateText = Annotated[StrictStr, Field(max_length=_MAX_TEXT)]
LinkUpdateUuid = Annotated[StrictStr, Field(pattern=_UUID_PATTERN, min_length=36, max_length=36)]
LinkUpdateSha256 = Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
LinkUpdateFilterString = Annotated[StrictStr, Field(max_length=4096)]
LinkUpdateDetailFilterString = Annotated[StrictStr, Field(max_length=1024)]
LinkUpdateFilterMap = Annotated[
    dict[_FILTER_TYPES, Annotated[list[Union[LinkUpdateFilterString, StrictInt]], Field(max_length=5)]],
    Field(max_length=13),
]
LinkUpdateDetailFilterMap = Annotated[
    dict[
        _FILTER_TYPES,
        Annotated[
            list[Union[LinkUpdateDetailFilterString, StrictInt, StrictFloat, StrictBool]],
            Field(max_length=16),
        ],
    ],
    Field(max_length=13),
]
_FILTER_MAP_ADAPTER = TypeAdapter(LinkUpdateFilterMap)
_STYLE_MAP_ADAPTER: TypeAdapter["LinkUpdateStyleOutput"]


class LinkUpdateProjectOutput(_LinkUpdateOutputModel):
    project_id: LinkUpdateUuid
    name: Annotated[StrictStr, Field(max_length=_MAX_OUTPUT_BYTES)] | None
    status: Annotated[StrictStr, Field(max_length=_MAX_OUTPUT_BYTES)]
    locked: StrictBool


class LinkUpdateEndpointLabelOutput(_LinkUpdateOutputModel):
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


class LinkUpdateEndpointOutput(_LinkUpdateOutputModel):
    node_id: LinkUpdateUuid
    adapter_number: Annotated[StrictInt, Field(ge=0)]
    port_number: Annotated[StrictInt, Field(ge=0)]
    label: LinkUpdateEndpointLabelOutput | None = None

    @model_validator(mode="after")
    def reject_serialized_null_label(self):
        if "label" in self.model_fields_set and self.label is None:
            raise ValueError("link endpoint projections omit null labels")
        return self


class LinkUpdateStyleOutput(_LinkUpdateOutputModel):
    color: Annotated[StrictStr, Field(max_length=64)] | None = None
    width: StrictInt | None = None
    type: StrictInt | None = None
    link_type: Annotated[StrictStr, Field(max_length=64)] | None = None
    bezier_curviness: StrictInt | None = None
    flowchart_roundness: StrictInt | None = None
    control_offset: list[Union[StrictInt, StrictFloat]] | None = Field(
        default=None, min_length=2, max_length=2
    )

    @model_validator(mode="after")
    def validate_style_projection(self):
        if any(getattr(self, name) is None for name in self.model_fields_set):
            raise ValueError("link style projections omit null fields")
        if self.control_offset is not None and any(
            isinstance(value, float) and not math.isfinite(value)
            for value in self.control_offset
        ):
            raise ValueError("link style offsets must be finite")
        return self


class LinkUpdateLinkBeforeOutput(_LinkUpdateOutputModel):
    link_id: LinkUpdateUuid
    project_id: LinkUpdateUuid | None = None
    link_type: Literal["ethernet", "serial"] | None = None
    kernel_datapath: StrictBool | None = None
    capturing: StrictBool | None = None
    capture_file_name: Annotated[StrictStr, Field(max_length=255)] | None = None
    capture_compute_id: Annotated[StrictStr, Field(max_length=36)] | None = None
    wireshark: StrictBool | None = None
    nodes: list[LinkUpdateEndpointOutput] = Field(min_length=2, max_length=2)
    suspend: StrictBool | None = None
    link_style: LinkUpdateStyleOutput | None = None
    filters: LinkUpdateDetailFilterMap | None = Field(default=None, max_length=13)
    show_filters_icon: StrictBool | None = None

    @model_validator(mode="after")
    def validate_link_before(self):
        if any(
            getattr(self, name) is None
            for name in self.model_fields_set
            if name not in {"link_id", "nodes"}
        ):
            raise ValueError("link detail projections omit null fields")
        if self.project_id is not None and self.project_id != self.project_id.lower():
            raise ValueError("link project ID must be canonical")
        return self


class LinkUpdateSuspendSelectionOutput(_LinkUpdateOutputModel):
    suspend: StrictBool


class LinkUpdateFiltersSelectionOutput(_LinkUpdateOutputModel):
    filters: LinkUpdateFilterMap


class LinkUpdateStyleSelectionOutput(_LinkUpdateOutputModel):
    link_style: LinkUpdateStyleOutput


class LinkUpdateShowFiltersIconSelectionOutput(_LinkUpdateOutputModel):
    show_filters_icon: StrictBool


LinkUpdateSelectionOutput = Union[
    LinkUpdateSuspendSelectionOutput,
    LinkUpdateFiltersSelectionOutput,
    LinkUpdateStyleSelectionOutput,
    LinkUpdateShowFiltersIconSelectionOutput,
]


class LinkUpdatePreviewTargetOutput(_LinkUpdateOutputModel):
    project_id: LinkUpdateUuid
    link_id: LinkUpdateUuid


class LinkUpdatePreviewOutput(_LinkUpdateOutputModel):
    status: Literal[
        "blocked",
        "already_satisfied",
        "ready_for_confirmation",
        "confirmation_required",
        "plan_changed",
    ]
    message: LinkUpdateText
    target: LinkUpdatePreviewTargetOutput
    project: LinkUpdateProjectOutput
    link_before: LinkUpdateLinkBeforeOutput
    update: LinkUpdateSelectionOutput
    update_semantics: list[LinkUpdateText] = Field(max_length=4)
    etag_available: StrictBool
    blockers: list[LinkUpdateText] = Field(max_length=64)
    plan_sha256: LinkUpdateSha256
    confirmation_required: StrictBool
    next_action: LinkUpdateText | None

    @model_validator(mode="after")
    def validate_preview_correlations(self):
        if self.target.project_id != self.project.project_id:
            raise ValueError("preview project identity does not match its target")
        if self.target.link_id != self.link_before.link_id:
            raise ValueError("preview link identity does not match its target")
        if (
            self.link_before.project_id is not None
            and self.link_before.project_id != self.target.project_id
        ):
            raise ValueError("preview link project does not match its target")

        update_fields = self.update.model_fields_set
        if len(update_fields) != 1:
            raise ValueError("preview must select exactly one update branch")
        branch = next(iter(update_fields))
        if branch not in _BRANCHES:
            raise ValueError("preview contains an unknown update branch")

        if self.status == "blocked":
            if not self.blockers:
                raise ValueError("blocked preview requires at least one blocker")
        elif self.blockers:
            raise ValueError("only blocked previews may contain blockers")
        if self.status != "blocked" and not self.etag_available:
            raise ValueError("unblocked preview requires a usable ETag")

        ready = self.status == "ready_for_confirmation"
        if self.confirmation_required != ready:
            raise ValueError("confirmation flag must match ready-for-confirmation status")
        expected_next = _READY_NEXT_ACTION if ready else None
        if self.next_action != expected_next:
            raise ValueError("preview next action does not match its status")

        if self.status == "already_satisfied":
            requested = getattr(self.update, branch)
            observed = getattr(self.link_before, branch, None)
            if branch == "filters":
                observed = observed or {}
            elif branch == "link_style":
                observed = (
                    observed.model_dump(mode="python", exclude_none=True, exclude_unset=True)
                    if observed is not None
                    else {}
                )
            if observed is None or observed != requested:
                raise ValueError("already-satisfied preview must match the observed branch")
        return self


class LinkUpdateTimedOutOutput(_LinkUpdateOutputModel):
    status: Literal["timed_out"]
    failure_category: Literal["link_update_preflight_timeout"]


class LinkUpdateTargetUnavailableOutput(_LinkUpdateOutputModel):
    status: Literal["blocked"]
    failure_category: Literal["link_update_target_unavailable"]
    http_status: Literal[403, 404]


class LinkUpdatePreflightFailedOutput(_LinkUpdateOutputModel):
    status: Literal["blocked"]
    failure_category: Literal["link_update_preflight_failed"]
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]


class LinkUpdateOutcomeOutput(_LinkUpdateOutputModel):
    status: Literal["completed", "failed", "stale_plan", "partial_or_uncertain"]
    message: LinkUpdateText
    target: LinkUpdatePreviewTargetOutput
    branch: Literal["suspend", "filters", "link_style", "show_filters_icon"]
    requested: Union[StrictBool, dict[str, object]]
    observed: Union[StrictBool, dict[str, object], None]
    controller_acknowledged: StrictBool
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None
    error_type: Annotated[StrictStr, Field(max_length=128)] | None
    readback_error_type: Annotated[StrictStr, Field(max_length=128)] | None
    next_action: LinkUpdateText | None

    @model_validator(mode="after")
    def validate_outcome_correlations(self):
        _validate_branch_value(self.branch, self.requested, allow_none=False)
        _validate_branch_value(self.branch, self.observed, allow_none=True)

        if self.status == "completed":
            if self.observed is None or self.observed != self.requested:
                raise ValueError("completed outcome must match the observed requested value")
            if self.readback_error_type is not None or self.next_action is not None:
                raise ValueError("completed outcome cannot report read-back failure or retry guidance")
        elif self.status == "failed":
            if (
                self.controller_acknowledged
                or self.http_status is None
                or not 400 <= self.http_status < 500
                or self.http_status == 412
                or self.readback_error_type is not None
                or self.next_action != _FAILED_NEXT_ACTION
            ):
                raise ValueError("failed outcome must be a rejected unchanged conditional update")
        elif self.status == "stale_plan":
            if (
                self.controller_acknowledged
                or self.http_status != 412
                or self.readback_error_type is not None
                or self.next_action != _FAILED_NEXT_ACTION
            ):
                raise ValueError("stale-plan outcome must report the conditional 412 response")
        else:
            if self.next_action != _UNCERTAIN_NEXT_ACTION:
                raise ValueError("uncertain outcome must include inspection guidance")
            if self.readback_error_type is not None and self.observed is not None:
                raise ValueError("failed read-back cannot include an observed branch value")
        return self


class LinkUpdateInvalidResponseOutput(_LinkUpdateOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["link_update_output_over_limit", "link_update_output_invalid"]


LinkUpdateOutput = Union[
    LinkUpdateTimedOutOutput,
    LinkUpdateTargetUnavailableOutput,
    LinkUpdatePreflightFailedOutput,
    LinkUpdatePreviewOutput,
    LinkUpdateOutcomeOutput,
    LinkUpdateInvalidResponseOutput,
]


def _validate_branch_value(branch: str, value: object, *, allow_none: bool) -> None:
    if value is None and allow_none:
        return
    if branch in {"suspend", "show_filters_icon"}:
        if type(value) is not bool:
            raise ValueError("boolean update branches require a boolean value")
        return
    if not isinstance(value, dict):
        raise ValueError("object update branches require an object value")
    if branch == "filters":
        _FILTER_MAP_ADAPTER.validate_python(value, strict=True)
    elif branch == "link_style":
        _STYLE_MAP_ADAPTER.validate_python(value, strict=True)
    else:
        raise ValueError("unknown link update branch")


_STYLE_MAP_ADAPTER = TypeAdapter(LinkUpdateStyleOutput)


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


def structure_link_update_output(value: str) -> LinkUpdateOutput:
    """Validate one legacy link(update) JSON string without echoing invalid data."""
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
        if fields == {"status", "failure_category"}:
            if status == "timed_out":
                return LinkUpdateTimedOutOutput.model_validate(payload, strict=True)
            if status == "invalid_response":
                return LinkUpdateInvalidResponseOutput.model_validate(payload, strict=True)
        if fields == {"status", "failure_category", "http_status"}:
            return LinkUpdateTargetUnavailableOutput.model_validate(payload, strict=True)
        if fields == {"status", "failure_category", "error_type"}:
            return LinkUpdatePreflightFailedOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "message",
            "target",
            "project",
            "link_before",
            "update",
            "update_semantics",
            "etag_available",
            "blockers",
            "plan_sha256",
            "confirmation_required",
            "next_action",
        }:
            return LinkUpdatePreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "message",
            "target",
            "branch",
            "requested",
            "observed",
            "controller_acknowledged",
            "http_status",
            "error_type",
            "readback_error_type",
            "next_action",
        }:
            return LinkUpdateOutcomeOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        category = (
            "link_update_output_over_limit"
            if isinstance(value, str) and _safe_utf8_length(value) > _MAX_OUTPUT_BYTES
            else "link_update_output_invalid"
        )
        return LinkUpdateInvalidResponseOutput(
            status="invalid_response",
            failure_category=category,
        )


def _safe_utf8_length(value: str) -> int:
    try:
        return len(value.encode("utf-8"))
    except UnicodeError:
        return _MAX_OUTPUT_BYTES + 1
