"""Strict structured results for bounded link and port preflight."""

from __future__ import annotations

import json
import math
from typing import Annotated, Literal, Union
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from models import ErrorResponse


_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_TREE_DEPTH = 32
_MAX_TREE_VALUES = 1_000_000
_INTERPRETATION_LIMITS = (
    "No project, node, or link is created or modified.",
    "The project list, node list, and link list are separate API reads, not an atomic snapshot.",
    "A free-port observation can become stale immediately after this read; it is not a reservation.",
    "A missing node port list is unknown, not proof that the requested port is absent or free.",
    "Automatic port selection is not preflighted; supply an exact port name or adapter/port pair.",
)
_ENDPOINT_CHECK_EXTRA_FIELDS = {
    "current_occupancy": {
        frozenset(),
        frozenset({"adapter_number", "node_id", "port_number"}),
        frozenset({"existing_link_count", "existing_link_ids"}),
        frozenset({"node_id"}),
    },
    "link_type": {frozenset({"expected_link_type", "observed_link_type"})},
    "node_exists": {
        frozenset(),
        frozenset({"node_id"}),
        frozenset({"node_id", "node_name"}),
    },
    "port_exists": {
        frozenset(),
        frozenset({"adapter_number", "port_name", "port_number"}),
    },
    "port_resolves": {
        frozenset(),
        frozenset({"adapter_number", "port_name", "port_number"}),
        frozenset({"adapter_number", "port_number"}),
        frozenset({"match_count", "port_name"}),
        frozenset({"port_name"}),
    },
}
_CHECK_EXTRA_FIELDS = {
    "distinct_link_endpoints": {frozenset({"endpoint_key"})},
    "project_exists": {
        frozenset({"match_count", "project_id"}),
        frozenset({"project_id"}),
        frozenset({"project_id", "project_name", "project_status"}),
    },
    "requested_port_conflict": {
        frozenset(
            {
                "conflict_within_one_link",
                "endpoint_key",
                "endpoint_sides",
                "link_indexes",
            }
        )
    },
}
for _side in ("a", "b"):
    for _suffix, _field_sets in _ENDPOINT_CHECK_EXTRA_FIELDS.items():
        _CHECK_EXTRA_FIELDS[f"endpoint_{_side}_{_suffix}"] = _field_sets


def _endpoint_check_coverage(
    side: str,
    endpoint_checks: list[LabLinkCheckOutput] | list[LabLinkEndpointCheckSummaryOutput],
    candidate_checks: list[LabLinkCheckOutput] | list[LabLinkCandidateCheckSummaryOutput],
) -> bool:
    candidate_evidence = {
        (item.check, item.status, item.evidence) for item in candidate_checks
    }
    return all(
        item.check.startswith(f"endpoint_{side}_")
        and (item.check, item.status, item.evidence) in candidate_evidence
        for item in endpoint_checks
    )


def _known_check_name(value: str) -> bool:
    return value in _CHECK_EXTRA_FIELDS


def _validate_tree(value: object) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    count = 0
    while stack:
        current, depth = stack.pop()
        count += 1
        if depth > _MAX_TREE_DEPTH or count > _MAX_TREE_VALUES:
            raise ValueError("link preflight JSON tree exceeds its structural limits")
        if current is None or type(current) in {bool, int}:
            continue
        if type(current) is float:
            if not math.isfinite(current):
                raise ValueError("link preflight JSON numbers must be finite")
            continue
        if type(current) is str:
            continue
        if type(current) is list:
            stack.extend((item, depth + 1) for item in current)
            continue
        if type(current) is dict:
            for key, item in current.items():
                if type(key) is not str or len(key) > _MAX_OUTPUT_BYTES:
                    raise ValueError("link preflight JSON key exceeds its structural limit")
                stack.append((item, depth + 1))
            continue
        raise ValueError("link preflight output must contain JSON values only")


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def _is_canonical_uuid(value: str) -> bool:
    try:
        return str(UUID(value)) == value
    except ValueError:
        return False


def _check_extra_value_is_valid(key: str, value: JsonValue) -> bool:
    if key in {
        "project_id",
        "project_name",
        "project_status",
        "node_id",
        "node_name",
        "port_name",
        "expected_link_type",
        "observed_link_type",
        "reason",
    }:
        if key in {"project_id", "node_id"}:
            return type(value) is str and _is_canonical_uuid(value)
        if key in {"expected_link_type", "observed_link_type"}:
            return value is None or (type(value) is str and len(value) <= 32)
        maximum = 128 if key == "port_name" else 512
        return value is None or (type(value) is str and len(value) <= maximum)
    if key in {"adapter_number", "port_number"}:
        return value is None or (type(value) is int and value >= 0)
    if key in {"match_count", "existing_link_count"}:
        return type(value) is int and value >= 0
    if key == "existing_link_ids":
        return (
            type(value) is list
            and len(value) <= 10_000
            and all(type(item) is str and len(item) <= 128 for item in value)
        )
    if key == "endpoint_key":
        return (
            type(value) is dict
            and set(value) == {"node_id", "adapter_number", "port_number"}
            and type(value["node_id"]) is str
            and _is_canonical_uuid(value["node_id"])
            and type(value["adapter_number"]) is int
            and value["adapter_number"] >= 0
            and type(value["port_number"]) is int
            and value["port_number"] >= 0
        )
    if key == "link_indexes":
        return (
            type(value) is list
            and 1 <= len(value) <= 64
            and all(type(item) is int and 0 <= item < 64 for item in value)
            and value == sorted(set(value))
        )
    if key == "endpoint_sides":
        return (
            type(value) is list
            and 1 <= len(value) <= 2
            and all(item in {"a", "b"} for item in value)
            and value == sorted(set(value))
        )
    if key == "conflict_within_one_link":
        return type(value) is bool
    return False


class _LabLinkOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class LabLinkCheckOutput(_LabLinkOutputModel):
    __pydantic_extra__: dict[Annotated[StrictStr, Field(max_length=128)], JsonValue] = Field(
        init=False
    )

    model_config = ConfigDict(
        extra="allow", strict=True, frozen=True, hide_input_in_errors=True
    )

    check: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    status: Literal["pass", "blocked", "unknown", "not_applicable"]
    evidence: Literal["observed", "estimated", "unknown"]
    message: Annotated[StrictStr, Field(min_length=1, max_length=512)]

    @model_validator(mode="after")
    def validate_check_details(self) -> "LabLinkCheckOutput":
        allowed = _CHECK_EXTRA_FIELDS.get(self.check)
        extras = self.__pydantic_extra__ or {}
        if allowed is None or frozenset(extras) not in allowed:
            raise ValueError("link check name or detail fields are not recognized")
        if any(not _check_extra_value_is_valid(key, value) for key, value in extras.items()):
            raise ValueError("link check detail value has an invalid type or bound")
        for key in ("project_id", "node_id"):
            if key in extras and extras[key] is not None and not _is_canonical_uuid(extras[key]):
                raise ValueError("link check identity is not a canonical UUID")
        return self


class LabLinkEndpointRequestOutput(_LabLinkOutputModel):
    node_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    adapter_number: StrictInt | None = Field(default=None, ge=0)
    port_number: StrictInt | None = Field(default=None, ge=0)
    port_name: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None = None
    expected_link_type: Annotated[StrictStr, Field(min_length=1, max_length=32)] | None = None

    @model_validator(mode="after")
    def validate_endpoint_request(self) -> "LabLinkEndpointRequestOutput":
        if not _is_canonical_uuid(self.node_id):
            raise ValueError("requested endpoint ID must be a canonical UUID")
        numeric = self.adapter_number is not None or self.port_number is not None
        if numeric == (self.port_name is not None) or numeric and (
            self.adapter_number is None or self.port_number is None
        ):
            raise ValueError("requested endpoint must preserve one exact port selector")
        return self


class LabLinkEndpointCheckSummaryOutput(_LabLinkOutputModel):
    check: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    status: Literal["pass", "blocked", "unknown", "not_applicable"]
    evidence: Literal["observed", "estimated", "unknown"]

    @model_validator(mode="after")
    def validate_check_name(self) -> "LabLinkEndpointCheckSummaryOutput":
        if not _known_check_name(self.check):
            raise ValueError("endpoint summary check name is not recognized")
        return self


class LabLinkEndpointSummaryOutput(_LabLinkOutputModel):
    requested: LabLinkEndpointRequestOutput
    node_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    node_name: Annotated[StrictStr, Field(max_length=512)] | None
    resolved_adapter_number: StrictInt | None = Field(ge=0)
    resolved_port_number: StrictInt | None = Field(ge=0)
    resolved_port_name: Annotated[StrictStr, Field(max_length=128)] | None
    checks: list[LabLinkEndpointCheckSummaryOutput] = Field(min_length=1, max_length=8)

    @model_validator(mode="after")
    def validate_endpoint_summary(self) -> "LabLinkEndpointSummaryOutput":
        if not _is_canonical_uuid(self.node_id) or self.requested.node_id != self.node_id:
            raise ValueError("endpoint summary identity does not match its request")
        if (self.resolved_adapter_number is None) != (self.resolved_port_number is None):
            raise ValueError("resolved adapter and port coordinates must appear together")
        return self


class LabLinkEndpointOutput(LabLinkEndpointSummaryOutput):
    checks: list[LabLinkCheckOutput] = Field(min_length=1, max_length=8)


class LabLinkProjectOutput(_LabLinkOutputModel):
    project_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    name: Annotated[StrictStr, Field(max_length=512)] | None
    status: Annotated[StrictStr, Field(max_length=128)] | None

    @model_validator(mode="after")
    def validate_project_id(self) -> "LabLinkProjectOutput":
        if not _is_canonical_uuid(self.project_id):
            raise ValueError("project ID must be canonical")
        return self


class LabLinkSourceSummaryOutput(_LabLinkOutputModel):
    status: Literal["observed", "error", "not_requested"]
    evidence: Literal["observed", "unknown"]
    observed_at: Annotated[StrictStr, Field(max_length=64)] | None = None
    api: Annotated[StrictStr, Field(max_length=512)] | None = None
    scope: Annotated[StrictStr, Field(max_length=512)] | None = None
    count: StrictInt | None = Field(default=None, ge=0, le=20_000)
    error_type: Annotated[StrictStr, Field(max_length=128)] | None = None
    message: Annotated[StrictStr, Field(max_length=2_048)] | None = None

    @model_validator(mode="after")
    def validate_error_source(self) -> "LabLinkSourceSummaryOutput":
        if self.status == "error" and (self.error_type is None or self.message is None):
            raise ValueError("error source must include fixed error metadata")
        return self


class LabLinkSourcesOutput(_LabLinkOutputModel):
    projects: LabLinkSourceSummaryOutput
    nodes: LabLinkSourceSummaryOutput
    links: LabLinkSourceSummaryOutput


class LabLinkCandidateOutput(_LabLinkOutputModel):
    index: StrictInt = Field(ge=0, lt=64)
    project_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    endpoint_a: LabLinkEndpointOutput
    endpoint_b: LabLinkEndpointOutput
    checks: list[LabLinkCheckOutput] = Field(min_length=1, max_length=32)
    status: Literal["blocked", "unknown", "preconditions_observed"]

    @model_validator(mode="after")
    def validate_candidate(self) -> "LabLinkCandidateOutput":
        if not _is_canonical_uuid(self.project_id):
            raise ValueError("candidate project ID must be canonical")
        expected = (
            "blocked"
            if any(check.status == "blocked" for check in self.checks)
            else "unknown"
            if any(check.status == "unknown" for check in self.checks)
            else "preconditions_observed"
        )
        if self.status != expected:
            raise ValueError("candidate status does not match its checks")
        if not _endpoint_check_coverage("a", self.endpoint_a.checks, self.checks) or not _endpoint_check_coverage(
            "b", self.endpoint_b.checks, self.checks
        ):
            raise ValueError("endpoint check evidence must appear in the candidate checks")
        return self


class LabLinkCandidateCheckSummaryOutput(_LabLinkOutputModel):
    check: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    status: Literal["pass", "blocked", "unknown", "not_applicable"]
    evidence: Literal["observed", "estimated", "unknown"]

    @model_validator(mode="after")
    def validate_check_name(self) -> "LabLinkCandidateCheckSummaryOutput":
        if not _known_check_name(self.check):
            raise ValueError("candidate summary check name is not recognized")
        return self


class LabLinkCandidateSummaryOutput(_LabLinkOutputModel):
    index: StrictInt = Field(ge=0, lt=64)
    project_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    endpoint_a: LabLinkEndpointSummaryOutput
    endpoint_b: LabLinkEndpointSummaryOutput
    checks: list[LabLinkCandidateCheckSummaryOutput] = Field(min_length=1, max_length=32)
    status: Literal["blocked", "unknown", "preconditions_observed"]
    check_details_omitted: Literal[True]

    @model_validator(mode="after")
    def validate_summary(self) -> "LabLinkCandidateSummaryOutput":
        if not _is_canonical_uuid(self.project_id):
            raise ValueError("candidate project ID must be canonical")
        expected = (
            "blocked"
            if any(check.status == "blocked" for check in self.checks)
            else "unknown"
            if any(check.status == "unknown" for check in self.checks)
            else "preconditions_observed"
        )
        if self.status != expected:
            raise ValueError("candidate summary status does not match its checks")
        if not _endpoint_check_coverage("a", self.endpoint_a.checks, self.checks) or not _endpoint_check_coverage(
            "b", self.endpoint_b.checks, self.checks
        ):
            raise ValueError("endpoint check summary must appear in candidate checks")
        return self


class LabLinkAvailableOutput(_LabLinkOutputModel):
    status: Literal["partial", "blocked", "completed"]
    read_only: Literal[True]
    collected_at: Annotated[StrictStr, Field(max_length=64)]
    project: LabLinkProjectOutput
    links: list[LabLinkCandidateOutput] = Field(min_length=1, max_length=64)
    sources: LabLinkSourcesOutput
    interpretation_limits: list[Annotated[StrictStr, Field(max_length=512)]] = Field(
        min_length=5, max_length=5
    )

    @model_validator(mode="after")
    def validate_coverage(self) -> "LabLinkAvailableOutput":
        if [item.index for item in self.links] != list(range(len(self.links))):
            raise ValueError("link indexes must preserve request order")
        if any(item.project_id != self.project.project_id for item in self.links):
            raise ValueError("link candidate project IDs must match the target")
        unknown = any(
            check.status == "unknown" for item in self.links for check in item.checks
        )
        blocked = any(item.status == "blocked" for item in self.links)
        expected = "partial" if unknown else "blocked" if blocked else "completed"
        if self.status != expected or tuple(self.interpretation_limits) != _INTERPRETATION_LIMITS:
            raise ValueError("overall status or interpretation limits are inconsistent")
        return self


class LabLinkOutputLimitOutput(_LabLinkOutputModel):
    status: Literal["partial"]
    read_only: Literal[True]
    collected_at: Annotated[StrictStr, Field(max_length=64)]
    output_truncated: Literal[True]
    output_byte_limit: Literal[_MAX_OUTPUT_BYTES]
    project: LabLinkProjectOutput
    links: list[LabLinkCandidateSummaryOutput] = Field(min_length=1, max_length=64)
    sources: LabLinkSourcesOutput
    interpretation_limits: list[Annotated[StrictStr, Field(max_length=512)]] = Field(
        min_length=5, max_length=5
    )

    @model_validator(mode="after")
    def validate_coverage(self) -> "LabLinkOutputLimitOutput":
        if [item.index for item in self.links] != list(range(len(self.links))):
            raise ValueError("link indexes must preserve request order")
        if any(item.project_id != self.project.project_id for item in self.links):
            raise ValueError("link candidate project IDs must match the target")
        if tuple(self.interpretation_limits) != _INTERPRETATION_LIMITS:
            raise ValueError("interpretation limits are not recognized")
        return self


class LabLinkInvalidResponseOutput(_LabLinkOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["lab_link_preflight_output_invalid"]


LabLinkPreflightOutput = Union[
    LabLinkAvailableOutput,
    LabLinkOutputLimitOutput,
    ErrorResponse,
    LabLinkInvalidResponseOutput,
]
_LAB_LINK_PREFLIGHT_OUTPUT_ADAPTER = TypeAdapter(LabLinkPreflightOutput)


def structure_lab_link_preflight_output(value: str) -> LabLinkPreflightOutput:
    """Validate bounded link-preflight JSON without echoing unknown payloads."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value, parse_constant=_reject_json_constant)
        _validate_tree(payload)
        return _LAB_LINK_PREFLIGHT_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError, RecursionError, UnicodeError):
        return LabLinkInvalidResponseOutput(
            status="invalid_response",
            failure_category="lab_link_preflight_output_invalid",
        )
