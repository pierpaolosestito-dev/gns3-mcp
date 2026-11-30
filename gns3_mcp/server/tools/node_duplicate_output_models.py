"""Strict structured output for the node(duplicate) MCP action."""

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


_PROJECT_ID_PATTERN = (
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_PLAN_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_MAX_NODE_DUPLICATE_OUTPUT_BYTES = 1024 * 1024
_MAX_NODE_DUPLICATE_ITEMS = 1_000_000
_MAX_NODE_DUPLICATE_CANDIDATES = 20
_NODE_DUPLICATE_COPY_SETTINGS = (
    "The source controller topology record and emulator properties are copied; property values are not returned."
)
_NODE_DUPLICATE_COPY_FILES = (
    "The compute may copy the stopped source working directory or emulator-specific configuration."
)
_NODE_DUPLICATE_NAME_ASSIGNMENT = (
    "GNS3 assigns the first available name derived from the source name."
)
_NODE_DUPLICATE_IDENTIFIERS = (
    "node UUID",
    "unique node name",
    "MAC/application/Dynamips identifiers where applicable",
)


class _NodeDuplicateOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


NodeDuplicateText = Annotated[
    StrictStr, Field(max_length=_MAX_NODE_DUPLICATE_OUTPUT_BYTES)
]
NodeDuplicateName = Annotated[
    StrictStr,
    Field(min_length=1, max_length=_MAX_NODE_DUPLICATE_OUTPUT_BYTES),
]
NodeDuplicateUUID = Annotated[
    StrictStr, Field(pattern=_PROJECT_ID_PATTERN, min_length=36, max_length=36)
]
NodeDuplicatePlanSha256 = Annotated[
    StrictStr,
    Field(pattern=_PLAN_SHA256_PATTERN, min_length=64, max_length=64),
]
NodeDuplicateLockState = Union[StrictBool, Literal["unknown"]]


class NodeDuplicateProjectOutput(_NodeDuplicateOutputModel):
    project_id: NodeDuplicateUUID
    name: NodeDuplicateText
    status: NodeDuplicateText
    locked: NodeDuplicateLockState


class NodeDuplicateSourceCoordinatesOutput(_NodeDuplicateOutputModel):
    x: StrictInt
    y: StrictInt
    z: StrictInt


class NodeDuplicateSourceOutput(_NodeDuplicateOutputModel):
    node_id: NodeDuplicateUUID
    name: NodeDuplicateName
    node_type: NodeDuplicateText
    status: NodeDuplicateText
    coordinates: NodeDuplicateSourceCoordinatesOutput
    locked: NodeDuplicateLockState
    compute_id: NodeDuplicateText
    compute_name: NodeDuplicateText
    property_key_count: StrictInt = Field(ge=0, le=_MAX_NODE_DUPLICATE_ITEMS)
    property_key_sample: list[NodeDuplicateText] = Field(max_length=40)

    @model_validator(mode="after")
    def validate_property_key_summary(self) -> "NodeDuplicateSourceOutput":
        if len(self.property_key_sample) != min(self.property_key_count, 40):
            raise ValueError("property key sample count does not match its total")
        if self.property_key_sample != sorted(set(self.property_key_sample)):
            raise ValueError("property key sample must be unique and sorted")
        return self


class NodeDuplicateComputeOutput(_NodeDuplicateOutputModel):
    compute_id: NodeDuplicateText
    name: NodeDuplicateText
    connected: StrictBool | None


class NodeDuplicateRequestOutput(_NodeDuplicateOutputModel):
    x: StrictInt
    y: StrictInt
    z: StrictInt


class NodeDuplicateCopyOutput(_NodeDuplicateOutputModel):
    node_settings: Literal[_NODE_DUPLICATE_COPY_SETTINGS]
    property_keys_only: Literal[True]
    new_identifiers: list[NodeDuplicateText] = Field(min_length=3, max_length=3)
    locked: Literal[False]
    links_copied: Literal[False]
    compute_files: Literal[_NODE_DUPLICATE_COPY_FILES]
    name_assignment: Literal[_NODE_DUPLICATE_NAME_ASSIGNMENT]

    @model_validator(mode="after")
    def validate_identifier_disclosure(self) -> "NodeDuplicateCopyOutput":
        if tuple(self.new_identifiers) != _NODE_DUPLICATE_IDENTIFIERS:
            raise ValueError("node duplicate identifier disclosure changed")
        return self


class NodeDuplicatePreviewOutput(_NodeDuplicateOutputModel):
    operation: Literal["node.duplicate"]
    status: Literal["blocked", "preview", "confirmation_required", "plan_changed"]
    message: NodeDuplicateText
    plan_sha256: NodeDuplicatePlanSha256
    confirmation_required: StrictBool
    project: NodeDuplicateProjectOutput
    source: NodeDuplicateSourceOutput
    project_lock_state: NodeDuplicateLockState
    compute: NodeDuplicateComputeOutput
    request: NodeDuplicateRequestOutput
    copy: NodeDuplicateCopyOutput
    blockers: list[NodeDuplicateText] = Field(max_length=_MAX_NODE_DUPLICATE_ITEMS)

    @model_validator(mode="after")
    def validate_preview(self) -> "NodeDuplicatePreviewOutput":
        expected_confirmation = self.status in {"preview", "confirmation_required"}
        if self.confirmation_required is not expected_confirmation:
            raise ValueError("node duplicate confirmation flag does not match status")
        if (self.status == "blocked") != bool(self.blockers):
            raise ValueError("node duplicate blockers do not match status")
        if self.project_lock_state != self.project.locked:
            raise ValueError("project lock state does not match project summary")
        if (
            self.compute.compute_id != self.source.compute_id
            or self.compute.name != self.source.compute_name
        ):
            raise ValueError("source compute and compute summary do not match")
        if self.copy.name_assignment != _NODE_DUPLICATE_NAME_ASSIGNMENT:
            raise ValueError("node duplicate name assignment changed")
        return self


class NodeDuplicateSummaryCoordinatesOutput(_NodeDuplicateOutputModel):
    x: StrictInt | None = None
    y: StrictInt | None = None
    z: StrictInt | None = None

    @model_validator(mode="after")
    def validate_present_coordinates(self) -> "NodeDuplicateSummaryCoordinatesOutput":
        if any(getattr(self, field) is None for field in self.model_fields_set):
            raise ValueError("present node coordinates cannot be null")
        return self


class NodeDuplicateNodeSummaryOutput(_NodeDuplicateOutputModel):
    node_id: NodeDuplicateUUID
    name: NodeDuplicateText
    node_type: NodeDuplicateText
    status: NodeDuplicateText
    coordinates: NodeDuplicateSummaryCoordinatesOutput
    compute_id: NodeDuplicateText
    locked: NodeDuplicateLockState


class NodeDuplicateNodeIdentityOutput(_NodeDuplicateOutputModel):
    node_id: NodeDuplicateUUID
    verification: Literal["not_found", "unavailable"]


NodeDuplicateNodeOutput = Union[
    NodeDuplicateNodeSummaryOutput,
    NodeDuplicateNodeIdentityOutput,
]


class NodeDuplicateResultOutput(_NodeDuplicateOutputModel):
    operation: Literal["node.duplicate"]
    status: Literal["blocked", "failed", "partial_or_uncertain", "completed"]
    message: NodeDuplicateText
    controller_acknowledged: StrictBool
    project: NodeDuplicateProjectOutput
    source: NodeDuplicateSourceOutput
    request: NodeDuplicateRequestOutput
    duplicated_node: NodeDuplicateNodeOutput | None
    candidate_nodes: list[NodeDuplicateNodeSummaryOutput] = Field(
        max_length=_MAX_NODE_DUPLICATE_CANDIDATES
    )
    candidate_count: StrictInt = Field(ge=0, le=_MAX_NODE_DUPLICATE_ITEMS)
    error_type: Annotated[StrictStr, Field(max_length=128)] | None
    http_status: StrictInt | None = Field(default=None, ge=100, le=599)
    readback_error_type: Annotated[StrictStr, Field(max_length=128)] | None
    retry_safe: Literal[False]

    @model_validator(mode="after")
    def validate_duplicate_result(self) -> "NodeDuplicateResultOutput":
        if len(self.candidate_nodes) != min(self.candidate_count, _MAX_NODE_DUPLICATE_CANDIDATES):
            raise ValueError("candidate count does not match the bounded candidate list")
        candidate_ids = [node.node_id for node in self.candidate_nodes]
        if len(candidate_ids) != len(set(candidate_ids)):
            raise ValueError("candidate node IDs must be unique")

        if self.status == "blocked":
            if (
                self.controller_acknowledged
                or self.duplicated_node is not None
                or self.candidate_count != 0
                or self.error_type not in {None, "InvalidMutationPolicy"}
                or self.http_status is not None
                or self.readback_error_type is not None
            ):
                raise ValueError("blocked duplicate result contains dispatch evidence")
        elif self.status == "failed":
            if (
                self.controller_acknowledged
                or self.duplicated_node is not None
                or self.candidate_count != 0
                or self.error_type is None
                or self.http_status is None
                or not 400 <= self.http_status < 500
                or self.readback_error_type is not None
            ):
                raise ValueError("failed duplicate result must describe a rejected request")
        elif self.status == "completed":
            if (
                not self.controller_acknowledged
                or not isinstance(self.duplicated_node, NodeDuplicateNodeSummaryOutput)
                or self.candidate_count != 0
                or self.error_type is not None
                or self.http_status is not None
                or self.readback_error_type is not None
            ):
                raise ValueError("completed duplicate result lacks verified node evidence")
            coordinates = self.duplicated_node.coordinates.model_fields_set
            if (
                self.duplicated_node.node_id == self.source.node_id
                or self.duplicated_node.node_type != self.source.node_type
                or self.duplicated_node.compute_id != self.source.compute_id
                or self.duplicated_node.status != "stopped"
                or self.duplicated_node.locked is not False
                or coordinates != {"x", "y", "z"}
                or self.duplicated_node.coordinates.x != self.request.x
                or self.duplicated_node.coordinates.y != self.request.y
                or self.duplicated_node.coordinates.z != self.request.z
            ):
                raise ValueError("completed duplicate node does not match the verified request")
        else:
            self._validate_uncertain_result()
        return self

    def _validate_uncertain_result(self) -> None:
        node = self.duplicated_node
        if isinstance(node, NodeDuplicateNodeIdentityOutput):
            if node.verification == "not_found":
                if (
                    not self.controller_acknowledged
                    or self.candidate_count != 0
                    or self.readback_error_type is not None
                ):
                    raise ValueError("not-found duplicate evidence is inconsistent")
            elif (
                not self.controller_acknowledged
                or self.candidate_count != 0
                or self.readback_error_type is None
            ):
                raise ValueError("unavailable duplicate evidence is inconsistent")
        elif isinstance(node, NodeDuplicateNodeSummaryOutput):
            if (
                not self.controller_acknowledged
                or self.candidate_count != 0
                or self.readback_error_type is not None
            ):
                raise ValueError("partial duplicate summary is inconsistent")
        elif self.candidate_count:
            if self.duplicated_node is not None or self.readback_error_type is not None:
                raise ValueError("candidate evidence cannot accompany a read-back error")
            if self.http_status is not None and 400 <= self.http_status < 500:
                raise ValueError("rejected duplicate with no candidate must use failed status")
        elif self.readback_error_type is None and node is not None:
            raise ValueError("unexpected duplicate node evidence")
        elif (
            node is None
            and self.readback_error_type is None
            and self.http_status is not None
            and 400 <= self.http_status < 500
        ):
            raise ValueError("rejected duplicate with no candidate must use failed status")


class NodeDuplicateErrorContextOutput(_NodeDuplicateOutputModel):
    project_id: NodeDuplicateText | None = None
    node_id: Annotated[StrictStr, Field(max_length=128)] | None = None
    node_name: NodeDuplicateText | None = None
    available_nodes: list[NodeDuplicateText] | None = Field(default=None, max_length=100)

    @model_validator(mode="after")
    def validate_error_context(self) -> "NodeDuplicateErrorContextOutput":
        fields = frozenset(self.model_fields_set)
        allowed = {
            frozenset({"project_id"}),
            frozenset({"project_id", "node_id"}),
            frozenset({"project_id", "node_name", "available_nodes"}),
        }
        if fields not in allowed:
            raise ValueError("node duplicate error context has an unrecognized field-set")
        if "available_nodes" in fields and self.available_nodes is None:
            raise ValueError("available node context must be present")
        return self


class NodeDuplicateErrorOutput(_NodeDuplicateOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_NODE_DUPLICATE_OUTPUT_BYTES)]
    error_code: Annotated[StrictStr, Field(max_length=128)] | None
    details: NodeDuplicateText | None
    suggested_action: NodeDuplicateText | None
    context: NodeDuplicateErrorContextOutput | None
    field: NodeDuplicateText | None
    operation_index: StrictInt | None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=128)]


class NodeDuplicateInvalidRequestOutput(_NodeDuplicateOutputModel):
    status: Literal["invalid_request"]
    message: Literal["Properties must be a bounded JSON object."]


class NodeDuplicateInvalidResponseOutput(_NodeDuplicateOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["node_duplicate_output_invalid"]


NodeDuplicateOutput = Union[
    NodeDuplicatePreviewOutput,
    NodeDuplicateResultOutput,
    NodeDuplicateErrorOutput,
    NodeDuplicateInvalidRequestOutput,
    NodeDuplicateInvalidResponseOutput,
]


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def _unique_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def structure_node_duplicate_output(value: str) -> NodeDuplicateOutput:
    """Validate duplicate output and redact malformed or oversized responses."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_NODE_DUPLICATE_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(
            value,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError
        fields = frozenset(payload)
        if fields == {
            "operation", "status", "message", "plan_sha256", "confirmation_required",
            "project", "source", "project_lock_state", "compute", "request", "copy", "blockers",
        }:
            return NodeDuplicatePreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "operation", "status", "message", "controller_acknowledged", "project", "source",
            "request", "duplicated_node", "candidate_nodes", "candidate_count", "error_type",
            "http_status", "readback_error_type", "retry_safe",
        }:
            if not isinstance(payload["candidate_nodes"], list):
                raise ValueError
            candidates = payload["candidate_nodes"]
            if len(candidates) > _MAX_NODE_DUPLICATE_CANDIDATES:
                raise ValueError
            payload["candidate_nodes"] = [
                NodeDuplicateNodeSummaryOutput.model_validate(candidate, strict=True)
                for candidate in candidates
            ]
            duplicate = payload["duplicated_node"]
            if duplicate is not None:
                duplicate_fields = frozenset(duplicate) if isinstance(duplicate, dict) else frozenset()
                if duplicate_fields == {"node_id", "verification"}:
                    payload["duplicated_node"] = NodeDuplicateNodeIdentityOutput.model_validate(
                        duplicate, strict=True
                    )
                elif duplicate_fields == {
                    "node_id", "name", "node_type", "status", "coordinates", "compute_id", "locked",
                }:
                    payload["duplicated_node"] = NodeDuplicateNodeSummaryOutput.model_validate(
                        duplicate, strict=True
                    )
                else:
                    raise ValueError
            return NodeDuplicateResultOutput.model_validate(payload, strict=True)
        if fields == {
            "error", "error_code", "details", "suggested_action", "context", "field",
            "operation_index", "server_version", "timestamp",
        }:
            return NodeDuplicateErrorOutput.model_validate(payload, strict=True)
        if fields == {"status", "message"} and payload.get("status") == "invalid_request":
            return NodeDuplicateInvalidRequestOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return NodeDuplicateInvalidResponseOutput(
            status="invalid_response",
            failure_category="node_duplicate_output_invalid",
        )
