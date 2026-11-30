"""Strict structured output for the node(delete) MCP action."""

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
_MAX_NODE_DELETE_OUTPUT_BYTES = 1024 * 1024
_MAX_NODE_DELETE_ITEMS = 1_000_000
_NODE_DELETE_EFFECTS = (
    "Delete the selected node IDs from this exact project",
    "Delete every GNS3 link attached to a selected node",
    "Attempt SSH session cleanup for each node verified absent after deletion",
)
_NODE_DELETE_CAVEATS = (
    "GNS3 refuses to delete locked nodes and may reject mutations while a project is frozen.",
    "Project, node, and link inventories are separate GET requests, not an atomic snapshot.",
    (
        "The controller deletes attached links before destroying each node; a failure can leave "
        "links removed while the node remains."
    ),
    "Batch deletion is sequential and has no rollback; later items are not attempted after an uncertain result.",
    (
        "GNS3 provides no conditional DELETE tied to this fingerprint, so concurrent changes can "
        "race after the final read."
    ),
    (
        "A timeout followed by an absent node proves only the current inventory; inspect or reopen "
        "the project before relying on persistence."
    ),
)
_NODE_DELETE_PREVIEW_WARNING = (
    "Some explicitly requested node names are absent and will be reported as skipped."
)
_NODE_DELETE_RESULT_WARNING = (
    "Node and link changes are sequential, not transactional; verify the final project topology after partial outcomes."
)
_NODE_DELETE_FAILED_STATUSES = {
    "absent_before_attempt",
    "plan_changed_before_attempt",
    "unknown_before_attempt",
    "unknown",
    "absent_after_error",
    "failed_or_partial",
    "unverified",
    "new_matching_nodes_remain",
}
_NODE_DELETE_REASON_STRINGS = (
    "A previous node deletion or preflight could not be reconciled safely.",
    "A previous node deletion could not be reconciled.",
    "A delete response was uncertain even though the target is absent from the current inventory.",
    "A previous node deletion remained uncertain or partial.",
)


class _NodeDeleteOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


NodeDeleteText = Annotated[StrictStr, Field(max_length=_MAX_NODE_DELETE_OUTPUT_BYTES)]
NodeDeleteName = Annotated[
    StrictStr, Field(min_length=1, max_length=_MAX_NODE_DELETE_OUTPUT_BYTES)
]
NodeDeleteIdentifier = Annotated[StrictStr, Field(min_length=1, max_length=128)]
NodeDeletePlanSha256 = Annotated[
    StrictStr,
    Field(pattern=_PLAN_SHA256_PATTERN, min_length=64, max_length=64),
]


class NodeDeletePreviewTargetOutput(_NodeDeleteOutputModel):
    server: NodeDeleteText | None
    project_id: Annotated[
        StrictStr, Field(pattern=_PROJECT_ID_PATTERN, min_length=36, max_length=36)
    ]
    project_name: NodeDeleteName | None
    project_path: NodeDeleteText | None
    project_status: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    selector: NodeDeleteText
    selector_kind: Literal["exact_name", "pattern", "explicit_name_list"]


class NodeDeleteNodeSummaryOutput(_NodeDeleteOutputModel):
    node_id: NodeDeleteIdentifier
    name: NodeDeleteName
    node_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    status: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    compute_id: NodeDeleteIdentifier | None
    template_id: Annotated[StrictStr, Field(max_length=255)] | None
    locked: StrictBool | None


class NodeDeleteLinkEndpointOutput(_NodeDeleteOutputModel):
    node_id: NodeDeleteIdentifier
    adapter_number: StrictInt | None
    port_number: StrictInt | None


class NodeDeleteLinkSummaryOutput(_NodeDeleteOutputModel):
    link_id: NodeDeleteIdentifier
    endpoints: list[NodeDeleteLinkEndpointOutput] = Field(max_length=_MAX_NODE_DELETE_ITEMS)


class NodeDeleteImpactOutput(_NodeDeleteOutputModel):
    node_count: StrictInt = Field(ge=1, le=_MAX_NODE_DELETE_ITEMS)
    nodes: list[NodeDeleteNodeSummaryOutput] = Field(
        min_length=1, max_length=_MAX_NODE_DELETE_ITEMS
    )
    link_count: StrictInt = Field(ge=0, le=_MAX_NODE_DELETE_ITEMS)
    links: list[NodeDeleteLinkSummaryOutput] = Field(max_length=_MAX_NODE_DELETE_ITEMS)
    missing_requested_names: list[NodeDeleteName] = Field(max_length=_MAX_NODE_DELETE_ITEMS)

    @model_validator(mode="after")
    def validate_impact_counts(self) -> "NodeDeleteImpactOutput":
        if self.node_count != len(self.nodes) or self.link_count != len(self.links):
            raise ValueError("node delete impact counts do not match records")
        node_ids = [node.node_id for node in self.nodes]
        link_ids = [link.link_id for link in self.links]
        if len(node_ids) != len(set(node_ids)) or len(link_ids) != len(set(link_ids)):
            raise ValueError("node delete impact IDs must be unique")
        if self.missing_requested_names != list(dict.fromkeys(self.missing_requested_names)):
            raise ValueError("missing requested names must be unique")
        return self


class NodeDeletePreviewOutput(_NodeDeleteOutputModel):
    status: Literal["blocked", "preview", "confirmation_required", "plan_changed"]
    dry_run: Literal[True]
    target: NodeDeletePreviewTargetOutput
    impact: NodeDeleteImpactOutput
    effects: list[NodeDeleteText] = Field(min_length=3, max_length=3)
    caveats: list[NodeDeleteText] = Field(min_length=6, max_length=6)
    plan_sha256: NodeDeletePlanSha256
    message: NodeDeleteText
    next_action: NodeDeleteText
    blockers: list[NodeDeleteText] | None = Field(default=None, max_length=_MAX_NODE_DELETE_ITEMS)
    warnings: list[NodeDeleteText] | None = Field(default=None, max_length=1)

    @model_validator(mode="after")
    def validate_preview_declarations(self) -> "NodeDeletePreviewOutput":
        if tuple(self.effects) != _NODE_DELETE_EFFECTS:
            raise ValueError("node delete effects changed")
        if tuple(self.caveats) != _NODE_DELETE_CAVEATS:
            raise ValueError("node delete caveats changed")
        fields = self.model_fields_set
        if self.status == "blocked":
            if "blockers" not in fields or not self.blockers:
                raise ValueError("blocked node delete preview requires blockers")
        elif "blockers" in fields:
            raise ValueError("non-blocked node delete preview cannot contain blockers")
        if self.impact.missing_requested_names:
            if "warnings" not in fields or self.warnings != [_NODE_DELETE_PREVIEW_WARNING]:
                raise ValueError("missing names require the fixed node delete warning")
        elif "warnings" in fields:
            raise ValueError("node delete warning requires missing names")
        return self


class NodeDeleteTargetResultOutput(_NodeDeleteOutputModel):
    server: NodeDeleteText | None
    project_id: Annotated[
        StrictStr, Field(pattern=_PROJECT_ID_PATTERN, min_length=36, max_length=36)
    ]
    project_name: NodeDeleteName | None
    project_path: NodeDeleteText | None


class NodeDeleteSummaryOutput(_NodeDeleteOutputModel):
    selected: StrictInt = Field(ge=1, le=_MAX_NODE_DELETE_ITEMS)
    deleted_or_observed_absent: StrictInt = Field(ge=0, le=_MAX_NODE_DELETE_ITEMS)
    failed_or_uncertain: StrictInt = Field(ge=0, le=_MAX_NODE_DELETE_ITEMS)
    not_attempted: StrictInt = Field(ge=0, le=_MAX_NODE_DELETE_ITEMS)
    missing_requested_names: list[NodeDeleteName] = Field(max_length=_MAX_NODE_DELETE_ITEMS)


class NodeDeleteAbsentBeforeAttemptOutput(_NodeDeleteOutputModel):
    node_id: NodeDeleteIdentifier
    name: NodeDeleteName
    status: Literal["absent_before_attempt"]
    verification: Literal["node_absent_from_current_inventory"]
    message: NodeDeleteText


class NodeDeletePlanChangedOutput(_NodeDeleteOutputModel):
    node_id: NodeDeleteIdentifier
    name: NodeDeleteName
    status: Literal["plan_changed_before_attempt"]
    message: NodeDeleteText


class NodeDeleteUnknownBeforeAttemptOutput(_NodeDeleteOutputModel):
    node_id: NodeDeleteIdentifier
    name: NodeDeleteName
    status: Literal["unknown_before_attempt"]
    verification_error: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    message: NodeDeleteText


class NodeDeleteUnknownOutput(_NodeDeleteOutputModel):
    node_id: NodeDeleteIdentifier
    name: NodeDeleteName
    status: Literal["unknown"]
    delete_error: Annotated[StrictStr, Field(max_length=256)] | None
    verification_error: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    message: NodeDeleteText


class NodeDeleteDeletedOutput(_NodeDeleteOutputModel):
    node_id: NodeDeleteIdentifier
    name: NodeDeleteName
    status: Literal["deleted"]
    verification: Literal["node_and_incident_links_absent_from_current_inventory"]
    removed_link_ids: list[NodeDeleteIdentifier] = Field(max_length=_MAX_NODE_DELETE_ITEMS)


class NodeDeleteAbsentAfterErrorOutput(_NodeDeleteOutputModel):
    node_id: NodeDeleteIdentifier
    name: NodeDeleteName
    status: Literal["absent_after_error"]
    delete_error: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    verification: Literal["node_and_incident_links_absent_from_current_inventory"]
    removed_link_ids: list[NodeDeleteIdentifier] = Field(max_length=_MAX_NODE_DELETE_ITEMS)
    message: NodeDeleteText


class NodeDeletePartialOutput(_NodeDeleteOutputModel):
    node_id: NodeDeleteIdentifier
    name: NodeDeleteName
    status: Literal["failed_or_partial", "unverified"]
    delete_error: Annotated[StrictStr, Field(max_length=256)] | None
    error_details: NodeDeleteText | None
    node_still_present: StrictBool
    remaining_incident_link_ids: list[NodeDeleteIdentifier] = Field(
        max_length=_MAX_NODE_DELETE_ITEMS
    )
    removed_link_ids: list[NodeDeleteIdentifier] = Field(max_length=_MAX_NODE_DELETE_ITEMS)
    message: NodeDeleteText

    @model_validator(mode="after")
    def validate_partial_evidence(self) -> "NodeDeletePartialOutput":
        if self.status == "failed_or_partial":
            if self.delete_error is None or self.error_details is None:
                raise ValueError("failed partial deletion requires delete error evidence")
        elif self.delete_error is not None or self.error_details is not None:
            raise ValueError("unverified deletion cannot contain a delete error")
        if len(set(self.remaining_incident_link_ids)) != len(self.remaining_incident_link_ids):
            raise ValueError("remaining incident link IDs must be unique")
        if len(set(self.removed_link_ids)) != len(self.removed_link_ids):
            raise ValueError("removed link IDs must be unique")
        if not self.node_still_present and not self.remaining_incident_link_ids:
            raise ValueError("a fully absent node and links must use an absent result status")
        return self


class NodeDeleteNotAttemptedOutput(_NodeDeleteOutputModel):
    node_id: NodeDeleteIdentifier
    name: NodeDeleteName
    status: Literal["not_attempted"]
    reason: Literal[
        _NODE_DELETE_REASON_STRINGS[0],
        _NODE_DELETE_REASON_STRINGS[1],
        _NODE_DELETE_REASON_STRINGS[2],
        _NODE_DELETE_REASON_STRINGS[3],
    ]


class NodeDeleteSkippedOutput(_NodeDeleteOutputModel):
    name: NodeDeleteName
    status: Literal["skipped"]
    reason: Literal["not found in the confirmed project inventory"]


class NodeDeleteLateMatchesOutput(_NodeDeleteOutputModel):
    status: Literal["new_matching_nodes_remain"]
    nodes: list[NodeDeleteNodeSummaryOutput] = Field(
        min_length=1, max_length=_MAX_NODE_DELETE_ITEMS
    )
    message: NodeDeleteText

    @model_validator(mode="after")
    def validate_late_nodes(self) -> "NodeDeleteLateMatchesOutput":
        node_ids = [node.node_id for node in self.nodes]
        if len(node_ids) != len(set(node_ids)):
            raise ValueError("late node IDs must be unique")
        return self


NodeDeleteResultOutput = Union[
    NodeDeleteAbsentBeforeAttemptOutput,
    NodeDeletePlanChangedOutput,
    NodeDeleteUnknownBeforeAttemptOutput,
    NodeDeleteUnknownOutput,
    NodeDeleteDeletedOutput,
    NodeDeleteAbsentAfterErrorOutput,
    NodeDeletePartialOutput,
    NodeDeleteNotAttemptedOutput,
    NodeDeleteSkippedOutput,
    NodeDeleteLateMatchesOutput,
]


class NodeDeleteResultOutputPayload(_NodeDeleteOutputModel):
    operation: Literal["delete_node"]
    status: Literal["success", "success_with_warning", "partial_success", "unknown", "failure"]
    target: NodeDeleteTargetResultOutput
    selector: NodeDeleteText
    plan_sha256: NodeDeletePlanSha256
    summary: NodeDeleteSummaryOutput
    results: list[NodeDeleteResultOutput] = Field(max_length=_MAX_NODE_DELETE_ITEMS)
    warnings: list[Literal[_NODE_DELETE_RESULT_WARNING]] = Field(min_length=1, max_length=1)

    @model_validator(mode="after")
    def validate_result_summary(self) -> "NodeDeleteResultOutputPayload":
        if self.warnings != [_NODE_DELETE_RESULT_WARNING]:
            raise ValueError("node delete result warning changed")
        statuses = [result.status for result in self.results]
        status_set = set(statuses)
        selected = sum(hasattr(result, "node_id") for result in self.results)
        absent_count = sum(status in {"deleted", "absent_after_error"} for status in statuses)
        failed_count = sum(status in _NODE_DELETE_FAILED_STATUSES for status in statuses)
        not_attempted = sum(status == "not_attempted" for status in statuses)
        skipped_names = [result.name for result in self.results if result.status == "skipped"]
        if not self.results:
            raise ValueError("node delete results must not be empty")
        if (
            self.summary.selected != selected
            or self.summary.deleted_or_observed_absent != absent_count
            or self.summary.failed_or_uncertain != failed_count
            or self.summary.not_attempted != not_attempted
            or self.summary.missing_requested_names != skipped_names
        ):
            raise ValueError("node delete summary counts do not match result rows")
        node_ids = [result.node_id for result in self.results if hasattr(result, "node_id")]
        if len(node_ids) != len(set(node_ids)):
            raise ValueError("node delete result IDs must be unique")
        late_node_ids = {
            node.node_id
            for result in self.results
            if isinstance(result, NodeDeleteLateMatchesOutput)
            for node in result.nodes
        }
        if late_node_ids.intersection(node_ids):
            raise ValueError("late matching nodes cannot be in the confirmed selection")
        if status_set <= {"deleted"}:
            expected_status = "success"
        elif status_set <= {"deleted", "absent_after_error", "skipped"}:
            expected_status = "success_with_warning"
        elif absent_count:
            expected_status = "partial_success"
        elif "unknown" in status_set or "unknown_before_attempt" in status_set:
            expected_status = "unknown"
        else:
            expected_status = "failure"
        if self.status != expected_status:
            raise ValueError("node delete overall status does not match result evidence")
        return self


class NodeDeleteOpenedProjectOutput(_NodeDeleteOutputModel):
    name: Annotated[StrictStr, Field(max_length=_MAX_NODE_DELETE_OUTPUT_BYTES)] | None
    project_id: Annotated[StrictStr, Field(max_length=128)] | None


class NodeDeleteErrorContextOutput(_NodeDeleteOutputModel):
    project_id: Annotated[StrictStr, Field(max_length=128)] | None = None
    project_name: NodeDeleteText | None = None
    node_name: NodeDeleteText | None = None
    available_nodes: list[NodeDeleteName] | None = Field(
        default=None, max_length=_MAX_NODE_DELETE_ITEMS
    )
    opened_projects: list[NodeDeleteOpenedProjectOutput] | None = Field(
        default=None, max_length=_MAX_NODE_DELETE_ITEMS
    )

    @model_validator(mode="after")
    def validate_error_context(self) -> "NodeDeleteErrorContextOutput":
        fields = frozenset(self.model_fields_set)
        allowed = {
            frozenset({"project_id"}),
            frozenset({"project_name"}),
            frozenset({"project_id", "node_name", "available_nodes"}),
            frozenset({"opened_projects"}),
        }
        if fields not in allowed:
            raise ValueError("node delete error context has an unrecognized field-set")
        if "available_nodes" in fields and self.available_nodes is None:
            raise ValueError("available node context must be present")
        if "opened_projects" in fields and self.opened_projects is None:
            raise ValueError("opened project context must be present")
        return self


class NodeDeleteErrorOutput(_NodeDeleteOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_NODE_DELETE_OUTPUT_BYTES)]
    error_code: Annotated[StrictStr, Field(max_length=128)] | None
    details: NodeDeleteText | None
    suggested_action: NodeDeleteText | None
    context: NodeDeleteErrorContextOutput | None
    field: NodeDeleteText | None
    operation_index: StrictInt | None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=128)]


class NodeDeleteInvalidRequestOutput(_NodeDeleteOutputModel):
    status: Literal["invalid_request"]
    message: Literal["Properties must be a bounded JSON object."]


class NodeDeleteInvalidResponseOutput(_NodeDeleteOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["node_delete_output_invalid"]


NodeDeleteOutput = Union[
    NodeDeletePreviewOutput,
    NodeDeleteResultOutputPayload,
    NodeDeleteErrorOutput,
    NodeDeleteInvalidRequestOutput,
    NodeDeleteInvalidResponseOutput,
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


def _parse_node_delete_result(payload: object) -> NodeDeleteResultOutput:
    if not isinstance(payload, dict):
        raise ValueError
    fields = frozenset(payload)
    status = payload.get("status")
    model = {
        frozenset({"node_id", "name", "status", "verification", "message"}): NodeDeleteAbsentBeforeAttemptOutput,
        frozenset({"node_id", "name", "status", "message"}): {
            "plan_changed_before_attempt": NodeDeletePlanChangedOutput,
        }.get(status),
        frozenset({"node_id", "name", "status", "verification_error", "message"}): NodeDeleteUnknownBeforeAttemptOutput,
        frozenset(
            {"node_id", "name", "status", "delete_error", "verification_error", "message"}
        ): NodeDeleteUnknownOutput,
        frozenset({"node_id", "name", "status", "verification", "removed_link_ids"}): NodeDeleteDeletedOutput,
        frozenset(
            {
                "node_id", "name", "status", "delete_error", "verification",
                "removed_link_ids", "message",
            }
        ): NodeDeleteAbsentAfterErrorOutput,
        frozenset(
            {
                "node_id", "name", "status", "delete_error", "error_details",
                "node_still_present", "remaining_incident_link_ids", "removed_link_ids", "message",
            }
        ): NodeDeletePartialOutput,
        frozenset({"node_id", "name", "status", "reason"}): NodeDeleteNotAttemptedOutput,
        frozenset({"name", "status", "reason"}): NodeDeleteSkippedOutput,
        frozenset({"status", "nodes", "message"}): NodeDeleteLateMatchesOutput,
    }.get(fields)
    if model is None:
        raise ValueError
    return model.model_validate(payload, strict=True)


def structure_node_delete_output(value: str) -> NodeDeleteOutput:
    """Validate node(delete) output and redact malformed or oversized responses."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_NODE_DELETE_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(
            value,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError
        fields = frozenset(payload)
        if fields == {"status", "message"} and payload.get("status") == "invalid_request":
            return NodeDeleteInvalidRequestOutput.model_validate(payload, strict=True)
        if fields == {
            "error", "error_code", "details", "suggested_action", "context", "field",
            "operation_index", "server_version", "timestamp",
        }:
            return NodeDeleteErrorOutput.model_validate(payload, strict=True)
        if fields.issuperset(
            {
                "status", "dry_run", "target", "impact", "effects", "caveats",
                "plan_sha256", "message", "next_action",
            }
        ):
            return NodeDeletePreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "operation", "status", "target", "selector", "plan_sha256", "summary", "results", "warnings",
        }:
            if not isinstance(payload["results"], list):
                raise ValueError
            payload["results"] = [_parse_node_delete_result(result) for result in payload["results"]]
            return NodeDeleteResultOutputPayload.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return NodeDeleteInvalidResponseOutput(
            status="invalid_response",
            failure_category="node_delete_output_invalid",
        )
