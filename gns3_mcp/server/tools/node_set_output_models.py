"""Strict structured output for the node(set) MCP action."""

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


_PLAN_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_PROJECT_ID_PATTERN = (
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_MAX_NODE_SET_OUTPUT_BYTES = 1024 * 1024
_MAX_NODE_SET_ITEMS = 1_000_000
_NODE_SET_PREVIEW_CAVEATS = (
    (
        "Node properties and credentials are included in a process-local HMAC fingerprint but their "
        "values are redacted from this preview and execution result."
    ),
    (
        "Configuration changes use GET ETags and conditional If-Match on PUT; a 412 means the node "
        "changed and no configuration update was applied."
    ),
    (
        "Switch port changes require no attached links; link inventory and node updates are separate "
        "requests, so concurrent link changes can still race."
    ),
    (
        "State lifecycle endpoints have no If-Match precondition; another client can change a node "
        "between the final read and the state request."
    ),
    (
        "Configuration is applied before the requested state transition for each node. The sequence "
        "is not transactional and has no rollback."
    ),
    "Project, node-list, and per-node reads are separate requests and do not form an atomic snapshot.",
    "The HMAC confirmation is process-local and is invalidated by a server restart.",
)
_NODE_SET_PREVIEW_WARNING = (
    "Some explicitly requested node names are missing and will be reported as skipped."
)
_NODE_SET_RESULT_WARNINGS = (
    "Configuration PUTs are conditional on node ETags, but separate state actions are not conditional.",
    (
        "Batch operations are sequential or parallel per the confirmed plan; they are not "
        "transactional and have no rollback."
    ),
)
_NODE_SET_HELPER_WARNING = (
    "GNS3 returned a configuration or lifecycle warning; inspect the observed state."
)
_NODE_SET_FAILED_STATUSES = {
    "failure",
    "partial_success",
    "unknown",
    "unknown_before_attempt",
    "plan_changed_before_attempt",
    "blocked",
    "new_matching_nodes_remain",
}
_NODE_SET_SUCCESS_STATUSES = {"success", "success_with_warning"}


class _NodeSetOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


NodeSetText = Annotated[StrictStr, Field(max_length=_MAX_NODE_SET_OUTPUT_BYTES)]
NodeSetName = Annotated[StrictStr, Field(min_length=1, max_length=_MAX_NODE_SET_OUTPUT_BYTES)]
NodeSetIdentifier = Annotated[StrictStr, Field(min_length=1, max_length=128)]
NodeSetPropertyKey = Annotated[StrictStr, Field(min_length=1, max_length=256)]
NodeSetPlanSha256 = Annotated[
    StrictStr,
    Field(pattern=_PLAN_SHA256_PATTERN, min_length=64, max_length=64),
]


class NodeSetTargetPreviewOutput(_NodeSetOutputModel):
    server: NodeSetText | None
    project_id: Annotated[
        StrictStr, Field(pattern=_PROJECT_ID_PATTERN, min_length=36, max_length=36)
    ]
    project_name: NodeSetName | None
    project_path: NodeSetText | None
    project_status: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    selector: NodeSetText
    selector_kind: Annotated[StrictStr, Field(min_length=1, max_length=32)]


class NodeSetNodeSummaryOutput(_NodeSetOutputModel):
    node_id: NodeSetIdentifier
    name: NodeSetName
    node_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    status: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    compute_id: NodeSetIdentifier | None
    template_id: Annotated[StrictStr, Field(max_length=255)] | None
    locked: StrictBool | None
    attached_link_ids: list[NodeSetIdentifier] | None = Field(
        default=None, max_length=_MAX_NODE_SET_ITEMS
    )


class NodeSetSafeValuesOutput(_NodeSetOutputModel):
    new_name: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_NODE_SET_OUTPUT_BYTES)] | None = None
    x: StrictInt | None = None
    y: StrictInt | None = None
    z: StrictInt | None = None
    locked: StrictBool | None = None
    ports: StrictInt | None = None
    ram: StrictInt | None = None
    cpus: StrictInt | None = None
    adapters: StrictInt | None = None
    console_type: Annotated[StrictStr, Field(max_length=_MAX_NODE_SET_OUTPUT_BYTES)] | None = None

    @model_validator(mode="after")
    def validate_present_safe_values(self) -> "NodeSetSafeValuesOutput":
        if any(getattr(self, key) is None for key in self.model_fields_set):
            raise ValueError("safe values must not contain null entries")
        return self


class NodeSetConfigurationRequestOutput(_NodeSetOutputModel):
    requested: StrictBool
    fields: list[NodeSetPropertyKey] = Field(max_length=_MAX_NODE_SET_ITEMS)
    safe_values: NodeSetSafeValuesOutput
    arbitrary_property_keys: list[NodeSetPropertyKey] = Field(max_length=128)
    other_values_redacted: Literal[True]

    @model_validator(mode="after")
    def validate_request_summary(self) -> "NodeSetConfigurationRequestOutput":
        if self.requested != bool(self.fields):
            raise ValueError("configuration requested flag does not match requested fields")
        if self.fields != sorted(set(self.fields)):
            raise ValueError("configuration fields must be unique and sorted")
        if self.arbitrary_property_keys != sorted(set(self.arbitrary_property_keys)):
            raise ValueError("arbitrary property keys must be unique and sorted")
        return self


class NodeSetChangesOutput(_NodeSetOutputModel):
    execution_order: Literal["configuration first, then state transition"]
    configuration: NodeSetConfigurationRequestOutput
    state_transition: Literal["start", "stop", "suspend", "reload", "restart"] | None
    batch_execution: Literal["parallel per node", "sequential per node"]
    parallel_requested: StrictBool


class NodeSetPreviewOutput(_NodeSetOutputModel):
    operation: Literal["node.set"]
    status: Literal["blocked", "preview", "confirmation_required", "plan_changed"]
    dry_run: Literal[True]
    target: NodeSetTargetPreviewOutput
    nodes: list[NodeSetNodeSummaryOutput] = Field(max_length=_MAX_NODE_SET_ITEMS)
    changes: NodeSetChangesOutput
    missing_requested_names: list[NodeSetName] = Field(max_length=_MAX_NODE_SET_ITEMS)
    caveats: list[NodeSetText] = Field(min_length=7, max_length=7)
    plan_sha256: NodeSetPlanSha256
    message: NodeSetText
    next_action: NodeSetText
    blockers: list[NodeSetText] | None = Field(default=None, max_length=_MAX_NODE_SET_ITEMS)
    warnings: list[NodeSetText] | None = Field(default=None, max_length=1)

    @model_validator(mode="after")
    def validate_preview_evidence(self) -> "NodeSetPreviewOutput":
        if tuple(self.caveats) != _NODE_SET_PREVIEW_CAVEATS:
            raise ValueError("node set caveats changed")
        fields = self.model_fields_set
        if self.status == "blocked":
            if "blockers" not in fields or not self.blockers:
                raise ValueError("blocked preview requires blockers")
        elif "blockers" in fields:
            raise ValueError("non-blocked preview cannot contain blockers")
        if self.missing_requested_names:
            if fields.isdisjoint({"warnings"}) or self.warnings != [_NODE_SET_PREVIEW_WARNING]:
                raise ValueError("missing requested names require the fixed warning")
        elif "warnings" in fields:
            raise ValueError("preview warning requires missing requested names")
        node_ids = [node.node_id for node in self.nodes]
        if len(node_ids) != len(set(node_ids)):
            raise ValueError("preview node IDs must be unique")
        return self


class NodeSetTargetResultOutput(_NodeSetOutputModel):
    server: NodeSetText | None
    project_id: Annotated[
        StrictStr, Field(pattern=_PROJECT_ID_PATTERN, min_length=36, max_length=36)
    ]
    project_name: NodeSetName | None


class NodeSetSummaryOutput(_NodeSetOutputModel):
    selected: StrictInt = Field(ge=0, le=_MAX_NODE_SET_ITEMS)
    succeeded: StrictInt = Field(ge=0, le=_MAX_NODE_SET_ITEMS)
    partial_or_failed: StrictInt = Field(ge=0, le=_MAX_NODE_SET_ITEMS)
    not_attempted: StrictInt = Field(ge=0, le=_MAX_NODE_SET_ITEMS)
    skipped: StrictInt = Field(ge=0, le=_MAX_NODE_SET_ITEMS)


class NodeSetBeforeAttemptOutput(_NodeSetOutputModel):
    node_id: NodeSetIdentifier
    name: NodeSetName
    status: Literal["unknown_before_attempt"]
    verification_error: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    message: NodeSetText


class NodeSetPlanChangedOutput(_NodeSetOutputModel):
    node_id: NodeSetIdentifier
    name: NodeSetName
    status: Literal["plan_changed_before_attempt"]
    message: NodeSetText


class NodeSetBlockedOutput(_NodeSetOutputModel):
    node_id: NodeSetIdentifier
    name: NodeSetName
    status: Literal["blocked"]
    message: NodeSetText


class NodeSetNotAttemptedOutput(_NodeSetOutputModel):
    node_id: NodeSetIdentifier
    name: NodeSetName
    status: Literal["not_attempted"]
    reason: NodeSetText


class NodeSetSkippedOutput(_NodeSetOutputModel):
    name: NodeSetName
    status: Literal["skipped"]
    reason: NodeSetText


class NodeSetLateMatchesOutput(_NodeSetOutputModel):
    status: Literal["new_matching_nodes_remain"]
    nodes: list[NodeSetNodeSummaryOutput] = Field(max_length=_MAX_NODE_SET_ITEMS)
    message: NodeSetText

    @model_validator(mode="after")
    def validate_late_matches(self) -> "NodeSetLateMatchesOutput":
        node_ids = [node.node_id for node in self.nodes]
        if not self.nodes or len(node_ids) != len(set(node_ids)):
            raise ValueError("late matching nodes must be nonempty and unique")
        return self


class NodeSetConfigurationUnknownOutput(_NodeSetOutputModel):
    status: Literal["unknown", "not_requested"]


class NodeSetConfigurationObservedOutput(_NodeSetOutputModel):
    status: Literal["not_requested", "applied", "observed_after_error", "not_applied_or_partial", "not_applied"]
    requested_fields: list[NodeSetPropertyKey] = Field(max_length=_MAX_NODE_SET_ITEMS)
    unapplied_fields: list[NodeSetPropertyKey] = Field(max_length=_MAX_NODE_SET_ITEMS)
    values_redacted: Literal[True]

    @model_validator(mode="after")
    def validate_configuration_fields(self) -> "NodeSetConfigurationObservedOutput":
        if self.requested_fields != sorted(set(self.requested_fields)):
            raise ValueError("requested configuration fields must be unique and sorted")
        if self.unapplied_fields != sorted(set(self.unapplied_fields)):
            raise ValueError("unapplied configuration fields must be unique and sorted")
        requested = set(self.requested_fields)
        allowed_unapplied = requested | ({"ports_mapping"} if "ports" in requested else set())
        if not set(self.unapplied_fields).issubset(allowed_unapplied):
            raise ValueError("unapplied fields must have been requested")
        if (self.status == "not_requested") != (not self.requested_fields):
            raise ValueError("configuration status does not match requested fields")
        if self.status in {"applied", "observed_after_error"} and self.unapplied_fields:
            raise ValueError("applied configuration cannot have unapplied fields")
        return self


class NodeSetConfigurationPostReadbackOutput(_NodeSetOutputModel):
    status: Literal["unknown"]


class NodeSetStatePostConfigurationOutput(_NodeSetOutputModel):
    action: Literal["start", "stop", "suspend", "reload", "restart"] | None
    status: Literal["not_attempted_after_configuration_error", "not_requested"]

    @model_validator(mode="after")
    def validate_action_status(self) -> "NodeSetStatePostConfigurationOutput":
        if (self.action is None) != (self.status == "not_requested"):
            raise ValueError("state action does not match post-configuration status")
        return self


class NodeSetStateObservedOutput(_NodeSetOutputModel):
    action: Literal["start", "stop", "suspend", "reload", "restart"] | None
    status: Literal[
        "not_requested",
        "not_attempted_after_configuration_failure",
        "completed_and_observed",
        "target_state_observed_after_error",
        "failed_or_uncertain",
        "pending_or_not_observed",
        "unknown",
    ]
    observed_status: Annotated[StrictStr, Field(max_length=128)] | None = None

    @model_validator(mode="after")
    def validate_action_status(self) -> "NodeSetStateObservedOutput":
        if (self.action is None) != (self.status == "not_requested"):
            raise ValueError("state action does not match observed status")
        return self


class NodeSetErrorInfoOutput(_NodeSetOutputModel):
    type: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    http_status: StrictInt | None = Field(default=None, ge=100, le=599)


class NodeSetOpenedProjectOutput(_NodeSetOutputModel):
    name: Annotated[StrictStr, Field(max_length=4_096)] | None
    project_id: Annotated[StrictStr, Field(max_length=128)] | None


class NodeSetPostConfigurationReadbackErrorOutput(_NodeSetOutputModel):
    node_id: NodeSetIdentifier
    name: NodeSetName
    status: Literal["unknown"]
    configuration: NodeSetConfigurationPostReadbackOutput
    state_transition: NodeSetStatePostConfigurationOutput
    configuration_error_type: Annotated[StrictStr, Field(max_length=256)] | None
    verification_error: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    message: NodeSetText


class NodeSetPostConfigurationIncompleteOutput(_NodeSetOutputModel):
    node_id: NodeSetIdentifier
    name: NodeSetName
    status: Literal["unknown"]
    configuration: NodeSetConfigurationPostReadbackOutput
    state_transition: NodeSetStatePostConfigurationOutput
    configuration_error_type: Annotated[StrictStr, Field(max_length=256)] | None
    message: NodeSetText


class NodeSetFinalReadbackErrorOutput(_NodeSetOutputModel):
    node_id: NodeSetIdentifier
    name: NodeSetName
    status: Literal["unknown"]
    configuration: NodeSetConfigurationUnknownOutput
    state_transition: NodeSetStateObservedOutput
    configuration_error_type: Annotated[StrictStr, Field(max_length=256)] | None
    state_error_type: Annotated[StrictStr, Field(max_length=256)] | None
    verification_error: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    message: NodeSetText


class NodeSetIncompleteOutput(_NodeSetOutputModel):
    node_id: NodeSetIdentifier
    name: NodeSetName
    status: Literal["unknown"]
    configuration_error_type: Annotated[StrictStr, Field(max_length=256)] | None
    state_error_type: Annotated[StrictStr, Field(max_length=256)] | None
    message: NodeSetText


class NodeSetCompletedOutput(_NodeSetOutputModel):
    node_id: NodeSetIdentifier
    name: NodeSetName
    status: Literal["success", "success_with_warning", "partial_success", "failure"]
    configuration: NodeSetConfigurationObservedOutput
    state_transition: NodeSetStateObservedOutput
    configuration_error: NodeSetErrorInfoOutput | None = None
    state_error: NodeSetErrorInfoOutput | None = None
    warnings: list[Literal[_NODE_SET_HELPER_WARNING]] | None = Field(default=None, max_length=1)

    @model_validator(mode="after")
    def validate_outcome_evidence(self) -> "NodeSetCompletedOutput":
        fields = self.model_fields_set
        if "observed_status" not in self.state_transition.model_fields_set:
            raise ValueError("completed result requires the observed node status field")
        if "configuration_error" in fields and self.configuration_error is None:
            raise ValueError("configuration error field must contain evidence")
        if "state_error" in fields and self.state_error is None:
            raise ValueError("state error field must contain evidence")
        if "warnings" in fields and not self.warnings:
            raise ValueError("warnings must contain evidence")
        has_configuration_error = "configuration_error" in fields
        if has_configuration_error != (
            self.configuration.status in {"observed_after_error", "not_applied_or_partial"}
        ):
            raise ValueError("configuration error does not match observed configuration status")
        has_state_error = "state_error" in fields
        if has_state_error != (
            self.state_transition.status
            in {"target_state_observed_after_error", "failed_or_uncertain"}
        ):
            raise ValueError("state error does not match observed transition status")
        config_ok = self.configuration.status in {"not_requested", "applied", "observed_after_error"}
        state_ok = self.state_transition.status in {
            "not_requested",
            "completed_and_observed",
            "target_state_observed_after_error",
        }
        has_error = "configuration_error" in fields or "state_error" in fields
        if config_ok and state_ok:
            expected = (
                "success_with_warning"
                if has_error or "warnings" in fields
                else "success"
            )
        elif (self.configuration.status != "not_requested" and config_ok) or (
            self.state_transition.action is not None and state_ok
        ):
            expected = "partial_success"
        else:
            expected = "failure"
        if self.status != expected:
            raise ValueError("per-node status does not match configuration/state evidence")
        return self


NodeSetResultOutput = Union[
    NodeSetBeforeAttemptOutput,
    NodeSetPlanChangedOutput,
    NodeSetBlockedOutput,
    NodeSetNotAttemptedOutput,
    NodeSetSkippedOutput,
    NodeSetLateMatchesOutput,
    NodeSetPostConfigurationReadbackErrorOutput,
    NodeSetPostConfigurationIncompleteOutput,
    NodeSetFinalReadbackErrorOutput,
    NodeSetIncompleteOutput,
    NodeSetCompletedOutput,
]


class NodeSetResultOutputPayload(_NodeSetOutputModel):
    operation: Literal["node.set"]
    status: Literal["success", "success_with_warning", "partial_success", "unknown", "failure"]
    target: NodeSetTargetResultOutput
    selector: NodeSetText
    plan_sha256: NodeSetPlanSha256
    summary: NodeSetSummaryOutput
    results: list[NodeSetResultOutput] = Field(max_length=_MAX_NODE_SET_ITEMS)
    final_inventory_error: Annotated[StrictStr, Field(min_length=1, max_length=256)] | None
    warnings: list[Literal[_NODE_SET_RESULT_WARNINGS[0], _NODE_SET_RESULT_WARNINGS[1]]] = Field(
        min_length=2, max_length=2
    )

    @model_validator(mode="after")
    def validate_summary_and_status(self) -> "NodeSetResultOutputPayload":
        if tuple(self.warnings) != _NODE_SET_RESULT_WARNINGS:
            raise ValueError("node set result warnings changed")
        statuses = [result.status for result in self.results]
        planned_count = sum(hasattr(result, "node_id") for result in self.results)
        succeeded = sum(status in _NODE_SET_SUCCESS_STATUSES for status in statuses)
        partial_or_failed = sum(status in _NODE_SET_FAILED_STATUSES for status in statuses)
        not_attempted = sum(status == "not_attempted" for status in statuses)
        skipped = sum(status == "skipped" for status in statuses)
        if (
            self.summary.selected != planned_count
            or self.summary.succeeded != succeeded
            or self.summary.partial_or_failed != partial_or_failed
            or self.summary.not_attempted != not_attempted
            or self.summary.skipped != skipped
        ):
            raise ValueError("node set summary counts do not match result rows")
        node_ids = [result.node_id for result in self.results if hasattr(result, "node_id")]
        if len(node_ids) != len(set(node_ids)):
            raise ValueError("node set result IDs must be unique")
        if set(statuses) & _NODE_SET_FAILED_STATUSES:
            if set(statuses) & _NODE_SET_SUCCESS_STATUSES or "partial_success" in statuses:
                expected_status = "partial_success"
            elif "unknown" in statuses or "unknown_before_attempt" in statuses:
                expected_status = "unknown"
            else:
                expected_status = "failure"
        elif (
            "skipped" in statuses
            or "success_with_warning" in statuses
            or self.final_inventory_error is not None
        ):
            expected_status = "success_with_warning"
        else:
            expected_status = "success"
        if self.status != expected_status:
            raise ValueError("overall node set status does not match result evidence")
        return self


class NodeSetErrorContextOutput(_NodeSetOutputModel):
    project_id: Annotated[StrictStr, Field(max_length=128)] | None = None
    project_name: Annotated[StrictStr, Field(max_length=4_096)] | None = None
    node_name: NodeSetName | None = None
    available_nodes: list[NodeSetName] | None = Field(default=None, max_length=_MAX_NODE_SET_ITEMS)
    opened_projects: list[NodeSetOpenedProjectOutput] | None = Field(
        default=None, max_length=_MAX_NODE_SET_ITEMS
    )

    @model_validator(mode="after")
    def validate_context_fieldset(self) -> "NodeSetErrorContextOutput":
        fields = frozenset(self.model_fields_set)
        allowed = {
            frozenset({"project_id"}),
            frozenset({"project_name"}),
            frozenset({"project_id", "node_name", "available_nodes"}),
            frozenset({"opened_projects"}),
        }
        if fields not in allowed:
            raise ValueError("node set error context has an unrecognized field-set")
        if "available_nodes" in fields and self.available_nodes is None:
            raise ValueError("available node context must be present")
        if "opened_projects" in fields and self.opened_projects is None:
            raise ValueError("opened project context must be present")
        return self


class NodeSetErrorOutput(_NodeSetOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_NODE_SET_OUTPUT_BYTES)]
    error_code: Annotated[StrictStr, Field(max_length=128)] | None
    details: NodeSetText | None
    suggested_action: NodeSetText | None
    context: NodeSetErrorContextOutput | None
    field: Annotated[StrictStr, Field(max_length=4_096)] | None
    operation_index: StrictInt | None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=128)]


class NodeSetInvalidRequestOutput(_NodeSetOutputModel):
    status: Literal["invalid_request"]
    message: Literal["Properties must be a bounded JSON object."]


class NodeSetInvalidResponseOutput(_NodeSetOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["node_set_output_invalid"]


NodeSetOutput = Union[
    NodeSetPreviewOutput,
    NodeSetResultOutputPayload,
    NodeSetErrorOutput,
    NodeSetInvalidRequestOutput,
    NodeSetInvalidResponseOutput,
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


def _parse_node_set_result(payload: object) -> NodeSetResultOutput:
    if not isinstance(payload, dict):
        raise ValueError
    fields = frozenset(payload)
    status = payload.get("status")
    model_by_shape = {
        frozenset({"node_id", "name", "status", "verification_error", "message"}): NodeSetBeforeAttemptOutput,
        frozenset({"node_id", "name", "status", "message"}): {
            "plan_changed_before_attempt": NodeSetPlanChangedOutput,
            "blocked": NodeSetBlockedOutput,
        }.get(status),
        frozenset({"node_id", "name", "status", "reason"}): {
            "not_attempted": NodeSetNotAttemptedOutput,
            "skipped": NodeSetSkippedOutput,
        }.get(status),
        frozenset({"status", "nodes", "message"}): NodeSetLateMatchesOutput,
        frozenset(
            {
                "node_id", "name", "status", "configuration", "state_transition",
                "configuration_error_type", "verification_error", "message",
            }
        ): NodeSetPostConfigurationReadbackErrorOutput,
        frozenset(
            {
                "node_id", "name", "status", "configuration", "state_transition",
                "configuration_error_type", "message",
            }
        ): NodeSetPostConfigurationIncompleteOutput,
        frozenset(
            {
                "node_id", "name", "status", "configuration", "state_transition",
                "configuration_error_type", "state_error_type", "verification_error", "message",
            }
        ): NodeSetFinalReadbackErrorOutput,
        frozenset(
            {
                "node_id", "name", "status", "configuration_error_type",
                "state_error_type", "message",
            }
        ): NodeSetIncompleteOutput,
    }
    model = model_by_shape.get(fields)
    if model is None and fields.issuperset(
        {"node_id", "name", "status", "configuration", "state_transition"}
    ):
        allowed = {
            frozenset({"node_id", "name", "status", "configuration", "state_transition"}),
            frozenset(
                {"node_id", "name", "status", "configuration", "state_transition", "configuration_error"}
            ),
            frozenset(
                {"node_id", "name", "status", "configuration", "state_transition", "state_error"}
            ),
            frozenset(
                {
                    "node_id", "name", "status", "configuration", "state_transition",
                    "configuration_error", "state_error",
                }
            ),
        }
        warning_shapes = {
            frozenset({"warnings"}),
            frozenset({"configuration_error", "warnings"}),
            frozenset({"state_error", "warnings"}),
            frozenset({"configuration_error", "state_error", "warnings"}),
        }
        if fields not in allowed | {shape | {"warnings"} for shape in warning_shapes}:
            raise ValueError
        model = NodeSetCompletedOutput
    if model is None:
        raise ValueError
    return model.model_validate(payload, strict=True)


def structure_node_set_output(value: str) -> NodeSetOutput:
    """Validate node(set) output and redact malformed or oversized responses."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_NODE_SET_OUTPUT_BYTES:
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
            return NodeSetInvalidRequestOutput.model_validate(payload, strict=True)
        if fields == {
            "error", "error_code", "details", "suggested_action", "context", "field",
            "operation_index", "server_version", "timestamp",
        }:
            return NodeSetErrorOutput.model_validate(payload, strict=True)
        if fields.issuperset(
            {
                "operation", "status", "dry_run", "target", "nodes", "changes",
                "missing_requested_names", "caveats", "plan_sha256", "message", "next_action",
            }
        ):
            changes = payload.get("changes")
            configuration = changes.get("configuration") if isinstance(changes, dict) else None
            property_keys = (
                configuration.get("arbitrary_property_keys")
                if isinstance(configuration, dict)
                else None
            )
            safe_values = (
                configuration.get("safe_values") if isinstance(configuration, dict) else None
            )
            if (
                isinstance(property_keys, list)
                and "name" in property_keys
                and isinstance(safe_values, dict)
            ):
                safe_values.pop("new_name", None)
            return NodeSetPreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "operation", "status", "target", "selector", "plan_sha256", "summary", "results",
            "final_inventory_error", "warnings",
        }:
            if not isinstance(payload["results"], list):
                raise ValueError
            payload["results"] = [_parse_node_set_result(result) for result in payload["results"]]
            return NodeSetResultOutputPayload.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return NodeSetInvalidResponseOutput(
            status="invalid_response",
            failure_category="node_set_output_invalid",
        )
