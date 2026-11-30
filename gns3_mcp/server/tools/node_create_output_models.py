"""Strict structured output for the node(create) MCP action."""

from __future__ import annotations

import json
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_serializer,
    model_validator,
)

from tools.lab_preflight_output_models import LabPreflightCheckOutput


_NODE_ID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
NodeCreateUuid = Annotated[StrictStr, Field(pattern=_NODE_ID_PATTERN, min_length=36, max_length=36)]
_NODE_URI_PATTERN = rf"^nodes://{_NODE_ID_PATTERN[1:-1]}/{_NODE_ID_PATTERN[1:-1]}$"
_PLAN_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_MAX_NODE_CREATE_OUTPUT_BYTES = 1024 * 1024
_MAX_CREATE_PROPERTY_KEYS = 137
_MAX_CREATE_FOLLOWUP_FIELDS = _MAX_CREATE_PROPERTY_KEYS + 3
_CREATE_PREVIEW_EFFECTS = (
    "Create one node from the selected template on the selected compute",
    (
        "Apply a requested node name/position or property overrides with follow-up update "
        "calls when needed"
    ),
)
_CREATE_PREVIEW_CAVEATS = (
    (
        "GNS3 does not reserve a node name between preview and create; another client can "
        "change the project after the final read."
    ),
    (
        "Node creation and follow-up name/position/property updates are separate requests, "
        "not a transaction. A failed follow-up can leave the node created; inspect its "
        "node_id before retrying."
    ),
    (
        "Property values are omitted from this preview. Review the values in the original "
        "request; the fingerprint binds them without exposing them in the response."
    ),
    "GNS3 node state and prerequisite inventory do not prove guest boot or service readiness.",
    "The fingerprint is authenticated with a process-local key. If the MCP process restarts, request a fresh preview.",
)


class _NodeCreateOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


NodeCreateText = Annotated[StrictStr, Field(max_length=4_096)]
NodeCreateName = Annotated[StrictStr, Field(min_length=1, max_length=512)]
NodeCreatePropertyKey = Annotated[StrictStr, Field(min_length=1, max_length=256)]
NodeCreatePlanSha256 = Annotated[
    StrictStr,
    Field(pattern=_PLAN_SHA256_PATTERN, min_length=64, max_length=64),
]


class NodeCreateTargetOutput(_NodeCreateOutputModel):
    server: Annotated[StrictStr, Field(max_length=512)] | None
    project_id: Annotated[StrictStr, Field(min_length=1, max_length=36)]
    project_name: NodeCreateName | None
    project_status: Annotated[StrictStr, Field(max_length=64)]
    template_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    template_name: NodeCreateName
    template_type: Annotated[StrictStr, Field(max_length=128)] | None
    compute_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    compute_name: NodeCreateName | None
    compute_connected: StrictBool | None


class NodeCreateRequestedNodeOutput(_NodeCreateOutputModel):
    name: NodeCreateName | None
    name_assignment: Literal["requested", "assigned by GNS3"]
    x: StrictInt
    y: StrictInt
    existing_node_count: StrictInt = Field(ge=0, le=1_000_000)


class NodeCreateRequestedPropertiesOutput(_NodeCreateOutputModel):
    keys: list[NodeCreatePropertyKey] = Field(max_length=_MAX_CREATE_PROPERTY_KEYS)
    count: StrictInt = Field(ge=0, le=_MAX_CREATE_PROPERTY_KEYS)
    values_redacted: Literal[True]
    values_fingerprint: NodeCreatePlanSha256

    @model_validator(mode="after")
    def validate_count_and_keys(self) -> "NodeCreateRequestedPropertiesOutput":
        if self.count != len(self.keys) or len(self.keys) != len(set(self.keys)):
            raise ValueError("requested property count and keys are inconsistent")
        return self


class NodeCreatePrerequisitePreflightOutput(_NodeCreateOutputModel):
    status: Literal["blocked", "unknown", "prerequisites_observed"]
    runtime_readiness: Literal["not_proven"]
    checks: list[LabPreflightCheckOutput] = Field(max_length=64)

    @model_validator(mode="after")
    def validate_check_status(self) -> "NodeCreatePrerequisitePreflightOutput":
        expected = (
            "blocked"
            if any(check.status == "blocked" for check in self.checks)
            else "unknown"
            if any(check.status == "unknown" for check in self.checks)
            else "prerequisites_observed"
        )
        if self.status != expected:
            raise ValueError("preflight status does not match its checks")
        return self


class NodeCreatePreviewOutput(_NodeCreateOutputModel):
    status: Literal["blocked", "preview", "confirmation_required", "plan_changed"]
    dry_run: Literal[True]
    target: NodeCreateTargetOutput
    requested_node: NodeCreateRequestedNodeOutput
    requested_properties: NodeCreateRequestedPropertiesOutput
    prerequisite_preflight: NodeCreatePrerequisitePreflightOutput
    effects: list[Annotated[StrictStr, Field(max_length=512)]] = Field(min_length=2, max_length=2)
    warnings: list[NodeCreateText] = Field(max_length=2)
    caveats: list[NodeCreateText] = Field(min_length=5, max_length=5)
    plan_sha256: NodeCreatePlanSha256
    message: NodeCreateText
    next_action: NodeCreateText

    @model_validator(mode="after")
    def validate_static_declarations(self) -> "NodeCreatePreviewOutput":
        if tuple(self.effects) != _CREATE_PREVIEW_EFFECTS:
            raise ValueError("node create effects changed")
        if tuple(self.caveats) != _CREATE_PREVIEW_CAVEATS:
            raise ValueError("node create caveats changed")
        return self


class NodeCreateSummaryOutput(_NodeCreateOutputModel):
    name: NodeCreateName
    node_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    status: Literal["started", "stopped", "suspended", "starting", "stopping"] | None
    console_type: Annotated[StrictStr, Field(max_length=64)] | None
    console: StrictInt | None
    uri: Annotated[StrictStr, Field(pattern=_NODE_URI_PATTERN, max_length=82)]


class NodeCreateUnappliedPropertyOutput(_NodeCreateOutputModel):
    values_redacted: Literal[True]
    requested_fingerprint: NodeCreatePlanSha256
    actual_fingerprint: NodeCreatePlanSha256
    reason: NodeCreateText | None = None


class NodeCreateSuccessOutput(_NodeCreateOutputModel):
    message: Literal[
        "Node created successfully",
        "Node created, but some properties were not applied",
    ]
    node: NodeCreateSummaryOutput
    applied_properties: list[NodeCreatePropertyKey] | None = Field(
        default=None, max_length=_MAX_CREATE_PROPERTY_KEYS
    )
    warnings: list[NodeCreateText] | None = Field(default=None, max_length=4)
    unapplied_properties: dict[
        NodeCreatePropertyKey, NodeCreateUnappliedPropertyOutput
    ] | None = Field(default=None, max_length=_MAX_CREATE_PROPERTY_KEYS)
    warning: NodeCreateText | None = None

    @model_validator(mode="after")
    def validate_optional_result_fields(self) -> "NodeCreateSuccessOutput":
        fields = self.model_fields_set
        if "applied_properties" in fields:
            if self.applied_properties is None or len(self.applied_properties) != len(
                set(self.applied_properties)
            ):
                raise ValueError("applied property names must be unique")
        if "warnings" in fields and (self.warnings is None or not self.warnings):
            raise ValueError("warnings must contain at least one warning")
        if "unapplied_properties" in fields:
            if (
                self.unapplied_properties is None
                or not self.unapplied_properties
                or "applied_properties" not in fields
                or "warning" not in fields
                or self.message != "Node created, but some properties were not applied"
            ):
                raise ValueError("unapplied properties require the matching warning result")
            if set(self.applied_properties or []).intersection(self.unapplied_properties):
                raise ValueError("a property cannot be both applied and unapplied")
        elif "warning" in fields or self.message != "Node created successfully":
            raise ValueError("success warning fields do not match the message")
        if "warning" in fields and self.warning is None:
            raise ValueError("warning text must be present")
        return self


class NodeCreateUncertainOutput(_NodeCreateOutputModel):
    status: Literal["uncertain"]
    created: Literal["unknown"]
    project_id: NodeCreateUuid
    template_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    template_name: NodeCreateName
    failure_category: Literal[
        "unexpected_success_status",
        "response_too_large",
        "response_parse_error",
        "response_representation_invalid",
        "response_schema_mismatch",
        "resource_identity_invalid",
        "response_identity_mismatch",
    ]
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None = None
    reconciliation_status: Literal[
        "inventory_unavailable",
        "not_found",
        "identity_unavailable",
        "ambiguous",
        "candidate_unusable",
    ]
    candidate_count: Annotated[StrictInt, Field(ge=0, le=20_000)]
    candidate_node_ids: list[NodeCreateUuid] = Field(max_length=64)
    omitted_candidate_ids: Annotated[StrictInt, Field(ge=0, le=20_000)]
    message: Literal[
        "Node creation may have completed; inspect the project before retrying."
    ]

    @model_validator(mode="after")
    def validate_reconciliation_summary(self) -> "NodeCreateUncertainOutput":
        if len(self.candidate_node_ids) != len(set(self.candidate_node_ids)):
            raise ValueError("candidate node identities must be unique")
        if len(self.candidate_node_ids) + self.omitted_candidate_ids > self.candidate_count:
            raise ValueError("candidate identity counts exceed the observed candidate count")
        if self.reconciliation_status == "not_found" and self.candidate_count != 0:
            raise ValueError("not-found reconciliation cannot contain candidates")
        if self.reconciliation_status == "ambiguous" and self.candidate_count < 2:
            raise ValueError("ambiguous reconciliation requires multiple candidates")
        if self.reconciliation_status == "identity_unavailable" and (
            self.candidate_count == 0 or self.candidate_node_ids
        ):
            raise ValueError("identity-unavailable reconciliation has an invalid summary")
        if self.reconciliation_status == "candidate_unusable" and (
            self.candidate_count != 1 or len(self.candidate_node_ids) != 1
        ):
            raise ValueError("candidate-unusable reconciliation requires one identified candidate")
        return self


class NodeCreateFollowupOutput(_NodeCreateOutputModel):
    status: Literal["partial", "uncertain"]
    created: Literal[True]
    node_id: NodeCreateUuid
    stage: Literal["name_position", "properties"]
    verification_source: Literal[
        "create_response", "put_response", "readback", "unavailable"
    ]
    requested_state_status: Literal["observed", "not_observed", "unknown"]
    observed_lifecycle_state: Literal[
        "started", "stopped", "suspended", "starting", "stopping"
    ] | None = None
    unapplied_fields: list[NodeCreatePropertyKey] = Field(max_length=_MAX_CREATE_FOLLOWUP_FIELDS)
    failure_category: Literal[
        "unexpected_success_status",
        "response_too_large",
        "response_parse_error",
        "response_representation_invalid",
        "response_schema_mismatch",
        "resource_identity_invalid",
        "response_identity_mismatch",
        "http_request_error",
        "requested_state_not_observed",
        "stale_precondition",
        "etag_unavailable",
        "precondition_read_error",
        "prior_stage_state_changed",
        "initial_lifecycle_state_unsupported",
        "stop_request_blocked",
        "stop_request_error",
        "stop_response_invalid",
        "stop_not_observed",
        "stop_readback_error",
        "node_lifecycle_state_unavailable",
        "node_not_stopped_before_update",
        "restart_state_not_stopped",
        "restart_request_error",
        "restart_not_observed",
        "restart_state_unknown",
    ] | None = None
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None = None
    restart_status: Literal["started", "not_started", "uncertain"] | None = None
    message: Literal[
        "Node was created, but the follow-up update was incomplete; inspect it before retrying.",
        "Node was created, but the follow-up outcome is uncertain; inspect it before retrying.",
        "Node was created and the requested name/position fields were observed, "
        "but its original started state was not restored; inspect it before retrying.",
        "Node was created and the requested name/position fields were observed, "
        "but its original started state is uncertain; inspect it before retrying.",
    ]

    @model_validator(mode="after")
    def validate_followup_outcome(self) -> "NodeCreateFollowupOutput":
        if len(self.unapplied_fields) != len(set(self.unapplied_fields)):
            raise ValueError("unapplied field names must be unique")
        if self.stage != "name_position" and self.restart_status is not None:
            raise ValueError("only name/position outcomes can include restart status")
        if self.requested_state_status == "observed":
            expected_message = (
                "Node was created and the requested name/position fields were observed, "
                "but its original started state was not restored; inspect it before retrying."
                if self.restart_status == "not_started"
                else "Node was created and the requested name/position fields were observed, "
                "but its original started state is uncertain; inspect it before retrying."
            )
            if (
                self.status != ("partial" if self.restart_status == "not_started" else "uncertain")
                or self.verification_source == "unavailable"
                or self.unapplied_fields
                or self.restart_status not in {"not_started", "uncertain"}
                or self.failure_category
                not in {
                    "restart_state_not_stopped",
                    "restart_request_error",
                    "restart_not_observed",
                    "restart_state_unknown",
                }
                or self.message != expected_message
            ):
                raise ValueError("lifecycle follow-up output has inconsistent evidence")
        elif self.requested_state_status == "not_observed":
            if (
                self.status != "partial"
                or self.verification_source == "unavailable"
                or not self.unapplied_fields
                or self.message
                != "Node was created, but the follow-up update was incomplete; inspect it before retrying."
            ):
                raise ValueError("partial follow-up output has inconsistent evidence")
            if self.failure_category == "initial_lifecycle_state_unsupported":
                if (
                    self.stage != "name_position"
                    or self.verification_source != "create_response"
                    or self.observed_lifecycle_state in {"started", "stopped"}
                ):
                    raise ValueError(
                        "unsupported initial lifecycle output has inconsistent evidence"
                    )
        elif (
            self.status != "uncertain"
            or self.verification_source != "unavailable"
            or self.unapplied_fields
            or self.message
            != "Node was created, but the follow-up outcome is uncertain; inspect it before retrying."
        ):
            raise ValueError("uncertain follow-up output has inconsistent evidence")
        return self


class NodeCreateErrorFixOutput(_NodeCreateOutputModel):
    name: NodeCreateName | None = None
    x: StrictInt | None = None
    y: StrictInt | None = None

    @model_validator(mode="after")
    def require_requested_fix(self) -> "NodeCreateErrorFixOutput":
        if not self.model_fields_set or not self.model_fields_set.issubset({"name", "x", "y"}):
            raise ValueError("node fix summary has an invalid field-set")
        return self


class NodeCreateErrorPropertySummaryOutput(_NodeCreateOutputModel):
    keys: list[NodeCreatePropertyKey] = Field(max_length=_MAX_CREATE_PROPERTY_KEYS)
    values_redacted: Literal[True]
    fingerprint: NodeCreatePlanSha256


class NodeCreateOpenedProjectOutput(_NodeCreateOutputModel):
    name: Annotated[StrictStr, Field(max_length=512)] | None
    project_id: Annotated[StrictStr, Field(max_length=36)] | None


class NodeCreateErrorContextOutput(_NodeCreateOutputModel):
    project_id: Annotated[StrictStr, Field(max_length=36)] | None = None
    compute_id: Annotated[StrictStr, Field(max_length=255)] | None = None
    template_id: Annotated[StrictStr, Field(max_length=255)] | None = None
    template_name: Annotated[StrictStr, Field(max_length=512)] | None = None
    available_templates: list[NodeCreateName] | None = Field(default=None, max_length=20)
    node_id: Annotated[StrictStr, Field(max_length=36)] | None = None
    node_name: Annotated[StrictStr, Field(max_length=512)] | None = None
    not_applied: NodeCreateErrorFixOutput | None = None
    warnings: list[NodeCreateText] | None = Field(default=None, max_length=8)
    properties: NodeCreateErrorPropertySummaryOutput | None = None
    opened_projects: list[NodeCreateOpenedProjectOutput] | None = Field(
        default=None, max_length=1_000
    )
    exception: Annotated[StrictStr, Field(max_length=128)] | None = None
    x: StrictInt | None = None
    y: StrictInt | None = None
    waited_after_timeout_seconds: StrictInt | StrictFloat | None = None

    @field_validator("waited_after_timeout_seconds")
    @classmethod
    def validate_wait_duration(cls, value: int | float | None) -> int | float | None:
        if value is not None and not 0 < value <= 86_400:
            raise ValueError("wait duration is outside the supported range")
        return value

    @model_validator(mode="after")
    def validate_context_fieldset(self) -> "NodeCreateErrorContextOutput":
        fields = frozenset(self.model_fields_set)
        allowed = {
            frozenset({"project_id", "compute_id"}),
            frozenset({"project_id", "template_id"}),
            frozenset({"template_id"}),
            frozenset({"template_name"}),
            frozenset({"template_name", "available_templates"}),
            frozenset({"opened_projects"}),
            frozenset({"project_id"}),
            frozenset({"compute_id"}),
            frozenset({"node_id", "node_name", "not_applied", "warnings"}),
            frozenset({"node_id", "node_name", "properties"}),
            frozenset({"template_name", "x", "y", "node_name", "exception"}),
            frozenset(
                {
                    "template_name",
                    "node_name",
                    "x",
                    "y",
                    "waited_after_timeout_seconds",
                }
            ),
        }
        if fields not in allowed:
            raise ValueError("node create error context has an unrecognized field-set")
        if "available_templates" in fields and self.available_templates is None:
            raise ValueError("available templates must be present")
        if "opened_projects" in fields and self.opened_projects is None:
            raise ValueError("opened project summary must be present")
        return self


class NodeCreateErrorOutput(_NodeCreateOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=4_096)]
    error_code: Annotated[StrictStr, Field(max_length=128)] | None
    details: NodeCreateText | None
    suggested_action: NodeCreateText | None
    context: NodeCreateErrorContextOutput | None
    field: Annotated[StrictStr, Field(max_length=512)] | None
    operation_index: StrictInt | None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=64)]


class NodeCreateInvalidRequestOutput(_NodeCreateOutputModel):
    status: Literal["invalid_request"]
    message: Literal["Properties must be a bounded JSON object."]


class NodeCreateInvalidResponseOutput(_NodeCreateOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["node_create_output_invalid"]


NodeCreateOutput = Union[
    NodeCreatePreviewOutput,
    NodeCreateSuccessOutput,
    NodeCreateUncertainOutput,
    NodeCreateFollowupOutput,
    NodeCreateErrorOutput,
    NodeCreateInvalidRequestOutput,
    NodeCreateInvalidResponseOutput,
]


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def structure_node_create_output(value: str) -> NodeCreateOutput:
    """Validate node(create) output without changing its legacy text response."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_NODE_CREATE_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value, parse_constant=_reject_json_constant)
        if not isinstance(payload, dict):
            raise ValueError
        fields = set(payload)
        if fields == {
            "status",
            "dry_run",
            "target",
            "requested_node",
            "requested_properties",
            "prerequisite_preflight",
            "effects",
            "warnings",
            "caveats",
            "plan_sha256",
            "message",
            "next_action",
        }:
            return NodeCreatePreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "error",
            "error_code",
            "details",
            "suggested_action",
            "context",
            "field",
            "operation_index",
            "server_version",
            "timestamp",
        }:
            return NodeCreateErrorOutput.model_validate(payload, strict=True)
        if fields == {"status", "message"} and payload.get("status") == "invalid_request":
            return NodeCreateInvalidRequestOutput.model_validate(payload, strict=True)
        if payload.get("status") in {"partial", "uncertain"} and "stage" in payload:
            return NodeCreateFollowupOutput.model_validate(payload, strict=True)
        if payload.get("status") == "uncertain":
            return NodeCreateUncertainOutput.model_validate(payload, strict=True)
        success_fields = {
            frozenset({"message", "node"}),
            frozenset({"message", "node", "applied_properties"}),
            frozenset({"message", "node", "warnings"}),
            frozenset({"message", "node", "applied_properties", "warnings"}),
            frozenset(
                {"message", "node", "applied_properties", "unapplied_properties", "warning"}
            ),
            frozenset(
                {
                    "message",
                    "node",
                    "applied_properties",
                    "warnings",
                    "unapplied_properties",
                    "warning",
                }
            ),
        }
        if frozenset(fields) in success_fields:
            return NodeCreateSuccessOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return NodeCreateInvalidResponseOutput(
            status="invalid_response",
            failure_category="node_create_output_invalid",
        )
