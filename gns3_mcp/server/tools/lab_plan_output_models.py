"""Strict bounded MCP output for the conditional ``lab_plan(apply)`` action."""

from __future__ import annotations

import json
import math
import re
from typing import Annotated, Any, Literal, TypeAlias
from uuid import UUID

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

from tools.lab_link_preflight_output_models import LabLinkCheckOutput
from tools.lab_preflight_output_models import LabPreflightCheckOutput


_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
_MAX_TREE_DEPTH = 32
_MAX_TREE_VALUES = 1_000_000
_MAX_PLAN_BYTES = 1_048_576
_MAX_PROPERTY_KEYS = 131_072
_MAX_OPERATIONS = 1_027
_HASH_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")

OutputText = Annotated[StrictStr, Field(min_length=1, max_length=2_048)]
OutputHash = Annotated[StrictStr, Field(min_length=64, max_length=64, pattern=r"^[a-fA-F0-9]{64}$")]
OutputKey = Annotated[StrictStr, Field(min_length=1, max_length=64)]
OutputPlanText = Annotated[StrictStr, Field(max_length=_MAX_PLAN_BYTES)]
OutputErrorType = Annotated[
    StrictStr,
    Field(min_length=1, max_length=128, pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$"),
]


class _LabPlanOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        value = handler(self)
        if isinstance(value, dict):
            return {key: item for key, item in value.items() if key in self.model_fields_set}
        return value


class LabPlanApplyProjectOutput(_LabPlanOutputModel):
    status: Literal["create", "open_candidate", "already_satisfied", "conflict", "unknown"]
    project_id: Annotated[StrictStr, Field(min_length=36, max_length=36)] | None = None
    name: Annotated[StrictStr, Field(max_length=512)] | None = None
    controller_status: Annotated[StrictStr, Field(max_length=128)] | None = None
    current_context_selected: StrictBool | None = None
    locked: StrictBool | None = None
    message: Annotated[StrictStr, Field(max_length=512)] | None = None

    @model_validator(mode="after")
    def validate_project_id(self):
        if self.project_id is not None and not _is_uuid(self.project_id):
            raise ValueError("project ID must be canonical")
        return self


class LabPlanApplyTargetOutput(_LabPlanOutputModel):
    server: Annotated[StrictStr, Field(max_length=2_048)] | None
    project: LabPlanApplyProjectOutput


class LabPlanApplyNodePreflightOutput(_LabPlanOutputModel):
    status: Literal["blocked", "unknown", "prerequisites_observed"]
    error_type: OutputErrorType | None = None
    checks: list[LabPreflightCheckOutput] = Field(max_length=64)
    preflight_status: Annotated[StrictStr, Field(max_length=64)] | None = None


class LabPlanApplyRuntimeStateOutput(_LabPlanOutputModel):
    desired: Literal["started", "stopped"] | None
    depends_on: list[OutputKey] | None = Field(default=None, max_length=128)
    observed: Literal[
        "started", "stopped", "suspended", "starting", "stopping", "unknown"
    ] | None
    status: Literal[
        "already_satisfied",
        "start_candidate",
        "stop_candidate",
        "prepare_stop",
        "dependency_pending",
        "blocked",
        "unknown",
    ]
    final_action: Literal["start"] | None = None
    reason: Annotated[StrictStr, Field(max_length=512)] | None = None


class LabPlanCoordinateSummaryOutput(_LabPlanOutputModel):
    x: Annotated[StrictInt, Field(ge=-100_000, le=100_000)]
    y: Annotated[StrictInt, Field(ge=-100_000, le=100_000)]


class LabPlanApplyNodeOutput(_LabPlanOutputModel):
    key: OutputKey
    name: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    status: Literal[
        "already_satisfied",
        "create",
        "create_pending_preflight",
        "update_candidate",
        "blocked",
        "conflict",
        "unknown",
    ]
    node_id: Annotated[StrictStr, Field(min_length=36, max_length=36)] | None = None
    template_id: Annotated[StrictStr, Field(min_length=36, max_length=36)] | None = None
    compute_id: Annotated[StrictStr, Field(max_length=255)] | None = None
    coordinates: LabPlanCoordinateSummaryOutput | None = None
    property_keys: list[OutputPlanText] | None = Field(default=None, max_length=_MAX_PROPERTY_KEYS)
    properties_fingerprint: OutputHash | None = None
    existing_name: Annotated[StrictStr, Field(max_length=512)] | None = None
    existing_template_id: Annotated[StrictStr, Field(min_length=36, max_length=36)] | None = None
    existing_compute_id: Annotated[StrictStr, Field(max_length=255)] | None = None
    changed_property_keys: list[OutputPlanText] | None = Field(default=None, max_length=_MAX_PROPERTY_KEYS)
    desired_properties_fingerprint: OutputHash | None = None
    observed_properties_fingerprint: OutputHash | None = None
    coordinates_changed: StrictBool | None = None
    preflight: LabPlanApplyNodePreflightOutput | None = None
    reason: Annotated[StrictStr, Field(max_length=512)] | None = None
    runtime_state: LabPlanApplyRuntimeStateOutput | None = None

    @model_validator(mode="after")
    def validate_ids(self):
        for value in (
            self.node_id,
            self.template_id,
            self.existing_template_id,
        ):
            if value is not None and not _is_uuid(value):
                raise ValueError("node and template IDs must be canonical")
        return self


class LabPlanApplyLinkOutput(_LabPlanOutputModel):
    key: OutputKey
    status: Literal[
        "already_satisfied",
        "create",
        "dependency_pending",
        "create_pending_preflight",
        "blocked",
        "conflict",
        "unknown",
    ]
    link_ids: list[Annotated[StrictStr, Field(max_length=128)] | None] | None = Field(
        default=None, max_length=10_000
    )
    preflight_checks: list[LabLinkCheckOutput] | None = Field(default=None, max_length=32)
    reason: Annotated[StrictStr, Field(max_length=512)] | None = None


class LabPlanApplyCoordinates3Output(_LabPlanOutputModel):
    x: Annotated[StrictInt, Field(ge=-100_000, le=100_000)]
    y: Annotated[StrictInt, Field(ge=-100_000, le=100_000)]
    z: Annotated[StrictInt, Field(ge=-1_000_000, le=1_000_000)]


class LabPlanApplyNoteOutput(_LabPlanOutputModel):
    key: OutputKey
    status: Literal[
        "already_satisfied", "create", "dependency_pending", "blocked", "conflict", "unknown"
    ]
    drawing_id: Annotated[StrictStr, Field(max_length=128)] | None = None
    coordinates: LabPlanApplyCoordinates3Output | None = None
    characters: Annotated[StrictInt, Field(ge=1, le=16_384)] | None = None
    text_fingerprint: OutputHash | None = None
    reason: Annotated[StrictStr, Field(max_length=512)] | None = None


class LabPlanApplyIntentOutput(_LabPlanOutputModel):
    key: OutputKey
    intent_kind: Literal["configuration", "verification"]
    node_key: OutputKey
    workflow_id: Annotated[StrictStr, Field(min_length=1, max_length=160)]
    parameters_fingerprint: OutputHash
    attestations_fingerprint: OutputHash
    workflow_version: Annotated[StrictStr, Field(max_length=128)] | None = None
    execution_state: Literal["executable", "catalog_only", "not_executable"] | None = None
    status: Literal[
        "unknown",
        "not_executable",
        "blocked",
        "conflict",
        "dependency_pending",
        "ready",
    ]
    reason: Annotated[StrictStr, Field(max_length=512)]


class LabPlanApplyRuntimeOrderOutput(_LabPlanOutputModel):
    stop: list[OutputKey] = Field(max_length=128)
    start: list[OutputKey] = Field(max_length=128)


class LabPlanApplyRuntimeObservationOutput(_LabPlanOutputModel):
    node_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    status: Annotated[StrictStr, Field(max_length=128)] | None
    record_fingerprint: OutputHash

    @model_validator(mode="after")
    def validate_node_id(self):
        if not _is_uuid(self.node_id):
            raise ValueError("runtime observation node ID must be canonical")
        return self


class LabPlanApplyReadmeEmbeddedOutput(_LabPlanOutputModel):
    status: Literal[
        "already_satisfied", "create", "update_candidate", "dependency_pending", "blocked", "unknown"
    ]
    reason: Annotated[StrictStr, Field(max_length=512)] | None = None
    characters: Annotated[StrictInt, Field(ge=0, le=_MAX_PLAN_BYTES)] | None = None
    content_fingerprint: OutputHash | None = None
    previously_existed: StrictBool | None = None


class LabPlanApplyDiffOutput(_LabPlanOutputModel):
    nodes: list[LabPlanApplyNodeOutput] = Field(max_length=128)
    runtime_order: LabPlanApplyRuntimeOrderOutput | None
    runtime_observations: list[LabPlanApplyRuntimeObservationOutput] | None = Field(
        max_length=2_000
    )
    links: list[LabPlanApplyLinkOutput] = Field(max_length=256)
    notes: list[LabPlanApplyNoteOutput] = Field(max_length=128)
    project_readme: LabPlanApplyReadmeEmbeddedOutput | None
    configurations: list[LabPlanApplyIntentOutput] = Field(max_length=128)
    verifications: list[LabPlanApplyIntentOutput] = Field(max_length=128)


class LabPlanApplyEvidenceOutput(_LabPlanOutputModel):
    requirement_id: Annotated[StrictStr, Field(max_length=128)] | None = None
    operation_id: Annotated[StrictStr, Field(max_length=128)] | None = None
    command_id: Annotated[StrictStr, Field(max_length=128)] | None = None
    condition: Annotated[StrictStr, Field(max_length=128)] | None = None
    command_fingerprint: OutputHash | None = None
    output_fingerprint: OutputHash | None = None
    status: Literal["completed", "already_satisfied", "uncertain"]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_identity(self):
        for value in (
            self.requirement_id,
            self.operation_id,
            self.command_id,
            self.condition,
        ):
            if value is not None and _TOKEN_RE.fullmatch(value) is None:
                raise ValueError("workflow evidence identifiers must be safe tokens")
        if not any((self.requirement_id, self.operation_id, self.command_id)):
            raise ValueError("workflow evidence must have an identifier")
        return self


_PLANNER_STATUSES = Literal[
    "preview",
    "confirmation_required",
    "plan_changed",
    "blocked",
    "success",
    "success_with_warning",
    "partial_success",
    "partial_or_uncertain",
    "completed",
    "uncertain",
    "failed_no_change",
    "effect_observed_after_write_error",
    "read_failed",
    "read_failed_before_write",
    "invalid_request",
    "error_response",
    "resource_response",
    "unrecognized_response",
]

_OPERATION_STATUSES = Literal[
    "completed", "already_satisfied", "not_attempted", "failed", "uncertain", "partial"
]


class LabPlanApplyStageOutput(_LabPlanOutputModel):
    action: Literal["create", "stop_before_declared_settings", "apply_declared_settings"]
    status: Literal["completed", "not_attempted", "failed", "uncertain"]
    planner_status: OutputErrorType | _PLANNER_STATUSES | None = None


class LabPlanApplyStructuralOperationOutput(_LabPlanOutputModel):
    kind: Literal[
        "project.create",
        "project.open_select",
        "node_runtime",
        "node",
        "link",
        "note",
        "project_readme",
    ]
    key: OutputKey
    status: _OPERATION_STATUSES
    node_id: Annotated[StrictStr, Field(min_length=36, max_length=36)] | None = None
    link_id: Annotated[StrictStr, Field(max_length=128)] | None = None
    drawing_id: Annotated[StrictStr, Field(max_length=128)] | None = None
    planner_status: OutputErrorType | _PLANNER_STATUSES | None = None
    reason: Annotated[StrictStr, Field(max_length=512)] | None = None
    stages: list[LabPlanApplyStageOutput] | None = Field(default=None, max_length=3)
    action: Literal["start", "stop"] | None = None
    desired_runtime_state: Literal["started", "stopped"] | None = None
    observed_runtime_state: Literal[
        "started", "stopped", "suspended", "starting", "stopping", "unknown"
    ] | None = None
    target_status: Literal[
        "create",
        "create_pending_preflight",
        "update_candidate",
        "already_satisfied",
        "start_candidate",
        "stop_candidate",
        "prepare_stop",
        "dependency_pending",
        "blocked",
        "conflict",
        "unknown",
    ] | None = None

    @model_validator(mode="after")
    def validate_ids(self):
        if self.node_id is not None and not _is_uuid(self.node_id):
            raise ValueError("node ID must be canonical")
        return self


class LabPlanApplyWorkflowOperationOutput(_LabPlanOutputModel):
    kind: Literal["configuration", "verification"]
    key: OutputKey
    status: Literal[
        "completed", "already_satisfied", "not_executable", "not_attempted", "failed", "uncertain"
    ]
    workflow_id: Annotated[StrictStr, Field(min_length=1, max_length=160)]
    workflow_version: Annotated[StrictStr, Field(max_length=160)] | None = None
    runner_status: OutputErrorType | None = None
    reason: Annotated[StrictStr, Field(max_length=160)] | None = None
    evidence: list[LabPlanApplyEvidenceOutput] | None = Field(default=None, max_length=8)
    evidence_truncated: Literal[True] | None = None


LabPlanApplyOperationOutput: TypeAlias = (
    LabPlanApplyStructuralOperationOutput | LabPlanApplyWorkflowOperationOutput
)


class LabPlanApplyWorkflowCountsOutput(_LabPlanOutputModel):
    configurations: Annotated[StrictInt, Field(ge=0, le=128)]
    verifications: Annotated[StrictInt, Field(ge=0, le=128)]
    executable: Annotated[StrictInt, Field(ge=0, le=256)]
    catalog_only: Annotated[StrictInt, Field(ge=0, le=256)]
    status: Literal["ordered_after_runtime_start", "not_executable", "none"]


class LabPlanApplyWarningOutput(_LabPlanOutputModel):
    warnings: list[Annotated[StrictStr, Field(max_length=1_024)]] = Field(
        min_length=7, max_length=7
    )

    @model_validator(mode="after")
    def validate_warning_text(self):
        expected = (
            "GNS3 changes are sequential and do not form a transaction; completed changes are not rolled back.",
            "Controller reads are separate requests and the final read can still race with another controller client.",
            "A process restart invalidates the process-local global and planner fingerprints.",
            "Declared runtime transitions use stable GNS3 started/stopped state; "
            "this does not prove guest OS readiness or service reachability.",
            "Dependencies are plan-local; starts follow topological order and planned "
            "stops follow reverse dependency order.",
            "Configuration intents run after declared node starts; verification intents "
            "run afterward in preview-only mode and pass only when already_satisfied is observed.",
            "Guest workflow previews and writes are blocked by "
            "GNS3_MCP_MUTATION_POLICY=read_only; the global diff reports this before apply.",
        )
        if tuple(self.warnings) != expected:
            raise ValueError("apply warning text is not recognized")
        return self


class _LabPlanApplyResponseBase(_LabPlanOutputModel):
    read_only: StrictBool
    target: LabPlanApplyTargetOutput
    diff_sha256: OutputHash | None
    diff: LabPlanApplyDiffOutput | None
    workflow_intents: LabPlanApplyWorkflowCountsOutput
    warnings: list[Annotated[StrictStr, Field(max_length=1_024)]] = Field(
        min_length=7, max_length=7
    )

    @model_validator(mode="after")
    def validate_warnings(self):
        LabPlanApplyWarningOutput(warnings=self.warnings)
        return self


class LabPlanApplyInvalidIssueOutput(_LabPlanOutputModel):
    loc: list[Annotated[StrictStr, Field(max_length=256)] | StrictInt] = Field(max_length=32)
    msg: OutputText
    type: Annotated[StrictStr, Field(min_length=1, max_length=128)]


class LabPlanApplyInvalidPlanOutput(_LabPlanOutputModel):
    status: Literal["invalid_plan"]
    read_only: Literal[True]
    issues: list[LabPlanApplyInvalidIssueOutput] | None = Field(default=None, max_length=2_000)
    message: OutputText | None = None

    @model_validator(mode="after")
    def validate_error_shape(self):
        if (self.issues is None) == (self.message is None):
            raise ValueError("invalid plan must contain exactly one error representation")
        return self


class LabPlanApplyUnavailableOutput(_LabPlanOutputModel):
    status: Literal["uncertain"]
    read_only: Literal[True]
    message: OutputText


class LabPlanApplyConfirmationOutput(_LabPlanOutputModel):
    required: Literal[True]
    scope: Literal["entire current lab diff"]


class LabPlanApplyInitialOutput(_LabPlanApplyResponseBase):
    status: Literal["blocked", "confirmation_required", "plan_changed"]
    message: OutputText
    confirmation: LabPlanApplyConfirmationOutput | None = None

    @model_validator(mode="after")
    def validate_confirmation_state(self):
        if self.status == "blocked":
            if not self.read_only or self.confirmation is not None:
                raise ValueError("a blocked initial diff must be read-only without confirmation")
            return self
        if self.status == "plan_changed":
            if self.read_only or self.confirmation is not None:
                raise ValueError("a stale confirmed plan must be writable and omit confirmation")
            return self
        if self.confirmation is not None:
            if not self.read_only:
                raise ValueError("an unconfirmed preview must be read-only")
        elif self.read_only:
            raise ValueError("a confirmed request with a missing fingerprint is not read-only")
        return self


class LabPlanApplyStoppedOutput(_LabPlanApplyResponseBase):
    status: Literal["partial", "failed", "not_attempted", "uncertain"]
    read_only: Literal[False]
    operations: list[LabPlanApplyOperationOutput] = Field(min_length=1, max_length=_MAX_OPERATIONS)
    message: OutputText
    last_verified_diff_sha256: OutputHash
    resume: Literal[
        "Run action='diff' again and confirm the newly returned diff_sha256 before resuming."
    ]


class LabPlanApplyFinishedOutput(_LabPlanApplyResponseBase):
    status: Literal["success", "partial"]
    read_only: Literal[False]
    target: LabPlanApplyTargetOutput
    diff_sha256: OutputHash
    diff: LabPlanApplyDiffOutput
    operations: list[LabPlanApplyOperationOutput] = Field(min_length=1, max_length=_MAX_OPERATIONS)
    last_verified_diff_sha256: OutputHash
    message: OutputText
    resume: Literal[None]


class LabPlanApplyInvalidResponseOutput(_LabPlanOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["lab_plan_apply_output_invalid"]


LabPlanApplyOutput: TypeAlias = (
    LabPlanApplyInvalidPlanOutput
    | LabPlanApplyUnavailableOutput
    | LabPlanApplyInitialOutput
    | LabPlanApplyStoppedOutput
    | LabPlanApplyFinishedOutput
    | LabPlanApplyInvalidResponseOutput
)


def _is_uuid(value: str) -> bool:
    try:
        return str(UUID(value)) == value
    except (ValueError, AttributeError):
        return False


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _validate_json_tree(value: object) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    count = 0
    while stack:
        current, depth = stack.pop()
        count += 1
        if depth > _MAX_TREE_DEPTH or count > _MAX_TREE_VALUES:
            raise ValueError("apply JSON tree exceeds structural limits")
        if current is None or type(current) in {bool, int}:
            continue
        if type(current) is float:
            if not math.isfinite(current):
                raise ValueError("apply JSON numbers must be finite")
            continue
        if type(current) is str:
            continue
        if type(current) is list:
            stack.extend((item, depth + 1) for item in current)
            continue
        if type(current) is dict:
            for key, item in current.items():
                if type(key) is not str or len(key) > _MAX_PLAN_BYTES:
                    raise ValueError("apply JSON key exceeds structural limits")
                stack.append((item, depth + 1))
            continue
        raise ValueError("apply output must contain JSON values only")


def _operation_scope_matches(
    result: LabPlanApplyOutput,
    *,
    plan: Any,
) -> bool:
    operations = getattr(result, "operations", None)
    if operations is None:
        return True
    node_keys = {item.key for item in plan.nodes}
    link_keys = {item.key for item in plan.links}
    note_keys = {item.key for item in plan.notes}
    configuration_ids = {item.key: item.workflow_id for item in plan.configurations}
    verification_ids = {item.key: item.workflow_id for item in plan.verifications}
    for operation in operations:
        if isinstance(operation, LabPlanApplyWorkflowOperationOutput):
            expected = (
                configuration_ids if operation.kind == "configuration" else verification_ids
            )
            if expected.get(operation.key) != operation.workflow_id:
                return False
        elif operation.kind in {"node", "node_runtime"}:
            if operation.key not in node_keys:
                return False
        elif operation.kind == "link":
            if operation.key not in link_keys:
                return False
        elif operation.kind == "note":
            if operation.key not in note_keys:
                return False
        elif operation.kind in {"project.create", "project.open_select"}:
            if operation.key != "project":
                return False
            if operation.kind == "project.create" and getattr(plan.project, "mode", None) != "create":
                return False
        elif operation.kind == "project_readme":
            if operation.key != "project_readme" or plan.project_readme is None:
                return False
    return True


def _target_scope_matches(result: LabPlanApplyOutput, *, plan: Any) -> bool:
    target = getattr(result, "target", None)
    if target is None:
        return True
    project = getattr(target, "project", None)
    plan_project = getattr(plan, "project", None)
    if project is None or plan_project is None:
        return False
    expected_mode = getattr(plan_project, "mode", None)
    if expected_mode == "existing":
        expected_id = str(getattr(plan_project, "project_id", ""))
        return project.project_id in {None, expected_id}
    if expected_mode == "create":
        expected_name = getattr(plan_project, "name", None)
        return project.name in {None, expected_name}
    return False


def _confirmation_matches_request(
    result: LabPlanApplyOutput,
    *,
    confirm: bool,
    expected_diff_sha256: str | None,
) -> bool:
    valid_hash = isinstance(expected_diff_sha256, str) and _HASH_RE.fullmatch(
        expected_diff_sha256
    ) is not None
    if isinstance(
        result,
        LabPlanApplyInvalidResponseOutput
        | LabPlanApplyInvalidPlanOutput
        | LabPlanApplyUnavailableOutput,
    ):
        return True
    if isinstance(result, LabPlanApplyInitialOutput):
        if result.status == "blocked":
            return True
        if result.status == "confirmation_required":
            return (not confirm and result.confirmation is not None) or (
                confirm and not valid_hash and result.confirmation is None
            )
        return (
            confirm
            and valid_hash
            and result.diff_sha256 is not None
            and result.diff_sha256.casefold() != expected_diff_sha256.casefold()
        )
    if isinstance(result, LabPlanApplyStoppedOutput | LabPlanApplyFinishedOutput):
        return confirm and valid_hash
    return False


def structure_lab_plan_apply_output(
    value: str,
    *,
    plan: Any,
    confirm: bool,
    expected_diff_sha256: str | None,
) -> LabPlanApplyOutput:
    """Validate apply JSON and bind its operations to the declared plan without echoing errors."""
    try:
        if not isinstance(value, str) or len(value) > _MAX_OUTPUT_BYTES:
            raise ValueError("apply output exceeds the configured character bound")
        if len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("apply output exceeds the configured byte bound")
        payload = json.loads(
            value,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_unique_object,
        )
        _validate_json_tree(payload)
        if not isinstance(payload, dict) or not isinstance(payload.get("status"), str):
            raise ValueError("apply output must be an object with a status")
        status = payload["status"]
        if status == "invalid_plan":
            result: LabPlanApplyOutput = LabPlanApplyInvalidPlanOutput.model_validate(
                payload, strict=True
            )
        elif status == "uncertain" and "operations" not in payload:
            result = LabPlanApplyUnavailableOutput.model_validate(payload, strict=True)
        elif status in {"blocked", "confirmation_required", "plan_changed"}:
            result = LabPlanApplyInitialOutput.model_validate(payload, strict=True)
        elif status in {"failed", "not_attempted"} or (
            status in {"partial", "uncertain"} and "resume" in payload
        ):
            result = LabPlanApplyStoppedOutput.model_validate(payload, strict=True)
        elif status in {"success", "partial"}:
            result = LabPlanApplyFinishedOutput.model_validate(payload, strict=True)
        else:
            raise ValueError("unknown lab_plan apply status")
        if not _operation_scope_matches(result, plan=plan):
            raise ValueError("operation target does not match the declared plan")
        if not _target_scope_matches(result, plan=plan):
            raise ValueError("project target does not match the declared plan")
        if not _confirmation_matches_request(
            result,
            confirm=confirm,
            expected_diff_sha256=expected_diff_sha256,
        ):
            raise ValueError("apply outcome does not match its confirmation arguments")
        return result
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return LabPlanApplyInvalidResponseOutput(
            status="invalid_response",
            failure_category="lab_plan_apply_output_invalid",
        )
