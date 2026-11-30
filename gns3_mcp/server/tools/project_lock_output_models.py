"""Strict structured outputs for project lock and unlock actions."""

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


_PROJECT_ID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_PLAN_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_MAX_PROJECT_LOCK_OUTPUT_BYTES = 1024 * 1024


class _ProjectLockOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ProjectLockText = Annotated[StrictStr, Field(max_length=4_096)]
ProjectLockId = Annotated[
    StrictStr,
    Field(pattern=_PROJECT_ID_PATTERN, min_length=36, max_length=36),
]
ProjectLockPlanSha256 = Annotated[
    StrictStr,
    Field(pattern=_PLAN_SHA256_PATTERN, min_length=64, max_length=64),
]
ProjectLockErrorType = Annotated[StrictStr, Field(min_length=1, max_length=128)]
ProjectLockHttpStatus = Annotated[StrictInt, Field(ge=0, le=999)]
ProjectLockCount = Annotated[StrictInt, Field(ge=0, le=5_000)]
ProjectLockAggregateState = Literal["empty", "locked", "unlocked", "partially_locked"]


class ProjectLockCountsOutput(_ProjectLockOutputModel):
    state: ProjectLockAggregateState
    project_locked: StrictBool
    lock_owner: Literal["unknown"]
    node_count: ProjectLockCount
    node_locked_count: ProjectLockCount
    drawing_count: ProjectLockCount
    drawing_locked_count: ProjectLockCount
    lockable_item_count: ProjectLockCount
    locked_item_count: ProjectLockCount
    unlocked_item_count: ProjectLockCount

    @model_validator(mode="after")
    def validate_count_correlations(self):
        expected_total = self.node_count + self.drawing_count
        expected_locked = self.node_locked_count + self.drawing_locked_count
        if self.node_locked_count > self.node_count or self.drawing_locked_count > self.drawing_count:
            raise ValueError("locked item counts cannot exceed their category totals")
        if self.lockable_item_count != expected_total or self.locked_item_count != expected_locked:
            raise ValueError("project lock totals do not match node and drawing counts")
        if self.unlocked_item_count != expected_total - expected_locked:
            raise ValueError("unlocked item count does not match the aggregate counts")
        if expected_total == 0:
            expected_state = "empty"
        elif expected_locked == expected_total:
            expected_state = "locked"
        elif expected_locked == 0:
            expected_state = "unlocked"
        else:
            expected_state = "partially_locked"
        if self.state != expected_state or self.project_locked is not (expected_state == "locked"):
            raise ValueError("project lock state does not match the member counts")
        if self.lock_owner != "unknown":
            raise ValueError("GNS3 does not expose a lock owner")
        return self


class ProjectLockPlannedChangesOutput(_ProjectLockOutputModel):
    node_count: ProjectLockCount
    drawing_count: ProjectLockCount
    total_count: ProjectLockCount

    @model_validator(mode="after")
    def validate_total(self):
        if self.total_count != self.node_count + self.drawing_count:
            raise ValueError("planned change total does not match category counts")
        return self


ProjectLockEffect = Literal[
    "Set every node and drawing lock to locked",
    "Set every node and drawing lock to unlocked",
    "GNS3 persists the topology and emits one update notification for each changed item",
]
ProjectLockCaveat = Literal[
    "The aggregate project lock is true only when the project has at least one node or drawing "
    "and every item is locked.",
    "GNS3 provides no If-Match or atomic lock precondition; another client can change the topology "
    "or locks after the final read.",
    "This process serializes its own project lock/unlock calls, but does not serialize other MCP "
    "tools or external GNS3 clients.",
    "GNS3 exposes no lock owner or lease, and the lock routes provide no conditional token.",
]


class ProjectLockPreviewOutput(_ProjectLockOutputModel):
    status: Literal["preview", "confirmation_required", "plan_changed"]
    dry_run: Literal[True]
    project_id: ProjectLockId
    project_status: Literal["opened"]
    action: Literal["lock", "unlock"]
    before: ProjectLockCountsOutput
    target: Literal["locked", "unlocked"]
    planned_changes: ProjectLockPlannedChangesOutput
    effects: Annotated[list[ProjectLockEffect], Field(min_length=2, max_length=2)]
    caveats: Annotated[list[ProjectLockCaveat], Field(min_length=4, max_length=4)]
    plan_sha256: ProjectLockPlanSha256
    message: Literal["No project lock state was changed."]
    next_action: ProjectLockText

    @model_validator(mode="after")
    def validate_preview_correlations(self):
        target = "locked" if self.action == "lock" else "unlocked"
        target_locked = self.action == "lock"
        expected_node_changes = (
            self.before.node_count - self.before.node_locked_count
            if target_locked
            else self.before.node_locked_count
        )
        expected_drawing_changes = (
            self.before.drawing_count - self.before.drawing_locked_count
            if target_locked
            else self.before.drawing_locked_count
        )
        if self.target != target:
            raise ValueError("lock preview target does not match its action")
        if self.before.lockable_item_count == 0:
            raise ValueError("empty projects do not have a mutation preview")
        if self.planned_changes.node_count != expected_node_changes:
            raise ValueError("planned node changes do not match the before state")
        if self.planned_changes.drawing_count != expected_drawing_changes:
            raise ValueError("planned drawing changes do not match the before state")
        if self.planned_changes.total_count == 0:
            raise ValueError("already-satisfied lock actions do not have a preview")
        expected_effect = f"Set every node and drawing lock to {target}"
        if self.effects != [
            expected_effect,
            "GNS3 persists the topology and emits one update notification for each changed item",
        ]:
            raise ValueError("lock preview effects do not match the action")
        if self.caveats != [
            "The aggregate project lock is true only when the project has at least one node or drawing "
            "and every item is locked.",
            "GNS3 provides no If-Match or atomic lock precondition; another client can change the topology "
            "or locks after the final read.",
            "This process serializes its own project lock/unlock calls, but does not serialize other MCP "
            "tools or external GNS3 clients.",
            "GNS3 exposes no lock owner or lease, and the lock routes provide no conditional token.",
        ]:
            raise ValueError("lock preview caveats do not match the tool contract")
        expected_next_action = (
            "Review the affected item counts, then repeat with confirm=True and "
            "expected_plan_sha256 set to this exact plan_sha256."
        )
        if self.next_action != expected_next_action:
            raise ValueError("lock preview next action does not match the tool contract")
        return self


class ProjectLockInvalidTargetOutput(_ProjectLockOutputModel):
    status: Literal["invalid_target"]
    project_id: ProjectLockText
    reason: Literal["project_id must be a canonical UUID."]


class ProjectLockInvalidActionOutput(_ProjectLockOutputModel):
    status: Literal["invalid_action"]
    valid_actions: Annotated[list[Literal["get", "lock", "unlock"]], Field(min_length=3, max_length=3)]

    @model_validator(mode="after")
    def validate_actions(self):
        if self.valid_actions != ["get", "lock", "unlock"]:
            raise ValueError("valid_actions order does not match the project lock tool")
        return self


class ProjectLockInvalidInputOutput(_ProjectLockOutputModel):
    status: Literal["invalid_input"]
    field: Literal["confirm", "expected_plan_sha256"]
    reason: Literal["expected_plan_sha256_must_be_64_hex_characters"] | None = None

    @model_validator(mode="after")
    def validate_input_shape(self):
        fields = self.model_fields_set
        if fields == {"status", "field"}:
            if self.field != "confirm":
                raise ValueError("field-only input error must identify confirm")
        elif fields == {"status", "field", "reason"}:
            if (
                self.field != "expected_plan_sha256"
                or self.reason != "expected_plan_sha256_must_be_64_hex_characters"
            ):
                raise ValueError("field/reason input error does not match a known branch")
        else:
            raise ValueError("invalid input fields do not match a known branch")
        return self


class ProjectLockErrorOutput(_ProjectLockOutputModel):
    status: Literal["error"]
    project_id: ProjectLockId
    failure_category: ProjectLockErrorType
    http_status: ProjectLockHttpStatus | None


class ProjectLockNotFoundOutput(_ProjectLockOutputModel):
    status: Literal["not_found"]
    project_id: ProjectLockId


class ProjectLockUnavailableOutput(_ProjectLockOutputModel):
    status: Literal["unavailable"]
    project_id: ProjectLockId
    project_status: Literal["closed", "unknown"]
    reason: Literal["project_lock_state_requires_an_open_project"]


class ProjectLockEmptyOutput(_ProjectLockOutputModel):
    status: Literal["empty_no_lockable_items"]
    project_id: ProjectLockId
    project_status: Literal["opened"]
    lock_state: ProjectLockCountsOutput
    message: Literal[
        "GNS3 reports an empty project's aggregate lock as false; no lock request was sent."
    ]

    @model_validator(mode="after")
    def validate_empty_state(self):
        if self.lock_state.state != "empty":
            raise ValueError("empty outcome requires an empty lock inventory")
        return self


class ProjectLockAlreadySatisfiedOutput(_ProjectLockOutputModel):
    status: Literal["already_satisfied"]
    project_id: ProjectLockId
    project_status: Literal["opened"]
    action: Literal["lock", "unlock"]
    lock_state: ProjectLockCountsOutput
    message: Literal[
        "Every node and drawing already has the requested lock state; no request was sent."
    ]

    @model_validator(mode="after")
    def validate_requested_state(self):
        expected_state = "locked" if self.action == "lock" else "unlocked"
        if self.lock_state.state != expected_state:
            raise ValueError("already-satisfied outcome does not match its action")
        return self


class ProjectLockBlockedByPolicyOutput(_ProjectLockOutputModel):
    status: Literal["blocked_by_policy"]
    project_id: ProjectLockId
    message: Literal[
        "GNS3_MCP_MUTATION_POLICY=read_only blocked the request before dispatch."
    ]


class ProjectLockUncertainReadbackOutput(_ProjectLockOutputModel):
    status: Literal["uncertain"]
    project_id: ProjectLockId
    request_error_category: ProjectLockErrorType | None
    readback_error_category: ProjectLockErrorType
    message: Literal[
        "Do not retry blindly; inspect the node/drawing lock state in GNS3 first."
    ]


class ProjectLockUncertainProjectOutput(_ProjectLockOutputModel):
    status: Literal["uncertain"]
    project_id: ProjectLockId
    project_status: Literal["not_found", "closed", "unknown"]
    request_error_category: ProjectLockErrorType | None
    message: Literal["The project lock state could not be reconciled after the request."]


ProjectLockFinalStatus = Literal[
    "success",
    "target_state_observed_after_request_error",
    "topology_changed_during_lock_operation",
    "request_succeeded_but_state_differs",
    "partial_or_uncertain",
]


class ProjectLockFinalOutput(_ProjectLockOutputModel):
    status: ProjectLockFinalStatus
    project_id: ProjectLockId
    action: Literal["lock", "unlock"]
    lock_state: ProjectLockCountsOutput
    request_error_category: ProjectLockErrorType | None
    message: Literal[
        "Review the read-back and external GNS3 activity before retrying.",
        "Every node and drawing was read back with the requested lock state.",
    ]

    @model_validator(mode="after")
    def validate_final_evidence(self):
        target_state = "locked" if self.action == "lock" else "unlocked"
        target_observed = self.lock_state.state == target_state
        success_message = "Every node and drawing was read back with the requested lock state."
        if (
            self.status != "topology_changed_during_lock_operation"
            and self.lock_state.lockable_item_count == 0
        ):
            raise ValueError("unchanged-membership outcomes require lockable items")
        if (self.status == "success") != (self.message == success_message):
            raise ValueError("lock final message must match its status")
        if self.status == "success":
            if self.request_error_category is not None or not target_observed:
                raise ValueError("success requires an acknowledged request and requested state")
        elif self.status == "target_state_observed_after_request_error":
            if self.request_error_category is None or not target_observed:
                raise ValueError("observed-after-error requires an error and requested state")
        elif self.status == "request_succeeded_but_state_differs":
            if self.request_error_category is not None or target_observed:
                raise ValueError("state-differs status requires success and a mismatch")
        elif self.status == "partial_or_uncertain":
            if self.request_error_category is None or target_observed:
                raise ValueError("partial outcome requires an error and a non-target state")
        if self.status != "success" and self.message != (
            "Review the read-back and external GNS3 activity before retrying."
        ):
            raise ValueError("non-success outcomes must request inspection before retry")
        return self


class ProjectLockInvalidResponseOutput(_ProjectLockOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["project_lock_output_invalid"]


ProjectLockMutationOutput = Union[
    ProjectLockInvalidTargetOutput,
    ProjectLockInvalidActionOutput,
    ProjectLockInvalidInputOutput,
    ProjectLockErrorOutput,
    ProjectLockNotFoundOutput,
    ProjectLockUnavailableOutput,
    ProjectLockEmptyOutput,
    ProjectLockAlreadySatisfiedOutput,
    ProjectLockPreviewOutput,
    ProjectLockBlockedByPolicyOutput,
    ProjectLockUncertainReadbackOutput,
    ProjectLockUncertainProjectOutput,
    ProjectLockFinalOutput,
    ProjectLockInvalidResponseOutput,
]


def structure_project_lock_mutation_output(value: str) -> ProjectLockMutationOutput:
    """Validate lock/unlock results; get remains a legacy JSON string."""
    try:
        if not isinstance(value, str) or len(value) > _MAX_PROJECT_LOCK_OUTPUT_BYTES:
            raise ValueError
        if len(value.encode("utf-8")) > _MAX_PROJECT_LOCK_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        if not isinstance(payload, dict):
            raise ValueError
        fields = set(payload)
        if fields == {"status", "project_id", "reason"}:
            if payload.get("status") == "invalid_target":
                return ProjectLockInvalidTargetOutput.model_validate(payload, strict=True)
        if fields == {"status", "valid_actions"}:
            return ProjectLockInvalidActionOutput.model_validate(payload, strict=True)
        if fields in (
            {"status", "field"},
            {"status", "field", "reason"},
        ) and payload.get("status") == "invalid_input":
            return ProjectLockInvalidInputOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "project_id",
            "failure_category",
            "http_status",
        }:
            return ProjectLockErrorOutput.model_validate(payload, strict=True)
        if fields == {"status", "project_id"} and payload.get("status") == "not_found":
            return ProjectLockNotFoundOutput.model_validate(payload, strict=True)
        if fields == {"status", "project_id", "project_status", "reason"}:
            if payload.get("status") == "unavailable":
                return ProjectLockUnavailableOutput.model_validate(payload, strict=True)
        if fields == {"status", "project_id", "project_status", "lock_state", "message"}:
            if payload.get("status") == "empty_no_lockable_items":
                return ProjectLockEmptyOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "project_id",
            "project_status",
            "action",
            "lock_state",
            "message",
        }:
            if payload.get("status") == "already_satisfied":
                return ProjectLockAlreadySatisfiedOutput.model_validate(payload, strict=True)
        if fields == {"status", "project_id", "message"}:
            if payload.get("status") == "blocked_by_policy":
                return ProjectLockBlockedByPolicyOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "project_id",
            "request_error_category",
            "readback_error_category",
            "message",
        }:
            if payload.get("status") == "uncertain":
                return ProjectLockUncertainReadbackOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "project_id",
            "project_status",
            "request_error_category",
            "message",
        }:
            if payload.get("status") == "uncertain":
                return ProjectLockUncertainProjectOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "dry_run",
            "project_id",
            "project_status",
            "action",
            "before",
            "target",
            "planned_changes",
            "effects",
            "caveats",
            "plan_sha256",
            "message",
            "next_action",
        }:
            return ProjectLockPreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "project_id",
            "action",
            "lock_state",
            "request_error_category",
            "message",
        }:
            return ProjectLockFinalOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return ProjectLockInvalidResponseOutput(
            status="invalid_response",
            failure_category="project_lock_output_invalid",
        )
