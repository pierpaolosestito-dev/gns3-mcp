"""Strict structured output for bounded project snapshot operations."""

from __future__ import annotations

import json
from typing import Annotated, Literal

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
_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_SNAPSHOTS = 500


class _SnapshotModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        value = handler(self)
        if isinstance(value, dict):
            return {key: item for key, item in value.items() if key in self.model_fields_set}
        return value


SnapshotId = Annotated[StrictStr, Field(pattern=_UUID_PATTERN, min_length=36, max_length=36)]
SnapshotText = Annotated[StrictStr, Field(max_length=4_096)]
SnapshotReason = Annotated[StrictStr, Field(min_length=1, max_length=128)]
SnapshotCount = Annotated[StrictInt, Field(ge=0, le=20_000)]


class SnapshotRecordOutput(_SnapshotModel):
    snapshot_id: SnapshotId
    name: Annotated[StrictStr, Field(max_length=512)]
    project_id: SnapshotId
    filename: Annotated[StrictStr, Field(max_length=512)] | None
    description: SnapshotText | None
    created_at: Annotated[StrictInt, Field(ge=0)]
    created: Annotated[StrictStr, Field(max_length=64)] | None

    @model_validator(mode="after")
    def validate_filename(self):
        value = self.filename
        if value is not None and (
            not value
            or value in {".", ".."}
            or any(char in value for char in "/\\:")
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
        ):
            raise ValueError("snapshot filename must be a safe basename")
        return self


class SnapshotProjectOutput(_SnapshotModel):
    project_id: SnapshotId
    name: Annotated[StrictStr, Field(max_length=512)]
    status: Annotated[StrictStr, Field(max_length=64)]
    auto_start: StrictBool | None


class SnapshotRuntimeCreateOutput(_SnapshotModel):
    node_count: Annotated[StrictInt, Field(ge=0, le=2_000)]
    emulated_nodes_stopped: Annotated[StrictInt, Field(ge=0, le=2_000)]
    always_running_nodes: Annotated[StrictInt, Field(ge=0, le=2_000)]

    @model_validator(mode="after")
    def validate_counts(self):
        if self.emulated_nodes_stopped + self.always_running_nodes > self.node_count:
            raise ValueError("snapshot runtime categories exceed node count")
        return self


class SnapshotRuntimeRestoreOutput(_SnapshotModel):
    node_count: Annotated[StrictInt, Field(ge=0, le=2_000)]
    emulated_nodes_stopped: Annotated[StrictInt, Field(ge=0, le=2_000)]
    running_emulated_node_count: Annotated[StrictInt, Field(ge=0, le=2_000)]


class SnapshotProjectInventoryOutput(_SnapshotModel):
    node_count: Annotated[StrictInt, Field(ge=0, le=2_000)]
    link_count: Annotated[StrictInt, Field(ge=0, le=10_000)]
    drawing_count: Annotated[StrictInt, Field(ge=0, le=5_000)]
    readme_present: StrictBool
    fingerprint: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]


class SnapshotCheckpointOutput(_SnapshotModel):
    will_create: StrictBool
    name: Annotated[StrictStr, Field(max_length=128)] | None
    skip_reason: Literal["project_has_running_emulated_nodes"] | None

    @model_validator(mode="after")
    def validate_checkpoint(self):
        if self.will_create:
            if self.name is None or self.skip_reason is not None:
                raise ValueError("created checkpoint requires a name and no skip reason")
        elif self.name is not None or self.skip_reason is None:
            raise ValueError("skipped checkpoint requires a skip reason and no name")
        return self


class SnapshotProjectRuntimeOutput(_SnapshotModel):
    auto_start: StrictBool | None
    note: SnapshotText


class SnapshotBlockerOutput(_SnapshotModel):
    node_id: SnapshotId
    reason: Literal[
        "emulated_node_running",
        "emulated_node_state_unknown",
        "always_running_node_state_unknown",
        "node_type_runtime_semantics_unknown",
    ]


class SnapshotReadbackOutput(_SnapshotModel):
    readback_complete: StrictBool
    reason: SnapshotReason | None = None
    project_status: Annotated[StrictStr, Field(max_length=64)] | None = None
    node_count: Annotated[StrictInt, Field(ge=0, le=2_000)] | None = None
    link_count: Annotated[StrictInt, Field(ge=0, le=10_000)] | None = None
    drawing_count: Annotated[StrictInt, Field(ge=0, le=5_000)] | None = None
    snapshot_count: Annotated[StrictInt, Field(ge=0, le=_MAX_SNAPSHOTS)] | None = None
    target_snapshot_present: StrictBool | None = None
    checkpoint_present: StrictBool | None = None

    @model_validator(mode="after")
    def validate_readback_shape(self):
        fields = set(self.model_fields_set)
        if self.readback_complete:
            required = {
                "readback_complete",
                "project_status",
                "node_count",
                "link_count",
                "drawing_count",
                "snapshot_count",
                "target_snapshot_present",
                "checkpoint_present",
            }
            if fields != required or self.project_status != "opened":
                raise ValueError("complete snapshot readback requires all inventory evidence")
        else:
            required = {"readback_complete", "reason"}
            allowed = required | {"project_status"}
            if not required <= fields or not fields <= allowed:
                raise ValueError("incomplete snapshot readback has an invalid shape")
        return self


class SnapshotOutput(_SnapshotModel):
    status: Literal[
        "ok",
        "partial",
        "error",
        "invalid_arguments",
        "invalid_confirmation",
        "not_found",
        "blocked",
        "preview",
        "plan_changed",
        "checkpoint_outcome_uncertain",
        "checkpoint_created_restore_not_attempted",
        "completed_payload_unverified",
        "partial_or_uncertain",
        "completed",
        "reconciled_uncertain_response",
        "uncertain",
        "not_applied",
    ]
    reason: SnapshotReason | None = None
    name_rules: SnapshotText | None = None
    project_id: SnapshotId | None = None
    snapshot_id: SnapshotId | None = None
    action: Literal["create", "delete", "restore"] | None = None
    candidate_snapshot_ids: Annotated[list[SnapshotId], Field(max_length=_MAX_SNAPSHOTS)] | None = None
    request_response_observed: StrictBool | None = None
    checkpoint_request_response_observed: StrictBool | None = None
    restore_attempted: StrictBool | None = None
    retry_safe: StrictBool | None = None
    requires_explicit_opt_in: StrictBool | None = None
    opt_in_field: Literal["allow_without_checkpoint"] | None = None
    message: SnapshotText | None = None
    project: SnapshotProjectOutput | None = None
    api_scope: Annotated[StrictStr, Field(max_length=256)] | None = None
    required_privilege: Literal["Snapshot.Audit"] | None = None
    snapshot_count: Annotated[StrictInt, Field(ge=0, le=_MAX_SNAPSHOTS)] | None = None
    returned_count: Annotated[StrictInt, Field(ge=0, le=_MAX_SNAPSHOTS)] | None = None
    omitted_count: Annotated[StrictInt, Field(ge=0, le=_MAX_SNAPSHOTS)] | None = None
    truncated: StrictBool | None = None
    snapshot_limit: Annotated[StrictInt, Field(ge=1, le=_MAX_SNAPSHOTS)] | None = None
    output_byte_limit: Annotated[StrictInt, Field(ge=1, le=_MAX_OUTPUT_BYTES)] | None = None
    snapshots: Annotated[list[SnapshotRecordOutput], Field(max_length=_MAX_SNAPSHOTS)] | None = None
    snapshot: SnapshotRecordOutput | None = None
    project_locked: StrictBool | None = None
    required_privileges: Annotated[
        list[Literal["Snapshot.Allocate", "Snapshot.Restore"]], Field(min_length=1, max_length=2)
    ] | None = None
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)] | None = None
    confirmation_required: StrictBool | None = None
    requested_name: Annotated[StrictStr, Field(max_length=128)] | None = None
    runtime: SnapshotRuntimeCreateOutput | SnapshotRuntimeRestoreOutput | None = None
    project_inventory: SnapshotProjectInventoryOutput | None = None
    impact: SnapshotText | None = None
    checkpoint: SnapshotCheckpointOutput | None = None
    payload_readback: SnapshotText | None = None
    high_risk: SnapshotText | None = None
    project_runtime_on_reopen: SnapshotProjectRuntimeOutput | None = None
    limits: Annotated[list[SnapshotText], Field(min_length=2, max_length=4)] | None = None
    checkpoint_snapshot_id: SnapshotId | None = None
    target_snapshot_id: SnapshotId | None = None
    high_risk_without_checkpoint: StrictBool | None = None
    checkpoint_create_response_observed: StrictBool | None = None
    restore_response_observed: StrictBool | None = None
    restore_response_project_id_matches: StrictBool | None = None
    readback: SnapshotReadbackOutput | None = None
    payload_verified: StrictBool | None = None
    rollback_attempted: StrictBool | None = None
    snapshot_absent_after_request: StrictBool | None = None
    snapshot_still_present: StrictBool | None = None
    blockers: Annotated[list[SnapshotBlockerOutput], Field(max_length=2_000)] | None = None

    @model_validator(mode="after")
    def validate_exact_shape(self):
        fields = set(self.model_fields_set)
        status = self.status
        action = self.action
        common_preview = {
            "status",
            "action",
            "required_privileges",
            "project",
            "project_locked",
            "snapshot_count",
            "plan_sha256",
            "confirmation_required",
            "limits",
            "message",
        }
        expected: set[str] | None = None

        if status in {"ok", "partial"} and "snapshots" in fields:
            expected = {
                "status",
                "api_scope",
                "required_privilege",
                "project",
                "snapshot_count",
                "returned_count",
                "omitted_count",
                "truncated",
                "snapshot_limit",
                "output_byte_limit",
                "snapshots",
            }
            if status == "partial":
                if self.omitted_count == 0:
                    raise ValueError("partial snapshot list must omit records")
            elif self.omitted_count != 0:
                raise ValueError("complete snapshot list cannot omit records")
            if (
                self.snapshot_count != self.returned_count + self.omitted_count
                or self.truncated != (self.omitted_count > 0)
                or len(self.snapshots or []) != self.returned_count
                or self.snapshot_limit != _MAX_SNAPSHOTS
                or self.output_byte_limit != _MAX_OUTPUT_BYTES
                or self.api_scope != "GET /v3/projects/{project_id}/snapshots"
                or self.required_privilege != "Snapshot.Audit"
                or self.snapshot_count > self.snapshot_limit
            ):
                raise ValueError("snapshot list counts are inconsistent")
        elif status == "ok":
            expected = {"status", "api_scope", "required_privilege", "project", "snapshot"}
            if (
                self.api_scope
                != "GET /v3/projects/{project_id}/snapshots (exact local ID selection; no upstream item GET)"
                or self.required_privilege != "Snapshot.Audit"
            ):
                raise ValueError("snapshot detail scope or privilege is invalid")
        elif status in {"invalid_arguments", "invalid_confirmation"}:
            expected = {"status", "reason"} | ({"name_rules"} if "name_rules" in fields else set())
        elif status == "error":
            expected = {"status", "reason"} | ({"project_id"} if "project_id" in fields else set())
        elif status == "not_found":
            expected = {"status", "reason", "project_id"} | ({"snapshot_id"} if "snapshot_id" in fields else set())
        elif status == "blocked":
            if action == "restore":
                expected = {"status", "action", "project_id", "reason", "restore_attempted"}
                if "retry_safe" in fields:
                    expected.add("retry_safe")
                if "checkpoint_snapshot_id" in fields:
                    expected.add("checkpoint_snapshot_id")
            else:
                expected = {"status", "reason"}
                if "project_id" in fields:
                    expected.add("project_id")
                if "blockers" in fields:
                    expected.add("blockers")
                if "requires_explicit_opt_in" in fields:
                    expected |= {"requires_explicit_opt_in", "opt_in_field", "message"}
        elif status == "plan_changed" and "plan_sha256" not in fields:
            if action != "restore":
                raise ValueError("only restore can change after a checkpoint without a new preview")
            expected = {
                "status",
                "action",
                "project_id",
                "reason",
                "restore_attempted",
                "retry_safe",
            }
        elif status in {"preview", "plan_changed"}:
            expected = common_preview.copy()
            if status == "plan_changed":
                expected.add("reason")
            if action == "create":
                expected |= {"requested_name", "runtime", "project_inventory", "impact"}
            elif action == "delete":
                expected |= {"snapshot", "impact"}
            elif action == "restore":
                expected |= {
                    "snapshot",
                    "checkpoint",
                    "project_inventory",
                    "runtime",
                    "impact",
                    "project_runtime_on_reopen",
                    "payload_readback",
                }
                if "high_risk" in fields:
                    expected.add("high_risk")
            else:
                raise ValueError("snapshot preview requires a mutation action")
        elif status == "checkpoint_outcome_uncertain":
            expected = {
                "status",
                "action",
                "project_id",
                "reason",
                "candidate_snapshot_ids",
                "checkpoint_request_response_observed",
                "restore_attempted",
                "retry_safe",
            }
        elif status == "checkpoint_created_restore_not_attempted":
            expected = {
                "status",
                "action",
                "project_id",
                "checkpoint_snapshot_id",
                "reason",
                "restore_attempted",
                "retry_safe",
            }
        elif status in {"completed_payload_unverified", "partial_or_uncertain"}:
            expected = {
                "status",
                "action",
                "project_id",
                "target_snapshot_id",
                "checkpoint_snapshot_id",
                "high_risk_without_checkpoint",
                "checkpoint_create_response_observed",
                "restore_response_observed",
                "restore_response_project_id_matches",
                "readback",
                "payload_verified",
                "rollback_attempted",
                "retry_safe",
                "message",
            }
        elif status in {"completed", "reconciled_uncertain_response"}:
            expected = {"status", "action", "project_id", "retry_safe"}
            if action == "create":
                expected.add("snapshot")
            elif action == "delete":
                expected |= {"snapshot_id", "snapshot_absent_after_request"}
            else:
                raise ValueError("completed snapshot mutation requires create or delete")
        elif status == "uncertain":
            expected = {"status", "action", "project_id", "reason", "retry_safe"}
            if action == "create":
                expected |= {"candidate_snapshot_ids", "request_response_observed"}
            elif action == "delete":
                if "snapshot_still_present" in fields:
                    expected |= {"snapshot_id", "snapshot_still_present"}
                else:
                    expected.add("request_response_observed")
            else:
                raise ValueError("uncertain snapshot mutation requires create or delete")
        elif status == "not_applied":
            expected = {
                "status",
                "action",
                "project_id",
                "snapshot_id",
                "snapshot_still_present",
                "retry_safe",
            }
        if expected is None or fields != expected:
            raise ValueError("snapshot output shape does not match its status and action")
        if status in {"preview", "plan_changed"}:
            if self.confirmation_required is not True or self.project_locked is not False:
                raise ValueError("snapshot preview confirmation or lock evidence is invalid")
            expected_limit_count = 4 if self.action == "restore" else 2
            if len(self.limits or []) != expected_limit_count:
                raise ValueError("snapshot preview limit list does not match the action")
            if self.action == "create" and self.required_privileges != ["Snapshot.Allocate"]:
                raise ValueError("snapshot create privilege set is invalid")
            if self.action == "delete" and self.required_privileges != ["Snapshot.Allocate"]:
                raise ValueError("snapshot delete privilege set is invalid")
            if self.action == "restore":
                expected_privileges = (
                    ["Snapshot.Restore", "Snapshot.Allocate"]
                    if self.checkpoint and self.checkpoint.will_create
                    else ["Snapshot.Restore"]
                )
                if self.required_privileges != expected_privileges:
                    raise ValueError("snapshot restore privilege set is invalid")
        if status in {"completed", "reconciled_uncertain_response", "uncertain", "not_applied"}:
            if self.retry_safe is not False:
                raise ValueError("snapshot mutation outcomes must not imply a safe retry")
        if status == "completed" and action == "delete" and self.snapshot_absent_after_request is not True:
            raise ValueError("completed snapshot delete requires absence evidence")
        if status == "not_applied" and (action != "delete" or self.snapshot_still_present is not True):
            raise ValueError("not-applied snapshot outcome requires the exact snapshot still present")
        if status == "checkpoint_outcome_uncertain":
            if action != "restore" or self.restore_attempted is not False or self.retry_safe is not False:
                raise ValueError("uncertain checkpoint outcome must not imply that restore was attempted")
        if status == "checkpoint_created_restore_not_attempted":
            if (
                action != "restore"
                or self.checkpoint_snapshot_id is None
                or self.restore_attempted is not False
                or self.retry_safe is not False
            ):
                raise ValueError("checkpoint outcome requires a known checkpoint and no restore attempt")
        if status == "blocked" and action == "restore":
            if self.restore_attempted is not False or self.retry_safe is True:
                raise ValueError("blocked restore must not claim an attempted or safe-to-retry operation")
        if status in {"completed_payload_unverified", "partial_or_uncertain"}:
            if (
                action != "restore"
                or self.payload_verified is not False
                or self.rollback_attempted is not False
                or self.retry_safe is not False
                or self.high_risk_without_checkpoint != (self.checkpoint_snapshot_id is None)
                or self.checkpoint_create_response_observed
                != (True if self.checkpoint_snapshot_id is not None else None)
                or (
                    self.restore_response_observed
                    and self.restore_response_project_id_matches is None
                )
                or (
                    not self.restore_response_observed
                    and self.restore_response_project_id_matches is not None
                )
            ):
                raise ValueError("restore result evidence is inconsistent")
        if status == "completed_payload_unverified":
            if (
                self.restore_response_observed is not True
                or self.restore_response_project_id_matches is not True
                or self.readback is None
                or not self.readback.readback_complete
                or self.readback.target_snapshot_present is not True
                or (
                    self.checkpoint_snapshot_id is not None
                    and self.readback.checkpoint_present is not True
                )
            ):
                raise ValueError("unverified restore completion requires positive response and inventory evidence")
        if status == "partial_or_uncertain" and self.payload_verified is not False:
            raise ValueError("snapshot payload cannot be marked verified")
        if status == "completed_payload_unverified" and self.payload_verified is not False:
            raise ValueError("snapshot payload cannot be marked verified")
        return self


class SnapshotInvalidResponseOutput(_SnapshotModel):
    status: Literal["invalid_response"]
    failure_category: Literal["snapshot_output_invalid"]


def structure_snapshot_output(
    action: str,
    value: str,
    *,
    project_id: str,
    snapshot_id: str | None = None,
    name: str | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
    checkpoint_name: str | None = None,
    allow_without_checkpoint: bool = False,
) -> SnapshotOutput | SnapshotInvalidResponseOutput:
    """Validate a runner result and correlate its disclosed targets with the request."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        if not isinstance(payload, dict):
            raise ValueError
        result = SnapshotOutput.model_validate(payload, strict=True)
        allowed_statuses = {
            "list": {"ok", "partial", "error", "invalid_arguments", "not_found"},
            "get": {"ok", "error", "invalid_arguments", "not_found"},
            "create": {
                "invalid_arguments",
                "invalid_confirmation",
                "blocked",
                "preview",
                "plan_changed",
                "completed",
                "reconciled_uncertain_response",
                "uncertain",
            },
            "delete": {
                "invalid_arguments",
                "invalid_confirmation",
                "blocked",
                "not_found",
                "preview",
                "plan_changed",
                "completed",
                "reconciled_uncertain_response",
                "uncertain",
                "not_applied",
            },
            "restore": {
                "invalid_arguments",
                "invalid_confirmation",
                "blocked",
                "not_found",
                "preview",
                "plan_changed",
                "checkpoint_outcome_uncertain",
                "checkpoint_created_restore_not_attempted",
                "completed_payload_unverified",
                "partial_or_uncertain",
            },
        }
        if action not in allowed_statuses or result.status not in allowed_statuses[action]:
            raise ValueError
        confirmed_outcomes = {
            "checkpoint_outcome_uncertain",
            "checkpoint_created_restore_not_attempted",
            "completed_payload_unverified",
            "partial_or_uncertain",
            "completed",
            "reconciled_uncertain_response",
            "uncertain",
            "not_applied",
        }
        if result.status in confirmed_outcomes and not confirm:
            raise ValueError
        if result.status == "preview" and confirm:
            raise ValueError
        if result.status == "plan_changed":
            if not confirm or expected_plan_sha256 is None:
                raise ValueError
            if result.plan_sha256 is not None and result.plan_sha256 == expected_plan_sha256:
                raise ValueError
        if result.action is not None and result.action != action:
            raise ValueError
        if result.project_id is not None and result.project_id != project_id:
            raise ValueError
        if result.project is not None and result.project.project_id != project_id:
            raise ValueError
        if result.snapshot is not None:
            if result.snapshot.project_id != project_id:
                raise ValueError
            if snapshot_id is not None and result.snapshot.snapshot_id != snapshot_id:
                raise ValueError
            if action == "create" and name is not None and result.snapshot.name != name:
                raise ValueError
        if result.snapshot_id is not None and snapshot_id is not None and result.snapshot_id != snapshot_id:
            raise ValueError
        if result.target_snapshot_id is not None and result.target_snapshot_id != snapshot_id:
            raise ValueError
        if result.requested_name is not None and result.requested_name != name:
            raise ValueError
        if result.checkpoint is not None:
            if checkpoint_name is not None and result.checkpoint.name != checkpoint_name:
                raise ValueError
            if result.high_risk is not None and not allow_without_checkpoint:
                raise ValueError
        if result.snapshots is not None and any(item.project_id != project_id for item in result.snapshots):
            raise ValueError
        return result
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return SnapshotInvalidResponseOutput(
            status="invalid_response",
            failure_category="snapshot_output_invalid",
        )
