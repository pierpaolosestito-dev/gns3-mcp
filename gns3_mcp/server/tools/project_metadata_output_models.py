"""Strict structured output models for project metadata updates."""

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
    field_validator,
    model_serializer,
    model_validator,
)

from models import is_safe_project_name


_PROJECT_ID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_PLAN_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_MAX_PROJECT_METADATA_OUTPUT_BYTES = 1024 * 1024


class _ProjectMetadataOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ProjectMetadataText = Annotated[StrictStr, Field(max_length=4_096)]
ProjectMetadataId = Annotated[
    StrictStr,
    Field(pattern=_PROJECT_ID_PATTERN, min_length=36, max_length=36),
]
ProjectMetadataPlanSha256 = Annotated[
    StrictStr,
    Field(pattern=_PLAN_SHA256_PATTERN, min_length=64, max_length=64),
]
ProjectMetadataErrorType = Annotated[StrictStr, Field(min_length=1, max_length=128)]
ProjectMetadataHttpStatus = Annotated[StrictInt, Field(ge=0, le=999)]


class ProjectMetadataRecordOutput(_ProjectMetadataOutputModel):
    project_id: ProjectMetadataId
    name: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    status: Literal["opened", "closed"]
    auto_start: StrictBool
    auto_close: StrictBool
    auto_open: StrictBool
    supplier_configured: StrictBool
    scene_height: Annotated[StrictInt, Field(ge=0, le=1_000_000)]
    scene_width: Annotated[StrictInt, Field(ge=0, le=1_000_000)]
    zoom: Annotated[StrictInt, Field(ge=1, le=1_000_000)]
    show_layers: StrictBool
    snap_to_grid: StrictBool
    show_grid: StrictBool
    grid_size: Annotated[StrictInt, Field(ge=0, le=1_000_000)]
    drawing_grid_size: Annotated[StrictInt, Field(ge=0, le=1_000_000)]
    show_interface_labels: StrictBool


class ProjectMetadataChangesOutput(_ProjectMetadataOutputModel):
    name: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None = None
    auto_start: StrictBool | None = None
    auto_close: StrictBool | None = None
    auto_open: StrictBool | None = None
    scene_height: Annotated[StrictInt, Field(ge=0, le=1_000_000)] | None = None
    scene_width: Annotated[StrictInt, Field(ge=0, le=1_000_000)] | None = None
    zoom: Annotated[StrictInt, Field(ge=1, le=1_000_000)] | None = None
    show_layers: StrictBool | None = None
    snap_to_grid: StrictBool | None = None
    show_grid: StrictBool | None = None
    grid_size: Annotated[StrictInt, Field(ge=0, le=1_000_000)] | None = None
    drawing_grid_size: Annotated[StrictInt, Field(ge=0, le=1_000_000)] | None = None
    show_interface_labels: StrictBool | None = None

    @field_validator("name")
    @classmethod
    def validate_safe_name(cls, value: str | None) -> str | None:
        if value is not None and not is_safe_project_name(value):
            raise ValueError("name must be a safe project name")
        return value

    @model_validator(mode="after")
    def validate_nonempty_changes(self):
        if not self.model_fields_set or any(
            getattr(self, field_name) is None for field_name in self.model_fields_set
        ):
            raise ValueError("metadata changes must be nonempty and cannot contain null")
        return self


class ProjectMetadataVariablesSummaryOutput(_ProjectMetadataOutputModel):
    status: Literal["empty", "values_present", "unknown"]
    count: Annotated[StrictInt, Field(ge=0, le=10_000)] | None
    configured_value_count: Annotated[StrictInt, Field(ge=0, le=10_000)] | None
    values_redacted: Literal[True]


ProjectMetadataBlocker = Literal[
    "project_etag_missing_or_invalid",
    "configured_project_variables_would_be_broadcast_by_project_updated",
    "project_variables_state_unknown",
    "rename_name_not_safe",
    "rename_current_topology_file_unverified",
    "rename_project_inventory_unavailable",
    "rename_project_inventory_invalid_or_over_limit",
    "rename_project_inventory_invalid",
    "rename_project_state_unverified",
    "rename_project_name_collision",
    "rename_topology_file_check_unavailable",
    "rename_topology_file_check_invalid",
    "rename_current_topology_file_missing",
    "rename_target_topology_file_exists",
]


class ProjectMetadataFilePreflightOutput(_ProjectMetadataOutputModel):
    status: Literal[
        "not_checked_due_to_update_guard",
        "not_required",
        "invalid_name",
        "current_filename_unknown_or_inconsistent",
        "project_inventory_unavailable",
        "project_inventory_invalid_or_over_limit",
        "project_inventory_invalid",
        "current_project_not_reconciled",
        "project_name_collision",
        "topology_file_check_unavailable",
        "topology_file_check_invalid",
        "current_topology_file_missing",
        "target_topology_file_exists",
        "ready",
    ]
    failure_category: ProjectMetadataErrorType | None = None
    project_name_collision: StrictBool | None = None
    source_topology_file: Literal["present"] | None = None
    target_topology_file: Literal["absent"] | None = None

    @model_validator(mode="after")
    def validate_status_shape(self):
        fields = self.model_fields_set
        if self.status in {"project_inventory_unavailable", "topology_file_check_unavailable"}:
            expected = {"status", "failure_category"}
        elif self.status == "ready":
            expected = {
                "status",
                "project_name_collision",
                "source_topology_file",
                "target_topology_file",
            }
        else:
            expected = {"status"}
        if fields != expected:
            raise ValueError("project file preflight fields do not match its status")
        if self.status == "ready" and self.project_name_collision is not False:
            raise ValueError("ready preflight must establish no name collision")
        return self


class ProjectMetadataPreviewTargetOutput(_ProjectMetadataOutputModel):
    project_id: ProjectMetadataId
    project_name: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    project_status: Literal["opened", "closed"]


ProjectMetadataEffect = Literal[
    "Update the listed allowlisted project metadata fields",
    "GNS3 renames the project's .gns3 topology file to match the new project name",
]
ProjectMetadataCaveat = Literal[
    "GNS3 has no rollback for project metadata updates.",
    "The project ETag covers metadata, but is not a lock against unrelated clients after the final read.",
    "GNS3 project.updated notifications include the full project "
    "representation; updates are blocked when variable values are configured or "
    "their state is unknown.",
    "The project API has no atomic reservation for a new project name or .gns3 "
    "filename; another client can create a collision after preflight.",
]


class ProjectMetadataPreviewOutput(_ProjectMetadataOutputModel):
    status: Literal["preview", "confirmation_required", "plan_changed", "blocked"]
    dry_run: Literal[True]
    target: ProjectMetadataPreviewTargetOutput
    before: ProjectMetadataRecordOutput
    changes: ProjectMetadataChangesOutput
    variables_summary: ProjectMetadataVariablesSummaryOutput
    etag_available: StrictBool
    effects: Annotated[list[ProjectMetadataEffect], Field(min_length=1, max_length=2)]
    project_file_preflight: ProjectMetadataFilePreflightOutput
    caveats: Annotated[list[ProjectMetadataCaveat], Field(min_length=4, max_length=4)]
    plan_sha256: ProjectMetadataPlanSha256 | None
    message: Literal["No project metadata was changed."]
    next_action: ProjectMetadataText
    blocker: ProjectMetadataBlocker | None = None

    @model_validator(mode="after")
    def validate_preview_evidence(self):
        if self.target.project_id != self.before.project_id:
            raise ValueError("preview target and before project IDs must match")
        if self.target.project_name != self.before.name or self.target.project_status != self.before.status:
            raise ValueError("preview target must match the before metadata")
        rename_requested = (
            "name" in self.changes.model_fields_set
            and self.changes.name != self.before.name
        )
        expected_effects = ["Update the listed allowlisted project metadata fields"]
        if rename_requested:
            expected_effects.append(
                "GNS3 renames the project's .gns3 topology file to match the new project name"
            )
        if self.effects != expected_effects:
            raise ValueError("metadata effects do not match the requested changes")
        if self.status == "blocked":
            if self.plan_sha256 is not None or self.blocker is None:
                raise ValueError("blocked preview requires a blocker and no confirmation hash")
            blocker_preflights = {
                "project_etag_missing_or_invalid": "not_checked_due_to_update_guard",
                "configured_project_variables_would_be_broadcast_by_project_updated": (
                    "not_checked_due_to_update_guard"
                ),
                "project_variables_state_unknown": "not_checked_due_to_update_guard",
                "rename_name_not_safe": "invalid_name",
                "rename_current_topology_file_unverified": "current_filename_unknown_or_inconsistent",
                "rename_project_inventory_unavailable": "project_inventory_unavailable",
                "rename_project_inventory_invalid_or_over_limit": (
                    "project_inventory_invalid_or_over_limit"
                ),
                "rename_project_inventory_invalid": "project_inventory_invalid",
                "rename_project_state_unverified": "current_project_not_reconciled",
                "rename_project_name_collision": "project_name_collision",
                "rename_topology_file_check_unavailable": "topology_file_check_unavailable",
                "rename_topology_file_check_invalid": "topology_file_check_invalid",
                "rename_current_topology_file_missing": "current_topology_file_missing",
                "rename_target_topology_file_exists": "target_topology_file_exists",
            }
            if self.project_file_preflight.status != blocker_preflights[self.blocker]:
                raise ValueError("blocked preview does not match its file preflight")
        elif self.plan_sha256 is None or self.blocker is not None:
            raise ValueError("confirmable preview requires a fingerprint and no blocker")
        if self.status != "blocked" and self.project_file_preflight.status != "ready" and rename_requested:
            raise ValueError("confirmable rename preview requires ready file preflight")
        if self.status != "blocked" and not rename_requested:
            if self.project_file_preflight.status != "not_required":
                raise ValueError("non-rename preview must mark file preflight not required")
        return self


class ProjectMetadataInvalidTargetOutput(_ProjectMetadataOutputModel):
    status: Literal["invalid_target"]
    project_id: ProjectMetadataText
    reason: Literal["project_id must be a canonical UUID."]


class ProjectMetadataInvalidActionOutput(_ProjectMetadataOutputModel):
    status: Literal["invalid_action"]
    valid_actions: Annotated[list[Literal["get", "update"]], Field(min_length=2, max_length=2)]

    @model_validator(mode="after")
    def validate_actions(self):
        if self.valid_actions != ["get", "update"]:
            raise ValueError("valid_actions order does not match the metadata tool")
        return self


class ProjectMetadataInvalidInputOutput(_ProjectMetadataOutputModel):
    status: Literal["invalid_input"]
    field: Literal["confirm", "changes", "changes.name"] | None = None
    reason: Annotated[StrictStr, Field(max_length=256)] | None = None
    project_id: ProjectMetadataId | None = None

    @model_validator(mode="after")
    def validate_input_error_shape(self):
        fields = self.model_fields_set
        if fields == {"status", "field"}:
            if self.field != "confirm":
                raise ValueError("field-only input error must identify confirm")
        elif fields == {"status", "reason"}:
            if self.reason != "get_does_not_accept_update_fields":
                raise ValueError("reason-only input error does not match the get branch")
        elif fields == {"status", "field", "reason"}:
            expected_reasons = {
                "changes": "provide a validated non-empty allowlisted ProjectMetadataChanges object",
                "changes.name": "name_must_be_a_safe_project_name",
            }
            if self.field not in expected_reasons or self.reason != expected_reasons[self.field]:
                raise ValueError("field/reason input error does not match a known branch")
        elif fields == {"status", "project_id", "reason"}:
            if self.reason != "expected_plan_sha256_must_be_64_hex_characters":
                raise ValueError("project-ID input error does not match the hash branch")
        else:
            raise ValueError("invalid input fields do not match a known branch")
        return self


class ProjectMetadataErrorOutput(_ProjectMetadataOutputModel):
    status: Literal["error"]
    project_id: ProjectMetadataId
    failure_category: ProjectMetadataErrorType
    http_status: ProjectMetadataHttpStatus | None = None

    @model_validator(mode="after")
    def validate_error_shape(self):
        if self.model_fields_set not in (
            {"status", "project_id", "failure_category"},
            {"status", "project_id", "failure_category", "http_status"},
        ):
            raise ValueError("metadata error fields do not match the error branch")
        return self


class ProjectMetadataUncertainOutput(_ProjectMetadataOutputModel):
    status: Literal["uncertain"]
    project_id: ProjectMetadataId
    update_error_category: ProjectMetadataErrorType | None
    readback_error_category: ProjectMetadataErrorType
    message: Literal["Do not retry blindly; inspect project metadata in GNS3 first."]


ProjectMetadataRenameFileStatus = Literal[
    "not_requested",
    "filename_mismatch",
    "filename_state_unknown",
    "target_file_check_unknown",
    "verified",
    "target_file_missing",
]
ProjectMetadataFinalStatus = Literal[
    "success",
    "rename_not_reconciled",
    "request_succeeded_but_readback_differs",
    "requested_values_observed_after_request_error",
    "not_applied",
    "partial_or_concurrent_change",
]


class ProjectMetadataFinalOutput(_ProjectMetadataOutputModel):
    status: ProjectMetadataFinalStatus
    project_id: ProjectMetadataId
    project: ProjectMetadataRecordOutput
    variables_summary: ProjectMetadataVariablesSummaryOutput
    requested_changes_observed: StrictBool
    project_filename_matches_name: StrictBool | None
    rename_file_status: ProjectMetadataRenameFileStatus
    update_error_category: ProjectMetadataErrorType | None
    message: Literal[
        "Review the read-back before retrying; GNS3 does not provide rollback.",
        "The requested project metadata values were read back after the update.",
    ]

    @model_validator(mode="after")
    def validate_final_evidence(self):
        if self.project.project_id != self.project_id:
            raise ValueError("read-back project ID must match the target")
        success_message = "The requested project metadata values were read back after the update."
        if (self.status == "success") != (self.message == success_message):
            raise ValueError("metadata final message must match its status")
        if self.status == "success":
            if (
                self.update_error_category is not None
                or not self.requested_changes_observed
                or self.rename_file_status not in {"not_requested", "verified"}
            ):
                raise ValueError("success requires observed requested values and reconciled rename")
        elif self.status == "rename_not_reconciled":
            if self.update_error_category is not None or not self.requested_changes_observed:
                raise ValueError("rename_not_reconciled requires a successful write and observed values")
            if self.rename_file_status in {"not_requested", "verified"}:
                raise ValueError("rename_not_reconciled requires unresolved file evidence")
        elif self.status == "request_succeeded_but_readback_differs":
            if self.update_error_category is not None or self.requested_changes_observed:
                raise ValueError("read-back-differs status requires a successful request and mismatch")
        elif self.status == "requested_values_observed_after_request_error":
            if self.update_error_category is None or not self.requested_changes_observed:
                raise ValueError("observed-after-error requires an error and matching requested values")
        elif self.status == "not_applied":
            if self.update_error_category is None or self.requested_changes_observed:
                raise ValueError("not_applied requires an error and unobserved requested values")
        elif self.update_error_category is None or self.requested_changes_observed:
            raise ValueError("partial outcome requires an error and unobserved requested values")
        return self


class ProjectMetadataInvalidResponseOutput(_ProjectMetadataOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["project_metadata_output_invalid"]


ProjectMetadataUpdateOutput = Union[
    ProjectMetadataInvalidTargetOutput,
    ProjectMetadataInvalidActionOutput,
    ProjectMetadataInvalidInputOutput,
    ProjectMetadataErrorOutput,
    ProjectMetadataPreviewOutput,
    ProjectMetadataUncertainOutput,
    ProjectMetadataFinalOutput,
    ProjectMetadataInvalidResponseOutput,
]


def structure_project_metadata_update_output(value: str) -> ProjectMetadataUpdateOutput:
    """Validate update output while leaving the metadata get action unchanged."""
    try:
        if not isinstance(value, str) or len(value) > _MAX_PROJECT_METADATA_OUTPUT_BYTES:
            raise ValueError
        if len(value.encode("utf-8")) > _MAX_PROJECT_METADATA_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        if not isinstance(payload, dict):
            raise ValueError
        fields = set(payload)
        if fields == {"status", "project_id", "reason"}:
            if payload.get("status") == "invalid_target":
                return ProjectMetadataInvalidTargetOutput.model_validate(payload, strict=True)
            if payload.get("status") == "invalid_input":
                return ProjectMetadataInvalidInputOutput.model_validate(payload, strict=True)
        if fields == {"status", "valid_actions"}:
            return ProjectMetadataInvalidActionOutput.model_validate(payload, strict=True)
        if payload.get("status") == "invalid_input" and fields in (
            {"status", "field"},
            {"status", "reason"},
            {"status", "field", "reason"},
        ):
            return ProjectMetadataInvalidInputOutput.model_validate(payload, strict=True)
        if payload.get("status") == "error" and fields in (
            {"status", "project_id", "failure_category"},
            {"status", "project_id", "failure_category", "http_status"},
        ):
            return ProjectMetadataErrorOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "dry_run",
            "target",
            "before",
            "changes",
            "variables_summary",
            "etag_available",
            "effects",
            "project_file_preflight",
            "caveats",
            "plan_sha256",
            "message",
            "next_action",
            "blocker",
        }:
            return ProjectMetadataPreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "dry_run",
            "target",
            "before",
            "changes",
            "variables_summary",
            "etag_available",
            "effects",
            "project_file_preflight",
            "caveats",
            "plan_sha256",
            "message",
            "next_action",
        }:
            return ProjectMetadataPreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "project_id",
            "update_error_category",
            "readback_error_category",
            "message",
        }:
            return ProjectMetadataUncertainOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "project_id",
            "project",
            "variables_summary",
            "requested_changes_observed",
            "project_filename_matches_name",
            "rename_file_status",
            "update_error_category",
            "message",
        }:
            return ProjectMetadataFinalOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return ProjectMetadataInvalidResponseOutput(
            status="invalid_response",
            failure_category="project_metadata_output_invalid",
        )
