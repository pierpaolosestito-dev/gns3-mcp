"""Strict structured output models for project deletion."""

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
_MAX_PROJECT_DELETE_OUTPUT_BYTES = 1024 * 1024


class _ProjectDeleteOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ProjectDeleteText = Annotated[StrictStr, Field(max_length=4_096)]
ProjectDeleteId = Annotated[
    StrictStr,
    Field(pattern=_PROJECT_ID_PATTERN, max_length=36),
]
ProjectDeletePlanSha256 = Annotated[
    StrictStr,
    Field(pattern=_PLAN_SHA256_PATTERN, min_length=64, max_length=64),
]


class ProjectDeletePreviewTargetOutput(_ProjectDeleteOutputModel):
    server: ProjectDeleteText | None
    project_id: ProjectDeleteId
    project_name: ProjectDeleteText
    path: ProjectDeleteText | None
    project_status: ProjectDeleteText | None
    locked: StrictBool | None
    selected_project_before: ProjectDeleteId | None
    selection_will_be_cleared: StrictBool


class ProjectDeleteImpactOutput(_ProjectDeleteOutputModel):
    node_count: Annotated[StrictInt, Field(ge=0, le=1_000_000)] | None
    node_inventory: Literal[
        "observed",
        "unavailable",
        "unknown_closed_project",
        "unknown_project_status",
    ]
    contents: Literal["All project nodes, disks, and files are removed with the project."]

    @model_validator(mode="after")
    def validate_node_inventory_count(self):
        if (self.node_inventory == "observed") != (self.node_count is not None):
            raise ValueError("node_count must match node_inventory evidence")
        return self


class ProjectDeletePreviewOutput(_ProjectDeleteOutputModel):
    status: Literal["blocked", "preview", "confirmation_required", "plan_changed"]
    dry_run: Literal[True]
    target: ProjectDeletePreviewTargetOutput
    impact: ProjectDeleteImpactOutput
    effects: Annotated[list[ProjectDeleteText], Field(min_length=2, max_length=2)]
    caveats: Annotated[list[ProjectDeleteText], Field(min_length=4, max_length=8)]
    plan_sha256: ProjectDeletePlanSha256
    message: ProjectDeleteText
    next_action: ProjectDeleteText


class ProjectDeleteCleanupRecordOutput(_ProjectDeleteOutputModel):
    node_name: Annotated[StrictStr, Field(max_length=128)]
    proxy_id: Annotated[StrictStr, Field(max_length=128)]


class ProjectDeleteCleanupCompleteOutput(_ProjectDeleteOutputModel):
    status: Literal["complete", "partial"]
    proxies_scanned: Annotated[StrictInt, Field(ge=0, le=65)]
    sessions_found: Annotated[StrictInt, Field(ge=0, le=1_040)]
    cleaned: Annotated[list[Annotated[StrictStr, Field(max_length=128)]], Field(max_length=1_040)]
    cleaned_by_proxy: Annotated[
        list[ProjectDeleteCleanupRecordOutput], Field(max_length=1_040)
    ]
    kept: Annotated[list[Annotated[StrictStr, Field(max_length=128)]], Field(max_length=1_040)]
    kept_by_proxy: Annotated[list[ProjectDeleteCleanupRecordOutput], Field(max_length=1_040)]
    busy: Annotated[list[ProjectDeleteCleanupRecordOutput], Field(max_length=1_040)]
    unresolved: Annotated[list[ProjectDeleteCleanupRecordOutput], Field(max_length=1_040)]

    @model_validator(mode="after")
    def validate_cleanup_evidence(self):
        if self.cleaned != [record.node_name for record in self.cleaned_by_proxy]:
            raise ValueError("cleaned names must match per-proxy evidence")
        if self.kept != [record.node_name for record in self.kept_by_proxy]:
            raise ValueError("kept names must match per-proxy evidence")
        accounted_for = (
            len(self.cleaned_by_proxy)
            + len(self.kept_by_proxy)
            + len(self.busy)
            + len(self.unresolved)
        )
        if self.sessions_found != accounted_for:
            raise ValueError("session count must match cleanup evidence")
        if self.sessions_found > self.proxies_scanned * 16:
            raise ValueError("session count exceeds scanned proxy capacity")
        if self.status == "complete" and (self.busy or self.unresolved):
            raise ValueError("complete cleanup cannot contain unresolved sessions")
        if self.status == "partial" and not (self.busy or self.unresolved):
            raise ValueError("partial cleanup requires unresolved session evidence")
        return self


class ProjectDeleteCleanupIncompleteOutput(_ProjectDeleteOutputModel):
    status: Literal["incomplete"]
    reason: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    cleaned: Annotated[list[StrictStr], Field(max_length=0)]
    busy: Annotated[list[StrictStr], Field(max_length=0)]
    unresolved: Annotated[list[StrictStr], Field(max_length=0)]


ProjectDeleteCleanupOutput = Union[
    ProjectDeleteCleanupCompleteOutput,
    ProjectDeleteCleanupIncompleteOutput,
]


class ProjectDeleteErrorContextOutput(_ProjectDeleteOutputModel):
    project_name: ProjectDeleteText | None = None
    project_id: ProjectDeleteText | None = None
    fix_command: ProjectDeleteText | None = None


class ProjectDeleteErrorOutput(_ProjectDeleteOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=4_096)]
    error_code: Annotated[StrictStr, Field(max_length=128)] | None
    details: ProjectDeleteText | None
    suggested_action: ProjectDeleteText | None
    context: ProjectDeleteErrorContextOutput | None
    field: Annotated[StrictStr, Field(max_length=512)] | None
    operation_index: Annotated[StrictInt, Field(ge=0)] | None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=64)]


class ProjectDeleteUnknownOutput(_ProjectDeleteOutputModel):
    status: Literal["unknown"]
    project_id: ProjectDeleteId
    project_name: ProjectDeleteText | None
    delete_request_error: Annotated[StrictStr, Field(max_length=128)] | None
    verification_error: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    message: ProjectDeleteText
    selection_invalidated: Literal[True]


class ProjectDeleteAbsentOutput(_ProjectDeleteOutputModel):
    status: Literal["success", "success_with_warning"]
    project_id: ProjectDeleteId
    project_name: ProjectDeleteText | None
    verification: Literal["project_absent_from_visible_inventory"]
    message: ProjectDeleteText
    ssh_session_cleanup: ProjectDeleteCleanupOutput


class ProjectDeleteFailedPartialOutput(_ProjectDeleteOutputModel):
    status: Literal["failed_or_partial"]
    project_still_visible: Literal[True]
    message: ProjectDeleteText
    error: Annotated[StrictStr, Field(min_length=1, max_length=4_096)]
    error_code: Annotated[StrictStr, Field(max_length=128)] | None
    details: ProjectDeleteText | None
    suggested_action: ProjectDeleteText | None
    context: ProjectDeleteErrorContextOutput | None
    field: Annotated[StrictStr, Field(max_length=512)] | None
    operation_index: Annotated[StrictInt, Field(ge=0)] | None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=64)]


class ProjectDeleteUnverifiedOutput(_ProjectDeleteOutputModel):
    status: Literal["unverified"]
    project_id: ProjectDeleteId
    project_name: ProjectDeleteText | None
    project_still_visible: Literal[True]
    message: ProjectDeleteText


class ProjectDeleteFailedFallbackOutput(_ProjectDeleteOutputModel):
    status: Literal["failed_or_partial"]
    project_still_visible: Literal[True]
    message: ProjectDeleteText
    error: Literal["Project delete request failed"]


class ProjectDeleteInvalidResponseOutput(_ProjectDeleteOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["project_delete_output_invalid"]


ProjectDeleteOutput = Union[
    ProjectDeletePreviewOutput,
    ProjectDeleteErrorOutput,
    ProjectDeleteUnknownOutput,
    ProjectDeleteAbsentOutput,
    ProjectDeleteFailedPartialOutput,
    ProjectDeleteFailedFallbackOutput,
    ProjectDeleteUnverifiedOutput,
    ProjectDeleteInvalidResponseOutput,
]


def structure_project_delete_output(value: str) -> ProjectDeleteOutput:
    """Validate project delete output after its wrapper-level cleanup effects."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_PROJECT_DELETE_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        if not isinstance(payload, dict):
            raise ValueError
        fields = set(payload)
        error_fields = {
            "error",
            "error_code",
            "details",
            "suggested_action",
            "context",
            "field",
            "operation_index",
            "server_version",
            "timestamp",
        }
        if fields == error_fields:
            return ProjectDeleteErrorOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "dry_run",
            "target",
            "impact",
            "effects",
            "caveats",
            "plan_sha256",
            "message",
            "next_action",
        }:
            return ProjectDeletePreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "project_id",
            "project_name",
            "delete_request_error",
            "verification_error",
            "message",
            "selection_invalidated",
        }:
            return ProjectDeleteUnknownOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "project_id",
            "project_name",
            "verification",
            "message",
            "ssh_session_cleanup",
        }:
            return ProjectDeleteAbsentOutput.model_validate(payload, strict=True)
        if fields == error_fields | {"status", "project_still_visible", "message"}:
            return ProjectDeleteFailedPartialOutput.model_validate(payload, strict=True)
        if fields == {"status", "project_still_visible", "message", "error"}:
            return ProjectDeleteFailedFallbackOutput.model_validate(payload, strict=True)
        if fields == {"status", "project_id", "project_name", "project_still_visible", "message"}:
            return ProjectDeleteUnverifiedOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return ProjectDeleteInvalidResponseOutput(
            status="invalid_response",
            failure_category="project_delete_output_invalid",
        )
