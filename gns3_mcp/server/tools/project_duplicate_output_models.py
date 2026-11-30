"""Strict structured output models for native project duplication."""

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
_MAX_PROJECT_DUPLICATE_OUTPUT_BYTES = 1024 * 1024
_MAX_CANDIDATE_PROJECTS = 10_000


class _ProjectDuplicateOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ProjectDuplicateText = Annotated[StrictStr, Field(max_length=4_096)]
ProjectDuplicateName = Annotated[StrictStr, Field(min_length=1, max_length=128)]
ProjectDuplicateId = Annotated[
    StrictStr,
    Field(pattern=_PROJECT_ID_PATTERN, min_length=36, max_length=36),
]
ProjectDuplicatePlanSha256 = Annotated[
    StrictStr,
    Field(pattern=_PLAN_SHA256_PATTERN, min_length=64, max_length=64),
]
ProjectDuplicateErrorType = Annotated[StrictStr, Field(min_length=1, max_length=128)]


class ProjectDuplicateBlockedOutput(_ProjectDuplicateOutputModel):
    status: Literal["blocked"]
    operation: Literal["project.duplicate"]
    reason: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    created: Literal[False]
    message: ProjectDuplicateText


class ProjectDuplicatePolicyBlockedOutput(_ProjectDuplicateOutputModel):
    status: Literal["blocked"]
    operation: Literal["project.duplicate"]
    reason: Literal["mutation_policy_read_only"]
    created: Literal[False]
    message: ProjectDuplicateText
    retry_safe: Literal[True]


class ProjectDuplicateSourceOutput(_ProjectDuplicateOutputModel):
    project_id: ProjectDuplicateId
    name: ProjectDuplicateText
    status: Literal["opened"]


class ProjectDuplicateDestinationOutput(_ProjectDuplicateOutputModel):
    requested_name: ProjectDuplicateName
    name_available_in_visible_inventory: Literal[True]
    reset_mac_addresses: StrictBool


class ProjectDuplicateInventoryOutput(_ProjectDuplicateOutputModel):
    node_count: Annotated[StrictInt, Field(ge=0, le=2_000)]
    link_count: Annotated[StrictInt, Field(ge=0, le=10_000)]
    drawing_count: Annotated[StrictInt, Field(ge=0, le=5_000)]
    snapshot_count: Annotated[StrictInt, Field(ge=0, le=500)]
    readme_present: StrictBool
    emulated_nodes_stopped: Annotated[StrictInt, Field(ge=0, le=2_000)]
    always_running_nodes: Annotated[StrictInt, Field(ge=0, le=2_000)]

    @model_validator(mode="after")
    def validate_node_counts(self):
        if self.node_count != self.emulated_nodes_stopped + self.always_running_nodes:
            raise ValueError("node count must match the categorized runtime inventory")
        return self


ProjectDuplicatePrivilege = Literal[
    "Project.Audit",
    "Project.Allocate",
    "Node.Audit",
    "Link.Audit",
    "Drawing.Audit",
    "Snapshot.Audit",
]
ProjectDuplicateEffect = Literal[
    "GNS3 creates one project through its native duplicate route and regenerates project/topology IDs.",
    "MCP project selection is unchanged; this action does not open or select the duplicate.",
    "GNS3 preserves the source resource-pool memberships when duplicating it.",
]
ProjectDuplicateLimit = Literal[
    "Base images are not duplicated; image references remain external dependencies.",
    "Project file bytes outside the README are not part of the confirmation fingerprint.",
    "The name check is not an atomic reservation; GNS3 may rename a concurrent collision.",
    "Read-back verifies project identity/status, not every copied file byte or remote-compute asset.",
    "GNS3 may use a local fast copy or an export/import fallback depending on compute placement.",
]


class ProjectDuplicatePreviewOutput(_ProjectDuplicateOutputModel):
    status: Literal["preview", "confirmation_required", "plan_changed"]
    operation: Literal["project.duplicate"]
    source_project: ProjectDuplicateSourceOutput
    destination: ProjectDuplicateDestinationOutput
    inventory: ProjectDuplicateInventoryOutput
    required_privileges: Annotated[list[ProjectDuplicatePrivilege], Field(min_length=6, max_length=6)]
    privilege_notes: Annotated[
        list[Literal[
            "Project.Allocate must be granted at /projects or on a resource pool containing the source project."
        ]],
        Field(min_length=1, max_length=1),
    ]
    confirmation_required: Literal[True]
    plan_sha256: ProjectDuplicatePlanSha256
    effects: Annotated[list[ProjectDuplicateEffect], Field(min_length=3, max_length=3)]
    limits: Annotated[list[ProjectDuplicateLimit], Field(min_length=5, max_length=5)]
    message: ProjectDuplicateText
    next_action: ProjectDuplicateText

    @model_validator(mode="after")
    def validate_static_evidence_order(self):
        if self.required_privileges != [
            "Project.Audit",
            "Project.Allocate",
            "Node.Audit",
            "Link.Audit",
            "Drawing.Audit",
            "Snapshot.Audit",
        ]:
            raise ValueError("required privilege evidence does not match the duplicate plan")
        if self.effects != [
            "GNS3 creates one project through its native duplicate route and regenerates project/topology IDs.",
            "MCP project selection is unchanged; this action does not open or select the duplicate.",
            "GNS3 preserves the source resource-pool memberships when duplicating it.",
        ]:
            raise ValueError("duplicate effects do not match the plan")
        if self.limits != [
            "Base images are not duplicated; image references remain external dependencies.",
            "Project file bytes outside the README are not part of the confirmation fingerprint.",
            "The name check is not an atomic reservation; GNS3 may rename a concurrent collision.",
            "Read-back verifies project identity/status, not every copied file byte or remote-compute asset.",
            "GNS3 may use a local fast copy or an export/import fallback depending on compute placement.",
        ]:
            raise ValueError("duplicate limits do not match the plan")
        return self


class ProjectDuplicateReadbackFailureOutput(_ProjectDuplicateOutputModel):
    status: Literal["partial_or_uncertain"]
    operation: Literal["project.duplicate"]
    source_project_id: ProjectDuplicateId
    requested_name: ProjectDuplicateName
    returned_project_id: ProjectDuplicateId | None
    request_error_type: ProjectDuplicateErrorType | None
    verification_error_type: ProjectDuplicateErrorType
    message: ProjectDuplicateText
    retry_safe: Literal[False]

    @model_validator(mode="after")
    def validate_distinct_target(self):
        if self.returned_project_id == self.source_project_id:
            raise ValueError("returned project must differ from its source")
        return self


class ProjectDuplicateNoIdOutput(_ProjectDuplicateOutputModel):
    status: Literal["unknown", "partial_or_uncertain"]
    operation: Literal["project.duplicate"]
    source_project_id: ProjectDuplicateId
    requested_name: ProjectDuplicateName
    candidate_project_ids: Annotated[list[ProjectDuplicateId], Field(max_length=_MAX_CANDIDATE_PROJECTS)]
    request_error_type: ProjectDuplicateErrorType | None
    message: ProjectDuplicateText
    retry_safe: Literal[False]

    @model_validator(mode="after")
    def validate_candidate_evidence(self):
        if len(set(self.candidate_project_ids)) != len(self.candidate_project_ids):
            raise ValueError("candidate project IDs must be unique")
        if self.source_project_id in self.candidate_project_ids:
            raise ValueError("source project cannot be a duplicate candidate")
        uncertain = bool(self.candidate_project_ids) or self.request_error_type is not None
        if (self.status == "partial_or_uncertain") != uncertain:
            raise ValueError("status must match candidate and request-error evidence")
        return self


class ProjectDuplicateIdNotVisibleOutput(_ProjectDuplicateOutputModel):
    status: Literal["partial_or_uncertain"]
    operation: Literal["project.duplicate"]
    source_project_id: ProjectDuplicateId
    returned_project_id: ProjectDuplicateId
    requested_name: ProjectDuplicateName
    request_error_type: ProjectDuplicateErrorType | None
    message: ProjectDuplicateText
    retry_safe: Literal[False]

    @model_validator(mode="after")
    def validate_distinct_target(self):
        if self.returned_project_id == self.source_project_id:
            raise ValueError("returned project must differ from its source")
        return self


class ProjectDuplicateNameMismatchOutput(_ProjectDuplicateOutputModel):
    status: Literal["partial_or_uncertain"]
    operation: Literal["project.duplicate"]
    source_project_id: ProjectDuplicateId
    project_id: ProjectDuplicateId
    requested_name: ProjectDuplicateName
    actual_name: ProjectDuplicateText
    project_status: Annotated[StrictStr, Field(max_length=128)]
    message: ProjectDuplicateText
    retry_safe: Literal[False]

    @model_validator(mode="after")
    def validate_distinct_target(self):
        if self.project_id == self.source_project_id:
            raise ValueError("duplicate project must differ from its source")
        return self


class ProjectDuplicateVerifiedProjectOutput(_ProjectDuplicateOutputModel):
    project_id: ProjectDuplicateId
    name: ProjectDuplicateText
    status: Annotated[StrictStr, Field(max_length=128)]


class ProjectDuplicateSuccessOutput(_ProjectDuplicateOutputModel):
    status: Literal["success", "success_with_warning"]
    operation: Literal["project.duplicate"]
    source_project_id: ProjectDuplicateId
    project: ProjectDuplicateVerifiedProjectOutput
    verification: Literal["project_id_name_and_status_read_back"]
    content_verification: Literal["not_available_for_all_project_files"]
    mcp_selection_changed: Literal[False]
    warning: ProjectDuplicateText | None
    message: ProjectDuplicateText
    retry_safe: Literal[False]

    @model_validator(mode="after")
    def validate_success_evidence(self):
        if self.project.project_id == self.source_project_id:
            raise ValueError("duplicate project must differ from its source")
        if self.status == "success":
            if self.warning is not None or self.project.status != "closed":
                raise ValueError("success requires a closed duplicate and no warning")
        elif self.warning is None:
            raise ValueError("success_with_warning requires warning evidence")
        return self


class ProjectDuplicateInvalidResponseOutput(_ProjectDuplicateOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["project_duplicate_output_invalid"]


ProjectDuplicateOutput = Union[
    ProjectDuplicateBlockedOutput,
    ProjectDuplicatePolicyBlockedOutput,
    ProjectDuplicatePreviewOutput,
    ProjectDuplicateReadbackFailureOutput,
    ProjectDuplicateNoIdOutput,
    ProjectDuplicateIdNotVisibleOutput,
    ProjectDuplicateNameMismatchOutput,
    ProjectDuplicateSuccessOutput,
    ProjectDuplicateInvalidResponseOutput,
]


def structure_project_duplicate_output(value: str) -> ProjectDuplicateOutput:
    """Validate every native duplicate result shape without reflecting invalid payloads."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_PROJECT_DUPLICATE_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        if not isinstance(payload, dict):
            raise ValueError
        fields = set(payload)
        blocked_fields = {"status", "operation", "reason", "created", "message"}
        if fields == blocked_fields:
            return ProjectDuplicateBlockedOutput.model_validate(payload, strict=True)
        if fields == blocked_fields | {"retry_safe"}:
            return ProjectDuplicatePolicyBlockedOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "operation",
            "source_project",
            "destination",
            "inventory",
            "required_privileges",
            "privilege_notes",
            "confirmation_required",
            "plan_sha256",
            "effects",
            "limits",
            "message",
            "next_action",
        }:
            return ProjectDuplicatePreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "operation",
            "source_project_id",
            "requested_name",
            "returned_project_id",
            "request_error_type",
            "verification_error_type",
            "message",
            "retry_safe",
        }:
            return ProjectDuplicateReadbackFailureOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "operation",
            "source_project_id",
            "requested_name",
            "candidate_project_ids",
            "request_error_type",
            "message",
            "retry_safe",
        }:
            return ProjectDuplicateNoIdOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "operation",
            "source_project_id",
            "returned_project_id",
            "requested_name",
            "request_error_type",
            "message",
            "retry_safe",
        }:
            return ProjectDuplicateIdNotVisibleOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "operation",
            "source_project_id",
            "project_id",
            "requested_name",
            "actual_name",
            "project_status",
            "message",
            "retry_safe",
        }:
            return ProjectDuplicateNameMismatchOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "operation",
            "source_project_id",
            "project",
            "verification",
            "content_verification",
            "mcp_selection_changed",
            "warning",
            "message",
            "retry_safe",
        }:
            return ProjectDuplicateSuccessOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return ProjectDuplicateInvalidResponseOutput(
            status="invalid_response",
            failure_category="project_duplicate_output_invalid",
        )
