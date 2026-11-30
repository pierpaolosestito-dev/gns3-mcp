"""Strict structured output models for standard project creation."""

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
    model_validator,
    model_serializer,
)


_PROJECT_ID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_PLAN_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_MAX_PROJECT_CREATE_OUTPUT_BYTES = 512 * 1024


class _ProjectCreateOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ProjectCreateText = Annotated[StrictStr, Field(max_length=4_096)]
ProjectCreateId = Annotated[
    StrictStr,
    Field(pattern=_PROJECT_ID_PATTERN, max_length=36),
]
ProjectCreatePlanSha256 = Annotated[
    StrictStr,
    Field(pattern=_PLAN_SHA256_PATTERN, min_length=64, max_length=64),
]


class ProjectCreateCurrentSelectionOutput(_ProjectCreateOutputModel):
    project_id: ProjectCreateId | None
    name: ProjectCreateText | None
    status: ProjectCreateText | None


class ProjectCreatePreviewTargetOutput(_ProjectCreateOutputModel):
    server: Annotated[StrictStr, Field(max_length=512)]
    project_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    path: ProjectCreateText | None
    selected_project_before: ProjectCreateCurrentSelectionOutput
    visible_project_count: Annotated[StrictInt, Field(ge=0, le=1_000_000)]
    project_name_available: Literal[True]


class ProjectCreatePreviewOutput(_ProjectCreateOutputModel):
    status: Literal["preview", "confirmation_required", "plan_changed"]
    dry_run: Literal[True]
    target: ProjectCreatePreviewTargetOutput
    effects: Annotated[list[Annotated[StrictStr, Field(max_length=512)]], Field(max_length=8)]
    caveats: Annotated[list[Annotated[StrictStr, Field(max_length=1_024)]], Field(max_length=8)]
    plan_sha256: ProjectCreatePlanSha256
    message: ProjectCreateText
    next_action: ProjectCreateText


class ProjectCreateInfoOutput(_ProjectCreateOutputModel):
    project_id: ProjectCreateId
    name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    status: Literal["opened", "closed"]
    auto_start: StrictBool
    auto_close: StrictBool
    auto_open: StrictBool


class ProjectCreateWarningOutput(_ProjectCreateOutputModel):
    status: Literal["success_with_warning"]
    project: ProjectCreateInfoOutput
    warning: ProjectCreateText


class ProjectCreatePartialOutput(_ProjectCreateOutputModel):
    status: Literal["partial_success"]
    created: Literal[True]
    opened: Literal["closed", "unknown"]
    project_id: ProjectCreateId
    project_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    message: ProjectCreateText
    open_error: Annotated[StrictStr, Field(min_length=1, max_length=4_096)]


class ProjectCreateUnknownOutput(_ProjectCreateOutputModel):
    status: Literal["unknown"]
    created: Literal["unknown"]
    opened: Literal[False]
    message: ProjectCreateText
    project_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    failure_category: Literal[
        "response_parse_error",
        "response_representation_invalid",
        "response_too_large",
        "response_schema_mismatch",
        "resource_identity_invalid",
        "unexpected_success_status",
    ] | None = None
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None = None


class ProjectCreateErrorContextOutput(_ProjectCreateOutputModel):
    project_name: Annotated[StrictStr, Field(max_length=128)] | None = None
    existing_project_id: ProjectCreateText | None = None
    resource_pool_id: ProjectCreateText | None = None
    exception: ProjectCreateText | None = None


class ProjectCreateErrorOutput(_ProjectCreateOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=4_096)]
    error_code: Annotated[StrictStr, Field(max_length=128)] | None
    details: ProjectCreateText | None
    suggested_action: ProjectCreateText | None
    context: ProjectCreateErrorContextOutput | None
    field: Annotated[StrictStr, Field(max_length=512)] | None
    operation_index: Annotated[StrictInt, Field(ge=0)] | None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=64)]


class ProjectCreateInvalidResponseOutput(_ProjectCreateOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["project_create_output_invalid"]


class ProjectCreatePoolInfoOutput(_ProjectCreateOutputModel):
    resource_pool_id: ProjectCreateId
    name: ProjectCreateText


class ProjectCreatePoolBaselineOutput(_ProjectCreateOutputModel):
    project_count: Annotated[StrictInt, Field(ge=0, le=10_000)]
    snapshot_sha256: ProjectCreatePlanSha256


class ProjectCreatePoolMembershipBaselineOutput(_ProjectCreateOutputModel):
    pool_count: Annotated[StrictInt, Field(ge=0, le=64)]
    member_count: Annotated[StrictInt, Field(ge=0, le=10_000)]
    target_pool_member_count: Annotated[StrictInt, Field(ge=0, le=1_000)]
    snapshot_sha256: ProjectCreatePlanSha256


class ProjectCreatePoolPreviewTargetOutput(ProjectCreatePreviewTargetOutput):
    resource_pool: ProjectCreatePoolInfoOutput
    project_inventory_baseline: ProjectCreatePoolBaselineOutput
    pool_membership_baseline: ProjectCreatePoolMembershipBaselineOutput


class ProjectCreatePoolPreviewOutput(_ProjectCreateOutputModel):
    status: Literal["preview", "confirmation_required", "plan_changed"]
    dry_run: Literal[True]
    target: ProjectCreatePoolPreviewTargetOutput
    effects: Annotated[list[Annotated[StrictStr, Field(max_length=512)]], Field(max_length=8)]
    caveats: Annotated[list[Annotated[StrictStr, Field(max_length=1_024)]], Field(max_length=8)]
    plan_sha256: ProjectCreatePlanSha256
    message: ProjectCreateText
    next_action: ProjectCreateText
    required_gns3_privileges: list[
        Literal["Project.Allocate", "Pool.Modify"]
    ] = Field(min_length=2, max_length=2)

    @field_validator("required_gns3_privileges")
    @classmethod
    def require_exact_privileges(
        cls, value: list[str]
    ) -> list[str]:
        if value != ["Project.Allocate", "Pool.Modify"]:
            raise ValueError("unexpected project-pool privilege declaration")
        return value


class ProjectCreatePoolReadbackProjectOutput(_ProjectCreateOutputModel):
    project_id: ProjectCreateId
    name: ProjectCreateText
    status: Literal["opened", "closed", "unknown"]


class ProjectCreatePoolReadbackOutput(_ProjectCreateOutputModel):
    complete: Literal[True]
    project_present: StrictBool
    project: ProjectCreatePoolReadbackProjectOutput | None
    pool_present: StrictBool
    pool: ProjectCreatePoolInfoOutput | None
    project_membership_pool_ids: Annotated[
        list[ProjectCreateId], Field(max_length=64)
    ]
    membership_snapshot_sha256: ProjectCreatePlanSha256

    @model_validator(mode="after")
    def correlate_presence(self):
        if self.project_present != (self.project is not None):
            raise ValueError("project presence does not match read-back")
        if self.pool_present != (self.pool is not None):
            raise ValueError("pool presence does not match read-back")
        return self


class ProjectCreatePoolPreMembershipReadbackOutput(_ProjectCreateOutputModel):
    project: ProjectCreatePoolReadbackProjectOutput | None
    pre_membership_state_verified: Literal[False]


class ProjectCreatePoolExistingMembershipReadbackOutput(_ProjectCreateOutputModel):
    project: ProjectCreatePoolReadbackProjectOutput
    project_membership_pool_ids: Annotated[
        list[ProjectCreateId], Field(min_length=1, max_length=64)
    ]


ProjectCreatePoolReadback = Union[
    ProjectCreatePoolReadbackOutput,
    ProjectCreatePoolPreMembershipReadbackOutput,
    ProjectCreatePoolExistingMembershipReadbackOutput,
]


class ProjectCreatePoolResultOutput(_ProjectCreateOutputModel):
    status: Literal["partial_success", "uncertain", "success", "success_with_warning"]
    operation: Literal["project.create_in_pool_and_open"]
    created: Literal[True]
    project_id: ProjectCreateId
    project_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    resource_pool: ProjectCreatePoolInfoOutput
    pool_membership_verified: StrictBool
    opened: StrictBool | Literal["closed", "unknown"]
    readback: ProjectCreatePoolReadback | None
    message: ProjectCreateText
    recovery_action: ProjectCreateText | None
    phase_error: ProjectCreateText | None = None
    open_error: ProjectCreateText | None = None

    @model_validator(mode="after")
    def correlate_outcome(self):
        if self.status == "success" and not (
            self.pool_membership_verified and self.opened is True
        ):
            raise ValueError("success requires verified membership and open state")
        if self.status == "success_with_warning" and not (
            self.pool_membership_verified
            and self.opened is True
            and (self.phase_error is not None or self.open_error is not None)
        ):
            raise ValueError("warning outcome requires a verified side effect and phase error")
        if self.status == "uncertain" and (
            self.pool_membership_verified or self.readback is not None
        ):
            raise ValueError("uncertain pool result must not claim verified membership")
        return self


class ProjectCreatePoolDispatchUncertainOutput(_ProjectCreateOutputModel):
    status: Literal["uncertain"]
    operation: Literal["project.create_in_pool"]
    created: Literal["unknown"]
    pool_membership_attempted: Literal[False]
    project_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    resource_pool: ProjectCreatePoolInfoOutput
    message: ProjectCreateText
    error: ProjectCreateText


class ProjectCreatePoolInvalidUuidOutput(_ProjectCreateOutputModel):
    status: Literal["uncertain"]
    operation: Literal["project.create_in_pool"]
    created: Literal["unknown"]
    pool_membership_attempted: Literal[False]
    project_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    resource_pool: ProjectCreatePoolInfoOutput
    message: ProjectCreateText


class ProjectCreatePoolExistingUuidOutput(_ProjectCreateOutputModel):
    status: Literal["uncertain"]
    operation: Literal["project.create_in_pool"]
    created: Literal["unknown"]
    project_id: ProjectCreateId
    project_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    pool_membership_attempted: Literal[False]
    message: ProjectCreateText


ProjectCreatePoolOutput = Union[
    ProjectCreatePoolPreviewOutput,
    ProjectCreatePoolResultOutput,
    ProjectCreatePoolDispatchUncertainOutput,
    ProjectCreatePoolInvalidUuidOutput,
    ProjectCreatePoolExistingUuidOutput,
    ProjectCreateErrorOutput,
    ProjectCreateInvalidResponseOutput,
]


ProjectCreateOutput = Union[
    ProjectCreatePreviewOutput,
    ProjectCreateInfoOutput,
    ProjectCreateWarningOutput,
    ProjectCreatePartialOutput,
    ProjectCreateUnknownOutput,
    ProjectCreatePoolPreviewOutput,
    ProjectCreatePoolResultOutput,
    ProjectCreatePoolDispatchUncertainOutput,
    ProjectCreatePoolInvalidUuidOutput,
    ProjectCreatePoolExistingUuidOutput,
    ProjectCreateErrorOutput,
    ProjectCreateInvalidResponseOutput,
]
def structure_project_create_output(value: str) -> ProjectCreateOutput:
    """Validate only the standard create branch; pool creation has its own result contract."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_PROJECT_CREATE_OUTPUT_BYTES:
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
            return ProjectCreateErrorOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "dry_run",
            "target",
            "effects",
            "caveats",
            "plan_sha256",
            "message",
            "next_action",
        }:
            return ProjectCreatePreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "project_id",
            "name",
            "status",
            "auto_start",
            "auto_close",
            "auto_open",
        }:
            return ProjectCreateInfoOutput.model_validate(payload, strict=True)
        if fields == {"status", "project", "warning"}:
            return ProjectCreateWarningOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "created",
            "opened",
            "project_id",
            "project_name",
            "message",
            "open_error",
        }:
            return ProjectCreatePartialOutput.model_validate(payload, strict=True)
        unknown_fields = {"status", "created", "opened", "message", "project_name"}
        if fields in {
            unknown_fields,
            unknown_fields | {"failure_category"},
            unknown_fields | {"failure_category", "http_status"},
        }:
            return ProjectCreateUnknownOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return ProjectCreateInvalidResponseOutput(
            status="invalid_response",
            failure_category="project_create_output_invalid",
        )


def structure_project_create_pool_output(value: str) -> ProjectCreatePoolOutput:
    """Validate the distinct non-atomic project-in-pool create branch."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_PROJECT_CREATE_OUTPUT_BYTES:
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
            return ProjectCreateErrorOutput.model_validate(payload, strict=True)
        pool_preview_fields = {
            "status",
            "dry_run",
            "target",
            "effects",
            "caveats",
            "plan_sha256",
            "message",
            "next_action",
            "required_gns3_privileges",
        }
        if fields == pool_preview_fields:
            return ProjectCreatePoolPreviewOutput.model_validate(payload, strict=True)
        result_fields = {
            "status",
            "operation",
            "created",
            "project_id",
            "project_name",
            "resource_pool",
            "pool_membership_verified",
            "opened",
            "readback",
            "message",
            "recovery_action",
        }
        optional_result_fields = {"phase_error", "open_error"}
        if result_fields <= fields and fields <= result_fields | optional_result_fields:
            return ProjectCreatePoolResultOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "operation",
            "created",
            "pool_membership_attempted",
            "project_name",
            "resource_pool",
            "message",
            "error",
        }:
            return ProjectCreatePoolDispatchUncertainOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "operation",
            "created",
            "pool_membership_attempted",
            "project_name",
            "resource_pool",
            "message",
        }:
            return ProjectCreatePoolInvalidUuidOutput.model_validate(payload, strict=True)
        if fields == {
            "status",
            "operation",
            "created",
            "project_id",
            "project_name",
            "pool_membership_attempted",
            "message",
        }:
            return ProjectCreatePoolExistingUuidOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return ProjectCreateInvalidResponseOutput(
            status="invalid_response",
            failure_category="project_create_output_invalid",
        )
