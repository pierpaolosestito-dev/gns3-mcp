"""Strict structured output models for project open/close actions."""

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
    TypeAdapter,
    ValidationError,
    model_serializer,
)


_PROJECT_ID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_MAX_PROJECT_LIFECYCLE_OUTPUT_BYTES = 256 * 1024


class _ProjectLifecycleOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ProjectLifecycleProjectId = Annotated[
    StrictStr,
    Field(pattern=_PROJECT_ID_PATTERN, max_length=36),
]
ProjectLifecycleText = Annotated[StrictStr, Field(max_length=4_096)]


class ProjectOpenOutput(_ProjectLifecycleOutputModel):
    project_id: ProjectLifecycleProjectId
    name: ProjectLifecycleText
    status: Literal["opened", "closed"]
    auto_start: StrictBool
    auto_close: StrictBool
    auto_open: StrictBool


class ProjectOpenUncertainOutput(_ProjectLifecycleOutputModel):
    status: Literal["uncertain"]
    operation: Literal["project.open"]
    project_id: ProjectLifecycleProjectId
    failure_category: Literal[
        "response_parse_error",
        "response_representation_invalid",
        "response_too_large",
        "response_schema_mismatch",
        "resource_identity_invalid",
        "response_identity_mismatch",
        "unexpected_success_status",
    ]
    message: ProjectLifecycleText
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None = None


class ProjectCloseOutput(_ProjectLifecycleOutputModel):
    message: Literal["Project closed successfully"]
    project_id: ProjectLifecycleProjectId
    project_name: ProjectLifecycleText


class ProjectLifecycleErrorContext(_ProjectLifecycleOutputModel):
    project_id: ProjectLifecycleText | None = None
    project_name: ProjectLifecycleText | None = None
    exception: ProjectLifecycleText | None = None


class ProjectLifecycleErrorOutput(_ProjectLifecycleOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=4_096)]
    error_code: ProjectLifecycleText | None
    details: ProjectLifecycleText | None
    suggested_action: ProjectLifecycleText | None
    context: ProjectLifecycleErrorContext | None
    field: ProjectLifecycleText | None
    operation_index: Annotated[StrictInt, Field(ge=0)] | None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=64)]


class ProjectLifecycleInvalidResponseOutput(_ProjectLifecycleOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["project_lifecycle_output_invalid"]


ProjectLifecycleOutput = Union[
    ProjectOpenOutput,
    ProjectOpenUncertainOutput,
    ProjectCloseOutput,
    ProjectLifecycleErrorOutput,
    ProjectLifecycleInvalidResponseOutput,
]
_PROJECT_LIFECYCLE_OUTPUT_ADAPTER = TypeAdapter(ProjectLifecycleOutput)


def structure_project_lifecycle_output(action: str, value: str) -> ProjectLifecycleOutput:
    """Validate open/close JSON without changing the legacy result text."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_PROJECT_LIFECYCLE_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        if not isinstance(payload, dict):
            raise ValueError
        if action == "open":
            uncertain_fields = {
                "status",
                "operation",
                "project_id",
                "failure_category",
                "message",
            }
            if set(payload) in {
                uncertain_fields,
                uncertain_fields | {"http_status"},
            }:
                return ProjectOpenUncertainOutput.model_validate(payload, strict=True)
            expected_fields = {
                "project_id",
                "name",
                "status",
                "auto_start",
                "auto_close",
                "auto_open",
            }
            if set(payload) == expected_fields:
                return ProjectOpenOutput.model_validate(payload, strict=True)
        elif action == "close":
            if set(payload) == {"message", "project_id", "project_name"}:
                return ProjectCloseOutput.model_validate(payload, strict=True)
        if set(payload) == {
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
            return ProjectLifecycleErrorOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return ProjectLifecycleInvalidResponseOutput(
            status="invalid_response",
            failure_category="project_lifecycle_output_invalid",
        )
