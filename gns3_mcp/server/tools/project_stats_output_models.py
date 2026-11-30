"""Strict structured output models for the project_stats MCP tool."""

from __future__ import annotations

import json
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictStr,
    TypeAdapter,
    ValidationError,
    model_serializer,
)

from models import ProjectStats


_PROJECT_ID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
MAX_PROJECT_STATS_PROJECT_ID_LENGTH = 128


class _ProjectStatsOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ProjectStatsProjectId = Annotated[StrictStr, Field(pattern=_PROJECT_ID_PATTERN)]


class ProjectStatsCountsOutput(ProjectStats):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)


class ProjectStatsNotFoundOutput(_ProjectStatsOutputModel):
    status: Literal["not_found"]
    project_id: ProjectStatsProjectId


class ProjectStatsUnavailableOutput(_ProjectStatsOutputModel):
    status: Literal["unavailable"]
    project_id: ProjectStatsProjectId
    project_status: Literal["closed", "unknown", "not_found"]
    counts: None
    reason: Literal[
        "project_closed_native_stats_are_in_memory_only",
        "project_status_not_observed",
        "project_state_changed_or_became_unobservable_during_read",
    ]


class ProjectStatsAvailableOutput(_ProjectStatsOutputModel):
    status: Literal["available"]
    project_id: ProjectStatsProjectId
    project_status: Literal["opened"]
    counts: ProjectStatsCountsOutput
    observation: Literal[
        "project_open_before_and_after_stats_request; not an atomic snapshot"
    ]


class ProjectStatsErrorOutput(_ProjectStatsOutputModel):
    status: Literal["error"]
    project_id: ProjectStatsProjectId
    failure_category: StrictStr = Field(min_length=1, max_length=128)


class ProjectStatsInvalidTargetOutput(_ProjectStatsOutputModel):
    status: Literal["invalid_target"]
    reason: Literal["project_id_must_be_a_canonical_uuid"]


class ProjectStatsInvalidResponseOutput(_ProjectStatsOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["project_stats_output_invalid"]


ProjectStatsOutput = Union[
    ProjectStatsNotFoundOutput,
    ProjectStatsUnavailableOutput,
    ProjectStatsAvailableOutput,
    ProjectStatsErrorOutput,
    ProjectStatsInvalidTargetOutput,
    ProjectStatsInvalidResponseOutput,
]
_PROJECT_STATS_OUTPUT_ADAPTER = TypeAdapter(ProjectStatsOutput)


def structure_project_stats_output(value: str) -> ProjectStatsOutput:
    """Validate the existing JSON text without echoing an invalid target in structured data."""
    try:
        if not isinstance(value, str):
            raise ValueError
        payload = json.loads(value)
        if (
            isinstance(payload, dict)
            and payload.get("status") == "invalid_target"
            and set(payload) == {"status", "project_id", "reason"}
            and isinstance(payload.get("project_id"), str)
            and payload.get("reason") == "project_id_must_be_a_canonical_uuid"
        ):
            return ProjectStatsInvalidTargetOutput(
                status="invalid_target",
                reason="project_id_must_be_a_canonical_uuid",
            )
        return _PROJECT_STATS_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError):
        return ProjectStatsInvalidResponseOutput(
            status="invalid_response",
            failure_category="project_stats_output_invalid",
        )
