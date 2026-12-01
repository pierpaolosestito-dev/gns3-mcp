"""Strict structured results for the global controller shutdown operation."""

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
    StringConstraints,
    ValidationError,
    model_validator,
)
from tools.controller_project_inventory import MAX_CONTROLLER_PROJECTS


MAX_SHUTDOWN_PROJECTS = MAX_CONTROLLER_PROJECTS
_MESSAGE = Annotated[StrictStr, StringConstraints(min_length=1, max_length=512)]
_PROJECT_UUID = Annotated[
    StrictStr,
    StringConstraints(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    ),
]
_PROJECT_NAME = Annotated[StrictStr, StringConstraints(min_length=1, max_length=128)]
_CONTROLLER_VERSION = Annotated[StrictStr, StringConstraints(min_length=1, max_length=128)]
_HASH = Annotated[StrictStr, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
CONTROLLER_SHUTDOWN_EFFECTS = [
    "Preflight requires Server.local=true; GNS3 checks it again and rejects false with HTTP 403.",
    "The route attempts Project.close() for every project registered in Controller.projects.",
    "Closed or loading projects can be skipped; open projects attempt to stop non-always-running nodes.",
    "Project close contacts associated computes and may clean unused pictures and Web Wireshark resources.",
    "Project close also attempts to remove the project GNS3 Copilot agent.",
    (
        "Project close tasks run in parallel without an upstream timeout; the client timeout may expire "
        "while they continue."
    ),
    "Per-project close failures are logged and shutdown continues toward SIGTERM.",
    "SIGTERM is sent before the route returns; a lost response does not prove that shutdown did not occur.",
    "HTTP 204 acknowledges the route response but does not prove every project closed or the process exited.",
    "The inventory covers Controller.projects at preview time, not project files outside that registration.",
    "GNS3 provides no ETag or If-Match here; project or local-setting changes can race after final preflight.",
]


class _StrictOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ControllerShutdownProject(_StrictOutputModel):
    project_id: _PROJECT_UUID
    name: _PROJECT_NAME
    status: Literal["opened", "closed"]
    auto_open: StrictBool
    auto_start: StrictBool


class ControllerShutdownPlan(_StrictOutputModel):
    controller: Annotated[StrictStr, StringConstraints(min_length=1, max_length=320)]
    controller_version: _CONTROLLER_VERSION
    server_local: Literal[True]
    inventory_scope: Literal["controller_projects_at_preview_time"]
    required_identity: Literal["admin_profile_enabled_and_verified_superadmin"]
    required_mutation_policy: Literal["allow"]
    conditional_update: Literal[
        "no_etag_or_if_match; project_or_local_changes_can_race_after_final_preflight"
    ]
    project_count: StrictInt = Field(ge=0, le=MAX_SHUTDOWN_PROJECTS)
    opened_project_count: StrictInt = Field(ge=0, le=MAX_SHUTDOWN_PROJECTS)
    closed_project_count: StrictInt = Field(ge=0, le=MAX_SHUTDOWN_PROJECTS)
    projects: list[ControllerShutdownProject] = Field(max_length=MAX_SHUTDOWN_PROJECTS)
    unloaded_project_files: Literal["not_enumerated"]
    effects: list[StrictStr] = Field(min_length=11, max_length=11)
    plan_sha256: _HASH

    @model_validator(mode="after")
    def validate_plan_projection(self) -> "ControllerShutdownPlan":
        if self.project_count != len(self.projects):
            raise ValueError("controller shutdown project count does not match its inventory")
        if self.opened_project_count != sum(item.status == "opened" for item in self.projects):
            raise ValueError("controller shutdown opened project count is inconsistent")
        if self.closed_project_count != self.project_count - self.opened_project_count:
            raise ValueError("controller shutdown closed project count is inconsistent")
        if self.effects != CONTROLLER_SHUTDOWN_EFFECTS:
            raise ValueError("controller shutdown effects do not match the supported operation")
        return self


class ControllerShutdownOutput(_StrictOutputModel):
    status: Literal[
        "preview",
        "plan_changed",
        "blocked_by_policy",
        "policy_unavailable",
        "admin_profile_disabled",
        "admin_required",
        "local_server_required",
        "preflight_timeout",
        "preflight_failed",
        "inventory_limit_exceeded",
        "invalid_confirmation",
        "request_not_sent",
        "controller_acknowledged",
        "uncertain",
        "output_limit_exceeded",
        "output_invalid",
    ]
    message: _MESSAGE
    plan: ControllerShutdownPlan | None = None
    shutdown_request_dispatched: StrictBool
    shutdown_response: Literal["not_attempted", "http_204_acknowledged", "unknown"]
    project_close_completion: Literal["not_attempted", "not_verified"]
    process_termination: Literal["not_attempted", "not_verified"]
    operation_error_category: Literal["timeout", "request_error"] | None = None
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_outcome_projection(self) -> "ControllerShutdownOutput":
        if self.status == "controller_acknowledged" and (
            not self.shutdown_request_dispatched
            or self.shutdown_response != "http_204_acknowledged"
            or self.project_close_completion != "not_verified"
            or self.process_termination != "not_verified"
        ):
            raise ValueError("controller acknowledgement must not overstate global shutdown effects")
        if self.status == "request_not_sent" and (
            self.shutdown_request_dispatched or self.shutdown_response != "not_attempted"
        ):
            raise ValueError("not-sent status cannot report a dispatched shutdown request")
        if self.status == "uncertain" and (
            not self.shutdown_request_dispatched
            or self.shutdown_response != "unknown"
            or self.project_close_completion != "not_verified"
            or self.process_termination != "not_verified"
        ):
            raise ValueError("uncertain shutdown requires a possible dispatch and unknown effects")
        if self.status in {
            "preview",
            "plan_changed",
            "blocked_by_policy",
            "request_not_sent",
            "controller_acknowledged",
            "uncertain",
        } and self.plan is None:
            raise ValueError("a planned shutdown outcome must include its preview plan")
        if self.status in {
            "preview",
            "plan_changed",
            "blocked_by_policy",
            "policy_unavailable",
            "admin_profile_disabled",
            "admin_required",
            "local_server_required",
            "preflight_timeout",
            "preflight_failed",
            "inventory_limit_exceeded",
            "invalid_confirmation",
            "request_not_sent",
        } and (
            self.shutdown_request_dispatched
            or self.shutdown_response != "not_attempted"
            or self.project_close_completion != "not_attempted"
            or self.process_termination != "not_attempted"
        ):
            raise ValueError("preflight results cannot report shutdown side effects")
        if self.causality_established or self.automatic_retry:
            raise ValueError("controller shutdown output overstates causality or retry behavior")
        return self


def structure_controller_shutdown_output(result: str) -> ControllerShutdownOutput:
    """Validate text output before returning strict MCP structured content."""
    try:
        payload = json.loads(result)
        return ControllerShutdownOutput.model_validate(payload, strict=True)
    except (TypeError, ValueError, ValidationError):
        return ControllerShutdownOutput(
            status="output_invalid",
            message="The controller shutdown result did not match its strict output schema.",
            plan=None,
            shutdown_request_dispatched=False,
            shutdown_response="not_attempted",
            project_close_completion="not_attempted",
            process_termination="not_attempted",
            operation_error_category=None,
            causality_established=False,
            automatic_retry=False,
        )
