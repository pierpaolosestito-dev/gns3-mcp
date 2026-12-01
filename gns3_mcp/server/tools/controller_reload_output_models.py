"""Strict structured results for the global controller reload operation."""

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


MAX_RELOAD_PROJECTS = MAX_CONTROLLER_PROJECTS
_MESSAGE = Annotated[StrictStr, StringConstraints(min_length=1, max_length=512)]
_PROJECT_UUID = Annotated[
    StrictStr,
    StringConstraints(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    ),
]
_PROJECT_NAME = Annotated[StrictStr, StringConstraints(min_length=1, max_length=128)]
_HASH = Annotated[StrictStr, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
CONTROLLER_RELOAD_EFFECTS = [
    "Controller vars and IOU settings are read again from disk; appliance data may be installed or refreshed.",
    "Loaded projects with a missing or empty controller directory may be closed and removed from memory.",
    "Project files discovered on disk may be loaded; auto_open can create compute-side nodes and links.",
    "Projects with auto_start may start nodes asynchronously; this operation does not wait for readiness.",
    "The API cannot enumerate unloaded project files or verify project-directory state before the reload.",
    "GNS3 exposes no ETag or If-Match for reload; project changes can race after the final inventory read.",
]


class _StrictOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ControllerReloadProject(_StrictOutputModel):
    project_id: _PROJECT_UUID
    name: _PROJECT_NAME
    status: Literal["opened", "closed"]
    auto_open: StrictBool
    auto_start: StrictBool


class ControllerReloadPlan(_StrictOutputModel):
    controller: Annotated[StrictStr, StringConstraints(min_length=1, max_length=320)]
    inventory_scope: Literal["currently_loaded_controller_projects"]
    required_identity: Literal["admin_profile_enabled_and_verified_superadmin"]
    required_mutation_policy: Literal["allow"]
    conditional_update: Literal["no_etag_or_if_match; concurrent_changes_can_race_after_final_read"]
    project_count: StrictInt = Field(ge=0, le=MAX_RELOAD_PROJECTS)
    opened_project_count: StrictInt = Field(ge=0, le=MAX_RELOAD_PROJECTS)
    closed_project_count: StrictInt = Field(ge=0, le=MAX_RELOAD_PROJECTS)
    auto_open_project_count: StrictInt = Field(ge=0, le=MAX_RELOAD_PROJECTS)
    auto_start_project_count: StrictInt = Field(ge=0, le=MAX_RELOAD_PROJECTS)
    closed_auto_open_project_count: StrictInt = Field(ge=0, le=MAX_RELOAD_PROJECTS)
    closed_auto_open_auto_start_project_count: StrictInt = Field(
        ge=0, le=MAX_RELOAD_PROJECTS
    )
    projects: list[ControllerReloadProject] = Field(max_length=MAX_RELOAD_PROJECTS)
    unloaded_project_files: Literal["not_enumerable_before_reload"]
    project_directory_state: Literal["not_observable_through_controller_api"]
    effects: list[StrictStr] = Field(min_length=6, max_length=6)
    plan_sha256: _HASH

    @model_validator(mode="after")
    def validate_plan_projection(self) -> "ControllerReloadPlan":
        if self.project_count != len(self.projects):
            raise ValueError("controller reload plan project count does not match its inventory")
        if self.opened_project_count != sum(item.status == "opened" for item in self.projects):
            raise ValueError("controller reload opened project count is inconsistent")
        if self.closed_project_count != self.project_count - self.opened_project_count:
            raise ValueError("controller reload closed project count is inconsistent")
        if self.auto_open_project_count != sum(item.auto_open for item in self.projects):
            raise ValueError("controller reload auto-open count is inconsistent")
        if self.auto_start_project_count != sum(item.auto_start for item in self.projects):
            raise ValueError("controller reload auto-start count is inconsistent")
        if self.closed_auto_open_project_count != sum(
            item.status == "closed" and item.auto_open for item in self.projects
        ):
            raise ValueError("controller reload closed auto-open count is inconsistent")
        if self.closed_auto_open_auto_start_project_count != sum(
            item.status == "closed" and item.auto_open and item.auto_start
            for item in self.projects
        ):
            raise ValueError("controller reload auto-start impact count is inconsistent")
        if self.effects != CONTROLLER_RELOAD_EFFECTS:
            raise ValueError("controller reload effects do not match the supported operation")
        return self


class ControllerReloadInventoryReadback(_StrictOutputModel):
    loaded_project_count: StrictInt = Field(ge=0, le=MAX_RELOAD_PROJECTS)
    opened_project_count: StrictInt = Field(ge=0, le=MAX_RELOAD_PROJECTS)
    closed_project_count: StrictInt = Field(ge=0, le=MAX_RELOAD_PROJECTS)
    auto_open_project_count: StrictInt = Field(ge=0, le=MAX_RELOAD_PROJECTS)
    auto_start_project_count: StrictInt = Field(ge=0, le=MAX_RELOAD_PROJECTS)
    inventory_matches_preview: StrictBool
    new_project_ids: list[_PROJECT_UUID] = Field(max_length=MAX_RELOAD_PROJECTS)
    missing_project_ids: list[_PROJECT_UUID] = Field(max_length=MAX_RELOAD_PROJECTS)
    changed_project_ids: list[_PROJECT_UUID] = Field(max_length=MAX_RELOAD_PROJECTS)


class ControllerReloadOutput(_StrictOutputModel):
    status: Literal[
        "preview",
        "plan_changed",
        "blocked_by_policy",
        "policy_unavailable",
        "admin_profile_disabled",
        "admin_required",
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
    plan: ControllerReloadPlan | None = None
    reload_request_dispatched: StrictBool
    reload_response: Literal[
        "not_attempted", "http_204_acknowledged", "unknown"
    ]
    inventory_readback: Literal["not_attempted", "observed", "unknown"]
    inventory_after: ControllerReloadInventoryReadback | None = None
    operation_error_category: Literal["timeout", "request_error"] | None = None
    readback_error_category: Literal["timeout", "request_error", "inventory_invalid"] | None = None
    causality_established: Literal[False]
    readiness: Literal["not_verified"]
    controller_vars_persistence: Literal["unverified"]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_outcome_projection(self) -> "ControllerReloadOutput":
        if self.status == "controller_acknowledged" and (
            not self.reload_request_dispatched
            or self.reload_response != "http_204_acknowledged"
        ):
            raise ValueError("controller acknowledgement requires the exact HTTP 204 response")
        if self.status == "request_not_sent" and (
            self.reload_request_dispatched or self.reload_response != "not_attempted"
        ):
            raise ValueError("not-sent status cannot report a dispatched reload request")
        if self.status == "uncertain" and (
            not self.reload_request_dispatched or self.reload_response != "unknown"
        ):
            raise ValueError("uncertain reload requires a dispatched request with unknown response")
        if self.inventory_readback == "observed" and self.inventory_after is None:
            raise ValueError("observed project inventory must include its bounded summary")
        if self.inventory_readback != "observed" and self.inventory_after is not None:
            raise ValueError("unobserved project inventory cannot include a summary")
        if self.status in {
            "preview",
            "plan_changed",
            "blocked_by_policy",
            "request_not_sent",
            "controller_acknowledged",
            "uncertain",
        } and self.plan is None:
            raise ValueError("a planned reload outcome must include its preview plan")
        if self.status in {"controller_acknowledged", "uncertain"} and (
            self.inventory_readback == "not_attempted"
        ):
            raise ValueError("a possible reload dispatch requires its single bounded read-back attempt")
        if self.status in {
            "preview",
            "plan_changed",
            "blocked_by_policy",
            "policy_unavailable",
            "admin_profile_disabled",
            "admin_required",
            "preflight_timeout",
            "preflight_failed",
            "inventory_limit_exceeded",
            "invalid_confirmation",
            "request_not_sent",
        } and (
            self.reload_request_dispatched
            or self.reload_response != "not_attempted"
            or self.inventory_readback != "not_attempted"
        ):
            raise ValueError("preflight result cannot report a reload request or read-back")
        if self.causality_established or self.readiness != "not_verified":
            raise ValueError("controller reload output overstates operation evidence")
        if self.controller_vars_persistence != "unverified" or self.automatic_retry:
            raise ValueError("controller reload output overstates persistence or retry behavior")
        return self


def structure_controller_reload_output(result: str) -> ControllerReloadOutput:
    """Validate text output before returning strict MCP structured content."""
    try:
        payload = json.loads(result)
        return ControllerReloadOutput.model_validate(payload, strict=True)
    except (TypeError, ValueError, ValidationError):
        return ControllerReloadOutput(
            status="output_invalid",
            message="The controller reload result did not match its strict output schema.",
            plan=None,
            reload_request_dispatched=False,
            reload_response="not_attempted",
            inventory_readback="not_attempted",
            inventory_after=None,
            operation_error_category=None,
            readback_error_category=None,
            causality_established=False,
            readiness="not_verified",
            controller_vars_persistence="unverified",
            automatic_retry=False,
        )
