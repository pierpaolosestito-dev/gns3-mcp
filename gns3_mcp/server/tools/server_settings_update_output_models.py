"""Strict structured results for controller-settings update planning and reconciliation."""

from __future__ import annotations

import hashlib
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


_THEME = Literal[
    "Classic",
    "Affinity-square-blue",
    "Affinity-square-red",
    "Affinity-square-gray",
    "Affinity-circle-blue",
    "Affinity-circle-red",
    "Affinity-circle-gray",
]
_MESSAGE = Annotated[StrictStr, StringConstraints(min_length=1, max_length=512)]
_CONTROLLER = Annotated[StrictStr, StringConstraints(min_length=1, max_length=320)]
_HASH = Annotated[StrictStr, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
_EGRESS_WARNING = "Server.report_errors=true enables outbound crash reports to the GNS3 team."
_CONFIG_PRECEDENCE = "GNS3 may reject a field defined by a higher-priority configuration file."
_CONDITIONALITY = "GNS3 exposes no ETag or If-Match; another writer can race after the final read."
_EFFECTS = [
    "The snapshot reflects running configuration and may include command-line overrides.",
    "Only the selected Server fields are sent; omitted fields remain unchanged.",
    "GNS3 persists the supplied options and reloads its running configuration.",
]
_PREVIEW_STATUSES = {
    "preview",
    "no_change",
    "plan_changed",
    "blocked_by_policy",
    "policy_unavailable",
    "admin_profile_disabled",
    "admin_required",
    "preflight_timeout",
    "preflight_failed",
}
_FAILURE_STATUSES = {
    "invalid_confirmation",
    "invalid_settings_patch",
    "output_limit_exceeded",
    "output_invalid",
}


class _StrictOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ServerSettingsValues(_StrictOutputModel):
    default_symbol_theme: _THEME
    report_errors: StrictBool
    auto_discover_images: StrictBool
    image_sync_interval: StrictInt = Field(ge=10)


class ServerSettingsPatchValues(_StrictOutputModel):
    default_symbol_theme: _THEME | None = None
    report_errors: StrictBool | None = None
    auto_discover_images: StrictBool | None = None
    image_sync_interval: StrictInt | None = Field(default=None, ge=10)

    @model_validator(mode="after")
    def require_nonempty_nonnull_patch(self) -> "ServerSettingsPatchValues":
        patch = self.model_dump(mode="json", exclude_unset=True)
        if not patch or any(value is None for value in patch.values()):
            raise ValueError("settings patch must be non-empty and cannot contain null")
        return self


class ServerSettingsUpdatePlan(_StrictOutputModel):
    controller: _CONTROLLER
    settings_before: ServerSettingsValues
    settings_patch: ServerSettingsPatchValues
    settings_after: ServerSettingsValues
    no_change: StrictBool
    snapshot_source: Literal["running_configuration_may_include_command_line_overrides"]
    required_identity: Literal["verified GNS3 superadmin with the admin profile enabled"]
    required_mutation_policy: Literal["allow"]
    upstream_privilege: Literal["Server.Modify"]
    restart_required_expected: list[StrictStr] = Field(max_length=0)
    warnings: list[Literal[_EGRESS_WARNING]] = Field(max_length=1)
    configuration_precedence: Literal[_CONFIG_PRECEDENCE]
    conditional_update: Literal[_CONDITIONALITY]
    effects: list[StrictStr] = Field(min_length=3, max_length=3)
    plan_sha256: _HASH

    @model_validator(mode="after")
    def validate_plan_projection(self) -> "ServerSettingsUpdatePlan":
        before = self.settings_before.model_dump(mode="json")
        patch = self.settings_patch.model_dump(mode="json", exclude_unset=True)
        after = self.settings_after.model_dump(mode="json")
        if after != {**before, **patch} or self.no_change != (before == after):
            raise ValueError("settings plan values are inconsistent")
        expected_warnings = [_EGRESS_WARNING] if after["report_errors"] is True else []
        if self.warnings != expected_warnings:
            raise ValueError("settings plan warning does not match the target state")
        if self.restart_required_expected != [] or self.effects != _EFFECTS:
            raise ValueError("settings plan contains an unsupported effect")
        payload = self.model_dump(
            mode="json", exclude_unset=True, exclude={"plan_sha256"}
        )
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        expected_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if self.plan_sha256 != expected_hash:
            raise ValueError("settings plan fingerprint does not match its content")
        return self


class ServerSettingsUpdateOutput(_StrictOutputModel):
    status: Literal[
        "preview",
        "no_change",
        "plan_changed",
        "blocked_by_policy",
        "policy_unavailable",
        "admin_profile_disabled",
        "admin_required",
        "preflight_timeout",
        "preflight_failed",
        "invalid_confirmation",
        "invalid_settings_patch",
        "output_limit_exceeded",
        "output_invalid",
        "applied",
        "partial",
        "uncertain",
    ]
    message: _MESSAGE
    plan: ServerSettingsUpdatePlan | None
    put_attempted: StrictBool
    readback_state: Literal[
        "target_observed", "before_observed", "other_state_observed", "unknown"
    ] | None
    put_response_matches_target: StrictBool | None
    readback_matches_target: StrictBool | None
    restart_required_empty: StrictBool | None
    put_error_category: Literal["timeout", "request_or_response_error"] | None
    readback_error_category: Literal["timeout", "read_error"] | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_result_state(self) -> "ServerSettingsUpdateOutput":
        if self.plan is None:
            if self.status not in _FAILURE_STATUSES and self.status not in {
                "admin_profile_disabled",
                "admin_required",
                "preflight_timeout",
                "preflight_failed",
            }:
                raise ValueError("this settings result requires its reviewed plan")
            if self.put_attempted or any(
                value is not None
                for value in (
                    self.readback_state,
                    self.put_response_matches_target,
                    self.readback_matches_target,
                    self.restart_required_empty,
                    self.put_error_category,
                    self.readback_error_category,
                )
            ):
                raise ValueError("a result without a plan cannot report mutation evidence")
            return self

        if self.status in _PREVIEW_STATUSES:
            if self.put_attempted or any(
                value is not None
                for value in (
                    self.readback_state,
                    self.put_response_matches_target,
                    self.readback_matches_target,
                    self.restart_required_empty,
                    self.put_error_category,
                    self.readback_error_category,
                )
            ):
                raise ValueError("a pre-dispatch result cannot report mutation evidence")
            return self

        if self.status not in {"applied", "partial", "uncertain"} or not self.put_attempted:
            raise ValueError("a write result must identify one attempted PUT")
        expected_readback = (
            self.readback_state == "target_observed"
            if self.readback_state != "unknown"
            else None
        )
        if self.readback_matches_target != expected_readback:
            raise ValueError("read-back state and target match flag do not agree")
        if self.status == "applied" and not (
            self.put_response_matches_target is True
            and self.readback_matches_target is True
            and self.restart_required_empty is True
            and self.put_error_category is None
            and self.readback_error_category is None
        ):
            raise ValueError("applied requires response and read-back verification")
        if self.status == "uncertain" and self.readback_state not in {
            "unknown",
            "before_observed",
        }:
            raise ValueError("uncertain requires unknown or unchanged read-back state")
        return self


def structure_server_settings_update_output(result: str) -> ServerSettingsUpdateOutput:
    """Validate the bounded JSON text before returning strict MCP structured content."""
    try:
        payload = json.loads(result)
        return ServerSettingsUpdateOutput.model_validate(payload, strict=True)
    except (TypeError, ValueError, ValidationError):
        return ServerSettingsUpdateOutput(
            status="output_invalid",
            message="The server settings update result did not match its strict output schema.",
            plan=None,
            put_attempted=False,
            readback_state=None,
            put_response_matches_target=None,
            readback_matches_target=None,
            restart_required_empty=None,
            put_error_category=None,
            readback_error_category=None,
            causality_established=False,
            automatic_retry=False,
        )
