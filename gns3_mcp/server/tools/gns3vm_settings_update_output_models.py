"""Strict structured output for confirmed GNS3 VM settings updates."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Annotated, Literal, TypeAlias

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

from models import GNS3VMSettings


_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_SHA256_INPUT_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_SHA256_LOWER_RE = re.compile(_SHA256_PATTERN)
_HASH_LENGTH = 64
_MAX_TEXT = 2_048

SettingsUpdateHash = Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
SettingsUpdateText = Annotated[StrictStr, Field(min_length=1, max_length=_MAX_TEXT)]
SettingsUpdateReason = Annotated[StrictStr, Field(min_length=1, max_length=256)]


class _SettingsUpdateOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        value = handler(self)
        if isinstance(value, dict):
            return {key: item for key, item in value.items() if key in self.model_fields_set}
        return value


class GNS3VMSettingsPatchOutput(_SettingsUpdateOutputModel):
    enable: StrictBool | None = None
    vmname: Annotated[StrictStr, Field(min_length=1, max_length=512)] | None = None
    when_exit: Literal["stop", "suspend", "keep"] | None = None
    headless: StrictBool | None = None
    engine: Literal["vmware", "virtualbox", "hyper-v", "none"] | None = None
    allocate_vcpus_ram: StrictBool | None = None
    vcpus: Annotated[StrictInt, Field(ge=0, le=2_147_483_647)] | None = None
    ram: Annotated[StrictInt, Field(ge=0, le=2_147_483_647)] | None = None
    port: Annotated[StrictInt, Field(gt=0, le=65_535)] | None = None

    @model_validator(mode="after")
    def validate_patch(self):
        if not self.model_fields_set:
            raise ValueError("settings patch must not be empty")
        if any(getattr(self, name) is None and name != "vmname" for name in self.model_fields_set):
            raise ValueError("only vmname may be null in a settings patch")
        return self


class GNS3VMEngineCapabilitiesOutput(_SettingsUpdateOutputModel):
    support_headless: StrictBool
    support_ram: StrictBool
    support_when_exit: StrictBool


class GNS3VMTargetEngineOutput(_SettingsUpdateOutputModel):
    engine_id: Literal["vmware", "virtualbox", "hyper-v"]
    name: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    supports: GNS3VMEngineCapabilitiesOutput


class GNS3VMVerifiedInventoryOutput(_SettingsUpdateOutputModel):
    checked: Literal[True]
    count: Annotated[StrictInt, Field(ge=1, le=2_000)]
    names_sha256: SettingsUpdateHash
    selected_vm_available: Literal[True]
    reason: None = None

    @model_validator(mode="after")
    def reject_unreported_fields(self):
        expected = {"checked", "count", "names_sha256", "selected_vm_available"}
        if self.model_fields_set != expected:
            raise ValueError("verified VM inventory must contain exactly its reported summary fields")
        return self


class GNS3VMUnverifiedInventoryOutput(_SettingsUpdateOutputModel):
    checked: Literal[False]
    count: None = None
    names_sha256: None = None
    selected_vm_available: None = None
    reason: SettingsUpdateReason

    @model_validator(mode="after")
    def reject_unreported_fields(self):
        expected = {"checked", "reason"}
        if self.model_fields_set != expected:
            raise ValueError("unverified VM inventory must contain exactly its reported summary fields")
        return self


GNS3VMEngineVmInventoryOutput: TypeAlias = (
    GNS3VMVerifiedInventoryOutput | GNS3VMUnverifiedInventoryOutput
)


class GNS3VMSettingsPlanOutput(_SettingsUpdateOutputModel):
    controller: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    settings_before: GNS3VMSettings
    settings_patch: GNS3VMSettingsPatchOutput
    settings_after: GNS3VMSettings
    no_change: StrictBool
    required_identity: Literal["verified GNS3 superadmin"]
    upstream_route_privilege: Literal["authenticated active user; no has_privilege check"]
    effects: Annotated[
        list[Annotated[StrictStr, Field(min_length=1, max_length=1_024)]],
        Field(min_length=3, max_length=3),
    ]
    conditional_update: Literal["GNS3 exposes no ETag or If-Match for this route"]
    target_engine: GNS3VMTargetEngineOutput | None
    vm_inventory: GNS3VMEngineVmInventoryOutput
    plan_sha256: SettingsUpdateHash


class GNS3VMSettingsUpdateErrorOutput(_SettingsUpdateOutputModel):
    status: Literal[
        "invalid_confirmation",
        "invalid_settings_patch",
        "admin_required",
        "preflight_failed",
    ]
    message: SettingsUpdateText
    error_code: Literal["INVALID_PARAMETER", "AUTH_FAILED", "GNS3_API_ERROR"]
    mutation_dispatched: Literal[False]


class GNS3VMSettingsUpdatePlanOutput(_SettingsUpdateOutputModel):
    status: Literal[
        "admin_required",
        "preflight_failed",
        "no_change",
        "preview",
        "plan_changed",
        "blocked_by_policy",
        "policy_unavailable",
    ]
    message: SettingsUpdateText
    plan: GNS3VMSettingsPlanOutput
    next_action: SettingsUpdateText | None


class GNS3VMSettingsMutationOutput(_SettingsUpdateOutputModel):
    status: Literal["applied", "partial", "uncertain"]
    message: SettingsUpdateText
    plan_sha256: SettingsUpdateHash
    controller_settings_state: Literal[
        "target_observed",
        "before_observed",
        "other_state_observed",
        "unknown",
    ]
    settings: GNS3VMSettings | None
    put_response_matches_target: StrictBool | None
    put_error_type: Annotated[StrictStr, Field(min_length=1, max_length=64)] | None
    readback_error_type: Annotated[StrictStr, Field(min_length=1, max_length=64)] | None
    runtime_state: Literal["not_verified"]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_observed_state(self):
        if (self.controller_settings_state == "unknown") != (self.settings is None):
            raise ValueError("unknown settings state must be the only state without a read-back snapshot")
        if self.status == "applied":
            if (
                self.controller_settings_state != "target_observed"
                or self.put_response_matches_target is not True
                or self.put_error_type is not None
                or self.readback_error_type is not None
            ):
                raise ValueError("applied requires both target settings observations and no reported errors")
        elif self.status == "uncertain":
            if self.put_error_type is None or self.controller_settings_state == "other_state_observed":
                raise ValueError("uncertain requires a PUT error and no unrelated observed settings state")
        return self


class GNS3VMSettingsUpdateInvalidResponse(_SettingsUpdateOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["gns3vm_settings_output_invalid"]


GNS3VMSettingsUpdateOutput: TypeAlias = (
    GNS3VMSettingsUpdateErrorOutput
    | GNS3VMSettingsUpdatePlanOutput
    | GNS3VMSettingsMutationOutput
    | GNS3VMSettingsUpdateInvalidResponse
)


def _confirmation_is_valid(confirm: object, expected_plan_sha256: object) -> bool:
    if type(confirm) is not bool:
        return False
    if confirm:
        return (
            isinstance(expected_plan_sha256, str)
            and _SHA256_INPUT_RE.fullmatch(expected_plan_sha256) is not None
        )
    return expected_plan_sha256 is None


def _validated_request_patch(raw_patch: object) -> dict[str, object] | None:
    try:
        parsed = GNS3VMSettingsPatchOutput.model_validate(raw_patch, strict=True)
        return parsed.model_dump(mode="json", exclude_unset=True)
    except (TypeError, ValueError, ValidationError):
        return None


def _validate_plan(
    raw_plan: object,
    plan: GNS3VMSettingsPlanOutput,
    requested_patch: dict[str, object],
) -> bool:
    if not isinstance(raw_plan, dict):
        return False
    disclosed_hash = raw_plan.get("plan_sha256")
    if not isinstance(disclosed_hash, str) or _SHA256_LOWER_RE.fullmatch(disclosed_hash) is None:
        return False
    hash_input = {key: value for key, value in raw_plan.items() if key != "plan_sha256"}
    canonical = json.dumps(hash_input, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if hashlib.sha256(canonical.encode("utf-8")).hexdigest() != disclosed_hash:
        return False

    before = plan.settings_before.model_dump(mode="json", exclude_none=False)
    patch = plan.settings_patch.model_dump(mode="json", exclude_unset=True)
    after = plan.settings_after.model_dump(mode="json", exclude_none=False)
    if patch != requested_patch or after != {**before, **patch}:
        return False
    if plan.no_change != (before == after):
        return False

    if plan.no_change:
        if plan.target_engine is not None:
            return False
        return (
            isinstance(plan.vm_inventory, GNS3VMUnverifiedInventoryOutput)
            and plan.vm_inventory.reason == "No settings change is required"
        )

    target = after
    target_engine = plan.target_engine
    if target["engine"] == "none":
        if target_engine is not None:
            return False
    elif target_engine is None or target_engine.engine_id != target["engine"]:
        return False

    if target["enable"] and (target["engine"] == "none" or not target["vmname"]):
        return False
    engine_dependent_fields = {"when_exit", "headless", "allocate_vcpus_ram", "vcpus", "ram"}
    if target["engine"] == "none" and (
        bool(engine_dependent_fields.intersection(patch))
        or ("vmname" in patch and target["vmname"] is not None)
    ):
        return False

    if target_engine is not None:
        supports = target_engine.supports
        if target["headless"] and not supports.support_headless:
            return False
        if target["allocate_vcpus_ram"] and not supports.support_ram:
            return False
        if target["when_exit"] != "stop" and not supports.support_when_exit:
            return False
        if any(field in patch for field in ("allocate_vcpus_ram", "vcpus", "ram")) and not supports.support_ram:
            return False

    verify_vm = target["engine"] != "none" and (
        target["enable"]
        or (target["vmname"] is not None and bool({"engine", "vmname"}.intersection(patch)))
    )
    if verify_vm:
        if not isinstance(plan.vm_inventory, GNS3VMVerifiedInventoryOutput):
            return False
    elif (
        not isinstance(plan.vm_inventory, GNS3VMUnverifiedInventoryOutput)
        or plan.vm_inventory.reason != "The selected VM does not need verification for this change"
    ):
        return False
    return True


def _plan_response_matches_request(
    result: GNS3VMSettingsUpdatePlanOutput,
    raw_plan: object,
    requested_patch: dict[str, object],
    *,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> bool:
    status = result.status
    plan = result.plan
    if not _validate_plan(raw_plan, plan, requested_patch):
        return False
    if status == "preview":
        return (
            not confirm
            and expected_plan_sha256 is None
            and not plan.no_change
            and result.next_action
            == "Review the complete target settings, then repeat with confirm=True and this exact plan_sha256."
        )
    if result.next_action is not None:
        return False
    if status == "no_change":
        return plan.no_change
    if not confirm or expected_plan_sha256 is None:
        return False
    approved_hash = expected_plan_sha256.casefold()
    if status == "plan_changed":
        return plan.plan_sha256 != approved_hash
    if status in {"blocked_by_policy", "policy_unavailable"}:
        return not plan.no_change and plan.plan_sha256 == approved_hash
    if status in {"admin_required", "preflight_failed"}:
        return not plan.no_change and plan.plan_sha256 == approved_hash
    return False


def structure_gns3vm_settings_update_output(
    value: str,
    *,
    settings_patch: object,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> GNS3VMSettingsUpdateOutput:
    """Validate the runner JSON and correlate its plan and outcome to this request."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("output exceeds the configured bound")
        payload = json.loads(value)
        if not isinstance(payload, dict) or not isinstance(payload.get("status"), str):
            raise ValueError("output must be an object with a status")
        status = payload["status"]
        request_patch = _validated_request_patch(settings_patch)
        valid_confirmation = _confirmation_is_valid(confirm, expected_plan_sha256)

        if status in {"invalid_confirmation", "invalid_settings_patch", "admin_required", "preflight_failed"}:
            if "plan" in payload:
                result = GNS3VMSettingsUpdatePlanOutput.model_validate(payload, strict=True)
                if request_patch is None or not valid_confirmation:
                    raise ValueError("planned output requires valid request arguments")
                if not _plan_response_matches_request(
                    result,
                    payload.get("plan"),
                    request_patch,
                    confirm=confirm,
                    expected_plan_sha256=expected_plan_sha256,
                ):
                    raise ValueError("planned status does not match the confirmed plan")
                return result

            result = GNS3VMSettingsUpdateErrorOutput.model_validate(payload, strict=True)
            if result.status == "invalid_confirmation":
                if valid_confirmation:
                    raise ValueError("invalid_confirmation does not match the request")
                if result.error_code != "INVALID_PARAMETER":
                    raise ValueError("invalid_confirmation has an unexpected error code")
            elif result.status == "invalid_settings_patch":
                if request_patch is not None or not valid_confirmation:
                    raise ValueError("invalid_settings_patch does not match the request")
                if result.error_code != "INVALID_PARAMETER":
                    raise ValueError("invalid_settings_patch has an unexpected error code")
            else:
                if request_patch is None or not valid_confirmation:
                    raise ValueError("preflight error does not match the request")
                expected_error_code = "AUTH_FAILED" if result.status == "admin_required" else "GNS3_API_ERROR"
                if result.error_code != expected_error_code:
                    raise ValueError("preflight error has an unexpected error code")
            return result

        if status in {"no_change", "preview", "plan_changed", "blocked_by_policy", "policy_unavailable"}:
            result = GNS3VMSettingsUpdatePlanOutput.model_validate(payload, strict=True)
            if request_patch is None or not valid_confirmation:
                raise ValueError("plan response does not match the request arguments")
            if not _plan_response_matches_request(
                result,
                payload.get("plan"),
                request_patch,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ):
                raise ValueError("plan response does not match the request or plan hash")
            return result

        if status in {"applied", "partial", "uncertain"}:
            result = GNS3VMSettingsMutationOutput.model_validate(payload, strict=True)
            if (
                not valid_confirmation
                or not confirm
                or expected_plan_sha256 is None
                or result.plan_sha256 != expected_plan_sha256.casefold()
            ):
                raise ValueError("mutation output does not match the confirmed plan hash")
            return result

        raise ValueError("unknown settings update status")
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return GNS3VMSettingsUpdateInvalidResponse(
            status="invalid_response",
            failure_category="gns3vm_settings_output_invalid",
        )
