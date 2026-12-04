"""Strict structured outputs for the confirmed appliance registry refresh."""

from __future__ import annotations

import hashlib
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
    model_validator,
)


_MAX_OUTPUT_BYTES = 64 * 1024
_MAX_CATALOG_RECORDS = 20_000
_HASH_PATTERN = r"^[a-f0-9]{64}$"
_LIVE_EFFECTS = [
    "Overwrite builtin appliance definitions with registry files",
    "Remove builtin appliance definitions absent from the downloaded registry list",
    "Attempt downloads of missing custom symbols",
]
class _ApplianceRegistrySyncModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ApplianceRegistrySyncHash = Annotated[
    StrictStr, Field(pattern=_HASH_PATTERN, min_length=64, max_length=64)
]


class ApplianceRegistrySyncPreviewOutput(_ApplianceRegistrySyncModel):
    status: Literal["preview"]
    scope: Literal["controller_appliance_registry"]
    controller: Annotated[StrictStr, Field(min_length=1, max_length=4_096)]
    controller_origin_sha256: ApplianceRegistrySyncHash
    api_version: Literal[2, 3]
    controller_release: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    local_catalog_count: Annotated[StrictInt, Field(ge=0, le=_MAX_CATALOG_RECORDS)]
    local_catalog_sha256: ApplianceRegistrySyncHash
    plan_sha256: ApplianceRegistrySyncHash
    live_effects: list[
        Literal[
            "Overwrite builtin appliance definitions with registry files",
            "Remove builtin appliance definitions absent from the downloaded registry list",
            "Attempt downloads of missing custom symbols",
        ]
    ] = Field(min_length=3, max_length=3)
    remote_delta_available: Literal[False]
    guest_images_downloaded: Literal[False]
    sync_completeness_verifiable: Literal[False]
    confirmation_required: Literal[True]
    next_action: Literal[
        "Review the controller-wide effects, then repeat with confirm=true and this exact plan_sha256."
    ]

    @model_validator(mode="after")
    def validate_preview_digest(self) -> "ApplianceRegistrySyncPreviewOutput":
        if self.live_effects != _LIVE_EFFECTS:
            raise ValueError("appliance registry sync effects do not match the reviewed contract")
        material = {
            "scope": self.scope,
            "controller_origin_sha256": self.controller_origin_sha256,
            "api_version": self.api_version,
            "controller_release": self.controller_release,
            "local_catalog_count": self.local_catalog_count,
            "local_catalog_sha256": self.local_catalog_sha256,
        }
        canonical = json.dumps(
            material, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        if hashlib.sha256(canonical.encode("ascii")).hexdigest() != self.plan_sha256:
            raise ValueError("appliance registry sync plan fingerprint does not match its fields")
        return self


class ApplianceRegistrySyncResultOutput(_ApplianceRegistrySyncModel):
    status: Literal["response_received"]
    scope: Literal["controller_appliance_registry"]
    controller: Annotated[StrictStr, Field(min_length=1, max_length=4_096)]
    api_version: Literal[2, 3]
    controller_release: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    plan_sha256: ApplianceRegistrySyncHash
    request_dispatched: Literal[True]
    returned_catalog_count: Annotated[StrictInt, Field(ge=0, le=_MAX_CATALOG_RECORDS)]
    sync_complete_verified: Literal[False]
    guest_images_downloaded: Literal[False]
    automatic_retry: Literal[False]
    message: Literal[
        "GNS3 returned its local catalog after the refresh request. Per-file failures and remote delta are "
        "unavailable, so complete synchronization is unverified."
    ]


class ApplianceRegistrySyncErrorOutput(_ApplianceRegistrySyncModel):
    status: Literal["error"]
    failure_category: Literal[
        "invalid_parameters",
        "blocked_by_policy",
        "policy_unavailable",
        "unsupported_api_version",
        "unsupported_controller_release",
        "controller_unavailable",
        "catalog_unavailable",
        "final_preflight_failed",
        "plan_changed",
        "dispatch_failed",
        "dispatch_uncertain",
        "response_invalid",
    ]
    request_dispatched: StrictBool
    automatic_retry: Literal[False]
    message: Annotated[StrictStr, Field(min_length=1, max_length=2_048)]
    plan_sha256: ApplianceRegistrySyncHash | None

    @model_validator(mode="after")
    def validate_dispatch_state(self) -> "ApplianceRegistrySyncErrorOutput":
        must_be_dispatched = self.failure_category in {"dispatch_uncertain", "response_invalid"}
        if self.request_dispatched is not must_be_dispatched:
            raise ValueError("appliance registry sync error has inconsistent dispatch evidence")
        return self


class ApplianceRegistrySyncInvalidResponseOutput(_ApplianceRegistrySyncModel):
    status: Literal["invalid_response"]
    failure_category: Literal["appliance_registry_sync_output_invalid"]


ApplianceRegistrySyncOutput = Union[
    ApplianceRegistrySyncPreviewOutput,
    ApplianceRegistrySyncResultOutput,
    ApplianceRegistrySyncErrorOutput,
    ApplianceRegistrySyncInvalidResponseOutput,
]
_OUTPUT_ADAPTERS = {
    "preview": TypeAdapter(ApplianceRegistrySyncPreviewOutput),
    "response_received": TypeAdapter(ApplianceRegistrySyncResultOutput),
    "error": TypeAdapter(ApplianceRegistrySyncErrorOutput),
}
_INVALID_OUTPUT = ApplianceRegistrySyncInvalidResponseOutput(
    status="invalid_response",
    failure_category="appliance_registry_sync_output_invalid",
)


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate output key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def structure_appliance_registry_sync_output(
    value: str,
    *,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> ApplianceRegistrySyncOutput:
    """Validate sync status, fixed effects, output bounds, and confirmation correlation."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("registry sync output exceeds its byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("registry sync output must be an object")
        status = payload.get("status")
        adapter = _OUTPUT_ADAPTERS.get(status) if isinstance(status, str) else None
        if adapter is None:
            raise ValueError("registry sync output status is unsupported")
        result = adapter.validate_python(payload, strict=True)
        if isinstance(result, ApplianceRegistrySyncPreviewOutput) and confirm:
            raise ValueError("confirmed registry sync returned a preview")
        if isinstance(result, ApplianceRegistrySyncResultOutput):
            if (
                not confirm
                or not isinstance(expected_plan_sha256, str)
                or result.plan_sha256.casefold() != expected_plan_sha256.casefold()
            ):
                raise ValueError("registry sync result does not match the confirmation")
        if (
            isinstance(result, ApplianceRegistrySyncErrorOutput)
            and confirm
            and result.failure_category != "plan_changed"
        ):
            if result.plan_sha256 is not None and (
                not isinstance(expected_plan_sha256, str)
                or result.plan_sha256.casefold() != expected_plan_sha256.casefold()
            ):
                raise ValueError("registry sync error does not match the confirmation")
        return result
    except (TypeError, ValueError, ValidationError, RecursionError):
        return _INVALID_OUTPUT
