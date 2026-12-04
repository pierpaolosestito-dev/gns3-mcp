"""Strict structured output models for appliance template installation."""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal, Union
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    TypeAdapter,
    ValidationError,
    model_serializer,
    model_validator,
)

from tools.appliance_read_output_models import (
    ApplianceReadErrorOutput,
    ApplianceScalar,
    ApplianceSummaryOutput,
    _validate_json_tree,
)


_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_VERSIONS = 10_000
_MAX_IMAGE_REFERENCES = 20_000
APPLIANCE_INSTALL_VERSION_MAX_LENGTH = 16 * 1024
APPLIANCE_UUID_PATTERN = (
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
APPLIANCE_INSTALL_PLAN_SHA256_PATTERN = r"^[a-fA-F0-9]{64}$"


class _ApplianceInstallOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ApplianceInstallVersionName = Annotated[
    StrictStr, Field(max_length=APPLIANCE_INSTALL_VERSION_MAX_LENGTH)
]
ApplianceImageReference = Annotated[StrictStr, Field(max_length=8_192)]
ApplianceInstallPlanSha256 = Annotated[
    StrictStr, Field(pattern=APPLIANCE_INSTALL_PLAN_SHA256_PATTERN)
]


class ApplianceVersionRequiredOutput(_ApplianceInstallOutputModel):
    status: Literal["version_required"]
    appliance: ApplianceSummaryOutput
    available_versions: list[ApplianceInstallVersionName] = Field(max_length=_MAX_VERSIONS)
    message: Literal["Choose an explicit version before installing this appliance."]

    @model_validator(mode="after")
    def validate_version_choice(self) -> "ApplianceVersionRequiredOutput":
        if len(self.available_versions) <= 1:
            raise ValueError("a version is required only when multiple versions are available")
        return self


class ApplianceInstallPreviewOutput(_ApplianceInstallOutputModel):
    status: Literal["preview"]
    appliance: ApplianceSummaryOutput
    selected_version: ApplianceScalar
    required_image_references: list[ApplianceImageReference] = Field(
        max_length=_MAX_IMAGE_REFERENCES
    )
    plan_sha256: ApplianceInstallPlanSha256
    image_transfer_requested: Literal[False]
    template_created: Literal[False]
    confirmation_required: Literal[True]
    next_action: Literal[
        "Repeat with confirm=true and expected_plan_sha256 copied from this preview "
        "to create the GNS3 template."
    ]


class ApplianceInstallCreatedOutput(_ApplianceInstallOutputModel):
    status: Literal["installed"]
    appliance_id: Annotated[StrictStr, Field(pattern=APPLIANCE_UUID_PATTERN)]
    selected_version: ApplianceScalar
    plan_sha256: ApplianceInstallPlanSha256
    image_transfer_requested: Literal[False]
    template: dict[str, Any]

    @model_validator(mode="after")
    def validate_sanitized_template(self) -> "ApplianceInstallCreatedOutput":
        if type(self.template) is not dict:
            raise ValueError("installed template must be a JSON object")
        _validate_json_tree(self.template)
        template_id = self.template.get("template_id")
        if template_id is not None:
            if (
                not isinstance(template_id, str)
                or str(UUID(template_id)).casefold() != template_id.casefold()
            ):
                raise ValueError("installed template ID is not a canonical UUID")
        return self


class ApplianceInstallDetailsUnavailableOutput(_ApplianceInstallOutputModel):
    status: Literal["installed_details_unavailable"]
    appliance_id: Annotated[StrictStr, Field(pattern=APPLIANCE_UUID_PATTERN)]
    selected_version: ApplianceScalar
    plan_sha256: ApplianceInstallPlanSha256
    image_transfer_requested: Literal[False]
    template_details_available: Literal[False]
    controller_status: Literal[204]
    message: Literal[
        "GNS3 completed installation but this controller release returned no template details."
    ]


ApplianceInstallOutput = Union[
    ApplianceReadErrorOutput,
    ApplianceVersionRequiredOutput,
    ApplianceInstallPreviewOutput,
    ApplianceInstallCreatedOutput,
    ApplianceInstallDetailsUnavailableOutput,
]


class ApplianceInstallInvalidResponseOutput(_ApplianceInstallOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["appliance_install_output_invalid"]


_APPLIANCE_INSTALL_ADAPTERS = {
    "error": TypeAdapter(ApplianceReadErrorOutput),
    "version_required": TypeAdapter(ApplianceVersionRequiredOutput),
    "preview": TypeAdapter(ApplianceInstallPreviewOutput),
    "installed": TypeAdapter(ApplianceInstallCreatedOutput),
    "installed_details_unavailable": TypeAdapter(ApplianceInstallDetailsUnavailableOutput),
}
_INVALID_APPLIANCE_INSTALL_OUTPUT = ApplianceInstallInvalidResponseOutput(
    status="invalid_response", failure_category="appliance_install_output_invalid"
)


def _reject_duplicate_appliance_install_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, item in pairs:
        if key in result:
            raise ValueError("appliance install output contains a duplicate JSON key")
        result[key] = item
    return result


def _reject_appliance_install_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def _canonical_appliance_request_id(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) != 36:
        raise ValueError("appliance install request ID must be a UUID")
    try:
        canonical = str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("appliance install request ID must be a UUID") from exc
    if canonical.casefold() != value.casefold():
        raise ValueError("appliance install request ID must be a UUID")
    return canonical


def _validate_appliance_request_correlation(
    result: ApplianceInstallOutput,
    *,
    appliance_id: str | None,
    version: str | None,
    confirm: bool | None,
    expected_plan_sha256: str | None,
) -> None:
    if isinstance(result, ApplianceReadErrorOutput):
        return
    if appliance_id is None:
        raise ValueError("successful appliance install output has no requested appliance ID")
    canonical_request_id = _canonical_appliance_request_id(appliance_id)
    summary = getattr(result, "appliance", None)
    summary_id = summary.appliance_id if isinstance(summary, ApplianceSummaryOutput) else None
    if summary_id is not None:
        try:
            if str(UUID(summary_id)).casefold() != canonical_request_id:
                raise ValueError("appliance summary ID does not match the request")
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("appliance summary ID does not match the request") from exc
    if isinstance(result, (ApplianceInstallCreatedOutput, ApplianceInstallDetailsUnavailableOutput)):
        installed_id = _canonical_appliance_request_id(result.appliance_id)
        if installed_id != canonical_request_id:
            raise ValueError("installed appliance ID does not match the request")
        if (
            confirm is not True
            or not isinstance(expected_plan_sha256, str)
            or result.plan_sha256.casefold() != expected_plan_sha256.casefold()
        ):
            raise ValueError("installed appliance plan does not match the confirmed plan")

    if isinstance(result, ApplianceVersionRequiredOutput):
        if version is not None:
            raise ValueError("version-required output conflicts with the requested version")
    elif isinstance(
        result,
        (
            ApplianceInstallPreviewOutput,
            ApplianceInstallCreatedOutput,
            ApplianceInstallDetailsUnavailableOutput,
        ),
    ):
        is_created = isinstance(result, ApplianceInstallCreatedOutput)
        if confirm is not None and confirm is not is_created:
            raise ValueError("appliance install result does not match the confirmation flag")
        if version is not None and result.selected_version != version:
            raise ValueError("selected appliance version does not match the request")


def structure_appliance_install_output(
    value: str,
    *,
    appliance_id: str | None = None,
    version: str | None = None,
    confirm: bool | None = None,
    expected_plan_sha256: str | None = None,
) -> ApplianceInstallOutput | ApplianceInstallInvalidResponseOutput:
    """Validate the appliance install result while preserving read-model reuse."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("appliance install output exceeds its byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_appliance_install_keys,
            parse_constant=_reject_appliance_install_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("appliance install output must be a JSON object")
        _validate_json_tree(payload)
        adapter_name = "error" if "error" in payload else payload.get("status")
        if not isinstance(adapter_name, str) or adapter_name not in _APPLIANCE_INSTALL_ADAPTERS:
            raise ValueError("appliance install output status is not supported")
        result = _APPLIANCE_INSTALL_ADAPTERS[adapter_name].validate_python(payload, strict=True)
        _validate_appliance_request_correlation(
            result,
            appliance_id=appliance_id,
            version=version,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
        return result
    except (TypeError, ValueError, ValidationError, RecursionError):
        return _INVALID_APPLIANCE_INSTALL_OUTPUT
