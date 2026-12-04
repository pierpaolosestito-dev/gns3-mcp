"""Strict structured output models for image-to-template installation."""

from __future__ import annotations

import json
import re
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

from tools.appliance_read_output_models import ApplianceReadErrorOutput
from tools.image_compatibility_output_models import ImageCompatibilityMatchOutput
from tools.image_inventory_output_models import MAX_IMAGE_INVENTORY_RECORDS


_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_CANDIDATE_CHECKSUMS = MAX_IMAGE_INVENTORY_RECORDS
_MAX_CANDIDATE_ROWS = 100
_MAX_FILENAMES = 100_000
_MAX_TEMPLATE_RESULTS = 20_000
_MD5_PATTERN = r"^[a-f0-9]{32}$"
IMAGE_TEMPLATE_INSTALL_PLAN_SHA256_PATTERN = r"^[a-fA-F0-9]{64}$"
_PREVIEW_NOTE = (
    "Confirmation calls GNS3's global image installer to create templates for "
    "all matching available images. Some controller releases return "
    "per-template results; older releases return only 204 with no item details."
)
_PREVIEW_NEXT_ACTION = (
    "Review candidate_checksums and plan_sha256; repeat with confirm=true, "
    "the same expected_checksums, and expected_plan_sha256 to install matching templates."
)
_CHANGED_NEXT_ACTION = (
    "Review the current candidates and plan_sha256 and confirm the new checksum set."
)


class _ImageTemplateInstallOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ImageTemplateChecksum = Annotated[
    StrictStr, Field(pattern=_MD5_PATTERN, min_length=32, max_length=32)
]
ImageTemplateInstallPlanSha256 = Annotated[
    StrictStr, Field(pattern=IMAGE_TEMPLATE_INSTALL_PLAN_SHA256_PATTERN)
]
ImageTemplateFilename = Annotated[StrictStr, Field(max_length=8_192)]


class ImageTemplateCandidateOutput(_ImageTemplateInstallOutputModel):
    checksum: ImageTemplateChecksum
    filenames: list[ImageTemplateFilename] = Field(max_length=_MAX_FILENAMES)
    appliance_matches: list[ImageCompatibilityMatchOutput] = Field(max_length=10_000)

    @model_validator(mode="after")
    def require_compatibility_matches(self) -> "ImageTemplateCandidateOutput":
        if not self.appliance_matches:
            raise ValueError("an image template candidate must contain an appliance match")
        return self


class ImageTemplateEmptyPreviewOutput(_ImageTemplateInstallOutputModel):
    status: Literal["preview"]
    candidate_checksums: list[ImageTemplateChecksum] = Field(max_length=0)
    candidates: list[ImageTemplateCandidateOutput] = Field(max_length=0)
    message: Literal["No available images with verified MD5 checksums were found."]
    templates_created: Literal[False]


class ImageTemplateCandidatesPreviewOutput(_ImageTemplateInstallOutputModel):
    status: Literal["preview", "changed_since_preview"]
    scope: Literal["all_currently_available_controller_images"]
    candidate_checksums: list[ImageTemplateChecksum] = Field(
        min_length=1, max_length=_MAX_CANDIDATE_CHECKSUMS
    )
    plan_sha256: ImageTemplateInstallPlanSha256
    candidate_count: Annotated[StrictInt, Field(ge=1, le=_MAX_CANDIDATE_CHECKSUMS)]
    candidates: list[ImageTemplateCandidateOutput] = Field(max_length=_MAX_CANDIDATE_ROWS)
    truncated: StrictBool
    templates_created: Literal[False]
    note: Literal[_PREVIEW_NOTE]
    confirmation_required: Literal[True]
    next_action: Literal[_PREVIEW_NEXT_ACTION, _CHANGED_NEXT_ACTION]

    @model_validator(mode="after")
    def validate_candidate_preview(self) -> "ImageTemplateCandidatesPreviewOutput":
        candidate_checksums = self.candidate_checksums
        candidate_rows = {candidate.checksum for candidate in self.candidates}
        if (
            candidate_checksums != sorted(set(candidate_checksums))
            or candidate_rows != set(candidate_checksums)
            or self.candidate_count < len(candidate_checksums)
            or len(self.candidates) != min(self.candidate_count, _MAX_CANDIDATE_ROWS)
            or self.truncated != (self.candidate_count > _MAX_CANDIDATE_ROWS)
            or self.next_action
            != (_PREVIEW_NEXT_ACTION if self.status == "preview" else _CHANGED_NEXT_ACTION)
        ):
            raise ValueError("image template candidate counts or confirmation state are inconsistent")
        return self


class ImageTemplateCreatedResultOutput(_ImageTemplateInstallOutputModel):
    template_id: Annotated[StrictStr, Field(max_length=256)]
    name: Annotated[StrictStr, Field(max_length=4_096)]
    version: Annotated[StrictStr, Field(max_length=4_096)]
    template_type: Annotated[StrictStr, Field(max_length=256)]


class ImageTemplateSkippedResultOutput(_ImageTemplateInstallOutputModel):
    name: Annotated[StrictStr, Field(max_length=4_096)]
    reason: Annotated[StrictStr, Field(max_length=4_096)]


class ImageTemplateCompletedOutput(_ImageTemplateInstallOutputModel):
    status: Literal["completed"]
    plan_sha256: ImageTemplateInstallPlanSha256
    created: list[ImageTemplateCreatedResultOutput] = Field(max_length=_MAX_TEMPLATE_RESULTS)
    skipped: list[ImageTemplateSkippedResultOutput] = Field(max_length=_MAX_TEMPLATE_RESULTS)


class ImageTemplateCompletedDetailsUnavailableOutput(_ImageTemplateInstallOutputModel):
    status: Literal["completed_details_unavailable"]
    plan_sha256: ImageTemplateInstallPlanSha256
    controller_status: Literal[204]
    result_details_available: Literal[False]
    created: None
    skipped: None
    message: Literal[
        "GNS3 completed the image-template request but did not return per-template results."
    ]


ImageTemplateInstallOutput = Union[
    ApplianceReadErrorOutput,
    ImageTemplateEmptyPreviewOutput,
    ImageTemplateCandidatesPreviewOutput,
    ImageTemplateCompletedOutput,
    ImageTemplateCompletedDetailsUnavailableOutput,
]


class ImageTemplateInstallInvalidResponseOutput(_ImageTemplateInstallOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["image_template_install_output_invalid"]


_IMAGE_TEMPLATE_INSTALL_ADAPTERS = {
    "error": TypeAdapter(ApplianceReadErrorOutput),
    "empty_preview": TypeAdapter(ImageTemplateEmptyPreviewOutput),
    "candidate_preview": TypeAdapter(ImageTemplateCandidatesPreviewOutput),
    "completed": TypeAdapter(ImageTemplateCompletedOutput),
    "completed_details_unavailable": TypeAdapter(ImageTemplateCompletedDetailsUnavailableOutput),
}
_INVALID_IMAGE_TEMPLATE_INSTALL_OUTPUT = ImageTemplateInstallInvalidResponseOutput(
    status="invalid_response", failure_category="image_template_install_output_invalid"
)


def _reject_duplicate_image_template_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, item in pairs:
        if key in result:
            raise ValueError("image template install output contains a duplicate JSON key")
        result[key] = item
    return result


def _reject_image_template_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def _validate_image_template_json_tree(root: dict[str, object]) -> None:
    stack: list[tuple[object, int]] = [(root, 0)]
    values = 0
    while stack:
        value, depth = stack.pop()
        values += 1
        if depth > 16 or values > 200_000:
            raise ValueError("image template output exceeds its JSON tree bounds")
        if type(value) is dict:
            for key, child in value.items():
                if not isinstance(key, str) or len(key) > 256:
                    raise ValueError("image template output contains an oversized JSON key")
                key.encode("utf-8", errors="strict")
                stack.append((child, depth + 1))
        elif type(value) is list:
            if len(value) > 100_000:
                raise ValueError("image template output contains too many array items")
            stack.extend((child, depth + 1) for child in value)
        elif isinstance(value, str):
            if len(value.encode("utf-8", errors="strict")) > 16 * 1024:
                raise ValueError("image template output contains an oversized string")
        elif value is None or type(value) in {bool, int}:
            continue
        else:
            raise ValueError("image template output contains a non-JSON value")


def _normalize_expected_checksums(value: list[str] | None) -> set[str] | None:
    if value is None:
        return None
    if type(value) is not list:
        raise ValueError("expected checksum confirmation must be a list")
    if len(value) > _MAX_CANDIDATE_CHECKSUMS:
        return None
    normalized: set[str] = set()
    for checksum in value:
        if (
            not isinstance(checksum, str)
            or len(checksum) != 32
            or re.fullmatch(r"[a-fA-F0-9]{32}", checksum) is None
        ):
            return None
        normalized.add(checksum.lower())
    if len(normalized) != len(value):
        return None
    return normalized


def structure_image_template_install_output(
    value: str,
    *,
    confirm: bool | None = None,
    expected_checksums: list[str] | None = None,
    expected_plan_sha256: str | None = None,
) -> ImageTemplateInstallOutput | ImageTemplateInstallInvalidResponseOutput:
    """Strictly validate the existing image-template installation response."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("image template output exceeds its byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_image_template_keys,
            parse_constant=_reject_image_template_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("image template output must be a JSON object")
        _validate_image_template_json_tree(payload)
        status = payload.get("status")
        if "error" in payload:
            adapter_name = "error"
        elif status == "preview" and not payload.get("candidate_checksums"):
            adapter_name = "empty_preview"
        elif status in {"preview", "changed_since_preview"}:
            adapter_name = "candidate_preview"
        elif status == "completed":
            adapter_name = "completed"
        elif status == "completed_details_unavailable":
            adapter_name = "completed_details_unavailable"
        else:
            raise ValueError("image template output status is not supported")
        result = _IMAGE_TEMPLATE_INSTALL_ADAPTERS[adapter_name].validate_python(
            payload, strict=True
        )
        if isinstance(result, ImageTemplateCandidatesPreviewOutput):
            if not confirm and expected_plan_sha256 is not None:
                raise ValueError("preview request must not include a plan confirmation")
            if result.status == "preview" and confirm is True:
                raise ValueError("candidate preview does not match a confirmed request")
            if result.status == "changed_since_preview" and confirm is not None:
                if not confirm or expected_checksums is None:
                    raise ValueError("changed candidate set does not match a confirmed request")
                expected = _normalize_expected_checksums(expected_checksums)
                checksum_set_changed = (
                    expected is None or expected != set(result.candidate_checksums)
                )
                plan_changed = (
                    not isinstance(expected_plan_sha256, str)
                    or result.plan_sha256.casefold() != expected_plan_sha256.casefold()
                )
                if not checksum_set_changed and not plan_changed:
                    raise ValueError("changed candidate set matches the confirmed request")
        elif isinstance(
            result, (ImageTemplateCompletedOutput, ImageTemplateCompletedDetailsUnavailableOutput)
        ):
            if confirm is not None:
                expected = _normalize_expected_checksums(expected_checksums)
                if not confirm or expected is None or not expected:
                    raise ValueError("completed image templates do not match the confirmation input")
                if (
                    not isinstance(expected_plan_sha256, str)
                    or result.plan_sha256.casefold() != expected_plan_sha256.casefold()
                ):
                    raise ValueError("completed image templates do not match the confirmed plan")
        return result
    except (TypeError, ValueError, ValidationError, RecursionError):
        return _INVALID_IMAGE_TEMPLATE_INSTALL_OUTPUT
