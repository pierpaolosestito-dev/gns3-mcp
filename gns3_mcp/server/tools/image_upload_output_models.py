"""Strict structured output models for the image upload workflow."""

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


_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_IMAGE_SUMMARIES = 100_000
_MAX_TEMPLATE_RESULTS = 20_000
_SHA256_PATTERN = r"^[a-fA-F0-9]{64}$"
_MD5_PATTERN = r"^[a-fA-F0-9]{32}$"


class _ImageUploadOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class ImageUploadChecksumOutput(_ImageUploadOutputModel):
    algorithm: Literal["md5"]
    value: Annotated[StrictStr, Field(pattern=_MD5_PATTERN, min_length=32, max_length=32)]


class ImageUploadImageSummaryOutput(_ImageUploadOutputModel):
    filename: Annotated[StrictStr, Field(max_length=256)] | None = None
    image_type: Annotated[StrictStr, Field(max_length=256)] | None = None
    image_size: StrictStr | StrictInt | None = None
    checksum: Annotated[StrictStr, Field(max_length=256)] | None = None
    checksum_algorithm: Annotated[StrictStr, Field(max_length=256)] | None = None
    availability: Annotated[StrictStr, Field(max_length=256)] | None = None

    @model_validator(mode="after")
    def reject_explicit_null_values(self) -> "ImageUploadImageSummaryOutput":
        if any(getattr(self, name) is None for name in self.model_fields_set):
            raise ValueError("image summary fields must contain strings or integers")
        return self


class ImageUploadTemplateResultOutput(_ImageUploadOutputModel):
    status: Literal["created", "skipped"]
    name: Annotated[StrictStr, Field(max_length=256)] | None = None
    template_id: Annotated[StrictStr, Field(max_length=256)] | None = None
    version: Annotated[StrictStr, Field(max_length=256)] | None = None
    template_type: Annotated[StrictStr, Field(max_length=256)] | None = None

    @model_validator(mode="after")
    def reject_explicit_null_values(self) -> "ImageUploadTemplateResultOutput":
        optional_fields = {"name", "template_id", "version", "template_type"}
        if any(getattr(self, name) is None for name in self.model_fields_set & optional_fields):
            raise ValueError("template result fields must contain strings")
        return self


class ImageUploadTemplateCountsOutput(_ImageUploadOutputModel):
    created: Annotated[StrictInt, Field(ge=0, le=_MAX_TEMPLATE_RESULTS)]
    skipped: Annotated[StrictInt, Field(ge=0, le=_MAX_TEMPLATE_RESULTS)]


class ImageUploadTemplateResultsOutput(_ImageUploadOutputModel):
    counts: ImageUploadTemplateCountsOutput
    results: list[ImageUploadTemplateResultOutput] = Field(max_length=_MAX_TEMPLATE_RESULTS)

    @model_validator(mode="after")
    def validate_counts(self) -> "ImageUploadTemplateResultsOutput":
        created = sum(item.status == "created" for item in self.results)
        skipped = len(self.results) - created
        if self.counts.created != created or self.counts.skipped != skipped:
            raise ValueError("template result counts do not match the result rows")
        return self


class ImageUploadPreviewOutput(_ImageUploadOutputModel):
    status: Literal["preview"]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    size_bytes: Annotated[StrictInt, Field(ge=1)]
    file_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
    gns3_checksum: ImageUploadChecksumOutput
    overwrite_requested: StrictBool
    overwrite_supported: Literal[False]
    install_appliances: StrictBool
    existing_image_count: Literal[0]
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
    confirmation_required: Literal[True]
    next_action: Annotated[StrictStr, Field(min_length=1, max_length=512)]


class ImageUploadExistingStateOutput(_ImageUploadOutputModel):
    status: Literal["desired_state_observed"]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    size_bytes: Annotated[StrictInt, Field(ge=1)]
    file_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
    gns3_checksum: ImageUploadChecksumOutput
    desired_state_observed: Literal[True]
    causality_established: Literal[False]
    mutation_dispatched: Literal[False]
    message: Annotated[StrictStr, Field(min_length=1, max_length=512)]


class ImageUploadConflictPreviewOutput(_ImageUploadOutputModel):
    status: Literal["conflict", "overwrite_unsupported"]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    size_bytes: Annotated[StrictInt, Field(ge=1)]
    file_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
    gns3_checksum: ImageUploadChecksumOutput
    existing_images: list[ImageUploadImageSummaryOutput] = Field(max_length=_MAX_IMAGE_SUMMARIES)
    mutation_dispatched: Literal[False]
    overwrite_requested: StrictBool
    overwrite_supported: Literal[False]
    message: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    next_action: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    matching_checksum_count: Annotated[StrictInt, Field(ge=0, le=_MAX_IMAGE_SUMMARIES)]

    @model_validator(mode="after")
    def validate_overwrite_status(self) -> "ImageUploadConflictPreviewOutput":
        if (self.status == "overwrite_unsupported") is not self.overwrite_requested:
            raise ValueError("overwrite status does not match the requested flag")
        if self.matching_checksum_count > len(self.existing_images):
            raise ValueError("matching checksum count exceeds the existing image count")
        return self


class ImageUploadConfirmedConflictOutput(_ImageUploadOutputModel):
    status: Literal["conflict"]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    existing_images: list[ImageUploadImageSummaryOutput] = Field(max_length=_MAX_IMAGE_SUMMARIES)
    mutation_dispatched: Literal[False]
    message: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    next_action: Annotated[StrictStr, Field(min_length=1, max_length=512)]


class ImageUploadPlanChangedOutput(_ImageUploadOutputModel):
    status: Literal["plan_changed"]
    mutation_dispatched: Literal[False]
    automatic_retry: Literal[False]
    message: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    next_action: Annotated[StrictStr, Field(min_length=1, max_length=512)]


class ImageUploadPolicyOutput(_ImageUploadOutputModel):
    status: Literal["blocked_by_policy", "policy_unavailable"]
    mutation_dispatched: Literal[False]
    automatic_retry: Literal[False]
    message: Annotated[StrictStr, Field(min_length=1, max_length=512)]


class ImageUploadUnavailableReconciliationOutput(_ImageUploadOutputModel):
    status: Literal["unavailable"]
    checksum_comparison_supported: Literal[False]
    read_error: Annotated[StrictStr, Field(min_length=1, max_length=2048)]


class ImageUploadObservedReconciliationOutput(_ImageUploadOutputModel):
    status: Literal["desired_state_observed", "not_observed"]
    checksum_comparison_supported: StrictBool
    checksum_match_count: Annotated[StrictInt, Field(ge=0, le=_MAX_IMAGE_SUMMARIES)]
    available_match_count: Annotated[StrictInt, Field(ge=0, le=_MAX_IMAGE_SUMMARIES)]
    observed_images: list[ImageUploadImageSummaryOutput] = Field(max_length=_MAX_IMAGE_SUMMARIES)

    @model_validator(mode="after")
    def validate_observed_counts(self) -> "ImageUploadObservedReconciliationOutput":
        if (
            self.available_match_count > self.checksum_match_count
            or self.checksum_match_count > len(self.observed_images)
        ):
            raise ValueError("image match counts do not fit the observed inventory")
        return self


ImageUploadReconciliationOutput = Union[
    ImageUploadUnavailableReconciliationOutput,
    ImageUploadObservedReconciliationOutput,
]


class ImageUploadUncertainOutput(_ImageUploadOutputModel):
    status: Literal["uncertain"]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    file_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
    gns3_checksum: ImageUploadChecksumOutput
    desired_state_observed: StrictBool | None
    causality_established: Literal[False]
    upload_dispatch_attempted: Literal[True]
    automatic_retry: Literal[False]
    upload_error: Annotated[StrictStr, Field(min_length=1, max_length=2048)]
    reconciliation: ImageUploadReconciliationOutput
    next_action: Annotated[StrictStr, Field(min_length=1, max_length=512)]

    @model_validator(mode="after")
    def validate_reconciliation(self) -> "ImageUploadUncertainOutput":
        if self.reconciliation.status == "unavailable":
            if self.desired_state_observed is not None:
                raise ValueError("unavailable reconciliation must not claim an observed state")
        elif self.reconciliation.status == "not_observed":
            if self.desired_state_observed is not False:
                raise ValueError("not-observed reconciliation must report false")
        else:
            raise ValueError("uncertain output cannot contain an observed reconciliation")
        return self


class ImageUploadReconciledStateOutput(_ImageUploadOutputModel):
    status: Literal["desired_state_observed"]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    file_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
    gns3_checksum: ImageUploadChecksumOutput
    desired_state_observed: Literal[True]
    causality_established: Literal[False]
    upload_dispatch_attempted: Literal[True]
    automatic_retry: Literal[False]
    upload_error: Annotated[StrictStr, Field(min_length=1, max_length=2048)]
    reconciliation: ImageUploadObservedReconciliationOutput
    next_action: Annotated[StrictStr, Field(min_length=1, max_length=512)]

    @model_validator(mode="after")
    def validate_observed_reconciliation(self) -> "ImageUploadReconciledStateOutput":
        if self.reconciliation.status != "desired_state_observed":
            raise ValueError("desired-state output requires an observed reconciliation")
        return self


class ImageUploadSuccessOutput(_ImageUploadOutputModel):
    status: Literal["uploaded"]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    bytes_uploaded: Annotated[StrictInt, Field(ge=1)]
    file_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
    gns3_checksum: ImageUploadChecksumOutput
    install_appliances: StrictBool
    desired_state_observed: Literal[True]
    causality_established: Literal[True]
    image: ImageUploadImageSummaryOutput
    template_results: ImageUploadTemplateResultsOutput | None = None

    @model_validator(mode="after")
    def reject_null_template_results(self) -> "ImageUploadSuccessOutput":
        if "template_results" in self.model_fields_set and self.template_results is None:
            raise ValueError("template_results must be omitted or contain a summary")
        if self.image.image_size is not None and type(self.image.image_size) is int:
            if self.image.image_size != self.bytes_uploaded:
                raise ValueError("uploaded image size does not match the byte count")
        if self.image.filename is not None and self.image.filename != self.filename:
            raise ValueError("uploaded image filename does not match the request")
        if self.image.checksum_algorithm is not None:
            if self.image.checksum_algorithm.casefold() != "md5":
                raise ValueError("uploaded image checksum algorithm is unexpected")
        if self.image.checksum is not None and self.image.checksum.casefold() != self.gns3_checksum.value:
            raise ValueError("uploaded image checksum does not match the confirmed image")
        return self


ImageUploadResult = Union[
    ApplianceReadErrorOutput,
    ImageUploadPreviewOutput,
    ImageUploadExistingStateOutput,
    ImageUploadConflictPreviewOutput,
    ImageUploadConfirmedConflictOutput,
    ImageUploadPlanChangedOutput,
    ImageUploadPolicyOutput,
    ImageUploadUncertainOutput,
    ImageUploadReconciledStateOutput,
    ImageUploadSuccessOutput,
]


class ImageUploadInvalidResponseOutput(_ImageUploadOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["image_upload_output_invalid"]


_IMAGE_UPLOAD_ERROR_ADAPTER = TypeAdapter(ApplianceReadErrorOutput)
_IMAGE_UPLOAD_ADAPTERS = {
    "preview": TypeAdapter(ImageUploadPreviewOutput),
    "existing_state": TypeAdapter(ImageUploadExistingStateOutput),
    "conflict_preview": TypeAdapter(ImageUploadConflictPreviewOutput),
    "confirmed_conflict": TypeAdapter(ImageUploadConfirmedConflictOutput),
    "plan_changed": TypeAdapter(ImageUploadPlanChangedOutput),
    "policy": TypeAdapter(ImageUploadPolicyOutput),
    "uncertain": TypeAdapter(ImageUploadUncertainOutput),
    "reconciled_state": TypeAdapter(ImageUploadReconciledStateOutput),
    "uploaded": TypeAdapter(ImageUploadSuccessOutput),
}
_INVALID_IMAGE_UPLOAD_OUTPUT = ImageUploadInvalidResponseOutput(
    status="invalid_response",
    failure_category="image_upload_output_invalid",
)


def _reject_duplicate_image_upload_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, item in pairs:
        if key in result:
            raise ValueError("image upload output contains a duplicate JSON key")
        result[key] = item
    return result


def _reject_image_upload_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def _validate_image_upload_json_tree(root: dict[str, object]) -> None:
    stack: list[tuple[object, int]] = [(root, 0)]
    value_count = 0
    while stack:
        value, depth = stack.pop()
        value_count += 1
        if depth > 16 or value_count > 200_000:
            raise ValueError("image upload output exceeds its JSON tree bounds")
        if type(value) is dict:
            for key, child in value.items():
                if not isinstance(key, str) or len(key) > 256:
                    raise ValueError("image upload output contains an oversized JSON key")
                key.encode("utf-8", errors="strict")
                stack.append((child, depth + 1))
        elif type(value) is list:
            if len(value) > _MAX_IMAGE_SUMMARIES:
                raise ValueError("image upload output contains too many array items")
            stack.extend((child, depth + 1) for child in value)
        elif isinstance(value, str):
            if len(value.encode("utf-8", errors="strict")) > 16 * 1024:
                raise ValueError("image upload output contains an oversized string")
        elif value is None or type(value) in {bool, int}:
            continue
        else:
            raise ValueError("image upload output contains a non-JSON value")


def structure_image_upload_output(value: str) -> ImageUploadResult | ImageUploadInvalidResponseOutput:
    """Validate the existing JSON result without exposing malformed or unknown fields."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("image upload output exceeds its byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_image_upload_keys,
            parse_constant=_reject_image_upload_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("image upload output must be a JSON object")
        _validate_image_upload_json_tree(payload)
        if "error" in payload:
            return _IMAGE_UPLOAD_ERROR_ADAPTER.validate_python(payload, strict=True)

        status = payload.get("status")
        if status == "desired_state_observed":
            adapter_name = (
                "existing_state" if "size_bytes" in payload else "reconciled_state"
            )
        elif status == "conflict":
            adapter_name = (
                "conflict_preview" if "overwrite_supported" in payload else "confirmed_conflict"
            )
        elif status == "overwrite_unsupported":
            adapter_name = "conflict_preview"
        elif status in {"blocked_by_policy", "policy_unavailable"}:
            adapter_name = "policy"
        elif status in {"preview", "plan_changed", "uncertain", "uploaded"}:
            adapter_name = status
        else:
            raise ValueError("image upload output status is not supported")
        return _IMAGE_UPLOAD_ADAPTERS[adapter_name].validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError, RecursionError):
        return _INVALID_IMAGE_UPLOAD_OUTPUT
