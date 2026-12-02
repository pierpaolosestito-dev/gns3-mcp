"""Strict structured output for exact controller image deletion."""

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
    TypeAdapter,
    ValidationError,
    model_serializer,
    model_validator,
)


_MAX_OUTPUT_BYTES = 32 * 1024
_SHA256 = r"^[0-9a-f]{64}$"


class _ImageDeleteOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class ImageDeleteImageOutput(_ImageDeleteOutputModel):
    path: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=1024)]
    image_type: Literal["qemu", "ios", "iou"]
    image_size: Annotated[StrictInt, Field(ge=0)]
    checksum: Annotated[StrictStr, Field(max_length=256)]
    checksum_algorithm: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    availability: Literal["unknown", "available", "missing", "unavailable", "invalid"]


class ImageDeleteOutput(_ImageDeleteOutputModel):
    status: Literal[
        "ready_for_confirmation",
        "blocked",
        "not_found",
        "not_found_or_ambiguous",
        "confirmation_required",
        "preview_missing_or_expired",
        "plan_changed",
        "blocked_by_policy",
        "already_absent",
        "deleted",
        "still_present_after_ack",
        "still_present",
        "uncertain",
    ]
    operation: Literal["image_delete"] | None = None
    image: ImageDeleteImageOutput | None = None
    failure_category: Annotated[StrictStr, Field(max_length=512)] | None = None
    references_scanned: StrictBool | None = None
    server_reference_guard: StrictBool | None = None
    atomic_path_fingerprint_precondition: StrictBool | None = None
    warning: Annotated[StrictStr, Field(max_length=2048)] | None = None
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256)] | None = None
    confirmation_required: StrictBool | None = None
    preview_expires_in_seconds: Annotated[StrictInt, Field(ge=0, le=300)] | None = None
    next_action: Annotated[StrictStr, Field(max_length=2048)] | None = None
    controller_mutation_attempted: StrictBool | None = None
    controller_acknowledged: StrictBool | None = None
    readback_state: Literal["present", "absent", "unknown"] | None = None
    causality_established: Literal[False] | None = None
    automatic_retry: Literal[False] | None = None
    message: Annotated[StrictStr, Field(max_length=2048)] | None = None
    dispatch_error: Annotated[StrictStr, Field(max_length=512)] | None = None
    readback_error: Annotated[StrictStr, Field(max_length=512)] | None = None
    path_now_contains_different_image: StrictBool | None = None

    @model_validator(mode="after")
    def validate_status_fields(self) -> "ImageDeleteOutput":
        if self.status == "ready_for_confirmation":
            if (
                self.operation != "image_delete"
                or self.image is None
                or self.references_scanned is not False
                or self.server_reference_guard is not True
                or self.atomic_path_fingerprint_precondition is not False
                or self.plan_sha256 is None
                or self.confirmation_required is not True
                or self.preview_expires_in_seconds is None
                or self.warning is None
                or self.controller_mutation_attempted is not False
            ):
                raise ValueError("image delete preview fields are incomplete")
        if self.status == "already_absent":
            if (
                self.image is None
                or self.controller_mutation_attempted is not False
                or self.causality_established is not False
            ):
                raise ValueError("already-absent result fields are inconsistent")
        if self.status in {
            "deleted",
            "still_present_after_ack",
            "still_present",
            "uncertain",
        }:
            if (
                self.operation != "image_delete"
                or self.image is None
                or self.controller_mutation_attempted is not True
                or self.controller_acknowledged is None
                or self.readback_state is None
                or self.causality_established is not False
                or self.automatic_retry is not False
            ):
                raise ValueError("image delete outcome fields are incomplete")
        return self


class ImageDeleteInvalidResponseOutput(_ImageDeleteOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["image_delete_output_invalid"]


ImageDeleteToolOutput = ImageDeleteOutput | ImageDeleteInvalidResponseOutput
_IMAGE_DELETE_OUTPUT_ADAPTER = TypeAdapter(ImageDeleteToolOutput)


def structure_image_delete_output(value: str) -> ImageDeleteToolOutput:
    """Validate the bounded JSON result and replace malformed output safely."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        return _IMAGE_DELETE_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError, RecursionError):
        return ImageDeleteInvalidResponseOutput(
            status="invalid_response",
            failure_category="image_delete_output_invalid",
        )
