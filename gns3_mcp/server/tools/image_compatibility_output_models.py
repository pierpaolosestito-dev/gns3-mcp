"""Strict structured output models for image compatibility queries."""

from __future__ import annotations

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


_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_CHECKSUMS = 1_000
_MAX_COMPATIBILITY_MATCHES = 10_000
_MD5_PATTERN = r"^[a-fA-F0-9]{32}$"
_CATALOG_NOTE = (
    "Known sizes can help avoid hashing obvious nonmatches; size alone "
    "does not identify an appliance image."
)
_CHECK_NOTE = (
    "A match identifies appliance definitions with the same checksum. It does not prove "
    "that the image is installed, reachable by a selected compute, bootable, or licensed for use."
)


class _ImageCompatibilityOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class ImageCompatibilityCatalogOutput(_ImageCompatibilityOutputModel):
    image_sizes: list[StrictInt] = Field(max_length=1_000_000)
    has_unknown_sizes: StrictBool


class ImageCompatibilityMatchOutput(_ImageCompatibilityOutputModel):
    name: Annotated[StrictStr, Field(max_length=4_096)]
    version: Annotated[StrictStr, Field(max_length=4_096)]
    missing_images: list[Annotated[StrictStr, Field(max_length=4_096)]] = Field(
        max_length=_MAX_COMPATIBILITY_MATCHES
    )
    downloadable_images: list[Annotated[StrictStr, Field(max_length=4_096)]] = Field(
        max_length=_MAX_COMPATIBILITY_MATCHES
    )


class ImageCompatibilityResultOutput(_ImageCompatibilityOutputModel):
    checksum: Annotated[StrictStr, Field(pattern=_MD5_PATTERN, min_length=32, max_length=32)]
    matches: list[ImageCompatibilityMatchOutput] = Field(
        max_length=_MAX_COMPATIBILITY_MATCHES
    )


class ImageCompatibilityCatalogActionOutput(_ImageCompatibilityOutputModel):
    action: Literal["catalog"]
    catalog: ImageCompatibilityCatalogOutput
    note: Literal[_CATALOG_NOTE]


class ImageCompatibilityCheckActionOutput(_ImageCompatibilityOutputModel):
    action: Literal["check"]
    checksum_type: Literal["MD5"]
    count: Annotated[StrictInt, Field(ge=0, le=_MAX_CHECKSUMS)]
    results: list[ImageCompatibilityResultOutput] = Field(max_length=_MAX_CHECKSUMS)
    note: Literal[_CHECK_NOTE]

    @model_validator(mode="after")
    def validate_result_count(self) -> "ImageCompatibilityCheckActionOutput":
        if self.count != len(self.results):
            raise ValueError("compatibility count must match the result list")
        return self


class ImageCompatibilityErrorContextOutput(_ImageCompatibilityOutputModel):
    action: Literal["catalog", "check"]
    checksum_count: Annotated[StrictInt, Field(ge=0, le=_MAX_CHECKSUMS)]
    exception: Annotated[StrictStr, Field(max_length=2_048)] | None = None


class ImageCompatibilityErrorOutput(_ImageCompatibilityOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    error_code: Annotated[StrictStr, Field(max_length=128)] | None = None
    details: Annotated[StrictStr, Field(max_length=2_048)] | None = None
    suggested_action: Annotated[StrictStr, Field(max_length=2_048)] | None = None
    context: ImageCompatibilityErrorContextOutput | None = None
    field: Annotated[StrictStr, Field(max_length=128)] | None = None
    operation_index: Annotated[StrictInt, Field(ge=0)] | None = None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=64)]


class ImageCompatibilityInvalidResponseOutput(_ImageCompatibilityOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["image_compatibility_output_invalid"]


ImageCompatibilityOutput = Union[
    ImageCompatibilityCatalogActionOutput,
    ImageCompatibilityCheckActionOutput,
    ImageCompatibilityErrorOutput,
    ImageCompatibilityInvalidResponseOutput,
]
_IMAGE_COMPATIBILITY_OUTPUT_ADAPTER = TypeAdapter(ImageCompatibilityOutput)


def structure_image_compatibility_output(value: str) -> ImageCompatibilityOutput:
    """Validate legacy JSON text and reject oversized or unrecognized shapes."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        return _IMAGE_COMPATIBILITY_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError, RecursionError):
        return ImageCompatibilityInvalidResponseOutput(
            status="invalid_response",
            failure_category="image_compatibility_output_invalid",
        )
