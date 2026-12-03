"""Strict structured output models for the controller image inventory tool."""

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
MAX_IMAGE_INVENTORY_RECORDS = 20_000


class _ImageInventoryOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ImageTypeFilter = Annotated[StrictStr, Field(max_length=32)]
AvailabilityFilter = Annotated[StrictStr, Field(max_length=32)]
FilenameFilter = Annotated[StrictStr, Field(max_length=1_024)]


class ImageInventoryFiltersOutput(_ImageInventoryOutputModel):
    image_type: ImageTypeFilter | None = None
    availability: AvailabilityFilter | None = None
    name: FilenameFilter | None = None


class ImageInventoryRecordOutput(_ImageInventoryOutputModel):
    filename: Annotated[StrictStr, Field(max_length=8_192)]
    path: Annotated[StrictStr, Field(max_length=8_192)]
    reference: Annotated[StrictStr, Field(max_length=8_192)] | None = None
    image_type: Annotated[StrictStr, Field(max_length=128)]
    image_size: Annotated[StrictInt, Field(ge=0)]
    checksum: Annotated[StrictStr, Field(max_length=256)]
    checksum_algorithm: Annotated[StrictStr, Field(max_length=64)]
    availability: Annotated[StrictStr, Field(max_length=64)]
    last_seen_at: Annotated[StrictStr, Field(max_length=64)] | None = None
    last_verified_at: Annotated[StrictStr, Field(max_length=64)] | None = None
    created_at: Annotated[StrictStr, Field(max_length=64)] | None = None
    updated_at: Annotated[StrictStr, Field(max_length=64)] | None = None


class ImageInventoryAvailableOutput(_ImageInventoryOutputModel):
    status: Literal["available", "partial"]
    read_only: Literal[True]
    scope: Literal["controller_image_inventory"]
    compute_scope: Literal["not_provided_by_controller_api"]
    filters: ImageInventoryFiltersOutput
    count: Annotated[StrictInt, Field(ge=0)]
    returned_count: Annotated[
        StrictInt, Field(ge=0, le=MAX_IMAGE_INVENTORY_RECORDS)
    ]
    omitted_count: Annotated[StrictInt, Field(ge=0)]
    truncated: StrictBool
    record_limit_reached: StrictBool
    output_limit_reached: StrictBool
    record_limit: Literal[MAX_IMAGE_INVENTORY_RECORDS]
    output_byte_limit: Literal[_MAX_OUTPUT_BYTES]
    images: list[ImageInventoryRecordOutput] = Field(
        max_length=MAX_IMAGE_INVENTORY_RECORDS
    )

    @model_validator(mode="after")
    def validate_inventory_counts(self) -> "ImageInventoryAvailableOutput":
        expected_output_limit = self.returned_count < min(
            self.count, MAX_IMAGE_INVENTORY_RECORDS
        )
        if (
            self.count != self.returned_count + self.omitted_count
            or self.returned_count != len(self.images)
            or self.truncated != (self.omitted_count > 0)
            or self.record_limit_reached
            != (self.count > MAX_IMAGE_INVENTORY_RECORDS)
            or self.output_limit_reached != expected_output_limit
            or self.status != ("partial" if self.omitted_count else "available")
        ):
            raise ValueError("image inventory counts and limit flags are inconsistent")
        return self


class ImageInventoryErrorContextOutput(_ImageInventoryOutputModel):
    scope: Literal["controller_image_inventory"]
    filter_fields: list[Literal["image_type", "availability", "name"]] | None = Field(
        default=None, max_length=3
    )


class ImageInventoryErrorOutput(_ImageInventoryOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    error_code: Annotated[StrictStr, Field(max_length=128)] | None = None
    details: Annotated[StrictStr, Field(max_length=2_048)] | None = None
    suggested_action: Annotated[StrictStr, Field(max_length=2_048)] | None = None
    context: ImageInventoryErrorContextOutput | None = None
    field: Annotated[StrictStr, Field(max_length=128)] | None = None
    operation_index: Annotated[StrictInt, Field(ge=0)] | None = None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=64)]


class ImageInventoryInvalidResponseOutput(_ImageInventoryOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["image_inventory_output_invalid"]


ImageInventoryOutput = Union[
    ImageInventoryAvailableOutput,
    ImageInventoryErrorOutput,
    ImageInventoryInvalidResponseOutput,
]
_IMAGE_INVENTORY_OUTPUT_ADAPTER = TypeAdapter(ImageInventoryOutput)


def structure_image_inventory_output(value: str) -> ImageInventoryOutput:
    """Validate legacy JSON text and reject oversized or unrecognized shapes."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        return _IMAGE_INVENTORY_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError, RecursionError):
        return ImageInventoryInvalidResponseOutput(
            status="invalid_response",
            failure_category="image_inventory_output_invalid",
        )
