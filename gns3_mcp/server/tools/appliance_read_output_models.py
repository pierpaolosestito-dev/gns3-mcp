"""Strict structured output models for appliance list/get tool branches."""

from __future__ import annotations

import json
import math
from typing import Annotated, Any, Literal, Union
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_serializer,
    model_validator,
)


_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_APPLIANCES = 200
_MAX_APPLIANCE_RECORDS = 20_000
_MAX_JSON_DEPTH = 32
_MAX_JSON_VALUES = 100_000
_MAX_JSON_STRING_LENGTH = 1024 * 1024
_MAX_JSON_KEY_LENGTH = 512
_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"

ApplianceScalar = StrictStr | StrictInt | StrictFloat | StrictBool | None


class _ApplianceReadOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class ApplianceSummaryOutput(_ApplianceReadOutputModel):
    appliance_id: StrictStr | None
    name: StrictStr | None
    registry_version: ApplianceScalar
    category: StrictStr | dict[StrictStr, ApplianceScalar] | None
    vendor_name: StrictStr | None
    product_name: StrictStr | None
    availability: ApplianceScalar
    status: ApplianceScalar
    versions: list[ApplianceScalar] = Field(max_length=10_000)


class ApplianceListOutput(_ApplianceReadOutputModel):
    scope: Literal["local_controller_appliance_definitions"]
    registry_update_requested: Literal[False]
    count: Annotated[StrictInt, Field(ge=0, le=_MAX_APPLIANCES)]
    total_matches: Annotated[StrictInt, Field(ge=0, le=_MAX_APPLIANCE_RECORDS)]
    limit: Annotated[StrictInt, Field(ge=1, le=_MAX_APPLIANCES)]
    search: Annotated[StrictStr, Field(max_length=512)] | None
    appliances: list[ApplianceSummaryOutput] = Field(max_length=_MAX_APPLIANCES)

    @model_validator(mode="after")
    def validate_list_counts(self) -> "ApplianceListOutput":
        if (
            self.count != len(self.appliances)
            or self.count > self.total_matches
            or self.count > self.limit
        ):
            raise ValueError("appliance list counts do not match the returned summaries")
        return self


def _validate_json_tree(root: dict[str, Any]) -> None:
    stack: list[tuple[Any, int]] = [(root, 0)]
    value_count = 0
    while stack:
        value, depth = stack.pop()
        value_count += 1
        if depth > _MAX_JSON_DEPTH or value_count > _MAX_JSON_VALUES:
            raise ValueError("appliance definition exceeds the structured JSON tree bounds")
        if type(value) is dict:
            for key, child in value.items():
                if (
                    not isinstance(key, str)
                    or len(key) > _MAX_JSON_KEY_LENGTH
                    or key.casefold() in {"download_url", "direct_download_url"}
                ):
                    raise ValueError("appliance definition contains an invalid or private field")
                stack.append((child, depth + 1))
        elif type(value) is list:
            stack.extend((child, depth + 1) for child in value)
        elif isinstance(value, str):
            if len(value) > _MAX_JSON_STRING_LENGTH:
                raise ValueError("appliance definition contains an oversized string")
        elif value is None or type(value) in {bool, int}:
            continue
        elif type(value) is float and math.isfinite(value):
            continue
        else:
            raise ValueError("appliance definition contains a non-JSON value")


class ApplianceGetOutput(_ApplianceReadOutputModel):
    status: Literal["available"]
    read_only: Literal[True]
    scope: Literal["local_controller_appliance_definition"]
    registry_update_requested: Literal[False]
    appliance_id: Annotated[StrictStr, Field(pattern=_UUID_PATTERN)]
    details_included: Literal[True]
    appliance: dict[str, Any]

    @field_validator("appliance")
    @classmethod
    def validate_appliance_tree(cls, value: dict[str, Any]) -> dict[str, Any]:
        if type(value) is not dict:
            raise ValueError("appliance definition must be a JSON object")
        _validate_json_tree(value)
        return value

    @model_validator(mode="after")
    def validate_appliance_identity(self) -> "ApplianceGetOutput":
        response_id = self.appliance.get("appliance_id")
        if not isinstance(response_id, str) or str(UUID(response_id)).casefold() != self.appliance_id:
            raise ValueError("appliance definition ID does not match the requested UUID")
        return self


class ApplianceReadErrorOutput(_ApplianceReadOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    error_code: Annotated[StrictStr, Field(max_length=128)] | None
    details: Annotated[StrictStr, Field(max_length=2_048)] | None
    suggested_action: Annotated[StrictStr, Field(max_length=2_048)] | None
    context: None
    field: Annotated[StrictStr, Field(max_length=128)] | None
    operation_index: Annotated[StrictInt, Field(ge=0)] | None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=64)]


class ApplianceReadInvalidResponseOutput(_ApplianceReadOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["appliance_read_output_invalid"]


ApplianceReadOutput = Union[
    ApplianceListOutput,
    ApplianceGetOutput,
    ApplianceReadErrorOutput,
    ApplianceReadInvalidResponseOutput,
]
_APPLIANCE_LIST_ADAPTER = TypeAdapter(ApplianceListOutput)
_APPLIANCE_ERROR_ADAPTER = TypeAdapter(ApplianceReadErrorOutput)


def structure_appliance_read_output(
    value: str,
    *,
    action: str,
    appliance_id: str | None = None,
    limit: int = 50,
    search: str | None = None,
) -> ApplianceReadOutput:
    """Validate bounded read-only JSON while leaving mutating branches to their caller."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        if not isinstance(payload, dict):
            raise ValueError
        if "error" in payload:
            return _APPLIANCE_ERROR_ADAPTER.validate_python(payload, strict=True)
        if action == "list":
            result = _APPLIANCE_LIST_ADAPTER.validate_python(payload, strict=True)
            if result.limit != limit or result.search != search:
                raise ValueError("appliance list filters do not match the request")
            return result
        if action == "get" and isinstance(appliance_id, str) and len(appliance_id) == 36:
            canonical_id = str(UUID(appliance_id))
            if canonical_id.casefold() != appliance_id.casefold():
                raise ValueError("requested appliance ID is not a canonical UUID")
            response_id = payload.get("appliance_id")
            if not isinstance(response_id, str) or str(UUID(response_id)) != canonical_id:
                raise ValueError("GNS3 appliance response ID does not match the request")
            return ApplianceGetOutput(
                status="available",
                read_only=True,
                scope="local_controller_appliance_definition",
                registry_update_requested=False,
                appliance_id=canonical_id,
                details_included=True,
                appliance=payload,
            )
        raise ValueError("appliance read action or target is invalid")
    except (TypeError, ValueError, ValidationError, RecursionError):
        return ApplianceReadInvalidResponseOutput(
            status="invalid_response",
            failure_category="appliance_read_output_invalid",
        )
