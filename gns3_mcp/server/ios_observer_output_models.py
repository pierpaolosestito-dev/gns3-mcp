"""Shared strict output boundaries for the read-only IOS observers."""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictStr,
    TypeAdapter,
    ValidationError,
    model_serializer,
)


IOSObserverCanonicalUUID = Annotated[
    StrictStr,
    Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
]


class IOSObserverOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler: Any) -> Any:
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class IOSObserverInvalidResponse(IOSObserverOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["observer_output_invalid"]


def parse_ios_observer_output(value: Any, adapter: TypeAdapter[Any]) -> Any:
    """Validate an observer's existing JSON string without exposing parser details."""
    try:
        if not isinstance(value, str):
            raise ValueError
        return adapter.validate_python(json.loads(value), strict=True)
    except (TypeError, ValueError, ValidationError):
        return IOSObserverInvalidResponse(
            status="invalid_response",
            failure_category="observer_output_invalid",
        )
