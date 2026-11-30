"""Bounded JSON object input shared by dynamic GNS3 property tools."""

from __future__ import annotations

import json
import math
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StrictStr,
    ValidationError,
    model_validator,
)


MAX_JSON_PROPERTY_BYTES = 64 * 1024
MAX_JSON_PROPERTY_DEPTH = 8
MAX_JSON_PROPERTY_ITEMS = 128
MAX_JSON_PROPERTY_NODES = 4096
MAX_JSON_PROPERTY_KEY_CHARS = 256


def _validate_json_value(
    value: object,
    *,
    depth: int,
    active: set[int],
    budget: dict[str, int],
) -> None:
    if depth > MAX_JSON_PROPERTY_DEPTH:
        raise ValueError("JSON property nesting exceeds the supported depth")
    budget["nodes"] += 1
    if budget["nodes"] > MAX_JSON_PROPERTY_NODES:
        raise ValueError("JSON properties contain too many values")

    if value is None or type(value) in {bool, int}:
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("JSON properties must contain finite numbers")
        return
    if type(value) is str:
        budget["chars"] += len(value)
        if budget["chars"] > MAX_JSON_PROPERTY_BYTES:
            raise ValueError("JSON property text exceeds the supported size")
        return
    if type(value) not in {dict, list}:
        raise ValueError("JSON properties must contain only JSON-compatible values")

    identity = id(value)
    if identity in active:
        raise ValueError("JSON properties cannot contain cycles")
    active.add(identity)
    try:
        if type(value) is dict:
            if len(value) > MAX_JSON_PROPERTY_ITEMS:
                raise ValueError("JSON property objects contain too many keys")
            for key, item in value.items():
                if type(key) is not str or len(key) > MAX_JSON_PROPERTY_KEY_CHARS:
                    raise ValueError("JSON property keys must be bounded strings")
                budget["chars"] += len(key)
                if budget["chars"] > MAX_JSON_PROPERTY_BYTES:
                    raise ValueError("JSON property text exceeds the supported size")
                _validate_json_value(
                    item,
                    depth=depth + 1,
                    active=active,
                    budget=budget,
                )
        else:
            if len(value) > MAX_JSON_PROPERTY_ITEMS:
                raise ValueError("JSON property arrays contain too many items")
            for item in value:
                _validate_json_value(
                    item,
                    depth=depth + 1,
                    active=active,
                    budget=budget,
                )
    finally:
        active.remove(identity)


def _validate_bounded_json_object(value: object) -> object:
    if type(value) is not dict:
        raise ValueError("properties must be a JSON object")
    if len(value) > MAX_JSON_PROPERTY_ITEMS:
        raise ValueError("JSON property objects contain too many keys")
    _validate_json_value(value, depth=0, active=set(), budget={"nodes": 0, "chars": 0})
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError, UnicodeError, RecursionError):
        raise ValueError("properties must be a bounded JSON object") from None
    if len(encoded) > MAX_JSON_PROPERTY_BYTES:
        raise ValueError("JSON properties exceed the 64 KiB input limit")
    return value


class JSONProperties(BaseModel):
    """Open-key object whose values use JSON types and share recursive limits."""

    __pydantic_extra__: dict[
        Annotated[StrictStr, Field(max_length=MAX_JSON_PROPERTY_KEY_CHARS)], JsonValue
    ] = Field(init=False, max_length=MAX_JSON_PROPERTY_ITEMS)

    model_config = ConfigDict(
        extra="allow",
        strict=True,
        frozen=True,
        hide_input_in_errors=True,
    )

    @model_validator(mode="before")
    @classmethod
    def validate_bounded_object(cls, value: Any) -> Any:
        return _validate_bounded_json_object(value)


def normalize_json_properties(value: object | None) -> dict[str, JsonValue] | None:
    """Return a validated plain dictionary without exposing invalid property values."""
    if value is None:
        return None
    try:
        parsed = JSONProperties.model_validate(value, strict=True)
    except ValidationError:
        raise ValueError("properties do not match the bounded JSON object schema") from None
    return parsed.model_dump(mode="json")
