"""Strict structured output models for the controller symbol inventory tool."""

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

from models import SymbolInfo


_MAX_SYMBOL_RECORDS = 5_000
_MAX_SYMBOL_OUTPUT_BYTES = 2 * 1024 * 1024
_LIMITATION_PAGINATION = "GNS3 returns the full symbol list in one unpaginated response."
_LIMITATION_RENDERING = (
    "Inventory metadata does not prove that a symbol can be rendered by every client."
)


class _SymbolInventoryOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class SymbolInventoryFiltersOutput(_SymbolInventoryOutputModel):
    include_builtin: StrictBool
    include_custom: StrictBool


class SymbolInventoryAvailableOutput(_SymbolInventoryOutputModel):
    status: Literal["ok"]
    scope: Literal["controller_symbol_inventory"]
    pagination: Literal["not_supported_by_gns3_api"]
    complete: Literal[True]
    server_symbol_count: Annotated[StrictInt, Field(ge=0, le=_MAX_SYMBOL_RECORDS)]
    returned_count: Annotated[StrictInt, Field(ge=0, le=_MAX_SYMBOL_RECORDS)]
    filters: SymbolInventoryFiltersOutput
    symbols: list[SymbolInfo] = Field(max_length=_MAX_SYMBOL_RECORDS)
    limitations: list[Literal[_LIMITATION_PAGINATION, _LIMITATION_RENDERING]] = Field(
        min_length=2, max_length=2
    )

    @model_validator(mode="after")
    def validate_inventory_counts(self) -> "SymbolInventoryAvailableOutput":
        expected_count = sum(
            1
            for symbol in self.symbols
            if (symbol.builtin and self.filters.include_builtin)
            or (not symbol.builtin and self.filters.include_custom)
        )
        if (
            self.returned_count != len(self.symbols)
            or self.returned_count != expected_count
            or self.returned_count > self.server_symbol_count
            or self.limitations != [_LIMITATION_PAGINATION, _LIMITATION_RENDERING]
        ):
            raise ValueError("symbol inventory counts, filters, or limitations are inconsistent")
        return self


class SymbolInventoryErrorOutput(_SymbolInventoryOutputModel):
    status: Literal["error"]
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    message: Literal[
        "The bounded GNS3 symbol inventory could not be read or validated."
    ]
    complete: Literal[False]
    next_action: Literal[
        "Check Symbol.Audit permission and the controller symbol inventory size; "
        "the tool does not return partial inventories."
    ]


class SymbolInventoryInvalidResponseOutput(_SymbolInventoryOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["symbol_inventory_output_invalid"]


SymbolInventoryOutput = Union[
    SymbolInventoryAvailableOutput,
    SymbolInventoryErrorOutput,
    SymbolInventoryInvalidResponseOutput,
]
_SYMBOL_INVENTORY_OUTPUT_ADAPTER = TypeAdapter(SymbolInventoryOutput)


def structure_symbol_inventory_output(value: str) -> SymbolInventoryOutput:
    """Validate the existing JSON text and return a fixed result on shape drift."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_SYMBOL_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        return _SYMBOL_INVENTORY_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError, RecursionError):
        return SymbolInventoryInvalidResponseOutput(
            status="invalid_response",
            failure_category="symbol_inventory_output_invalid",
        )
