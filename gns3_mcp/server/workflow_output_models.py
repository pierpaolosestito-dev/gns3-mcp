"""Shared strict output boundary for server-owned guest workflow tools."""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError, model_serializer


class WorkflowOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler: Any) -> Any:
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class WorkflowOutputInvalidResponse(WorkflowOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["workflow_output_invalid"]


def parse_workflow_output(value: Any, adapter: TypeAdapter[Any]) -> Any:
    """Validate the existing JSON text without returning schema errors or input."""
    try:
        if not isinstance(value, str):
            raise ValueError
        return adapter.validate_python(json.loads(value), strict=True)
    except (TypeError, ValueError, ValidationError):
        return WorkflowOutputInvalidResponse(
            status="invalid_response",
            failure_category="workflow_output_invalid",
        )
