"""MCP boundary scalar types with JSON-native numeric validation."""

import math
from typing import Annotated

from pydantic import BeforeValidator


def _finite_json_number(value: object) -> float:
    """Accept JSON integer/decimal values, preserving rejection of strings and booleans."""
    if type(value) not in {int, float}:
        raise ValueError("must be a JSON number")
    try:
        normalized = float(value)
    except (OverflowError, ValueError):
        raise ValueError("must be a finite JSON number") from None
    if not math.isfinite(normalized):
        raise ValueError("must be a finite JSON number")
    return normalized


MCPFloat = Annotated[float, BeforeValidator(_finite_json_number)]
