"""Strict structured outputs for read-only GNS3 access tools."""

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
    StringConstraints,
    TypeAdapter,
    ValidationError,
    model_validator,
)


_UUID_TEXT = Annotated[
    StrictStr,
    StringConstraints(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    ),
]
_SHORT_TEXT = Annotated[StrictStr, StringConstraints(min_length=1, max_length=128)]
_DESCRIPTION = Annotated[StrictStr, StringConstraints(max_length=2048)]
_PRIVILEGE_LIMIT = 2048


class _AccessOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class AccessIdentity(_AccessOutputModel):
    user_id: _UUID_TEXT
    username: _SHORT_TEXT
    is_active: StrictBool
    is_superadmin: StrictBool


class AccessPrivilege(_AccessOutputModel):
    privilege_id: _UUID_TEXT
    name: _SHORT_TEXT
    description: _DESCRIPTION | None


class AccessPrivilegeLimits(_AccessOutputModel):
    response_bytes: Literal[1_048_576]
    record_limit: Literal[_PRIVILEGE_LIMIT]
    text_characters: Literal[2048]
    deadline_seconds: Literal[30]
    output_bytes: Literal[1_048_576]


class AccessWhoAmIComplete(_AccessOutputModel):
    status: Literal["complete"]
    identity: AccessIdentity


class AccessPrivilegeCatalogComplete(_AccessOutputModel):
    status: Literal["complete"]
    scope: Literal["controller_privilege_definitions_not_user_grants"]
    count: Annotated[StrictInt, Field(ge=0, le=_PRIVILEGE_LIMIT)]
    privileges: list[AccessPrivilege] = Field(max_length=_PRIVILEGE_LIMIT)
    limits: AccessPrivilegeLimits

    @model_validator(mode="after")
    def count_matches_records(self) -> "AccessPrivilegeCatalogComplete":
        if self.count != len(self.privileges):
            raise ValueError("privilege catalog count does not match records")
        return self


class AccessError(_AccessOutputModel):
    status: Literal["error"]
    failure_category: Literal[
        "controller_unavailable",
        "response_too_large",
        "deadline_exceeded",
        "invalid_upstream_response",
        "output_limit_exceeded",
    ]


class AccessInvalidResponse(_AccessOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["output_invalid"]


AccessWhoAmIOutput = AccessWhoAmIComplete | AccessError | AccessInvalidResponse
AccessPrivilegeCatalogOutput = (
    AccessPrivilegeCatalogComplete | AccessError | AccessInvalidResponse
)

_WHOAMI_ADAPTER = TypeAdapter(AccessWhoAmIOutput)
_PRIVILEGE_CATALOG_ADAPTER = TypeAdapter(AccessPrivilegeCatalogOutput)


def _structure(value: str, adapter: TypeAdapter):
    try:
        if not isinstance(value, str):
            raise ValueError
        return adapter.validate_python(json.loads(value), strict=True)
    except (TypeError, ValueError, ValidationError):
        return AccessInvalidResponse(
            status="invalid_response",
            failure_category="output_invalid",
        )


def structure_access_whoami_output(value: str) -> AccessWhoAmIOutput:
    """Validate emitted JSON and replace invalid results with a fixed response."""
    return _structure(value, _WHOAMI_ADAPTER)


def structure_access_privilege_catalog_output(value: str) -> AccessPrivilegeCatalogOutput:
    """Validate emitted JSON and replace invalid results with a fixed response."""
    return _structure(value, _PRIVILEGE_CATALOG_ADAPTER)
