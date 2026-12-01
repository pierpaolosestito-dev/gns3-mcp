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
    field_validator,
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
_API_KEY_NAME = Annotated[StrictStr, StringConstraints(min_length=1, max_length=128)]
_API_KEY_PREFIX = Annotated[StrictStr, StringConstraints(pattern=r"^gns3_[0-9a-f]{3}$")]
_TIMESTAMP = Annotated[StrictStr, StringConstraints(min_length=1, max_length=64)]
_API_KEY_LIMIT = 2048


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


class AccessApiKeyMetadata(_AccessOutputModel):
    api_key_id: _UUID_TEXT
    name: _API_KEY_NAME
    key_prefix: _API_KEY_PREFIX
    created_at: _TIMESTAMP | None
    last_used_at: _TIMESTAMP | None
    revoked: StrictBool

    @field_validator("created_at", "last_used_at")
    @classmethod
    def validate_timestamps(cls, value: str | None) -> str | None:
        if value is not None:
            from datetime import datetime

            datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value


class AccessApiKeyLimits(_AccessOutputModel):
    response_bytes: Literal[1_048_576]
    record_limit: Literal[_API_KEY_LIMIT]
    name_characters: Literal[128]
    prefix_characters: Literal[8]
    deadline_seconds: Literal[30]
    output_bytes: Literal[1_048_576]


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


class AccessApiKeyListComplete(_AccessOutputModel):
    status: Literal["complete"]
    scope: Literal["authenticated_user_owned_api_key_metadata"]
    count: Annotated[StrictInt, Field(ge=0, le=_API_KEY_LIMIT)]
    api_keys: list[AccessApiKeyMetadata] = Field(max_length=_API_KEY_LIMIT)
    limits: AccessApiKeyLimits

    @model_validator(mode="after")
    def count_matches_records(self) -> "AccessApiKeyListComplete":
        if self.count != len(self.api_keys):
            raise ValueError("API key inventory count does not match records")
        if len({item.api_key_id for item in self.api_keys}) != len(self.api_keys):
            raise ValueError("API key inventory contains duplicate IDs")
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
AccessApiKeyListOutput = AccessApiKeyListComplete | AccessError | AccessInvalidResponse

_WHOAMI_ADAPTER = TypeAdapter(AccessWhoAmIOutput)
_PRIVILEGE_CATALOG_ADAPTER = TypeAdapter(AccessPrivilegeCatalogOutput)
_API_KEY_LIST_ADAPTER = TypeAdapter(AccessApiKeyListOutput)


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


def structure_access_api_key_list_output(value: str) -> AccessApiKeyListOutput:
    """Validate emitted metadata and reject any output that includes unknown fields."""
    return _structure(value, _API_KEY_LIST_ADAPTER)
