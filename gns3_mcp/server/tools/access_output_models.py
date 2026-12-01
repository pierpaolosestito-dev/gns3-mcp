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
_SHA256 = Annotated[StrictStr, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
_PREVIEW_NONCE = Annotated[StrictStr, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
_API_KEY_BEARER = Annotated[
    StrictStr,
    StringConstraints(
        pattern=(
            r"^gns3_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-"
            r"[0-9a-f]{12}_[0-9a-f]{64}$"
        ),
        min_length=106,
        max_length=106,
    ),
]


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


class AccessApiKeyCreatePlan(_AccessOutputModel):
    action: Literal["create"]
    scope: Literal["authenticated_user_owned_api_key"]
    owner_user_id: _UUID_TEXT
    name: _API_KEY_NAME
    preview_nonce: _PREVIEW_NONCE
    preview_ttl_seconds: Literal[300]
    effects: list[Literal["Create one API key inheriting this user's GNS3 privileges."]] = Field(
        min_length=1, max_length=1
    )
    secret_delivery: Literal["Full bearer returned once in the confirmed result only."]
    plan_sha256: _SHA256


class AccessApiKeyCreatePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessApiKeyCreatePlan


class AccessApiKeyCreated(_AccessOutputModel):
    status: Literal["created"]
    plan_sha256: _SHA256
    api_key_id: _UUID_TEXT
    name: _API_KEY_NAME
    key_prefix: _API_KEY_PREFIX
    created_at: _TIMESTAMP | None
    api_key: _API_KEY_BEARER

    @field_validator("created_at")
    @classmethod
    def validate_created_at(cls, value: str | None) -> str | None:
        if value is not None:
            from datetime import datetime

            datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value

    @model_validator(mode="after")
    def bearer_matches_metadata(self) -> "AccessApiKeyCreated":
        if (
            not self.api_key.startswith(f"gns3_{self.api_key_id}_")
            or self.key_prefix != self.api_key[:8]
        ):
            raise ValueError("created API key metadata does not match the bearer")
        return self


class AccessApiKeyCreateUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    failure_category: Literal[
        "timeout",
        "response_too_large",
        "response_parse_error",
        "request_error",
        "unexpected_status",
        "invalid_upstream_response",
    ]
    plan_sha256: _SHA256
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not repeat create. List this user's API key metadata and identify any newly created key "
        "before deciding whether to revoke or delete it."
    ]


class AccessApiKeyLifecyclePlan(_AccessOutputModel):
    action: Literal["revoke", "restore", "delete"]
    scope: Literal["authenticated_user_owned_api_key"]
    owner_user_id: _UUID_TEXT
    api_key_id: _UUID_TEXT
    name: _API_KEY_NAME
    key_prefix: _API_KEY_PREFIX
    created_at: _TIMESTAMP | None
    current_revoked: StrictBool
    desired_state: Literal["revoked", "active", "deleted"]
    planned_change: StrictBool
    deletion_permanent: StrictBool
    conditional_update: Literal[
        "unsupported; GNS3 has no ETag or If-Match for this route"
    ]
    effects: list[
        Literal[
            "Immediately disable this key; it can later be restored.",
            "Re-enable this previously revoked key.",
            "Permanently remove this key; this cannot be undone.",
        ]
    ] = Field(min_length=1, max_length=1)
    plan_sha256: _SHA256

    @field_validator("created_at")
    @classmethod
    def validate_created_at(cls, value: str | None) -> str | None:
        if value is not None:
            from datetime import datetime

            datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value

    @model_validator(mode="after")
    def plan_matches_action(self) -> "AccessApiKeyLifecyclePlan":
        expected = {
            "revoke": ("revoked", self.current_revoked is not True, False),
            "restore": ("active", self.current_revoked is not False, False),
            "delete": ("deleted", True, True),
        }[self.action]
        effect = {
            "revoke": "Immediately disable this key; it can later be restored.",
            "restore": "Re-enable this previously revoked key.",
            "delete": "Permanently remove this key; this cannot be undone.",
        }[self.action]
        if (
            self.desired_state != expected[0]
            or self.planned_change != expected[1]
            or self.deletion_permanent != expected[2]
            or self.effects != [effect]
        ):
            raise ValueError("API key lifecycle plan is inconsistent")
        return self


class AccessApiKeyLifecyclePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessApiKeyLifecyclePlan


class AccessApiKeyLifecycleComplete(_AccessOutputModel):
    status: Literal["complete"]
    action: Literal["revoke", "restore", "delete"]
    api_key_id: _UUID_TEXT
    plan_sha256: _SHA256
    outcome: Literal["changed", "already_in_desired_state"]
    desired_state: Literal["revoked", "active", "deleted"]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed"]
    desired_state_observed: Literal[True]
    causality_established: Literal[False]
    automatic_retry: Literal[False]


class AccessApiKeyLifecycleUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["revoke", "restore", "delete"]
    api_key_id: _UUID_TEXT
    plan_sha256: _SHA256
    failure_category: Literal[
        "timeout",
        "response_too_large",
        "response_parse_error",
        "unexpected_status",
        "request_error",
        "response_schema_mismatch",
        "unexpected_response_body",
        "invalid_response_length",
        "unexpected_response_encoding",
        "readback_unavailable",
        "desired_state_not_observed",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "not_observed", "unknown"]
    desired_state_observed: StrictBool | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not retry. Inspect current API key metadata and create a fresh preview "
        "before any further mutation."
    ]


class AccessError(_AccessOutputModel):
    status: Literal["error"]
    failure_category: Literal[
        "controller_unavailable",
        "response_too_large",
        "deadline_exceeded",
        "invalid_upstream_response",
        "output_limit_exceeded",
        "invalid_arguments",
        "invalid_action",
        "invalid_name",
        "invalid_confirmation",
        "inactive_user",
        "plan_changed",
        "mutation_blocked",
        "policy_unavailable",
        "preview_missing_or_expired",
        "invalid_target",
        "owned_key_not_found",
    ]


class AccessInvalidResponse(_AccessOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["output_invalid"]


AccessWhoAmIOutput = AccessWhoAmIComplete | AccessError | AccessInvalidResponse
AccessPrivilegeCatalogOutput = (
    AccessPrivilegeCatalogComplete | AccessError | AccessInvalidResponse
)
AccessApiKeyListOutput = AccessApiKeyListComplete | AccessError | AccessInvalidResponse
AccessApiKeyOutput = (
    AccessApiKeyListComplete
    | AccessApiKeyCreatePreview
    | AccessApiKeyCreated
    | AccessApiKeyCreateUncertain
    | AccessApiKeyLifecyclePreview
    | AccessApiKeyLifecycleComplete
    | AccessApiKeyLifecycleUncertain
    | AccessError
    | AccessInvalidResponse
)

_WHOAMI_ADAPTER = TypeAdapter(AccessWhoAmIOutput)
_PRIVILEGE_CATALOG_ADAPTER = TypeAdapter(AccessPrivilegeCatalogOutput)
_API_KEY_LIST_ADAPTER = TypeAdapter(AccessApiKeyListOutput)
_API_KEY_ADAPTER = TypeAdapter(AccessApiKeyOutput)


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


def structure_access_api_key_output(value: str) -> AccessApiKeyOutput:
    """Strictly validate list, preview, secret-once, and uncertain key outcomes."""
    return _structure(value, _API_KEY_ADAPTER)
