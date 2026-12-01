"""Strict structured inputs for controller access management operations."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    StrictBool,
    StrictStr,
    StringConstraints,
    model_validator,
)


_ACL_UUID = Annotated[
    StrictStr,
    StringConstraints(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    ),
]
_ACL_PATH = Annotated[StrictStr, StringConstraints(min_length=1, max_length=2048, pattern=r"^/.*$")]


class AccessAclCreateRequest(BaseModel):
    """Strict create payload with exactly one principal and explicit policy flags."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    ace_type: Literal["user", "group"]
    path: _ACL_PATH
    role_id: _ACL_UUID
    user_id: _ACL_UUID | None = None
    group_id: _ACL_UUID | None = None
    allowed: StrictBool
    propagate: StrictBool

    @model_validator(mode="after")
    def validate_principal(self) -> "AccessAclCreateRequest":
        if (self.ace_type == "user" and (self.user_id is None or self.group_id is not None)) or (
            self.ace_type == "group" and (self.group_id is None or self.user_id is not None)
        ):
            raise ValueError("exactly one principal matching ace_type is required")
        return self


class AccessAclUpdatePatch(BaseModel):
    """Strict ACL patch preserving omission separately from explicit nulls."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    ace_type: Literal["user", "group"] | None = None
    path: _ACL_PATH | None = None
    role_id: _ACL_UUID | None = None
    user_id: _ACL_UUID | None = None
    group_id: _ACL_UUID | None = None
    allowed: StrictBool | None = None
    propagate: StrictBool | None = None

    @model_validator(mode="after")
    def validate_patch(self) -> "AccessAclUpdatePatch":
        fields = self.model_fields_set
        if not fields:
            raise ValueError("at least one ACL field must be provided")
        for field in fields - {"user_id", "group_id", "allowed", "propagate"}:
            if getattr(self, field) is None:
                raise ValueError(f"ACL field {field} cannot be null")
        return self


class AccessUserUpdatePatch(BaseModel):
    """Partial user update preserving omitted fields separately from explicit nulls."""

    model_config = ConfigDict(
        extra="forbid", strict=True, hide_input_in_errors=True
    )

    username: StrictStr | None = Field(
        default=None,
        min_length=3,
        max_length=128,
        pattern=r"^[A-Za-z0-9_-]+$",
    )
    email: StrictStr | None = Field(default=None, min_length=1, max_length=320)
    full_name: StrictStr | None = Field(default=None, max_length=512)
    is_active: StrictBool | None = None
    password: SecretStr | None = Field(default=None, min_length=8, max_length=100)


class AccessRoleUpdatePatch(BaseModel):
    """Strict partial role metadata preserving omitted fields from explicit nulls."""

    model_config = ConfigDict(
        extra="forbid", strict=True, hide_input_in_errors=True
    )

    name: StrictStr | None = Field(default=None, max_length=256)
    description: StrictStr | None = Field(default=None, max_length=2048)
