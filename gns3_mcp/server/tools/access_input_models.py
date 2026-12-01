"""Strict structured inputs for controller access management operations."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, SecretStr, StrictBool, StrictStr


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
