"""Strict structured outputs for GNS3 access views and mutations."""

from __future__ import annotations

import hashlib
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
_USER_LIMIT = 2048
_GROUP_LIMIT = 2048
_ROLE_LIMIT = 2048
_ROLE_PRIVILEGE_LIMIT = 2048
_GROUP_MEMBER_LIMIT = 2048
_ACCESS_ACL_LIMIT = 10_000
_ACCESS_ACL_PATH_LIMIT = 2_048
_ACCESS_ACL_ENDPOINT_TYPE = Literal[
    "root", "project", "node", "link", "user", "group", "role", "image", "template", "pool"
]
_ACCESS_ACL_PATH = Annotated[
    StrictStr, StringConstraints(min_length=1, max_length=_ACCESS_ACL_PATH_LIMIT, pattern=r"^/.*$")
]
_ACCESS_ACL_SAMPLE_LIMIT = 32
_GROUP_DELETE_PATH_ACE_LIMIT = 32
_ROLE_DELETE_PATH_ACE_LIMIT = 32
_ROLE_DELETE_ACE_SAMPLE_LIMIT = 32
_USER_USERNAME = Annotated[StrictStr, StringConstraints(min_length=3, max_length=128)]
_USER_UPDATE_USERNAME = Annotated[
    StrictStr,
    StringConstraints(min_length=3, max_length=128, pattern=r"^[A-Za-z0-9_-]+$"),
]
_USER_PROFILE_USERNAME = Annotated[StrictStr, StringConstraints(max_length=128)]
_USER_EMAIL = Annotated[StrictStr, StringConstraints(max_length=320)]
_USER_FULL_NAME = Annotated[StrictStr, StringConstraints(max_length=512)]
_GROUP_NAME = Annotated[StrictStr, StringConstraints(max_length=256)]
_GROUP_CREATE_NAME = Annotated[
    StrictStr,
    StringConstraints(min_length=3, max_length=128, pattern=r"^[A-Za-z0-9_-]+$"),
]
_ROLE_MUTATION_NAME = Annotated[
    StrictStr, StringConstraints(min_length=1, max_length=256)
]
_ROLE_MUTATION_DESCRIPTION = Annotated[StrictStr, StringConstraints(max_length=2048)]
_ROLE_PATCH = dict[Literal["name", "description"], StrictStr | None]
_ROLE_PRIVILEGE_ACCESS_EFFECT = (
    "Role privilege changes may affect access through ACEs; effective rights are not computed."
)
_GROUP_MEMBERSHIP_ACCESS_EFFECT = (
    "Group ACEs may affect access; effective rights are not computed."
)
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


class AccessUser(_AccessOutputModel):
    user_id: _UUID_TEXT
    username: Annotated[StrictStr, StringConstraints(max_length=128)] | None
    is_active: StrictBool
    email: Annotated[StrictStr, StringConstraints(max_length=320)] | None
    full_name: Annotated[StrictStr, StringConstraints(max_length=512)] | None
    last_login: _TIMESTAMP | None
    is_superadmin: StrictBool

    @field_validator("last_login")
    @classmethod
    def validate_last_login(cls, value: str | None) -> str | None:
        if value is not None:
            from datetime import datetime

            datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value


class AccessPrivilege(_AccessOutputModel):
    privilege_id: _UUID_TEXT
    name: _SHORT_TEXT
    description: _DESCRIPTION | None


class AccessRole(_AccessOutputModel):
    role_id: _UUID_TEXT
    name: Annotated[StrictStr, StringConstraints(max_length=256)] | None
    description: _DESCRIPTION | None
    is_builtin: StrictBool
    privileges: list[AccessPrivilege] = Field(max_length=_ROLE_PRIVILEGE_LIMIT)

    @model_validator(mode="after")
    def validate_privileges(self) -> "AccessRole":
        privilege_ids = [item.privilege_id for item in self.privileges]
        privilege_names = [item.name for item in self.privileges]
        if (
            len(set(privilege_ids)) != len(privilege_ids)
            or len(set(privilege_names)) != len(privilege_names)
        ):
            raise ValueError("role privilege assignments contain duplicates")
        return self


class AccessAclEndpoint(_AccessOutputModel):
    endpoint: _ACCESS_ACL_PATH
    endpoint_type: _ACCESS_ACL_ENDPOINT_TYPE

    @model_validator(mode="after")
    def validate_root_endpoint(self) -> "AccessAclEndpoint":
        if (self.endpoint == "/") != (self.endpoint_type == "root"):
            raise ValueError("root ACL endpoint type and path are inconsistent")
        if any(ord(char) < 32 or ord(char) == 127 for char in self.endpoint):
            raise ValueError("ACL endpoint contains control characters")
        self.endpoint.encode("utf-8", errors="strict")
        return self


class AccessAclAce(_AccessOutputModel):
    ace_id: _UUID_TEXT
    ace_type: Literal["user", "group"]
    path: _ACCESS_ACL_PATH
    propagate: StrictBool | None
    allowed: StrictBool | None
    user_id: _UUID_TEXT | None
    group_id: _UUID_TEXT | None
    role_id: _UUID_TEXT

    @model_validator(mode="after")
    def validate_principal(self) -> "AccessAclAce":
        if (self.ace_type == "user" and (self.user_id is None or self.group_id is not None)) or (
            self.ace_type == "group" and (self.group_id is None or self.user_id is not None)
        ):
            raise ValueError("ACL principal does not match the entry type")
        if any(ord(char) < 32 or ord(char) == 127 for char in self.path):
            raise ValueError("ACL path contains control characters")
        self.path.encode("utf-8", errors="strict")
        return self


class AccessAclLimits(_AccessOutputModel):
    response_bytes: Literal[2_097_152]
    detail_response_bytes: Literal[65_536]
    record_limit: Literal[_ACCESS_ACL_LIMIT]
    path_characters: Literal[_ACCESS_ACL_PATH_LIMIT]
    deadline_seconds: Literal[30]
    output_bytes: Literal[1_048_576]


class AccessAclEndpointsComplete(_AccessOutputModel):
    status: Literal["complete"]
    action: Literal["endpoints"]
    count: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)]
    endpoints: list[AccessAclEndpoint] = Field(max_length=_ACCESS_ACL_LIMIT)
    limits: AccessAclLimits

    @model_validator(mode="after")
    def validate_inventory(self) -> "AccessAclEndpointsComplete":
        paths = [item.endpoint for item in self.endpoints]
        if self.count != len(paths) or len(set(paths)) != len(paths):
            raise ValueError("ACL endpoint inventory count or paths are inconsistent")
        return self


class AccessAclListComplete(_AccessOutputModel):
    status: Literal["complete"]
    action: Literal["list"]
    count: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)]
    aces: list[AccessAclAce] = Field(max_length=_ACCESS_ACL_LIMIT)
    limits: AccessAclLimits

    @model_validator(mode="after")
    def validate_inventory(self) -> "AccessAclListComplete":
        ids = [item.ace_id for item in self.aces]
        if self.count != len(ids) or len(set(ids)) != len(ids):
            raise ValueError("ACL inventory count or identities are inconsistent")
        return self


class AccessAclDetailComplete(_AccessOutputModel):
    status: Literal["complete"]
    action: Literal["get"]
    requested_ace_id: _UUID_TEXT
    ace: AccessAclAce
    limits: AccessAclLimits

    @model_validator(mode="after")
    def validate_target(self) -> "AccessAclDetailComplete":
        if self.ace.ace_id != self.requested_ace_id:
            raise ValueError("ACL detail identity does not match the requested ID")
        return self


class AccessAclCreateTarget(_AccessOutputModel):
    ace_type: Literal["user", "group"]
    path: _ACCESS_ACL_PATH
    role_id: _UUID_TEXT
    user_id: _UUID_TEXT | None
    group_id: _UUID_TEXT | None
    allowed: StrictBool
    propagate: StrictBool

    @model_validator(mode="after")
    def validate_principal(self) -> "AccessAclCreateTarget":
        if (self.ace_type == "user" and (self.user_id is None or self.group_id is not None)) or (
            self.ace_type == "group" and (self.group_id is None or self.user_id is not None)
        ):
            raise ValueError("ACL target principal does not match the entry type")
        return self


class AccessAclUpdateTarget(_AccessOutputModel):
    ace_type: Literal["user", "group"]
    path: _ACCESS_ACL_PATH
    role_id: _UUID_TEXT
    user_id: _UUID_TEXT | None
    group_id: _UUID_TEXT | None
    allowed: StrictBool | None
    propagate: StrictBool | None

    @model_validator(mode="after")
    def validate_principal(self) -> "AccessAclUpdateTarget":
        if (self.ace_type == "user" and (self.user_id is None or self.group_id is not None)) or (
            self.ace_type == "group" and (self.group_id is None or self.user_id is not None)
        ):
            raise ValueError("ACL update principal does not match the entry type")
        return self


class AccessAclCreatePlan(_AccessOutputModel):
    action: Literal["create"]
    scope: Literal["controller_access_control_entry"]
    owner_user_id: _UUID_TEXT
    target: AccessAclCreateTarget
    principal_name: Annotated[StrictStr, StringConstraints(max_length=512)] | None
    principal_active: StrictBool | None
    principal_is_builtin: StrictBool | None
    group_member_count: Annotated[StrictInt, Field(ge=0, le=_GROUP_MEMBER_LIMIT)] | None
    role_name: Annotated[StrictStr, StringConstraints(max_length=256)] | None
    role_is_builtin: StrictBool
    role_privilege_count: Annotated[StrictInt, Field(ge=0, le=_ROLE_PRIVILEGE_LIMIT)]
    endpoint_type: _ACCESS_ACL_ENDPOINT_TYPE
    access_effect: Literal["grant", "deny"]
    propagation_scope: Literal["selected_path_only", "selected_path_and_descendants"]
    exact_duplicate_count: Literal[0]
    reference_snapshot_sha256: _SHA256
    required_privilege: Literal["ACE.Allocate"]
    mutation_deadline_seconds: Literal[120]
    effective_rights_note: Literal[
        "Effective rights are not computed; other ACEs, principal memberships, role privileges, "
        "deny rules, precedence, and propagation can change the result."
    ]
    plan_sha256: _SHA256
    preview_nonce: _PREVIEW_NONCE
    limits: AccessAclLimits

    @model_validator(mode="after")
    def validate_effect(self) -> "AccessAclCreatePlan":
        if self.access_effect != ("grant" if self.target.allowed else "deny"):
            raise ValueError("ACL access effect does not match allowed")
        expected_scope = (
            "selected_path_and_descendants" if self.target.propagate else "selected_path_only"
        )
        if self.propagation_scope != expected_scope:
            raise ValueError("ACL propagation scope does not match propagate")
        if self.target.ace_type == "user":
            if (
                self.principal_active is None
                or self.principal_is_builtin is not None
                or self.group_member_count is not None
            ):
                raise ValueError("user ACE principal metadata is inconsistent")
        elif (
            self.principal_active is not None
            or self.principal_is_builtin is None
            or self.group_member_count is None
        ):
            raise ValueError("group ACE membership metadata is inconsistent")
        return self


class AccessAclCreatePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessAclCreatePlan


class AccessAclCreateNoop(_AccessOutputModel):
    status: Literal["already_satisfied"]
    action: Literal["create"]
    existing_ace: AccessAclAce
    matching_entry_count: Annotated[StrictInt, Field(ge=1, le=_ACCESS_ACL_LIMIT)]
    desired_state_observed: Literal[True]
    controller_acknowledged: Literal[False]
    causality_established: Literal[False]
    automatic_retry: Literal[False]


class AccessAclCreateComplete(_AccessOutputModel):
    status: Literal["created"]
    action: Literal["create"]
    plan_sha256: _SHA256
    ace: AccessAclAce
    controller_acknowledged: Literal[True]
    readback_status: Literal["observed"]
    desired_state_observed: Literal[True]
    causality_established: Literal[False]
    automatic_retry: Literal[False]


class AccessAclCreateUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["create"]
    plan_sha256: _SHA256
    failure_category: Literal[
        "timeout",
        "response_too_large",
        "response_parse_error",
        "request_error",
        "unexpected_status",
        "response_schema_mismatch",
        "invalid_upstream_response",
        "readback_unavailable",
        "desired_state_not_observed",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "not_observed", "unknown"]
    observed_ace: AccessAclAce | None
    desired_state_observed: StrictBool | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not retry. Inspect the current ACL inventory and request a fresh preview before any further mutation."
    ]

    @model_validator(mode="after")
    def validate_readback(self) -> "AccessAclCreateUncertain":
        if self.readback_status == "observed":
            if self.observed_ace is None or self.desired_state_observed not in {True, False}:
                raise ValueError("observed ACL read-back is inconsistent")
        elif self.observed_ace is not None or self.desired_state_observed is not None:
            raise ValueError("missing ACL read-back is inconsistent")
        return self


class AccessAclUpdatePlan(_AccessOutputModel):
    action: Literal["update"]
    scope: Literal["controller_access_control_entry"]
    owner_user_id: _UUID_TEXT
    target_ace_id: _UUID_TEXT
    old_ace: AccessAclAce
    desired: AccessAclUpdateTarget
    old_principal_name: Annotated[StrictStr, StringConstraints(max_length=512)] | None
    old_principal_active: StrictBool | None
    old_principal_is_builtin: StrictBool | None
    old_group_member_count: Annotated[StrictInt, Field(ge=0, le=_GROUP_MEMBER_LIMIT)] | None
    new_principal_name: Annotated[StrictStr, StringConstraints(max_length=512)] | None
    new_principal_active: StrictBool | None
    new_principal_is_builtin: StrictBool | None
    new_group_member_count: Annotated[StrictInt, Field(ge=0, le=_GROUP_MEMBER_LIMIT)] | None
    old_role_name: Annotated[StrictStr, StringConstraints(max_length=256)] | None
    old_role_is_builtin: StrictBool
    old_role_privilege_count: Annotated[StrictInt, Field(ge=0, le=_ROLE_PRIVILEGE_LIMIT)]
    new_role_name: Annotated[StrictStr, StringConstraints(max_length=256)] | None
    new_role_is_builtin: StrictBool
    new_role_privilege_count: Annotated[StrictInt, Field(ge=0, le=_ROLE_PRIVILEGE_LIMIT)]
    old_endpoint_type: _ACCESS_ACL_ENDPOINT_TYPE | Literal["stale"]
    new_endpoint_type: _ACCESS_ACL_ENDPOINT_TYPE
    old_access_effect: Literal["grant", "deny", "unspecified"]
    new_access_effect: Literal["grant", "deny", "unspecified"]
    old_propagation_scope: Literal[
        "selected_path_only", "selected_path_and_descendants", "unspecified"
    ]
    new_propagation_scope: Literal[
        "selected_path_only", "selected_path_and_descendants", "unspecified"
    ]
    reference_snapshot_sha256: _SHA256
    required_privilege: Literal["ACE.Modify"]
    mutation_deadline_seconds: Literal[120]
    effective_rights_note: Literal[
        "Effective rights are not computed; group membership, other ACEs, role privileges, "
        "deny rules, precedence, and propagation can change the result."
    ]
    plan_sha256: _SHA256
    preview_nonce: _PREVIEW_NONCE
    limits: AccessAclLimits

    @model_validator(mode="after")
    def validate_update_plan(self) -> "AccessAclUpdatePlan":
        if self.old_ace.ace_id != self.target_ace_id:
            raise ValueError("ACL update old ACE identity is inconsistent")
        if self.new_endpoint_type == "root":
            raise ValueError("ACL update cannot target the synthetic root endpoint")
        for ace_type, active, is_builtin, member_count in (
            (
                self.old_ace.ace_type,
                self.old_principal_active,
                self.old_principal_is_builtin,
                self.old_group_member_count,
            ),
            (
                self.desired.ace_type,
                self.new_principal_active,
                self.new_principal_is_builtin,
                self.new_group_member_count,
            ),
        ):
            if ace_type == "user" and (active is None or is_builtin is not None or member_count is not None):
                raise ValueError("user ACE update principal metadata is inconsistent")
            if ace_type == "group" and (active is not None or is_builtin is None or member_count is None):
                raise ValueError("group ACE update membership metadata is inconsistent")
        old_effect = (
            "unspecified" if self.old_ace.allowed is None else "grant" if self.old_ace.allowed else "deny"
        )
        new_effect = (
            "unspecified" if self.desired.allowed is None else "grant" if self.desired.allowed else "deny"
        )
        if self.old_access_effect != old_effect:
            raise ValueError("old ACL effect does not match allowed")
        if self.new_access_effect != new_effect:
            raise ValueError("new ACL effect does not match allowed")
        expected_old_scope = (
            "unspecified"
            if self.old_ace.propagate is None
            else "selected_path_and_descendants"
            if self.old_ace.propagate
            else "selected_path_only"
        )
        expected_new_scope = (
            "unspecified"
            if self.desired.propagate is None
            else "selected_path_and_descendants"
            if self.desired.propagate
            else "selected_path_only"
        )
        if self.old_propagation_scope != expected_old_scope or self.new_propagation_scope != expected_new_scope:
            raise ValueError("ACL update propagation scope does not match the ACE flags")
        return self


class AccessAclUpdatePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessAclUpdatePlan


class AccessAclUpdateNoop(_AccessOutputModel):
    status: Literal["already_satisfied"]
    action: Literal["update"]
    target_ace_id: _UUID_TEXT
    ace: AccessAclAce
    desired_state_observed: Literal[True]
    controller_acknowledged: Literal[False]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_target(self) -> "AccessAclUpdateNoop":
        if self.ace.ace_id != self.target_ace_id:
            raise ValueError("ACL update no-op identity does not match the target")
        return self


class AccessAclUpdateComplete(_AccessOutputModel):
    status: Literal["updated"]
    action: Literal["update"]
    target_ace_id: _UUID_TEXT
    plan_sha256: _SHA256
    ace: AccessAclAce
    controller_acknowledged: Literal[True]
    readback_status: Literal["observed"]
    desired_state_observed: Literal[True]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_target(self) -> "AccessAclUpdateComplete":
        if self.ace.ace_id != self.target_ace_id:
            raise ValueError("updated ACL identity does not match the target")
        return self


class AccessAclUpdateUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["update"]
    target_ace_id: _UUID_TEXT
    plan_sha256: _SHA256
    failure_category: Literal[
        "timeout",
        "response_too_large",
        "response_parse_error",
        "request_error",
        "unexpected_status",
        "response_schema_mismatch",
        "invalid_upstream_response",
        "readback_unavailable",
        "desired_state_not_observed",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "not_observed", "unknown"]
    observed_ace: AccessAclAce | None
    desired_state_observed: StrictBool | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not retry. Inspect this ACE and the current ACL inventory before requesting a fresh preview."
    ]

    @model_validator(mode="after")
    def validate_readback(self) -> "AccessAclUpdateUncertain":
        if self.readback_status == "observed":
            if self.observed_ace is None or self.observed_ace.ace_id != self.target_ace_id:
                raise ValueError("observed ACL update identity is inconsistent")
            if self.desired_state_observed not in {True, False}:
                raise ValueError("observed ACL update state is inconsistent")
        elif self.observed_ace is not None or self.desired_state_observed is not None:
            raise ValueError("missing ACL update read-back is inconsistent")
        return self


class AccessAclDeletePlan(_AccessOutputModel):
    action: Literal["delete"]
    scope: Literal["controller_access_control_entry"]
    owner_user_id: _UUID_TEXT
    target_ace_id: _UUID_TEXT
    ace: AccessAclAce
    principal_name: Annotated[StrictStr, StringConstraints(max_length=512)] | None
    principal_active: StrictBool | None
    principal_is_builtin: StrictBool | None
    group_member_count: Annotated[StrictInt, Field(ge=0, le=_GROUP_MEMBER_LIMIT)] | None
    role_name: Annotated[StrictStr, StringConstraints(max_length=256)] | None
    role_is_builtin: StrictBool
    role_privilege_count: Annotated[StrictInt, Field(ge=0, le=_ROLE_PRIVILEGE_LIMIT)]
    endpoint_type: _ACCESS_ACL_ENDPOINT_TYPE | Literal["stale"]
    access_effect: Literal["grant", "deny", "unspecified"]
    propagation_scope: Literal[
        "selected_path_only", "selected_path_and_descendants", "unspecified"
    ]
    reference_snapshot_sha256: _SHA256
    required_privilege: Literal["ACE.Allocate"]
    mutation_deadline_seconds: Literal[120]
    effective_rights_note: Literal[
        "Removing this ACE does not compute effective rights; other ACEs, group membership, "
        "role privileges, deny rules, precedence, and propagation can change the result."
    ]
    plan_sha256: _SHA256
    preview_nonce: _PREVIEW_NONCE
    limits: AccessAclLimits

    @model_validator(mode="after")
    def validate_delete_plan(self) -> "AccessAclDeletePlan":
        if self.ace.ace_id != self.target_ace_id:
            raise ValueError("ACL delete identity does not match the target")
        if self.ace.ace_type == "user":
            if (
                self.principal_active is None
                or self.principal_is_builtin is not None
                or self.group_member_count is not None
            ):
                raise ValueError("user ACE delete principal metadata is inconsistent")
        elif (
            self.principal_active is not None
            or self.principal_is_builtin is None
            or self.group_member_count is None
        ):
            raise ValueError("group ACE delete membership metadata is inconsistent")
        expected_effect = (
            "unspecified" if self.ace.allowed is None else "grant" if self.ace.allowed else "deny"
        )
        expected_scope = (
            "unspecified"
            if self.ace.propagate is None
            else "selected_path_and_descendants"
            if self.ace.propagate
            else "selected_path_only"
        )
        if self.access_effect != expected_effect or self.propagation_scope != expected_scope:
            raise ValueError("ACL delete effect metadata does not match the ACE")
        return self


class AccessAclDeletePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessAclDeletePlan


class AccessAclDeleteNoop(_AccessOutputModel):
    status: Literal["already_absent"]
    action: Literal["delete"]
    target_ace_id: _UUID_TEXT
    desired_state_observed: Literal[True]
    controller_acknowledged: Literal[False]
    causality_established: Literal[False]
    automatic_retry: Literal[False]


class AccessAclDeleteComplete(_AccessOutputModel):
    status: Literal["deleted"]
    action: Literal["delete"]
    target_ace_id: _UUID_TEXT
    plan_sha256: _SHA256
    controller_acknowledged: Literal[True]
    readback_status: Literal["absent"]
    desired_state_observed: Literal[True]
    causality_established: Literal[False]
    automatic_retry: Literal[False]


class AccessAclDeleteUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["delete"]
    target_ace_id: _UUID_TEXT
    plan_sha256: _SHA256
    failure_category: Literal[
        "timeout",
        "response_too_large",
        "unexpected_status",
        "unexpected_response_encoding",
        "invalid_response_length",
        "unexpected_response_body",
        "request_error",
        "response_schema_mismatch",
        "readback_unavailable",
        "desired_state_not_observed",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["absent", "present", "unknown"]
    observed_ace: AccessAclAce | None
    desired_state_observed: StrictBool | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not retry. Inspect this ACE and the current ACL inventory before requesting a fresh preview."
    ]

    @model_validator(mode="after")
    def validate_readback(self) -> "AccessAclDeleteUncertain":
        if self.readback_status == "absent":
            if self.observed_ace is not None or self.desired_state_observed is not True:
                raise ValueError("absent ACL delete state is inconsistent")
        elif self.readback_status == "present":
            if (
                self.observed_ace is None
                or self.observed_ace.ace_id != self.target_ace_id
                or self.desired_state_observed is not False
            ):
                raise ValueError("present ACL delete state is inconsistent")
        elif self.observed_ace is not None or self.desired_state_observed is not None:
            raise ValueError("unknown ACL delete state must not include read-back")
        return self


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


class AccessUserLimits(_AccessOutputModel):
    response_bytes: Literal[1_048_576]
    record_limit: Literal[_USER_LIMIT]
    username_characters: Literal[128]
    email_characters: Literal[320]
    full_name_characters: Literal[512]
    deadline_seconds: Literal[30]
    output_bytes: Literal[1_048_576]


class AccessUserListComplete(_AccessOutputModel):
    status: Literal["complete"]
    action: Literal["list"]
    count: Annotated[StrictInt, Field(ge=0, le=_USER_LIMIT)]
    users: list[AccessUser] = Field(max_length=_USER_LIMIT)
    limits: AccessUserLimits

    @model_validator(mode="after")
    def validate_inventory(self) -> "AccessUserListComplete":
        user_ids = [item.user_id for item in self.users]
        if self.count != len(self.users) or len(set(user_ids)) != len(user_ids):
            raise ValueError("user inventory count or identities are inconsistent")
        return self


class AccessUserDetailComplete(_AccessOutputModel):
    status: Literal["complete"]
    action: Literal["get"]
    requested_user_id: _UUID_TEXT
    user: AccessUser
    limits: AccessUserLimits

    @model_validator(mode="after")
    def validate_target(self) -> "AccessUserDetailComplete":
        if self.user.user_id != self.requested_user_id:
            raise ValueError("user detail identity does not match the requested ID")
        return self


class AccessGroup(_AccessOutputModel):
    user_group_id: _UUID_TEXT
    name: _GROUP_NAME | None
    is_builtin: StrictBool


class AccessGroupLimits(_AccessOutputModel):
    response_bytes: Literal[1_048_576]
    record_limit: Literal[_GROUP_LIMIT]
    name_characters: Literal[256]
    deadline_seconds: Literal[30]
    output_bytes: Literal[1_048_576]


class AccessGroupListComplete(_AccessOutputModel):
    status: Literal["complete"]
    action: Literal["list"]
    count: Annotated[StrictInt, Field(ge=0, le=_GROUP_LIMIT)]
    groups: list[AccessGroup] = Field(max_length=_GROUP_LIMIT)
    limits: AccessGroupLimits

    @model_validator(mode="after")
    def validate_inventory(self) -> "AccessGroupListComplete":
        group_ids = [item.user_group_id for item in self.groups]
        if self.count != len(self.groups) or len(set(group_ids)) != len(group_ids):
            raise ValueError("group inventory count or identities are inconsistent")
        return self


class AccessGroupDetailComplete(_AccessOutputModel):
    status: Literal["complete"]
    action: Literal["get"]
    requested_group_id: _UUID_TEXT
    group: AccessGroup
    limits: AccessGroupLimits

    @model_validator(mode="after")
    def validate_target(self) -> "AccessGroupDetailComplete":
        if self.group.user_group_id != self.requested_group_id:
            raise ValueError("group detail identity does not match the requested ID")
        return self


class AccessRoleLimits(_AccessOutputModel):
    response_bytes: Literal[1_048_576]
    record_limit: Literal[_ROLE_LIMIT]
    role_name_characters: Literal[256]
    privilege_limit_per_role: Literal[_ROLE_PRIVILEGE_LIMIT]
    text_characters: Literal[2048]
    deadline_seconds: Literal[30]
    output_bytes: Literal[1_048_576]


class AccessRoleListComplete(_AccessOutputModel):
    status: Literal["complete"]
    action: Literal["list"]
    count: Annotated[StrictInt, Field(ge=0, le=_ROLE_LIMIT)]
    roles: list[AccessRole] = Field(max_length=_ROLE_LIMIT)
    limits: AccessRoleLimits

    @model_validator(mode="after")
    def validate_inventory(self) -> "AccessRoleListComplete":
        role_ids = [item.role_id for item in self.roles]
        role_names = [item.name for item in self.roles if item.name is not None]
        if (
            self.count != len(self.roles)
            or len(set(role_ids)) != len(role_ids)
            or len(set(role_names)) != len(role_names)
        ):
            raise ValueError("role inventory count or identities are inconsistent")
        return self


class AccessRoleDetailComplete(_AccessOutputModel):
    status: Literal["complete"]
    action: Literal["get"]
    requested_role_id: _UUID_TEXT
    role: AccessRole
    limits: AccessRoleLimits

    @model_validator(mode="after")
    def validate_target(self) -> "AccessRoleDetailComplete":
        if self.role.role_id != self.requested_role_id:
            raise ValueError("role detail identity does not match the requested ID")
        return self


def _validate_role_patch(patch: dict[str, StrictStr | None]) -> None:
    if not patch or len(patch) > 2:
        raise ValueError("role patch must contain one or two fields")
    if "name" in patch:
        value = patch["name"]
        if value is None or not value or len(value) > 256:
            raise ValueError("role patch name is invalid")
    if "description" in patch:
        value = patch["description"]
        if value is not None and len(value) > 2048:
            raise ValueError("role patch description is invalid")
    for value in patch.values():
        if value is not None:
            if any(ord(char) < 32 or ord(char) == 127 for char in value):
                raise ValueError("role patch text contains control characters")
            value.encode("utf-8", errors="strict")


def _role_patch_satisfied(
    patch: dict[str, StrictStr | None], role: AccessRole
) -> bool:
    return all(getattr(role, key) == value for key, value in patch.items())


class AccessRoleCreatePlan(_AccessOutputModel):
    action: Literal["create"]
    scope: Literal["controller_role"]
    owner_user_id: _UUID_TEXT
    name: _ROLE_MUTATION_NAME
    description: _ROLE_MUTATION_DESCRIPTION | None
    preview_nonce: _PREVIEW_NONCE
    preview_ttl_seconds: Literal[300]
    effects: list[
        Literal["Create one non-built-in GNS3 access role without privileges."]
    ] = Field(min_length=1, max_length=1)
    plan_sha256: _SHA256


class AccessRoleCreatePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessRoleCreatePlan


class AccessRoleCreateComplete(_AccessOutputModel):
    status: Literal["created"]
    action: Literal["create"]
    name: _ROLE_MUTATION_NAME
    description: _ROLE_MUTATION_DESCRIPTION | None
    plan_sha256: _SHA256
    role: AccessRole
    controller_acknowledged: Literal[True]
    readback_status: Literal["observed"]
    desired_state_observed: Literal[True]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_created_role(self) -> "AccessRoleCreateComplete":
        if (
            self.role.name != self.name
            or self.role.description != self.description
            or self.role.is_builtin
            or self.role.privileges
        ):
            raise ValueError("created role read-back does not match the request")
        return self


class AccessRoleCreateUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["create"]
    name: _ROLE_MUTATION_NAME
    description: _ROLE_MUTATION_DESCRIPTION | None
    plan_sha256: _SHA256
    failure_category: Literal[
        "request_rejected",
        "timeout",
        "response_too_large",
        "response_parse_error",
        "request_error",
        "unexpected_status",
        "response_schema_mismatch",
        "invalid_upstream_response",
        "readback_unavailable",
        "desired_state_not_observed",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "not_observed", "unknown"]
    desired_state_observed: StrictBool | None
    observed_role: AccessRole | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not repeat create. Inspect the role inventory and request a fresh preview "
        "before any further change."
    ]

    @model_validator(mode="after")
    def validate_readback(self) -> "AccessRoleCreateUncertain":
        if self.readback_status == "observed":
            if self.observed_role is None or self.desired_state_observed not in {True, False}:
                raise ValueError("observed role read-back is inconsistent")
        elif self.observed_role is not None or self.desired_state_observed is not None:
            raise ValueError("missing role read-back is inconsistent")
        return self


class AccessRoleUpdatePlan(_AccessOutputModel):
    action: Literal["update"]
    scope: Literal["controller_role"]
    owner_user_id: _UUID_TEXT
    target: AccessRole
    patch: _ROLE_PATCH = Field(min_length=1, max_length=2)
    preview_nonce: _PREVIEW_NONCE
    preview_ttl_seconds: Literal[300]
    effects: list[
        Literal["Update selected metadata on one non-built-in GNS3 access role."]
    ] = Field(min_length=1, max_length=1)
    plan_sha256: _SHA256

    @model_validator(mode="after")
    def validate_plan(self) -> "AccessRoleUpdatePlan":
        if self.target.is_builtin:
            raise ValueError("built-in roles cannot be updated")
        _validate_role_patch(self.patch)
        return self


class AccessRoleUpdatePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessRoleUpdatePlan


class AccessRoleUpdateComplete(_AccessOutputModel):
    status: Literal["updated"]
    action: Literal["update"]
    target_role_id: _UUID_TEXT
    patch: _ROLE_PATCH = Field(min_length=1, max_length=2)
    plan_sha256: _SHA256
    role: AccessRole
    controller_acknowledged: Literal[True]
    readback_status: Literal["observed"]
    desired_state_observed: Literal[True]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_updated_role(self) -> "AccessRoleUpdateComplete":
        _validate_role_patch(self.patch)
        if (
            self.role.role_id != self.target_role_id
            or self.role.is_builtin
            or not _role_patch_satisfied(self.patch, self.role)
        ):
            raise ValueError("updated role read-back does not match the request")
        return self


class AccessRoleUpdateNoop(_AccessOutputModel):
    status: Literal["already_satisfied"]
    action: Literal["update"]
    patch: _ROLE_PATCH = Field(min_length=1, max_length=2)
    role: AccessRole
    controller_acknowledged: Literal[False]
    readback_status: Literal["inventory_observed"]
    desired_state_observed: Literal[True]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_noop_role(self) -> "AccessRoleUpdateNoop":
        _validate_role_patch(self.patch)
        if self.role.is_builtin or not _role_patch_satisfied(self.patch, self.role):
            raise ValueError("already-satisfied role does not match the request")
        return self


class AccessRoleUpdateUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["update"]
    target_role_id: _UUID_TEXT
    patch: _ROLE_PATCH = Field(min_length=1, max_length=2)
    plan_sha256: _SHA256
    failure_category: Literal[
        "timeout",
        "response_too_large",
        "response_parse_error",
        "request_error",
        "unexpected_status",
        "response_schema_mismatch",
        "invalid_upstream_response",
        "readback_unavailable",
        "desired_state_not_observed",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "not_observed", "unknown"]
    desired_state_observed: StrictBool | None
    observed_role: AccessRole | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not repeat update. Inspect the exact role and request a fresh preview "
        "before any further change."
    ]

    @model_validator(mode="after")
    def validate_readback(self) -> "AccessRoleUpdateUncertain":
        _validate_role_patch(self.patch)
        if self.readback_status == "observed":
            if self.observed_role is None or self.desired_state_observed not in {True, False}:
                raise ValueError("observed role read-back is inconsistent")
            if self.observed_role.role_id != self.target_role_id:
                raise ValueError("observed role identity does not match the target")
        elif self.observed_role is not None or self.desired_state_observed is not None:
            raise ValueError("missing role read-back is inconsistent")
        return self


class AccessRolePrivilegePlan(_AccessOutputModel):
    action: Literal["grant_privilege", "revoke_privilege"]
    scope: Literal["controller_role"]
    owner_user_id: _UUID_TEXT
    target: AccessRole
    privilege: AccessPrivilege
    assignment_before: StrictBool
    desired_assignment: StrictBool
    preview_nonce: _PREVIEW_NONCE
    preview_ttl_seconds: Literal[300]
    effects: list[
        Literal["Change one role privilege assignment; effective rights are not computed."]
    ] = Field(min_length=1, max_length=1)
    access_effect: Literal[_ROLE_PRIVILEGE_ACCESS_EFFECT]
    plan_sha256: _SHA256

    @model_validator(mode="after")
    def validate_plan(self) -> "AccessRolePrivilegePlan":
        if self.target.is_builtin:
            raise ValueError("built-in roles cannot be changed")
        assigned = any(
            item.privilege_id == self.privilege.privilege_id
            for item in self.target.privileges
        )
        if assigned != self.assignment_before:
            raise ValueError("privilege plan assignment snapshot is inconsistent")
        if self.assignment_before == self.desired_assignment:
            raise ValueError("privilege plan must change assignment state")
        if (self.action == "grant_privilege") != self.desired_assignment:
            raise ValueError("privilege action does not match desired assignment")
        return self


class AccessRolePrivilegePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessRolePrivilegePlan


class AccessRolePrivilegeComplete(_AccessOutputModel):
    status: Literal["updated"]
    action: Literal["grant_privilege", "revoke_privilege"]
    target_role_id: _UUID_TEXT
    privilege: AccessPrivilege
    desired_assignment: StrictBool
    plan_sha256: _SHA256
    role: AccessRole
    controller_acknowledged: Literal[True]
    readback_status: Literal["observed"]
    desired_state_observed: Literal[True]
    access_effect: Literal[_ROLE_PRIVILEGE_ACCESS_EFFECT]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_assignment(self) -> "AccessRolePrivilegeComplete":
        if (
            self.role.role_id != self.target_role_id
            or self.role.is_builtin
            or (self.action == "grant_privilege") != self.desired_assignment
            or any(
                item.privilege_id == self.privilege.privilege_id
                for item in self.role.privileges
            )
            != self.desired_assignment
        ):
            raise ValueError("role privilege read-back does not match the request")
        return self


class AccessRolePrivilegeNoop(_AccessOutputModel):
    status: Literal["already_satisfied"]
    action: Literal["grant_privilege", "revoke_privilege"]
    privilege: AccessPrivilege
    desired_assignment: StrictBool
    role: AccessRole
    controller_acknowledged: Literal[False]
    readback_status: Literal["detail_observed"]
    desired_state_observed: Literal[True]
    access_effect: Literal[_ROLE_PRIVILEGE_ACCESS_EFFECT]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_noop(self) -> "AccessRolePrivilegeNoop":
        if (
            self.role.is_builtin
            or (self.action == "grant_privilege") != self.desired_assignment
            or any(
                item.privilege_id == self.privilege.privilege_id
                for item in self.role.privileges
            )
            != self.desired_assignment
        ):
            raise ValueError("already-satisfied privilege state is inconsistent")
        return self


class AccessRolePrivilegeUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["grant_privilege", "revoke_privilege"]
    target_role_id: _UUID_TEXT
    privilege: AccessPrivilege
    desired_assignment: StrictBool
    plan_sha256: _SHA256
    failure_category: Literal[
        "timeout",
        "response_too_large",
        "unexpected_response_encoding",
        "invalid_response_length",
        "request_error",
        "unexpected_status",
        "unexpected_response_body",
        "invalid_upstream_response",
        "readback_unavailable",
        "desired_state_not_observed",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "not_observed", "unknown"]
    observed_assignment: StrictBool | None
    observed_role: AccessRole | None
    access_effect: Literal[_ROLE_PRIVILEGE_ACCESS_EFFECT]
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not repeat the privilege mutation. Inspect the exact role and request a fresh "
        "preview before any further change."
    ]

    @model_validator(mode="after")
    def validate_readback(self) -> "AccessRolePrivilegeUncertain":
        if self.readback_status == "observed":
            if self.observed_role is None or self.observed_assignment is None:
                raise ValueError("observed role privilege read-back is inconsistent")
            if self.observed_role.role_id != self.target_role_id:
                raise ValueError("observed role identity does not match the target")
            actual = any(
                item.privilege_id == self.privilege.privilege_id
                for item in self.observed_role.privileges
            )
            if actual != self.observed_assignment:
                raise ValueError("observed assignment flag does not match the role")
        elif self.observed_role is not None or self.observed_assignment is not None:
            raise ValueError("missing role privilege read-back is inconsistent")
        return self


class AccessRoleDeleteAce(_AccessOutputModel):
    ace_id: _UUID_TEXT
    ace_type: Literal["user", "group"]
    path: Annotated[StrictStr, StringConstraints(min_length=1, max_length=_ACCESS_ACL_PATH_LIMIT)]
    propagate: StrictBool | None
    allowed: StrictBool | None
    user_id: _UUID_TEXT | None
    group_id: _UUID_TEXT | None
    role_id: _UUID_TEXT

    @model_validator(mode="after")
    def validate_principal(self) -> "AccessRoleDeleteAce":
        if not self.path.startswith("/"):
            raise ValueError("ACE path must be absolute")
        if self.ace_type == "user" and (self.user_id is None or self.group_id is not None):
            raise ValueError("user ACE principal is inconsistent")
        if self.ace_type == "group" and (self.group_id is None or self.user_id is not None):
            raise ValueError("group ACE principal is inconsistent")
        return self


class AccessRoleDeleteLimits(_AccessOutputModel):
    acl_response_bytes: Literal[2_097_152]
    acl_entry_limit: Literal[_ACCESS_ACL_LIMIT]
    acl_path_characters: Literal[_ACCESS_ACL_PATH_LIMIT]
    role_ace_sample_limit: Literal[_ROLE_DELETE_ACE_SAMPLE_LIMIT]
    path_ace_cleanup_limit: Literal[_ROLE_DELETE_PATH_ACE_LIMIT]
    delete_concurrency: Literal[8]
    deadline_seconds: Literal[300]
    output_bytes: Literal[1_048_576]


class AccessRoleDeletePlan(_AccessOutputModel):
    action: Literal["delete"]
    scope: Literal["controller_role"]
    owner_user_id: _UUID_TEXT
    target: AccessRole
    role_ace_count: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)]
    role_ace_samples: list[AccessRoleDeleteAce] = Field(
        max_length=_ROLE_DELETE_ACE_SAMPLE_LIMIT
    )
    role_ace_samples_truncated: StrictBool
    role_ace_snapshot_sha256: _SHA256
    path_ace_count: Annotated[
        StrictInt, Field(ge=0, le=_ROLE_DELETE_PATH_ACE_LIMIT)
    ]
    path_aces: list[AccessRoleDeleteAce] = Field(
        max_length=_ROLE_DELETE_PATH_ACE_LIMIT
    )
    path_ace_snapshot_sha256: _SHA256
    preview_nonce: _PREVIEW_NONCE
    preview_ttl_seconds: Literal[300]
    limits: AccessRoleDeleteLimits
    effects: list[
        Literal[
            "Delete one non-built-in GNS3 role; assigned privileges and role-bound ACEs cascade.",
            "Clean up only preflighted /roles/{uuid} path ACEs by exact ACE ID when unchanged.",
            "Role deletion and path-scope cleanup are separate writes without rollback.",
            "Role and ACE changes may affect access; effective rights are not computed.",
        ]
    ] = Field(min_length=4, max_length=4)
    plan_sha256: _SHA256

    @model_validator(mode="after")
    def validate_role_delete_plan(self) -> "AccessRoleDeletePlan":
        if self.target.is_builtin:
            raise ValueError("built-in roles cannot be deleted")
        if self.role_ace_count < len(self.role_ace_samples):
            raise ValueError("role ACE sample exceeds its inventory count")
        if self.role_ace_samples_truncated is not (
            self.role_ace_count > len(self.role_ace_samples)
        ):
            raise ValueError("role ACE sample truncation flag is inconsistent")
        role_ace_ids = [ace.ace_id for ace in self.role_ace_samples]
        if len(set(role_ace_ids)) != len(role_ace_ids) or any(
            ace.role_id != self.target.role_id for ace in self.role_ace_samples
        ):
            raise ValueError("role ACE samples do not match the target role")
        if self.path_ace_count != len(self.path_aces):
            raise ValueError("role path ACE count is inconsistent")
        path_ace_ids = [ace.ace_id for ace in self.path_aces]
        prefix = f"/roles/{self.target.role_id}"
        if len(set(path_ace_ids)) != len(path_ace_ids) or any(
            ace.path != prefix and not ace.path.startswith(f"{prefix}/")
            for ace in self.path_aces
        ):
            raise ValueError("path ACE records do not match the target role")
        canonical_path_aces = json.dumps(
            [ace.model_dump(mode="json") for ace in self.path_aces],
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        path_digest = hashlib.sha256(canonical_path_aces.encode("utf-8")).hexdigest()
        if path_digest != self.path_ace_snapshot_sha256:
            raise ValueError("role path ACE snapshot digest is inconsistent")
        plan = self.model_dump(mode="json", exclude={"plan_sha256"})
        canonical_plan = json.dumps(
            plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        expected_digest = hashlib.sha256(canonical_plan.encode("utf-8")).hexdigest()
        if expected_digest != self.plan_sha256:
            raise ValueError("role deletion plan digest is inconsistent")
        return self


class AccessRoleDeletePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessRoleDeletePlan


class AccessRoleDeleteComplete(_AccessOutputModel):
    status: Literal["deleted"]
    action: Literal["delete"]
    target: AccessRole
    plan_sha256: _SHA256
    role_ace_count_before: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)]
    role_ace_remaining_count: Literal[0]
    path_ace_count_before: Annotated[
        StrictInt, Field(ge=0, le=_ROLE_DELETE_PATH_ACE_LIMIT)
    ]
    path_ace_absent_after_count: Annotated[
        StrictInt, Field(ge=0, le=_ROLE_DELETE_PATH_ACE_LIMIT)
    ]
    path_ace_remaining_count: Literal[0]
    unplanned_path_ace_remaining_count: Literal[0]
    controller_acknowledged: Literal[True]
    readback_status: Literal["observed"]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_deleted_counts(self) -> "AccessRoleDeleteComplete":
        if self.path_ace_absent_after_count != self.path_ace_count_before:
            raise ValueError("deleted role path ACE reconciliation is inconsistent")
        if self.target.is_builtin:
            raise ValueError("built-in role cannot be reported deleted")
        return self


class AccessRoleDeletePartial(_AccessOutputModel):
    status: Literal["partial"]
    action: Literal["delete"]
    target: AccessRole
    plan_sha256: _SHA256
    partial_reasons: list[
        Literal[
            "role_ace_remains",
            "path_ace_changed",
            "path_ace_delete_failed",
            "unplanned_path_ace_observed",
            "deadline_exceeded",
            "readback_incomplete",
        ]
    ] = Field(min_length=1, max_length=6)
    controller_acknowledged: StrictBool
    role_deleted: Literal[True]
    readback_status: Literal["observed", "partial"]
    role_ace_count_before: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)]
    role_ace_remaining_count: Annotated[
        StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)
    ] | None
    path_ace_count_before: Annotated[
        StrictInt, Field(ge=0, le=_ROLE_DELETE_PATH_ACE_LIMIT)
    ]
    path_ace_absent_after_count: Annotated[
        StrictInt, Field(ge=0, le=_ROLE_DELETE_PATH_ACE_LIMIT)
    ] | None
    path_ace_remaining_count: Annotated[
        StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)
    ] | None
    unplanned_path_ace_remaining_count: Annotated[
        StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)
    ] | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not repeat role deletion. Inspect the exact role and ACL inventory, "
        "then request a fresh preview before any further change."
    ]

    @model_validator(mode="after")
    def validate_partial_readback(self) -> "AccessRoleDeletePartial":
        counts = (
            self.role_ace_remaining_count,
            self.path_ace_absent_after_count,
            self.path_ace_remaining_count,
            self.unplanned_path_ace_remaining_count,
        )
        if self.readback_status == "observed" and any(value is None for value in counts):
            raise ValueError("complete role deletion read-back is missing counts")
        if self.readback_status == "partial" and all(value is not None for value in counts):
            raise ValueError("partial role deletion read-back has complete counts")
        if self.target.is_builtin:
            raise ValueError("built-in role cannot be reported deleted")
        return self


class AccessRoleDeleteUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["delete"]
    target: AccessRole
    plan_sha256: _SHA256
    failure_category: Literal[
        "request_rejected",
        "timeout",
        "response_too_large",
        "unexpected_status",
        "request_error",
        "unexpected_response_body",
        "invalid_response_length",
        "unexpected_response_encoding",
        "response_schema_mismatch",
        "readback_unavailable",
        "desired_state_not_observed",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "partial", "unknown"]
    role_deleted: StrictBool | None
    role_ace_count_before: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)]
    role_ace_remaining_count: Annotated[
        StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)
    ] | None
    path_ace_count_before: Annotated[
        StrictInt, Field(ge=0, le=_ROLE_DELETE_PATH_ACE_LIMIT)
    ]
    path_ace_remaining_count: Annotated[
        StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)
    ] | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not repeat role deletion. Inspect the exact role and ACL inventory, "
        "then request a fresh preview before any further change."
    ]

    @model_validator(mode="after")
    def validate_role_delete_readback(self) -> "AccessRoleDeleteUncertain":
        counts = (self.role_ace_remaining_count, self.path_ace_remaining_count)
        if self.readback_status == "unknown":
            if self.role_deleted is not None or any(value is not None for value in counts):
                raise ValueError("unknown role deletion read-back must not claim state")
        elif self.readback_status == "observed":
            if self.role_deleted is None or any(value is None for value in counts):
                raise ValueError("observed role deletion read-back is incomplete")
        elif self.role_deleted is None and all(value is None for value in counts):
            raise ValueError("partial role deletion read-back contains no observation")
        if self.target.is_builtin:
            raise ValueError("built-in role cannot be reported deleted")
        return self


class AccessGroupCreatePlan(_AccessOutputModel):
    action: Literal["create"]
    scope: Literal["controller_group"]
    owner_user_id: _UUID_TEXT
    name: _GROUP_CREATE_NAME
    preview_nonce: _PREVIEW_NONCE
    preview_ttl_seconds: Literal[300]
    effects: list[Literal["Create one non-built-in GNS3 access group."]] = Field(
        min_length=1, max_length=1
    )
    plan_sha256: _SHA256


class AccessGroupCreatePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessGroupCreatePlan


class AccessGroupCreateComplete(_AccessOutputModel):
    status: Literal["created"]
    action: Literal["create"]
    name: _GROUP_CREATE_NAME
    plan_sha256: _SHA256
    group: AccessGroup
    controller_acknowledged: Literal[True]
    readback_status: Literal["observed"]
    desired_state_observed: Literal[True]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_created_group(self) -> "AccessGroupCreateComplete":
        if self.group.name != self.name or self.group.is_builtin:
            raise ValueError("created group read-back does not match the request")
        return self


class AccessGroupCreateUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["create"]
    name: _GROUP_CREATE_NAME
    plan_sha256: _SHA256
    failure_category: Literal[
        "request_rejected",
        "timeout",
        "response_too_large",
        "response_parse_error",
        "request_error",
        "unexpected_status",
        "response_schema_mismatch",
        "invalid_upstream_response",
        "readback_unavailable",
        "desired_state_not_observed",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "not_observed", "partial", "unknown"]
    desired_state_observed: StrictBool | None
    observed_group: AccessGroup | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not repeat create. Inspect the group inventory and request a fresh preview "
        "before any further change."
    ]

    @model_validator(mode="after")
    def validate_readback(self) -> "AccessGroupCreateUncertain":
        if self.readback_status == "observed":
            if self.observed_group is None or self.desired_state_observed not in {True, False}:
                raise ValueError("observed group read-back is inconsistent")
        elif self.observed_group is not None or self.desired_state_observed is not None:
            raise ValueError("missing group read-back is inconsistent")
        return self


class AccessGroupRenamePlan(_AccessOutputModel):
    action: Literal["rename"]
    scope: Literal["controller_group"]
    owner_user_id: _UUID_TEXT
    target: AccessGroup
    desired_name: _GROUP_CREATE_NAME
    preview_nonce: _PREVIEW_NONCE
    preview_ttl_seconds: Literal[300]
    effects: list[Literal["Rename one non-built-in GNS3 access group."]] = Field(
        min_length=1, max_length=1
    )
    plan_sha256: _SHA256

    @model_validator(mode="after")
    def validate_target(self) -> "AccessGroupRenamePlan":
        if self.target.is_builtin:
            raise ValueError("built-in groups cannot be renamed")
        return self


class AccessGroupRenamePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessGroupRenamePlan


class AccessGroupRenameComplete(_AccessOutputModel):
    status: Literal["updated"]
    action: Literal["rename"]
    desired_name: _GROUP_CREATE_NAME
    plan_sha256: _SHA256
    group: AccessGroup
    controller_acknowledged: Literal[True]
    readback_status: Literal["observed"]
    desired_state_observed: Literal[True]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_renamed_group(self) -> "AccessGroupRenameComplete":
        if self.group.name != self.desired_name or self.group.is_builtin:
            raise ValueError("renamed group read-back does not match the request")
        return self


class AccessGroupRenameNoop(_AccessOutputModel):
    status: Literal["already_satisfied"]
    action: Literal["rename"]
    desired_name: _GROUP_CREATE_NAME
    group: AccessGroup
    controller_acknowledged: Literal[False]
    readback_status: Literal["inventory_observed"]
    desired_state_observed: Literal[True]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_noop_group(self) -> "AccessGroupRenameNoop":
        if self.group.name != self.desired_name or self.group.is_builtin:
            raise ValueError("already-satisfied group does not match the request")
        return self


class AccessGroupRenameUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["rename"]
    target_group_id: _UUID_TEXT
    desired_name: _GROUP_CREATE_NAME
    plan_sha256: _SHA256
    failure_category: Literal[
        "timeout",
        "response_too_large",
        "response_parse_error",
        "request_error",
        "unexpected_status",
        "response_schema_mismatch",
        "invalid_upstream_response",
        "readback_unavailable",
        "desired_state_not_observed",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "not_observed", "unknown"]
    desired_state_observed: StrictBool | None
    observed_group: AccessGroup | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not repeat rename. Inspect the exact group and request a fresh preview "
        "before any further change."
    ]

    @model_validator(mode="after")
    def validate_readback(self) -> "AccessGroupRenameUncertain":
        if self.readback_status == "observed":
            if self.observed_group is None or self.desired_state_observed not in {True, False}:
                raise ValueError("observed group read-back is inconsistent")
            if self.observed_group.user_group_id != self.target_group_id:
                raise ValueError("observed group identity does not match the target")
        elif self.observed_group is not None or self.desired_state_observed is not None:
            raise ValueError("missing group read-back is inconsistent")
        return self


class AccessGroupMember(_AccessOutputModel):
    user_id: _UUID_TEXT


class AccessGroupMembersLimits(_AccessOutputModel):
    response_bytes: Literal[1_048_576]
    member_limit: Literal[_GROUP_MEMBER_LIMIT]
    deadline_seconds: Literal[30]
    output_bytes: Literal[1_048_576]


class AccessGroupMembersComplete(_AccessOutputModel):
    status: Literal["complete"]
    action: Literal["members"]
    group_id: _UUID_TEXT
    count: Annotated[StrictInt, Field(ge=0, le=_GROUP_MEMBER_LIMIT)]
    members: list[AccessGroupMember] = Field(max_length=_GROUP_MEMBER_LIMIT)
    limits: AccessGroupMembersLimits

    @model_validator(mode="after")
    def validate_members(self) -> "AccessGroupMembersComplete":
        member_ids = [item.user_id for item in self.members]
        if self.count != len(self.members) or len(set(member_ids)) != len(member_ids):
            raise ValueError("group member count or identities are inconsistent")
        return self


class AccessGroupMembershipPlan(_AccessOutputModel):
    action: Literal["add_member", "remove_member"]
    scope: Literal["controller_group_membership"]
    owner_user_id: _UUID_TEXT
    group: AccessGroup
    user_id: _UUID_TEXT
    current_member: StrictBool
    desired_member: StrictBool
    preview_nonce: _PREVIEW_NONCE
    preview_ttl_seconds: Literal[300]
    access_effect: Literal[_GROUP_MEMBERSHIP_ACCESS_EFFECT]
    effects: list[
        Literal[
            "Add one group member; group ACEs may affect access and effective rights are not computed.",
            "Remove one group member; group ACEs may affect access and effective rights are not computed.",
        ]
    ] = Field(min_length=1, max_length=1)
    plan_sha256: _SHA256

    @model_validator(mode="after")
    def validate_membership_plan(self) -> "AccessGroupMembershipPlan":
        if self.group.is_builtin:
            raise ValueError("built-in group membership cannot be changed")
        expected = (False, True) if self.action == "add_member" else (True, False)
        expected_effect = (
            "Add one group member; group ACEs may affect access and effective rights are not computed."
            if self.action == "add_member"
            else "Remove one group member; group ACEs may affect access and effective rights are not computed."
        )
        if (self.current_member, self.desired_member) != expected or self.effects != [expected_effect]:
            raise ValueError("group membership plan has inconsistent desired state")
        return self


class AccessGroupMembershipPreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessGroupMembershipPlan


class AccessGroupMembershipComplete(_AccessOutputModel):
    status: Literal["updated"]
    action: Literal["add_member", "remove_member"]
    group_id: _UUID_TEXT
    user_id: _UUID_TEXT
    member: StrictBool
    controller_acknowledged: Literal[True]
    readback_status: Literal["observed"]
    desired_state_observed: Literal[True]
    access_effect: Literal[_GROUP_MEMBERSHIP_ACCESS_EFFECT]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_membership_result(self) -> "AccessGroupMembershipComplete":
        expected = self.action == "add_member"
        if self.member is not expected:
            raise ValueError("group membership result does not match the requested action")
        return self


class AccessGroupMembershipNoop(_AccessOutputModel):
    status: Literal["already_satisfied"]
    action: Literal["add_member", "remove_member"]
    group_id: _UUID_TEXT
    user_id: _UUID_TEXT
    member: StrictBool
    controller_acknowledged: Literal[False]
    readback_status: Literal["inventory_observed"]
    desired_state_observed: Literal[True]
    access_effect: Literal[_GROUP_MEMBERSHIP_ACCESS_EFFECT]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_membership_noop(self) -> "AccessGroupMembershipNoop":
        expected = self.action == "add_member"
        if self.member is not expected:
            raise ValueError("group membership no-op does not match the requested action")
        return self


class AccessGroupMembershipUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["add_member", "remove_member"]
    group_id: _UUID_TEXT
    user_id: _UUID_TEXT
    plan_sha256: _SHA256
    failure_category: Literal[
        "timeout",
        "response_too_large",
        "unexpected_status",
        "request_error",
        "unexpected_response_body",
        "invalid_response_length",
        "unexpected_response_encoding",
        "readback_unavailable",
        "desired_state_not_observed",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "not_observed", "unknown"]
    observed_member: StrictBool | None
    desired_state_observed: StrictBool | None
    access_effect: Literal[_GROUP_MEMBERSHIP_ACCESS_EFFECT]
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not repeat membership change. Inspect group membership and request a fresh "
        "preview before any further change."
    ]

    @model_validator(mode="after")
    def validate_membership_readback(self) -> "AccessGroupMembershipUncertain":
        if self.readback_status == "observed":
            if self.observed_member is None or self.desired_state_observed is None:
                raise ValueError("observed membership read-back is inconsistent")
        elif self.observed_member is not None or self.desired_state_observed is not None:
            raise ValueError("missing membership read-back is inconsistent")
        return self


class AccessGroupDeleteAce(_AccessOutputModel):
    ace_id: _UUID_TEXT
    ace_type: Literal["user", "group"]
    path: Annotated[StrictStr, StringConstraints(min_length=1, max_length=_ACCESS_ACL_PATH_LIMIT)]
    propagate: StrictBool | None
    allowed: StrictBool | None
    user_id: _UUID_TEXT | None
    group_id: _UUID_TEXT | None
    role_id: _UUID_TEXT

    @model_validator(mode="after")
    def validate_principal(self) -> "AccessGroupDeleteAce":
        if not self.path.startswith("/"):
            raise ValueError("ACE path must be absolute")
        if self.ace_type == "user" and (self.user_id is None or self.group_id is not None):
            raise ValueError("user ACE principal is inconsistent")
        if self.ace_type == "group" and (self.group_id is None or self.user_id is not None):
            raise ValueError("group ACE principal is inconsistent")
        return self


class AccessGroupDeleteLimits(_AccessOutputModel):
    acl_response_bytes: Literal[2_097_152]
    acl_entry_limit: Literal[_ACCESS_ACL_LIMIT]
    acl_path_characters: Literal[_ACCESS_ACL_PATH_LIMIT]
    member_limit: Literal[_GROUP_MEMBER_LIMIT]
    path_ace_cleanup_limit: Literal[_GROUP_DELETE_PATH_ACE_LIMIT]
    delete_concurrency: Literal[8]
    deadline_seconds: Literal[300]
    output_bytes: Literal[1_048_576]


class AccessGroupDeletePlan(_AccessOutputModel):
    action: Literal["delete"]
    scope: Literal["controller_group"]
    owner_user_id: _UUID_TEXT
    target: AccessGroup
    member_count: Annotated[StrictInt, Field(ge=0, le=_GROUP_MEMBER_LIMIT)]
    members: list[AccessGroupMember] = Field(max_length=_GROUP_MEMBER_LIMIT)
    group_ace_count: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)]
    group_ace_samples: list[AccessGroupDeleteAce] = Field(max_length=_ACCESS_ACL_SAMPLE_LIMIT)
    group_ace_samples_truncated: StrictBool
    group_ace_snapshot_sha256: _SHA256
    path_ace_count: Annotated[StrictInt, Field(ge=0, le=_GROUP_DELETE_PATH_ACE_LIMIT)]
    path_aces: list[AccessGroupDeleteAce] = Field(max_length=_GROUP_DELETE_PATH_ACE_LIMIT)
    path_ace_snapshot_sha256: _SHA256
    preview_nonce: _PREVIEW_NONCE
    preview_ttl_seconds: Literal[300]
    limits: AccessGroupDeleteLimits
    effects: list[
        Literal[
            "Delete one non-built-in GNS3 group; memberships and group-bound ACEs cascade.",
            "Attempt best-effort cleanup of preflighted /groups/{uuid} path ACEs by exact ACE ID.",
            "Group deletion and path-scope cleanup are separate writes without rollback.",
            "Membership and ACE changes may affect access; effective rights are not computed.",
        ]
    ] = Field(min_length=4, max_length=4)
    plan_sha256: _SHA256

    @model_validator(mode="after")
    def validate_group_delete_plan(self) -> "AccessGroupDeletePlan":
        if self.target.is_builtin:
            raise ValueError("built-in groups cannot be deleted")
        if self.member_count != len(self.members):
            raise ValueError("group deletion member count is inconsistent")
        member_ids = [member.user_id for member in self.members]
        if len(set(member_ids)) != len(member_ids):
            raise ValueError("group deletion members contain duplicate IDs")
        if self.group_ace_count < len(self.group_ace_samples):
            raise ValueError("group ACE sample exceeds its inventory count")
        if self.group_ace_samples_truncated is not (self.group_ace_count > len(self.group_ace_samples)):
            raise ValueError("group ACE sample truncation flag is inconsistent")
        group_ace_ids = [ace.ace_id for ace in self.group_ace_samples]
        if len(set(group_ace_ids)) != len(group_ace_ids) or any(
            ace.group_id != self.target.user_group_id for ace in self.group_ace_samples
        ):
            raise ValueError("group ACE samples do not match the target group")
        if self.path_ace_count != len(self.path_aces):
            raise ValueError("path ACE count is inconsistent")
        path_ace_ids = [ace.ace_id for ace in self.path_aces]
        prefix = f"/groups/{self.target.user_group_id}"
        if len(set(path_ace_ids)) != len(path_ace_ids) or any(
            ace.path != prefix and not ace.path.startswith(f"{prefix}/")
            for ace in self.path_aces
        ):
            raise ValueError("path ACE records do not match the target group")
        canonical_path_aces = json.dumps(
            [ace.model_dump(mode="json") for ace in self.path_aces],
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        path_digest = hashlib.sha256(canonical_path_aces.encode("utf-8")).hexdigest()
        if path_digest != self.path_ace_snapshot_sha256:
            raise ValueError("path ACE snapshot digest is inconsistent")
        plan = self.model_dump(mode="json", exclude={"plan_sha256"})
        canonical_plan = json.dumps(
            plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        expected_digest = hashlib.sha256(canonical_plan.encode("utf-8")).hexdigest()
        if expected_digest != self.plan_sha256:
            raise ValueError("group deletion plan digest is inconsistent")
        return self


class AccessGroupDeletePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessGroupDeletePlan


class AccessGroupDeleteComplete(_AccessOutputModel):
    status: Literal["deleted"]
    action: Literal["delete"]
    target: AccessGroup
    plan_sha256: _SHA256
    member_count_before: Annotated[StrictInt, Field(ge=0, le=_GROUP_MEMBER_LIMIT)]
    membership_remaining_count: Literal[0]
    group_ace_count_before: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)]
    group_ace_remaining_count: Literal[0]
    path_ace_count_before: Annotated[StrictInt, Field(ge=0, le=_GROUP_DELETE_PATH_ACE_LIMIT)]
    path_ace_absent_after_count: Annotated[
        StrictInt, Field(ge=0, le=_GROUP_DELETE_PATH_ACE_LIMIT)
    ]
    path_ace_remaining_count: Literal[0]
    unplanned_path_ace_remaining_count: Literal[0]
    controller_acknowledged: Literal[True]
    readback_status: Literal["observed"]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_deleted_counts(self) -> "AccessGroupDeleteComplete":
        if self.path_ace_absent_after_count != self.path_ace_count_before:
            raise ValueError("deleted group path ACE reconciliation is inconsistent")
        return self


class AccessGroupDeletePartial(_AccessOutputModel):
    status: Literal["partial"]
    action: Literal["delete"]
    target: AccessGroup
    plan_sha256: _SHA256
    partial_reasons: list[
        Literal[
            "path_ace_changed",
            "path_ace_delete_failed",
            "unplanned_path_ace_observed",
            "membership_remains",
            "group_ace_remains",
            "deadline_exceeded",
            "readback_incomplete",
        ]
    ] = Field(min_length=1, max_length=7)
    controller_acknowledged: Literal[True]
    group_deleted: Literal[True]
    readback_status: Literal["observed", "partial"]
    member_count_before: Annotated[StrictInt, Field(ge=0, le=_GROUP_MEMBER_LIMIT)]
    membership_remaining_count: Annotated[StrictInt, Field(ge=0, le=_GROUP_MEMBER_LIMIT)] | None
    group_ace_count_before: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)]
    group_ace_remaining_count: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)] | None
    path_ace_count_before: Annotated[StrictInt, Field(ge=0, le=_GROUP_DELETE_PATH_ACE_LIMIT)]
    path_ace_remaining_count: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)] | None
    unplanned_path_ace_remaining_count: Annotated[
        StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)
    ] | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not repeat group deletion. Inspect the group membership and ACL inventory, "
        "then request a fresh preview before any further change."
    ]

    @model_validator(mode="after")
    def validate_partial_readback(self) -> "AccessGroupDeletePartial":
        counts = (
            self.membership_remaining_count,
            self.group_ace_remaining_count,
            self.path_ace_remaining_count,
            self.unplanned_path_ace_remaining_count,
        )
        if self.readback_status == "observed" and any(value is None for value in counts):
            raise ValueError("complete group deletion read-back is missing counts")
        if self.readback_status == "partial" and all(value is not None for value in counts):
            raise ValueError("partial group deletion read-back has complete counts")
        return self


class AccessGroupDeleteUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["delete"]
    target: AccessGroup
    plan_sha256: _SHA256
    failure_category: Literal[
        "request_rejected",
        "timeout",
        "response_too_large",
        "unexpected_status",
        "request_error",
        "unexpected_response_body",
        "invalid_response_length",
        "unexpected_response_encoding",
        "response_schema_mismatch",
        "readback_unavailable",
        "desired_state_not_observed",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "partial", "unknown"]
    group_deleted: StrictBool | None
    member_count_before: Annotated[StrictInt, Field(ge=0, le=_GROUP_MEMBER_LIMIT)]
    membership_remaining_count: Annotated[StrictInt, Field(ge=0, le=_GROUP_MEMBER_LIMIT)] | None
    group_ace_count_before: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)]
    group_ace_remaining_count: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)] | None
    path_ace_count_before: Annotated[StrictInt, Field(ge=0, le=_GROUP_DELETE_PATH_ACE_LIMIT)]
    path_ace_remaining_count: Annotated[StrictInt, Field(ge=0, le=_ACCESS_ACL_LIMIT)] | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not repeat group deletion. Inspect the exact group and ACL inventory, "
        "then request a fresh preview before any further change."
    ]

    @model_validator(mode="after")
    def validate_group_delete_readback(self) -> "AccessGroupDeleteUncertain":
        if self.readback_status == "unknown" and self.group_deleted is not None:
            raise ValueError("unknown group deletion read-back must not claim group state")
        counts = (
            self.membership_remaining_count,
            self.group_ace_remaining_count,
            self.path_ace_remaining_count,
        )
        if self.readback_status == "observed":
            if self.group_deleted is None or any(value is None for value in counts):
                raise ValueError("complete group deletion read-back is missing state")
        elif self.readback_status == "unknown":
            if any(value is not None for value in counts):
                raise ValueError("unknown group deletion read-back must not report counts")
        elif self.group_deleted is not None and all(value is not None for value in counts):
            raise ValueError("partial group deletion read-back has complete state")
        return self


class AccessUserCreatePlan(_AccessOutputModel):
    action: Literal["create"]
    scope: Literal["controller_user"]
    owner_user_id: _UUID_TEXT
    username: _USER_USERNAME
    email: _USER_EMAIL | None
    full_name: _USER_FULL_NAME | None
    preview_nonce: _PREVIEW_NONCE
    preview_ttl_seconds: Literal[300]
    password_confirmation: Literal[
        "Re-enter the exact same password when confirming; it is never stored in the plan."
    ]
    effects: list[Literal["Create one active, non-superadmin GNS3 user."]] = Field(
        min_length=1, max_length=1
    )
    plan_sha256: _SHA256


class AccessUserCreatePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessUserCreatePlan


class AccessUserCreateComplete(_AccessOutputModel):
    status: Literal["created"]
    action: Literal["create"]
    plan_sha256: _SHA256
    user: AccessUser
    controller_acknowledged: Literal[True]
    readback_status: Literal["observed"]
    desired_state_observed: Literal[True]
    password_verification: Literal["unavailable_secret_not_returned_by_controller"]
    causality_established: Literal[False]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_created_user(self) -> "AccessUserCreateComplete":
        if self.user.is_active is not True or self.user.is_superadmin is not False:
            raise ValueError("created user has an unexpected lifecycle or privilege")
        return self


class AccessUserCreateUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["create"]
    plan_sha256: _SHA256
    failure_category: Literal[
        "timeout",
        "response_too_large",
        "response_parse_error",
        "request_error",
        "unexpected_status",
        "response_schema_mismatch",
        "invalid_upstream_response",
        "readback_unavailable",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "not_observed", "unknown"]
    desired_state_observed: StrictBool | None
    observed_user: AccessUser | None
    password_verification: Literal["unavailable_secret_not_returned_by_controller"]
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not repeat create. Inspect the user inventory and request a fresh preview "
        "before any further change."
    ]

    @model_validator(mode="after")
    def validate_readback(self) -> "AccessUserCreateUncertain":
        if self.readback_status == "observed":
            if self.observed_user is None or self.desired_state_observed not in {True, False}:
                raise ValueError("observed user read-back is inconsistent")
        elif self.observed_user is not None or self.desired_state_observed is not None:
            raise ValueError("missing user read-back is inconsistent")
        return self


class AccessUserUpdateTarget(_AccessOutputModel):
    user_id: _UUID_TEXT
    username: _USER_PROFILE_USERNAME | None
    is_active: StrictBool
    email: _USER_EMAIL | None
    full_name: _USER_FULL_NAME | None
    is_superadmin: StrictBool


class AccessUserUpdatePlan(_AccessOutputModel):
    action: Literal["update"]
    scope: Literal["controller_user"]
    owner_user_id: _UUID_TEXT
    target: AccessUserUpdateTarget
    desired_username: _USER_PROFILE_USERNAME | None
    desired_email: _USER_EMAIL | None
    desired_full_name: _USER_FULL_NAME | None
    desired_is_active: StrictBool
    username_changed: StrictBool
    email_changed: StrictBool
    full_name_changed: StrictBool
    is_active_changed: StrictBool
    password_change_requested: StrictBool
    username_login_effect: Literal[
        "unchanged",
        "changed",
        "cleared_username_may_disable_password_login",
    ]
    password_confirmation: Literal[
        "Re-enter the exact same password when confirming if requested; it is never stored in the plan."
    ]
    preview_nonce: _PREVIEW_NONCE
    preview_ttl_seconds: Literal[300]
    conditional_update: Literal[
        "unsupported; GNS3 has no ETag or If-Match for this route"
    ]
    effects: list[
        Literal["Update one GNS3 user profile; a password change cannot be verified by read-back."]
    ] = Field(min_length=1, max_length=1)
    plan_sha256: _SHA256

    @model_validator(mode="after")
    def validate_update_plan(self) -> "AccessUserUpdatePlan":
        expected_flags = (
            self.target.username != self.desired_username,
            self.target.email != self.desired_email,
            self.target.full_name != self.desired_full_name,
            self.target.is_active != self.desired_is_active,
        )
        actual_flags = (
            self.username_changed,
            self.email_changed,
            self.full_name_changed,
            self.is_active_changed,
        )
        if (
            expected_flags != actual_flags
            or not any(actual_flags) and not self.password_change_requested
            or self.target.is_superadmin
            and self.is_active_changed
            and self.desired_is_active is False
        ):
            raise ValueError("user update plan is inconsistent")
        expected_login_effect = (
            "unchanged"
            if not self.username_changed
            else "cleared_username_may_disable_password_login"
            if self.desired_username is None
            else "changed"
        )
        if self.username_login_effect != expected_login_effect:
            raise ValueError("user update login effect is inconsistent")
        return self


class AccessUserUpdatePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessUserUpdatePlan


class AccessUserUpdateComplete(_AccessOutputModel):
    status: Literal["updated"]
    action: Literal["update"]
    plan_sha256: _SHA256
    changed_fields: list[
        Literal["username", "email", "full_name", "is_active", "password"]
    ] = Field(min_length=1, max_length=5)
    user: AccessUser
    controller_acknowledged: Literal[True]
    readback_status: Literal["observed"]
    desired_state_observed: Literal[True]
    password_verification: Literal[
        "not_requested", "unavailable_secret_not_returned_by_controller"
    ]
    causality_established: Literal[False]
    automatic_retry: Literal[False]


class AccessUserUpdateUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["update"]
    plan_sha256: _SHA256
    changed_fields: list[
        Literal["username", "email", "full_name", "is_active", "password"]
    ] = Field(min_length=1, max_length=5)
    failure_category: Literal[
        "timeout",
        "response_too_large",
        "response_parse_error",
        "request_error",
        "unexpected_status",
        "response_schema_mismatch",
        "invalid_upstream_response",
        "readback_unavailable",
        "desired_state_not_observed",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "not_observed", "unknown"]
    desired_state_observed: StrictBool | None
    observed_user: AccessUser | None
    password_verification: Literal[
        "not_requested", "unavailable_secret_not_returned_by_controller"
    ]
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not retry. Inspect the exact user record and request a fresh preview before any further change."
    ]

    @model_validator(mode="after")
    def validate_readback(self) -> "AccessUserUpdateUncertain":
        if self.readback_status == "observed":
            if self.observed_user is None or self.desired_state_observed not in {True, False}:
                raise ValueError("observed user read-back is inconsistent")
        elif self.observed_user is not None or self.desired_state_observed is not None:
            raise ValueError("missing user read-back is inconsistent")
        return self


class AccessUserDeleteTarget(_AccessOutputModel):
    user_id: _UUID_TEXT
    username: Annotated[StrictStr, StringConstraints(max_length=128)] | None
    is_active: StrictBool
    email: _USER_EMAIL | None
    full_name: _USER_FULL_NAME | None
    is_superadmin: Literal[False]


class AccessUserDeletePlan(_AccessOutputModel):
    action: Literal["delete"]
    scope: Literal["controller_user"]
    owner_user_id: _UUID_TEXT
    target: AccessUserDeleteTarget
    required_privilege: Literal["User.Allocate"]
    membership_cascade: Literal[
        "GNS3 removes direct project membership rows through the user foreign-key cascade."
    ]
    ace_cascade: Literal[
        "GNS3 removes direct ACE rows through the user foreign-key cascade."
    ]
    ace_path_cleanup: Literal[
        "GNS3 then explicitly cleans the /users/{user_id} ACE path."
    ]
    conditional_delete: Literal[
        "unsupported; GNS3 has no ETag or If-Match for this route"
    ]
    preview_nonce: _PREVIEW_NONCE
    preview_ttl_seconds: Literal[300]
    effects: list[
        Literal["Permanently delete this user; this action cannot be undone."]
    ] = Field(min_length=1, max_length=1)
    plan_sha256: _SHA256


class AccessUserDeletePreview(_AccessOutputModel):
    status: Literal["preview"]
    plan: AccessUserDeletePlan


class AccessUserDeleteComplete(_AccessOutputModel):
    status: Literal["deleted"]
    action: Literal["delete"]
    target_user_id: _UUID_TEXT
    plan_sha256: _SHA256
    controller_acknowledged: Literal[True]
    readback_status: Literal["not_observed"]
    desired_state_observed: Literal[True]
    causality_established: Literal[False]
    automatic_retry: Literal[False]


class AccessUserDeleteUncertain(_AccessOutputModel):
    status: Literal["uncertain"]
    action: Literal["delete"]
    target_user_id: _UUID_TEXT
    plan_sha256: _SHA256
    failure_category: Literal[
        "timeout",
        "response_too_large",
        "unexpected_status",
        "request_error",
        "unexpected_response_body",
        "invalid_response_length",
        "unexpected_response_encoding",
        "readback_unavailable",
        "desired_state_not_observed",
        "request_rejected",
    ]
    controller_acknowledged: StrictBool
    readback_status: Literal["observed", "not_observed", "unknown"]
    desired_state_observed: StrictBool | None
    observed_user: AccessUser | None
    causality_established: Literal[False]
    automatic_retry: Literal[False]
    recovery: Literal[
        "Do not retry. Inspect the exact user inventory and request a fresh preview "
        "before any further change."
    ]

    @model_validator(mode="after")
    def validate_readback(self) -> "AccessUserDeleteUncertain":
        if self.readback_status == "observed":
            if (
                self.observed_user is None
                or self.observed_user.user_id != self.target_user_id
                or self.desired_state_observed is not False
            ):
                raise ValueError("observed user delete read-back is inconsistent")
        elif self.readback_status == "not_observed":
            if self.observed_user is not None or self.desired_state_observed is not True:
                raise ValueError("absent user delete read-back is inconsistent")
        elif self.observed_user is not None or self.desired_state_observed is not None:
            raise ValueError("unknown user delete read-back is inconsistent")
        return self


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
        "admin_profile_disabled",
        "superadmin_identity_required",
        "user_not_found",
        "invalid_username",
        "invalid_password",
        "invalid_email",
        "invalid_profile",
        "user_conflict",
        "request_rejected",
        "invalid_patch",
        "empty_patch",
        "protected_target",
        "group_not_found",
        "role_not_found",
        "privilege_not_found",
        "role_conflict",
        "protected_role",
        "role_delete_cleanup_limit_exceeded",
        "invalid_role_name",
        "invalid_role_description",
        "invalid_role_patch",
        "invalid_group_name",
        "group_conflict",
        "protected_group",
        "group_delete_cleanup_limit_exceeded",
        "invalid_member",
        "ace_not_found",
        "ace_duplicate",
    ]


class AccessInvalidResponse(_AccessOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["output_invalid"]


AccessWhoAmIOutput = AccessWhoAmIComplete | AccessError | AccessInvalidResponse
AccessPrivilegeCatalogOutput = (
    AccessPrivilegeCatalogComplete | AccessError | AccessInvalidResponse
)
AccessUserOutput = (
    AccessUserListComplete
    | AccessUserDetailComplete
    | AccessUserCreatePreview
    | AccessUserCreateComplete
    | AccessUserCreateUncertain
    | AccessUserUpdatePreview
    | AccessUserUpdateComplete
    | AccessUserUpdateUncertain
    | AccessUserDeletePreview
    | AccessUserDeleteComplete
    | AccessUserDeleteUncertain
    | AccessError
    | AccessInvalidResponse
)
AccessGroupOutput = (
    AccessGroupListComplete
    | AccessGroupDetailComplete
    | AccessGroupCreatePreview
    | AccessGroupCreateComplete
    | AccessGroupCreateUncertain
    | AccessGroupRenamePreview
    | AccessGroupRenameComplete
    | AccessGroupRenameNoop
    | AccessGroupRenameUncertain
    | AccessGroupMembersComplete
    | AccessGroupMembershipPreview
    | AccessGroupMembershipComplete
    | AccessGroupMembershipNoop
    | AccessGroupMembershipUncertain
    | AccessGroupDeletePreview
    | AccessGroupDeleteComplete
    | AccessGroupDeletePartial
    | AccessGroupDeleteUncertain
    | AccessError
    | AccessInvalidResponse
)
AccessRoleOutput = (
    AccessRoleListComplete
    | AccessRoleDetailComplete
    | AccessRoleCreatePreview
    | AccessRoleCreateComplete
    | AccessRoleCreateUncertain
    | AccessRoleUpdatePreview
    | AccessRoleUpdateComplete
    | AccessRoleUpdateNoop
    | AccessRoleUpdateUncertain
    | AccessRolePrivilegePreview
    | AccessRolePrivilegeComplete
    | AccessRolePrivilegeNoop
    | AccessRolePrivilegeUncertain
    | AccessRoleDeletePreview
    | AccessRoleDeleteComplete
    | AccessRoleDeletePartial
    | AccessRoleDeleteUncertain
    | AccessError
    | AccessInvalidResponse
)
AccessAclOutput = (
    AccessAclEndpointsComplete
    | AccessAclListComplete
    | AccessAclDetailComplete
    | AccessAclCreatePreview
    | AccessAclCreateNoop
    | AccessAclCreateComplete
    | AccessAclCreateUncertain
    | AccessAclUpdatePreview
    | AccessAclUpdateNoop
    | AccessAclUpdateComplete
    | AccessAclUpdateUncertain
    | AccessAclDeletePreview
    | AccessAclDeleteNoop
    | AccessAclDeleteComplete
    | AccessAclDeleteUncertain
    | AccessError
    | AccessInvalidResponse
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
_ACCESS_USER_ADAPTER = TypeAdapter(AccessUserOutput)
_ACCESS_GROUP_ADAPTER = TypeAdapter(AccessGroupOutput)
_ACCESS_ROLE_ADAPTER = TypeAdapter(AccessRoleOutput)
_ACCESS_ACL_ADAPTER = TypeAdapter(AccessAclOutput)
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


def structure_access_user_output(value: str) -> AccessUserOutput:
    """Strictly validate the bounded user inventory or detail projection."""
    return _structure(value, _ACCESS_USER_ADAPTER)


def structure_access_group_output(value: str) -> AccessGroupOutput:
    """Strictly validate bounded group inventory, detail, or create output."""
    return _structure(value, _ACCESS_GROUP_ADAPTER)


def structure_access_role_output(value: str) -> AccessRoleOutput:
    """Strictly validate bounded role inventory/detail and assigned privileges."""
    return _structure(value, _ACCESS_ROLE_ADAPTER)


def structure_access_acl_output(value: str) -> AccessAclOutput:
    """Strictly validate endpoint, ACL inventory, and exact ACE detail output."""
    return _structure(value, _ACCESS_ACL_ADAPTER)


def structure_access_api_key_list_output(value: str) -> AccessApiKeyListOutput:
    """Validate emitted metadata and reject any output that includes unknown fields."""
    return _structure(value, _API_KEY_LIST_ADAPTER)


def structure_access_api_key_output(value: str) -> AccessApiKeyOutput:
    """Strictly validate list, preview, secret-once, and uncertain key outcomes."""
    return _structure(value, _API_KEY_ADAPTER)
