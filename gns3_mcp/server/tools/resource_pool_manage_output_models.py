"""Strict output models for GNS3 resource-pool management actions."""

from __future__ import annotations

import json
from typing import Annotated, Literal, Union
from uuid import UUID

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


_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_POOL_NAME_LENGTH = 255


class _PoolManageOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        value = handler(self)
        if isinstance(value, dict):
            return {key: item for key, item in value.items() if key in self.model_fields_set}
        return value


PoolId = Annotated[StrictStr, Field(pattern=_UUID_PATTERN, min_length=36, max_length=36)]
PoolText = Annotated[StrictStr, Field(max_length=4_096)]
PoolName = Annotated[StrictStr, Field(min_length=1, max_length=_MAX_POOL_NAME_LENGTH)]
PoolDisplayName = Annotated[StrictStr, Field(min_length=1, max_length=4_096)]
PoolHash = Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]


class PoolManageRecordOutput(_PoolManageOutputModel):
    resource_pool_id: PoolId
    name: PoolDisplayName

    @model_validator(mode="after")
    def validate_pool_name(self):
        if any(ord(char) < 32 or ord(char) == 127 for char in self.name):
            raise ValueError("pool name contains a control character")
        return self


class PoolManageTargetOutput(_PoolManageOutputModel):
    resource_pool_id: PoolId | None
    name_before: PoolDisplayName | None
    name_after: PoolName
    name_available: Literal[True]

    @model_validator(mode="after")
    def validate_names(self):
        if self.name_after != self.name_after.strip() or any(
            ord(char) < 32 or ord(char) == 127 for char in self.name_after
        ):
            raise ValueError("requested pool name is not normalized")
        if self.name_before is not None and any(
            ord(char) < 32 or ord(char) == 127 for char in self.name_before
        ):
            raise ValueError("observed pool name contains a control character")
        return self


class PoolManagePreviewOutput(_PoolManageOutputModel):
    status: Literal[
        "preview",
        "no_change",
        "plan_changed",
        "blocked_by_policy",
        "policy_unavailable",
        "preflight_failed",
    ]
    dry_run: Literal[True]
    operation: Literal["resource_pool.create", "resource_pool.rename"]
    controller: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    target: PoolManageTargetOutput
    required_gns3_privilege: Literal["Pool.Allocate", "Pool.Modify"]
    effects: Annotated[list[PoolText], Field(min_length=1, max_length=1)]
    membership_scan: None
    caveats: Annotated[list[PoolText], Field(min_length=3, max_length=3)]
    plan_sha256: PoolHash
    message: PoolText
    next_action: Literal["Review the target and repeat with confirm=True and this exact plan_sha256."]

    @model_validator(mode="after")
    def validate_action_shape(self):
        if self.operation == "resource_pool.create":
            if (
                self.target.resource_pool_id is not None
                or self.target.name_before is not None
                or self.required_gns3_privilege != "Pool.Allocate"
                or self.status == "no_change"
                or self.effects != ["Create one resource pool"]
            ):
                raise ValueError("create preview fields do not match the create action")
        else:
            if (
                self.target.resource_pool_id is None
                or self.target.name_before is None
                or self.required_gns3_privilege != "Pool.Modify"
            ):
                raise ValueError("rename preview requires the exact pool and prior name")
            if self.status == "no_change" and self.target.name_before != self.target.name_after:
                raise ValueError("no-change rename must preserve the exact name")
            expected_effects = (
                ["No mutation is required"]
                if self.status == "no_change"
                else ["Rename one resource pool without changing its project membership"]
            )
            if self.effects != expected_effects:
                raise ValueError("rename preview effects do not match its status")
        return self


class PoolManageNameConflictOutput(_PoolManageOutputModel):
    status: Literal["name_conflict"]
    operation: Literal["resource_pool.create", "resource_pool.rename"]
    requested_name: PoolName
    existing_pool: PoolManageRecordOutput
    message: Literal[
        "A resource pool with this exact name already exists; no mutation was attempted."
    ]

    @model_validator(mode="after")
    def validate_requested_name(self):
        if self.requested_name != self.requested_name.strip() or any(
            ord(char) < 32 or ord(char) == 127 for char in self.requested_name
        ):
            raise ValueError("conflicting requested name is not normalized")
        if self.existing_pool.name != self.requested_name:
            raise ValueError("conflict pool name must match the exact requested name")
        return self


class PoolManageErrorOutput(_PoolManageOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=4_096)]
    error_code: Literal["INVALID_PARAMETER", "MISSING_PARAMETER", "GNS3_API_ERROR"]
    details: PoolText
    suggested_action: PoolText
    context: None
    field: None
    operation_index: None
    server_version: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    timestamp: Annotated[StrictStr, Field(min_length=1, max_length=64)]


class PoolManageSucceededOutput(_PoolManageOutputModel):
    status: Literal["succeeded"]
    operation: Literal["resource_pool.create", "resource_pool.rename"]
    mutation_acknowledged: Literal[True]
    readback_verified: Literal[True]
    resource_pool: PoolManageRecordOutput
    message: Literal[
        "GNS3 acknowledged the request and the exact resource pool state was verified by read-back."
    ]


class PoolManagePartialOutput(_PoolManageOutputModel):
    status: Literal["partial"]
    operation: Literal["resource_pool.create", "resource_pool.rename"]
    mutation_acknowledged: Literal[True]
    readback_verified: Literal[False]
    resource_pool: PoolManageRecordOutput | None
    response_pool: PoolManageRecordOutput | None
    message: Literal[
        "GNS3 acknowledged the request, but the expected resource pool state could not be verified. "
        "Inspect before retrying."
    ]


class PoolManageUncertainOutput(_PoolManageOutputModel):
    status: Literal["uncertain"]
    operation: Literal["resource_pool.create", "resource_pool.rename"]
    mutation_acknowledged: Literal[False]
    readback_observed: PoolManageRecordOutput | None
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    message: Literal[
        "The request may have reached GNS3; inspect this read-back and do not retry blindly."
    ]


class PoolManageInvalidResponseOutput(_PoolManageOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["resource_pool_manage_output_invalid"]


PoolManageCreateRenameOutput = Union[
    PoolManagePreviewOutput,
    PoolManageNameConflictOutput,
    PoolManageErrorOutput,
    PoolManageSucceededOutput,
    PoolManagePartialOutput,
    PoolManageUncertainOutput,
    PoolManageInvalidResponseOutput,
]
_POOL_MANAGE_CREATE_RENAME_ADAPTER = TypeAdapter(PoolManageCreateRenameOutput)


class PoolManageProjectOutput(_PoolManageOutputModel):
    project_id: PoolId
    name: Annotated[StrictStr, Field(max_length=1_024)]


class PoolManageMemberOutput(_PoolManageOutputModel):
    resource_id: PoolId
    resource_type: Literal["project"]
    name: Annotated[StrictStr, Field(max_length=1_024)] | None


class PoolManageProjectMembershipOutput(_PoolManageOutputModel):
    resource_pool_id: PoolId
    pool_name: PoolText
    member: PoolManageMemberOutput


class PoolManageMembershipScanOutput(_PoolManageOutputModel):
    complete: Literal[True]
    pool_count: Annotated[StrictInt, Field(ge=0, le=64)]
    member_count: Annotated[StrictInt, Field(ge=0, le=10_000)]
    snapshot_sha256: PoolHash


class PoolManageMembershipTargetOutput(_PoolManageOutputModel):
    resource_pool_id: PoolId
    pool_name: PoolText
    project: PoolManageProjectOutput
    current_project_memberships: Annotated[
        list[PoolManageProjectMembershipOutput], Field(max_length=64)
    ]


class _PoolManageMembershipTargetedOutput(_PoolManageOutputModel):
    requested_resource_pool_id: PoolId | None = None
    requested_project_id: PoolId | None = None


class PoolManageMembershipPreviewOutput(_PoolManageMembershipTargetedOutput):
    status: Literal[
        "preview",
        "no_change",
        "plan_changed",
        "blocked_by_policy",
        "policy_unavailable",
        "preflight_failed",
    ]
    dry_run: Literal[True]
    operation: Literal["resource_pool.add_project", "resource_pool.remove_project"]
    controller: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    target: PoolManageMembershipTargetOutput
    required_gns3_privilege: Literal["Pool.Modify"]
    effects: Annotated[list[PoolText], Field(min_length=1, max_length=3)]
    membership_scan: PoolManageMembershipScanOutput
    caveats: Annotated[list[PoolText], Field(min_length=2, max_length=5)]
    plan_sha256: PoolHash
    message: PoolText
    next_action: Literal["Review the target and repeat with confirm=True and this exact plan_sha256."]

    @model_validator(mode="after")
    def validate_action_shape(self):
        is_add = self.operation == "resource_pool.add_project"
        if is_add:
            if len(self.caveats) != 2:
                raise ValueError("add-project preview must include its two bounded caveats")
        else:
            if len(self.caveats) != 5:
                raise ValueError("remove-project preview must include its five bounded caveats")
        if (
            self.requested_resource_pool_id is not None
            and self.requested_resource_pool_id != self.target.resource_pool_id
        ) or (
            self.requested_project_id is not None
            and self.requested_project_id != self.target.project.project_id
        ):
            raise ValueError("membership preview request IDs do not match its target")

        expected_effect_count = 1 if self.status == "no_change" else 2 if is_add else 3
        if len(self.effects) != expected_effect_count:
            raise ValueError("membership preview effects do not match its action and status")
        if self.status == "no_change" and self.effects != ["No mutation is required"]:
            raise ValueError("no-change membership preview must report no mutation")
        if self.status != "no_change" and self.effects == ["No mutation is required"]:
            raise ValueError("actionable membership preview must describe its effects")

        membership_ids = [
            item.resource_pool_id for item in self.target.current_project_memberships
        ]
        if len(membership_ids) != len(set(membership_ids)):
            raise ValueError("project membership preview contains duplicate pool IDs")
        if any(
            item.member.resource_id != self.target.project.project_id
            for item in self.target.current_project_memberships
        ):
            raise ValueError("membership preview contains a different project")
        target_present = self.target.resource_pool_id in membership_ids
        other_present = any(item != self.target.resource_pool_id for item in membership_ids)
        if is_add and other_present:
            raise ValueError("add-project preview cannot proceed with another pool membership")
        if not is_add and other_present:
            raise ValueError("remove-project preview cannot proceed with another pool membership")
        if self.status == "no_change":
            if target_present != is_add:
                raise ValueError("no-change membership status does not match the observed membership")
        elif self.status in {"preview", "blocked_by_policy", "policy_unavailable", "preflight_failed"}:
            if target_present != (not is_add):
                raise ValueError("membership preview state does not match its action")
        elif self.status == "plan_changed" and target_present and other_present:
            raise ValueError("changed membership preview contains an unsafe shared membership")
        return self


class PoolManageMembershipConflictOutput(_PoolManageMembershipTargetedOutput):
    status: Literal["project_membership_conflict"]
    operation: Literal["resource_pool.add_project", "resource_pool.remove_project"]
    project_memberships: Annotated[
        list[PoolManageProjectMembershipOutput], Field(min_length=1, max_length=64)
    ]
    message: Literal[
        "The project's current pool memberships do not satisfy this action's safe precondition; "
        "no mutation was attempted."
    ]

    @model_validator(mode="after")
    def validate_request_project(self):
        if self.requested_project_id is not None and any(
            item.member.resource_id != self.requested_project_id
            for item in self.project_memberships
        ):
            raise ValueError("membership conflict request project does not match its records")
        if self.requested_resource_pool_id is not None and not any(
            item.resource_pool_id != self.requested_resource_pool_id
            for item in self.project_memberships
        ):
            raise ValueError("membership conflict does not show a pool outside the requested target")
        return self


class PoolManageMembershipReadbackOutput(_PoolManageOutputModel):
    complete: Literal[True]
    pool_count: Annotated[StrictInt, Field(ge=0, le=64)]
    member_count: Annotated[StrictInt, Field(ge=0, le=10_000)]
    snapshot_sha256: PoolHash
    project_memberships: Annotated[
        list[PoolManageProjectMembershipOutput], Field(max_length=64)
    ]
    project_exists_verified: StrictBool | None
    target_membership_verified: StrictBool
    exclusive_membership_verified: StrictBool
    membership_absence_verified: StrictBool

    @model_validator(mode="after")
    def validate_membership_flags(self):
        pool_ids = [item.resource_pool_id for item in self.project_memberships]
        if len(pool_ids) != len(set(pool_ids)):
            raise ValueError("membership read-back contains duplicate pool IDs")
        target = self.target_membership_verified
        if self.exclusive_membership_verified != (target and len(pool_ids) == 1):
            raise ValueError("exclusive membership flag does not match the observed memberships")
        if self.membership_absence_verified != (not pool_ids):
            raise ValueError("membership absence flag does not match the observed memberships")
        return self


class PoolManageMembershipSucceededOutput(_PoolManageMembershipTargetedOutput):
    status: Literal["succeeded"]
    operation: Literal["resource_pool.add_project", "resource_pool.remove_project"]
    mutation_acknowledged: Literal[True]
    readback_verified: Literal[True]
    readback: PoolManageMembershipReadbackOutput
    message: Literal[
        "GNS3 acknowledged the request and the exclusive project membership was verified.",
        "The membership is absent and the project still exists in the complete superadmin inventory.",
    ]


class PoolManageMembershipPartialOutput(_PoolManageMembershipTargetedOutput):
    status: Literal["partial"]
    operation: Literal["resource_pool.add_project", "resource_pool.remove_project"]
    mutation_acknowledged: Literal[True]
    readback_verified: Literal[False]
    readback: PoolManageMembershipReadbackOutput | None
    message: Literal[
        "GNS3 acknowledged the request, but the expected membership state could not be verified."
    ]


class PoolManageMembershipUncertainOutput(_PoolManageMembershipTargetedOutput):
    status: Literal["uncertain"]
    operation: Literal["resource_pool.add_project", "resource_pool.remove_project"]
    mutation_acknowledged: Literal[False]
    readback_observed: PoolManageMembershipReadbackOutput | None
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    message: Literal[
        "The request may have reached GNS3; inspect this read-back and do not retry blindly."
    ]


PoolManageMembershipOutput = Union[
    PoolManageMembershipPreviewOutput,
    PoolManageMembershipConflictOutput,
    PoolManageErrorOutput,
    PoolManageMembershipSucceededOutput,
    PoolManageMembershipPartialOutput,
    PoolManageMembershipUncertainOutput,
    PoolManageInvalidResponseOutput,
]
_POOL_MANAGE_MEMBERSHIP_ADAPTER = TypeAdapter(PoolManageMembershipOutput)


def _validate_membership_rows(
    memberships: list[PoolManageProjectMembershipOutput], *, project_id: str
) -> None:
    if any(item.member.resource_id != project_id for item in memberships):
        raise ValueError("membership output contains a different project")


def _validate_membership_readback(
    result: PoolManageMembershipReadbackOutput,
    *,
    action: str,
    resource_pool_id: str,
    project_id: str,
    require_success: bool = False,
) -> None:
    _validate_membership_rows(result.project_memberships, project_id=project_id)
    target_present = any(
        item.resource_pool_id == resource_pool_id for item in result.project_memberships
    )
    if result.target_membership_verified != target_present:
        raise ValueError("target membership flag does not match the observed project memberships")
    if action == "add_project":
        if result.project_exists_verified is not None:
            raise ValueError("add-project read-back cannot claim superadmin project verification")
        verified = target_present and result.exclusive_membership_verified
    else:
        if result.project_exists_verified is None:
            raise ValueError("remove-project read-back requires project existence evidence")
        verified = result.membership_absence_verified and result.project_exists_verified is True
    if require_success and not verified:
        raise ValueError("successful membership result lacks its action-specific read-back evidence")
    if not require_success and verified:
        raise ValueError("partial membership result contradicts its read-back flags")


def structure_pool_membership_output(
    action: str,
    value: str,
    *,
    resource_pool_id: str | None,
    project_id: str | None,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> PoolManageMembershipOutput:
    """Validate membership JSON and correlate pool, project, operation, and confirmation."""
    try:
        if action not in {"add_project", "remove_project"}:
            raise ValueError
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        if not isinstance(payload, dict):
            raise ValueError
        result = _POOL_MANAGE_MEMBERSHIP_ADAPTER.validate_python(payload, strict=True)
        if isinstance(result, PoolManageInvalidResponseOutput):
            return result
        expected_pool_id = _normalized_uuid(resource_pool_id)
        expected_project_id = _normalized_uuid(project_id)
        if isinstance(result, PoolManageErrorOutput):
            return result
        _validate_confirmation_hash_request(confirm, expected_plan_sha256)
        if expected_pool_id is None or expected_project_id is None:
            raise ValueError
        expected_operation = f"resource_pool.{action}"
        if result.operation != expected_operation:
            raise ValueError

        if isinstance(result, PoolManageMembershipPreviewOutput):
            target = result.target
            if (
                target.resource_pool_id != expected_pool_id
                or target.project.project_id != expected_project_id
            ):
                raise ValueError
            _validate_membership_rows(
                target.current_project_memberships, project_id=expected_project_id
            )
            if result.status == "preview" and confirm:
                raise ValueError
            if result.status == "plan_changed":
                if not confirm or expected_plan_sha256 is None:
                    raise ValueError
                _validate_preview_hash_status(
                    result.status, result.plan_sha256, expected_plan_sha256
                )
            elif result.status in {"blocked_by_policy", "policy_unavailable", "preflight_failed"}:
                if not confirm:
                    raise ValueError
                _validate_preview_hash_status(
                    result.status, result.plan_sha256, expected_plan_sha256
                )
            return _with_request_context(
                _POOL_MANAGE_MEMBERSHIP_ADAPTER,
                result,
                requested_resource_pool_id=expected_pool_id,
                requested_project_id=expected_project_id,
            )

        if isinstance(result, PoolManageMembershipConflictOutput):
            _validate_membership_rows(
                result.project_memberships, project_id=expected_project_id
            )
            pool_ids = [item.resource_pool_id for item in result.project_memberships]
            if len(pool_ids) != len(set(pool_ids)):
                raise ValueError
            other_membership = any(item != expected_pool_id for item in pool_ids)
            if not other_membership:
                raise ValueError
            return _with_request_context(
                _POOL_MANAGE_MEMBERSHIP_ADAPTER,
                result,
                requested_resource_pool_id=expected_pool_id,
                requested_project_id=expected_project_id,
            )

        if not confirm:
            raise ValueError
        if isinstance(result, PoolManageMembershipSucceededOutput):
            _validate_membership_readback(
                result.readback,
                action=action,
                resource_pool_id=expected_pool_id,
                project_id=expected_project_id,
                require_success=True,
            )
            expected_message = (
                "GNS3 acknowledged the request and the exclusive project membership was verified."
                if action == "add_project"
                else "The membership is absent and the project still exists in the complete superadmin inventory."
            )
            if result.message != expected_message:
                raise ValueError
        elif isinstance(result, PoolManageMembershipPartialOutput):
            if result.readback is not None:
                _validate_membership_readback(
                    result.readback,
                    action=action,
                    resource_pool_id=expected_pool_id,
                    project_id=expected_project_id,
                )
        elif isinstance(result, PoolManageMembershipUncertainOutput):
            if result.readback_observed is not None:
                _validate_membership_rows(
                    result.readback_observed.project_memberships,
                    project_id=expected_project_id,
                )
                observed = result.readback_observed
                if observed.target_membership_verified != any(
                    item.resource_pool_id == expected_pool_id
                    for item in observed.project_memberships
                ):
                    raise ValueError
                if action == "add_project" and observed.project_exists_verified is not None:
                    raise ValueError
                if action == "remove_project" and observed.project_exists_verified is None:
                    raise ValueError
        return _with_request_context(
            _POOL_MANAGE_MEMBERSHIP_ADAPTER,
            result,
            requested_resource_pool_id=expected_pool_id,
            requested_project_id=expected_project_id,
        )
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return PoolManageInvalidResponseOutput(
            status="invalid_response",
            failure_category="resource_pool_manage_output_invalid",
        )


class PoolManageAclScanOutput(_PoolManageOutputModel):
    complete: Literal[True]
    entry_count: Annotated[StrictInt, Field(ge=0, le=10_000)]
    pool_path_entry_count: Annotated[StrictInt, Field(ge=0, le=10_000)]
    pool_path_entries: Annotated[list[PoolText], Field(max_length=32)]
    pool_path_entries_truncated: StrictBool
    snapshot_sha256: PoolHash

    @model_validator(mode="after")
    def validate_path_sample(self):
        expected_count = min(self.pool_path_entry_count, 32)
        if len(self.pool_path_entries) != expected_count:
            raise ValueError("ACL path sample size does not match its bounded count")
        if self.pool_path_entries_truncated != (self.pool_path_entry_count > 32):
            raise ValueError("ACL path truncation flag does not match the sample")
        if self.pool_path_entries != sorted(self.pool_path_entries):
            raise ValueError("ACL path sample is not sorted")
        if any(
            not path.startswith("/")
            or len(path) > 2_048
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
            for path in self.pool_path_entries
        ):
            raise ValueError("ACL path sample contains an invalid path")
        return self


class PoolManageDeleteProjectOutput(_PoolManageOutputModel):
    project_id: PoolId
    name: Annotated[StrictStr, Field(max_length=512)]


class PoolManageDeleteMembershipOutput(_PoolManageOutputModel):
    resource_pool_id: PoolId
    resource_id: PoolId


class PoolManageDeleteTargetOutput(_PoolManageOutputModel):
    resource_pool: PoolManageRecordOutput
    project_count: Annotated[StrictInt, Field(ge=0, le=200)]
    projects: Annotated[list[PoolManageDeleteProjectOutput], Field(max_length=200)]

    @model_validator(mode="after")
    def validate_project_list(self):
        project_ids = [item.project_id for item in self.projects]
        if len(project_ids) != len(set(project_ids)):
            raise ValueError("delete preview contains duplicate project UUIDs")
        if project_ids != sorted(project_ids) or self.project_count != len(self.projects):
            raise ValueError("delete preview project count/order is inconsistent")
        return self


class _PoolManageDeleteTargetedOutput(_PoolManageOutputModel):
    requested_resource_pool_id: PoolId | None = None


class PoolManageDeletePreviewOutput(_PoolManageDeleteTargetedOutput):
    status: Literal[
        "preview",
        "plan_changed",
        "blocked_by_policy",
        "policy_unavailable",
        "preflight_failed",
    ]
    dry_run: Literal[True]
    operation: Literal["resource_pool.delete"]
    controller: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    target: PoolManageDeleteTargetOutput
    required_gns3_privilege: Literal["Pool.Allocate"]
    effects: Annotated[list[PoolText], Field(min_length=4, max_length=4)]
    membership_scan: PoolManageMembershipScanOutput
    caveats: Annotated[list[PoolText], Field(min_length=7, max_length=7)]
    plan_sha256: PoolHash
    message: PoolText
    next_action: Literal["Review the target and repeat with confirm=True and this exact plan_sha256."]
    acl_scan: PoolManageAclScanOutput

    @model_validator(mode="after")
    def validate_request_target(self):
        if (
            self.requested_resource_pool_id is not None
            and self.requested_resource_pool_id != self.target.resource_pool.resource_pool_id
        ):
            raise ValueError("delete preview request pool does not match its target")
        return self


class PoolManageDeleteProjectPreviewLimitDetails(_PoolManageOutputModel):
    project_count: Annotated[StrictInt, Field(ge=201, le=1_000)]
    maximum_project_count: Literal[200]


class PoolManageDeleteAclBlockDetails(_PoolManageOutputModel):
    acl_scan: PoolManageAclScanOutput

    @model_validator(mode="after")
    def validate_acl_block(self):
        if self.acl_scan.pool_path_entry_count < 1:
            raise ValueError("ACL blocker requires at least one pool-path ACE")
        return self


class PoolManageDeleteMissingProjectsDetails(_PoolManageOutputModel):
    missing_project_ids: Annotated[list[PoolId], Field(min_length=1, max_length=200)]

    @model_validator(mode="after")
    def validate_missing_ids(self):
        if len(set(self.missing_project_ids)) != len(self.missing_project_ids):
            raise ValueError("missing project sample contains duplicate UUIDs")
        return self


class PoolManageDeleteSharedProjectOutput(_PoolManageOutputModel):
    project: PoolManageDeleteProjectOutput
    resource_pool_ids: Annotated[list[PoolId], Field(min_length=2, max_length=64)]

    @model_validator(mode="after")
    def validate_pool_ids(self):
        if len(set(self.resource_pool_ids)) != len(self.resource_pool_ids):
            raise ValueError("shared project contains duplicate pool UUIDs")
        if self.resource_pool_ids != sorted(self.resource_pool_ids):
            raise ValueError("shared project pool UUIDs are not sorted")
        return self


class PoolManageDeleteSharedProjectsDetails(_PoolManageOutputModel):
    shared_memberships: Annotated[
        list[PoolManageDeleteSharedProjectOutput], Field(min_length=1, max_length=200)
    ]

    @model_validator(mode="after")
    def validate_projects(self):
        project_ids = [item.project.project_id for item in self.shared_memberships]
        if len(project_ids) != len(set(project_ids)):
            raise ValueError("shared membership sample contains duplicate projects")
        if project_ids != sorted(project_ids):
            raise ValueError("shared membership sample is not sorted")
        return self


PoolManageDeleteBlockedDetails = Union[
    PoolManageDeleteProjectPreviewLimitDetails,
    PoolManageDeleteAclBlockDetails,
    PoolManageDeleteMissingProjectsDetails,
    PoolManageDeleteSharedProjectsDetails,
]
_POOL_MANAGE_DELETE_BLOCKED_DETAILS_ADAPTER = TypeAdapter(PoolManageDeleteBlockedDetails)


class PoolManageDeleteBlockedOutput(_PoolManageDeleteTargetedOutput):
    status: Literal[
        "project_preview_limit",
        "pool_acl_present",
        "pool_project_inventory_incomplete",
        "shared_project_membership",
    ]
    operation: Literal["resource_pool.delete"]
    mutation_attempted: Literal[False]
    details: PoolManageDeleteBlockedDetails
    message: Literal[
        "The pool deletion preconditions are not satisfied; no mutation was attempted."
    ]

    @model_validator(mode="after")
    def validate_blocker_shape(self):
        matches = (
            self.status == "project_preview_limit"
            and isinstance(self.details, PoolManageDeleteProjectPreviewLimitDetails)
        ) or (
            self.status == "pool_acl_present"
            and isinstance(self.details, PoolManageDeleteAclBlockDetails)
        ) or (
            self.status == "pool_project_inventory_incomplete"
            and isinstance(self.details, PoolManageDeleteMissingProjectsDetails)
        ) or (
            self.status == "shared_project_membership"
            and isinstance(self.details, PoolManageDeleteSharedProjectsDetails)
        )
        if not matches:
            raise ValueError("delete blocker details do not match its status")
        return self


class PoolManageDeleteReadbackOutput(_PoolManageOutputModel):
    complete: Literal[True]
    pool_count: Annotated[StrictInt, Field(ge=0, le=64)]
    member_count: Annotated[StrictInt, Field(ge=0, le=10_000)]
    membership_snapshot_sha256: PoolHash
    acl_scan: PoolManageAclScanOutput
    pool_absent_verified: StrictBool
    projects_present_verified: StrictBool
    target_memberships_absent_verified: StrictBool
    other_pool_state_unchanged_verified: StrictBool
    pool_path_acl_clear_verified: StrictBool
    remaining_target_memberships: Annotated[
        list[PoolManageDeleteMembershipOutput], Field(max_length=200)
    ]

    @model_validator(mode="after")
    def validate_readback(self):
        if self.target_memberships_absent_verified != (not self.remaining_target_memberships):
            raise ValueError("remaining membership sample contradicts its absence flag")
        if self.pool_path_acl_clear_verified != (self.acl_scan.pool_path_entry_count == 0):
            raise ValueError("ACL read-back contradicts its path-clear flag")
        return self


class PoolManageDeleteSucceededOutput(_PoolManageDeleteTargetedOutput):
    status: Literal["succeeded"]
    operation: Literal["resource_pool.delete"]
    mutation_acknowledged: Literal[True]
    readback_verified: Literal[True]
    readback: PoolManageDeleteReadbackOutput
    message: Literal[
        "The pool is absent, its projects remain, target memberships are gone, and other pool state is unchanged."
    ]


class PoolManageDeletePartialOutput(_PoolManageDeleteTargetedOutput):
    status: Literal["partial"]
    operation: Literal["resource_pool.delete"]
    mutation_acknowledged: Literal[True]
    readback_verified: Literal[False]
    readback: PoolManageDeleteReadbackOutput | None
    message: Literal[
        "GNS3 acknowledged pool deletion, but the pool, project, membership, ACL, or other-pool postconditions "
        "could not all be verified. Inspect before retrying."
    ]


class PoolManageDeleteUncertainOutput(_PoolManageDeleteTargetedOutput):
    status: Literal["uncertain"]
    operation: Literal["resource_pool.delete"]
    mutation_acknowledged: Literal[False]
    readback_observed: PoolManageDeleteReadbackOutput | None
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    message: Literal[
        "The request may have reached GNS3; inspect this read-back and do not retry blindly."
    ]


PoolManageDeleteOutput = Union[
    PoolManageDeletePreviewOutput,
    PoolManageDeleteBlockedOutput,
    PoolManageErrorOutput,
    PoolManageDeleteSucceededOutput,
    PoolManageDeletePartialOutput,
    PoolManageDeleteUncertainOutput,
    PoolManageInvalidResponseOutput,
]
_POOL_MANAGE_DELETE_ADAPTER = TypeAdapter(PoolManageDeleteOutput)
PoolManageStructuredOutput = Union[
    PoolManageCreateRenameOutput,
    PoolManageMembershipOutput,
    PoolManageDeleteOutput,
]


def _with_request_context(adapter, result: _PoolManageOutputModel, **context):
    payload = result.model_dump(mode="python", exclude_unset=True)
    payload.update(context)
    structured = adapter.validate_python(payload, strict=True)
    if type(structured) is not type(result):
        raise ValueError("request correlation changed the output branch")
    return structured


def _validate_pool_acl_target(
    result: PoolManageAclScanOutput, *, resource_pool_id: str
) -> None:
    pool_path = f"/pools/{resource_pool_id}"
    if any(
        path != pool_path and not path.startswith(pool_path + "/")
        for path in result.pool_path_entries
    ):
        raise ValueError("ACL path sample does not belong to the requested pool")


def _validate_delete_readback(
    result: PoolManageDeleteReadbackOutput,
    *,
    resource_pool_id: str,
    require_success: bool = False,
    require_incomplete: bool = False,
) -> None:
    _validate_pool_acl_target(result.acl_scan, resource_pool_id=resource_pool_id)
    membership_pairs = [
        (item.resource_pool_id, item.resource_id)
        for item in result.remaining_target_memberships
    ]
    if len(membership_pairs) != len(set(membership_pairs)):
        raise ValueError("delete read-back contains duplicate remaining memberships")
    if require_success:
        if not (
            result.pool_absent_verified
            and result.projects_present_verified
            and result.target_memberships_absent_verified
            and result.other_pool_state_unchanged_verified
            and result.pool_path_acl_clear_verified
            and not result.remaining_target_memberships
        ):
            raise ValueError("successful deletion lacks all required postcondition evidence")
    elif require_incomplete and all(
        (
            result.pool_absent_verified,
            result.projects_present_verified,
            result.target_memberships_absent_verified,
            result.other_pool_state_unchanged_verified,
            result.pool_path_acl_clear_verified,
        )
    ):
        raise ValueError("partial deletion contradicts complete postcondition evidence")


def structure_pool_delete_output(
    action: str,
    value: str,
    *,
    resource_pool_id: str | None,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> PoolManageDeleteOutput:
    """Validate delete JSON and correlate its preview/read-back with the requested pool."""
    try:
        if action != "delete":
            raise ValueError
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        if not isinstance(payload, dict):
            raise ValueError
        result = _POOL_MANAGE_DELETE_ADAPTER.validate_python(payload, strict=True)
        if isinstance(result, PoolManageInvalidResponseOutput):
            return result
        expected_pool_id = _normalized_uuid(resource_pool_id)
        if isinstance(result, PoolManageErrorOutput):
            return result
        _validate_confirmation_hash_request(confirm, expected_plan_sha256)
        if expected_pool_id is None or result.operation != "resource_pool.delete":
            raise ValueError

        if isinstance(result, PoolManageDeletePreviewOutput):
            if result.target.resource_pool.resource_pool_id != expected_pool_id:
                raise ValueError
            if result.acl_scan.pool_path_entry_count != 0 or result.acl_scan.pool_path_entries:
                raise ValueError
            if result.status == "preview" and confirm:
                raise ValueError
            if result.status == "plan_changed":
                if not confirm or expected_plan_sha256 is None:
                    raise ValueError
                _validate_preview_hash_status(
                    result.status, result.plan_sha256, expected_plan_sha256
                )
            elif result.status in {"blocked_by_policy", "policy_unavailable", "preflight_failed"}:
                if not confirm:
                    raise ValueError
                _validate_preview_hash_status(
                    result.status, result.plan_sha256, expected_plan_sha256
                )
            return _with_request_context(
                _POOL_MANAGE_DELETE_ADAPTER,
                result,
                requested_resource_pool_id=expected_pool_id,
            )

        if isinstance(result, PoolManageDeleteBlockedOutput):
            details = result.details
            if isinstance(details, PoolManageDeleteAclBlockDetails):
                _validate_pool_acl_target(details.acl_scan, resource_pool_id=expected_pool_id)
            elif isinstance(details, PoolManageDeleteSharedProjectsDetails):
                if any(expected_pool_id not in item.resource_pool_ids for item in details.shared_memberships):
                    raise ValueError
            return _with_request_context(
                _POOL_MANAGE_DELETE_ADAPTER,
                result,
                requested_resource_pool_id=expected_pool_id,
            )

        if not confirm:
            raise ValueError
        if isinstance(result, PoolManageDeleteSucceededOutput):
            _validate_delete_readback(
                result.readback, resource_pool_id=expected_pool_id, require_success=True
            )
        elif isinstance(result, PoolManageDeletePartialOutput):
            if result.readback is not None:
                _validate_delete_readback(
                    result.readback,
                    resource_pool_id=expected_pool_id,
                    require_incomplete=True,
                )
        elif isinstance(result, PoolManageDeleteUncertainOutput):
            if result.readback_observed is not None:
                _validate_delete_readback(
                    result.readback_observed, resource_pool_id=expected_pool_id
                )
        return _with_request_context(
            _POOL_MANAGE_DELETE_ADAPTER,
            result,
            requested_resource_pool_id=expected_pool_id,
        )
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return PoolManageInvalidResponseOutput(
            status="invalid_response",
            failure_category="resource_pool_manage_output_invalid",
        )


def _normalized_uuid(value: str | None) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return str(UUID(value.strip()))
    except (ValueError, TypeError, AttributeError):
        return None


def _validate_confirmation_hash_request(
    confirm: bool, expected_plan_sha256: str | None
) -> None:
    if type(confirm) is not bool:
        raise ValueError("confirmation flag must be a boolean")
    if confirm:
        if (
            not isinstance(expected_plan_sha256, str)
            or len(expected_plan_sha256) != 64
            or any(char not in "0123456789abcdefABCDEF" for char in expected_plan_sha256)
        ):
            raise ValueError("confirmed output requires a SHA-256 plan fingerprint")
    elif expected_plan_sha256 is not None:
        raise ValueError("an unconfirmed output cannot have a plan fingerprint")


def _validate_preview_hash_status(
    status: str, plan_sha256: str, expected_plan_sha256: str | None
) -> None:
    if status == "plan_changed":
        if expected_plan_sha256 is None or plan_sha256.casefold() == expected_plan_sha256.casefold():
            raise ValueError("plan_changed must return a different fingerprint")
    elif status in {"blocked_by_policy", "policy_unavailable", "preflight_failed"}:
        if expected_plan_sha256 is None or plan_sha256.casefold() != expected_plan_sha256.casefold():
            raise ValueError("policy/preflight result must retain the confirmed fingerprint")


def structure_pool_create_rename_output(
    action: str,
    value: str,
    *,
    name: str | None,
    resource_pool_id: str | None,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> PoolManageCreateRenameOutput:
    """Validate create/rename JSON and correlate its action, pool, name, and confirmation."""
    try:
        if action not in {"create", "rename"}:
            raise ValueError
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        if not isinstance(payload, dict):
            raise ValueError
        result = _POOL_MANAGE_CREATE_RENAME_ADAPTER.validate_python(payload, strict=True)
        if isinstance(result, PoolManageInvalidResponseOutput):
            return result
        expected_name = name.strip() if isinstance(name, str) else None
        expected_pool_id = _normalized_uuid(resource_pool_id)
        if isinstance(result, PoolManageErrorOutput):
            return result
        _validate_confirmation_hash_request(confirm, expected_plan_sha256)
        if result.operation != f"resource_pool.{action}":
            raise ValueError
        if isinstance(result, PoolManagePreviewOutput):
            if expected_name is None or result.target.name_after != expected_name:
                raise ValueError
            if action == "create":
                if result.target.resource_pool_id is not None:
                    raise ValueError
            elif expected_pool_id is None or result.target.resource_pool_id != expected_pool_id:
                raise ValueError
            if result.status == "preview" and confirm:
                raise ValueError
            if result.status == "plan_changed":
                if not confirm or expected_plan_sha256 is None:
                    raise ValueError
                _validate_preview_hash_status(
                    result.status, result.plan_sha256, expected_plan_sha256
                )
            elif result.status in {"blocked_by_policy", "policy_unavailable", "preflight_failed"}:
                if not confirm:
                    raise ValueError
                _validate_preview_hash_status(
                    result.status, result.plan_sha256, expected_plan_sha256
                )
            return result
        if isinstance(result, PoolManageNameConflictOutput):
            if expected_name is None or result.requested_name != expected_name:
                raise ValueError
            if action == "rename" and (
                expected_pool_id is None
                or result.existing_pool.resource_pool_id == expected_pool_id
            ):
                raise ValueError
            return result
        if not confirm:
            raise ValueError
        if expected_name is None:
            raise ValueError
        if isinstance(result, PoolManageSucceededOutput):
            if result.resource_pool.name != expected_name:
                raise ValueError
            if expected_pool_id is not None and result.resource_pool.resource_pool_id != expected_pool_id:
                raise ValueError
        elif isinstance(result, PoolManagePartialOutput):
            if action == "create":
                if result.resource_pool is not None and result.resource_pool.name != expected_name:
                    raise ValueError
            else:
                for pool in (result.resource_pool, result.response_pool):
                    if pool is not None and pool.resource_pool_id != expected_pool_id:
                        raise ValueError
        elif isinstance(result, PoolManageUncertainOutput) and result.readback_observed is not None:
            if action == "create":
                if result.readback_observed.name != expected_name:
                    raise ValueError
            elif result.readback_observed.resource_pool_id != expected_pool_id:
                raise ValueError
        return result
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return PoolManageInvalidResponseOutput(
            status="invalid_response",
            failure_category="resource_pool_manage_output_invalid",
        )
