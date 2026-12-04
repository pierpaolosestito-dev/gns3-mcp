"""Bounded, redacted process-local receipts for cancelled confirmed operations."""

from __future__ import annotations

import asyncio
import contextvars
import re
import time
from collections import OrderedDict
from collections.abc import Awaitable
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Annotated, Literal, Union
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


ReceiptScope = Literal[
    "lab_plan",
    "workflow_run",
    "image_upload",
    "ssh_file_upload",
    "image_delete",
    "controller_resource_mutation",
    "dynamips_idlepc",
    "node_mutation",
    "link_mutation",
    "link_capture_mutation",
    "link_capture_export",
    "local_file_publication",
    "drawing_mutation",
    "controller_settings",
    "iou_license",
    "controller_reload",
    "controller_shutdown",
    "access_api_key",
    "access_user",
    "access_group",
    "access_role",
    "access_acl",
    "tftp_mutation",
    "http_client",
]
ReceiptStatus = Literal["completed", "partial", "uncertain", "not_attempted"]

MAX_OPERATION_RECEIPTS = 128
OPERATION_RECEIPT_TTL_SECONDS = 15 * 60
MAX_RECEIPT_OPERATIONS = 64
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CAPTURE_EXPORT_STAGING_NAME_RE = re.compile(
    r"^\.[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.[A-Za-z0-9_-]{1,64}"
    r"\.pcap(?:\.stream)?\.part$"
)
_LOCAL_FILE_PUBLICATION_NAME_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.(?:json|svg|png|gif|jpe?g)$",
    re.IGNORECASE,
)
_LOCAL_FILE_PUBLICATION_RESERVED_NAME_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9]|LPT[1-9])(?:\..*)?$",
    re.IGNORECASE,
)
_SCOPES = frozenset(
    {
        "lab_plan",
        "workflow_run",
        "image_upload",
        "ssh_file_upload",
        "image_delete",
        "controller_resource_mutation",
        "dynamips_idlepc",
        "node_mutation",
        "link_mutation",
        "link_capture_mutation",
        "link_capture_export",
        "local_file_publication",
        "drawing_mutation",
        "controller_settings",
        "iou_license",
        "controller_reload",
        "controller_shutdown",
        "access_api_key",
        "access_user",
        "access_group",
        "access_role",
        "access_acl",
        "tftp_mutation",
        "http_client",
    }
)
_NODE_MUTATION_ACTIONS = frozenset(
    {"create", "set", "delete", "reset_console", "duplicate", "isolate", "restore_connectivity"}
)
_LINK_MUTATION_ACTIONS = frozenset({"connect", "disconnect", "update", "reset"})
_DRAWING_MUTATION_ACTIONS = frozenset({"create", "update", "delete"})
_API_KEY_MUTATION_ACTIONS = frozenset({"create", "revoke", "restore", "delete"})
_ACCESS_USER_MUTATION_ACTIONS = frozenset({"create", "update", "delete"})
_ACCESS_GROUP_MUTATION_ACTIONS = frozenset(
    {"create", "rename", "delete", "add_member", "remove_member"}
)
_ACCESS_ROLE_MUTATION_ACTIONS = frozenset(
    {"create", "update", "delete", "grant_privilege", "revoke_privilege"}
)
_ACCESS_ACL_MUTATION_ACTIONS = frozenset({"create", "update", "delete"})
_CONTROLLER_RESOURCE_MUTATION_ACTIONS = frozenset(
    {
        "image_catalog_sync_start",
        "appliance_install",
        "appliance_registry_sync_v2",
        "appliance_registry_sync_v3",
        "image_template_install",
        "docker_image_pull",
        "docker_image_load",
        "docker_image_delete",
        "qemu_image_create",
        "qemu_node_disk_create",
        "qemu_node_disk_resize",
        "qemu_node_disk_delete",
        "template_create",
        "template_update",
        "template_duplicate",
        "template_delete",
        "template_base_config_update",
        "snapshot_create",
        "snapshot_delete",
        "snapshot_restore_checkpoint",
        "snapshot_restore",
        "resource_pool_create",
        "resource_pool_rename",
        "resource_pool_add_project",
        "resource_pool_remove_project",
        "resource_pool_delete",
        "gns3vm_settings_update",
        "project_docs_update",
        "project_docs_append",
    }
)
_OPERATION_NAMES = frozenset(
    {
        "lab_plan",
        "workflow_run",
        "project_create",
        "project_open_select",
        "node",
        "node_runtime",
        "link",
        "note",
        "project_readme",
        "configuration",
        "verification",
        "controller_mutation",
        "controller_settings",
        "iou_license",
        "controller_reload",
        "controller_shutdown",
        "guest_command",
        "image_upload",
        "ssh_file_upload",
        "image_delete",
        "dynamips_idlepc",
        "access_api_key",
        "access_user",
        "access_group",
        "access_role",
        "access_acl",
        "tftp_mutation",
        "http_client",
        "local_file_publication",
    }
)
_OPERATION_STATUSES = frozenset(
    {"completed", "partial", "uncertain", "not_attempted"}
)

class _ReceiptOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class InvalidReceiptScope(_ReceiptOutputModel):
    status: Literal["invalid_scope"]
    allowed_scopes: list[ReceiptScope]


class InvalidReceiptFingerprint(_ReceiptOutputModel):
    status: Literal["invalid_fingerprint"]
    message: str


class UnknownOperationReceipt(_ReceiptOutputModel):
    status: Literal["unknown"]
    scope: ReceiptScope
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    process_local: Literal[True]
    message: str


class _StandardReceiptOperation(_ReceiptOutputModel):
    operation: Literal[
        "lab_plan",
        "workflow_run",
        "project_create",
        "project_open_select",
        "node",
        "node_runtime",
        "link",
        "note",
        "project_readme",
        "configuration",
        "verification",
        "controller_mutation",
        "dynamips_idlepc",
        "guest_command",
    ]
    status: ReceiptStatus


class _ImageUploadReceiptOperation(_ReceiptOutputModel):
    operation: Literal["image_upload"]
    status: ReceiptStatus
    readback_status: Literal["observed", "not_observed", "unknown"]
    desired_state_observed: bool | None
    causality_established: Literal[False]


class _SshFileUploadReceiptOperation(_ReceiptOutputModel):
    operation: Literal["ssh_file_upload"]
    status: Literal["partial", "uncertain", "not_attempted"]
    phase: Literal["preflight", "dispatch", "readback"]
    proxy_response_received: bool
    proxy_status_code: int | None = Field(default=None, ge=100, le=599)
    proxy_acknowledged: bool
    readback_status: Literal["observed", "unknown"]
    desired_state_observed: bool | None
    causality_established: Literal[False]

    @model_validator(mode="after")
    def _validate_upload_evidence(self) -> _SshFileUploadReceiptOperation:
        if self.proxy_response_received != (self.proxy_status_code is not None):
            raise ValueError("a proxy status requires a received response")
        if self.proxy_acknowledged:
            if (
                self.status != "partial"
                or self.phase != "readback"
                or self.proxy_status_code != 200
                or self.readback_status != "observed"
                or self.desired_state_observed is not True
            ):
                raise ValueError("verified upload evidence is inconsistent")
        elif self.readback_status != "unknown" or self.desired_state_observed is not None:
            raise ValueError("unverified upload cannot claim a read-back")
        if self.status == "not_attempted":
            if self.phase != "preflight" or self.proxy_response_received or self.proxy_acknowledged:
                raise ValueError("not_attempted upload cannot include dispatch evidence")
        elif self.status == "uncertain":
            if self.phase != "dispatch" or self.proxy_acknowledged:
                raise ValueError("uncertain upload must remain in dispatch")
        elif not self.proxy_acknowledged:
            raise ValueError("partial upload requires an exact proxy acknowledgement")
        return self


class _ImageDeleteReceiptOperation(_ReceiptOutputModel):
    operation: Literal["image_delete"]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    readback_status: Literal["observed", "not_observed", "unknown"]
    causality_established: Literal[False]


class _ControllerResourceMutationReceiptOperation(_ReceiptOutputModel):
    operation: Literal["controller_resource_mutation"]
    action: Literal[
        "image_catalog_sync_start",
        "appliance_install",
        "appliance_registry_sync_v2",
        "appliance_registry_sync_v3",
        "image_template_install",
        "docker_image_pull",
        "docker_image_load",
        "docker_image_delete",
        "qemu_image_create",
        "qemu_node_disk_create",
        "qemu_node_disk_resize",
        "qemu_node_disk_delete",
        "template_create",
        "template_update",
        "template_duplicate",
        "template_delete",
        "template_base_config_update",
        "snapshot_create",
        "snapshot_delete",
        "snapshot_restore_checkpoint",
        "snapshot_restore",
        "resource_pool_create",
        "resource_pool_rename",
        "resource_pool_add_project",
        "resource_pool_remove_project",
        "resource_pool_delete",
        "gns3vm_settings_update",
        "project_docs_update",
        "project_docs_append",
    ]
    status: Literal["not_attempted", "uncertain"]
    phase: Literal["preflight", "dispatch", "response", "readback"]
    controller_request_dispatched: bool
    controller_response_received: bool
    controller_status_code: int | None = Field(default=None, ge=100, le=599)
    controller_acknowledgement_validated: bool = False
    controller_job_id: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    )
    local_operation_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    causality_established: Literal[False]

    @model_validator(mode="after")
    def validate_controller_evidence(self):
        if self.controller_response_received != (self.controller_status_code is not None):
            raise ValueError("controller response status must match response evidence")
        if self.controller_response_received and self.phase not in {"response", "readback"}:
            raise ValueError("controller response evidence must match the receipt phase")
        if self.phase == "response" and not self.controller_response_received:
            raise ValueError("response phase requires a controller response")
        if self.phase == "readback" and not self.controller_request_dispatched:
            raise ValueError("read-back phase requires a possible controller dispatch")
        if self.controller_response_received and not self.controller_request_dispatched:
            raise ValueError("a controller response requires a dispatched request")
        if self.controller_acknowledgement_validated and (
            self.action != "template_base_config_update"
            or not self.controller_response_received
            or self.controller_status_code is None
            or not 200 <= self.controller_status_code < 300
            or self.phase != "readback"
        ):
            raise ValueError("validated base-config acknowledgement requires its response and read-back phase")
        if self.controller_job_id is not None and (
            self.action != "image_catalog_sync_start"
            or not self.controller_response_received
        ):
            raise ValueError("a controller job ID requires a completed sync-start response")
        if self.local_operation_id is not None and self.action != "docker_image_pull":
            raise ValueError("a local operation ID is valid only for a Docker pull")
        if self.controller_job_id is not None and self.local_operation_id is not None:
            raise ValueError("a receipt cannot contain multiple operation handles")
        if (
            self.action == "docker_image_pull"
            and self.controller_request_dispatched
            and self.local_operation_id is None
        ):
            raise ValueError("a dispatched Docker pull requires its local operation ID")
        if self.status == "not_attempted":
            if (
                self.phase != "preflight"
                or self.controller_request_dispatched
                or self.controller_response_received
            ):
                raise ValueError("not_attempted mutation cannot include dispatch evidence")
        elif not self.controller_request_dispatched or self.phase == "preflight":
            raise ValueError("uncertain mutation requires possible controller dispatch")
        return self


class _NodeMutationReceiptOperation(_ReceiptOutputModel):
    operation: Literal["node_mutation"]
    action: Literal[
        "create",
        "set",
        "delete",
        "reset_console",
        "duplicate",
        "isolate",
        "restore_connectivity",
    ]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    target_id: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    )
    target_index: int | None = Field(default=None, ge=1, le=2_147_483_647)
    readback_status: Literal["observed", "not_observed", "unknown"]
    causality_established: Literal[False]


class _LinkMutationReceiptOperation(_ReceiptOutputModel):
    operation: Literal["link_mutation"]
    action: Literal["connect", "disconnect", "update", "reset"]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    target_id: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    )
    target_index: int | None = Field(default=None, ge=0, le=2_147_483_647)
    readback_status: Literal["observed", "not_observed", "unknown"]
    causality_established: Literal[False]


class _LinkCaptureMutationReceiptOperation(_ReceiptOutputModel):
    operation: Literal["link_capture_mutation"]
    action: Literal["start", "stop", "restart_viewer"]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    project_id: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )
    link_id: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )
    controller_response_received: bool
    controller_acknowledged: bool
    readback_status: Literal["observed", "not_observed", "unknown"]
    desired_state_observed: bool | None
    causality_established: Literal[False]

    @model_validator(mode="after")
    def _validate_readback_evidence(self) -> _LinkCaptureMutationReceiptOperation:
        if self.controller_acknowledged and not self.controller_response_received:
            raise ValueError("a controller acknowledgement requires a received response")
        if self.status == "partial" and (
            self.action == "restart_viewer"
            or self.phase != "readback"
            or not self.controller_acknowledged
            or self.desired_state_observed is not True
        ):
            raise ValueError("partial capture status requires a validated ACK and desired state")
        if self.status == "not_attempted" and (
            self.controller_response_received
            or self.controller_acknowledged
        ):
            raise ValueError("not_attempted capture status cannot include dispatch evidence")
        if self.action == "restart_viewer":
            if self.readback_status != "unknown" or self.desired_state_observed is not None:
                raise ValueError("viewer restart receipts cannot claim capture read-back")
        elif self.desired_state_observed is None:
            if self.readback_status != "unknown":
                raise ValueError("unknown capture state requires unknown read-back")
        elif self.readback_status != (
            "observed" if self.desired_state_observed else "not_observed"
        ):
            raise ValueError("capture read-back status must match desired state evidence")
        return self


class _LinkCaptureExportReceiptOperation(_ReceiptOutputModel):
    operation: Literal["link_capture_export"]
    action: Literal["download", "stream"]
    status: Literal["partial", "uncertain", "not_attempted"]
    phase: Literal[
        "preflight", "staging", "transfer", "post_transfer_readback", "publish"
    ]
    project_id: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )
    link_id: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    )
    local_file_published: Literal[False]
    staged_file_removed: bool | None
    staging_file_name: str | None = Field(
        default=None,
        pattern=(
            r"^\.[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.[A-Za-z0-9_-]{1,64}"
            r"\.pcap(?:\.stream)?\.part$"
        ),
        max_length=264,
    )
    manual_cleanup_required: bool

    @model_validator(mode="after")
    def validate_local_cleanup(self):
        if self.status == "not_attempted":
            if (
                self.phase != "preflight"
                or self.staged_file_removed is not None
                or self.staging_file_name is not None
                or self.manual_cleanup_required
            ):
                raise ValueError("unattempted local capture export cannot include staging evidence")
        elif self.status == "partial":
            if (
                self.phase == "preflight"
                or self.staged_file_removed is not True
                or self.staging_file_name is not None
                or self.manual_cleanup_required
            ):
                raise ValueError("partial local export receipt requires confirmed staging cleanup")
        elif (
            self.phase == "preflight"
            or self.staged_file_removed is True
            or not self.manual_cleanup_required
        ):
            raise ValueError("uncertain local export receipt requires unresolved staging cleanup")
        if self.staging_file_name is not None and self.staged_file_removed is True:
            raise ValueError("staging basename is only returned for a remaining staging file")
        return self


class _LocalFilePublicationReceiptOperation(_ReceiptOutputModel):
    operation: Literal["local_file_publication"]
    action: Literal["lab_report_export", "symbol_export"]
    status: Literal["partial", "uncertain", "not_attempted"]
    phase: Literal["preflight", "publish"]
    output_file_name: str | None = Field(
        default=None,
        max_length=125,
    )
    publication_outcome: Literal["published", "not_published", "unknown"]
    causality_established: Literal[False]

    @field_validator("output_file_name")
    @classmethod
    def validate_output_file_name(cls, value: str | None) -> str | None:
        if value is not None and _LOCAL_FILE_PUBLICATION_NAME_RE.fullmatch(value) is None:
            raise ValueError("local export receipt basename is invalid")
        return value

    @model_validator(mode="after")
    def validate_publication_evidence(self):
        if self.output_file_name is not None and _LOCAL_FILE_PUBLICATION_RESERVED_NAME_RE.fullmatch(
            self.output_file_name
        ):
            raise ValueError("local export receipt basename cannot be a reserved Windows name")
        if self.phase == "preflight":
            if (
                self.status != "not_attempted"
                or self.output_file_name is not None
                or self.publication_outcome != "not_published"
            ):
                raise ValueError("preflight local export receipt cannot claim publication")
        elif self.output_file_name is None:
            raise ValueError("publish receipt requires a safe output basename")
        elif self.publication_outcome == "published":
            if self.status != "partial":
                raise ValueError("published output after cancellation must be partial")
        elif self.publication_outcome == "not_published":
            if self.status != "not_attempted":
                raise ValueError("failed local publication cannot claim a created file")
        elif self.status != "uncertain":
            raise ValueError("unknown local publication outcome must remain uncertain")
        return self


class _DrawingMutationReceiptOperation(_ReceiptOutputModel):
    operation: Literal["drawing_mutation"]
    action: Literal["create", "update", "delete"]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    target_id: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    )
    target_index: int | None = Field(default=None, ge=0, le=63)
    readback_status: Literal["observed", "not_observed", "unknown"]
    causality_established: Literal[False]


class _ControllerSettingsReceiptOperation(_ReceiptOutputModel):
    operation: Literal["controller_settings"]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    readback_status: Literal["observed", "not_observed", "unknown"]
    causality_established: Literal[False]


class _IOULicenseReceiptOperation(_ReceiptOutputModel):
    operation: Literal["iou_license"]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    readback_status: Literal["observed", "not_observed", "unknown"]
    causality_established: Literal[False]


class _ControllerReloadReceiptOperation(_ReceiptOutputModel):
    operation: Literal["controller_reload"]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    readback_status: Literal["observed", "not_observed", "unknown"]
    causality_established: Literal[False]


class _ControllerShutdownReceiptOperation(_ReceiptOutputModel):
    operation: Literal["controller_shutdown"]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    readback_status: Literal["observed", "not_observed", "unknown"]
    causality_established: Literal[False]


class _ApiKeyReceiptOperation(_ReceiptOutputModel):
    operation: Literal["access_api_key"]
    action: Literal["create", "revoke", "restore", "delete"]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    readback_status: Literal["observed", "not_observed", "unknown"]
    desired_state_observed: bool | None
    causality_established: Literal[False]


class _AccessUserReceiptOperation(_ReceiptOutputModel):
    operation: Literal["access_user"]
    action: Literal["create", "update", "delete"]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    readback_status: Literal["unknown"]
    causality_established: Literal[False]


class _AccessGroupReceiptOperation(_ReceiptOutputModel):
    operation: Literal["access_group"]
    action: Literal["create", "rename", "delete", "add_member", "remove_member"]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    readback_status: Literal["unknown"]
    causality_established: Literal[False]


class _AccessRoleReceiptOperation(_ReceiptOutputModel):
    operation: Literal["access_role"]
    action: Literal["create", "update", "delete", "grant_privilege", "revoke_privilege"]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    readback_status: Literal["unknown"]
    causality_established: Literal[False]


class _AccessAclReceiptOperation(_ReceiptOutputModel):
    operation: Literal["access_acl"]
    action: Literal["create", "update", "delete"]
    status: ReceiptStatus
    phase: Literal["preflight", "dispatch", "readback"]
    readback_status: Literal["unknown"]
    causality_established: Literal[False]


class _TFTPMutationReceiptOperation(_ReceiptOutputModel):
    operation: Literal["tftp_mutation"]
    action: Literal["upload", "delete"]
    status: Literal["not_attempted", "uncertain"]
    phase: Literal["preflight", "dispatch", "response"]
    proxy_request_dispatched: bool
    proxy_response_received: bool
    proxy_status_code: int | None = Field(default=None, ge=100, le=599)
    causality_established: Literal[False]

    @model_validator(mode="after")
    def validate_proxy_evidence(self):
        if self.proxy_response_received != (self.proxy_status_code is not None):
            raise ValueError("a proxy status requires a received response")
        if self.proxy_request_dispatched != (self.phase in {"dispatch", "response"}):
            raise ValueError("proxy dispatch evidence must match the receipt phase")
        if self.proxy_response_received and self.phase != "response":
            raise ValueError("proxy response evidence requires the response phase")
        if self.status == "not_attempted" and self.phase != "preflight":
            raise ValueError("not_attempted TFTP operation cannot include dispatch evidence")
        if self.status == "uncertain" and not self.proxy_request_dispatched:
            raise ValueError("uncertain TFTP operation requires possible proxy dispatch")
        return self


class _HTTPClientReceiptOperation(_ReceiptOutputModel):
    operation: Literal["http_client"]
    action: Literal["get", "status"]
    status: Literal["not_attempted", "uncertain"]
    phase: Literal["preflight", "dispatch", "response"]
    proxy_request_dispatched: bool
    proxy_response_received: bool
    proxy_status_code: int | None = Field(default=None, ge=100, le=599)
    causality_established: Literal[False]

    @model_validator(mode="after")
    def validate_proxy_evidence(self):
        if self.proxy_response_received != (self.proxy_status_code is not None):
            raise ValueError("a proxy status requires a received response")
        if self.proxy_request_dispatched != (self.phase in {"dispatch", "response"}):
            raise ValueError("proxy dispatch evidence must match the receipt phase")
        if self.proxy_response_received and self.phase != "response":
            raise ValueError("proxy response evidence requires the response phase")
        if self.status == "not_attempted" and self.phase != "preflight":
            raise ValueError("not_attempted HTTP request cannot include dispatch evidence")
        if self.status == "uncertain" and not self.proxy_request_dispatched:
            raise ValueError("uncertain HTTP request requires possible proxy dispatch")
        return self


ReceiptOperationOutput = Annotated[
    Union[
        _StandardReceiptOperation,
        _ImageUploadReceiptOperation,
        _SshFileUploadReceiptOperation,
        _ImageDeleteReceiptOperation,
        _ControllerResourceMutationReceiptOperation,
        _NodeMutationReceiptOperation,
        _LinkMutationReceiptOperation,
        _LinkCaptureMutationReceiptOperation,
        _LinkCaptureExportReceiptOperation,
        _LocalFilePublicationReceiptOperation,
        _DrawingMutationReceiptOperation,
        _ControllerSettingsReceiptOperation,
        _IOULicenseReceiptOperation,
        _ControllerReloadReceiptOperation,
        _ControllerShutdownReceiptOperation,
        _ApiKeyReceiptOperation,
        _AccessUserReceiptOperation,
        _AccessGroupReceiptOperation,
        _AccessRoleReceiptOperation,
        _AccessAclReceiptOperation,
        _TFTPMutationReceiptOperation,
        _HTTPClientReceiptOperation,
    ],
    Field(discriminator="operation"),
]


class RecordedOperationReceipt(_ReceiptOutputModel):
    status: Literal["partial", "uncertain", "not_attempted"]
    scope: ReceiptScope
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    process_local: Literal[True]
    expires_in_seconds: int = Field(ge=0, le=OPERATION_RECEIPT_TTL_SECONDS)
    resume: str
    operations: list[ReceiptOperationOutput] = Field(max_length=MAX_RECEIPT_OPERATIONS)
    later_steps_status: Literal["not_attempted", "unknown"]
    operation_count_truncated: bool


OperationReceiptResult = Annotated[
    Union[
        InvalidReceiptScope,
        InvalidReceiptFingerprint,
        UnknownOperationReceipt,
        RecordedOperationReceipt,
    ],
    Field(discriminator="status"),
]


@dataclass(slots=True)
class ActiveOperationReceipt:
    """Ephemeral cancellation context without full paths, plans, commands, or output contents."""

    scope: ReceiptScope
    fingerprint: str
    operations: list[dict[str, object]] = field(default_factory=list)
    operation_count_truncated: bool = False
    current_operation: str | None = None
    current_phase: Literal["preflight", "dispatch", "readback"] = "preflight"
    current_dispatched: bool = False
    current_dispatch_uncertain: bool = False
    current_readback: Literal["observed", "not_observed", "unknown"] = "unknown"
    current_action: str | None = None
    current_target_id: str | None = None
    current_target_index: int | None = None
    current_project_id: str | None = None
    current_controller_response_received: bool = False
    current_controller_status_code: int | None = None
    current_controller_job_id: str | None = None
    current_local_operation_id: str | None = None
    current_controller_acknowledged: bool = False
    current_desired_state_observed: bool | None = None
    current_ssh_file_upload_response_received: bool = False
    current_ssh_file_upload_status_code: int | None = None
    current_ssh_file_upload_acknowledged: bool = False
    current_capture_export_phase: Literal[
        "preflight", "staging", "transfer", "post_transfer_readback", "publish"
    ] = "preflight"
    current_capture_export_staging_name: str | None = None
    current_capture_export_staging_removed: bool | None = None
    current_local_file_publication_phase: Literal["preflight", "publish"] = "preflight"
    current_local_file_output_name: str | None = None
    current_local_file_publication_outcome: Literal[
        "published", "not_published", "unknown"
    ] = "not_published"
    current_controller_resource_phase: Literal[
        "preflight", "dispatch", "response", "readback"
    ] = "preflight"
    controller_resource_stages: list[dict[str, object]] = field(default_factory=list)
    current_proxy_phase: Literal["preflight", "dispatch", "response"] = "preflight"
    current_proxy_status_code: int | None = None
    later_steps_status: Literal["not_attempted", "unknown"] = "not_attempted"
    expected_node_target_count: int | None = None
    _parent: ActiveOperationReceipt | None = field(default=None, repr=False)
    _children: list[ActiveOperationReceipt] = field(default_factory=list, repr=False)
    _tracked: bool = field(default=True, repr=False)

    def begin(self, operation: str) -> None:
        self.current_operation = operation if operation in _OPERATION_NAMES else "workflow_run"
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_readback = "unknown"
        self.current_phase = "preflight"
        self.current_action = None
        self.current_target_id = None
        self.current_target_index = None
        self.current_ssh_file_upload_response_received = False
        self.current_ssh_file_upload_status_code = None
        self.current_ssh_file_upload_acknowledged = False
        self.controller_resource_stages.clear()
        self.current_proxy_phase = "preflight"
        self.current_proxy_status_code = None

    def begin_proxy_request(self, action: str) -> None:
        """Start a target-free receipt for one caller-keyed SSH-proxy request."""
        allowed_actions = {
            "tftp_mutation": {"upload", "delete"},
            "http_client": {"get", "status"},
        }
        if self.scope not in allowed_actions or action not in allowed_actions[self.scope]:
            return
        self.current_operation = self.scope
        self.current_action = action
        self.current_proxy_phase = "preflight"
        self.current_proxy_status_code = None

    def mark_proxy_request_dispatch(self) -> None:
        if self.current_operation == self.scope and self.current_action is not None:
            self.current_proxy_phase = "dispatch"
            self.current_proxy_status_code = None

    def mark_proxy_response(self, status_code: int) -> None:
        if (
            self.current_operation == self.scope
            and self.current_action is not None
            and self.current_proxy_phase == "dispatch"
            and type(status_code) is int
            and 100 <= status_code <= 599
        ):
            self.current_proxy_phase = "response"
            self.current_proxy_status_code = status_code

    def begin_node_target(
        self,
        action: str,
        *,
        target_id: str | None = None,
        target_index: int | None = None,
    ) -> None:
        """Begin one redacted, bounded node-mutation target operation."""
        if self.scope != "node_mutation" or action not in _NODE_MUTATION_ACTIONS:
            return
        if target_id is not None and (
            not isinstance(target_id, str)
            or re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                target_id,
            )
            is None
        ):
            target_id = None
        self.current_operation = "node_mutation"
        self.current_action = action
        self.current_target_id = target_id
        self.current_target_index = (
            target_index if type(target_index) is int and target_index > 0 else None
        )
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_readback = "unknown"
        self.current_phase = "preflight"

    def begin_link_target(
        self,
        action: str,
        *,
        target_id: str | None = None,
        target_index: int | None = None,
    ) -> None:
        """Begin one redacted, bounded link-mutation operation."""
        if self.scope != "link_mutation" or action not in _LINK_MUTATION_ACTIONS:
            return
        self.current_operation = "link_mutation"
        self.current_action = action
        self.current_target_id = self._canonical_target_id(target_id)
        self.current_target_index = (
            target_index if type(target_index) is int and target_index >= 0 else None
        )
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_readback = "unknown"
        self.current_phase = "preflight"

    def begin_drawing_target(
        self,
        action: str,
        *,
        target_id: str | None = None,
        target_index: int | None = None,
    ) -> None:
        """Begin one redacted, bounded drawing-mutation operation."""
        if self.scope != "drawing_mutation" or action not in _DRAWING_MUTATION_ACTIONS:
            return
        self.current_operation = "drawing_mutation"
        self.current_action = action
        self.current_target_id = self._canonical_target_id(target_id)
        self.current_target_index = (
            target_index if type(target_index) is int and 0 <= target_index <= 63 else None
        )
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_readback = "unknown"
        self.current_phase = "preflight"

    def begin_link_capture_action(
        self,
        action: str,
        *,
        project_id: str | None,
        link_id: str | None,
    ) -> None:
        """Begin one redacted, exact-link capture lifecycle action."""
        if self.scope != "link_capture_mutation" or action not in {
            "start",
            "stop",
            "restart_viewer",
        }:
            return
        canonical_project_id = self._canonical_target_id(project_id)
        canonical_link_id = self._canonical_target_id(link_id)
        if canonical_project_id is None or canonical_link_id is None:
            return
        self.current_operation = "link_capture_mutation"
        self.current_action = action
        self.current_project_id = canonical_project_id
        self.current_target_id = canonical_link_id
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_controller_response_received = False
        self.current_controller_acknowledged = False
        self.current_desired_state_observed = None
        self.current_readback = "unknown"
        self.current_phase = "preflight"

    def begin_link_capture_export_action(
        self,
        action: str,
        *,
        project_id: str | None,
        link_id: str | None,
    ) -> None:
        """Begin one target-bound local PCAP export receipt without retaining paths."""
        if self.scope != "link_capture_export" or action not in {"download", "stream"}:
            return
        canonical_project_id = self._canonical_target_id(project_id)
        canonical_link_id = self._canonical_target_id(link_id)
        if canonical_project_id is None or canonical_link_id is None:
            return
        self.current_operation = "link_capture_export"
        self.current_action = action
        self.current_project_id = canonical_project_id
        self.current_target_id = canonical_link_id
        self.current_capture_export_phase = "preflight"
        self.current_capture_export_staging_name = None
        self.current_capture_export_staging_removed = None

    def begin_local_file_publication_action(self, action: str) -> None:
        """Begin one target-free local publication receipt keyed by its confirmed plan."""
        if self.scope != "local_file_publication" or action not in {
            "lab_report_export",
            "symbol_export",
        }:
            return
        self.current_operation = "local_file_publication"
        self.current_action = action
        self.current_local_file_publication_phase = "preflight"
        self.current_local_file_output_name = None
        self.current_local_file_publication_outcome = "not_published"

    def mark_local_file_publication_started(self, output_file_name: str) -> None:
        if (
            self.scope != "local_file_publication"
            or self.current_operation != "local_file_publication"
        ):
            return
        self.current_local_file_publication_phase = "publish"
        self.current_local_file_output_name = (
            output_file_name
            if isinstance(output_file_name, str)
            and _LOCAL_FILE_PUBLICATION_NAME_RE.fullmatch(output_file_name) is not None
            and _LOCAL_FILE_PUBLICATION_RESERVED_NAME_RE.fullmatch(output_file_name) is None
            else None
        )
        self.current_local_file_publication_outcome = "unknown"

    def set_local_file_publication_outcome(self, outcome: str) -> None:
        if (
            self.scope != "local_file_publication"
            or self.current_operation != "local_file_publication"
            or self.current_local_file_publication_phase != "publish"
            or outcome not in {"published", "not_published", "unknown"}
        ):
            return
        self.current_local_file_publication_outcome = outcome

    def mark_link_capture_export_staging(self, staging_file_name: str) -> None:
        if (
            self.scope != "link_capture_export"
            or self.current_operation != "link_capture_export"
        ):
            return
        self.current_capture_export_staging_name = (
            staging_file_name
            if isinstance(staging_file_name, str)
            and _CAPTURE_EXPORT_STAGING_NAME_RE.fullmatch(staging_file_name) is not None
            else None
        )
        self.current_capture_export_staging_removed = None
        self.current_capture_export_phase = "staging"

    def set_link_capture_export_phase(
        self,
        phase: Literal[
            "transfer", "post_transfer_readback", "publish"
        ],
    ) -> None:
        if (
            self.scope == "link_capture_export"
            and self.current_operation == "link_capture_export"
        ):
            self.current_capture_export_phase = phase

    def mark_link_capture_export_cleanup(self, staging_file_removed: bool) -> None:
        if (
            self.scope == "link_capture_export"
            and self.current_operation == "link_capture_export"
        ):
            if type(staging_file_removed) is bool:
                self.current_capture_export_staging_removed = staging_file_removed

    def begin_api_key_action(self, action: str) -> None:
        """Begin one redacted API-key lifecycle action without retaining its target."""
        if self.scope != "access_api_key" or action not in _API_KEY_MUTATION_ACTIONS:
            return
        self.current_operation = "access_api_key"
        self.current_action = action
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_readback = "unknown"
        self.current_phase = "preflight"

    def begin_access_user_action(self, action: str) -> None:
        """Begin one redacted user mutation without retaining a user target."""
        if self.scope != "access_user" or action not in _ACCESS_USER_MUTATION_ACTIONS:
            return
        self.current_operation = "access_user"
        self.current_action = action
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_readback = "unknown"
        self.current_phase = "preflight"

    def begin_access_group_action(self, action: str) -> None:
        """Begin one target-free group mutation receipt."""
        if self.scope != "access_group" or action not in _ACCESS_GROUP_MUTATION_ACTIONS:
            return
        self.current_operation = "access_group"
        self.current_action = action
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_readback = "unknown"
        self.current_phase = "preflight"

    def begin_access_role_action(self, action: str) -> None:
        """Begin one target-free access-role mutation receipt."""
        if self.scope != "access_role" or action not in _ACCESS_ROLE_MUTATION_ACTIONS:
            return
        self.current_operation = "access_role"
        self.current_action = action
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_readback = "unknown"
        self.current_phase = "preflight"

    def begin_access_acl_action(self, action: str) -> None:
        """Begin one target-free access-control-entry mutation receipt."""
        if self.scope != "access_acl" or action not in _ACCESS_ACL_MUTATION_ACTIONS:
            return
        self.current_operation = "access_acl"
        self.current_action = action
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_readback = "unknown"
        self.current_phase = "preflight"

    def begin_controller_resource_action(self, action: str) -> None:
        """Begin one action-bound receipt for a confirmed GNS3 resource mutation."""
        if (
            self.scope != "controller_resource_mutation"
            or action not in _CONTROLLER_RESOURCE_MUTATION_ACTIONS
        ):
            return
        if (
            self.current_operation == "controller_resource_mutation"
            and self.current_action in _CONTROLLER_RESOURCE_MUTATION_ACTIONS
            and self.current_dispatched
        ):
            if len(self.controller_resource_stages) < MAX_RECEIPT_OPERATIONS - 1:
                self.controller_resource_stages.append(
                    self._controller_resource_operation_row()
                )
            else:
                self.operation_count_truncated = True
        self.current_operation = "controller_resource_mutation"
        self.current_action = action
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_controller_response_received = False
        self.current_controller_status_code = None
        self.current_controller_job_id = None
        self.current_local_operation_id = None
        self.current_controller_acknowledged = False
        self.current_controller_resource_phase = "preflight"

    def _controller_resource_operation_row(self) -> dict[str, object]:
        action = self.current_action
        dispatched = self.current_dispatched or self.current_controller_response_received
        row: dict[str, object] = {
            "operation": "controller_resource_mutation",
            "action": action,
            "status": "uncertain" if dispatched else "not_attempted",
            "phase": self.current_controller_resource_phase if dispatched else "preflight",
            "controller_request_dispatched": dispatched,
            "controller_response_received": self.current_controller_response_received,
            "controller_status_code": self.current_controller_status_code,
            "causality_established": False,
        }
        if action == "template_base_config_update" and self.current_controller_acknowledged:
            row["controller_acknowledgement_validated"] = True
        if action == "image_catalog_sync_start" and self.current_controller_job_id is not None:
            row["controller_job_id"] = self.current_controller_job_id
        if action == "docker_image_pull" and self.current_local_operation_id is not None:
            row["local_operation_id"] = self.current_local_operation_id
        return row

    def set_controller_resource_job_id(self, job_id: str) -> None:
        if (
            self.scope != "controller_resource_mutation"
            or self.current_operation != "controller_resource_mutation"
            or self.current_action != "image_catalog_sync_start"
            or not self.current_controller_response_received
            or not isinstance(job_id, str)
            or re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                job_id,
            )
            is None
        ):
            return
        self.current_controller_job_id = job_id

    def set_controller_resource_local_operation_id(self, operation_id: str) -> None:
        if (
            self.scope != "controller_resource_mutation"
            or self.current_operation != "controller_resource_mutation"
            or self.current_action != "docker_image_pull"
            or not isinstance(operation_id, str)
            or re.fullmatch(r"[0-9a-f]{32}", operation_id) is None
        ):
            return
        self.current_local_operation_id = operation_id

    def mark_controller_resource_response(self, status_code: int) -> None:
        if (
            self.scope != "controller_resource_mutation"
            or self.current_operation != "controller_resource_mutation"
        ):
            return
        self.current_dispatched = True
        self.current_controller_response_received = True
        self.current_controller_status_code = (
            status_code if type(status_code) is int and 100 <= status_code <= 599 else None
        )
        self.current_controller_resource_phase = "response"

    def mark_controller_resource_dispatch(self) -> None:
        if (
            self.scope != "controller_resource_mutation"
            or self.current_operation != "controller_resource_mutation"
        ):
            return
        self.mark_dispatch()
        self.current_controller_resource_phase = "dispatch"

    def mark_controller_resource_readback(self, action: str) -> None:
        if (
            self.scope != "controller_resource_mutation"
            or self.current_operation != "controller_resource_mutation"
            or self.current_action != action
            or not self.current_dispatched
            or action
            not in {
                "template_create",
                "template_update",
                "template_duplicate",
                "template_delete",
                "template_base_config_update",
                "snapshot_create",
                "snapshot_delete",
                "snapshot_restore_checkpoint",
                "snapshot_restore",
                "resource_pool_create",
                "resource_pool_rename",
                "resource_pool_add_project",
                "resource_pool_remove_project",
                "resource_pool_delete",
                "gns3vm_settings_update",
                "project_docs_update",
                "project_docs_append",
            }
        ):
            return
        self.current_controller_resource_phase = "readback"

    def mark_controller_resource_acknowledgement_validated(self, action: str) -> None:
        if (
            self.scope != "controller_resource_mutation"
            or self.current_operation != "controller_resource_mutation"
            or self.current_action != action
            or action != "template_base_config_update"
            or not self.current_controller_response_received
            or self.current_controller_status_code is None
            or self.current_controller_resource_phase != "response"
            or not 200 <= self.current_controller_status_code < 300
        ):
            return
        self.current_controller_acknowledged = True

    @staticmethod
    def _canonical_target_id(target_id: str | None) -> str | None:
        if not isinstance(target_id, str):
            return None
        try:
            return str(UUID(target_id))
        except (ValueError, TypeError, AttributeError):
            return None

    def set_link_target_id(self, target_id: str | None) -> None:
        if self.current_operation == "link_mutation":
            canonical = self._canonical_target_id(target_id)
            if canonical is not None:
                self.current_target_id = canonical

    def set_drawing_target_id(self, target_id: str | None) -> None:
        if self.current_operation == "drawing_mutation":
            canonical = self._canonical_target_id(target_id)
            if canonical is not None:
                self.current_target_id = canonical

    def new_node_target(
        self,
        action: str,
        *,
        target_id: str | None = None,
        target_index: int | None = None,
    ) -> ActiveOperationReceipt:
        """Create a task-local target view while retaining a capped root ledger."""
        root = self._parent or self
        child = ActiveOperationReceipt(
            scope=root.scope,
            fingerprint=root.fingerprint,
            _parent=root,
            _tracked=len(root._children) < MAX_RECEIPT_OPERATIONS,
        )
        if child._tracked:
            root._children.append(child)
        else:
            root.operation_count_truncated = True
        child.begin_node_target(
            action,
            target_id=target_id,
            target_index=target_index,
        )
        return child

    def set_node_target_id(self, target_id: str | None) -> None:
        if self.current_operation != "node_mutation":
            return
        if isinstance(target_id, str) and re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            target_id,
        ):
            self.current_target_id = target_id

    def mark_dispatch(self) -> None:
        if self.current_operation is not None:
            self.current_dispatched = True
            self.current_dispatch_uncertain = True
            self.current_phase = "dispatch"

    def mark_dispatch_result(self, status: str) -> None:
        if self.current_operation is None:
            return
        if status == "sent":
            self.current_dispatched = True
            self.current_dispatch_uncertain = False
            self.current_phase = "readback"
        elif status == "uncertain":
            self.current_dispatched = True
            self.current_dispatch_uncertain = True
            self.current_phase = "dispatch"

    def mark_link_capture_response_received(self) -> None:
        if (
            self.scope == "link_capture_mutation"
            and self.current_operation == "link_capture_mutation"
        ):
            self.current_dispatched = True
            self.current_controller_response_received = True

    def mark_link_capture_acknowledged(self) -> None:
        if (
            self.scope == "link_capture_mutation"
            and self.current_operation == "link_capture_mutation"
        ):
            self.current_dispatched = True
            self.current_dispatch_uncertain = False
            self.current_controller_response_received = True
            self.current_controller_acknowledged = True

    def mark_link_capture_readback(self, desired_state_observed: bool | None) -> None:
        if (
            self.scope == "link_capture_mutation"
            and self.current_operation == "link_capture_mutation"
        ):
            self.current_phase = "readback"
            self.current_desired_state_observed = desired_state_observed
            if desired_state_observed is None:
                self.current_readback = "unknown"
            else:
                self.current_readback = (
                    "observed" if desired_state_observed else "not_observed"
                )

    def mark_readback(self, observed: bool | None) -> None:
        if self.current_operation is not None:
            if observed is None:
                self.current_readback = "unknown"
            else:
                self.current_readback = "observed" if observed else "not_observed"

    def mark_ssh_file_upload_response(self, status_code: int) -> None:
        if self.scope != "ssh_file_upload" or self.current_operation != "ssh_file_upload":
            return
        self.current_dispatched = True
        self.current_ssh_file_upload_response_received = True
        self.current_ssh_file_upload_status_code = (
            status_code if type(status_code) is int and 100 <= status_code <= 599 else None
        )

    def mark_ssh_file_upload_acknowledged(self) -> None:
        if (
            self.scope != "ssh_file_upload"
            or self.current_operation != "ssh_file_upload"
            or not self.current_ssh_file_upload_response_received
            or self.current_ssh_file_upload_status_code != 200
        ):
            return
        self.current_ssh_file_upload_acknowledged = True
        self.mark_dispatch_result("sent")
        self.mark_readback(True)

    def set_phase(self, phase: Literal["preflight", "dispatch", "readback"]) -> None:
        if self.current_operation is not None:
            self.current_phase = phase

    def finish(self, status: str) -> None:
        if self.current_operation is None:
            return
        safe_status = status if status in _OPERATION_STATUSES else "uncertain"
        self._append(self.current_operation, safe_status)
        self.clear_current()

    def clear_current(self) -> None:
        self.current_operation = None
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_controller_response_received = False
        self.current_controller_acknowledged = False
        self.current_desired_state_observed = None
        self.current_ssh_file_upload_response_received = False
        self.current_ssh_file_upload_status_code = None
        self.current_ssh_file_upload_acknowledged = False
        self.current_readback = "unknown"
        self.current_phase = "preflight"
        self.current_action = None
        self.current_target_id = None
        self.current_target_index = None
        self.current_project_id = None
        self.current_capture_export_phase = "preflight"
        self.current_capture_export_staging_name = None
        self.current_capture_export_staging_removed = None

    def _append(self, operation: str, status: str) -> None:
        if operation == "ssh_file_upload":
            safe_status = (
                status if status in {"partial", "uncertain", "not_attempted"} else "uncertain"
            )
            verified = self.current_ssh_file_upload_acknowledged
            row: dict[str, object] = {
                "operation": "ssh_file_upload",
                "status": safe_status,
                "phase": self.current_phase,
                "proxy_response_received": self.current_ssh_file_upload_response_received,
                "proxy_status_code": self.current_ssh_file_upload_status_code,
                "proxy_acknowledged": verified,
                "readback_status": "observed" if verified else "unknown",
                "desired_state_observed": True if verified else None,
                "causality_established": False,
            }
            if len(self.operations) < MAX_RECEIPT_OPERATIONS:
                self.operations.append(row)
            else:
                self.operation_count_truncated = True
            return
        if operation == "node_mutation" and self.current_action is not None:
            root = self._parent or self
            root._append_node_operation(
                action=self.current_action,
                status=status,
                phase=self.current_phase,
                target_id=self.current_target_id,
                target_index=self.current_target_index,
                readback_status=self.current_readback,
                tracked=self._tracked,
            )
            return
        if operation == "link_mutation" and self.current_action is not None:
            safe_status = status if status in _OPERATION_STATUSES else "uncertain"
            row: dict[str, object] = {
                "operation": "link_mutation",
                "action": (
                    self.current_action
                    if self.current_action in _LINK_MUTATION_ACTIONS
                    else "update"
                ),
                "status": safe_status,
                "phase": (
                    self.current_phase
                    if self.current_phase in {"preflight", "dispatch", "readback"}
                    else "dispatch"
                ),
                "readback_status": (
                    self.current_readback
                    if self.current_readback in {"observed", "not_observed", "unknown"}
                    else "unknown"
                ),
                "causality_established": False,
            }
            if self.current_target_id is not None:
                row["target_id"] = self.current_target_id
            if self.current_target_index is not None:
                row["target_index"] = self.current_target_index
            if len(self.operations) < MAX_RECEIPT_OPERATIONS:
                self.operations.append(row)
            else:
                self.operation_count_truncated = True
            return
        if operation == "drawing_mutation" and self.current_action is not None:
            safe_status = status if status in _OPERATION_STATUSES else "uncertain"
            row: dict[str, object] = {
                "operation": "drawing_mutation",
                "action": (
                    self.current_action
                    if self.current_action in _DRAWING_MUTATION_ACTIONS
                    else "create"
                ),
                "status": safe_status,
                "phase": (
                    self.current_phase
                    if self.current_phase in {"preflight", "dispatch", "readback"}
                    else "dispatch"
                ),
                "readback_status": (
                    self.current_readback
                    if self.current_readback in {"observed", "not_observed", "unknown"}
                    else "unknown"
                ),
                "causality_established": False,
            }
            if self.current_target_id is not None:
                row["target_id"] = self.current_target_id
            if self.current_target_index is not None:
                row["target_index"] = self.current_target_index
            if len(self.operations) < MAX_RECEIPT_OPERATIONS:
                self.operations.append(row)
            else:
                self.operation_count_truncated = True
            return
        if operation == "controller_settings":
            safe_status = status if status in _OPERATION_STATUSES else "uncertain"
            row: dict[str, object] = {
                "operation": "controller_settings",
                "status": safe_status,
                "phase": (
                    self.current_phase
                    if self.current_phase in {"preflight", "dispatch", "readback"}
                    else "dispatch"
                ),
                "readback_status": (
                    self.current_readback
                    if self.current_readback in {"observed", "not_observed", "unknown"}
                    else "unknown"
                ),
                "causality_established": False,
            }
            if len(self.operations) < MAX_RECEIPT_OPERATIONS:
                self.operations.append(row)
            else:
                self.operation_count_truncated = True
            return
        if operation == "iou_license":
            safe_status = status if status in _OPERATION_STATUSES else "uncertain"
            row: dict[str, object] = {
                "operation": "iou_license",
                "status": safe_status,
                "phase": (
                    self.current_phase
                    if self.current_phase in {"preflight", "dispatch", "readback"}
                    else "dispatch"
                ),
                "readback_status": (
                    self.current_readback
                    if self.current_readback in {"observed", "not_observed", "unknown"}
                    else "unknown"
                ),
                "causality_established": False,
            }
            if len(self.operations) < MAX_RECEIPT_OPERATIONS:
                self.operations.append(row)
            else:
                self.operation_count_truncated = True
            return
        if operation == "controller_reload":
            safe_status = status if status in _OPERATION_STATUSES else "uncertain"
            row: dict[str, object] = {
                "operation": "controller_reload",
                "status": safe_status,
                "phase": (
                    self.current_phase
                    if self.current_phase in {"preflight", "dispatch", "readback"}
                    else "dispatch"
                ),
                "readback_status": (
                    self.current_readback
                    if self.current_readback in {"observed", "not_observed", "unknown"}
                    else "unknown"
                ),
                "causality_established": False,
            }
            if len(self.operations) < MAX_RECEIPT_OPERATIONS:
                self.operations.append(row)
            else:
                self.operation_count_truncated = True
            return
        if operation == "controller_shutdown":
            safe_status = status if status in _OPERATION_STATUSES else "uncertain"
            row: dict[str, object] = {
                "operation": "controller_shutdown",
                "status": safe_status,
                "phase": (
                    self.current_phase
                    if self.current_phase in {"preflight", "dispatch", "readback"}
                    else "dispatch"
                ),
                "readback_status": (
                    self.current_readback
                    if self.current_readback in {"observed", "not_observed", "unknown"}
                    else "unknown"
                ),
                "causality_established": False,
            }
            if len(self.operations) < MAX_RECEIPT_OPERATIONS:
                self.operations.append(row)
            else:
                self.operation_count_truncated = True
            return
        if operation == "access_group" and self.current_action is not None:
            row: dict[str, object] = {
                "operation": "access_group",
                "action": (
                    self.current_action
                    if self.current_action in _ACCESS_GROUP_MUTATION_ACTIONS
                    else "delete"
                ),
                "status": status if status in _OPERATION_STATUSES else "uncertain",
                "phase": (
                    self.current_phase
                    if self.current_phase in {"preflight", "dispatch", "readback"}
                    else "dispatch"
                ),
                "readback_status": "unknown",
                "causality_established": False,
            }
            if len(self.operations) < MAX_RECEIPT_OPERATIONS:
                self.operations.append(row)
            else:
                self.operation_count_truncated = True
            return
        safe_operation = operation if operation in _OPERATION_NAMES else "workflow_run"
        safe_status = status if status in _OPERATION_STATUSES else "uncertain"
        if len(self.operations) < MAX_RECEIPT_OPERATIONS:
            row: dict[str, object] = {"operation": safe_operation, "status": safe_status}
            if safe_operation == "image_upload":
                desired_state_observed: bool | None
                if self.current_readback == "observed":
                    desired_state_observed = True
                elif self.current_readback == "not_observed":
                    desired_state_observed = False
                else:
                    desired_state_observed = None
                row.update(
                    {
                        "readback_status": self.current_readback,
                        "desired_state_observed": desired_state_observed,
                        "causality_established": False,
                    }
                )
            elif safe_operation == "image_delete":
                row.update(
                    {
                        "phase": (
                            self.current_phase
                            if self.current_phase in {"preflight", "dispatch", "readback"}
                            else "dispatch"
                        ),
                        "readback_status": (
                            self.current_readback
                            if self.current_readback in {"observed", "not_observed", "unknown"}
                            else "unknown"
                        ),
                        "causality_established": False,
                    }
                )
            self.operations.append(row)
        else:
            self.operation_count_truncated = True

    def record_outcome(self, operation: object, status: object) -> None:
        """Copy only allowlisted operation category and status from a lab row."""
        aliases = {
            "project.create": "project_create",
            "project.open_select": "project_open_select",
        }
        name = operation if isinstance(operation, str) else "lab_plan"
        name = aliases.get(name, name)
        if name not in _OPERATION_NAMES:
            name = "lab_plan"
        if isinstance(status, str) and status in {"completed", "already_satisfied"}:
            safe_status = "completed"
        elif isinstance(status, str) and status in {"not_attempted", "not_executable"}:
            safe_status = "not_attempted"
        else:
            safe_status = "uncertain"
        self._append(name, safe_status)

    def _controller_resource_mutation_cancellation_snapshot(self) -> dict[str, object]:
        action = self.current_action
        if (
            self.current_operation != "controller_resource_mutation"
            or action not in _CONTROLLER_RESOURCE_MUTATION_ACTIONS
        ):
            return {
                "status": "not_attempted",
                "operations": [],
                "later_steps_status": "not_attempted",
                "operation_count_truncated": False,
            }
        operation = self._controller_resource_operation_row()
        operations = [*self.controller_resource_stages, operation]
        dispatched = any(
            item.get("controller_request_dispatched") is True for item in operations
        )
        status: Literal["not_attempted", "uncertain"] = (
            "uncertain" if dispatched else "not_attempted"
        )
        return {
            "status": status,
            "operations": operations,
            "later_steps_status": "not_attempted",
            "operation_count_truncated": self.operation_count_truncated,
        }

    def cancellation_snapshot(self) -> dict[str, object]:
        if self.scope in {"tftp_mutation", "http_client"}:
            return self._proxy_request_cancellation_snapshot()
        if self.scope == "local_file_publication":
            return self._local_file_publication_cancellation_snapshot()
        if self.scope == "controller_resource_mutation":
            return self._controller_resource_mutation_cancellation_snapshot()
        if self.scope == "node_mutation":
            return self._node_cancellation_snapshot()
        if self.scope == "link_mutation":
            return self._link_cancellation_snapshot()
        if self.scope == "link_capture_mutation":
            return self._link_capture_cancellation_snapshot()
        if self.scope == "link_capture_export":
            return self._link_capture_export_cancellation_snapshot()
        if self.scope == "drawing_mutation":
            return self._drawing_cancellation_snapshot()
        if self.scope == "access_api_key":
            return self._api_key_cancellation_snapshot()
        if self.scope == "access_user":
            return self._access_user_cancellation_snapshot()
        if self.scope == "access_group":
            return self._access_group_cancellation_snapshot()
        if self.scope == "access_role":
            return self._access_role_cancellation_snapshot()
        if self.scope == "access_acl":
            return self._access_acl_cancellation_snapshot()
        operations = list(self.operations)
        if self.current_operation is not None:
            if self.current_dispatched:
                current_status = (
                    "partial"
                    if self.current_readback == "observed"
                    and not self.current_dispatch_uncertain
                    else "uncertain"
                )
            else:
                current_status = "not_attempted"
            self._append(self.current_operation, current_status)
            operations = list(self.operations)

        statuses = {item["status"] for item in operations}
        if "uncertain" in statuses:
            overall: ReceiptStatus = "uncertain"
        elif "partial" in statuses:
            overall = "partial"
        elif "completed" in statuses:
            overall = "partial"
        else:
            overall = "not_attempted"
        return {
            "status": overall,
            "operations": operations,
            "later_steps_status": "not_attempted",
            "operation_count_truncated": self.operation_count_truncated,
        }

    def _proxy_request_cancellation_snapshot(self) -> dict[str, object]:
        if (
            self.current_operation != self.scope
            or self.current_action is None
            or self.current_proxy_phase not in {"preflight", "dispatch", "response"}
        ):
            return {
                "status": "not_attempted",
                "operations": [],
                "later_steps_status": "not_attempted",
                "operation_count_truncated": False,
            }
        dispatched = self.current_proxy_phase in {"dispatch", "response"}
        status = "uncertain" if dispatched else "not_attempted"
        row = {
            "operation": self.scope,
            "action": self.current_action,
            "status": status,
            "phase": self.current_proxy_phase,
            "proxy_request_dispatched": dispatched,
            "proxy_response_received": self.current_proxy_status_code is not None,
            "proxy_status_code": self.current_proxy_status_code,
            "causality_established": False,
        }
        return {
            "status": status,
            "operations": [row],
            "later_steps_status": "not_attempted",
            "operation_count_truncated": False,
        }

    def _link_capture_cancellation_snapshot(self) -> dict[str, object]:
        if (
            self.current_operation != "link_capture_mutation"
            or self.current_action not in {"start", "stop", "restart_viewer"}
            or self.current_project_id is None
            or self.current_target_id is None
        ):
            return {
                "status": "not_attempted",
                "operations": [],
                "later_steps_status": "not_attempted",
                "operation_count_truncated": False,
            }
        if not self.current_dispatched:
            status: ReceiptStatus = "not_attempted"
        elif (
            self.current_desired_state_observed is True
            and self.current_controller_acknowledged
            and not self.current_dispatch_uncertain
        ):
            status = "partial"
        else:
            status = "uncertain"
        row = {
            "operation": "link_capture_mutation",
            "action": self.current_action,
            "status": status,
            "phase": self.current_phase,
            "project_id": self.current_project_id,
            "link_id": self.current_target_id,
            "controller_response_received": self.current_controller_response_received,
            "controller_acknowledged": self.current_controller_acknowledged,
            "readback_status": self.current_readback,
            "desired_state_observed": self.current_desired_state_observed,
            "causality_established": False,
        }
        return {
            "status": status,
            "operations": [row],
            "later_steps_status": "not_attempted",
            "operation_count_truncated": False,
        }

    def _link_capture_export_cancellation_snapshot(self) -> dict[str, object]:
        action = self.current_action
        if (
            self.current_operation != "link_capture_export"
            or action not in {"download", "stream"}
            or self.current_project_id is None
            or self.current_target_id is None
        ):
            return {
                "status": "not_attempted",
                "operations": [],
                "later_steps_status": "not_attempted",
                "operation_count_truncated": False,
            }
        phase = self.current_capture_export_phase
        staging_removed = self.current_capture_export_staging_removed
        if phase == "preflight":
            status: Literal["partial", "uncertain", "not_attempted"] = "not_attempted"
        elif staging_removed is True:
            status = "partial"
        else:
            status = "uncertain"
        row = {
            "operation": "link_capture_export",
            "action": action,
            "status": status,
            "phase": phase,
            "project_id": self.current_project_id,
            "link_id": self.current_target_id,
            "local_file_published": False,
            "staged_file_removed": staging_removed,
            "staging_file_name": (
                self.current_capture_export_staging_name
                if staging_removed is not True and phase != "preflight"
                else None
            ),
            "manual_cleanup_required": status == "uncertain",
        }
        return {
            "status": status,
            "operations": [row],
            "later_steps_status": "not_attempted",
            "operation_count_truncated": False,
        }

    def _local_file_publication_cancellation_snapshot(self) -> dict[str, object]:
        action = self.current_action
        if (
            self.current_operation != "local_file_publication"
            or action not in {"lab_report_export", "symbol_export"}
        ):
            return {
                "status": "not_attempted",
                "operations": [],
                "later_steps_status": "not_attempted",
                "operation_count_truncated": False,
            }
        phase = self.current_local_file_publication_phase
        outcome = self.current_local_file_publication_outcome
        if phase == "preflight":
            status: Literal["partial", "uncertain", "not_attempted"] = "not_attempted"
        elif outcome == "published":
            status = "partial"
        elif outcome == "not_published":
            status = "not_attempted"
        else:
            status = "uncertain"
        row = {
            "operation": "local_file_publication",
            "action": action,
            "status": status,
            "phase": phase,
            "output_file_name": self.current_local_file_output_name,
            "publication_outcome": outcome,
            "causality_established": False,
        }
        return {
            "status": status,
            "operations": [row],
            "later_steps_status": "not_attempted",
            "operation_count_truncated": False,
        }

    def _api_key_cancellation_snapshot(self) -> dict[str, object]:
        action = self.current_action
        if self.current_operation != "access_api_key" or action not in _API_KEY_MUTATION_ACTIONS:
            return {
                "status": "not_attempted",
                "operations": [],
                "later_steps_status": "not_attempted",
                "operation_count_truncated": False,
            }
        status: ReceiptStatus = "uncertain" if self.current_dispatched else "not_attempted"
        phase = (
            self.current_phase
            if self.current_phase in {"preflight", "dispatch", "readback"}
            else "dispatch"
        )
        return {
            "status": status,
            "operations": [
                {
                    "operation": "access_api_key",
                    "action": action,
                    "status": status,
                    "phase": phase,
                    "readback_status": "unknown",
                    "desired_state_observed": None,
                    "causality_established": False,
                }
            ],
            "later_steps_status": "not_attempted",
            "operation_count_truncated": False,
        }

    def _access_user_cancellation_snapshot(self) -> dict[str, object]:
        action = self.current_action
        if self.current_operation != "access_user" or action not in _ACCESS_USER_MUTATION_ACTIONS:
            return {
                "status": "not_attempted",
                "operations": [],
                "later_steps_status": "not_attempted",
                "operation_count_truncated": False,
            }
        status: ReceiptStatus = "uncertain" if self.current_dispatched else "not_attempted"
        phase = (
            self.current_phase
            if self.current_phase in {"preflight", "dispatch", "readback"}
            else "dispatch"
        )
        return {
            "status": status,
            "operations": [
                {
                    "operation": "access_user",
                    "action": action,
                    "status": status,
                    "phase": phase,
                    "readback_status": "unknown",
                    "causality_established": False,
                }
            ],
            "later_steps_status": "not_attempted",
            "operation_count_truncated": False,
        }

    def _access_group_cancellation_snapshot(self) -> dict[str, object]:
        action = self.current_action
        if (
            self.current_operation != "access_group"
            or action not in _ACCESS_GROUP_MUTATION_ACTIONS
        ):
            return {
                "status": "not_attempted",
                "operations": [],
                "later_steps_status": "not_attempted",
                "operation_count_truncated": False,
            }
        status: ReceiptStatus = "uncertain" if self.current_dispatched else "not_attempted"
        phase = (
            self.current_phase
            if self.current_phase in {"preflight", "dispatch", "readback"}
            else "dispatch"
        )
        return {
            "status": status,
            "operations": [
                {
                    "operation": "access_group",
                    "action": action,
                    "status": status,
                    "phase": phase,
                    "readback_status": "unknown",
                    "causality_established": False,
                }
            ],
            "later_steps_status": "unknown" if self.current_dispatched else "not_attempted",
            "operation_count_truncated": False,
        }

    def _access_role_cancellation_snapshot(self) -> dict[str, object]:
        action = self.current_action
        if (
            self.current_operation != "access_role"
            or action not in _ACCESS_ROLE_MUTATION_ACTIONS
        ):
            return {
                "status": "not_attempted",
                "operations": [],
                "later_steps_status": "not_attempted",
                "operation_count_truncated": False,
            }
        status: ReceiptStatus = "uncertain" if self.current_dispatched else "not_attempted"
        phase = (
            self.current_phase
            if self.current_phase in {"preflight", "dispatch", "readback"}
            else "dispatch"
        )
        return {
            "status": status,
            "operations": [
                {
                    "operation": "access_role",
                    "action": action,
                    "status": status,
                    "phase": phase,
                    "readback_status": "unknown",
                    "causality_established": False,
                }
            ],
            "later_steps_status": "unknown" if self.current_dispatched else "not_attempted",
            "operation_count_truncated": False,
        }

    def _access_acl_cancellation_snapshot(self) -> dict[str, object]:
        action = self.current_action
        if self.current_operation != "access_acl" or action not in _ACCESS_ACL_MUTATION_ACTIONS:
            return {
                "status": "not_attempted",
                "operations": [],
                "later_steps_status": "not_attempted",
                "operation_count_truncated": False,
            }
        status: ReceiptStatus = "uncertain" if self.current_dispatched else "not_attempted"
        phase = (
            self.current_phase
            if self.current_phase in {"preflight", "dispatch", "readback"}
            else "dispatch"
        )
        return {
            "status": status,
            "operations": [
                {
                    "operation": "access_acl",
                    "action": action,
                    "status": status,
                    "phase": phase,
                    "readback_status": "unknown",
                    "causality_established": False,
                }
            ],
            "later_steps_status": "unknown" if self.current_dispatched else "not_attempted",
            "operation_count_truncated": False,
        }

    def _link_current_row(self) -> dict[str, object] | None:
        if self.current_operation != "link_mutation" or self.current_action is None:
            return None
        if not self.current_dispatched:
            status = "not_attempted"
        elif self.current_readback == "observed" and not self.current_dispatch_uncertain:
            status = "partial"
        else:
            status = "uncertain"
        row: dict[str, object] = {
            "operation": "link_mutation",
            "action": self.current_action,
            "status": status,
            "phase": self.current_phase,
            "readback_status": self.current_readback,
            "causality_established": False,
        }
        if self.current_target_id is not None:
            row["target_id"] = self.current_target_id
        if self.current_target_index is not None:
            row["target_index"] = self.current_target_index
        return row

    def _link_cancellation_snapshot(self) -> dict[str, object]:
        operations = list(self.operations)
        current = self._link_current_row()
        if current is not None:
            if len(operations) < MAX_RECEIPT_OPERATIONS:
                operations.append(current)
            else:
                self.operation_count_truncated = True
        statuses = {item.get("status") for item in operations}
        if self.operation_count_truncated or "uncertain" in statuses:
            overall: ReceiptStatus = "uncertain"
        elif "partial" in statuses or "completed" in statuses:
            overall = "partial"
        else:
            overall = "not_attempted"
        return {
            "status": overall,
            "operations": operations,
            "later_steps_status": self.later_steps_status,
            "operation_count_truncated": self.operation_count_truncated,
        }

    def _drawing_current_row(self) -> dict[str, object] | None:
        if self.current_operation != "drawing_mutation" or self.current_action is None:
            return None
        if not self.current_dispatched:
            status = "not_attempted"
        elif self.current_readback == "observed" and not self.current_dispatch_uncertain:
            status = "partial"
        else:
            status = "uncertain"
        row: dict[str, object] = {
            "operation": "drawing_mutation",
            "action": self.current_action,
            "status": status,
            "phase": self.current_phase,
            "readback_status": self.current_readback,
            "causality_established": False,
        }
        if self.current_target_id is not None:
            row["target_id"] = self.current_target_id
        if self.current_target_index is not None:
            row["target_index"] = self.current_target_index
        return row

    def _drawing_cancellation_snapshot(self) -> dict[str, object]:
        operations = list(self.operations)
        current = self._drawing_current_row()
        if current is not None:
            if len(operations) < MAX_RECEIPT_OPERATIONS:
                operations.append(current)
            else:
                self.operation_count_truncated = True
        statuses = {item.get("status") for item in operations}
        if self.operation_count_truncated or "uncertain" in statuses:
            overall: ReceiptStatus = "uncertain"
        elif "partial" in statuses or "completed" in statuses:
            overall = "partial"
        else:
            overall = "not_attempted"
        return {
            "status": overall,
            "operations": operations,
            "later_steps_status": "not_attempted",
            "operation_count_truncated": self.operation_count_truncated,
        }

    def _append_node_operation(
        self,
        *,
        action: str,
        status: str,
        phase: str,
        target_id: str | None,
        target_index: int | None,
        readback_status: str,
        tracked: bool = True,
    ) -> None:
        root = self._parent or self
        if not tracked or len(root.operations) >= MAX_RECEIPT_OPERATIONS:
            root.operation_count_truncated = True
            return
        row: dict[str, object] = {
            "operation": "node_mutation",
            "action": action if action in _NODE_MUTATION_ACTIONS else "set",
            "status": status if status in _OPERATION_STATUSES else "uncertain",
            "phase": phase if phase in {"preflight", "dispatch", "readback"} else "dispatch",
            "readback_status": (
                readback_status
                if readback_status in {"observed", "not_observed", "unknown"}
                else "unknown"
            ),
            "causality_established": False,
        }
        if target_id is not None:
            row["target_id"] = target_id
        if target_index is not None:
            row["target_index"] = target_index
        root.operations.append(row)

    def _node_current_row(self) -> dict[str, object] | None:
        if self.current_operation != "node_mutation" or self.current_action is None:
            return None
        if self.current_dispatched:
            status = (
                "partial"
                if self.current_readback == "observed"
                and not self.current_dispatch_uncertain
                else "uncertain"
            )
        else:
            status = "not_attempted"
        row: dict[str, object] = {
            "operation": "node_mutation",
            "action": self.current_action,
            "status": status,
            "phase": self.current_phase,
            "readback_status": self.current_readback,
            "causality_established": False,
        }
        if self.current_target_id is not None:
            row["target_id"] = self.current_target_id
        if self.current_target_index is not None:
            row["target_index"] = self.current_target_index
        return row

    def _node_cancellation_snapshot(self) -> dict[str, object]:
        root = self._parent or self
        if (
            root.later_steps_status == "unknown"
            and root.expected_node_target_count is not None
            and root.expected_node_target_count > len(root._children)
        ):
            root.operation_count_truncated = True
        operations = list(root.operations)
        active_rows = [
            row
            for child in root._children
            if (row := child._node_current_row()) is not None
        ]
        if not root._children:
            current = root._node_current_row()
            if current is not None:
                active_rows.append(current)
        for row in active_rows:
            if len(operations) < MAX_RECEIPT_OPERATIONS:
                operations.append(row)
            else:
                root.operation_count_truncated = True

        statuses = {item.get("status") for item in operations}
        if root.operation_count_truncated or "uncertain" in statuses:
            overall: ReceiptStatus = "uncertain"
        elif "partial" in statuses or "completed" in statuses:
            overall = "partial"
        else:
            overall = "not_attempted"
        return {
            "status": overall,
            "operations": operations,
            "later_steps_status": root.later_steps_status,
            "operation_count_truncated": root.operation_count_truncated,
        }


_ACTIVE_RECEIPT: contextvars.ContextVar[ActiveOperationReceipt | None] = contextvars.ContextVar(
    "gns3_mcp_active_operation_receipt", default=None
)
_MUTATION_DISPATCH_ENABLED: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "gns3_mcp_mutation_dispatch_enabled", default=False
)
_CONTROLLER_MUTATION_DISPATCH_ENABLED: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "gns3_mcp_controller_mutation_dispatch_enabled", default=False
)


def active_operation_receipt() -> ActiveOperationReceipt | None:
    return _ACTIVE_RECEIPT.get()


def set_active_operation_receipt(
    receipt: ActiveOperationReceipt,
) -> contextvars.Token[ActiveOperationReceipt | None]:
    return _ACTIVE_RECEIPT.set(receipt)


def reset_active_operation_receipt(
    token: contextvars.Token[ActiveOperationReceipt | None],
) -> None:
    _ACTIVE_RECEIPT.reset(token)


@contextmanager
def node_mutation_target_context(
    action: str,
    *,
    target_id: str | None = None,
    target_index: int | None = None,
):
    """Give one node target its own receipt state, including in parallel batches."""
    receipt = active_operation_receipt()
    if receipt is None or receipt.scope != "node_mutation":
        yield None
        return
    root = receipt._parent or receipt
    child = root.new_node_target(
        action,
        target_id=target_id,
        target_index=target_index,
    )
    token = set_active_operation_receipt(child)
    try:
        yield child
    finally:
        reset_active_operation_receipt(token)


def mark_operation_dispatch() -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if receipt is not None:
        receipt.mark_dispatch()


def mark_proxy_operation_dispatch(scope: str, action: str) -> None:
    """Mark only the exact MCP-to-proxy request tracked by a caller key."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        receipt is not None
        and receipt.scope == scope
        and receipt.current_operation == scope
        and receipt.current_action == action
        and scope in {"tftp_mutation", "http_client"}
    ):
        receipt.mark_proxy_request_dispatch()


def mark_proxy_operation_response(scope: str, action: str, status_code: int) -> None:
    """Record only the bounded HTTP status from the matching SSH-proxy request."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        receipt is not None
        and receipt.scope == scope
        and receipt.current_operation == scope
        and receipt.current_action == action
        and scope in {"tftp_mutation", "http_client"}
    ):
        receipt.mark_proxy_response(status_code)


def mark_local_file_publication_started(output_file_name: str) -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if receipt is not None:
        receipt.mark_local_file_publication_started(output_file_name)


def mark_local_file_publication_outcome(outcome: str) -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if receipt is not None:
        receipt.set_local_file_publication_outcome(outcome)


def mark_ssh_file_upload_dispatch() -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if receipt is not None and receipt.scope == "ssh_file_upload":
        receipt.mark_dispatch()


def mark_ssh_file_upload_proxy_response(status_code: int) -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if receipt is not None:
        receipt.mark_ssh_file_upload_response(status_code)


def mark_ssh_file_upload_proxy_acknowledged() -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if receipt is not None:
        receipt.mark_ssh_file_upload_acknowledged()


def _image_delete_route_matches(method: str, request_path: str) -> bool:
    return (
        method.upper() == "DELETE"
        and request_path.startswith("/v3/images/")
        and request_path != "/v3/images/prune"
        and request_path != "/v3/images/"
    )


_DYNAMIPS_IDLEPC_PATH = re.compile(
    r"^/v3/projects/"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"/nodes/"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"/dynamips/auto_idlepc$"
)


def dynamips_idlepc_route_matches(method: str, request_path: str) -> bool:
    """Match only the controller GET route that mutates one exact node's Idle-PC."""
    return method.upper() == "GET" and _DYNAMIPS_IDLEPC_PATH.fullmatch(request_path) is not None


def link_capture_mutation_route_matches(
    action: str | None,
    project_id: str | None,
    link_id: str | None,
    method: str,
    request_path: str,
) -> bool:
    """Match only one exact POST route for the current capture lifecycle action."""
    suffixes = {
        "start": ("capture", "start"),
        "stop": ("capture", "stop"),
        "restart_viewer": ("capture", "wireshark", "restart"),
    }
    expected_suffix = suffixes.get(action or "")
    if expected_suffix is None or method.upper() != "POST":
        return False
    segments = request_path.split("/")
    if (
        segments[1:3] != ["v3", "projects"]
        or len(segments) != 6 + len(expected_suffix)
        or segments[4] != "links"
        or tuple(segments[6:]) != expected_suffix
    ):
        return False
    try:
        request_project_id = str(UUID(segments[3]))
        request_link_id = str(UUID(segments[5]))
    except (ValueError, TypeError, AttributeError):
        return False
    return (
        request_project_id == segments[3]
        and request_link_id == segments[5]
        and request_project_id == project_id
        and request_link_id == link_id
    )


_RESOURCE_UUID_SEGMENT = (
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_RESOURCE_COMPUTE_SEGMENT = rf"(?:local|{_RESOURCE_UUID_SEGMENT})"
_RESOURCE_ENCODED_SEGMENT = r"(?:[A-Za-z0-9._~-]|%[0-9a-fA-F]{2})+"
_RESOURCE_QEMU_FILENAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]|%2B){0,126}"
_CONTROLLER_RESOURCE_MUTATION_ROUTES: dict[str, tuple[str, re.Pattern[str]]] = {
    "image_catalog_sync_start": ("POST", re.compile(r"^/v3/images/sync$")),
    "appliance_registry_sync_v2": (
        "GET",
        re.compile(r"^/v3/appliances\?update=yes$"),
    ),
    "appliance_registry_sync_v3": (
        "GET",
        re.compile(r"^/v3/appliances\?update=true$"),
    ),
    "appliance_install": (
        "POST",
        re.compile(rf"^/v3/appliances/{_RESOURCE_UUID_SEGMENT}/install$"),
    ),
    "image_template_install": ("POST", re.compile(r"^/v3/images/install$")),
    "docker_image_pull": (
        "POST",
        re.compile(rf"^/v3/computes/{_RESOURCE_COMPUTE_SEGMENT}/docker/images/pull$"),
    ),
    "docker_image_load": (
        "POST",
        re.compile(rf"^/v3/computes/{_RESOURCE_COMPUTE_SEGMENT}/docker/images/load$"),
    ),
    "docker_image_delete": (
        "DELETE",
        re.compile(
            rf"^/v3/computes/{_RESOURCE_COMPUTE_SEGMENT}/docker/images/"
            rf"{_RESOURCE_ENCODED_SEGMENT}$"
        ),
    ),
    "qemu_image_create": (
        "POST",
        re.compile(rf"^/v3/images/qemu/{_RESOURCE_QEMU_FILENAME}$"),
    ),
    "qemu_node_disk_create": (
        "POST",
        re.compile(
            rf"^/v3/projects/{_RESOURCE_UUID_SEGMENT}/nodes/{_RESOURCE_UUID_SEGMENT}"
            rf"/qemu/disk_image/{_RESOURCE_QEMU_FILENAME}$"
        ),
    ),
    "qemu_node_disk_resize": (
        "PUT",
        re.compile(
            rf"^/v3/projects/{_RESOURCE_UUID_SEGMENT}/nodes/{_RESOURCE_UUID_SEGMENT}"
            rf"/qemu/disk_image/{_RESOURCE_QEMU_FILENAME}$"
        ),
    ),
    "qemu_node_disk_delete": (
        "DELETE",
        re.compile(
            rf"^/v3/projects/{_RESOURCE_UUID_SEGMENT}/nodes/{_RESOURCE_UUID_SEGMENT}"
            rf"/qemu/disk_image/{_RESOURCE_QEMU_FILENAME}$"
        ),
    ),
    "template_create": ("POST", re.compile(r"^/v3/templates$")),
    "template_update": (
        "PUT",
        re.compile(rf"^/v3/templates/{_RESOURCE_UUID_SEGMENT}$"),
    ),
    "template_duplicate": (
        "POST",
        re.compile(rf"^/v3/templates/{_RESOURCE_UUID_SEGMENT}/duplicate$"),
    ),
    "template_delete": (
        "DELETE",
        re.compile(rf"^/v3/templates/{_RESOURCE_UUID_SEGMENT}$"),
    ),
    "template_base_config_update": (
        "PUT",
        re.compile(
            rf"^/v3/templates/{_RESOURCE_UUID_SEGMENT}/base-config/"
            rf"{_RESOURCE_ENCODED_SEGMENT}$"
        ),
    ),
    "snapshot_create": (
        "POST",
        re.compile(rf"^/v3/projects/{_RESOURCE_UUID_SEGMENT}/snapshots$"),
    ),
    "snapshot_delete": (
        "DELETE",
        re.compile(
            rf"^/v3/projects/{_RESOURCE_UUID_SEGMENT}/snapshots/{_RESOURCE_UUID_SEGMENT}$"
        ),
    ),
    "snapshot_restore_checkpoint": (
        "POST",
        re.compile(rf"^/v3/projects/{_RESOURCE_UUID_SEGMENT}/snapshots$"),
    ),
    "snapshot_restore": (
        "POST",
        re.compile(
            rf"^/v3/projects/{_RESOURCE_UUID_SEGMENT}/snapshots/{_RESOURCE_UUID_SEGMENT}/restore$"
        ),
    ),
    "resource_pool_create": ("POST", re.compile(r"^/v3/pools$")),
    "resource_pool_rename": (
        "PUT",
        re.compile(rf"^/v3/pools/{_RESOURCE_UUID_SEGMENT}$"),
    ),
    "resource_pool_delete": (
        "DELETE",
        re.compile(rf"^/v3/pools/{_RESOURCE_UUID_SEGMENT}$"),
    ),
    "resource_pool_add_project": (
        "PUT",
        re.compile(
            rf"^/v3/pools/{_RESOURCE_UUID_SEGMENT}/resources/{_RESOURCE_UUID_SEGMENT}$"
        ),
    ),
    "resource_pool_remove_project": (
        "DELETE",
        re.compile(
            rf"^/v3/pools/{_RESOURCE_UUID_SEGMENT}/resources/{_RESOURCE_UUID_SEGMENT}$"
        ),
    ),
    "gns3vm_settings_update": ("PUT", re.compile(r"^/v3/gns3vm$")),
    "project_docs_update": (
        "POST",
        re.compile(rf"^/v3/projects/{_RESOURCE_UUID_SEGMENT}/files/README\.txt$"),
    ),
    "project_docs_append": (
        "POST",
        re.compile(rf"^/v3/projects/{_RESOURCE_UUID_SEGMENT}/files/README\.txt$"),
    ),
}


def controller_resource_mutation_route_matches(
    action: str | None, method: str, request_path: str
) -> bool:
    """Match one exact action/method/path in a confirmed controller-resource mutation."""
    if (
        not isinstance(action, str)
        or not isinstance(method, str)
        or not isinstance(request_path, str)
    ):
        return False
    route = _CONTROLLER_RESOURCE_MUTATION_ROUTES.get(action)
    if route is None or method.upper() != route[0]:
        return False
    path = (
        request_path
        if action in {"appliance_registry_sync_v2", "appliance_registry_sync_v3"}
        else request_path.split("?", 1)[0]
    )
    return route[1].fullmatch(path) is not None


def mark_controller_mutation_dispatch(
    method: str | None = None,
    request_path: str | None = None,
    *,
    raw_path: str | None = None,
) -> None:
    """Mark controller writes only inside a confirmed mutation call site."""
    if _CONTROLLER_MUTATION_DISPATCH_ENABLED.get():
        receipt = _ACTIVE_RECEIPT.get()
        if receipt is not None and receipt.scope == "controller_resource_mutation":
            path = raw_path if isinstance(raw_path, str) else request_path
            if (
                method is not None
                and path is not None
                and receipt.current_operation == "controller_resource_mutation"
                and controller_resource_mutation_route_matches(
                    receipt.current_action, method, path
                )
            ):
                receipt.mark_controller_resource_dispatch()
            return
        if receipt is not None and receipt.scope == "access_role":
            if (
                method is not None
                and request_path is not None
                and _access_role_mutation_route_matches(
                    receipt.current_action, method, request_path
                )
            ):
                receipt.mark_dispatch()
            return
        if receipt is not None and receipt.scope == "access_acl":
            if (
                method is not None
                and request_path is not None
                and _access_acl_mutation_route_matches(
                    receipt.current_action, method, request_path
                )
            ):
                receipt.mark_dispatch()
            return
        if receipt is not None and receipt.scope == "link_capture_mutation":
            if (
                method is not None
                and request_path is not None
                and receipt.current_operation == "link_capture_mutation"
                and link_capture_mutation_route_matches(
                    receipt.current_action,
                    receipt.current_project_id,
                    receipt.current_target_id,
                    method,
                    request_path,
                )
            ):
                receipt.mark_dispatch()
            return
        if receipt is not None and receipt.scope == "image_delete":
            if (
                method is not None
                and request_path is not None
                and _image_delete_route_matches(method, request_path)
            ):
                receipt.mark_dispatch()
            return
        if receipt is not None and receipt.scope == "dynamips_idlepc":
            if (
                method is not None
                and request_path is not None
                and dynamips_idlepc_route_matches(method, request_path)
            ):
                receipt.mark_dispatch()
            return
        mark_operation_dispatch()


def mark_controller_resource_mutation_response(
    method: str,
    request_path: str,
    status_code: int,
    *,
    raw_path: str | None = None,
) -> None:
    """Record only status evidence for the exact confirmed resource mutation route."""
    receipt = _ACTIVE_RECEIPT.get()
    path = raw_path if isinstance(raw_path, str) else request_path
    if (
        not _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        or receipt is None
        or receipt.scope != "controller_resource_mutation"
        or receipt.current_operation != "controller_resource_mutation"
        or not controller_resource_mutation_route_matches(
            receipt.current_action, method, path
        )
    ):
        return
    receipt.mark_controller_resource_response(status_code)


def mark_controller_resource_mutation_readback(action: str) -> None:
    """Record entry into a confirmed controller-resource reconciliation read-back."""
    receipt = _ACTIVE_RECEIPT.get()
    if receipt is not None:
        receipt.mark_controller_resource_readback(action)


def begin_controller_resource_mutation_action(action: str) -> None:
    """Advance a confirmed controller-resource receipt to its next exact write stage."""
    receipt = _ACTIVE_RECEIPT.get()
    if receipt is not None:
        receipt.begin_controller_resource_action(action)


def mark_controller_resource_acknowledgement_validated(action: str) -> None:
    """Record a strict acknowledgement without retaining its body or values."""
    receipt = _ACTIVE_RECEIPT.get()
    if receipt is not None:
        receipt.mark_controller_resource_acknowledgement_validated(action)


def set_controller_mutation_dispatch_enabled(
    enabled: bool,
) -> contextvars.Token[bool]:
    return _CONTROLLER_MUTATION_DISPATCH_ENABLED.set(enabled)


def reset_controller_mutation_dispatch_enabled(token: contextvars.Token[bool]) -> None:
    _CONTROLLER_MUTATION_DISPATCH_ENABLED.reset(token)


def mark_console_mutation_dispatch() -> None:
    """Mark a console write only while a server-owned runner declares mutation."""
    if _MUTATION_DISPATCH_ENABLED.get():
        mark_operation_dispatch()


def mark_console_mutation_result(status: str) -> None:
    if _MUTATION_DISPATCH_ENABLED.get():
        mark_operation_dispatch_result(status)


def set_mutation_dispatch_enabled(enabled: bool) -> contextvars.Token[bool]:
    return _MUTATION_DISPATCH_ENABLED.set(enabled)


def reset_mutation_dispatch_enabled(token: contextvars.Token[bool]) -> None:
    _MUTATION_DISPATCH_ENABLED.reset(token)


def mark_operation_dispatch_result(status: str) -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if receipt is not None:
        receipt.mark_dispatch_result(status)


def mark_node_controller_mutation_response(method: str, request_path: str) -> None:
    """Record that a confirmed node write received an HTTP response."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        and receipt is not None
        and receipt.scope == "node_mutation"
        and method.upper() not in {"GET", "HEAD", "OPTIONS"}
        and not request_path.endswith(
            ("/access/users/authenticate", "/access/users/refresh")
        )
    ):
        receipt.mark_dispatch_result("sent")


def mark_link_controller_mutation_response(method: str, request_path: str) -> None:
    """Record an HTTP response only for a confirmed link-mutation receipt."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        and receipt is not None
        and receipt.scope == "link_mutation"
        and receipt.current_operation == "link_mutation"
        and method.upper() not in {"GET", "HEAD", "OPTIONS"}
        and not request_path.endswith(
            ("/access/users/authenticate", "/access/users/refresh")
        )
    ):
        receipt.mark_dispatch_result("sent")


def mark_link_capture_controller_mutation_response(
    method: str, request_path: str
) -> None:
    """Record an HTTP response only for the exact confirmed capture route."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        not _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        or receipt is None
        or receipt.scope != "link_capture_mutation"
        or receipt.current_operation != "link_capture_mutation"
        or not link_capture_mutation_route_matches(
            receipt.current_action,
            receipt.current_project_id,
            receipt.current_target_id,
            method,
            request_path,
        )
    ):
        return
    receipt.mark_link_capture_response_received()


def mark_image_delete_controller_mutation_response(
    method: str, request_path: str
) -> None:
    """Record an HTTP response only for the exact controller image-delete route family."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        and receipt is not None
        and receipt.scope == "image_delete"
        and receipt.current_operation == "image_delete"
        and _image_delete_route_matches(method, request_path)
    ):
        receipt.mark_dispatch_result("sent")


def mark_dynamips_idlepc_controller_mutation_response(
    method: str, request_path: str
) -> None:
    """Record a response only for the confirmed side-effecting Idle-PC GET route."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        and receipt is not None
        and receipt.scope == "dynamips_idlepc"
        and receipt.current_operation == "dynamips_idlepc"
        and dynamips_idlepc_route_matches(method, request_path)
    ):
        receipt.mark_dispatch_result("sent")


def mark_api_key_controller_mutation_response(method: str, request_path: str) -> None:
    """Record responses only for the exact confirmed API-key lifecycle routes."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        not _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        or receipt is None
        or receipt.scope != "access_api_key"
        or receipt.current_operation != "access_api_key"
        or receipt.current_action not in _API_KEY_MUTATION_ACTIONS
    ):
        return
    method = method.upper()
    if receipt.current_action == "create":
        if method == "POST" and request_path == "/v3/access/api-keys":
            receipt.mark_dispatch_result("sent")
        return
    match = re.fullmatch(
        r"/v3/access/api-keys/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/(revoke|restore)",
        request_path,
    )
    if match is not None:
        expected_method = "POST" if receipt.current_action in {"revoke", "restore"} else None
        if method == expected_method and match.group(2) == receipt.current_action:
            receipt.mark_dispatch_result("sent")
        return
    delete_match = re.fullmatch(
        r"/v3/access/api-keys/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
        request_path,
    )
    if receipt.current_action == "delete" and method == "DELETE" and delete_match is not None:
        receipt.mark_dispatch_result("sent")


def mark_access_user_controller_mutation_response(method: str, request_path: str) -> None:
    """Record responses only for exact confirmed access-user mutation routes."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        not _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        or receipt is None
        or receipt.scope != "access_user"
        or receipt.current_operation != "access_user"
        or receipt.current_action not in _ACCESS_USER_MUTATION_ACTIONS
    ):
        return
    method = method.upper()
    if receipt.current_action == "create":
        if method == "POST" and request_path == "/v3/access/users":
            receipt.mark_dispatch_result("sent")
        return
    target_match = re.fullmatch(
        r"/v3/access/users/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
        request_path,
    )
    expected_method = "PUT" if receipt.current_action == "update" else "DELETE"
    if method == expected_method and target_match is not None:
        receipt.mark_dispatch_result("sent")


def mark_access_group_controller_mutation_response(
    method: str, request_path: str
) -> None:
    """Record responses only for exact confirmed group and membership routes."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        not _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        or receipt is None
        or receipt.scope != "access_group"
        or receipt.current_operation != "access_group"
        or receipt.current_action not in _ACCESS_GROUP_MUTATION_ACTIONS
    ):
        return
    method = method.upper()
    group_path = r"/v3/access/groups/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
    if receipt.current_action == "create":
        if method == "POST" and request_path == "/v3/access/groups":
            receipt.mark_dispatch_result("sent")
        return
    if receipt.current_action == "rename":
        if method == "PUT" and re.fullmatch(group_path, request_path) is not None:
            receipt.mark_dispatch_result("sent")
        return
    if receipt.current_action == "delete":
        if method == "DELETE" and (
            re.fullmatch(group_path, request_path) is not None
            or re.fullmatch(
                r"/v3/access/acl/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                r"[0-9a-f]{4}-[0-9a-f]{12}",
                request_path,
            )
            is not None
        ):
            receipt.mark_dispatch_result("sent")
        return
    if receipt.current_action == "add_member":
        expected_method = "PUT"
    elif receipt.current_action == "remove_member":
        expected_method = "DELETE"
    else:
        return
    member_path = (
        group_path
        + r"/members/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
        + r"[0-9a-f]{4}-[0-9a-f]{12}"
    )
    if method == expected_method and re.fullmatch(member_path, request_path) is not None:
        receipt.mark_dispatch_result("sent")


def _access_role_mutation_route_matches(
    action: str | None, method: str, request_path: str
) -> bool:
    method = method.upper()
    role_path = (
        r"/v3/access/roles/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
        r"[0-9a-f]{4}-[0-9a-f]{12}"
    )
    privilege_path = role_path + r"/privileges/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
    privilege_path += r"[0-9a-f]{4}-[0-9a-f]{12}"
    if action == "create":
        return method == "POST" and request_path == "/v3/access/roles"
    if action == "update":
        return method == "PUT" and re.fullmatch(role_path, request_path) is not None
    if action == "grant_privilege":
        return method == "PUT" and re.fullmatch(privilege_path, request_path) is not None
    if action == "revoke_privilege":
        return method == "DELETE" and re.fullmatch(privilege_path, request_path) is not None
    if action == "delete" and method == "DELETE":
        return re.fullmatch(role_path, request_path) is not None or re.fullmatch(
            r"/v3/access/acl/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
            r"[0-9a-f]{4}-[0-9a-f]{12}",
            request_path,
        ) is not None
    return False


def _access_acl_mutation_route_matches(
    action: str | None, method: str, request_path: str
) -> bool:
    method = method.upper()
    ace_path = (
        r"/v3/access/acl/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
        r"[0-9a-f]{4}-[0-9a-f]{12}"
    )
    if action == "create":
        return method == "POST" and request_path == "/v3/access/acl"
    if action == "update":
        return method == "PUT" and re.fullmatch(ace_path, request_path) is not None
    if action == "delete":
        return method == "DELETE" and re.fullmatch(ace_path, request_path) is not None
    return False


def mark_access_acl_controller_mutation_response(
    method: str, request_path: str
) -> None:
    """Record responses only for exact confirmed ACL mutation routes."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        not _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        or receipt is None
        or receipt.scope != "access_acl"
        or receipt.current_operation != "access_acl"
        or receipt.current_action not in _ACCESS_ACL_MUTATION_ACTIONS
        or not _access_acl_mutation_route_matches(
            receipt.current_action, method, request_path
        )
    ):
        return
    receipt.mark_dispatch_result("sent")


def mark_access_role_controller_mutation_response(
    method: str, request_path: str
) -> None:
    """Record only exact confirmed role and role-delete ACL cleanup routes."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        not _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        or receipt is None
        or receipt.scope != "access_role"
        or receipt.current_operation != "access_role"
        or receipt.current_action not in _ACCESS_ROLE_MUTATION_ACTIONS
        or not _access_role_mutation_route_matches(
            receipt.current_action, method, request_path
        )
    ):
        return
    receipt.mark_dispatch_result("sent")
    if receipt.current_action == "delete" and request_path.startswith("/v3/access/acl/"):
        receipt.set_phase("dispatch")


def mark_access_role_readback_phase() -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if (
        receipt is not None
        and receipt.scope == "access_role"
        and receipt.current_operation == "access_role"
    ):
        receipt.set_phase("readback")


def mark_drawing_controller_mutation_response(method: str, request_path: str) -> None:
    """Record a response only for a confirmed drawing mutation route."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        not _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        or receipt is None
        or receipt.scope != "drawing_mutation"
        or receipt.current_operation != "drawing_mutation"
    ):
        return
    segments = request_path.split("/")
    method = method.upper()
    if len(segments) not in {5, 6} or segments[1:3] != ["v3", "projects"]:
        return
    if segments[4] != "drawings":
        return
    if (len(segments) == 5 and method != "POST") or (
        len(segments) == 6 and method not in {"PUT", "DELETE"}
    ):
        return
    try:
        project_id = str(UUID(segments[3]))
        if project_id != segments[3].lower():
            return
        if len(segments) == 6 and str(UUID(segments[5])) != segments[5].lower():
            return
    except (ValueError, TypeError, AttributeError):
        return
    receipt.mark_dispatch_result("sent")


def mark_controller_settings_mutation_response(method: str, request_path: str) -> None:
    """Record an HTTP response only for the confirmed controller-settings PUT."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        and receipt is not None
        and receipt.scope == "controller_settings"
        and receipt.current_operation == "controller_settings"
        and method.upper() == "PUT"
        and request_path.rstrip("/") == "/v3/settings"
    ):
        receipt.mark_dispatch_result("sent")


def mark_iou_license_mutation_response(method: str, request_path: str) -> None:
    """Record an HTTP response only for a confirmed IOU license replacement PUT."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        and receipt is not None
        and receipt.scope == "iou_license"
        and receipt.current_operation == "iou_license"
        and method.upper() == "PUT"
        and request_path.rstrip("/") == "/v3/iou_license"
    ):
        receipt.mark_dispatch_result("sent")


def mark_controller_reload_mutation_response(method: str, request_path: str) -> None:
    """Record an HTTP response only for the confirmed global reload POST."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        and receipt is not None
        and receipt.scope == "controller_reload"
        and receipt.current_operation == "controller_reload"
        and method.upper() == "POST"
        and request_path.rstrip("/") == "/v3/reload"
    ):
        receipt.mark_dispatch_result("sent")


def mark_controller_shutdown_mutation_response(method: str, request_path: str) -> None:
    """Record an HTTP response only for the confirmed global shutdown POST."""
    receipt = _ACTIVE_RECEIPT.get()
    if (
        _CONTROLLER_MUTATION_DISPATCH_ENABLED.get()
        and receipt is not None
        and receipt.scope == "controller_shutdown"
        and receipt.current_operation == "controller_shutdown"
        and method.upper() == "POST"
        and request_path.rstrip("/") == "/v3/shutdown"
    ):
        receipt.mark_dispatch_result("sent")


def mark_link_mutation_readback(observed: bool | None) -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if (
        receipt is not None
        and receipt.scope == "link_mutation"
        and receipt.current_operation == "link_mutation"
    ):
        receipt.set_phase("readback")
        receipt.mark_readback(observed)


def mark_link_capture_readback_started() -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if (
        receipt is not None
        and receipt.scope == "link_capture_mutation"
        and receipt.current_operation == "link_capture_mutation"
    ):
        receipt.current_phase = "readback"


def mark_link_capture_acknowledged() -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if (
        receipt is not None
        and receipt.scope == "link_capture_mutation"
        and receipt.current_operation == "link_capture_mutation"
    ):
        receipt.mark_link_capture_acknowledged()


def mark_link_capture_readback(desired_state_observed: bool | None) -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if (
        receipt is not None
        and receipt.scope == "link_capture_mutation"
        and receipt.current_operation == "link_capture_mutation"
    ):
        receipt.mark_link_capture_readback(desired_state_observed)


def mark_controller_settings_readback(observed: bool | None) -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if (
        receipt is not None
        and receipt.scope == "controller_settings"
        and receipt.current_operation == "controller_settings"
    ):
        receipt.set_phase("readback")
        receipt.mark_readback(observed)


def mark_iou_license_readback(observed: bool | None) -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if (
        receipt is not None
        and receipt.scope == "iou_license"
        and receipt.current_operation == "iou_license"
    ):
        receipt.set_phase("readback")
        receipt.mark_readback(observed)


def mark_controller_reload_readback(observed: bool | None) -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if (
        receipt is not None
        and receipt.scope == "controller_reload"
        and receipt.current_operation == "controller_reload"
    ):
        receipt.set_phase("readback")
        receipt.mark_readback(observed)


class CancellationReceiptStore:
    """Keep only the latest 128 safe cancellation receipts for 15 minutes."""

    def __init__(self) -> None:
        self._records: OrderedDict[tuple[str, str], tuple[float, dict[str, object]]] = OrderedDict()

    def _purge(self, now: float) -> None:
        expired = [
            key
            for key, (created, _) in self._records.items()
            if now - created >= OPERATION_RECEIPT_TTL_SECONDS
        ]
        for key in expired:
            self._records.pop(key, None)

    def record(self, receipt: ActiveOperationReceipt) -> None:
        if receipt.scope not in _SCOPES or _SHA256_RE.fullmatch(receipt.fingerprint) is None:
            return
        now = time.monotonic()
        self._purge(now)
        key = (receipt.scope, receipt.fingerprint.casefold())
        snapshot = receipt.cancellation_snapshot()
        self._records.pop(key, None)
        self._records[key] = (now, snapshot)
        while len(self._records) > MAX_OPERATION_RECEIPTS:
            self._records.popitem(last=False)

    def get(self, scope: str, fingerprint: str) -> dict[str, object] | None:
        if scope not in _SCOPES or not isinstance(fingerprint, str) or _SHA256_RE.fullmatch(fingerprint) is None:
            return None
        now = time.monotonic()
        self._purge(now)
        key = (scope, fingerprint.casefold())
        record = self._records.get(key)
        if record is None:
            return None
        created, payload = record
        self._records.move_to_end(key)
        return {
            **payload,
            "scope": scope,
            "fingerprint": fingerprint.casefold(),
            "process_local": True,
            "expires_in_seconds": max(
                0, int(OPERATION_RECEIPT_TTL_SECONDS - (now - created))
            ),
            "resume": _resume_instruction(scope),
        }


def _resume_instruction(scope: str) -> str:
    instructions = {
        "access_api_key": (
            "Inspect the owned API-key inventory and request a fresh preview; "
            "never retry an uncertain key action blindly."
        ),
        "access_user": (
            "Inspect the bounded user inventory and request a fresh preview; "
            "never retry an uncertain user mutation blindly."
        ),
        "access_group": (
            "Inspect the group, membership, and ACL state and request a fresh preview; "
            "never retry an uncertain group mutation blindly."
        ),
        "access_role": (
            "Inspect the role, privilege, and ACL state and request a fresh preview; "
            "never retry an uncertain role mutation blindly."
        ),
        "access_acl": (
            "Inspect the ACL entry and current endpoint, principal, group membership, and role state; "
            "request a fresh access_acl preview and never retry an uncertain ACL mutation blindly."
        ),
        "tftp_mutation": (
            "Inspect the named TFTP file with list/download/status before retrying; the receipt records "
            "proxy transport evidence and does not verify whether upload or delete completed."
        ),
        "http_client": (
            "Inspect the caller-selected service outside MCP before repeating GET or HEAD; the receipt "
            "records proxy transport evidence and does not claim whether the target changed."
        ),
        "image_upload": "Inspect image_inventory and request a fresh image_upload preview before another upload.",
        "ssh_file_upload": (
            "Inspect the exact guest file and request a fresh ssh_file_upload preview before another upload; "
            "never retry an uncertain SFTP operation blindly."
        ),
        "image_delete": (
            "Inspect the exact controller image path and request a fresh image_delete preview "
            "before another deletion."
        ),
        "controller_resource_mutation": (
            "For docker_image_pull, call docker_image_pull_status with the original compute/image "
            "and the receipt local_operation_id. Otherwise inspect the exact GNS3 controller resource "
            "state and request a fresh preview; "
            "never retry an uncertain image, appliance, Docker, QEMU, or template mutation blindly."
        ),
        "dynamips_idlepc": (
            "Inspect the exact Dynamips node and request a fresh dynamips_idlepc_calibrate preview; "
            "do not repeat an uncertain calibration blindly."
        ),
        "link_mutation": "Inspect the exact link state and request a fresh link preview before another mutation.",
        "link_capture_mutation": (
            "Inspect the exact link capture state and viewer manually; request a fresh link_capture preview "
            "before another action and never retry an uncertain capture action blindly."
        ),
        "link_capture_export": (
            "Inspect the exact destination and query the configured PCAP export directory for the reported "
            "staging basename only when cleanup is unresolved; remove that staging artifact deliberately, "
            "then request a fresh link_capture preview before another export."
        ),
        "local_file_publication": (
            "Inspect the exact destination directory and basename; request a fresh report or symbol preview "
            "before another export and never retry before checking whether the file exists."
        ),
        "node_mutation": "Inspect node/project state and request a fresh node-action preview before another mutation.",
        "drawing_mutation": (
            "Inspect the exact drawing state and request a fresh drawing preview before another mutation."
        ),
        "iou_license": (
            "Read iou_license_status and request a fresh iou_license_update preview before another update."
        ),
        "controller_settings": (
            "Read fresh controller settings and request a new settings preview before another update."
        ),
        "controller_shutdown": (
            "Re-establish and verify the controller, then review a fresh shutdown preview if still intended; "
            "do not retry blindly."
        ),
        "controller_reload": "Read a fresh project inventory and review a new controller_reload preview before reload.",
    }
    return instructions.get(scope, "Read a fresh lab diff or workflow preview before another confirmation.")


_STORE = CancellationReceiptStore()


def record_cancelled_operation(receipt: ActiveOperationReceipt) -> None:
    _STORE.record(receipt)


def operation_receipt_impl(
    scope: str, fingerprint: str
) -> OperationReceiptResult:
    """Return a cancellation receipt or a safe unknown after expiry/restart."""
    if not isinstance(scope, str) or scope not in _SCOPES:
        return InvalidReceiptScope(
            status="invalid_scope",
            allowed_scopes=sorted(_SCOPES),
        )
    if not isinstance(fingerprint, str) or _SHA256_RE.fullmatch(fingerprint) is None:
        return InvalidReceiptFingerprint(
            status="invalid_fingerprint",
            message="A 64-character SHA-256 fingerprint is required.",
        )
    record = _STORE.get(scope, fingerprint)
    if record is None:
        return UnknownOperationReceipt(
            status="unknown",
            scope=scope,
            fingerprint=fingerprint.casefold(),
            process_local=True,
            message=(
                "No live cancellation receipt exists; process restart, expiry, or prior completion "
                "requires a fresh preview before another mutation."
            ),
        )
    return RecordedOperationReceipt.model_validate(record, strict=True)


async def bounded_shielded(
    awaitable: Awaitable[object], timeout_seconds: float
) -> object | None:
    """Settle one readback without letting a second cancellation cancel its task."""
    task = asyncio.ensure_future(awaitable)
    try:
        return await asyncio.wait_for(asyncio.shield(task), timeout=timeout_seconds)
    except (asyncio.TimeoutError, Exception):
        if not task.done():
            task.cancel()
            task.add_done_callback(_consume_task_result)
        return None
    except asyncio.CancelledError:
        if not task.done():
            task.cancel()
            task.add_done_callback(_consume_task_result)
        raise


def _consume_task_result(task: asyncio.Task[object]) -> None:
    try:
        task.exception()
    except (asyncio.CancelledError, Exception):
        pass
