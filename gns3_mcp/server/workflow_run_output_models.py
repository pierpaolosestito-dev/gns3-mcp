"""Strict bounded models for shared guest-workflow runner responses."""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal, Union, cast, get_args

from pydantic import Field, StrictStr, TypeAdapter, ValidationError

from workflow_output_models import WorkflowOutputInvalidResponse, WorkflowOutputModel
from workflow_run_ios_management_output_models import (
    IOSManagementIPv4Output,
    structure_ios_management_ipv4_output,
)
from workflow_run_ios_static_route_output_models import (
    IOSStaticRouteOutput,
    structure_ios_static_route_output,
)
from workflow_run_ios_interface_ipv4_output_models import (
    IOSInterfaceIPv4Output,
    structure_ios_interface_ipv4_output,
)
from workflow_run_ios_interface_admin_state_output_models import (
    IOSInterfaceAdminStateOutput,
    structure_ios_interface_admin_state_output,
)
from workflow_run_ios_ospf_output_models import (
    IOSOSPFOutput,
    structure_ios_ospf_output,
)
from workflow_run_routeros_output_models import (
    RouterOSOutput,
    structure_routeros_output,
)
from workflow_run_alpine_output_models import (
    AlpineOutput,
    structure_alpine_output,
)
from workflow_run_alpine_ssh_output_models import (
    AlpineSSHOutput,
    structure_alpine_ssh_output,
)
from workflow_run_vpcs_output_models import (
    VPCSDHCPWorkflowOutput,
    VPCSWorkflowOutput,
    structure_vpcs_output,
)


WorkflowRunCanonicalUUID = Annotated[
    StrictStr,
    Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
]
WorkflowRunID = Annotated[
    StrictStr,
    Field(min_length=1, max_length=160, pattern=r"^gns3\.guest\.[a-z0-9_.-]+$"),
]
WorkflowRunReason = Annotated[
    StrictStr,
    Field(min_length=1, max_length=64, pattern=r"^[a-z0-9_]+$"),
]


class WorkflowRunOutputModel(WorkflowOutputModel):
    pass


class WorkflowRunInvalidRequest(WorkflowRunOutputModel):
    status: Literal["invalid_request"]
    message: Literal[
        "Workflow inputs do not match the registered schemas.",
        "Workflow parameters are required.",
    ]


class WorkflowRunInvalidArguments(WorkflowRunOutputModel):
    status: Literal["invalid_arguments"]
    message: Literal[
        "workflow_id is required.",
        "confirm must be a boolean.",
        "Do not pass a plan fingerprint unless confirm=True.",
    ]


class WorkflowRunUnknownWorkflow(WorkflowRunOutputModel):
    status: Literal["unknown_workflow"]
    message: Literal[
        "Workflow ID is not registered.",
        "The Alpine SSH workflow ID is not supported by this runner.",
    ]


class WorkflowRunNotExecutable(WorkflowRunOutputModel):
    status: Literal["not_executable"]
    workflow_id: WorkflowRunID
    execution_state: Literal["catalog_only", "executable", "not_executable"]
    message: Literal["This workflow has no verified server-owned runner mapping."]


class WorkflowRunInvalidTarget(WorkflowRunOutputModel):
    status: Literal["invalid_target"]
    message: Literal["Canonical project_id and node_id UUIDs are required."]


class WorkflowRunInvalidConfirmation(WorkflowRunOutputModel):
    status: Literal["invalid_confirmation"]
    message: Literal["A 64-character plan_sha256 is required with confirm=True."]


class WorkflowRunInvalidParameters(WorkflowRunOutputModel):
    status: Literal["invalid_parameters"]
    message: Literal[
        "Parameters must match the registered workflow schema.",
        "Parameters do not match the registered workflow schema.",
        "prefix_length must be between 1 and 32.",
        "The strict IPv4 route parameters are invalid.",
        "The interface admin-state workflow requires the planned transit /30.",
        "The IOS OSPF workflow accepts transit /30 addresses only.",
        "VPCS prefix_length must be between 1 and 30.",
    ]


class WorkflowRunInvalidAttestations(WorkflowRunOutputModel):
    status: Literal["invalid_attestations"]
    message: Literal[
        "Attest platform_variant=cisco_ios and the exact guest_release shown by the guest.",
        "For Alpine SSH, attest the exact platform and guest release, plus "
        "package_repository_reachable=true and ssh_account_provisioned=true.",
        "Confirm the exact platform, guest release, and supported management interface for this workflow.",
        "Confirm the exact Alpine/OpenRC platform variant.",
        "Attest platform_variant=vpcs and the exact supported guest_release shown by the VPCS console.",
    ]


class WorkflowRunBlockedByPolicy(WorkflowRunOutputModel):
    status: Literal["blocked_by_policy"]
    message: Literal[
        "The workflow is blocked by GNS3_MCP_MUTATION_POLICY=read_only before any guest command.",
        "The mutation policy blocked the RouterOS command before dispatch; no address was added.",
        "The mutation policy blocked the RouterOS command before it was sent; no address was added.",
    ]


class WorkflowRunPolicyUnavailable(WorkflowRunOutputModel):
    status: Literal["policy_unavailable"]
    message: Literal[
        "Mutation policy could not be verified.",
        "Mutation policy could not be verified before dispatch; no address was added.",
    ]


class WorkflowRunPreflightBlocked(WorkflowRunOutputModel):
    status: Literal["preflight_blocked"]
    reason: WorkflowRunReason
    message: Literal[
        "The exact target could not be verified before acquiring its console lock; no guest command was issued."
    ]


class WorkflowRunPreflightTimeout(WorkflowRunOutputModel):
    status: Literal["preflight_timeout"]
    message: Literal[
        "Workflow preflight exceeded its bounded deadline; no configuration command was issued.",
        "Confirmation preflight exceeded its bounded deadline; no configuration command was issued.",
        "Alpine preflight exceeded its bounded deadline; no configuration command was issued.",
        "Alpine confirmation preflight exceeded its deadline; no mutation was attempted.",
        "RouterOS preflight exceeded its bounded deadline; no configuration command was issued.",
        "Confirmation preflight exceeded its bounded deadline; no address was added.",
    ]


class WorkflowRunConsoleBusyTimeout(WorkflowRunOutputModel):
    status: Literal["console_busy_timeout"]
    project_id: WorkflowRunCanonicalUUID
    node_id: WorkflowRunCanonicalUUID
    message: Literal[
        "The node console remained busy until the bounded workflow deadline; no guest command was issued."
    ]


class WorkflowRunConsoleLockUnavailable(WorkflowRunOutputModel):
    status: Literal["console_lock_unavailable"]
    project_id: WorkflowRunCanonicalUUID
    node_id: WorkflowRunCanonicalUUID
    message: Literal[
        "The node console operation lock could not be acquired; no guest command was issued."
    ]


WorkflowRunCommonErrorOutput = Union[
    WorkflowRunInvalidRequest,
    WorkflowRunInvalidArguments,
    WorkflowRunUnknownWorkflow,
    WorkflowRunNotExecutable,
    WorkflowRunInvalidTarget,
    WorkflowRunInvalidConfirmation,
    WorkflowRunInvalidParameters,
    WorkflowRunInvalidAttestations,
    WorkflowRunBlockedByPolicy,
    WorkflowRunPolicyUnavailable,
    WorkflowRunPreflightBlocked,
    WorkflowRunPreflightTimeout,
    WorkflowRunConsoleBusyTimeout,
    WorkflowRunConsoleLockUnavailable,
]
_WorkflowRunCommonOutput = Union[
    WorkflowRunCommonErrorOutput,
    WorkflowOutputInvalidResponse,
    str,
]
_WORKFLOW_RUN_COMMON_OUTPUT_ADAPTER = TypeAdapter(WorkflowRunCommonErrorOutput)
_WORKFLOW_RUN_COMMON_MODELS: dict[str, type[WorkflowRunOutputModel]] = {
    "invalid_request": WorkflowRunInvalidRequest,
    "invalid_arguments": WorkflowRunInvalidArguments,
    "unknown_workflow": WorkflowRunUnknownWorkflow,
    "not_executable": WorkflowRunNotExecutable,
    "invalid_target": WorkflowRunInvalidTarget,
    "invalid_confirmation": WorkflowRunInvalidConfirmation,
    "invalid_parameters": WorkflowRunInvalidParameters,
    "invalid_attestations": WorkflowRunInvalidAttestations,
    "blocked_by_policy": WorkflowRunBlockedByPolicy,
    "policy_unavailable": WorkflowRunPolicyUnavailable,
    "preflight_blocked": WorkflowRunPreflightBlocked,
    "preflight_timeout": WorkflowRunPreflightTimeout,
    "console_busy_timeout": WorkflowRunConsoleBusyTimeout,
    "console_lock_unavailable": WorkflowRunConsoleLockUnavailable,
}
_WORKFLOW_RUN_COMMON_MESSAGES: dict[str, frozenset[str]] = {
    status: frozenset(get_args(model.model_fields["message"].annotation))
    for status, model in _WORKFLOW_RUN_COMMON_MODELS.items()
}
_WORKFLOW_RUN_COMMON_KEYS: dict[str, frozenset[str]] = {
    "invalid_request": frozenset({"status", "message"}),
    "invalid_arguments": frozenset({"status", "message"}),
    "unknown_workflow": frozenset({"status", "message"}),
    "not_executable": frozenset({"status", "workflow_id", "execution_state", "message"}),
    "invalid_target": frozenset({"status", "message"}),
    "invalid_confirmation": frozenset({"status", "message"}),
    "invalid_parameters": frozenset({"status", "message"}),
    "invalid_attestations": frozenset({"status", "message"}),
    "blocked_by_policy": frozenset({"status", "message"}),
    "policy_unavailable": frozenset({"status", "message"}),
    "preflight_blocked": frozenset({"status", "reason", "message"}),
    "preflight_timeout": frozenset({"status", "message"}),
    "console_busy_timeout": frozenset({"status", "project_id", "node_id", "message"}),
    "console_lock_unavailable": frozenset(
        {"status", "project_id", "node_id", "message"}
    ),
}


def _structure_common_workflow_run_output(value: Any) -> _WorkflowRunCommonOutput:
    """Structure known common errors while preserving unmodeled runner JSON text."""
    if not isinstance(value, str):
        return cast(_WorkflowRunCommonOutput, value)
    try:
        payload = json.loads(value)
    except (TypeError, ValueError):
        return value
    if not isinstance(payload, dict):
        return value
    status = payload.get("status")
    if not isinstance(status, str):
        return value
    expected_keys = _WORKFLOW_RUN_COMMON_KEYS.get(status)
    if expected_keys is None or frozenset(payload) != expected_keys:
        return value
    message = payload.get("message")
    if not isinstance(message, str):
        return WorkflowOutputInvalidResponse(
            status="invalid_response",
            failure_category="workflow_output_invalid",
        )
    if message not in _WORKFLOW_RUN_COMMON_MESSAGES[status]:
        return value
    try:
        return cast(
            _WorkflowRunCommonOutput,
            _WORKFLOW_RUN_COMMON_OUTPUT_ADAPTER.validate_python(payload, strict=True),
        )
    except (TypeError, ValueError, ValidationError):
        return WorkflowOutputInvalidResponse(
            status="invalid_response",
            failure_category="workflow_output_invalid",
        )


WorkflowRunOutput = Union[
    WorkflowRunCommonErrorOutput,
    WorkflowOutputInvalidResponse,
    IOSManagementIPv4Output,
    IOSStaticRouteOutput,
    IOSInterfaceIPv4Output,
    IOSInterfaceAdminStateOutput,
    IOSOSPFOutput,
    RouterOSOutput,
    AlpineOutput,
    AlpineSSHOutput,
    VPCSWorkflowOutput,
    VPCSDHCPWorkflowOutput,
    str,
]


def structure_workflow_run_output(
    value: Any, workflow_id: str | None = None
) -> WorkflowRunOutput:
    """Structure common errors, then only the selected runner's known output."""
    common = _structure_common_workflow_run_output(value)
    if not isinstance(common, str):
        return cast(WorkflowRunOutput, common)
    management = structure_ios_management_ipv4_output(value, workflow_id)
    if not isinstance(management, str):
        return cast(WorkflowRunOutput, management)
    static_route = structure_ios_static_route_output(value, workflow_id)
    if not isinstance(static_route, str):
        return cast(WorkflowRunOutput, static_route)
    interface_ipv4 = structure_ios_interface_ipv4_output(value, workflow_id)
    if not isinstance(interface_ipv4, str):
        return cast(WorkflowRunOutput, interface_ipv4)
    admin_state = structure_ios_interface_admin_state_output(value, workflow_id)
    if not isinstance(admin_state, str):
        return cast(WorkflowRunOutput, admin_state)
    ospf = structure_ios_ospf_output(value, workflow_id)
    if not isinstance(ospf, str):
        return cast(WorkflowRunOutput, ospf)
    routeros = structure_routeros_output(value, workflow_id)
    if not isinstance(routeros, str):
        return cast(WorkflowRunOutput, routeros)
    alpine = structure_alpine_output(value, workflow_id)
    if not isinstance(alpine, str):
        return cast(WorkflowRunOutput, alpine)
    alpine_ssh = structure_alpine_ssh_output(value, workflow_id)
    if not isinstance(alpine_ssh, str):
        return cast(WorkflowRunOutput, alpine_ssh)
    return cast(WorkflowRunOutput, structure_vpcs_output(value, workflow_id))
