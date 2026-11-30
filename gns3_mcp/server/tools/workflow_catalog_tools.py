"""Read-only access to the server-owned guest workflow catalog."""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal, Union, cast

from pydantic import (
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from workflow_output_models import (
    WorkflowOutputInvalidResponse,
    WorkflowOutputModel,
    parse_workflow_output,
)

from workflow_catalog import (
    PLATFORM_PROFILES,
    WorkflowDefinition,
    WorkflowExecutionState,
    WorkflowParameterDefinition,
    WorkflowPlatform,
    WorkflowPlatformProfile,
    get_workflow_definition,
    get_workflow_platform_profile,
    list_workflow_definitions,
    validate_workflow_parameters,
)


_ACTIONS = frozenset({"list", "detail", "validate"})

WorkflowCatalogPlatform = Literal[
    "cisco_ios",
    "cisco_nxos",
    "arista_eos",
    "juniper_junos",
    "mikrotik_routeros",
    "linux_alpine_openrc",
    "linux_debian_ubuntu_systemd",
]
WorkflowCatalogParameterType = Literal[
    "ipv4_address",
    "ipv4_network",
    "prefix_length",
    "ospf_process_id",
    "ospf_area_id",
    "ios_interface_name",
    "interface_admin_state",
    "hostname",
    "dns_domain",
]
WorkflowCatalogParameterModel = Literal[
    "empty",
    "management_ipv4",
    "ios_static_ipv4_route",
    "ios_interface_ipv4",
    "ios_interface_admin_state",
    "ios_ospf_interface",
    "cisco_ios_ssh",
]
WorkflowCatalogPrerequisite = Literal[
    "node_running",
    "console_available",
    "normal_guest_prompt_without_login_challenge",
    "platform_variant_confirmed",
    "guest_release_confirmed",
    "management_interface_confirmed",
    "gns3_guest_interface_name_matched",
    "privileged_guest_access_available_out_of_band",
    "ssh_account_provisioned_out_of_band",
    "package_repository_reachable",
]
WorkflowCatalogOperation = Literal[
    "wait_for_normal_prompt",
    "configure_static_ipv4_route",
    "verify_static_ipv4_route",
    "configure_interface_ipv4",
    "verify_interface_ipv4",
    "configure_interface_admin_state",
    "verify_interface_admin_state",
    "configure_ospf_interface",
    "verify_ospf_interface",
    "configure_management_ipv4",
    "verify_management_ipv4",
    "persist_network_configuration",
    "configure_device_identity",
    "restart_networking",
    "ensure_ssh_server_key",
    "ensure_ssh_service_enabled",
    "configure_ssh_access",
    "install_ssh_server_package",
    "start_ssh_service",
    "enable_ssh_service_at_boot",
    "persist_guest_configuration",
    "verify_ssh_service",
]
WorkflowCatalogEffect = Literal[
    "observe_guest_state",
    "configure_network",
    "configure_interface_address",
    "change_interface_admin_state",
    "configure_static_route",
    "configure_ospf",
    "persist_network",
    "configure_device_identity",
    "restart_service",
    "configure_ssh_security",
    "change_service_state",
    "configure_ssh_access",
    "install_package",
    "persist_configuration",
]
WorkflowCatalogPromptSource = Literal["node_setup.py", "lab_setup.py", "ssh_setup.py"]
WorkflowCatalogExecutionState = Literal["catalog_only", "executable", "not_executable"]
WorkflowCatalogExecutionReason = Literal[
    "server_owned_runner_available_with_explicit_prerequisites",
    "workflow_not_supported_by_current_runner",
    "runner_mapping_pending",
]
WorkflowCatalogValidationMessage = Literal[
    "Parameters are valid; execution still requires an exact target, prerequisite "
    "attestations, and plan confirmation.",
    "Parameters are valid; this workflow remains catalog-only until a guarded "
    "server-owned runner is implemented.",
]


class WorkflowCatalogOutputModel(WorkflowOutputModel):
    pass


class WorkflowCatalogParameterSpec(WorkflowCatalogOutputModel):
    name: StrictStr = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_]*$")
    type: WorkflowCatalogParameterType
    required: StrictBool
    minimum: StrictInt | None
    maximum: StrictInt | None
    format: StrictStr | None = Field(max_length=32)
    description: StrictStr = Field(min_length=1, max_length=240)


class WorkflowCatalogStep(WorkflowCatalogOutputModel):
    operation_id: WorkflowCatalogOperation
    effect: WorkflowCatalogEffect
    mutating: StrictBool

    @model_validator(mode="after")
    def validate_mutating_flag(self) -> "WorkflowCatalogStep":
        if self.mutating != (self.effect != "observe_guest_state"):
            raise ValueError("workflow step effect and mutating flag do not match")
        return self


class WorkflowCatalogDefinition(WorkflowCatalogOutputModel):
    workflow_id: StrictStr = Field(min_length=1, max_length=160, pattern=r"^gns3\.guest\.[a-z0-9_.-]+$")
    version: StrictStr = Field(max_length=32, pattern=r"^[1-9][0-9]*\.[0-9]+\.[0-9]+$")
    platform: WorkflowCatalogPlatform
    transport: Literal["console"]
    title: StrictStr = Field(min_length=1, max_length=120)
    summary: StrictStr = Field(min_length=1, max_length=400)
    parameter_model: WorkflowCatalogParameterModel
    parameters: list[WorkflowCatalogParameterSpec] = Field(max_length=32)
    prerequisites: list[WorkflowCatalogPrerequisite] = Field(max_length=32)
    steps: list[WorkflowCatalogStep] = Field(max_length=64)
    source_prompts: list[WorkflowCatalogPromptSource] = Field(max_length=8)
    limitations: list[Annotated[StrictStr, Field(max_length=512)]] = Field(max_length=64)
    execution_state: WorkflowCatalogExecutionState
    executable: StrictBool
    execution_reason: WorkflowCatalogExecutionReason
    requires_mutation_confirmation: StrictBool

    @model_validator(mode="after")
    def validate_execution_metadata(self) -> "WorkflowCatalogDefinition":
        executable = self.execution_state == "executable"
        expected_reason = (
            "server_owned_runner_available_with_explicit_prerequisites"
            if executable
            else "workflow_not_supported_by_current_runner"
            if self.execution_state == "not_executable"
            else "runner_mapping_pending"
        )
        if self.executable != executable or self.execution_reason != expected_reason:
            raise ValueError("workflow execution metadata does not match its registered state")
        return self


class WorkflowCatalogPlatformProfile(WorkflowCatalogOutputModel):
    platform: WorkflowCatalogPlatform
    display_name: StrictStr = Field(min_length=1, max_length=100)
    version_scope: StrictStr = Field(min_length=1, max_length=160)
    workflow_ids: list[Annotated[StrictStr, Field(min_length=1, max_length=160)]] = Field(
        max_length=64
    )
    notes: list[Annotated[StrictStr, Field(max_length=512)]] = Field(max_length=32)


class WorkflowCatalogListOutput(WorkflowCatalogOutputModel):
    status: Literal["ok"]
    action: Literal["list"]
    count: StrictInt = Field(ge=0, le=64)
    platforms: list[WorkflowCatalogPlatformProfile] = Field(max_length=16)
    workflows: list[WorkflowCatalogDefinition] = Field(max_length=64)

    @model_validator(mode="after")
    def validate_count(self) -> "WorkflowCatalogListOutput":
        if self.count != len(self.workflows):
            raise ValueError("catalog count does not match workflow rows")
        return self


class WorkflowCatalogDetailOutput(WorkflowCatalogOutputModel):
    status: Literal["ok"]
    action: Literal["detail"]
    workflow: WorkflowCatalogDefinition
    platform_profile: WorkflowCatalogPlatformProfile | None


class WorkflowCatalogValidateOutput(WorkflowCatalogOutputModel):
    status: Literal["valid_executable", "valid_not_executable"]
    valid: Literal[True]
    workflow_id: StrictStr = Field(min_length=1, max_length=160)
    version: StrictStr = Field(max_length=32, pattern=r"^[1-9][0-9]*\.[0-9]+\.[0-9]+$")
    execution_state: WorkflowCatalogExecutionState
    executable: StrictBool
    execution_reason: WorkflowCatalogExecutionReason
    validated_parameter_names: list[Annotated[StrictStr, Field(max_length=64)]] = Field(
        max_length=32
    )
    message: WorkflowCatalogValidationMessage

    @model_validator(mode="after")
    def validate_execution_outcome(self) -> "WorkflowCatalogValidateOutput":
        executable = self.status == "valid_executable"
        if self.executable != executable or (self.execution_state == "executable") != executable:
            raise ValueError("catalog execution state does not match the result status")
        if executable:
            if self.execution_reason != "server_owned_runner_available_with_explicit_prerequisites":
                raise ValueError("executable workflow reason is inconsistent")
        elif self.execution_reason == "server_owned_runner_available_with_explicit_prerequisites":
            raise ValueError("catalog-only workflow reason is inconsistent")
        expected_message = (
            "Parameters are valid; execution still requires an exact target, prerequisite "
            "attestations, and plan confirmation."
            if executable
            else "Parameters are valid; this workflow remains catalog-only until a guarded "
            "server-owned runner is implemented."
        )
        if self.message != expected_message:
            raise ValueError("catalog execution message does not match the result status")
        return self


class WorkflowCatalogInvalidParameters(WorkflowCatalogOutputModel):
    status: Literal["invalid_parameters"]
    valid: Literal[False]
    message: Literal[
        "Parameters must be an object matching the registered schema.",
        "Parameters do not match the registered schema.",
    ]
    execution_state: WorkflowCatalogExecutionState
    executable: StrictBool
    execution_reason: WorkflowCatalogExecutionReason

    @model_validator(mode="after")
    def validate_execution_metadata(self) -> "WorkflowCatalogInvalidParameters":
        executable = self.execution_state == "executable"
        expected_reason = (
            "server_owned_runner_available_with_explicit_prerequisites"
            if executable
            else "workflow_not_supported_by_current_runner"
            if self.execution_state == "not_executable"
            else "runner_mapping_pending"
        )
        if self.executable != executable or self.execution_reason != expected_reason:
            raise ValueError("workflow execution metadata does not match its registered state")
        return self


class WorkflowCatalogErrorOutput(WorkflowCatalogOutputModel):
    status: Literal[
        "invalid_request",
        "invalid_action",
        "invalid_arguments",
        "unknown_platform",
        "unknown_workflow",
        "workflow_platform_mismatch",
    ]
    message: Literal[
        "Workflow parameters do not match a registered schema.",
        "Action must be list, detail, or validate.",
        "Arguments do not match the selected catalog action.",
        "Platform is not registered in the workflow catalog.",
        "Workflow ID is not registered in the catalog.",
        "Workflow is not registered for the selected platform.",
    ]


WorkflowCatalogOutput = Union[
    WorkflowCatalogListOutput,
    WorkflowCatalogDetailOutput,
    WorkflowCatalogValidateOutput,
    WorkflowCatalogInvalidParameters,
    WorkflowCatalogErrorOutput,
    WorkflowOutputInvalidResponse,
]
_WORKFLOW_CATALOG_OUTPUT_ADAPTER = TypeAdapter(WorkflowCatalogOutput)


def structure_workflow_catalog_output(value: Any) -> WorkflowCatalogOutput:
    return cast(WorkflowCatalogOutput, parse_workflow_output(value, _WORKFLOW_CATALOG_OUTPUT_ADAPTER))


def _execution_reason(definition: WorkflowDefinition) -> str:
    if definition.execution_state is WorkflowExecutionState.EXECUTABLE:
        return "server_owned_runner_available_with_explicit_prerequisites"
    if definition.execution_state is WorkflowExecutionState.NOT_EXECUTABLE:
        return "workflow_not_supported_by_current_runner"
    return "runner_mapping_pending"


def _json_response(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))


def _parameter_spec(parameter: WorkflowParameterDefinition) -> dict[str, Any]:
    return {
        "name": parameter.name,
        "type": parameter.value_type.value,
        "required": parameter.required,
        "minimum": parameter.minimum,
        "maximum": parameter.maximum,
        "format": parameter.format,
        "description": parameter.description,
    }


def _workflow_summary(definition: WorkflowDefinition) -> dict[str, Any]:
    return {
        "workflow_id": definition.workflow_id,
        "version": definition.version,
        "platform": definition.platform.value,
        "transport": definition.transport.value,
        "title": definition.title,
        "summary": definition.summary,
        "parameter_model": definition.parameter_model.value,
        "parameters": [_parameter_spec(item) for item in definition.parameters],
        "prerequisites": [item.value for item in definition.prerequisites],
        "steps": [
            {
                "operation_id": step.operation_id.value,
                "effect": step.effect.value,
                "mutating": step.mutating,
            }
            for step in definition.steps
        ],
        "source_prompts": [item.value for item in definition.source_prompts],
        "limitations": list(definition.limitations),
        "execution_state": definition.execution_state.value,
        "executable": definition.execution_state is WorkflowExecutionState.EXECUTABLE,
        "execution_reason": _execution_reason(definition),
        "requires_mutation_confirmation": definition.requires_mutation_confirmation,
    }


def _platform_summary(profile: WorkflowPlatformProfile) -> dict[str, Any]:
    return {
        "platform": profile.platform.value,
        "display_name": profile.display_name,
        "version_scope": profile.version_scope,
        "workflow_ids": list(profile.workflow_ids),
        "notes": list(profile.notes),
    }


def _parse_platform(value: object) -> tuple[WorkflowPlatform | None, bool]:
    if value is None:
        return None, True
    if not isinstance(value, str):
        return None, False
    try:
        return WorkflowPlatform(value), True
    except ValueError:
        return None, False


def _invalid_arguments() -> str:
    return _json_response(
        {
            "status": "invalid_arguments",
            "message": "Arguments do not match the selected catalog action.",
        }
    )


def workflow_catalog_impl(
    action: str,
    workflow_id: str | None = None,
    platform: str | None = None,
    parameters: object = None,
) -> str:
    """List, inspect, or strictly validate a known workflow without guest I/O.

    Invalid values and Pydantic validation details are deliberately omitted from
    every error response so caller input is never echoed back.
    """
    if not isinstance(action, str) or action not in _ACTIONS:
        return _json_response(
            {
                "status": "invalid_action",
                "message": "Action must be list, detail, or validate.",
            }
        )

    platform_value, platform_valid = _parse_platform(platform)
    if platform is not None and not platform_valid:
        return _json_response(
            {
                "status": "unknown_platform",
                "message": "Platform is not registered in the workflow catalog.",
            }
        )

    if action == "list":
        if workflow_id is not None or parameters is not None:
            return _invalid_arguments()
        if platform_value is not None:
            profile = get_workflow_platform_profile(platform_value)
            if profile is None:
                return _json_response(
                    {
                        "status": "unknown_platform",
                        "message": "Platform is not registered in the workflow catalog.",
                    }
                )
            profiles = [profile]
        else:
            # Platform profiles may include supported platforms with no current workflow.
            profiles = list(PLATFORM_PROFILES.values())
        workflows = list_workflow_definitions(platform_value)
        return _json_response(
            {
                "status": "ok",
                "action": "list",
                "count": len(workflows),
                "platforms": [_platform_summary(profile) for profile in profiles if profile],
                "workflows": [_workflow_summary(item) for item in workflows],
            }
        )

    if not isinstance(workflow_id, str) or not workflow_id:
        return _invalid_arguments()
    definition = get_workflow_definition(workflow_id)
    if definition is None:
        return _json_response(
            {
                "status": "unknown_workflow",
                "message": "Workflow ID is not registered in the catalog.",
            }
        )
    if platform_value is not None and definition.platform is not platform_value:
        return _json_response(
            {
                "status": "workflow_platform_mismatch",
                "message": "Workflow is not registered for the selected platform.",
            }
        )

    if action == "detail":
        if parameters is not None:
            return _invalid_arguments()
        profile = get_workflow_platform_profile(definition.platform)
        return _json_response(
            {
                "status": "ok",
                "action": "detail",
                "workflow": _workflow_summary(definition),
                "platform_profile": _platform_summary(profile) if profile else None,
            }
        )

    executable = definition.execution_state is WorkflowExecutionState.EXECUTABLE
    if parameters is None:
        parameters = {}
    if not isinstance(parameters, dict):
        return _json_response(
            {
                "status": "invalid_parameters",
                "valid": False,
                "message": "Parameters must be an object matching the registered schema.",
                "execution_state": definition.execution_state.value,
                "executable": executable,
                "execution_reason": _execution_reason(definition),
            }
        )
    try:
        validate_workflow_parameters(definition, parameters)
    except (ValidationError, TypeError, ValueError):
        return _json_response(
            {
                "status": "invalid_parameters",
                "valid": False,
                "message": "Parameters do not match the registered schema.",
                "execution_state": definition.execution_state.value,
                "executable": executable,
                "execution_reason": _execution_reason(definition),
            }
        )

    return _json_response(
        {
            "status": "valid_executable" if executable else "valid_not_executable",
            "valid": True,
            "workflow_id": definition.workflow_id,
            "version": definition.version,
            "execution_state": definition.execution_state.value,
            "executable": executable,
            "execution_reason": _execution_reason(definition),
            "validated_parameter_names": [item.name for item in definition.parameters],
            "message": (
                "Parameters are valid; execution still requires an exact target, prerequisite attestations, and plan confirmation."
                if executable
                else "Parameters are valid; this workflow remains catalog-only until a guarded server-owned runner is implemented."
            ),
        }
    )
