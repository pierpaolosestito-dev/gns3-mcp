"""Read-only access to the server-owned guest workflow catalog."""

from __future__ import annotations

import json
from typing import Any

from pydantic import ValidationError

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
