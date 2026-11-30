"""Strict output schemas for the IOS management IPv4 workflow runner."""

from __future__ import annotations

import json
from typing import Annotated, Literal, Union, cast

from pydantic import Field, StrictInt, StrictStr, ValidationError, model_validator

from workflow_output_models import WorkflowOutputInvalidResponse, WorkflowOutputModel


IOS_MANAGEMENT_IPV4_WORKFLOW_ID = "gns3.guest.management_ipv4.configure.cisco_ios"
WorkflowRunCanonicalUUID = Annotated[
    StrictStr,
    Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
]
WorkflowRunReason = Annotated[
    StrictStr,
    Field(min_length=1, max_length=64, pattern=r"^[a-z0-9_]+$"),
]
_RAW_CONSOLE_FALSE = Literal[False]
_WORKFLOW_VERSION = Annotated[StrictStr, Field(min_length=1, max_length=32)]
_WORKFLOW_NAME = Annotated[StrictStr, Field(min_length=1, max_length=128)]
_WORKFLOW_FINGERPRINT = Annotated[StrictStr, Field(pattern=r"^[a-f0-9]{64}$")]
_WORKFLOW_IPV4 = Annotated[
    StrictStr,
    Field(min_length=7, max_length=15, pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"),
]
_IOS_STEP_ID = Literal[
    "enter_configuration",
    "select_management_interface",
    "assign_management_ipv4",
    "enable_management_interface",
    "exit_configuration",
]
_IOS_CONFIG_COMMAND_ID = _IOS_STEP_ID
_IOS_READBACK_COMMAND_ID = Literal[
    "read_back_management_interface_ipv4",
    "read_back_management_interface_netmask",
]
_IOS_INTERFACE_STATUS = Literal["up", "down", "administratively down"]
_IOS_PROTOCOL_STATUS = Literal["up", "down"]
_IOS_SUCCESS_CONDITION = "exact_ipv4_netmask_and_not_administratively_down_observed"


class WorkflowRunOutputModel(WorkflowOutputModel):
    pass


class IOSManagementPreviewTarget(WorkflowRunOutputModel):
    server_origin: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    project_id: WorkflowRunCanonicalUUID
    project_name: Annotated[StrictStr, Field(max_length=128)]
    node_id: WorkflowRunCanonicalUUID
    node_name: _WORKFLOW_NAME
    node_status: Literal["started"]
    console_type: Literal["telnet"]
    console_port: Annotated[StrictInt, Field(ge=1, le=65535)]
    project_locked: Literal[False]


class IOSManagementPreviewAttestations(WorkflowRunOutputModel):
    platform_variant: Literal["cisco_ios"]
    guest_release: Annotated[StrictStr, Field(min_length=1, max_length=80)]
    management_interface: Literal["GigabitEthernet0/0"]
    attested_by_caller: Literal[True]


class IOSManagementPreviewRequest(WorkflowRunOutputModel):
    ipv4_address: _WORKFLOW_IPV4
    prefix_length: Annotated[StrictInt, Field(ge=1, le=32)]
    netmask: _WORKFLOW_IPV4


class IOSManagementPreviewObserved(WorkflowRunOutputModel):
    prompt_hostname: Annotated[
        StrictStr,
        Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$"),
    ]
    current_ipv4_address: _WORKFLOW_IPV4 | None
    current_netmask: _WORKFLOW_IPV4 | None
    interface_status: _IOS_INTERFACE_STATUS
    protocol_status: _IOS_PROTOCOL_STATUS


class IOSManagementPreflightEvidence(WorkflowRunOutputModel):
    requirement_id: Literal["management_ipv4_current_state"]
    operation_id: Literal["verify_management_ipv4"]
    command_id: Literal[
        "inspect_management_interface_ipv4",
        "inspect_management_interface_netmask",
    ]
    command_fingerprint: _WORKFLOW_FINGERPRINT
    output_fingerprint: _WORKFLOW_FINGERPRINT
    condition: Literal[
        "unique_interface_ipv4_row_observed",
        "unique_static_ipv4_and_netmask_observed",
    ]
    raw_output_included: _RAW_CONSOLE_FALSE

    @model_validator(mode="after")
    def validate_evidence_pair(self) -> "IOSManagementPreflightEvidence":
        expected = {
            "inspect_management_interface_ipv4": "unique_interface_ipv4_row_observed",
            "inspect_management_interface_netmask": "unique_static_ipv4_and_netmask_observed",
        }
        if expected[self.command_id] != self.condition:
            raise ValueError("Invalid preflight evidence pairing")
        return self


class IOSManagementPreviewCommand(WorkflowRunOutputModel):
    step: Annotated[StrictInt, Field(ge=1, le=5)]
    command_id: _IOS_STEP_ID
    command: Annotated[StrictStr, Field(min_length=1, max_length=96, pattern=r"^[ -~]+$")]
    effect: Literal["configure_management_ipv4"]

    @model_validator(mode="after")
    def validate_command_step(self) -> "IOSManagementPreviewCommand":
        expected_steps = (
            "enter_configuration",
            "select_management_interface",
            "assign_management_ipv4",
            "enable_management_interface",
            "exit_configuration",
        )
        if expected_steps[self.step - 1] != self.command_id:
            raise ValueError("Invalid command step pairing")
        return self


class IOSManagementPreviewFields(WorkflowRunOutputModel):
    workflow_id: Literal["gns3.guest.management_ipv4.configure.cisco_ios"]
    workflow_version: _WORKFLOW_VERSION
    target: IOSManagementPreviewTarget
    attestations: IOSManagementPreviewAttestations
    requested: IOSManagementPreviewRequest
    observed: IOSManagementPreviewObserved
    preflight_evidence: Annotated[
        list[IOSManagementPreflightEvidence], Field(min_length=2, max_length=2)
    ]
    commands: Annotated[list[IOSManagementPreviewCommand], Field(min_length=5, max_length=5)]
    plan_sha256: _WORKFLOW_FINGERPRINT
    confirmation_required: Literal[True]
    confirmation_scope: Literal[
        "This process-local HMAC expires when the MCP server restarts."
    ]
    limitations: Annotated[
        list[
            Literal[
                "The workflow changes running configuration only; it does not save configuration to startup "
                "storage.",
                "No default gateway, route, or reachability check is configured.",
                "Platform release compatibility and interface mapping are caller attestations, not independently "
                "observed facts.",
                "A successful address read-back does not prove end-to-end connectivity.",
            ]
        ],
        Field(min_length=4, max_length=4),
    ]
    next_action: Literal[
        "Review the exact server-owned commands and repeat with confirm=True and this plan_sha256."
    ]

    @model_validator(mode="after")
    def validate_preview_order(self) -> "IOSManagementPreviewFields":
        command_ids = [item.command_id for item in self.commands]
        expected_commands = [
            "enter_configuration",
            "select_management_interface",
            "assign_management_ipv4",
            "enable_management_interface",
            "exit_configuration",
        ]
        preflight_ids = [item.command_id for item in self.preflight_evidence]
        if command_ids != expected_commands or [item.step for item in self.commands] != [1, 2, 3, 4, 5]:
            raise ValueError("Invalid management command plan")
        if preflight_ids != [
            "inspect_management_interface_ipv4",
            "inspect_management_interface_netmask",
        ]:
            raise ValueError("Invalid management preflight evidence order")
        return self


class IOSManagementPreview(IOSManagementPreviewFields):
    status: Literal["preview"]


class IOSManagementPlanChanged(IOSManagementPreviewFields):
    status: Literal["plan_changed"]
    message: Literal[
        "The target, prompt, or observed interface state changed; review this fresh preview before confirming "
        "again.",
        "The target or guest state changed during confirmation preflight; no configuration command was issued. "
        "Review this fresh preview.",
    ]


class IOSManagementConfigurationEvidence(WorkflowRunOutputModel):
    requirement_id: Literal["management_ipv4_configured"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.cisco_ios"]
    workflow_version: _WORKFLOW_VERSION
    project_id: WorkflowRunCanonicalUUID
    node_id: WorkflowRunCanonicalUUID
    node_name: _WORKFLOW_NAME
    operation_id: Literal["configure_management_ipv4"]
    command_id: _IOS_CONFIG_COMMAND_ID
    command_fingerprint: _WORKFLOW_FINGERPRINT
    output_fingerprint: _WORKFLOW_FINGERPRINT
    status: Literal["completed"]
    condition: Literal["expected_ios_prompt_observed_without_known_error"]
    raw_output_included: _RAW_CONSOLE_FALSE


class IOSManagementReadbackEvidence(WorkflowRunOutputModel):
    requirement_id: Literal["management_ipv4_configured"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.cisco_ios"]
    workflow_version: _WORKFLOW_VERSION
    project_id: WorkflowRunCanonicalUUID
    node_id: WorkflowRunCanonicalUUID
    node_name: _WORKFLOW_NAME
    operation_id: Literal["verify_management_ipv4"]
    command_id: _IOS_READBACK_COMMAND_ID
    command_fingerprint: _WORKFLOW_FINGERPRINT
    output_fingerprint: _WORKFLOW_FINGERPRINT
    status: Literal["completed", "uncertain"]
    condition: Literal[
        "exact_ipv4_netmask_and_not_administratively_down_observed",
        "requested_ipv4_netmask_or_admin_state_not_verified",
    ]
    interface: Literal["GigabitEthernet0/0"] | None = None
    observed_ipv4_address: _WORKFLOW_IPV4 | None = None
    observed_netmask: _WORKFLOW_IPV4 | None = None
    raw_output_included: _RAW_CONSOLE_FALSE

    @model_validator(mode="after")
    def validate_readback_result(self) -> "IOSManagementReadbackEvidence":
        if (self.status == "completed") != (self.condition == _IOS_SUCCESS_CONDITION):
            raise ValueError("Read-back status and condition disagree")
        return self


class IOSManagementAlreadySatisfiedFields(WorkflowRunOutputModel):
    workflow_id: Literal["gns3.guest.management_ipv4.configure.cisco_ios"]
    workflow_version: _WORKFLOW_VERSION
    project_id: WorkflowRunCanonicalUUID
    node_id: WorkflowRunCanonicalUUID
    node_name: _WORKFLOW_NAME
    requirement_id: Literal["management_ipv4_configured"]
    condition: Literal["exact_ipv4_netmask_and_not_administratively_down_observed"]
    interface: Literal["GigabitEthernet0/0"]
    ipv4_address: _WORKFLOW_IPV4
    prefix_length: Annotated[StrictInt, Field(ge=1, le=32)]
    netmask: _WORKFLOW_IPV4
    evidence: Annotated[list[IOSManagementReadbackEvidence], Field(min_length=2, max_length=2)]
    raw_console_output_included: _RAW_CONSOLE_FALSE
    reachability_verified: Literal[False]

    @model_validator(mode="after")
    def validate_evidence_order(self) -> "IOSManagementAlreadySatisfiedFields":
        expected = [
            "read_back_management_interface_ipv4",
            "read_back_management_interface_netmask",
        ]
        if [item.command_id for item in self.evidence] != expected:
            raise ValueError("Invalid management read-back evidence order")
        return self


class IOSManagementAlreadySatisfied(IOSManagementAlreadySatisfiedFields):
    status: Literal["already_satisfied"]
    interface_status: _IOS_INTERFACE_STATUS
    protocol_status: _IOS_PROTOCOL_STATUS


class IOSManagementAlreadySatisfiedMinimal(IOSManagementAlreadySatisfiedFields):
    status: Literal["already_satisfied"]


class IOSManagementPreflightBlocked(WorkflowRunOutputModel):
    status: Literal["preflight_blocked"]
    reason: WorkflowRunReason
    message: Literal[
        "The exact target, unlocked project, normal privileged IOS prompt, or management-interface row could not "
        "be verified."
    ]
    raw_console_output_included: _RAW_CONSOLE_FALSE


class IOSManagementConfirmationPreflightBlocked(WorkflowRunOutputModel):
    status: Literal["preflight_blocked"]
    reason: WorkflowRunReason
    message: Literal[
        "The confirmed target could not be revalidated; no configuration command was issued."
    ]


class IOSManagementStepStop(WorkflowRunOutputModel):
    status: Literal[
        "uncertain",
        "preflight_blocked",
        "blocked_by_policy",
        "partial_stopped_by_policy",
    ]
    project_id: WorkflowRunCanonicalUUID
    node_id: WorkflowRunCanonicalUUID
    completed_steps: Annotated[
        list[IOSManagementConfigurationEvidence], Field(max_length=4)
    ]
    stop_reason: WorkflowRunReason
    message: Literal[
        "Execution stopped before the next command; inspect the guest before resuming.",
        "Target revalidation failed; no further command was sent. Inspect the guest before resuming.",
        "The mutation policy blocked the next command before it was sent; inspect the completed steps before resuming.",
    ]
    remaining_steps: Annotated[list[_IOS_STEP_ID], Field(min_length=1, max_length=5)]
    raw_console_output_included: _RAW_CONSOLE_FALSE

    @model_validator(mode="after")
    def validate_stop_progress(self) -> "IOSManagementStepStop":
        expected = [
            "enter_configuration",
            "select_management_interface",
            "assign_management_ipv4",
            "enable_management_interface",
            "exit_configuration",
        ]
        completed = [item.command_id for item in self.completed_steps]
        if completed != expected[: len(completed)]:
            raise ValueError("Invalid completed command prefix")
        if self.remaining_steps != expected[len(completed) :]:
            raise ValueError("Invalid remaining command suffix")
        if self.message == "Execution stopped before the next command; inspect the guest before resuming.":
            if self.stop_reason != "policy_changed_or_unavailable":
                raise ValueError("Invalid policy stop reason")
            expected_status = "uncertain" if completed else "blocked_by_policy"
        elif self.message == (
            "Target revalidation failed; no further command was sent. "
            "Inspect the guest before resuming."
        ):
            expected_status = "uncertain" if completed else "preflight_blocked"
        else:
            if self.stop_reason != "mutation_policy_blocked_before_dispatch":
                raise ValueError("Invalid mutation policy stop reason")
            expected_status = "partial_stopped_by_policy" if completed else "blocked_by_policy"
        if self.status != expected_status:
            raise ValueError("Stop status and progress disagree")
        return self


class IOSManagementNotSentStop(WorkflowRunOutputModel):
    status: Literal["partial", "preflight_blocked"]
    project_id: WorkflowRunCanonicalUUID
    node_id: WorkflowRunCanonicalUUID
    completed_steps: Annotated[
        list[IOSManagementConfigurationEvidence], Field(max_length=4)
    ]
    not_attempted_step: _IOS_STEP_ID
    stop_reason: Literal["console_send_not_sent"]
    message: Literal[
        "The console payload was not written. No retry was attempted; inspect completed steps before resuming."
    ]
    remaining_steps: Annotated[list[_IOS_STEP_ID], Field(min_length=1, max_length=5)]
    raw_console_output_included: _RAW_CONSOLE_FALSE

    @model_validator(mode="after")
    def validate_not_sent_progress(self) -> "IOSManagementNotSentStop":
        expected = [
            "enter_configuration",
            "select_management_interface",
            "assign_management_ipv4",
            "enable_management_interface",
            "exit_configuration",
        ]
        completed = [item.command_id for item in self.completed_steps]
        if completed != expected[: len(completed)]:
            raise ValueError("Invalid completed command prefix")
        if self.remaining_steps != expected[len(completed) :]:
            raise ValueError("Invalid remaining command suffix")
        expected_status = "partial" if completed else "preflight_blocked"
        if self.status != expected_status or self.remaining_steps[0] != self.not_attempted_step:
            raise ValueError("Not-sent status and progress disagree")
        return self


class IOSManagementUncertainCommandEvidence(WorkflowRunOutputModel):
    requirement_id: Literal["management_ipv4_configured"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.cisco_ios"]
    workflow_version: _WORKFLOW_VERSION
    project_id: WorkflowRunCanonicalUUID
    node_id: WorkflowRunCanonicalUUID
    node_name: _WORKFLOW_NAME
    operation_id: Literal["configure_management_ipv4"]
    command_id: _IOS_CONFIG_COMMAND_ID
    command_fingerprint: _WORKFLOW_FINGERPRINT
    status: Literal["uncertain"]
    condition: WorkflowRunReason
    raw_output_included: _RAW_CONSOLE_FALSE


class IOSManagementUncertainCommand(WorkflowRunOutputModel):
    status: Literal["uncertain"]
    project_id: WorkflowRunCanonicalUUID
    node_id: WorkflowRunCanonicalUUID
    completed_steps: Annotated[
        list[IOSManagementConfigurationEvidence], Field(max_length=4)
    ]
    uncertain_step: _IOS_STEP_ID
    uncertain_command_evidence: IOSManagementUncertainCommandEvidence
    stop_reason: WorkflowRunReason
    message: Literal[
        "A command was dispatched or its prompt could not be verified; the workflow stopped without retrying. "
        "Inspect the guest before resuming."
    ]
    remaining_steps: Annotated[list[_IOS_STEP_ID], Field(max_length=5)]
    raw_console_output_included: _RAW_CONSOLE_FALSE

    @model_validator(mode="after")
    def validate_uncertain_step(self) -> "IOSManagementUncertainCommand":
        if self.uncertain_step != self.uncertain_command_evidence.command_id:
            raise ValueError("Uncertain step and evidence disagree")
        if self.stop_reason != self.uncertain_command_evidence.condition:
            raise ValueError("Uncertain reason and evidence disagree")
        if len(self.completed_steps) + len(self.remaining_steps) != 4:
            raise ValueError("Invalid remaining command count")
        expected = [
            "enter_configuration",
            "select_management_interface",
            "assign_management_ipv4",
            "enable_management_interface",
            "exit_configuration",
        ]
        completed = [item.command_id for item in self.completed_steps]
        if completed != expected[: len(completed)]:
            raise ValueError("Invalid completed command prefix")
        uncertain_index = len(completed)
        if expected[uncertain_index] != self.uncertain_step:
            raise ValueError("Invalid uncertain command position")
        if self.remaining_steps != expected[uncertain_index + 1 :]:
            raise ValueError("Invalid remaining command suffix")
        return self


class IOSManagementReadbackUncertain(WorkflowRunOutputModel):
    status: Literal["uncertain"]
    project_id: WorkflowRunCanonicalUUID
    node_id: WorkflowRunCanonicalUUID
    completed_steps: Annotated[
        list[IOSManagementConfigurationEvidence], Field(min_length=5, max_length=5)
    ]
    stop_reason: WorkflowRunReason
    message: Literal[
        "Configuration commands completed but exact IPv4/netmask read-back could not be verified."
    ]
    raw_console_output_included: _RAW_CONSOLE_FALSE
    reachability_verified: Literal[False]

    @model_validator(mode="after")
    def validate_config_steps(self) -> "IOSManagementReadbackUncertain":
        expected = [
            "enter_configuration",
            "select_management_interface",
            "assign_management_ipv4",
            "enable_management_interface",
            "exit_configuration",
        ]
        if [item.command_id for item in self.completed_steps] != expected:
            raise ValueError("Invalid completed command sequence")
        return self


class IOSManagementFinalResult(WorkflowRunOutputModel):
    status: Literal["completed", "uncertain"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.cisco_ios"]
    workflow_version: _WORKFLOW_VERSION
    project_id: WorkflowRunCanonicalUUID
    node_id: WorkflowRunCanonicalUUID
    node_name: _WORKFLOW_NAME
    requirement_id: Literal["management_ipv4_configured"]
    condition: Literal[
        "exact_ipv4_netmask_and_not_administratively_down_observed",
        "requested_ipv4_netmask_or_admin_state_not_verified",
    ]
    interface: Literal["GigabitEthernet0/0"]
    requested_ipv4_address: _WORKFLOW_IPV4
    requested_netmask: _WORKFLOW_IPV4
    observed_ipv4_address: _WORKFLOW_IPV4 | None
    observed_netmask: _WORKFLOW_IPV4 | None
    prefix_length: Annotated[StrictInt, Field(ge=1, le=32)]
    interface_status: _IOS_INTERFACE_STATUS
    protocol_status: _IOS_PROTOCOL_STATUS
    evidence: Annotated[
        list[IOSManagementConfigurationEvidence | IOSManagementReadbackEvidence],
        Field(min_length=7, max_length=7),
    ]
    raw_console_output_included: _RAW_CONSOLE_FALSE
    reachability_verified: Literal[False]
    startup_configuration_saved: Literal[False]
    message: Literal[
        "The requested IPv4 address and netmask were observed on the exact interface.",
        "The requested IPv4 address and netmask were not both verified after the configuration sequence; "
        "inspect the guest before retrying.",
    ]

    @model_validator(mode="after")
    def validate_completion_evidence(self) -> "IOSManagementFinalResult":
        commands = [item.command_id for item in self.evidence]
        expected = [
            "enter_configuration",
            "select_management_interface",
            "assign_management_ipv4",
            "enable_management_interface",
            "exit_configuration",
            "read_back_management_interface_ipv4",
            "read_back_management_interface_netmask",
        ]
        if commands != expected:
            raise ValueError("Invalid completion evidence order")
        is_complete = self.status == "completed"
        if is_complete != (self.condition == _IOS_SUCCESS_CONDITION):
            raise ValueError("Final status and observed condition disagree")
        if is_complete != self.message.startswith("The requested IPv4 address and netmask were observed"):
            raise ValueError("Final status and message disagree")
        return self


IOSManagementIPv4Output = Union[
    IOSManagementPreview,
    IOSManagementPlanChanged,
    IOSManagementAlreadySatisfied,
    IOSManagementAlreadySatisfiedMinimal,
    IOSManagementPreflightBlocked,
    IOSManagementConfirmationPreflightBlocked,
    IOSManagementStepStop,
    IOSManagementNotSentStop,
    IOSManagementUncertainCommand,
    IOSManagementReadbackUncertain,
    IOSManagementFinalResult,
]

_IOS_MANAGEMENT_MODELS = (
    IOSManagementPreview,
    IOSManagementPlanChanged,
    IOSManagementAlreadySatisfied,
    IOSManagementAlreadySatisfiedMinimal,
    IOSManagementPreflightBlocked,
    IOSManagementConfirmationPreflightBlocked,
    IOSManagementStepStop,
    IOSManagementNotSentStop,
    IOSManagementUncertainCommand,
    IOSManagementReadbackUncertain,
    IOSManagementFinalResult,
)
_IOS_MANAGEMENT_MODEL_BY_SHAPE: dict[
    tuple[str, frozenset[str]], type[WorkflowRunOutputModel]
] = {}
for _model in _IOS_MANAGEMENT_MODELS:
    _status_field = _model.model_fields["status"]
    _statuses = getattr(_status_field.annotation, "__args__", ())
    if not _statuses:
        _statuses = (_status_field.annotation.__args__[0],)
    for _status in _statuses:
        _IOS_MANAGEMENT_MODEL_BY_SHAPE[
            (_status, frozenset(_model.model_fields))
        ] = _model


def structure_ios_management_ipv4_output(
    value: object, workflow_id: str | None
) -> IOSManagementIPv4Output | WorkflowOutputInvalidResponse | str:
    """Validate only this runner's exact status and field-set combinations."""
    if workflow_id != IOS_MANAGEMENT_IPV4_WORKFLOW_ID or not isinstance(value, str):
        return cast(str, value)
    if len(value) > 65536:
        return value
    try:
        payload = json.loads(value)
    except (TypeError, ValueError):
        return value
    if not isinstance(payload, dict) or not isinstance(payload.get("status"), str):
        return value
    model = _IOS_MANAGEMENT_MODEL_BY_SHAPE.get(
        (payload["status"], frozenset(payload))
    )
    if model is None:
        return value
    try:
        return cast(IOSManagementIPv4Output, model.model_validate(payload, strict=True))
    except (TypeError, ValueError, ValidationError):
        return WorkflowOutputInvalidResponse(
            status="invalid_response",
            failure_category="workflow_output_invalid",
        )
