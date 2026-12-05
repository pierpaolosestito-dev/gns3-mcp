"""Versioned, server-owned guest workflow definitions.

This module contains semantic metadata only. It deliberately stores no CLI text,
shell fragments, endpoint URLs, prompts, credentials, or guest command output.
Execution eligibility is granted only to exact workflow IDs with a guarded,
server-owned runner; all other entries remain ``catalog_only``.
"""

from __future__ import annotations

import ipaddress
import re
from enum import Enum
from types import MappingProxyType
from typing import Any, Literal, Mapping, Type, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)


class _StrictFrozenModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
        hide_input_in_errors=True,
    )


class WorkflowPlatform(str, Enum):
    CISCO_IOS = "cisco_ios"
    CISCO_NXOS = "cisco_nxos"
    ARISTA_EOS = "arista_eos"
    JUNIPER_JUNOS = "juniper_junos"
    MIKROTIK_ROUTEROS = "mikrotik_routeros"
    LINUX_ALPINE_OPENRC = "linux_alpine_openrc"
    LINUX_DEBIAN_UBUNTU_SYSTEMD = "linux_debian_ubuntu_systemd"
    VPCS = "vpcs"


class WorkflowTransport(str, Enum):
    CONSOLE = "console"


class WorkflowParameterType(str, Enum):
    IPV4_ADDRESS = "ipv4_address"
    IPV4_NETWORK = "ipv4_network"
    PREFIX_LENGTH = "prefix_length"
    OSPF_PROCESS_ID = "ospf_process_id"
    OSPF_AREA_ID = "ospf_area_id"
    IOS_INTERFACE_NAME = "ios_interface_name"
    INTERFACE_ADMIN_STATE = "interface_admin_state"
    HOSTNAME = "hostname"
    DNS_DOMAIN = "dns_domain"
    IPV4_GATEWAY = "ipv4_gateway"


class WorkflowParameterModelId(str, Enum):
    EMPTY = "empty"
    MANAGEMENT_IPV4 = "management_ipv4"
    IOS_STATIC_IPV4_ROUTE = "ios_static_ipv4_route"
    IOS_INTERFACE_IPV4 = "ios_interface_ipv4"
    IOS_INTERFACE_ADMIN_STATE = "ios_interface_admin_state"
    IOS_OSPF_INTERFACE = "ios_ospf_interface"
    CISCO_IOS_SSH = "cisco_ios_ssh"
    VPCS_STATIC_IPV4 = "vpcs_static_ipv4"


_PARAMETER_MODEL_FIELDS: Mapping[
    WorkflowParameterModelId,
    tuple[tuple[str, WorkflowParameterType], ...],
] = MappingProxyType(
    {
        WorkflowParameterModelId.EMPTY: (),
        WorkflowParameterModelId.MANAGEMENT_IPV4: (
            ("ipv4_address", WorkflowParameterType.IPV4_ADDRESS),
            ("prefix_length", WorkflowParameterType.PREFIX_LENGTH),
        ),
        WorkflowParameterModelId.IOS_STATIC_IPV4_ROUTE: (
            ("destination_network", WorkflowParameterType.IPV4_NETWORK),
            ("prefix_length", WorkflowParameterType.PREFIX_LENGTH),
            ("next_hop_ipv4", WorkflowParameterType.IPV4_ADDRESS),
        ),
        WorkflowParameterModelId.IOS_INTERFACE_IPV4: (
            ("interface_name", WorkflowParameterType.IOS_INTERFACE_NAME),
            ("ipv4_address", WorkflowParameterType.IPV4_ADDRESS),
            ("prefix_length", WorkflowParameterType.PREFIX_LENGTH),
        ),
        WorkflowParameterModelId.IOS_INTERFACE_ADMIN_STATE: (
            ("interface_name", WorkflowParameterType.IOS_INTERFACE_NAME),
            ("expected_ipv4_address", WorkflowParameterType.IPV4_ADDRESS),
            ("prefix_length", WorkflowParameterType.PREFIX_LENGTH),
            ("desired_admin_state", WorkflowParameterType.INTERFACE_ADMIN_STATE),
        ),
        WorkflowParameterModelId.IOS_OSPF_INTERFACE: (
            ("process_id", WorkflowParameterType.OSPF_PROCESS_ID),
            ("area_id", WorkflowParameterType.OSPF_AREA_ID),
            ("router_id", WorkflowParameterType.IPV4_ADDRESS),
            ("interface_name", WorkflowParameterType.IOS_INTERFACE_NAME),
            ("expected_ipv4_address", WorkflowParameterType.IPV4_ADDRESS),
            ("prefix_length", WorkflowParameterType.PREFIX_LENGTH),
        ),
        WorkflowParameterModelId.CISCO_IOS_SSH: (
            ("hostname", WorkflowParameterType.HOSTNAME),
            ("domain_name", WorkflowParameterType.DNS_DOMAIN),
        ),
        WorkflowParameterModelId.VPCS_STATIC_IPV4: (
            ("ipv4_address", WorkflowParameterType.IPV4_ADDRESS),
            ("prefix_length", WorkflowParameterType.PREFIX_LENGTH),
            ("gateway_ipv4", WorkflowParameterType.IPV4_GATEWAY),
        ),
    }
)


class WorkflowOperation(str, Enum):
    WAIT_FOR_NORMAL_PROMPT = "wait_for_normal_prompt"
    CONFIGURE_STATIC_IPV4_ROUTE = "configure_static_ipv4_route"
    VERIFY_STATIC_IPV4_ROUTE = "verify_static_ipv4_route"
    CONFIGURE_INTERFACE_IPV4 = "configure_interface_ipv4"
    VERIFY_INTERFACE_IPV4 = "verify_interface_ipv4"
    CONFIGURE_INTERFACE_ADMIN_STATE = "configure_interface_admin_state"
    VERIFY_INTERFACE_ADMIN_STATE = "verify_interface_admin_state"
    CONFIGURE_OSPF_INTERFACE = "configure_ospf_interface"
    VERIFY_OSPF_INTERFACE = "verify_ospf_interface"
    CONFIGURE_MANAGEMENT_IPV4 = "configure_management_ipv4"
    VERIFY_MANAGEMENT_IPV4 = "verify_management_ipv4"
    PERSIST_NETWORK_CONFIGURATION = "persist_network_configuration"
    CONFIGURE_DEVICE_IDENTITY = "configure_device_identity"
    RESTART_NETWORKING = "restart_networking"
    ENSURE_SSH_SERVER_KEY = "ensure_ssh_server_key"
    ENSURE_SSH_SERVICE_ENABLED = "ensure_ssh_service_enabled"
    CONFIGURE_SSH_ACCESS = "configure_ssh_access"
    INSTALL_SSH_SERVER_PACKAGE = "install_ssh_server_package"
    START_SSH_SERVICE = "start_ssh_service"
    ENABLE_SSH_SERVICE_AT_BOOT = "enable_ssh_service_at_boot"
    PERSIST_GUEST_CONFIGURATION = "persist_guest_configuration"
    VERIFY_SSH_SERVICE = "verify_ssh_service"
    CONFIGURE_VPCS_IPV4 = "configure_vpcs_ipv4"
    CONFIGURE_VPCS_DHCP_IPV4 = "configure_vpcs_dhcp_ipv4"
    VERIFY_VPCS_IPV4 = "verify_vpcs_ipv4"
    PERSIST_VPCS_CONFIGURATION = "persist_vpcs_configuration"


class WorkflowEffect(str, Enum):
    OBSERVE_GUEST_STATE = "observe_guest_state"
    CONFIGURE_NETWORK = "configure_network"
    CONFIGURE_INTERFACE_ADDRESS = "configure_interface_address"
    CHANGE_INTERFACE_ADMIN_STATE = "change_interface_admin_state"
    CONFIGURE_STATIC_ROUTE = "configure_static_route"
    CONFIGURE_OSPF = "configure_ospf"
    PERSIST_NETWORK = "persist_network"
    CONFIGURE_DEVICE_IDENTITY = "configure_device_identity"
    RESTART_SERVICE = "restart_service"
    CONFIGURE_SSH_SECURITY = "configure_ssh_security"
    CHANGE_SERVICE_STATE = "change_service_state"
    CONFIGURE_SSH_ACCESS = "configure_ssh_access"
    INSTALL_PACKAGE = "install_package"
    PERSIST_CONFIGURATION = "persist_configuration"


class WorkflowPrerequisite(str, Enum):
    NODE_RUNNING = "node_running"
    CONSOLE_AVAILABLE = "console_available"
    NORMAL_GUEST_PROMPT = "normal_guest_prompt_without_login_challenge"
    PLATFORM_VARIANT_CONFIRMED = "platform_variant_confirmed"
    GUEST_RELEASE_CONFIRMED = "guest_release_confirmed"
    MANAGEMENT_INTERFACE_CONFIRMED = "management_interface_confirmed"
    GNS3_GUEST_INTERFACE_MATCHED = "gns3_guest_interface_name_matched"
    PRIVILEGED_GUEST_ACCESS = "privileged_guest_access_available_out_of_band"
    SSH_ACCOUNT_PROVISIONED = "ssh_account_provisioned_out_of_band"
    PACKAGE_REPOSITORY_REACHABLE = "package_repository_reachable"


class WorkflowPromptSource(str, Enum):
    NODE_SETUP = "node_setup.py"
    LAB_SETUP = "lab_setup.py"
    SSH_SETUP = "ssh_setup.py"


class WorkflowExecutionState(str, Enum):
    CATALOG_ONLY = "catalog_only"
    EXECUTABLE = "executable"
    NOT_EXECUTABLE = "not_executable"


IOS_MANAGEMENT_IPV4_WORKFLOW_ID = "gns3.guest.management_ipv4.configure.cisco_ios"
IOS_STATIC_IPV4_ROUTE_WORKFLOW_ID = "gns3.guest.routing.static_ipv4.configure.cisco_ios"
IOS_INTERFACE_IPV4_WORKFLOW_ID = "gns3.guest.interface_ipv4.configure.cisco_ios"
IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID = "gns3.guest.interface_admin_state.configure.cisco_ios"
IOS_OSPF_INTERFACE_WORKFLOW_ID = "gns3.guest.routing.ospf_interface.configure.cisco_ios"
ROUTEROS_MANAGEMENT_IPV4_WORKFLOW_ID = "gns3.guest.management_ipv4.configure.mikrotik_routeros"
ALPINE_MANAGEMENT_IPV4_WORKFLOW_ID = "gns3.guest.management_ipv4.configure.linux_alpine_openrc"
ALPINE_SSH_SERVICE_WORKFLOW_ID = "gns3.guest.ssh_service.enable.linux_alpine_openrc"
VPCS_STATIC_IPV4_WORKFLOW_ID = "gns3.guest.management_ipv4.configure.vpcs"
VPCS_DHCP_IPV4_WORKFLOW_ID = "gns3.guest.management_ipv4.configure.vpcs_dhcp"
VPCS_SUPPORTED_RELEASES = frozenset(
    {"0.6.1", "0.6.2", "0.8.1", "0.8.2", "0.8.3", "0.8.4", "0.8.5"}
)


_OPERATION_EFFECTS: Mapping[WorkflowOperation, WorkflowEffect] = MappingProxyType(
    {
        WorkflowOperation.WAIT_FOR_NORMAL_PROMPT: WorkflowEffect.OBSERVE_GUEST_STATE,
        WorkflowOperation.CONFIGURE_STATIC_IPV4_ROUTE: WorkflowEffect.CONFIGURE_STATIC_ROUTE,
        WorkflowOperation.VERIFY_STATIC_IPV4_ROUTE: WorkflowEffect.OBSERVE_GUEST_STATE,
        WorkflowOperation.CONFIGURE_INTERFACE_IPV4: WorkflowEffect.CONFIGURE_INTERFACE_ADDRESS,
        WorkflowOperation.VERIFY_INTERFACE_IPV4: WorkflowEffect.OBSERVE_GUEST_STATE,
        WorkflowOperation.CONFIGURE_INTERFACE_ADMIN_STATE: WorkflowEffect.CHANGE_INTERFACE_ADMIN_STATE,
        WorkflowOperation.VERIFY_INTERFACE_ADMIN_STATE: WorkflowEffect.OBSERVE_GUEST_STATE,
        WorkflowOperation.CONFIGURE_OSPF_INTERFACE: WorkflowEffect.CONFIGURE_OSPF,
        WorkflowOperation.VERIFY_OSPF_INTERFACE: WorkflowEffect.OBSERVE_GUEST_STATE,
        WorkflowOperation.CONFIGURE_MANAGEMENT_IPV4: WorkflowEffect.CONFIGURE_NETWORK,
        WorkflowOperation.VERIFY_MANAGEMENT_IPV4: WorkflowEffect.OBSERVE_GUEST_STATE,
        WorkflowOperation.PERSIST_NETWORK_CONFIGURATION: WorkflowEffect.PERSIST_NETWORK,
        WorkflowOperation.CONFIGURE_DEVICE_IDENTITY: WorkflowEffect.CONFIGURE_DEVICE_IDENTITY,
        WorkflowOperation.RESTART_NETWORKING: WorkflowEffect.RESTART_SERVICE,
        WorkflowOperation.ENSURE_SSH_SERVER_KEY: WorkflowEffect.CONFIGURE_SSH_SECURITY,
        WorkflowOperation.ENSURE_SSH_SERVICE_ENABLED: WorkflowEffect.CHANGE_SERVICE_STATE,
        WorkflowOperation.CONFIGURE_SSH_ACCESS: WorkflowEffect.CONFIGURE_SSH_ACCESS,
        WorkflowOperation.INSTALL_SSH_SERVER_PACKAGE: WorkflowEffect.INSTALL_PACKAGE,
        WorkflowOperation.START_SSH_SERVICE: WorkflowEffect.CHANGE_SERVICE_STATE,
        WorkflowOperation.ENABLE_SSH_SERVICE_AT_BOOT: WorkflowEffect.CHANGE_SERVICE_STATE,
        WorkflowOperation.PERSIST_GUEST_CONFIGURATION: WorkflowEffect.PERSIST_CONFIGURATION,
        WorkflowOperation.VERIFY_SSH_SERVICE: WorkflowEffect.OBSERVE_GUEST_STATE,
        WorkflowOperation.CONFIGURE_VPCS_IPV4: WorkflowEffect.CONFIGURE_NETWORK,
        WorkflowOperation.CONFIGURE_VPCS_DHCP_IPV4: WorkflowEffect.CONFIGURE_NETWORK,
        WorkflowOperation.VERIFY_VPCS_IPV4: WorkflowEffect.OBSERVE_GUEST_STATE,
        WorkflowOperation.PERSIST_VPCS_CONFIGURATION: WorkflowEffect.PERSIST_NETWORK,
    }
)


class WorkflowParameterDefinition(_StrictFrozenModel):
    name: StrictStr = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_]*$")
    value_type: WorkflowParameterType
    required: bool = True
    minimum: StrictInt | None = None
    maximum: StrictInt | None = None
    format: StrictStr | None = Field(default=None, max_length=32)
    description: StrictStr = Field(min_length=1, max_length=240)

    @model_validator(mode="after")
    def validate_bounds(self) -> WorkflowParameterDefinition:
        expected_format = (
            "ipv4"
            if self.value_type in {
                WorkflowParameterType.IPV4_ADDRESS,
                WorkflowParameterType.IPV4_GATEWAY,
            }
            else "ipv4-network"
            if self.value_type is WorkflowParameterType.IPV4_NETWORK
            else "ios-interface"
            if self.value_type is WorkflowParameterType.IOS_INTERFACE_NAME
            else None
        )
        if self.format != expected_format:
            raise ValueError("parameter format does not match its registered value type")
        if self.minimum is not None and self.maximum is not None:
            if self.minimum > self.maximum:
                raise ValueError("parameter minimum must not exceed maximum")
        numeric_bounds = {
            WorkflowParameterType.PREFIX_LENGTH: (1, 32),
            WorkflowParameterType.OSPF_PROCESS_ID: (1, 65535),
            WorkflowParameterType.OSPF_AREA_ID: (0, 4294967295),
        }
        if self.value_type in numeric_bounds:
            minimum, maximum = numeric_bounds[self.value_type]
            if (
                self.minimum is None
                or self.maximum is None
                or self.minimum < minimum
                or self.maximum > maximum
            ):
                raise ValueError("numeric parameter bounds are outside the registered range")
        elif self.minimum is not None or self.maximum is not None:
            raise ValueError("numeric bounds are only valid for numeric parameter types")
        return self


class WorkflowStepDefinition(_StrictFrozenModel):
    operation_id: WorkflowOperation
    effect: WorkflowEffect

    @model_validator(mode="after")
    def validate_semantic_effect(self) -> WorkflowStepDefinition:
        if _OPERATION_EFFECTS[self.operation_id] is not self.effect:
            raise ValueError("operation_id and effect do not match the registered semantic operation")
        return self

    @property
    def mutating(self) -> bool:
        return self.effect is not WorkflowEffect.OBSERVE_GUEST_STATE


class WorkflowDefinition(_StrictFrozenModel):
    workflow_id: StrictStr = Field(
        min_length=1,
        max_length=160,
        pattern=r"^gns3\.guest\.[a-z0-9_.-]+$",
    )
    version: StrictStr = Field(pattern=r"^[1-9][0-9]*\.[0-9]+\.[0-9]+$")
    platform: WorkflowPlatform
    transport: WorkflowTransport
    title: StrictStr = Field(min_length=1, max_length=120)
    summary: StrictStr = Field(min_length=1, max_length=400)
    parameter_model: WorkflowParameterModelId
    parameters: tuple[WorkflowParameterDefinition, ...] = ()
    prerequisites: tuple[WorkflowPrerequisite, ...]
    steps: tuple[WorkflowStepDefinition, ...]
    source_prompts: tuple[WorkflowPromptSource, ...]
    limitations: tuple[StrictStr, ...]
    execution_state: WorkflowExecutionState = WorkflowExecutionState.CATALOG_ONLY

    @model_validator(mode="after")
    def validate_definition(self) -> WorkflowDefinition:
        parameter_names = [parameter.name for parameter in self.parameters]
        if len(parameter_names) != len(set(parameter_names)):
            raise ValueError("workflow parameter names must be unique")
        declared_fields = tuple(
            (parameter.name, parameter.value_type) for parameter in self.parameters
        )
        if declared_fields != _PARAMETER_MODEL_FIELDS[self.parameter_model]:
            raise ValueError("workflow parameter declarations do not match the registered parameter model")
        if any(not parameter.required for parameter in self.parameters):
            raise ValueError("optional parameters require a dedicated registered validation model")
        operations = [step.operation_id for step in self.steps]
        if not operations:
            raise ValueError("workflow must declare at least one semantic operation")
        if not self.prerequisites or not self.source_prompts or not self.limitations:
            raise ValueError("workflow prerequisites, source prompts, and limitations must be explicit")
        # A read-only verification operation may intentionally appear before and
        # after a conditional mutation in the ordered workflow.
        executable_workflow_ids = {
            IOS_MANAGEMENT_IPV4_WORKFLOW_ID,
            IOS_STATIC_IPV4_ROUTE_WORKFLOW_ID,
            IOS_INTERFACE_IPV4_WORKFLOW_ID,
            IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID,
            IOS_OSPF_INTERFACE_WORKFLOW_ID,
            ROUTEROS_MANAGEMENT_IPV4_WORKFLOW_ID,
            ALPINE_MANAGEMENT_IPV4_WORKFLOW_ID,
            ALPINE_SSH_SERVICE_WORKFLOW_ID,
            VPCS_STATIC_IPV4_WORKFLOW_ID,
            VPCS_DHCP_IPV4_WORKFLOW_ID,
        }
        if (
            self.execution_state is WorkflowExecutionState.EXECUTABLE
            and self.workflow_id not in executable_workflow_ids
        ):
            raise ValueError("only a workflow with an implemented server-owned runner can be executable")
        return self

    @property
    def requires_mutation_confirmation(self) -> bool:
        return any(step.mutating for step in self.steps)


class WorkflowPlatformProfile(_StrictFrozenModel):
    platform: WorkflowPlatform
    display_name: StrictStr = Field(min_length=1, max_length=100)
    version_scope: StrictStr = Field(min_length=1, max_length=160)
    notes: tuple[StrictStr, ...]
    workflow_ids: tuple[StrictStr, ...]


class _StrictWorkflowParameters(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
        hide_input_in_errors=True,
    )


class EmptyWorkflowParameters(_StrictWorkflowParameters):
    """Parameter set for workflows that require no caller-controlled values."""


class ManagementIPv4Parameters(_StrictWorkflowParameters):
    ipv4_address: StrictStr = Field(
        min_length=7,
        max_length=15,
        json_schema_extra={"format": "ipv4"},
    )
    prefix_length: StrictInt = Field(ge=1, le=32)

    @field_validator("ipv4_address")
    @classmethod
    def validate_canonical_ipv4(cls, value: str) -> str:
        try:
            parsed = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("ipv4_address must be a valid IPv4 address") from exc
        if str(parsed) != value:
            raise ValueError("ipv4_address must use canonical dotted-decimal notation")
        return value


class VPCSStaticIPv4Parameters(_StrictWorkflowParameters):
    ipv4_address: StrictStr = Field(
        min_length=7,
        max_length=15,
        json_schema_extra={"format": "ipv4"},
    )
    prefix_length: StrictInt = Field(ge=1, le=30)
    gateway_ipv4: StrictStr = Field(
        min_length=7,
        max_length=15,
        json_schema_extra={"format": "ipv4"},
    )

    @field_validator("ipv4_address", "gateway_ipv4")
    @classmethod
    def validate_canonical_ipv4(cls, value: str) -> str:
        try:
            parsed = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("VPCS addresses must be valid IPv4") from exc
        if str(parsed) != value:
            raise ValueError("VPCS addresses must use canonical dotted-decimal notation")
        if (
            parsed.is_unspecified
            or parsed.is_multicast
            or parsed.is_loopback
            or parsed.is_link_local
            or parsed.is_reserved
        ):
            raise ValueError("VPCS addresses must be unicast lab addresses")
        return value

    @model_validator(mode="after")
    def validate_same_subnet(self) -> "VPCSStaticIPv4Parameters":
        address = ipaddress.IPv4Address(self.ipv4_address)
        gateway = ipaddress.IPv4Address(self.gateway_ipv4)
        network = ipaddress.IPv4Network(f"{address}/{self.prefix_length}", strict=False)
        if address in {network.network_address, network.broadcast_address}:
            raise ValueError("ipv4_address must be a usable host address")
        if gateway in {network.network_address, network.broadcast_address}:
            raise ValueError("gateway_ipv4 must be a usable subnet host")
        if gateway not in network or gateway == address:
            raise ValueError("gateway_ipv4 must be a distinct host in the same subnet")
        return self


class IOSStaticIPv4RouteParameters(_StrictWorkflowParameters):
    destination_network: StrictStr = Field(
        min_length=7,
        max_length=15,
        json_schema_extra={"format": "ipv4-network"},
    )
    prefix_length: StrictInt = Field(ge=1, le=32)
    next_hop_ipv4: StrictStr = Field(
        min_length=7,
        max_length=15,
        json_schema_extra={"format": "ipv4"},
    )

    @field_validator("destination_network")
    @classmethod
    def validate_network_base(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("destination_network must be a canonical IPv4 network address") from exc
        if str(address) != value:
            raise ValueError("destination_network must use canonical dotted-decimal notation")
        return value

    @field_validator("next_hop_ipv4")
    @classmethod
    def validate_next_hop(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("next_hop_ipv4 must be a valid IPv4 address") from exc
        if str(address) != value:
            raise ValueError("next_hop_ipv4 must use canonical dotted-decimal notation")
        if (
            address.is_unspecified
            or address.is_multicast
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
        ):
            raise ValueError("next_hop_ipv4 must be a unicast lab address")
        return value

    @model_validator(mode="after")
    def validate_network_and_next_hop(self) -> IOSStaticIPv4RouteParameters:
        try:
            network = ipaddress.IPv4Network(
                f"{self.destination_network}/{self.prefix_length}", strict=True
            )
        except ValueError as exc:
            raise ValueError(
                "destination_network must be aligned to prefix_length 1 through 32"
            ) from exc
        if ipaddress.IPv4Address(self.next_hop_ipv4) in network:
            raise ValueError("next_hop_ipv4 cannot be inside the destination network")
        return self


class IOSInterfaceIPv4Parameters(_StrictWorkflowParameters):
    interface_name: StrictStr = Field(
        min_length=5,
        max_length=48,
        json_schema_extra={"format": "ios-interface"},
    )
    ipv4_address: StrictStr = Field(
        min_length=7,
        max_length=15,
        json_schema_extra={"format": "ipv4"},
    )
    prefix_length: StrictInt = Field(ge=1, le=30)

    @field_validator("interface_name")
    @classmethod
    def validate_interface_name(cls, value: str) -> str:
        if re.fullmatch(
            r"(?:GigabitEthernet|FastEthernet|Ethernet|TenGigabitEthernet)"
            r"\d+(?:/\d+){0,2}",
            value,
            flags=re.IGNORECASE,
        ) is None:
            raise ValueError("interface_name must be a supported physical IOS interface name")
        if value.casefold() == "gigabitethernet0/0":
            raise ValueError("the management interface is configured by its dedicated workflow")
        return value

    @field_validator("ipv4_address")
    @classmethod
    def validate_ipv4_address(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("ipv4_address must be a canonical IPv4 address") from exc
        if str(address) != value:
            raise ValueError("ipv4_address must use canonical dotted-decimal notation")
        if (
            address.is_unspecified
            or address.is_multicast
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
        ):
            raise ValueError("ipv4_address must be a unicast lab address")
        return value

    @model_validator(mode="after")
    def validate_interface_network(self) -> IOSInterfaceIPv4Parameters:
        address = ipaddress.IPv4Address(self.ipv4_address)
        network = ipaddress.IPv4Network(f"{address}/{self.prefix_length}", strict=False)
        if address == network.network_address or address == network.broadcast_address:
            raise ValueError("ipv4_address must be a usable host address for the requested prefix")
        return self


class IOSInterfaceAdminStateParameters(_StrictWorkflowParameters):
    interface_name: StrictStr = Field(
        min_length=5,
        max_length=48,
        json_schema_extra={"format": "ios-interface"},
    )
    expected_ipv4_address: StrictStr = Field(
        min_length=7,
        max_length=15,
        json_schema_extra={"format": "ipv4"},
    )
    prefix_length: StrictInt = Field(ge=30, le=30)
    desired_admin_state: StrictStr = Field(min_length=2, max_length=3)

    @field_validator("interface_name")
    @classmethod
    def validate_data_interface_name(cls, value: str) -> str:
        if re.fullmatch(
            r"(?:GigabitEthernet|FastEthernet|Ethernet|TenGigabitEthernet)"
            r"\d+(?:/\d+){0,2}",
            value,
            flags=re.IGNORECASE,
        ) is None:
            raise ValueError("interface_name must be a supported physical IOS interface name")
        if value.casefold() == "gigabitethernet0/0":
            raise ValueError("the management interface cannot be changed by this workflow")
        return value

    @field_validator("expected_ipv4_address")
    @classmethod
    def validate_expected_ipv4_address(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("expected_ipv4_address must be a canonical IPv4 address") from exc
        if str(address) != value:
            raise ValueError("expected_ipv4_address must use canonical dotted-decimal notation")
        if (
            address.is_unspecified
            or address.is_multicast
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
        ):
            raise ValueError("expected_ipv4_address must be a unicast lab address")
        network = ipaddress.IPv4Network(f"{address}/30", strict=False)
        if address == network.network_address or address == network.broadcast_address:
            raise ValueError("expected_ipv4_address must be a usable /30 host address")
        return value

    @field_validator("desired_admin_state")
    @classmethod
    def validate_desired_admin_state(cls, value: str) -> str:
        if value not in {"up", "down"}:
            raise ValueError("desired_admin_state must be exactly 'up' or 'down'")
        return value


class IOSOSPFInterfaceParameters(_StrictWorkflowParameters):
    process_id: StrictInt = Field(ge=1, le=65535)
    area_id: StrictInt = Field(ge=0, le=4294967295)
    router_id: StrictStr = Field(
        min_length=7,
        max_length=15,
        json_schema_extra={"format": "ipv4"},
    )
    interface_name: StrictStr = Field(
        min_length=5,
        max_length=48,
        json_schema_extra={"format": "ios-interface"},
    )
    expected_ipv4_address: StrictStr = Field(
        min_length=7,
        max_length=15,
        json_schema_extra={"format": "ipv4"},
    )
    prefix_length: StrictInt = Field(ge=30, le=30)

    @field_validator("router_id", "expected_ipv4_address")
    @classmethod
    def validate_canonical_unicast_ipv4(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("IPv4 values must use canonical dotted-decimal notation") from exc
        if str(address) != value:
            raise ValueError("IPv4 values must use canonical dotted-decimal notation")
        if (
            address.is_unspecified
            or address.is_multicast
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
            or int(address) == 0xFFFFFFFF
        ):
            raise ValueError("IPv4 values must be unicast lab addresses")
        return value

    @field_validator("interface_name")
    @classmethod
    def validate_data_interface(cls, value: str) -> str:
        if re.fullmatch(
            r"(?:GigabitEthernet|FastEthernet|Ethernet|TenGigabitEthernet)"
            r"\d+(?:/\d+){0,2}",
            value,
            flags=re.IGNORECASE,
        ) is None:
            raise ValueError("interface_name must be a supported physical IOS interface name")
        if value.casefold() == "gigabitethernet0/0":
            raise ValueError("the management interface cannot be used for transit OSPF")
        return value

    @model_validator(mode="after")
    def validate_expected_host(self) -> IOSOSPFInterfaceParameters:
        address = ipaddress.IPv4Address(self.expected_ipv4_address)
        network = ipaddress.IPv4Network(f"{address}/30", strict=False)
        if address == network.network_address or address == network.broadcast_address:
            raise ValueError("expected_ipv4_address must be a usable /30 host address")
        return self


_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


class CiscoIOSSSHParameters(_StrictWorkflowParameters):
    hostname: StrictStr = Field(min_length=1, max_length=63)
    domain_name: StrictStr = Field(min_length=1, max_length=253)

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value: str) -> str:
        if not _HOST_LABEL.fullmatch(value):
            raise ValueError("hostname must be one ASCII DNS label without punctuation")
        return value

    @field_validator("domain_name")
    @classmethod
    def validate_domain_name(cls, value: str) -> str:
        labels = value.rstrip(".").split(".")
        if value != value.rstrip(".") or len(labels) < 2 or any(
            len(label) > 63 or not _HOST_LABEL.fullmatch(label) for label in labels
        ):
            raise ValueError("domain_name must be a fully qualified ASCII DNS name")
        return value


_PARAMETER_MODELS: Mapping[WorkflowParameterModelId, Type[_StrictWorkflowParameters]] = (
    MappingProxyType(
        {
            WorkflowParameterModelId.EMPTY: EmptyWorkflowParameters,
            WorkflowParameterModelId.MANAGEMENT_IPV4: ManagementIPv4Parameters,
            WorkflowParameterModelId.IOS_STATIC_IPV4_ROUTE: IOSStaticIPv4RouteParameters,
            WorkflowParameterModelId.IOS_INTERFACE_IPV4: IOSInterfaceIPv4Parameters,
            WorkflowParameterModelId.IOS_INTERFACE_ADMIN_STATE: IOSInterfaceAdminStateParameters,
            WorkflowParameterModelId.IOS_OSPF_INTERFACE: IOSOSPFInterfaceParameters,
            WorkflowParameterModelId.CISCO_IOS_SSH: CiscoIOSSSHParameters,
            WorkflowParameterModelId.VPCS_STATIC_IPV4: VPCSStaticIPv4Parameters,
        }
    )
)

WorkflowParameterInput = Union[
    EmptyWorkflowParameters,
    ManagementIPv4Parameters,
    IOSStaticIPv4RouteParameters,
    IOSInterfaceIPv4Parameters,
    IOSInterfaceAdminStateParameters,
    IOSOSPFInterfaceParameters,
    CiscoIOSSSHParameters,
    VPCSStaticIPv4Parameters,
]
_WORKFLOW_PARAMETER_INPUT_ADAPTER = TypeAdapter(WorkflowParameterInput)


class _WorkflowAttestationModel(_StrictWorkflowParameters):
    """Bounded base for caller attestations with exact workflow-specific models."""

    guest_release: StrictStr = Field(
        min_length=1,
        max_length=80,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._/+() -]{0,79}$",
    )

    @field_validator("guest_release")
    @classmethod
    def validate_guest_release(cls, value: str) -> str:
        if value != value.strip() or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/+() -]{0,79}", value) is None:
            raise ValueError("guest_release must match the bounded registered release format")
        return value


class IOSManagementIPv4Attestation(_WorkflowAttestationModel):
    platform_variant: Literal["cisco_ios"]
    management_interface: Literal["GigabitEthernet0/0"]


class RouterOSManagementIPv4Attestation(_WorkflowAttestationModel):
    platform_variant: Literal["mikrotik_routeros"]
    management_interface: Literal["ether1"]


class AlpineManagementIPv4Attestation(_WorkflowAttestationModel):
    platform_variant: Literal["linux_alpine_openrc"]
    management_interface: Literal["eth0"]


class IOSWorkflowAttestation(_WorkflowAttestationModel):
    platform_variant: Literal["cisco_ios"]


class AlpineSSHWorkflowAttestation(_WorkflowAttestationModel):
    platform_variant: Literal["linux_alpine_openrc"]
    package_repository_reachable: Literal[True]
    ssh_account_provisioned: Literal[True]


class VPCSWorkflowAttestation(_WorkflowAttestationModel):
    platform_variant: Literal["vpcs"]


WorkflowPrerequisiteAttestationInput = Union[
    IOSManagementIPv4Attestation,
    RouterOSManagementIPv4Attestation,
    AlpineManagementIPv4Attestation,
    IOSWorkflowAttestation,
    AlpineSSHWorkflowAttestation,
    VPCSWorkflowAttestation,
]
_WORKFLOW_ATTESTATION_INPUT_ADAPTER = TypeAdapter(WorkflowPrerequisiteAttestationInput)


def normalize_workflow_parameters(value: object) -> dict[str, Any] | None:
    """Normalize only a registered workflow parameter shape; preserve unset fields."""
    if value is None:
        return None
    try:
        parsed = _WORKFLOW_PARAMETER_INPUT_ADAPTER.validate_python(value, strict=True)
    except ValidationError:
        raise ValueError("workflow parameters do not match a registered schema") from None
    return parsed.model_dump(mode="json", exclude_unset=True)


def normalize_workflow_attestations(value: object) -> dict[str, Any]:
    """Normalize one registered attestation shape without treating it as observed evidence."""
    try:
        parsed = _WORKFLOW_ATTESTATION_INPUT_ADAPTER.validate_python(value, strict=True)
    except ValidationError:
        raise ValueError("workflow attestations do not match a registered schema") from None
    return parsed.model_dump(mode="json", exclude_unset=True)


def _step(operation_id: WorkflowOperation) -> WorkflowStepDefinition:
    return WorkflowStepDefinition(
        operation_id=operation_id,
        effect=_OPERATION_EFFECTS[operation_id],
    )


_IPV4_PARAMETERS = (
    WorkflowParameterDefinition(
        name="ipv4_address",
        value_type=WorkflowParameterType.IPV4_ADDRESS,
        format="ipv4",
        description="IPv4 address for the management interface.",
    ),
    WorkflowParameterDefinition(
        name="prefix_length",
        value_type=WorkflowParameterType.PREFIX_LENGTH,
        minimum=1,
        maximum=32,
        description="IPv4 subnet prefix length.",
    ),
)

_VPCS_STATIC_IPV4_PARAMETERS = (
    WorkflowParameterDefinition(
        name="ipv4_address",
        value_type=WorkflowParameterType.IPV4_ADDRESS,
        format="ipv4",
        description="Canonical unicast IPv4 address for the VPCS host.",
    ),
    WorkflowParameterDefinition(
        name="prefix_length",
        value_type=WorkflowParameterType.PREFIX_LENGTH,
        minimum=1,
        maximum=30,
        description="VPCS IPv4 subnet prefix; /31 and /32 are unsupported by the audited command.",
    ),
    WorkflowParameterDefinition(
        name="gateway_ipv4",
        value_type=WorkflowParameterType.IPV4_GATEWAY,
        format="ipv4",
        description="Distinct, canonical unicast gateway in the same subnet as the VPCS host.",
    ),
)

_IOS_STATIC_ROUTE_PARAMETERS = (
    WorkflowParameterDefinition(
        name="destination_network",
        value_type=WorkflowParameterType.IPV4_NETWORK,
        format="ipv4-network",
        description="Canonical network address; default routes are not supported.",
    ),
    WorkflowParameterDefinition(
        name="prefix_length",
        value_type=WorkflowParameterType.PREFIX_LENGTH,
        minimum=1,
        maximum=32,
        description="Destination IPv4 prefix length from 1 through 32.",
    ),
    WorkflowParameterDefinition(
        name="next_hop_ipv4",
        value_type=WorkflowParameterType.IPV4_ADDRESS,
        format="ipv4",
        description="One directly connected unicast IPv4 next hop.",
    ),
)

_IOS_INTERFACE_IPV4_PARAMETERS = (
    WorkflowParameterDefinition(
        name="interface_name",
        value_type=WorkflowParameterType.IOS_INTERFACE_NAME,
        format="ios-interface",
        description=(
            "Exact physical interface name observed in both the GNS3 node port inventory "
            "and the IOS guest."
        ),
    ),
    WorkflowParameterDefinition(
        name="ipv4_address",
        value_type=WorkflowParameterType.IPV4_ADDRESS,
        format="ipv4",
        description="Canonical unicast IPv4 host address for this data interface.",
    ),
    WorkflowParameterDefinition(
        name="prefix_length",
        value_type=WorkflowParameterType.PREFIX_LENGTH,
        minimum=1,
        maximum=30,
        description="IPv4 prefix length from 1 through 30; /31 and /32 are not enabled by this runner.",
    ),
)

_IOS_INTERFACE_ADMIN_STATE_PARAMETERS = (
    WorkflowParameterDefinition(
        name="interface_name",
        value_type=WorkflowParameterType.IOS_INTERFACE_NAME,
        format="ios-interface",
        description="Exact physical interface name observed in GNS3 and the IOS guest.",
    ),
    WorkflowParameterDefinition(
        name="expected_ipv4_address",
        value_type=WorkflowParameterType.IPV4_ADDRESS,
        format="ipv4",
        description="Expected transit /30 host address already configured on the selected interface.",
    ),
    WorkflowParameterDefinition(
        name="prefix_length",
        value_type=WorkflowParameterType.PREFIX_LENGTH,
        minimum=30,
        maximum=30,
        description="Transit link prefix; this workflow requires /30 to bind to the generated link plan.",
    ),
    WorkflowParameterDefinition(
        name="desired_admin_state",
        value_type=WorkflowParameterType.INTERFACE_ADMIN_STATE,
        description="Desired administrative state: exactly 'up' or 'down'.",
    ),
)

_IOS_OSPF_INTERFACE_PARAMETERS = (
    WorkflowParameterDefinition(
        name="process_id",
        value_type=WorkflowParameterType.OSPF_PROCESS_ID,
        minimum=1,
        maximum=65535,
        description="Local IOS OSPFv2 process ID from 1 through 65535.",
    ),
    WorkflowParameterDefinition(
        name="area_id",
        value_type=WorkflowParameterType.OSPF_AREA_ID,
        minimum=0,
        maximum=4294967295,
        description="Decimal OSPF area ID from 0 through 4294967295.",
    ),
    WorkflowParameterDefinition(
        name="router_id",
        value_type=WorkflowParameterType.IPV4_ADDRESS,
        format="ipv4",
        description="Unique planned IPv4-format OSPF router ID; this is not a configured interface address.",
    ),
    WorkflowParameterDefinition(
        name="interface_name",
        value_type=WorkflowParameterType.IOS_INTERFACE_NAME,
        format="ios-interface",
        description="Exact physical interface name observed in GNS3 and the IOS guest.",
    ),
    WorkflowParameterDefinition(
        name="expected_ipv4_address",
        value_type=WorkflowParameterType.IPV4_ADDRESS,
        format="ipv4",
        description="Expected transit /30 host address already configured on the exact interface.",
    ),
    WorkflowParameterDefinition(
        name="prefix_length",
        value_type=WorkflowParameterType.PREFIX_LENGTH,
        minimum=30,
        maximum=30,
        description="Transit link prefix; this runner accepts /30 only.",
    ),
)

_EMPTY_PARAMETERS: tuple[WorkflowParameterDefinition, ...] = ()

WORKFLOW_DEFINITIONS: tuple[WorkflowDefinition, ...] = (
    WorkflowDefinition(
        workflow_id=VPCS_STATIC_IPV4_WORKFLOW_ID,
        version="1.0.0",
        platform=WorkflowPlatform.VPCS,
        transport=WorkflowTransport.CONSOLE,
        title="Configure and persist one VPCS IPv4 host",
        summary=(
            "Preview, confirm, configure, verify, and save one static IPv4 address and same-subnet gateway "
            "on a running GNS3 VPCS node."
        ),
        parameter_model=WorkflowParameterModelId.VPCS_STATIC_IPV4,
        parameters=_VPCS_STATIC_IPV4_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.CONFIGURE_VPCS_IPV4),
            _step(WorkflowOperation.VERIFY_VPCS_IPV4),
            _step(WorkflowOperation.PERSIST_VPCS_CONFIGURATION),
            _step(WorkflowOperation.VERIFY_VPCS_IPV4),
        ),
        source_prompts=(WorkflowPromptSource.NODE_SETUP, WorkflowPromptSource.LAB_SETUP),
        limitations=(
            "Only source-audited VPCS releases 0.6.1, 0.6.2, and 0.8.1 through 0.8.5 are executable.",
            (
                "The runner configures one IPv4 host, prefix 1 through 30, and a distinct same-subnet gateway; "
                "it does not configure DNS, DHCP, IPv6, or multiple VPC instances."
            ),
            (
                "The workflow saves startup.vpc and checks the guest save success marker plus runtime read-back; "
                "it does not restart the node to prove persistence or test reachability."
            ),
            (
                "Saving startup.vpc replaces any existing VPCS startup script; custom script commands "
                "are not read or merged."
            ),
            (
                "An exact existing IPv4 assignment skips the IP command and saves current state; "
                "a different non-empty assignment is never overwritten."
            ),
        ),
        execution_state=WorkflowExecutionState.EXECUTABLE,
    ),
    WorkflowDefinition(
        workflow_id=VPCS_DHCP_IPV4_WORKFLOW_ID,
        version="1.0.0",
        platform=WorkflowPlatform.VPCS,
        transport=WorkflowTransport.CONSOLE,
        title="Configure and persist one VPCS IPv4 host via DHCP",
        summary=(
            "Preview, confirm, acquire one DHCP-provided IPv4 configuration, verify it, and save it "
            "on a running GNS3 VPCS node."
        ),
        parameter_model=WorkflowParameterModelId.EMPTY,
        parameters=_EMPTY_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.CONFIGURE_VPCS_DHCP_IPV4),
            _step(WorkflowOperation.VERIFY_VPCS_IPV4),
            _step(WorkflowOperation.PERSIST_VPCS_CONFIGURATION),
            _step(WorkflowOperation.VERIFY_VPCS_IPV4),
        ),
        source_prompts=(WorkflowPromptSource.NODE_SETUP, WorkflowPromptSource.LAB_SETUP),
        limitations=(
            "Only source-audited VPCS releases 0.6.1, 0.6.2, and 0.8.1 through 0.8.5 are executable.",
            (
                "The runner requests one IPv4 configuration from the connected DHCP domain; it does not "
                "configure the DHCP server, pool, relay, DNS policy, or IPv6."
            ),
            (
                "The workflow saves startup.vpc and verifies the DHCP server, lease, and runtime address; "
                "it does not restart the node or test reachability."
            ),
            (
                "Saving startup.vpc replaces any existing VPCS startup script; custom script commands "
                "are not read or merged."
            ),
            (
                "An existing valid DHCP lease skips the DHCP command; a different non-empty IPv4 state "
                "is never overwritten."
            ),
        ),
        execution_state=WorkflowExecutionState.EXECUTABLE,
    ),
    WorkflowDefinition(
        workflow_id=IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID,
        version="1.0.0",
        platform=WorkflowPlatform.CISCO_IOS,
        transport=WorkflowTransport.CONSOLE,
        title="Set one Cisco IOS data interface administrative state",
        summary=(
            "Preview, confirm, and verify the administrative state of one exact mapped data interface "
            "without changing its IPv4 or routing configuration."
        ),
        parameter_model=WorkflowParameterModelId.IOS_INTERFACE_ADMIN_STATE,
        parameters=_IOS_INTERFACE_ADMIN_STATE_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
            WorkflowPrerequisite.GNS3_GUEST_INTERFACE_MATCHED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.VERIFY_INTERFACE_ADMIN_STATE),
            _step(WorkflowOperation.CONFIGURE_INTERFACE_ADMIN_STATE),
            _step(WorkflowOperation.VERIFY_INTERFACE_ADMIN_STATE),
        ),
        source_prompts=(WorkflowPromptSource.LAB_SETUP,),
        limitations=(
            "Only IOS 15.x on supported GNS3 node types with exact release/template/port evidence is eligible.",
            (
                "The interface must be one exact GNS3 Ethernet and guest interface with the planned "
                "transit IPv4 /30; GigabitEthernet0/0 is excluded as the management interface."
            ),
            "The only mutation is `shutdown` or `no shutdown` on that exact interface.",
            (
                "Administrative state and line protocol are reported separately; setting the interface up "
                "does not prove link, neighbor, or end-to-end reachability."
            ),
            "The runner changes running configuration only and never saves startup configuration.",
        ),
        execution_state=WorkflowExecutionState.EXECUTABLE,
    ),
    WorkflowDefinition(
        workflow_id=IOS_OSPF_INTERFACE_WORKFLOW_ID,
        version="1.0.0",
        platform=WorkflowPlatform.CISCO_IOS,
        transport=WorkflowTransport.CONSOLE,
        title="Configure OSPF on one Cisco IOS interface",
        summary=(
            "Preview, confirm, and verify one interface-level OSPFv2 assignment against "
            "an exact planned router ID and transit address."
        ),
        parameter_model=WorkflowParameterModelId.IOS_OSPF_INTERFACE,
        parameters=_IOS_OSPF_INTERFACE_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
            WorkflowPrerequisite.GNS3_GUEST_INTERFACE_MATCHED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.VERIFY_OSPF_INTERFACE),
            _step(WorkflowOperation.CONFIGURE_OSPF_INTERFACE),
            _step(WorkflowOperation.VERIFY_OSPF_INTERFACE),
        ),
        source_prompts=(WorkflowPromptSource.LAB_SETUP,),
        limitations=(
            (
                "Only IOS 15.x with an exact observed release, template UUID, node type, "
                "GNS3 Ethernet port, and guest interface is eligible."
            ),
            "The runner requires the planned /30 address already to be configured on the exact interface.",
            "Only one interface-level `ip ospf <process-id> area <decimal-area-id>` assignment is managed per call.",
            (
                "Existing OSPF configuration must contain one matching explicit router ID and "
                "compatible interface assignments; the active process ID/router ID is read back "
                "before extending it. Network statements, unknown directives, other processes, "
                "or ID conflicts block."
            ),
            (
                "The runner does not enable the interface, reset OSPF, configure routing policy, "
                "or save startup configuration; neighbor state is evidence only."
            ),
        ),
        execution_state=WorkflowExecutionState.EXECUTABLE,
    ),
    WorkflowDefinition(
        workflow_id=IOS_INTERFACE_IPV4_WORKFLOW_ID,
        version="1.0.0",
        platform=WorkflowPlatform.CISCO_IOS,
        transport=WorkflowTransport.CONSOLE,
        title="Configure one Cisco IOS routed interface IPv4 address",
        summary=(
            "Preview, confirm, and verify one primary IPv4 assignment on an exact GNS3/guest "
            "physical Ethernet interface."
        ),
        parameter_model=WorkflowParameterModelId.IOS_INTERFACE_IPV4,
        parameters=_IOS_INTERFACE_IPV4_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
            WorkflowPrerequisite.GNS3_GUEST_INTERFACE_MATCHED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.VERIFY_INTERFACE_IPV4),
            _step(WorkflowOperation.CONFIGURE_INTERFACE_IPV4),
            _step(WorkflowOperation.VERIFY_INTERFACE_IPV4),
        ),
        source_prompts=(WorkflowPromptSource.LAB_SETUP,),
        limitations=(
            "Only positively identified Cisco IOS 15.x releases on supported GNS3 node types are eligible.",
            (
                "The interface name must match exactly one GNS3 Ethernet port and one IOS "
                "show-ip-interface-brief row; GigabitEthernet0/0 stays with the management workflow."
            ),
            (
                "The runner adds one primary IPv4 address to an unaddressed interface; an existing "
                "different, secondary, dynamic, or overlapping interface assignment blocks."
            ),
            (
                "Only prefixes 1 through 30 are accepted. The runner does not enable interfaces, "
                "configure OSPF, change routes, delete addresses, or save startup configuration."
            ),
            "Unknown command output or incomplete GNS3 port/configuration inventory fails closed.",
        ),
        execution_state=WorkflowExecutionState.EXECUTABLE,
    ),
    WorkflowDefinition(
        workflow_id=IOS_STATIC_IPV4_ROUTE_WORKFLOW_ID,
        version="1.0.0",
        platform=WorkflowPlatform.CISCO_IOS,
        transport=WorkflowTransport.CONSOLE,
        title="Configure one Cisco IOS static IPv4 route",
        summary="Preview, confirm, and verify one non-default IOS static route with one directly connected next hop.",
        parameter_model=WorkflowParameterModelId.IOS_STATIC_IPV4_ROUTE,
        parameters=_IOS_STATIC_ROUTE_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.VERIFY_STATIC_IPV4_ROUTE),
            _step(WorkflowOperation.CONFIGURE_STATIC_IPV4_ROUTE),
            _step(WorkflowOperation.VERIFY_STATIC_IPV4_ROUTE),
        ),
        source_prompts=(WorkflowPromptSource.LAB_SETUP,),
        limitations=(
            "Only Cisco IOS 15.x releases positively identified by show version are supported initially.",
            (
                "The runner adds one global IPv4 route with one next hop; default routes, VRFs, "
                "distance, tracking, ECMP, and route removal are out of scope."
            ),
            "The next hop must be reachable through an observed connected route before configuration.",
            (
                "An exact existing route is already_satisfied only when its active route-table "
                "read-back matches; same-prefix alternatives block changes."
            ),
            "The workflow changes running configuration only and never saves startup configuration.",
        ),
        execution_state=WorkflowExecutionState.EXECUTABLE,
    ),
    WorkflowDefinition(
        workflow_id=IOS_MANAGEMENT_IPV4_WORKFLOW_ID,
        version="1.0.0",
        platform=WorkflowPlatform.CISCO_IOS,
        transport=WorkflowTransport.CONSOLE,
        title="Configure Cisco IOS management IPv4",
        summary="Configure and inspect one explicitly confirmed management IPv4 address on the IOS management interface.",
        parameter_model=WorkflowParameterModelId.MANAGEMENT_IPV4,
        parameters=_IPV4_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
            WorkflowPrerequisite.MANAGEMENT_INTERFACE_CONFIRMED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.CONFIGURE_MANAGEMENT_IPV4),
            _step(WorkflowOperation.VERIFY_MANAGEMENT_IPV4),
        ),
        source_prompts=(WorkflowPromptSource.NODE_SETUP,),
        limitations=(
            "The prompt assumes GigabitEthernet0/0; interface-to-guest mapping must be confirmed.",
            "No default gateway or route is configured by this workflow.",
            "The runner requires a normal privileged prompt and verifies the exact interface/address row after configuration.",
            "Platform release compatibility and interface mapping are caller attestations, not independently observed facts.",
            "The workflow changes running configuration only and does not save it to startup configuration.",
        ),
        execution_state=WorkflowExecutionState.EXECUTABLE,
    ),
    WorkflowDefinition(
        workflow_id=ALPINE_MANAGEMENT_IPV4_WORKFLOW_ID,
        version="1.0.0",
        platform=WorkflowPlatform.LINUX_ALPINE_OPENRC,
        transport=WorkflowTransport.CONSOLE,
        title="Configure Alpine management IPv4",
        summary="Configure and inspect one static IPv4 address on a narrowly supported Alpine/OpenRC eth0 baseline.",
        parameter_model=WorkflowParameterModelId.MANAGEMENT_IPV4,
        parameters=_IPV4_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
            WorkflowPrerequisite.PRIVILEGED_GUEST_ACCESS,
            WorkflowPrerequisite.MANAGEMENT_INTERFACE_CONFIRMED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.CONFIGURE_MANAGEMENT_IPV4),
            _step(WorkflowOperation.PERSIST_NETWORK_CONFIGURATION),
            _step(WorkflowOperation.RESTART_NETWORKING),
            _step(WorkflowOperation.VERIFY_MANAGEMENT_IPV4),
        ),
        source_prompts=(WorkflowPromptSource.NODE_SETUP,),
        limitations=(
            "The runner requires exact Alpine release attestation, root, eth0, ifupdown-ng, setup-interfaces, and the networking OpenRC service.",
            "Only a canonical loopback plus eth0 DHCP interfaces file or the exact desired static configuration is supported; custom stanzas, other interfaces, gateways, and alternative network managers block execution.",
            "Applying the workflow persistently replaces /etc/network/interfaces and restarts networking after an exact preview and confirmation.",
            "No default gateway or route is configured by this workflow.",
            "The read-back verifies the persistent file, boot runlevel membership, and eth0 IPv4 address; it does not prove link reachability.",
        ),
        execution_state=WorkflowExecutionState.EXECUTABLE,
    ),
    WorkflowDefinition(
        workflow_id=ROUTEROS_MANAGEMENT_IPV4_WORKFLOW_ID,
        version="1.0.0",
        platform=WorkflowPlatform.MIKROTIK_ROUTEROS,
        transport=WorkflowTransport.CONSOLE,
        title="Configure MikroTik RouterOS management IPv4",
        summary="Inspect RouterOS state and add one explicitly confirmed IPv4 address only when the exact L3 interface is empty.",
        parameter_model=WorkflowParameterModelId.MANAGEMENT_IPV4,
        parameters=_IPV4_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
            WorkflowPrerequisite.MANAGEMENT_INTERFACE_CONFIRMED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.CONFIGURE_MANAGEMENT_IPV4),
            _step(WorkflowOperation.VERIFY_MANAGEMENT_IPV4),
        ),
        source_prompts=(WorkflowPromptSource.NODE_SETUP,),
        limitations=(
            "The executable mapping supports RouterOS 7.13 or newer stable/long-term releases and requires the attested release to match the observed system version.",
            "The initial mapping is limited to an Ethernet L3 interface named ether1 that is not a bridge port.",
            "Any existing address on ether1 other than one exact enabled, static, valid requested address blocks changes; the runner never creates secondary addresses implicitly.",
            "No default gateway or route is configured by this workflow.",
            "A configured address and interface record do not prove link state, routing, or reachability.",
        ),
        execution_state=WorkflowExecutionState.EXECUTABLE,
    ),
    WorkflowDefinition(
        workflow_id="gns3.guest.ssh_service.enable.cisco_ios",
        version="1.0.0",
        platform=WorkflowPlatform.CISCO_IOS,
        transport=WorkflowTransport.CONSOLE,
        title="Enable Cisco IOS SSH service",
        summary="Prepare IOS SSH keys and VTY access, then persist and inspect the service configuration.",
        parameter_model=WorkflowParameterModelId.CISCO_IOS_SSH,
        parameters=(
            WorkflowParameterDefinition(
                name="hostname",
                value_type=WorkflowParameterType.HOSTNAME,
                description="Explicit device hostname required before key generation.",
            ),
            WorkflowParameterDefinition(
                name="domain_name",
                value_type=WorkflowParameterType.DNS_DOMAIN,
                description="Explicit DNS domain name required before key generation.",
            ),
        ),
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
            WorkflowPrerequisite.SSH_ACCOUNT_PROVISIONED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.CONFIGURE_DEVICE_IDENTITY),
            _step(WorkflowOperation.ENSURE_SSH_SERVER_KEY),
            _step(WorkflowOperation.CONFIGURE_SSH_ACCESS),
            _step(WorkflowOperation.PERSIST_GUEST_CONFIGURATION),
            _step(WorkflowOperation.VERIFY_SSH_SERVICE),
        ),
        source_prompts=(WorkflowPromptSource.NODE_SETUP, WorkflowPromptSource.SSH_SETUP),
        limitations=(
            "An authorized local account must be provisioned out of band; account credentials are not workflow parameters.",
            "SSH Setup alone omits hostname/domain prerequisites; this definition records them explicitly.",
            "The prompt does not handle an existing-key replacement question or parse the service state.",
        ),
    ),
    WorkflowDefinition(
        workflow_id="gns3.guest.ssh_service.enable.cisco_nxos",
        version="1.0.0",
        platform=WorkflowPlatform.CISCO_NXOS,
        transport=WorkflowTransport.CONSOLE,
        title="Enable Cisco NX-OS SSH service",
        summary="Generate the server key and ensure SSH is enabled, subject to a confirmed Nexus platform and release.",
        parameter_model=WorkflowParameterModelId.EMPTY,
        parameters=_EMPTY_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
            WorkflowPrerequisite.SSH_ACCOUNT_PROVISIONED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.ENSURE_SSH_SERVER_KEY),
            _step(WorkflowOperation.ENSURE_SSH_SERVICE_ENABLED),
            _step(WorkflowOperation.PERSIST_GUEST_CONFIGURATION),
            _step(WorkflowOperation.VERIFY_SSH_SERVICE),
        ),
        source_prompts=(WorkflowPromptSource.SSH_SETUP,),
        limitations=(
            "Key-generation commands and defaults vary by Nexus series and NX-OS release.",
            "The prompt batches commands without waiting for intermediate prompts or key-generation results.",
            "An authorized account must be provisioned out of band.",
        ),
    ),
    WorkflowDefinition(
        workflow_id="gns3.guest.ssh_service.enable.juniper_junos",
        version="1.0.0",
        platform=WorkflowPlatform.JUNIPER_JUNOS,
        transport=WorkflowTransport.CONSOLE,
        title="Enable Juniper Junos SSH service",
        summary="Enable the Junos SSH service and commit the configuration after confirming account access out of band.",
        parameter_model=WorkflowParameterModelId.EMPTY,
        parameters=_EMPTY_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
            WorkflowPrerequisite.SSH_ACCOUNT_PROVISIONED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.ENSURE_SSH_SERVICE_ENABLED),
            _step(WorkflowOperation.PERSIST_GUEST_CONFIGURATION),
            _step(WorkflowOperation.VERIFY_SSH_SERVICE),
        ),
        source_prompts=(WorkflowPromptSource.SSH_SETUP,),
        limitations=(
            "The prompt does not provision a login account or authentication method.",
            "The prompt reads output only as human guidance and defines no machine-checkable success predicate.",
        ),
    ),
    WorkflowDefinition(
        workflow_id="gns3.guest.ssh_service.enable.mikrotik_routeros",
        version="1.0.0",
        platform=WorkflowPlatform.MIKROTIK_ROUTEROS,
        transport=WorkflowTransport.CONSOLE,
        title="Ensure MikroTik RouterOS SSH service",
        summary="Observe SSH state and enable the built-in service only if required; do not change its port implicitly.",
        parameter_model=WorkflowParameterModelId.EMPTY,
        parameters=_EMPTY_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
            WorkflowPrerequisite.SSH_ACCOUNT_PROVISIONED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.VERIFY_SSH_SERVICE),
            _step(WorkflowOperation.ENSURE_SSH_SERVICE_ENABLED),
            _step(WorkflowOperation.VERIFY_SSH_SERVICE),
        ),
        source_prompts=(WorkflowPromptSource.NODE_SETUP, WorkflowPromptSource.SSH_SETUP),
        limitations=(
            "RouterOS commonly enables SSH on TCP/22 by default; service and port must be inspected before any change.",
            "The workflow never changes the SSH port and does not provision login credentials.",
            "The prompt has no parser for the service state or machine-checkable success predicate.",
        ),
    ),
    WorkflowDefinition(
        workflow_id=ALPINE_SSH_SERVICE_WORKFLOW_ID,
        version="1.0.0",
        platform=WorkflowPlatform.LINUX_ALPINE_OPENRC,
        transport=WorkflowTransport.CONSOLE,
        title="Enable Alpine OpenRC SSH service",
        summary="Install, start, and enable OpenSSH on supported Alpine/OpenRC releases without provisioning guest access.",
        parameter_model=WorkflowParameterModelId.EMPTY,
        parameters=_EMPTY_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
            WorkflowPrerequisite.PRIVILEGED_GUEST_ACCESS,
            WorkflowPrerequisite.PACKAGE_REPOSITORY_REACHABLE,
            WorkflowPrerequisite.SSH_ACCOUNT_PROVISIONED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.INSTALL_SSH_SERVER_PACKAGE),
            _step(WorkflowOperation.START_SSH_SERVICE),
            _step(WorkflowOperation.ENABLE_SSH_SERVICE_AT_BOOT),
            _step(WorkflowOperation.VERIFY_SSH_SERVICE),
        ),
        source_prompts=(WorkflowPromptSource.SSH_SETUP,),
        limitations=(
            "Execution is limited to observed and attested Alpine releases 3.22.x through 3.24.x.",
            "Package installation requires root and package-repository connectivity; startup may generate SSH host keys.",
            "Repository reachability and prior login-account provisioning are required caller attestations, not guest-observed facts.",
            "The workflow does not provision accounts or authorized keys, change sshd configuration or port, or verify remote login/reachability.",
        ),
        execution_state=WorkflowExecutionState.EXECUTABLE,
    ),
    WorkflowDefinition(
        workflow_id="gns3.guest.ssh_service.enable.linux_debian_ubuntu_systemd",
        version="1.0.0",
        platform=WorkflowPlatform.LINUX_DEBIAN_UBUNTU_SYSTEMD,
        transport=WorkflowTransport.CONSOLE,
        title="Enable Debian/Ubuntu systemd SSH service",
        summary="Install, start, and enable the SSH server on a confirmed Debian/Ubuntu systemd guest.",
        parameter_model=WorkflowParameterModelId.EMPTY,
        parameters=_EMPTY_PARAMETERS,
        prerequisites=(
            WorkflowPrerequisite.NODE_RUNNING,
            WorkflowPrerequisite.CONSOLE_AVAILABLE,
            WorkflowPrerequisite.NORMAL_GUEST_PROMPT,
            WorkflowPrerequisite.PLATFORM_VARIANT_CONFIRMED,
            WorkflowPrerequisite.GUEST_RELEASE_CONFIRMED,
            WorkflowPrerequisite.PRIVILEGED_GUEST_ACCESS,
            WorkflowPrerequisite.PACKAGE_REPOSITORY_REACHABLE,
            WorkflowPrerequisite.SSH_ACCOUNT_PROVISIONED,
        ),
        steps=(
            _step(WorkflowOperation.WAIT_FOR_NORMAL_PROMPT),
            _step(WorkflowOperation.INSTALL_SSH_SERVER_PACKAGE),
            _step(WorkflowOperation.START_SSH_SERVICE),
            _step(WorkflowOperation.ENABLE_SSH_SERVICE_AT_BOOT),
            _step(WorkflowOperation.VERIFY_SSH_SERVICE),
        ),
        source_prompts=(WorkflowPromptSource.SSH_SETUP,),
        limitations=(
            "Package and systemd service names depend on the actual guest image and release.",
            "Package installation requires privileged access and package-repository connectivity.",
            "The prompt does not provision a login account or parse service state.",
        ),
    ),
)


WORKFLOWS_BY_ID: Mapping[str, WorkflowDefinition] = MappingProxyType(
    {definition.workflow_id: definition for definition in WORKFLOW_DEFINITIONS}
)

if len(WORKFLOWS_BY_ID) != len(WORKFLOW_DEFINITIONS):
    raise RuntimeError("workflow catalog contains duplicate workflow IDs")


def _platform_profile(
    platform: WorkflowPlatform,
    display_name: str,
    version_scope: str,
    notes: tuple[str, ...],
) -> WorkflowPlatformProfile:
    return WorkflowPlatformProfile(
        platform=platform,
        display_name=display_name,
        version_scope=version_scope,
        notes=notes,
        workflow_ids=tuple(
            definition.workflow_id
            for definition in WORKFLOW_DEFINITIONS
            if definition.platform is platform
        ),
    )


PLATFORM_PROFILES: Mapping[WorkflowPlatform, WorkflowPlatformProfile] = MappingProxyType(
    {
        profile.platform: profile
        for profile in (
            _platform_profile(
                WorkflowPlatform.CISCO_IOS,
                "Cisco IOS",
                (
                    "Static-route, data-interface IPv4/admin-state, and OSPF runners support Cisco IOS 15.x "
                    "after show-version family/release match; interface operations require exact mapping. "
                    "Other IOS/IOS-XE workflows retain their declared prerequisites."
                ),
                (
                    "Interface names and management/SSH capabilities vary by platform/model/release.",
                    "Routing and interface-address changes use typed, server-owned commands "
                    "on the confirmed node.",
                ),
            ),
            _platform_profile(
                WorkflowPlatform.CISCO_NXOS,
                "Cisco NX-OS",
                "NX-OS family known from SSH Setup; Nexus series and release are not declared.",
                ("Key-generation commands and defaults depend on Nexus series and NX-OS release.",),
            ),
            _platform_profile(
                WorkflowPlatform.ARISTA_EOS,
                "Arista EOS",
                "EOS family known from SSH Setup; exact EOS release is not declared.",
                (
                    "SSH is normally enabled by default; no enable-service workflow is registered.",
                    "The prompt's idle-timeout setting changes session policy and is not an enable-SSH operation.",
                ),
            ),
            _platform_profile(
                WorkflowPlatform.JUNIPER_JUNOS,
                "Juniper Junos",
                "Junos family known from SSH Setup; hardware family and release are not declared.",
                ("Login account and authentication provisioning are out of band.",),
            ),
            _platform_profile(
                WorkflowPlatform.MIKROTIK_ROUTEROS,
                "MikroTik RouterOS",
                "RouterOS family known from prompts; exact RouterOS release is not declared.",
                ("SSH is commonly enabled on TCP/22 by default; inspect state before changing it.",),
            ),
            _platform_profile(
                WorkflowPlatform.LINUX_ALPINE_OPENRC,
                "Linux / Alpine OpenRC",
                "Alpine/OpenRC variant only; image and release must be confirmed on the guest.",
                ("Package and service names depend on the exact image and release.",),
            ),
            _platform_profile(
                WorkflowPlatform.LINUX_DEBIAN_UBUNTU_SYSTEMD,
                "Linux / Debian or Ubuntu systemd",
                "Debian/Ubuntu systemd variant only; image and release must be confirmed on the guest.",
                ("Package manager, package availability, privileges, and service state are guest-specific.",),
            ),
            _platform_profile(
                WorkflowPlatform.VPCS,
                "VPCS",
                "Only VPCS releases 0.6.1, 0.6.2, and 0.8.1 through 0.8.5 are source-audited for this runner.",
                (
                    "VPCS is included with GNS3 and uses its own console command set, not Linux network files.",
                    (
                        "IPv4 static/DHCP persistence uses startup.vpc; DNS configuration, IPv6, and "
                        "multi-instance selection are not covered."
                    ),
                ),
            ),
        )
    }
)


def list_workflow_definitions(
    platform: WorkflowPlatform | None = None,
) -> tuple[WorkflowDefinition, ...]:
    """Return immutable server-registered definitions, optionally by exact platform."""
    if platform is None:
        return WORKFLOW_DEFINITIONS
    return tuple(definition for definition in WORKFLOW_DEFINITIONS if definition.platform is platform)


def get_workflow_platform_profile(platform: WorkflowPlatform) -> WorkflowPlatformProfile | None:
    """Return static platform scope notes for a registered platform identifier."""
    return PLATFORM_PROFILES.get(platform)


def get_workflow_definition(workflow_id: str) -> WorkflowDefinition | None:
    """Resolve only a known server-owned workflow identifier."""
    if not isinstance(workflow_id, str):
        return None
    return WORKFLOWS_BY_ID.get(workflow_id)


def validate_workflow_parameters(
    definition: WorkflowDefinition,
    parameters: object,
) -> _StrictWorkflowParameters:
    """Validate against the definition's fixed model; no caller-provided schema is used."""
    parameter_model = _PARAMETER_MODELS[definition.parameter_model]
    return parameter_model.model_validate(parameters)


def validate_workflow_attestations(
    value: object, workflow_id: str
) -> dict[str, Any] | None:
    """Normalize the exact caller claims accepted by the currently mapped runners.

    These values remain caller attestations; the validator does not treat them as
    independent guest evidence.
    """
    if not isinstance(value, dict):
        return None
    if workflow_id in {VPCS_STATIC_IPV4_WORKFLOW_ID, VPCS_DHCP_IPV4_WORKFLOW_ID}:
        if set(value) != {"platform_variant", "guest_release"}:
            return None
        expected_platform, expected_interface = "vpcs", None
    elif workflow_id == ALPINE_SSH_SERVICE_WORKFLOW_ID:
        if set(value) != {
            "platform_variant",
            "guest_release",
            "package_repository_reachable",
            "ssh_account_provisioned",
        }:
            return None
        if (
            type(value.get("package_repository_reachable")) is not bool
            or value["package_repository_reachable"] is not True
            or type(value.get("ssh_account_provisioned")) is not bool
            or value["ssh_account_provisioned"] is not True
        ):
            return None
        expected_platform, expected_interface = "linux_alpine_openrc", None
    elif workflow_id in {
        IOS_STATIC_IPV4_ROUTE_WORKFLOW_ID,
        IOS_INTERFACE_IPV4_WORKFLOW_ID,
        IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID,
        IOS_OSPF_INTERFACE_WORKFLOW_ID,
    }:
        if set(value) != {"platform_variant", "guest_release"}:
            return None
        expected_platform, expected_interface = "cisco_ios", None
    else:
        if set(value) != {
            "platform_variant",
            "guest_release",
            "management_interface",
        }:
            return None
        expected_platform_interface = {
            IOS_MANAGEMENT_IPV4_WORKFLOW_ID: ("cisco_ios", "GigabitEthernet0/0"),
            ROUTEROS_MANAGEMENT_IPV4_WORKFLOW_ID: ("mikrotik_routeros", "ether1"),
            ALPINE_MANAGEMENT_IPV4_WORKFLOW_ID: ("linux_alpine_openrc", "eth0"),
        }.get(workflow_id)
        if expected_platform_interface is None:
            return None
        expected_platform, expected_interface = expected_platform_interface
    platform = value.get("platform_variant")
    release = value.get("guest_release")
    if platform != expected_platform or not isinstance(platform, str):
        return None
    if (
        not isinstance(release, str)
        or not 1 <= len(release) <= 80
        or release != release.strip()
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/+() -]{0,79}", release) is None
    ):
        return None
    if (
        workflow_id in {VPCS_STATIC_IPV4_WORKFLOW_ID, VPCS_DHCP_IPV4_WORKFLOW_ID}
        and release not in VPCS_SUPPORTED_RELEASES
    ):
        return None
    result: dict[str, Any] = {
        "platform_variant": platform,
        "guest_release": release,
    }
    if workflow_id == ALPINE_SSH_SERVICE_WORKFLOW_ID:
        result["package_repository_reachable"] = True
        result["ssh_account_provisioned"] = True
    if expected_interface is not None:
        interface = value.get("management_interface")
        if interface != expected_interface or not isinstance(interface, str):
            return None
        result["management_interface"] = interface
    return result
