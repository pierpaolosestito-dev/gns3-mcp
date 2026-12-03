"""Strict structured outputs for VPCS, Ethernet hub/switch, and Cloud templates."""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from tools.template_output_models import (
    TemplateErrorResponseOutput,
    TemplateInvalidResponseOutput,
    _INVALID_TEMPLATE_OUTPUT,
    _SHA256_PATTERN,
    _TEMPLATE_ERROR_ADAPTER,
    _canonical_sha256,
    _parse_template_json,
    _strict_json_equal,
    _validate_expected_payload,
    _validate_template_record,
)


_MAX_PORTS = 64
_MAX_NETWORK_COLLISIONS = 200_000
_NETWORK_CONCURRENCY_NOTE = (
    "GNS3 has no conditional template-create precondition; state is re-read immediately before POST."
)
_NETWORK_CONFLICT_MESSAGE = "A template with this exact name and version already exists."
_NETWORK_PREVIEW_NEXT_ACTION = "Review settings and target, then repeat with confirm=True and this plan_sha256."
_NETWORK_STALE_NEXT_ACTION = "Review the refreshed state and confirm again using its plan_sha256."
_NETWORK_UNKNOWN_MESSAGE = "The create request may have reached GNS3; inspect the listed templates before retrying."
_CLOUD_PREFLIGHT_NOTE = (
    "Ethernet interface names are matched on the selected compute; TAP bridge role is checked when reported."
)
_VPCS_SCRIPT_NOTE = (
    "base_script_file names a per-template script; use template_base_config to manage its content."
)
_VPCS_BUILTIN_NOTE = (
    "Use the existing VPCS builtin template for standard nodes without custom script or console defaults."
)
_HUB_BUILTIN_NOTE = "Use the existing Ethernet hub builtin for its standard eight-port layout."
_SWITCH_BUILTIN_NOTE = (
    "Use the existing Ethernet switch builtin for its standard eight access ports in VLAN 1."
)
_SWITCH_PORT_NOTE = (
    "GNS3 3.1 supports access, 802.1Q (dot1q), and QinQ ports; QinQ ethertype is constrained by the server schema."
)
_CLOUD_BUILTIN_NOTE = "Use the existing Cloud builtin for the default node behavior without custom mappings."
_CLOUD_UDP_NOTE = "Remote UDP peer reachability is not tested by template creation."
_SCRIPT_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_LINUX_INTERFACE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
_TEMPLATE_TYPE_BY_OPERATION = {
    "create_vpcs_template": "vpcs",
    "create_ethernet_hub_template": "ethernet_hub",
    "create_ethernet_switch_template": "ethernet_switch",
    "create_cloud_template": "cloud",
}


class _NetworkOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class NetworkTemplateCollisionOutput(_NetworkOutputModel):
    template_id: Annotated[StrictStr, Field(max_length=128)] | None
    name: Annotated[StrictStr, Field(max_length=255)] | None
    version: Annotated[StrictStr, Field(max_length=255)] | None
    template_type: Annotated[StrictStr, Field(max_length=128)] | None


class HubPortOutput(_NetworkOutputModel):
    port_number: Annotated[StrictInt, Field(ge=0, lt=_MAX_PORTS)]
    name: Annotated[StrictStr, Field(min_length=1, max_length=64)]


class SwitchPortOutput(HubPortOutput):
    type: Literal["access", "dot1q", "qinq"]
    vlan: Annotated[StrictInt, Field(ge=1, le=4094)]
    ethertype: Literal["0x8100", "0x88A8", "0x9100", "0x9200"]

    @model_validator(mode="after")
    def validate_ethertype(self) -> "SwitchPortOutput":
        if self.type != "qinq" and self.ethertype != "0x8100":
            raise ValueError("a non-default ethertype is valid only for qinq ports")
        return self


class CloudEthernetPortOutput(_NetworkOutputModel):
    type: Literal["ethernet"]
    port_number: Annotated[StrictInt, Field(ge=0, lt=_MAX_PORTS)]
    name: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    interface: Annotated[StrictStr, Field(min_length=1, max_length=255)]


class CloudTapPortOutput(_NetworkOutputModel):
    type: Literal["tap"]
    port_number: Annotated[StrictInt, Field(ge=0, lt=_MAX_PORTS)]
    name: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    interface: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    bridge: Annotated[StrictStr, Field(min_length=1, max_length=15)] | None = None

    @model_validator(mode="after")
    def validate_interfaces(self) -> "CloudTapPortOutput":
        if self.bridge is not None and (
            _LINUX_INTERFACE.fullmatch(self.bridge) is None
            or _LINUX_INTERFACE.fullmatch(self.interface) is None
        ):
            raise ValueError("bridged TAP interfaces must use safe Linux interface names")
        return self


class CloudUdpPortOutput(_NetworkOutputModel):
    type: Literal["udp"]
    port_number: Annotated[StrictInt, Field(ge=0, lt=_MAX_PORTS)]
    name: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    lport: Annotated[StrictInt, Field(ge=1, le=65535)]
    rhost: Annotated[StrictStr, Field(min_length=1, max_length=253)]
    rport: Annotated[StrictInt, Field(ge=1, le=65535)]


CloudPortOutput = Annotated[
    Union[CloudEthernetPortOutput, CloudTapPortOutput, CloudUdpPortOutput],
    Field(discriminator="type"),
]
_HUB_PORTS_ADAPTER = TypeAdapter(list[HubPortOutput])
_SWITCH_PORTS_ADAPTER = TypeAdapter(list[SwitchPortOutput])
_CLOUD_PORTS_ADAPTER = TypeAdapter(list[CloudPortOutput])


class ComputeSummaryOutput(_NetworkOutputModel):
    compute_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    name: Annotated[StrictStr, Field(max_length=4096)] | None
    connected: StrictBool | None
    template_type_capability: Literal["supported", "unknown"]


class ComputeInterfaceOutput(_NetworkOutputModel):
    name: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    type: Annotated[StrictStr, Field(max_length=128)] | None
    is_bridge: StrictBool | None


class CloudPreflightOutput(_NetworkOutputModel):
    verified_interfaces: list[ComputeInterfaceOutput] = Field(max_length=128)
    warnings: list[Annotated[StrictStr, Field(max_length=2048)]] = Field(max_length=128)
    peer_reachability: Literal["not_checked"]
    note: Literal[_CLOUD_PREFLIGHT_NOTE]

    @model_validator(mode="after")
    def require_sorted_unique_interfaces(self) -> "CloudPreflightOutput":
        names = [item.name for item in self.verified_interfaces]
        if names != sorted(set(names)):
            raise ValueError("Cloud preflight interfaces must be uniquely sorted by name")
        return self


class NetworkTemplatePlanOutput(_NetworkOutputModel):
    status: Literal["preview", "name_conflict", "changed_since_preview"]
    operation: Literal[
        "create_vpcs_template",
        "create_ethernet_hub_template",
        "create_ethernet_switch_template",
        "create_cloud_template",
    ]
    template: dict[str, Any] = Field(max_length=256)
    script_note: Annotated[StrictStr, Field(max_length=2048)] | None = None
    builtin_note: Annotated[StrictStr, Field(max_length=2048)] | None = None
    port_mapping_note: Annotated[StrictStr, Field(max_length=2048)] | None = None
    udp_note: Annotated[StrictStr, Field(max_length=2048)] | None = None
    compute: ComputeSummaryOutput | None
    compute_network_preflight: CloudPreflightOutput | None = None
    name_version_collisions: list[NetworkTemplateCollisionOutput] = Field(
        max_length=_MAX_NETWORK_COLLISIONS
    )
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    confirmation_required: Literal[True]
    concurrency_note: Literal[_NETWORK_CONCURRENCY_NOTE]
    message: Annotated[StrictStr, Field(max_length=2048)] | None = None
    next_action: Annotated[StrictStr, Field(max_length=2048)] | None = None

    @model_validator(mode="after")
    def validate_plan_fieldset_and_details(self) -> "NetworkTemplatePlanOutput":
        fields = set(self.model_fields_set)
        common = {
            "status",
            "operation",
            "template",
            "compute",
            "name_version_collisions",
            "plan_sha256",
            "confirmation_required",
            "concurrency_note",
        }
        detail_fields = {
            "create_vpcs_template": {"script_note", "builtin_note"},
            "create_ethernet_hub_template": {"builtin_note"},
            "create_ethernet_switch_template": {"builtin_note", "port_mapping_note"},
            "create_cloud_template": {"builtin_note", "udp_note"},
        }[self.operation]
        expected = common | detail_fields
        if self.operation == "create_cloud_template":
            expected.add("compute_network_preflight")
            if self.compute is None or self.compute_network_preflight is None:
                raise ValueError("Cloud plans require a compute summary and interface preflight")
        elif "compute_network_preflight" in fields:
            raise ValueError("non-Cloud plans cannot include a Cloud interface preflight")
        status_fields = {
            "preview": {"next_action"},
            "name_conflict": {"message"},
            "changed_since_preview": {"next_action"},
        }[self.status]
        if fields != expected | status_fields:
            raise ValueError("network template plan field-set does not match its operation and status")

        expected_details = {
            "create_vpcs_template": {
                "script_note": _VPCS_SCRIPT_NOTE,
                "builtin_note": _VPCS_BUILTIN_NOTE,
            },
            "create_ethernet_hub_template": {"builtin_note": _HUB_BUILTIN_NOTE},
            "create_ethernet_switch_template": {
                "builtin_note": _SWITCH_BUILTIN_NOTE,
                "port_mapping_note": _SWITCH_PORT_NOTE,
            },
            "create_cloud_template": {
                "builtin_note": _CLOUD_BUILTIN_NOTE,
                "udp_note": _CLOUD_UDP_NOTE,
            },
        }[self.operation]
        for field, value in expected_details.items():
            if getattr(self, field) != value:
                raise ValueError("network template detail does not match its operation")

        if self.status == "name_conflict":
            if not self.name_version_collisions or self.message != _NETWORK_CONFLICT_MESSAGE:
                raise ValueError("network template conflict requires a matching collision")
        elif self.status == "preview":
            if self.name_version_collisions or self.next_action != _NETWORK_PREVIEW_NEXT_ACTION:
                raise ValueError("network template preview does not match its state")
        elif self.next_action != _NETWORK_STALE_NEXT_ACTION:
            raise ValueError("changed network template plan requires the refreshed-state action")
        return self


class NetworkTemplateCreatedOutput(_NetworkOutputModel):
    status: Literal["created"]
    template: dict[str, Any] = Field(max_length=256)
    compute: ComputeSummaryOutput | None
    compute_network_preflight: CloudPreflightOutput | None = None

    @model_validator(mode="after")
    def validate_cloud_fields(self) -> "NetworkTemplateCreatedOutput":
        fields = set(self.model_fields_set)
        if fields not in (
            {"status", "template", "compute"},
            {"status", "template", "compute", "compute_network_preflight"},
        ):
            raise ValueError("created network template field-set is invalid")
        if "compute_network_preflight" in fields and self.compute_network_preflight is None:
            raise ValueError("Cloud created output requires a non-null interface preflight")
        return self


class NetworkTemplateOutcomeUnknownOutput(_NetworkOutputModel):
    status: Literal["creation_outcome_unknown"]
    operation: Literal[
        "create_vpcs_template",
        "create_ethernet_hub_template",
        "create_ethernet_switch_template",
        "create_cloud_template",
    ]
    error: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    matching_templates_observed: list[NetworkTemplateCollisionOutput] = Field(
        max_length=_MAX_NETWORK_COLLISIONS
    )
    message: Literal[_NETWORK_UNKNOWN_MESSAGE]


NetworkTemplateCreateOutput = Union[
    NetworkTemplatePlanOutput,
    NetworkTemplateCreatedOutput,
    NetworkTemplateOutcomeUnknownOutput,
    TemplateErrorResponseOutput,
    TemplateInvalidResponseOutput,
]

_NETWORK_TEMPLATE_ADAPTERS = {
    "preview": TypeAdapter(NetworkTemplatePlanOutput),
    "name_conflict": TypeAdapter(NetworkTemplatePlanOutput),
    "changed_since_preview": TypeAdapter(NetworkTemplatePlanOutput),
    "created": TypeAdapter(NetworkTemplateCreatedOutput),
    "creation_outcome_unknown": TypeAdapter(NetworkTemplateOutcomeUnknownOutput),
}
_PORTS_BY_TYPE = {
    "ethernet_hub": _HUB_PORTS_ADAPTER,
    "ethernet_switch": _SWITCH_PORTS_ADAPTER,
    "cloud": _CLOUD_PORTS_ADAPTER,
}
_TYPE_PORT_FIELD = {"ethernet_hub": "ports_mapping", "ethernet_switch": "ports_mapping", "cloud": "ports_mapping"}


def _validate_port_identity(ports: list[Any]) -> None:
    numbers: list[int] = []
    names: list[str] = []
    local_udp_ports: list[int] = []
    for port in ports:
        dumped = port.model_dump(mode="json")  # type: ignore[attr-defined]
        numbers.append(dumped["port_number"])
        names.append(dumped["name"].casefold())
        if dumped.get("type") == "udp":
            local_udp_ports.append(dumped["lport"])
    if not 1 <= len(ports) <= _MAX_PORTS:
        raise ValueError("network template port mapping has an invalid size")
    if numbers != list(range(len(numbers))) or len(set(numbers)) != len(numbers):
        raise ValueError("network template ports must be ordered, unique, and contiguous from zero")
    if len(set(names)) != len(names):
        raise ValueError("network template port names must be unique case-insensitively")
    if len(set(local_udp_ports)) != len(local_udp_ports):
        raise ValueError("Cloud UDP local ports must be unique")


def _validate_payload_common(payload: dict[str, Any]) -> None:
    allowed = {
        "name",
        "template_type",
        "category",
        "usage",
        "version",
        "default_name_format",
        "tags",
        "compute_id",
    }
    if set(payload) - allowed - {"base_script_file", "console_type", "console_auto_start", "ports_mapping",
                                  "remote_console_host", "remote_console_port", "remote_console_type",
                                  "remote_console_http_path"}:
        raise ValueError("expected network template payload contains unsupported fields")
    if payload.get("category") not in {"router", "switch", "guest", "firewall"}:
        raise ValueError("expected network template category is invalid")
    for field, maximum in (("name", 255), ("usage", 5000)):
        value = payload.get(field)
        if not isinstance(value, str) or (field == "name" and not value) or len(value) > maximum:
            raise ValueError("expected network template common field is invalid")
    for field in ("version", "default_name_format", "compute_id"):
        value = payload.get(field)
        if field in payload and (not isinstance(value, str) or not value or len(value) > 255):
            raise ValueError("expected network template optional field is invalid")
    if "tags" in payload:
        tags = payload["tags"]
        if not isinstance(tags, list) or len(tags) > 64 or any(
            not isinstance(tag, str) or not tag or len(tag) > 128 for tag in tags
        ):
            raise ValueError("expected network template tags are invalid")


def _validate_network_payload(payload: dict[str, Any], template_type: str) -> None:
    _validate_expected_payload(payload, template_type)
    _validate_payload_common(payload)
    if template_type == "vpcs":
        allowed = {"name", "template_type", "category", "usage", "version", "default_name_format", "tags", "compute_id",
                   "base_script_file", "console_type", "console_auto_start"}
        if set(payload) - allowed:
            raise ValueError("expected VPCS payload contains unsupported settings")
        filename = payload.get("base_script_file")
        if filename is not None and (
            not isinstance(filename, str)
            or _SCRIPT_FILENAME.fullmatch(filename) is None
            or filename in {".", ".."}
        ):
            raise ValueError("expected VPCS base script must be a safe basename")
        if payload.get("console_type") not in (None, "telnet", "ssh", "none"):
            raise ValueError("expected VPCS console type is invalid")
        if "console_auto_start" in payload and type(payload["console_auto_start"]) is not bool:
            raise ValueError("expected VPCS console_auto_start must be boolean")
        return

    ports_field = _TYPE_PORT_FIELD.get(template_type)
    if ports_field is None or ports_field not in payload:
        raise ValueError("expected network template payload is missing its port mapping")
    ports = _PORTS_BY_TYPE[template_type].validate_python(payload[ports_field], strict=True)
    _validate_port_identity(ports)
    if not _strict_json_equal(
        [port.model_dump(mode="json", exclude_unset=True) for port in ports], payload[ports_field]
    ):
        raise ValueError("expected network template ports must use normalized field sets")

    if template_type == "ethernet_hub":
        allowed = {
            "name",
            "template_type",
            "category",
            "usage",
            "version",
            "default_name_format",
            "tags",
            "compute_id",
            "ports_mapping",
        }
        if set(payload) - allowed:
            raise ValueError("expected Ethernet hub payload contains unsupported settings")
    elif template_type == "ethernet_switch":
        allowed = {"name", "template_type", "category", "usage", "version", "default_name_format", "tags", "compute_id",
                   "ports_mapping", "console_type"}
        if set(payload) - allowed or payload.get("console_type") not in (None, "none", "telnet"):
            raise ValueError("expected Ethernet switch payload contains invalid settings")
    else:
        allowed = {"name", "template_type", "category", "usage", "version", "default_name_format", "tags", "compute_id",
                   "ports_mapping", "remote_console_host", "remote_console_port", "remote_console_type",
                   "remote_console_http_path"}
        if set(payload) - allowed or not payload.get("compute_id"):
            raise ValueError("expected Cloud payload contains invalid settings or lacks a compute")
        if "remote_console_host" in payload and (
            not isinstance(payload["remote_console_host"], str)
            or not 1 <= len(payload["remote_console_host"]) <= 253
        ):
            raise ValueError("expected Cloud remote console host is invalid")
        if "remote_console_port" in payload and (
            type(payload["remote_console_port"]) is not int
            or not 1 <= payload["remote_console_port"] <= 65535
        ):
            raise ValueError("expected Cloud remote console port is invalid")
        if payload.get("remote_console_type") not in (None, "telnet", "ssh", "vnc", "spice", "http", "https", "none"):
            raise ValueError("expected Cloud remote console type is invalid")
        if "remote_console_http_path" in payload and (
            not isinstance(payload["remote_console_http_path"], str)
            or not 1 <= len(payload["remote_console_http_path"]) <= 2048
        ):
            raise ValueError("expected Cloud remote console path is invalid")


def _validate_collisions(
    collisions: list[NetworkTemplateCollisionOutput], *, payload: dict[str, Any]
) -> list[dict[str, Any]]:
    expected_name = payload["name"]
    expected_version = payload.get("version")
    dumped: list[dict[str, Any]] = []
    for item in collisions:
        if item.name != expected_name or item.version != expected_version:
            raise ValueError("network template collision does not match requested name and version")
        dumped.append(item.model_dump(mode="json"))
    if dumped != sorted(dumped, key=lambda item: str(item.get("template_id") or "")):
        raise ValueError("network template collisions are not in runner order")
    return dumped


def _validate_compute_and_preflight(
    *,
    compute: ComputeSummaryOutput | None,
    preflight: CloudPreflightOutput | None,
    payload: dict[str, Any],
    template_type: str,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    compute_id = payload.get("compute_id")
    if compute_id is None:
        if compute is not None:
            raise ValueError("network template output unexpectedly includes a compute")
    elif compute is None or compute.compute_id != compute_id:
        raise ValueError("network template compute summary does not match the selected compute")
    elif compute.connected is False:
        raise ValueError("network template output cannot use a disconnected compute")

    if template_type != "cloud":
        if preflight is not None:
            raise ValueError("non-Cloud template output cannot include a Cloud preflight")
        return compute.model_dump(mode="json") if compute is not None else None, {}

    if compute is None or preflight is None:
        raise ValueError("Cloud template output requires compute and interface preflight")
    selected = {item.name: item for item in preflight.verified_interfaces}
    allowed_names: set[str] = set()
    expected_warnings: list[str] = []
    for port in payload["ports_mapping"]:  # type: ignore[index]
        if port["type"] == "ethernet":
            name = port["interface"]
            allowed_names.add(name)
            item = selected.get(name)
            if item is None or item.type not in (None, "ethernet"):
                raise ValueError("Cloud Ethernet preflight does not verify its requested interface")
        elif port["type"] == "tap":
            name = port["interface"]
            allowed_names.add(name)
            item = selected.get(name)
            if item is None:
                expected_warnings.append(
                    f"TAP interface '{name}' is not present in the compute inventory; "
                    "its runtime availability is unknown."
                )
            elif item.type not in (None, "tap"):
                raise ValueError("Cloud TAP preflight reports an incompatible interface type")
            bridge = port.get("bridge")
            if bridge is not None:
                allowed_names.add(bridge)
                bridge_item = selected.get(bridge)
                if bridge_item is None or bridge_item.is_bridge is False:
                    raise ValueError("Cloud TAP bridge preflight does not verify a bridge interface")
                if bridge_item.is_bridge is None:
                    expected_warnings.append(
                        f"Bridge '{bridge}' exists by name, but this compute response does not confirm its bridge role."
                    )
    if set(selected) - allowed_names:
        raise ValueError("Cloud preflight contains an interface unrelated to the requested ports")
    if preflight.warnings != expected_warnings:
        raise ValueError("Cloud preflight warnings do not match its observed interfaces")
    return compute.model_dump(mode="json"), preflight.model_dump(mode="json")


def _validate_created_template(
    template: dict[str, Any], *, payload: dict[str, Any], template_type: str
) -> None:
    template_for_echo = dict(template)
    if template_type == "cloud" and isinstance(template.get("ports_mapping"), list):
        normalized_ports = []
        for port in template["ports_mapping"]:
            if isinstance(port, dict) and port.get("type") == "tap" and port.get("bridge") is None:
                port = {key: item for key, item in port.items() if key != "bridge"}
            normalized_ports.append(port)
        template_for_echo["ports_mapping"] = normalized_ports
    _validate_template_record(
        template_for_echo, expected_payload=payload, template_type=template_type
    )
    ports_field = _TYPE_PORT_FIELD.get(template_type)
    if ports_field is not None and ports_field in template:
        ports = _PORTS_BY_TYPE[template_type].validate_python(template[ports_field], strict=True)
        _validate_port_identity(ports)
        if not _strict_json_equal(
            [port.model_dump(mode="json", exclude_unset=True) for port in ports], template[ports_field]
        ):
            raise ValueError("created network template has a non-normalized port mapping")
    if template_type == "vpcs" and template.get("base_script_file") is not None:
        filename = template["base_script_file"]
        if not isinstance(filename, str) or _SCRIPT_FILENAME.fullmatch(filename) is None or filename in {".", ".."}:
            raise ValueError("created VPCS template has an unsafe base script reference")
    if template_type == "vpcs" and template.get("console_type") not in (None, "telnet", "ssh", "none"):
        raise ValueError("created VPCS template has an unsupported console type")
    if template_type == "ethernet_switch" and template.get("console_type") not in (None, "none", "telnet"):
        raise ValueError("created Ethernet switch has an unsupported console type")
    if template_type == "cloud":
        if template.get("remote_console_type") not in (
            None,
            "telnet",
            "ssh",
            "vnc",
            "spice",
            "http",
            "https",
            "none",
        ):
            raise ValueError("created Cloud template has an unsupported remote console type")
        remote_port = template.get("remote_console_port")
        if remote_port is not None and (type(remote_port) is not int or not 1 <= remote_port <= 65535):
            raise ValueError("created Cloud template has an invalid remote console port")
        remote_host = template.get("remote_console_host")
        if remote_host is not None and (
            not isinstance(remote_host, str) or not 1 <= len(remote_host) <= 253
        ):
            raise ValueError("created Cloud template has an invalid remote console host")
        http_path = template.get("remote_console_http_path")
        if http_path is not None and (
            not isinstance(http_path, str) or not 1 <= len(http_path) <= 2048
        ):
            raise ValueError("created Cloud template has an invalid remote console HTTP path")


def _validate_plan_digest(
    *,
    plan: NetworkTemplatePlanOutput,
    payload: dict[str, Any],
    collisions: list[dict[str, Any]],
    compute: dict[str, Any] | None,
    preflight: dict[str, Any],
) -> str:
    digest = _canonical_sha256(
        {
            "payload": payload,
            "compute": compute,
            "compute_network_preflight": preflight,
            "name_version_collisions": collisions,
        }
    )
    if plan.plan_sha256 != digest:
        raise ValueError("network template plan digest does not match its identity snapshot")
    return digest


def structure_network_template_create_output(
    value: str,
    *,
    expected_payload: dict[str, Any],
    confirm: bool,
    expected_plan_sha256: str | None,
) -> NetworkTemplateCreateOutput:
    """Validate built-in network-template output against the normalized request and confirmation."""
    try:
        if type(confirm) is not bool:
            raise ValueError("confirm must be a boolean")
        if expected_plan_sha256 is not None and (
            not isinstance(expected_plan_sha256, str)
            or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
        ):
            raise ValueError("expected plan digest must be SHA-256")
        template_type = expected_payload.get("template_type") if isinstance(expected_payload, dict) else None
        if template_type not in {"vpcs", "ethernet_hub", "ethernet_switch", "cloud"}:
            raise ValueError("expected network template type is unsupported")
        _validate_network_payload(expected_payload, template_type)
        parsed = _parse_template_json(value)
        status = parsed.get("status")
        if status is None:
            return _TEMPLATE_ERROR_ADAPTER.validate_python(parsed, strict=True)
        if status not in _NETWORK_TEMPLATE_ADAPTERS:
            raise ValueError("network template output status is unsupported")
        result = _NETWORK_TEMPLATE_ADAPTERS[status].validate_python(parsed, strict=True)
        operation = next(key for key, item in _TEMPLATE_TYPE_BY_OPERATION.items() if item == template_type)

        if isinstance(result, NetworkTemplatePlanOutput):
            if result.operation != operation or not _strict_json_equal(result.template, expected_payload):
                raise ValueError("network template plan does not match the requested operation and settings")
            collisions = _validate_collisions(result.name_version_collisions, payload=expected_payload)
            compute, preflight = _validate_compute_and_preflight(
                compute=result.compute,
                preflight=result.compute_network_preflight,
                payload=expected_payload,
                template_type=template_type,
            )
            actual_hash = _validate_plan_digest(
                plan=result,
                payload=expected_payload,
                collisions=collisions,
                compute=compute,
                preflight=preflight,
            )
            if result.status == "preview" and confirm:
                raise ValueError("network template preview requires confirm=false")
            if result.status == "name_conflict" and not collisions:
                raise ValueError("network template name conflict requires an observed collision")
            if result.status == "changed_since_preview" and (
                not confirm
                or not isinstance(expected_plan_sha256, str)
                or expected_plan_sha256.casefold() == actual_hash.casefold()
            ):
                raise ValueError("changed network template plan does not match confirmation state")
            return result

        if isinstance(result, NetworkTemplateCreatedOutput):
            _validate_created_template(result.template, payload=expected_payload, template_type=template_type)
            compute, preflight = _validate_compute_and_preflight(
                compute=result.compute,
                preflight=result.compute_network_preflight,
                payload=expected_payload,
                template_type=template_type,
            )
            digest = _canonical_sha256(
                {
                    "payload": expected_payload,
                    "compute": compute,
                    "compute_network_preflight": preflight,
                    "name_version_collisions": [],
                }
            )
            if (
                not confirm
                or not isinstance(expected_plan_sha256, str)
                or expected_plan_sha256.casefold() != digest.casefold()
            ):
                raise ValueError("created network template does not match confirmation state")
            return result

        if isinstance(result, NetworkTemplateOutcomeUnknownOutput):
            if result.operation != operation or not confirm or expected_plan_sha256 is None:
                raise ValueError("unknown network template outcome is not bound to a confirmed operation")
            _validate_collisions(result.matching_templates_observed, payload=expected_payload)
            return result

        return result
    except (
        AttributeError,
        KeyError,
        TypeError,
        ValueError,
        OverflowError,
        UnicodeEncodeError,
        ValidationError,
        RecursionError,
    ):
        return _INVALID_TEMPLATE_OUTPUT
