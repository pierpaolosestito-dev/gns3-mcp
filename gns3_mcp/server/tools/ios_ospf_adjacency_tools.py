"""Read-only, bounded Cisco IOS OSPF neighbor readiness observation."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from typing import Annotated, Any, Literal, Union, cast

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictFloat,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)

from console_operation_locks import console_operation
from ios_observer_output_models import (
    IOSObserverCanonicalUUID,
    IOSObserverInvalidResponse,
    IOSObserverOutputModel,
    parse_ios_observer_output,
)
from tools import console_tools
from tools import workflow_runner_ios_interface_admin_state as ios_admin
from tools import workflow_runner_ios_interface_ipv4 as ios_ipv4
from tools import workflow_runner_ios_ospf as ios_ospf
from tools import workflow_runner_tools as core


_WORKFLOW_ID = "gns3.guest.routing.ospf_adjacency.observe.cisco_ios"
_POLL_INTERVAL_SECONDS = 2.0
_MAX_WAIT_SECONDS = 120
_IOS_RELEASE = re.compile(r"^15\.[A-Za-z0-9()./+_-]{1,63}$")
_OSPF_NEIGHBOR_DETAIL = re.compile(
    r"Neighbor\s+([0-9.]+),\s*interface address\s+([0-9.]+)", re.IGNORECASE
)
_OSPF_NEIGHBOR_AREA_INTERFACE = re.compile(
    r"In the area\s+([0-9.]+)\s+via interface\s+(\S+)", re.IGNORECASE
)
_OSPF_NEIGHBOR_STATE_DETAIL = re.compile(
    r"Neighbor priority is\s+[0-9]+,\s*State is\s+([A-Za-z0-9_-]+)"
    r"(?:,\s*[0-9]+\s+state changes)?",
    re.IGNORECASE,
)


class IOSOSPFAdjacencyWaitParameters(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    guest_release: StrictStr = Field(min_length=3, max_length=80)
    process_id: StrictInt = Field(ge=1, le=65535)
    area_id: StrictInt = Field(ge=0, le=4294967295)
    router_id: StrictStr = Field(min_length=7, max_length=15)
    interface_name: StrictStr = Field(min_length=5, max_length=48)
    expected_ipv4_address: StrictStr = Field(min_length=7, max_length=15)
    expected_neighbor_router_id: StrictStr = Field(min_length=7, max_length=15)
    expected_neighbor_ipv4_address: StrictStr = Field(min_length=7, max_length=15)
    timeout_seconds: StrictInt = Field(default=60, ge=5, le=_MAX_WAIT_SECONDS)

    @field_validator("guest_release")
    @classmethod
    def validate_ios_release(cls, value: str) -> str:
        if _IOS_RELEASE.fullmatch(value) is None:
            raise ValueError("guest_release must be an exact Cisco IOS 15.x release")
        return value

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
            raise ValueError("the management interface cannot be used for OSPF adjacency observation")
        return value

    @field_validator("router_id", "expected_neighbor_router_id")
    @classmethod
    def validate_router_ids(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("router IDs must be canonical IPv4 values") from exc
        if (
            str(address) != value
            or address.is_unspecified
            or address.is_multicast
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
        ):
            raise ValueError("router IDs must be canonical unicast IPv4 values")
        return value

    @field_validator("expected_ipv4_address", "expected_neighbor_ipv4_address")
    @classmethod
    def validate_transit_addresses(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("transit addresses must be canonical IPv4 values") from exc
        if (
            str(address) != value
            or address.is_unspecified
            or address.is_multicast
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
        ):
            raise ValueError("transit addresses must be canonical unicast IPv4 values")
        return value

    @model_validator(mode="after")
    def validate_link_plan(self) -> IOSOSPFAdjacencyWaitParameters:
        local_id = ipaddress.IPv4Address(self.router_id)
        neighbor_id = ipaddress.IPv4Address(self.expected_neighbor_router_id)
        if local_id == neighbor_id:
            raise ValueError("local and neighbor router IDs must differ")
        local = ipaddress.IPv4Address(self.expected_ipv4_address)
        neighbor = ipaddress.IPv4Address(self.expected_neighbor_ipv4_address)
        network = ipaddress.IPv4Network(f"{local}/30", strict=False)
        if (
            local in {network.network_address, network.broadcast_address}
            or neighbor in {network.network_address, network.broadcast_address}
            or neighbor not in network
            or local == neighbor
        ):
            raise ValueError("local and neighbor addresses must be distinct usable hosts in one /30")
        return self


def normalize_ios_ospf_adjacency_wait_parameters(value: object) -> dict[str, Any]:
    """Strictly normalize the observer input while preserving its runtime timeout default."""
    try:
        parsed = IOSOSPFAdjacencyWaitParameters.model_validate(value, strict=True)
    except ValidationError:
        raise ValueError("parameters do not match the IOS OSPF adjacency schema") from None
    return parsed.model_dump(mode="json", exclude_unset=True)


class IOSOSPFRequestedOutput(IOSObserverOutputModel):
    process_id: StrictInt = Field(ge=1, le=65535)
    area_id: StrictInt = Field(ge=0, le=4294967295)
    router_id: StrictStr = Field(min_length=7, max_length=15)
    interface_name: StrictStr = Field(min_length=1, max_length=80)
    ipv4_address: StrictStr = Field(min_length=7, max_length=15)
    neighbor_router_id: StrictStr = Field(min_length=7, max_length=15)
    neighbor_ipv4_address: StrictStr = Field(min_length=7, max_length=15)
    prefix_length: Literal[30]
    timeout_seconds: StrictInt = Field(ge=5, le=_MAX_WAIT_SECONDS)


class IOSOSPFObserverEvidence(IOSObserverOutputModel):
    workflow_id: Literal[_WORKFLOW_ID]
    workflow_version: Literal["1.0.0"]
    operation_id: Literal["observe_ospf_adjacency"]
    command_id: Literal[
        "verify_ios_release",
        "verify_interface_admin_protocol",
        "verify_local_ospf_interface",
        "observe_expected_ospf_neighbor",
    ]
    command_fingerprint: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    output_fingerprint: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    status: Literal["completed"]
    raw_output_included: Literal[False]
    poll: StrictInt | None = Field(default=None, ge=1, le=128)


class IOSOSPFBasicLocalState(IOSObserverOutputModel):
    interface_name: StrictStr = Field(min_length=1, max_length=80)
    ipv4_address: StrictStr | None = Field(default=None, min_length=7, max_length=15)
    admin_state: Literal["up", "down", "administratively down"]
    protocol_state: Literal["up", "down"]


class IOSOSPFOperationalLocalState(IOSObserverOutputModel):
    interface_name: StrictStr = Field(min_length=1, max_length=80)
    ipv4_address: StrictStr = Field(min_length=7, max_length=15)
    admin_state: Literal["up", "down", "administratively down"]
    protocol_state: Literal["up", "down"]
    process_id: StrictInt = Field(ge=1, le=65535)
    area_id: StrictInt = Field(ge=0, le=4294967295)
    router_id: StrictStr = Field(min_length=7, max_length=15)


class IOSOSPFNeighborState(IOSObserverOutputModel):
    state: Literal["absent", "not_full", "full"]
    neighbor_router_id: StrictStr | None = Field(default=None, min_length=7, max_length=15)
    neighbor_ipv4_address: StrictStr | None = Field(default=None, min_length=7, max_length=15)
    area_id: StrictInt | None = Field(default=None, ge=0, le=4294967295)
    interface_name: StrictStr | None = Field(default=None, min_length=1, max_length=80)
    neighbor_state: Literal[
        "DOWN", "ATTEMPT", "INIT", "2WAY", "EXSTART", "EXCHANGE", "LOADING", "FULL"
    ] | None = None


class IOSOSPFObserverResult(IOSObserverOutputModel):
    status: Literal["preflight_blocked", "unknown", "not_ready", "full_observed"]
    workflow_id: Literal[_WORKFLOW_ID]
    workflow_version: Literal["1.0.0"]
    project_id: IOSObserverCanonicalUUID
    node_id: IOSObserverCanonicalUUID
    node_name: StrictStr | None = Field(max_length=128)
    template_id: IOSObserverCanonicalUUID | None
    requested: IOSOSPFRequestedOutput
    raw_console_output_included: Literal[False]
    configuration_changed: Literal[False]
    remote_endpoint_verified: Literal[False]
    routing_table_verified: Literal[False]
    reachability_verified: Literal[False]
    poll_count: StrictInt = Field(ge=0, le=128)
    reason: StrictStr | None = Field(default=None, max_length=128)
    elapsed_seconds: StrictFloat | None = Field(default=None, ge=0, le=600)
    evidence: list[IOSOSPFObserverEvidence] | None = Field(default=None, max_length=128)
    local_state: Union[IOSOSPFBasicLocalState, IOSOSPFOperationalLocalState] | None = None
    neighbor_state: IOSOSPFNeighborState | None = None


class IOSOSPFInvalidTarget(IOSObserverOutputModel):
    status: Literal["invalid_target"]
    message: Literal["Canonical project/node UUIDs are required."]


class IOSOSPFInvalidRequest(IOSObserverOutputModel):
    status: Literal["invalid_request"]
    message: Literal["Parameters do not match the supported IOS OSPF observer schema."]


class IOSOSPFInvalidParameters(IOSObserverOutputModel):
    status: Literal["invalid_parameters"]
    workflow_id: Literal[_WORKFLOW_ID]
    message: Literal["Parameters do not match the strict IOS OSPF adjacency schema."]


IOSOSPFObserverOutput = Annotated[
    Union[
        IOSOSPFInvalidTarget,
        IOSOSPFInvalidRequest,
        IOSOSPFInvalidParameters,
        IOSOSPFObserverResult,
        IOSObserverInvalidResponse,
    ],
    Field(discriminator="status"),
]
_IOS_OSPF_OUTPUT_ADAPTER = TypeAdapter(IOSOSPFObserverOutput)


def structure_ios_ospf_adjacency_wait_output(value: Any) -> IOSOSPFObserverOutput:
    return cast(IOSOSPFObserverOutput, parse_ios_observer_output(value, _IOS_OSPF_OUTPUT_ADAPTER))


def _area_number(value: str) -> int | None:
    if value.isdigit():
        return int(value)
    try:
        return int(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError:
        return None


def _parse_neighbor_detail(
    output: str,
    hostname: str,
    command: str,
    interface_name: str,
    expected_router_id: str,
    expected_address: str,
    expected_area: int,
) -> dict[str, Any] | None:
    if core._has_ios_error(output) or "--More--" in output:
        return None
    lines = ios_ipv4._lines_without_cli(output, hostname, command)
    if not lines:
        return {"state": "absent", "neighbor_router_id": None, "neighbor_ipv4_address": None}
    neighbor_rows = [_OSPF_NEIGHBOR_DETAIL.fullmatch(line) for line in lines]
    neighbor_matches = [match for match in neighbor_rows if match is not None]
    area_matches = [
        _OSPF_NEIGHBOR_AREA_INTERFACE.fullmatch(line)
        for line in lines
        if line.casefold().startswith("in the area ")
    ]
    area_matches = [match for match in area_matches if match is not None]
    state_matches = [
        _OSPF_NEIGHBOR_STATE_DETAIL.fullmatch(line)
        for line in lines
        if line.casefold().startswith("neighbor priority is ")
    ]
    state_matches = [match for match in state_matches if match is not None]
    if len(neighbor_matches) != 1 or len(area_matches) != 1 or len(state_matches) != 1:
        return None
    neighbor_id = neighbor_matches[0].group(1)
    address = neighbor_matches[0].group(2)
    area_raw, observed_interface = area_matches[0].groups()
    state = state_matches[0].group(1).upper()
    area = _area_number(area_raw)
    try:
        neighbor_id = str(ipaddress.IPv4Address(neighbor_id))
        address = str(ipaddress.IPv4Address(address))
    except ipaddress.AddressValueError:
        return None
    if (
        neighbor_id != expected_router_id
        or address != expected_address
        or area != expected_area
        or ios_ospf._normalized_interface_name(observed_interface)
        != ios_ospf._normalized_interface_name(interface_name)
    ):
        return None
    if state not in {"DOWN", "ATTEMPT", "INIT", "2WAY", "EXSTART", "EXCHANGE", "LOADING", "FULL"}:
        return None
    return {
        "state": "full" if state == "FULL" else "not_full",
        "neighbor_router_id": neighbor_id,
        "neighbor_ipv4_address": address,
        "area_id": area,
        "interface_name": observed_interface,
        "neighbor_state": state,
    }


def _evidence(
    command: str,
    command_id: str,
    output: str,
    poll: int | None = None,
) -> dict[str, Any]:
    evidence = {
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": "1.0.0",
        "operation_id": "observe_ospf_adjacency",
        "command_id": command_id,
        "command_fingerprint": core._fingerprint(command, "console-command"),
        "output_fingerprint": core._fingerprint(output, "console-output"),
        "status": "completed",
        "raw_output_included": False,
    }
    if poll is not None:
        evidence["poll"] = poll
    return evidence


def _result(
    status: str,
    project_id: str,
    node_id: str,
    target: dict[str, Any] | None,
    parameters: IOSOSPFAdjacencyWaitParameters,
    reason: str | None = None,
    evidence: list[dict[str, Any]] | None = None,
    local_state: dict[str, Any] | None = None,
    neighbor_state: dict[str, Any] | None = None,
    poll_count: int = 0,
    elapsed_seconds: float | None = None,
) -> str:
    payload: dict[str, Any] = {
        "status": status,
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": "1.0.0",
        "project_id": project_id,
        "node_id": node_id,
        "node_name": target.get("node_name") if target else None,
        "template_id": target.get("template_id") if target else None,
        "requested": {
            "process_id": parameters.process_id,
            "area_id": parameters.area_id,
            "router_id": parameters.router_id,
            "interface_name": parameters.interface_name,
            "ipv4_address": parameters.expected_ipv4_address,
            "neighbor_router_id": parameters.expected_neighbor_router_id,
            "neighbor_ipv4_address": parameters.expected_neighbor_ipv4_address,
            "prefix_length": 30,
            "timeout_seconds": parameters.timeout_seconds,
        },
        "raw_console_output_included": False,
        "configuration_changed": False,
        "remote_endpoint_verified": False,
        "routing_table_verified": False,
        "reachability_verified": False,
        "poll_count": poll_count,
    }
    if reason:
        payload["reason"] = reason
    if elapsed_seconds is not None:
        payload["elapsed_seconds"] = round(elapsed_seconds, 2)
    if evidence is not None:
        payload["evidence"] = evidence
    if local_state is not None:
        payload["local_state"] = local_state
    if neighbor_state is not None:
        payload["neighbor_state"] = neighbor_state
    return core._json(payload)


async def ios_ospf_adjacency_wait_impl(
    app: Any,
    project_id: str,
    node_id: str,
    parameters_raw: object,
) -> str:
    if not core._valid_uuid(project_id) or not core._valid_uuid(node_id):
        return core._json({"status": "invalid_target", "message": "Canonical project/node UUIDs are required."})
    try:
        parameters = IOSOSPFAdjacencyWaitParameters.model_validate(parameters_raw, strict=True)
    except Exception:
        return core._json(
            {
                "status": "invalid_parameters",
                "workflow_id": _WORKFLOW_ID,
                "message": "Parameters do not match the strict IOS OSPF adjacency schema.",
            }
        )

    started_at = time.monotonic()
    deadline = started_at + parameters.timeout_seconds
    try:
        target, port, error = await ios_ipv4._read_target_port(
            app, project_id, node_id, parameters.interface_name, deadline
        )
    except asyncio.TimeoutError:
        target, port, error = None, None, "target_read_timeout"
    if error or target is None or port is None:
        return _result(
            "preflight_blocked", project_id, node_id, target, parameters,
            error or "target_or_port_unknown", elapsed_seconds=time.monotonic() - started_at,
        )

    try:
        async with console_operation(app.console, target["node_name"]) as operation_token:
            latest_target, latest_port, error = await ios_ipv4._read_target_port(
                app, project_id, node_id, parameters.interface_name, deadline
            )
            if error or latest_target != target or latest_port != port:
                return _result(
                    "preflight_blocked", project_id, node_id, latest_target, parameters,
                    error or "target_or_port_changed_before_observation",
                    elapsed_seconds=time.monotonic() - started_at,
                )
            hostname, error = await core._read_prompt(app, target, deadline, operation_token)
            if error or not hostname:
                return _result(
                    "preflight_blocked", project_id, node_id, target, parameters,
                    error or "privileged_ios_prompt_not_observed",
                    elapsed_seconds=time.monotonic() - started_at,
                )
            try:
                drained = await core._bounded(
                    core.read_console_impl(
                        app,
                        target["node_name"],
                        mode="diff",
                        _console_operation_token=operation_token,
                    ),
                    deadline,
                )
            except asyncio.TimeoutError:
                drained = None
            if not isinstance(drained, str):
                return _result(
                    "unknown", project_id, node_id, target, parameters,
                    "console_buffer_drain_failed", elapsed_seconds=time.monotonic() - started_at,
                )
            if len(drained.encode("utf-8", errors="replace")) > core._MAX_CONSOLE_OUTPUT_BYTES:
                return _result(
                    "unknown", project_id, node_id, target, parameters,
                    "console_buffer_drain_too_large", elapsed_seconds=time.monotonic() - started_at,
                )
            drained_payload = core._parse_console_json(drained)
            if drained_payload and drained_payload.get("error"):
                return _result(
                    "unknown", project_id, node_id, target, parameters,
                    "console_buffer_drain_failed", elapsed_seconds=time.monotonic() - started_at,
                )

            async def read_show(
                command_id: str,
                interface_name: str | None = None,
                neighbor_router_id: str | None = None,
            ) -> tuple[str | None, str | None, str | None]:
                latest_target, latest_port, target_error = await ios_ipv4._read_target_port(
                    app, project_id, node_id, parameters.interface_name, deadline
                )
                if target_error or latest_target != target or latest_port != port:
                    return None, None, target_error or "target_or_port_changed_during_observation"
                try:
                    response = await core._bounded(
                        console_tools.send_readonly_ios_show_impl(
                            app,
                            target["node_name"],
                            command_id=command_id,
                            hostname=hostname,
                            interface_name=interface_name,
                            neighbor_router_id=neighbor_router_id,
                            _console_operation_token=operation_token,
                        ),
                        deadline,
                        10.0,
                    )
                except asyncio.TimeoutError:
                    return None, None, "console_send_uncertain"
                payload = core._parse_console_json(response)
                if payload and payload.get("status") == "uncertain":
                    return None, None, payload.get("error") or "console_response_uncertain"
                if payload and payload.get("send_status") in {"uncertain", "not_sent"}:
                    return None, None, f"console_send_{payload['send_status']}"
                if not payload or payload.get("error"):
                    return None, None, "readonly_ios_command_unavailable"
                output = payload.get("output")
                if not isinstance(output, str):
                    return None, None, "readonly_ios_output_unknown"
                try:
                    if len(output.encode("utf-8")) > core._MAX_CONSOLE_OUTPUT_BYTES:
                        return None, None, "readonly_ios_output_too_large"
                except UnicodeEncodeError:
                    return None, None, "readonly_ios_output_invalid_encoding"
                if payload.get("pattern_found") is not True or payload.get("timeout_occurred") is True:
                    return None, output, "readonly_ios_prompt_not_observed"
                if core._prompt_state(output) != ("privileged_prompt", hostname):
                    return None, output, "privileged_ios_prompt_not_observed_after_read"
                return output, core._fingerprint(output, "console-output"), None

            evidence: list[dict[str, Any]] = []
            show_version_command = "show version"
            show_version, version_fingerprint, error = await read_show("show_version")
            if error or show_version is None or version_fingerprint is None:
                return _result(
                    "unknown", project_id, node_id, target, parameters,
                    error or "ios_release_readback_unavailable", evidence,
                    elapsed_seconds=time.monotonic() - started_at,
                )
            release = ios_ipv4._observed_release(show_version)
            evidence.append(_evidence(show_version_command, "verify_ios_release", show_version))
            if release is None or release != parameters.guest_release:
                return _result(
                    "preflight_blocked", project_id, node_id, target, parameters,
                    "ios_release_attestation_mismatch", evidence,
                    elapsed_seconds=time.monotonic() - started_at,
                )

            brief_command = "show ip interface brief"
            brief_output, _, error = await read_show("interface_brief")
            if error or brief_output is None:
                return _result(
                    "unknown", project_id, node_id, target, parameters,
                    error or "interface_status_readback_unavailable", evidence,
                    elapsed_seconds=time.monotonic() - started_at,
                )
            evidence.append(_evidence(brief_command, "verify_interface_admin_protocol", brief_output))
            row = ios_ipv4._parse_interface_row(
                brief_output, hostname, brief_command, parameters.interface_name
            )
            if row is None:
                return _result(
                    "unknown", project_id, node_id, target, parameters,
                    "ios_interface_row_unknown_or_ambiguous", evidence,
                    elapsed_seconds=time.monotonic() - started_at,
                )
            admin_state = ios_admin._admin_state_from_brief(row)
            if (
                row["ipv4_address"] != parameters.expected_ipv4_address
                or admin_state != "up"
                or row["protocol_status"].casefold() != "up"
            ):
                local_state = {
                    "interface_name": row["interface"],
                    "ipv4_address": row["ipv4_address"],
                    "admin_state": admin_state,
                    "protocol_state": row["protocol_status"],
                }
                return _result(
                    "not_ready", project_id, node_id, target, parameters,
                    "local_interface_address_or_link_state_not_ready", evidence,
                    local_state=local_state,
                    elapsed_seconds=time.monotonic() - started_at,
                )

            poll_count = 0
            last_neighbor: dict[str, Any] | None = None
            local_state: dict[str, Any] | None = None
            while time.monotonic() < deadline:
                poll_count += 1
                interface_command = f"show ip ospf interface {parameters.interface_name}"
                interface_output, _, error = await read_show(
                    "ospf_interface", interface_name=parameters.interface_name
                )
                if error or interface_output is None:
                    return _result(
                        "unknown", project_id, node_id, target, parameters,
                        error or "ospf_interface_readback_unavailable", evidence,
                        poll_count=poll_count,
                        elapsed_seconds=time.monotonic() - started_at,
                    )
                evidence.append(
                    _evidence(interface_command, "verify_local_ospf_interface", interface_output, poll_count)
                )
                operational = ios_ospf._parse_ospf_interface_readback(
                    interface_output,
                    hostname,
                    interface_command,
                    parameters.interface_name,
                    parameters.process_id,
                    parameters.area_id,
                    parameters.router_id,
                    parameters.expected_ipv4_address,
                )
                if operational is None:
                    return _result(
                        "preflight_blocked", project_id, node_id, target, parameters,
                        "local_ospf_process_area_router_id_or_address_mismatch", evidence,
                        poll_count=poll_count,
                        elapsed_seconds=time.monotonic() - started_at,
                    )
                local_state = {
                    "interface_name": operational["interface_name"],
                    "ipv4_address": operational["ipv4_address"],
                    "admin_state": operational["interface_status"],
                    "protocol_state": operational["protocol_status"],
                    "process_id": operational["process_id"],
                    "area_id": operational["area_id"],
                    "router_id": operational["router_id"],
                }
                if (
                    operational["interface_status"].casefold() != "up"
                    or operational["protocol_status"].casefold() != "up"
                ):
                    return _result(
                        "not_ready", project_id, node_id, target, parameters,
                        "local_interface_or_line_protocol_not_up", evidence,
                        local_state=local_state,
                        poll_count=poll_count,
                        elapsed_seconds=time.monotonic() - started_at,
                    )

                neighbor_command = (
                    f"show ip ospf neighbor {parameters.interface_name} "
                    f"{parameters.expected_neighbor_router_id}"
                )
                neighbor_output, _, error = await read_show(
                    "ospf_neighbor",
                    interface_name=parameters.interface_name,
                    neighbor_router_id=parameters.expected_neighbor_router_id,
                )
                if error or neighbor_output is None:
                    return _result(
                        "unknown", project_id, node_id, target, parameters,
                        error or "ospf_neighbor_readback_unavailable", evidence,
                        local_state=local_state,
                        poll_count=poll_count,
                        elapsed_seconds=time.monotonic() - started_at,
                    )
                evidence.append(
                    _evidence(neighbor_command, "observe_expected_ospf_neighbor", neighbor_output, poll_count)
                )
                last_neighbor = _parse_neighbor_detail(
                    neighbor_output,
                    hostname,
                    neighbor_command,
                    parameters.interface_name,
                    parameters.expected_neighbor_router_id,
                    parameters.expected_neighbor_ipv4_address,
                    parameters.area_id,
                )
                if last_neighbor is None:
                    return _result(
                        "unknown", project_id, node_id, target, parameters,
                        "ospf_neighbor_output_unknown_or_mismatched", evidence,
                        local_state=local_state,
                        poll_count=poll_count,
                        elapsed_seconds=time.monotonic() - started_at,
                    )
                if last_neighbor["state"] == "full":
                    return _result(
                        "full_observed", project_id, node_id, target, parameters,
                        evidence=evidence,
                        local_state=local_state,
                        neighbor_state=last_neighbor,
                        poll_count=poll_count,
                        elapsed_seconds=time.monotonic() - started_at,
                    )
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    await asyncio.sleep(min(_POLL_INTERVAL_SECONDS, remaining))

            final_status = (
                "neighbor_absent"
                if last_neighbor and last_neighbor["state"] == "absent"
                else "neighbor_not_full_timeout"
                if last_neighbor is not None
                else "no_neighbor_sample_before_deadline"
            )
            return _result(
                "not_ready", project_id, node_id, target, parameters,
                final_status, evidence,
                local_state=local_state,
                neighbor_state=last_neighbor,
                poll_count=poll_count,
                elapsed_seconds=time.monotonic() - started_at,
            )
    except asyncio.TimeoutError:
        return _result(
            "unknown", project_id, node_id, target, parameters,
            "observation_deadline_exceeded", elapsed_seconds=time.monotonic() - started_at,
        )
    except Exception:
        return _result(
            "unknown", project_id, node_id, target, parameters,
            "readonly_ospf_observation_failed", elapsed_seconds=time.monotonic() - started_at,
        )
