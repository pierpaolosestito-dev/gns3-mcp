"""Read-only bounded Cisco IOS BGP peer-session observation."""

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
    StrictBool,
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
from tools import workflow_runner_ios_interface_ipv4 as ios_ipv4
from tools import workflow_runner_tools as core


_TOOL_ID = "gns3.guest.routing.bgp_peer.observe.cisco_ios"
_POLL_INTERVAL_SECONDS = 2.0
_MAX_WAIT_SECONDS = 120
_IOS_RELEASE = re.compile(r"^15\.[A-Za-z0-9()./+_-]{1,63}$")
_LOCAL_AS = re.compile(r"BGP router identifier\s+([0-9.]+),\s*local AS number\s+([0-9.]+)", re.IGNORECASE)


class IOSBGPNeighborWaitParameters(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    guest_release: StrictStr = Field(min_length=3, max_length=80)
    peer_ipv4_address: StrictStr = Field(min_length=7, max_length=15)
    local_asn: StrictInt = Field(ge=1, le=4294967295)
    expected_remote_asn: StrictInt = Field(ge=1, le=4294967295)
    timeout_seconds: StrictInt = Field(default=60, ge=5, le=_MAX_WAIT_SECONDS)

    @field_validator("guest_release")
    @classmethod
    def validate_ios_release(cls, value: str) -> str:
        if _IOS_RELEASE.fullmatch(value) is None:
            raise ValueError("guest_release must be an exact Cisco IOS 15.x release")
        return value

    @field_validator("peer_ipv4_address")
    @classmethod
    def validate_peer_address(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("peer_ipv4_address must be canonical IPv4") from exc
        if (
            str(address) != value
            or address.is_unspecified
            or address.is_multicast
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
        ):
            raise ValueError("peer_ipv4_address must be a canonical unicast IPv4 address")
        return value


def normalize_ios_bgp_neighbor_wait_parameters(value: object) -> dict[str, Any]:
    """Strictly normalize the observer input while preserving its runtime timeout default."""
    try:
        parsed = IOSBGPNeighborWaitParameters.model_validate(value, strict=True)
    except ValidationError:
        raise ValueError("parameters do not match the IOS BGP observer schema") from None
    return parsed.model_dump(mode="json", exclude_unset=True)


class IOSBGPRequestedOutput(IOSObserverOutputModel):
    guest_release: StrictStr = Field(min_length=3, max_length=80)
    peer_ipv4_address: StrictStr = Field(min_length=7, max_length=15)
    local_asn: StrictInt = Field(ge=1, le=4294967295)
    expected_remote_asn: StrictInt = Field(ge=1, le=4294967295)
    timeout_seconds: StrictInt = Field(ge=5, le=_MAX_WAIT_SECONDS)


class IOSBGPObserverEvidence(IOSObserverOutputModel):
    tool_id: Literal[_TOOL_ID]
    tool_version: Literal["1.0.0"] | None = None
    operation_id: Literal["verify_ios_release", "observe_bgp_peer_session"]
    command_id: Literal["show_version", "show_ip_bgp_summary"]
    command_fingerprint: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    output_fingerprint: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")
    status: Literal["completed"]
    raw_output_included: Literal[False]
    poll: StrictInt | None = Field(default=None, ge=1, le=128)


class IOSBGPPeerObservation(IOSObserverOutputModel):
    local_asn: StrictInt = Field(ge=1, le=4294967295)
    remote_asn: StrictInt | None = Field(default=None, ge=1, le=4294967295)
    session_state: Literal[
        "absent", "established", "idle", "connect", "active", "opensent", "openconfirm"
    ]
    prefixes_received: StrictInt | None = Field(default=None, ge=0, le=9_999_999_999)


class IOSBGPObserverResult(IOSObserverOutputModel):
    status: Literal["preflight_blocked", "unknown", "not_ready", "established_observed"]
    tool_id: Literal[_TOOL_ID]
    tool_version: Literal["1.0.0"]
    project_id: IOSObserverCanonicalUUID
    node_id: IOSObserverCanonicalUUID
    node_name: StrictStr | None = Field(max_length=128)
    template_id: IOSObserverCanonicalUUID | None
    requested: IOSBGPRequestedOutput
    raw_console_output_included: Literal[False]
    configuration_changed: Literal[False]
    peer_session_established_observed: StrictBool
    remote_endpoint_verified: Literal[False]
    routing_table_verified: Literal[False]
    route_policy_verified: Literal[False]
    reachability_verified: Literal[False]
    poll_count: StrictInt = Field(ge=0, le=128)
    reason: StrictStr | None = Field(default=None, max_length=128)
    elapsed_seconds: StrictFloat | None = Field(default=None, ge=0, le=600)
    evidence: list[IOSBGPObserverEvidence] | None = Field(default=None, max_length=128)
    observation: IOSBGPPeerObservation | None = None

    @model_validator(mode="after")
    def validate_established_flag(self) -> "IOSBGPObserverResult":
        if self.peer_session_established_observed != (self.status == "established_observed"):
            raise ValueError("established observation flag does not match status")
        return self


class IOSBGPInvalidTarget(IOSObserverOutputModel):
    status: Literal["invalid_target"]
    message: Literal["Canonical project/node UUIDs are required."]


class IOSBGPInvalidRequest(IOSObserverOutputModel):
    status: Literal["invalid_request"]
    message: Literal["Parameters do not match the supported IOS BGP observer schema."]


class IOSBGPInvalidParameters(IOSObserverOutputModel):
    status: Literal["invalid_parameters"]
    tool_id: Literal[_TOOL_ID]
    message: Literal["Parameters do not match the strict IOS BGP peer observation schema."]


IOSBGPObserverOutput = Annotated[
    Union[
        IOSBGPInvalidTarget,
        IOSBGPInvalidRequest,
        IOSBGPInvalidParameters,
        IOSBGPObserverResult,
        IOSObserverInvalidResponse,
    ],
    Field(discriminator="status"),
]
_IOS_BGP_OUTPUT_ADAPTER = TypeAdapter(IOSBGPObserverOutput)


def structure_ios_bgp_neighbor_wait_output(value: Any) -> IOSBGPObserverOutput:
    return cast(IOSBGPObserverOutput, parse_ios_observer_output(value, _IOS_BGP_OUTPUT_ADAPTER))


def _asn_number(value: str) -> int | None:
    if re.fullmatch(r"[0-9]{1,10}", value):
        asn = int(value)
        return asn if asn <= 4294967295 else None
    match = re.fullmatch(r"([0-9]{1,5})\.([0-9]{1,5})", value)
    if match is None:
        return None
    high, low = (int(part) for part in match.groups())
    if high > 65535 or low > 65535:
        return None
    return (high << 16) + low


def _parse_bgp_summary(
    output: str,
    hostname: str,
    command: str,
    peer_ipv4_address: str,
) -> dict[str, Any] | None:
    if core._has_ios_error(output) or "--More--" in output:
        return None
    lines = ios_ipv4._lines_without_cli(output, hostname, command)
    as_lines = [_LOCAL_AS.fullmatch(line) for line in lines if line.startswith("BGP router identifier")]
    as_lines = [match for match in as_lines if match is not None]
    if len(as_lines) != 1:
        return None
    local_router_id, local_as_text = as_lines[0].groups()
    try:
        if str(ipaddress.IPv4Address(local_router_id)) != local_router_id:
            return None
    except ipaddress.AddressValueError:
        return None
    local_asn = _asn_number(local_as_text)
    if local_asn is None:
        return None

    rows = [line.split() for line in lines if line.split() and line.split()[0] == peer_ipv4_address]
    if not rows:
        return {
            "local_asn": local_asn,
            "remote_asn": None,
            "session_state": "absent",
            "prefixes_received": None,
        }
    if len(rows) != 1 or len(rows[0]) != 10:
        return None
    remote_asn = _asn_number(rows[0][2])
    state_field = rows[0][-1]
    if remote_asn is None:
        return None
    if re.fullmatch(r"[0-9]{1,10}", state_field):
        return {
            "local_asn": local_asn,
            "remote_asn": remote_asn,
            "session_state": "established",
            "prefixes_received": int(state_field),
        }
    if state_field.casefold() not in {"idle", "connect", "active", "opensent", "openconfirm"}:
        return None
    return {
        "local_asn": local_asn,
        "remote_asn": remote_asn,
        "session_state": state_field.casefold(),
        "prefixes_received": None,
    }


def _evidence(output: str, poll: int | None = None) -> dict[str, Any]:
    evidence: dict[str, Any] = {
        "tool_id": _TOOL_ID,
        "tool_version": "1.0.0",
        "operation_id": "observe_bgp_peer_session",
        "command_id": "show_ip_bgp_summary",
        "command_fingerprint": core._fingerprint("show ip bgp summary", "console-command"),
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
    parameters: IOSBGPNeighborWaitParameters,
    reason: str | None = None,
    evidence: list[dict[str, Any]] | None = None,
    observation: dict[str, Any] | None = None,
    poll_count: int = 0,
    elapsed_seconds: float | None = None,
) -> str:
    payload: dict[str, Any] = {
        "status": status,
        "tool_id": _TOOL_ID,
        "tool_version": "1.0.0",
        "project_id": project_id,
        "node_id": node_id,
        "node_name": target.get("node_name") if target else None,
        "template_id": target.get("template_id") if target else None,
        "requested": {
            "guest_release": parameters.guest_release,
            "peer_ipv4_address": parameters.peer_ipv4_address,
            "local_asn": parameters.local_asn,
            "expected_remote_asn": parameters.expected_remote_asn,
            "timeout_seconds": parameters.timeout_seconds,
        },
        "raw_console_output_included": False,
        "configuration_changed": False,
        "peer_session_established_observed": status == "established_observed",
        "remote_endpoint_verified": False,
        "routing_table_verified": False,
        "route_policy_verified": False,
        "reachability_verified": False,
        "poll_count": poll_count,
    }
    if reason:
        payload["reason"] = reason
    if elapsed_seconds is not None:
        payload["elapsed_seconds"] = round(elapsed_seconds, 2)
    if evidence is not None:
        payload["evidence"] = evidence
    if observation is not None:
        payload["observation"] = observation
    return core._json(payload)


async def ios_bgp_neighbor_wait_impl(
    app: Any,
    project_id: str,
    node_id: str,
    parameters_raw: object,
) -> str:
    if not core._valid_uuid(project_id) or not core._valid_uuid(node_id):
        return core._json({"status": "invalid_target", "message": "Canonical project/node UUIDs are required."})
    try:
        parameters = IOSBGPNeighborWaitParameters.model_validate(parameters_raw, strict=True)
    except Exception:
        return core._json(
            {
                "status": "invalid_parameters",
                "tool_id": _TOOL_ID,
                "message": "Parameters do not match the strict IOS BGP peer observation schema.",
            }
        )

    started_at = time.monotonic()
    deadline = started_at + parameters.timeout_seconds
    try:
        target, error = await core._target_snapshot(app, project_id, node_id, deadline)
    except asyncio.TimeoutError:
        target, error = None, "target_read_timeout"
    if error or target is None:
        return _result(
            "preflight_blocked", project_id, node_id, target, parameters,
            error or "target_unknown", elapsed_seconds=time.monotonic() - started_at,
        )
    if (
        not core._valid_uuid(target.get("template_id"))
        or target.get("node_type") not in {"dynamips", "iou", "qemu"}
    ):
        return _result(
            "preflight_blocked", project_id, node_id, target, parameters,
            "unsupported_or_unidentified_ios_target",
            elapsed_seconds=time.monotonic() - started_at,
        )

    try:
        async with console_operation(app.console, target["node_name"]) as operation_token:
            evidence: list[dict[str, Any]] = []

            async def read_show(command_id: str) -> tuple[str | None, str | None]:
                latest, target_error = await core._target_snapshot(app, project_id, node_id, deadline)
                if target_error or latest != target:
                    return None, target_error or "target_changed_during_observation"
                try:
                    response = await core._bounded(
                        console_tools.send_readonly_ios_show_impl(
                            app,
                            target["node_name"],
                            command_id=command_id,
                            hostname=hostname,
                            _console_operation_token=operation_token,
                        ),
                        deadline,
                        10.0,
                    )
                except asyncio.TimeoutError:
                    return None, "console_send_uncertain"
                payload = core._parse_console_json(response)
                if payload and payload.get("status") == "uncertain":
                    return None, payload.get("error") or "console_response_uncertain"
                if payload and payload.get("send_status") in {"uncertain", "not_sent"}:
                    return None, f"console_send_{payload['send_status']}"
                if not payload or payload.get("error"):
                    return None, "readonly_ios_command_unavailable"
                output = payload.get("output")
                if not isinstance(output, str):
                    return None, "readonly_ios_output_unknown"
                try:
                    if len(output.encode("utf-8")) > core._MAX_CONSOLE_OUTPUT_BYTES:
                        return None, "readonly_ios_output_too_large"
                except UnicodeEncodeError:
                    return None, "readonly_ios_output_invalid_encoding"
                if payload.get("pattern_found") is not True or payload.get("timeout_occurred") is True:
                    return None, "readonly_ios_prompt_not_observed"
                if core._prompt_state(output) != ("privileged_prompt", hostname):
                    return None, "privileged_ios_prompt_not_observed_after_read"
                return output, None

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

            version_output, error = await read_show("show_version")
            if error or version_output is None:
                return _result(
                    "unknown", project_id, node_id, target, parameters,
                    error or "ios_release_readback_unavailable", evidence,
                    elapsed_seconds=time.monotonic() - started_at,
                )
            release = ios_ipv4._observed_release(version_output)
            evidence.append(
                {
                    "tool_id": _TOOL_ID,
                    "operation_id": "verify_ios_release",
                    "command_id": "show_version",
                    "command_fingerprint": core._fingerprint("show version", "console-command"),
                    "output_fingerprint": core._fingerprint(version_output, "console-output"),
                    "status": "completed",
                    "raw_output_included": False,
                }
            )
            if release is None or release != parameters.guest_release:
                return _result(
                    "preflight_blocked", project_id, node_id, target, parameters,
                    "ios_release_attestation_mismatch", evidence,
                    elapsed_seconds=time.monotonic() - started_at,
                )

            poll_count = 0
            last_observation: dict[str, Any] | None = None
            reason = "no_peer_sample_before_deadline"
            while time.monotonic() < deadline:
                poll_count += 1
                summary_output, error = await read_show("bgp_summary")
                if error or summary_output is None:
                    return _result(
                        "unknown", project_id, node_id, target, parameters,
                        error or "bgp_summary_unavailable", evidence,
                        observation=last_observation,
                        poll_count=poll_count,
                        elapsed_seconds=time.monotonic() - started_at,
                    )
                evidence.append(_evidence(summary_output, poll_count))
                last_observation = _parse_bgp_summary(
                    summary_output,
                    hostname,
                    "show ip bgp summary",
                    parameters.peer_ipv4_address,
                )
                if last_observation is None:
                    return _result(
                        "unknown", project_id, node_id, target, parameters,
                        "bgp_summary_unknown_or_ambiguous", evidence,
                        poll_count=poll_count,
                        elapsed_seconds=time.monotonic() - started_at,
                    )
                if last_observation["local_asn"] != parameters.local_asn:
                    return _result(
                        "preflight_blocked", project_id, node_id, target, parameters,
                        "local_asn_does_not_match_expected", evidence,
                        observation=last_observation,
                        poll_count=poll_count,
                        elapsed_seconds=time.monotonic() - started_at,
                    )
                if last_observation["session_state"] == "absent":
                    reason = "peer_not_configured_or_not_visible"
                elif last_observation["remote_asn"] != parameters.expected_remote_asn:
                    return _result(
                        "preflight_blocked", project_id, node_id, target, parameters,
                        "remote_asn_does_not_match_expected", evidence,
                        observation=last_observation,
                        poll_count=poll_count,
                        elapsed_seconds=time.monotonic() - started_at,
                    )
                elif last_observation["session_state"] == "established":
                    return _result(
                        "established_observed", project_id, node_id, target, parameters,
                        evidence=evidence,
                        observation=last_observation,
                        poll_count=poll_count,
                        elapsed_seconds=time.monotonic() - started_at,
                    )
                else:
                    reason = "peer_session_not_established"
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    await asyncio.sleep(min(_POLL_INTERVAL_SECONDS, remaining))

            return _result(
                "not_ready", project_id, node_id, target, parameters,
                reason or "no_peer_sample_before_deadline",
                evidence,
                observation=last_observation,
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
            "readonly_bgp_observation_failed", elapsed_seconds=time.monotonic() - started_at,
        )
