"""Guarded console runner for one VPCS static IPv4 host configuration."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import re
from typing import Any

from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from tools.console_tools import read_console_impl, send_and_wait_console_impl
from workflow_catalog import (
    VPCS_DHCP_IPV4_WORKFLOW_ID,
    VPCS_STATIC_IPV4_WORKFLOW_ID,
    VPCS_SUPPORTED_RELEASES,
)

from tools.workflow_runner_tools import (
    _COMMAND_TIMEOUT_SECONDS,
    _MAX_CONSOLE_OUTPUT_BYTES,
    _PROMPT_WAIT_SECONDS,
    _bounded,
    _fingerprint,
    _json,
    _parse_console_json,
    _remaining,
    _target_snapshot,
)


_WORKFLOW_ID = VPCS_STATIC_IPV4_WORKFLOW_ID
_DHCP_WORKFLOW_ID = VPCS_DHCP_IPV4_WORKFLOW_ID
_PROMPT_PATTERN = r"(?m)^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}>\s*$"
_PROMPT_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]{0,31}>)[ \t]*$")
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_VERSION_RE = re.compile(
    r"^Welcome to Virtual PC Simulator, version ([0-9]+\.[0-9]+\.[0-9]+)$"
)
_IP_ERROR_RE = re.compile(
    r"(?im)^\s*(?:Invalid address|Invalid host address|Invalid gateway address|"
    r"Invalid options|not same subnet|Address not changed|failed:|Incomplete command)\b"
)
_DHCP_ERROR_RE = re.compile(
    r"(?im)^\s*(?:Can't find dhcp server|Can't get ip address from dhcp server|"
    r"out of memory)\s*$|\buse my ip\b"
)
_DHCP_COMMAND_TIMEOUT_SECONDS = 30
_LIMITATIONS = [
    "Only source-audited VPCS releases 0.6.1, 0.6.2, and 0.8.1 through 0.8.5 are supported.",
    (
        "The workflow changes one static IPv4 address and same-subnet gateway; DNS, DHCP, IPv6, "
        "and multi-PC selection are out of scope."
    ),
    "The workflow saves startup.vpc and verifies runtime state; it does not restart the node or test reachability.",
    "Saving startup.vpc replaces any existing VPCS startup script; custom script commands are not read or merged.",
    "An exact existing assignment skips the IP command and saves current state; a different non-empty address blocks.",
]


def _clean_output(value: str) -> str:
    return _ANSI_RE.sub("", value).replace("\r", "")


def _prompt_from_output(value: str) -> tuple[str | None, str | None]:
    lines = [line.strip() for line in _clean_output(value).splitlines() if line.strip()]
    if not lines:
        return None, "prompt_missing"
    if any(re.fullmatch(r"(?i)(?:login|username|password)\s*:", line) for line in lines[-3:]):
        return None, "login_challenge"
    match = _PROMPT_RE.fullmatch(lines[-1])
    if match is None:
        return None, "vpcs_prompt_not_observed"
    return match.group(1), None


async def _read_vpcs_prompt(
    app: Any, target: dict[str, Any], deadline: float, operation_token: object
) -> tuple[str | None, str | None]:
    try:
        raw = await _bounded(
            read_console_impl(
                app,
                target["node_name"],
                mode="last_page",
                _console_operation_token=operation_token,
            ),
            deadline,
            12.0,
        )
    except asyncio.TimeoutError:
        return None, "console_read_timeout"
    except Exception:
        return None, "console_read_error"
    if not isinstance(raw, str):
        return None, "console_read_error"
    try:
        if len(raw.encode("utf-8")) > _MAX_CONSOLE_OUTPUT_BYTES:
            return None, "console_output_too_large"
    except UnicodeEncodeError:
        return None, "console_output_invalid_encoding"
    payload = _parse_console_json(raw)
    if payload and payload.get("error"):
        return None, "console_unavailable"
    output = payload.get("output") if payload and isinstance(payload.get("output"), str) else raw
    prompt, error = _prompt_from_output(output)
    if prompt:
        return prompt, None
    if error in {"login_challenge"}:
        return None, error

    try:
        response = await _bounded(
            send_and_wait_console_impl(
                app,
                target["node_name"],
                command=None,
                wait_pattern=_PROMPT_PATTERN,
                timeout=_PROMPT_WAIT_SECONDS,
                _console_operation_token=operation_token,
            ),
            deadline,
            _PROMPT_WAIT_SECONDS + 2.0,
        )
    except asyncio.TimeoutError:
        return None, "prompt_wait_timeout"
    except Exception:
        return None, "prompt_wait_error"
    wait_payload = _parse_console_json(response)
    if not wait_payload or not isinstance(wait_payload.get("output"), str):
        return None, "prompt_wait_error"
    prompt, error = _prompt_from_output(wait_payload["output"])
    if error or not prompt:
        return None, error or "vpcs_prompt_not_observed"
    if wait_payload.get("timeout_occurred") is True or wait_payload.get("pattern_found") is not True:
        return None, "prompt_wait_timeout"
    return prompt, None


async def _run_vpcs_command(
    app: Any,
    target: dict[str, Any],
    prompt: str,
    command: str,
    deadline: float,
    operation_token: object,
    *,
    mutation: bool = False,
    timeout_seconds: int = _COMMAND_TIMEOUT_SECONDS,
) -> tuple[dict[str, Any] | None, str | None]:
    try:
        response = await _bounded(
            send_and_wait_console_impl(
                app,
                target["node_name"],
                command=command + "\n",
                wait_pattern=rf"(?m)^{re.escape(prompt)}\s*$",
                timeout=timeout_seconds,
                raw=True,
                handle_pagination=False,
                _console_operation_token=operation_token,
                _operation_mutation=mutation,
            ),
            deadline,
            timeout_seconds + 2.0,
        )
    except asyncio.TimeoutError:
        return None, "console_command_timeout"
    except MutationPolicyError:
        return None, "blocked_by_policy"
    except Exception:
        return None, "console_command_error"
    payload = _parse_console_json(response)
    if not payload or not isinstance(payload.get("output"), str):
        return None, "console_response_invalid"
    output = payload["output"]
    try:
        if len(output.encode("utf-8")) > _MAX_CONSOLE_OUTPUT_BYTES:
            return None, "console_output_too_large"
    except UnicodeEncodeError:
        return None, "console_output_invalid_encoding"
    if payload.get("send_status") == "uncertain":
        return None, "console_send_uncertain"
    if payload.get("send_status") == "not_sent":
        return None, "console_send_not_sent"
    if payload.get("send_status") != "sent":
        return None, "console_send_status_unknown"
    if payload.get("status") != "sent":
        return None, (
            "console_outcome_uncertain"
            if payload.get("send_status") == "sent"
            else "console_outcome_status_unknown"
        )
    if payload.get("error"):
        return None, payload["error"] if payload.get("status") == "uncertain" else "console_command_error"
    if payload.get("timeout_occurred") is True or payload.get("pattern_found") is not True:
        return None, "console_prompt_not_observed"
    clean = _clean_output(output)
    if _IP_ERROR_RE.search(clean) or _DHCP_ERROR_RE.search(clean):
        return None, "guest_command_reported_error"
    if _prompt_from_output(clean)[0] != prompt:
        return None, "vpcs_prompt_changed"
    return {"output": clean, "output_fingerprint": _fingerprint(clean, "console-output")}, None


def _parse_release(output: str) -> str | None:
    matches = [
        match.group(1)
        for line in _clean_output(output).splitlines()
        if (match := _VERSION_RE.fullmatch(line.strip())) is not None
    ]
    if len(matches) != 1 or matches[0] not in VPCS_SUPPORTED_RELEASES:
        return None
    return matches[0]


def _parse_ipv4_state(output: str) -> dict[str, Any] | None:
    fields: dict[str, list[str]] = {"NAME": [], "IP/MASK": [], "GATEWAY": []}
    dhcp_servers: list[str] = []
    dhcp_leases: list[tuple[int, int, int, int]] = []
    for line in _clean_output(output).splitlines():
        server_match = re.match(r"^\s*DHCP SERVER\s*:\s*(.*?)\s*$", line, re.IGNORECASE)
        if server_match:
            dhcp_servers.append(server_match.group(1))
        lease_match = re.match(
            r"^\s*DHCP LEASE\s*:\s*([0-9]{1,10}),\s*([0-9]{1,10})/"
            r"([0-9]{1,10})/([0-9]{1,10})\s*$",
            line,
            re.IGNORECASE,
        )
        if lease_match:
            dhcp_leases.append(tuple(int(value) for value in lease_match.groups()))
        match = re.match(r"^\s*(NAME|IP/MASK|GATEWAY)\s*:\s*(.*?)\s*$", line, re.IGNORECASE)
        if match:
            fields[match.group(1).upper()].append(match.group(2))
    if (
        any(len(values) != 1 for values in fields.values())
        or len(dhcp_servers) > 1
        or len(dhcp_leases) > 1
    ):
        return None
    pc_match = re.search(r"\[([1-9][0-9]?)\]$", fields["NAME"][0])
    if pc_match is None:
        return None
    address_prefix = fields["IP/MASK"][0]
    gateway_text = fields["GATEWAY"][0]
    match = re.fullmatch(r"((?:[0-9]{1,3}\.){3}[0-9]{1,3})/([0-9]{1,2})", address_prefix)
    if match is None:
        return None
    try:
        address = ipaddress.IPv4Address(match.group(1))
        gateway = ipaddress.IPv4Address(gateway_text)
        prefix = int(match.group(2))
    except (ipaddress.AddressValueError, ValueError):
        return None
    if str(address) != match.group(1) or str(gateway) != gateway_text or not 0 <= prefix <= 32:
        return None
    dhcp_server_ipv4 = None
    dhcp_lease_seconds = None
    dhcp_lease_remaining_seconds = None
    if dhcp_servers:
        try:
            server = ipaddress.IPv4Address(dhcp_servers[0])
        except ipaddress.AddressValueError:
            return None
        if (
            str(server) != dhcp_servers[0]
            or server.is_unspecified
            or server.is_multicast
            or server.is_loopback
            or server.is_link_local
            or server.is_reserved
        ):
            return None
        if len(dhcp_leases) != 1:
            return None
        remaining, lease, renew, rebind = dhcp_leases[0]
        if lease <= 0 or not 0 <= remaining <= lease or not 0 <= renew <= lease or not 0 <= rebind <= lease:
            return None
        dhcp_server_ipv4 = str(server)
        dhcp_lease_seconds = lease
        dhcp_lease_remaining_seconds = remaining
    elif dhcp_leases:
        return None
    return {
        "ipv4_address": str(address),
        "prefix_length": prefix,
        "gateway_ipv4": str(gateway),
        "current_pc_index": int(pc_match.group(1)),
        "dhcp_server_present": dhcp_server_ipv4 is not None,
        "dhcp_server_ipv4": dhcp_server_ipv4,
        "dhcp_lease_seconds": dhcp_lease_seconds,
        "dhcp_lease_remaining_seconds": dhcp_lease_remaining_seconds,
    }


def _configured_state(state: dict[str, Any], address: str, prefix: int, gateway: str) -> bool:
    return (
        state["ipv4_address"] == address
        and state["prefix_length"] == prefix
        and state["gateway_ipv4"] == gateway
        and state["current_pc_index"] == 1
        and state["dhcp_server_present"] is False
    )


def _empty_state(state: dict[str, Any]) -> bool:
    return (
        state["ipv4_address"] == "0.0.0.0"
        and state["prefix_length"] == 0
        and state["gateway_ipv4"] == "0.0.0.0"
        and state["current_pc_index"] == 1
        and state["dhcp_server_present"] is False
    )


async def _observe_vpcs(
    app: Any,
    project_id: str,
    node_id: str,
    deadline: float,
    operation_token: object,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    target, error = await _target_snapshot(app, project_id, node_id, deadline)
    if error or target is None:
        return None, None, error or "target_unknown"
    if target.get("node_type") != "vpcs":
        return None, None, "vpcs_node_type_required"
    prompt, prompt_error = await _read_vpcs_prompt(app, target, deadline, operation_token)
    if prompt_error or not prompt:
        return None, None, prompt_error or "normal_vpcs_prompt_not_observed"
    try:
        drained = await _bounded(
            read_console_impl(
                app,
                target["node_name"],
                mode="diff",
                _console_operation_token=operation_token,
            ),
            deadline,
        )
    except asyncio.TimeoutError:
        return None, None, "console_read_timeout"
    except Exception:
        return None, None, "console_read_error"
    if not isinstance(drained, str):
        return None, None, "console_read_error"
    try:
        if len(drained.encode("utf-8")) > _MAX_CONSOLE_OUTPUT_BYTES:
            return None, None, "console_output_too_large"
    except UnicodeEncodeError:
        return None, None, "console_output_invalid_encoding"
    drained_payload = _parse_console_json(drained)
    if drained_payload and drained_payload.get("error"):
        return None, None, "console_unavailable"

    command_fingerprints: dict[str, str] = {}

    async def read(command_id: str, command: str) -> tuple[str | None, str | None]:
        current_target, target_error = await _target_snapshot(app, project_id, node_id, deadline)
        if target_error or current_target != target:
            return None, target_error or "target_changed_during_preflight"
        result, command_error = await _run_vpcs_command(
            app, target, prompt, command, deadline, operation_token
        )
        if command_error or result is None:
            return None, command_error or "console_command_unknown"
        command_fingerprints[command_id] = result["output_fingerprint"]
        return result["output"], None

    version_output, error = await read("read_vpcs_version", "version")
    if error or version_output is None:
        return None, None, error or "vpcs_version_unreadable"
    release = _parse_release(version_output)
    if release is None:
        return None, None, "vpcs_release_unsupported_or_unknown"
    state_output, error = await read("read_vpcs_ipv4", "show ip")
    if error or state_output is None:
        return None, None, error or "vpcs_ipv4_unreadable"
    state = _parse_ipv4_state(state_output)
    if state is None:
        return None, None, "vpcs_ipv4_state_unknown"
    return (
        target,
        {
            "prompt": prompt,
            "vpcs_version": release,
            **state,
            "command_output_fingerprints": command_fingerprints,
        },
        None,
    )


def _plan(
    target: dict[str, Any],
    observed: dict[str, Any],
    attestations: dict[str, Any],
    address: str,
    prefix: int,
    gateway: str,
    definition_version: str,
) -> dict[str, Any]:
    configure_command = f"ip {address} {gateway} {prefix}"
    configuration_preexisting = _configured_state(observed, address, prefix, gateway)
    commands = ["save startup.vpc"]
    if not configuration_preexisting:
        commands.insert(0, configure_command)
    return {
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": definition_version,
        "target": target,
        "attestations": attestations,
        "requested": {
            "ipv4_address": address,
            "prefix_length": prefix,
            "gateway_ipv4": gateway,
        },
        "observed": {
            "vpcs_version": observed["vpcs_version"],
            "ipv4_address": observed["ipv4_address"],
            "prefix_length": observed["prefix_length"],
            "gateway_ipv4": observed["gateway_ipv4"],
            "current_pc_index": observed["current_pc_index"],
            "dhcp_server_present": observed["dhcp_server_present"],
        },
        "configuration_preexisting": configuration_preexisting,
        "commands": commands,
    }


def _preview(
    plan: dict[str, Any],
    target: dict[str, Any],
    observed: dict[str, Any],
    address: str,
    prefix: int,
    gateway: str,
    plan_hash: str,
) -> dict[str, Any]:
    commands = []
    if not plan["configuration_preexisting"]:
        commands.append(
            {"command_id": "configure_vpcs_ipv4", "command": plan["commands"][0]}
        )
    commands.append({"command_id": "save_vpcs_startup", "command": "save startup.vpc"})
    return {
        "status": "preview",
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": plan["workflow_version"],
        "project_id": target["project_id"],
        "node_id": target["node_id"],
        "node_name": target["node_name"],
        "node_type": "vpcs",
        "vpcs_pc_index": observed["current_pc_index"],
        "guest_release": observed["vpcs_version"],
        "requested_ipv4_address": address,
        "prefix_length": prefix,
        "requested_gateway_ipv4": gateway,
        "configuration_preexisting": plan["configuration_preexisting"],
        "observed_ipv4_address": observed["ipv4_address"],
        "observed_prefix_length": observed["prefix_length"],
        "observed_gateway_ipv4": observed["gateway_ipv4"],
        "commands": commands,
        "preflight_evidence": [
            {
                "command_id": command_id,
                "output_fingerprint": fingerprint,
                "raw_output_included": False,
            }
            for command_id, fingerprint in observed["command_output_fingerprints"].items()
        ],
        "plan_sha256": plan_hash,
        "confirmation_required": True,
        "raw_console_output_included": False,
        "limitations": _LIMITATIONS,
        "next_action": (
            "Review the save-only command and repeat with confirm=True and this plan_sha256."
            if plan["configuration_preexisting"]
            else "Review the two server-owned commands and repeat with confirm=True and this plan_sha256."
        ),
    }


async def workflow_run_vpcs_locked_impl(
    *,
    app: Any,
    project_id: str,
    node_id: str,
    parameters: Any,
    attestations: dict[str, Any],
    definition: Any,
    confirm: bool,
    expected_plan_sha256: str | None,
    operation_token: object,
    deadline: float,
) -> str:
    """Preview or execute the VPCS IPv4 workflow under the shared console lock."""
    address = parameters.ipv4_address
    prefix = parameters.prefix_length
    gateway = parameters.gateway_ipv4
    try:
        target, observed, error = await _observe_vpcs(
            app, project_id, node_id, deadline, operation_token
        )
    except asyncio.TimeoutError:
        target, observed, error = None, None, "preflight_timeout"
    if error or target is None or observed is None:
        return _json(
            {
                "status": "preflight_blocked",
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "reason": error or "vpcs_state_unknown",
                "message": (
                    "The exact running VPCS node, supported release, normal prompt, or IPv4 state "
                    "could not be verified."
                ),
                "raw_console_output_included": False,
            }
        )
    if observed["vpcs_version"] != attestations["guest_release"]:
        return _json(
            {
                "status": "preflight_blocked",
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "reason": "release_attestation_mismatch",
                "message": (
                    "The VPCS release does not exactly match the caller attestation; no configuration "
                    "command was issued."
                ),
                "raw_console_output_included": False,
            }
        )
    if not _empty_state(observed) and not _configured_state(observed, address, prefix, gateway):
        return _json(
            {
                "status": "preflight_blocked",
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "reason": "existing_ipv4_state_conflict",
                "message": (
                    "The VPCS IPv4 state is neither empty nor the exact requested static assignment; "
                    "no change was made."
                ),
                "raw_console_output_included": False,
            }
        )

    plan = _plan(target, observed, attestations, address, prefix, gateway, definition.version)
    plan_hash = _fingerprint(plan, "workflow-plan")
    if not confirm:
        preview = _preview(plan, target, observed, address, prefix, gateway, plan_hash)
        return _json(preview)
    if not isinstance(expected_plan_sha256, str) or not hmac.compare_digest(
        expected_plan_sha256.casefold(), plan_hash
    ):
        preview = _preview(plan, target, observed, address, prefix, gateway, plan_hash)
        preview["status"] = "plan_changed"
        preview["message"] = "The VPCS target or IPv4 state changed; review this fresh preview before confirming again."
        return _json(preview)

    try:
        current_target, current_observed, error = await _observe_vpcs(
            app, project_id, node_id, deadline, operation_token
        )
    except asyncio.TimeoutError:
        current_target, current_observed, error = None, None, "confirmation_timeout"
    if error or current_target is None or current_observed is None:
        return _json(
            {
                "status": "preflight_blocked",
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "reason": error or "vpcs_state_unknown",
                "message": "The confirmed VPCS target could not be revalidated; no mutation was attempted.",
                "raw_console_output_included": False,
            }
        )
    if current_observed["vpcs_version"] != attestations["guest_release"]:
        return _json(
            {
                "status": "preflight_blocked",
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "reason": "release_attestation_mismatch",
                "message": (
                    "The VPCS release changed or does not match the caller attestation; "
                    "no mutation was attempted."
                ),
                "raw_console_output_included": False,
            }
        )
    if not _empty_state(current_observed) and not _configured_state(
        current_observed, address, prefix, gateway
    ):
        return _json(
            {
                "status": "preflight_blocked",
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "reason": "existing_ipv4_state_conflict",
                "message": "A conflicting VPCS IPv4 assignment appeared after preview; no mutation was attempted.",
                "raw_console_output_included": False,
            }
        )
    current_plan = _plan(
        current_target,
        current_observed,
        attestations,
        address,
        prefix,
        gateway,
        definition.version,
    )
    if not hmac.compare_digest(plan_hash, _fingerprint(current_plan, "workflow-plan")):
        preview = _preview(
            current_plan,
            current_target,
            current_observed,
            address,
            prefix,
            gateway,
            _fingerprint(current_plan, "workflow-plan"),
        )
        preview["status"] = "plan_changed"
        preview["message"] = "VPCS state changed during confirmation preflight; review this fresh preview."
        return _json(preview)

    configure_command = f"ip {address} {gateway} {prefix}"
    save_command = "save startup.vpc"
    evidence: list[dict[str, Any]] = [
        {
            "command_id": "read_vpcs_version",
            "command_fingerprint": _fingerprint("version", "console-command"),
            "output_fingerprint": current_observed["command_output_fingerprints"][
                "read_vpcs_version"
            ],
            "status": "completed",
        },
        {
            "command_id": "read_vpcs_ipv4_preflight",
            "command_fingerprint": _fingerprint("show ip", "console-command"),
            "output_fingerprint": current_observed["command_output_fingerprints"][
                "read_vpcs_ipv4"
            ],
            "status": "completed",
        },
    ]

    async def recheck_target() -> tuple[dict[str, Any] | None, str | None]:
        latest, target_error = await _target_snapshot(app, project_id, node_id, deadline)
        if target_error or latest != current_target:
            return None, target_error or "target_changed_before_dispatch"
        return latest, None

    async def dispatch_mutation(
        command_id: str, command: str, phase: str
    ) -> tuple[dict[str, Any] | None, str | None]:
        try:
            ensure_mutations_allowed("VPCS guest workflow")
        except MutationPolicyError:
            return None, "blocked_by_policy"
        except Exception:
            return None, "policy_unavailable"
        latest, target_error = await recheck_target()
        if target_error or latest is None:
            return None, target_error or "target_changed_before_dispatch"
        result, command_error = await _run_vpcs_command(
            app,
            latest,
            current_observed["prompt"],
            command,
            deadline,
            operation_token,
            mutation=True,
        )
        if result is None:
            if command_error in {"blocked_by_policy", "console_send_not_sent"}:
                return None, command_error
            return None, f"{phase}:{command_error or 'command_outcome_unknown'}"
        evidence.append(
            {
                "command_id": command_id,
                "command_fingerprint": _fingerprint(command, "console-command"),
                "output_fingerprint": result["output_fingerprint"],
                "status": "completed",
            }
        )
        return result, None

    async def readback(command_id: str, phase: str) -> tuple[dict[str, Any] | None, str | None]:
        latest, target_error = await recheck_target()
        if target_error or latest is None:
            return None, target_error or "target_changed_before_readback"
        result, command_error = await _run_vpcs_command(
            app,
            latest,
            current_observed["prompt"],
            "show ip",
            deadline,
            operation_token,
        )
        if result is None:
            return None, f"{phase}:{command_error or 'readback_unknown'}"
        state = _parse_ipv4_state(result["output"])
        if state is None:
            return None, f"{phase}:vpcs_ipv4_state_unknown"
        evidence.append(
            {
                "command_id": command_id,
                "command_fingerprint": _fingerprint("show ip", "console-command"),
                "output_fingerprint": result["output_fingerprint"],
                "status": "completed" if _configured_state(state, address, prefix, gateway) else "uncertain",
            }
        )
        if not _configured_state(state, address, prefix, gateway):
            return None, f"{phase}:requested_vpcs_ipv4_not_observed"
        return state, None

    if not plan["configuration_preexisting"]:
        configured, error = await dispatch_mutation(
            "configure_vpcs_ipv4", configure_command, "configure"
        )
        if configured is None:
            if error == "blocked_by_policy":
                return _json(
                    {
                        "status": "blocked_by_policy",
                        "message": (
                            "The workflow is blocked by GNS3_MCP_MUTATION_POLICY=read_only "
                            "before any guest command."
                        ),
                    }
                )
            if error == "console_send_not_sent" or (error and not error.startswith("configure:")):
                return _json(
                    {
                        "status": "preflight_blocked",
                        "workflow_id": _WORKFLOW_ID,
                        "workflow_version": definition.version,
                        "project_id": project_id,
                        "node_id": node_id,
                        "reason": error or "target_changed_before_dispatch",
                        "message": (
                            "The VPCS target or mutation policy could not be revalidated; the "
                            "configuration command was not dispatched."
                        ),
                        "raw_console_output_included": False,
                    }
                )
            return _uncertain(
                project_id,
                node_id,
                current_target["node_name"],
                definition.version,
                "configure",
                error or "command_outcome_unknown",
                configure_command,
                evidence,
            )

        evidence.append(
            {
                "command_id": "configure_vpcs_ipv4",
                "command_fingerprint": _fingerprint(configure_command, "console-command"),
                "output_fingerprint": configured["output_fingerprint"],
                "status": "completed",
            }
        )
        _, error = await readback(
            "verify_vpcs_ipv4_after_configure", "configuration_readback"
        )
        if error:
            return _uncertain(
                project_id,
                node_id,
                current_target["node_name"],
                definition.version,
                "verify_configuration",
                error,
                configure_command,
                evidence,
            )

    saved, error = await dispatch_mutation("save_vpcs_startup", save_command, "persist")
    if saved is None:
        if error == "blocked_by_policy":
            return _json(
                {
                    "status": "blocked_by_policy",
                    "message": (
                        "The workflow is blocked by GNS3_MCP_MUTATION_POLICY=read_only "
                        "before any guest command."
                    ),
                }
            )
        if error == "console_send_not_sent" or (error and not error.startswith("persist:")):
            return _json(
                {
                    "status": "preflight_blocked",
                    "workflow_id": _WORKFLOW_ID,
                    "workflow_version": definition.version,
                    "project_id": project_id,
                    "node_id": node_id,
                    "reason": error or "target_changed_before_dispatch",
                    "message": "The VPCS target or mutation policy could not be revalidated; save was not dispatched.",
                    "raw_console_output_included": False,
                }
            )
        return _uncertain(
            project_id,
            node_id,
            current_target["node_name"],
            definition.version,
            "persist",
            error or "save_outcome_unknown",
            save_command,
            evidence,
        )
    save_output = saved["output"]
    if (
        "Saving startup configuration to startup.vpc" not in save_output
        or not re.search(r"(?m)^\s*done\s*$", save_output)
    ):
        if evidence:
            evidence[-1]["status"] = "uncertain"
        return _uncertain(
            project_id,
            node_id,
            current_target["node_name"],
            definition.version,
            "persist",
            "startup_save_success_marker_missing",
            save_command,
            evidence,
        )

    final_state, error = await readback(
        "verify_vpcs_ipv4_after_save", "final_readback"
    )
    if error:
        return _uncertain(
            project_id,
            node_id,
            current_target["node_name"],
            definition.version,
            "verify_persistence",
            error,
            save_command,
            evidence,
        )
    return _json(
        {
            "status": "completed",
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "node_name": current_target["node_name"],
            "vpcs_pc_index": final_state["current_pc_index"],
            "guest_release": current_observed["vpcs_version"],
            "requested_ipv4_address": address,
            "prefix_length": prefix,
            "requested_gateway_ipv4": gateway,
            "configuration_preexisting": plan["configuration_preexisting"],
            "observed_ipv4_address": final_state["ipv4_address"],
            "observed_prefix_length": final_state["prefix_length"],
            "observed_gateway_ipv4": final_state["gateway_ipv4"],
            "evidence": evidence,
            "startup_configuration_saved": True,
            "raw_console_output_included": False,
            "reachability_verified": False,
            "message": (
                "The VPCS address and gateway were read back, startup.vpc reported a successful save, "
                "and final runtime state matches the request."
            ),
        }
    )


def _uncertain(
    project_id: str,
    node_id: str,
    node_name: str,
    workflow_version: str,
    phase: str,
    reason: str,
    command: str,
    evidence: list[dict[str, Any]] | None = None,
    workflow_id: str = _WORKFLOW_ID,
) -> str:
    payload: dict[str, Any] = {
        "status": "uncertain",
        "workflow_id": workflow_id,
        "workflow_version": workflow_version,
        "project_id": project_id,
        "node_id": node_id,
        "node_name": node_name,
        "phase": phase,
        "reason": reason.split(":", 1)[-1][:64],
        "command_fingerprint": _fingerprint(command, "console-command"),
        "raw_console_output_included": False,
        "no_retry": True,
        "message": (
            "A VPCS command may have changed guest state or its result could not be verified; "
            "no retry was attempted."
        ),
    }
    payload["evidence"] = evidence or []
    return _json(payload)


_DHCP_LIMITATIONS = [
    "Only source-audited VPCS releases 0.6.1, 0.6.2, and 0.8.1 through 0.8.5 are supported.",
    (
        "The workflow requests one IPv4 configuration from the connected DHCP domain; it does not "
        "configure the server, pool, relay, DNS policy, or IPv6."
    ),
    "The workflow saves startup.vpc and verifies runtime state; it does not restart the node or test reachability.",
    "Saving startup.vpc replaces any existing VPCS startup script; custom script commands are not read or merged.",
    "A valid existing DHCP lease skips DHCP; a different non-empty IPv4 state blocks changes.",
]


def _dhcp_state_satisfied(state: dict[str, Any]) -> bool:
    try:
        address = ipaddress.IPv4Address(state["ipv4_address"])
    except (KeyError, TypeError, ipaddress.AddressValueError):
        return False
    prefix = state.get("prefix_length")
    if not isinstance(prefix, int) or not 1 <= prefix <= 32:
        return False
    if (
        address.is_unspecified
        or address.is_multicast
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or state.get("dhcp_server_present") is not True
        or not isinstance(state.get("dhcp_server_ipv4"), str)
        or not isinstance(state.get("dhcp_lease_seconds"), int)
        or state["dhcp_lease_seconds"] <= 0
        or not isinstance(state.get("dhcp_lease_remaining_seconds"), int)
        or state["dhcp_lease_remaining_seconds"] <= 0
        or state.get("current_pc_index") != 1
    ):
        return False
    if prefix <= 30:
        network = ipaddress.IPv4Network(f"{address}/{prefix}", strict=False)
        if address in {network.network_address, network.broadcast_address}:
            return False
    return True


def _same_dhcp_assignment(left: dict[str, Any], right: dict[str, Any]) -> bool:
    fields = (
        "ipv4_address",
        "prefix_length",
        "gateway_ipv4",
        "dhcp_server_ipv4",
        "dhcp_lease_seconds",
    )
    return all(left.get(field) == right.get(field) for field in fields)


def _dhcp_plan(
    target: dict[str, Any],
    observed: dict[str, Any],
    attestations: dict[str, Any],
    definition_version: str,
) -> dict[str, Any]:
    configuration_preexisting = _dhcp_state_satisfied(observed)
    commands = ["save startup.vpc"]
    if not configuration_preexisting:
        commands.insert(0, "ip dhcp")
    return {
        "workflow_id": _DHCP_WORKFLOW_ID,
        "workflow_version": definition_version,
        "target": target,
        "attestations": attestations,
        "requested": {"ipv4_mode": "dhcp"},
        "observed": {
            "vpcs_version": observed["vpcs_version"],
            "ipv4_address": observed["ipv4_address"],
            "prefix_length": observed["prefix_length"],
            "gateway_ipv4": observed["gateway_ipv4"],
            "dhcp_server_ipv4": observed["dhcp_server_ipv4"],
            "dhcp_lease_seconds": observed["dhcp_lease_seconds"],
            "current_pc_index": observed["current_pc_index"],
        },
        "configuration_preexisting": configuration_preexisting,
        "commands": commands,
    }


def _dhcp_preview(
    plan: dict[str, Any],
    target: dict[str, Any],
    observed: dict[str, Any],
    plan_hash: str,
    *,
    status: str = "preview",
    message: str | None = None,
) -> dict[str, Any]:
    commands = []
    if not plan["configuration_preexisting"]:
        commands.append({"command_id": "configure_vpcs_dhcp", "command": "ip dhcp"})
    commands.append({"command_id": "save_vpcs_startup", "command": "save startup.vpc"})
    payload: dict[str, Any] = {
        "status": status,
        "workflow_id": _DHCP_WORKFLOW_ID,
        "workflow_version": plan["workflow_version"],
        "project_id": target["project_id"],
        "node_id": target["node_id"],
        "node_name": target["node_name"],
        "node_type": "vpcs",
        "vpcs_pc_index": observed["current_pc_index"],
        "guest_release": observed["vpcs_version"],
        "configuration_preexisting": plan["configuration_preexisting"],
        "observed_ipv4_address": observed["ipv4_address"],
        "observed_prefix_length": observed["prefix_length"],
        "observed_gateway_ipv4": observed["gateway_ipv4"],
        "observed_dhcp_server_ipv4": observed["dhcp_server_ipv4"],
        "observed_dhcp_lease_seconds": observed["dhcp_lease_seconds"],
        "commands": commands,
        "preflight_evidence": [
            {
                "command_id": command_id,
                "output_fingerprint": fingerprint,
                "raw_output_included": False,
            }
            for command_id, fingerprint in observed["command_output_fingerprints"].items()
        ],
        "plan_sha256": plan_hash,
        "confirmation_required": True,
        "raw_console_output_included": False,
        "limitations": _DHCP_LIMITATIONS,
        "next_action": (
            "Review the save-only command and repeat with confirm=True and this plan_sha256."
            if plan["configuration_preexisting"]
            else "Review the two server-owned commands and repeat with confirm=True and this plan_sha256."
        ),
    }
    if message is not None:
        payload["message"] = message
    return payload


async def workflow_run_vpcs_dhcp_locked_impl(
    *,
    app: Any,
    project_id: str,
    node_id: str,
    attestations: dict[str, Any],
    definition: Any,
    confirm: bool,
    expected_plan_sha256: str | None,
    operation_token: object,
    deadline: float,
) -> str:
    """Preview or execute the VPCS DHCP IPv4 workflow under the shared console lock."""
    try:
        target, observed, error = await _observe_vpcs(
            app, project_id, node_id, deadline, operation_token
        )
    except asyncio.TimeoutError:
        target, observed, error = None, None, "preflight_timeout"
    if error or target is None or observed is None:
        return _json(
            {
                "status": "preflight_blocked",
                "workflow_id": _DHCP_WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "reason": error or "vpcs_state_unknown",
                "message": (
                    "The exact running VPCS node, supported release, normal prompt, or IPv4 state "
                    "could not be verified."
                ),
                "raw_console_output_included": False,
            }
        )
    if observed["vpcs_version"] != attestations["guest_release"]:
        return _json(
            {
                "status": "preflight_blocked",
                "workflow_id": _DHCP_WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "reason": "release_attestation_mismatch",
                "message": (
                    "The VPCS release does not exactly match the caller attestation; no configuration "
                    "command was issued."
                ),
                "raw_console_output_included": False,
            }
        )
    if not _empty_state(observed) and not _dhcp_state_satisfied(observed):
        return _json(
            {
                "status": "preflight_blocked",
                "workflow_id": _DHCP_WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "reason": "existing_ipv4_state_conflict",
                "message": (
                    "The VPCS IPv4 state is neither empty nor a valid observed DHCP lease; "
                    "no change was made."
                ),
                "raw_console_output_included": False,
            }
        )

    plan = _dhcp_plan(target, observed, attestations, definition.version)
    plan_hash = _fingerprint(plan, "workflow-plan")
    if not confirm:
        return _json(_dhcp_preview(plan, target, observed, plan_hash))
    if not isinstance(expected_plan_sha256, str) or not hmac.compare_digest(
        expected_plan_sha256.casefold(), plan_hash
    ):
        return _json(
            _dhcp_preview(
                plan,
                target,
                observed,
                plan_hash,
                status="plan_changed",
                message="The VPCS target or DHCP state changed; review this fresh preview before confirming again.",
            )
        )

    try:
        current_target, current_observed, error = await _observe_vpcs(
            app, project_id, node_id, deadline, operation_token
        )
    except asyncio.TimeoutError:
        current_target, current_observed, error = None, None, "confirmation_timeout"
    if error or current_target is None or current_observed is None:
        return _json(
            {
                "status": "preflight_blocked",
                "workflow_id": _DHCP_WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "reason": error or "vpcs_state_unknown",
                "message": "The confirmed VPCS target could not be revalidated; no mutation was attempted.",
                "raw_console_output_included": False,
            }
        )
    if current_observed["vpcs_version"] != attestations["guest_release"]:
        return _json(
            {
                "status": "preflight_blocked",
                "workflow_id": _DHCP_WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "reason": "release_attestation_mismatch",
                "message": (
                    "The VPCS release changed or does not match the caller attestation; "
                    "no mutation was attempted."
                ),
                "raw_console_output_included": False,
            }
        )
    if not _empty_state(current_observed) and not _dhcp_state_satisfied(current_observed):
        return _json(
            {
                "status": "preflight_blocked",
                "workflow_id": _DHCP_WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "reason": "existing_ipv4_state_conflict",
                "message": "A conflicting VPCS IPv4 assignment appeared after preview; no mutation was attempted.",
                "raw_console_output_included": False,
            }
        )
    current_plan = _dhcp_plan(
        current_target, current_observed, attestations, definition.version
    )
    current_hash = _fingerprint(current_plan, "workflow-plan")
    if not hmac.compare_digest(plan_hash, current_hash):
        return _json(
            _dhcp_preview(
                current_plan,
                current_target,
                current_observed,
                current_hash,
                status="plan_changed",
                message="VPCS DHCP state changed during confirmation preflight; review this fresh preview.",
            )
        )

    evidence: list[dict[str, Any]] = [
        {
            "command_id": "read_vpcs_version",
            "command_fingerprint": _fingerprint("version", "console-command"),
            "output_fingerprint": current_observed["command_output_fingerprints"][
                "read_vpcs_version"
            ],
            "status": "completed",
        },
        {
            "command_id": "read_vpcs_ipv4_preflight",
            "command_fingerprint": _fingerprint("show ip", "console-command"),
            "output_fingerprint": current_observed["command_output_fingerprints"][
                "read_vpcs_ipv4"
            ],
            "status": "completed",
        },
    ]

    async def recheck_target() -> tuple[dict[str, Any] | None, str | None]:
        latest, target_error = await _target_snapshot(app, project_id, node_id, deadline)
        if target_error or latest != current_target:
            return None, target_error or "target_changed_before_dispatch"
        return latest, None

    async def dispatch_mutation(
        command_id: str, command: str, phase: str, timeout_seconds: int = _COMMAND_TIMEOUT_SECONDS
    ) -> tuple[dict[str, Any] | None, str | None]:
        try:
            ensure_mutations_allowed("VPCS DHCP guest workflow")
        except MutationPolicyError:
            return None, "blocked_by_policy"
        except Exception:
            return None, "policy_unavailable"
        latest, target_error = await recheck_target()
        if target_error or latest is None:
            return None, target_error or "target_changed_before_dispatch"
        result, command_error = await _run_vpcs_command(
            app,
            latest,
            current_observed["prompt"],
            command,
            deadline,
            operation_token,
            mutation=True,
            timeout_seconds=timeout_seconds,
        )
        if result is None:
            if command_error in {"blocked_by_policy", "console_send_not_sent"}:
                return None, command_error
            return None, f"{phase}:{command_error or 'command_outcome_unknown'}"
        evidence.append(
            {
                "command_id": command_id,
                "command_fingerprint": _fingerprint(command, "console-command"),
                "output_fingerprint": result["output_fingerprint"],
                "status": "completed",
            }
        )
        return result, None

    async def readback(
        command_id: str, phase: str, expected: dict[str, Any] | None = None
    ) -> tuple[dict[str, Any] | None, str | None]:
        latest, target_error = await recheck_target()
        if target_error or latest is None:
            return None, target_error or "target_changed_before_readback"
        result, command_error = await _run_vpcs_command(
            app, latest, current_observed["prompt"], "show ip", deadline, operation_token
        )
        if result is None:
            return None, f"{phase}:{command_error or 'readback_unknown'}"
        state = _parse_ipv4_state(result["output"])
        matches = _dhcp_state_satisfied(state or {}) and (
            expected is None or _same_dhcp_assignment(state or {}, expected)
        )
        evidence.append(
            {
                "command_id": command_id,
                "command_fingerprint": _fingerprint("show ip", "console-command"),
                "output_fingerprint": result["output_fingerprint"],
                "status": "completed" if matches else "uncertain",
            }
        )
        if not matches or state is None:
            return None, f"{phase}:requested_vpcs_dhcp_state_not_observed"
        return state, None

    verified_state = current_observed if current_plan["configuration_preexisting"] else None
    if not current_plan["configuration_preexisting"]:
        configured, error = await dispatch_mutation(
            "configure_vpcs_dhcp", "ip dhcp", "configure", _DHCP_COMMAND_TIMEOUT_SECONDS
        )
        if configured is None:
            if error == "blocked_by_policy":
                return _json(
                    {
                        "status": "blocked_by_policy",
                        "message": (
                            "The workflow is blocked by GNS3_MCP_MUTATION_POLICY=read_only "
                            "before any guest command."
                        ),
                    }
                )
            if error == "console_send_not_sent" or (error and not error.startswith("configure:")):
                return _json(
                    {
                        "status": "preflight_blocked",
                        "workflow_id": _DHCP_WORKFLOW_ID,
                        "workflow_version": definition.version,
                        "project_id": project_id,
                        "node_id": node_id,
                        "reason": error or "target_changed_before_dispatch",
                        "message": (
                            "The VPCS target or mutation policy could not be revalidated; "
                            "the DHCP command was not dispatched."
                        ),
                        "raw_console_output_included": False,
                    }
                )
            return _uncertain(
                project_id,
                node_id,
                current_target["node_name"],
                definition.version,
                "configure",
                error or "command_outcome_unknown",
                "ip dhcp",
                evidence,
                workflow_id=_DHCP_WORKFLOW_ID,
            )
        verified_state, error = await readback("verify_vpcs_dhcp_after_configure", "configuration_readback")
        if error or verified_state is None:
            return _uncertain(
                project_id,
                node_id,
                current_target["node_name"],
                definition.version,
                "verify_configuration",
                error or "dhcp_state_unknown",
                "ip dhcp",
                evidence,
                workflow_id=_DHCP_WORKFLOW_ID,
            )

    saved, error = await dispatch_mutation("save_vpcs_startup", "save startup.vpc", "persist")
    if saved is None:
        if error == "blocked_by_policy":
            return _json(
                {
                    "status": "blocked_by_policy",
                    "message": (
                        "The workflow is blocked by GNS3_MCP_MUTATION_POLICY=read_only "
                        "before any guest command."
                    ),
                }
            )
        if error == "console_send_not_sent" or (error and not error.startswith("persist:")):
            return _json(
                {
                    "status": "preflight_blocked",
                    "workflow_id": _DHCP_WORKFLOW_ID,
                    "workflow_version": definition.version,
                    "project_id": project_id,
                    "node_id": node_id,
                    "reason": error or "target_changed_before_dispatch",
                    "message": "The VPCS target or mutation policy could not be revalidated; save was not dispatched.",
                    "raw_console_output_included": False,
                }
            )
        return _uncertain(
            project_id,
            node_id,
            current_target["node_name"],
            definition.version,
            "persist",
            error or "save_outcome_unknown",
            "save startup.vpc",
            evidence,
            workflow_id=_DHCP_WORKFLOW_ID,
        )
    save_output = saved["output"]
    if (
        "Saving startup configuration to startup.vpc" not in save_output
        or not re.search(r"(?m)^\s*done\s*$", save_output)
    ):
        if evidence:
            evidence[-1]["status"] = "uncertain"
        return _uncertain(
            project_id,
            node_id,
            current_target["node_name"],
            definition.version,
            "persist",
            "startup_save_success_marker_missing",
            "save startup.vpc",
            evidence,
            workflow_id=_DHCP_WORKFLOW_ID,
        )

    final_state, error = await readback(
        "verify_vpcs_dhcp_after_save", "final_readback", verified_state
    )
    if error or final_state is None:
        return _uncertain(
            project_id,
            node_id,
            current_target["node_name"],
            definition.version,
            "verify_persistence",
            error or "dhcp_state_unknown",
            "save startup.vpc",
            evidence,
            workflow_id=_DHCP_WORKFLOW_ID,
        )
    return _json(
        {
            "status": "completed",
            "workflow_id": _DHCP_WORKFLOW_ID,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "node_name": current_target["node_name"],
            "vpcs_pc_index": final_state["current_pc_index"],
            "guest_release": current_observed["vpcs_version"],
            "configuration_preexisting": current_plan["configuration_preexisting"],
            "observed_ipv4_address": final_state["ipv4_address"],
            "observed_prefix_length": final_state["prefix_length"],
            "observed_gateway_ipv4": final_state["gateway_ipv4"],
            "observed_dhcp_server_ipv4": final_state["dhcp_server_ipv4"],
            "observed_dhcp_lease_seconds": final_state["dhcp_lease_seconds"],
            "evidence": evidence,
            "startup_configuration_saved": True,
            "raw_console_output_included": False,
            "reachability_verified": False,
            "message": (
                "A DHCP server and lease were observed with the assigned VPCS IPv4 state, "
                "startup.vpc reported a successful save, and final runtime state matches."
            ),
        }
    )
