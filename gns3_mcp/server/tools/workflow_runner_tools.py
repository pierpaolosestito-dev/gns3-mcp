"""Guarded execution of a small set of server-owned guest workflows."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import time
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from console_operation_locks import console_operation
from tools.console_tools import read_console_impl, send_and_wait_console_impl
from operation_receipts import (
    ActiveOperationReceipt,
    active_operation_receipt,
    bounded_shielded,
    record_cancelled_operation,
    reset_active_operation_receipt,
    set_active_operation_receipt,
)
from workflow_catalog import (
    ALPINE_MANAGEMENT_IPV4_WORKFLOW_ID,
    ALPINE_SSH_SERVICE_WORKFLOW_ID,
    IOS_MANAGEMENT_IPV4_WORKFLOW_ID,
    IOS_INTERFACE_IPV4_WORKFLOW_ID,
    IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID,
    IOS_OSPF_INTERFACE_WORKFLOW_ID,
    IOS_STATIC_IPV4_ROUTE_WORKFLOW_ID,
    ROUTEROS_MANAGEMENT_IPV4_WORKFLOW_ID,
    VPCS_STATIC_IPV4_WORKFLOW_ID,
    VPCS_DHCP_IPV4_WORKFLOW_ID,
    WorkflowExecutionState,
    get_workflow_definition,
    validate_workflow_attestations,
    validate_workflow_parameters,
)


_IOS_IPV4_WORKFLOW_ID = IOS_MANAGEMENT_IPV4_WORKFLOW_ID
_IOS_INTERFACE_IPV4_WORKFLOW_ID = IOS_INTERFACE_IPV4_WORKFLOW_ID
_IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID = IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID
_IOS_OSPF_INTERFACE_WORKFLOW_ID = IOS_OSPF_INTERFACE_WORKFLOW_ID
_IOS_STATIC_ROUTE_WORKFLOW_ID = IOS_STATIC_IPV4_ROUTE_WORKFLOW_ID
_IOS_INTERFACE = "GigabitEthernet0/0"
_IOS_RUNNING_CONFIG_COMMAND = f"show running-config interface {_IOS_INTERFACE}"
_ROUTEROS_IPV4_WORKFLOW_ID = ROUTEROS_MANAGEMENT_IPV4_WORKFLOW_ID
_ROUTEROS_INTERFACE = "ether1"
_ALPINE_IPV4_WORKFLOW_ID = ALPINE_MANAGEMENT_IPV4_WORKFLOW_ID
_ALPINE_SSH_WORKFLOW_ID = ALPINE_SSH_SERVICE_WORKFLOW_ID
_VPCS_IPV4_WORKFLOW_ID = VPCS_STATIC_IPV4_WORKFLOW_ID
_VPCS_DHCP_IPV4_WORKFLOW_ID = VPCS_DHCP_IPV4_WORKFLOW_ID
_ALPINE_INTERFACE = "eth0"
_WORKFLOW_PLAN_KEY = secrets.token_bytes(32)
_WORKFLOW_DEADLINE_SECONDS = 240.0
_SSH_WORKFLOW_DEADLINE_SECONDS = 360.0
_READ_TIMEOUT_SECONDS = 10.0
_MAX_CONSOLE_OUTPUT_BYTES = 256 * 1024
_MAX_WORKFLOW_INVENTORY_BYTES = 8 * 1024 * 1024
_COMMAND_TIMEOUT_SECONDS = 8
_PROMPT_WAIT_SECONDS = 5
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_IOS_HOST_PROMPT_RE = re.compile(r"^([A-Za-z0-9_.-]{1,64})([>#])\s*$")
_IOS_GENERIC_PROMPT = r"(?m)^[A-Za-z0-9_.-]{1,64}[>#]\s*$"
_IOS_ERROR_RE = re.compile(
    r"(?im)^\s*%\s*(?:invalid input|incomplete command|ambiguous command|"
    r"authorization failed|command rejected|error)\b"
)
_IOS_LOGIN_RE = re.compile(r"(?i)^\s*(?:login|username|password)\s*:\s*$")


def _json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))


def _fingerprint(value: Any, purpose: str) -> str:
    canonical = json.dumps(
        {"purpose": purpose, "value": value},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(_WORKFLOW_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _remaining(deadline: float) -> float:
    return max(0.0, deadline - time.monotonic())


async def _bounded(awaitable: Any, deadline: float, per_call: float = _READ_TIMEOUT_SECONDS) -> Any:
    timeout = min(per_call, _remaining(deadline))
    if timeout <= 0:
        raise asyncio.TimeoutError
    return await asyncio.wait_for(awaitable, timeout=timeout)


def _valid_uuid(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def _server_origin(base_url: object) -> tuple[str, str] | None:
    if not isinstance(base_url, str):
        return None
    try:
        parsed = urlsplit(base_url)
        hostname = parsed.hostname
        scheme = parsed.scheme.lower()
        port = parsed.port
    except ValueError:
        return None
    if not hostname or scheme not in {"http", "https"}:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    host_for_origin = f"[{hostname}]" if ":" in hostname else hostname
    return f"{scheme}://{host_for_origin}:{port}", hostname


def _parse_console_json(raw: object) -> dict[str, Any] | None:
    if not isinstance(raw, str):
        return None
    try:
        if len(raw.encode("utf-8")) > _MAX_CONSOLE_OUTPUT_BYTES + 4096:
            return None
    except UnicodeEncodeError:
        return None
    try:
        payload = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _prompt_state(output: str) -> tuple[str, str | None]:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines:
        return "prompt_missing", None
    tail = lines[-12:]
    if any(_IOS_LOGIN_RE.fullmatch(line) for line in tail[-3:]):
        return "login_challenge", None
    match = _IOS_HOST_PROMPT_RE.fullmatch(lines[-1])
    if not match:
        return "prompt_not_normal", None
    hostname, marker = match.groups()
    return ("privileged_prompt" if marker == "#" else "unprivileged_prompt", hostname)


def _show_prompt_pattern(hostname: str) -> str:
    return rf"(?m)^{re.escape(hostname)}#\s*$"


def _parse_interface_row(output: str) -> dict[str, Any] | None:
    rows = []
    for line in output.splitlines():
        fields = line.split()
        if fields and fields[0].casefold() == _IOS_INTERFACE.casefold():
            rows.append(fields)
    if len(rows) != 1:
        return None
    fields = rows[0]
    # IOS "show ip interface brief": Interface, IP-Address, OK?, Method,
    # Status, Protocol. The status value "administratively down" spans two tokens.
    if len(fields) < 6:
        return None
    if fields[4].casefold() == "administratively":
        if len(fields) != 7 or fields[5].casefold() != "down":
            return None
        status = "administratively down"
        protocol = fields[6]
    else:
        if len(fields) != 6:
            return None
        status = fields[4]
        protocol = fields[5]
    if status.casefold() not in {"up", "down", "administratively down"}:
        return None
    if protocol.casefold() not in {"up", "down"}:
        return None
    address = fields[1]
    if address.casefold() == "unassigned":
        observed_address = None
    else:
        try:
            parsed = ipaddress.IPv4Address(address)
        except ipaddress.AddressValueError:
            return None
        if str(parsed) != address:
            return None
        observed_address = str(parsed)
    return {
        "interface": fields[0],
        "ipv4_address": observed_address,
        "status": status[:48],
        "protocol": protocol[:32],
    }


def _parse_running_interface_config(output: str) -> dict[str, Any] | None:
    """Read one unambiguous primary IPv4 assignment from an IOS interface stanza."""
    lines = output.splitlines()
    headers: list[tuple[int, str]] = []
    for index, line in enumerate(lines):
        match = re.fullmatch(r"\s*interface\s+(\S+)\s*", line, flags=re.IGNORECASE)
        if match:
            headers.append((index, match.group(1)))
    if len(headers) != 1 or headers[0][1].casefold() != _IOS_INTERFACE.casefold():
        return None

    start = headers[0][0] + 1
    end = len(lines)
    for index in range(start, len(lines)):
        stripped = lines[index].strip()
        if stripped == "!" or stripped.casefold() == "end":
            end = index
            break
        if re.match(r"(?i)^interface\s+", stripped):
            return None

    address_entries: list[tuple[str, str, bool]] = []
    no_address_count = 0
    for line in lines[start:end]:
        stripped = line.strip()
        if re.match(r"(?i)^no\s+ip\s+address\b", stripped):
            if stripped.casefold() != "no ip address":
                return None
            no_address_count += 1
            continue
        if not re.match(r"(?i)^ip\s+address\b", stripped):
            if re.match(r"(?i)^ip\s+unnumbered\b", stripped):
                return None
            continue
        match = re.fullmatch(
            r"ip\s+address\s+(\S+)\s+(\S+)(?:\s+(secondary))?",
            stripped,
            flags=re.IGNORECASE,
        )
        if match is None:
            # DHCP, negotiated, malformed, or platform-specific forms are not
            # equivalent to an observed static IPv4 address/netmask pair.
            return None
        address_text, mask_text, secondary = match.groups()
        try:
            address = ipaddress.IPv4Address(address_text)
            network = ipaddress.IPv4Network(f"0.0.0.0/{mask_text}")
        except ipaddress.AddressValueError:
            return None
        except (ipaddress.NetmaskValueError, ValueError):
            return None
        if str(address) != address_text or str(network.netmask) != mask_text:
            return None
        address_entries.append((str(address), str(network.netmask), secondary is not None))

    if no_address_count and address_entries:
        return None
    if no_address_count > 1:
        return None
    if not address_entries:
        return {"ipv4_address": None, "netmask": None}
    primary = [entry for entry in address_entries if not entry[2]]
    if len(primary) != 1 or len(address_entries) != 1:
        return None
    return {"ipv4_address": primary[0][0], "netmask": primary[0][1]}


def _has_ios_error(output: str) -> bool:
    return bool(_IOS_ERROR_RE.search(output))


def _management_state_satisfied(
    observed: dict[str, Any], address: str, netmask: str
) -> bool:
    return (
        observed.get("ipv4_address") == address
        and observed.get("netmask") == netmask
        and isinstance(observed.get("interface_status"), str)
        and observed["interface_status"].casefold() != "administratively down"
    )


async def _target_snapshot(
    app: Any, project_id: str, node_id: str, deadline: float
) -> tuple[dict[str, Any] | None, str | None]:
    if app.current_project_id != project_id:
        return None, "project_not_selected"
    origin_and_host = _server_origin(getattr(app.gns3, "base_url", None))
    if origin_and_host is None:
        return None, "controller_origin_invalid"
    origin, console_host = origin_and_host
    try:
        projects = await _bounded(
            app.gns3.get_projects(max_response_bytes=_MAX_WORKFLOW_INVENTORY_BYTES), deadline
        )
        matches = [
            project
            for project in projects
            if isinstance(project, dict) and project.get("project_id") == project_id
        ]
        if len(matches) != 1:
            return None, "project_not_found_or_ambiguous"
        project = matches[0]
        if project.get("status") != "opened":
            return None, "project_not_open"

        locked = await _bounded(app.gns3.get_project_locked(project_id), deadline)
        if not isinstance(locked, bool):
            return None, "project_lock_unknown"
        if locked:
            return None, "project_locked"

        nodes = await _bounded(
            app.gns3.get_nodes(
                project_id, max_response_bytes=_MAX_WORKFLOW_INVENTORY_BYTES
            ),
            deadline,
        )
    except asyncio.TimeoutError:
        return None, "target_read_timeout"
    except Exception:
        return None, "target_read_error"

    if not isinstance(nodes, list):
        return None, "node_inventory_unknown"
    matches_by_id = [
        node for node in nodes if isinstance(node, dict) and node.get("node_id") == node_id
    ]
    if len(matches_by_id) != 1:
        return None, "node_not_found_or_ambiguous"
    node = matches_by_id[0]
    node_name = node.get("name")
    if not isinstance(node_name, str) or not node_name or len(node_name) > 128:
        return None, "node_name_invalid"
    if sum(1 for item in nodes if isinstance(item, dict) and item.get("name") == node_name) != 1:
        return None, "node_name_ambiguous"
    if node.get("status") != "started":
        return None, "node_not_started"
    if node.get("console_type") != "telnet":
        return None, "telnet_console_required"
    console_port = node.get("console")
    if isinstance(console_port, bool) or not isinstance(console_port, int) or not 1 <= console_port <= 65535:
        return None, "console_port_unavailable"

    target = {
        "server_origin": origin,
        "console_host": console_host,
        "project_id": project_id,
        "project_name": str(project.get("name", ""))[:128],
        "project_status": "opened",
        "project_locked": False,
        "node_id": node_id,
        "node_name": node_name,
        "template_id": node.get("template_id")
        if _valid_uuid(node.get("template_id"))
        else None,
        "node_type": node.get("node_type")
        if isinstance(node.get("node_type"), str)
        and len(node["node_type"]) <= 32
        else None,
        "node_status": "started",
        "console_type": "telnet",
        "console_port": console_port,
    }
    return target, None


async def _read_prompt(
    app: Any, target: dict[str, Any], deadline: float, operation_token: object
) -> tuple[str | None, str | None]:
    try:
        output = await _bounded(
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
    if not isinstance(output, str):
        return None, "console_read_error"
    try:
        if len(output.encode("utf-8")) > _MAX_CONSOLE_OUTPUT_BYTES:
            return None, "console_output_too_large"
    except UnicodeEncodeError:
        return None, "console_output_invalid_encoding"
    payload = _parse_console_json(output)
    if payload and payload.get("error"):
        return None, "console_unavailable"
    state, hostname = _prompt_state(output)
    if state == "privileged_prompt":
        return hostname, None
    if state in {"login_challenge", "unprivileged_prompt"}:
        return None, state

    # A new session may not have received the initial prompt when last_page was read.
    try:
        response = await _bounded(
            send_and_wait_console_impl(
                app,
                target["node_name"],
                command=None,
                wait_pattern=_IOS_GENERIC_PROMPT,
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
    state, hostname = _prompt_state(wait_payload["output"])
    if state != "privileged_prompt":
        return None, state
    if wait_payload.get("timeout_occurred") is True or wait_payload.get("pattern_found") is not True:
        return None, "prompt_wait_timeout"
    return hostname, None


async def _run_console_command(
    app: Any,
    target: dict[str, Any],
    command: str,
    prompt_pattern: str,
    deadline: float,
    operation_token: object,
    *,
    mutation: bool = False,
) -> tuple[dict[str, Any] | None, str | None]:
    try:
        response = await _bounded(
            send_and_wait_console_impl(
                app,
                target["node_name"],
                command=command + "\n",
                wait_pattern=prompt_pattern,
                timeout=_COMMAND_TIMEOUT_SECONDS,
                raw=True,
                handle_pagination=False,
                _console_operation_token=operation_token,
                _operation_mutation=mutation,
            ),
            deadline,
            _COMMAND_TIMEOUT_SECONDS + 2.0,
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
    if payload.get("error"):
        return None, payload["error"] if payload.get("status") == "uncertain" else "console_command_error"
    if payload.get("timeout_occurred") is True or payload.get("pattern_found") is not True:
        return None, "console_prompt_not_observed"
    if _has_ios_error(output):
        return None, "guest_command_reported_error"
    return {"output": output, "output_fingerprint": _fingerprint(output, "console-output")}, None


async def _observe_management_state(
    app: Any,
    project_id: str,
    node_id: str,
    interface: str,
    deadline: float,
    operation_token: object,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    target, error = await _target_snapshot(app, project_id, node_id, deadline)
    if error or target is None:
        return None, None, error or "target_unknown"

    hostname, prompt_error = await _read_prompt(app, target, deadline, operation_token)
    if prompt_error or not hostname:
        return None, None, prompt_error or "normal_prompt_not_observed"

    # Drain the buffer used to identify the prompt. Otherwise the helper's first
    # diff after dispatch could match that stale prompt before the show command runs.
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

    # Re-read the target immediately before the server-owned show command.
    current_target, error = await _target_snapshot(app, project_id, node_id, deadline)
    if error or current_target is None:
        return None, None, error or "target_unknown"
    if current_target != target:
        return None, None, "target_changed_during_preflight"

    command = "show ip interface brief"
    result, error = await _run_console_command(
        app,
        target,
        command,
        _show_prompt_pattern(hostname),
        deadline,
        operation_token,
    )
    if error or result is None:
        return None, None, error or "management_state_unreadable"
    if _prompt_state(result["output"]) != ("privileged_prompt", hostname):
        return None, None, "normal_prompt_not_observed_after_read"
    row = _parse_interface_row(result["output"])
    if row is None or row.get("interface", "").casefold() != interface.casefold():
        return None, None, "management_interface_row_unknown"

    current_target, error = await _target_snapshot(app, project_id, node_id, deadline)
    if error or current_target is None:
        return None, None, error or "target_unknown"
    if current_target != target:
        return None, None, "target_changed_during_preflight"
    config_result, error = await _run_console_command(
        app,
        target,
        _IOS_RUNNING_CONFIG_COMMAND,
        _show_prompt_pattern(hostname),
        deadline,
        operation_token,
    )
    if error or config_result is None:
        return None, None, error or "management_config_unreadable"
    if _prompt_state(config_result["output"]) != ("privileged_prompt", hostname):
        return None, None, "normal_prompt_not_observed_after_config_read"
    configured = _parse_running_interface_config(config_result["output"])
    if configured is None:
        return None, None, "management_interface_config_unknown"
    if configured["ipv4_address"] != row["ipv4_address"]:
        return None, None, "management_interface_state_disagrees"
    observed = {
        "prompt_hostname": hostname,
        "interface": interface,
        "ipv4_address": row["ipv4_address"],
        "netmask": configured["netmask"],
        "interface_status": row["status"],
        "protocol_status": row["protocol"],
        "show_ip_interface_brief_output_fingerprint": result["output_fingerprint"],
        "show_running_config_output_fingerprint": config_result["output_fingerprint"],
    }
    return target, observed, None


def _command_plan(address: str, prefix: int) -> tuple[str, ...]:
    mask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
    return (
        "configure terminal",
        f"interface {_IOS_INTERFACE}",
        f"ip address {address} {mask}",
        "no shutdown",
        "end",
    )


def _plan_payload(
    target: dict[str, Any],
    observed: dict[str, Any],
    attestations: dict[str, str],
    address: str,
    prefix: int,
    commands: tuple[str, ...],
    workflow_version: str,
) -> dict[str, Any]:
    return {
        "workflow_id": _IOS_IPV4_WORKFLOW_ID,
        "workflow_version": workflow_version,
        "target": target,
        "attestations": attestations,
        "requested": {
            "ipv4_address": address,
            "prefix_length": prefix,
            "netmask": str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask),
        },
        "observed": observed,
        "server_owned_commands": list(commands),
    }


def _preview(
    plan: dict[str, Any],
    address: str,
    prefix: int,
    commands: tuple[str, ...],
) -> dict[str, Any]:
    return {
        "status": "preview",
        "workflow_id": plan["workflow_id"],
        "workflow_version": plan["workflow_version"],
        "target": {
            key: plan["target"][key]
            for key in (
                "server_origin",
                "project_id",
                "project_name",
                "node_id",
                "node_name",
                "node_status",
                "console_type",
                "console_port",
                "project_locked",
            )
        },
        "attestations": {
            "platform_variant": "cisco_ios",
            "guest_release": plan["attestations"]["guest_release"],
            "management_interface": _IOS_INTERFACE,
            "attested_by_caller": True,
        },
        "requested": {
            "ipv4_address": address,
            "prefix_length": prefix,
            "netmask": plan["requested"]["netmask"],
        },
        "observed": {
            "prompt_hostname": plan["observed"]["prompt_hostname"],
            "current_ipv4_address": plan["observed"]["ipv4_address"],
            "current_netmask": plan["observed"]["netmask"],
            "interface_status": plan["observed"]["interface_status"],
            "protocol_status": plan["observed"]["protocol_status"],
        },
        "preflight_evidence": [
            {
                "requirement_id": "management_ipv4_current_state",
                "operation_id": "verify_management_ipv4",
                "command_id": "inspect_management_interface_ipv4",
                "command_fingerprint": _fingerprint("show ip interface brief", "console-command"),
                "output_fingerprint": plan["observed"]["show_ip_interface_brief_output_fingerprint"],
                "condition": "unique_interface_ipv4_row_observed",
                "raw_output_included": False,
            },
            {
                "requirement_id": "management_ipv4_current_state",
                "operation_id": "verify_management_ipv4",
                "command_id": "inspect_management_interface_netmask",
                "command_fingerprint": _fingerprint(_IOS_RUNNING_CONFIG_COMMAND, "console-command"),
                "output_fingerprint": plan["observed"]["show_running_config_output_fingerprint"],
                "condition": "unique_static_ipv4_and_netmask_observed",
                "raw_output_included": False,
            },
        ],
        "commands": [
            {
                "step": step,
                "command_id": command_id,
                "command": command,
                "effect": "configure_management_ipv4",
            }
            for step, (command_id, command) in enumerate(
                zip(
                    (
                        "enter_configuration",
                        "select_management_interface",
                        "assign_management_ipv4",
                        "enable_management_interface",
                        "exit_configuration",
                    ),
                    commands,
                ),
                start=1,
            )
        ],
        "plan_sha256": _fingerprint(plan, "workflow-plan"),
        "confirmation_required": True,
        "confirmation_scope": "This process-local HMAC expires when the MCP server restarts.",
        "limitations": [
            "The workflow changes running configuration only; it does not save configuration to startup storage.",
            "No default gateway, route, or reachability check is configured.",
            "Platform release compatibility and interface mapping are caller attestations, not independently observed facts.",
            "A successful address read-back does not prove end-to-end connectivity.",
        ],
        "next_action": "Review the exact server-owned commands and repeat with confirm=True and this plan_sha256.",
    }


def _command_prompt(hostname: str, step: str) -> str:
    suffix = {
        "enter_configuration": r"\(config\)#",
        "select_management_interface": r"\(config-if\)#",
        "assign_management_ipv4": r"\(config-if\)#",
        "enable_management_interface": r"\(config-if\)#",
        "exit_configuration": r"#",
    }[step]
    return rf"(?m)^{re.escape(hostname)}{suffix}\s*$"


async def _workflow_run_impl_inner(
    app: Any,
    workflow_id: str,
    project_id: str,
    node_id: str,
    parameters: object,
    prerequisite_attestations: object,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
    _console_operation_token: object | None = None,
    _deadline: float | None = None,
) -> str:
    """Preview or apply mapped guest workflows with bounded, redacted evidence."""
    if not isinstance(workflow_id, str) or not workflow_id:
        return _json({"status": "invalid_arguments", "message": "workflow_id is required."})
    definition = get_workflow_definition(workflow_id)
    if definition is None:
        return _json({"status": "unknown_workflow", "message": "Workflow ID is not registered."})
    if (
        workflow_id
        not in {
            _IOS_IPV4_WORKFLOW_ID,
            _IOS_INTERFACE_IPV4_WORKFLOW_ID,
            _IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID,
            _IOS_OSPF_INTERFACE_WORKFLOW_ID,
            _IOS_STATIC_ROUTE_WORKFLOW_ID,
            _ROUTEROS_IPV4_WORKFLOW_ID,
            _ALPINE_IPV4_WORKFLOW_ID,
            _ALPINE_SSH_WORKFLOW_ID,
            _VPCS_IPV4_WORKFLOW_ID,
            _VPCS_DHCP_IPV4_WORKFLOW_ID,
        }
        or definition.execution_state is not WorkflowExecutionState.EXECUTABLE
    ):
        return _json(
            {
                "status": "not_executable",
                "workflow_id": workflow_id,
                "execution_state": definition.execution_state.value,
                "message": "This workflow has no verified server-owned runner mapping.",
            }
        )
    if not _valid_uuid(project_id) or not _valid_uuid(node_id):
        return _json({"status": "invalid_target", "message": "Canonical project_id and node_id UUIDs are required."})
    if not isinstance(confirm, bool):
        return _json({"status": "invalid_arguments", "message": "confirm must be a boolean."})
    if not confirm and expected_plan_sha256 is not None:
        return _json({"status": "invalid_arguments", "message": "Do not pass a plan fingerprint unless confirm=True."})
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or _SHA256_RE.fullmatch(expected_plan_sha256) is None
    ):
        return _json({"status": "invalid_confirmation", "message": "A 64-character plan_sha256 is required with confirm=True."})
    if not isinstance(parameters, dict):
        return _json({"status": "invalid_parameters", "message": "Parameters must match the registered workflow schema."})
    try:
        validated = validate_workflow_parameters(definition, parameters)
    except Exception:
        return _json({"status": "invalid_parameters", "message": "Parameters do not match the registered workflow schema."})
    address: str | None = None
    prefix: int | None = None
    if workflow_id in {_IOS_STATIC_ROUTE_WORKFLOW_ID, _IOS_OSPF_INTERFACE_WORKFLOW_ID}:
        address = None
        prefix = None
    elif workflow_id == _IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID:
        address = validated.expected_ipv4_address
        prefix = validated.prefix_length
    elif workflow_id == _VPCS_IPV4_WORKFLOW_ID:
        address = validated.ipv4_address
        prefix = validated.prefix_length
        if prefix < 1 or prefix > 30:
            return _json({"status": "invalid_parameters", "message": "VPCS prefix_length must be between 1 and 30."})
    elif workflow_id == _VPCS_DHCP_IPV4_WORKFLOW_ID:
        address = None
        prefix = None
    elif workflow_id != _ALPINE_SSH_WORKFLOW_ID:
        address = validated.ipv4_address
        prefix = validated.prefix_length
        if prefix < 1 or prefix > 32:
            return _json({"status": "invalid_parameters", "message": "prefix_length must be between 1 and 32."})
    attestations = validate_workflow_attestations(prerequisite_attestations, workflow_id)
    if attestations is None:
        attestation_message = (
            "Attest platform_variant=cisco_ios and the exact guest_release shown by the guest."
            if workflow_id in {
                _IOS_STATIC_ROUTE_WORKFLOW_ID,
                _IOS_INTERFACE_IPV4_WORKFLOW_ID,
                _IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID,
                _IOS_OSPF_INTERFACE_WORKFLOW_ID,
            }
            else "Attest platform_variant=vpcs and the exact supported guest_release shown by the VPCS console."
            if workflow_id in {_VPCS_IPV4_WORKFLOW_ID, _VPCS_DHCP_IPV4_WORKFLOW_ID}
            else (
                "For Alpine SSH, attest the exact platform and guest release, plus "
                "package_repository_reachable=true and ssh_account_provisioned=true."
            )
            if workflow_id == _ALPINE_SSH_WORKFLOW_ID
            else "Confirm the exact platform, guest release, and supported management interface for this workflow."
        )
        return _json(
            {
                "status": "invalid_attestations",
                "message": attestation_message,
            }
        )

    try:
        ensure_mutations_allowed("Guest workflow operations")
    except MutationPolicyError:
        return _json(
            {
                "status": "blocked_by_policy",
                "message": "The workflow is blocked by GNS3_MCP_MUTATION_POLICY=read_only before any guest command.",
            }
        )
    except Exception:
        return _json({"status": "policy_unavailable", "message": "Mutation policy could not be verified."})

    default_deadline = (
        _SSH_WORKFLOW_DEADLINE_SECONDS
        if workflow_id == _ALPINE_SSH_WORKFLOW_ID
        else _WORKFLOW_DEADLINE_SECONDS
    )
    deadline = _deadline if _deadline is not None else time.monotonic() + default_deadline
    if _console_operation_token is None:
        try:
            lock_target, lock_error = await _target_snapshot(app, project_id, node_id, deadline)
        except asyncio.TimeoutError:
            lock_target, lock_error = None, "target_read_timeout"
        if lock_error or lock_target is None:
            return _json(
                {
                    "status": "preflight_blocked",
                    "reason": lock_error or "target_unknown",
                    "message": "The exact target could not be verified before acquiring its console lock; no guest command was issued.",
                }
            )
        lock_context = console_operation(app.console, lock_target["node_name"])
        entered = False
        operation_token: object | None = None
        try:
            lock_timeout = _remaining(deadline)
            if lock_timeout <= 0:
                raise asyncio.TimeoutError
            operation_token = await asyncio.wait_for(
                lock_context.__aenter__(), timeout=lock_timeout
            )
            entered = True
        except asyncio.TimeoutError:
            return _json(
                {
                    "status": "console_busy_timeout",
                    "project_id": project_id,
                    "node_id": node_id,
                    "message": "The node console remained busy until the bounded workflow deadline; no guest command was issued.",
                }
            )
        except Exception:
            return _json(
                {
                    "status": "console_lock_unavailable",
                    "project_id": project_id,
                    "node_id": node_id,
                    "message": "The node console operation lock could not be acquired; no guest command was issued.",
                }
            )
        try:
            return await workflow_run_impl(
                app,
                workflow_id,
                project_id,
                node_id,
                parameters,
                prerequisite_attestations,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
                _console_operation_token=operation_token,
                _deadline=deadline,
            )
        finally:
            if entered:
                await lock_context.__aexit__(None, None, None)
    if workflow_id == _ALPINE_SSH_WORKFLOW_ID:
        from tools.workflow_runner_alpine_ssh import workflow_run_alpine_ssh_locked_impl

        return await workflow_run_alpine_ssh_locked_impl(
            app=app,
            workflow_id=workflow_id,
            project_id=project_id,
            node_id=node_id,
            attestations=attestations,
            definition=definition,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            operation_token=_console_operation_token,
            deadline=deadline,
        )
    if workflow_id == _IOS_STATIC_ROUTE_WORKFLOW_ID:
        from tools.workflow_runner_ios_static_route import (
            workflow_run_ios_static_route_locked_impl,
        )

        return await workflow_run_ios_static_route_locked_impl(
            app=app,
            workflow_id=workflow_id,
            project_id=project_id,
            node_id=node_id,
            parameters=validated,
            attestations=attestations,
            definition=definition,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            operation_token=_console_operation_token,
            deadline=deadline,
        )
    if workflow_id == _IOS_INTERFACE_IPV4_WORKFLOW_ID:
        from tools.workflow_runner_ios_interface_ipv4 import (
            workflow_run_ios_interface_ipv4_locked_impl,
        )

        return await workflow_run_ios_interface_ipv4_locked_impl(
            app=app,
            project_id=project_id,
            node_id=node_id,
            parameters=validated,
            attestations=attestations,
            definition=definition,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            operation_token=_console_operation_token,
            deadline=deadline,
        )
    if workflow_id == _IOS_OSPF_INTERFACE_WORKFLOW_ID:
        from tools.workflow_runner_ios_ospf import workflow_run_ios_ospf_locked_impl

        return await workflow_run_ios_ospf_locked_impl(
            app=app,
            project_id=project_id,
            node_id=node_id,
            parameters=validated,
            attestations=attestations,
            definition=definition,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            operation_token=_console_operation_token,
            deadline=deadline,
        )
    if workflow_id == _IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID:
        from tools.workflow_runner_ios_interface_admin_state import (
            workflow_run_ios_interface_admin_state_locked_impl,
        )

        return await workflow_run_ios_interface_admin_state_locked_impl(
            app=app,
            project_id=project_id,
            node_id=node_id,
            parameters=validated,
            attestations=attestations,
            definition=definition,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            operation_token=_console_operation_token,
            deadline=deadline,
        )
    if workflow_id == _ROUTEROS_IPV4_WORKFLOW_ID:
        from tools.workflow_runner_routeros import workflow_run_routeros_locked_impl

        return await workflow_run_routeros_locked_impl(
            app=app,
            workflow_id=workflow_id,
            project_id=project_id,
            node_id=node_id,
            address=address,
            prefix=prefix,
            attestations=attestations,
            definition=definition,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            operation_token=_console_operation_token,
            deadline=deadline,
        )
    if workflow_id == _ALPINE_IPV4_WORKFLOW_ID:
        from tools.workflow_runner_alpine import workflow_run_alpine_locked_impl

        return await workflow_run_alpine_locked_impl(
            app=app,
            workflow_id=workflow_id,
            project_id=project_id,
            node_id=node_id,
            address=address,
            prefix=prefix,
            attestations=attestations,
            definition=definition,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            operation_token=_console_operation_token,
            deadline=deadline,
        )
    if workflow_id == _VPCS_IPV4_WORKFLOW_ID:
        from tools.workflow_runner_vpcs import workflow_run_vpcs_locked_impl

        return await workflow_run_vpcs_locked_impl(
            app=app,
            project_id=project_id,
            node_id=node_id,
            parameters=validated,
            attestations=attestations,
            definition=definition,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            operation_token=_console_operation_token,
            deadline=deadline,
        )
    if workflow_id == _VPCS_DHCP_IPV4_WORKFLOW_ID:
        from tools.workflow_runner_vpcs import workflow_run_vpcs_dhcp_locked_impl

        return await workflow_run_vpcs_dhcp_locked_impl(
            app=app,
            project_id=project_id,
            node_id=node_id,
            attestations=attestations,
            definition=definition,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            operation_token=_console_operation_token,
            deadline=deadline,
        )
    try:
        target, observed, error = await _observe_management_state(
            app, project_id, node_id, _IOS_INTERFACE, deadline, _console_operation_token
        )
    except asyncio.TimeoutError:
        return _json({"status": "preflight_timeout", "message": "Workflow preflight exceeded its bounded deadline; no configuration command was issued."})
    if error or target is None or observed is None:
        return _json(
            {
                "status": "preflight_blocked",
                "reason": error or "preflight_unknown",
                "message": "The exact target, unlocked project, normal privileged IOS prompt, or management-interface row could not be verified.",
                "raw_console_output_included": False,
            }
        )

    requested_netmask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
    if _management_state_satisfied(observed, address, requested_netmask):
        return _json(
            {
                "status": "already_satisfied",
                "workflow_id": workflow_id,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "node_name": target["node_name"],
                "requirement_id": "management_ipv4_configured",
                "condition": "exact_ipv4_netmask_and_not_administratively_down_observed",
                "interface": _IOS_INTERFACE,
                "ipv4_address": address,
                "prefix_length": prefix,
                "netmask": requested_netmask,
                "interface_status": observed["interface_status"],
                "protocol_status": observed["protocol_status"],
                "evidence": [
                    {
                        "requirement_id": "management_ipv4_configured",
                        "workflow_id": workflow_id,
                        "workflow_version": definition.version,
                        "project_id": project_id,
                        "node_id": node_id,
                        "node_name": target["node_name"],
                        "operation_id": "verify_management_ipv4",
                        "command_id": "read_back_management_interface_ipv4",
                        "command_fingerprint": _fingerprint("show ip interface brief", "console-command"),
                        "output_fingerprint": observed["show_ip_interface_brief_output_fingerprint"],
                        "status": "completed",
                        "condition": "exact_ipv4_netmask_and_not_administratively_down_observed",
                        "raw_output_included": False,
                    },
                    {
                        "requirement_id": "management_ipv4_configured",
                        "workflow_id": workflow_id,
                        "workflow_version": definition.version,
                        "project_id": project_id,
                        "node_id": node_id,
                        "node_name": target["node_name"],
                        "operation_id": "verify_management_ipv4",
                        "command_id": "read_back_management_interface_netmask",
                        "command_fingerprint": _fingerprint(_IOS_RUNNING_CONFIG_COMMAND, "console-command"),
                        "output_fingerprint": observed["show_running_config_output_fingerprint"],
                        "status": "completed",
                        "condition": "exact_ipv4_netmask_and_not_administratively_down_observed",
                        "observed_netmask": observed["netmask"],
                        "raw_output_included": False,
                    },
                ],
                "raw_console_output_included": False,
                "reachability_verified": False,
            }
        )

    commands = _command_plan(address, prefix)
    plan = _plan_payload(target, observed, attestations, address, prefix, commands, definition.version)
    plan_hash = _fingerprint(plan, "workflow-plan")
    if not confirm:
        return _json(_preview(plan, address, prefix, commands))
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan_hash):
        fresh = _preview(plan, address, prefix, commands)
        fresh["status"] = "plan_changed"
        fresh["message"] = "The target, prompt, or observed interface state changed; review this fresh preview before confirming again."
        return _json(fresh)

    # Rebuild the exact target and guest-state plan immediately before the first write.
    try:
        current_target, current_observed, error = await _observe_management_state(
            app, project_id, node_id, _IOS_INTERFACE, deadline, _console_operation_token
        )
    except asyncio.TimeoutError:
        return _json({"status": "preflight_timeout", "message": "Confirmation preflight exceeded its bounded deadline; no configuration command was issued."})
    if error or current_target is None or current_observed is None:
        return _json({"status": "preflight_blocked", "reason": error or "preflight_unknown", "message": "The confirmed target could not be revalidated; no configuration command was issued."})
    if _management_state_satisfied(current_observed, address, requested_netmask):
        return _json(
            {
                "status": "already_satisfied",
                "workflow_id": workflow_id,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "node_name": current_target["node_name"],
                "requirement_id": "management_ipv4_configured",
                "condition": "exact_ipv4_netmask_and_not_administratively_down_observed",
                "interface": _IOS_INTERFACE,
                "ipv4_address": address,
                "prefix_length": prefix,
                "netmask": requested_netmask,
                "evidence": [
                    {
                        "requirement_id": "management_ipv4_configured",
                        "workflow_id": workflow_id,
                        "workflow_version": definition.version,
                        "project_id": project_id,
                        "node_id": node_id,
                        "node_name": current_target["node_name"],
                        "operation_id": "verify_management_ipv4",
                        "command_id": "read_back_management_interface_ipv4",
                        "command_fingerprint": _fingerprint("show ip interface brief", "console-command"),
                        "output_fingerprint": current_observed["show_ip_interface_brief_output_fingerprint"],
                        "status": "completed",
                        "condition": "exact_ipv4_netmask_and_not_administratively_down_observed",
                        "raw_output_included": False,
                    },
                    {
                        "requirement_id": "management_ipv4_configured",
                        "workflow_id": workflow_id,
                        "workflow_version": definition.version,
                        "project_id": project_id,
                        "node_id": node_id,
                        "node_name": current_target["node_name"],
                        "operation_id": "verify_management_ipv4",
                        "command_id": "read_back_management_interface_netmask",
                        "command_fingerprint": _fingerprint(_IOS_RUNNING_CONFIG_COMMAND, "console-command"),
                        "output_fingerprint": current_observed["show_running_config_output_fingerprint"],
                        "status": "completed",
                        "condition": "exact_ipv4_netmask_and_not_administratively_down_observed",
                        "observed_netmask": current_observed["netmask"],
                        "raw_output_included": False,
                    },
                ],
                "raw_console_output_included": False,
                "reachability_verified": False,
            }
        )
    current_plan = _plan_payload(
        current_target, current_observed, attestations, address, prefix, commands, definition.version
    )
    current_hash = _fingerprint(current_plan, "workflow-plan")
    if not hmac.compare_digest(plan_hash, current_hash):
        fresh = _preview(current_plan, address, prefix, commands)
        fresh["status"] = "plan_changed"
        fresh["message"] = "The target or guest state changed during confirmation preflight; no configuration command was issued. Review this fresh preview."
        return _json(fresh)

    command_steps = (
        ("enter_configuration", commands[0]),
        ("select_management_interface", commands[1]),
        ("assign_management_ipv4", commands[2]),
        ("enable_management_interface", commands[3]),
        ("exit_configuration", commands[4]),
    )
    evidence: list[dict[str, Any]] = []
    for step, command in command_steps:
        try:
            ensure_mutations_allowed("Cisco IOS workflow configuration command")
        except Exception:
            return _json(
                {
                    "status": "uncertain" if evidence else "blocked_by_policy",
                    "project_id": project_id,
                    "node_id": node_id,
                    "completed_steps": evidence,
                    "stop_reason": "policy_changed_or_unavailable",
                    "message": "Execution stopped before the next command; inspect the guest before resuming.",
                    "remaining_steps": [item[0] for item in command_steps[len(evidence) :]],
                    "raw_console_output_included": False,
                }
            )
        try:
            latest_target, error = await _target_snapshot(app, project_id, node_id, deadline)
        except asyncio.TimeoutError:
            latest_target, error = None, "target_read_timeout"
        if error or latest_target is None or latest_target != target:
            return _json(
                {
                    "status": "uncertain" if evidence else "preflight_blocked",
                    "project_id": project_id,
                    "node_id": node_id,
                    "completed_steps": evidence,
                    "stop_reason": error or "target_changed_before_command",
                    "message": "Target revalidation failed; no further command was sent. Inspect the guest before resuming.",
                    "remaining_steps": [item[0] for item in command_steps[len(evidence) :]],
                    "raw_console_output_included": False,
                }
            )
        command_result, error = await _run_console_command(
            app,
            target,
            command,
            _command_prompt(observed["prompt_hostname"], step),
            deadline,
            _console_operation_token,
            mutation=True,
        )
        if error or command_result is None:
            if error == "blocked_by_policy":
                return _json(
                    {
                        "status": "blocked_by_policy" if not evidence else "partial_stopped_by_policy",
                        "project_id": project_id,
                        "node_id": node_id,
                        "completed_steps": evidence,
                        "stop_reason": "mutation_policy_blocked_before_dispatch",
                        "message": "The mutation policy blocked the next command before it was sent; inspect the completed steps before resuming.",
                        "remaining_steps": [item[0] for item in command_steps[len(evidence) :]],
                        "raw_console_output_included": False,
                    }
                )
            if error == "console_send_not_sent":
                return _json(
                    {
                        "status": "partial" if evidence else "preflight_blocked",
                        "project_id": project_id,
                        "node_id": node_id,
                        "completed_steps": evidence,
                        "not_attempted_step": step,
                        "stop_reason": error,
                        "message": (
                            "The console payload was not written. No retry was attempted; "
                            "inspect completed steps before resuming."
                        ),
                        "remaining_steps": [item[0] for item in command_steps[len(evidence) :]],
                        "raw_console_output_included": False,
                    }
                )
            return _json(
                {
                    "status": "uncertain",
                    "project_id": project_id,
                    "node_id": node_id,
                    "completed_steps": evidence,
                    "uncertain_step": step,
                    "uncertain_command_evidence": {
                        "requirement_id": "management_ipv4_configured",
                        "workflow_id": workflow_id,
                        "workflow_version": definition.version,
                        "project_id": project_id,
                        "node_id": node_id,
                        "node_name": target["node_name"],
                        "operation_id": "configure_management_ipv4",
                        "command_id": step,
                        "command_fingerprint": _fingerprint(command, "console-command"),
                        "status": "uncertain",
                        "condition": error or "command_outcome_unknown",
                        "raw_output_included": False,
                    },
                    "stop_reason": error or "command_outcome_unknown",
                    "message": "A command was dispatched or its prompt could not be verified; the workflow stopped without retrying. Inspect the guest before resuming.",
                    "remaining_steps": [item[0] for item in command_steps[len(evidence) + 1 :]],
                    "raw_console_output_included": False,
                }
            )
        evidence.append(
            {
                "requirement_id": "management_ipv4_configured",
                "workflow_id": workflow_id,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "node_name": target["node_name"],
                "operation_id": "configure_management_ipv4",
                "command_id": step,
                "command_fingerprint": _fingerprint(command, "console-command"),
                "output_fingerprint": command_result["output_fingerprint"],
                "status": "completed",
                "condition": "expected_ios_prompt_observed_without_known_error",
                "raw_output_included": False,
            }
        )

    try:
        verify_target, final_observed, verify_error = await _observe_management_state(
            app, project_id, node_id, _IOS_INTERFACE, deadline, _console_operation_token
        )
    except asyncio.TimeoutError:
        verify_target, final_observed, verify_error = None, None, "readback_timeout"
    if (
        verify_error
        or verify_target is None
        or final_observed is None
        or verify_target != target
    ):
        return _json(
            {
                "status": "uncertain",
                "project_id": project_id,
                "node_id": node_id,
                "completed_steps": evidence,
                "stop_reason": verify_error or "target_changed_before_readback",
                "message": "Configuration commands completed but exact IPv4/netmask read-back could not be verified.",
                "raw_console_output_included": False,
                "reachability_verified": False,
            }
        )
    verified = _management_state_satisfied(final_observed, address, requested_netmask)
    evidence.append(
        {
            "requirement_id": "management_ipv4_configured",
            "workflow_id": workflow_id,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "node_name": target["node_name"],
            "operation_id": "verify_management_ipv4",
            "command_id": "read_back_management_interface_ipv4",
            "command_fingerprint": _fingerprint("show ip interface brief", "console-command"),
            "output_fingerprint": final_observed["show_ip_interface_brief_output_fingerprint"],
            "status": "completed" if verified else "uncertain",
            "condition": "exact_ipv4_netmask_and_not_administratively_down_observed" if verified else "requested_ipv4_netmask_or_admin_state_not_verified",
            "interface": _IOS_INTERFACE,
            "observed_ipv4_address": final_observed["ipv4_address"],
            "observed_netmask": final_observed["netmask"],
            "raw_output_included": False,
        }
    )
    evidence.append(
        {
            "requirement_id": "management_ipv4_configured",
            "workflow_id": workflow_id,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "node_name": target["node_name"],
            "operation_id": "verify_management_ipv4",
            "command_id": "read_back_management_interface_netmask",
            "command_fingerprint": _fingerprint(_IOS_RUNNING_CONFIG_COMMAND, "console-command"),
            "output_fingerprint": final_observed["show_running_config_output_fingerprint"],
            "status": "completed" if verified else "uncertain",
            "condition": "exact_ipv4_netmask_and_not_administratively_down_observed" if verified else "requested_ipv4_netmask_or_admin_state_not_verified",
            "interface": _IOS_INTERFACE,
            "observed_ipv4_address": final_observed["ipv4_address"],
            "observed_netmask": final_observed["netmask"],
            "raw_output_included": False,
        }
    )
    return _json(
        {
            "status": "completed" if verified else "uncertain",
            "workflow_id": workflow_id,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "node_name": target["node_name"],
            "requirement_id": "management_ipv4_configured",
            "condition": "exact_ipv4_netmask_and_not_administratively_down_observed" if verified else "requested_ipv4_netmask_or_admin_state_not_verified",
            "interface": _IOS_INTERFACE,
            "requested_ipv4_address": address,
            "requested_netmask": requested_netmask,
            "observed_ipv4_address": final_observed["ipv4_address"],
            "observed_netmask": final_observed["netmask"],
            "prefix_length": prefix,
            "interface_status": final_observed["interface_status"],
            "protocol_status": final_observed["protocol_status"],
            "evidence": evidence,
            "raw_console_output_included": False,
            "reachability_verified": False,
            "startup_configuration_saved": False,
            "message": (
                "The requested IPv4 address and netmask were observed on the exact interface."
                if verified
                else "The requested IPv4 address and netmask were not both verified after the configuration sequence; inspect the guest before retrying."
            ),
        }
    )


async def workflow_run_impl(
    app: Any,
    workflow_id: str,
    project_id: str,
    node_id: str,
    parameters: object,
    prerequisite_attestations: object,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
    _console_operation_token: object | None = None,
    _deadline: float | None = None,
) -> str:
    """Retain a redacted process-local receipt when a confirmed run is cancelled."""
    existing = active_operation_receipt()
    if (
        not confirm
        or not isinstance(expected_plan_sha256, str)
        or _SHA256_RE.fullmatch(expected_plan_sha256) is None
        or existing is not None
    ):
        return await _workflow_run_impl_inner(
            app,
            workflow_id,
            project_id,
            node_id,
            parameters,
            prerequisite_attestations,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            _console_operation_token=_console_operation_token,
            _deadline=_deadline,
        )

    receipt = ActiveOperationReceipt("workflow_run", expected_plan_sha256.casefold())
    receipt.begin("workflow_run")
    token = set_active_operation_receipt(receipt)

    async def _drain_exact_console() -> object:
        deadline = time.monotonic() + 2.0
        try:
            target, error = await _target_snapshot(app, project_id, node_id, deadline)
        except Exception:
            return False
        if error or target is None or not app.console.has_session(target["node_name"]):
            return False
        try:
            raw = await read_console_impl(app, target["node_name"], mode="diff")
        except Exception:
            return False
        payload = _parse_console_json(raw) if isinstance(raw, str) else None
        return isinstance(payload, dict) and not payload.get("error")

    try:
        return await _workflow_run_impl_inner(
            app,
            workflow_id,
            project_id,
            node_id,
            parameters,
            prerequisite_attestations,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            _console_operation_token=_console_operation_token,
            _deadline=_deadline,
        )
    except asyncio.CancelledError:
        if receipt.current_dispatched:
            try:
                drained = await bounded_shielded(
                    _drain_exact_console(), timeout_seconds=2.5
                )
                receipt.mark_readback(drained is True)
            except asyncio.CancelledError:
                receipt.mark_readback(False)
        if not receipt.current_dispatched:
            receipt.finish("not_attempted")
        elif receipt.current_readback == "observed" and not receipt.current_dispatch_uncertain:
            receipt.finish("partial")
        else:
            receipt.finish("uncertain")
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_active_operation_receipt(token)
