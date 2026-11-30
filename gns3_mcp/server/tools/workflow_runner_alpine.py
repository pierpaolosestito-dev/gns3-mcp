"""Fail-closed Alpine/OpenRC management IPv4 workflow runner."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import re
import secrets
from typing import Any

from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from tools.console_tools import read_console_impl, send_and_wait_console_impl
from workflow_catalog import ALPINE_MANAGEMENT_IPV4_WORKFLOW_ID

from tools.workflow_runner_tools import (
    _COMMAND_TIMEOUT_SECONDS,
    _MAX_CONSOLE_OUTPUT_BYTES,
    _PROMPT_WAIT_SECONDS,
    _bounded,
    _fingerprint,
    _json,
    _parse_console_json,
    _target_snapshot,
)


_WORKFLOW_ID = ALPINE_MANAGEMENT_IPV4_WORKFLOW_ID
_INTERFACE = "eth0"
_BEGIN_PREFIX = "__GNS3_MCP_BEGIN_"
_RC_PREFIX = "__GNS3_MCP_RC_"
_PROMPT_RE = re.compile(r"^[^\r\n]{1,128}#\s*$")
_RELEASE_RE = re.compile(r"^\d{1,2}\.\d{1,2}\.\d{1,3}$")
_COMMAND_ERROR_RE = re.compile(
    r"(?im)^\s*(?:ash:.*(?:not found|syntax error)|sh:.*(?:not found|syntax error)|"
    r"setup-interfaces:.*|rc-service:.*|rc-update:.*|ip:.*(?:not found|error)|"
    r"cat:.*(?:can't open|no such file)|permission denied|no such file or directory)\b"
)
_EXPECTED_DHCP_CONFIG = [
    "auto lo",
    "iface lo inet loopback",
    "auto eth0",
    "iface eth0 inet dhcp",
]


def _prompt_from_output(output: str) -> tuple[str | None, str | None]:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines:
        return None, "prompt_missing"
    if any(re.fullmatch(r"(?i)(?:login|username|password)\s*:", line) for line in lines[-3:]):
        return None, "login_challenge"
    if not _PROMPT_RE.fullmatch(lines[-1]):
        return None, "root_shell_prompt_not_observed"
    return lines[-1], None


async def _read_prompt(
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
                wait_pattern=r"(?m)^[^\r\n]{1,128}#\s*$",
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
        return None, error or "root_shell_prompt_not_observed"
    if wait_payload.get("timeout_occurred") is True or wait_payload.get("pattern_found") is not True:
        return None, "prompt_wait_timeout"
    return prompt, None


def _command_envelope(command: str) -> tuple[str, str, str]:
    nonce = secrets.token_hex(12)
    begin = f"{_BEGIN_PREFIX}{nonce}__"
    rc_marker = f"{_RC_PREFIX}{nonce}__"
    wrapped = (
        f"printf '%s\\n' '{begin}'; {command}; __gns3_mcp_rc=$?; "
        f"printf '\\n{rc_marker}%s\\n' \"$__gns3_mcp_rc\""
    )
    return wrapped, begin, rc_marker


def _extract_command_body(
    output: str, begin: str, rc_marker: str, prompt: str
) -> tuple[str | None, int | None]:
    lines = [line.rstrip("\r") for line in output.replace("\r\n", "\n").split("\n")]
    begin_indexes = [index for index, line in enumerate(lines) if line.strip() == begin]
    rc_indexes = [index for index, line in enumerate(lines) if line.strip().startswith(rc_marker)]
    if len(begin_indexes) != 1 or len(rc_indexes) != 1 or rc_indexes[0] <= begin_indexes[0]:
        return None, None
    rc_line = lines[rc_indexes[0]].strip()
    match = re.fullmatch(re.escape(rc_marker) + r"(0|[1-9][0-9]{0,2})", rc_line)
    if match is None:
        return None, None
    trailing = [line.strip() for line in lines[rc_indexes[0] + 1 :] if line.strip()]
    if trailing != [prompt]:
        return None, None
    return "\n".join(lines[begin_indexes[0] + 1 : rc_indexes[0]]).strip("\n"), int(match.group(1))


async def _run_command(
    app: Any,
    target: dict[str, Any],
    prompt: str,
    command: str,
    deadline: float,
    operation_token: object,
    timeout_seconds: int = _COMMAND_TIMEOUT_SECONDS,
    mutation: bool = False,
) -> tuple[dict[str, Any] | None, str | None]:
    wrapped, begin, rc_marker = _command_envelope(command)
    try:
        response = await _bounded(
            send_and_wait_console_impl(
                app,
                target["node_name"],
                command=wrapped + "\n",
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
    raw_output = payload["output"]
    try:
        if len(raw_output.encode("utf-8")) > _MAX_CONSOLE_OUTPUT_BYTES:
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
    if _prompt_from_output(raw_output)[0] != prompt:
        return None, "root_shell_prompt_changed"
    body, exit_code = _extract_command_body(raw_output, begin, rc_marker, prompt)
    if body is None or exit_code is None:
        return None, "command_markers_invalid"
    if _COMMAND_ERROR_RE.search(body):
        return None, "guest_command_reported_error"
    result = {
        "output": body,
        "exit_code": exit_code,
        "output_fingerprint": _fingerprint(raw_output, "console-output"),
    }
    if exit_code != 0:
        return result, "guest_command_nonzero_exit"
    return result, None


def _output_lines(output: str) -> list[str]:
    return [line.strip() for line in output.replace("\r", "").split("\n") if line.strip()]


def _parse_os_release(output: str) -> bool:
    ids = []
    for line in output.splitlines():
        match = re.fullmatch(r"\s*ID=(?:\"([^\"]*)\"|'([^']*)'|([^\s#]+))\s*", line)
        if match:
            ids.append(next(value for value in match.groups() if value is not None))
    return len(ids) == 1 and ids[0].casefold() == "alpine"


def _parse_network_config(output: str) -> dict[str, Any] | None:
    lines = _output_lines(output)
    if lines == _EXPECTED_DHCP_CONFIG:
        return {"mode": "dhcp", "ipv4_address": None, "prefix_length": None}
    if len(lines) != 6 or lines[:4] != _EXPECTED_DHCP_CONFIG[:3] + ["iface eth0 inet static"]:
        return None
    address_match = re.fullmatch(r"address\s+(\S+)", lines[4])
    netmask_match = re.fullmatch(r"netmask\s+(\S+)", lines[5])
    if not address_match or not netmask_match:
        return None
    try:
        address = ipaddress.IPv4Address(address_match.group(1))
        network = ipaddress.IPv4Network(f"0.0.0.0/{netmask_match.group(1)}")
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
        return None
    return {
        "mode": "static",
        "ipv4_address": str(address),
        "prefix_length": network.prefixlen,
    }


def _parse_ipv4_inventory(output: str) -> list[dict[str, Any]] | None:
    lines = output.splitlines()
    headers = [
        line
        for line in lines
        if re.match(r"^\s*\d+:\s+eth0(?:@[^:\s]+)?(?::|\s)", line)
    ]
    if len(headers) != 1:
        return None
    records: list[dict[str, Any]] = []
    for line in lines:
        match = re.match(r"^\s*inet\s+(\S+)", line)
        if not match:
            continue
        try:
            address = ipaddress.IPv4Interface(match.group(1))
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
            return None
        if str(address) != match.group(1):
            return None
        records.append({"ipv4_address": str(address.ip), "prefix_length": address.network.prefixlen})
    return records if len(records) <= 4 else None


def _parse_release(output: str) -> str | None:
    lines = _output_lines(output)
    if len(lines) != 1 or not _RELEASE_RE.fullmatch(lines[0]):
        return None
    return lines[0]


async def _observe_state(
    app: Any,
    project_id: str,
    node_id: str,
    deadline: float,
    operation_token: object,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    target, error = await _target_snapshot(app, project_id, node_id, deadline)
    if error or target is None:
        return None, None, error or "target_unknown"
    prompt, prompt_error = await _read_prompt(app, target, deadline, operation_token)
    if prompt_error or not prompt:
        return None, None, prompt_error or "root_shell_prompt_not_observed"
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

    fingerprints: dict[str, str] = {}

    async def read(command_id: str, command: str) -> tuple[str | None, str | None]:
        current_target, target_error = await _target_snapshot(app, project_id, node_id, deadline)
        if target_error or current_target != target:
            return None, target_error or "target_changed_during_preflight"
        result, command_error = await _run_command(
            app, target, prompt, command, deadline, operation_token
        )
        if command_error or result is None:
            return None, command_error or "guest_read_unknown"
        if result["exit_code"] != 0:
            return None, "guest_read_nonzero_exit"
        fingerprints[command_id] = result["output_fingerprint"]
        return result["output"], None

    os_release, error = await read("read_os_release", "cat /etc/os-release")
    if error or os_release is None or not _parse_os_release(os_release):
        return None, None, error or "alpine_os_identity_unknown"
    release_output, error = await read("read_alpine_release", "cat /etc/alpine-release")
    release = _parse_release(release_output or "")
    if error or release is None:
        return None, None, error or "alpine_release_unknown"
    uid_output, error = await read("read_effective_uid", "id -u")
    if error or _output_lines(uid_output or "") != ["0"]:
        return None, None, error or "root_required"
    interface_type_output, error = await read(
        "read_eth0_link_type", "cat /sys/class/net/eth0/type"
    )
    if error or _output_lines(interface_type_output or "") != ["1"]:
        return None, None, error or "eth0_missing_or_not_ethernet"
    setup_path, error = await read("locate_setup_interfaces", "command -v setup-interfaces")
    setup_lines = _output_lines(setup_path or "")
    if error or len(setup_lines) != 1 or setup_lines[0] not in {
        "/sbin/setup-interfaces",
        "/usr/sbin/setup-interfaces",
    }:
        return None, None, error or "setup_interfaces_unavailable"
    setup_help, error = await read(
        "verify_setup_interfaces_options", setup_lines[0] + " -h"
    )
    if error or setup_help is None or not all(
        re.search(rf"(?<!\S){flag}(?!\S)", setup_help) for flag in ("-i", "-r")
    ):
        return None, None, error or "setup_interfaces_options_unverified"
    backend, error = await read(
        "check_ifupdown_ng",
        "if apk info -e ifupdown-ng >/dev/null 2>&1; then printf installed; else printf absent; fi",
    )
    if error or _output_lines(backend or "") != ["installed"]:
        return None, None, error or "ifupdown_ng_required"
    service, error = await read(
        "check_networking_service",
        "if [ -x /etc/init.d/networking ]; then printf present; else printf absent; fi",
    )
    if error or _output_lines(service or "") != ["present"]:
        return None, None, error or "networking_service_unavailable"
    boot_state, error = await read(
        "check_networking_boot_runlevel",
        "if [ -L /etc/runlevels/boot/networking ] || [ -L /etc/runlevels/default/networking ]; then printf enabled; else printf disabled; fi",
    )
    boot_lines = _output_lines(boot_state or "")
    if error or boot_lines not in (["enabled"], ["disabled"]):
        return None, None, error or "networking_boot_state_unknown"
    interfaces_path_state, error = await read(
        "check_interfaces_path_type",
        "if [ -d /etc/network ] && [ ! -L /etc/network ] && [ -f /etc/network/interfaces ] && [ ! -L /etc/network/interfaces ]; then printf regular; else printf unsupported; fi",
    )
    if error or _output_lines(interfaces_path_state or "") != ["regular"]:
        return None, None, error or "interfaces_path_not_regular"
    file_output, error = await read("read_interfaces_file", "cat /etc/network/interfaces")
    network_config = _parse_network_config(file_output or "")
    if error or network_config is None:
        return None, None, error or "interfaces_file_custom_or_unknown"
    ipv4_output, error = await read("read_eth0_ipv4", "ip -4 addr show dev eth0")
    ipv4_records = _parse_ipv4_inventory(ipv4_output or "")
    if error or ipv4_records is None:
        return None, None, error or "eth0_ipv4_state_unknown"

    return target, {
        "prompt": prompt,
        "alpine_release": release,
        "setup_interfaces_path": setup_lines[0],
        "network_config": network_config,
        "networking_boot_enabled": boot_lines == ["enabled"],
        "ipv4_records": ipv4_records,
        "command_output_fingerprints": fingerprints,
    }, None


def _desired_state(observed: dict[str, Any], address: str, prefix: int) -> str:
    config = observed["network_config"]
    records = observed["ipv4_records"]
    if config["mode"] == "static":
        if config["ipv4_address"] != address or config["prefix_length"] != prefix:
            return "conflict"
        if len(records) != 1 or records[0] != {
            "ipv4_address": address,
            "prefix_length": prefix,
        }:
            return "conflict"
        return "already_satisfied" if observed["networking_boot_enabled"] else "boot_enable_required"
    if len(records) > 1:
        return "conflict"
    return "configure"


def _configuration_command(address: str, prefix: int, setup_interfaces_path: str) -> str:
    netmask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
    lines = [
        "auto lo",
        "iface lo inet loopback",
        "",
        "auto eth0",
        "iface eth0 inet static",
        f"    address {address}",
        f"    netmask {netmask}",
    ]
    quoted = " ".join("'" + line + "'" for line in lines)
    return f"printf '%s\\n' {quoted} | {setup_interfaces_path} -i -r"


def _already_satisfied(
    target: dict[str, Any], observed: dict[str, Any], address: str, prefix: int, version: str
) -> dict[str, Any]:
    evidence = [
        {
            "requirement_id": "management_ipv4_configured",
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": "1.0.0",
            "project_id": target["project_id"],
            "node_id": target["node_id"],
            "operation_id": "verify_management_ipv4",
            "command_id": "read_interfaces_file",
            "output_fingerprint": observed["command_output_fingerprints"]["read_interfaces_file"],
            "status": "completed",
            "condition": "persistent_static_configuration_observed",
            "raw_output_included": False,
        },
        {
            "requirement_id": "management_ipv4_configured",
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": "1.0.0",
            "project_id": target["project_id"],
            "node_id": target["node_id"],
            "operation_id": "verify_management_ipv4",
            "command_id": "read_eth0_ipv4",
            "output_fingerprint": observed["command_output_fingerprints"]["read_eth0_ipv4"],
            "status": "completed",
            "condition": "sole_requested_ipv4_observed",
            "raw_output_included": False,
        },
    ]
    return {
        "status": "already_satisfied",
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": "1.0.0",
        "project_id": target["project_id"],
        "node_id": target["node_id"],
        "node_name": target["node_name"],
        "requirement_id": "management_ipv4_configured",
        "condition": "persistent_static_ipv4_on_eth0_and_networking_boot_enabled",
        "interface": _INTERFACE,
        "ipv4_address": address,
        "prefix_length": prefix,
        "alpine_release": version,
        "evidence": evidence,
        "raw_console_output_included": False,
        "reachability_verified": False,
    }


def _make_plan(
    target: dict[str, Any],
    observed: dict[str, Any],
    attestations: dict[str, str],
    address: str,
    prefix: int,
    definition_version: str,
) -> dict[str, Any]:
    commands: list[dict[str, str]] = []
    if not observed["networking_boot_enabled"]:
        commands.append(
            {
                "command_id": "enable_networking_at_boot",
                "operation_id": "persist_network_configuration",
                "command": "rc-update add networking boot",
            }
        )
    if observed["network_config"]["mode"] == "dhcp":
        commands.append(
            {
                "command_id": "write_static_interfaces_and_restart",
                "operation_id": "configure_management_ipv4",
                "command": _configuration_command(
                    address, prefix, observed["setup_interfaces_path"]
                ),
            }
        )
    return {
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": definition_version,
        "target": target,
        "platform_variant": attestations["platform_variant"],
        "guest_release": observed["alpine_release"],
        "management_interface": _INTERFACE,
        "ipv4_address": address,
        "prefix_length": prefix,
        "current_network_config": observed["network_config"],
        "current_ipv4_records": observed["ipv4_records"],
        "networking_boot_enabled": observed["networking_boot_enabled"],
        "commands": commands,
    }


def _preview(plan: dict[str, Any], address: str, prefix: int) -> dict[str, Any]:
    return {
        "status": "preview",
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": plan["workflow_version"],
        "project_id": plan["target"]["project_id"],
        "node_id": plan["target"]["node_id"],
        "node_name": plan["target"]["node_name"],
        "interface": _INTERFACE,
        "requested_ipv4_address": address,
        "prefix_length": prefix,
        "alpine_release": plan["guest_release"],
        "current_network_config_mode": plan["current_network_config"]["mode"],
        "current_ipv4_records": plan["current_ipv4_records"],
        "networking_boot_enabled": plan["networking_boot_enabled"],
        "planned_commands": [
            {key: item[key] for key in ("command_id", "operation_id", "command")}
            for item in plan["commands"]
        ],
        "raw_console_output_included": False,
        "reachability_verified": False,
        "message": "Review the persistent Alpine network-file replacement and any boot-runlevel change, then confirm this exact preview.",
    }


async def workflow_run_alpine_locked_impl(
    *,
    app: Any,
    workflow_id: str,
    project_id: str,
    node_id: str,
    address: str,
    prefix: int,
    attestations: dict[str, str],
    definition: Any,
    confirm: bool,
    expected_plan_sha256: str | None,
    operation_token: object,
    deadline: float,
) -> str:
    """Preview or execute the bounded Alpine/OpenRC IPv4 mapping."""
    try:
        initial_target, observed, error = await _observe_state(
            app, project_id, node_id, deadline, operation_token
        )
    except asyncio.TimeoutError:
        return _json({"status": "preflight_timeout", "message": "Alpine preflight exceeded its bounded deadline; no configuration command was issued."})
    if error or initial_target is None or observed is None:
        return _json({"status": "preflight_blocked", "reason": error or "alpine_state_unknown", "message": "The exact Alpine/OpenRC target, root prompt, release, eth0, networking backend, file, or address inventory could not be verified."})
    if observed["alpine_release"] != attestations["guest_release"]:
        return _json({"status": "preflight_blocked", "reason": "release_attestation_mismatch", "message": "The observed Alpine release does not exactly match the caller attestation; no guest file was changed."})

    state = _desired_state(observed, address, prefix)
    if state == "already_satisfied":
        return _json(_already_satisfied(initial_target, observed, address, prefix, observed["alpine_release"]))
    if state == "conflict":
        return _json({"status": "preflight_blocked", "reason": "network_configuration_conflict", "message": "The existing Alpine network file or eth0 IPv4 state is outside the supported DHCP baseline or exact desired state; no file was changed."})

    plan = _make_plan(
        initial_target, observed, attestations, address, prefix, definition.version
    )
    if not plan["commands"]:
        return _json({"status": "preflight_blocked", "reason": "no_safe_mutation_mapping", "message": "The current Alpine state has no supported server-owned mutation."})
    plan_hash = _fingerprint(plan, "workflow-plan")
    if not confirm:
        preview = _preview(plan, address, prefix)
        preview["plan_sha256"] = plan_hash
        return _json(preview)
    if not isinstance(expected_plan_sha256, str) or not hmac.compare_digest(
        expected_plan_sha256.casefold(), plan_hash
    ):
        preview = _preview(plan, address, prefix)
        preview["status"] = "plan_changed"
        preview["message"] = "The Alpine target or observed guest state changed; review this fresh preview before confirming again."
        return _json(preview)

    try:
        current_target, current_observed, error = await _observe_state(
            app, project_id, node_id, deadline, operation_token
        )
    except asyncio.TimeoutError:
        return _json({"status": "preflight_timeout", "message": "Alpine confirmation preflight exceeded its deadline; no mutation was attempted."})
    if error or current_target is None or current_observed is None:
        return _json({"status": "preflight_blocked", "reason": error or "alpine_state_unknown", "message": "The confirmed Alpine target could not be revalidated; no mutation was attempted."})
    if current_observed["alpine_release"] != attestations["guest_release"]:
        return _json({"status": "preflight_blocked", "reason": "release_attestation_mismatch", "message": "The observed Alpine release does not match the caller attestation; no mutation was attempted."})
    current_state = _desired_state(current_observed, address, prefix)
    if current_state == "already_satisfied":
        return _json(_already_satisfied(current_target, current_observed, address, prefix, current_observed["alpine_release"]))
    if current_state == "conflict":
        return _json({"status": "preflight_blocked", "reason": "network_configuration_conflict", "message": "The Alpine network file or IPv4 state changed after preview; no mutation was attempted."})
    current_plan = _make_plan(
        current_target, current_observed, attestations, address, prefix, definition.version
    )
    if not hmac.compare_digest(plan_hash, _fingerprint(current_plan, "workflow-plan")):
        preview = _preview(current_plan, address, prefix)
        preview["status"] = "plan_changed"
        preview["message"] = "Alpine state changed during confirmation preflight; review this fresh preview before confirming again."
        return _json(preview)

    evidence: list[dict[str, Any]] = []
    for command_index, planned in enumerate(current_plan["commands"]):
        try:
            ensure_mutations_allowed("Alpine management IPv4 workflow")
        except MutationPolicyError:
            return _json({"status": "partial" if evidence else "blocked_by_policy", "completed_commands": evidence, "message": "Mutation policy blocked the next Alpine command before dispatch; inspect the completed step before resuming."})
        except Exception:
            return _json({"status": "partial" if evidence else "policy_unavailable", "completed_commands": evidence, "message": "Mutation policy could not be verified before dispatch; inspect the completed step before resuming."})
        latest_target, target_error = await _target_snapshot(app, project_id, node_id, deadline)
        if target_error or latest_target != current_target:
            return _json({"status": "partial" if evidence else "preflight_blocked", "reason": target_error or "target_changed_before_dispatch", "completed_commands": evidence, "message": "The Alpine target changed before dispatch; no further command was sent. Inspect any completed step before resuming."})
        result, command_error = await _run_command(
            app,
            current_target,
            current_observed["prompt"],
            planned["command"],
            deadline,
            operation_token,
            mutation=True,
        )
        if command_error or result is None:
            if command_error == "console_send_not_sent":
                return _json(
                    {
                        "status": "partial" if evidence else "preflight_blocked",
                        "workflow_id": _WORKFLOW_ID,
                        "project_id": project_id,
                        "node_id": node_id,
                        "completed_commands": evidence,
                        "not_attempted_command": planned["command_id"],
                        "stop_reason": command_error,
                        "remaining_commands": [
                            item["command_id"]
                            for item in current_plan["commands"][command_index:]
                        ],
                        "message": (
                            "The console payload was not written. No retry was attempted; "
                            "inspect completed commands before resuming."
                        ),
                        "raw_console_output_included": False,
                    }
                )
            uncertain_evidence = {
                "requirement_id": "management_ipv4_configured",
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "node_name": current_target["node_name"],
                "operation_id": planned["operation_id"],
                "command_id": planned["command_id"],
                "command_fingerprint": _fingerprint(planned["command"], "console-command"),
                "output_fingerprint": result.get("output_fingerprint") if result else None,
                "status": "uncertain",
                "condition": command_error or "command_outcome_unknown",
                "raw_output_included": False,
            }
            return _json({"status": "uncertain", "workflow_id": _WORKFLOW_ID, "project_id": project_id, "node_id": node_id, "completed_commands": evidence, "uncertain_command_evidence": uncertain_evidence, "message": "An Alpine command was dispatched or its result is unknown; no automatic retry was attempted. Inspect the guest before resuming."})
        evidence.append(
            {
                "requirement_id": "management_ipv4_configured",
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "node_name": current_target["node_name"],
                "operation_id": planned["operation_id"],
                "command_id": planned["command_id"],
                "command_fingerprint": _fingerprint(planned["command"], "console-command"),
                "output_fingerprint": result["output_fingerprint"],
                "status": "completed",
                "condition": "zero_exit_and_root_prompt_observed",
                "raw_output_included": False,
            }
        )
        if planned["command_id"] == "enable_networking_at_boot":
            try:
                checked_target, checked_observed, check_error = await _observe_state(
                    app, project_id, node_id, deadline, operation_token
                )
            except asyncio.TimeoutError:
                checked_target, checked_observed, check_error = None, None, "readback_timeout"
            if (
                check_error
                or checked_target != current_target
                or checked_observed is None
                or not checked_observed["networking_boot_enabled"]
                or checked_observed["network_config"] != current_observed["network_config"]
                or checked_observed["ipv4_records"] != current_observed["ipv4_records"]
            ):
                return _json({"status": "uncertain", "project_id": project_id, "node_id": node_id, "evidence": evidence, "stop_reason": check_error or "networking_boot_enable_not_verified", "message": "The networking boot-runlevel change was dispatched but could not be verified; no network-file command was sent."})
            current_observed = checked_observed

    try:
        final_target, final_observed, final_error = await _observe_state(
            app, project_id, node_id, deadline, operation_token
        )
    except asyncio.TimeoutError:
        final_target, final_observed, final_error = None, None, "readback_timeout"
    exact_config = (
        final_observed is not None
        and final_observed["network_config"]
        == {"mode": "static", "ipv4_address": address, "prefix_length": prefix}
    )
    exact_address = (
        final_observed is not None
        and final_observed["ipv4_records"]
        == [{"ipv4_address": address, "prefix_length": prefix}]
    )
    verified = (
        not final_error
        and final_target == current_target
        and exact_config
        and exact_address
        and final_observed["networking_boot_enabled"]
    )
    if final_observed is not None:
        evidence.append(
            {
                "requirement_id": "management_ipv4_configured",
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "node_name": current_target["node_name"],
                "operation_id": "verify_management_ipv4",
                "command_id": "read_interfaces_file_and_eth0_ipv4",
                "output_fingerprint": _fingerprint(
                    {
                        "file": final_observed["command_output_fingerprints"]["read_interfaces_file"],
                        "ipv4": final_observed["command_output_fingerprints"]["read_eth0_ipv4"],
                    },
                    "console-output",
                ),
                "status": "completed" if verified else "uncertain",
                "condition": "persistent_file_runtime_address_and_boot_membership_verified" if verified else "requested_state_not_verified_exactly",
                "raw_output_included": False,
            }
        )
    return _json(
        {
            "status": "completed" if verified else "uncertain",
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "node_name": current_target["node_name"],
            "requirement_id": "management_ipv4_configured",
            "condition": "persistent_static_ipv4_on_eth0_and_networking_boot_enabled" if verified else "requested_state_not_verified_exactly",
            "interface": _INTERFACE,
            "requested_ipv4_address": address,
            "prefix_length": prefix,
            "alpine_release": final_observed["alpine_release"] if final_observed else None,
            "evidence": evidence,
            "raw_console_output_included": False,
            "reachability_verified": False,
            "network_file_persisted": True if verified else False,
            "message": "The persistent Alpine network file, boot service membership, and exact eth0 IPv4 assignment were read back." if verified else "The Alpine command completed or may have changed state, but the exact persistent and runtime configuration was not verified; inspect the guest before retrying.",
        }
    )
