"""Bounded, redacted reader for controller-wide GNS3 settings."""

from __future__ import annotations

import asyncio
import json
import math
from typing import TYPE_CHECKING, Any, Awaitable, Callable

from admin_profile import (
    AdminIdentityRequiredError,
    AdminProfileDisabledError,
    require_verified_superadmin,
)
from tools.server_settings_output_models import ServerSettingsLimits

if TYPE_CHECKING:
    from interfaces import IGns3Client


_RESPONSE_BYTES = 1024 * 1024
_LIST_ITEM_LIMIT = 256
_TEXT_LIMIT = 1024
_OUTPUT_BYTES = 4 * 1024 * 1024
_DEADLINE_SECONDS = 30.0
_SECTIONS = ("Server", "Controller", "VPCS", "Dynamips", "IOU", "Qemu", "WebWireshark")
_SECRET_MASK = "**********"

_SAFE_FIELDS: dict[str, dict[str, str]] = {
    "Server": {
        **{
            field: "bool"
            for field in (
                "local",
                "enable_http_auth",
                "openapi_include_ai",
                "enable_ssl",
                "allow_raw_images",
                "enable_kernel_datapath",
                "enable_vxlan_cross_compute",
                "auto_discover_images",
                "report_errors",
                "allow_remote_console",
                "enable_builtin_templates",
                "install_builtin_appliances",
                "skills_auto_update",
                "mcp_enable_dns_rebinding_protection",
            )
        },
        **{
            field: "int"
            for field in (
                "port",
                "vxlan_dstport",
                "image_sync_interval",
                "console_start_port_range",
                "console_end_port_range",
                "vnc_console_start_port_range",
                "vnc_console_end_port_range",
                "udp_start_port_range",
                "udp_end_port_range",
                "marker_listen_port",
            )
        },
        **{
            field: "str"
            for field in (
                "name",
                "protocol",
                "host",
                "default_symbol_theme",
                "ubridge_control_transport",
                "marker_listen_host",
                "skills_repo_branch",
            )
        },
    },
    "Controller": {
        "jwt_algorithm": "str",
        "jwt_access_token_expire_minutes": "int",
        "jwt_refresh_token_expire_minutes": "int",
    },
    "VPCS": {},
    "Dynamips": {
        field: "bool"
        for field in (
            "allocate_aux_console_ports",
            "mmap_support",
            "sparse_memory_support",
            "ghost_ios_support",
        )
    },
    "IOU": {"license_check": "bool"},
    "Qemu": {
        **{
            field: "bool"
            for field in (
                "enable_monitor",
                "enable_hardware_acceleration",
                "require_hardware_acceleration",
                "allow_unsafe_options",
            )
        },
        "monitor_host": "str",
    },
    "WebWireshark": {
        "enabled": "bool",
        "network_subnet": "str",
        "memory": "str",
        "cpus": "float",
        "pids_limit": "int",
    },
}
_SAFE_ENUMS = {
    "Server.protocol": frozenset({"http", "https"}),
    "Server.default_symbol_theme": frozenset(
        {
            "Classic",
            "Affinity-square-blue",
            "Affinity-square-red",
            "Affinity-square-gray",
            "Affinity-circle-blue",
            "Affinity-circle-red",
            "Affinity-circle-gray",
        }
    ),
    "Server.ubridge_control_transport": frozenset({"tcp", "unix"}),
}
_REDACTED_FIELDS: dict[str, dict[str, str]] = {
    "Server": {
        **{
            field: "path"
            for field in (
                "secrets_dir",
                "certfile",
                "certkey",
                "images_path",
                "projects_path",
                "appliances_path",
                "symbols_path",
                "configs_path",
                "resources_path",
                "ubridge_path",
            )
        },
        "additional_images_paths": "network_list",
        "allowed_interfaces": "network_list",
        "default_nat_interface": "network_identifier",
        "compute_username": "identity",
        "compute_password": "credential",
        "skills_repo_url": "repository_url",
        "mcp_allowed_hosts": "network_list",
        "mcp_allowed_origins": "network_list",
    },
    "Controller": {
        "default_admin_username": "identity",
        "default_admin_password": "credential",
    },
    "VPCS": {"vpcs_path": "path"},
    "Dynamips": {"dynamips_path": "path"},
    "IOU": {"iourc_path": "path"},
    "Qemu": {"ovmf_firmware_dir": "path"},
    "WebWireshark": {"image": "image_ref"},
}
_COUNT_ONLY_FIELDS = frozenset(
    {
        "Server.additional_images_paths",
        "Server.allowed_interfaces",
        "Server.mcp_allowed_hosts",
        "Server.mcp_allowed_origins",
    }
)
_OPTIONAL_REDACTED_FIELDS = frozenset(
    {
        "Server.secrets_dir",
        "Server.certfile",
        "Server.certkey",
        "Server.resources_path",
        "Server.default_nat_interface",
        "IOU.iourc_path",
    }
)
_FIELD_ALIASES = {
    "Server.additional_images_paths": "Server.additional_images_paths_count",
    "Server.allowed_interfaces": "Server.allowed_interfaces_count",
    "Server.mcp_allowed_hosts": "Server.mcp_allowed_hosts_count",
    "Server.mcp_allowed_origins": "Server.mcp_allowed_origins_count",
    "Server.compute_username": "Server.compute_username_configured",
    "Server.compute_password": "Server.compute_password_state",
    "Controller.default_admin_username": "Controller.default_admin_username_configured",
    "Controller.default_admin_password": "Controller.default_admin_password_state",
    "WebWireshark.image": "WebWireshark.image_configured",
}


class _SettingsResponseError(ValueError):
    """The upstream settings response violates the bounded allowlist schema."""


def _failure(category: str) -> str:
    return json.dumps({"status": "error", "failure_category": category}, separators=(",", ":"))


def _invalid_response() -> str:
    return json.dumps(
        {"status": "invalid_response", "failure_category": "server_settings_output_invalid"},
        separators=(",", ":"),
    )


def _within_deadline(loader: Callable[[], Awaitable[Any]], deadline: float) -> Awaitable[Any]:
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        raise asyncio.TimeoutError
    return asyncio.wait_for(loader(), timeout=remaining)


def _expected_fields(section: str) -> set[str]:
    return set(_SAFE_FIELDS[section]) | set(_REDACTED_FIELDS.get(section, {}))


def _require_string(value: Any, key: str, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str) or (not allow_empty and not value) or len(value) > _TEXT_LIMIT:
        raise _SettingsResponseError(f"Invalid text value for {key}")
    return value


def _safe_value(section: str, field: str, value: Any, kind: str) -> Any:
    key = f"{section}.{field}"
    if kind == "bool":
        if type(value) is not bool:
            raise _SettingsResponseError(f"Invalid boolean value for {key}")
        return value
    if kind == "int":
        if type(value) is not int:
            raise _SettingsResponseError(f"Invalid integer value for {key}")
        return value
    if kind == "float":
        if type(value) not in {int, float} or not math.isfinite(value):
            raise _SettingsResponseError(f"Invalid numeric value for {key}")
        return float(value)
    text = _require_string(value, key)
    enum_values = _SAFE_ENUMS.get(key)
    if enum_values is not None and text not in enum_values:
        raise _SettingsResponseError(f"Invalid enum value for {key}")
    return text


def _redacted_state(
    section: str, field: str, value: Any, reason: str
) -> tuple[Any, str, bool]:
    key = f"{section}.{field}"
    if reason == "credential":
        if not isinstance(value, str):
            raise _SettingsResponseError(f"Invalid secret representation for {key}")
        if value == _SECRET_MASK:
            return "masked", "masked", False
        if value == "":
            return "empty", "empty", False
        return "unexpected_value_redacted", "unexpected_value_redacted", True
    if value is None:
        if key not in _OPTIONAL_REDACTED_FIELDS:
            raise _SettingsResponseError(f"Unexpected null value for {key}")
        return False, "null", False
    if reason == "network_list" and key in _COUNT_ONLY_FIELDS:
        if not isinstance(value, list):
            raise _SettingsResponseError(f"Invalid list value for {key}")
        inspected_count = min(len(value), _LIST_ITEM_LIMIT)
        for item in value[:inspected_count]:
            if not isinstance(item, str) or len(item) > _TEXT_LIMIT:
                raise _SettingsResponseError(f"Invalid list entry for {key}")
        return len(value), "configured" if value else "empty", False
    if not isinstance(value, str):
        raise _SettingsResponseError(f"Invalid redacted value for {key}")
    if key in _COUNT_ONLY_FIELDS:
        raise _SettingsResponseError(f"Invalid list value for {key}")
    alias = _FIELD_ALIASES.get(key)
    if alias is None:
        alias = f"{section}.{field}_configured"
    return bool(value), "configured" if value else "empty", False


def _normalize_settings(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise _SettingsResponseError("Settings response must be an object")

    settings: dict[str, Any] = {}
    redacted_fields: list[dict[str, str]] = []
    list_summaries: list[dict[str, Any]] = []
    missing_section_count = 0
    missing_field_count = 0
    unknown_section_count = len(set(raw) - set(_SECTIONS))
    unknown_field_count = 0
    unexpected_secret_field_count = 0

    for section in _SECTIONS:
        source = raw.get(section)
        if section not in raw:
            missing_section_count += 1
            source = {}
        elif not isinstance(source, dict):
            raise _SettingsResponseError(f"Settings section {section} must be an object")

        expected = _expected_fields(section)
        unexpected = set(source) - expected
        if section == "Controller" and "jwt_secret_key" in unexpected:
            unexpected.remove("jwt_secret_key")
        unknown_field_count += len(unexpected)

        for field, kind in _SAFE_FIELDS[section].items():
            if field not in source:
                missing_field_count += 1
                continue
            settings[f"{section}.{field}"] = _safe_value(
                section, field, source[field], kind
            )

        for field, reason in _REDACTED_FIELDS.get(section, {}).items():
            key = f"{section}.{field}"
            if field not in source:
                missing_field_count += 1
                redacted_fields.append(
                    {
                        "section": section,
                        "field": field,
                        "reason": reason,
                        "state": "unavailable",
                    }
                )
                continue
            value, state, unexpected_secret = _redacted_state(
                section, field, source[field], reason
            )
            if unexpected_secret:
                unexpected_secret_field_count += 1
            if key in _COUNT_ONLY_FIELDS:
                inspected = min(value, _LIST_ITEM_LIMIT)
                list_summaries.append(
                    {
                        "field": key,
                        "total_count": value,
                        "inspected_count": inspected,
                        "omitted_count": value - inspected,
                    }
                )
            alias = _FIELD_ALIASES.get(key)
            if alias is not None:
                settings[alias] = value
            elif reason == "path" or reason in {"repository_url", "network_list", "image_ref", "identity"}:
                settings[f"{section}.{field}_configured"] = value
            else:
                settings[f"{section}.{field}_state"] = value
            redacted_fields.append(
                {"section": section, "field": field, "reason": reason, "state": state}
            )

    controller_source = raw.get("Controller")
    jwt_key_present = isinstance(controller_source, dict) and "jwt_secret_key" in controller_source
    redacted_fields.append(
        {
            "section": "Controller",
            "field": "jwt_secret_key",
            "reason": "credential",
            "state": "unexpected_value_redacted" if jwt_key_present else "omitted_by_upstream",
        }
    )
    if jwt_key_present:
        unexpected_secret_field_count += 1

    return {
        "settings": settings,
        "redacted_fields": redacted_fields,
        "list_summaries": list_summaries,
        "missing_section_count": missing_section_count,
        "missing_field_count": missing_field_count,
        "unknown_section_count": unknown_section_count,
        "unknown_field_count": unknown_field_count,
        "unexpected_secret_field_count": unexpected_secret_field_count,
    }


def _settings_output(normalized: dict[str, Any]) -> str:
    complete = (
        normalized["missing_section_count"] == 0
        and normalized["missing_field_count"] == 0
        and normalized["unknown_section_count"] == 0
        and normalized["unknown_field_count"] == 0
        and normalized["unexpected_secret_field_count"] == 0
        and all(item["omitted_count"] == 0 for item in normalized["list_summaries"])
    )
    payload = {
        "status": "complete" if complete else "partial",
        "source": "running_configuration_may_include_command_line_overrides",
        **normalized,
        "limits": ServerSettingsLimits(
            response_bytes=_RESPONSE_BYTES,
            deadline_seconds=int(_DEADLINE_SECONDS),
            list_items=_LIST_ITEM_LIMIT,
            text_characters=_TEXT_LIMIT,
            output_bytes=_OUTPUT_BYTES,
        ).model_dump(mode="json"),
    }
    result = json.dumps(payload, separators=(",", ":"))
    if len(result.encode("utf-8")) > _OUTPUT_BYTES:
        return _failure("output_limit_exceeded")
    return result


async def server_settings_impl(
    gns3: "IGns3Client", *, admin_profile_enabled: bool
) -> str:
    """Read and validate a bounded, allowlisted controller settings snapshot."""
    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    try:
        await _within_deadline(
            lambda: require_verified_superadmin(
                gns3,
                enabled=admin_profile_enabled,
                operation="server settings",
            ),
            deadline,
        )
    except asyncio.CancelledError:
        raise
    except AdminProfileDisabledError:
        return _failure("admin_profile_disabled")
    except AdminIdentityRequiredError:
        return _failure("superadmin_identity_required")
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    except Exception:
        return _failure("superadmin_identity_required")

    try:
        raw = await _within_deadline(
            lambda: gns3.get_server_settings(max_response_bytes=_RESPONSE_BYTES),
            deadline,
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    except Exception:
        return _failure("server_settings_unavailable")

    try:
        normalized = _normalize_settings(raw)
    except (TypeError, ValueError, OverflowError):
        return _invalid_response()
    result = _settings_output(normalized)
    if asyncio.get_running_loop().time() > deadline:
        return _failure("deadline_exceeded")
    return result
