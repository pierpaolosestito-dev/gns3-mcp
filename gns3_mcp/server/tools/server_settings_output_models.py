"""Strict structured output for the redacted controller settings inventory."""

from __future__ import annotations

import json
import math
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    model_validator,
)


_SERVER_BOOL_FIELDS = (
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
_SERVER_INT_FIELDS = (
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
_SERVER_TEXT_FIELDS = (
    "name",
    "protocol",
    "host",
    "default_symbol_theme",
    "ubridge_control_transport",
    "marker_listen_host",
    "skills_repo_branch",
)
_CONTROLLER_TEXT_FIELDS = ("jwt_algorithm",)
_CONTROLLER_INT_FIELDS = (
    "jwt_access_token_expire_minutes",
    "jwt_refresh_token_expire_minutes",
)
_DYNAMIPS_BOOL_FIELDS = (
    "allocate_aux_console_ports",
    "mmap_support",
    "sparse_memory_support",
    "ghost_ios_support",
)
_QEMU_BOOL_FIELDS = (
    "enable_monitor",
    "enable_hardware_acceleration",
    "require_hardware_acceleration",
    "allow_unsafe_options",
)
_WEBWIRESHARK_BOOL_FIELDS = ("enabled",)
_WEBWIRESHARK_TEXT_FIELDS = ("network_subnet", "memory")
_OUTPUT_FIELD_KINDS: dict[str, str] = {
    **{f"Server.{field}": "bool" for field in _SERVER_BOOL_FIELDS},
    **{f"Server.{field}": "int" for field in _SERVER_INT_FIELDS},
    **{f"Server.{field}": "str" for field in _SERVER_TEXT_FIELDS},
    "Controller.jwt_algorithm": "str",
    **{f"Controller.{field}": "int" for field in _CONTROLLER_INT_FIELDS},
    "VPCS.vpcs_path_configured": "bool",
    **{f"Dynamips.{field}": "bool" for field in _DYNAMIPS_BOOL_FIELDS},
    "Dynamips.dynamips_path_configured": "bool",
    "IOU.license_check": "bool",
    "IOU.iourc_path_configured": "bool",
    **{f"Qemu.{field}": "bool" for field in _QEMU_BOOL_FIELDS},
    "Qemu.monitor_host": "str",
    "Qemu.ovmf_firmware_dir_configured": "bool",
    **{f"WebWireshark.{field}": "bool" for field in _WEBWIRESHARK_BOOL_FIELDS},
    **{f"WebWireshark.{field}": "str" for field in _WEBWIRESHARK_TEXT_FIELDS},
    "WebWireshark.cpus": "float",
    "WebWireshark.pids_limit": "int",
}
for _field in (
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
    "default_nat_interface",
    "skills_repo_url",
):
    _OUTPUT_FIELD_KINDS[f"Server.{_field}_configured"] = "bool"
for _field in ("additional_images_paths", "allowed_interfaces", "mcp_allowed_hosts", "mcp_allowed_origins"):
    _OUTPUT_FIELD_KINDS[f"Server.{_field}_count"] = "int"
_OUTPUT_FIELD_KINDS.update(
    {
        "Server.compute_username_configured": "bool",
        "Server.compute_password_state": "str",
        "Controller.default_admin_username_configured": "bool",
        "Controller.default_admin_password_state": "str",
        "WebWireshark.image_configured": "bool",
    }
)
_OUTPUT_SETTING_KEYS = frozenset(_OUTPUT_FIELD_KINDS)

_PATH_REDACTIONS = frozenset(
    {
        "Server.secrets_dir",
        "Server.certfile",
        "Server.certkey",
        "Server.images_path",
        "Server.projects_path",
        "Server.appliances_path",
        "Server.symbols_path",
        "Server.configs_path",
        "Server.resources_path",
        "Server.ubridge_path",
        "VPCS.vpcs_path",
        "Dynamips.dynamips_path",
        "IOU.iourc_path",
        "Qemu.ovmf_firmware_dir",
    }
)
_REDACTED_FIELD_KEYS = frozenset(
    _PATH_REDACTIONS
    | {
        "Server.additional_images_paths",
        "Server.allowed_interfaces",
        "Server.default_nat_interface",
        "Server.compute_username",
        "Server.compute_password",
        "Server.skills_repo_url",
        "Server.mcp_allowed_hosts",
        "Server.mcp_allowed_origins",
        "Controller.jwt_secret_key",
        "Controller.default_admin_username",
        "Controller.default_admin_password",
        "WebWireshark.image",
    }
)
_LIST_OUTPUT_KEYS = {
    "Server.additional_images_paths": "Server.additional_images_paths_count",
    "Server.allowed_interfaces": "Server.allowed_interfaces_count",
    "Server.mcp_allowed_hosts": "Server.mcp_allowed_hosts_count",
    "Server.mcp_allowed_origins": "Server.mcp_allowed_origins_count",
}


class _ServerSettingsModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class ServerSettingsRedaction(_ServerSettingsModel):
    section: Literal["Server", "Controller", "VPCS", "Dynamips", "IOU", "Qemu", "WebWireshark"]
    field: Annotated[StrictStr, StringConstraints(min_length=1, max_length=128)]
    reason: Literal[
        "path",
        "credential",
        "identity",
        "repository_url",
        "network_list",
        "network_identifier",
        "image_ref",
    ]
    state: Literal[
        "configured",
        "empty",
        "null",
        "masked",
        "unavailable",
        "unexpected_value_redacted",
        "omitted_by_upstream",
    ]

    @model_validator(mode="after")
    def field_is_redactable(self) -> "ServerSettingsRedaction":
        if f"{self.section}.{self.field}" not in _REDACTED_FIELD_KEYS:
            raise ValueError("redaction entry is outside the allowlist")
        return self


class ServerSettingsListSummary(_ServerSettingsModel):
    field: Literal[
        "Server.additional_images_paths",
        "Server.allowed_interfaces",
        "Server.mcp_allowed_hosts",
        "Server.mcp_allowed_origins",
    ]
    total_count: StrictInt = Field(ge=0)
    inspected_count: StrictInt = Field(ge=0, le=256)
    omitted_count: StrictInt = Field(ge=0)

    @model_validator(mode="after")
    def counts_reconcile(self) -> "ServerSettingsListSummary":
        if self.total_count != self.inspected_count + self.omitted_count:
            raise ValueError("list count fields do not reconcile")
        return self


class ServerSettingsLimits(_ServerSettingsModel):
    response_bytes: Literal[1048576]
    deadline_seconds: Literal[30]
    list_items: Literal[256]
    text_characters: Literal[1024]
    output_bytes: Literal[4194304]


_SETTING_VALUE = StrictBool | StrictInt | StrictFloat | StrictStr
_SETTING_KEY = Annotated[StrictStr, StringConstraints(min_length=1, max_length=128)]


class ServerSettingsAvailable(_ServerSettingsModel):
    status: Literal["complete", "partial"]
    source: Literal["running_configuration_may_include_command_line_overrides"]
    settings: dict[_SETTING_KEY, _SETTING_VALUE] = Field(max_length=128)
    redacted_fields: list[ServerSettingsRedaction] = Field(max_length=32)
    list_summaries: list[ServerSettingsListSummary] = Field(max_length=4)
    missing_section_count: StrictInt = Field(ge=0, le=7)
    missing_field_count: StrictInt = Field(ge=0, le=128)
    unknown_section_count: StrictInt = Field(ge=0)
    unknown_field_count: StrictInt = Field(ge=0)
    unexpected_secret_field_count: StrictInt = Field(ge=0, le=3)
    limits: ServerSettingsLimits

    @model_validator(mode="after")
    def validate_projection(self) -> "ServerSettingsAvailable":
        if set(self.settings) - _OUTPUT_SETTING_KEYS:
            raise ValueError("settings output contains a key outside the allowlist")
        for key, value in self.settings.items():
            kind = _OUTPUT_FIELD_KINDS[key]
            valid = {
                "bool": type(value) is bool,
                "int": type(value) is int,
                "float": type(value) is float,
                "str": isinstance(value, str),
            }[kind]
            if not valid:
                raise ValueError("setting value has the wrong type")
            if isinstance(value, str) and len(value) > 1024:
                raise ValueError("setting text exceeds its character limit")
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError("setting number is not finite")
        complete = (
            self.missing_section_count == 0
            and self.missing_field_count == 0
            and self.unknown_section_count == 0
            and self.unknown_field_count == 0
            and self.unexpected_secret_field_count == 0
            and all(item.omitted_count == 0 for item in self.list_summaries)
        )
        if (self.status == "complete") is not complete:
            raise ValueError("settings status does not match coverage")
        redaction_keys = [f"{item.section}.{item.field}" for item in self.redacted_fields]
        if len(set(redaction_keys)) != len(redaction_keys):
            raise ValueError("redaction entries must be unique")
        list_fields = [item.field for item in self.list_summaries]
        if len(set(list_fields)) != len(list_fields):
            raise ValueError("list summaries must be unique")
        for item in self.list_summaries:
            if self.settings.get(_LIST_OUTPUT_KEYS[item.field]) != item.total_count:
                raise ValueError("list summary count does not match settings")
        if complete:
            if set(self.settings) != _OUTPUT_SETTING_KEYS:
                raise ValueError("complete settings output must contain every allowlisted field")
            if set(redaction_keys) != _REDACTED_FIELD_KEYS:
                raise ValueError("complete settings output must include every redaction record")
            if set(list_fields) != set(_LIST_OUTPUT_KEYS):
                raise ValueError("complete settings output must include every list summary")
        return self


class ServerSettingsError(_ServerSettingsModel):
    status: Literal["error"]
    failure_category: Literal[
        "admin_profile_disabled",
        "superadmin_identity_required",
        "server_settings_unavailable",
        "deadline_exceeded",
        "output_limit_exceeded",
    ]


class ServerSettingsInvalidResponse(_ServerSettingsModel):
    status: Literal["invalid_response"]
    failure_category: Literal["server_settings_output_invalid"]


ServerSettingsOutput = Union[
    ServerSettingsAvailable,
    ServerSettingsError,
    ServerSettingsInvalidResponse,
]
_SERVER_SETTINGS_OUTPUT_ADAPTER = TypeAdapter(ServerSettingsOutput)


def structure_server_settings_output(value: str) -> ServerSettingsOutput:
    """Validate emitted JSON strictly and replace invalid results with fixed output."""
    try:
        if not isinstance(value, str):
            raise ValueError
        return _SERVER_SETTINGS_OUTPUT_ADAPTER.validate_python(
            json.loads(value), strict=True
        )
    except (TypeError, ValueError, ValidationError):
        return ServerSettingsInvalidResponse(
            status="invalid_response",
            failure_category="server_settings_output_invalid",
        )
