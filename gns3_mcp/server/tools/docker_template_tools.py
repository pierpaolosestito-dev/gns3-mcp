"""Create typed Docker templates from images installed on an explicit compute."""

import hashlib
import ipaddress
import json
import math
import re
from typing import TYPE_CHECKING, Any

from batch_models import (
    COLON_MAC_ADDRESS_PATTERN,
    MAX_DOCKER_ADAPTER_NUMBER,
    MAX_CUSTOM_ADAPTER_TEXT_CHARS,
    MAX_DOCKER_CUSTOM_ADAPTERS,
    MAX_DOCKER_EXTRA_CONFIG_BYTES,
    MAX_DOCKER_EXTRA_CONFIGS,
    MAX_DOCKER_PATH_CHARS,
)
from error_utils import create_error_response, redacted_exception_summary
from models import ComputeDockerImageInfo, ErrorCode
from template_creation_reconciliation import create_template_with_reconciliation
from tools.docker_template_output_models import _validate_created_docker_template

if TYPE_CHECKING:
    from interfaces import IGns3Client


_CATEGORIES = {"router", "switch", "guest", "firewall"}
_CONSOLE_TYPES = {"telnet", "vnc", "http", "https", "none"}
_AUX_TYPES = {"telnet", "ssh", "none"}
_IMAGE_REFERENCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}$")
_MAC_ADDRESS = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$|^$")
_RESOLUTION = re.compile(r"^[0-9]{1,5}x[0-9]{1,5}$")
_MAX_PLAN_FIELD_BYTES = 16 * 1024
_MAX_EXTRA_CONFIG_BYTES = MAX_DOCKER_EXTRA_CONFIG_BYTES
_MAX_SETTING = 1_048_576


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action=(
            "Use compute_inventory(action='get') and docker_image_inventory(compute_id=...) to verify the target and image."
        ),
    )


def _environment_summary(value: str | None) -> dict[str, Any]:
    if not value:
        return {"configured": False, "entry_count": 0}
    entries = [line for line in value.splitlines() if line.strip()]
    keys = sorted(
        {
            line.split("=", 1)[0].strip()
            for line in entries
            if "=" in line and line.split("=", 1)[0].strip()
        }
    )
    return {"configured": True, "entry_count": len(entries), "variable_names": keys}


def _extra_config_summary(item: dict[str, Any]) -> dict[str, Any]:
    content = item.get("content", "")
    content_bytes = content.encode("utf-8")
    return {
        "target": item["target"],
        "content_bytes": len(content_bytes),
        "content_sha256": hashlib.sha256(content_bytes).hexdigest(),
    }


def _start_command_summary(value: Any) -> dict[str, Any]:
    if value is None:
        return {"provided": False, "length_chars": 0}
    if not isinstance(value, str) or len(value) > 4096 or "\x00" in value:
        raise ValueError("Docker template start command is invalid")
    return {"provided": bool(value), "length_chars": len(value)}


def _safe_template_settings(payload: dict[str, Any]) -> dict[str, Any]:
    safe = dict(payload)
    environment = safe.pop("environment", None)
    extra_configs = safe.pop("extra_configs", None)
    start_command = safe.pop("start_command", None)
    safe["environment_summary"] = _environment_summary(environment)
    safe["extra_configs_summary"] = [
        _extra_config_summary(item) for item in (extra_configs or [])
    ]
    safe["start_command_summary"] = _start_command_summary(start_command)
    return safe


def _build_docker_template_payload(
    *,
    name: str,
    image: str,
    compute_id: str,
    version: str | None,
    category: str,
    usage: str,
    settings: dict[str, Any],
) -> dict[str, Any]:
    """Build the exact normalized Docker payload shared by the runner and MCP wrapper."""
    normalized_version = version.strip() if version and version.strip() else None
    payload: dict[str, Any] = {
        "name": name.strip(),
        "version": normalized_version,
        "template_type": "docker",
        "compute_id": compute_id.strip(),
        "image": image,
        "category": category,
        "usage": usage,
    }
    payload.update({field: value for field, value in settings.items() if value is not None})
    return payload


def _safe_compute_summary(raw: Any, compute_id: str) -> dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("compute_id") != compute_id:
        raise ValueError("GNS3 compute detail does not match the selected compute ID")
    connected = raw.get("connected")
    if connected not in (True, False, None):
        raise ValueError("GNS3 compute connected status must be boolean or null")
    capabilities = raw.get("capabilities")
    node_types: list[str] | None = None
    if isinstance(capabilities, dict):
        reported_types = capabilities.get("node_types")
        if isinstance(reported_types, list) and all(isinstance(item, str) for item in reported_types):
            node_types = sorted(set(reported_types))
    return {
        "compute_id": compute_id,
        "name": raw.get("name") if isinstance(raw.get("name"), str) else None,
        "connected": connected,
        "docker_capability": ("supported" if "docker" in node_types else "unsupported")
        if node_types is not None
        else "unknown",
    }


async def _read_docker_template_plan(
    gns3: "IGns3Client",
    compute_id: str,
    image: str,
    payload: dict[str, Any],
) -> tuple[dict[str, Any], list[ComputeDockerImageInfo], list[dict[str, Any]], str]:
    raw_compute: Any = await gns3.get_compute(compute_id)
    compute = _safe_compute_summary(raw_compute, compute_id)
    if compute["connected"] is False:
        raise RuntimeError(f"Compute '{compute_id}' is disconnected; no template was created")
    if compute["docker_capability"] == "unsupported":
        raise RuntimeError(f"Compute '{compute_id}' does not report Docker in its capabilities")

    raw_images: Any = await gns3.get_compute_docker_images(compute_id)
    if not isinstance(raw_images, list):
        raise ValueError("GNS3 Docker image inventory response must be a JSON array")
    images = [ComputeDockerImageInfo.model_validate(item) for item in raw_images]
    matches = [entry for entry in images if entry.image == image]
    if len(matches) != 1:
        alternatives = sorted({entry.image for entry in images})
        raise LookupError(
            f"Docker image '{image}' must exactly match one reference in compute '{compute_id}' inventory; "
            f"available references: {', '.join(alternatives[:100]) or '(none)'}"
        )

    raw_templates: Any = await gns3.get_templates()
    if not isinstance(raw_templates, list) or any(not isinstance(item, dict) for item in raw_templates):
        raise ValueError("GNS3 template inventory response must be an array of objects")
    collisions = sorted(
        (
            {
                "template_id": item.get("template_id"),
                "name": item.get("name"),
                "version": item.get("version"),
                "template_type": item.get("template_type"),
            }
            for item in raw_templates
            if item.get("name") == payload["name"] and item.get("version") == payload.get("version")
        ),
        key=lambda item: str(item.get("template_id") or ""),
    )
    identity = {
        "payload": payload,
        "compute": compute,
        "image_inventory": [entry.model_dump(mode="json", exclude_none=False) for entry in matches],
        "name_version_collisions": collisions,
    }
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return compute, matches, collisions, plan_sha256


async def create_docker_template_impl(
    gns3: "IGns3Client",
    *,
    name: str,
    image: str,
    compute_id: str,
    version: str | None = None,
    category: str = "guest",
    usage: str = "",
    default_name_format: str | None = None,
    tags: list[str] | None = None,
    adapters: int | None = None,
    memory: int | None = None,
    cpus: float | None = None,
    mac_address: str | None = None,
    start_command: str | None = None,
    environment: str | None = None,
    console_type: str | None = None,
    console_auto_start: bool | None = None,
    console_http_port: int | None = None,
    console_http_path: str | None = None,
    console_resolution: str | None = None,
    aux_type: str | None = None,
    extra_hosts: str | None = None,
    extra_volumes: list[str] | None = None,
    extra_configs: list[dict[str, str]] | None = None,
    custom_adapters: list[dict[str, Any]] | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or create a Docker template tied to an exact compute image reference."""
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 255 or any(ord(c) < 32 for c in name):
        return _error("Invalid template name", "name must contain 1 to 255 printable characters.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(compute_id, str) or not compute_id.strip() or len(compute_id.strip()) > 255 or any(ord(c) < 32 for c in compute_id):
        return _error("Invalid compute ID", "compute_id must contain 1 to 255 printable characters.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(image, str) or _IMAGE_REFERENCE.fullmatch(image) is None or ".." in image:
        return _error(
            "Invalid Docker image reference",
            "image must be a safe reference copied exactly from docker_image_inventory(compute_id=...).",
            ErrorCode.INVALID_PARAMETER,
        )
    if version is not None and (
        not isinstance(version, str)
        or not version.strip()
        or len(version.strip()) > 255
        or any(ord(c) < 32 for c in version)
    ):
        return _error("Invalid template version", "version must contain 1 to 255 printable characters when supplied.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(category, str) or category not in _CATEGORIES:
        return _error("Invalid template category", f"category must be one of: {', '.join(sorted(_CATEGORIES))}.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(usage, str) or len(usage) > 5000 or "\x00" in usage:
        return _error("Invalid usage text", "usage must be at most 5000 characters and contain no NUL byte.", ErrorCode.INVALID_PARAMETER)
    if default_name_format is not None and (
        not isinstance(default_name_format, str)
        or not default_name_format.strip()
        or len(default_name_format) > 255
        or any(ord(c) < 32 for c in default_name_format)
    ):
        return _error("Invalid default name format", "default_name_format must contain 1 to 255 printable characters.", ErrorCode.INVALID_PARAMETER)
    if tags is not None and (
        not isinstance(tags, list)
        or len(tags) > 50
        or any(not isinstance(tag, str) or not tag.strip() or len(tag) > 200 for tag in tags)
    ):
        return _error("Invalid template tags", "tags must contain at most 50 non-empty strings of at most 200 characters.", ErrorCode.INVALID_PARAMETER)
    if adapters is not None and (type(adapters) is not int or not 0 <= adapters <= 100):
        return _error("Invalid adapter count", "adapters must be between 0 and 100.", ErrorCode.INVALID_PARAMETER)
    if memory is not None and (type(memory) is not int or not 0 <= memory <= _MAX_SETTING):
        return _error("Invalid Docker memory limit", "memory is expressed in MB and must be between 0 and 1048576.", ErrorCode.INVALID_PARAMETER)
    if cpus is not None and (
        isinstance(cpus, bool)
        or not isinstance(cpus, (int, float))
        or not math.isfinite(cpus)
        or not 0 <= cpus <= 1024
    ):
        return _error("Invalid Docker CPU limit", "cpus must be a finite value between 0 and 1024.", ErrorCode.INVALID_PARAMETER)
    if mac_address is not None and (
        not isinstance(mac_address, str) or _MAC_ADDRESS.fullmatch(mac_address) is None
    ):
        return _error("Invalid Docker MAC address", "mac_address must be empty or a colon-separated six-byte MAC address.", ErrorCode.INVALID_PARAMETER)
    if start_command is not None and (
        not isinstance(start_command, str) or len(start_command) > 4096 or "\x00" in start_command
    ):
        return _error("Invalid start command", "start_command must be at most 4096 characters and contain no NUL byte.", ErrorCode.INVALID_PARAMETER)
    if environment is not None and (
        not isinstance(environment, str)
        or len(environment.encode("utf-8")) > _MAX_PLAN_FIELD_BYTES
        or "\x00" in environment
    ):
        return _error("Invalid Docker environment", "environment must be at most 16 KiB UTF-8 and contain no NUL byte.", ErrorCode.INVALID_PARAMETER)
    if console_type is not None and (
        not isinstance(console_type, str) or console_type not in _CONSOLE_TYPES
    ):
        return _error("Invalid Docker console type", f"console_type must be one of: {', '.join(sorted(_CONSOLE_TYPES))}.", ErrorCode.INVALID_PARAMETER)
    if console_auto_start is not None and not isinstance(console_auto_start, bool):
        return _error("Invalid console auto-start flag", "console_auto_start must be boolean.", ErrorCode.INVALID_PARAMETER)
    if console_http_port is not None and (type(console_http_port) is not int or not 1 <= console_http_port <= 65535):
        return _error("Invalid HTTP console port", "console_http_port must be between 1 and 65535.", ErrorCode.INVALID_PARAMETER)
    if console_http_path is not None and (
        not isinstance(console_http_path, str)
        or not console_http_path
        or len(console_http_path) > 2048
        or "\x00" in console_http_path
    ):
        return _error("Invalid HTTP console path", "console_http_path must contain 1 to 2048 characters and no NUL byte.", ErrorCode.INVALID_PARAMETER)
    if console_resolution is not None and (
        not isinstance(console_resolution, str) or _RESOLUTION.fullmatch(console_resolution) is None
    ):
        return _error("Invalid VNC resolution", "console_resolution must use WIDTHxHEIGHT, for example 1024x768.", ErrorCode.INVALID_PARAMETER)
    if aux_type is not None and (not isinstance(aux_type, str) or aux_type not in _AUX_TYPES):
        return _error("Invalid auxiliary console type", f"aux_type must be one of: {', '.join(sorted(_AUX_TYPES))}.", ErrorCode.INVALID_PARAMETER)
    if extra_hosts is not None:
        if not isinstance(extra_hosts, str) or len(extra_hosts.encode("utf-8")) > _MAX_PLAN_FIELD_BYTES or "\x00" in extra_hosts:
            return _error("Invalid extra hosts", "extra_hosts must be at most 16 KiB UTF-8 and contain no NUL byte.", ErrorCode.INVALID_PARAMETER)
        try:
            for raw_line in extra_hosts.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                hostname, separator, address = line.partition(":")
                hostname = hostname.strip()
                address = address.strip()
                if not separator or not hostname or not address or any(char.isspace() for char in hostname):
                    raise ValueError("each line must have the form hostname:IP without spaces in hostname")
                ipaddress.ip_address(address)
        except ValueError:
            return _error(
                "Invalid extra hosts",
                "Use one hostname and valid IPv4 or IPv6 address per line.",
                ErrorCode.INVALID_PARAMETER,
            )
    if extra_volumes is not None:
        if not isinstance(extra_volumes, list) or len(extra_volumes) > 100:
            return _error("Invalid persistent volumes", "extra_volumes must be a list of at most 100 container paths.", ErrorCode.INVALID_PARAMETER)
        if any(
            not isinstance(volume, str)
            or not volume.startswith("/")
            or not volume.strip()
            or ".." in volume
            or len(volume) > 2048
            or "\x00" in volume
            for volume in extra_volumes
        ):
            return _error(
                "Invalid persistent volume path",
                "Each extra_volumes entry must be an absolute container path of at most 2048 characters with no '..' or NUL; host paths are not accepted.",
                ErrorCode.INVALID_PARAMETER,
            )
    if extra_configs is not None:
        if not isinstance(extra_configs, list) or len(extra_configs) > MAX_DOCKER_EXTRA_CONFIGS:
            return _error("Invalid injected configs", "extra_configs must be a list of at most 100 target/content objects.", ErrorCode.INVALID_PARAMETER)
        total_config_bytes = 0
        config_targets: set[str] = set()
        for item in extra_configs:
            if not isinstance(item, dict) or set(item) - {"target", "content"}:
                return _error("Invalid injected config", "Each extra_configs entry may contain only target and content.", ErrorCode.INVALID_PARAMETER)
            target = item.get("target")
            content = item.get("content", "")
            if (
                not isinstance(target, str)
                or not target.startswith("/")
                or target.endswith("/")
                or ".." in target.split("/")
                or len(target) > MAX_DOCKER_PATH_CHARS
                or "\x00" in target
                or not isinstance(content, str)
                or "\x00" in content
            ):
                return _error("Invalid injected config", "target must be an absolute container file path without '..'; content must be text without NUL.", ErrorCode.INVALID_PARAMETER)
            if target in config_targets:
                return _error("Duplicate injected config target", f"extra_configs contains target '{target}' more than once.", ErrorCode.INVALID_PARAMETER)
            config_targets.add(target)
            total_config_bytes += len(content.encode("utf-8"))
            if total_config_bytes > _MAX_EXTRA_CONFIG_BYTES:
                return _error("Injected config limit exceeded", "Total extra_configs content is limited to 1 MiB UTF-8.", ErrorCode.INVALID_PARAMETER)
    if custom_adapters is not None:
        if not isinstance(custom_adapters, list) or len(custom_adapters) > MAX_DOCKER_CUSTOM_ADAPTERS:
            return _error("Invalid custom adapters", "custom_adapters must be a list of at most 100 adapter objects.", ErrorCode.INVALID_PARAMETER)
        adapter_numbers: set[int] = set()
        for item in custom_adapters:
            if not isinstance(item, dict) or set(item) - {"adapter_number", "port_name", "adapter_type", "mac_address"}:
                return _error("Invalid custom adapter", "Each custom adapter may contain adapter_number, port_name, adapter_type and mac_address only.", ErrorCode.INVALID_PARAMETER)
            number = item.get("adapter_number")
            if type(number) is not int or not 0 <= number <= MAX_DOCKER_ADAPTER_NUMBER or number in adapter_numbers:
                return _error("Invalid custom adapter number", "adapter_number must be unique and between 0 and 99.", ErrorCode.INVALID_PARAMETER)
            adapter_numbers.add(number)
            for field in ("port_name", "adapter_type"):
                value = item.get(field)
                if value is not None and (
                    not isinstance(value, str)
                    or len(value) > MAX_CUSTOM_ADAPTER_TEXT_CHARS
                    or any(ord(char) < 32 for char in value)
                ):
                    return _error("Invalid custom adapter text", f"{field} must be at most 128 printable characters.", ErrorCode.INVALID_PARAMETER)
            mac = item.get("mac_address")
            if mac is not None and (
                not isinstance(mac, str)
                or re.fullmatch(COLON_MAC_ADDRESS_PATTERN, mac) is None
            ):
                return _error("Invalid custom adapter MAC", "custom adapter mac_address must be a colon-separated six-byte MAC.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(confirm, bool) or (
        expected_plan_sha256 is not None
        and (
            not isinstance(expected_plan_sha256, str)
            or re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None
        )
    ):
        return _error("Invalid confirmation", "confirm must be boolean and expected_plan_sha256 must be a 64-character SHA-256 hex value.", ErrorCode.INVALID_PARAMETER)

    normalized_compute_id = compute_id.strip()
    optional_fields = {
        "default_name_format": default_name_format,
        "tags": tags,
        "adapters": adapters,
        "memory": memory,
        "cpus": cpus,
        "mac_address": mac_address,
        "start_command": start_command,
        "environment": environment,
        "console_type": console_type,
        "console_auto_start": console_auto_start,
        "console_http_port": console_http_port,
        "console_http_path": console_http_path,
        "console_resolution": console_resolution,
        "aux_type": aux_type,
        "extra_hosts": extra_hosts,
        "extra_volumes": extra_volumes,
        "extra_configs": extra_configs,
        "custom_adapters": custom_adapters,
    }
    payload = _build_docker_template_payload(
        name=name,
        image=image,
        compute_id=compute_id,
        version=version,
        category=category,
        usage=usage,
        settings=optional_fields,
    )

    try:
        compute, image_matches, collisions, plan_sha256 = await _read_docker_template_plan(
            gns3, normalized_compute_id, image, payload
        )
    except LookupError as exc:
        return json.dumps(
            {
                "status": "image_not_installed_on_compute",
                "compute_id": normalized_compute_id,
                "image": image,
                "message": "The exact image reference was not found in the selected compute inventory.",
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error(
            "Failed to prepare Docker template",
            redacted_exception_summary(exc, label="Docker template preflight"),
        )

    preview = {
        "status": "name_conflict" if collisions else "preview",
        "operation": "create_docker_template",
        "template": _safe_template_settings(payload),
        "compute": compute,
        "image": image_matches[0].model_dump(mode="json", exclude_none=False),
        "image_transfer_requested": False,
        "image_verification": "exact reference observed in the selected compute inventory",
        "name_version_collisions": collisions,
        "plan_sha256": plan_sha256,
        "confirmation_required": True,
        "environment_note": (
            "Environment values, Docker start_command and injected config contents are included in the plan "
            "hash and stored on the template, but redacted from tool output."
        ),
        "compute_note": (
            "A missing Docker capability report is unknown; exact image inventory on the selected compute was still queried."
            if compute["docker_capability"] == "unknown"
            else ""
        ),
    }
    if collisions:
        preview["message"] = "A template with this exact name and version already exists."
        return json.dumps(preview, indent=2, ensure_ascii=False)
    if not confirm:
        preview["next_action"] = "Review the compute, image and settings, then repeat with confirm=True and this plan_sha256."
        return json.dumps(preview, indent=2, ensure_ascii=False)
    if expected_plan_sha256 is None or expected_plan_sha256.lower() != plan_sha256:
        return _error(
            "Docker template plan was not confirmed",
            "Pass the exact plan_sha256 from the latest preview; if any compute, image or template state changed, review the new preview first.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        current_compute, current_images, current_collisions, current_hash = await _read_docker_template_plan(
            gns3, normalized_compute_id, image, payload
        )
    except Exception as exc:
        return _error(
            "Docker template prerequisites changed or could not be rechecked",
            "No template was submitted; "
            + redacted_exception_summary(exc, label="Docker template revalidation"),
        )
    if current_hash != plan_sha256 or current_collisions:
        return json.dumps(
            {
                **preview,
                "status": "changed_since_preview",
                "compute": current_compute,
                "image": current_images[0].model_dump(mode="json", exclude_none=False),
                "name_version_collisions": current_collisions,
                "plan_sha256": current_hash,
                "next_action": "Review this refreshed preview and confirm again using its current plan_sha256.",
            },
            indent=2,
            ensure_ascii=False,
        )

    def validate_create_acknowledgement(created: dict[str, Any]) -> None:
        acknowledged_start_command = created.get("start_command")
        requested_start_command = payload.get("start_command")
        if requested_start_command is None:
            if acknowledged_start_command is not None and acknowledged_start_command != "":
                raise ValueError("GNS3 created Docker start command does not match the request")
        elif acknowledged_start_command != requested_start_command:
            raise ValueError("GNS3 created Docker start command does not match the request")
        safe_created = _safe_template_settings(created)
        _validate_created_docker_template(safe_created, expected_payload=payload)

    created, unknown_outcome = await create_template_with_reconciliation(
        gns3,
        payload,
        operation="create_docker_template",
        error_label="GNS3 Docker template creation",
        redact_error=bool(start_command or environment or extra_configs),
        acknowledgement_validator=validate_create_acknowledgement,
    )
    if unknown_outcome is not None:
        return unknown_outcome
    if created is None:
        raise ValueError("Template creation returned neither a template nor an unknown outcome")
    try:
        safe_created = _safe_template_settings(dict(created))
        return json.dumps(
            {
                "status": "created",
                "template": safe_created,
                "compute": current_compute,
                "image": image,
                "image_transfer_requested": False,
                "plan_sha256": current_hash,
                "configuration_note": (
                    "Environment values, Docker start_command and injected config contents were redacted "
                    "from this response."
                ),
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error(
            "Failed to format Docker template response",
            redacted_exception_summary(exc, label="Docker template response formatting"),
        )
