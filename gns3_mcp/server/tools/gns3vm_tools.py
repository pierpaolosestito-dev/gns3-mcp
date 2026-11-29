"""Bounded, read-only inventory of the controller-managed GNS3 VM."""

import asyncio
import json
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Any

from error_utils import create_error_response
from models import ErrorCode

if TYPE_CHECKING:
    from interfaces import IGns3Client


_SETTINGS_RESPONSE_BYTES = 64 * 1024
_ENGINES_RESPONSE_BYTES = 128 * 1024
_VM_RESPONSE_BYTES = 512 * 1024
_MAX_ENGINES = 8
_MAX_VMS_PER_ENGINE = 2000
_MAX_ENGINE_ID_LENGTH = 128
_MAX_ENGINE_NAME_LENGTH = 256
_MAX_DESCRIPTION_LENGTH = 8192
_MAX_VM_NAME_LENGTH = 512
_READ_TIMEOUT_SECONDS = 20
_MAX_CONCURRENT_ENGINE_READS = 4
_SETTING_BOOL_FIELDS = {"enable", "headless", "allocate_vcpus_ram"}
_SETTING_INT_FIELDS = {"vcpus", "ram", "port"}
_SETTING_STRING_FIELDS = {"vmname", "when_exit", "engine"}
_SETTING_FIELDS = (
    "enable",
    "vmname",
    "when_exit",
    "headless",
    "engine",
    "allocate_vcpus_ram",
    "vcpus",
    "ram",
    "port",
)


def _error(message: str, details: str) -> str:
    return create_error_response(
        error=message,
        error_code=ErrorCode.GNS3_API_ERROR.value,
        details=details,
        suggested_action="Retry the read-only GNS3 VM inventory after checking the controller status.",
    )


def _bounded_text(value: Any, field: str, maximum: int, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str) or len(value) > maximum or (not allow_empty and not value.strip()):
        raise ValueError(f"GNS3 returned an invalid {field}")
    if any(ord(char) < 32 and char not in "\t\n\r" for char in value):
        raise ValueError(f"GNS3 returned an invalid {field}")
    return value


def _settings(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("GNS3 VM settings must be a JSON object")
    result: dict[str, Any] = {}
    for key in _SETTING_FIELDS:
        if key not in raw:
            continue
        value = raw[key]
        if value is None:
            result[key] = None
        elif key in _SETTING_BOOL_FIELDS:
            if type(value) is not bool:
                raise ValueError(f"GNS3 returned an invalid {key} setting")
            result[key] = value
        elif key in _SETTING_INT_FIELDS:
            if type(value) is not int or not 0 <= value <= 2_147_483_647:
                raise ValueError(f"GNS3 returned an invalid {key} setting")
            if key == "port" and not 1 <= value <= 65535:
                raise ValueError("GNS3 returned an invalid port setting")
            result[key] = value
        else:
            maximum = 512 if key == "vmname" else 32
            result[key] = _bounded_text(value, f"{key} setting", maximum)
    if not result:
        raise ValueError("GNS3 VM settings did not contain recognized fields")
    return result


class _DescriptionText(HTMLParser):
    """Extract visible text while discarding markup and active embedded content."""

    _HIDDEN_TAGS = {"script", "style", "iframe", "object"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden_tags: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        normalized_tag = tag.casefold()
        if normalized_tag in self._HIDDEN_TAGS:
            self.hidden_tags.append(normalized_tag)

    def handle_endtag(self, tag: str) -> None:
        normalized_tag = tag.casefold()
        if normalized_tag in self.hidden_tags:
            last_index = len(self.hidden_tags) - 1 - self.hidden_tags[::-1].index(normalized_tag)
            del self.hidden_tags[last_index:]

    def handle_data(self, data: str) -> None:
        if not self.hidden_tags:
            self.parts.append(data)


def _plain_description(raw: Any) -> tuple[str, bool]:
    source = _bounded_text(raw, "engine description", _MAX_DESCRIPTION_LENGTH)
    parser = _DescriptionText()
    parser.feed(source)
    parser.close()
    cleaned = " ".join("".join(parser.parts).split())
    cleaned = "".join(char for char in cleaned if ord(char) >= 32 and ord(char) != 127)
    maximum = 2048
    return cleaned[:maximum], len(cleaned) > maximum


def _engines(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        raise ValueError("GNS3 engine inventory must be a JSON array")
    if len(raw) > _MAX_ENGINES:
        raise ValueError("GNS3 engine inventory exceeded the configured item limit")
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("GNS3 engine inventory contains a malformed entry")
        engine_id = _bounded_text(item.get("engine_id"), "engine ID", _MAX_ENGINE_ID_LENGTH, allow_empty=False)
        if engine_id in seen:
            raise ValueError("GNS3 engine inventory contains a duplicate engine ID")
        seen.add(engine_id)
        name = _bounded_text(item.get("name"), "engine name", _MAX_ENGINE_NAME_LENGTH, allow_empty=False)
        description, description_truncated = _plain_description(item.get("description"))
        supports: dict[str, bool] = {}
        for field in ("support_when_exit", "support_headless", "support_ram"):
            value = item.get(field)
            if type(value) is not bool:
                raise ValueError(f"GNS3 returned an invalid {field} value")
            supports[field] = value
        result.append(
            {
                "engine_id": engine_id,
                "name": name,
                "description": description,
                "description_truncated": description_truncated,
                "supports": supports,
            }
        )
    return result


def _vm_names(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        raise ValueError("GNS3 VM inventory must be a JSON array")
    if len(raw) > _MAX_VMS_PER_ENGINE:
        raise ValueError("GNS3 VM inventory exceeded the configured item limit")
    names: list[str] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("GNS3 VM inventory contains a malformed entry")
        names.append(_bounded_text(item.get("vmname"), "VM name", _MAX_VM_NAME_LENGTH, allow_empty=False))
    return names


def parse_gns3vm_engine_inventory(raw: Any) -> list[dict[str, Any]]:
    """Validate engine records and return only safe metadata for other GNS3 VM tools."""
    return _engines(raw)


def parse_gns3vm_vm_names(raw: Any) -> list[str]:
    """Validate a per-engine VM list and return its exact names."""
    return _vm_names(raw)


def _engine_error_code(exc: Exception) -> str:
    if isinstance(exc, asyncio.TimeoutError):
        return "timeout"
    if "TooLarge" in type(exc).__name__:
        return "response_limit"
    if isinstance(exc, (ValueError, json.JSONDecodeError)):
        return "invalid_response"
    return "upstream_error"


async def gns3vm_inventory_impl(gns3: "IGns3Client") -> str:
    """Read settings, supported engines and per-engine VM names without mutations."""
    try:
        raw_settings = await asyncio.wait_for(
            gns3.get_gns3vm_settings(max_response_bytes=_SETTINGS_RESPONSE_BYTES),
            timeout=_READ_TIMEOUT_SECONDS,
        )
        settings = _settings(raw_settings)
    except Exception:
        return _error(
            "Unable to read GNS3 VM settings",
            "The bounded settings request failed or returned invalid data.",
        )

    try:
        raw_engines = await asyncio.wait_for(
            gns3.get_gns3vm_engines(max_response_bytes=_ENGINES_RESPONSE_BYTES),
            timeout=_READ_TIMEOUT_SECONDS,
        )
        engines = _engines(raw_engines)
    except Exception:
        return _error("Unable to read GNS3 VM engines", "The bounded engine request failed or returned invalid data.")

    semaphore = asyncio.Semaphore(_MAX_CONCURRENT_ENGINE_READS)

    async def read_engine(engine: dict[str, Any]) -> dict[str, Any]:
        async with semaphore:
            try:
                raw_vms = await asyncio.wait_for(
                    gns3.get_gns3vm_engine_vms(
                        engine["engine_id"], max_response_bytes=_VM_RESPONSE_BYTES
                    ),
                    timeout=_READ_TIMEOUT_SECONDS,
                )
                vm_names = _vm_names(raw_vms)
                if not vm_names and settings.get("enable") is not True:
                    return {
                        **engine,
                        "vm_inventory": {
                            "status": "ambiguous",
                            "count": 0,
                            "vms": [],
                            "message": (
                                "The controller returned an empty list. When the GNS3 VM is disabled, "
                                "upstream also suppresses engine-list errors, so an unavailable engine "
                                "cannot be distinguished from an engine with no VMs."
                            ),
                        },
                    }
                return {**engine, "vm_inventory": {"status": "ok", "count": len(vm_names), "vms": vm_names}}
            except Exception as exc:
                return {
                    **engine,
                    "vm_inventory": {
                        "status": "error",
                        "error_code": _engine_error_code(exc),
                        "error_type": type(exc).__name__[:64],
                        "message": "This engine's VM list could not be verified; other engine results are preserved.",
                    },
                }

    results = await asyncio.gather(*(read_engine(engine) for engine in engines))
    partial = any(item["vm_inventory"]["status"] != "ok" for item in results)
    return json.dumps(
        {
            "status": "partial" if partial else "ok",
            "settings": settings,
            "engine_count": len(results),
            "engines": results,
            "limits": {
                "response_bytes": {
                    "settings": _SETTINGS_RESPONSE_BYTES,
                    "engines": _ENGINES_RESPONSE_BYTES,
                    "vms_per_engine": _VM_RESPONSE_BYTES,
                },
                "max_engines": _MAX_ENGINES,
                "max_vms_per_engine": _MAX_VMS_PER_ENGINE,
                "response_bytes_per_engine": _VM_RESPONSE_BYTES,
                "concurrent_engine_reads": _MAX_CONCURRENT_ENGINE_READS,
                "read_timeout_seconds": _READ_TIMEOUT_SECONDS,
            },
        },
        indent=2,
        ensure_ascii=False,
    )
