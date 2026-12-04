"""Bounded controller release observation and source-audited IOU schema defaults."""

import asyncio
import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from interfaces import IGns3Client


_CONTROLLER_RELEASE_RESPONSE_BYTES = 16 * 1024
_CONTROLLER_RELEASE_TIMEOUT_SECONDS = 3.0
_CONTROLLER_RELEASE_PATTERN = re.compile(
    r"^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:\.(0|[1-9][0-9]*))?"
    r"(?:(a|b|rc)(0|[1-9][0-9]*))?$"
)

_IOU_DEFAULTS_PRE_2_2_57 = {
    "ethernet_adapters": 2,
    "serial_adapters": 2,
    "ram": 256,
    "nvram": 128,
    "use_default_iou_values": True,
    "startup_config": "iou_l3_base_startup-config.txt",
    "private_config": "",
    "l1_keepalives": False,
    "console_type": "telnet",
    "console_auto_start": False,
    "default_name_format": "IOU{0}",
}
_IOU_DEFAULTS_POST_2_2_57 = {
    **_IOU_DEFAULTS_PRE_2_2_57,
    "ram": 1024,
    "nvram": 256,
    "use_default_iou_values": False,
}
_IOU_DEFAULTS_V3_1_A7 = {
    **_IOU_DEFAULTS_POST_2_2_57,
    "l1_keepalives": True,
}
# Keep this allowlist exact: an unaudited patch/prerelease must not inherit a nearby profile.
_IOU_DEFAULTS_BY_RELEASE = {
    "2.2.53": _IOU_DEFAULTS_PRE_2_2_57,
    "2.2.54": _IOU_DEFAULTS_PRE_2_2_57,
    "2.2.55": _IOU_DEFAULTS_PRE_2_2_57,
    "2.2.56": _IOU_DEFAULTS_PRE_2_2_57,
    "2.2.56.1": _IOU_DEFAULTS_PRE_2_2_57,
    "2.2.57": _IOU_DEFAULTS_POST_2_2_57,
    "2.2.58": _IOU_DEFAULTS_POST_2_2_57,
    "2.2.58.1": _IOU_DEFAULTS_POST_2_2_57,
    "2.2.59": _IOU_DEFAULTS_POST_2_2_57,
    "2.2.60": _IOU_DEFAULTS_POST_2_2_57,
    "2.2.61": _IOU_DEFAULTS_POST_2_2_57,
    "2.2.62": _IOU_DEFAULTS_POST_2_2_57,
    "3.0.0": _IOU_DEFAULTS_PRE_2_2_57,
    "3.0.1": _IOU_DEFAULTS_PRE_2_2_57,
    "3.0.2": _IOU_DEFAULTS_PRE_2_2_57,
    "3.0.3": _IOU_DEFAULTS_PRE_2_2_57,
    "3.0.4": _IOU_DEFAULTS_PRE_2_2_57,
    "3.0.5": _IOU_DEFAULTS_PRE_2_2_57,
    "3.0.6": _IOU_DEFAULTS_PRE_2_2_57,
    "3.1.0a1": _IOU_DEFAULTS_POST_2_2_57,
    "3.1.0a2": _IOU_DEFAULTS_POST_2_2_57,
    "3.1.0a3": _IOU_DEFAULTS_POST_2_2_57,
    "3.1.0a4": _IOU_DEFAULTS_POST_2_2_57,
    "3.1.0a5": _IOU_DEFAULTS_POST_2_2_57,
    "3.1.0a6": _IOU_DEFAULTS_POST_2_2_57,
    "3.1.0a7": _IOU_DEFAULTS_V3_1_A7,
}


async def observe_controller_release(gns3: "IGns3Client") -> dict[str, Any]:
    """Read a fresh, bounded release value; hide failures and keep cancellation intact."""
    try:
        payload = await asyncio.wait_for(
            gns3.get_version(max_response_bytes=_CONTROLLER_RELEASE_RESPONSE_BYTES),
            timeout=_CONTROLLER_RELEASE_TIMEOUT_SECONDS,
        )
    except asyncio.CancelledError:
        raise
    except Exception:
        return {"status": "unavailable", "version": None}
    version = payload.get("version") if isinstance(payload, dict) else None
    if (
        not isinstance(version, str)
        or not version
        or len(version) > 128
        or _CONTROLLER_RELEASE_PATTERN.fullmatch(version) is None
    ):
        return {"status": "unavailable", "version": None}
    return {"status": "observed", "version": version}


def build_iou_controller_default_summary(
    payload: dict[str, Any], controller_release: dict[str, Any]
) -> dict[str, Any]:
    """Report only omitted IOU fields whose exact controller release was source-audited."""
    if not isinstance(controller_release, dict) or set(controller_release) != {"status", "version"}:
        raise ValueError("controller release observation has an invalid shape")
    status = controller_release.get("status")
    version = controller_release.get("version")
    if status == "unavailable" and version is None:
        return {"status": "release_unavailable", "source_release": None, "fields": {}}
    if (
        status != "observed"
        or not isinstance(version, str)
        or not version
        or len(version) > 128
        or _CONTROLLER_RELEASE_PATTERN.fullmatch(version) is None
    ):
        raise ValueError("controller release observation is invalid")
    release_key = version[1:] if version.startswith("v") else version
    defaults = _IOU_DEFAULTS_BY_RELEASE.get(release_key)
    if defaults is None:
        return {"status": "not_source_audited", "source_release": None, "fields": {}}
    return {
        "status": "source_audited",
        "source_release": version,
        "fields": {key: value for key, value in defaults.items() if key not in payload},
    }
